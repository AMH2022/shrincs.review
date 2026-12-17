// sweeper (01 REQ-741, REQ-732, §7.4, §7.5; ADR 5036). Daily; idempotent; resumable from an S3 checkpoint;
// bounded per invocation by a GitHub call budget and the Lambda deadline.
//   Phase 1 (Discussions of findings): `state:` and `sev:` labels from the derived outcome of the records at main
//            (checker `deriveAll`), the mirror after merge (§7.4).
//   Phase 2 (open PRs): the `kind:` label from the branch; §7.5 MVP staleness (failing `shrincs-gate`, no push
//            for 3 days → `hygiene:stale-warning`, 7 days → close `stale`) and merge conflicts (`hygiene:conflict`,
//            close `conflict-unresolved` after 3 days).
// Never adds or removes `triage:*` or `gate:*` labels (§7.4: orchestrator / maintainers own them).
import * as Effect from "effect/Effect";
import { defaultContext, deriveAll, type FindingOutcome } from "../../../checker/src/derive.ts";
import { parseBranch, type BranchKind } from "../../../checker/src/pr.ts";
import { waitsOnOthers } from "../hygiene/gate.ts";
import type { SweepCheckRun, SweepDiscussion, SweepPull, SweeperDeps, SweeperState } from "./ports.ts";

const DAY_MS = 86_400_000;
const SAFETY_MS = 20_000;
/** Gate runs per page, and the most pages read for one head (each page is one budgeted GitHub call). */
export const CHECK_RUN_PAGE_SIZE = 100;
export const MAX_CHECK_RUN_PAGES = 5;
export const STALE = "hygiene:stale-warning";
export const CONFLICT = "hygiene:conflict";

const KIND_LABEL: Partial<Record<BranchKind, string>> = {
  finding: "kind:finding", withdrawal: "kind:finding", amendment: "kind:finding", review: "kind:review",
  proposal: "kind:proposal", orchestrator: "kind:orchestrator", maintainer: "kind:platform",
};

/** Labels the sweeper may never write. */
export function protectedLabel(l: string): boolean {
  return l.startsWith("triage:") || l.startsWith("gate:");
}

export interface LabelDiff {
  add: string[];
  remove: string[];
}

/** Bring the labels in `namespaces` to `desired`; labels outside them (and protected ones) are left alone. */
export function diffLabels(current: string[], desired: string[], owned: (l: string) => boolean): LabelDiff {
  const want = new Set(desired.filter((l) => !protectedLabel(l)));
  const have = new Set(current);
  return {
    add: [...want].filter((l) => !have.has(l)),
    remove: current.filter((l) => owned(l) && !want.has(l) && !protectedLabel(l)),
  };
}

/** Desired Discussion labels for a finding outcome. */
export function findingLabels(o: FindingOutcome): string[] {
  const l = [`state:${o.state}`, `sev:claimed-${o.claimed_severity}`];
  if (o.verified_severity) l.push(`sev:verified-${o.verified_severity}`);
  return l;
}

/**
 * A completed gate run that failed for the PR's own work. A gate that fails only while it waits on approvals or
 * open-PR quota is not broken work: it never makes a PR stale (issue 1131, tiers-5).
 */
function failsOnItsOwn(r: SweepCheckRun): boolean {
  if (r.status !== "completed" || r.conclusion !== "failure") return false;
  const reasons = /^reasons: (.*)$/m.exec(r.output?.summary ?? "")?.[1]?.split(", ").filter(Boolean) ?? [];
  return !(reasons.length > 0 && reasons.every((x) => waitsOnOthers([x]) || x === "limit-open-prs"));
}

const FND_TITLE = /^(FND-\d{6,})\b/;

export interface SweepResult {
  phase: SweeperState["phase"];
  done: boolean;
  relabelled: number;
  warned: number[];
  closed: { pr: number; reason: string }[];
  calls: number;
  /** Set by main when the run could not start, e.g. `base-missing` before main exists (ADR 5062). */
  skipped?: "base-missing";
}

/** Optional extra PR metadata forwarded by GitHub REST payloads for maintainer verification. */
export interface SweepPullMetadata {
  user?: { id?: number | null; login?: string | null } | null;
  head: SweepPull["head"] & { repo?: { full_name?: string | null } | null };
  base?: { repo?: { full_name?: string | null } | null } | null;
  sameRepository?: boolean;
}

export interface MaintainerRoster {
  ids: ReadonlySet<number>;
  logins: ReadonlySet<string>;
}

/**
 * Only exempt an `m/*` branch from staleness/conflict closure when its author is in the trusted maintainer roster
 * (or, when the roster is unavailable, when the PR originates from the same repository rather than a fork).
 */
export function isTrustedMaintainerPull(
  p: SweepPull & Partial<SweepPullMetadata>,
  roster: MaintainerRoster,
): boolean {
  const branchInfo = parseBranch(p.head.ref);
  if (branchInfo?.kind !== "maintainer") return false;
  const hasRoster = roster.ids.size > 0 || roster.logins.size > 0;
  const userId = typeof p.user?.id === "number" && Number.isSafeInteger(p.user.id) && p.user.id > 0 ? p.user.id : undefined;
  const userLogin = typeof p.user?.login === "string" && p.user.login.trim().length > 0 ? p.user.login.trim().toLowerCase() : undefined;
  const headRepo = typeof p.head.repo?.full_name === "string" && p.head.repo.full_name.trim().length > 0 ? p.head.repo.full_name.trim().toLowerCase() : undefined;
  const baseRepo = typeof p.base?.repo?.full_name === "string" && p.base.repo.full_name.trim().length > 0 ? p.base.repo.full_name.trim().toLowerCase() : undefined;
  const sameRepo = typeof p.sameRepository === "boolean"
    ? p.sameRepository
    : headRepo !== undefined && baseRepo !== undefined
      ? headRepo === baseRepo
      : undefined;

  if (hasRoster) {
    if (userId !== undefined || userLogin !== undefined) {
      return (userId !== undefined && roster.ids.has(userId)) || (userLogin !== undefined && roster.logins.has(userLogin));
    }
    return sameRepo === true;
  }
  return sameRepo === true;
}

type InternalSweeperState = SweeperState & {
  maintainer_ids?: number[];
  maintainer_logins?: string[];
};

const outOfBudget = { _tag: "Sweeper.OutOfBudget" } as const;

export class Sweeper {
  private calls = 0;
  constructor(private readonly d: SweeperDeps) {}

  private *gh<T>(f: () => Promise<T>) {
    if (this.calls >= this.d.config.maxApiCalls || this.d.timeLeftMs() < SAFETY_MS) return yield* Effect.fail(outOfBudget);
    this.calls++;
    return yield* Effect.tryPromise(f);
  }

  private loadState(raw: string | undefined, day: string, nowMs: number): InternalSweeperState {
    let s: InternalSweeperState | undefined;
    try {
      s = raw ? (JSON.parse(raw) as InternalSweeperState) : undefined;
    } catch {
      s = undefined;
    }
    const conflict_since = s?.version === 1 && s.conflict_since ? s.conflict_since : {};
    if (!s || s.version !== 1 || s.day !== day) return { version: 1, day, phase: "discussions", conflict_since };
    const resweepMs = this.d.config.resweepIntervalMinutes !== undefined ? this.d.config.resweepIntervalMinutes * 60_000 : undefined;
    if (s.phase === "done" && resweepMs !== undefined) {
      const doneAt = s.completed_at ? Date.parse(s.completed_at) : 0;
      if (!Number.isFinite(doneAt) || nowMs - doneAt >= resweepMs) {
        return {
          version: 1, day, phase: "prs", cursor: "1", conflict_since,
          ...(s.main_sha ? { main_sha: s.main_sha } : {}),
          ...(s.maintainer_ids ? { maintainer_ids: s.maintainer_ids } : {}),
          ...(s.maintainer_logins ? { maintainer_logins: s.maintainer_logins } : {}),
        };
      }
    }
    return s;
  }

  run(): Promise<SweepResult> {
    // Unwrap port failures only after budget handling, even if a port rejects with the same tag.
    return Effect.runPromise(Effect.gen({ self: this }, this.sweep).pipe(Effect.mapError((e) => e.cause)));
  }

  private *sweep() {
    const now = this.d.now();
    const day = now.toISOString().slice(0, 10);
    const raw = yield* Effect.tryPromise(() => this.d.state.getObject());
    const st = this.loadState(raw, day, now.getTime());
    const res: SweepResult = { phase: st.phase, done: st.phase === "done", relabelled: 0, warned: [], closed: [], calls: 0 };
    if (res.done) return res;
    const save = Effect.tryPromise(() => this.d.state.putObject(JSON.stringify(st)));
    // Keep pages and writes serial: each dispatch consumes budget and a close shifts pagination.
    const scan = Effect.gen({ self: this }, function* () {
      if (st.phase === "discussions") {
        const main = yield* Effect.tryPromise(() => this.d.loadMain());
        st.main_sha = main.sha;
        const roster = main.repo.governance?.maintainers ?? [];
        st.maintainer_ids = roster.map((m) => m.id).filter((id) => Number.isSafeInteger(id) && id > 0);
        st.maintainer_logins = roster.map((m) => m.login.trim().toLowerCase()).filter(Boolean);
        const derived = deriveAll(main.repo, defaultContext(main.policy, main.repo, now));
        const byId = new Map(derived.findings.map((f) => [f.id, f]));
        for (;;) {
          const page = yield* this.gh(() => this.d.github.listDiscussions({ category: this.d.config.findingsCategory, first: this.d.config.pageSize, ...(st.cursor ? { after: st.cursor } : {}) }));
          for (const disc of page.nodes) res.relabelled += yield* this.discussion(disc, byId);
          if (!page.hasNextPage || !page.endCursor) break;
          st.cursor = page.endCursor;
          yield* save;
        }
        st.phase = "prs";
        st.cursor = "1";
        yield* save;
      }
      if (st.phase === "prs") {
        for (;;) {
          const pageNo = Number(st.cursor ?? "1");
          const pulls = yield* this.gh(() => this.d.github.listPulls({ state: "open", per_page: this.d.config.pageSize, page: pageNo }));
          for (const p of pulls) yield* this.pull(p, st, res);
          // Closing PRs shifts later ones onto earlier pages; re-read the same page in that case.
          const closedHere = pulls.filter((p) => res.closed.some((c) => c.pr === p.number)).length;
          if (pulls.length < this.d.config.pageSize) break;
          st.cursor = String(closedHere > 0 ? pageNo : pageNo + 1);
          yield* save;
        }
        st.phase = "done";
        st.cursor = undefined;
        if (this.d.config.resweepIntervalMinutes !== undefined) st.completed_at = now.toISOString();
      }
    });
    yield* scan.pipe(
      Effect.catchTag("Sweeper.OutOfBudget", () => Effect.void),
      // Save even on a scan defect. As in JS finally, a failed checkpoint wins.
      Effect.exit,
      Effect.tap(() => save),
      Effect.flatten,
    );
    res.phase = st.phase;
    res.done = st.phase === "done";
    res.calls = this.calls;
    return res;
  }

  private *discussion(disc: SweepDiscussion, byId: Map<string, FindingOutcome>) {
    const id = FND_TITLE.exec(disc.title)?.[1];
    const o = id ? byId.get(id) : undefined;
    if (!o) return 0;
    const diff = diffLabels(disc.labels, findingLabels(o), (l) => l.startsWith("state:") || l.startsWith("sev:"));
    if (diff.add.length) yield* this.gh(() => this.d.github.addLabelsToLabelable(disc.id, diff.add));
    if (diff.remove.length) yield* this.gh(() => this.d.github.removeLabelsFromLabelable(disc.id, diff.remove));
    return diff.add.length || diff.remove.length ? 1 : 0;
  }

  private *pull(p: SweepPull, st: InternalSweeperState, res: SweepResult) {
    const c = this.d.config;
    const now = this.d.now().getTime();
    const current = p.labels.map((l) => l.name);
    const desired: string[] = [];
    const owned = new Set<string>([STALE, CONFLICT]);
    const branchInfo = parseBranch(p.head.ref);
    const roster: MaintainerRoster = {
      ids: new Set(st.maintainer_ids ?? []),
      logins: new Set((st.maintainer_logins ?? []).map((l) => l.toLowerCase())),
    };
    const isMaintainerOrDraft = p.draft || isTrustedMaintainerPull(p, roster);
    const kind = KIND_LABEL[branchInfo?.kind ?? "deliverable"];
    if (kind) desired.push(kind);

    // Staleness (§7.5): the binding check has failed, with no push, for N days. Every run on the head is read, not
    // only the latest: hygiene posts a new run on each re-evaluation, including the one this sweeper's own
    // stale-warning label triggers, so the latest run alone would restart the clock and the close would never come.
    const listed: SweepCheckRun[] = [];
    let truncated = false;
    for (let page = 1; ; page++) {
      const batch = yield* this.gh(() => this.d.github.listCheckRunsForRef(p.head.sha, { check_name: c.gateCheckName, per_page: CHECK_RUN_PAGE_SIZE, page }));
      listed.push(...batch);
      if (batch.length < CHECK_RUN_PAGE_SIZE) break;
      if (page >= MAX_CHECK_RUN_PAGES) {
        // GitHub does not document the order of `filter=all`, so the newest run may be among those not read: the
        // PR may then be warned but is never closed as stale on this listing.
        truncated = true;
        this.d.log("sweeper.check_runs_truncated", { pr: p.number, head_sha: p.head.sha, pages: page, runs: listed.length });
        break;
      }
    }
    // Only this PR's verdicts: anyone can open a second PR on the same head commit and get a different one.
    const runs = listed.filter((r) => r.head_sha === p.head.sha && r.app?.slug === c.gateAppSlug && r.external_id === `pr:${p.number}`).sort((a, b) => b.id - a.id);
    // The age is that of the current failing streak: the newest runs back to the last one that passed, was still
    // running, or failed only while waiting on others. A gate that passed for days and has just turned red is new
    // failing work, not stale work, and goes through the warning first.
    const streak: SweepCheckRun[] = [];
    for (const r of runs) {
      if (!failsOnItsOwn(r)) break;
      streak.push(r);
    }
    const failing = streak.length > 0;
    const since = Math.min(...streak.map((r) => Date.parse(r.started_at)).filter(Number.isFinite));
    const age = failing && Number.isFinite(since) ? now - since : 0;
    let close: string | undefined;
    if (!isMaintainerOrDraft && failing && !truncated && age >= c.staleCloseDays * DAY_MS) close = "stale";
    else if (!isMaintainerOrDraft && failing && age >= c.staleWarnDays * DAY_MS) desired.push(STALE);

    // Merge conflicts (§7.5): attention, then close after N days.
    const m = yield* this.gh(() => this.d.github.getPull(p.number));
    const key = String(p.number);
    if (m.mergeable === false || m.mergeable_state === "dirty") {
      st.conflict_since[key] ??= new Date(now).toISOString();
      desired.push(CONFLICT);
      if (!isMaintainerOrDraft && !close && now - Date.parse(st.conflict_since[key]!) >= c.conflictCloseDays * DAY_MS) close = "conflict-unresolved";
    } else if (m.mergeable === true) delete st.conflict_since[key];
    else if (current.includes(CONFLICT)) desired.push(CONFLICT); // unknown: keep what is there

    const isOwned = (l: string) => owned.has(l) || (kind !== undefined && l.startsWith("kind:"));
    const diff = diffLabels(current, desired, isOwned);
    if (diff.add.length) yield* this.gh(() => this.d.github.addLabels(p.number, diff.add));
    for (const l of diff.remove) yield* this.gh(() => this.d.github.removeLabel(p.number, l));
    if (diff.add.length || diff.remove.length) res.relabelled++;
    if (diff.add.includes(STALE)) res.warned.push(p.number);

    if (close) {
      yield* this.gh(() => this.d.github.closePull(p.number, close!));
      delete st.conflict_since[key];
      res.closed.push({ pr: p.number, reason: close });
      const lease = parseBranch(p.head.ref)?.lease ?? null;
      // The Task API records the close reason; for `stale` the lease is released as `time-exhausted` (§7.5).
      const event = { type: "pr.closed", pr: p.number, reason: close, lease, ...(close === "stale" ? { lease_release: "time-exhausted" } : {}) };
      yield* Effect.tryPromise(() => this.d.postEvent(event)
        .catch(() => this.d.log("sweeper: pr.closed event failed", { pr: p.number })));
    }
  }
}

export function makeHandler(deps: SweeperDeps) {
  return async () => {
    const r = await new Sweeper(deps).run();
    deps.log("sweeper: done", { ...r });
    return r;
  };
}
