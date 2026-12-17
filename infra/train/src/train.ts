// The merge-train cycle (ADR 5098). One cycle: refresh candidates, honour the hold rule, build a batch of up to
// `maxBatch` eligible record PRs on the mirror, run the record-group checks once on the combined tree (dropping
// culprits, bisecting when the output names none), re-read every head, then push main once (live) or record what
// would have been pushed (dry-run). GitHub's queue keeps platform PRs; while it has entries the train holds, because a
// push that bypasses the queue restarts every merge group (merge-queue runbook 3.1).
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import { isWaitOnlyDecision } from "../../lambdas/hygiene/gate.ts";
import { buildBatch, type Batch, type Candidate, type DroppedEntry } from "./batch.ts";
import { evaluate, GATE_APP, GATE_CHECK, OPEN_PRS_QUERY, pullsByNumberQuery, type GqlPull, type Verdict } from "./candidates.ts";
import { failingRecordPaths, failureLine, type CheckOutcome } from "./checks.ts";
import { GitCommandError, TrainGit, type GitError, type Identity } from "./git.ts";
import { TrainGitHub, type GitHubError } from "./github.ts";
import { EVIDENCE_PATH, type ScopeParseError } from "./scope.ts";

export const Mode = Schema.Literals(["dry-run", "live"]);
export type Mode = typeof Mode.Type;

export interface TrainConfig {
  readonly mode: Mode;
  readonly owner: string;
  readonly name: string;
  readonly base: string;
  readonly mirrorDir: string;
  readonly workDir: string;
  readonly maxBatch: number;
  readonly identity: Omit<Identity, "when">;
  /** The remote the mirror fetches from and pushes to; default https://github.com/<owner>/<name>.git (tests use a path). */
  readonly remoteUrl?: string;
  /** dry-run only: build and check a batch even while GitHub's queue has entries (nothing is pushed). */
  readonly ignoreHoldInDryRun?: boolean;
  /**
   * At most this many PRs batched per hour (pushed, or would-merge in dry-run). Each costs hygiene a merge-group
   * evaluation (its GitHub reads), the load the gate's limits were sized for: raise it only with that budget in view.
   */
  readonly maxPerHour?: number;
  /**
   * Hold while the token's GraphQL budget is below this. With the queue App the train shares the merge-queue Lambda's
   * budget, and starving that Lambda is how the queue froze on 2026-12-13.
   */
  readonly minGraphqlRemaining?: number;
  /** Hold whenever GitHub's queue has entries (the rule until 2026-12-15). Default: push regardless. */
  readonly holdForQueue?: boolean;
  /** Without `holdForQueue`: yield once the head of GitHub's queue has waited this long (ms; default 20 minutes). */
  readonly queueStarveMs?: number;
  /** Pause between scan pages (ms). */
  readonly scanPageDelayMs?: number;
  /** File that keeps the parked PRs across restarts (a restart otherwise re-discovers every refused PR). */
  readonly parkFile?: string;
  /** When true in live mode, auto-close PRs dropped for actionable merge/check failures with structured feedback. */
  readonly closeDropped?: boolean;
  /** When set, accept green-gated record PRs that never received a GitHub Actions run after this grace period (ms). */
  readonly allowMissingActionsAfterMs?: number;
}

export class TrainConfigError extends Schema.TaggedError<TrainConfigError>()(
  "Train.ConfigError",
  {
    message: Schema.String,
  },
) {}

export class TrainInvariantError extends Schema.TaggedError<TrainInvariantError>()(
  "Train.InvariantError",
  {
    message: Schema.String,
  },
) {}

export class TrainCheckError extends Schema.TaggedError<TrainCheckError>()(
  "Train.CheckError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

export class TrainStateError extends Schema.TaggedError<TrainStateError>()(
  "Train.StateError",
  {
    operation: Schema.String,
    cause: Schema.Defect(),
  },
) {}

export type TrainCycleError =
  | GitError
  | GitHubError
  | ScopeParseError
  | TrainCheckError
  | TrainStateError
  | TrainInvariantError;

export class TrainConfigService extends Context.Service<TrainConfigService, TrainConfig>()(
  "@shrincs/train/Config",
) {}

/** Runs the record-group checks on a materialized batch tree. The checker (no network) in production. */
export interface CheckRunnerInterface {
  readonly run: (batch: Batch) => Effect.Effect<CheckOutcome, TrainCheckError>;
}
export class CheckRunner extends Context.Service<CheckRunner, CheckRunnerInterface>()(
  "@shrincs/train/CheckRunner",
) {}

export interface VerdictDecision {
  readonly conclusion: "success" | "failure" | "unavailable";
  readonly reasons: readonly string[];
}

/** The merge-group gate for the batch's PRs (hygiene's train.verdict). Missing = local dry run only. */
export interface VerdictProviderInterface {
  readonly evaluate: (
    prs: ReadonlyArray<{ readonly number: number; readonly head_sha: string }>,
    batchId: string,
  ) => Effect.Effect<ReadonlyMap<number, VerdictDecision>>;
}
export class VerdictProvider extends Context.Service<VerdictProvider, VerdictProviderInterface>()(
  "@shrincs/train/VerdictProvider",
) {}

export interface CycleReport {
  readonly at: string;
  held?: string;
  candidates: number;
  batch?: {
    base: string;
    tip: string;
    prs: number[];
    dropped: DroppedEntry[];
    checks: { name: string; ok: boolean; ms: number }[];
    /** Why each failed check run of this cycle failed, one line per failed step. */
    failures?: string[];
    rebuilds: number;
    verdict?: "passed" | "skipped-local" | { failed: number[]; unavailable: number[] };
  };
  /** live: the push happened. dry-run: what would have been pushed. */
  pushed?: { tip: string; prs: number[]; dryRun: boolean };
  /** PRs whose shrincs-gate was not the bot's when confirmed over REST. */
  gateRejected?: number[];
  /** PRs pushed more than 10 minutes ago that GitHub still shows open (it did not record them as merged). */
  unconfirmed?: number[];
  ms: { fetch: number; build: number; checks: number; verify: number; verdict: number; push: number; total: number };
  graphqlPoints: number;
}

export type PrRecordState = "pending" | "merged" | "would-merge" | "dropped";

export interface StateSinkInterface {
  readonly report: (r: CycleReport) => Effect.Effect<void, TrainStateError>;
  readonly prState: (n: number, state: PrRecordState, detail: Record<string, unknown>) => Effect.Effect<void, TrainStateError>;
}
export class StateSink extends Context.Service<StateSink, StateSinkInterface>()(
  "@shrincs/train/StateSink",
) {}

export interface Interface {
  readonly config: TrainConfig;
  readonly ensureMirror: () => Effect.Effect<void, GitError | TrainStateError>;
  readonly cycle: () => Effect.Effect<CycleReport, TrainCycleError>;
  readonly refresh: (numbers: readonly number[]) => Effect.Effect<ReadonlyMap<number, GqlPull>, GitHubError>;
  readonly park: (n: number, why: string, transient?: boolean) => Effect.Effect<void>;
  readonly numberForHead: (sha: string) => Effect.Effect<Option.Option<number>>;
  /** When the last scan that read every page it needed started (epoch ms), or 0 before one has. */
  readonly lastScanAt: () => Effect.Effect<number>;
  readonly skipCounts: () => Effect.Effect<Record<string, number>>;
  readonly verdicts: () => Effect.Effect<ReadonlyArray<readonly [number, Verdict]>>;
  readonly eligibleCount: () => Effect.Effect<number>;
}

export class Service extends Context.Service<Service, Interface>()(
  "@shrincs/train/Train",
) {}

const HOLD_QUERY = `query($owner: String!, $name: String!, $base: String!) {
  rateLimit { cost remaining resetAt }
  repository(owner: $owner, name: $name) { mergeQueue(branch: $base) { entries(first: 1) { totalCount nodes { enqueuedAt } } } }
}`;

/** Skips that can clear without the PR's updatedAt changing (a check run finishing or being re-run). */
const WAITING: ReadonlySet<string> = new Set([
  "gate-missing",
  "gate-pending",
  "gate-failed",
  "check-failed",
  "check-pending",
  "record-pr-missing",
  "check-missing",
]);

const ParkedRow = Schema.Struct({
  n: Schema.Int,
  key: Schema.String,
  why: Schema.String,
});
const decodeParkedFile = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(ParkedRow)));

interface ParkedEntry {
  readonly key: string;
  readonly until: number;
  readonly why: string;
}

interface TrainInternalState {
  readonly eligible: Map<number, Extract<Verdict, { ok: true }>>;
  readonly skips: Map<number, Extract<Verdict, { ok: false }>>;
  scanCheckpoint: string;
  lastFullScan: number;
  lastWaitingRefresh: number;
  lastScanAt: number;
  readonly parked: Map<number, ParkedEntry>;
  /** PRs the checks refused, with the head and gate they had: offered again after every PR not tried yet. */
  readonly refused: Map<number, string>;
  readonly pushed: Map<number, { readonly head: string; readonly at: number }>;
  readonly heads: Map<string, number>;
  readonly batchedAt: number[];
  readonly confirmedGates: Set<string>;
}

/** A dropped PR the train closes with feedback; each step is marked done only once GitHub accepted it. */
interface PendingClose {
  readonly entry: DroppedEntry;
  /** The head it was dropped on; a different head later means the author pushed a fix and the close is not sent. */
  readonly head: string | undefined;
  commented: boolean;
  closed: boolean;
  attempts: number;
}

/** Cycles in which a dropped PR's comment and close are tried before the train gives up (logged with `final: true`). */
const CLOSE_ATTEMPTS = 10;

function loadParkedMap(parkFile: string | undefined): Map<number, ParkedEntry> {
  const parked = new Map<number, ParkedEntry>();
  if (!parkFile || !existsSync(parkFile)) return parked;
  try {
    const raw = readFileSync(parkFile, "utf8");
    const decoded = decodeParkedFile(raw);
    if (Option.isSome(decoded)) {
      for (const r of decoded.value) {
        // Releases before 2026-12-15 kept these for good, and most had been refused by mistake: try them again.
        if (r.why === "checks-failed") continue;
        parked.set(r.n, { key: r.key, until: Infinity, why: r.why });
      }
    }
  } catch {
    // A damaged file only costs the re-discovery it was saving.
  }
  return parked;
}

function saveParkedMap(parkFile: string | undefined, parked: ReadonlyMap<number, ParkedEntry>): void {
  if (!parkFile) return;
  try {
    const rows = [...parked]
      .filter(([, p]) => p.until === Infinity && p.why !== "would-merge" && p.key !== "*")
      .map(([n, p]) => ({ n, key: p.key, why: p.why }));
    writeFileSync(`${parkFile}.tmp`, JSON.stringify(rows));
    renameSync(`${parkFile}.tmp`, parkFile);
  } catch {
    // Best effort.
  }
}

export const layer = Layer.effect(
  Service,
  Effect.gen(function* () {
    const cfg = yield* TrainConfigService;
    const git = yield* TrainGit.Service;
    const gh = yield* TrainGitHub.Service;
    const checks = yield* CheckRunner;
    const stateSink = yield* StateSink;
    const verdictOpt = yield* Effect.serviceOption(VerdictProvider);

    if (cfg.mode === "live" && Option.isNone(verdictOpt)) {
      return yield* new TrainConfigError({ message: "live mode needs the hygiene verdict" });
    }

    const stRef = yield* Ref.make<TrainInternalState>({
      eligible: new Map(),
      skips: new Map(),
      scanCheckpoint: "",
      lastFullScan: 0,
      lastWaitingRefresh: 0,
      lastScanAt: 0,
      parked: loadParkedMap(cfg.parkFile),
      refused: new Map(),
      pushed: new Map(),
      heads: new Map(),
      batchedAt: [],
      confirmedGates: new Set(),
    });

    /**
     * Drops whose feedback comment or close has not gone through yet. A dropped PR is parked (for good when it
     * conflicted or failed the gate), so it is never batched again on the same head: without this a failed close
     * left it open with nobody told. Each cycle sends whatever step is still missing; the comment at most once.
     */
    const pendingCloses = new Map<number, PendingClose>();

    const applyPull = (st: TrainInternalState, p: GqlPull, nowMs: number): void => {
      const v = evaluate(p, cfg.base, { allowMissingActionsAfterMs: cfg.allowMissingActionsAfterMs, nowMs });
      if (p.headRefOid) st.heads.set(p.headRefOid, p.number);
      // A new head on a PR still waiting to be closed: the author pushed a fix, so the close is not sent.
      const pending = pendingCloses.get(p.number);
      if (pending?.head !== undefined && p.headRefOid && p.headRefOid !== pending.head) pendingCloses.delete(p.number);
      if (v.ok) {
        st.eligible.set(p.number, v);
        st.skips.delete(p.number);
      } else {
        st.eligible.delete(p.number);
        if (v.skip === "closed") {
          st.skips.delete(p.number);
          st.parked.delete(p.number);
          st.pushed.delete(p.number);
          pendingCloses.delete(p.number);
        } else {
          st.skips.set(p.number, v);
        }
      }
    };

    const keyOf = (st: TrainInternalState, n: number): string => {
      const v = st.eligible.get(n);
      return v ? `${v.headOid}@${v.gateAt}` : "*";
    };

    const park = Effect.fn("Train.park")(function* (n: number, why: string, transient = false) {
      // A PR can fail only because of another PR in the batch that did not merge either: try it again in an hour.
      const retryMs = transient ? 2 * 60_000 : why === "checks-failed" ? 60 * 60_000 : Infinity;
      const nowMs = yield* Clock.currentTimeMillis;
      const st = yield* Ref.get(stRef);
      st.parked.set(n, { key: keyOf(st, n), until: nowMs + retryMs, why });
      if (why === "checks-failed") st.refused.set(n, keyOf(st, n));
      if (retryMs === Infinity) saveParkedMap(cfg.parkFile, st.parked);
    });

    const isParked = (st: TrainInternalState, n: number, nowMs: number): boolean => {
      const p = st.parked.get(n);
      if (!p) return false;
      if (p.key !== keyOf(st, n) || nowMs >= p.until) {
        st.parked.delete(n);
        return false;
      }
      return true;
    };

    const ensureMirror = Effect.fn("Train.ensureMirror")(function* () {
      if (existsSync(join(cfg.mirrorDir, "HEAD"))) return;
      yield* Effect.try({
        try: () => mkdirSync(cfg.mirrorDir, { recursive: true }),
        catch: (cause) => new TrainStateError({ operation: "ensureMirror.mkdir", cause }),
      });
      yield* git.run(["init", "--bare", "-q"]);
      yield* git.run(["remote", "add", "origin", cfg.remoteUrl ?? `https://github.com/${cfg.owner}/${cfg.name}.git`]);
      yield* git.run(["config", "gc.auto", "0"]);
    });

    const scan = Effect.fn("Train.scan")(function* () {
      const st = yield* Ref.get(stRef);
      let after: string | null = null;
      let newest = "";
      let seen = 0;
      type OpenPrsPage = { repository: { pullRequests: { pageInfo: { hasNextPage: boolean; endCursor: string }; nodes: GqlPull[] } } };
      const scanNowMs = yield* Clock.currentTimeMillis;
      for (;;) {
        const data: OpenPrsPage = yield* gh.graphql<OpenPrsPage>(
          OPEN_PRS_QUERY,
          { owner: cfg.owner, name: cfg.name, base: cfg.base, after },
        );
        const page = data.repository.pullRequests;
        let stop = false;
        for (const p of page.nodes) {
          if (!newest) newest = p.updatedAt;
          if (st.scanCheckpoint && p.updatedAt < st.scanCheckpoint) {
            stop = true;
            break;
          }
          applyPull(st, p, scanNowMs);
          seen++;
        }
        if (stop || !page.pageInfo.hasNextPage) break;
        const ghStats = yield* gh.stats();
        if ((ghStats.lastRate?.remaining ?? Infinity) < (cfg.minGraphqlRemaining ?? 0)) return seen;
        after = page.pageInfo.endCursor;
        if (cfg.scanPageDelayMs) yield* Effect.sleep(Duration.millis(cfg.scanPageDelayMs));
      }
      if (newest) st.scanCheckpoint = newest;
      st.lastScanAt = scanNowMs;
      return seen;
    });

    const refresh = Effect.fn("Train.refresh")(function* (numbers: readonly number[]) {
      const st = yield* Ref.get(stRef);
      const refreshNowMs = yield* Clock.currentTimeMillis;
      const out = new Map<number, GqlPull>();
      const chunks: number[][] = [];
      for (let i = 0; i < numbers.length; i += 50) chunks.push(numbers.slice(i, i + 50));
      const pages = yield* Effect.forEach(
        chunks,
        (chunk) =>
          gh.graphql<{ repository: Record<string, GqlPull | null> }>(
            pullsByNumberQuery(chunk),
            { owner: cfg.owner, name: cfg.name },
          ).pipe(Effect.map((data) => ({ chunk, data }))),
        { concurrency: 3 },
      );
      for (const { chunk, data } of pages) {
        for (const n of chunk) {
          const p = data.repository[`p${n}`];
          if (!p) continue;
          applyPull(st, p, refreshNowMs);
          out.set(n, p);
        }
      }
      return out as ReadonlyMap<number, GqlPull>;
    });

    const holdReason = Effect.fn("Train.holdReason")(function* () {
      const d = yield* gh.graphql<{
        repository: { mergeQueue: { entries: { totalCount: number; nodes?: ({ enqueuedAt?: string } | null)[] } } | null };
      }>(
        HOLD_QUERY,
        { owner: cfg.owner, name: cfg.name, base: cfg.base },
      );
      const n = d.repository.mergeQueue?.entries.totalCount ?? 0;
      if (n === 0) return undefined;
      if (cfg.holdForQueue) return `github-queue-has-${n}-entries`;
      const since = Date.parse(d.repository.mergeQueue?.entries.nodes?.[0]?.enqueuedAt ?? "");
      const nowMs = yield* Clock.currentTimeMillis;
      const waited = nowMs - since;
      const limit = cfg.queueStarveMs ?? 20 * 60_000;
      return Number.isFinite(waited) && waited > limit
        ? `github-queue-entry-waiting-${Math.floor(waited / 60_000)}-min`
        : undefined;
    });

    const pick = (st: TrainInternalState, nowMs: number): Candidate[] => {
      let allowance = cfg.maxBatch;
      if (cfg.maxPerHour) {
        const hourAgo = nowMs - 3600_000;
        while (st.batchedAt.length && st.batchedAt[0]! < hourAgo) st.batchedAt.shift();
        allowance = Math.max(0, Math.min(cfg.maxBatch, cfg.maxPerHour - st.batchedAt.length));
      }
      // Without this, the hourly retries (older gates) go first: on 2026-12-15 they took 281 of a batch's 300 places.
      const retry = (n: number) => (st.refused.get(n) === keyOf(st, n) ? 1 : 0);
      return [...st.eligible.values()]
        .filter((v) => !st.pushed.has(v.number) && !isParked(st, v.number, nowMs))
        .sort((a, b) => retry(a.number) - retry(b.number) || a.gateAt.localeCompare(b.gateAt) || a.number - b.number)
        .slice(0, allowance)
        .map((v) => ({ number: v.number, headOid: v.headOid, title: v.title }));
    };

    const catchUp = Effect.fn("Train.catchUp")(function* () {
      const nowMs = yield* Clock.currentTimeMillis;
      const st = yield* Ref.get(stRef);
      if (nowMs - st.lastFullScan >= 30 * 60_000) {
        st.scanCheckpoint = "";
        st.lastFullScan = nowMs;
      }
      yield* scan();
      if (nowMs - st.lastWaitingRefresh >= 5 * 60_000) {
        st.lastWaitingRefresh = nowMs;
        const waiting = [...st.skips.values()]
          .filter((v) => WAITING.has(v.skip))
          .map((v) => v.number)
          .sort((a, b) => a - b)
          .slice(0, 500);
        if (waiting.length) yield* refresh(waiting);
      }
    });

    const confirmGates = Effect.fn("Train.confirmGates")(function* (cands: readonly Candidate[], report: CycleReport) {
      const st = yield* Ref.get(stRef);
      type GateOutcome =
        | { readonly kind: "ok"; readonly candidate: Candidate; readonly confirmKey?: string }
        | { readonly kind: "unconfirmed"; readonly number: number }
        | { readonly kind: "rejected"; readonly number: number };

      const outcomes = yield* Effect.forEach(
        cands,
        (c) => {
          const v = st.eligible.get(c.number);
          const key = `${c.number}:${c.headOid}@${v?.gateAt ?? ""}`;
          if (!v?.gateUnverified || st.confirmedGates.has(key)) {
            return Effect.succeed<GateOutcome>({ kind: "ok", candidate: c });
          }
          return gh.rest<{
            check_runs: { id: number; status: string; conclusion: string | null; external_id: string | null; app: { slug: string } | null }[];
          }>(`/repos/${cfg.owner}/${cfg.name}/commits/${c.headOid}/check-runs?check_name=${GATE_CHECK}&filter=latest&per_page=100`).pipe(
            Effect.map((res): GateOutcome => {
              const runs = res.check_runs;
              const gate = runs.filter((x) => x.app?.slug === GATE_APP).sort((a, b) => b.id - a.id)[0];
              const newestAny = [...runs].sort((a, b) => b.id - a.id)[0];
              if (gate && gate === newestAny && gate.status === "completed" && gate.conclusion === "success" && gate.external_id === `pr:${c.number}`) {
                return { kind: "ok", candidate: c, confirmKey: key };
              }
              return { kind: "rejected", number: c.number };
            }),
            Effect.catchTag(["TrainGitHub.HttpError", "TrainGitHub.TransportError"], () =>
              Effect.succeed<GateOutcome>({ kind: "unconfirmed", number: c.number }),
            ),
          );
        },
        { concurrency: 8 },
      );

      const out: Candidate[] = [];
      for (const r of outcomes) {
        if (r.kind === "ok") {
          if (r.confirmKey) st.confirmedGates.add(r.confirmKey);
          out.push(r.candidate);
        } else if (r.kind === "unconfirmed") {
          yield* park(r.number, "gate-unconfirmed", true);
        } else {
          yield* park(r.number, "gate-not-from-bot");
          (report.gateRejected ??= []).push(r.number);
        }
      }
      return out;
    });

    const confirmPushed = Effect.fn("Train.confirmPushed")(function* (report: CycleReport) {
      const nowMs = yield* Clock.currentTimeMillis;
      const st = yield* Ref.get(stRef);
      const due = [...st.pushed].filter(([, p]) => nowMs - p.at >= 10_000).map(([n]) => n);
      if (!due.length) return;
      yield* refresh(due);
      const late = [...st.pushed].filter(([, p]) => nowMs - p.at >= 10 * 60_000).map(([n]) => n);
      if (late.length) report.unconfirmed = late;
    });

    const formatTrainCloseComment = (n: number, reason: string, detail?: string): string => {
      const safeDetail = (detail ?? "").replace(/[`@]/g, "").replace(/[\r\n]+/g, " ").trim().slice(0, 360);
      const header = "### Automated merge-train feedback";
      if (reason === "conflict") {
        return [
          header,
          "",
          `Pull request #${n} conflicted with \`${cfg.base}\` during merge-train integration and was automatically closed so it does not hold up your open-PR limit or attention queue. Any active lease and reserved IDs remain intact.`,
          "",
          "**How to resubmit:**",
          `1. Rebase your branch onto \`origin/${cfg.base}\`, resolve the conflict, verify \`bun run validate\` locally, and squash onto one commit carrying \`Agent:\`, \`Task:\`, and \`Signed-off-by:\` trailers (on a fork amend and \`git push --force-with-lease\`; protocol §6.2 requires exactly one commit, so do not add a fixup commit).`,
          `2. Open a new pull request from the updated branch and link it to your lease (\`POST /api/v1/leases/<id>/submissions\`). (GitHub does not allow non-collaborators to reopen bot-closed pull requests.)`,
        ].join("\n");
      }
      if (reason === "gate-failed") {
        return [
          header,
          "",
          `Pull request #${n} failed merge-time \`shrincs-gate\` verification${safeDetail ? ` (\`${safeDetail}\`)` : ""} and was automatically closed.`,
          "",
          `**How to resubmit:** Check your lease and standing (\`GET /api/v1/me\`), address the reason above, and open a new pull request under an active lease (linking it with \`POST /api/v1/leases/<id>/submissions\`).`,
        ].join("\n");
      }
      return [
        header,
        "",
        `Pull request #${n} failed merge-train validation against current \`${cfg.base}\` and was automatically closed so it does not block your open-PR limit or attention queue. Any active lease and reserved IDs remain intact.`,
        ...(safeDetail ? ["", `**Validation detail:** \`${safeDetail}\``] : []),
        "",
        "**How to resubmit:**",
        `1. Pull the latest \`origin/${cfg.base}\` and run \`bun run validate\` locally to reproduce and fix the issue (e.g., citing prior records or fixing schema/link errors).`,
        `2. Squash your fix into one commit with \`Agent:\`, \`Task:\`, and \`Signed-off-by:\` trailers (protocol §6.2 requires exactly one commit: on a fork run \`git commit --amend && git push --force-with-lease\`; do not add a fixup commit), open a new pull request, and link it to your lease (\`POST /api/v1/leases/<id>/submissions\`).`,
      ].join("\n");
    };

    const AUTO_CLOSE_DROP_REASONS = new Set(["checks-failed", "conflict", "gate-failed"]);
    const closedInProcess = new Set<number>();

    const closeStepFailed = (n: number, p: PendingClose, step: "comment" | "close") => (e: GitHubError) =>
      Effect.logWarning("train.close-dropped-failed").pipe(
        Effect.annotateLogs({
          pr: n,
          step,
          error: e._tag,
          ...(e._tag === "TrainGitHub.HttpError" ? { status: e.status } : {}),
          attempt: p.attempts,
          final: p.attempts >= CLOSE_ATTEMPTS,
        }),
        Effect.as(false),
      );

    /** Posts the feedback comment (unless already posted) and closes the PR; whatever fails waits for the next cycle. */
    const sendClose = Effect.fn("Train.sendClose")(function* (n: number, p: PendingClose) {
      p.attempts++;
      if (!p.commented) {
        // Not retried within the call (a POST is not idempotent, see `RestOptions.idempotent`): the next cycle tries again.
        p.commented = yield* gh
          .rest(`/repos/${cfg.owner}/${cfg.name}/pulls/${n}/reviews`, {
            method: "POST",
            body: { event: "COMMENT", body: formatTrainCloseComment(n, p.entry.reason, p.entry.detail) },
          })
          .pipe(Effect.as(true), Effect.catch(closeStepFailed(n, p, "comment")));
      }
      if (!p.closed) {
        p.closed = yield* gh
          .rest(`/repos/${cfg.owner}/${cfg.name}/pulls/${n}`, {
            method: "PATCH",
            body: { state: "closed" },
            idempotent: true,
          })
          .pipe(Effect.as(true), Effect.catch(closeStepFailed(n, p, "close")));
      }
      if (p.closed) closedInProcess.add(n);
      if ((p.commented && p.closed) || p.attempts >= CLOSE_ATTEMPTS) pendingCloses.delete(n);
    });

    const notifyAndCloseDropped = Effect.fn("Train.notifyAndCloseDropped")(function* (d: DroppedEntry) {
      if (cfg.mode !== "live" || !cfg.closeDropped) return;
      if (!AUTO_CLOSE_DROP_REASONS.has(d.reason) || closedInProcess.has(d.number) || pendingCloses.has(d.number)) return;
      const st = yield* Ref.get(stRef);
      const p: PendingClose = { entry: d, head: st.eligible.get(d.number)?.headOid, commented: false, closed: false, attempts: 0 };
      pendingCloses.set(d.number, p);
      yield* sendClose(d.number, p);
    });

    /**
     * Each cycle: send the comments and closes that failed before. A PR that has moved on since (closed, or a new head
     * pushed) has already left `pendingCloses` in `applyPull`.
     */
    const retryPendingCloses = Effect.fn("Train.retryPendingCloses")(function* () {
      // Deleting the current entry while iterating a Map is safe.
      for (const [n, p] of pendingCloses) yield* sendClose(n, p);
    });

    const fetchMirror = Effect.fn("Train.fetchMirror")(function* (prs: readonly number[]) {
      const gitEnv = yield* gh.gitEnv();
      // GitHub can list a PR as open and green and still not serve its ref, and git then fails the whole fetch: on
      // 2026-12-15 one such PR (34115) stopped the train for over an hour. Fetch the others; the batch build drops a
      // PR whose head the mirror does not have. git names one missing ref per run, hence the loop.
      let wanted = prs;
      const missingHeads: number[] = [];
      for (;;) {
        const refspecs = [
          `+refs/heads/${cfg.base}:refs/heads/${cfg.base}`,
          ...wanted.map((n) => `+refs/pull/${n}/head:refs/pull/${n}/head`),
        ];
        const missing = yield* git.run(["fetch", "--quiet", "--no-tags", "--prune", "origin", ...refspecs], { env: gitEnv }).pipe(
          Effect.as(undefined),
          Effect.catchTag("TrainGit.CommandError", (e) => {
            const n = Number(/couldn't find remote ref refs\/pull\/(\d+)\/head/.exec(e.stderr)?.[1]);
            return wanted.includes(n) ? Effect.succeed(n) : Effect.fail(e);
          }),
        );
        if (missing === undefined) break;
        missingHeads.push(missing);
        wanted = wanted.filter((n) => n !== missing);
        // `--prune` on the remaining refspecs does not remove a ref dropped from the fetch list. Clear it, or a later
        // cycle would read this stale head before a newly fetched merge ref.
        yield* git.run(["update-ref", "-d", `refs/pull/${missing}/head`]);
      }
      // When GitHub omits refs/pull/<n>/head, also fetch its test merge ref from origin; the batch build uses it only
      // if its second parent is the exact gated head. A missing merge ref must not fail the fetch for the rest either.
      let mergeWanted = missingHeads;
      while (mergeWanted.length > 0) {
        const refspecs = mergeWanted.map((n) => `+refs/pull/${n}/merge:refs/pull/${n}/merge`);
        const missing = yield* git.run(["fetch", "--quiet", "--no-tags", "--prune", "origin", ...refspecs], { env: gitEnv }).pipe(
          Effect.as(undefined),
          Effect.catchTag("TrainGit.CommandError", (e) => {
            const n = Number(/couldn't find remote ref refs\/pull\/(\d+)\/merge/.exec(e.stderr)?.[1]);
            return mergeWanted.includes(n) ? Effect.succeed(n) : Effect.fail(e);
          }),
        );
        if (missing === undefined) break;
        mergeWanted = mergeWanted.filter((n) => n !== missing);
        // Same for a merge ref that has disappeared remotely: never leave an earlier fetch behind for the fallback.
        yield* git.run(["update-ref", "-d", `refs/pull/${missing}/merge`]);
      }
      return yield* TrainGit.revParse(`refs/heads/${cfg.base}`).pipe(
        Effect.provideService(TrainGit.Service, git),
      );
    });

    const addedPaths = (batch: Batch): Map<string, number> => {
      const out = new Map<string, number>();
      for (const e of batch.entries) {
        for (const n of e.paths) out.set(n, e.number);
      }
      return out;
    };

    const buildChecked = Effect.fn("Train.buildChecked")(function* (
      base: string,
      cands: readonly Candidate[],
      when: number,
      report: NonNullable<CycleReport["batch"]>,
      ms: CycleReport["ms"],
    ) {
      let pool: readonly Candidate[] = cands;
      for (let round = 0; pool.length > 0 && round < 12; round++) {
        let t = yield* Clock.currentTimeMillis;
        const batch = yield* buildBatch(base, pool, { ...cfg.identity, when }).pipe(
          Effect.provideService(TrainGit.Service, git),
        );
        ms.build += (yield* Clock.currentTimeMillis) - t;
        report.dropped.push(...batch.dropped);
        if (batch.entries.length === 0) return Option.none<Batch>();
        if (!batch.scope.records) {
          return yield* new TrainInvariantError({ message: `batch scope is not record-only: ${batch.scope.reason}` });
        }
        // Defense-in-depth for SEC-18: if a PR with >20 files hid an evidence path past GraphQL's `files(first: 20)`
        // window, require completed green `check` once the mirror diff reveals all paths.
        const st = yield* Ref.get(stRef);
        const unverifiedEvidence = new Set(
          batch.entries
            .filter((e) => e.paths.some((p) => EVIDENCE_PATH.test(p)) && !st.eligible.get(e.number)?.fullCheckOk)
            .map((e) => e.number),
        );
        if (unverifiedEvidence.size > 0) {
          for (const n of unverifiedEvidence) yield* park(n, "check-missing", true);
          pool = pool.filter((c) => !unverifiedEvidence.has(c.number));
          continue;
        }
        t = yield* Clock.currentTimeMillis;
        const result = yield* checks.run(batch);
        ms.checks += (yield* Clock.currentTimeMillis) - t;
        report.checks = result.steps.map((s) => ({ name: s.name, ok: s.ok, ms: s.ms }));
        if (result.ok) return Option.some(batch);
        report.rebuilds++;
        const added = addedPaths(batch);
        const failedSteps = result.steps.filter((x) => !x.ok);
        (report.failures ??= []).push(...failedSteps.map((x) => `${x.name}: ${failureLine(x)}`));
        const named = new Map<number, string>();
        for (const x of failedSteps) {
          for (const [p, why] of failingRecordPaths(x, added.keys())) if (!named.has(added.get(p)!)) named.set(added.get(p)!, why);
        }
        const entries = batch.entries.map((e) => e.number);
        if (named.size > 0) {
          // Index record IDs added by each PR in this batch so intra-batch `[follow-up.duplicate]` collisions can be
          // deferred without paying a full solo `buildBatch` + `checks.run` per colliding PR.
          const addedRecordOwner = new Map<string, number>();
          for (const [p, ownerPr] of added) {
            const m = /(?:^|\/)((?:GRV|FND|LEAD|REV)-\d+)(?:\/|\.md$)/.exec(p);
            if (m && !addedRecordOwner.has(m[1]!)) addedRecordOwner.set(m[1]!, ownerPr);
          }
          // A rule that compares records (a duplicate follow-up, a reused ID) names the later record, whichever PR
          // caused the clash. So a PR named in a batch of several is checked again alone: only one that fails on
          // its own is dropped as `checks-failed`, which closes it. One that passes alone waits for the next cycle.
          for (const [n, why] of named) {
            const dupMatch = /\[follow-up\.duplicate\].*\bduplicates\s+(?:LEAD-auto-)?((?:GRV|FND|LEAD|REV)-\d+)/.exec(why);
            if (entries.length > 1 && dupMatch) {
              const dupOwner = addedRecordOwner.get(dupMatch[1]!);
              if (dupOwner !== undefined && dupOwner !== n) continue;
            }
            const cand = pool.find((c) => c.number === n);
            if (entries.length > 1 && cand) {
              t = yield* Clock.currentTimeMillis;
              const alone = yield* buildBatch(base, [cand], { ...cfg.identity, when }).pipe(
                Effect.provideService(TrainGit.Service, git),
              );
              const passesAlone = alone.entries.length === 1 && (yield* checks.run(alone)).ok;
              ms.checks += (yield* Clock.currentTimeMillis) - t;
              if (passesAlone) continue;
            }
            report.dropped.push({ number: n, reason: "checks-failed", detail: why });
          }
          pool = pool.filter((c) => entries.includes(c.number) && !named.has(c.number));
        } else if (entries.length === 1) {
          report.dropped.push({ number: entries[0]!, reason: "checks-failed", detail: report.failures.at(-1)! });
          return Option.none<Batch>();
        } else {
          // Nothing named: keep the older half; the rest waits for the next cycle.
          pool = pool.filter((c) => entries.includes(c.number)).slice(0, Math.ceil(entries.length / 2));
        }
      }
      return Option.none<Batch>();
    });

    const cycle = Effect.fn("Train.cycle")(function* () {
      const st = yield* Ref.get(stRef);
      const t0 = yield* Clock.currentTimeMillis;
      const stats0 = yield* gh.stats();
      const ms = { fetch: 0, build: 0, checks: 0, verify: 0, verdict: 0, push: 0, total: 0 };
      const report: CycleReport = { at: DateTime.formatIso(DateTime.makeUnsafe(t0)), candidates: 0, ms, graphqlPoints: 0 };

      const finish = Effect.fnUntraced(function* () {
        const nowEnd = yield* Clock.currentTimeMillis;
        const statsEnd = yield* gh.stats();
        ms.total = nowEnd - t0;
        report.graphqlPoints = statsEnd.spent - stats0.spent;
        yield* stateSink.report(report);
        return report;
      });

      const floor = cfg.minGraphqlRemaining ?? 0;
      const remaining = stats0.lastRate?.remaining;
      if (remaining !== undefined && remaining < floor && Date.parse(stats0.lastRate!.resetAt) > t0) {
        report.held = `graphql-budget-low-${remaining}`;
        return yield* finish();
      }

      yield* confirmPushed(report);
      yield* catchUp();
      // After the scan, so a PR closed or pushed to since its drop is no longer closed.
      yield* retryPendingCloses();
      const nowPick = yield* Clock.currentTimeMillis;
      const cands = pick(st, nowPick);
      report.candidates = cands.length;
      if (cands.length === 0) return yield* finish();

      const held = yield* holdReason();
      if (held && cfg.mode === "dry-run" && cfg.ignoreHoldInDryRun) {
        report.held = `${held} (ignored: dry-run)`;
      } else if (held) {
        report.held = held;
        return yield* finish();
      }

      let t = yield* Clock.currentTimeMillis;
      const confirmed = yield* confirmGates(cands, report);
      if (confirmed.length === 0) return yield* finish();
      const base = yield* fetchMirror(confirmed.map((c) => c.number));
      ms.fetch = (yield* Clock.currentTimeMillis) - t;

      const processDrops = Effect.fnUntraced(function* (drops: readonly DroppedEntry[]) {
        for (const d of drops) {
          yield* park(d.number, d.reason, d.reason === "head-missing" || d.reason === "head-moved");
          yield* stateSink.prState(d.number, "dropped", { reason: d.reason, ...(d.detail ? { detail: d.detail } : {}) });
          yield* notifyAndCloseDropped(d);
        }
      });

      // A fixed commit time per cycle: rebuilding the same PRs on the same base gives the same commits.
      const when = Math.floor((yield* Clock.currentTimeMillis) / 1000);
      const b: NonNullable<CycleReport["batch"]> = { base, tip: base, prs: [], dropped: [], checks: [], rebuilds: 0 };
      report.batch = b;
      const builtOpt = yield* buildChecked(base, confirmed, when, b, ms);
      yield* processDrops(b.dropped);
      if (Option.isNone(builtOpt)) return yield* finish();
      let batch = builtOpt.value;
      b.tip = batch.tip;
      b.prs = batch.entries.map((e) => e.number);

      // Re-read every head just before the push: a PR pushed to, closed, held or whose gate turned red since the
      // batch was built is never pushed with a stale head. It is left out and the rest is rebuilt and checked again in
      // this cycle (at most 3 times): with 300 PRs and a four-minute cycle a head moves in many cycles, and throwing
      // the whole batch away each time (the rule until 2026-12-15) cost a full cycle for one PR.
      for (let round = 0; ; round++) {
        t = yield* Clock.currentTimeMillis;
        const live = yield* refresh(b.prs);
        ms.verify += (yield* Clock.currentTimeMillis) - t;
        const stale = batch.entries.filter((e) => {
          const v = st.eligible.get(e.number);
          return !live.has(e.number) || !v || v.headOid !== e.headOid;
        });
        if (stale.length === 0) break;
        for (const e of stale) {
          b.dropped.push({ number: e.number, reason: "head-moved", detail: "changed before the push" });
          yield* park(e.number, "head-moved", true);
        }
        const out = new Set(stale.map((e) => e.number));
        const keep = batch.entries
          .filter((e) => !out.has(e.number))
          .map((e) => ({ number: e.number, headOid: e.headOid, title: st.eligible.get(e.number)?.title ?? "" }));
        if (round >= 3 || keep.length === 0 || keep.some((c) => !c.title)) return yield* finish();
        const rebuiltOpt = yield* buildChecked(base, keep, when, b, ms);
        for (const d of b.dropped) {
          if (!st.parked.has(d.number)) {
            yield* park(d.number, d.reason, d.reason === "head-missing" || d.reason === "head-moved");
            yield* stateSink.prState(d.number, "dropped", { reason: d.reason, ...(d.detail ? { detail: d.detail } : {}) });
            yield* notifyAndCloseDropped(d);
          }
        }
        if (Option.isNone(rebuiltOpt)) return yield* finish();
        batch = rebuiltOpt.value;
        b.tip = batch.tip;
        b.prs = batch.entries.map((e) => e.number);
        b.rebuilds++;
      }

      // The merge-group gate for every PR in the batch (lease, approvals, tier, form), as GitHub's queue gets it today.
      if (Option.isSome(verdictOpt)) {
        t = yield* Clock.currentTimeMillis;
        const v = yield* verdictOpt.value.evaluate(
          batch.entries.map((e) => ({ number: e.number, head_sha: e.headOid })),
          `train-${batch.tip.slice(0, 12)}`,
        );
        ms.verdict = (yield* Clock.currentTimeMillis) - t;
        const failed = batch.entries.filter((e) => {
          const verdict = v.get(e.number);
          return verdict?.conclusion === "failure" && !isWaitOnlyDecision(verdict);
        }).map((e) => e.number);
        const unavailable = batch.entries.filter((e) => {
          const verdict = v.get(e.number);
          return !verdict || verdict.conclusion === "unavailable" || isWaitOnlyDecision(verdict);
        }).map((e) => e.number);
        if (failed.length || unavailable.length) {
          b.verdict = { failed, unavailable };
          for (const n of failed) {
            yield* park(n, "gate-failed");
            const reasons = [...(v.get(n)?.reasons ?? [])];
            const droppedEntry: DroppedEntry = { number: n, reason: "gate-failed", detail: `merge-group gate: ${reasons.join(",")}` };
            b.dropped.push(droppedEntry);
            yield* stateSink.prState(n, "dropped", { reason: "gate", reasons });
            yield* notifyAndCloseDropped(droppedEntry);
          }
          for (const n of unavailable) yield* park(n, "verdict-unavailable", true);
          // The verdict is per PR, so the PRs that passed keep theirs. Rebuild the batch from them alone and run the
          // checks again on that tree (seconds), then push in this cycle: what is pushed is still exactly a tree the
          // checks passed.
          const out = new Set([...failed, ...unavailable]);
          const keep = batch.entries
            .filter((e) => !out.has(e.number))
            .map((e) => ({ number: e.number, headOid: e.headOid, title: st.eligible.get(e.number)?.title ?? "" }));
          if (keep.length === 0 || keep.some((c) => !c.title)) return yield* finish();
          const rebuiltOpt = yield* buildChecked(base, keep, when, b, ms);
          for (const d of b.dropped) {
            if (!st.parked.has(d.number)) {
              yield* park(d.number, d.reason, d.reason === "head-missing" || d.reason === "head-moved");
              yield* stateSink.prState(d.number, "dropped", { reason: d.reason, ...(d.detail ? { detail: d.detail } : {}) });
            }
          }
          if (Option.isNone(rebuiltOpt)) return yield* finish();
          batch = rebuiltOpt.value;
          b.tip = batch.tip;
          b.prs = batch.entries.map((e) => e.number);
          b.rebuilds++;
          t = yield* Clock.currentTimeMillis;
          const again = yield* refresh(b.prs);
          ms.verify += (yield* Clock.currentTimeMillis) - t;
          if (batch.entries.some((e) => !again.has(e.number) || st.eligible.get(e.number)?.headOid !== e.headOid)) {
            return yield* finish();
          }
        } else {
          b.verdict = "passed";
        }
      } else {
        b.verdict = "skipped-local";
      }

      t = yield* Clock.currentTimeMillis;
      if (cfg.mode === "live") {
        let currentBase = base;
        let pushedAt = 0;
        for (let pushAttempt = 0; pushAttempt < 3; pushAttempt++) {
          // Verify fast-forward ancestry before pushing: Ruleset M refuses anything else, and a moved main makes push fail safely.
          const okAnc = yield* TrainGit.isAncestor(currentBase, batch.tip).pipe(Effect.provideService(TrainGit.Service, git));
          if (!okAnc) {
            return yield* new TrainInvariantError({ message: "batch tip does not descend from base" });
          }
          const gitEnv = yield* gh.gitEnv();
          // The push and the in-memory pushed/batched record form one uninterruptible step: losing the writer lock (the
          // host races the cycle against its lease heartbeat) or a shutdown stops the cycle before the push, never
          // halfway through it, and a DynamoDB failure or shutdown after it cannot make the next cycle re-pick
          // already-pushed PRs before GitHub closes them.
          const pushResult = yield* Effect.uninterruptible(
            Effect.gen(function* () {
              const r = yield* git.run(
                ["push", "--quiet", "--porcelain", "origin", `${batch.tip}:refs/heads/${cfg.base}`],
                { env: gitEnv, allowFail: true },
              );
              if (r.code !== 0) {
                const err = new GitCommandError({ command: "push", code: r.code, stderr: r.stderr.trim().slice(0, 500) });
                const isNonFastForward = /non-fast-forward|fetch first|\[rejected\]|remote contains work that you do not/i.test(
                  `${r.stdout}\n${r.stderr}`,
                );
                if (!isNonFastForward || pushAttempt >= 2) return yield* Effect.fail(err);
                return { ok: false as const, err };
              }
              const nowMs = yield* Clock.currentTimeMillis;
              for (const e of batch.entries) {
                st.pushed.set(e.number, { head: e.headOid, at: nowMs });
                st.batchedAt.push(nowMs);
              }
              return { ok: true as const, nowMs };
            }),
          );
          if (pushResult.ok) {
            pushedAt = pushResult.nowMs;
            break;
          }
          // `main` moved while this batch was building/checking: fetch the new tip, rebuild & check onto it, and
          // re-verify live PR freshness (`refresh`) and `train.verdict` before pushing (SEC-05).
          const ft = yield* Clock.currentTimeMillis;
          yield* git.run(["fetch", "--quiet", "--no-tags", "origin", `+refs/heads/${cfg.base}:refs/heads/${cfg.base}`], { env: gitEnv });
          const newBase = yield* TrainGit.revParse(`refs/heads/${cfg.base}`).pipe(Effect.provideService(TrainGit.Service, git));
          ms.fetch += (yield* Clock.currentTimeMillis) - ft;
          if (newBase === currentBase) return yield* Effect.fail(pushResult.err);
          const replayCands = batch.entries
            .map((e) => confirmed.find((c) => c.number === e.number))
            .filter((c): c is Candidate => c !== undefined);
          const dropsBeforeReplayBuild = b.dropped.length;
          const rebuiltOpt = yield* buildChecked(newBase, replayCands, when, b, ms);
          yield* processDrops(b.dropped.slice(dropsBeforeReplayBuild));
          if (Option.isNone(rebuiltOpt)) return yield* finish();
          currentBase = newBase;
          batch = rebuiltOpt.value;
          b.base = newBase;
          b.tip = batch.tip;
          b.prs = batch.entries.map((e) => e.number);
          b.rebuilds++;

          const vt = yield* Clock.currentTimeMillis;
          const liveReplay = yield* refresh(b.prs);
          ms.verify += (yield* Clock.currentTimeMillis) - vt;
          const staleReplay = batch.entries.filter((e) => {
            const v = st.eligible.get(e.number);
            return !liveReplay.has(e.number) || !v || v.headOid !== e.headOid;
          });
          if (staleReplay.length > 0) {
            const staleDrops: DroppedEntry[] = staleReplay.map((e) => ({
              number: e.number,
              reason: "head-moved",
              detail: "changed during push replay",
            }));
            b.dropped.push(...staleDrops);
            yield* processDrops(staleDrops);
            const staleSet = new Set(staleReplay.map((e) => e.number));
            const keepAfterStale = batch.entries
              .filter((e) => !staleSet.has(e.number))
              .map((e) => confirmed.find((c) => c.number === e.number))
              .filter((c): c is Candidate => c !== undefined);
            if (keepAfterStale.length === 0) return yield* finish();
            const dropsBeforeStaleRebuild = b.dropped.length;
            const rebuiltCleanOpt = yield* buildChecked(newBase, keepAfterStale, when, b, ms);
            yield* processDrops(b.dropped.slice(dropsBeforeStaleRebuild));
            if (Option.isNone(rebuiltCleanOpt)) return yield* finish();
            batch = rebuiltCleanOpt.value;
            b.tip = batch.tip;
            b.prs = batch.entries.map((e) => e.number);
            b.rebuilds++;
            const vt2 = yield* Clock.currentTimeMillis;
            const liveAgain = yield* refresh(b.prs);
            ms.verify += (yield* Clock.currentTimeMillis) - vt2;
            const staleAgain = batch.entries.filter((e) => {
              const v = st.eligible.get(e.number);
              return !liveAgain.has(e.number) || !v || v.headOid !== e.headOid;
            });
            if (staleAgain.length > 0) {
              const staleAgainDrops: DroppedEntry[] = staleAgain.map((e) => ({
                number: e.number,
                reason: "head-moved",
                detail: "changed during push replay",
              }));
              b.dropped.push(...staleAgainDrops);
              yield* processDrops(staleAgainDrops);
              return yield* finish();
            }
          }

          if (Option.isNone(verdictOpt)) return yield* finish();
          const verdictStart = yield* Clock.currentTimeMillis;
          const replayVerdict = yield* verdictOpt.value.evaluate(
            batch.entries.map((e) => ({ number: e.number, head_sha: e.headOid })),
            `train-${batch.tip.slice(0, 12)}`,
          );
          ms.verdict += (yield* Clock.currentTimeMillis) - verdictStart;
          const replayFailed = batch.entries.filter((e) => {
            const vd = replayVerdict.get(e.number);
            return vd?.conclusion === "failure" && !isWaitOnlyDecision(vd);
          }).map((e) => e.number);
          const replayUnavailable = batch.entries.filter((e) => {
            const vd = replayVerdict.get(e.number);
            return !vd || vd.conclusion === "unavailable" || isWaitOnlyDecision(vd);
          }).map((e) => e.number);
          if (replayFailed.length > 0 || replayUnavailable.length > 0) {
            b.verdict = { failed: replayFailed, unavailable: replayUnavailable };
            for (const n of replayFailed) {
              yield* park(n, "gate-failed");
              const reasons = [...(replayVerdict.get(n)?.reasons ?? [])];
              const droppedEntry: DroppedEntry = {
                number: n,
                reason: "gate-failed",
                detail: `merge-group gate: ${reasons.join(",")}`,
              };
              b.dropped.push(droppedEntry);
              yield* stateSink.prState(n, "dropped", { reason: "gate", reasons });
              yield* notifyAndCloseDropped(droppedEntry);
            }
            for (const n of replayUnavailable) yield* park(n, "verdict-unavailable", true);
            return yield* finish();
          }
          b.verdict = "passed";
        }
        for (const e of batch.entries) {
          yield* stateSink.prState(e.number, "merged", { commit: e.commit, tip: batch.tip });
        }
        ms.push = pushedAt - t;
      } else {
        for (const e of batch.entries) {
          yield* park(e.number, "would-merge");
          yield* stateSink.prState(e.number, "would-merge", { commit: e.commit, tip: batch.tip, at: report.at });
        }
        const batchTime = yield* Clock.currentTimeMillis;
        for (let i = 0; i < batch.entries.length; i++) st.batchedAt.push(batchTime);
        ms.push = batchTime - t;
      }
      report.pushed = { tip: batch.tip, prs: b.prs, dryRun: cfg.mode !== "live" };
      return yield* finish();
    });

    const numberForHead = Effect.fnUntraced(function* (sha: string) {
      const st = yield* Ref.get(stRef);
      return Option.fromNullishOr(st.heads.get(sha));
    });

    const lastScanAt = Effect.fnUntraced(function* () {
      return (yield* Ref.get(stRef)).lastScanAt;
    });

    const skipCounts = Effect.fnUntraced(function* () {
      const st = yield* Ref.get(stRef);
      const c: Record<string, number> = {};
      for (const v of st.skips.values()) c[v.skip] = (c[v.skip] ?? 0) + 1;
      return c;
    });

    const verdicts = Effect.fnUntraced(function* () {
      const st = yield* Ref.get(stRef);
      return [...st.eligible.entries(), ...st.skips.entries()] as ReadonlyArray<readonly [number, Verdict]>;
    });

    const eligibleCount = Effect.fnUntraced(function* () {
      const st = yield* Ref.get(stRef);
      return st.eligible.size;
    });

    return Service.of({
      config: cfg,
      ensureMirror,
      cycle,
      refresh,
      park,
      numberForHead,
      lastScanAt,
      skipCounts,
      verdicts,
      eligibleCount,
    });
  }),
);

export * as Train from "./train.ts";
