// merge-queue (01 REQ-751, REQ-752, REQ-753, REQ-755; 03 §2.3 D step 6, §3.2; T-31; ADR 5034).
// Reserved concurrency 1. Triggered by webhook-ingest (an event naming a PR; a passing gate names its PR in
// `external_id`, which a successful Actions suite can also look up) or by the 5-minute schedule (the backstop:
// one listing of every open PR, then per-PR checks for the PRs that listing does not rule out).
// Adds open PRs to GitHub's native merge queue when the required `shrincs-gate` check from
// `shrincs-review-bot` passed on the current head SHA and GitHub reports the PR
// mergeable. It never approves, merges directly, pushes or touches rulesets; the rulesets still decide what can
// merge. Idempotent: PRs already in the queue are skipped, and the enqueue is pinned to the head SHA that was
// checked (`expectedHeadOid`).
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import { BudgetExhaustedError, RateLimitedError } from "../lib/github.ts";
import type { CheckRun, MergeQueueDeps, OpenPull, PullDetail, PullSummary, QueueRemoval } from "./ports.ts";

// Matches merge_queue_schedule in infra/modules/github-app-broker/variables.tf (a test compares the two). It only
// paces the scan rotation: one turn per scheduled scan.
export const SCAN_INTERVAL_MS = 5 * 60_000;
/** Max GraphQL open-PR pages per scheduled scan (20 × 50 = 1,000 PRs) to stay under GitHub's secondary rate limit. */
export const MAX_SCAN_PAGES = 20;
/** Max orphaned open `gate-missing` PRs sent to hygiene per scheduled scan. */
export const PR_GATE_BACKSTOP_MAX = 100;
/** Hard maximum entries GitHub's native merge queue accepts on a branch before `enqueuePullRequest` returns UNPROCESSABLE. */
export const GITHUB_QUEUE_CAPACITY = 1000;
/** Stop scan admission after this many consecutive UNPROCESSABLE enqueue responses so a full queue does not burn the REST budget. */
export const MAX_SCAN_CONSECUTIVE_UNPROCESSABLE = 5;
/** Stop starting new work before Lambda's 300 s hard timeout so the scan commits its cursor cleanly. */
export const MAX_RUN_DURATION_MS = 240_000;
// Port calls consider() makes for one PR: gate, queue history and the PR when it stops at an uncomputed
// `mergeable`; those three plus files and the enqueue when it goes all the way.
export const CALLS_TO_UNKNOWN = 3;
export const CALLS_TO_ENQUEUE = 5;
// Wait after a queue removal before the one retry (ADR 5034). Real time, independent of the scan schedule.
export const QUEUE_RETRY_COOLDOWN_MS = 15 * 60_000;
// Gate backstop (ADR 5034): hygiene posts the gate on a merge group once, when GitHub announces the group. If that
// one run is lost or late, the entry waits for the queue's check timeout with everything behind it. A scheduled
// scan asks again for the groups at the head that are older than the grace period and still have no gate run. Only
// the head can block merging, so only the head is looked at: asking for every group would add load to hygiene just
// when a rebuild has it busiest.
export const GATE_BACKSTOP_ENTRIES = 3;
export const GATE_BACKSTOP_GRACE_MS = 3 * 60_000;
// GitHub computes `mergeable` in the background after the first read (and again whenever the base moves). Look
// again after each of these waits at the PRs that still read as unknown. One 2 s wait was too short once main moved
// every few seconds: on 2026-12-13, 21 of 30 open PRs read as unknown on the first request and all 30 were known a
// few seconds later, and about 990 PRs with a green gate were waiting for a scan to notice them.
export const MERGEABLE_WAITS_MS: readonly number[] = [2_000, 4_000, 6_000];
// The gate's own tag for a PR head (hygiene posts `external_id: pr:<number>`).
const PR_GATE_ID = /^pr:([1-9]\d{0,9})$/;
const isPullNumber = Schema.is(Schema.Int.check(Schema.isGreaterThan(0)));

/** Labels that hold a PR out of the queue even when the gate passed. */
export const HOLD_LABELS = new Set(["hygiene:lease-unverified", "hygiene:author-unverified", "hygiene:conflict", "hygiene:superseded", "kind:platform"]);

export type Skip =
  | "draft" | "base" | "held" | "gate-missing" | "gate-pending" | "gate-failed" | "queued" | "mergeable-unknown" | "not-mergeable"
  | "head-moved" | "platform" | "files-incomplete" | "closed" | "enqueue-unprocessable" | "merge-conflict" | "queue-cooldown" | "queue-retry-limit"
  | "check-failed" | "check-pending" | "queue-failed-checks" | "queue-removed-manually"
  /** Record-only: the merge train takes it (handOffRecordsToTrain, ADR 5098). */
  | "train";

export interface MergeQueueResult {
  enqueued: number[];
  /** PRs squash-merged directly by the AWS merge train when `directMergeRecords` is enabled. */
  merged?: number[];
  skipped: Record<string, Skip>;
  calls: number;
  /** True when the run stopped at the per-run API or enqueue bound. */
  truncated: boolean;
  /** Set by main when the base branch does not exist yet; nothing was looked at (ADR 5062). */
  base_missing?: true;
  /** PRs whose merge group had no gate run and for which the scan asked hygiene again (ADR 5034 backstop). */
  gate_requested?: number[];
  /** Open PRs missing an initial gate run for which the scan asked hygiene to evaluate them. */
  pr_gate_requested?: number[];
}

export interface MergeQueueEvent {
  kind?: string;
  repo?: string | null;
  pr?: { number?: number };
  review?: { pr: number };
  check?: { head_sha: string; pull_requests: number[]; conclusion?: string | null; app_slug?: string | null; external_id?: string | null };
  source?: string;
  time?: string;
}

type QueueCandidate = (PullSummary | OpenPull | PullDetail) & { requireGateTag?: true };

/** Platform PRs are merged by humans only (REQ-753); `baseline/**` is CODEOWNERS-gated but queued once approved (REQ-755). */
export function touchesPlatform(paths: string[], isPlatformPath: (p: string) => boolean): boolean {
  return paths.some((p) => isPlatformPath(p) && !p.startsWith("baseline/"));
}

/** Exact record-only path allowlist matching `.github/workflows/ci.yml`'s `record-pr` scope. */
export const RECORD_ONLY_PATH_RE =
  /^(?:(?:graveyard\/GRV-[0-9]{6,}|reviews\/REV-[0-9]{6,}|findings\/coverage\/COV-(?:LSE-)?[0-9]{6,}|findings\/FND-[0-9]{6,}\/finding|findings\/FND-[0-9]{6,}\/reviews\/REV-[0-9]{6,}|graph\/code\/COD-[a-z0-9-]+)\.md|findings\/FND-[0-9]{6,}\/evidence\/[A-Za-z0-9._/-]+)$/;

/** Only brand-new record additions on non-platform branches qualify for direct AWS squash-merging. */
export function isDirectMergeRecordFiles(
  files: readonly { filename: string; previous_filename?: string; status?: string }[],
  headRef: string,
): boolean {
  if (headRef.startsWith("m/") || files.length === 0) return false;
  return files.every((f) => f.status === "added" && !f.previous_filename && RECORD_ONLY_PATH_RE.test(f.filename));
}

/** Conclusions of a check run that mean the head commit failed it. Cancelled and skipped runs prove nothing either way. */
const FAILED_CONCLUSIONS = new Set(["failure", "timed_out", "startup_failure", "action_required"]);

/**
 * The newest run of every other check on the head commit that failed (ADR 5034). A PR whose own checks are red
 * would fail its merge group too, and take every entry queued behind it down with it.
 */
export function failedChecks(runs: CheckRun[], sha: string, gateCheckName: string, ignored: string[] = []): string[] {
  return otherChecks(runs, sha, gateCheckName, ignored).filter((r) => r.status === "completed" && FAILED_CONCLUSIONS.has(r.conclusion ?? "")).map((r) => r.name).sort();
}

/** The other checks on the head commit whose newest run has not finished. */
export function pendingChecks(runs: CheckRun[], sha: string, gateCheckName: string, ignored: string[] = []): string[] {
  return otherChecks(runs, sha, gateCheckName, ignored).filter((r) => r.status !== "completed").map((r) => r.name).sort();
}

// The newest run of each check on this head, per App and name, without the gate and the ignored names.
function otherChecks(runs: CheckRun[], sha: string, gateCheckName: string, ignored: string[]): CheckRun[] {
  const newest = new Map<string, CheckRun>();
  for (const r of runs) {
    if (r.head_sha !== sha || r.name === gateCheckName || ignored.includes(r.name)) continue;
    const key = `${r.app?.slug ?? ""}/${r.name}`;
    const seen = newest.get(key);
    if (!seen || r.id > seen.id) newest.set(key, r);
  }
  return [...newest.values()];
}

/**
 * The hold after removals from the queue since the gate passed (ADR 5034).
 * - A manual removal is never retried until a fresh gate result (`at >= passedAt`).
 * - Any other removal (including `failed_checks` from a flaky merge-group run, broken batch predecessor, or silent
 *   queue timeout) is evaluated against `Math.max(passedAt, greenAt)` so checks turning green on the current head SHA
 *   clear the hold immediately; otherwise allow one delayed retry after `QUEUE_RETRY_COOLDOWN_MS` and stop at two
 *   removals (`queue-failed-checks` / `queue-retry-limit`) to avoid infinite thrash.
 * `now` (epoch ms) comes from the caller's Effect `Clock`.
 */
export function removalHold(
  removed: QueueRemoval[],
  now: number,
  passedAt: number,
  greenAt = passedAt,
  maxRemovals = 2,
): "queue-failed-checks" | "queue-removed-manually" | "queue-retry-limit" | "queue-cooldown" | undefined {
  const parsed = removed
    .map((r) => ({ at: Date.parse(r.at), reason: (r.reason ?? "").toLowerCase() }))
    .filter((r) => Number.isFinite(r.at))
    .sort((a, b) => a.at - b.at);
  if (parsed.some((r) => r.reason === "manual" && r.at >= passedAt)) return "queue-removed-manually";
  const allSinceGate = parsed.filter((r) => r.reason !== "manual" && r.at >= passedAt);
  if (allSinceGate.length >= maxRemovals * 3) {
    return allSinceGate.some((r) => r.reason === "failed_checks") ? "queue-failed-checks" : "queue-retry-limit";
  }
  const effectiveAt = Math.max(passedAt, greenAt);
  const removals = parsed.filter((r) => r.reason !== "manual" && r.at >= effectiveAt);
  if (!removals.length) return undefined;
  if (removals.length >= maxRemovals) {
    return removals.some((r) => r.reason === "failed_checks") ? "queue-failed-checks" : "queue-retry-limit";
  }
  const latest = removals[removals.length - 1]!;
  if (now - latest.at < QUEUE_RETRY_COOLDOWN_MS) return "queue-cooldown";
  return undefined;
}

/** Latest completion timestamp among the passing gate and any passing non-gate check on this head SHA. */
export function latestGreenAt(runs: CheckRun[], sha: string, gate: CheckRun, gateCheckName: string, ignored: string[] = []): number {
  let latest = Date.parse(gate.completed_at ?? "") || 0;
  for (const r of otherChecks(runs, sha, gateCheckName, ignored)) {
    if (r.status === "completed" && r.conclusion === "success") {
      const at = Date.parse(r.completed_at ?? "") || 0;
      if (at > latest) latest = at;
    }
  }
  return latest;
}

function relevantRemovals(removed: QueueRemoval[], passedAt: number, greenAt = passedAt): { at: string; reason: string }[] {
  const effectiveAt = Math.max(passedAt, greenAt);
  return removed
    .map((r) => ({ rawAt: r.at, at: Date.parse(r.at), reason: (r.reason ?? "").toLowerCase() }))
    .filter((r) => Number.isFinite(r.at) && (r.reason === "manual" ? r.at >= passedAt : r.at >= effectiveAt))
    .sort((a, b) => a.at - b.at)
    .map((r) => ({ at: r.rawAt, reason: r.reason || "unknown" }));
}

export class MergeQueue {
  private calls = 0;
  private attempts = 0;
  private isScan = false;
  private prGatesRequested = 0;
  private queueDepth: number | undefined;
  private consecutiveUnprocessable = 0;
  private startCursor: string | undefined;
  private pendingNextCursor: string | undefined;
  private hasPendingCursor = false;
  /** PRs whose mergeability GitHub had not computed on the first look. */
  private unknown: QueueCandidate[] = [];
  constructor(private readonly d: MergeQueueDeps) {}

  private call<T>(f: () => Promise<T>) {
    return Effect.tryPromise({
      try: () => {
        if (this.calls >= this.d.config.maxApiCalls) throw new BudgetExhaustedError(this.d.config.maxApiCalls);
        this.calls++;
        return f();
      },
      catch: (e) => e,
    });
  }

  /**
   * Why the listing alone rules a PR out, if it does. It may only leave out what consider() would skip too: every
   * rule here is one of consider()'s, read from older data, and a PR that passes is still decided by consider().
   */
  private screen(p: OpenPull, now: number): Skip | undefined {
    const c = this.d.config;
    if (p.draft) return "draft";
    if (p.base.ref !== c.baseRef) return "base";
    if (p.labels.some((l) => HOLD_LABELS.has(l.name))) return "held";
    // Before any per-PR call: the train PRs must not spend the budget the platform PRs need.
    if (c.handOffRecordsToTrain && p.files && isDirectMergeRecordFiles(p.files, p.head.ref)) return "train";
    if (p.gateRuns) {
      // The listing does not say which App posted a run or which is newest. No passing run from anyone: no gate.
      const green = p.gateRuns.filter((r) => r.status === "completed" && r.conclusion === "success");
      if (!green.length) return !p.gateRuns.length ? "gate-missing" : p.gateRuns.some((r) => r.status !== "completed") ? "gate-pending" : "gate-failed";
      if (p.queued && !c.directMergeRecords) return "queued";
      if (!c.directMergeRecords) {
        // The real gate is one of the passing runs, so it passed no later than the latest of them.
        const passedAt = Math.max(...green.map((r) => Date.parse(r.completed_at ?? "") || 0));
        const hold = removalHold(p.removed, now, passedAt, passedAt, c.maxQueueRemovals ?? 2);
        // Do not screen out `queue-failed-checks` here: the listing only carries `gateRuns`, so a non-gate check
        // (like CI) may have turned green after the eviction — let consider() evaluate `latestGreenAt` against all checks.
        if (hold && hold !== "queue-failed-checks") {
          const recent = relevantRemovals(p.removed, passedAt);
          this.d.log("merge-queue.evicted-green", {
            pr: p.number, head_sha: p.head.sha, action: hold, screened: true,
            removal_count: recent.length, reasons: recent.map((r) => r.reason), latest_removal_at: recent.at(-1)?.at,
          });
          return hold;
        }
      }
      if (c.requireCiMergeGroup && p.ciMergeGroupRuns !== undefined && !p.ciMergeGroupRuns.some((r) => r.status === "completed")) {
        return "check-pending";
      }
    } else if (p.queued && !c.directMergeRecords) return "queued";
    if (p.mergeable === false) return "not-mergeable";
    return undefined;
  }

  /**
   * The scan (scheduled, or an event that names nothing). One listing call per `pageSize` open PRs says which PRs
   * are worth the per-PR calls; PRs it rules out cost nothing more. The rest are walked in creation order. The
   * start moves by one PR per scan while they all fit the budget, so one PR that eats the budget cannot hide
   * the PRs after it. When they do not fit, it moves by as many PRs as the budget is sure to cover, so every
   * candidate is looked at within ceil(candidates / window) scans, however many PRs are open.
   */
  private readonly scan = Effect.fnUntraced({ self: this }, function* (time: string | undefined, res: MergeQueueResult) {
    const { config: c, github } = this.d;
    const open: OpenPull[] = [];
    if (this.d.scanCursor?.load) {
      const loaded = yield* Effect.tryPromise({ try: () => this.d.scanCursor!.load!(), catch: () => undefined }).pipe(
        Effect.orElseSucceed(() => undefined),
      );
      if (loaded !== undefined) {
        this.d.scanCursor.set(loaded.cursor);
        this.d.scanCursor.cycle = loaded.cycle;
      }
    }
    let after = this.d.scanCursor?.get();
    this.startCursor = after;
    let retriedCursor = false;
    const maxPages = c.maxScanPages ?? MAX_SCAN_PAGES;
    const ciMergeGroupCheck = c.requireCiMergeGroup ? (c.ciMergeGroupCheck ?? "ci-merge-group") : undefined;
    for (let page = 0; page < maxPages; page++) {
      const step = yield* Effect.result(
        this.call(() => github.listOpenPulls({
          base: c.baseRef, gateCheckName: c.gateCheckName, first: c.pageSize, after, ...(c.handOffRecordsToTrain ? { recordFiles: true } : {}),
          ...(ciMergeGroupCheck ? { ciMergeGroupCheck } : {}),
        })),
      );
      if (Result.isFailure(step)) {
        const err = step.failure;
        if (page === 0 && after !== undefined && !retriedCursor && !(err instanceof BudgetExhaustedError) && !(err instanceof RateLimitedError)) {
          retriedCursor = true;
          after = undefined;
          this.d.scanCursor?.set(undefined);
          page--;
          continue;
        }
        if (err instanceof RateLimitedError && open.length > 0) {
          this.d.log("merge-queue.scan-rate-limited", { pages: page, collected: open.length, wait_ms: err.waitMs });
          res.truncated = true;
          break;
        }
        return yield* Effect.fail(err);
      }
      open.push(...step.success.pulls);
      after = step.success.next;
      if (!after) break;
    }
    this.pendingNextCursor = after;
    this.hasPendingCursor = true;
    if (after !== undefined) res.truncated = true;
    const missingGate: OpenPull[] = [];
    const now = yield* Clock.currentTimeMillis;
    const candidates = open.filter((p) => {
      const why = this.screen(p, now);
      if (why) {
        res.skipped[p.number] = why;
        if (why === "gate-missing" && (!p.updated_at || now - Date.parse(p.updated_at) >= 5 * 60_000)) {
          missingGate.push(p);
        }
      }
      return !why;
    });
    const turn = time ? Math.floor(Date.parse(time) / SCAN_INTERVAL_MS) || 0 : 0;
    const stride = this.d.scanCursor?.cycle !== undefined ? this.d.scanCursor.cycle : turn;
    if (this.d.requestPrGate && missingGate.length > 0) {
      const offset = (stride * PR_GATE_BACKSTOP_MAX) % missingGate.length;
      const batch = missingGate.slice(offset).concat(missingGate.slice(0, offset)).slice(0, PR_GATE_BACKSTOP_MAX);
      yield* Effect.forEach(batch, (p) => this.requestMissingPrGate(p, res), { concurrency: 5 });
    }
    if (!candidates.length) return [];
    const window = Math.max(1, Math.floor((c.maxApiCalls - this.calls) / (CALLS_TO_UNKNOWN + CALLS_TO_ENQUEUE)));
    const start = (stride * (candidates.length > window ? window : 1)) % candidates.length;
    return candidates.slice(start).concat(candidates.slice(0, start));
  });

  // The required check, from the pinned App, on this exact head SHA; the newest run decides.
  private gateOf(runs: CheckRun[], sha: string): CheckRun | undefined {
    const c = this.d.config;
    return runs.filter((r) => r.name === c.gateCheckName && r.head_sha === sha && r.app?.slug === c.gateAppSlug)
      .sort((a, b) => b.id - a.id)[0];
  }

  // The gate webhook can arrive before GitHub accepts an enqueue. A later Actions suite has no
  // PR tag of its own, so read the live gate for a pointer and require that binding again in consider().
  private readonly resolveActionsSuite = Effect.fnUntraced({ self: this }, function* (sha: string) {
    const miss = (reason: string) => {
      this.d.log("merge-queue.suite-discovery", { outcome: "miss", reason });
      return [];
    };
    if (typeof sha !== "string" || !/^[0-9a-f]{40}$/.test(sha)) return miss("invalid-sha");
    const runs = yield* this.call(() => this.d.github.listCheckRunsForRef(sha, { check_name: this.d.config.gateCheckName }));
    const gate = this.gateOf(runs, sha);
    if (!gate) return miss("gate-missing");
    if (gate.status !== "completed") return miss("gate-pending");
    if (gate.conclusion !== "success") return miss("gate-failed");
    if (!gate.external_id) {
      this.d.log("merge-queue.suite-discovery", { outcome: "legacy-commit-lookup" });
      const ids = yield* this.call(() => this.d.github.listOpenPullNumbers(sha));
      return ids.filter(isPullNumber);
    }
    const tag = PR_GATE_ID.exec(gate.external_id);
    if (!tag) return miss("invalid-gate-tag");
    const pr = Number(tag[1]);
    this.d.log("merge-queue.suite-discovery", { outcome: "recovered", pr });
    const pull = yield* this.call(() => this.d.github.getPull(pr));
    return [{ ...pull, requireGateTag: true as const }];
  });

  private readonly candidates = Effect.fnUntraced({ self: this }, function* (ev: MergeQueueEvent, res: MergeQueueResult): Effect.fn.Return<(number | QueueCandidate)[], unknown> {
    const target = ev.pr?.number ?? ev.review?.pr;
    let ids = target !== undefined ? [target] : ev.check?.pull_requests;
    // Fork checks carry no PR numbers, and GitHub lists no PRs for a commit that only exists in a fork. The gate's
    // tag names the PR instead. It is only a pointer: consider() reads the gate, the head and the rest from GitHub.
    const sha = ev.check?.head_sha;
    if (!ids?.length && ev.check) {
      const tag = ev.check.external_id;
      const m = PR_GATE_ID.exec(tag ?? "");
      if (m) ids = [Number(m[1])];
      else if (tag) return []; // a merge-group gate (`queue:`, `merge-group`, `revoked:`) names no PR to enqueue
      else if (ev.kind === "check_suite.completed" && ev.check.app_slug === "github-actions" && ev.check.conclusion === "success") {
        return yield* this.resolveActionsSuite(ev.check.head_sha);
      }
      // Untagged checks (suites, older gates): resolve the commit rather than scanning all open PRs.
      else if (sha) ids = yield* this.call(() => this.d.github.listOpenPullNumbers(sha));
    }
    if (ids?.length || ev.kind || ev.check) return (ids ?? []).filter(isPullNumber);
    return yield* this.scan(ev.source === "aws.events" ? ev.time : undefined, res);
  });

  run(ev: MergeQueueEvent = {}): Promise<MergeQueueResult> {
    return Effect.runPromise(this.runEffect(ev));
  }

  /** One admission pass; reads time from the Effect `Clock`, so callers and tests control it. */
  readonly runEffect = Effect.fn("MergeQueue.run")({ self: this }, function* (ev: MergeQueueEvent = {}): Effect.fn.Return<MergeQueueResult, unknown> {
    this.calls = 0;
    this.attempts = 0;
    this.prGatesRequested = 0;
    this.queueDepth = undefined;
    this.consecutiveUnprocessable = 0;
    this.startCursor = undefined;
    this.pendingNextCursor = undefined;
    this.hasPendingCursor = false;
    this.isScan = !ev.kind && !ev.check && !ev.pr && !ev.review;
    this.unknown = [];
    const startedAt = yield* Clock.currentTimeMillis;
    const res: MergeQueueResult = { enqueued: [], skipped: {}, calls: 0, truncated: false };
    const stopFullQueue = () => {
      res.truncated = true;
      if (this.isScan && this.hasPendingCursor) this.pendingNextCursor = this.startCursor;
    };
    const direct = Boolean(this.d.config.directMergeRecords);
    const admission = Effect.gen({ self: this }, function* () {
      // Recover missing head gates before admission can spend the scan's entire call budget.
      if (!direct && !ev.kind && !ev.check && !ev.pr && !ev.review) yield* this.gateBackstop(res);
      const candidates = yield* this.candidates(ev, res);
      if (!direct && this.isScan && this.queueDepth !== undefined && this.queueDepth >= GITHUB_QUEUE_CAPACITY && candidates.length > 0) {
        this.d.log("merge-queue.queue-at-capacity", { queued: this.queueDepth, candidates: candidates.length });
        stopFullQueue();
        return;
      }
      // Resolve webhook targets one at a time so hitting the cap never fetches the next PR.
      for (const candidate of new Set(candidates)) {
        if ((yield* Clock.currentTimeMillis) - startedAt >= MAX_RUN_DURATION_MS) {
          res.truncated = true;
          return;
        }
        if (this.isScan && ((!direct && this.queueDepth !== undefined && this.queueDepth + this.attempts >= GITHUB_QUEUE_CAPACITY) ||
            this.consecutiveUnprocessable >= MAX_SCAN_CONSECUTIVE_UNPROCESSABLE)) {
          this.d.log("merge-queue.queue-at-capacity", {
            queued: this.queueDepth ?? null,
            enqueued: this.attempts,
            consecutive_unprocessable: this.consecutiveUnprocessable,
          });
          stopFullQueue();
          return;
        }
        const p = typeof candidate === "number" ? yield* this.call(() => this.d.github.getPull(candidate)) : candidate;
        // Keep what the second look needs for every PR waiting for it: a first pass that spends the whole budget
        // would leave them unknown again on the next scan, whenever the base moved in between.
        if (this.unknown.length && this.d.config.maxApiCalls - this.calls < CALLS_TO_ENQUEUE * (this.unknown.length + 1)) {
          res.truncated = true;
          break;
        }
        if ("state" in p && p.state !== "open") res.skipped[p.number] = "closed";
        else if (ev.check && p.head.sha !== ev.check.head_sha) res.skipped[p.number] = "head-moved";
        else yield* this.consider(p, res);
        if (this.attempts >= this.d.config.maxEnqueuePerRun) {
          res.truncated = true;
          return;
        }
      }
      if (this.isScan && ((!direct && this.queueDepth !== undefined && this.queueDepth + this.attempts >= GITHUB_QUEUE_CAPACITY) ||
          this.consecutiveUnprocessable >= MAX_SCAN_CONSECUTIVE_UNPROCESSABLE)) {
        stopFullQueue();
        return;
      }
      if ((yield* Clock.currentTimeMillis) - startedAt < MAX_RUN_DURATION_MS) yield* this.secondLook(res);
      else if (this.unknown.length) res.truncated = true;
    });
    yield* admission.pipe(
      Effect.catchIf(
        (e) => e instanceof BudgetExhaustedError,
        () => Effect.sync(() => { res.truncated = true; }),
      ),
      Effect.catchIf(
        (e): e is RateLimitedError => e instanceof RateLimitedError && (this.isScan || this.attempts > 0),
        (e) => Effect.sync(() => {
          this.d.log("merge-queue.rate-limited", { wait_ms: e.waitMs, merged: res.merged?.length ?? 0, enqueued: res.enqueued.length });
          res.truncated = true;
          if (this.isScan && this.hasPendingCursor && this.attempts === 0) this.pendingNextCursor = this.startCursor;
        }),
      ),
    );
    if (this.hasPendingCursor && this.d.scanCursor) {
      const scanCursor = this.d.scanCursor;
      scanCursor.set(this.pendingNextCursor);
      const save = scanCursor.save;
      if (save) {
        const cur = scanCursor.get();
        yield* Effect.ignore(Effect.tryPromise({
          try: () => save({
            ...(cur !== undefined ? { cursor: cur } : {}),
            cycle: scanCursor.cycle ?? 0,
          }),
          catch: (e) => e,
        }));
      }
    }
    res.calls = this.calls;
    return res;
  });

  private readonly gateBackstop = Effect.fnUntraced({ self: this }, function* (res: MergeQueueResult) {
    const { config: c, github } = this.d;
    const request = this.d.requestGroupGate;
    if (!request || !github.listQueueGroups) return;
    const groups = yield* Effect.result(this.call(() => github.listQueueGroups!({ base: c.baseRef, first: GATE_BACKSTOP_ENTRIES, gateCheckName: c.gateCheckName, gateAppSlug: c.gateAppSlug })));
    if (Result.isFailure(groups)) {
      const e = groups.failure;
      if (e instanceof BudgetExhaustedError) return yield* Effect.fail(e);
      // The backstop must never fail the scan that feeds the queue.
      this.d.log("merge-queue.gate-backstop-unavailable", { error: e instanceof Error ? e.message.slice(0, 200) : String(e) });
      return;
    }
    const now = yield* Clock.currentTimeMillis;
    if (typeof groups.success.totalCount === "number") this.queueDepth = groups.success.totalCount;
    for (const g of groups.success) {
      const age = now - Date.parse(g.created_at);
      // `gate === undefined`: the checks could not be read in full; asking again is not worth a wrong guess.
      if (g.gate !== false || !(age >= GATE_BACKSTOP_GRACE_MS)) continue;
      const requested = yield* Effect.result(Effect.tryPromise({ try: () => request(g), catch: (e) => e }));
      if (Result.isSuccess(requested)) {
        (res.gate_requested ??= []).push(g.number);
        this.d.log("merge-queue.group-gate-requested", { pr: g.number, group_sha: g.head_sha, age_s: Math.round(age / 1000) });
      } else {
        const e = requested.failure;
        this.d.log("merge-queue.group-gate-request-failed", { pr: g.number, group_sha: g.head_sha, error: e instanceof Error ? e.message.slice(0, 200) : String(e) });
      }
    }
  });

  /**
   * The first read of an uncomputed `mergeable` starts GitHub's computation. Without a second look the PR would
   * wait for the next scan, and again whenever the base moved in between. Same checks, same budget and cap.
   */
  private secondLook(res: MergeQueueResult) {
    if (!this.unknown.length) return Effect.void;
    const { sleep } = this.d;
    const recheck = Effect.gen({ self: this }, function* () {
      // The initial execution of repeat is round zero. Every round waits before reading GitHub.
      const { attempt: round } = yield* Schedule.CurrentMetadata;
      const ms = MERGEABLE_WAITS_MS[round]!;
      yield* sleep ? Effect.tryPromise({ try: () => sleep(ms), catch: (e) => e }) : Effect.sleep(ms);
      // The last look does not put a PR back on the list: it then waits for the next event or scan.
      const last = round === MERGEABLE_WAITS_MS.length - 1;
      const again = this.unknown;
      this.unknown = [];
      for (const p of again) {
        if (this.isScan && ((!this.d.config.directMergeRecords && this.queueDepth !== undefined && this.queueDepth + this.attempts >= GITHUB_QUEUE_CAPACITY) ||
            this.consecutiveUnprocessable >= MAX_SCAN_CONSECUTIVE_UNPROCESSABLE)) {
          res.truncated = true;
          if (this.hasPendingCursor) this.pendingNextCursor = this.startCursor;
          return false;
        }
        delete res.skipped[p.number];
        yield* this.consider(p, res, last).pipe(
          Effect.tapError(() => Effect.sync(() => { res.skipped[p.number] = "mergeable-unknown"; })),
        );
        if (this.attempts >= this.d.config.maxEnqueuePerRun) {
          res.truncated = true;
          return false;
        }
      }
      return this.unknown.length > 0;
    });
    return Effect.repeat(recheck, {
      times: MERGEABLE_WAITS_MS.length - 1,
      while: (pending) => pending,
    });
  }

  private readonly requestMissingPrGate = Effect.fnUntraced({ self: this }, function* (p: PullSummary & { updated_at?: string }, res: MergeQueueResult) {
    if (!this.d.requestPrGate || this.prGatesRequested >= PR_GATE_BACKSTOP_MAX) return;
    if (p.updated_at && (yield* Clock.currentTimeMillis) - Date.parse(p.updated_at) < 5 * 60_000) return;
    this.prGatesRequested++;
    const requested = yield* Effect.result(Effect.tryPromise({ try: () => this.d.requestPrGate!(p as OpenPull), catch: (e) => e }));
    if (Result.isSuccess(requested)) {
      (res.pr_gate_requested ??= []).push(p.number);
      this.d.log("merge-queue.pr-gate-requested", { pr: p.number, head_sha: p.head.sha });
    } else {
      const e = requested.failure;
      this.d.log("merge-queue.pr-gate-request-failed", { pr: p.number, head_sha: p.head.sha, error: e instanceof Error ? e.message.slice(0, 200) : String(e) });
    }
  });

  private readonly consider = Effect.fnUntraced({ self: this }, function* (p: QueueCandidate, res: MergeQueueResult, second = false) {
    const gh = this.d.github;
    const c = this.d.config;
    const skip = (why: Skip) => void (res.skipped[p.number] = why);
    if (p.draft) return skip("draft");
    if (p.base.ref !== c.baseRef) return skip("base");
    if (p.labels.some((l) => HOLD_LABELS.has(l.name))) return skip("held");
    // Short-circuit train-owned record-only PRs before burning check-run, GraphQL queue-history, and second getPull
    // calls on the shared App quota (webhooks arrive without GraphQL listing files; >5-file scan PRs lack them too).
    let earlyFiles: Awaited<ReturnType<typeof gh.listPullFiles>> | undefined;
    if (c.handOffRecordsToTrain && !p.head.ref.startsWith("m/")) {
      const listingFiles = !("state" in p) && "files" in p ? p.files : undefined;
      if (listingFiles !== undefined) {
        if (isDirectMergeRecordFiles(listingFiles, p.head.ref)) return skip("train");
      } else {
        const changedFiles = "changed_files" in p ? p.changed_files : undefined;
        const canVerifyComplete = "state" in p
          ? changedFiles !== undefined && changedFiles > 0 && changedFiles <= 3000
          : true;
        if (canVerifyComplete) {
          earlyFiles = yield* this.call(() => gh.listPullFiles(p.number));
          const complete = changedFiles !== undefined ? earlyFiles.length >= changedFiles : earlyFiles.length < 3000;
          if (complete && isDirectMergeRecordFiles(earlyFiles, p.head.ref)) return skip("train");
        }
      }
    }
    const sha = p.head.sha;
    // One read of every check on the head: the gate, and whether any other check failed.
    const runs = yield* this.call(() => gh.listCheckRunsForRef(sha, {}));
    const gate = this.gateOf(runs, sha);
    // Older runs lack an external ID. Never let another PR's newer check clear a hold on a shared SHA.
    // A candidate discovered by its live tag must still have that binding when rechecked.
    if (!gate || ((p.requireGateTag || gate.external_id) && gate.external_id !== `pr:${p.number}`)) {
      if (this.isScan) yield* this.requestMissingPrGate(p as PullSummary & { updated_at?: string }, res);
      return skip("gate-missing");
    }
    if (gate.status !== "completed") return skip("gate-pending");
    if (gate.conclusion !== "success") return skip("gate-failed");
    const failed = failedChecks(runs, sha, c.gateCheckName, c.ignoredChecks);
    if (failed.length) {
      this.d.log("merge-queue.check-failed", { pr: p.number, head_sha: sha, checks: failed.slice(0, 10) });
      return skip("check-failed");
    }
    // Opt-in: a check that is still running may yet fail. Its suite's completion event brings the PR back.
    if (c.waitForChecks && pendingChecks(runs, sha, c.gateCheckName, c.ignoredChecks).length) return skip("check-pending");
    if (c.requireCiMergeGroup) {
      const ciName = c.ciMergeGroupCheck ?? "ci-merge-group";
      const hasCi = runs.some(
        (r) =>
          r.head_sha === sha &&
          r.name === ciName &&
          r.status === "completed" &&
          (r.conclusion === "success" || r.conclusion === "skipped") &&
          (!r.app || r.app.slug === "github-actions"),
      );
      if (!hasCi) return skip("check-pending");
    }
    let history: { queued: boolean; removed: QueueRemoval[] } | null = null;
    let detail: Awaited<ReturnType<typeof gh.getPull>>;
    if (c.directMergeRecords) {
      detail = yield* this.call(() => gh.getPull(p.number));
    } else {
      [history, detail] = yield* Effect.all([
        this.call(() => gh.getQueueHistory(p.node_id)),
        this.call(() => gh.getPull(p.number)),
      ], { concurrency: 2 });
      if (!history) return skip("closed");
      if (history.queued) return skip("queued");
    }
    const gateAt = Date.parse(gate.completed_at ?? "") || 0;
    const greenAt = latestGreenAt(runs, sha, gate, c.gateCheckName, c.ignoredChecks);
    const recent = history ? relevantRemovals(history.removed, gateAt, greenAt) : [];
    if (history) {
      // A stale green gate must not keep re-enqueuing an ejected PR forever, nor permanently lock out a PR whose
      // head checks are green after a transient/predecessor queue eviction.
      const hold = removalHold(history.removed, yield* Clock.currentTimeMillis, gateAt, greenAt, c.maxQueueRemovals ?? 2);
      if (hold) {
        this.d.log("merge-queue.evicted-green", {
          pr: p.number, head_sha: sha, action: hold,
          removal_count: recent.length, reasons: recent.map((r) => r.reason), latest_removal_at: recent.at(-1)?.at,
        });
        return skip(hold);
      }
    }
    if (detail.state !== "open") return skip("closed");
    if (detail.head.sha !== sha) return skip("head-moved");
    if (detail.draft) return skip("draft");
    if (detail.base.ref !== c.baseRef) return skip("base");
    if (detail.labels.some((l) => HOLD_LABELS.has(l.name))) return skip("held");
    if (detail.mergeable === null) {
      if (!second) this.unknown.push(p);
      return skip("mergeable-unknown");
    }
    if (!detail.mergeable || detail.mergeable_state === "dirty") {
      if (recent.length) {
        this.d.log("merge-queue.evicted-green", {
          pr: p.number, head_sha: sha, action: "not-mergeable",
          mergeable: detail.mergeable, mergeable_state: detail.mergeable_state,
          removal_count: recent.length, reasons: recent.map((r) => r.reason), latest_removal_at: recent.at(-1)?.at,
        });
      }
      return skip("not-mergeable");
    }
    const files = earlyFiles ?? (yield* this.call(() => gh.listPullFiles(p.number)));
    // A partial listing (GitHub stops at 3000 files) could hide a platform path: leave the PR to a human.
    if (detail.changed_files === undefined || files.length < detail.changed_files) return skip("files-incomplete");
    // A rename's old path counts too: moving a file out of a platform path changes that path.
    const paths = files.flatMap((f) => (f.previous_filename ? [f.filename, f.previous_filename] : [f.filename]));
    if (touchesPlatform(paths, this.d.isPlatformPath)) return skip("platform");
    // A record-only PR the listing could not classify (more than 5 files): the train takes it too.
    if (c.handOffRecordsToTrain && isDirectMergeRecordFiles(files, detail.head.ref)) return skip("train");
    if (c.directMergeRecords && gh.mergePullRequest && isDirectMergeRecordFiles(files, detail.head.ref)) {
      const merged = yield* this.call(() => gh.mergePullRequest!({ pullNumber: p.number, expectedHeadOid: sha }));
      if (merged === "merged") {
        this.consecutiveUnprocessable = 0;
        this.attempts++;
        (res.merged ??= []).push(p.number);
        const pace = this.isScan ? (c.directMergePaceMs ?? 0) : 0;
        if (pace > 0 && this.attempts < c.maxEnqueuePerRun) {
          yield* this.d.sleep ? Effect.tryPromise({ try: () => this.d.sleep!(pace), catch: (e) => e }) : Effect.sleep(pace);
        }
        return;
      }
      if (merged === "conflict") {
        this.d.log("merge-queue.direct-merge-conflict", { pr: p.number, head_sha: sha });
        return skip("merge-conflict");
      }
      this.consecutiveUnprocessable++;
      this.d.log("merge-queue.direct-merge-unprocessable", { pr: p.number, head_sha: sha });
      return skip("enqueue-unprocessable");
    }
    const outcome = yield* this.call(() => gh.enqueuePullRequest({ pullRequestId: p.node_id, expectedHeadOid: sha }));
    if (outcome === "unprocessable") {
      this.consecutiveUnprocessable++;
      this.d.log("merge-queue.enqueue-unprocessable", { pr: p.number, head_sha: sha });
      if (recent.length) {
        this.d.log("merge-queue.evicted-green", {
          pr: p.number, head_sha: sha, action: "enqueue-unprocessable",
          mergeable_state: detail.mergeable_state,
          removal_count: recent.length, reasons: recent.map((r) => r.reason), latest_removal_at: recent.at(-1)?.at,
        });
      }
      return skip("enqueue-unprocessable");
    }
    this.consecutiveUnprocessable = 0;
    this.attempts++;
    if (recent.length) {
      this.d.log("merge-queue.evicted-green", {
        pr: p.number, head_sha: sha, action: "re-enqueued",
        mergeable_state: detail.mergeable_state,
        removal_count: recent.length, reasons: recent.map((r) => r.reason), latest_removal_at: recent.at(-1)?.at,
      });
    }
    res.enqueued.push(p.number);
  });
}

export function makeHandler(deps: MergeQueueDeps) {
  return async (event: MergeQueueEvent) => {
    const r = await new MergeQueue(deps).run(event ?? {});
    deps.log("merge-queue: done", { enqueued: r.enqueued, ...(r.merged?.length ? { merged: r.merged } : {}), skipped: r.skipped, calls: r.calls, truncated: r.truncated });
    return r;
  };
}
