import { readFileSync } from "node:fs";
import * as Effect from "effect/Effect";
import { TestClock } from "effect/testing";
import { describe, expect, it, vi } from "vitest";
import { BudgetExhaustedError, RateLimitedError } from "../lib/github.ts";
import { isPlatformPath } from "../../../checker/src/pr.ts";
import { loadPolicy } from "../../../checker/src/policy.ts";
import { CALLS_TO_ENQUEUE, CALLS_TO_UNKNOWN, GATE_BACKSTOP_ENTRIES, GATE_BACKSTOP_GRACE_MS, GITHUB_QUEUE_CAPACITY, MAX_SCAN_CONSECUTIVE_UNPROCESSABLE, MAX_SCAN_PAGES, MERGEABLE_WAITS_MS, MergeQueue, type MergeQueueEvent, PR_GATE_BACKSTOP_MAX, QUEUE_RETRY_COOLDOWN_MS, SCAN_INTERVAL_MS, failedChecks, isDirectMergeRecordFiles, latestGreenAt, makeHandler, pendingChecks, removalHold, touchesPlatform } from "../merge-queue/handler.ts";
import { REQUIRED_ENV, configFromEnv, groupGateEvent, openPullsQuery } from "../merge-queue/main.ts";
import type { CheckRun, MergeQueueDeps, PullDetail, QueueGroup } from "../merge-queue/ports.ts";

const policy = loadPolicy(new URL("../../..", import.meta.url).pathname);
const sha = (n: number) => String(n).padStart(40, "0");

interface FakePr extends PullDetail {
  files: (string | { filename: string; previous_filename?: string; status?: string })[];
  checks: CheckRun[];
  queued?: boolean;
  removed?: string[];
  /** GitHub's reason for each removal, by position; absent: none given. */
  removedFor?: (string | null)[];
}

const removals = (p?: FakePr) => (p?.removed ?? []).map((at, i) => ({ at, reason: p?.removedFor?.[i] ?? null }));

function pr(n: number, over: Partial<FakePr> = {}): FakePr {
  return {
    number: n, node_id: `PR_${n}`, draft: false, head: { sha: sha(n), ref: `t/TASK-000001/${n}/FND-0000${10 + n}` }, base: { ref: "main" }, labels: [],
    state: "open", mergeable: true, mergeable_state: "blocked", files: [`findings/FND-0000${10 + n}/finding.md`],
    checks: [{ id: 10 + n, name: "shrincs-gate", head_sha: sha(n), status: "completed", conclusion: "success", app: { slug: "shrincs-review-bot" } }],
    ...over,
  };
}

/** One admission pass with the Effect Clock (a TestClock) set to `now` (epoch ms). */
function runAt(mq: MergeQueue, now: number, ev?: MergeQueueEvent) {
  return Effect.runPromise(Effect.gen(function* () {
    yield* TestClock.setTime(now);
    return yield* mq.runEffect(ev);
  }).pipe(Effect.provide(TestClock.layer())));
}

function setup(prs: FakePr[], over: Partial<MergeQueueDeps["config"]> = {}) {
  const calls = { enqueued: [] as { pullRequestId: string; expectedHeadOid: string }[], pages: [] as number[], sleeps: [] as number[] };
  const byNum = new Map(prs.map((p) => [p.number, p]));
  const listing = { gate: true };
  const deps: MergeQueueDeps = {
    config: { baseRef: "main", gateCheckName: "shrincs-gate", gateAppSlug: "shrincs-review-bot", maxEnqueuePerRun: 50, maxApiCalls: 200, pageSize: 2, ...over },
    github: {
      listOpenPulls: async ({ first, after, ciMergeGroupCheck, recordFiles }) => {
        const from = Number(after ?? 0);
        calls.pages.push(from / first + 1);
        const pulls = prs.slice(from, from + first).map((p) => ({
          number: p.number, node_id: p.node_id, draft: p.draft, head: p.head, base: p.base, labels: p.labels, mergeable: p.mergeable, queued: !!p.queued, removed: removals(p),
          // As GitHub's listing gives them: every run of that name on the head commit, whichever App posted it.
          gateRuns: listing.gate ? prs.flatMap((o) => o.checks).filter((c) => c.head_sha === p.head.sha && c.name === (over.gateCheckName ?? "shrincs-gate")).map((c) => ({ status: c.status, conclusion: c.conclusion, completed_at: c.completed_at })) : undefined,
          ...(ciMergeGroupCheck && listing.gate ? {
            ciMergeGroupRuns: prs.flatMap((o) => o.checks).filter((c) => c.head_sha === p.head.sha && c.name === ciMergeGroupCheck).map((c) => ({ status: c.status, conclusion: c.conclusion })),
          } : {}),
          // As main.ts maps them: only when the listing holds every file (at most 5).
          ...(recordFiles && p.files.length <= 5 ? { files: p.files.map((f) => (typeof f === "string" ? { filename: f, status: "added" } : { filename: f.filename, status: f.status ?? "added" })) } : {}),
        }));
        return { pulls, next: from + first < prs.length ? String(from + first) : undefined };
      },
      listOpenPullNumbers: async (ref) => prs.filter((p) => p.head.sha === ref).map((p) => p.number),
      getPull: async (n) => {
        const p = byNum.get(n)!;
        return { ...p, changed_files: "changed_files" in p ? p.changed_files : p.files.length };
      },
      listPullFiles: async (n) => byNum.get(n)!.files.map((f) => (typeof f === "string" ? { filename: f, status: "added" } : f)),
      listCheckRunsForRef: async (ref) => prs.flatMap((p) => p.checks).filter((c) => c.head_sha === ref),
      getQueueHistory: async (id) => {
        const p = prs.find((o) => o.node_id === id);
        return { queued: !!p?.queued, removed: removals(p) };
      },
      enqueuePullRequest: async (i) => {
        calls.enqueued.push(i);
        prs.find((p) => p.node_id === i.pullRequestId)!.queued = true;
        return "enqueued";
      },
    },
    isPlatformPath: (p) => isPlatformPath(p, policy),
    log: () => {},
    sleep: async (ms) => void calls.sleeps.push(ms),
  };
  return { deps, calls, listing, mq: new MergeQueue(deps) };
}

describe("merge-queue", () => {
  it("enqueues PRs whose shrincs-gate passed on the head SHA, pinned to that SHA, across pages", async () => {
    const { mq, calls } = setup([pr(1), pr(2), pr(3)]);
    const r = await mq.run();
    expect(r.enqueued).toEqual([1, 2, 3]);
    expect(calls.enqueued[0]).toEqual({ pullRequestId: "PR_1", expectedHeadOid: sha(1) });
    expect(calls.pages).toEqual([1, 2]);
  });

  it("skips malformed IDs and rechecks a repeated valid target once before enqueue", async () => {
    const { mq, deps } = setup([pr(1)]);
    const lookup = vi.spyOn(deps.github, "getPull");
    const ids = ["1", null, -1, 0, 1.5, Number.MAX_SAFE_INTEGER + 1, 1, 1] as number[];
    const result = await mq.run({ kind: "check_run.completed", check: { head_sha: sha(1), pull_requests: ids } });
    expect(lookup.mock.calls).toEqual([[1], [1]]); // discovery, then the live admission check
    expect(result.enqueued).toEqual([1]);
  });

  it("stops pagination before dispatching an over-budget page and never admits a partial scan", async () => {
    const { mq, calls } = setup([pr(1), pr(2), pr(3)], { pageSize: 1, maxApiCalls: 2 });
    expect(await mq.run()).toEqual({ enqueued: [], skipped: {}, calls: 2, truncated: true });
    expect(calls.pages).toEqual([1, 2]);
  });

  it("propagates the original enqueue failure without retrying it on a second look", async () => {
    const pull = pr(1, { mergeable: null });
    const { mq, deps } = setup([pull]);
    deps.sleep = async () => { pull.mergeable = true; };
    const failure = new Error("enqueue unavailable");
    const enqueue = vi.spyOn(deps.github, "enqueuePullRequest").mockRejectedValue(failure);
    await expect(mq.run()).rejects.toBe(failure);
    expect(enqueue).toHaveBeenCalledExactlyOnceWith({ pullRequestId: "PR_1", expectedHeadOid: sha(1) });
  });

  it("is idempotent: a second run enqueues nothing", async () => {
    const { mq, calls } = setup([pr(1)]);
    await mq.run();
    const r = await mq.run();
    expect(r.enqueued).toEqual([]);
    expect(r.skipped).toEqual({ 1: "queued" });
    expect(calls.enqueued).toHaveLength(1);
  });

  it("backs off after removal, stops after a second removal and resumes on a fresh gate", async () => {
    const p = pr(1);
    const { mq } = setup([p]);
    const removed = (p.removed = ["2026-12-12T12:01:00Z"]);
    p.checks[0]!.completed_at = "2026-12-12T12:00:00Z";
    let now = Date.parse("2026-12-12T12:02:00Z");
    expect((await runAt(mq, now)).skipped).toEqual({ 1: "queue-cooldown" });
    // The wait is 15 minutes of real time, however often the scan runs.
    expect(QUEUE_RETRY_COOLDOWN_MS).toBe(15 * 60_000);
    now = Date.parse("2026-12-12T12:15:59Z");
    expect((await runAt(mq, now, { source: "aws.events", time: "2026-12-12T12:15:59Z" })).skipped).toEqual({ 1: "queue-cooldown" });
    now = Date.parse("2026-12-12T12:16:00Z");
    expect((await runAt(mq, now)).enqueued).toEqual([1]);
    removed.push("2026-12-12T12:17:00Z");
    p.queued = false;
    now = Date.parse("2026-12-12T13:00:00Z");
    expect((await runAt(mq, now)).skipped).toEqual({ 1: "queue-retry-limit" });
    p.checks.push({ ...p.checks[0]!, id: 99, completed_at: "2026-12-12T12:59:00Z" });
    expect((await runAt(mq, now)).enqueued).toEqual([1]);
  });

  it("targets check and review webhooks without rescanning unrelated PRs or reviving a destroyed group", async () => {
    const { mq, calls } = setup([pr(1), pr(2), pr(3)]);
    expect((await mq.run({ kind: "merge_group.destroyed" })).enqueued).toEqual([]);
    expect((await mq.run({ kind: "pull_request_review.submitted", review: { pr: 2 } })).enqueued).toEqual([2]);
    expect((await mq.run({ kind: "check_suite.completed", check: { head_sha: sha(4), pull_requests: [1] } })).enqueued).toEqual([]);
    expect(calls.pages).toEqual([]);
    // Fork checks often lack associated PR numbers. Match only the head, and still read the real gate.
    const r = await mq.run({ kind: "check_run.completed", check: { head_sha: sha(3), pull_requests: [] } });
    expect(r.enqueued).toEqual([3]);
    expect(r.skipped).toEqual({});
    expect(calls.pages).toEqual([]);
  });

  it("finds a fork PR from the gate's tag, and still reads the gate and the head from GitHub", async () => {
    const gate = (n: number) => [{ id: 10 + n, name: "shrincs-gate", head_sha: sha(n), status: "completed", conclusion: "success", external_id: `pr:${n}`, app: { slug: "shrincs-review-bot" } }];
    const { mq, deps, calls } = setup([pr(1, { checks: gate(1) }), pr(2, { checks: gate(2) }), pr(3, { checks: [{ ...gate(3)[0]!, conclusion: "failure" }] })]);
    // GitHub lists no PRs for a commit that exists only in a fork.
    const lookup = vi.fn(async () => [] as number[]);
    deps.github.listOpenPullNumbers = lookup;
    const ev = (n: number, head: number, external_id: string | null = `pr:${n}`) => ({ kind: "check_run.completed", check: { head_sha: sha(head), pull_requests: [], conclusion: "success", app_slug: "shrincs-review-bot", external_id } });
    const hit = await mq.run(ev(2, 2));
    expect(hit).toMatchObject({ enqueued: [2], skipped: {}, calls: 6 }); // the PR, gate, queue history, PR again, files, enqueue
    expect(calls.enqueued).toEqual([{ pullRequestId: "PR_2", expectedHeadOid: sha(2) }]);
    // The tag is a pointer, never proof: another head, or a gate that GitHub reports as failed, enqueues nothing.
    expect(await mq.run(ev(1, 9))).toMatchObject({ enqueued: [], skipped: { 1: "head-moved" } });
    expect(await mq.run(ev(3, 3))).toMatchObject({ enqueued: [], skipped: { 3: "gate-failed" } });
    expect(await mq.run(ev(1, 1, "pr:0"))).toMatchObject({ enqueued: [], skipped: {}, calls: 0 });
    // A merge-group gate names no PR: no call at all.
    for (const tag of ["merge-group", "queue:gh-readonly-queue/main/pr-1-abc:1", "revoked:x:y"]) expect(await mq.run(ev(1, 1, tag))).toMatchObject({ enqueued: [], skipped: {}, calls: 0 });
    expect(lookup).not.toHaveBeenCalled();
    expect(calls.pages).toEqual([]);
    // An untagged check still resolves through the commit.
    await mq.run(ev(1, 1, null));
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  const actionsSuite = (head: number) => ({
    kind: "check_suite.completed",
    check: { head_sha: sha(head), pull_requests: [], conclusion: "success", app_slug: "github-actions" },
  });
  const taggedGate = { ...pr(2).checks[0]!, external_id: "pr:2" };

  it("retries a refused fork enqueue when the empty Actions suite completes, pinned to the checked head", async () => {
    const fork = pr(2, { checks: [taggedGate] });
    const { mq, deps, calls } = setup([pr(1), fork]);
    const log = vi.spyOn(deps, "log");
    const lookup = vi.spyOn(deps.github, "listOpenPullNumbers").mockResolvedValue([]);
    const enqueue = vi.spyOn(deps.github, "enqueuePullRequest").mockResolvedValueOnce("unprocessable");
    const event = {
      kind: "check_run.completed",
      check: { ...actionsSuite(2).check, app_slug: "shrincs-review-bot", external_id: "pr:2" },
    };
    expect(await mq.run(event)).toMatchObject({ enqueued: [], skipped: { 2: "enqueue-unprocessable" } });
    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [2], calls: 7 });
    expect(log).toHaveBeenCalledWith("merge-queue.suite-discovery", { outcome: "recovered", pr: 2 });
    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [], skipped: { 2: "queued" } });
    const pinned = { pullRequestId: "PR_2", expectedHeadOid: sha(2) };
    expect(enqueue.mock.calls).toEqual([[pinned], [pinned]]);
    expect(lookup).not.toHaveBeenCalled();
    expect(calls.pages).toEqual([]);
  });

  it("skips a fork whose current head has moved since the Actions suite completed", async () => {
    const fork = pr(2, { checks: [taggedGate] });
    fork.head.sha = sha(3);
    const { mq, deps, calls } = setup([fork]);
    const lookup = vi.spyOn(deps.github, "listOpenPullNumbers").mockResolvedValue([]);

    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [], skipped: { 2: "head-moved" } });
    expect(lookup).not.toHaveBeenCalled();
    expect(calls.enqueued).toEqual([]);
  });

  it.each([{ app_slug: "another-app" }, { conclusion: "failure" }])("keeps ordinary commit lookup for suite %j", async (change) => {
    const { mq, deps } = setup([pr(2, { checks: [taggedGate] })]);
    const lookup = vi.spyOn(deps.github, "listOpenPullNumbers").mockResolvedValue([]);
    const event = actionsSuite(2);
    Object.assign(event.check, change);
    expect(await mq.run(event)).toMatchObject({ enqueued: [], calls: 1 });
    expect(lookup).toHaveBeenCalledExactlyOnceWith(sha(2));
  });

  it.each([
    { reason: "a noncanonical PR tag", checks: [{ ...taggedGate, external_id: "pr:02" }] },
    { reason: "a merge-group tag", checks: [{ ...taggedGate, external_id: "merge-group" }] },
    { reason: "a foreign App", checks: [{ ...taggedGate, app: { slug: "other-app" } }] },
    { reason: "a different name", checks: [{ ...taggedGate, name: "another-check" }] },
    { reason: "a different SHA", checks: [{ ...taggedGate, head_sha: sha(3) }] },
    { reason: "a newer failed gate", checks: [taggedGate, { ...taggedGate, id: 99, conclusion: "failure" }] },
    { reason: "a newer pending gate", checks: [taggedGate, { ...taggedGate, id: 99, status: "in_progress", conclusion: null }] },
    { reason: "no gate", checks: [] },
  ])("does not resolve an empty Actions suite with $reason", async ({ checks }) => {
    const { mq, deps, calls } = setup([pr(2)]);
    const gates = vi.spyOn(deps.github, "listCheckRunsForRef").mockResolvedValue(checks);
    const lookup = vi.spyOn(deps.github, "listOpenPullNumbers");
    const getPull = vi.spyOn(deps.github, "getPull");
    const log = vi.spyOn(deps, "log");

    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [], calls: 1 });
    expect(log).toHaveBeenCalledWith("merge-queue.suite-discovery", { outcome: "miss", reason: expect.any(String) });
    expect(gates).toHaveBeenCalledExactlyOnceWith(sha(2), { check_name: "shrincs-gate" });
    expect(lookup).not.toHaveBeenCalled();
    expect(getPull).not.toHaveBeenCalled();
    expect(calls.pages).toEqual([]);
  });

  it("keeps the recovered PR binding when mergeability needs a second look", async () => {
    const fork = pr(2, { mergeable: null, checks: [taggedGate] });
    const { mq, deps, calls } = setup([fork]);
    deps.sleep = async () => {
      fork.mergeable = true;
      fork.checks.push({ ...taggedGate, id: 99, external_id: null });
    };
    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [], skipped: { 2: "gate-missing" } });
    expect(calls.enqueued).toEqual([]);
  });

  it("rechecks the live gate after resolving the fork from an empty Actions suite", async () => {
    const { mq, deps, calls } = setup([pr(2)]);
    vi.spyOn(deps.github, "listCheckRunsForRef")
      .mockResolvedValueOnce([taggedGate])
      .mockResolvedValueOnce([{ ...taggedGate, id: 99, conclusion: "failure" }]);
    vi.spyOn(deps.github, "listOpenPullNumbers").mockResolvedValue([]);

    expect(await mq.run(actionsSuite(2))).toMatchObject({ enqueued: [], skipped: { 2: "gate-failed" } });
    expect(calls.enqueued).toEqual([]);
  });

  it("uses the commit association after finding a legacy untagged gate for an empty Actions suite", async () => {
    const { mq, deps, calls } = setup([pr(2)]);
    const gates = vi.spyOn(deps.github, "listCheckRunsForRef");
    const lookup = vi.spyOn(deps.github, "listOpenPullNumbers")
      .mockResolvedValue([null, "2", 0, -1, 2.5, Number.MAX_SAFE_INTEGER + 1, 2, 2] as number[]);
    const getPull = vi.spyOn(deps.github, "getPull");

    expect((await mq.run(actionsSuite(2))).enqueued).toEqual([2]);
    expect(getPull.mock.calls).toEqual([[2], [2]]);
    expect(lookup).toHaveBeenCalledExactlyOnceWith(sha(2));
    expect(gates.mock.invocationCallOrder[0]).toBeLessThan(lookup.mock.invocationCallOrder[0]!);
    expect(calls.enqueued).toEqual([{ pullRequestId: "PR_2", expectedHeadOid: sha(2) }]);
    expect(calls.pages).toEqual([]);
  });

  it("looks again after each wait at PRs whose mergeability GitHub had not computed yet, then leaves them", async () => {
    const a = pr(1, { mergeable: null });
    const b = pr(2, { mergeable: null });
    const { mq, deps, calls } = setup([a, b, pr(3)]);
    deps.sleep = async (ms) => {
      calls.sleeps.push(ms);
      a.mergeable = true; // GitHub finished PR 1 meanwhile; PR 2 is still unknown
    };
    const r = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r.enqueued).toEqual([3, 1]);
    expect(r.skipped).toEqual({ 2: "mergeable-unknown" });
    // PR 2 stays unknown through every look of the run.
    expect(calls.sleeps).toEqual([...MERGEABLE_WAITS_MS]);
    expect(calls.enqueued.at(-1)).toEqual({ pullRequestId: "PR_1", expectedHeadOid: sha(1) });
    expect((await mq.run()).skipped).toEqual({ 1: "queued", 2: "mergeable-unknown", 3: "queued" });
    expect(calls.sleeps).toEqual([...MERGEABLE_WAITS_MS, ...MERGEABLE_WAITS_MS]);
    // Nothing unknown: no wait.
    a.queued = b.queued = true;
    await mq.run();
    expect(calls.sleeps).toHaveLength(2 * MERGEABLE_WAITS_MS.length);
  });

  it("enqueues a PR whose mergeability arrives only after the second wait", async () => {
    const slow = pr(1, { mergeable: null });
    const { mq, deps, calls } = setup([slow]);
    deps.sleep = async (ms) => {
      calls.sleeps.push(ms);
      if (calls.sleeps.length === 2) slow.mergeable = true;
    };
    const r = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r.enqueued).toEqual([1]);
    expect(r.skipped).toEqual({});
    expect(calls.sleeps).toEqual(MERGEABLE_WAITS_MS.slice(0, 2));
  });

  it("the second look repeats every check and stays inside the call budget and the enqueue cap", async () => {
    const p = pr(1, { mergeable: null });
    const world = setup([p]);
    world.deps.sleep = async () => {
      p.mergeable = true;
      p.checks.push({ ...p.checks[0]!, id: 99, conclusion: "failure" }); // the gate was revoked while we waited
    };
    expect(await world.mq.run({ pr: { number: 1 } })).toMatchObject({ enqueued: [], skipped: { 1: "gate-failed" } });

    const q = pr(1, { mergeable: null });
    const tight = setup([q], { maxApiCalls: 5 }); // the PR, gate, history, PR again; then one call left
    tight.deps.sleep = async () => void (q.mergeable = true);
    expect(await tight.mq.run({ pr: { number: 1 } })).toMatchObject({ enqueued: [], skipped: { 1: "mergeable-unknown" }, truncated: true, calls: 5 });

    const many = [pr(1), pr(2, { mergeable: null }), pr(3, { mergeable: null })];
    const capped = setup(many, { maxEnqueuePerRun: 2, pageSize: 5 });
    capped.deps.sleep = async () => void (many[1]!.mergeable = many[2]!.mergeable = true);
    expect(await capped.mq.run()).toMatchObject({ enqueued: [1, 2], skipped: { 3: "mergeable-unknown" }, truncated: true });
  });

  it("never uses another PR's gate on the same SHA to clear a retry hold", async () => {
    const a = pr(1);
    const b = pr(2, { head: a.head, checks: [{ ...a.checks[0]!, id: 100, external_id: "pr:2" }] });
    const { mq } = setup([a, b]);
    expect(await mq.run()).toMatchObject({ enqueued: [2], skipped: { 1: "gate-missing" } });
  });

  it("does not waste maxEnqueuePerRun on unprocessable attempts while still bounding total attempts via maxApiCalls", async () => {
    const { mq, deps } = setup([pr(1), pr(2), pr(3)], { maxEnqueuePerRun: 1, pageSize: 10 });
    const origEnqueue = deps.github.enqueuePullRequest.bind(deps.github);
    deps.github.enqueuePullRequest = async (input) => (input.pullRequestId === "PR_1" ? "unprocessable" : origEnqueue(input));
    const get = vi.spyOn(deps.github, "getPull");
    const r = await mq.run({ source: "aws.events" });
    expect(r).toMatchObject({ enqueued: [2], truncated: true, skipped: { 1: "enqueue-unprocessable" } });
    expect(get).not.toHaveBeenCalledWith(3);
  });

  // Production, 2026-12-12: about 60 open PRs, most of them not eligible, `main` moving every few minutes. Each
  // scan spent its 120 calls on first looks and never came back to the old green PRs (#594: 71 minutes).
  const backlog = () => {
    const prs = Array.from({ length: 70 }, (_, i) => {
      const n = i + 1;
      if (n % 7 === 0) return pr(n, { queued: true });
      if (n % 7 === 1) return pr(n, { labels: [{ name: "kind:platform" }] });
      if (n % 7 === 2) return pr(n, { checks: [] });
      if (n % 7 === 3) return pr(n, { removed: ["2026-12-12T11:00:00Z", "2026-12-12T11:30:00Z"] }); // queue-retry-limit
      return pr(n, { checks: [{ ...pr(n).checks[0]!, conclusion: "failure" }] });
    });
    return prs;
  };
  const scanAt = (i: number) => ({ source: "aws.events", time: new Date(Date.parse("2026-12-12T12:00:00Z") + i * SCAN_INTERVAL_MS).toISOString() });

  it("enqueues an old green PR in one scan of 70 open PRs, most of them not eligible", async () => {
    const prs = backlog();
    prs[9] = pr(10, { mergeable: null }); // green since long ago; `main` moved, so GitHub has to compute it again
    const { mq, deps, calls } = setup(prs, { maxApiCalls: 120, pageSize: 50 });
    deps.sleep = async () => void (prs[9]!.mergeable = true);
    const r = await mq.run(scanAt(0));
    expect(r.enqueued).toEqual([10]);
    expect(r.truncated).toBe(false);
    expect(calls.pages).toEqual([1, 2]);
    expect(r.calls).toBe(2 + 3 + 5); // two listing pages; one first look; one second look that enqueues
    expect(Object.keys(r.skipped)).toHaveLength(69);
    expect(r.skipped).toMatchObject({ 1: "held", 2: "gate-missing", 3: "queue-retry-limit", 4: "gate-failed", 7: "queued" });
  });

  it("comes back to PRs whose mergeability was unknown before the budget runs out", async () => {
    // 40 green PRs, all unknown on the first read. Before: 3 calls each used up the budget and none was enqueued.
    const prs = Array.from({ length: 40 }, (_, i) => pr(i + 1, { mergeable: null }));
    const { mq, deps } = setup(prs, { maxApiCalls: 120, pageSize: 50 });
    deps.sleep = async () => prs.forEach((p) => void (p.mergeable = true));
    const window = Math.floor((120 - 1) / (CALLS_TO_UNKNOWN + CALLS_TO_ENQUEUE));
    const enqueued: number[] = [];
    for (let i = 0; i < Math.ceil(40 / window); i++) {
      const r = await mq.run(scanAt(i));
      expect(r.calls).toBeLessThanOrEqual(120);
      expect(r.enqueued.length).toBeGreaterThanOrEqual(i < 2 ? window : 1);
      enqueued.push(...r.enqueued);
      prs.forEach((p) => void (p.mergeable = p.queued ? true : null)); // `main` moved again
    }
    expect(enqueued.toSorted((a, b) => a - b)).toEqual(prs.map((p) => p.number));
  });

  it("looks at every candidate within ceil(candidates / window) scans when none of them can go in", async () => {
    // Green, mergeable PRs that the listing cannot rule out and that never leave: each touches a platform path.
    // Four calls each, so 30 of them outlast a 60-call budget, scan after scan. One green PR sits among them.
    const prs = [...backlog(), ...Array.from({ length: 30 }, (_, i) => pr(71 + i, { files: ["rust-api/src/app.ts"] })), pr(101)];
    const { mq, deps } = setup(prs, { maxApiCalls: 60, pageSize: 50 });
    const window = Math.floor((60 - 3) / (CALLS_TO_UNKNOWN + CALLS_TO_ENQUEUE));
    const bound = Math.ceil(31 / window);
    const looked = new Set<number>();
    const files = deps.github.listPullFiles;
    deps.github.listPullFiles = async (n) => (looked.add(n), files(n));
    const enqueued: number[] = [];
    for (let i = 0; i < bound; i++) {
      const r = await mq.run(scanAt(i));
      expect(r.calls).toBeLessThanOrEqual(60);
      enqueued.push(...r.enqueued);
    }
    expect(enqueued).toEqual([101]);
    expect(looked.size).toBe(31);
  });

  it("still covers every open PR when the listing cannot read the gate", async () => {
    const prs = backlog();
    prs[69] = pr(70);
    const { mq, listing } = setup(prs, { maxApiCalls: 40, pageSize: 50 });
    listing.gate = false;
    // 10 held and 9 queued PRs are still ruled out for free. The other 51 take one to five calls each, as before.
    const window = Math.floor((40 - 2) / (CALLS_TO_UNKNOWN + CALLS_TO_ENQUEUE));
    const enqueued: number[] = [];
    let scans = 0;
    while (!enqueued.length && scans < Math.ceil(51 / window)) {
      const r = await mq.run(scanAt(scans++));
      expect(r.calls).toBeLessThanOrEqual(40);
      enqueued.push(...r.enqueued);
    }
    expect(enqueued).toEqual([70]);
    expect(scans).toBeGreaterThan(1); // the PR is the newest of 70; one 40-call scan does not reach it
  });

  it("the listing only leaves PRs out: a passing run from another App is still refused by the gate read", async () => {
    const foreign = pr(1, { checks: [{ ...pr(1).checks[0]!, app: { slug: "evil-app" } }] });
    const stale = pr(2, { checks: [{ ...pr(2).checks[0]!, id: 1 }, { ...pr(2).checks[0]!, id: 2, conclusion: "failure" }] }); // an old pass, a newer failure
    const tagged = pr(3, { checks: [{ ...pr(3).checks[0]!, external_id: "pr:9" }] });
    const r = await setup([foreign, stale, tagged]).mq.run(scanAt(0));
    expect(r).toMatchObject({ enqueued: [], skipped: { 1: "gate-missing", 2: "gate-failed", 3: "gate-missing" } });
  });

  it("takes one rotation turn per scheduled scan: the interval equals the module's default schedule", async () => {
    const tf = readFileSync(new URL("../../modules/github-app-broker/variables.tf", import.meta.url), "utf8");
    const m = /variable "merge_queue_schedule" \{[^}]*default\s*=\s*"rate\((\d+) minutes?\)"/.exec(tf);
    expect(m, "merge_queue_schedule default").not.toBeNull();
    expect(SCAN_INTERVAL_MS).toBe(Number(m![1]) * 60_000);
    // Candidates that all fit the budget: consecutive scans start on consecutive PRs, in creation order.
    const open = Array.from({ length: 3 }, (_, i) => pr(i + 1, { files: ["rust-api/src/app.ts"] }));
    const starts: number[] = [];
    for (let i = 0; i < 4; i++) {
      const { mq, deps } = setup(open);
      const seen: number[] = [];
      const files = deps.github.listPullFiles;
      deps.github.listPullFiles = async (n) => (seen.push(n), files(n));
      await mq.run(scanAt(i));
      expect(seen.toSorted()).toEqual([1, 2, 3]);
      expect(seen[1]).toBe((seen[0]! % 3) + 1);
      starts.push(seen[0]!);
    }
    expect(new Set(starts.slice(0, 3)).size).toBe(3);
    expect(starts[3]).toBe(starts[0]);
  });

  it("reports truncation when file pagination exhausts the HTTP client budget", async () => {
    const { mq, deps } = setup([pr(1)]);
    deps.github.listPullFiles = async () => { throw new BudgetExhaustedError(130); };
    expect(await mq.run()).toMatchObject({ enqueued: [], truncated: true });
  });

  it("reaches the next candidate on a later scan when the physical HTTP budget ran out", async () => {
    const { mq, deps } = setup([pr(1), pr(2)]);
    const files = deps.github.listPullFiles;
    deps.github.listPullFiles = async (n) => {
      if (n === 1) throw new BudgetExhaustedError(130);
      return files(n);
    };
    const runs = [await mq.run(scanAt(0)), await mq.run(scanAt(1))];
    expect(runs.every((r) => r.truncated)).toBe(true);
    expect(runs.flatMap((r) => r.enqueued)).toEqual([2]);
  });

  it("skips failing, pending, missing, stale-SHA and foreign-App gate checks", async () => {
    const other = (n: number, c: Partial<CheckRun>) => [{ id: 50 + n, name: "shrincs-gate", head_sha: sha(n), status: "completed", conclusion: "success", app: { slug: "shrincs-review-bot" }, ...c }];
    const { mq } = setup([
      pr(1, { checks: other(1, { conclusion: "failure" }) }),
      pr(2, { checks: other(2, { status: "in_progress", conclusion: null }) }),
      pr(3, { checks: [] }),
      pr(4, { checks: other(4, { app: { slug: "evil-app" } }) }),
      pr(5, { checks: [...other(5, { id: 1 }), ...other(5, { id: 2, conclusion: "failure" })] }), // newest run failed
    ]);
    const r = await mq.run();
    expect(r.enqueued).toEqual([]);
    expect(r.skipped).toEqual({ 1: "gate-failed", 2: "gate-pending", 3: "gate-missing", 4: "gate-missing", 5: "gate-failed" });
  });

  it("never queues drafts, conflicts, held labels, moved heads or platform PRs (REQ-753)", async () => {
    const { mq } = setup([
      pr(1, { draft: true }),
      pr(2, { mergeable: false, mergeable_state: "dirty" }),
      pr(3, { labels: [{ name: "hygiene:lease-unverified" }] }),
      pr(4, { files: ["rust-api/src/app.ts"] }),
      pr(5, { mergeable: null }),
      pr(6, { files: ["baseline/R1/PIN-R1-bip.md"] }), // CODEOWNERS-approved baseline PRs do go in (REQ-755)
      pr(7, { base: { ref: "develop" } }),
    ]);
    const r = await mq.run();
    expect(r.enqueued).toEqual([6]);
    expect(r.skipped).toEqual({ 1: "draft", 2: "not-mergeable", 3: "held", 4: "platform", 5: "mergeable-unknown", 7: "base" });
  });

  it("counts a rename's old path and skips PRs whose file list is cut short", async () => {
    const { mq } = setup([
      pr(1, { files: [{ filename: "findings/FND-000011/notes.md", previous_filename: "rust-api/src/app.ts" }] }),
      pr(2, { files: [{ filename: "findings/FND-000012/b.md", previous_filename: "findings/FND-000012/a.md" }] }),
      pr(3, { changed_files: 3001 }), // GitHub lists at most 3000 files
      pr(4, { changed_files: undefined }),
    ]);
    const r = await mq.run();
    expect(r.enqueued).toEqual([2]);
    expect(r.skipped).toEqual({ 1: "platform", 3: "files-incomplete", 4: "files-incomplete" });
  });

  it("re-checks the head SHA before enqueueing", async () => {
    const p = pr(1);
    const { mq, deps } = setup([p]);
    const get = deps.github.getPull;
    deps.github.getPull = async (n) => ({ ...(await get(n)), head: { sha: "f".repeat(40), ref: p.head.ref } });
    expect((await mq.run()).skipped).toEqual({ 1: "head-moved" });
  });

  it("stops at the per-run API budget and the enqueue bound", async () => {
    const many = Array.from({ length: 10 }, (_, i) => pr(i + 1));
    const a = await setup(many, { maxApiCalls: 6 }).mq.run();
    expect(a.truncated).toBe(true);
    expect(a.calls).toBe(6);
    const b = await setup(many.map((p) => ({ ...p, queued: false })), { maxEnqueuePerRun: 3 }).mq.run();
    expect(b.enqueued).toEqual([1, 2, 3]);
    expect(b.truncated).toBe(true);
  });

  it("looks only at the named PR for webhook-triggered runs", async () => {
    const { deps, calls } = setup([pr(1), pr(2)]);
    const r = await makeHandler(deps)({ pr: { number: 2 } });
    expect(r.enqueued).toEqual([2]);
    expect(calls.pages).toEqual([]);
  });

  it("baseline is the only platform path the queue accepts", () => {
    const f = (p: string) => isPlatformPath(p, policy);
    expect(touchesPlatform(["baseline/R0/PIN-R0-bip.md"], f)).toBe(false);
    expect(touchesPlatform(["findings/FND-000001/finding.md", ".github/CODEOWNERS"], f)).toBe(true);
  });

  const ciRun = (n: number, over: Partial<CheckRun> = {}): CheckRun => ({
    id: 500 + n, name: "check", head_sha: sha(n), status: "completed", conclusion: "failure", app: { slug: "github-actions" }, ...over,
  });

  it("keeps a PR out while another check on its head has failed, whatever the gate says", async () => {
    const red = pr(1);
    red.checks.push(ciRun(1));
    const { mq, deps, calls } = setup([red, pr(2)]);
    const log = vi.spyOn(deps, "log");
    const r = await mq.run();
    expect(r.enqueued).toEqual([2]);
    expect(r.skipped).toEqual({ 1: "check-failed" });
    expect(log).toHaveBeenCalledWith("merge-queue.check-failed", { pr: 1, head_sha: sha(1), checks: ["check"] });
    // A webhook that names the PR is held to the same rule, and the gate read is still one call.
    const read = vi.spyOn(deps.github, "listCheckRunsForRef");
    expect((await mq.run({ kind: "pull_request.labeled", pr: { number: 1 } })).skipped).toEqual({ 1: "check-failed" });
    expect(read).toHaveBeenCalledExactlyOnceWith(sha(1), {});
    expect(calls.enqueued.map((e) => e.pullRequestId)).toEqual(["PR_2"]);
  });

  it("judges each check by its newest run, and only failures count", async () => {
    const rerun = pr(1);
    rerun.checks.push(ciRun(1), ciRun(1, { id: 900, conclusion: "success" }));
    const unproven = pr(2);
    unproven.checks.push(ciRun(2, { conclusion: "cancelled" }), ciRun(2, { id: 901, name: "ci-merge-group", conclusion: "skipped" }), ciRun(2, { id: 902, name: "infra", status: "in_progress", conclusion: null }));
    const regressed = pr(3);
    regressed.checks.push(ciRun(3, { conclusion: "success" }), ciRun(3, { id: 903, conclusion: "timed_out" }));
    const { mq } = setup([rerun, unproven, regressed]);
    const r = await mq.run();
    expect(r.enqueued).toEqual([1, 2]);
    expect(r.skipped).toEqual({ 3: "check-failed" });
  });

  it("failedChecks: per App and name, on this head only, without the gate or ignored names", () => {
    const runs = [
      ciRun(1), ciRun(1, { id: 600, name: "infra" }), ciRun(1, { id: 601, name: "infra", app: { slug: "other-app" }, conclusion: "success" }),
      ciRun(1, { id: 602, name: "shrincs-gate" }), ciRun(2, { id: 603, name: "elsewhere" }), ciRun(1, { id: 604, name: "startup", conclusion: "startup_failure" }),
      ciRun(1, { id: 605, name: "approval", conclusion: "action_required" }),
    ];
    expect(failedChecks(runs, sha(1), "shrincs-gate")).toEqual(["approval", "check", "infra", "startup"]);
    expect(failedChecks(runs, sha(1), "shrincs-gate", ["check", "infra"])).toEqual(["approval", "startup"]);
    expect(failedChecks([], sha(1), "shrincs-gate")).toEqual([]);
  });

  it("WAIT_FOR_CHECKS also holds a PR while another check is running, and the finished suite brings it back", async () => {
    const p = pr(1);
    const running = ciRun(1, { status: "in_progress", conclusion: null });
    p.checks.push(running);
    // Off by default: a running check does not hold the PR.
    expect((await setup([pr(1, { checks: [...p.checks] })]).mq.run()).enqueued).toEqual([1]);
    const { mq } = setup([p], { waitForChecks: true });
    expect((await mq.run()).skipped).toEqual({ 1: "check-pending" });
    Object.assign(running, { status: "completed", conclusion: "success" });
    const done = { kind: "check_suite.completed", check: { head_sha: sha(1), pull_requests: [1], conclusion: "success", app_slug: "github-actions" } };
    expect((await mq.run(done)).enqueued).toEqual([1]);
    const env = Object.fromEntries(REQUIRED_ENV.map((k) => [k, "x"]));
    expect(configFromEnv(env).waitForChecks).toBe(false);
    expect(configFromEnv({ ...env, WAIT_FOR_CHECKS: "true" }).waitForChecks).toBe(true);
    expect(pendingChecks([running, ciRun(1, { id: 700, name: "queued", status: "queued", conclusion: null })], sha(1), "shrincs-gate", ["check"])).toEqual(["queued"]);
  });

  it("IGNORED_CHECKS lets a named check fail without holding the PR", async () => {
    const p = pr(1);
    p.checks.push(ciRun(1));
    expect((await setup([p], { ignoredChecks: ["check"] }).mq.run()).enqueued).toEqual([1]);
    expect(configFromEnv({ ...Object.fromEntries(REQUIRED_ENV.map((k) => [k, "x"])), IGNORED_CHECKS: " check , flaky ,," }).ignoredChecks).toEqual(["check", "flaky"]);
    expect(configFromEnv(Object.fromEntries(REQUIRED_ENV.map((k) => [k, "x"]))).ignoredChecks).toEqual([]);
  });

  it("recovers open gate-missing PRs in bounded rotating batches after the 5-minute grace period", async () => {
    const oldTs = "2026-12-12T17:00:00Z";
    const freshTs = "2026-12-12T17:58:00Z";
    const prs = Array.from({ length: 18 }, (_, i) => pr(i + 1, { checks: [] }));
    const requested: number[] = [];
    const { mq, deps } = setup(prs);
    const origList = deps.github.listOpenPulls.bind(deps.github);
    deps.github.listOpenPulls = async (q) => {
      const r = await origList(q);
      return { ...r, pulls: r.pulls.map((p) => ({ ...p, updated_at: p.number === 18 ? freshTs : oldTs })) };
    };
    deps.requestPrGate = async (p) => {
      if (p.number === 2) throw new Error("transient lambda error");
      requested.push(p.number);
    };
    const now = Date.parse("2026-12-12T18:00:00Z");
    const r1 = await runAt(mq, now, { time: "2026-12-12T18:00:00Z" });
    // PR 18 is within the 5-minute grace period; PR 2 failed transiently without aborting the scan.
    expect(r1.pr_gate_requested).toHaveLength(16);
    expect(r1.pr_gate_requested).not.toContain(18);
    expect(r1.pr_gate_requested).not.toContain(2);
    expect(requested).toEqual(r1.pr_gate_requested);
    // Fallback path: even when GraphQL listing lacks gateRuns, consider() still recovers up to 30 per scan.
    requested.length = 0;
    const origWithoutGate = deps.github.listOpenPulls.bind(deps.github);
    deps.github.listOpenPulls = async (q) => {
      const r = await origWithoutGate(q);
      return { ...r, pulls: r.pulls.map((p) => ({ ...p, gateRuns: undefined })) };
    };
    const r2 = await runAt(mq, now, { time: "2026-12-12T18:05:00Z" });
    expect(r2.pr_gate_requested?.length).toBeGreaterThan(0);
    expect(r2.pr_gate_requested?.length).toBeLessThanOrEqual(PR_GATE_BACKSTOP_MAX);
    expect(r2.pr_gate_requested).not.toContain(18);
  });

  it("caps scan pagination at MAX_SCAN_PAGES, resumes from cursor, and degrades cleanly on secondary rate limit", async () => {
    expect(MAX_SCAN_PAGES).toBe(20);
    expect(PR_GATE_BACKSTOP_MAX).toBe(100);
    const prs = Array.from({ length: MAX_SCAN_PAGES + 2 }, (_, i) => pr(i + 1));
    let cursor: string | undefined;
    const { mq, deps } = setup(prs, { pageSize: 1, maxApiCalls: 500 });
    deps.scanCursor = { get: () => cursor, set: (c) => { cursor = c; } };
    const r1 = await mq.run({ time: "2026-12-12T18:00:00Z" });
    expect(r1.truncated).toBe(true);
    expect(r1.enqueued).toHaveLength(MAX_SCAN_PAGES);
    expect(cursor).toBe(String(MAX_SCAN_PAGES));

    // Second scan resumes from cursor, finishes remaining 2 PRs, and wraps cursor back to undefined.
    const r2 = await mq.run({ time: "2026-12-12T18:05:00Z" });
    expect(r2.truncated).toBe(false);
    expect(r2.enqueued).toEqual([MAX_SCAN_PAGES + 1, MAX_SCAN_PAGES + 2]);
    expect(cursor).toBeUndefined();

    // Secondary rate limit on page 2 processes page 1 instead of aborting the scan.
    let calls = 0;
    const prs2 = [pr(31), pr(32)];
    let cursor2: string | undefined;
    const s2 = setup(prs2, { pageSize: 1 });
    s2.deps.scanCursor = { get: () => cursor2, set: (c) => { cursor2 = c; } };
    const orig = s2.deps.github.listOpenPulls.bind(s2.deps.github);
    s2.deps.github.listOpenPulls = async (q) => {
      if (++calls === 2) throw new RateLimitedError(60_000);
      return orig(q);
    };
    const r3 = await s2.mq.run({ time: "2026-12-12T18:10:00Z" });
    expect(r3.truncated).toBe(true);
    expect(r3.enqueued).toEqual([31]);
    expect(cursor2).toBe("1");
  });

  it("does not retry after a manual removal until a fresh gate result, even if another CI check finishes green", async () => {
    const p = pr(1, { removed: ["2026-12-12T12:01:00Z"], removedFor: ["manual"] });
    p.checks[0]!.completed_at = "2026-12-12T12:00:00Z";
    p.checks.push(ciRun(1, { id: 501, conclusion: "success", completed_at: "2026-12-12T12:05:00Z" }));
    const { mq, listing } = setup([p]);
    const now = Date.parse("2026-12-12T18:00:00Z");
    expect((await runAt(mq, now)).skipped).toEqual({ 1: "queue-removed-manually" });
    expect((await runAt(mq, now, { kind: "pull_request.labeled", pr: { number: 1 } })).skipped).toEqual({ 1: "queue-removed-manually" });
    listing.gate = false;
    expect((await runAt(mq, now)).skipped).toEqual({ 1: "queue-removed-manually" });
    listing.gate = true;
    p.checks.push({ ...p.checks[0]!, id: 99, completed_at: "2026-12-12T17:59:00Z" });
    expect((await runAt(mq, now)).enqueued).toEqual([1]);
  });

  it.each(["failed_checks", "FAILED_CHECKS", null])("retries once with diagnostic logging after a green eviction (%j), stops after two, and unlocks when head checks turn green", async (reason) => {
    const p = pr(1, { removed: ["2026-12-12T12:19:00Z"], removedFor: [reason] });
    p.checks[0]!.completed_at = "2026-12-12T12:00:00Z";
    p.checks.push(
      ciRun(1, { id: 501, name: "check", conclusion: "success", completed_at: "2026-12-12T12:01:00Z" }),
      ciRun(1, { id: 502, name: "record-pr", conclusion: "success", completed_at: "2026-12-12T12:01:30Z" }),
      ciRun(1, { id: 503, name: "infra", conclusion: "success", completed_at: "2026-12-12T12:02:00Z" }),
    );
    const { mq, deps } = setup([p]);
    const log = vi.spyOn(deps, "log");
    // Immediately after eviction: cooldown hold + structured diagnostic.
    let now = Date.parse("2026-12-12T12:25:00Z");
    expect((await runAt(mq, now, { pr: { number: 1 } })).skipped).toEqual({ 1: "queue-cooldown" });
    expect(log).toHaveBeenCalledWith("merge-queue.evicted-green", expect.objectContaining({ pr: 1, head_sha: sha(1), action: "queue-cooldown", removal_count: 1 }));

    // After 15m cooldown: cleanly re-enrolls once and logs re-enqueued diagnostic.
    now = Date.parse("2026-12-12T12:35:00Z");
    expect((await runAt(mq, now)).enqueued).toEqual([1]);
    expect(log).toHaveBeenCalledWith("merge-queue.evicted-green", expect.objectContaining({ pr: 1, head_sha: sha(1), action: "re-enqueued", removal_count: 1 }));

    // Evicted a second time with no newer green check: bounded retry stops thrashing.
    p.queued = false;
    p.removed!.push("2026-12-12T12:54:00Z");
    p.removedFor!.push(reason);
    now = Date.parse("2026-12-12T18:00:00Z");
    const expectedHold = reason ? "queue-failed-checks" : "queue-retry-limit";
    expect((await runAt(mq, now, { pr: { number: 1 } })).skipped).toEqual({ 1: expectedHold });
    expect(log).toHaveBeenCalledWith("merge-queue.evicted-green", expect.objectContaining({ pr: 1, action: expectedHold, removal_count: 2 }));

    // Once a check on the current head SHA turns green after the removals, lockout clears immediately (no fresh gate needed).
    p.checks.push(ciRun(1, { id: 900, name: "check", conclusion: "success", completed_at: "2026-12-12T13:00:00Z" }));
    const suite = { kind: "check_suite.completed", check: { head_sha: sha(1), pull_requests: [1], conclusion: "success", app_slug: "github-actions" } };
    expect((await runAt(mq, now, suite)).enqueued).toEqual([1]);
  });

  it("surfaces exact mergeability state in merge-queue.evicted-green when an evicted green PR is dirty on retry", async () => {
    const p = pr(1, { removed: ["2026-12-12T12:19:00Z"], removedFor: ["FAILED_CHECKS"], mergeable: false, mergeable_state: "dirty" });
    p.checks[0]!.completed_at = "2026-12-12T12:00:00Z";
    const { mq, deps } = setup([p]);
    const log = vi.spyOn(deps, "log");
    const now = Date.parse("2026-12-12T12:40:00Z");
    expect((await runAt(mq, now, { pr: { number: 1 } })).skipped).toEqual({ 1: "not-mergeable" });
    expect(log).toHaveBeenCalledWith("merge-queue.evicted-green", expect.objectContaining({
      pr: 1, head_sha: sha(1), action: "not-mergeable", mergeable: false, mergeable_state: "dirty", reasons: ["failed_checks"],
    }));
  });

  it("removalHold: manual blocks immediately; failed_checks allows one cooldown retry and unlocks when head checks turn green", () => {
    const now = Date.parse("2026-12-12T13:00:00Z");
    const at = (hhmm: string, reason?: string | null) => ({ at: `2026-12-12T${hhmm}:00Z`, reason });
    const passed = Date.parse("2026-12-12T12:00:00Z");
    expect(removalHold([at("11:00", "failed_checks")], now, passed)).toBeUndefined();
    expect(removalHold([at("12:01", "merge_conflict")], now, passed)).toBeUndefined();
    expect(removalHold([at("12:50", "merge_conflict")], now, passed)).toBe("queue-cooldown");
    expect(removalHold([at("12:50", "failed_checks")], now, passed)).toBe("queue-cooldown");
    expect(removalHold([at("12:01", "failed_checks")], now, passed)).toBeUndefined(); // 1st failed_checks past cooldown retries once
    expect(removalHold([at("12:01", null), at("12:20")], now, passed)).toBe("queue-retry-limit");
    expect(removalHold([at("12:01", "merge_conflict"), at("12:20", "failed_checks")], now, passed)).toBe("queue-failed-checks");
    expect(removalHold([at("12:01", "manual"), at("12:20", "failed_checks")], now, passed)).toBe("queue-removed-manually");
    expect(removalHold([at("11:00", "failed_checks"), at("12:20", "manual")], now, passed)).toBe("queue-removed-manually");
    // Newer green check on the same head clears failed_checks removals, but not manual removals.
    const green = Date.parse("2026-12-12T12:30:00Z");
    expect(removalHold([at("12:01", "failed_checks"), at("12:20", "failed_checks")], now, passed, green)).toBeUndefined();
    expect(removalHold([at("12:20", "manual")], now, passed, green)).toBe("queue-removed-manually");
    expect(latestGreenAt([pr(1).checks[0]!, ciRun(1, { conclusion: "success", completed_at: "2026-12-12T12:30:00Z" })], sha(1), { ...pr(1).checks[0]!, completed_at: "2026-12-12T12:00:00Z" }, "shrincs-gate")).toBe(green);
  });

  describe("gate backstop for merge groups", () => {
    const NOW = Date.parse("2026-12-12T23:45:00Z");
    const group = (n: number, ageMs: number, gate: boolean | undefined): QueueGroup =>
      ({ number: n, head_sha: sha(700 + n), base_sha: sha(600 + n), created_at: new Date(NOW - ageMs).toISOString(), gate });
    function backstop(groups: QueueGroup[] | Error, request: (g: QueueGroup) => Promise<void> = async () => {}) {
      const s = setup([pr(1)]);
      const asked: QueueGroup[] = [];
      const listed: unknown[] = [];
      s.deps.github.listQueueGroups = async (q) => {
        listed.push(q);
        if (groups instanceof Error) throw groups;
        return groups;
      };
      s.deps.requestGroupGate = async (g) => {
        asked.push(g);
        await request(g);
      };
      return { ...s, asked, listed, log: vi.spyOn(s.deps, "log") };
    }
    const at = (mq: MergeQueue, ev?: MergeQueueEvent) => runAt(mq, NOW, ev);

    it("a scan asks hygiene again for a head group that still has no gate after the grace period", async () => {
      const stuck = group(1297, 14 * 60_000, false);
      const { mq, asked, listed, log } = backstop([stuck, group(1298, 14 * 60_000, true), group(1300, GATE_BACKSTOP_GRACE_MS - 1, false), group(1301, 14 * 60_000, undefined)]);
      const r = await at(mq, { source: "aws.events", time: "2026-12-12T23:45:00Z" });
      expect(asked).toEqual([stuck]);
      expect(r.gate_requested).toEqual([1297]);
      expect(r.enqueued).toEqual([1]);
      expect(listed).toEqual([{ base: "main", first: GATE_BACKSTOP_ENTRIES, gateCheckName: "shrincs-gate", gateAppSlug: "shrincs-review-bot" }]);
      expect(log).toHaveBeenCalledWith("merge-queue.group-gate-requested", { pr: 1297, group_sha: stuck.head_sha, age_s: 840 });
      expect(GATE_BACKSTOP_ENTRIES).toBe(3);
      expect(GATE_BACKSTOP_GRACE_MS).toBe(3 * 60_000);
    });

    it("recovers the head even if the candidate scan exhausts its API budget", async () => {
      const { mq, deps, asked } = backstop([group(1297, 14 * 60_000, false)]);
      deps.config.maxApiCalls = 1;
      const result = await at(mq, { source: "aws.events" });
      expect(result.truncated).toBe(true);
      expect(result.calls).toBe(1);
      expect(asked.map(g => g.number)).toEqual([1297]);
    });

    it("asks at exactly the grace period, and for every head group that lacks a gate", async () => {
      const { mq, asked } = backstop([group(1, GATE_BACKSTOP_GRACE_MS, false), group(2, 60 * 60_000, false)]);
      expect((await at(mq)).gate_requested).toEqual([1, 2]);
      expect(asked.map((g) => g.number)).toEqual([1, 2]);
    });

    it("runs only on a scan: a webhook-driven run does not read the queue", async () => {
      const { mq, asked, listed } = backstop([group(1297, 14 * 60_000, false)]);
      for (const ev of [
        { kind: "pull_request.labeled", pr: { number: 1 } },
        { kind: "pull_request_review.submitted", review: { pr: 1 } },
        { kind: "check_run.completed", check: { head_sha: sha(1), pull_requests: [1] } },
      ]) {
        expect((await at(mq, ev)).gate_requested).toBeUndefined();
      }
      expect(asked).toEqual([]);
      expect(listed).toEqual([]);
    });

    it("is off without the hygiene hook or the queue listing, and costs no call then", async () => {
      const plain = setup([pr(1)]);
      const calls = (await plain.mq.run()).calls;
      const { mq, deps, asked } = backstop([group(1297, 14 * 60_000, false)]);
      delete deps.requestGroupGate;
      const r = await at(mq);
      expect(r.gate_requested).toBeUndefined();
      expect(r.calls).toBe(calls);
      expect(asked).toEqual([]);
      const none = backstop([group(1297, 14 * 60_000, false)]);
      delete none.deps.github.listQueueGroups;
      expect((await at(none.mq)).gate_requested).toBeUndefined();
      expect(none.asked).toEqual([]);
    });

    it("never fails the scan: an unreadable queue or a failed request is logged and the PRs are still queued", async () => {
      const unreadable = backstop(new Error("Resource not accessible by integration"));
      const r = await at(unreadable.mq);
      expect(r.enqueued).toEqual([1]);
      expect(r.gate_requested).toBeUndefined();
      expect(unreadable.log).toHaveBeenCalledWith("merge-queue.gate-backstop-unavailable", { error: "Resource not accessible by integration" });

      const flaky = backstop([group(1, 14 * 60_000, false), group(2, 14 * 60_000, false)], async (g) => {
        if (g.number === 1) throw new Error("TooManyRequestsException");
      });
      const r2 = await at(flaky.mq);
      expect(r2.enqueued).toEqual([1]);
      expect(r2.gate_requested).toEqual([2]);
      expect(flaky.log).toHaveBeenCalledWith("merge-queue.group-gate-request-failed", { pr: 1, group_sha: sha(701), error: "TooManyRequestsException" });
    });

    it("groupGateEvent rebuilds the event hygiene needs to find the group's pull requests", () => {
      const g = group(1297, 0, false);
      expect(groupGateEvent(g, "main", "shrincsnet/shrincs.review")).toEqual({
        kind: "merge_group.checks_requested", delivery: `merge-queue-gate-${g.head_sha}`, repo: "shrincsnet/shrincs.review", sender: { id: null, login: null },
        merge_group: { head_sha: g.head_sha, head_ref: `refs/heads/gh-readonly-queue/main/pr-1297-${g.base_sha}`, base_sha: g.base_sha, base_ref: "refs/heads/main" },
      });
      // The pattern hygiene's adapter uses to take the tip PR from the branch name.
      expect(/\/pr-(\d+)-[0-9a-f]+$/.exec(groupGateEvent(g, "main", "x/y").merge_group!.head_ref)?.[1]).toBe("1297");
    });
  });

  it("main parses configuration", async () => {
    const env = Object.fromEntries(REQUIRED_ENV.map((k) => [k, "x"]));
    expect(configFromEnv(env)).toMatchObject({ gateCheckName: "shrincs-gate", maxEnqueuePerRun: 50, requireCiMergeGroup: false, maxQueueRemovals: 2 });
    expect(configFromEnv({ ...env, REQUIRE_CI_MERGE_GROUP: "true", MAX_QUEUE_REMOVALS: "5" })).toMatchObject({
      requireCiMergeGroup: true,
      ciMergeGroupCheck: "ci-merge-group",
      maxQueueRemovals: 5,
    });
  });

  it("requireCiMergeGroup screens out fork action_required PRs lacking ci-merge-group before spending per-PR REST calls", async () => {
    const forkMissingCi = pr(1); // only shrincs-gate, no ci-merge-group
    const forkRunningCi = pr(2, {
      checks: [...pr(2).checks, { id: 201, name: "ci-merge-group", head_sha: sha(2), status: "in_progress", conclusion: null, app: { slug: "github-actions" } }],
    });
    const readySkippedCi = pr(3, {
      checks: [...pr(3).checks, { id: 301, name: "ci-merge-group", head_sha: sha(3), status: "completed", conclusion: "skipped", app: { slug: "github-actions" } }],
    });
    const { mq, deps, listing } = setup([forkMissingCi, forkRunningCi, readySkippedCi], { requireCiMergeGroup: true, pageSize: 10 });
    const restChecks = vi.spyOn(deps.github, "listCheckRunsForRef");

    // Scan with GraphQL check screening: PRs 1 & 2 are screened out at 0 REST check calls!
    const r1 = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r1.enqueued).toEqual([3]);
    expect(r1.skipped).toEqual({ 1: "check-pending", 2: "check-pending" });
    expect(restChecks).toHaveBeenCalledExactlyOnceWith(sha(3), {});

    // Webhook / fallback without GraphQL checks: consider() also skips PRs 1 & 2 as check-pending before enqueueing.
    readySkippedCi.queued = false;
    listing.gate = false;
    const r2 = await mq.run({ source: "aws.events", time: "2026-12-12T12:05:00Z" });
    expect(r2.enqueued).toEqual([3]);
    expect(r2.skipped).toEqual({ 1: "check-pending", 2: "check-pending" });
  });

  it("maxQueueRemovals = 5 protects innocent batch bystanders across up to 4 evictions before locking out on the 5th", async () => {
    const now = Date.parse("2026-12-12T18:00:00Z");
    const passed = Date.parse("2026-12-12T12:00:00Z");
    const evictions = ["12:15", "12:45", "13:15", "13:45"].map((t) => ({ at: `2026-12-12T${t}:00Z`, reason: "failed_checks" }));
    expect(removalHold(evictions, now, passed, passed, 5)).toBeUndefined();
    evictions.push({ at: "2026-12-12T14:15:00Z", reason: "failed_checks" });
    expect(removalHold(evictions, now, passed, passed, 5)).toBe("queue-failed-checks");
  });

  it("stops scan admission and preserves scanCursor when GitHub's 1,000-entry merge queue is full", async () => {
    const prs = Array.from({ length: 16 }, (_, i) => pr(i + 1));
    let cursor: string | undefined = "2";
    const { mq, deps } = setup(prs, { pageSize: 2, maxScanPages: 4, maxApiCalls: 200 });
    deps.scanCursor = { get: () => cursor, set: (c) => { cursor = c; } };
    deps.requestGroupGate = async () => {};
    deps.github.listQueueGroups = async () => Object.assign([] as QueueGroup[], { totalCount: GITHUB_QUEUE_CAPACITY });
    const restChecks = vi.spyOn(deps.github, "listCheckRunsForRef");

    const rFull = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(rFull.enqueued).toEqual([]);
    expect(rFull.truncated).toBe(true);
    expect(restChecks).not.toHaveBeenCalled();
    // Cursor is preserved at "2" rather than skipping past PRs 3..6 while the queue has 0 free slots.
    expect(cursor).toBe("2");

    // Also stops and preserves cursor after MAX_SCAN_CONSECUTIVE_UNPROCESSABLE consecutive unprocessable refusals.
    deps.github.listQueueGroups = async () => Object.assign([] as QueueGroup[], { totalCount: undefined });
    const enqueue = vi.spyOn(deps.github, "enqueuePullRequest").mockResolvedValue("unprocessable");
    const rUnproc = await mq.run({ source: "aws.events", time: "2026-12-12T12:05:00Z" });
    expect(rUnproc.enqueued).toEqual([]);
    expect(rUnproc.truncated).toBe(true);
    expect(enqueue).toHaveBeenCalledTimes(MAX_SCAN_CONSECUTIVE_UNPROCESSABLE);
    expect(cursor).toBe("2");
  });

  it("isDirectMergeRecordFiles allows only added record files on non-platform branches", () => {
    expect(isDirectMergeRecordFiles([{ filename: "graveyard/GRV-021759.md", status: "added" }], "t/TASK-906015/034993")).toBe(true);
    expect(isDirectMergeRecordFiles([
      { filename: "findings/FND-028897/finding.md", status: "added" },
      { filename: "findings/FND-028897/evidence/poc.txt", status: "added" },
    ], "t/TASK-905408/034056/FND-028897")).toBe(true);
    expect(isDirectMergeRecordFiles([{ filename: "graph/code/COD-foo-bar.md", status: "added" }], "t/TASK-1/000001")).toBe(true);
    expect(isDirectMergeRecordFiles([{ filename: "graveyard/GRV-021759.md", status: "modified" }], "t/TASK-1/000001")).toBe(false);
    expect(isDirectMergeRecordFiles([{ filename: "graveyard/GRV-021759.md", status: "added" }], "m/platform-fix")).toBe(false);
    expect(isDirectMergeRecordFiles([{ filename: "baseline/foo.md", status: "added" }], "t/TASK-1/000001")).toBe(false);
    expect(isDirectMergeRecordFiles([], "t/TASK-1/000001")).toBe(false);
  });

  it("directMergeRecords squash-merges eligible record PRs directly without touching GitHub's Merge Queue", async () => {
    const recQueued = pr(1, { queued: true, files: ["graveyard/GRV-021759.md"] });
    const recConflict = pr(2, { files: ["reviews/REV-004603.md"] });
    const baseline = pr(3, { files: ["baseline/check.md"] });
    const { mq, deps, calls } = setup([recQueued, recConflict, baseline], {
      directMergeRecords: true,
      directMergePaceMs: 250,
      pageSize: 10,
    });
    const merged: { pullNumber: number; expectedHeadOid: string }[] = [];
    deps.github.mergePullRequest = async (i) => {
      if (i.pullNumber === 2) return "conflict";
      merged.push(i);
      return "merged";
    };
    const historySpy = vi.spyOn(deps.github, "getQueueHistory");

    const r = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r.merged).toEqual([1]);
    expect(r.enqueued).toEqual([3]);
    expect(r.skipped).toEqual({ 2: "merge-conflict" });
    expect(merged).toEqual([{ pullNumber: 1, expectedHeadOid: sha(1) }]);
    expect(calls.enqueued).toEqual([{ pullRequestId: "PR_3", expectedHeadOid: sha(3) }]);
    expect(historySpy).not.toHaveBeenCalled();
    expect(calls.sleeps).toEqual([250]);
  });

  it("handOffRecordsToTrain leaves record-only PRs to the merge train before any per-PR call, and still queues the rest (ADR 5098)", async () => {
    const rec = pr(1, { files: ["graveyard/GRV-021759.md"] });
    const many = pr(2, { files: Array.from({ length: 6 }, (_, i) => `findings/FND-028897/evidence/p${i}.txt`) }); // listing cannot hold all
    const platform = pr(3, { files: ["baseline/check.md"] });
    const modified = pr(4, { files: [{ filename: "reviews/REV-004603.md", status: "modified" }] });
    const { mq, deps, calls } = setup([rec, many, platform, modified], { handOffRecordsToTrain: true, pageSize: 10 });
    const checksSpy = vi.spyOn(deps.github, "listCheckRunsForRef");
    deps.github.mergePullRequest = async () => { throw new Error("must not merge"); };
    const r = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r.skipped[1]).toBe("train");
    expect(r.skipped[2]).toBe("train");
    expect(r.enqueued.sort()).toEqual([3, 4]);
    expect(r.merged ?? []).toEqual([]);
    expect(calls.enqueued.map((e) => e.pullRequestId).sort()).toEqual(["PR_3", "PR_4"]);
    // PR 1 was screened from the listing alone: no check-run read for its head.
    expect(checksSpy.mock.calls.map((c) => c[0])).not.toContain(sha(1));
    // PR 2 (>5 files) was also short-circuited in consider() via listPullFiles before reading check runs!
    expect(checksSpy.mock.calls.map((c) => c[0])).not.toContain(sha(2));
  });

  it("handOffRecordsToTrain short-circuits record-only webhooks early in consider() before checks, queue history, second getPull, or secondLook", async () => {
    const rec = pr(1, { mergeable: null, files: ["graveyard/GRV-021759.md"] });
    const nonRecOnRecordBranch = pr(2, { files: ["baseline/check.md"] });
    const platformBranch = pr(3, {
      head: { sha: sha(3), ref: "m/platform-fix" },
      files: ["graveyard/GRV-021760.md"],
      checks: [{ id: 30, name: "shrincs-gate", head_sha: sha(3), status: "completed", conclusion: "failure", app: { slug: "shrincs-review-bot" } }],
    });
    const hugeIncomplete = pr(4, { files: ["graveyard/GRV-021761.md"], changed_files: 5000 });
    const { mq, deps, calls } = setup([rec, nonRecOnRecordBranch, platformBranch, hugeIncomplete], { handOffRecordsToTrain: true, pageSize: 10 });

    const getPullSpy = vi.spyOn(deps.github, "getPull");
    const filesSpy = vi.spyOn(deps.github, "listPullFiles");
    const checksSpy = vi.spyOn(deps.github, "listCheckRunsForRef");
    const historySpy = vi.spyOn(deps.github, "getQueueHistory");

    // 1. Record-only webhook: ONLY 1 getPull + 1 listPullFiles (2 calls total), 0 check/history/second-getPull/secondLook!
    const rRec = await mq.run({ kind: "check_run.completed", pr: { number: 1 } });
    expect(rRec.skipped[1]).toBe("train");
    expect(rRec.enqueued).toEqual([]);
    expect(rRec.calls).toBe(2);
    expect(getPullSpy).toHaveBeenCalledTimes(1);
    expect(filesSpy).toHaveBeenCalledTimes(1);
    expect(checksSpy).not.toHaveBeenCalled();
    expect(historySpy).not.toHaveBeenCalled();
    expect(calls.sleeps).toEqual([]);

    // 2. Non-record PR on a non-m/ branch still enqueues and reuses earlyFiles (listPullFiles called only once).
    getPullSpy.mockClear();
    filesSpy.mockClear();
    checksSpy.mockClear();
    historySpy.mockClear();
    const rNonRec = await mq.run({ kind: "check_run.completed", pr: { number: 2 } });
    expect(rNonRec.enqueued).toEqual([2]);
    expect(filesSpy).toHaveBeenCalledTimes(1);

    // 3. Platform m/* branch does NOT call listPullFiles early when its gate is red.
    filesSpy.mockClear();
    const rPlat = await mq.run({ kind: "check_run.completed", pr: { number: 3 } });
    expect(rPlat.skipped[3]).toBe("gate-failed");
    expect(filesSpy).not.toHaveBeenCalled();

    // 4. Incomplete file listing (>3000 changed_files) does NOT falsely short-circuit as "train".
    const rHuge = await mq.run({ kind: "check_run.completed", pr: { number: 4 } });
    expect(rHuge.skipped[4]).toBe("files-incomplete");
  });

  it("refuses DIRECT_MERGE_RECORDS together with HAND_OFF_RECORDS_TO_TRAIN, and maps the flag", () => {
    const env = { CONTENT_REPO: "o/r", BROKER_FUNCTION_NAME: "b", AWS_REGION: "us-east-1" };
    expect(() => configFromEnv({ ...env, DIRECT_MERGE_RECORDS: "true", HAND_OFF_RECORDS_TO_TRAIN: "true" })).toThrow(/exclusive/);
    expect(configFromEnv({ ...env, HAND_OFF_RECORDS_TO_TRAIN: "true" }).handOffRecordsToTrain).toBe(true);
    expect(configFromEnv(env).handOffRecordsToTrain).toBeUndefined();
    expect(openPullsQuery(true, false, true)).toContain("changedFiles files(first: 5)");
    expect(openPullsQuery(true, false)).not.toContain("files(");
  });

  it("directMergeRecords handles secondary RateLimitedError gracefully during scans without crashing", async () => {
    const prs = [pr(1), pr(2), pr(3)];
    const { mq, deps } = setup(prs, { directMergeRecords: true, pageSize: 10 });
    let count = 0;
    deps.github.mergePullRequest = async () => {
      count++;
      if (count === 2) throw new RateLimitedError(60_000, "secondary");
      return "merged";
    };
    const r = await mq.run({ source: "aws.events", time: "2026-12-12T12:00:00Z" });
    expect(r.merged).toEqual([1]);
    expect(r.truncated).toBe(true);
  });
});
