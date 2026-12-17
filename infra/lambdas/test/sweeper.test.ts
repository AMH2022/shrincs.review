import { describe, expect, it } from "vitest";
import { bundle, emptyRepo, findingData, policy } from "../../../checker/test/fixtures.ts";
import { MAX_CHECK_RUN_PAGES, Sweeper, diffLabels, isTrustedMaintainerPull, makeHandler, protectedLabel, type SweepPullMetadata } from "../sweeper/handler.ts";
import { REQUIRED_ENV, configFromEnv } from "../sweeper/main.ts";
import type { SweepCheckRun, SweepDiscussion, SweepPull, SweeperDeps } from "../sweeper/ports.ts";
import { Clock } from "./dispatcher-fakes.ts";

const sha = (n: number) => String(n).padStart(40, "0");
const DAY = 86_400_000;

interface World {
  discussions: SweepDiscussion[];
  pulls: (SweepPull & Partial<SweepPullMetadata> & { mergeable?: boolean | null; checks?: SweepCheckRun[]; closed?: string })[];
  maintainers?: { id: number; login: string; since: string; reason: string; granted_by: string }[];
}

function gate(n: number, conclusion: string, startedDaysAgo: number, now: number): SweepCheckRun {
  return { id: n, head_sha: sha(n), status: "completed", conclusion, started_at: new Date(now - startedDaysAgo * DAY).toISOString(), app: { slug: "shrincs-review-bot" }, external_id: `pr:${n}` };
}

function setup(w: World, over: Partial<SweeperDeps["config"]> = {}) {
  const clock = new Clock();
  let state: string | undefined;
  const calls = { events: [] as Record<string, unknown>[], loads: 0 };
  const repo = emptyRepo({
    findings: [bundle(findingData("FND-000001", { claimed_severity: "high" }))],
    governance: { maintainers: w.maintainers ?? [], badges: [], exceptions: [], conflicts: [] },
  });
  const open = () => w.pulls.filter((p) => !p.closed);
  const deps: SweeperDeps = {
    config: { gateCheckName: "shrincs-gate", gateAppSlug: "shrincs-review-bot", findingsCategory: "findings", staleWarnDays: 3, staleCloseDays: 7, conflictCloseDays: 3, pageSize: 2, maxApiCalls: 500, ...over },
    github: {
      listPulls: async ({ page, per_page }) => open().slice((page - 1) * per_page, page * per_page).map((p) => structuredClone({
        number: p.number, draft: p.draft, head: p.head, labels: p.labels,
        ...(p.user !== undefined ? { user: p.user } : {}),
        ...(p.base !== undefined ? { base: p.base } : {}),
        ...(p.sameRepository !== undefined ? { sameRepository: p.sameRepository } : {}),
      })),
      getPull: async (n) => {
        const p = w.pulls.find((x) => x.number === n)!;
        return { mergeable: p.mergeable === undefined ? true : p.mergeable, mergeable_state: p.mergeable === false ? "dirty" : "clean" };
      },
      listCheckRunsForRef: async (ref) => w.pulls.flatMap((p) => p.checks ?? []).filter((c) => c.head_sha === ref),
      addLabels: async (n, ls) => void w.pulls.find((x) => x.number === n)!.labels.push(...ls.map((name) => ({ name }))),
      removeLabel: async (n, l) => {
        const p = w.pulls.find((x) => x.number === n)!;
        p.labels = p.labels.filter((x) => x.name !== l);
      },
      closePull: async (n, reason) => void (w.pulls.find((x) => x.number === n)!.closed = reason),
      listDiscussions: async ({ first, after }) => {
        const start = after ? Number(after) : 0;
        const nodes = w.discussions.slice(start, start + first).map((x) => structuredClone(x));
        return { nodes, endCursor: String(start + first), hasNextPage: start + first < w.discussions.length };
      },
      addLabelsToLabelable: async (id, ls) => void w.discussions.find((x) => x.id === id)!.labels.push(...ls),
      removeLabelsFromLabelable: async (id, ls) => {
        const d = w.discussions.find((x) => x.id === id)!;
        d.labels = d.labels.filter((l) => !ls.includes(l));
      },
    },
    loadMain: async () => {
      calls.loads++;
      return { sha: sha(999), repo, policy };
    },
    state: { getObject: async () => state, putObject: async (b) => void (state = b) },
    postEvent: async (e) => void calls.events.push(e),
    timeLeftMs: () => 600_000,
    now: clock.now,
    log: () => {},
  };
  return { deps, calls, clock, w, state: () => (state ? JSON.parse(state) : undefined) };
}

const pull = (n: number, ref: string, labels: string[] = [], extra: Partial<World["pulls"][number]> = {}) => ({ number: n, draft: false, head: { sha: sha(n), ref }, labels: labels.map((name) => ({ name })), ...extra });

describe("sweeper label rules", () => {
  it("never touches triage: or gate: labels", () => {
    expect(protectedLabel("triage:needs-info")).toBe(true);
    const d = diffLabels(["triage:area-x", "gate:ok-to-run", "state:accepted"], ["state:in-review", "triage:bogus"], () => true);
    expect(d).toEqual({ add: ["state:in-review"], remove: ["state:accepted"] });
  });
});

describe("sweeper", () => {
  it("corrects Discussion state:/sev: drift from derived state at main and leaves triage: alone", async () => {
    const { deps, w } = setup({
      discussions: [
        { id: "D1", number: 11, title: "FND-000001 sec: claim", labels: ["state:accepted", "sev:verified-critical", "triage:needs-expert"] },
        { id: "D2", number: 12, title: "QST-000001 a question", labels: ["state:accepted"] },
      ],
      pulls: [],
    });
    const r = await new Sweeper(deps).run();
    expect(r.done).toBe(true);
    expect(w.discussions[0]!.labels.sort()).toEqual(["sev:claimed-high", "state:in-review", "triage:needs-expert"].sort());
    expect(w.discussions[1]!.labels).toEqual(["state:accepted"]); // not a finding: untouched
  });

  it("sets kind: from the branch and keeps other namespaces", async () => {
    const { deps, w } = setup({ discussions: [], pulls: [pull(1, "t/TASK-000001/3/FND-000001", ["kind:review", "hygiene:content-flag", "triage:off-topic"]), pull(2, "t/TASK-000002/4", ["kind:proof"])] });
    await new Sweeper(deps).run();
    expect(w.pulls[0]!.labels.map((l) => l.name).sort()).toEqual(["hygiene:content-flag", "kind:finding", "triage:off-topic"]);
    expect(w.pulls[1]!.labels.map((l) => l.name)).toEqual(["kind:proof"]); // deliverable kind is not derivable here
  });

  it("warns after 3 days of failing checks and closes after 7 (§7.5), releasing the lease", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const { deps, w, calls } = setup({
      discussions: [],
      pulls: [
        pull(1, "t/TASK-000001/3/FND-000001", [], { checks: [gate(1, "failure", 4, now)] }),
        pull(2, "t/TASK-000001/5/FND-000002", [], { checks: [gate(2, "failure", 8, now)] }),
        pull(3, "r/REV-000001", ["hygiene:stale-warning"], { checks: [gate(3, "success", 9, now)] }),
      ],
    });
    const r = await new Sweeper(deps).run();
    expect(r.warned).toEqual([1]);
    expect(r.closed).toEqual([{ pr: 2, reason: "stale" }]);
    expect(w.pulls[1]!.closed).toBe("stale");
    expect(calls.events).toEqual([{ type: "pr.closed", pr: 2, reason: "stale", lease: "LSE-000005", lease_release: "time-exhausted" }]);
    expect(w.pulls[2]!.labels.map((l) => l.name)).toEqual(["kind:review"]); // passing again: warning removed
  });

  it("never marks or closes a PR whose gate fails only while it waits on approvals (issue 1131)", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const summary = (reasons: string) => ({ summary: "```\nstatus: failure\nreasons: " + reasons + "\nerrors: 0\nflags: 0\n```" });
    const { deps, w, calls } = setup({
      discussions: [],
      pulls: [
        pull(1, "p/new-task", [], { checks: [{ ...gate(1, "failure", 9, now), output: summary("approval-required") }] }),
        pull(2, "p/other-task", [], { checks: [{ ...gate(2, "failure", 9, now), output: summary("approval-required, schema") }] }),
        pull(3, "p/third-task", ["hygiene:stale-warning"], { checks: [{ ...gate(3, "failure", 4, now), output: summary("platform-approval-required, lease-unverified") }] }),
      ],
    });
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([{ pr: 2, reason: "stale" }]);
    expect(w.pulls[0]!.closed).toBeUndefined();
    expect(w.pulls[2]!.labels.map((l) => l.name)).toEqual(["kind:proposal"]); // the earlier warning is removed
    expect(calls.events.map((e) => e.pr)).toEqual([2]);
  });

  it("flags merge conflicts and closes them after 3 days, remembering since-when across days", async () => {
    const { deps, w, clock, state } = setup({ discussions: [], pulls: [pull(1, "p/new-task", [], { mergeable: false })] });
    await new Sweeper(deps).run();
    expect(w.pulls[0]!.labels.map((l) => l.name).sort()).toEqual(["hygiene:conflict", "kind:proposal"]);
    expect(state().conflict_since["1"]).toBe("2026-12-10T12:00:00.000Z");
    clock.advance(DAY);
    await new Sweeper(deps).run();
    expect(w.pulls[0]!.closed).toBeUndefined();
    clock.advance(2 * DAY);
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([{ pr: 1, reason: "conflict-unresolved" }]);
  });

  it("is idempotent within a day and resumes from its checkpoint when out of budget", async () => {
    const pulls = Array.from({ length: 5 }, (_, i) => pull(i + 1, `r/REV-00000${i + 1}`));
    const { deps, w, calls, state } = setup({ discussions: [], pulls }, { maxApiCalls: 6 });
    const a = await new Sweeper(deps).run();
    expect(a.done).toBe(false);
    expect(state().phase).toBe("prs");
    let runs = 1;
    while (!(await new Sweeper(deps).run()).done) if (++runs > 10) throw new Error("no progress");
    expect(w.pulls.every((p) => p.labels.some((l) => l.name === "kind:review"))).toBe(true);
    expect(calls.loads).toBe(1); // derived state was loaded once: the discussion phase finished in run 1
    const again = await new Sweeper(deps).run();
    expect(again).toMatchObject({ done: true, calls: 0 });
  });

  it("checkpoints a failed label removal before rejecting with the original error and stops before close", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const { deps, w, state, calls } = setup({ discussions: [], pulls: [
      pull(1, "p/first", ["kind:review"], { mergeable: false, checks: [gate(1, "failure", 8, now)] }),
      pull(2, "p/second"),
    ] });
    const failure = new Error("remove failed");
    deps.github.removeLabel = async () => { throw failure; };
    await expect(new Sweeper(deps).run()).rejects.toBe(failure);
    expect(state()).toMatchObject({ phase: "prs", cursor: "1", conflict_since: { "1": new Date(now).toISOString() } });
    expect(w.pulls[0]!.labels.map((l) => l.name)).toEqual(["kind:review", "kind:proposal", "hygiene:conflict"]);
    expect(w.pulls[0]!.closed).toBeUndefined();
    expect(calls.events).toEqual([]);
    expect(w.pulls[1]!.labels).toEqual([]);
  });

  it("pages through every gate run on the head, counting each page as a call, and bounds the listing", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    // 150 failing runs, newest first as GitHub lists them: the first page holds only the last hours' re-evaluations.
    const runs = Array.from({ length: 150 }, (_, i) => ({ ...gate(1, "failure", i < 100 ? 0.1 : 8, now), id: 1000 - i }));
    const { deps, w } = setup({ discussions: [], pulls: [pull(1, "p/first", ["hygiene:stale-warning"])] });
    const pages: { page: number; per_page: number }[] = [];
    deps.github.listCheckRunsForRef = async (_ref, q) => {
      pages.push({ page: q.page, per_page: q.per_page });
      return runs.slice((q.page - 1) * q.per_page, q.page * q.per_page);
    };
    const r = await new Sweeper(deps).run();
    expect(pages).toEqual([{ page: 1, per_page: 100 }, { page: 2, per_page: 100 }]);
    expect(r).toMatchObject({ calls: 8, closed: [{ pr: 1, reason: "stale" }] }); // discussions, pulls, 2 check pages, getPull, 2 label writes, close
    expect(w.pulls[0]!.closed).toBe("stale");

    // An endless listing stops after MAX_CHECK_RUN_PAGES and logs it; the age then counts from the oldest run read.
    const endless = setup({ discussions: [], pulls: [pull(2, "p/second")] });
    const logged: [string, Record<string, unknown> | undefined][] = [];
    endless.deps.log = (m, d) => void logged.push([m, d]);
    endless.deps.github.listCheckRunsForRef = async () => Array.from({ length: 100 }, () => ({ ...gate(2, "failure", 0.1, now) }));
    const e = await new Sweeper(endless.deps).run();
    expect(e.closed).toEqual([]);
    expect(e.calls).toBe(2 + MAX_CHECK_RUN_PAGES + 2); // discussions, pulls, the bounded check pages, getPull, addLabels (kind)
    expect(logged).toEqual([["sweeper.check_runs_truncated", { pr: 2, head_sha: sha(2), pages: MAX_CHECK_RUN_PAGES, runs: 100 * MAX_CHECK_RUN_PAGES }]]);
  });

  it("counts the age from the current failing streak, not from an earlier run that passed or only waited", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const waiting = { summary: "```\nstatus: failure\nreasons: approval-required\nerrors: 0\nflags: 0\n```" };
    const at = (n: number, id: number, conclusion: string, daysAgo: number, output?: { summary: string }) => ({ ...gate(n, conclusion, daysAgo, now), id, ...(output ? { output } : {}) });
    const { deps, w } = setup({
      discussions: [],
      pulls: [
        // Passed 10 days ago, red for the last hour: new failing work, left alone.
        pull(1, "p/first", [], { checks: [at(1, 10, "success", 10), at(1, 11, "failure", 1 / 24)] }),
        // Passed 10 days ago, red for 4 days: warned, not closed.
        pull(2, "p/second", [], { checks: [at(2, 20, "success", 10), at(2, 21, "failure", 4), at(2, 22, "failure", 1 / 24)] }),
        // Waited on approvals for 10 days, red on its own for an hour: left alone.
        pull(3, "p/third", [], { checks: [at(3, 30, "failure", 10, waiting), at(3, 31, "failure", 1 / 24)] }),
        // Red 12 days ago, passed 9 days ago, red again for 5 days: only the current streak counts, warned.
        pull(4, "p/fourth", [], { checks: [at(4, 40, "failure", 12), at(4, 41, "success", 9), at(4, 42, "failure", 5), at(4, 43, "failure", 0.5)] }),
      ],
    }, { pageSize: 10 });
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([]);
    expect(r.warned).toEqual([2, 4]);
    expect(w.pulls.map((p) => p.labels.map((l) => l.name).includes("hygiene:stale-warning"))).toEqual([false, true, false, true]);
  });

  it("never closes as stale on a truncated run listing, but still warns", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const { deps, w } = setup({ discussions: [], pulls: [pull(1, "p/first")] });
    deps.log = () => {};
    deps.github.listCheckRunsForRef = async (_ref, q) => Array.from({ length: 100 }, (_, i) => ({ ...gate(1, "failure", 9, now), id: 10_000 - (q.page - 1) * 100 - i }));
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([]);
    expect(r.warned).toEqual([1]);
    expect(w.pulls[0]!.closed).toBeUndefined();
  });

  it("rechecks the deadline before closing and resumes from the same page", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const { deps, w, state, calls } = setup({ discussions: [], pulls: [
      pull(1, "p/first", [], { checks: [gate(1, "failure", 8, now)] }),
    ] });
    deps.timeLeftMs = () => w.pulls[0]!.labels.length ? 19_999 : 20_000;
    expect(await new Sweeper(deps).run()).toMatchObject({ done: false, calls: 5, relabelled: 1, closed: [] });
    expect(state()).toMatchObject({ phase: "prs", cursor: "1" });
    expect(w.pulls[0]!.closed).toBeUndefined();
    expect(calls.events).toEqual([]);
    deps.timeLeftMs = () => 600_000;
    expect(await new Sweeper(deps).run()).toMatchObject({ done: true, relabelled: 0, closed: [{ pr: 1, reason: "stale" }] });
    expect(calls.events).toHaveLength(1);
  });

  it("stops before the Lambda deadline", async () => {
    const { deps } = setup({ discussions: [], pulls: [pull(1, "r/REV-000001")] });
    deps.timeLeftMs = () => 5_000;
    const r = await makeHandler(deps)();
    expect(r).toMatchObject({ done: false, calls: 0 });
  });

  it("main parses configuration", async () => {
    const req = Object.fromEntries(REQUIRED_ENV.map((k) => [k, "x"]));
    expect(configFromEnv(req)).toMatchObject({ staleWarnDays: 3, staleCloseDays: 7, checkpointKey: "sweeper/state.json" });
    expect(configFromEnv({ ...req, STALE_WARN_DAYS: "0.25", STALE_CLOSE_DAYS: "0.5", CONFLICT_CLOSE_DAYS: "0.25", RESWEEP_INTERVAL_MINUTES: "45" })).toMatchObject({
      staleWarnDays: 0.25, staleCloseDays: 0.5, conflictCloseDays: 0.25, resweepIntervalMinutes: 45,
    });
  });

  it("supports hourly PR re-sweeps within the same UTC day while exempting limit-open-prs, drafts and trusted maintainer m/ PRs from close", async () => {
    const start = Date.parse("2026-12-10T12:00:00Z");
    const summary = (reasons: string) => ({ summary: "```\nstatus: failure\nreasons: " + reasons + "\nerrors: 1\nflags: 0\n```" });
    const { deps, w, calls, clock } = setup({
      discussions: [],
      maintainers: [{ id: 100, login: "rob", since: "2026-01-01", reason: "founder", granted_by: "init" }],
      pulls: [
        pull(1, "t/TASK-000001/3/FND-000001", [], { checks: [{ ...gate(1, "failure", 1, start), output: summary("limit-open-prs") }] }),
        pull(2, "m/platform-change", [], { user: { id: 100, login: "rob" }, mergeable: false, checks: [{ ...gate(2, "failure", 1, start), output: summary("schema") }] }),
        pull(3, "t/TASK-000002/4", [], { draft: true, mergeable: false, checks: [{ ...gate(3, "failure", 1, start), output: summary("schema") }] }),
        pull(4, "t/TASK-000003/5", [], { checks: [{ ...gate(4, "failure", 1, start), output: summary("schema") }] }),
      ],
    }, { staleWarnDays: 0.25, staleCloseDays: 0.5, conflictCloseDays: 0.25, resweepIntervalMinutes: 45, pageSize: 10 });

    const r1 = await new Sweeper(deps).run();
    expect(r1.done).toBe(true);
    expect(r1.closed).toEqual([{ pr: 4, reason: "stale" }]);
    expect(w.pulls[0]!.closed).toBeUndefined();
    expect(w.pulls[1]!.closed).toBeUndefined();
    expect(w.pulls[2]!.closed).toBeUndefined();
    expect(calls.loads).toBe(1);

    // Within 45m cooldown: no-op.
    clock.advance(20 * 60_000);
    expect(await new Sweeper(deps).run()).toMatchObject({ done: true, calls: 0 });

    // After 45m cooldown on the same UTC day: runs another PR pass without re-downloading Discussions.
    w.pulls.push(pull(5, "t/TASK-000004/6", [], { checks: [{ ...gate(5, "failure", 1, start), output: summary("naming") }] }));
    clock.advance(30 * 60_000);
    const r2 = await new Sweeper(deps).run();
    expect(r2.done).toBe(true);
    expect(r2.closed).toEqual([{ pr: 5, reason: "stale" }]);
    expect(calls.loads).toBe(1);
  });

  it("does not exempt untrusted fork PRs named m/* from staleness/conflict closure", async () => {
    const now = Date.parse("2026-12-10T12:00:00Z");
    const { deps, w } = setup({
      discussions: [],
      maintainers: [{ id: 100, login: "rob", since: "2026-01-01", reason: "founder", granted_by: "init" }],
      pulls: [
        // Fork PR named m/* by a non-maintainer -> closed as stale.
        pull(1, "m/spoofed-platform", [], {
          user: { id: 999, login: "mallory" },
          head: { sha: sha(1), ref: "m/spoofed-platform", repo: { full_name: "mallory/shrincs.review" } },
          base: { repo: { full_name: "shrincsnet/shrincs.review" } },
          checks: [gate(1, "failure", 8, now)],
        }),
        // Maintainer PR named m/* -> exempted.
        pull(2, "m/real-platform", [], {
          user: { id: 100, login: "rob" },
          head: { sha: sha(2), ref: "m/real-platform", repo: { full_name: "rob/shrincs.review" } },
          base: { repo: { full_name: "shrincsnet/shrincs.review" } },
          checks: [gate(2, "failure", 8, now)],
        }),
      ],
    });
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([{ pr: 1, reason: "stale" }]);
    expect(w.pulls[0]!.closed).toBe("stale");
    expect(w.pulls[1]!.closed).toBeUndefined();

    // Unit check for fallback when roster is empty: only same-repo m/* is exempted; fork m/* fails closed.
    const emptyRoster = { ids: new Set<number>(), logins: new Set<string>() };
    expect(isTrustedMaintainerPull({
      number: 10, draft: false, labels: [],
      head: { sha: sha(10), ref: "m/x", repo: { full_name: "shrincsnet/shrincs.review" } },
      base: { repo: { full_name: "shrincsnet/shrincs.review" } },
    }, emptyRoster)).toBe(true);
    expect(isTrustedMaintainerPull({
      number: 11, draft: false, labels: [],
      head: { sha: sha(11), ref: "m/x", repo: { full_name: "mallory/shrincs.review" } },
      base: { repo: { full_name: "shrincsnet/shrincs.review" } },
    }, emptyRoster)).toBe(false);
    expect(isTrustedMaintainerPull({
      number: 12, draft: false, labels: [],
      head: { sha: sha(12), ref: "m/x" },
    }, emptyRoster)).toBe(false);
  });
});

describe("sweeper reads only the PR's own gate runs", () => {
  it("ignores a newer waiting verdict that another PR on the same head commit received", async () => {
    const now = Date.parse("2026-12-11T12:00:00Z");
    const waiting = { ...gate(1, "failure", 0, now), id: 99, external_id: "pr:77", output: { summary: "reasons: platform-approval-required" } };
    const w: World = { discussions: [], pulls: [{ number: 1, draft: false, head: { sha: sha(1), ref: "t/TASK-000001/1" }, labels: [{ name: "hygiene:stale-warning" }], checks: [gate(1, "failure", 9, now), waiting] }] };
    const { deps } = setup(w);
    const r = await new Sweeper(deps).run();
    expect(r.closed).toEqual([{ pr: 1, reason: "stale" }]);
  });
});
