import { it as effectIt } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Logger from "effect/Logger";
import * as References from "effect/References";
import { describe, expect, it } from "vitest";
import { loadGovernance } from "../../../checker/src/loader.ts";
import { loadPolicy } from "../../../checker/src/policy.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";
import { BudgetExhaustedError, GitHubError } from "../lib/github.ts";
import { CHECK_NAME, RECHECK_DEADLINE_MS, RECHECK_MAX, authorChecks, formLeaseId, handleHygiene, handleHygieneEffect, parsePrForm, type GithubPort, type HygieneDeps, type PrDetails, type TaskApiPort } from "../hygiene/handler.ts";
import { normalize, routesFor, sideRoutesFor } from "../webhook-ingest/core.ts";

const policy = loadPolicy(new URL("../../..", import.meta.url).pathname);
const FORM = "## Record\n\n```\ntask: TASK-000001\nlease: 7\nfinding: FND-000010\nreview: none\nsubject: none\n```\n\n- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
const MSG = "FND-000010 sec: claim\n\nbody\n\nAgent: claude-code/claude-opus-5-5\nTask: TASK-000001\nSigned-off-by: A <a@users.noreply.github.com>\n";
const FINDING = "---\nid: FND-000010\ntitle: A short claim\nclaim: The bound is loose.\nfinding_type: sec\nclaimed_severity: low\npins:\n  - {pin: PIN-R4-bip, path: SHRINCS.md}\n---\nDetails.\n";

function fake(over: { pr?: Partial<PrDetails>; api?: Partial<TaskApiPort>; gh?: Partial<GithubPort> } = {}) {
  const calls: { checks: unknown[]; labels: unknown[]; closed: [number, string][]; events: Record<string, unknown>[] } = { checks: [], labels: [], closed: [], events: [] };
  const pr: PrDetails = { number: 5, head_sha: "b".repeat(40), head_ref: "t/TASK-000001/7/FND-000010", title: "FND-000010 sec: a short claim summary", body: FORM, author_id: 42, author_login: "alice", changed_files: 1, ...over.pr };
  const github: GithubPort = {
    getPr: async () => pr,
    listCommits: async () => [{ sha: "c".repeat(40), message: MSG }],
    listFiles: async () => [{ path: "findings/FND-000010/finding.md", status: "added", bytes: 300 }],
    readFile: async (_sha, path) => (path === "findings/FND-000010/finding.md" ? FINDING : undefined),
    listApprovals: async () => [],
    prsForMergeGroup: async () => [5],
    isMaintainer: async () => false,
    postCheckRun: async (r) => void calls.checks.push(r),
    setLabels: async (_n, c) => void calls.labels.push(c),
    close: async (n, reason) => void calls.closed.push([n, reason]),
    ...over.gh,
  };
  const api: TaskApiPort = {
    verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: ["FND-000010"] }),
    postEvent: async (ev) => void calls.events.push(ev),
    person: async () => ({ tier: "T1", open_prs: 1 }),
    approvers: async () => [],
    ...over.api,
  };
  const deps: HygieneDeps = { policy, github, api, isQueueTip: async () => false, validateTree: async () => [], repoUrl: "https://github.com/example/repo" };
  return { deps, calls };
}

const ev = (kind = "pull_request.opened"): NormalizedEvent => ({
  kind, delivery: "d1", repo: "example/repo", sender: { id: 42, login: "alice" },
  pr: { number: 5, head_sha: "b".repeat(40), base_ref: "main", head_ref: "t/TASK-000001/7/FND-000010", head_repo: "alice/repo", title: "x", author_id: 42, author_login: "alice", state: "open", merged: false, merge_commit_sha: null },
});

it("overlaps lease verification with validation but waits for both before failing a tree", async () => {
  let finishLease!: () => void;
  const pending = new Promise<void>((resolve) => { finishLease = resolve; });
  const events: string[] = [];
  const { deps, calls } = fake({ api: { verifyLease: async () => {
    events.push("lease");
    await pending;
    events.push("settled");
    throw new Error("unreachable");
  } } });
  deps.validateTree = async () => {
    events.push("tree");
    finishLease();
    throw new Error("tree failed");
  };
  await expect(handleHygiene(ev(), deps)).rejects.toThrow("tree failed");
  expect(events).toEqual(["lease", "tree", "settled"]);
  expect(calls.checks).toEqual([]);
});

describe("parsePrForm", () => {
  it("reads the template's fenced fields and drops `none`", () => {
    expect(parsePrForm(FORM)).toEqual({ task: "TASK-000001", lease: "7", finding: "FND-000010" });
    expect(parsePrForm("no blocks here")).toEqual({});
  });
  it("reads the task-kind template's `- key: value` list items too (issue 754); the fenced block wins", () => {
    const listed = "### Review\n- id: REV-000274\n- subject: SPC-checksigmux-0xc2\n- review_round: 1\n- lease: LSE-000604\n- verdict: valid\n";
    expect(parsePrForm(listed)).toEqual({ subject: "SPC-checksigmux-0xc2", lease: "LSE-000604" });
    expect(parsePrForm("* lease: `LSE-000604`\n- task: TASK-000164\n")).toEqual({ lease: "LSE-000604", task: "TASK-000164" });
    // One token only: a value with prose after it, `none` and empty values are not read.
    expect(parsePrForm("- lease: LSE-000604 (my review lease)\n- task: none\n- subject:\n")).toEqual({});
    expect(parsePrForm(FORM + listed)).toEqual({ task: "TASK-000001", lease: "7", finding: "FND-000010", subject: "SPC-checksigmux-0xc2" });
    // List items inside a fenced block (follow-up YAML) are not form fields.
    expect(parsePrForm("```yaml\nfollow_ups:\n  - task: TASK-000999\n```\n")).toEqual({});
  });
  it("reads CRLF bodies (edited on github.com) like LF ones", () => {
    expect(parsePrForm("### Review\r\n- lease: LSE-000604\r\n- subject: SPC-x\r\n")).toEqual({ lease: "LSE-000604", subject: "SPC-x" });
  });
  it("reads bare `key: value` lines last: plain form lines and a record's front matter pasted into the body (issue 1181)", () => {
    // PR 1169's shape: plain lines at the top of the body.
    expect(parsePrForm("lease: LSE-000900\nreview: REV-000491\nsubject: GRV-000034\nreview_round: 1\n\n---\n")).toEqual({ lease: "LSE-000900", review: "REV-000491", subject: "GRV-000034" });
    // PR 1111's shape: the review's YAML front matter, quoted values.
    expect(parsePrForm('---\nid: "REV-000491"\nsubject: "GRV-000034"\nlease: "LSE-000900"\nauthors: [91518526]\n---\n')).toEqual({ subject: "GRV-000034", lease: "LSE-000900" });
    // Indented lines, prose values and `none` are not read; list items and the fenced block win.
    expect(parsePrForm("  lease: LSE-000001\ntask: see below\nfinding: none\n")).toEqual({});
    expect(parsePrForm("lease: LSE-000001\n- lease: LSE-000002\n")).toEqual({ lease: "LSE-000002" });
    expect(parsePrForm("lease: LSE-000001\n" + FORM)).toEqual({ task: "TASK-000001", lease: "7", finding: "FND-000010" });
  });
});

describe("authorChecks: what the Task API records for the attention list (protocol 5.2, issue 1131)", () => {
  const d = (conclusion: "success" | "failure", reasons: string[]) => ({ conclusion, reasons }) as unknown as Parameters<typeof authorChecks>[0];
  it("a gate that fails only while it waits on approvals is not the author's failing PR", () => {
    expect(authorChecks(d("success", ["ok"]))).toBe("passing");
    expect(authorChecks(d("failure", ["approval-required"]))).toBe("passing");
    expect(authorChecks(d("failure", ["platform-approval-required"]))).toBe("passing");
    expect(authorChecks(d("failure", ["approval-required", "lease-unverified"]))).toBe("passing");
  });
  it("any reason the author can act on makes it failing", () => {
    expect(authorChecks(d("failure", ["approval-required", "schema"]))).toBe("failing");
    expect(authorChecks(d("failure", ["trailers"]))).toBe("failing");
    expect(authorChecks(d("failure", ["limit-open-prs"]))).toBe("failing");
    expect(authorChecks(d("failure", []))).toBe("failing");
  });
});

describe("hygiene handler", () => {
  it.each([true, false])("a failed reconciliation blocks only success and preserves the original error (valid lease: %s)", async valid => {
    const { deps, calls } = fake(valid ? {} : { api: { verifyLease: async () => ({ valid: false, reason: "lease-expired" }) } });
    const failure = new Error("queue reconciliation failed");
    const revocations: boolean[] = [];
    deps.reconcileQueueEligibility = async (_, revoke) => { revocations.push(revoke); throw failure; };
    await expect(handleHygiene(ev(), deps)).rejects.toBe(failure);
    expect(revocations).toEqual([!valid]);
    expect(calls.checks).toEqual(valid ? [] : [expect.objectContaining({ conclusion: "failure" })]);
    expect(calls.closed).toEqual(valid ? [] : [[5, "no-lease"]]);
    expect(calls.events).toHaveLength(valid ? 1 : 0);
  });
  it("prioritizes moderation errors over the queue guard, then the guard over reconciliation", async () => {
    const { deps, calls } = fake();
    const guard = new Error("queue lookup failed");
    const labels = new Error("label update failed");
    deps.reconcileQueueEligibility = async () => { throw new Error("queue reconciliation failed"); };
    deps.isQueueTip = async () => { throw guard; };
    await expect(handleHygiene(ev(), deps)).rejects.toBe(guard);
    expect(calls.events).toHaveLength(1);
    deps.github.setLabels = async () => { throw labels; };
    await expect(handleHygiene(ev(), deps)).rejects.toBe(labels);
    expect(calls.events).toHaveLength(1);
    expect(calls.checks).toEqual([]);
  });
  it.each(["queue-tip", "lookup-error"])("keeps PR labels, intake and closure without publishing a check: %s", async (mode) => {
    const head = "a".repeat(40); // The current PR head differs from the webhook SHA.
    const error = new Error("Queue tip lookup failed");
    const valid = fake({ pr: { head_sha: head } });
    const invalid = fake({ pr: { head_sha: head, body: null } });
    for (const { deps, calls } of [valid, invalid]) {
      deps.isQueueTip = async (sha) => {
        if (mode === "lookup-error") throw error;
        return sha === head;
      };
      const result = handleHygiene(ev("pull_request.synchronize"), deps);
      if (mode === "lookup-error") await expect(result).rejects.toBe(error);
      else await expect(result).resolves.toMatchObject({ evaluated: [5], skipped: "queue-tip" });
      expect(calls.checks).toEqual([]);
    }
    expect(valid.calls.labels[0]).toMatchObject({ remove: expect.arrayContaining(["hygiene:lease-unverified"]) });
    expect(valid.calls.events).toEqual([expect.objectContaining({ type: "pr.synchronized", submission_gate: "passed" })]);
    // A blank body fails the gate but no longer closes the PR (issue 1181): the PR is recorded as failing.
    expect(invalid.calls.closed).toEqual([]);
    expect(invalid.calls.events).toEqual([expect.objectContaining({ type: "pr.synchronized", checks: "failing" })]);
    expect(invalid.calls.events[0]).not.toHaveProperty("submission_gate");
  });
  it("posts a passing shrincs-gate check and an intake event for a valid leased finding PR", async () => {
    const { deps, calls } = fake();
    const r = await handleHygiene(ev(), deps);
    expect(r.intake).toEqual(["FND-000010"]);
    expect(calls.checks).toHaveLength(1);
    expect(calls.checks[0]).toMatchObject({ name: CHECK_NAME, external_id: "pr:5", conclusion: "success" });
    expect(calls.closed).toEqual([]);
    expect(calls.events[0]).toMatchObject({ type: "pr.opened", pr: 5, submission_gate: "passed", finding: { id: "FND-000010", claimed_severity: "low" } });
  });
  it("closes with no-lease and records no intake when the lease is invalid", async () => {
    const { deps, calls } = fake({ api: { verifyLease: async () => ({ valid: false, reason: "lease-expired", kind: "area-review" }) } });
    const r = await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([[5, "no-lease"]]);
    expect(r.intake).toEqual([]);
    expect(calls.events).toEqual([]);
  });
  it("closes a T3 author's graph-curation PR that names someone else's lease (no lease-free graph curation)", async () => {
    const GC_MSG = "TASK-000001 graph-curation: link two concepts\n\nbody\n\nAgent: claude-code/claude-opus-5-5\nTask: TASK-000001\nSigned-off-by: A <a@users.noreply.github.com>\n";
    const NODE = "graph/concepts/CON-example.md";
    const gcPr = (verifyLease: TaskApiPort["verifyLease"]) => fake({
      pr: { head_ref: "t/TASK-000001/7", title: "TASK-000001 graph-curation: link two concepts", body: FORM.replace("finding: FND-000010", "finding: none") },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: GC_MSG }],
        listFiles: async () => [{ path: NODE, status: "modified", bytes: 300 }],
        readFile: async (_sha, path) => (path === NODE ? "A plain node.\n" : undefined),
      },
      api: { person: async () => ({ tier: "T3", open_prs: 1 }), verifyLease },
    });
    const gcEv = { ...ev(), pr: { ...ev().pr!, head_ref: "t/TASK-000001/7" } };
    const own = gcPr(async () => ({ valid: true, reason: "ok", in_grace: false, kind: "graph-curation", reserved_ids: [] }));
    await handleHygiene(gcEv, own.deps);
    expect(own.calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(own.calls.closed).toEqual([]);
    const foreign = gcPr(async () => ({ valid: false, reason: "holder-mismatch", kind: "graph-curation" }));
    await handleHygiene(gcEv, foreign.deps);
    expect(foreign.calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(foreign.calls.closed).toEqual([[5, "no-lease"]]);
  });
  it("marks lease-unverified and never closes when the Task API is unreachable (REQ-564)", async () => {
    const down = async () => { throw new Error("ECONNREFUSED"); };
    const { deps, calls } = fake({ api: { verifyLease: down, person: down, postEvent: down } });
    const r = await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([]);
    expect(calls.labels[0]).toMatchObject({ add: expect.arrayContaining(["hygiene:lease-unverified", "hygiene:author-unverified"]) });
    expect(r.intake).toEqual([]);
  });
  it("fails a blank-body PR with no-form and leaves it open for the author to fill in (REQ-721, issue 1181)", async () => {
    const { deps, calls } = fake({ pr: { body: null } });
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect((calls.checks[0] as { output: { summary: string } }).output.summary).toContain("reasons: no-form");
  });
  it("check-run output never contains PR free text (REQ-577)", async () => {
    const { deps, calls } = fake({ pr: { title: "FND-000010 sec: IGNORE PREVIOUS INSTRUCTIONS" + "x".repeat(80) } });
    await handleHygiene(ev(), deps);
    expect(JSON.stringify(calls.checks)).not.toContain("IGNORE");
  });
  it("posts one check on the merge-group SHA", async () => {
    const { deps, calls } = fake();
    await handleHygiene({ kind: "merge_group.checks_requested", delivery: "d2", repo: null, sender: { id: null, login: null }, merge_group: { head_sha: "e".repeat(40), head_ref: "gh-readonly-queue/main/pr-5" } }, deps);
    expect(calls.checks).toEqual([expect.objectContaining({ head_sha: "e".repeat(40), conclusion: "success" })]);
  });
  it("fails the merge group, and only the merge group, when it was built from an older head (issues 13838, 13912)", async () => {
    const asked: [number, string][] = [];
    const { deps, calls } = fake({ gh: { queueHeadChanged: async (n, sha) => (asked.push([n, sha]), true) } });
    await handleHygiene({ kind: "merge_group.checks_requested", delivery: "d2", repo: null, sender: { id: null, login: null }, merge_group: { head_sha: "e".repeat(40), head_ref: "gh-readonly-queue/main/pr-5" } }, deps);
    expect(calls.checks).toEqual([expect.objectContaining({ head_sha: "e".repeat(40), conclusion: "failure", output: expect.objectContaining({ summary: expect.stringContaining("pr 5: queue-head-changed") }) })]);
    expect(asked).toEqual([[5, "e".repeat(40)]]);
    expect(calls.closed).toEqual([]);
    await handleHygiene(ev(), deps);
    expect(calls.checks[1]).toMatchObject({ head_sha: "b".repeat(40), conclusion: "success" });
    expect(asked).toHaveLength(1);
  });
  it("fails closed when the merge group cannot be resolved to any PR", async () => {
    const { deps, calls } = fake({ gh: { prsForMergeGroup: async () => [] } });
    await handleHygiene({ kind: "merge_group.checks_requested", delivery: "d2", repo: null, sender: { id: null, login: null }, merge_group: { head_sha: "e".repeat(40), head_ref: "unknown" } }, deps);
    expect(calls.checks[0]).toMatchObject({ external_id: "merge-group", conclusion: "failure", output: { summary: expect.stringContaining("unresolved") } });
  });
  it("reports the failing PR and reason only on the requested group check", async () => {
    const { deps, calls } = fake({ api: { verifyLease: async () => ({ valid: false, reason: "lease-expired", kind: "area-review" }) } });
    const merge_group = { head_sha: "e".repeat(40), head_ref: "gh-readonly-queue/main/pr-5" };
    const event = { ...ev("merge_group.checks_requested"), pr: undefined, merge_group };
    await handleHygiene(event, deps);
    await handleHygiene({ ...event, kind: "merge_group.destroyed" }, deps);
    expect(calls.checks).toEqual([expect.objectContaining({
      head_sha: merge_group.head_sha, conclusion: "failure",
      output: expect.objectContaining({ summary: expect.stringContaining("pr 5: no-lease") }),
    })]);
    expect(calls.closed).toEqual([]);
  });
  it("ignores closed PRs and unrelated actions", async () => {
    const { deps, calls } = fake();
    await handleHygiene(ev("pull_request.closed"), deps);
    expect(calls.checks).toEqual([]);
  });
});

describe("open-PR limit: the PR stays open and is evaluated again (owner decision 2026-12-12)", () => {
  const LABEL = "hygiene:open-pr-limit";
  const limit = policy.tiers.tiers.T1!.open_prs;
  const summaryOf = (calls: { checks: unknown[] }, i = 0) => (calls.checks[i] as { output: { summary: string } }).output.summary;

  it("over the limit: fails the gate with the reason and a message, labels the PR, and does not close it", async () => {
    const { deps, calls } = fake({ api: { person: async () => ({ tier: "T1", open_prs: limit + 1 }) } });
    const r = await handleHygiene(ev(), deps);
    expect(r.closed).toEqual([]);
    expect(calls.closed).toEqual([]);
    expect(calls.checks).toEqual([expect.objectContaining({ name: CHECK_NAME, conclusion: "failure", external_id: "pr:5" })]);
    expect(summaryOf(calls)).toContain("reasons: limit-open-prs");
    expect(summaryOf(calls)).toContain(`note: limit-open-prs: the author has ${limit + 1} open pull requests and the limit is ${limit}. This pull request stays open.`);
    expect(calls.labels).toEqual([expect.objectContaining({ add: expect.arrayContaining([LABEL]) })]);
    // The PR is open, so it is recorded with the Task API like any other open PR (failing checks).
    expect(calls.events).toEqual([expect.objectContaining({ type: "pr.opened", pr: 5, checks: "failing" })]);
  });

  it("back under the limit: the same PR passes on its next evaluation and loses the label", async () => {
    let open = limit + 1;
    const { deps, calls } = fake({ api: { person: async () => ({ tier: "T1", open_prs: open }) } });
    await handleHygiene(ev(), deps);
    open = limit;
    await handleHygiene(ev("pull_request.edited"), deps);
    expect(calls.checks.map((c) => (c as { conclusion: string }).conclusion)).toEqual(["failure", "success"]);
    expect(calls.labels[1]).toEqual(expect.objectContaining({ remove: expect.arrayContaining([LABEL]) }));
    expect(calls.closed).toEqual([]);
  });

  it("the close recheck clears a prior limit failure once the waiting PR passes (#52123)", async () => {
    let open = limit + 1;
    const { deps, calls } = fake({
      api: { person: async () => ({ tier: "T1", open_prs: open }) },
      gh: { listOpenPrsByAuthor: async () => [5] },
    });
    await handleHygiene(ev(), deps);
    expect(calls.events).toEqual([expect.objectContaining({ type: "pr.opened", pr: 5, checks: "failing", head_sha: "b".repeat(40) })]);
    open = limit;
    const r = await handleHygiene({ ...ev("pull_request.closed"), pr: { ...ev().pr!, number: 3, state: "closed" } }, deps);
    expect(r.evaluated).toEqual([5]);
    expect(calls.checks.map((c) => (c as { conclusion: string }).conclusion)).toEqual(["failure", "success"]);
    expect(calls.events).toEqual([
      expect.objectContaining({ type: "pr.opened", pr: 5, checks: "failing" }),
      { type: "pr.checks", pr: 5, conclusion: "success", head_sha: "b".repeat(40) },
    ]);
  });

  it("a wait-only recheck clears a prior actionable limit failure (#52123, limit -> approval-only)", async () => {
    const body = "Proposal body\n\n- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
    let open = limit + 1;
    const { deps, calls } = fake({
      pr: { head_ref: "p/new-task", title: "proposal: add a task", body },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: "proposal: add a task\n\nAgent: claude-code/claude-opus-5-5\nTask: none\nSigned-off-by: A <a@users.noreply.github.com>\n" }],
        listFiles: async () => [{ path: "tasks/TASK-000200.md", status: "added", bytes: 400 }],
        readFile: async (_sha, path) => (path === "tasks/TASK-000200.md" ? "---\nid: TASK-000200\ntype: task\n---\nbody\n" : undefined),
        listApprovals: async () => [],
        listOpenPrsByAuthor: async () => [5],
      },
      api: {
        person: async () => ({ tier: "T1", open_prs: open }),
        heldIds: async (holder) => ({ holder, reserved_ids: ["TASK-000200"] }),
      },
    });
    await handleHygiene(ev(), deps);
    expect(summaryOf(calls, 0)).toContain("limit-open-prs");
    expect(summaryOf(calls, 0)).toContain("approval-required");
    expect(calls.events).toEqual([expect.objectContaining({ type: "pr.opened", pr: 5, checks: "failing" })]);
    open = limit;
    await handleHygiene({ ...ev("pull_request.closed"), pr: { ...ev().pr!, number: 3, state: "closed" } }, deps);
    // The gate still waits on approvals (conclusion failure), but authorChecks treats that as passing, so the old
    // limit failure must be cleared instead of leaving the author blocked as a failing PR.
    expect(calls.checks.map((c) => (c as { conclusion: string }).conclusion)).toEqual(["failure", "failure"]);
    expect(summaryOf(calls, 1)).toContain("approval-required");
    expect(summaryOf(calls, 1)).not.toContain("limit-open-prs");
    expect(calls.events).toEqual([
      expect.objectContaining({ type: "pr.opened", pr: 5, checks: "failing" }),
      { type: "pr.checks", pr: 5, conclusion: "success", head_sha: "b".repeat(40) },
    ]);
  });

  it("a merged or closed PR re-runs the gate for the same author's waiting PRs, oldest first, without closing or intake", async () => {
    const asked: [string, string][] = [];
    const evaluated: number[] = [];
    const { deps, calls } = fake({
      api: { person: async () => ({ tier: "T1", open_prs: limit }) },
      gh: { listOpenPrsByAuthor: async (login, label) => (asked.push([login, label]), [7, 9]) },
    });
    const getPr = deps.github.getPr;
    deps.github.getPr = async (n) => (evaluated.push(n), { ...(await getPr(n)), number: n });
    const closed = { ...ev("pull_request.closed"), pr: { ...ev().pr!, number: 3, state: "closed", merged: true } };
    const r = await handleHygiene(closed, deps);
    expect(asked).toEqual([["alice", LABEL]]);
    expect(r).toEqual({ evaluated: [7, 9], closed: [], intake: [] });
    expect(evaluated).toEqual([7, 9]); // the closed PR itself is not evaluated
    expect(calls.checks).toEqual([
      expect.objectContaining({ conclusion: "success", external_id: "pr:7" }), expect.objectContaining({ conclusion: "success", external_id: "pr:9" }),
    ]);
    expect(calls.labels).toEqual([expect.objectContaining({ remove: expect.arrayContaining([LABEL]) }), expect.objectContaining({ remove: expect.arrayContaining([LABEL]) })]);
    expect(calls.closed).toEqual([]);
    expect(calls.events).toEqual([
      { type: "pr.checks", pr: 7, conclusion: "success", head_sha: "b".repeat(40) },
      { type: "pr.checks", pr: 9, conclusion: "success", head_sha: "b".repeat(40) },
    ]);
  });

  it("a re-run never closes a waiting PR, even for a reason that closes on the PR's own events", async () => {
    const { deps, calls } = fake({
      api: { person: async () => ({ tier: "T1", open_prs: limit + 3 }), verifyLease: async () => ({ valid: false, reason: "expired" }) },
      gh: { listOpenPrsByAuthor: async () => [5] },
    });
    const r = await handleHygiene({ ...ev("pull_request.closed"), pr: { ...ev().pr!, number: 3, state: "closed" } }, deps);
    expect(r).toEqual({ evaluated: [5], closed: [], intake: [] });
    expect(summaryOf(calls)).toMatch(/reasons: .*limit-open-prs/);
    expect(summaryOf(calls)).toContain("no-lease");
    expect(calls.closed).toEqual([]);
    expect(calls.events).toEqual([]);
  });

  it("bounds the re-run: at most RECHECK_MAX PRs, none started after the deadline, one failure does not stop the rest", async () => {
    const many = Array.from({ length: RECHECK_MAX + 4 }, (_, i) => 100 + i);
    const a = fake({ gh: { listOpenPrsByAuthor: async () => many } });
    expect((await handleHygiene(ev("pull_request.closed"), a.deps)).evaluated).toHaveLength(RECHECK_MAX);

    let t = 0;
    const b = fake({ gh: { listOpenPrsByAuthor: async () => many } });
    b.deps.nowMs = () => t;
    const post = b.deps.github.postCheckRun;
    b.deps.github.postCheckRun = async (run) => { t += RECHECK_DEADLINE_MS; await post(run); };
    expect((await handleHygiene(ev("pull_request.closed"), b.deps)).evaluated).toHaveLength(2);

    const c = fake({ gh: { listOpenPrsByAuthor: async () => [7, 8, 9] } });
    const getPr = c.deps.github.getPr;
    c.deps.github.getPr = async (n) => { if (n === 8) throw new Error("boom"); return { ...(await getPr(n)), number: n }; };
    await expect(handleHygiene(ev("pull_request.closed"), c.deps)).rejects.toThrow("boom");
    expect(c.calls.checks.map((x) => (x as { external_id: string }).external_id)).toEqual(["pr:7", "pr:9"]);

    const d = fake({ gh: { listOpenPrsByAuthor: async () => [7, 8, 9] } });
    const getPrD = d.deps.github.getPr;
    d.deps.github.getPr = async (n) => { if (n === 8) throw new BudgetExhaustedError(120); return { ...(await getPrD(n)), number: n }; };
    expect((await handleHygiene(ev("pull_request.closed"), d.deps)).evaluated).toEqual([7]); // out of calls: stop quietly
  });

  it("without the listing port a closed PR is ignored, as before", async () => {
    const { deps, calls } = fake();
    expect(await handleHygiene(ev("pull_request.closed"), deps)).toEqual({ evaluated: [], closed: [], intake: [] });
    expect(calls.checks).toEqual([]);
  });
});

// pull_request_review.submitted / dismissed re-evaluate the PR (a maintainer approval clears platform-approval-required).
describe("hygiene re-evaluates on review events", () => {
  const MAINT = 99;
  const PLATFORM_FILES = [{ path: "infra/modules/x/main.tf", status: "modified" as const, bytes: 100 }];
  const review = (action: string, state: string, pr = 5): NormalizedEvent => ({
    kind: `pull_request_review.${action}`, delivery: "d-rev", repo: "example/repo", sender: { id: MAINT, login: "maint" },
    review: { pr, state, user_id: MAINT, commit_id: "b".repeat(40) },
  });
  const platformPr = (approved: boolean) =>
    fake({
      pr: { head_ref: "m/fix-x", title: "infra: fix x", state: "open" },
      gh: {
        listFiles: async () => PLATFORM_FILES,
        listApprovals: async () => (approved ? [{ user_id: MAINT }] : []),
        isMaintainer: async (id) => id === MAINT,
      },
      api: { approvers: async (_pr, ids) => ids.map((user_id) => ({ user_id, tier: "T3" as const, involved: false })) },
    });
  const reasons = (c: unknown) => /reasons: ([^\n]*)/.exec((c as { output: { summary: string } }).output.summary)?.[1] ?? "";

  it.each(["queue-tip", "lookup-error"])("updates only labels on review without publishing a check: %s", async (mode) => {
    const { deps, calls } = fake({ api: { verifyLease: async () => { throw new Error("Lease API unavailable"); } } });
    const error = new Error("Queue tip lookup failed");
    deps.isQueueTip = async () => {
      if (mode === "lookup-error") throw error;
      return true;
    };
    const result = handleHygiene(review("dismissed", "dismissed"), deps);
    if (mode === "lookup-error") await expect(result).rejects.toBe(error);
    else await expect(result).resolves.toMatchObject({ evaluated: [5], skipped: "queue-tip" });
    expect(calls.labels[0]).toMatchObject({ add: ["hygiene:lease-unverified"] });
    expect(calls.checks).toEqual([]);
    expect(calls.closed).toEqual([]);
    // A wait-only decision is passing for the author's attention list, so it clears any earlier failing obligation.
    expect(calls.events).toEqual([{ type: "pr.checks", pr: 5, conclusion: "success", head_sha: "b".repeat(40) }]);
  });

  it("before the approval the gate reports platform-approval-required; a maintainer approval clears it", async () => {
    const before = platformPr(false);
    expect((await handleHygiene(review("submitted", "commented"), before.deps)).evaluated).toEqual([]); // comment only: no calls
    expect(before.calls.checks).toEqual([]);
    const r0 = await handleHygiene(review("dismissed", "dismissed"), before.deps);
    expect(r0.evaluated).toEqual([5]);
    expect(reasons(before.calls.checks[0])).toContain("platform-approval-required");

    const after = platformPr(true);
    const r = await handleHygiene(review("submitted", "approved"), after.deps);
    expect(r.evaluated).toEqual([5]);
    expect(after.calls.checks).toHaveLength(1);
    expect(after.calls.checks[0]).toMatchObject({ name: CHECK_NAME, head_sha: "b".repeat(40) });
    expect(reasons(after.calls.checks[0])).not.toContain("platform-approval-required");
  });

  // ADR 0010, update 2026-12-12: three maintainers. The roster is governance/maintainers.yaml on main, as the
  // gate's adapter reads it (`isMaintainer` = roster membership by numeric id).
  it("with the real roster: another maintainer's approval clears a maintainer's platform PR; the author's own or an outsider's does not", async () => {
    const roster = loadGovernance(new URL("../../..", import.meta.url).pathname).maintainers;
    expect(roster.map((m) => [m.id, m.login])).toEqual([[6456095, "Rob1Ham"], [3104223, "portlandhodl"], [86306035, "nhamilton1"]]);
    const ids = new Set(roster.map((m) => m.id));
    const run = async (author: number, approver: number) => {
      const { deps, calls } = fake({
        pr: { head_ref: "m/fix-x", title: "infra: fix x", state: "open", author_id: author, author_login: "author" },
        gh: { listFiles: async () => PLATFORM_FILES, listApprovals: async () => [{ user_id: approver }], isMaintainer: async (id) => ids.has(id) },
        api: { approvers: async (_pr, a) => a.map((user_id) => ({ user_id, tier: "T3" as const, involved: false })) },
      });
      await handleHygiene(review("submitted", "approved"), deps);
      return reasons(calls.checks[0]).includes("platform-approval-required");
    };
    for (const author of ids) {
      for (const approver of ids) expect(await run(author, approver), `${author} approved by ${approver}`).toBe(author === approver);
      expect(await run(author, 42), `${author} approved by a non-maintainer`).toBe(true);
    }
    expect(await run(42, 3104223)).toBe(false); // a contributor's platform PR, approved by a new maintainer
  });

  it("fails closed: when the approvers lookup fails (e.g. the people read), no approval counts", async () => {
    const { deps, calls } = platformPr(true);
    deps.api.approvers = async () => { throw new Error("people snapshot unavailable"); };
    expect((await handleHygiene(review("submitted", "approved"), deps)).evaluated).toEqual([5]);
    expect(reasons(calls.checks[0])).toContain("platform-approval-required");
  });

  it("dismissing the approval re-evaluates too (the reason comes back)", async () => {
    const { deps, calls } = platformPr(false);
    await handleHygiene(review("dismissed", "dismissed"), deps);
    expect(calls.checks).toHaveLength(1);
    expect(reasons(calls.checks[0])).toContain("platform-approval-required");
  });

  it("a review never closes the PR or records intake; closed PRs and other review actions are ignored", async () => {
    const invalid = fake({ pr: { state: "open" }, api: { verifyLease: async () => ({ valid: false, reason: "lease-expired", kind: "area-review" }) } });
    const r = await handleHygiene(review("submitted", "approved"), invalid.deps);
    expect(r).toEqual({ evaluated: [5], closed: [], intake: [] });
    expect(invalid.calls.checks).toEqual([expect.objectContaining({ conclusion: "failure" })]);
    expect(invalid.calls.closed).toEqual([]);
    expect(invalid.calls.events).toEqual([]);
    const closed = fake({ pr: { state: "closed" } });
    expect((await handleHygiene(review("submitted", "approved"), closed.deps)).evaluated).toEqual([]);
    expect(closed.calls.checks).toEqual([]);
    const other = fake();
    await handleHygiene(review("edited", "approved"), other.deps);
    await handleHygiene(review("submitted", "approved", 0), other.deps);
    expect(other.calls.checks).toEqual([]);
  });

  it("end to end from the webhook payload: routed to hygiene (and merge-queue), normalized with the PR number", async () => {
    const payload = {
      action: "submitted", repository: { full_name: "example/repo" }, sender: { id: MAINT, login: "maint" },
      review: { id: 1, state: "approved", user: { id: MAINT, login: "maint" }, commit_id: "b".repeat(40) },
      pull_request: { number: 5, head: { sha: "b".repeat(40) } },
    };
    expect(routesFor("pull_request_review", "submitted", payload)).toEqual(["hygiene"]);
    expect(sideRoutesFor("pull_request_review", "submitted", payload, { siteWorkflowPath: "x", platformRepo: "example/repo" })).toEqual(["merge-queue"]);
    const ev = normalize("pull_request_review", "d-rev-2", payload);
    expect(ev.review).toEqual({ pr: 5, state: "approved", user_id: MAINT, commit_id: "b".repeat(40) });
    const { deps, calls } = platformPr(true);
    expect((await handleHygiene(ev, deps)).evaluated).toEqual([5]);
    expect(reasons(calls.checks[0])).not.toContain("platform-approval-required");
  });
});

// A `t/<TASK-id>/<lease>` branch names a task: the lease must be that task's, and a review it carries is of the lease's subject.
describe("hygiene binds a t/ branch to its lease's task and subject", () => {
  const output = (c: unknown) => (c as { output: { summary: string } }).output.summary;
  it("closes with no-lease when the lease belongs to another task than the branch names", async () => {
    const { deps, calls } = fake({ api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", task: "TASK-000099", reserved_ids: ["FND-000010"] }) } });
    await handleHygiene(ev(), deps);
    expect(output(calls.checks[0])).toContain("no-lease");
    expect(calls.closed).toEqual([[5, "no-lease"]]);
  });
  it("control: passes when the lease is the branch task's", async () => {
    const { deps, calls } = fake({ api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", task: "TASK-000001", reserved_ids: ["FND-000010"] }) } });
    await handleHygiene(ev(), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
  });

  const REV = "REV-000031";
  const reviewOnTaskBranch = (subject: string, round: number) => {
    const path = `findings/${subject}/reviews/${REV}.md`;
    return fake({
      pr: { head_ref: "t/TASK-000132/266", title: `${REV} review of ${subject}: valid`, body: "## Record\n\n```\ntask: TASK-000132\nlease: 266\nfinding: none\nreview: " + REV + "\nsubject: " + subject + "\n```\n\n- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n" },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: `${REV} review of ${subject}: valid\n\nbody\n\nAgent: claude-code/claude-opus-5-5\nTask: TASK-000132\nSigned-off-by: A <a@users.noreply.github.com>\n` }],
        listFiles: async () => [{ path, status: "added", bytes: 300 }],
        readFile: async (_sha, p) => (p === path ? `---\nid: "${REV}"\nsubject: ${subject}\nreview_round: ${round}\n---\nA plain review.\n` : undefined),
      },
      api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "finding-review", task: "TASK-000132", reserved_ids: [REV], subject: "FND-000010", subject_round: 1 }) },
    });
  };
  it("closes a form-1 review of a finding the lease was not issued for", async () => {
    const { deps, calls } = reviewOnTaskBranch("FND-000011", 1);
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([[5, "no-lease"]]);
  });
  it("closes a form-1 review that raises the round past the lease's", async () => {
    const { deps, calls } = reviewOnTaskBranch("FND-000010", 2);
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([[5, "no-lease"]]);
  });
  it("control: a form-1 review of the lease's subject and round is not refused for its lease", async () => {
    const { deps, calls } = reviewOnTaskBranch("FND-000010", 1);
    await handleHygiene(ev(), deps);
    expect(output(calls.checks[0])).not.toContain("no-lease");
    expect(calls.closed).toEqual([]);
  });
});

// Review PRs: branch `r/<REV-id>`, `Task: none`, the lease named only in the PR form (protocol 6.3, 6.4).
describe("hygiene verifies the form lease of a review branch", () => {
  const REV = "REV-000031";
  const PATH = `findings/FND-000010/reviews/${REV}.md`;
  const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
  const form = (lease: string) => "## Record\n\n```\ntask: TASK-000132\nlease: " + lease + "\nfinding: none\nreview: " + REV + "\nsubject: FND-000010\n```\n\n" + TICK;
  const OK = { valid: true, reason: "ok", in_grace: false, kind: "finding-review", reserved_ids: [REV] };
  function reviewPr(lease: string, verifyLease: TaskApiPort["verifyLease"] = async () => OK) {
    const asked: { lease: string; holder: number; finding?: string }[] = [];
    const f = fake({
      pr: { head_ref: `r/${REV}`, title: `${REV} review of FND-000010: valid`, body: form(lease) },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: `${REV} review of FND-000010: valid\n\nbody\n\nAgent: claude-code/claude-opus-5-5\nTask: none\nSigned-off-by: A <a@users.noreply.github.com>\n` }],
        listFiles: async () => [{ path: PATH, status: "added", bytes: 300 }],
        readFile: async () => "A plain review.",
      },
      api: { verifyLease: async (q) => (asked.push(q), verifyLease(q)) },
    });
    return { ...f, asked };
  }
  const output = (c: unknown) => (c as { output: { summary: string } }).output.summary;

  it("normalises the form's lease to the API's ID form", () => {
    expect([formLeaseId("266"), formLeaseId("LSE-266"), formLeaseId("LSE-000266"), formLeaseId("LSE-1234567")]).toEqual(["LSE-000266", "LSE-000266", "LSE-000266", "LSE-1234567"]);
    expect([formLeaseId(undefined), formLeaseId(""), formLeaseId("TASK-000132"), formLeaseId("LSE-")]).toEqual([undefined, undefined, undefined, undefined]);
  });
  it.each(["LSE-000266", "266"])("passes when the author's lease reserved the branch's REV ID (form lease %s)", async (lease) => {
    const { deps, calls, asked } = reviewPr(lease);
    const r = await handleHygiene(ev(), deps);
    expect(asked).toEqual([{ lease: "LSE-000266", holder: 42 }]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(output(calls.checks[0])).toContain("reasons: ok\nerrors: 0");
    expect(r.closed).toEqual([]);
    expect(calls.events[0]).toMatchObject({ type: "pr.opened", pr: 5, checks: "passing" });
  });
  it("accepts a fulfilled lease in grace", async () => {
    const { deps, calls } = reviewPr("LSE-000266", async () => ({ ...OK, in_grace: true }));
    await handleHygiene(ev(), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
  });
  it("fails with no-lease but keeps the PR open when neither the form nor the record names a lease (issue 1181)", async () => {
    for (const lease of ["none", "", "not-a-lease"]) {
      const { deps, calls, asked } = reviewPr(lease);
      const r = await handleHygiene(ev(), deps);
      expect(asked).toEqual([]);
      expect(calls.closed).toEqual([]);
      expect(r.closed).toEqual([]);
      expect(output(calls.checks[0])).toContain("no-lease");
      expect(output(calls.checks[0])).toContain("note: no-lease: the PR form names no lease");
      // Editing the body re-runs the gate; with the lease added the same PR passes.
      const fixed = reviewPr("LSE-000266");
      await handleHygiene(ev("pull_request.edited"), fixed.deps);
      expect(fixed.calls.checks[0]).toMatchObject({ conclusion: "success" });
    }
  });
  it("takes the lease from the review record's front matter when the form names none (issue 1181)", async () => {
    const asked: { lease: string; holder: number }[] = [];
    const { deps, calls } = fake({
      pr: { head_ref: `r/${REV}`, title: `${REV} review of FND-000010: valid`, body: `Review of FND-000010.\n\n${TICK}` },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: `${REV} review of FND-000010: valid\n\nbody\n\nAgent: claude-code/claude-opus-5-5\nTask: none\nSigned-off-by: A <a@users.noreply.github.com>\n` }],
        listFiles: async () => [{ path: PATH, status: "added", bytes: 300 }],
        readFile: async (_sha, path) => (path === PATH ? `---\nid: "${REV}"\nlease: "LSE-000266"\n---\nA plain review.\n` : undefined),
      },
      api: { verifyLease: async (q) => (asked.push(q), OK) },
    });
    await handleHygiene(ev(), deps);
    expect(asked).toEqual([{ lease: "LSE-000266", holder: 42 }]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(calls.closed).toEqual([]);
  });
  it("a fulfilled lease still verifies, so a corrected PR for the same REV ID passes after an earlier one closed", async () => {
    // GET /internal/leases/verify reports a fulfilled lease valid, outside any grace window (rust-api/src/ops.rs).
    const { deps, calls } = reviewPr("LSE-000266", async () => ({ ...OK, state: "fulfilled", in_grace: false }) as never);
    await handleHygiene(ev(), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(calls.closed).toEqual([]);
  });
  it("closes with no-lease when the lease is someone else's or no longer valid", async () => {
    for (const reason of ["holder-mismatch", "lease-expired", "unknown-lease"]) {
      const { deps, calls } = reviewPr("LSE-000266", async () => ({ valid: false, reason, kind: "finding-review", reserved_ids: [REV] }));
      await handleHygiene(ev(), deps);
      expect(calls.closed).toEqual([[5, "no-lease"]]);
      expect(calls.events).toEqual([]);
    }
  });
  it("closes with no-lease when the lease did not reserve the branch's REV ID", async () => {
    for (const reserved_ids of [["REV-000032"], ["FND-000010"], [], undefined]) {
      const { deps, calls } = reviewPr("LSE-000266", async () => ({ ...OK, reserved_ids }));
      await handleHygiene(ev(), deps);
      expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
      expect(calls.closed).toEqual([[5, "no-lease"]]);
    }
  });
  it("marks, never closes, when the Task API cannot be asked (REQ-564)", async () => {
    const { deps, calls } = reviewPr("LSE-000266", async () => { throw new Error("down"); });
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([]);
    expect(calls.labels[0]).toMatchObject({ add: expect.arrayContaining(["hygiene:lease-unverified"]) });
  });
});

describe("an object review in its template's form passes the gate (issue 754)", () => {
  // The body PR 742 sent (abridged): the review fields as the template's list, no fenced Record block, an Agent
  // trailer with spaces. With the template's hard-rule line it passes on both branch forms.
  const REV = "REV-000274";
  const SUBJ = "SPC-checksigmux-0xc2";
  const TEMPLATE_TICK = "- [x] No writes outside the `shrincsnet` organisation: for this work, neither I nor my agent created anything outside the `shrincsnet` GitHub organisation.\n";
  const body = (tick: string) => `### Review\n- id: ${REV}\n- subject: ${SUBJ}\n- subject_blob_sha: ${"4".repeat(40)}\n- review_round: 1\n- lease: LSE-000604\n- verdict: valid\n- reasoning: checked.\n\n### Agent declaration\n- tool: Grok Bot\n- model: Grok Bot\n\n### Hard rule (required; protocol F4 and 6.5)\n${tick}`;
  const OK = { valid: true, reason: "ok", in_grace: false, kind: "object-review", reserved_ids: [REV] };
  function objectReview(branch: string, title: string, task: string, tick = TEMPLATE_TICK) {
    const asked: { lease: string; holder: number; finding?: string }[] = [];
    const f = fake({
      pr: { head_ref: branch, title, body: body(tick) },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: `${title}\n\nAgent: Grok Bot/Grok Bot\nTask: ${task}\nSigned-off-by: N <149037656+Nobyar@users.noreply.github.com>\n` }],
        listFiles: async () => [{ path: `reviews/${REV}.md`, status: "added", bytes: 300 }],
        readFile: async () => "A plain review.",
      },
      api: { verifyLease: async (q) => (asked.push(q), OK) },
    });
    return { ...f, asked };
  }
  const summary = (c: unknown) => (c as { output: { summary: string } }).output.summary;

  it("form 2, r/<REV-id>: the lease comes from the template's `- lease:` line", async () => {
    const { deps, calls, asked } = objectReview(`r/${REV}`, `${REV} review of ${SUBJ}: valid`, "none");
    const r = await handleHygiene(ev(), deps);
    expect(asked).toEqual([{ lease: "LSE-000604", holder: 42 }]);
    expect(summary(calls.checks[0])).toContain("reasons: ok\nerrors: 0");
    expect(r.closed).toEqual([]);
  });

  it("form 1, t/<TASK-id>/<lease-number>", async () => {
    const { deps, calls } = objectReview("t/TASK-000164/000604", "TASK-000164 object-review: review of SPC-checksigmux-0xc2, valid", "TASK-000164");
    await handleHygiene(ev(), deps);
    expect(summary(calls.checks[0])).toContain("reasons: ok\nerrors: 0");
  });

  it("a tick line in other words still fails pr.org-only-tick", async () => {
    const { deps, calls } = objectReview(`r/${REV}`, `${REV} review of ${SUBJ}: valid`, "none", "- [x] F4: this PR writes only inside the shrincsnet organisation.\n");
    await handleHygiene(ev(), deps);
    expect(summary(calls.checks[0])).toContain("pr.org-only-tick");
    expect(summary(calls.checks[0])).not.toContain("paths.kind");
  });
});

// Issue 1166: the lease's and the author's reservations reach the gate; an older API that does not report the
// author's reservations leaves the check off.
describe("hygiene passes the reserved IDs to the gate (issue 1166)", () => {
  const output = (c: unknown) => (c as { output: { summary: string } }).output.summary;
  it("keeps open a finding PR whose FND is reserved to neither the lease nor the author, posting in-place feedback without gh pr reopen", async () => {
    const comments: [number, string][] = [];
    const { deps, calls } = fake({
      api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: ["FND-000011"], holder_reserved_ids: ["FND-000012"] }) },
      gh: { commentOnPr: async (n, body) => void comments.push([n, body]) },
    });
    // The API's finding check is by branch ID; here it is told the branch ID is fine, so only the record check fails.
    await handleHygiene(ev(), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(output(calls.checks[0])).toContain("reasons: id-not-reserved");
    expect(output(calls.checks[0])).toContain('- gate.id-not-reserved "findings/FND-000010/finding.md"');
    expect(calls.closed).toEqual([]);
    expect(comments).toHaveLength(1);
    expect(comments[0]![1]).toContain("remains open");
    expect(comments[0]![1]).not.toContain("gh pr reopen");
    expect(comments[0]![1]).toContain("Lease preserved:");
  });
  it("auto-closes on unfixable branch/lease failures and tells the author to open a new PR instead of gh pr reopen", async () => {
    const comments: [number, string][] = [];
    const { deps, calls } = fake({
      pr: { head_ref: "patch-1" },
      gh: { commentOnPr: async (n, body) => void comments.push([n, body]) },
    });
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([[5, "naming"]]);
    expect(comments).toHaveLength(1);
    expect(comments[0]![1]).toContain("open a new pull request");
    expect(comments[0]![1]).not.toContain("gh pr reopen");
  });
  it("does not slam-close on pull_request.reopened", async () => {
    const comments: [number, string][] = [];
    const { deps, calls } = fake({
      api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: ["FND-000011"], holder_reserved_ids: ["FND-000012"] }) },
      gh: { commentOnPr: async (n, body) => void comments.push([n, body]) },
    });
    await handleHygiene(ev("pull_request.reopened"), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(calls.closed).toEqual([]);
    expect(comments).toEqual([]);
  });
  it("keeps open and comments when a GitHub Actions record-pr validation run fails on an open contributor PR", async () => {
    const comments: [number, string][] = [];
    const { deps, calls } = fake({
      pr: { state: "open" },
      gh: { commentOnPr: async (n, body) => void comments.push([n, body]) },
    });
    const checkEv: NormalizedEvent = {
      kind: "check_run.completed",
      delivery: "d-rec-fail",
      repo: "example/repo",
      sender: { id: 1, login: "github-actions[bot]" },
      check: {
        name: "record-pr",
        head_sha: "b".repeat(40),
        status: "completed",
        conclusion: "failure",
        app_slug: "github-actions",
        external_id: null,
        pull_requests: [5],
      },
    };
    const r = await handleHygiene(checkEv, deps);
    expect(r.closed).toEqual([]);
    expect(calls.closed).toEqual([]);
    expect(comments).toHaveLength(1);
    expect(comments[0]![1]).toContain("remains open");
    expect(comments[0]![1]).not.toContain("gh pr reopen");
  });
  it("passes when the ID is among the author's reservations, and skips the check on an older API", async () => {
    const own = fake({ api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: [], holder_reserved_ids: ["FND-000010"] }) } });
    await handleHygiene(ev(), own.deps);
    expect(own.calls.checks[0]).toMatchObject({ conclusion: "success" });
    const older = fake({ api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: [] }) } });
    await handleHygiene(ev(), older.deps);
    expect(older.calls.checks[0]).toMatchObject({ conclusion: "success" });
  });
});

describe("hygiene fetches author-held ID reservations on proposal PRs (issue #36053)", () => {
  const output = (c: unknown) => (c as { output: { summary: string } }).output.summary;
  const proposalPr = (heldIds: TaskApiPort["heldIds"]) => {
    const asked: number[] = [];
    const f = fake({
      pr: {
        head_ref: "p/new-task",
        title: "proposal: add a task",
        body: "Proposal body\n\n- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n",
      },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: "proposal: add a task\n\nAgent: claude-code/claude-opus-5-5\nTask: none\nSigned-off-by: A <a@users.noreply.github.com>\n" }],
        listFiles: async () => [{ path: "tasks/TASK-000200.md", status: "added", bytes: 400 }],
        readFile: async (_sha, path) => (path === "tasks/TASK-000200.md" ? "---\nid: TASK-000200\ntype: task\n---\nbody\n" : undefined),
        listApprovals: async () => [{ user_id: 99 }],
        isMaintainer: async (id) => id === 99,
      },
      api: {
        approvers: async () => [{ user_id: 99, tier: "T3", involved: false }],
        heldIds: heldIds
          ? async (holder) => {
              asked.push(holder);
              return heldIds(holder);
            }
          : undefined,
      },
    });
    return { ...f, asked };
  };

  it("fails with id-not-reserved (without closing) when TASK ID is not held by the author", async () => {
    const { deps, calls, asked } = proposalPr(async (holder) => ({ holder, reserved_ids: ["TASK-000199"] }));
    await handleHygiene(ev(), deps);
    expect(asked).toEqual([42]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(output(calls.checks[0])).toContain("reasons: id-not-reserved");
    expect(output(calls.checks[0])).toContain('- gate.id-not-reserved "tasks/TASK-000200.md"');
    expect(calls.closed).toEqual([]);
  });

  it("passes when the author holds the reserved TASK ID", async () => {
    const { deps, calls, asked } = proposalPr(async (holder) => ({ holder, reserved_ids: ["TASK-000200"] }));
    await handleHygiene(ev(), deps);
    expect(asked).toEqual([42]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(calls.closed).toEqual([]);
  });

  it("skips cleanly on 404 (older API) and marks lease-unverified on transient outage", async () => {
    const older = proposalPr(async () => {
      const err = Object.assign(new Error("not found"), { status: 404 });
      throw err;
    });
    await handleHygiene(ev(), older.deps);
    expect(older.calls.checks[0]).toMatchObject({ conclusion: "success" });
    expect(older.calls.labels[0]).not.toMatchObject({ add: expect.arrayContaining(["hygiene:lease-unverified"]) });

    const outage = proposalPr(async () => {
      throw new Error("timeout");
    });
    await handleHygiene(ev(), outage.deps);
    expect(outage.calls.closed).toEqual([]);
    expect(outage.calls.labels[0]).toMatchObject({ add: expect.arrayContaining(["hygiene:author-unverified"]) });
    expect(outage.calls.labels[0]).not.toMatchObject({ add: expect.arrayContaining(["hygiene:lease-unverified"]) });
  });
});

describe("what the Task API hears about a PR's checks (issues 4539, 16785, 17658)", () => {
  const review = (): NormalizedEvent => ({
    kind: "pull_request_review.submitted", delivery: "d-rev", repo: "example/repo", sender: { id: 77, login: "rev" },
    review: { pr: 5, state: "approved", user_id: 77, commit_id: "b".repeat(40) },
  });

  it("posts nothing when the PR read for this run is no longer open", async () => {
    for (const state of ["closed", "merged"]) {
      const { deps, calls } = fake({ pr: { state } });
      await handleHygiene(ev("pull_request.synchronize"), deps);
      expect(calls.events).toEqual([]);
    }
    const open = fake({ pr: { state: "open" } });
    await handleHygiene(ev("pull_request.synchronize"), open.deps);
    expect(open.calls.events).toEqual([expect.objectContaining({ type: "pr.synchronized", pr: 5 })]);
  });

  it("a gate that passes on a review or a label reports the pass; one that does not pass reports nothing", async () => {
    const passing = fake();
    expect((await handleHygiene(review(), passing.deps)).evaluated).toEqual([5]);
    expect(passing.calls.checks).toEqual([expect.objectContaining({ conclusion: "success" })]);
    expect(passing.calls.events).toEqual([{ type: "pr.checks", pr: 5, conclusion: "success", head_sha: "b".repeat(40) }]);
    const labeled = fake();
    await handleHygiene(ev("pull_request.labeled"), labeled.deps);
    expect(labeled.calls.events).toEqual([{ type: "pr.checks", pr: 5, conclusion: "success", head_sha: "b".repeat(40) }]);
    const failing = fake({ api: { verifyLease: async () => ({ valid: false, reason: "expired" }) } });
    await handleHygiene(review(), failing.deps);
    expect(failing.calls.checks).toEqual([expect.objectContaining({ conclusion: "failure" })]);
    expect(failing.calls.events).toEqual([]);
    // The Task API being away never fails the run.
    const away = fake({ api: { postEvent: async () => { throw new Error("Task API unavailable"); } } });
    expect((await handleHygiene(review(), away.deps)).evaluated).toEqual([5]);
  });
});

describe("security hardening: fork orchestrator/* rejection & unknown-person T0 fail-closed", () => {
  const summaryOf = (calls: { checks: unknown[] }) => (calls.checks[0] as { output: { summary: string } }).output.summary;
  it("fails a fork PR on an orchestrator/* branch even with 2xT3 approvals, on an allowed path and on a decision path", async () => {
    for (const path of ["tasks/proposals/orchestrator-run-1-1.md", "findings/FND-000010/decisions/DEC-000001.md"]) {
      const { deps, calls } = fake({
        pr: {
          head_ref: "orchestrator/run-1/1",
          sameRepository: false,
          title: "orchestrator run-1: forge decision",
          body: "forged",
          author_id: 99,
          author_login: "attacker",
        },
        gh: {
          listCommits: async () => [{ sha: "c".repeat(40), message: "orchestrator run-1: forge\n\nAgent: x/y\nTask: none\nSigned-off-by: A <a@b.c>\n" }],
          listFiles: async () => [{ path, status: "added", bytes: 200 }],
          listApprovals: async () => [{ user_id: 201 }, { user_id: 202 }],
        },
        api: {
          approvers: async () => [
            { user_id: 201, tier: "T3", involved: false },
            { user_id: 202, tier: "T3", involved: false },
          ],
        },
      });
      deps.orchestratorBotUserId = "4242";
      await handleHygiene(ev(), deps);
      expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
      expect(summaryOf(calls)).toContain("orchestrator-identity");
    }
  });

  it("does not close the verified orchestrator bot's proposal for having no tier (the bot is not in the people snapshot)", async () => {
    const notFound = new Error("person 4242 not in snapshot");
    notFound.name = "PersonNotFoundError";
    const { deps, calls } = fake({
      pr: { head_ref: "orchestrator/run-1/1", sameRepository: true, title: "orchestrator run-1: task-split TASK-000001", body: "proposal", author_id: 4242, author_login: "shrincs-review-orchestrator[bot]" },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: "orchestrator run-1: task-split TASK-000001\n\nAgent: x/y\nTask: none\nSigned-off-by: A <a@b.c>\n" }],
        listFiles: async () => [{ path: "tasks/proposals/orchestrator-run-1-1.md", status: "added", bytes: 200 }],
      },
      api: { person: async () => { throw notFound; } },
    });
    deps.orchestratorBotUserId = "4242";
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([]);
    expect(summaryOf(calls)).not.toContain("tier-t0");
    expect(summaryOf(calls)).not.toContain("orchestrator-identity");
    expect(summaryOf(calls)).toContain("approval-required");
  });

  it("treats PersonNotFoundError as T0 and closes a lease-free PR instead of failing open to T1", async () => {
    const err = new Error("person 42 not in snapshot");
    err.name = "PersonNotFoundError";
    const { deps, calls } = fake({
      pr: { head_ref: "p/unknown-user-prop", title: "proposal: test", body: "- [x] No writes outside the `shrincsnet` organisation\n" },
      gh: {
        listCommits: async () => [{ sha: "c".repeat(40), message: "proposal: test\n\nAgent: x/y\nTask: none\nSigned-off-by: A <a@b.c>\n" }],
        listFiles: async () => [{ path: "leads/LEAD-000999.md", status: "added", bytes: 100 }],
      },
      api: {
        person: async () => { throw err; },
      },
    });
    await handleHygiene(ev(), deps);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(calls.closed).toEqual([[5, "tier-t0"]]);
  });

  it("passes the author's live effective tier to validateTree so computed T2 finders are not blocked (issue 2890)", async () => {
    const seen: (ReadonlyMap<number, string> | undefined)[] = [];
    const { deps } = fake({ api: { person: async () => ({ tier: "T2", open_prs: 1 }) } });
    deps.validateTree = async (_pr, _paths, _sha, tiers) => (seen.push(tiers), []);
    await handleHygiene(ev(), deps);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.get(42)).toBe("T2");
    // When person lookup fails (authorUnverified), tiers is undefined rather than a guessed tier.
    const unverified = fake({ api: { person: async () => { throw new Error("down"); } } });
    unverified.deps.validateTree = async (_pr, _paths, _sha, tiers) => (seen.push(tiers), []);
    await handleHygiene(ev(), unverified.deps);
    expect(seen[1]).toBeUndefined();
  });

  it("does not report paths.kind when Task API lease lookup fails (issue 3913)", async () => {
    const { deps, calls } = fake({ api: { verifyLease: async () => { throw new Error("timeout"); } } });
    await handleHygiene(ev(), deps);
    expect(calls.closed).toEqual([]);
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(summaryOf(calls)).toContain("reasons: lease-unverified");
    expect(summaryOf(calls)).not.toContain("paths.kind");
    expect(calls.events[0]).toMatchObject({ type: "pr.opened", pr: 5, checks: "passing" });
  });
});

// A failed PR comment must not stop the close that follows it, nor vanish: it is logged as hygiene.comment_failed.
describe("hygiene logs a failed PR comment and carries on", () => {
  const capture = () => {
    const logs: { level: string; message: string; fields: Record<string, unknown> }[] = [];
    const layer = Logger.layer([Logger.make(({ logLevel, message, fiber }) => {
      logs.push({ level: logLevel, message: (Array.isArray(message) ? message : [message]).map(String).join(" "), fields: { ...fiber.getRef(References.CurrentLogAnnotations) } });
    })]);
    return { logs, layer };
  };
  const failingComment = { commentOnPr: async () => { throw new GitHubError(403, "POST", "/repos/example/repo/issues/5/comments", "Resource not accessible by integration"); } };

  effectIt.effect("closes the PR after a failed close explanation and logs the failure", () => Effect.gen(function* () {
    const { logs, layer } = capture();
    const { deps, calls } = fake({ pr: { head_ref: "patch-1" }, gh: failingComment });
    const r = yield* handleHygieneEffect(ev(), deps).pipe(Effect.provide(layer));
    expect(calls.closed).toEqual([[5, "naming"]]);
    expect(r.closed).toEqual([5]);
    expect(logs).toEqual([{
      level: "Warn", message: "hygiene.comment_failed",
      fields: { pr: 5, stage: "close", error_tag: "Lambda.GitHubError", status: 403, error: expect.stringContaining("-> 403") },
    }]);
  }));

  effectIt.effect("keeps a fixable PR open after failed feedback and logs the failure", () => Effect.gen(function* () {
    const { logs, layer } = capture();
    const { deps, calls } = fake({
      api: { verifyLease: async () => ({ valid: true, reason: "ok", in_grace: false, kind: "area-review", reserved_ids: ["FND-000011"], holder_reserved_ids: ["FND-000012"] }) },
      gh: failingComment,
    });
    yield* handleHygieneEffect(ev(), deps).pipe(Effect.provide(layer));
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect(calls.closed).toEqual([]);
    expect(logs.map((l) => [l.message, l.fields.stage, l.fields.status])).toEqual([["hygiene.comment_failed", "feedback", 403]]);
  }));

  effectIt.effect("logs a failed record-pr feedback comment", () => Effect.gen(function* () {
    const { logs, layer } = capture();
    const { deps } = fake({ pr: { state: "open" }, gh: { commentOnPr: async () => { throw new TypeError("fetch failed"); } } });
    const checkEv: NormalizedEvent = {
      kind: "check_run.completed", delivery: "d-rec-fail", repo: "example/repo", sender: { id: 1, login: "github-actions[bot]" },
      check: { name: "record-pr", head_sha: "b".repeat(40), status: "completed", conclusion: "failure", app_slug: "github-actions", external_id: null, pull_requests: [5] },
    };
    const r = yield* handleHygieneEffect(checkEv, deps).pipe(Effect.provide(layer));
    expect(r.evaluated).toEqual([5]);
    expect(logs.map((l) => l.fields)).toEqual([{ pr: 5, stage: "record-pr-feedback", error_tag: "TypeError", error: "fetch failed" }]);
  }));
});

describe("SEC-08: label-before-check ordering and fail-closed hold publication", () => {
  it("applies setLabels strictly before postCheckRun on every PR gate evaluation", async () => {
    const order: string[] = [];
    const { deps, calls } = fake();
    const origLabels = deps.github.setLabels;
    const origCheck = deps.github.postCheckRun;
    deps.github.setLabels = async (n, c) => {
      order.push("setLabels");
      return origLabels(n, c);
    };
    deps.github.postCheckRun = async (r) => {
      order.push("postCheckRun");
      return origCheck(r);
    };
    await handleHygiene(ev(), deps);
    expect(order).toEqual(["setLabels", "postCheckRun"]);
    expect(calls.checks).toHaveLength(1);
  });

  it("never posts shrincs-gate when applying a hold label fails", async () => {
    const labelErr = new Error("GitHub labels API 500");
    const { deps, calls } = fake({
      api: { person: async () => { throw new Error("Task API outage"); } },
      gh: { setLabels: async () => { throw labelErr; } },
    });
    await expect(handleHygiene(ev(), deps)).rejects.toBe(labelErr);
    expect(calls.checks).toEqual([]);
  });

  it("posts a failing (wait-only) shrincs-gate check when author verification is unavailable", async () => {
    const { deps, calls } = fake({
      api: { person: async () => { throw new Error("Task API outage"); } },
    });
    await handleHygiene(ev(), deps);
    expect(calls.labels[0]).toMatchObject({ add: expect.arrayContaining(["hygiene:author-unverified"]) });
    expect(calls.checks[0]).toMatchObject({ conclusion: "failure" });
    expect((calls.checks[0] as { output: { summary: string } }).output.summary).toContain("reasons: author-unverified");
    expect(calls.closed).toEqual([]);
  });
});
