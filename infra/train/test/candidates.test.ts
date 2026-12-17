import { describe, expect, it } from "vitest";
import { evaluate, pullsByNumberQuery, type GqlPull, type GqlRun } from "../src/candidates.ts";

const HEAD = "a".repeat(40);
let id = 1;
const run = (name: string, conclusion: string | null, externalId: string | null = null, status = "COMPLETED"): GqlRun =>
  ({ databaseId: id++, name, status, conclusion, externalId, completedAt: "2026-12-14T10:00:00Z" });
function pull(over: Partial<GqlPull> = {}, suites?: { app: string; runs: GqlRun[] }[]): GqlPull {
  return {
    number: 7, id: "PR_7", isDraft: false, headRefName: "t/TASK-000001/000001", headRefOid: HEAD, baseRefName: "main", isCrossRepository: true,
    mergeable: "MERGEABLE", changedFiles: 1, isInMergeQueue: false, title: "TASK-000001 review", updatedAt: "2026-12-14T10:00:00Z",
    labels: { nodes: [] }, files: { nodes: [{ path: "reviews/REV-000001.md", changeType: "ADDED" }] },
    commits: { nodes: [{ commit: { oid: HEAD, checkSuites: { nodes: (suites ?? [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("ci-merge-group", "SKIPPED")] },
    ]).map((s) => ({ app: { slug: s.app }, checkRuns: { nodes: s.runs } })) } } }] },
    ...over,
  };
}

describe("evaluate: the merge-queue Lambda's rules plus the train's (ADR 5098)", () => {
  it("takes a gate-green, record-pr-green record PR", () => {
    expect(evaluate(pull())).toMatchObject({ ok: true, number: 7, headOid: HEAD });
  });

  it("refuses what the merge queue refuses", () => {
    expect(evaluate(pull({ isDraft: true }))).toMatchObject({ ok: false, skip: "draft" });
    expect(evaluate(pull({ state: "MERGED" }))).toMatchObject({ ok: false, skip: "closed" });
    expect(evaluate(pull({ labels: { nodes: [{ name: "hygiene:lease-unverified" }] } }))).toMatchObject({ skip: "held" });
    expect(evaluate(pull({ headRefName: "m/fix" }))).toMatchObject({ skip: "platform-branch" });
    expect(evaluate(pull({ isInMergeQueue: true }))).toMatchObject({ skip: "in-github-queue" });
    expect(evaluate(pull({ mergeable: "CONFLICTING" }))).toMatchObject({ skip: "conflicting" });
    expect(evaluate(pull({ baseRefName: "build/x" }))).toMatchObject({ skip: "base" });
  });

  it("a check suite GitHub could not read leaves the PR out instead of throwing", () => {
    const base = pull();
    const commit = base.commits.nodes[0]!.commit;
    for (const bad of [null, { app: { slug: "github-actions" }, checkRuns: null }]) {
      const p = { ...base, commits: { nodes: [{ commit: { ...commit, checkSuites: { nodes: [...commit.checkSuites.nodes, bad] } } }] } };
      expect(evaluate(p)).toMatchObject({ ok: false, skip: "gate-missing" });
    }
  });

  it("the gate must be the bot's, on this head, bound to this PR, completed and green", () => {
    expect(evaluate(pull({}, [{ app: "github-actions", runs: [run("record-pr", "SUCCESS")] }]))).toMatchObject({ skip: "gate-missing" });
    expect(evaluate(pull({}, [{ app: "someone-else", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] }, { app: "github-actions", runs: [run("record-pr", "SUCCESS")] }]))).toMatchObject({ skip: "gate-missing" });
    expect(evaluate(pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:8")] }, { app: "github-actions", runs: [run("record-pr", "SUCCESS")] }]))).toMatchObject({ skip: "gate-missing" });
    expect(evaluate(pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", null, "pr:7", "IN_PROGRESS")] }]))).toMatchObject({ skip: "gate-pending" });
    // The newest gate run decides.
    expect(evaluate(pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7"), run("shrincs-gate", "FAILURE", "pr:7")] }]))).toMatchObject({ skip: "gate-failed" });
    expect(evaluate(pull({ headRefOid: "b".repeat(40) }))).toMatchObject({ skip: "gate-missing" });
  });

  it("a gate whose App the token cannot see is eligible but marked for REST confirmation", () => {
    const base = pull();
    const p: GqlPull = {
      ...base,
      commits: {
        nodes: [{
          commit: {
            ...base.commits.nodes[0]!.commit,
            checkSuites: {
              nodes: base.commits.nodes[0]!.commit.checkSuites.nodes.map((s, i) => (i === 0 ? { ...s!, app: null } : s)),
            },
          },
        }],
      },
    };
    expect(evaluate(p)).toMatchObject({ ok: true, gateUnverified: true });
    expect(evaluate(pull())).not.toHaveProperty("gateUnverified");
  });

  it("any failed check on the head refuses it, and record-pr must have passed unless no Actions suite ran past the grace period", () => {
    expect(evaluate(pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] }, { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("check", "FAILURE")] }]))).toMatchObject({ skip: "check-failed", detail: "check" });
    expect(evaluate(pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] }, { app: "github-actions", runs: [run("check", "SUCCESS")] }]))).toMatchObject({ skip: "record-pr-missing" });
    const noActions = pull({}, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] }]);
    expect(evaluate(noActions)).toMatchObject({ skip: "record-pr-missing" });
    expect(evaluate(noActions, "main", { allowMissingActionsAfterMs: 10 * 60_000, nowMs: Date.parse("2026-12-14T10:05:00Z") })).toMatchObject({ skip: "record-pr-missing" });
    expect(evaluate(noActions, "main", { allowMissingActionsAfterMs: 10 * 60_000, nowMs: Date.parse("2026-12-14T10:15:00Z") })).toMatchObject({ ok: true, number: 7 });
  });

  it("pre-filters non-record PRs when the file list is complete", () => {
    expect(evaluate(pull({ files: { nodes: [{ path: "README.md", changeType: "MODIFIED" }] } }))).toMatchObject({ skip: "not-record-only" });
    expect(evaluate(pull({ files: { nodes: [{ path: "reviews/REV-000001.md", changeType: "MODIFIED" }] } }))).toMatchObject({ skip: "not-record-only" });
    // Dotfile evidence paths are rejected in pre-filter (SEC-03).
    expect(evaluate(pull({ files: { nodes: [{ path: "findings/FND-000001/evidence/.gitconfig", changeType: "ADDED" }] } }))).toMatchObject({ skip: "not-record-only" });
    // Incomplete list: left to the mirror's exact classification.
    expect(evaluate(pull({ changedFiles: 30 })).ok).toBe(true);
  });

  it("refuses PRs with pending check runs and requires completed green `check` from github-actions for evidence PRs (SEC-18)", () => {
    // Any pending check run on head blocks early merge.
    expect(evaluate(pull({}, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("check-unit", null, null, "IN_PROGRESS")] },
    ]))).toMatchObject({ ok: false, skip: "check-pending", detail: "check-unit" });

    expect(evaluate(pull({}, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("check", null, null, "QUEUED")] },
    ]))).toMatchObject({ ok: false, skip: "check-pending", detail: "check" });

    const evidenceFiles = {
      changedFiles: 2,
      files: {
        nodes: [
          { path: "findings/FND-000001/finding.md", changeType: "ADDED" },
          { path: "findings/FND-000001/evidence/repro.sh", changeType: "ADDED" },
        ],
      },
    };

    // No-op `record-pr` success alone is NOT enough for evidence PRs.
    expect(evaluate(pull(evidenceFiles, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS")] },
    ]))).toMatchObject({ ok: false, skip: "check-missing" });

    // Grace period for missing Actions runs does NOT bypass full CI on evidence PRs.
    expect(evaluate(
      pull(evidenceFiles, [{ app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] }]),
      "main",
      { allowMissingActionsAfterMs: 10 * 60_000, nowMs: Date.parse("2026-12-14T10:15:00Z") },
    )).toMatchObject({ ok: false, skip: "check-missing" });

    // A `check` run from another app is not accepted.
    expect(evaluate(pull(evidenceFiles, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS")] },
      { app: "impostor-app", runs: [run("check", "SUCCESS")] },
    ]))).toMatchObject({ ok: false, skip: "check-missing" });

    // Skipped or cancelled `check` is not accepted.
    expect(evaluate(pull(evidenceFiles, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("check", "SKIPPED")] },
    ]))).toMatchObject({ ok: false, skip: "check-missing" });

    // Completed green `check` from `github-actions` passes.
    expect(evaluate(pull(evidenceFiles, [
      { app: "shrincs-review-bot", runs: [run("shrincs-gate", "SUCCESS", "pr:7")] },
      { app: "github-actions", runs: [run("record-pr", "SUCCESS"), run("check", "SUCCESS")] },
    ]))).toMatchObject({ ok: true, number: 7, fullCheckOk: true });
  });

  it("builds a per-number query with integer numbers only", () => {
    expect(pullsByNumberQuery([3, 4])).toMatch(/p3: pullRequest\(number: 3\)[\s\S]*p4: pullRequest\(number: 4\)/);
  });
});
