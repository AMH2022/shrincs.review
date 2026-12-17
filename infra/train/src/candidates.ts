// Which open PRs the train may take (ADR 5098). The PR-level rules are the merge-queue Lambda's own (imported, not
// copied): the gate from its pinned App on the exact head and bound to this PR, no failed check on the head, no hold
// label, no `m/` branch, no draft. The train adds: the PR's own `record-pr` job passed, the PR is not already in
// GitHub's queue, and (checked again on the mirror) every file is a record addition. One GraphQL query reads 50 PRs.
import * as Schema from "effect/Schema";
import { failedChecks, HOLD_LABELS, pendingChecks, RECORD_ONLY_PATH_RE } from "../../lambdas/merge-queue/handler.ts";
import type { CheckRun } from "../../lambdas/merge-queue/ports.ts";
import { EVIDENCE_PATH } from "./scope.ts";

export const GATE_CHECK = "shrincs-gate";
export const GATE_APP = "shrincs-review-bot";
export const RECORD_PR_CHECK = "record-pr";
export const FULL_CI_CHECK = "check";
export const ACTIONS_APP = "github-actions";

const PR_FIELDS = `number id isDraft headRefName headRefOid baseRefName isCrossRepository mergeable changedFiles isInMergeQueue title updatedAt
  labels(first: 50) { pageInfo { hasNextPage } nodes { name } }
  files(first: 20) { nodes { path changeType } }
  commits(last: 1) { nodes { commit { oid
    checkSuites(first: 30) { pageInfo { hasNextPage } nodes { app { slug } checkRuns(last: 50) { pageInfo { hasNextPage } nodes { databaseId name status conclusion externalId completedAt } } } }
  } } }`;

/** Open PRs to `base`, most recently updated first: a scan stops at its previous checkpoint. */
export const OPEN_PRS_QUERY = `query($owner: String!, $name: String!, $base: String!, $after: String) {
  rateLimit { cost remaining resetAt }
  repository(owner: $owner, name: $name) {
    pullRequests(states: OPEN, baseRefName: $base, first: 50, after: $after, orderBy: { field: UPDATED_AT, direction: DESC }) {
      pageInfo { hasNextPage endCursor }
      nodes { ${PR_FIELDS} }
    }
  }
}`;

/** The same fields for named PRs (webhook wake-ups), up to 50 per query. */
export function pullsByNumberQuery(numbers: readonly number[]): string {
  const fields = numbers.map((n) => `p${n}: pullRequest(number: ${Math.trunc(n)}) { state ${PR_FIELDS} }`).join("\n");
  return `query($owner: String!, $name: String!) { rateLimit { cost remaining resetAt } repository(owner: $owner, name: $name) { ${fields} } }`;
}

export const GqlRun = Schema.Struct({
  databaseId: Schema.Number,
  name: Schema.String,
  status: Schema.String,
  conclusion: Schema.NullOr(Schema.String),
  externalId: Schema.NullOr(Schema.String),
  completedAt: Schema.NullOr(Schema.String),
});
export interface GqlRun extends Schema.Schema.Type<typeof GqlRun> {}

const PageInfo = Schema.optionalKey(Schema.Struct({ hasNextPage: Schema.Boolean }));

export const GqlPull = Schema.Struct({
  number: Schema.Number,
  id: Schema.String,
  state: Schema.optionalKey(Schema.String),
  isDraft: Schema.Boolean,
  headRefName: Schema.String,
  headRefOid: Schema.String,
  baseRefName: Schema.String,
  isCrossRepository: Schema.Boolean,
  mergeable: Schema.Literals(["MERGEABLE", "CONFLICTING", "UNKNOWN"]),
  changedFiles: Schema.Number,
  isInMergeQueue: Schema.Boolean,
  title: Schema.String,
  updatedAt: Schema.String,
  labels: Schema.Struct({ pageInfo: PageInfo, nodes: Schema.Array(Schema.Struct({ name: Schema.String })) }),
  files: Schema.NullOr(Schema.Struct({ nodes: Schema.Array(Schema.Struct({ path: Schema.String, changeType: Schema.String })) })),
  commits: Schema.Struct({
    nodes: Schema.Array(Schema.Struct({
      commit: Schema.Struct({
        oid: Schema.String,
        checkSuites: Schema.Struct({
          pageInfo: PageInfo,
          // GitHub answers null for a suite, or its runs, that it could not read in time.
          nodes: Schema.Array(Schema.NullOr(Schema.Struct({
            app: Schema.NullOr(Schema.Struct({ slug: Schema.String })),
            checkRuns: Schema.NullOr(Schema.Struct({ pageInfo: PageInfo, nodes: Schema.Array(GqlRun) })),
          }))),
        }),
      }),
    })),
  }),
});
export interface GqlPull extends Schema.Schema.Type<typeof GqlPull> {}

export type Skip =
  | "closed" | "draft" | "base" | "held" | "platform-branch" | "in-github-queue" | "gate-missing" | "gate-pending"
  | "gate-failed" | "check-failed" | "check-pending" | "record-pr-missing" | "check-missing" | "not-record-only" | "conflicting";

/**
 * `gateUnverified`: the gate run's App was not visible (an installation without the checks permission reads it as null
 * over GraphQL). The train confirms its source over REST before the PR goes into a batch (Train.confirmGates).
 */
export type Verdict =
  | { readonly ok: true; readonly number: number; readonly headOid: string; readonly title: string; readonly gateAt: string; readonly gateUnverified?: boolean; readonly fullCheckOk?: boolean }
  | { readonly ok: false; readonly number: number; readonly skip: Skip; readonly detail?: string };

/** GraphQL check runs in the merge-queue Lambda's REST shape, so its predicates apply unchanged. */
export function checkRuns(p: GqlPull): CheckRun[] {
  const commit = p.commits.nodes[0]?.commit;
  if (!commit) return [];
  return commit.checkSuites.nodes.flatMap((s) => (s?.checkRuns?.nodes ?? []).map((r) => ({
    id: r.databaseId, name: r.name, head_sha: commit.oid, status: r.status.toLowerCase(), conclusion: r.conclusion?.toLowerCase() ?? null,
    completed_at: r.completedAt, external_id: r.externalId, app: s?.app ? { slug: s.app.slug } : null,
  })));
}

const newest = (runs: CheckRun[], name: string, app: string) => runs.filter((r) => r.name === name && r.app?.slug === app).sort((a, b) => b.id - a.id)[0];

export interface EvaluateOptions {
  /** When set, allow a green-gated record PR with zero GitHub Actions runs once its gate has aged past this grace window. */
  readonly allowMissingActionsAfterMs?: number;
  readonly nowMs?: number;
}

export function evaluate(p: GqlPull, base = "main", opts?: EvaluateOptions): Verdict {
  const no = (skip: Skip, detail?: string): Verdict => ({ ok: false, number: p.number, skip, ...(detail ? { detail } : {}) });
  if (p.state !== undefined && p.state !== "OPEN") return no("closed");
  if (p.isDraft) return no("draft");
  if (p.baseRefName !== base) return no("base");
  if (p.labels.nodes.some((l) => HOLD_LABELS.has(l.name)) || p.labels.pageInfo?.hasNextPage) return no("held");
  if (p.headRefName.startsWith("m/")) return no("platform-branch");
  if (p.isInMergeQueue) return no("in-github-queue");
  if (p.mergeable === "CONFLICTING") return no("conflicting");
  // A first look only: the mirror classifies the real diff (modes, renames, more than 20 files).
  const files = p.files?.nodes ?? [];
  const isAllowedPath = (path: string) =>
    RECORD_ONLY_PATH_RE.test(path) && (!path.includes("/evidence/") || EVIDENCE_PATH.test(path));
  if (files.length === p.changedFiles && !files.every((f) => f.changeType === "ADDED" && isAllowedPath(f.path))) {
    return no("not-record-only");
  }
  const commit = p.commits.nodes[0]?.commit;
  const head = p.headRefOid;
  if (commit?.oid !== head) return no("gate-missing", "head commit not listed");
  // An unreadable suite may hold a red check: leave the PR out until a later read shows them all.
  if (commit.checkSuites.pageInfo?.hasNextPage || commit.checkSuites.nodes.some((s) => !s?.checkRuns || s.checkRuns.pageInfo?.hasNextPage)) {
    return no("gate-missing", "check suites or check runs truncated or unreadable");
  }
  const runs = checkRuns(p);
  // The bot's run, or one whose App this token cannot see (confirmed over REST before batching). Never another App's.
  const gate = runs.filter((r) => r.name === GATE_CHECK && (r.app === null || r.app.slug === GATE_APP)).sort((a, b) => b.id - a.id)[0];
  if (!gate || gate.external_id !== `pr:${p.number}`) return no("gate-missing");
  if (gate.status !== "completed") return no("gate-pending");
  if (gate.conclusion !== "success") return no("gate-failed");
  const failed = failedChecks(runs, head, GATE_CHECK);
  if (failed.length) return no("check-failed", failed.slice(0, 5).join(","));
  const pending = pendingChecks(runs, head, GATE_CHECK);
  if (pending.length) return no("check-pending", pending.slice(0, 5).join(","));
  const touchesEvidence = files.some((f) => EVIDENCE_PATH.test(f.path));
  const fullCheck = newest(runs, FULL_CI_CHECK, ACTIONS_APP);
  const fullCheckOk = Boolean(fullCheck && fullCheck.status === "completed" && fullCheck.conclusion === "success");
  if (touchesEvidence) {
    // Evidence PRs skip `records=true` in PR CI (`record-pr` finishes in ~5s as a no-op): require the full `check`
    // aggregate run from `github-actions` to complete green, with no grace-period bypass (SEC-18).
    if (!fullCheckOk) return no("check-missing");
  } else {
    const hasActionsRun = runs.some((r) => r.app?.slug === ACTIONS_APP);
    const rec = newest(runs, RECORD_PR_CHECK, ACTIONS_APP);
    if (!rec || rec.status !== "completed" || rec.conclusion !== "success") {
      const gateDoneMs = gate.completed_at ? Date.parse(gate.completed_at) : NaN;
      const graceOk =
        !hasActionsRun &&
        opts?.allowMissingActionsAfterMs !== undefined &&
        Number.isFinite(gateDoneMs) &&
        (opts.nowMs ?? Date.now()) - gateDoneMs >= opts.allowMissingActionsAfterMs;
      if (!graceOk) return no("record-pr-missing");
    }
  }
  return {
    ok: true,
    number: p.number,
    headOid: head,
    title: p.title,
    gateAt: gate.completed_at ?? "",
    ...(gate.app === null ? { gateUnverified: true } : {}),
    ...(fullCheckOk ? { fullCheckOk: true } : {}),
  };
}

export * as TrainCandidates from "./candidates.ts";
