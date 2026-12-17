// `hygiene` handler (03 §2.3 D, 01 §5.9): turns a normalized webhook event into one `shrincs-gate` check run,
// label changes, a close with a reason code, and (for finding PRs passing submission-gate) an intake event to the
// Task API. GitHub and Task API access are injected ports so this stays testable without network or AWS SDKs.
// The handler holds no LLM key and never posts PR comments (REQ-762): output is the check run + labels only.
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Result from "effect/Result";
import { parseFrontMatter } from "../../../checker/src/frontmatter.ts";
import { BUG_CREDITS_PATH } from "../../../checker/src/governance.ts";
import type { Issue } from "../../../checker/src/issues.ts";
import type { Policy } from "../../../checker/src/policy.ts";
import { parseBranch, parsePrForm, UNSOLICITED_TASK, type CommitInput, type PrFile } from "../../../checker/src/pr.ts";
import type { TaskKind, Tier } from "../../../checker/src/model.ts";
import { BudgetExhaustedError } from "../lib/github.ts";
import { HttpPortFailure } from "../lib/http-attempt.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";
import { OPEN_PR_LIMIT_LABEL, evaluateGate, formatGateCloseComment, formatRecordPrCloseComment, gatePassedCleanly, unreservedRecordIds, waitsOnOthers, type Approval, type GateDecision, type GateInput, type LeaseVerification } from "./gate.ts";

export const CHECK_NAME = "shrincs-gate";

export interface PrDetails {
  number: number;
  head_sha: string;
  head_ref: string;
  sameRepository?: boolean;
  title: string;
  body: string | null;
  author_id: number;
  author_login: string;
  /** `open` / `closed` from GitHub; review events carry no PR state, so they check this. */
  state?: string;
  draft?: boolean;
  /** GitHub's count of changed files; the file listing stops at 3000. Unknown counts as incomplete. */
  changed_files?: number;
}

export interface GithubPort {
  getPr(number: number): Promise<PrDetails>;
  listCommits(number: number): Promise<CommitInput[]>;
  listFiles(number: number): Promise<PrFile[]>;
  /** File text at a commit; undefined when missing or not text. */
  readFile(sha: string, path: string): Promise<string | undefined>;
  /** Optional base-branch text lookup for record ownership and immutability checks on withdrawals/amendments/edits. */
  readBaseFile?(number: number, path: string): Promise<string | undefined>;
  /** Entry names of a directory on the PR's base commit (empty when missing). Optional for fakes. */
  listBaseDir?(number: number, dir: string): Promise<string[]>;
  listApprovals(number: number): Promise<{ user_id: number }[]>;
  /** PRs for a head SHA in a merge_group batch. */
  prsForMergeGroup(headSha: string): Promise<number[]>;
  /**
   * True only when the merge group commit `groupSha` is this PR's own group and was certainly built from an older
   * head than the PR has now (queue-head.ts). False when it was not, or when that cannot be told.
   */
  queueHeadChanged?(number: number, groupSha: string): Promise<boolean>;
  isMaintainer(userId: number): Promise<boolean>;
  postCheckRun(run: { name: string; head_sha: string; external_id: string; conclusion: "success" | "failure"; output: { title: string; summary: string } }): Promise<void>;
  setLabels(number: number, change: { add: string[]; remove: string[] }): Promise<void>;
  close(number: number, reason: string): Promise<void>;
  /** Optional structured feedback review comment posted before auto-closing a failing PR. */
  commentOnPr?(number: number, body: string): Promise<void>;
  /**
   * Open PRs of one author that carry `label`, oldest first. Optional: without it, a PR that waits on the open-PR
   * limit is only evaluated again by its own events (push, edit, review).
   */
  listOpenPrsByAuthor?(authorLogin: string, label: string): Promise<number[]>;
}

export interface LeaseVerifyResponse {
  valid: boolean;
  reason: string;
  in_grace?: boolean;
  holder_tier?: string;
  kind?: string;
  /** The lease's task (absent from an older API: the branch's task is then not bound to it). */
  task?: string;
  reserved_ids?: string[];
  /** IDs reserved by the lease's holder under any lease or none (issue 1166); absent from an older API. */
  holder_reserved_ids?: string[];
  /** The lease task's subject and round (absent from an older API: reviews are then not bound to them). */
  subject?: string | null;
  subject_round?: number | null;
}

/** The IDs a PR may use for new records: its lease's and its author's reservations (undefined: the API did not say). */
function reservedFor(r: LeaseVerifyResponse): string[] | undefined {
  return r.holder_reserved_ids === undefined ? undefined : [...(r.reserved_ids ?? []), ...r.holder_reserved_ids];
}

export interface TaskApiPort {
  /** GET /internal/leases/verify (HMAC). Throws when the API is unreachable. */
  verifyLease(q: { lease: string; holder: number; finding?: string }): Promise<LeaseVerifyResponse>;
  /** GET /internal/ids/held (HMAC). Optional for backwards compatibility with older APIs and mocks. */
  heldIds?(holder: number): Promise<{ holder: number; reserved_ids: string[] }>;
  /** POST /internal/events (HMAC). */
  postEvent(ev: Record<string, unknown>): Promise<void>;
  /** Contributor tier and open PR count, from the API's people/prs tables. Throws when unreachable. */
  /** `open_prs_limit`: the per-person limit when a throughput profile raises it (ADR 0020); else the tier default. */
  person(id: number): Promise<{ tier: Tier; open_prs: number; open_prs_limit?: number }>;
  /** Tier and involvement of each approver with this PR's subject (REQ-813). */
  approvers(pr: number, ids: number[], subject?: { author: number; commits: CommitInput[] }): Promise<{ user_id: number; tier: Tier; involved: boolean }[]>;
}

export interface HygieneDeps {
  orchestratorBotUserId?: string;
  policy: Policy;
  /** Required checks are SHA-scoped. PR events must not publish on a live merge group. */
  isQueueTip: (sha: string) => Promise<boolean>;
  /** Retry outstanding queue failures even if this evaluation restores eligibility. */
  reconcileQueueEligibility?: (pr: PrDetails, revoke: boolean) => Promise<void>;
  github: GithubPort;
  api: TaskApiPort;
  /**
   * `validate` on the merged tree, restricted to changed paths (plus tree-wide follow-up rules). The merged tree is
   * `mergeGroupSha` for a merge group, else the PR's current test merge; it throws while GitHub has none yet.
   * `tiers` carries live effective tiers from the Task API so computed T2/T3 authors pass OQ-15 (issue 2890).
   */
  validateTree(pr: PrDetails, paths: string[], mergeGroupSha?: string, tiers?: ReadonlyMap<number, Tier>): Promise<Issue[]>;
  repoUrl: string; // https://github.com/<CONTENT_REPO>, from configuration (ADR 0001)
  /** Clock for the re-evaluation deadline (tests); defaults to Date.now. */
  nowMs?: () => number;
}

// The PR form parser lives with the other PR rules so the local presubmit check reads a body the same way.
export { parsePrForm };

/** A lease as the PR form writes it (`266`, `LSE-266` or `LSE-000266`), in the Task API's ID form. */
export function formLeaseId(value: string | undefined): string | undefined {
  const m = /^(?:LSE-)?(\d+)$/.exec(value ?? "");
  return m ? `LSE-${(m[1] ?? "").padStart(6, "0")}` : undefined;
}

// Preserve the original port error, including BudgetExhaustedError on rechecks.
function port<A>(call: () => Promise<A>) {
  return Effect.tryPromise({ try: call, catch: error => error });
}

/** Where a PR comment is posted: record-pr failure feedback, the explanation before a close, or in-place feedback. */
export type CommentStage = "record-pr-feedback" | "close" | "feedback";

/**
 * Post a PR comment (best effort). A failed post is logged as `hygiene.comment_failed` and the caller carries on:
 * a comment is never worth failing the gate, the labels or the close that follows it. Defects still propagate.
 */
const commentOrLog = Effect.fnUntraced(function* (deps: HygieneDeps, pr: number, body: string, stage: CommentStage) {
  if (!deps.github.commentOnPr) return;
  const comment = deps.github.commentOnPr.bind(deps.github);
  yield* port(() => comment(pr, body)).pipe(
    Effect.catch((error) =>
      Effect.logWarning("hygiene.comment_failed").pipe(Effect.annotateLogs({ pr, stage, ...describePortError(error) })),
    ),
  );
});

/** Loggable fields of a port failure: its tag and HTTP status when it has them, and its message. */
function describePortError(error: unknown): { error_tag?: string; status?: number; phase?: string; error: string } {
  if (error instanceof HttpPortFailure) return { ...describePortError(error.cause), phase: error.phase };
  const e = error as { _tag?: unknown; status?: unknown } | null;
  const tag = typeof e?._tag === "string" ? e._tag : error instanceof Error ? error.name : undefined;
  const status = typeof e?.status === "number" ? e.status : undefined;
  return {
    ...(tag === undefined ? {} : { error_tag: tag }),
    ...(status === undefined ? {} : { status }),
    error: error instanceof Error ? error.message : String(error),
  };
}

const verify = Effect.fnUntraced(function* (deps: HygieneDeps, pr: PrDetails, contents: Record<string, string>): Effect.fn.Return<LeaseVerification> {
  const b = parseBranch(pr.head_ref);
  if (b?.kind === "review" && b.review) return yield* verifyReview(deps, pr, b.review, contents);
  const lease = b?.lease;
  if (!lease) return { status: "none" };
  const verified = yield* Effect.result(port(() => deps.api.verifyLease({ lease, holder: pr.author_id, finding: b.finding })));
  if (Result.isFailure(verified)) return { status: "unreachable" };
  const r = verified.success;
  const kind = r.kind as TaskKind | undefined;
  const taskSubject = typeof r.subject === "string" ? r.subject : undefined;
  if (r.reason === "finding-id-not-reserved") return { status: "active", lease: b.lease, owns_finding_id: false, task_kind: kind, task_subject: taskSubject, reserved_ids: reservedFor(r) };
  if (!r.valid) return { status: "none", lease: b.lease, task_kind: kind, task_subject: taskSubject };
  if (!branchTaskMatchesLease(b.task, r)) return { status: "none", lease: b.lease, task_kind: kind, task_subject: taskSubject };
  // Review form 1 (protocol 6.4) puts a review on a `t/` branch: it is bound to the lease's subject like an `r/` one.
  for (const review of reviewRecordIds(contents)) {
    if (!reviewMatchesLeaseSubject(review, contents, r)) return { status: "none", lease: b.lease, task_kind: kind, task_subject: taskSubject };
  }
  return { status: r.in_grace ? "grace" : "active", lease: b.lease, owns_finding_id: b.finding ? true : undefined, task_kind: kind, task_subject: taskSubject, reserved_ids: reservedFor(r) };
});

/** A task ID a `t/` branch can name (checker/src/pr.ts `BRANCHES`). Synthetic tasks (`<MIS-id>#misalignment`) cannot. */
const BRANCH_TASK_RE = new RegExp(`^(?:TASK-\\d{6,}|${UNSOLICITED_TASK})$`);

/**
 * A `t/<TASK-id>/<lease>` branch names its task, and the path rules, the record `task:` binding and the answered-task
 * settlement all trust that name. The lease must be that task's: otherwise a lease for one task could file records
 * under any other task, and retire it. A lease whose task no branch can name is not bound, nor is the reply of an
 * API older than the `task` field.
 */
export function branchTaskMatchesLease(branchTask: string | undefined, r: LeaseVerifyResponse): boolean {
  if (!branchTask || typeof r.task !== "string" || !BRANCH_TASK_RE.test(r.task)) return true;
  return r.task === branchTask;
}

/** The IDs of the review records a PR changes (`…/reviews/<REV-id>.md`). */
function reviewRecordIds(contents: Record<string, string>): string[] {
  const ids = new Set<string>();
  for (const path of Object.keys(contents)) {
    const m = /(?:^|\/)reviews\/(REV-\d{6,})\.md$/.exec(path);
    if (m?.[1]) ids.add(m[1]);
  }
  return [...ids];
}

/** The `lease:` front-matter field of the PR's own review record (`…/<REV-id>.md`), if the PR changes one. */
function recordLease(review: string, contents: Record<string, string>): string | undefined {
  for (const [path, text] of Object.entries(contents)) {
    if (!path.endsWith(`/${review}.md`)) continue;
    try {
      const lease = parseFrontMatter(text).data.lease;
      if (typeof lease === "string" || typeof lease === "number") return formLeaseId(String(lease));
    } catch {
      // Malformed front matter is reported by the tree rules; it just names no lease here.
    }
  }
  return undefined;
}

/**
 * Review PRs (`r/<REV-id>`, protocol 6.4) carry no lease in the branch: the lease is the PR form's `lease:` field,
 * or else the `lease:` field of the review record the PR adds. It counts only when the Task API confirms that it is
 * the author's and that it reserved the branch's REV ID; the lease's kind then selects the path rule. A lease that
 * fails that is `none` (the gate closes with `no-lease`); no lease named anywhere is `unnamed` (the gate fails with
 * `no-lease` and the PR stays open for the author to add it, issue 1181). A fulfilled lease still counts (the API
 * reports it valid), so a corrected PR for the same REV ID passes after an earlier one was closed.
 */
const verifyReview = Effect.fnUntraced(function* (deps: HygieneDeps, pr: PrDetails, review: string, contents: Record<string, string>): Effect.fn.Return<LeaseVerification> {
  const lease = formLeaseId(parsePrForm(pr.body ?? "").lease) ?? recordLease(review, contents);
  if (!lease) return { status: "unnamed" };
  const verified = yield* Effect.result(port(() => deps.api.verifyLease({ lease, holder: pr.author_id })));
  if (Result.isFailure(verified)) return { status: "unreachable" };
  const r = verified.success;
  const kind = r.kind as TaskKind | undefined;
  if (!r.valid || !(r.reserved_ids ?? []).includes(review)) return { status: "none", lease, task_kind: kind };
  if (!reviewMatchesLeaseSubject(review, contents, r)) return { status: "none", lease, task_kind: kind };
  return { status: r.in_grace ? "grace" : "active", lease, task_kind: kind, reserved_ids: reservedFor(r) };
});

/**
 * A review lease is issued for one subject and round, after the random assignment, cluster and prior-reviewer
 * checks. The review it produces must be of that subject and round: otherwise any review lease could review any
 * finding or object, or raise `review_round` to set aside every earlier review. Second-look rounds are numbered
 * separately from review rounds, so only their subject is checked. Tasks without a subject are not bound.
 */
export function reviewMatchesLeaseSubject(review: string, contents: Record<string, string>, r: LeaseVerifyResponse): boolean {
  if (!r.subject) return true;
  const suffix = /#(?:escalation|second-look)$/.exec(r.subject)?.[0];
  const subject = suffix ? r.subject.slice(0, -suffix.length) : r.subject;
  for (const [path, text] of Object.entries(contents)) {
    if (!path.endsWith(`/${review}.md`)) continue;
    let data: Record<string, unknown>;
    try {
      data = parseFrontMatter(text).data;
    } catch {
      return false;
    }
    if (data.subject !== subject) return false;
    const round = typeof data.review_round === "number" ? data.review_round : 1;
    if (suffix !== "#second-look" && typeof r.subject_round === "number" && round !== r.subject_round) return false;
    return true;
  }
  return true; // no review record in the PR: the tree rules report that
}

const TEXT = /\.(?:md|ya?ml|json|txt|lean|v|toml|csv)$/;
/** Head and base file reads in flight at once: the same GitHub calls as reading one at a time, sooner. */
const FILE_READ_CONCURRENCY = 4;

/**
 * Evaluate the current PR head without writing checks, labels or intake events. Path rules use the PR's own diff;
 * tree rules use the merge result (`mergeGroupSha`: the merge group commit the PR is being evaluated in).
 */
export function evaluatePr(deps: HygieneDeps, event: "pull_request" | "merge_group", number: number, mergeGroupSha?: string): Promise<{ pr: PrDetails; decision: GateDecision }> {
  return Effect.runPromise(evaluatePrEffect(deps, event, number, mergeGroupSha));
}

export const evaluatePrEffect = Effect.fnUntraced(function* (deps: HygieneDeps, event: "pull_request" | "merge_group", number: number, mergeGroupSha?: string) {
  const gh = deps.github;
  const pr = yield* port(() => gh.getPr(number));
  const [commits, files, rawApprovals, person] = yield* Effect.all([
    port(() => gh.listCommits(number)), port(() => gh.listFiles(number)), port(() => gh.listApprovals(number)),
    Effect.result(port(() => deps.api.person(pr.author_id))),
  ], { concurrency: "unbounded" });
  const maintainer = yield* port(() => gh.isMaintainer(pr.author_id));
  // An absent account has not passed T1 sign-in. An outage must instead mark the author unverified.
  const missing = Result.isFailure(person) && person.failure instanceof Error && person.failure.name === "PersonNotFoundError";
  const authorUnverified = Result.isFailure(person) && !missing;
  const author: Awaited<ReturnType<TaskApiPort["person"]>> = Result.isSuccess(person)
    ? person.success : { tier: missing ? "T0" : "T1", open_prs: 0 };
  const ids = rawApprovals.map((a) => a.user_id);
  let approvals: Approval[] = [];
  if (ids.length > 0) {
    // Fails closed: when the API cannot answer, no approval counts.
    const info = yield* Effect.result(port(() => deps.api.approvers(number, ids, { author: pr.author_id, commits })));
    if (Result.isSuccess(info)) {
      approvals = yield* Effect.forEach(info.success, a =>
        Effect.map(port(() => gh.isMaintainer(a.user_id)), maintainer => ({ ...a, maintainer })),
      { concurrency: "unbounded" });
    }
  }
  const changed = files.filter((f) => f.status !== "removed");
  // Same reads as one at a time, a few in flight; records are built in file order afterwards.
  const headTexts = yield* Effect.forEach(changed.filter((f) => TEXT.test(f.path)), (f) =>
    Effect.map(port(() => gh.readFile(pr.head_sha, f.path)), (t) => [f.path, t] as const),
  { concurrency: FILE_READ_CONCURRENCY });
  const contents: Record<string, string> = {};
  for (const [path, t] of headTexts) if (t !== undefined) contents[path] = t;
  let baseContents: Record<string, string> | undefined;
  const parsedBranch = parseBranch(pr.head_ref);
  if (!maintainer && gh.readBaseFile) {
    const basePaths = new Set<string>();
    if ((parsedBranch?.kind === "withdrawal" || parsedBranch?.kind === "amendment") && parsedBranch.finding) {
      basePaths.add(`findings/${parsedBranch.finding}/finding.md`);
    }
    for (const f of files) {
      if (f.status === "modified" && f.path.endsWith(".md") && !f.path.startsWith("people/")) basePaths.add(f.path);
    }
    if (basePaths.size > 0) {
      const baseTexts = yield* Effect.forEach([...basePaths], (bp) =>
        Effect.map(port(() => gh.readBaseFile!(number, bp)), (bt) => [bp, bt] as const),
      { concurrency: FILE_READ_CONCURRENCY });
      baseContents = {};
      for (const [bp, bt] of baseTexts) if (bt !== undefined) baseContents[bp] = bt;
    }
  }
  // ADR 0047 (no backdating): the gate compares a changed governance/bug-credits.yaml with the base copy, for every author.
  const bugCreditsBase = gh.readBaseFile && files.some((f) => f.path === BUG_CREDITS_PATH && (f.status === "modified" || f.status === "renamed"))
    ? yield* port(() => gh.readBaseFile!(number, BUG_CREDITS_PATH))
    : undefined;
  // An amendment is allowed once, before review (ADR-1002): count what the finding already has on the base branch.
  let amendmentBase: GateInput["amendmentBase"];
  if (!maintainer && parsedBranch?.kind === "amendment" && parsedBranch.finding && gh.listBaseDir) {
    const dir = `findings/${parsedBranch.finding}`;
    const [reviews, decisions, top] = yield* Effect.all([
      port(() => gh.listBaseDir!(number, `${dir}/reviews`)),
      port(() => gh.listBaseDir!(number, `${dir}/decisions`)),
      port(() => gh.listBaseDir!(number, dir)),
    ], { concurrency: 3 });
    amendmentBase = {
      reviews: reviews.filter((n) => n.endsWith(".md")).length,
      decisions: decisions.filter((n) => n.endsWith(".md")).length,
      withdrawn: top.includes("withdrawal.md"),
    };
  }
  // After the contents: a review PR may name its lease only in the review record it adds.
  const authorEffectiveTier: Tier = maintainer && (author.tier === "T0" || author.tier === "T1" || author.tier === "T2") ? "T3" : author.tier;
  const tiers = authorUnverified ? undefined : new Map<number, Tier>([[pr.author_id, authorEffectiveTier]]);
  // Wait for the lease read even if tree resolution fails: no retry should outlive this evaluation.
  const needsHolderIds = parsedBranch?.kind === "proposal" && deps.api.heldIds !== undefined
    && unreservedRecordIds(files, contents, new Set()).length > 0;
  const [lease, held, tree] = yield* Effect.all([
    verify(deps, pr, contents),
    needsHolderIds
      ? Effect.result(port(() => deps.api.heldIds!(pr.author_id)))
      : Effect.succeed(undefined),
    Effect.result(port(() => deps.validateTree(pr, changed.map((f) => f.path), mergeGroupSha, tiers))),
  ], { concurrency: 3 });
  if (Result.isFailure(tree)) return yield* Effect.fail(tree.failure);
  const treeIssues = tree.success;
  let holderReservedIds: string[] | undefined;
  let heldIdsUnverified = false;
  if (held !== undefined) {
    if (Result.isSuccess(held)) {
      holderReservedIds = held.success.reserved_ids;
    } else if ((held.failure as { status?: number } | undefined)?.status !== 404) {
      heldIdsUnverified = true;
    }
  }
  const queueHeadChanged = event === "merge_group" && mergeGroupSha !== undefined && gh.queueHeadChanged !== undefined
    ? yield* port(() => gh.queueHeadChanged!(number, mergeGroupSha)) : false;
  const body = pr.body ?? "";
  const decision = evaluateGate({
    event,
    pr: { number, head_sha: pr.head_sha, branch: pr.head_ref, title: pr.title, body, author_id: pr.author_id, author_login: pr.author_login, draft: pr.draft },
    commits, files, filesIncomplete: pr.changed_files === undefined || files.length < pr.changed_files,
    contents, ...(baseContents ? { baseContents } : {}), ...(bugCreditsBase !== undefined ? { bugCreditsBase } : {}), ...(amendmentBase ? { amendmentBase } : {}), form: parsePrForm(body), author: { ...author, maintainer, unverified: authorUnverified || heldIdsUnverified }, lease,
    ...(holderReservedIds !== undefined ? { holder_reserved_ids: holderReservedIds } : {}),
    approvals, treeIssues,
    sameRepository: pr.sameRepository,
    orchestratorBotUserId: deps.orchestratorBotUserId,
    queueHeadChanged,
    now: new Date(deps.nowMs?.() ?? Date.now()).toISOString(),
  }, deps.policy);
  return { pr, decision, lease };
});

/** Check-run text is built only from structured fields (REQ-577): reason codes, rule IDs and paths. */
export function checkOutput(d: GateDecision): { title: string; summary: string } {
  const lines = [`status: ${d.summary.status}`, `reasons: ${d.summary.reasons.join(", ")}`, `errors: ${d.summary.error_count}`, `flags: ${d.summary.flag_count}`];
  for (const n of d.notes) lines.push(`note: ${n}`);
  for (const i of d.issues.slice(0, 50)) lines.push(`- ${i.rule} ${JSON.stringify(i.path)}`);
  if (d.issues.length > 50) lines.push(`- (+${d.issues.length - 50} more)`);
  return { title: `${CHECK_NAME}: ${d.conclusion}`, summary: "```\n" + lines.join("\n") + "\n```" };
}

/**
 * `failing` when the author has something to fix. A gate that passes, or fails only while it waits on approvals
 * (`approval-required`, `platform-approval-required`), is `passing`: a new commit cannot supply an independent
 * approval, so the PR must not land on the author's attention list (protocol 5.2, issue 1131).
 */
export function authorChecks(d: GateDecision): "passing" | "failing" {
  return d.conclusion === "success" || waitsOnOthers(d.reasons) ? "passing" : "failing";
}

const intakeEvent = Effect.fnUntraced(function* (deps: HygieneDeps, pr: PrDetails, d: GateDecision) {
  const ev: Record<string, unknown> = {
    type: "pr.opened", pr: pr.number, author: pr.author_id, author_login: pr.author_login,
    lease: parseBranch(pr.head_ref)?.lease ?? null, checks: authorChecks(d), head_sha: pr.head_sha,
    pr_url: `${deps.repoUrl}/pull/${pr.number}`,
  };
  const intake = d.intake;
  if (intake) {
    const text = yield* port(() => deps.github.readFile(pr.head_sha, `findings/${intake.finding_id}/finding.md`));
    if (text !== undefined) {
      try {
        const { data, body } = parseFrontMatter(text);
        ev.submission_gate = "passed";
        ev.finding = {
          id: intake.finding_id, title: String(data.title ?? ""), claim: String(data.claim ?? ""), body,
          finding_type: String(data.finding_type ?? ""), claimed_severity: String(data.claimed_severity ?? ""),
        };
      } catch {
        ev.submission_gate = "failed";
      }
    }
  }
  return ev;
});

export interface HygieneResult {
  evaluated: number[];
  closed: number[];
  intake: string[];
  /** `queue-tip` skips only check publication; PR moderation still runs. */
  skipped?: "base-missing" | "queue-tip" | "inactive-group" | "check-event";
  merge_group?: "pending" | "success" | "failure";
  reason?: string;
}

/** Review actions that change which approvals count, so the gate (e.g. `platform-approval-required`) is re-run. */
export const REVIEW_REEVALUATE = /^pull_request_review\.(?:submitted|dismissed)$/;

/** PR changes that need a fresh gate; closing a PR separately rechecks waiting submissions. */
export const PR_REEVALUATE = /^pull_request\.(?:opened|reopened|synchronize|edited|ready_for_review|labeled|unlabeled)$/;

/** At most this many waiting PRs are evaluated again per closed PR, and none is started after the deadline. */
export const RECHECK_MAX = 5;
export const RECHECK_DEADLINE_MS = 25_000;

/**
 * A PR of `authorLogin` was merged or closed, so the author may be back under the open-PR limit: evaluate the
 * author's PRs that wait on it (label `hygiene:open-pr-limit`) again, oldest first. Like a review event this only
 * re-posts `shrincs-gate` and the labels; it never closes a PR and records no intake. Each PR counts the author's
 * open PRs afresh, so the ones still over the limit keep waiting. One failed evaluation does not stop the others.
 */
const recheckWaiting = Effect.fnUntraced(function* (deps: HygieneDeps, authorLogin: string, res: HygieneResult) {
  if (!deps.github.listOpenPrsByAuthor || !authorLogin) return res;
  const now = deps.nowMs ?? Date.now;
  const start = now();
  const waiting = yield* port(() => deps.github.listOpenPrsByAuthor!(authorLogin, OPEN_PR_LIMIT_LABEL));
  let failure: Cause.Cause<unknown> | undefined;
  for (const n of waiting.slice(0, RECHECK_MAX)) {
    if (now() - start > RECHECK_DEADLINE_MS) break;
    const result = yield* Effect.exit(handlePrGate(deps, n, RECHECK_KIND));
    if (Exit.isSuccess(result)) {
      res.evaluated.push(...result.value.evaluated);
    } else {
      // Out of GitHub calls for this invocation: the rest wait for the next closed PR (or their own next event).
      if (Cause.squash(result.cause) instanceof BudgetExhaustedError) break;
      failure ??= result.cause;
    }
  }
  if (failure) return yield* Effect.failCause(failure);
  return res;
});

/** `handlePrGate` kind for a re-evaluation that must not close the PR or record intake. */
const RECHECK_KIND = "recheck.open-pr-limit";

/**
 * Entry point for `pull_request.*`, `pull_request_review.submitted|dismissed` and `merge_group.checks_requested`
 * events routed to `hygiene`.
 */
export function handleHygiene(event: NormalizedEvent, deps: HygieneDeps): Promise<HygieneResult> {
  return Effect.runPromise(handleHygieneEffect(event, deps));
}

export const handleHygieneEffect = Effect.fnUntraced(function* (event: NormalizedEvent, deps: HygieneDeps) {
  const res: HygieneResult = { evaluated: [], closed: [], intake: [] };
  if (event.review && REVIEW_REEVALUATE.test(event.kind)) {
    // A maintainer approval (or a dismissal) changes the approvals the gate counts: re-post `shrincs-gate` and the
    // labels for the PR's current head. No close and no intake here; those stay on pull_request events.
    const n = event.review.pr;
    if (!Number.isInteger(n) || n <= 0) return res;
    // A plain comment review changes no approval (listApprovals ignores COMMENTED), so it costs no API calls.
    if (event.kind === "pull_request_review.submitted" && event.review.state.toLowerCase() === "commented") return res;
    const current = yield* port(() => deps.github.getPr(n));
    if (current.state !== undefined && current.state !== "open") return res;
    return yield* handlePrGate(deps, n, event.kind);
  }
  if (event.merge_group) {
    if (event.kind !== "merge_group.checks_requested") return res;
    // One check run on the synthetic merge-group SHA: success only when every PR in the batch passes.
    const groupSha = event.merge_group.head_sha;
    const nums = yield* port(() => deps.github.prsForMergeGroup(groupSha));
    const decisions = yield* Effect.forEach(nums, n => evaluatePrEffect(deps, "merge_group", n, groupSha), { concurrency: "unbounded" });
    // A green gate that still carries a wait reason (an unreachable lease or author lookup) must never pass a merge
    // group: holding the check keeps the group from merging until verification recovers.
    const failing = decisions.filter((x) => !gatePassedCleanly(x.decision));
    const summary = [
      `prs: ${nums.join(", ") || "unresolved"}`,
      `failing: ${nums.length ? failing.map((x) => x.pr.number).join(", ") || "none" : "unresolved"}`,
      ...failing.map(({ pr, decision }) => `pr ${pr.number}: ${decision.reasons.join(", ")}`),
    ];
    res.evaluated = nums;
    yield* port(() => deps.github.postCheckRun({
      name: CHECK_NAME, head_sha: groupSha, external_id: "merge-group",
      conclusion: nums.length > 0 && failing.length === 0 ? "success" : "failure",
      output: { title: `${CHECK_NAME}: merge group`, summary: "```\n" + summary.join("\n") + "\n```" },
    }));
    return res;
  }
  if (
    event.kind === "check_run.completed" &&
    event.check?.name === "record-pr" &&
    event.check.conclusion === "failure" &&
    event.check.app_slug === "github-actions" &&
    event.check.pull_requests.length > 0
  ) {
    for (const prNum of event.check.pull_requests.slice(0, 5)) {
      if (!Number.isInteger(prNum) || prNum <= 0) continue;
      const cur = yield* port(() => deps.github.getPr(prNum));
      if (cur.state !== "open" || cur.draft || cur.head_ref.startsWith("m/") || cur.head_sha !== event.check.head_sha) continue;
      res.evaluated.push(prNum);
      if (deps.github.commentOnPr) {
        const body = formatRecordPrCloseComment(prNum, cur.head_sha);
        yield* commentOrLog(deps, prNum, body, "record-pr-feedback");
      }
    }
    return res;
  }
  if (event.pr && event.kind === "pull_request.closed") return yield* recheckWaiting(deps, event.pr.author_login, res);
  if (!event.pr || !PR_REEVALUATE.test(event.kind)) return res;
  if (event.pr.state !== "open") return res;
  return yield* handlePrGate(deps, event.pr.number, event.kind);
});

const handlePrGate = Effect.fnUntraced(function* (deps: HygieneDeps, number: number, kind: string) {
  const { pr, decision, lease } = yield* evaluatePrEffect(deps, "pull_request", number);
  const res: HygieneResult = { evaluated: [pr.number], closed: [], intake: [] };
  // The open-PR limit is admission-only. All other holds, including an unreachable lease
  // service, are binding on a queued entry. Never issue a queue success from a PR event.
  const revoke = decision.reasons.some(reason => reason !== "ok" && reason !== "limit-open-prs");
  const reconciliation = yield* Effect.result(port(() => deps.reconcileQueueEligibility?.(pr, revoke) ?? Promise.resolve()));
  // SEC-08: Apply labels strictly before publishing `shrincs-gate` so a hold label is always applied before
  // `check_run.completed` can wake downstream consumers (and if applying labels fails, no check run is posted).
  if (decision.labels.add.length || decision.labels.remove.length) yield* port(() => deps.github.setLabels(pr.number, decision.labels));
  // Only the check is SHA-scoped. Defer queue failures until PR-number moderation completes.
  const tip = yield* Effect.result(port(() => deps.isQueueTip(pr.head_sha)));
  if (Result.isSuccess(tip)) {
    if (tip.success) res.skipped = "queue-tip";
    else if (Result.isSuccess(reconciliation) || decision.conclusion === "failure") {
      yield* port(() => deps.github.postCheckRun({ name: CHECK_NAME, head_sha: pr.head_sha, external_id: `pr:${pr.number}`, conclusion: decision.conclusion, output: checkOutput(decision) }));
    }
  }
  const close = decision.close;
  const shouldClose = Boolean(close) && !REVIEW_REEVALUATE.test(kind) && kind !== RECHECK_KIND && kind !== "pull_request.reopened" && !pr.draft;
  if (shouldClose && close) {
    if (deps.github.commentOnPr) {
      const comment = formatGateCloseComment({
        number: pr.number,
        headSha: pr.head_sha,
        branchParsed: parseBranch(pr.head_ref) !== undefined,
        decision,
        lease: lease.lease,
        leaseActive: lease.status === "active" || lease.status === "grace",
        closed: true,
      });
      // The close goes ahead even when the explanation could not be posted; the failure is logged.
      yield* commentOrLog(deps, pr.number, comment, "close");
    }
    yield* port(() => deps.github.close(pr.number, close));
    res.closed.push(pr.number);
  } else if (
    deps.github.commentOnPr &&
    decision.conclusion === "failure" &&
    !pr.draft &&
    !pr.head_ref.startsWith("m/") &&
    /^pull_request\.(?:opened|synchronize|edited)$/.test(kind) &&
    !waitsOnOthers(decision.reasons)
  ) {
    // Keep fixable PRs open and post structured remediation feedback so contributors can edit or push in place.
    const comment = formatGateCloseComment({
      number: pr.number,
      headSha: pr.head_sha,
      branchParsed: parseBranch(pr.head_ref) !== undefined,
      decision,
      lease: lease.lease,
      leaseActive: lease.status === "active" || lease.status === "grace",
      closed: false,
    });
    yield* commentOrLog(deps, pr.number, comment, "feedback");
  }
  // Record the PR with the Task API (REQ-1211 intake only once submission-gate passed; never for closed PRs).
  // `pr` was read from GitHub for this run: when it is no longer open (the webhook waited, and the PR was closed or
  // merged meanwhile), nothing is posted, so a late run cannot put it back on the author's attention list as
  // failing (issues 4539, 16785).
  const live = pr.state === undefined || pr.state === "open";
  if (!shouldClose && live && /^pull_request\.(?:opened|reopened|synchronize|edited)$/.test(kind)) {
    const ev = yield* intakeEvent(deps, pr, decision);
    if (kind === "pull_request.synchronize") ev.type = "pr.synchronized";
    // The reconciler sweeper retries from GitHub state (REQ-741); never fail the check for this.
    const posted = yield* Effect.isSuccess(port(() => deps.api.postEvent(ev)));
    if (posted && ev.submission_gate === "passed") res.intake.push(decision.intake!.finding_id);
  } else if (!shouldClose && live && authorChecks(decision) === "passing") {
    // Any other run of the gate on an open PR (a review, a label, ready for review, or the bounded open-PR recheck)
    // that is passing, including wait-only failures such as approval-required, tells the Task API so. Without this a
    // PR that failed once and later passed or began waiting on approvals stayed `failing-pr` until its next push and
    // blocked its author's leases (issues 17658, 52123). Best effort, like the above.
    yield* Effect.isSuccess(port(() => deps.api.postEvent({ type: "pr.checks", pr: pr.number, conclusion: "success", head_sha: pr.head_sha })));
  }
  if (Result.isFailure(tip)) return yield* Effect.fail(tip.failure);
  if (Result.isFailure(reconciliation)) return yield* Effect.fail(reconciliation.failure);
  return res;
});
