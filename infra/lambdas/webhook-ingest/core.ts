// webhook-ingest core (03 §2.3 D "Webhook flow"; 01 §6.1 internal HMAC credential; REQ-741, REQ-762).
// Routing is pure. The Effect workflow owns the dedup claim while it sends and records each route.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import * as Effect from "effect/Effect";
import { DELIVERY_ID_RE } from "../../../checker/src/internal-hmac.ts";
import type { Logger } from "../lib/env.ts";
import { effectivePrAuthor } from "../lib/github.ts";

export const MAX_BODY_BYTES = 1024 * 1024; // reject bodies over 1 MiB before any other work
export const BOT_SENDERS = new Set(["shrincs-review-bot[bot]", "shrincs-review-orchestrator[bot]"]);

export interface IngestRequest {
  headers: Record<string, string | undefined>; // lower-cased names
  body: string; // raw body, exactly as received
}

export type Route = "jobs" | "api" | "hygiene" | SideRoute;
/** Extra consumers wired by main.ts (ADR 5024): enabled with `IngestDeps.sideRoutes`. */
export type SideRoute = "merge-queue" | "site-deployer" | "orchestrator" | "train";

export interface SideRouteConfig {
  /** Path of the site workflow whose successful `workflow_run` on the default branch triggers `site-deployer`. */
  siteWorkflowPath: string;
  /** Repository the site workflow runs in (PLATFORM_REPO). */
  platformRepo: string;
  /** The merge-train queue exists (TRAIN_QUEUE_URL is not `disabled`). Off: no `train` route at all (ADR 5098). */
  train?: boolean;
}

export interface NormalizedEvent {
  kind: string; // e.g. "pull_request.opened"
  delivery: string;
  repo: string | null;
  sender: { id: number | null; login: string | null };
  pr?: {
    number: number;
    head_sha: string;
    base_ref: string;
    head_ref: string;
    head_repo: string | null;
    title: string;
    author_id: number;
    author_login: string;
    state: string;
    merged: boolean;
    merge_commit_sha: string | null;
    /** `pull_request.updated_at` (ISO), when the payload has it; orders pushes for the dispatcher's debounce. */
    updated_at?: string;
  };
  push?: { ref: string; before: string; after: string };
  merge_group?: { head_sha: string; head_ref: string; base_sha?: string; base_ref?: string };
  workflow_run?: { id: number; run_number?: number; run_attempt?: number; workflow_id?: number; path: string; head_branch: string; head_sha: string; event: string; status: string; conclusion: string | null };
  check?: { head_sha: string; status: string; conclusion: string | null; app_slug: string | null; name: string | null; pull_requests: number[]; external_id?: string | null };
  review?: { pr: number; state: string; user_id: number | null; commit_id: string | null };
  discussion?: { number: number; category: string | null; author_id: number | null };
}

/**
 * Delivery state keyed on sha256(body) (ADR 5026). GitHub's signature covers only the body, so the GUID cannot be the
 * dedup key (a captured body could be replayed with a fresh GUID); redeliveries are byte-identical, so a body whose
 * fan-out did not complete must still be processed, re-running only the routes that have not completed.
 */
export interface DedupStore {
  /** True once every route of this body completed. */
  isDone(bodyHash: string): Promise<boolean>;
  /** Exclusive processing lock with a TTL (a timed-out invocation's lock expires). */
  acquire(bodyHash: string): Promise<boolean>;
  release(bodyHash: string): Promise<void>;
  routeDone(bodyHash: string, route: Route): Promise<boolean>;
  markRoute(bodyHash: string, route: Route): Promise<void>;
  finish(bodyHash: string): Promise<void>;
}

/** Internal labels only: neither GitHub header is signed. */
export type FanoutFailure =
  | { operation: "is-done" | "acquire" | "audit" | "finish" }
  | { operation: "route-done" | "send" | "mark-route"; route: Route };

export interface IngestDeps {
  webhookSecret: string;
  /**
   * Conditional put (`If-None-Match: *`). Resolves false when the key already exists. With `dedup` set this is only
   * the write-once raw-payload audit copy (`audit/<delivery>`); without it, it is also the (legacy) dedup marker.
   */
  putIfAbsent(key: string, body: string): Promise<boolean>;
  send(route: Route, event: NormalizedEvent): Promise<void>;
  /** Body-hash dedup with per-route completion (used by main.ts). */
  dedup?: DedupStore;
  /** Best-effort warning when an owned delivery lock may have to expire. */
  logger?: Pick<Logger, "warn">;
  onFanoutFailure?: (failure: FanoutFailure) => void;
  /**
   * Numeric `sender.id`s of the bot and orchestrator App bot users (BOT_SENDER_IDS, 03 §2.3 D step 2). When set, the
   * label-loop filter matches on these IDs only; when unset it falls back to the bot logins.
   */
  botSenderIds?: ReadonlySet<number>;
  /** Optional override for fallback bot sender logins (`BOT_SENDER_LOGINS`). */
  botSenderLogins?: ReadonlySet<string>;
  /** Optional override for maximum webhook body bytes (`MAX_BODY_BYTES`). */
  maxBodyBytes?: number;
  /** Explicit allowlist of trusted PR-broker numeric bot user IDs for `effectivePrAuthor` (SEC-31). */
  prBrokerBotUserIds?: ReadonlySet<number> | readonly number[];
  /** When set, also route to merge-queue / site-deployer / orchestrator (sideRoutesFor). */
  sideRoutes?: SideRouteConfig;
}

export interface IngestResult {
  status: number;
  outcome: "accepted" | "duplicate" | "in-progress" | "ignored-bot-label" | "ignored-event" | "bad-signature" | "too-large" | "bad-request";
  routes?: Route[];
}

export function signGithub(secret: string, body: string): string {
  return `sha256=${createHmac("sha256", secret).update(body, "utf8").digest("hex")}`;
}

/** Constant-time check of `X-Hub-Signature-256`. */
export function verifyGithubSignature(secret: string, body: string, header: string | undefined): boolean {
  if (!header || !header.startsWith("sha256=")) return false;
  const expected = Buffer.from(signGithub(secret, body), "utf8");
  const given = Buffer.from(header, "utf8");
  return expected.length === given.length && timingSafeEqual(expected, given);
}

/** Headers for `POST /internal/events`: the shared implementation (ADR 0007). */
export { signInternal } from "../../../checker/src/internal-hmac.ts";

type Json = Record<string, any>; // GitHub payloads are untrusted, shape-checked field by field below

function str(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}
function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

export function normalize(
  eventName: string,
  delivery: string,
  p: Json,
  opts?: { prBrokerBotUserIds?: ReadonlySet<number> | readonly number[] },
): NormalizedEvent {
  const action = str(p.action);
  const ev: NormalizedEvent = {
    kind: action ? `${eventName}.${action}` : eventName,
    delivery,
    repo: str(p.repository?.full_name),
    sender: { id: num(p.sender?.id), login: str(p.sender?.login) },
  };
  if (eventName === "pull_request" && p.pull_request) {
    const pr = p.pull_request;
    const headRepo = str(pr.head?.repo?.full_name);
    const { author_id, author_login } = effectivePrAuthor({
      targetRepo: ev.repo,
      user: { id: num(pr.user?.id), login: str(pr.user?.login), type: str(pr.user?.type) },
      headRepoFullName: headRepo,
      headRepoOwner: { id: num(pr.head?.repo?.owner?.id), login: str(pr.head?.repo?.owner?.login) },
      ...(opts?.prBrokerBotUserIds !== undefined ? { prBrokerBotUserIds: opts.prBrokerBotUserIds } : {}),
    });
    ev.pr = {
      number: num(pr.number) ?? 0,
      head_sha: str(pr.head?.sha) ?? "",
      base_ref: str(pr.base?.ref) ?? "",
      head_ref: str(pr.head?.ref) ?? "",
      head_repo: headRepo,
      title: str(pr.title) ?? "",
      author_id,
      author_login,
      state: str(pr.state) ?? "",
      merged: pr.merged === true,
      merge_commit_sha: str(pr.merge_commit_sha),
    };
    const updatedAt = str(pr.updated_at);
    if (updatedAt) ev.pr.updated_at = updatedAt;
  }
  if (eventName === "push") ev.push = { ref: str(p.ref) ?? "", before: str(p.before) ?? "", after: str(p.after) ?? "" };
  if (eventName === "merge_group" && p.merge_group) {
    ev.merge_group = {
      head_sha: str(p.merge_group.head_sha) ?? "", head_ref: str(p.merge_group.head_ref) ?? "",
      base_sha: str(p.merge_group.base_sha) ?? "", base_ref: str(p.merge_group.base_ref) ?? "",
    };
  }
  if (eventName === "workflow_run" && p.workflow_run) {
    const w = p.workflow_run;
    ev.workflow_run = {
      run_number: num(w.run_number) ?? 0, run_attempt: num(w.run_attempt) ?? 0, workflow_id: num(w.workflow_id) ?? 0,
      id: num(w.id) ?? 0, path: str(w.path) ?? "", head_branch: str(w.head_branch) ?? "", head_sha: str(w.head_sha) ?? "",
      event: str(w.event) ?? "", status: str(w.status) ?? "", conclusion: str(w.conclusion),
    };
  }
  if ((eventName === "check_run" || eventName === "check_suite") && (p.check_run || p.check_suite)) {
    const c = p.check_run ?? p.check_suite;
    const prs: unknown[] = Array.isArray(c.pull_requests) ? c.pull_requests : [];
    ev.check = {
      head_sha: str(c.head_sha) ?? "", status: str(c.status) ?? "", conclusion: str(c.conclusion), app_slug: str(c.app?.slug), name: str(c.name),
      // The creating App's own tag. merge-queue uses the gate's `pr:<number>` to find a fork PR (ADR 5034).
      external_id: str(c.external_id),
      pull_requests: prs.map((x) => num((x as Json)?.number)).filter((x): x is number => x !== null),
    };
  }
  if (eventName === "pull_request_review" && p.review && p.pull_request) {
    ev.review = { pr: num(p.pull_request.number) ?? 0, state: str(p.review.state) ?? "", user_id: num(p.review.user?.id), commit_id: str(p.review.commit_id) };
  }
  if ((eventName === "discussion" || eventName === "discussion_comment") && p.discussion) {
    ev.discussion = { number: num(p.discussion.number) ?? 0, category: str(p.discussion.category?.slug), author_id: num(p.discussion.user?.id) };
  }
  return ev;
}

/** Fan-out table: which internal consumers see which events. */
export function routesFor(eventName: string, action: string | null, p: Json): Route[] {
  switch (eventName) {
    case "pull_request": {
      const r: Route[] = ["hygiene", "api"];
      if (action === "opened" || action === "synchronize" || action === "reopened") r.push("jobs");
      return r;
    }
    case "merge_group":
      return ["hygiene", "jobs"];
    case "push":
      return typeof p.ref === "string" && p.ref === `refs/heads/${p.repository?.default_branch ?? "main"}` ? ["api", "jobs"] : [];
    case "pull_request_review":
    case "check_suite":
    case "check_run":
    case "workflow_run":
    case "issues":
    case "discussion":
    case "discussion_comment":
      return ["hygiene"];
    case "issue_comment":
    case "pull_request_review_comment":
      return ["hygiene"];
    case "installation":
    case "installation_repositories":
      return ["api"];
    default:
      return [];
  }
}

/** Site workflow runs that trigger site-deployer; same triggers as site-deployer/attestation.ts ALLOWED_TRIGGERS. */
export const SITE_TRIGGERS: readonly string[] = ["push", "schedule", "workflow_dispatch"];
export const SITE_BRANCH = "main";

/** Events that wake the merge train (ADR 5098), by event name and action. */
const TRAIN_PR_ACTIONS = new Set(["opened", "reopened", "synchronize", "closed", "edited", "labeled", "unlabeled", "ready_for_review", "converted_to_draft"]);
/** The checks the train reads: the gate, the PR's record-scope job, and GitHub's queue verdict (the hold rule). */
export const TRAIN_CHECKS: ReadonlySet<string> = new Set(["shrincs-gate", "record-pr", "ci-merge-group"]);
export const TRAIN_EVENTS: Readonly<Record<string, (action: string | null, p: Json) => boolean>> = {
  pull_request: (a) => a !== null && TRAIN_PR_ACTIONS.has(a),
  pull_request_review: (a) => a === "submitted" || a === "dismissed",
  check_run: (a, p) => a === "completed" && TRAIN_CHECKS.has(str(p.check_run?.name) ?? ""),
  merge_group: () => true,
  // The default branch only: merge-queue branches (gh-readonly-queue/*) and other refs move all the time.
  push: (_a, p) => str(p.ref) !== null && str(p.ref) === `refs/heads/${str(p.repository?.default_branch) ?? ""}`,
};

/** Extra fan-out for main.ts: merge-queue, site-deployer, the orchestrator event queue (ADR 5024) and the train queue (ADR 5098). */
export function sideRoutesFor(eventName: string, action: string | null, p: Json, cfg: SideRouteConfig): SideRoute[] {
  const r: SideRoute[] = [];
  // merge-queue re-evaluates when something that gates enqueueing changes.
  // Only the required `shrincs-gate` run gates enqueueing; informational job checks (`shrincs-job/*`) do not.
  // Mirror the consumer's no-candidate case only when the group gate carries no PRs.
  const groupOnly = str(p.check_run?.external_id) === "merge-group" && !p.check_run?.pull_requests?.length;
  if (eventName === "check_run" && action === "completed" && str(p.check_run?.name) === "shrincs-gate" &&
      str(p.check_run?.conclusion) === "success" && !groupOnly) r.push("merge-queue");
  if (eventName === "check_suite" && action === "completed") r.push("merge-queue");
  if (eventName === "pull_request_review" && (action === "submitted" || action === "dismissed")) r.push("merge-queue");
  if (eventName === "pull_request" && (action === "ready_for_review" || action === "labeled" || action === "unlabeled")) r.push("merge-queue");
  // site-deployer: a successful push, scheduled or manually dispatched run of the
  // site workflow on the platform repo's main, the only ref the deployer's attestation check accepts.
  const w = p.workflow_run;
  if (eventName === "workflow_run" && action === "completed" && w && str(p.repository?.full_name) === cfg.platformRepo &&
      str(w.path) === cfg.siteWorkflowPath && str(w.head_branch) === SITE_BRANCH && SITE_TRIGGERS.includes(str(w.event) ?? "") && str(w.conclusion) === "success") {
    r.push("site-deployer");
  }
  // Orchestrator event passes are triggered by new submissions (03 §2.3 C); it debounces itself.
  if (eventName === "pull_request" && (action === "opened" || action === "reopened" || action === "closed")) r.push("orchestrator");
  if ((eventName === "discussion" || eventName === "discussion_comment") && action === "created") r.push("orchestrator");
  // Merge train (ADR 5098): wake-ups only. The train re-reads GitHub before acting and never trusts a webhook's
  // conclusion. PR changes and gate results change eligibility; merge groups and pushes drive the hold rule and the tip.
  if (cfg.train && TRAIN_EVENTS[eventName]?.(action, p)) r.push("train");
  return r;
}

/**
 * The `/internal/events` body for an event routed to `api`, or null when the Task API has no event type for it
 * (PR intake is posted by `hygiene` after `submission-gate`, not here).
 */
export function toApiEvent(ev: NormalizedEvent): Record<string, unknown> | null {
  if (ev.pr && ev.kind === "pull_request.closed") return ev.pr.merged ? { type: "pr.merged", pr: ev.pr.number } : { type: "pr.closed", pr: ev.pr.number };
  if (ev.push) return { type: "push", ref: ev.push.ref, after: ev.push.after };
  return null;
}

export async function ingest(req: IngestRequest, deps: IngestDeps): Promise<IngestResult> {
  const maxBytes = deps.maxBodyBytes ?? MAX_BODY_BYTES;
  if (Buffer.byteLength(req.body, "utf8") > maxBytes) return { status: 413, outcome: "too-large" };
  if (!verifyGithubSignature(deps.webhookSecret, req.body, req.headers["x-hub-signature-256"])) {
    return { status: 401, outcome: "bad-signature" };
  }
  const eventName = req.headers["x-github-event"];
  const delivery = req.headers["x-github-delivery"];
  if (!eventName || !delivery || !DELIVERY_ID_RE.test(delivery)) return { status: 400, outcome: "bad-request" };
  let payload: Json;
  try {
    const parsed: unknown = JSON.parse(req.body);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { status: 400, outcome: "bad-request" };
    }
    payload = parsed as Json;
  } catch {
    return { status: 400, outcome: "bad-request" };
  }
  const action = str(payload.action);
  // Drop self-triggered label loops early (03 §2.3 D step 2).
  if ((action === "labeled" || action === "unlabeled") && isBotSender(payload, deps.botSenderIds, deps.botSenderLogins)) {
    return { status: 202, outcome: "ignored-bot-label" };
  }
  const routes: Route[] = routesFor(eventName, action, payload);
  if (deps.sideRoutes) routes.push(...sideRoutesFor(eventName, action, payload, deps.sideRoutes));
  return Effect.runPromise(deliverWebhook(req.body, delivery, eventName, payload, routes, deps));
}

export function bodyHash(body: string): string {
  return createHash("sha256").update(body, "utf8").digest("hex");
}

/** Bot label-loop filter: numeric sender IDs when configured, else the bot logins. */
export function isBotSender(p: Json, ids: ReadonlySet<number> | undefined, logins?: ReadonlySet<string>): boolean {
  if (ids && ids.size > 0) {
    const id = num(p.sender?.id);
    return id !== null && ids.has(id);
  }
  const allowLogins = logins && logins.size > 0 ? logins : BOT_SENDERS;
  return allowLogins.has(str(p.sender?.login) ?? "");
}

function deliveryIO<A>(work: () => Promise<A>) {
  return Effect.tryPromise({ try: work, catch: (cause) => cause });
}

const deliverWebhook = Effect.fnUntraced(function* (
  body: string, delivery: string, eventName: string, payload: Json, routes: Route[], deps: IngestDeps,
): Effect.gen.Return<IngestResult, unknown, import("effect/Scope").Scope> {
  const dd = deps.dedup;
  const h = dd ? bodyHash(body) : "";
  function fanoutIO<A>(failure: FanoutFailure, work: () => Promise<A>) {
    return deliveryIO(work).pipe(
      Effect.tapError(() => Effect.try(() => deps.onFanoutFailure?.(failure)).pipe(Effect.ignore)),
    );
  }
  if (dd) {
    if (yield* fanoutIO({ operation: "is-done" }, () => dd.isDone(h))) return { status: 200, outcome: "duplicate" };
    const acquired = yield* Effect.acquireRelease(
      fanoutIO({ operation: "acquire" }, () => dd.acquire(h)),
      (owned, exit) => {
        if (!owned) return Effect.void;
        // Neither cleanup nor its diagnostic may replace the delivery result.
        return deliveryIO(() => dd.release(h)).pipe(
          Effect.catch(() => Effect.try(() => deps.logger?.warn("webhook.lock-release-failed", {
            fanout: exit._tag === "Success" ? "completed" : "failed",
            fallback: "lock-expiry",
          }))),
          Effect.ignore,
        );
      },
    );
    // The reconciler retries once the current holder finishes or expires.
    if (!acquired) return { status: 409, outcome: "in-progress" };
  }
  const archived = yield* fanoutIO({ operation: "audit" }, () => deps.putIfAbsent(`audit/${delivery}`, body));
  if (!dd && !archived) return { status: 200, outcome: "duplicate" };
  if (dd || routes.length) {
    const ev = normalize(
      eventName,
      delivery,
      payload,
      deps.prBrokerBotUserIds !== undefined ? { prBrokerBotUserIds: deps.prBrokerBotUserIds } : undefined,
    );
    for (const route of routes) {
      if (dd && (yield* fanoutIO({ operation: "route-done", route }, () => dd.routeDone(h, route)))) continue;
      yield* fanoutIO({ operation: "send", route }, () => deps.send(route, ev));
      if (dd) yield* fanoutIO({ operation: "mark-route", route }, () => dd.markRoute(h, route));
    }
    if (dd) yield* fanoutIO({ operation: "finish" }, () => dd.finish(h));
  }
  return routes.length === 0 ? { status: 202, outcome: "ignored-event" } : { status: 202, outcome: "accepted", routes };
}, Effect.scoped, Effect.uninterruptible);
