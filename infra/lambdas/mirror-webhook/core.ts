/**
 * Isolated webhook ingest core for clean organizational mirror forks (`shrincs-mirror-bot`).
 *
 * Security invariants:
 * - Constant-time HMAC-SHA256 verification of `X-Hub-Signature-256`.
 * - Hard Protocol F4 check: drops any event whose `repository.full_name` is not inside `shrincsnet/` AND in `allowedRepos`.
 * - Drops self-triggered bot events to prevent feedback loops.
 * - Normalizes issue/PR label, comment, review, and close/merge payloads into `MirrorFeedbackQueueMessage` for SQS.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { assertOrgRepo } from "../lib/github.ts";

export const MAX_MIRROR_WEBHOOK_BYTES = 1_048_576;
const FINDING_MARKER_RE = /<!--\s*shrincs-finding-id:\s*(FND-\d{6,})\s*-->/i;

export interface MirrorFeedbackQueueMessage {
  delivery_id: string;
  event_name: string;
  action: string;
  mirror_repo: string;
  github_number: number;
  finding_id: string | null;
  actor_github_id: number;
  actor_login: string;
  labels: string[];
  body: string;
  review_state: string | null;
  pr_merged: boolean;
  received_at: string;
}

export interface MirrorWebhookConfig {
  webhookSecret: string;
  allowedRepos: readonly string[];
  botLogins?: readonly string[];
}

export interface MirrorWebhookDeps {
  enqueue: (msg: MirrorFeedbackQueueMessage) => Promise<void>;
  seenDelivery?: (hash: string) => Promise<boolean>;
  now?: () => Date;
}

export interface WebhookHttpRequest {
  headers: Record<string, string | undefined>;
  rawBody: string;
}

export interface WebhookHttpResponse {
  statusCode: number;
  body: string;
}

export function verifyGitHubSignature(secret: string, rawBody: string, headerValue: string | undefined): boolean {
  if (!headerValue || !headerValue.startsWith("sha256=")) return false;
  const expected = `sha256=${createHmac("sha256", secret).update(rawBody, "utf8").digest("hex")}`;
  const a = Buffer.from(headerValue, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function extractFindingIdFromBody(body: string | null | undefined): string | null {
  if (!body) return null;
  const m = FINDING_MARKER_RE.exec(body);
  return m ? m[1]!.toUpperCase() : null;
}

function header(headers: Record<string, string | undefined>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

export async function handleMirrorWebhook(
  req: WebhookHttpRequest,
  cfg: MirrorWebhookConfig,
  deps: MirrorWebhookDeps,
): Promise<WebhookHttpResponse> {
  if (Buffer.byteLength(req.rawBody, "utf8") > MAX_MIRROR_WEBHOOK_BYTES) {
    return { statusCode: 413, body: JSON.stringify({ error: "payload-too-large" }) };
  }
  const sig = header(req.headers, "x-hub-signature-256");
  if (!verifyGitHubSignature(cfg.webhookSecret, req.rawBody, sig)) {
    return { statusCode: 401, body: JSON.stringify({ error: "invalid-signature" }) };
  }

  const eventName = (header(req.headers, "x-github-event") ?? "").toLowerCase();
  const deliveryId = header(req.headers, "x-github-delivery") ?? createHash("sha256").update(req.rawBody).digest("hex");
  if (eventName === "ping") return { statusCode: 200, body: JSON.stringify({ ok: true, pong: true }) };

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(req.rawBody) as Record<string, unknown>;
  } catch {
    return { statusCode: 400, body: JSON.stringify({ error: "invalid-json" }) };
  }

  const repoObj = payload.repository as { full_name?: unknown } | undefined;
  const repoFull = typeof repoObj?.full_name === "string" ? repoObj.full_name : "";
  const allowedSet = new Set(cfg.allowedRepos.map((r) => r.trim().toLowerCase()));
  try {
    assertOrgRepo(repoFull);
  } catch {
    return { statusCode: 202, body: JSON.stringify({ ignored: "outside-org" }) };
  }
  if (!allowedSet.has(repoFull.toLowerCase())) {
    return { statusCode: 202, body: JSON.stringify({ ignored: "repo-not-allowlisted" }) };
  }

  const sender = payload.sender as { id?: unknown; login?: unknown; type?: unknown } | undefined;
  const actorId = typeof sender?.id === "number" ? sender.id : 0;
  const actorLogin = typeof sender?.login === "string" ? sender.login : "";
  const botLogins = new Set((cfg.botLogins ?? ["shrincs-mirror-bot[bot]", "shrincs-review-bot[bot]"]).map((b) => b.toLowerCase()));
  if (!actorId || !actorLogin || sender?.type === "Bot" || botLogins.has(actorLogin.toLowerCase())) {
    return { statusCode: 202, body: JSON.stringify({ ignored: "bot-sender" }) };
  }

  const action = typeof payload.action === "string" ? payload.action : "";
  const supported = new Set(["issues", "issue_comment", "pull_request", "pull_request_review", "pull_request_review_comment"]);
  if (!supported.has(eventName)) {
    return { statusCode: 202, body: JSON.stringify({ ignored: "unsupported-event" }) };
  }

  const bodyHash = createHash("sha256").update(req.rawBody).digest("hex");
  if (deps.seenDelivery && (await deps.seenDelivery(bodyHash))) {
    return { statusCode: 200, body: JSON.stringify({ ok: true, duplicate: true }) };
  }

  const issueOrPr = (payload.issue ?? payload.pull_request) as
    | {
        number?: unknown;
        body?: unknown;
        labels?: Array<{ name?: unknown }>;
        merged?: unknown;
        user?: { login?: unknown };
        head?: { repo?: { full_name?: unknown } | null };
      }
    | undefined;
  const githubNumber = typeof issueOrPr?.number === "number" ? issueOrPr.number : 0;
  if (!githubNumber) {
    return { statusCode: 202, body: JSON.stringify({ ignored: "missing-number" }) };
  }

  const labels = Array.isArray(issueOrPr?.labels)
    ? issueOrPr!.labels.map((l) => (typeof l?.name === "string" ? l.name : "")).filter(Boolean)
    : [];
  const commentObj = (payload.comment ?? payload.review) as { body?: unknown; state?: unknown } | undefined;
  const bodyText = typeof commentObj?.body === "string" ? commentObj.body : "";
  const reviewState = typeof commentObj?.state === "string" ? commentObj.state : null;

  // SEC-13: Only trust `<!-- shrincs-finding-id: FND-... -->` markers in items authored by the mirror bot
  // (and for pull requests, originating from the mirror repository itself rather than an external fork).
  const itemAuthorLogin = typeof issueOrPr?.user?.login === "string" ? issueOrPr.user.login.trim().toLowerCase() : "";
  const isBotAuthoredItem = Boolean(itemAuthorLogin) && botLogins.has(itemAuthorLogin);
  const prHeadRepo =
    payload.pull_request && typeof issueOrPr?.head?.repo?.full_name === "string"
      ? issueOrPr.head.repo.full_name.trim().toLowerCase()
      : null;
  const isForeignPrHead = prHeadRepo !== null && prHeadRepo !== repoFull.toLowerCase();
  const findingId =
    isBotAuthoredItem && !isForeignPrHead
      ? extractFindingIdFromBody(typeof issueOrPr?.body === "string" ? issueOrPr.body : null)
      : null;

  const msg: MirrorFeedbackQueueMessage = {
    delivery_id: deliveryId,
    event_name: eventName,
    action,
    mirror_repo: repoFull,
    github_number: githubNumber,
    finding_id: findingId,
    actor_github_id: actorId,
    actor_login: actorLogin,
    labels,
    body: bodyText,
    review_state: reviewState,
    pr_merged: issueOrPr?.merged === true,
    received_at: (deps.now ?? (() => new Date()))().toISOString(),
  };

  await deps.enqueue(msg);
  return { statusCode: 200, body: JSON.stringify({ ok: true, queued: deliveryId }) };
}
