/**
 * Translates queued `MirrorFeedbackQueueMessage` SQS records into HMAC-v2 signed
 * `POST /internal/events` (`type: "mirror.feedback"`) calls to the private Task API host.
 *
 * For multi-finding curated PRs / Decision Issues (`<!-- shrincs-finding-ids: ... -->`),
 * fans out feedback to EVERY constituent finding ID with deterministic per-finding
 * `X-Shrincs-Delivery` and `github_event_id` dedup keys so findings #2..N are never
 * dropped or deduplicated against finding #1.
 */
import { createHash } from "node:crypto";
import { signInternal } from "../../../checker/src/internal-hmac.ts";
import { renderFeedbackAckComment } from "../../../checker/src/mirror-docs.ts";
import type { MirrorFeedbackQueueMessage } from "../mirror-webhook/core.ts";

export interface TranslatorConfig {
  apiBase: string;
  internalHmacSecret: string;
  siteOrigin: string;
  /** Map of `shrincsnet/review-<repo>` (lowercased) -> `mirror_key` from `config/mirrors.yaml`. */
  mirrorKeyByRepo: ReadonlyMap<string, string>;
  postAckComments?: boolean;
}

export interface TranslatorDeps {
  fetch: typeof fetch;
  lookupFindingId?: (mirrorRepo: string, githubNumber: number) => Promise<string | null>;
  lookupFindingIds?: (mirrorRepo: string, githubNumber: number) => Promise<string[]>;
  lookupRepoPermission?: (mirrorRepo: string, login: string) => Promise<string | null>;
  postMirrorComment?: (mirrorRepo: string, githubNumber: number, body: string) => Promise<void>;
  now?: () => Date;
}

export interface FindingTranslateResult {
  finding_id: string;
  second_look_task: string | null;
  duplicate?: boolean;
}

export interface TranslateResult {
  forwarded: boolean;
  reason?: string;
  finding_id?: string;
  finding_ids?: string[];
  second_look_task?: string | null;
  results?: FindingTranslateResult[];
}

const SAFE_DELIVERY_RE = /^[A-Za-z0-9-]{1,100}$/;

/** Build a deterministic, `DELIVERY_ID_RE`-compliant per-finding HMAC delivery ID. */
export function buildFeedbackDeliveryId(deliveryId: string, findingId: string): string {
  const cleanFinding = findingId.trim().toUpperCase();
  const direct = `mirror-${deliveryId}-${cleanFinding}`;
  if (SAFE_DELIVERY_RE.test(direct)) return direct;
  const digest = createHash("sha256").update(`${deliveryId}:${cleanFinding}`, "utf8").digest("hex").slice(0, 48);
  const hashed = `mirror-${digest}-${cleanFinding}`;
  return SAFE_DELIVERY_RE.test(hashed) ? hashed : `mirror-${digest}`;
}

/** Build a deterministic per-finding `github_event_id` for `mirror_feedback` idempotency. */
export function buildFeedbackGithubEventId(
  deliveryId: string,
  eventName: string,
  action: string,
  findingId: string,
): string {
  return `${deliveryId}:${eventName}:${action}:${findingId.trim().toUpperCase()}`;
}

async function resolveTargetFindingIds(
  msg: MirrorFeedbackQueueMessage,
  deps: TranslatorDeps,
): Promise<string[]> {
  const candidates: string[] = [];
  if (Array.isArray(msg.finding_ids)) {
    for (const id of msg.finding_ids) {
      if (typeof id === "string" && id.trim()) candidates.push(id.trim().toUpperCase());
    }
  }
  if (typeof msg.finding_id === "string" && msg.finding_id.trim()) {
    candidates.push(msg.finding_id.trim().toUpperCase());
  }
  const unique = [...new Set(candidates)];
  if (unique.length > 0) return unique;

  const lookedUpMany = await deps.lookupFindingIds?.(msg.mirror_repo, msg.github_number);
  if (lookedUpMany && lookedUpMany.length > 0) {
    return [...new Set(lookedUpMany.map((id) => id.trim().toUpperCase()).filter(Boolean))];
  }
  const lookedUpOne = await deps.lookupFindingId?.(msg.mirror_repo, msg.github_number);
  if (lookedUpOne && lookedUpOne.trim()) {
    return [lookedUpOne.trim().toUpperCase()];
  }
  return [];
}

export async function translateMirrorFeedback(
  msg: MirrorFeedbackQueueMessage,
  cfg: TranslatorConfig,
  deps: TranslatorDeps,
): Promise<TranslateResult> {
  const mirrorKey = cfg.mirrorKeyByRepo.get(msg.mirror_repo.toLowerCase());
  if (!mirrorKey) return { forwarded: false, reason: "unknown-mirror-repo" };

  const findingIds = await resolveTargetFindingIds(msg, deps);
  if (findingIds.length === 0) return { forwarded: false, reason: "unlinked-mirror-thread" };

  const repoPermission = (await deps.lookupRepoPermission?.(msg.mirror_repo, msg.actor_login)) ?? null;
  const path = "/internal/events";
  const url = `${cfg.apiBase.replace(/\/$/, "")}${path}`;
  const now = deps.now ?? (() => new Date());

  const results: FindingTranslateResult[] = [];
  const ackBlocks: string[] = [];

  for (const findingId of findingIds) {
    const payload = {
      type: "mirror.feedback",
      finding_id: findingId,
      mirror_key: mirrorKey,
      mirror_repo: msg.mirror_repo,
      github_number: msg.github_number,
      github_event_id: buildFeedbackGithubEventId(msg.delivery_id, msg.event_name, msg.action, findingId),
      actor_github_id: msg.actor_github_id,
      actor_login: msg.actor_login,
      repo_permission: repoPermission,
      labels: msg.labels,
      body: msg.body,
      review_state: msg.review_state,
      pr_merged: msg.pr_merged,
    };

    const bodyStr = JSON.stringify(payload);
    const signedHeaders = signInternal(
      cfg.internalHmacSecret,
      String(Math.floor(now().getTime() / 1000)),
      buildFeedbackDeliveryId(msg.delivery_id, findingId),
      bodyStr,
      { method: "POST", pathWithQuery: path },
    );

    const res = await deps.fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...signedHeaders },
      body: bodyStr,
    });
    if (res.status === 409) {
      // Idempotent duplicate delivery on partial SQS retry: skip without blocking remaining findings.
      results.push({ finding_id: findingId, second_look_task: null, duplicate: true });
      continue;
    }
    if (!res.ok) {
      throw new Error(`mirror-feedback-translator: POST ${path} for ${findingId} failed with ${res.status}`);
    }
    const json = (await res.json()) as {
      result?: {
        recorded?: boolean;
        duplicate?: boolean;
        authoritative?: boolean;
        disposition?: string | null;
        usefulness?: string | null;
        second_look_task?: string | null;
      };
    };
    const r = json.result ?? {};
    results.push({
      finding_id: findingId,
      second_look_task: r.second_look_task ?? null,
      ...(r.duplicate ? { duplicate: true } : {}),
    });
    if (cfg.postAckComments && deps.postMirrorComment && r.recorded && r.second_look_task) {
      ackBlocks.push(
        renderFeedbackAckComment({
          findingId,
          siteOrigin: cfg.siteOrigin,
          classification: r.disposition ?? r.usefulness ?? "feedback",
          secondLookTask: r.second_look_task,
          authoritative: r.authoritative === true,
        }),
      );
    }
  }

  if (ackBlocks.length > 0 && cfg.postAckComments && deps.postMirrorComment) {
    await deps.postMirrorComment(msg.mirror_repo, msg.github_number, ackBlocks.join("\n\n---\n\n"));
  }

  return {
    forwarded: true,
    finding_id: findingIds[0],
    finding_ids: findingIds,
    second_look_task: results.find((r) => r.second_look_task)?.second_look_task ?? null,
    results,
  };
}
