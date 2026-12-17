/**
 * Translates queued `MirrorFeedbackQueueMessage` SQS records into HMAC-v2 signed
 * `POST /internal/events` (`type: "mirror.feedback"`) calls to the private Task API host.
 */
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
  lookupRepoPermission?: (mirrorRepo: string, login: string) => Promise<string | null>;
  postMirrorComment?: (mirrorRepo: string, githubNumber: number, body: string) => Promise<void>;
  now?: () => Date;
}

export interface TranslateResult {
  forwarded: boolean;
  reason?: string;
  finding_id?: string;
  second_look_task?: string | null;
}

export async function translateMirrorFeedback(
  msg: MirrorFeedbackQueueMessage,
  cfg: TranslatorConfig,
  deps: TranslatorDeps,
): Promise<TranslateResult> {
  const mirrorKey = cfg.mirrorKeyByRepo.get(msg.mirror_repo.toLowerCase());
  if (!mirrorKey) return { forwarded: false, reason: "unknown-mirror-repo" };

  const rawFindingId = msg.finding_id ?? (await deps.lookupFindingId?.(msg.mirror_repo, msg.github_number)) ?? null;
  const findingId = rawFindingId && /^FND-\d{6,}$/i.test(rawFindingId) ? rawFindingId.toUpperCase() : null;
  if (!findingId) return { forwarded: false, reason: "unlinked-mirror-thread" };

  const repoPermission = (await deps.lookupRepoPermission?.(msg.mirror_repo, msg.actor_login)) ?? null;
  const payload = {
    type: "mirror.feedback",
    finding_id: findingId,
    mirror_key: mirrorKey,
    mirror_repo: msg.mirror_repo,
    github_number: msg.github_number,
    github_event_id: `${msg.delivery_id}:${msg.event_name}:${msg.action}`,
    actor_github_id: msg.actor_github_id,
    actor_login: msg.actor_login,
    repo_permission: repoPermission,
    labels: msg.labels,
    body: msg.body,
    review_state: msg.review_state,
    pr_merged: msg.pr_merged,
  };

  const bodyStr = JSON.stringify(payload);
  const path = "/internal/events";
  const now = deps.now ?? (() => new Date());
  const signedHeaders = signInternal(
    cfg.internalHmacSecret,
    String(Math.floor(now().getTime() / 1000)),
    `mirror-${msg.delivery_id}`,
    bodyStr,
    { method: "POST", pathWithQuery: path },
  );

  const url = `${cfg.apiBase.replace(/\/$/, "")}${path}`;
  const res = await deps.fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...signedHeaders },
    body: bodyStr,
  });
  if (!res.ok) {
    throw new Error(`mirror-feedback-translator: POST ${path} failed with ${res.status}`);
  }
  const json = (await res.json()) as {
    result?: {
      recorded?: boolean;
      authoritative?: boolean;
      disposition?: string | null;
      usefulness?: string | null;
      second_look_task?: string | null;
    };
  };
  const r = json.result ?? {};
  if (cfg.postAckComments && deps.postMirrorComment && r.recorded && r.second_look_task) {
    const comment = renderFeedbackAckComment({
      findingId,
      siteOrigin: cfg.siteOrigin,
      classification: r.disposition ?? r.usefulness ?? "feedback",
      secondLookTask: r.second_look_task,
      authoritative: r.authoritative === true,
    });
    await deps.postMirrorComment(msg.mirror_repo, msg.github_number, comment);
  }
  return { forwarded: true, finding_id: findingId, second_look_task: r.second_look_task ?? null };
}
