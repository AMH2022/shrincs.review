// Lambda entrypoint for `mirror-feedback-translator` (SQS consumer -> HMAC-v2 POST /internal/events on Task API).
import { LambdaInvoker } from "../lib/aws/lambda.ts";
import { CachedSecretStore } from "../lib/aws/secrets.ts";
import { makeLogger, readEnv } from "../lib/env.ts";
import { GitHubClient, assertOrgRepo } from "../lib/github.ts";
import { StaticTokenSource } from "../lib/broker-client.ts";
import { extractFindingIdsFromBody, type MirrorFeedbackQueueMessage } from "../mirror-webhook/core.ts";
import { translateMirrorFeedback } from "./core.ts";

export const REQUIRED_ENV = [
  "TASK_API_BASE",
  "INTERNAL_HMAC_SECRET_ARN",
  "SITE_ORIGIN",
  "MIRROR_KEY_MAP_JSON",
  "BROKER_FUNCTION_NAME",
  "AWS_REGION",
] as const;

export const OPTIONAL_ENV = ["POST_ACK_COMMENTS"] as const;

interface SqsEvent {
  Records?: Array<{ messageId: string; body: string }>;
}

const secrets = new CachedSecretStore();
const invoker = new LambdaInvoker();

async function mintRepoToken(brokerFn: string, mirrorRepo: string): Promise<string> {
  assertOrgRepo(mirrorRepo);
  const res = await invoker.invoke<{ token?: string }>(brokerFn, { action: "token", repo: mirrorRepo });
  if (!res?.token) throw new Error(`mirror-feedback-translator: broker returned no token for ${mirrorRepo}`);
  return res.token;
}

export async function handler(event: SqsEvent) {
  const cfg = readEnv(REQUIRED_ENV, OPTIONAL_ENV);
  const log = makeLogger({ fn: "mirror-feedback-translator" });
  const internalHmacSecret = await secrets.getString(cfg.INTERNAL_HMAC_SECRET_ARN);
  const rawMap = JSON.parse(cfg.MIRROR_KEY_MAP_JSON) as Record<string, string>;
  const mirrorKeyByRepo = new Map<string, string>(
    Object.entries(rawMap).map(([k, v]) => [k.toLowerCase(), v]),
  );
  const postAckComments = cfg.POST_ACK_COMMENTS === "true";

  const batchItemFailures: Array<{ itemIdentifier: string }> = [];
  for (const rec of event.Records ?? []) {
    try {
      const msg = JSON.parse(rec.body) as MirrorFeedbackQueueMessage;
      const result = await translateMirrorFeedback(
        msg,
        {
          apiBase: cfg.TASK_API_BASE,
          internalHmacSecret,
          siteOrigin: cfg.SITE_ORIGIN,
          mirrorKeyByRepo,
          postAckComments,
        },
        {
          fetch,
          lookupFindingIds: async (mirrorRepo, githubNumber) => {
            try {
              const tok = await mintRepoToken(cfg.BROKER_FUNCTION_NAME, mirrorRepo);
              const gh = new GitHubClient({ tokens: new StaticTokenSource(tok), repo: mirrorRepo, budget: 4, maxWaitMs: 5_000 });
              const issue = await gh.request<{ body?: string | null }>(
                "GET",
                `/repos/${mirrorRepo}/issues/${githubNumber}`,
              );
              return extractFindingIdsFromBody(issue.data?.body ?? null);
            } catch {
              return [];
            }
          },
          lookupRepoPermission: async (mirrorRepo, login) => {
            try {
              const tok = await mintRepoToken(cfg.BROKER_FUNCTION_NAME, mirrorRepo);
              const gh = new GitHubClient({ tokens: new StaticTokenSource(tok), repo: mirrorRepo, budget: 4, maxWaitMs: 5_000 });
              const perm = await gh.request<{ permission?: string }>(
                "GET",
                `/repos/${mirrorRepo}/collaborators/${encodeURIComponent(login)}/permission`,
              );
              return typeof perm.data?.permission === "string" ? perm.data.permission : null;
            } catch {
              return null;
            }
          },
          postMirrorComment: async (mirrorRepo, githubNumber, body) => {
            const tok = await mintRepoToken(cfg.BROKER_FUNCTION_NAME, mirrorRepo);
            const gh = new GitHubClient({ tokens: new StaticTokenSource(tok), repo: mirrorRepo, budget: 4, maxWaitMs: 5_000 });
            await gh.request("POST", `/repos/${mirrorRepo}/issues/${githubNumber}/comments`, { body });
          },
        },
      );
      log.info("mirror-feedback.translated", { messageId: rec.messageId, ...result });
    } catch (err) {
      log.error("mirror-feedback.failed", { messageId: rec.messageId, error: err });
      batchItemFailures.push({ itemIdentifier: rec.messageId });
    }
  }
  return { batchItemFailures };
}
