// Lambda entrypoint for `auto-reviewer` (Node 22, ESM; ADR 0035). Outside the VPC: Bedrock, GitHub raw and the
// API's public origin are reached directly. Env: AUTO_REVIEW_MODELS (comma-separated review panel, cheapest first;
// default DEFAULT_PANEL), TASK_API_BASE, INTERNAL_HMAC_SECRET_ARN, AWS_REGION; prices from policy/orchestrator.yaml
// bundled at build. A single model in AUTO_REVIEW_MODELS (or the older AUTO_REVIEW_MODEL) is the original one-model path.
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { autoReviewDeliveryKey, type AutoReviewJob } from "@shrincs/checker";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Random from "effect/Random";
import * as Schedule from "effect/Schedule";
import { CachedSecretStore } from "../lib/aws/secrets.ts";
import { makeLogger } from "../lib/env.ts";
import { TaskApiClient } from "../lib/task-api.ts";
import { SessionProvider, sessionSecretArn } from "../orchestrator/session.ts";
import { BedrockProvider, type ConverseClient, type ConverseOutput } from "../orchestrator/providers.ts";
import { handle } from "./handler.ts";

export const REQUIRED_ENV = ["TASK_API_BASE", "INTERNAL_HMAC_SECRET_ARN", "AWS_REGION"] as const;
/**
 * Review panel (owner decision 2026-12-14: multi-lab Bedrock ensemble instead of Claude Opus 5.5, optimised for price
 * over latency). Cheapest first: Ergo 1.0 and Grok 4.7 review every item in parallel; Kimi K3.1 is called only when
 * they disagree or one fails. `global.zai.glm-5.4` is also priced below so it can be swapped in via `bedrock_model_ids`
 * once AWS allowlists `zai.glm-5.4` on this account.
 */
export const DEFAULT_PANEL = ["global.amazon.ergo-1.0", "global.xai.grok-4.7", "global.moonshotai.kimi-k3.1"] as const;
/**
 * USD per million tokens. Opus 5.5: UPPER BOUNDS above its list price ($4 input, $20 output, $0.20 cache read).
 * Ergo 1.0 (global) and Grok 4.7 (global): AWS Price List API rates, 2026-12-14 (Grok 4.7 cache write not listed,
 * taken as 1.25x input). Kimi K3.1 and GLM 5.4 are not in the Price List yet: the highest published Bedrock rates
 * (US tier) as upper bounds. Keep in step with policy/orchestrator.yaml (a unit test checks they are equal and >= list).
 */
export const LIST_PRICE_OPUS_5_5 = { input: 4, output: 20, cache_read: 0.2 } as const;
export const LIST_PRICES: Record<string, { input: number; output: number; cache_read: number }> = {
  "bedrock:global.amazon.ergo-1.0": { input: 1, output: 3, cache_read: 0.03 },
  "bedrock:global.xai.grok-4.7": { input: 2, output: 6, cache_read: 0.5 },
  "bedrock:global.moonshotai.kimi-k3.1": { input: 4.4, output: 22, cache_read: 0.44 },
  "bedrock:global.zai.glm-5.4": { input: 1.4, output: 4.4, cache_read: 0.28 },
};
export const PRICES: Record<string, { input: number; output: number; cache_read: number; cache_write: number }> = {
  "bedrock:us.anthropic.claude-opus-5-5": { input: 5, output: 25, cache_read: 0.5, cache_write: 6.25 },
  "bedrock:global.amazon.ergo-1.0": { input: 1, output: 3, cache_read: 0.03, cache_write: 1.25 },
  "bedrock:global.xai.grok-4.7": { input: 2, output: 6, cache_read: 0.5, cache_write: 2.5 },
  "bedrock:global.moonshotai.kimi-k3.1": { input: 4.4, output: 22, cache_read: 0.44, cache_write: 5.5 },
  "bedrock:global.zai.glm-5.4": { input: 1.54, output: 4.84, cache_read: 0.3, cache_write: 1.925 },
};
/**
 * Output caps. Reasoning models return thinking blocks that count as output tokens before the JSON answer, so 4,000
 * tokens can end a review mid-thought (stop reason max_tokens, invalid output). Only tokens used are billed; the cap
 * only raises the worst case reserved before each call.
 */
export const MAX_OUTPUT_TOKENS: Record<string, number> = {
  "global.amazon.ergo-1.0": 16_000,
  "global.xai.grok-4.7": 16_000,
  "global.moonshotai.kimi-k3.1": 16_000,
  "global.zai.glm-5.4": 16_000,
};

/** AUTO_REVIEW_MODELS, else AUTO_REVIEW_MODEL, else the job's model, else the default panel. */
export function panelModels(env: Record<string, string | undefined>, jobModel: string | undefined): string[] {
  const raw = env.AUTO_REVIEW_MODELS || env.AUTO_REVIEW_MODEL || jobModel || DEFAULT_PANEL.join(",");
  const ids = raw.split(/[,+]/).map((s) => s.trim()).filter(Boolean);
  return ids.length > 0 ? [...new Set(ids)] : [...DEFAULT_PANEL];
}

const MAX_FETCH_BYTES = 2 * 1024 * 1024; // 2 MiB cap to prevent 512 MiB Lambda OOM DoS
/** Deadline for one citation fetch attempt, body included; each retry gets a fresh one. */
export const CITATION_FETCH_TIMEOUT = Duration.seconds(15);

/** The slice of `fetch` the citation fetcher uses; tests pass a fake. */
export type CitationFetch = (url: string, init: RequestInit) => Promise<Response>;

const fetchCappedTextOnce = Effect.fnUntraced(function* (url: string, fetchImpl: CitationFetch) {
  // Scope closes in reverse order: cancel and unlock the reader, then cancel even an unread
  // response. Start cancellation before backoff without waiting for the peer.
  const r = yield* Effect.acquireRelease(
    Effect.tryPromise({
      try: (signal) => fetchImpl(url, { redirect: "error", signal }),
      catch: (error) => error,
    }),
    (response) => Effect.ignore(Effect.try(() => {
      void response.body?.cancel().catch(() => {});
    })),
    // The deadline below must be able to interrupt (and so abort) a hung request.
    { interruptible: true },
  );
  const citation = yield* Effect.try({
    try: () => {
      if (r.status === 404) return null;
      if (!r.ok) {
        const err = new Error(`HTTP ${r.status}`) as Error & { status?: number };
        err.status = r.status;
        throw err;
      }
      const cl = Number(r.headers.get("content-length") ?? "0");
      if (Number.isFinite(cl) && cl > MAX_FETCH_BYTES) throw new Error(`response exceeds ${MAX_FETCH_BYTES} bytes`);
      return { body: r.body };
    },
    catch: (error) => error,
  });
  if (citation === null) return null;
  const { body } = citation;
  if (!body) return "";
  const reader = yield* Effect.acquireRelease(
    Effect.try({ try: () => body.getReader(), catch: (error) => error }),
    // Cancel through the reader first (as lib/http-attempt.ts does): it works while a read is still pending
    // at the deadline, even where releaseLock refuses to drop the lock and body.cancel() would then reject.
    (reader) => Effect.ignore(Effect.try(() => {
      void reader.cancel().catch(() => {});
      reader.releaseLock();
    })),
  );
  return yield* Effect.tryPromise({ try: () => readCitationText(reader), catch: (error) => error });
}, Effect.scoped, Effect.timeoutOrElse({
  duration: CITATION_FETCH_TIMEOUT,
  // Same failure AbortSignal.timeout gave: no status (so it is retried) and the same review note.
  orElse: () => Effect.fail(new DOMException("The operation was aborted due to timeout", "TimeoutError")),
}));

async function readCitationText(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<string> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_FETCH_BYTES) throw new Error(`response exceeds ${MAX_FETCH_BYTES} bytes`);
    chunks.push(value);
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

const citationFetchRetry = Schedule.exponential(250).pipe(
  Schedule.upTo({ times: 2 }),
  Schedule.while(({ input }) => {
    if (input === null || input === undefined) return false;
    try {
      const status = (input as { status?: number }).status;
      return status === undefined || status === 429 || status >= 500;
    } catch {
      // An unreadable status cannot justify a retry or replace the original failure.
      return false;
    }
  }),
  // Additive jitter: a whole number of milliseconds in [0, 150).
  Schedule.addDelay(() => Random.nextIntBetween(0, 150, { halfOpen: true })),
);

/** Fetch a citation (capped at MAX_FETCH_BYTES), retrying 429, 5xx and statusless failures twice. */
export const fetchCitation = Effect.fn("AutoReviewer.fetchCitation")(function* (url: string, fetchImpl: CitationFetch = fetch) {
  return yield* fetchCappedTextOnce(url, fetchImpl).pipe(Effect.retry(citationFetchRetry));
});

export function fetchCappedText(url: string, fetchImpl: CitationFetch = fetch): Promise<string | null> {
  return Effect.runPromise(fetchCitation(url, fetchImpl));
}

export const TASK_API_TIMEOUT_MS = 25_000;
export const TASK_API_RETRIES = 4;

const logger = makeLogger({ fn: "auto-reviewer" });

function emitLogLine(line: string): void {
  if (line.startsWith("ALERT ")) {
    logger.error(line);
    return;
  }
  try {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed) && typeof parsed.msg === "string") {
      const { msg, ...fields } = parsed;
      logger.info(msg, fields);
      return;
    }
  } catch {
    // plain log line
  }
  logger.info(line);
}

let cachedClients: { region: string; base: string; bedrock: BedrockRuntimeClient; secrets: CachedSecretStore; api: TaskApiClient } | undefined;

function getClients(region: string, base: string, secretArn: string) {
  if (!cachedClients || cachedClients.region !== region || cachedClients.base !== base) {
    const bedrock = new BedrockRuntimeClient({ region, maxAttempts: 4 });
    const secrets = new CachedSecretStore(new SecretsManagerClient({ region }));
    const api = new TaskApiClient({
      base, secret: () => secrets.getString(secretArn),
      timeoutMs: TASK_API_TIMEOUT_MS, retries: TASK_API_RETRIES,
      onPostEventTimeout: ({ phase, retryCount, timeoutMs, elapsedMs }) => {
        logger.warn("auto_review.report_timeout", { phase, retryCount, timeoutMs, elapsedMs });
      },
    });
    cachedClients = { region, base, bedrock, secrets, api };
  }
  return cachedClients;
}

export async function handler(job: AutoReviewJob): Promise<Record<string, unknown>> {
  if (process.env.AUTO_REVIEW === "0") return { skipped: "AUTO_REVIEW=0" };
  for (const k of REQUIRED_ENV) if (!process.env[k]) throw new Error(`missing ${k}`);
  const region = process.env.AWS_REGION as string;
  const models = panelModels(process.env, job.model);
  const { bedrock, api, secrets } = getClients(region, process.env.TASK_API_BASE as string, process.env.INTERNAL_HMAC_SECRET_ARN as string);
  const converse: ConverseClient = { converse: async (input) => (await bedrock.send(new ConverseCommand(input))) as ConverseOutput };
  const sessionArn = sessionSecretArn(process.env.SESSION_SECRET_ARN, process.env.INTERNAL_HMAC_SECRET_ARN as string);
  const panel = models.map((model) => ({
    provider: sessionArn ? new SessionProvider(model, () => secrets.getString(sessionArn), fetch, "review") : new BedrockProvider(converse, model),
    price: PRICES[`bedrock:${model}`],
    ...(MAX_OUTPUT_TOKENS[model] ? { maxOutputTokens: MAX_OUTPUT_TOKENS[model] } : {}),
  }));
  return handle(job, {
    panel,
    fetchText: (url) => fetchCappedText(url),
    report: async (ev) => {
      await api.postEvent(ev, autoReviewDeliveryKey(job));
    },
    log: emitLogLine,
  });
}
