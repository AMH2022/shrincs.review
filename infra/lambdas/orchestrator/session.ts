// One isolated, text-only session per job step. The worker chooses the agent, model and destination.
// Session access uses a dedicated credential. Task API, repository and operator tokens never cross this boundary.
import type { FetchLike } from "../lib/ports.ts";
import type { ModelProvider, ModelRequest, ModelResponse, ModelUsage } from "./providers.ts";

const ORIGIN = "https://sessions.shrincs.review";
const MAX_RESPONSE = 512 * 1024;
export type SessionAgent = "reader" | "planner" | "review" | "scope" | "evidence" | "coverage";

/** Only an absent setting selects direct inference. Never send the API signing secret to the server. */
export function sessionSecretArn(value: string | undefined, signingKey: string) {
  if (value !== undefined && (!value || /\s/.test(value) || value === signingKey)) {
    throw new Error("SESSION_SECRET_ARN needs a separate, nonempty secret reference");
  }
  return value;
}

async function readReply(r: Response): Promise<unknown> {
  if (r.status !== 200 || !r.body) {
    await r.body?.cancel();
    throw new Error("session request failed");
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of r.body) {
    length += chunk.byteLength;
    if (length > MAX_RESPONSE) throw new Error("session reply too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function confirmDeletion(reply: Response) {
  await reply.body?.cancel();
  if (reply.status !== 204) throw new Error("session disposal failed");
}

interface SessionInfo {
  id: string;
  agent?: string;
  model?: { id: string; providerID: string; variant?: string };
  permissions?: { action: string; resource: string; effect: string }[];
}
interface Generation {
  text: string;
  cost: number;
  tokens: { input: number; output: number; reasoning: number; cache: { read: number; write: number } };
}

/** Only validated billing fields may survive a failed generation or disposal. */
export class SessionFailure extends Error {
  constructor(
    readonly costMicros?: number,
    readonly usage?: ModelUsage,
    readonly beforeInference = false,
  ) {
    super("session execution failed");
  }
}

export class SessionProvider implements ModelProvider {
  readonly name = "session" as const;
  readonly sessionLimits;
  constructor(
    readonly model: string,
    private readonly auth: () => Promise<string>,
    private readonly fetch: FetchLike,
    private readonly profile: "operations" | "review" | "council",
  ) {
    // These hard ceilings must also be set in the server profiles. The v2 generation route has no token-limit field.
    this.sessionLimits = { overhead: 2048, output: profile === "review" ? 16_000 : profile === "council" ? 256 : 1024 };
  }

  async complete(req: ModelRequest): Promise<ModelResponse> {
    let costMicros: number | undefined;
    let usage: ModelUsage | undefined;
    let generated = false;
    try {
      const raw = await this.auth();
      if (!/^[a-zA-Z0-9._-]{1,64}:[!-~]+$/.test(raw)) throw new Error();
      const headers = { Authorization: "Basic " + Buffer.from(raw).toString("base64"), "Content-Type": "application/json" };
      const agent = req.agent ?? (this.profile === "review" ? "review" : undefined);
      const allowed = { operations: ["reader", "planner"], review: ["review"], council: ["scope", "evidence", "coverage"] };
      if (!agent || !allowed[this.profile].includes(agent) || !Number.isSafeInteger(req.maxTokens) ||
          req.maxTokens < 1 || req.maxTokens > this.sessionLimits.output) throw new Error();
      const send = async (path: string, method: "POST" | "DELETE", body?: unknown, timeout = 5000) =>
        this.fetch(ORIGIN + path, {
          method, headers, redirect: "error", signal: AbortSignal.timeout(timeout),
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
      const model = { providerID: "amazon-bedrock", id: this.model, variant: this.profile };
      const permissions = [{ action: "*", resource: "*", effect: "deny" }];
      const { data: created } = await readReply(await send("/api/session", "POST", {
        title: "Review " + agent, agent, model, permissions,
      })) as { data: SessionInfo };
      if (typeof created?.id !== "string" || !/^ses[A-Za-z0-9_-]{1,100}$/.test(created.id)) throw new Error();
      const path = "/api/session/" + created.id;
      let finished = false;
      try {
        const rules = created.permissions;
        if (created.agent !== agent || created.model?.id !== model.id || created.model.providerID !== model.providerID ||
            created.model.variant !== this.profile || !Array.isArray(rules) || rules.length !== 1 ||
            rules[0]?.action !== "*" || rules[0].resource !== "*" || rules[0].effect !== "deny") throw new Error();
        // A transient generation returns its text, usage and cost together. The queued prompt route is asynchronous.
        // Keep system instructions and untrusted user input in separate fields so role hierarchy is preserved (SEC-33).
        generated = true;
        const { data } = await readReply(await send(path + "/generate", "POST", {
          system: req.system,
          prompt: req.user,
        }, this.profile === "review" ? 120_000 : 45_000)) as { data: Generation };
        const { text, tokens: t, cost } = data;
        // Capture each source independently before checking the result and its limits.
        if (Number.isFinite(cost) && cost >= 0) {
          const micros = Math.ceil(cost * 1_000_000);
          if (Number.isSafeInteger(micros)) costMicros = micros;
        }
        if (t && [t.input, t.output, t.reasoning, t.cache?.read, t.cache?.write].every((n) => Number.isSafeInteger(n) && n >= 0)
            && Number.isSafeInteger(t.output + t.reasoning) && Number.isSafeInteger(t.input + t.cache.read + t.cache.write)) {
          usage = { inputTokens: t.input, outputTokens: t.output + t.reasoning, cacheReadTokens: t.cache.read, cacheWriteTokens: t.cache.write };
        }
        if (Object.keys(data).length !== 3 || typeof text !== "string" || !text.trim() ||
            costMicros === undefined || !usage || !t.output || !(t.input + t.cache.read + t.cache.write > 0) ||
            usage.outputTokens > this.sessionLimits.output ||
            t.input + t.cache.read + t.cache.write > Buffer.byteLength(req.user + req.system) + this.sessionLimits.overhead) throw new Error();
        finished = true;
        return { text, stopReason: "stop", ...(costMicros && { costMicros }), usage };
      } finally {
        // Server TTL covers interrupted workers and lost create replies.
        if (!finished) await send(path + "/interrupt", "POST").then((r) => r.body?.cancel()).catch(() => {});
        await confirmDeletion(await send(path, "DELETE"));
      }
    } catch {
      // Error bodies can echo user data. Never attach the response or the original error.
      throw new SessionFailure(costMicros, usage, !generated);
    }
  }
}
