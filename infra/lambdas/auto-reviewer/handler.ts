// `auto-reviewer` Lambda (ADR 0035). Invoked asynchronously by the API with one AutoReviewJob. It fetches the cited
// excerpts from GitHub raw at the pinned commits (checking each path and line range exists), asks the model panel
// through the orchestrator's Bedrock provider (Converse, NO tools), validates each strict JSON output (one retry per
// model), merges the votes (checker mergePanelVotes) and reports the result to the API over the HMAC
// /internal/events path. Budget: the worst-case cost of every call, plus the worst case of calls still in flight, is
// checked against the item's remaining budget BEFORE the call; the API already reserved the item against the day and
// month caps.
//
// Panel (owner decision 2026-12-14, cheapest first): the first `quorum` members review in parallel. If they agree,
// that is the result and the remaining members are never called. Otherwise the next member is asked, one at a time,
// until a strict majority of at least `quorum` voters exists. A single-member panel behaves exactly as before.
import {
  AUTO_REVIEW_SYSTEM, RETRY_NOTE, buildAutoReviewPrompt, mergePanelVotes, panelUnanimous, parseAutoReviewOutput, shortModelName,
  type AutoReviewJob, type AutoReviewOutput, type AutoReviewVote, type CitationExcerpt, type CitationRef,
} from "@shrincs/checker";
import { Cache, Duration, Effect, Result } from "effect";
import { actualMicros, rejectedBeforeInference, uncertainMicros, worstCaseMicros, type ModelProvider, type ModelRequest } from "../orchestrator/providers.ts";
import type { Price } from "../orchestrator/policy.ts";

export interface PanelMember {
  provider: ModelProvider;
  price: Price | undefined;
  /** Output cap for this model (reasoning models spend part of it thinking). Default: deps.maxOutputTokens. */
  maxOutputTokens?: number;
}

export interface AutoReviewerDeps {
  /** Single model (the original path). Ignored when `panel` is set. */
  provider?: ModelProvider;
  price?: Price | undefined;
  /** Models in call order, cheapest first. */
  panel?: PanelMember[];
  /** Voters that must agree (default 2, capped at the panel size). */
  quorum?: number;
  /** Fetch a URL's text; null on 404. */
  fetchText(url: string): Promise<string | null>;
  /** POST the event to /internal/events (HMAC). */
  report(ev: Record<string, unknown>): Promise<void>;
  log?: (line: string) => void;
  overheadTokens?: number;
  maxOutputTokens?: number;
}

/** Error prefix for a call the provider refused before inference; the API's retry resets such jobs' spend to zero. */
export const MODEL_CALL_REJECTED = "model call rejected before inference (nothing billed)";

const MAX_EXCERPT_LINES = 400;
const MAX_EXCERPT_BYTES = 40_000;
export const MAX_TOTAL_EXCERPT_BYTES = 120_000;
const SAFE_ERR_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const SAFE_ERR_CODE = /^[A-Z0-9_]{2,32}$/;

function truncateUtf8(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  const suffix = "\n... [truncated]";
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  const target = maxBytes > suffixBytes ? maxBytes - suffixBytes : maxBytes;
  const buf = Buffer.from(text, "utf8");
  let end = target;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) end--;
  const cut = buf.subarray(0, end).toString("utf8");
  return maxBytes > suffixBytes ? cut + suffix : cut;
}

/** Dynamically trim per-excerpt budgets so total cited bytes never exceed `maxTotalBytes` (SEC-35). */
export function capTotalExcerptBytes(excerpts: CitationExcerpt[], maxTotalBytes = MAX_TOTAL_EXCERPT_BYTES): CitationExcerpt[] {
  const sizes = excerpts.map((e) => (e.found ? Buffer.byteLength(e.text, "utf8") : 0));
  const total = sizes.reduce((a, b) => a + b, 0);
  if (total <= maxTotalBytes) return excerpts;

  const foundIndices = excerpts.map((_, i) => i).filter((i) => excerpts[i]!.found && sizes[i]! > 0);
  if (foundIndices.length === 0) return excerpts;
  const sorted = [...foundIndices].sort((a, b) => sizes[a]! - sizes[b]!);
  let remaining = maxTotalBytes;
  let fairCap = 0;
  for (let k = 0; k < sorted.length; k++) {
    const share = Math.floor(remaining / (sorted.length - k));
    const sz = sizes[sorted[k]!]!;
    if (sz <= share) {
      remaining -= sz;
    } else {
      fairCap = share;
      break;
    }
  }
  return excerpts.map((e, i) => {
    if (!e.found || sizes[i]! <= fairCap) return e;
    return { ...e, text: truncateUtf8(e.text, fairCap) };
  });
}

function normalizeLineRange(lines: string | undefined): string {
  if (!lines) return "";
  const compact = lines.replace(/[\u2013\u2014]/g, "-").trim().replace(/\s+/g, "").replace(/L(?=\d)/gi, "");
  const m = /^(\d+)(?:-(\d+))?$/.exec(compact);
  if (!m) return compact;
  const a = Number(m[1]);
  const b = Number(m[2] ?? m[1]);
  return a === b ? `${a}` : `${a}-${b}`;
}

/** Bounded classified error label without raw SDK `e.message` (prevents AWS Account ID / ARN leaks to public audit). */
export function classifyProviderError(e: unknown): string {
  if (!e || typeof e !== "object") return "Error";
  const obj = e as { name?: unknown; code?: unknown; $fault?: unknown; $metadata?: { httpStatusCode?: unknown }; constructor?: { name?: unknown } };
  let name = typeof obj.name === "string" && SAFE_ERR_NAME.test(obj.name) ? obj.name : "Error";
  if (name === "Error" && typeof obj.constructor?.name === "string" && obj.constructor.name !== "Error" && SAFE_ERR_NAME.test(obj.constructor.name)) {
    name = obj.constructor.name;
  }
  const qualifiers: string[] = [];
  const status = obj.$metadata?.httpStatusCode;
  if (typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599) {
    qualifiers.push(`HTTP ${status}`);
  } else if (obj.$fault === "client" || obj.$fault === "server") {
    qualifiers.push(`${obj.$fault}-fault`);
  }
  if (typeof obj.code === "string" && SAFE_ERR_CODE.test(obj.code)) {
    qualifiers.push(obj.code);
  }
  return (qualifiers.length > 0 ? `${name} (${qualifiers.join(", ")})` : name).slice(0, 100);
}

export function rawUrl(c: CitationRef): string {
  const path = c.path.split("/").map(encodeURIComponent).join("/");
  return `https://raw.githubusercontent.com/${c.repo}/${c.commit}/${path}`;
}

/** Slice the cited lines; `found: false` when the file or the range does not exist at the commit. */
export function excerpt(c: CitationRef, text: string | null): CitationExcerpt {
  if (text === null) return { ...c, found: false, text: "", note: "path not found at the pinned commit" };
  const lines = text.split("\n");
  if (!c.lines) return { ...c, found: true, text: truncateUtf8(lines.slice(0, MAX_EXCERPT_LINES).join("\n"), MAX_EXCERPT_BYTES) };
  const m = /^(\d+)(?:-(\d+))?$/.exec(c.lines);
  if (!m) return { ...c, found: false, text: "", note: `malformed line range ${c.lines}` };
  const a = Number(m[1]);
  const b = Number(m[2] ?? m[1]);
  if (a < 1 || b < a || b > lines.length) return { ...c, found: false, text: "", note: `line range ${c.lines} outside the file (${lines.length} lines)` };
  const from = Math.max(1, a - 3);
  const to = Math.min(lines.length, b + 3, from + MAX_EXCERPT_LINES - 1);
  const body = truncateUtf8(lines.slice(from - 1, to).map((l, i) => `${from + i}: ${l}`).join("\n"), MAX_EXCERPT_BYTES);
  return { ...c, found: true, text: body };
}

const SAFE = /^(?!\.\.?\/)[A-Za-z0-9._-]+\/(?!\.\.?$)[A-Za-z0-9._-]+$/;

const fetchExcerpts = Effect.fnUntraced(function* (citations: CitationRef[], deps: AutoReviewerDeps) {
  function citationFailureNote(error: unknown): string {
    try {
      const message = (error as { message?: unknown } | null | undefined)?.message;
      if (typeof message === "string") return `fetch failed: ${message.slice(0, 100)}`;
    } catch {
      // A throwing message getter must not abort the review.
    }
    return "fetch failed: unknown error";
  }

  // Share pending requests and settled failures for this job only.
  const files = yield* Cache.make({
    capacity: citations.length,
    timeToLive: Duration.infinity,
    lookup: (url: string) => Effect.tryPromise({ try: () => deps.fetchText(url), catch: citationFailureNote }),
  });
  return yield* Effect.forEach(citations, (c) => {
    if (!SAFE.test(c.repo) || !/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(c.commit) || c.path.includes("..")) {
      return Effect.succeed({ ...c, found: false, text: "", note: "unsafe citation reference" });
    }
    return Effect.try({ try: () => rawUrl(c), catch: citationFailureNote }).pipe(
      Effect.flatMap((url) => Cache.get(files, url)),
      Effect.match({
        onSuccess: (text) => excerpt(c, text),
        onFailure: (note) => ({ ...c, found: false, text: "", note }),
      }),
    );
  }, { concurrency: 6 });
});

/** Report once after accounting for every dispatched attempt. */
export async function handle(job: AutoReviewJob, deps: AutoReviewerDeps): Promise<Record<string, unknown>> {
  const log = deps.log ?? ((l: string) => console.log(l));
  const panel: PanelMember[] = deps.panel ?? (deps.provider ? [{ provider: deps.provider, price: deps.price }] : []);
  if (panel.length === 0) throw new Error("auto-reviewer: no model configured");
  const quorum = Math.max(1, Math.min(deps.quorum ?? 2, panel.length));
  let spent = 0;
  /** Worst cases of calls in flight (parallel panel members), so they never jointly exceed the item's budget. */
  let inFlight = 0;
  let calls = 0;
  const voted: string[] = [];

  /** One model: up to two attempts. Fails with the error string the single-model path has always reported. */
  const defaultMaxTokens = Math.min(16_000, Math.max(4_000, 3_000 + job.citations.length * 250));
  const reviewOne = (m: PanelMember, user: string) => Effect.gen(function* () {
    const { price, provider } = m;
    if (!price) return yield* Effect.fail(`no price for ${provider.name}:${provider.model}`);
    const maxTokens = m.maxOutputTokens ?? deps.maxOutputTokens ?? defaultMaxTokens;
    const infer = Effect.fnUntraced(function* (attempt: 1 | 2) {
      const req: ModelRequest = { system: AUTO_REVIEW_SYSTEM, user: attempt === 1 ? user : user + RETRY_NOTE, maxTokens };
      const worst = worstCaseMicros(req, price, deps.overheadTokens ?? 2000, provider);
      if (spent + inFlight + worst > job.budget_micros) {
        return yield* Effect.fail(`budget: call worst case ${worst} µUSD exceeds the item's remaining ${job.budget_micros - spent - inFlight} µUSD`);
      }
      inFlight += worst;
      calls++;
      const res = yield* Effect.tryPromise({
        try: () => provider.complete(req),
        catch: (e) => {
          inFlight -= worst;
          const detail = classifyProviderError(e);
          if (rejectedBeforeInference(e)) return `${MODEL_CALL_REJECTED}: ${detail}`;
          spent += uncertainMicros(e, price, worst);
          return `model call failed: ${detail}`;
        },
      });
      inFlight -= worst;
      const actual = Math.max(res.costMicros ?? 0, res.usage ? actualMicros(res.usage, price) : worst);
      spent += actual;
      if (provider.name === "session" && actual > worst) return yield* Effect.fail("session cost exceeded reservation");
      const parsed = parseAutoReviewOutput(res.text, job.kind, job.citations);
      if (!parsed.ok) log(JSON.stringify({ msg: "auto-review.invalid-output", job: job.job_id, model: provider.model, attempt, error: parsed.error, stop: res.stopReason }));
      return parsed;
    });
    const first = yield* infer(1);
    const parsed = first.ok ? first : yield* infer(2);
    if (!parsed.ok) return yield* Effect.fail(`model output failed validation twice: ${parsed.error}`);
    return parsed.value;
  });

  const review = Effect.gen(function* () {
    const excerpts = capTotalExcerptBytes(yield* fetchExcerpts(job.citations, deps));
    const user = buildAutoReviewPrompt(job, excerpts);
    let output: AutoReviewOutput;
    if (panel.length === 1) {
      output = yield* reviewOne(panel[0]!, user);
      voted.push(panel[0]!.provider.model);
    } else {
      const votes: AutoReviewVote[] = [];
      const failures: string[] = [];
      const record = (m: PanelMember, r: Result.Result<AutoReviewOutput, string>) => {
        if (Result.isSuccess(r)) {
          votes.push({ model: m.provider.model, output: r.success });
          voted.push(m.provider.model);
        } else failures.push(`${shortModelName(m.provider.model)}: ${r.failure}`);
      };
      const opening = panel.slice(0, quorum);
      const firstRound = yield* Effect.all(opening.map((m) => Effect.result(reviewOne(m, user))), { concurrency: "unbounded" });
      opening.forEach((m, i) => record(m, firstRound[i]!));
      let merged = votes.length === quorum && panelUnanimous(votes) ? mergePanelVotes(votes, quorum, job.citations) : null;
      for (const m of panel.slice(quorum)) {
        if (merged?.ok) break;
        record(m, yield* Effect.result(reviewOne(m, user)));
        const attempt = mergePanelVotes(votes, quorum, job.citations);
        if (attempt.ok) merged = attempt;
      }
      merged ??= mergePanelVotes(votes, quorum, job.citations);
      log(JSON.stringify({
        msg: "auto-review.panel", job: job.job_id, object: job.object,
        votes: votes.map((v) => ({ model: v.model, verdict: v.output.verdict, severity: v.output.severity, duplicate_of: v.output.duplicate_of, confidence: v.output.confidence })),
        failures, result: merged.ok ? { verdict: merged.value.verdict, severity: merged.value.severity, majority: merged.majority, total: merged.total } : merged.error,
        cost_micros: spent,
      }));
      if (!merged.ok) {
        const why = [merged.error, ...failures].join("; ");
        return yield* Effect.fail(`panel: ${why}`.slice(0, 480));
      }
      output = merged.value;
    }
    // Excerpts that were not found are recorded as such whatever the model said.
    // Normalize `c.lines` before matching so "L10-L20" matches "10-20" (SEC-35).
    const citations = output.citations.map((c) => {
      const normLines = normalizeLineRange(c.lines);
      const match = excerpts.find((e) => e.pin === c.pin && e.path === c.path && normalizeLineRange(e.lines) === normLines)
        ?? excerpts.find((e) => e.pin === c.pin && e.path === c.path && e.found === false)
        ?? excerpts.find((e) => e.pin === c.pin && e.path === c.path);
      if (match?.found !== false) return c;
      const missing = { ...c, check: "not-found" as const };
      delete missing.panel_counts;
      return missing;
    });
    // SEC-35: Deterministically downgrade `valid` to `needs-info` when all citations are `not-found` or any is `contradicts`.
    const allNotFound = citations.length > 0 && citations.every((c) => c.check === "not-found");
    const anyContradicts = citations.some((c) => c.check === "contradicts");
    const result: AutoReviewOutput = output.verdict === "valid" && (allNotFound || anyContradicts)
      ? { ...output, verdict: "needs-info", severity: null, citations }
      : { ...output, citations };
    return { ok: true, result, input_citations: job.citations, attempts: calls };
  });
  const outcome = await Effect.runPromise(Effect.match(review, {
    onSuccess: (value) => value,
    onFailure: (error) => {
      log(`ALERT auto-review-failed ${JSON.stringify({ job: job.job_id, object: job.object, error })}`);
      return { ok: false, error };
    },
  }));
  // The designation records which models voted (all of them when it failed); 200 characters at most on the API side.
  const model = (voted.length > 0 ? voted : panel.map((m) => m.provider.model)).join("+");
  const ev = { type: "auto-review.result", job_id: job.job_id, ...outcome, cost_micros: spent, model };
  await deps.report(ev);
  return ev;
}
