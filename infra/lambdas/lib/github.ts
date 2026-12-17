// fetch-based GitHub REST/GraphQL client (ADR 5021; 01 §7.7 REQ-762, 03 §2.3 D).
// - `Authorization: Bearer <token>` from a TokenSource (installation token via the caller's broker, or an App JWT
//   inside the broker only); `X-GitHub-Api-Version: 2022-11-28`; user agent `shrincs-review-bot`.
// - Pagination through the `Link` header, only ever to the configured API origin (a token never leaves it).
// - Read and selected idempotent write retries on 5xx and on primary/secondary rate limits (Retry-After / x-ratelimit-reset),
//   bounded by `maxWaitMs` per wait.
// - A per-invocation call budget: every HTTP attempt (including retries) counts; at the limit the client throws
//   BudgetExhaustedError instead of calling GitHub. Create one client per Lambda invocation.
import { createHash } from "node:crypto";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import { httpAttempt, HttpPortFailure, retryDelay, runHttpClient } from "./http-attempt.ts";
import type { FetchLike, Sleep, TokenSource } from "./ports.ts";

const HeadFilePayload = Schema.Struct({
  type: Schema.Literal("file"),
  encoding: Schema.Literal("base64"),
  path: Schema.String,
  size: Schema.Number,
  sha: Schema.String,
  content: Schema.String,
});
const decodeHeadFilePayload = Schema.decodeUnknownOption(HeadFilePayload);

const GitTreeResponseSchema = Schema.Struct({
  truncated: Schema.optionalKey(Schema.Boolean),
  tree: Schema.Array(Schema.Struct({
    path: Schema.optionalKey(Schema.String),
    mode: Schema.optionalKey(Schema.String),
    type: Schema.optionalKey(Schema.String),
  })),
});
const decodeGitTreeResponse = Schema.decodeUnknownOption(GitTreeResponseSchema);

export type HeadFileMode = "100644" | "100755";

export const API_VERSION = "2022-11-28";
/**
 * Protocol F4 / ADR 0018 (owner decision): nothing the platform runs may write outside the `shrincsnet` organisation.
 * The client refuses a repository with another owner, and refuses any non-read request whose path is not under
 * `/repos/shrincsnet/`, `/graphql` (mutations on node IDs this client looked up in its own repository) or `/app/`
 * (App-level calls: installation tokens and webhook redelivery).
 */
export const ALLOWED_OWNER = "shrincsnet";
const READ_METHODS = new Set(["GET", "HEAD"]);

export function assertOrgRepo(repo: string): void {
  const owner = repo.split("/")[0] ?? "";
  if (owner.toLowerCase() !== ALLOWED_OWNER || repo.split("/").length !== 2) throw new Error(`github: refusing repository ${JSON.stringify(repo)} outside the ${ALLOWED_OWNER} organisation (protocol F4)`);
}

export function assertOrgWrite(method: string, pathname: string): void {
  if (READ_METHODS.has(method.toUpperCase())) return;
  const p = pathname.toLowerCase();
  if (p.startsWith(`/repos/${ALLOWED_OWNER}/`) || p === "/graphql" || p.startsWith("/app/")) return;
  throw new Error(`github: refusing ${method.toUpperCase()} ${pathname} outside the ${ALLOWED_OWNER} organisation (protocol F4)`);
}
export const USER_AGENT = "shrincs-review-bot";
export const DEFAULT_API = "https://api.github.com";
/** Default per-request HTTP timeout (ms) so a stalled GitHub connection never burns a Lambda's timeout. */
export const DEFAULT_TIMEOUT_MS = 15_000;
/** Default per-hop download timeout (ms) for tarballs and release assets. */
export const DEFAULT_DOWNLOAD_TIMEOUT_MS = 30_000;
/** Default cap on a single retry/rate-limit sleep (ms). */
export const DEFAULT_MAX_WAIT_MS = 8_000;

export class GitHubError extends Error {
  readonly _tag = "Lambda.GitHubError";
  constructor(
    readonly status: number,
    readonly method: string,
    readonly path: string,
    readonly detail: string,
    /** Only a single typed GraphQL error is safe to classify without parsing message text. */
    readonly graphqlType?: string,
  ) {
    super(`github ${method} ${path} -> ${status}${detail ? `: ${detail}` : ""}`);
    this.name = "GitHubError";
  }
}

export class BudgetExhaustedError extends Error {
  readonly _tag = "Lambda.BudgetExhaustedError";
  constructor(readonly budget: number) {
    super(`github: per-invocation call budget of ${budget} exhausted`);
    this.name = "BudgetExhaustedError";
  }
}

/**
 * The base branch does not exist (404: no such ref, 409: empty repository). Expected until the content repo's
 * `main` is first pushed; callers log `<fn>.base-missing` and finish cleanly instead of failing (ADR 5062).
 */
export class BaseBranchMissingError extends Error {
  readonly _tag = "Lambda.BaseBranchMissingError";
  constructor(
    readonly branch: string,
    readonly status: number,
  ) {
    super(`github: branch ${branch} does not exist yet (${status})`);
    this.name = "BaseBranchMissingError";
  }
}

export class RateLimitedError extends Error {
  readonly _tag = "Lambda.RateLimitedError";
  constructor(readonly waitMs: number, readonly exhaustedResource?: string) {
    super(`github: rate limited for ${Math.ceil(waitMs / 1000)} s, longer than the allowed wait`);
    this.name = "RateLimitedError";
  }
}

export type GitHubRequestError = GitHubError | BudgetExhaustedError | RateLimitedError | HttpPortFailure;

type ReplayKind = "query" | "labels" | "check-completion";

interface ReaderRefusedFailure {
  readonly _tag: "Lambda.ReaderRefused";
}

interface RateLimitRetryFailure {
  readonly _tag: "Lambda.RateLimitRetry";
  readonly waitMs: number;
  readonly error: GitHubError;
}

type AttemptFailure = GitHubRequestError | ReaderRefusedFailure | RateLimitRetryFailure;

/** Milliseconds to wait before retrying a rate-limited response, or undefined when it is not a rate limit. */
function computeRateLimitWait(res: Response, bodyText: string, nowMs: number): number | undefined {
  if (res.status !== 403 && res.status !== 429) return undefined;
  const retryAfter = res.headers.get("retry-after")?.trim();
  if (retryAfter) {
    if (/^\d+$/.test(retryAfter)) return Number(retryAfter) * 1000;
    const dateMs = Date.parse(retryAfter);
    if (Number.isFinite(dateMs)) return Math.max(0, dateMs - nowMs);
  }
  if (res.headers.get("x-ratelimit-remaining") === "0") {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    if (Number.isFinite(reset) && reset > 0) return Math.max(0, reset * 1000 - nowMs) + 1000;
  }
  // Secondary rate limit without headers: GitHub asks for at least one minute.
  if (res.status === 429 || /secondary rate limit|abuse detection/i.test(bodyText)) return 60_000;
  return undefined;
}

/** A request path with numbers and hashes replaced, for counting by endpoint. */
export function endpointShape(pathname: string): string {
  return pathname.replace(/\/[0-9a-f]{40}(?=\/|$)/g, "/:sha").replace(/\/\d+(?=\/|$)/g, "/:n").replace(/^\/repos\/[^/]+\/[^/]+/, "/repos/:repo");
}

export interface GitHubClientOptions {
  tokens: TokenSource;
  /**
   * Optional further token sources, used for GET and HEAD requests only. They let a caller read with other Apps'
   * installation tokens, so reads spend those installations' hourly limits and writes keep the first one's (the
   * gate, 2026-12-13: one limit of 15,000 calls an hour was not enough). With several, each client starts at one
   * chosen at random, so that many clients spread their reads over all of them. A source that has no token to give
   * or is at its rate limit is dropped for the rest of this client's life and the next one is used; with none
   * left, reads use `tokens`. A read refused with 401 or 403 is made again with `tokens`, that read only.
   */
  readTokens?: TokenSource | readonly TokenSource[];
  /** `owner/name`; repository-scoped methods use it. */
  repo: string;
  baseUrl?: string;
  fetch?: FetchLike;
  sleep?: Sleep;
  /** Max HTTP attempts for this client (one invocation). Default 200. */
  budget?: number;
  /** Retries per request after the first attempt. Default 4. */
  maxRetries?: number;
  /** Longest single wait for a rate limit or retry backoff before giving up. Default 8 s. */
  maxWaitMs?: number;
  /** Base backoff for 5xx. Default 500 ms (doubles per retry, with jitter, capped by maxWaitMs). */
  backoffMs?: number;
  /** Per-attempt HTTP timeout including body reads in milliseconds. Default 15 s. */
  timeoutMs?: number;
  /** Per-hop download timeout in milliseconds (`AbortSignal.timeout`). Default 30 s. */
  downloadTimeoutMs?: number;
  now?: () => number;
  random?: () => number;
}

export interface RequestOptions {
  /** Make a single HTTP attempt, without retries or automatic redirects that could replay a write. */
  noRetry?: boolean;
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  accept?: string;
  /** Statuses that resolve instead of throwing (e.g. 404 for "missing"). */
  allow?: number[];
  /** Return the raw Response (body unread) for streaming downloads. */
  raw?: boolean;
  /** Absolute URL (pagination). Must be on the API origin. */
  url?: string;
  /** Do not follow redirects (downloads follow them without credentials, see `download`). */
  manualRedirect?: boolean;
  /** Return the body as text, never parsed (raw media types such as `application/vnd.github.raw+json`). */
  text?: boolean;
}

/**
 * True when a response body is a JSON document. GitHub labels raw file bodies
 * `application/vnd.github.raw+json` (and `.html+json`, `.diff`, ...): the `+json` suffix there names the
 * request family, not the body, so only `application/json` and `+json` types other than GitHub's
 * raw/html/diff/patch/text renderings count.
 */
export function isJsonBody(contentType: string): boolean {
  const media = contentType.split(";")[0]!.trim().toLowerCase();
  if (/^application\/vnd\.github(\.v3)?\.(raw|html|text|diff|patch|sha)(\+json)?$/.test(media)) return false;
  return media === "application/json" || /^application\/[a-z0-9.+-]+\+json$/.test(media);
}

export interface Download {
  body: ReadableStream<Uint8Array>;
  length: number | undefined;
}

export interface GhResponse<T> {
  status: number;
  headers: Headers;
  data: T;
}

// ---------------------------------------------------------------- shapes (subset of GitHub's)

export interface GhPull {
  number: number;
  node_id: string;
  state: string;
  title: string;
  body: string | null;
  draft?: boolean;
  merged?: boolean;
  mergeable_state?: string;
  /** `null` while GitHub is still computing the test merge; present on a single-PR GET. */
  mergeable?: boolean | null;
  /** The test merge commit (`refs/pull/<n>/merge`) while the PR is open; it can be of an older head or base. */
  merge_commit_sha?: string | null;
  user: { id: number; login: string; type?: string } | null;
  head: { sha: string; ref: string; repo: { full_name: string; owner?: { id: number; login: string } | null } | null };
  base: { sha: string; ref: string };
  labels?: { name: string }[];
  /** Present on a single-PR GET; the files listing stops at 3000 of them. */
  changed_files?: number;
}

export interface GhPullFile {
  filename: string;
  status: string; // added | removed | modified | renamed | copied | changed | unchanged
  additions: number;
  deletions: number;
  changes: number;
  previous_filename?: string;
  /** Git blob ID of the file at the head (for a removed file: the blob that was removed). */
  sha?: string | null;
}

export interface GhCommit {
  sha: string;
  commit: { message: string; author?: { name?: string; email?: string } | null };
  parents?: { sha: string }[];
}

export interface GhReview {
  id: number;
  user: { id: number; login: string } | null;
  state: string; // APPROVED | CHANGES_REQUESTED | COMMENTED | DISMISSED | PENDING
  commit_id: string;
  submitted_at?: string;
}

export interface CheckRunInput {
  name: string;
  head_sha: string;
  status?: "queued" | "in_progress" | "completed";
  conclusion?: "success" | "failure" | "neutral" | "cancelled" | "skipped" | "timed_out" | "action_required";
  external_id?: string;
  details_url?: string;
  started_at?: string;
  completed_at?: string;
  output?: { title: string; summary: string; text?: string };
}

// Only terminal replacements on an existing run. Replaying "in_progress" could
// reopen a completed run. GitHub appends annotations, so allow-list output fields
// even when a structurally compatible caller supplies extra properties.
function isCheckCompletion(body: string): boolean {
  const patch = JSON.parse(body) as Partial<CheckRunInput> | null;
  return patch?.status === "completed" && typeof patch.conclusion === "string"
    && Object.keys(patch).every((key) => ["status", "conclusion", "completed_at", "details_url", "output"].includes(key))
    && (patch.output === undefined || (patch.output !== null && typeof patch.output === "object"
      && Object.keys(patch.output).every((key) => ["title", "summary", "text"].includes(key))));
}

export interface GhTreeEntry {
  path: string;
  type: "blob" | "tree" | "commit";
  sha: string;
  size?: number;
  mode: string;
}

export interface GhRelease {
  id: number;
  tag_name: string;
  draft: boolean;
  prerelease: boolean;
  assets: { id: number; name: string; size: number; content_type: string; uploader?: { login: string } | null }[];
}

export interface GhHookDelivery {
  /** Decimal digits, exactly as GitHub sent them: delivery IDs are int64 and may exceed 2^53 (see hookDeliveryId). */
  id: string;
  guid: string;
  delivered_at: string;
  redelivery: boolean;
  status: string;
  status_code: number;
  event: string;
  action: string | null;
}

// ---------------------------------------------------------------- client

/** Parse `Link: <url>; rel="next", ...`. */
export function parseLink(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(",")) {
    const m = /<([^>]+)>\s*;\s*rel="([^"]+)"/.exec(part.trim());
    if (m) out[m[2]!] = m[1]!;
  }
  return out;
}

export class GitHubClient {
  readonly repo: string;
  readonly baseUrl: string;
  private readonly origin: string;
  private readonly fetchFn: FetchLike;
  private readonly budget: number;
  private readonly maxRetries: number;
  private readonly maxWaitMs: number;
  private readonly backoffMs: number;
  private readonly timeoutMs: number;
  private readonly downloadTimeoutMs: number;
  private readonly random: () => number;
  private calls = 0;

  constructor(private readonly opts: GitHubClientOptions) {
    assertOrgRepo(opts.repo);
    this.repo = opts.repo;
    this.baseUrl = (opts.baseUrl ?? DEFAULT_API).replace(/\/+$/, "");
    this.origin = new URL(this.baseUrl).origin;
    this.fetchFn = opts.fetch ?? ((u, i) => fetch(u, i));
    this.budget = opts.budget ?? 200;
    const readers = opts.readTokens === undefined ? [] : "token" in opts.readTokens ? [opts.readTokens] : [...opts.readTokens];
    const start = readers.length > 1 ? Math.floor((opts.random ?? Math.random)() * readers.length) % readers.length : 0;
    this.readers = [...readers.slice(start), ...readers.slice(0, start)];
    this.maxRetries = opts.maxRetries ?? 4;
    this.maxWaitMs = opts.maxWaitMs ?? DEFAULT_MAX_WAIT_MS;
    this.backoffMs = opts.backoffMs ?? 500;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.downloadTimeoutMs = opts.downloadTimeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
    this.random = opts.random ?? Math.random;
  }

  /** HTTP attempts made so far by this client. */
  get used(): number {
    return this.calls;
  }
  get remaining(): number {
    return Math.max(0, this.budget - this.calls);
  }

  private url(path: string, query?: RequestOptions["query"]): string {
    const u = new URL(path.startsWith("/") ? `${this.baseUrl}${path}` : path);
    if (u.origin !== this.origin) throw new Error(`github: refusing to send credentials to ${u.origin}`);
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined) u.searchParams.set(k, String(v));
    return u.toString();
  }

  private currentTimeMillis(): Effect.Effect<number> {
    return this.opts.now ? Effect.sync(() => this.opts.now!()) : Clock.currentTimeMillis;
  }

  private makeRetrySchedule(retryable: boolean, maxReaderRefusals: number): Schedule.Schedule<number, AttemptFailure, HttpPortFailure> {
    let retries = 0;
    return Schedule.recurs(maxReaderRefusals + this.maxRetries).pipe(
      Schedule.setInputType<AttemptFailure>(),
      Schedule.while(({ input }) => {
        if (input._tag === "Lambda.ReaderRefused") return true;
        if (!retryable || retries >= this.maxRetries) return false;
        if (input._tag === "Lambda.RateLimitRetry") return true;
        if (input instanceof HttpPortFailure) return input.phase === "fetch" || input.phase === "body";
        return input instanceof GitHubError && input.status >= 500;
      }),
      Schedule.modifyDelay(({ input }) => {
        if (input._tag === "Lambda.ReaderRefused") return Effect.succeed(Duration.zero);
        const waitMs = input._tag === "Lambda.RateLimitRetry" ? input.waitMs : this.backoff(retries);
        retries++;
        if (this.opts.sleep) {
          return retryDelay(waitMs, this.opts.sleep).pipe(Effect.as(Duration.zero));
        }
        return Effect.succeed(Duration.millis(waitMs));
      }),
    );
  }

  /** The read token sources still usable, the one in use first. */
  private readonly readers: TokenSource[];
  /** Responses by who paid: the read token, or `tokens` for a read or for a write (POST, PATCH, PUT, DELETE). */
  readonly callsBy = { read: 0, main_read: 0, main_write: 0 };
  /** Reads the read token could not make, by status ("limited" for its rate limit) and endpoint shape. */
  readonly readRefused: Record<string, number> = {};
  /** Hourly limit and calls left for `tokens` (not `readTokens`), from the latest response that carried the headers. */
  rateLimit: { limit: number; remaining: number } | undefined;

  private noteRateLimit(res: Response): void {
    const limit = Number(res.headers.get("x-ratelimit-limit"));
    const remaining = Number(res.headers.get("x-ratelimit-remaining"));
    if (res.headers.get("x-ratelimit-limit") !== null && Number.isFinite(limit) && Number.isFinite(remaining)) this.rateLimit = { limit, remaining };
  }

  requestEffect<T = unknown>(method: string, path: string, o: RequestOptions = {}): Effect.Effect<GhResponse<T>, GitHubRequestError> {
    return this.dispatchEffect(method, path, o) as Effect.Effect<GhResponse<T>, GitHubRequestError>;
  }

  request<T = unknown>(method: string, path: string, o: RequestOptions = {}): Promise<GhResponse<T>> {
    return runHttpClient(this.requestEffect<T>(method, path, o));
  }

  // Only a named operation can opt a non-GET/HEAD request into replay. This
  // neither grants access to reader tokens nor permits automatic POST redirects.
  private readonly dispatchEffect = Effect.fn("GitHubClient.dispatch")(
    { self: this },
    function* (
      this: GitHubClient,
      method: string,
      path: string,
      o: RequestOptions,
      replay?: ReplayKind,
    ): Effect.fn.Return<GhResponse<unknown>, GitHubRequestError> {
      const url = this.url(o.url ?? path, o.url ? undefined : o.query);
      assertOrgWrite(method, new URL(url).pathname.slice(new URL(this.baseUrl).pathname.replace(/\/+$/, "").length));
      const body = o.body === undefined ? undefined : JSON.stringify(o.body);
      const read = READ_METHODS.has(method.toUpperCase());
      const retryable = !o.noRetry && (read || replay === "query" || replay === "labels"
        || (replay === "check-completion" && body !== undefined && isCheckCompletion(body)));
      const allowed = (res: Response) => res.ok || o.allow?.includes(res.status) === true;
      let mainOnly = false;
      const attempt: Effect.Effect<GhResponse<unknown>, AttemptFailure> = Effect.gen({ self: this }, function* () {
        if (this.calls >= this.budget) return yield* Effect.fail(new BudgetExhaustedError(this.budget));
        this.calls++;
        const getToken = (source: TokenSource) => Effect.tryPromise({
          try: () => source.token(),
          catch: (e) => new HttpPortFailure("token", e),
        });
        let reader = read && !mainOnly ? this.readers[0] : undefined;
        let token: string | undefined;
        while (reader) {
          token = yield* getToken(reader).pipe(Effect.orElseSucceed(() => undefined));
          if (token !== undefined) break;
          if (this.readers[0] === reader) this.readers.shift();
          reader = this.readers[0];
        }
        token ??= yield* getToken(this.opts.tokens);
        const headers: Record<string, string> = {
          ...(token ? { authorization: `Bearer ${token}` } : {}), // "" = anonymous (public repo, AnonymousTokenSource)
          accept: o.accept ?? "application/vnd.github+json",
          "x-github-api-version": API_VERSION,
          "user-agent": USER_AGENT,
        };
        if (body !== undefined) headers["content-type"] = "application/json";
        let received: Response | undefined;
        const { res, text } = yield* httpAttempt(this.fetchFn, url, {
          method, headers, body, redirect: read && !o.manualRedirect && !o.noRetry ? "follow" : "manual",
        }, this.timeoutMs, {
          transfer: o.raw ? allowed : undefined,
          onHeaders: (response) => {
            received = response;
            if (reader) this.callsBy.read++;
            else if (read) this.callsBy.main_read++;
            else this.callsBy.main_write++;
            if (!reader) this.noteRateLimit(response);
          },
        }).pipe(Effect.catch((error) =>
          // A broken error body must not hide the HTTP status or Retry-After.
          received && !allowed(received) ? Effect.succeed({ res: received, text: "" }) : Effect.fail(error)
        ));
        if (allowed(res)) {
          if (o.raw) return { status: res.status, headers: res.headers, data: res };
          const ctype = res.headers.get("content-type") ?? "";
          const data: unknown = text && !o.text && isJsonBody(ctype) ? yield* Effect.try({
            try: () => JSON.parse(text) as unknown,
            catch: (e) => new HttpPortFailure("decode", e),
          }) : text;
          return { status: res.status, headers: res.headers, data };
        }
        const wait = res.status === 403 || res.status === 429
          ? computeRateLimitWait(res, text, yield* this.currentTimeMillis())
          : undefined;
        if (reader && retryable && (wait !== undefined || res.status === 401 || res.status === 403)) {
          // This reader is out of calls: this read and the later ones use the next reader, or `tokens` when none is
          // left. Do NOT evict a healthy reader App for a Search API (/search/*) 30/min limit — only fall back to the
          // main token for that single call so core REST reads keep using the reader pool.
          const pathname = new URL(url).pathname;
          if (wait !== undefined && !pathname.startsWith("/search/")) {
            if (this.readers[0] === reader) this.readers.shift();
          } else mainOnly = true;
          const key = `${wait !== undefined ? "limited" : res.status} ${endpointShape(pathname)}`;
          this.readRefused[key] = (this.readRefused[key] ?? 0) + 1;
          return yield* Effect.fail({ _tag: "Lambda.ReaderRefused" as const });
        }
        if (wait !== undefined) {
          if (wait > this.maxWaitMs) {
            const resource = res.headers.get("x-ratelimit-remaining") === "0" ? res.headers.get("x-ratelimit-resource") : null;
            return yield* Effect.fail(new RateLimitedError(wait, resource ?? undefined));
          }
          return yield* Effect.fail({
            _tag: "Lambda.RateLimitRetry" as const,
            waitMs: wait,
            error: new GitHubError(res.status, method, path, "rate limited"),
          });
        }
        return yield* Effect.fail(new GitHubError(res.status, method, path, messageOf(text)));
      });
      const schedule = this.makeRetrySchedule(retryable, this.readers.length);
      return yield* Effect.retry(attempt, schedule).pipe(
        Effect.mapError((error): GitHubRequestError => {
          if (error._tag === "Lambda.RateLimitRetry") return error.error;
          if (error._tag === "Lambda.ReaderRefused") return new GitHubError(403, method, path, "reader refused");
          return error;
        }),
      );
    },
  );

  private backoff(attempt: number): number {
    return Math.min(this.maxWaitMs, Math.round(this.backoffMs * 2 ** attempt * (0.5 + this.random() / 2)));
  }

  private readonly runPaginate = Effect.fn("GitHubClient.paginate")(
    { self: this },
    function* (
      this: GitHubClient,
      path: string,
      query: RequestOptions["query"] = {},
      pick?: (page: any) => unknown[],
      maxPages = 30,
    ): Effect.fn.Return<unknown[], GitHubRequestError> {
      const out: unknown[] = [];
      let next: string | undefined = this.url(path, { per_page: 100, ...query });
      for (let i = 0; next && i < maxPages; i++) {
        const r: GhResponse<unknown> = yield* this.requestEffect<unknown>("GET", path, { url: next });
        const items = pick ? pick(r.data) : (r.data as unknown[]);
        out.push(...items);
        next = parseLink(r.headers.get("link")).next;
      }
      return out;
    },
  );

  /** Effectful pagination across all pages of a list endpoint (`per_page=100`), following `Link: rel="next"`. */
  paginateEffect<T>(path: string, query: RequestOptions["query"] = {}, pick?: (page: any) => T[], maxPages = 30): Effect.Effect<T[], GitHubRequestError> {
    return this.runPaginate(path, query, pick, maxPages) as Effect.Effect<T[], GitHubRequestError>;
  }

  /** All pages of a list endpoint (`per_page=100`), following `Link: rel="next"`. `pick` extracts the array. */
  paginate<T>(path: string, query: RequestOptions["query"] = {}, pick?: (page: any) => T[], maxPages = 30): Promise<T[]> {
    return runHttpClient(this.paginateEffect<T>(path, query, pick, maxPages));
  }

  private readonly runGraphql = Effect.fn("GitHubClient.graphql")(
    { self: this },
    function* (
      this: GitHubClient,
      query: string,
      variables: Record<string, unknown> = {},
      options: Pick<RequestOptions, "noRetry"> = {},
    ): Effect.fn.Return<unknown, GitHubRequestError> {
      // All our reads start with an explicit query operation. Fail closed on
      // mixed documents, shorthand, leading comments and non-string inputs.
      const read = typeof query === "string" && /^\s*query\b/.test(query) && !/\bmutation\b/.test(query);
      const r = (yield* this.dispatchEffect(
        "POST", "/graphql", { body: { query, variables }, noRetry: options.noRetry }, read ? "query" : undefined,
      )) as GhResponse<{ data?: unknown; errors?: { message: string; type?: string }[] }>;
      const errors = r.data.errors;
      if (errors?.length) {
        const detail = errors.map((e) => e.type ?? e.message).join("; ").slice(0, 300);
        return yield* Effect.fail(new GitHubError(r.status, "POST", "/graphql", detail, errors.length === 1 ? errors[0]?.type : undefined));
      }
      return r.data.data;
    },
  );

  graphqlEffect<T = unknown>(query: string, variables: Record<string, unknown> = {}, options: Pick<RequestOptions, "noRetry"> = {}): Effect.Effect<T, GitHubRequestError> {
    return this.runGraphql(query, variables, options) as Effect.Effect<T, GitHubRequestError>;
  }

  graphql<T = unknown>(query: string, variables: Record<string, unknown> = {}, options: Pick<RequestOptions, "noRetry"> = {}): Promise<T> {
    return runHttpClient(this.graphqlEffect<T>(query, variables, options));
  }

  private r(rest: string): string {
    return `/repos/${this.repo}${rest}`;
  }

  // ---- pulls
  async getPr(n: number): Promise<GhPull> {
    return (await this.request<GhPull>("GET", this.r(`/pulls/${n}`))).data;
  }
  listPrFiles(n: number): Promise<GhPullFile[]> {
    return this.paginate<GhPullFile>(this.r(`/pulls/${n}/files`), {}, undefined, 30); // GitHub caps at 3000 files
  }
  listPrCommits(n: number): Promise<GhCommit[]> {
    return this.paginate<GhCommit>(this.r(`/pulls/${n}/commits`), {}, undefined, 3); // GitHub caps at 250 commits
  }
  listReviews(n: number): Promise<GhReview[]> {
    return this.paginate<GhReview>(this.r(`/pulls/${n}/reviews`));
  }
  async closePr(n: number): Promise<void> {
    await this.request("PATCH", this.r(`/pulls/${n}`), { body: { state: "closed" } });
  }
  /** Post a review comment (`event: "COMMENT"`) on a PR; requires `pull_requests: write` only. */
  async commentOnPr(n: number, body: string): Promise<void> {
    await this.request("POST", this.r(`/pulls/${n}/reviews`), { body: { event: "COMMENT", body } });
  }
  /** Open PRs associated with a commit. */
  listCommitPulls(sha: string): Promise<{ number: number; state: string }[]> {
    return this.paginate(this.r(`/commits/${sha}/pulls`), {}, undefined, 2);
  }
  /** Add a PR to the merge queue (GraphQL `enqueuePullRequest`), pinned to the expected head SHA. */
  async enqueuePullRequest(prNodeId: string, expectedHeadOid?: string): Promise<{ position: number | null; state: string | null }> {
    const q = `mutation($id: ID!, $oid: GitObjectID) { enqueuePullRequest(input: {pullRequestId: $id, expectedHeadOid: $oid}) { mergeQueueEntry { position state } } }`;
    const d = await this.graphql<{ enqueuePullRequest: { mergeQueueEntry: { position: number; state: string } | null } }>(q, { id: prNodeId, oid: expectedHeadOid ?? null });
    const e = d.enqueuePullRequest?.mergeQueueEntry;
    return { position: e?.position ?? null, state: e?.state ?? null };
  }

  // ---- contents
  /** File text at a ref; undefined when the path does not exist (or is a directory). */
  async getFileContent(ref: string, path: string): Promise<string | undefined> {
    const enc = path.split("/").map(encodeURIComponent).join("/");
    const r = await this.request<string>("GET", this.r(`/contents/${enc}`), { query: { ref }, accept: "application/vnd.github.raw+json", allow: [404], text: true });
    if (r.status === 404) return undefined;
    // A directory (or submodule) answers with a JSON listing even when raw is asked for; a file answers with
    // `application/vnd.github.raw+json` (observed on GitHub 2026-12-10) or, in older fakes, text/plain.
    if (isJsonBody(r.headers.get("content-type") ?? "")) return undefined;
    return r.data;
  }
  private readonly runGetHeadFile = Effect.fn("GitHubClient.getHeadFile")(
    { self: this },
    function* (this: GitHubClient, ref: string, path: string, maxBytes = 64 * 1024): Effect.fn.Return<Buffer | undefined, GitHubRequestError> {
      const enc = path.split("/").map(encodeURIComponent).join("/");
      const r = yield* this.requestEffect<unknown>("GET", this.r(`/contents/${enc}`), { query: { ref }, allow: [404] });
      if (r.status === 404) return undefined;
      const decoded = decodeHeadFilePayload(r.data);
      if (Option.isNone(decoded)) return undefined;
      const d = decoded.value;
      if (d.path !== path || !Number.isInteger(d.size) || d.size < 0 || d.size > maxBytes) return undefined;
      if (!/^[0-9a-f]{40}$/.test(d.sha)) return undefined;
      const bytes = Buffer.from(d.content, "base64");
      if (bytes.length !== d.size) return undefined;
      const blobSha = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
      return blobSha === d.sha ? bytes : undefined;
    },
  );

  getHeadFileEffect(ref: string, path: string, maxBytes = 64 * 1024): Effect.Effect<Buffer | undefined, GitHubRequestError> {
    return this.runGetHeadFile(ref, path, maxBytes);
  }

  /**
   * Small regular file bytes at a ref via the Contents API, verified against its Git blob SHA-1.
   * Returns undefined for symlinks, submodules, directories, files over `maxBytes`, 404s, or mismatched hashes so
   * callers can fall back to the full tarball.
   */
  getHeadFile(ref: string, path: string, maxBytes = 64 * 1024): Promise<Buffer | undefined> {
    return runHttpClient(this.getHeadFileEffect(ref, path, maxBytes));
  }

  private readonly runGetHeadFileMode = Effect.fn("GitHubClient.getHeadFileMode")(
    { self: this },
    function* (this: GitHubClient, ref: string, path: string): Effect.fn.Return<HeadFileMode | undefined, GitHubRequestError> {
      const slash = path.lastIndexOf("/");
      const dir = slash >= 0 ? path.slice(0, slash) : "";
      const name = slash >= 0 ? path.slice(slash + 1) : path;
      const treeSpec = dir ? `${ref}:${dir}` : ref;
      const r = yield* this.requestEffect<unknown>(
        "GET",
        this.r(`/git/trees/${encodeURIComponent(treeSpec)}`),
        { allow: [404, 422] },
      );
      if (r.status !== 200) return undefined;
      const decoded = decodeGitTreeResponse(r.data);
      if (Option.isNone(decoded) || decoded.value.truncated) return undefined;
      const entry = decoded.value.tree.find((e) => e.path === name && e.type === "blob");
      if (!entry) return undefined;
      return entry.mode === "100644" || entry.mode === "100755" ? entry.mode : undefined;
    },
  );

  getHeadFileModeEffect(ref: string, path: string): Effect.Effect<HeadFileMode | undefined, GitHubRequestError> {
    return this.runGetHeadFileMode(ref, path);
  }

  /**
   * Git blob mode (`"100644"` or `"100755"`) for a single file at `ref` via its non-recursive parent Git tree.
   * Returns undefined for symlinks (`120000`), submodules (`160000`), truncated trees, or missing paths so callers
   * fall back to the full tarball instead of assuming non-executable mode.
   */
  getHeadFileMode(ref: string, path: string): Promise<HeadFileMode | undefined> {
    return runHttpClient(this.getHeadFileModeEffect(ref, path));
  }
  /** Directory listing at a ref, including blob IDs when supplied by GitHub. */
  async listDir(ref: string, path: string): Promise<{ name: string; path: string; type: string; size: number; sha?: string }[]> {
    const enc = path.split("/").map(encodeURIComponent).join("/");
    const r = await this.request<unknown>("GET", this.r(`/contents/${enc}`), { query: { ref }, allow: [404] });
    return r.status === 404 || !Array.isArray(r.data) ? [] : (r.data as { name: string; path: string; type: string; size: number }[]);
  }
  /** Recursive git tree (blob sizes). `truncated` is true when GitHub cut the listing. */
  async getTree(sha: string): Promise<{ truncated: boolean; tree: GhTreeEntry[] }> {
    return (await this.request<{ truncated: boolean; tree: GhTreeEntry[] }>("GET", this.r(`/git/trees/${sha}`), { query: { recursive: 1 } })).data;
  }
  async getRef(ref: string): Promise<string> {
    return (await this.request<{ object: { sha: string } }>("GET", this.r(`/git/ref/${ref}`))).data.object.sha;
  }
  /** SHA at `refs/heads/<branch>`; throws BaseBranchMissingError when the branch (or any commit) does not exist yet. */
  /** Parents of a commit, in order (for a test merge commit: the base, then the PR head). */
  async getCommitParents(sha: string): Promise<string[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("github: commit lookup needs a full commit SHA");
    const r = await this.request<{ parents?: { sha?: string }[] }>("GET", this.r(`/git/commits/${sha}`));
    return (r.data?.parents ?? []).map((x) => String(x.sha ?? ""));
  }
  private readonly runGetBranchSha = Effect.fn("GitHubClient.getBranchSha")(
    { self: this },
    function* (this: GitHubClient, branch: string): Effect.fn.Return<string, GitHubRequestError | BaseBranchMissingError> {
      const r = yield* this.requestEffect<{ object?: { sha?: string } }>("GET", this.r(`/git/ref/heads/${branch}`), { allow: [404, 409] });
      if (r.status === 404 || r.status === 409) return yield* Effect.fail(new BaseBranchMissingError(branch, r.status));
      const sha = r.data?.object?.sha;
      if (typeof sha !== "string") throw new Error(`github: no sha for heads/${branch}`);
      return sha;
    },
  );

  getBranchShaEffect(branch: string): Effect.Effect<string, GitHubRequestError | BaseBranchMissingError> {
    return this.runGetBranchSha(branch);
  }

  getBranchSha(branch: string): Promise<string> {
    return runHttpClient(this.getBranchShaEffect(branch));
  }

  branchExistsEffect(branch: string): Effect.Effect<boolean, GitHubRequestError> {
    return this.getBranchShaEffect(branch).pipe(
      Effect.as(true),
      Effect.catchTag("Lambda.BaseBranchMissingError", () => Effect.succeed(false)),
    );
  }

  /** True when `refs/heads/<branch>` exists. */
  branchExists(branch: string): Promise<boolean> {
    return runHttpClient(this.branchExistsEffect(branch));
  }
  async compareCommits(base: string, head: string): Promise<{ status: string; ahead_by: number; behind_by: number; commits: GhCommit[]; files?: GhPullFile[] }> {
    return (await this.request<{ status: string; ahead_by: number; behind_by: number; commits: GhCommit[]; files?: GhPullFile[] }>("GET", this.r(`/compare/${base}...${head}`))).data;
  }

  downloadArchiveEffect(sha: string, format: "tarball" | "zipball" = "tarball"): Effect.Effect<Download, GitHubRequestError> {
    return Effect.suspend(() => {
      if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("github: archive needs a full commit SHA");
      return this.runDownload(this.r(`/${format}/${sha}`), "*/*");
    });
  }

  /**
   * Tarball/zipball at a SHA as a stream. GitHub answers with a redirect to a short-lived signed URL on another host
   * (codeload / objects); that hop is fetched WITHOUT our Authorization header.
   */
  downloadArchive(sha: string, format: "tarball" | "zipball" = "tarball"): Promise<Download> {
    return runHttpClient(this.downloadArchiveEffect(sha, format));
  }
  async getReleaseByTag(tag: string): Promise<GhRelease | undefined> {
    const r = await this.request<GhRelease>("GET", this.r(`/releases/tags/${encodeURIComponent(tag)}`), { allow: [404] });
    return r.status === 404 ? undefined : r.data;
  }

  downloadReleaseAssetEffect(assetId: number): Effect.Effect<Download, GitHubRequestError> {
    return this.runDownload(this.r(`/releases/assets/${assetId}`), "application/octet-stream");
  }

  downloadReleaseAsset(assetId: number): Promise<Download> {
    return runHttpClient(this.downloadReleaseAssetEffect(assetId));
  }

  private readonly runDownload = Effect.fn("GitHubClient.download")(
    { self: this },
    function* (this: GitHubClient, path: string, accept: string): Effect.fn.Return<Download, GitHubRequestError> {
      const first = (yield* this.requestEffect<Response>("GET", path, {
        raw: true, accept, manualRedirect: true, allow: [301, 302, 303, 307, 308],
      })).data;
      let res = first;
      for (let hops = 0; res.status >= 300 && res.status < 400; hops++) {
        const loc = res.headers.get("location");
        yield* Effect.promise(() => res.body?.cancel().catch(() => {}) ?? Promise.resolve());
        if (!loc || hops >= 3) throw new Error("github: bad download redirect");
        const target = new URL(loc, this.baseUrl);
        if (target.protocol !== "https:" && target.origin !== this.origin) throw new Error("github: refusing non-https download redirect");
        if (this.calls >= this.budget) return yield* Effect.fail(new BudgetExhaustedError(this.budget));
        this.calls++;
        res = (yield* httpAttempt(this.fetchFn, target.toString(), {
          method: "GET",
          headers: { "user-agent": USER_AGENT, accept },
          redirect: "manual",
        }, this.downloadTimeoutMs, { transfer: () => true })).res;
      }
      if (!res.ok || !res.body) {
        yield* Effect.promise(() => res.body?.cancel().catch(() => {}) ?? Promise.resolve());
        return yield* Effect.fail(new GitHubError(res.status, "GET", path, "download failed"));
      }
      const len = res.headers.get("content-length");
      return { body: res.body, length: len ? Number(len) : undefined };
    },
  );

  // ---- checks
  async createCheckRun(input: CheckRunInput, options: Pick<RequestOptions, "noRetry"> = {}): Promise<{ id: number }> {
    return (await this.request<{ id: number }>("POST", this.r("/check-runs"), { body: input, noRetry: options.noRetry ?? false })).data;
  }

  updateCheckRunEffect(id: number, input: Partial<CheckRunInput>, options: Pick<RequestOptions, "noRetry"> = {}): Effect.Effect<void, GitHubRequestError> {
    return Effect.asVoid(this.dispatchEffect("PATCH", this.r(`/check-runs/${id}`), { body: input, noRetry: options.noRetry }, "check-completion"));
  }

  updateCheckRun(id: number, input: Partial<CheckRunInput>, options: Pick<RequestOptions, "noRetry"> = {}): Promise<void> {
    return runHttpClient(this.updateCheckRunEffect(id, input, options));
  }

  // ---- labels (issues API)
  addLabelsEffect(n: number, labels: string[], options: Pick<RequestOptions, "noRetry"> = {}): Effect.Effect<void, GitHubRequestError> {
    if (!labels.length) return Effect.void;
    return Effect.asVoid(this.dispatchEffect("POST", this.r(`/issues/${n}/labels`), { body: { labels }, noRetry: options.noRetry }, "labels"));
  }

  /** Nonempty label additions are set unions, not issue or comment creation. */
  addLabels(n: number, labels: string[], options: Pick<RequestOptions, "noRetry"> = {}): Promise<void> {
    return runHttpClient(this.addLabelsEffect(n, labels, options));
  }

  removeLabelEffect(n: number, label: string, options: Pick<RequestOptions, "noRetry"> = {}): Effect.Effect<void, GitHubRequestError> {
    return Effect.suspend(() => {
      // URL normalization must not turn a single-label DELETE into a collection DELETE.
      if (!label || label === "." || label === "..") throw new Error("github: expected a single label name");
      return Effect.asVoid(this.dispatchEffect("DELETE", this.r(`/issues/${n}/labels/${encodeURIComponent(label)}`), { allow: [404], noRetry: options.noRetry }, "labels"));
    });
  }

  /** 404 (label not on the PR) is not an error. */
  removeLabel(n: number, label: string, options: Pick<RequestOptions, "noRetry"> = {}): Promise<void> {
    return runHttpClient(this.removeLabelEffect(n, label, options));
  }

  /**
   * Numbers of one author's open PRs, oldest first, optionally only those that carry `label`. Read from the issues
   * listing (core rate limit; at most 300 of the author's open issues and PRs are looked at), which reflects a
   * PR closed a moment ago; the search index can lag behind it.
   */
  async listOpenPrNumbers(creator: string, label?: string): Promise<number[]> {
    const items = await this.paginate<{ number: number; pull_request?: unknown }>(this.r("/issues"), { state: "open", creator, labels: label, sort: "created", direction: "asc" }, undefined, 3);
    return items.filter((i) => i.pull_request !== undefined && i.pull_request !== null).map((i) => i.number);
  }

  // ---- search (separate 30/min rate limit)
  async searchIssuesCount(q: string): Promise<number> {
    return (await this.request<{ total_count: number }>("GET", "/search/issues", { query: { q, per_page: 1 } })).data.total_count;
  }

  // ---- App-level (JWT auth; used only inside the broker)
  async listHookDeliveries(o: { perPage?: number; cursor?: string } = {}): Promise<{ deliveries: GhHookDelivery[]; next: string | undefined }> {
    const r = await this.request<string>("GET", "/app/hook/deliveries", { text: true, query: { per_page: o.perPage ?? 100, cursor: o.cursor } });
    const deliveries = parseHookDeliveries(r.data);
    const next = parseLink(r.headers.get("link")).next;
    return { deliveries, next: next ? (new URL(next).searchParams.get("cursor") ?? undefined) : undefined };
  }
  async redeliverHookDelivery(id: string | number): Promise<void> {
    await this.request("POST", `/app/hook/deliveries/${hookDeliveryId(id)}/attempts`);
  }
  /** `POST /app/installations/{id}/access_tokens` (JWT auth). */
  async createInstallationToken(installationId: string, body: { repositories?: string[]; permissions: Record<string, string> }): Promise<{ token: string; expires_at: string; permissions: Record<string, string> }> {
    return (await this.request<{ token: string; expires_at: string; permissions: Record<string, string> }>("POST", `/app/installations/${installationId}/access_tokens`, { body })).data;
  }
}

/** A delivery ID as canonical decimal digits (int64 range), or throws. Numbers must be safe integers. */
export function hookDeliveryId(id: unknown): string {
  const s = typeof id === "number" && Number.isSafeInteger(id) ? String(id) : id;
  if (typeof s !== "string" || !/^[1-9][0-9]{0,18}$/.test(s) || BigInt(s) > 9_223_372_036_854_775_807n) throw new Error("github: hook delivery id must be a positive int64");
  return s;
}

/**
 * `GET /app/hook/deliveries` body with every `id` kept as its JSON source text. A plain JSON.parse rounds integers
 * above 2^53 to the nearest double, so the ID could neither be validated nor redelivered (it would name another
 * delivery). Uses the reviver `context.source` (Node 22 / V8 ≥ 11.4).
 */
export function parseHookDeliveries(text: string): GhHookDelivery[] {
  const v = JSON.parse(text, function (this: unknown, key: string, value: unknown, ctx?: { source?: string }) {
    if (key !== "id" || typeof value !== "number") return value;
    if (ctx?.source !== undefined) return ctx.source;
    if (Number.isSafeInteger(value)) return String(value);
    throw new Error("github: hook delivery id beyond 2^53 and this runtime has no JSON source text access");
  }) as unknown;
  if (!Array.isArray(v)) throw new Error("github: /app/hook/deliveries did not return an array");
  return v as GhHookDelivery[];
}

/** Parse comma-separated positive numeric GitHub bot user IDs for `PR_BROKER_BOT_USER_IDS`. Invalid entries are ignored (fail-closed). */
export function parsePrBrokerBotUserIds(raw: string | undefined): ReadonlySet<number> {
  const out = new Set<number>();
  if (!raw) return out;
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!/^[1-9]\d{0,15}$/.test(trimmed)) continue;
    const n = Number(trimmed);
    if (Number.isSafeInteger(n) && n > 0) out.add(n);
  }
  return out;
}

export interface EffectivePrAuthorInput {
  targetRepo: string | null | undefined;
  user: { id?: number | null; login?: string | null; type?: string | null } | null | undefined;
  headRepoFullName?: string | null | undefined;
  headRepoOwner?: { id?: number | null; login?: string | null } | null | undefined;
  /**
   * Explicit allowlist of trusted PR-broker numeric bot user IDs (SEC-31).
   * When omitted, falls back to parsing `process.env.PR_BROKER_BOT_USER_IDS`.
   * Fails closed to `user` when the allowlist is empty or `user.id` is not in it.
   */
  prBrokerBotUserIds?: ReadonlySet<number> | readonly number[];
}

/**
 * Attribute fork PRs opened by an allowlisted platform PR-broker bot (created via `POST /api/v1/pulls` /
 * `shrincs-review-broker-pulls`) to the fork's owner (`head.repo.owner`), while keeping same-repository bot PRs
 * (e.g. `orchestrator`) and all non-allowlisted bots/users attributed to `pr.user` itself.
 */
export function effectivePrAuthor(input: EffectivePrAuthorInput): { author_id: number; author_login: string } {
  const userId = typeof input.user?.id === "number" && Number.isFinite(input.user.id) ? input.user.id : 0;
  const userLogin = typeof input.user?.login === "string" ? input.user.login : "";
  const headFull = typeof input.headRepoFullName === "string" ? input.headRepoFullName.trim() : "";
  const target = typeof input.targetRepo === "string" ? input.targetRepo.trim() : "";
  const isFork = headFull.length > 0 && target.length > 0 && headFull.toLowerCase() !== target.toLowerCase();
  const allowedIds: ReadonlySet<number> = input.prBrokerBotUserIds === undefined
    ? parsePrBrokerBotUserIds(process.env.PR_BROKER_BOT_USER_IDS)
    : input.prBrokerBotUserIds instanceof Set
      ? input.prBrokerBotUserIds
      : new Set(input.prBrokerBotUserIds);
  const isTrustedBrokerBot = Number.isSafeInteger(userId) && userId > 0 && allowedIds.has(userId);
  const ownerId = input.headRepoOwner?.id;
  const ownerLogin = typeof input.headRepoOwner?.login === "string" ? input.headRepoOwner.login.trim() : "";
  if (isFork && isTrustedBrokerBot && typeof ownerId === "number" && Number.isSafeInteger(ownerId) && ownerId > 0 && ownerLogin.length > 0) {
    return { author_id: ownerId, author_login: ownerLogin };
  }
  return { author_id: userId, author_login: userLogin };
}

function messageOf(text: string): string {
  try {
    const j = JSON.parse(text) as { message?: string };
    return typeof j.message === "string" ? j.message.slice(0, 200) : "";
  } catch {
    return "";
  }
}
