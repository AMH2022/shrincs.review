// Lambda entrypoint for `site-deployer` (Node 22, ESM; 03 §2.3 A, T-25, ADRs 5050/5051).
// Invoked asynchronously by webhook-ingest after a successful site.yml run on main (payload: a NormalizedEvent,
// used only for logging), by a schedule, or by hand; every invocation simply deploys `site-current` if it is new.
// GitHub: an installation token from `broker-deployer` (BROKER_FUNCTION_NAME, contents:read). S3: the site prefix
// only. CloudFront: invalidations only. Reserved concurrency 1; state.json is also written with If-Match.
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { CloudFrontCdn } from "../lib/aws/cloudfront.ts";
import { LambdaInvoker } from "../lib/aws/lambda.ts";
import { S3ObjectStore } from "../lib/aws/s3.ts";
import { AnonymousTokenSource, BrokerTokenSource } from "../lib/broker-client.ts";
import { intEnv, makeLogger, readEnv, type Logger } from "../lib/env.ts";
import { GitHubClient, RateLimitedError } from "../lib/github.ts";
import type { Cdn, FetchLike, FunctionInvoker, Sleep, TokenSource, VersionedObjectStore } from "../lib/ports.ts";
import { loadTrustedRoots, type LoadedRoots, type TrustedRoot } from "./attestation.ts";
import { MAX_POINTER_BYTES, POINTER_ASSET, PUT_CONCURRENCY, deploy, validatePrefix, type CdnPort, type DeployConfig, type DeployDeps, type DeployResult, type GithubPort, type StorePort } from "./handler.ts";
import type { SiteFile } from "./untar.ts";
// Imported (not read from disk) so `bun build` inlines it into index.mjs.
import trustedRootsFile from "./trusted-roots.json" with { type: "json" };

/** Everything the HCL sets that this function reads (AWS_REGION comes from the Lambda runtime). */
export const REQUIRED_ENV = ["SITE_BUCKET", "DISTRIBUTION_ID", "PLATFORM_REPO", "ATTESTATION_SIGNER_WORKFLOW", "BROKER_FUNCTION_NAME", "AWS_REGION"] as const;
export const OPTIONAL_ENV = ["SITE_PREFIX", "RELEASE_TAG", "WORKFLOW_PATH", "ATTESTATION_REF", "MIN_SITE_SHA", "GITHUB_API_BASE", "GITHUB_CALL_BUDGET"] as const;
export const DEFAULTS = {
  SITE_PREFIX: "site/",
  RELEASE_TAG: "site-current",
  WORKFLOW_PATH: ".github/workflows/site.yml",
  ATTESTATION_REF: "refs/heads/main",
} as const;

export interface SiteDeployerConfig extends DeployConfig {
  bucket: string;
  distributionId: string;
  brokerFunctionName: string;
  region: string;
  githubApiBase?: string;
  callBudget: number;
}

const WORKFLOW_RE = /^\.github\/workflows\/[A-Za-z0-9_.-]+\.ya?ml$/;

/**
 * The site is platform code, so the release, the compare API and the attestation signer all live in
 * PLATFORM_REPO. ATTESTATION_SIGNER_WORKFLOW (`<owner>/<repo>/.github/workflows/<file>`) pins the signer; it must
 * agree with PLATFORM_REPO and, when set, WORKFLOW_PATH. CONTENT_REPO is not used.
 */
export function loadConfig(env: Record<string, string | undefined> = process.env): SiteDeployerConfig {
  const e = readEnv(REQUIRED_ENV, OPTIONAL_ENV, env);
  const signer = /^([A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100})\/(\.github\/workflows\/[A-Za-z0-9_.-]+\.ya?ml)$/.exec(e.ATTESTATION_SIGNER_WORKFLOW);
  if (!signer) throw new Error("site-deployer: ATTESTATION_SIGNER_WORKFLOW must be <owner>/<repo>/.github/workflows/<file>.yml");
  const [, signerRepo, signerPath] = signer as unknown as [string, string, string];
  if (signerRepo.toLowerCase() !== e.PLATFORM_REPO.toLowerCase()) throw new Error(`site-deployer: ATTESTATION_SIGNER_WORKFLOW repo ${signerRepo} is not PLATFORM_REPO ${e.PLATFORM_REPO}`);
  const workflowPath = e.WORKFLOW_PATH ?? signerPath;
  if (!WORKFLOW_RE.test(workflowPath)) throw new Error("site-deployer: WORKFLOW_PATH must be .github/workflows/<file>.yml");
  if (workflowPath !== signerPath) throw new Error(`site-deployer: WORKFLOW_PATH ${workflowPath} disagrees with ATTESTATION_SIGNER_WORKFLOW ${signerPath}`);
  const ref = e.ATTESTATION_REF ?? DEFAULTS.ATTESTATION_REF;
  if (ref !== DEFAULTS.ATTESTATION_REF) throw new Error("site-deployer: ATTESTATION_REF must be refs/heads/main (03 §2.3 A)");
  const minSha = e.MIN_SITE_SHA;
  if (minSha !== undefined && !/^[0-9a-f]{40}$/.test(minSha)) throw new Error("site-deployer: MIN_SITE_SHA must be a 40-hex commit");
  return {
    bucket: e.SITE_BUCKET,
    distributionId: e.DISTRIBUTION_ID,
    brokerFunctionName: e.BROKER_FUNCTION_NAME,
    region: e.AWS_REGION,
    repo: e.PLATFORM_REPO,
    sitePrefix: validatePrefix(e.SITE_PREFIX ?? DEFAULTS.SITE_PREFIX),
    releaseTag: e.RELEASE_TAG ?? DEFAULTS.RELEASE_TAG,
    workflowPath,
    ref,
    minSha,
    githubApiBase: e.GITHUB_API_BASE,
    // Release lookup + 3 downloads (+ redirects) + up to 2 compares, with room for retries.
    callBudget: intEnv(e.GITHUB_CALL_BUDGET, 30, 5, 200),
  };
}

/**
 * Pinned Sigstore trust roots, bundled into the zip. The owner fills `trusted-roots.json` from
 * `gh attestation trusted-root` (ADR 5050); with no certificate authority pinned every deploy is rejected.
 */
export function loadBundledRoots(file: { roots?: unknown[] } = trustedRootsFile as { roots?: unknown[] }): LoadedRoots {
  return loadTrustedRoots((file.roots ?? []) as TrustedRoot[]);
}

// ---------------------------------------------------------------- adapters from lib to the handler's ports

/** Default timeout in milliseconds for reading the public release pointer from github.com. */
export const DEFAULT_PEEK_TIMEOUT_MS = 5000;

/**
 * Read a byte-capped response stream into memory as an Effect, using `Effect.acquireUseRelease` so the stream
 * reader lock is released on every exit and cancelled on declared overflow, streaming overflow, or interruption.
 */
export const readCappedEffect = Effect.fn("siteDeployer.readCapped")(
  function* (
    body: ReadableStream<Uint8Array>,
    declared: number | undefined,
    maxBytes: number,
  ): Effect.fn.Return<Uint8Array, unknown> {
    if (declared !== undefined && declared > maxBytes) {
      yield* Effect.tryPromise({ try: () => body.cancel().catch(() => {}), catch: (error) => error });
      return yield* Effect.fail(new Error(`download: ${declared} bytes exceeds the ${maxBytes}-byte cap`));
    }
    return yield* Effect.acquireUseRelease(
      Effect.try({ try: () => body.getReader(), catch: (error) => error }),
      (reader) => Effect.gen(function* () {
        const read = Effect.tryPromise({ try: () => reader.read(), catch: (error) => error });
        const chunks: Uint8Array[] = [];
        let total = 0;
        for (;;) {
          const { done, value } = yield* read;
          if (done) return Buffer.concat(chunks, total);
          total += value.length;
          if (total > maxBytes) {
            // Hold the reader lock until cancellation settles, swallowing cancel failures.
            yield* Effect.tryPromise({ try: () => reader.cancel().catch(() => {}), catch: (error) => error });
            return yield* Effect.fail(new Error(`download: more than the ${maxBytes}-byte cap`));
          }
          chunks.push(value);
        }
      }),
      (reader, exit) => Effect.sync(() => {
        if (Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)) {
          void reader.cancel().catch(() => {});
        }
        reader.releaseLock();
      }),
    );
  },
);

/** Read a capped download into memory; release the reader lock before settling, cancel only on overflow. */
export function readCapped(body: ReadableStream<Uint8Array>, declared: number | undefined, maxBytes: number): Promise<Uint8Array> {
  return Effect.runPromise(readCappedEffect(body, declared, maxBytes));
}

/**
 * Fetch the release pointer through github.com's public download link as an Effect bounded by `timeoutMs`
 * (milliseconds) via `Effect.timeout` and native fiber interruption. Any network, status, size, or timeout
 * failure resolves to undefined so the caller falls back to the REST API; external fiber interruption propagates.
 */
export const peekPointerPublicEffect = Effect.fn("siteDeployer.peekPointerPublic")(
  function* (
    fetchFn: FetchLike,
    repo: string,
    tag: string,
    timeoutMs: number = DEFAULT_PEEK_TIMEOUT_MS,
  ): Effect.fn.Return<Uint8Array | undefined> {
    const url = `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${POINTER_ASSET}`;
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => new AbortController()),
      (controller) => Effect.gen(function* () {
        const res = yield* Effect.tryPromise({
          try: async () => {
            const response = await fetchFn(url, {
              method: "GET",
              redirect: "follow",
              signal: controller.signal,
              headers: { accept: "application/octet-stream" },
            });
            // If the deadline or caller interrupted while a fetch port ignored abort, cancel any late body.
            if (controller.signal.aborted) {
              void response.body?.cancel().catch(() => {});
            }
            return response;
          },
          catch: (error) => error,
        });
        if (!res.ok || !res.body) {
          yield* Effect.tryPromise({ try: () => res.body?.cancel().catch(() => {}) ?? Promise.resolve(), catch: (error) => error });
          return undefined;
        }
        const len = Number(res.headers.get("content-length"));
        return yield* readCappedEffect(res.body, Number.isFinite(len) && len > 0 ? len : undefined, MAX_POINTER_BYTES);
      }),
      (controller, exit) => Effect.sync(() => {
        if (Exit.isFailure(exit)) {
          controller.abort();
        }
      }),
    ).pipe(
      Effect.timeout(timeoutMs),
      Effect.catch(() => Effect.succeed(undefined)),
    );
  },
);

/**
 * The pointer through the release's public download link on github.com, which is not a REST API call and so does
 * not count against the API rate limit. Any failure (network, status, size, timeout) gives undefined, and the
 * caller falls back to the API. Only used to decide that nothing changed (see GithubPort.peekPointer).
 */
export function peekPointerPublic(fetchFn: FetchLike, repo: string, tag: string, timeoutMs = DEFAULT_PEEK_TIMEOUT_MS): Promise<Uint8Array | undefined> {
  return Effect.runPromise(peekPointerPublicEffect(fetchFn, repo, tag, timeoutMs));
}

export function githubPort(gh: GitHubClient, peek?: () => Promise<Uint8Array | undefined>): GithubPort {
  return {
    ...(peek ? { peekPointer: peek } : {}),
    async getRelease(tag) {
      const r = await gh.getReleaseByTag(tag);
      if (!r || r.draft) return undefined;
      return { assets: r.assets.map((a) => ({ id: a.id, name: a.name, size: a.size, uploader: a.uploader?.login })) };
    },
    async downloadAsset(asset, maxBytes) {
      if (asset.size > maxBytes) throw new Error(`download: ${asset.name} is ${asset.size} bytes, cap ${maxBytes}`);
      const d = await gh.downloadReleaseAsset(asset.id);
      return readCapped(d.body, d.length, maxBytes);
    },
    async compare(base, head) {
      const s = (await gh.compareCommits(base, head)).status;
      if (s === "ahead" || s === "behind" || s === "identical" || s === "diverged") return s;
      throw new Error(`github: unexpected compare status ${JSON.stringify(s)}`);
    },
  };
}

export function storePort(store: VersionedObjectStore, bucket: string): StorePort {
  return {
    get: (key) => store.getVersioned(bucket, key),
    async putState(key, body, ifMatch) {
      const ok = ifMatch === undefined ? await store.putIfAbsent(bucket, key, body, { contentType: "application/json" }) : await store.putIfMatch(bucket, key, body, ifMatch, { contentType: "application/json", cacheControl: "no-cache" });
      // Another deploy wrote the state in between: fail loudly; the next run starts from the new state.
      if (!ok) throw new Error(`site-deployer: ${key} changed during the deploy (concurrent run?)`);
    },
    list: async (prefix) => (await store.list(bucket, prefix, Number.MAX_SAFE_INTEGER)).map((o) => o.key),
    put: (o) => store.put(bucket, o.key, Buffer.from(o.body.buffer, o.body.byteOffset, o.body.byteLength), { contentType: o.contentType, cacheControl: o.cacheControl }),
    async delete(keys) {
      if (keys.length === 0) return;
      if (store.deleteBatch) {
        await store.deleteBatch(bucket, keys);
        return;
      }
      for (const k of keys) await store.delete(bucket, k);
    },
  };
}

export function cdnPort(cdn: Cdn, distributionId: string): CdnPort {
  return { invalidate: async (paths, ref) => void (await cdn.invalidate(distributionId, paths, ref)) };
}

/** Upload site files with bounded concurrency as an Effect, draining started writes before failing. */
export const uploadPhaseEffect = Effect.fn("siteDeployer.uploadPhase")(
  function* (
    files: readonly SiteFile[],
    put: (file: SiteFile) => Promise<void>,
  ): Effect.fn.Return<void, unknown> {
    yield* Effect.forEach(
      files,
      (file) => Effect.uninterruptible(Effect.tryPromise({ try: () => put(file), catch: (error) => error })),
      { concurrency: PUT_CONCURRENCY, discard: true },
    );
  },
);

/** Slots may refill until the failure is observed. Drain started writes before a retry can overlap them. */
export const uploadPhase: DeployDeps["uploadPhase"] = (files, put) =>
  Effect.runPromise(uploadPhaseEffect(files, put));

// ---------------------------------------------------------------- handler

export interface SiteDeployerPorts {
  invoker: FunctionInvoker;
  store: VersionedObjectStore;
  cdn: Cdn;
  /** Override the broker token source (tests). */
  tokens?: TokenSource;
  fetch?: FetchLike;
  sleep?: Sleep;
  roots?: LoadedRoots;
  logger?: Logger;
  now?: () => Date;
}

export function makeSiteDeployer(cfg: SiteDeployerConfig, ports: SiteDeployerPorts) {
  const log = ports.logger ?? makeLogger({ fn: "site-deployer" });
  // BROKER_FUNCTION_NAME=none after the public flip (enable_prelaunch_brokers = false) unless enable_deployer_broker
  // is set: read the public repo anonymously (60 API calls an hour, shared by every caller on the same IP address).
  const tokens = ports.tokens ?? (cfg.brokerFunctionName === "none" ? new AnonymousTokenSource() : new BrokerTokenSource(ports.invoker, cfg.brokerFunctionName));
  const roots = ports.roots ?? loadBundledRoots();
  const store = storePort(ports.store, cfg.bucket);
  const cdn = cdnPort(ports.cdn, cfg.distributionId);
  const invokeEffect = Effect.fn("siteDeployer.invoke")(
    function* (event?: unknown): Effect.fn.Return<DeployResult, unknown> {
      const delivery = typeof (event as { delivery?: unknown } | null)?.delivery === "string" ? (event as { delivery: string }).delivery : undefined;
      const gh = new GitHubClient({ tokens, repo: cfg.repo, baseUrl: cfg.githubApiBase, fetch: ports.fetch, sleep: ports.sleep, budget: cfg.callBudget });
      // A run started by a push (it carries a webhook delivery) means something may be new: it takes the full API
      // path. A scheduled or manual run first reads the pointer through the public link, and stops there if nothing
      // changed. Only against github.com; a GITHUB_API_BASE override (tests, another host) always uses the API.
      const fetchFn: FetchLike = ports.fetch ?? ((input, init) => fetch(input, init));
      const peek = delivery === undefined && !cfg.githubApiBase ? () => peekPointerPublic(fetchFn, cfg.repo, cfg.releaseTag) : undefined;
      // One structured line per outcome. Rejections are `{"level":"warn","msg":"site-deployer.rejected","code":...}`
      // (CloudWatch metric filter: { $.msg = "site-deployer.rejected" }); they are returned, not thrown, because an
      // async retry would fail the same way.
      const deps: DeployDeps = {
        github: githubPort(gh, peek),
        store,
        uploadPhase,
        cdn,
        roots,
        log: (msg: string, fields?: Record<string, unknown>) => (msg === "rejected" ? log.warn("site-deployer.rejected", { delivery, ...fields }) : log.info(`site-deployer.${msg.replace(/\s+/g, "-")}`, { delivery, ...fields })),
      };
      return yield* Effect.tryPromise({
        try: () => deploy(cfg, deps, ports.now),
        catch: (error) => error,
      }).pipe(
        Effect.catchIf(
          (error): error is RateLimitedError => error instanceof RateLimitedError,
          (error) => Effect.sync(() => {
            // GitHub's rate limit is not a fault of this function and a retry seconds later fails the same way: one warn
            // line (metric filter { $.msg = "site-deployer.rate-limited" }), no throw, so no async retries and no error
            // alarm. The next push or the schedule deploys once the limit resets.
            log.warn("site-deployer.rate-limited", { delivery, wait_ms: error.waitMs });
            return { outcome: "rate-limited", wait_ms: error.waitMs } as const;
          }),
        ),
      );
    },
  );
  return (event?: unknown): Promise<DeployResult> => Effect.runPromise(invokeEffect(event));
}

let h: ReturnType<typeof makeSiteDeployer> | undefined;
export async function handler(event?: unknown): Promise<DeployResult> {
  h ??= makeSiteDeployer(loadConfig(), { invoker: new LambdaInvoker(), store: new S3ObjectStore(), cdn: new CloudFrontCdn() });
  return h(event);
}
