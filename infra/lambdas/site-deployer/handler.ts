// `site-deployer` (03 §2.3 A, T-25; owner decision: a dedicated Lambda whose role may only write the S3 site
// prefix and create CloudFront invalidations). One run:
//   read the `site-current` release → download site-current.json, site.tgz and its Sigstore bundle →
//   check the digest → verify the attestation (attestation.ts) → require the new commit to be AHEAD of the last
//   deployed one (GitHub compare API) → unpack safely (untar.ts) → upload changed objects (assets first, HTML
//   last) → delete stale objects → invalidate changed HTML paths → write `<prefix>_deploy/state.json`.
// All I/O goes through the ports below; main.ts wires them. Nothing here touches keys outside the site prefix,
// so the `data/` exports are never written or deleted.
import { createHash } from "node:crypto";
import type { gen } from "effect/Effect";
import { AttestationError, verifyAttestation, type LoadedRoots } from "./attestation.ts";
import { DEFAULT_LIMITS, RESERVED_TOP, UnpackError, untarGz, type SiteFile, type UntarLimits } from "./untar.ts";

export const POINTER_ASSET = "site-current.json";
export const SITE_ASSET = "site.tgz";
export const BUNDLE_ASSET = "site.tgz.sigstore.json";
export const MAIN_REF = "refs/heads/main";
export const MAX_POINTER_BYTES = 4096;
export const MAX_BUNDLE_BYTES = 1024 * 1024;
/** Preserve the asset cache for small edits. CloudFront's 1,000 free invalidation paths are per month, not per publish. */
export const MAX_INVALIDATION_PATHS = 10;
/** Bounded concurrency for parallel S3 PutObject uploads so large static builds stay well within Lambda's 300 s timeout. */
export const PUT_CONCURRENCY = 48;

export interface ReleaseAsset {
  id: number;
  name: string;
  size: number;
  /** Login of the account that uploaded the asset (GitHub `uploader.login`). */
  uploader?: string;
}

/** site-publish uploads with GITHUB_TOKEN, so every asset's uploader is the Actions bot (UNVERIFIED login form). */
export const PUBLISH_UPLOADER = "github-actions[bot]";

/** GitHub, through `broker-deployer` (contents:read) while the repo is private. */
export interface GithubPort {
  /** The release with this tag, or undefined when there is none. */
  getRelease(tag: string): Promise<{ assets: ReleaseAsset[] } | undefined>;
  /** Asset bytes; implementations must stop reading past `maxBytes` and throw. */
  downloadAsset(asset: ReleaseAsset, maxBytes: number): Promise<Uint8Array>;
  /** `GET /repos/{repo}/compare/{base}...{head}` → `status`. */
  compare(base: string, head: string): Promise<"ahead" | "behind" | "identical" | "diverged">;
  /**
   * Optional: the pointer's bytes read without the REST API (the release's public download link), or undefined
   * when that fails. Used only to skip a run when nothing changed; it can never cause a deploy, so it is not
   * checked against the uploader the way the API path is.
   */
  peekPointer?(): Promise<Uint8Array | undefined>;
}

/** S3, limited by the Lambda role to the site prefix. Keys passed in always start with that prefix. */
export interface StorePort {
  get(key: string): Promise<{ body: Uint8Array; etag: string } | undefined>;
  /** `ifMatch` undefined means create-only (`If-None-Match: *`). */
  putState(key: string, body: string, ifMatch: string | undefined): Promise<void>;
  list(prefix: string): Promise<string[]>;
  put(obj: { key: string; body: Uint8Array; contentType: string; cacheControl: string; sha256: string }): Promise<void>;
  delete(keys: string[]): Promise<void>;
}

export interface CdnPort {
  invalidate(paths: string[], callerReference: string): Promise<void>;
}

export interface DeployConfig {
  repo: string;
  sitePrefix: string;
  releaseTag: string;
  workflowPath: string;
  /** Ref the attested build must come from (default refs/heads/main). */
  ref?: string;
  /** Rollback floor: the candidate must equal this commit or be ahead of it (MIN_SITE_SHA). */
  minSha?: string;
  /** Required uploader of the release assets; default PUBLISH_UPLOADER. */
  uploader?: string;
  limits?: UntarLimits;
}

export interface DeployDeps {
  github: GithubPort;
  store: StorePort;
  /** Drain started writes before rejecting a failed upload phase. */
  uploadPhase(files: readonly SiteFile[], put: (file: SiteFile) => Promise<void>): Promise<void>;
  cdn: CdnPort;
  roots: LoadedRoots;
  log?: (msg: string, fields?: Record<string, unknown>) => void;
}

export interface DeployState {
  sha: string;
  run_id: number;
  digest: string;
  deployed_at: string;
  /** Signing time of the deployed attestation (absent in states written before it was recorded). */
  signed_at?: string;
  /** Site-relative path → sha256 hex of what was uploaded. */
  files: Record<string, string>;
}

export type DeployResult =
  | { outcome: "deployed"; sha: string; uploaded: number; deleted: number; invalidated: number }
  | { outcome: "up-to-date"; sha: string }
  | { outcome: "no-release" }
  | { outcome: "rate-limited"; wait_ms: number }
  | { outcome: "rejected"; code: string; reason: string };

export class DeployError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

// ---------------------------------------------------------------- pure helpers

const TYPES: Record<string, string> = {
  html: "text/html; charset=utf-8",
  htm: "text/html; charset=utf-8",
  css: "text/css; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  json: "application/json",
  txt: "text/plain; charset=utf-8",
  xml: "application/xml",
  svg: "image/svg+xml",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  avif: "image/avif",
  ico: "image/x-icon",
  woff: "font/woff",
  woff2: "font/woff2",
  webmanifest: "application/manifest+json",
  map: "application/json",
  pdf: "application/pdf",
  sig: "application/octet-stream",
  minisig: "text/plain; charset=utf-8",
  pub: "text/plain; charset=utf-8",
};

export function contentType(path: string): string {
  const ext = /\.([A-Za-z0-9]+)$/.exec(path)?.[1]?.toLowerCase();
  return (ext && TYPES[ext]) || "application/octet-stream";
}

export const isHtml = (path: string) => /\.html?$/i.test(path);
const HASHED_CONTENT_EXPORT_RE = /^data\/content\/[0-9a-f]{64}\.json$/;
/** Content-hashed assets whose filenames change whenever their bytes do (`_astro/*` bundles and `data/content/<sha256>.json` exports). */
export const isHashedAsset = (path: string) =>
  path.startsWith("_astro/") || HASHED_CONTENT_EXPORT_RE.test(path);
/** The two unversioned mirrors of protocol/protocol.txt; their URL bytes must change as soon as a release changes them. */
export const isProtocolMirror = (path: string) => path === "protocol.txt" || path === "swarm/protocol.txt";

export function cacheControl(path: string): string {
  // Bound mirror staleness to the same 60 s as HTML and the content manifest; publication also invalidates them.
  if (isProtocolMirror(path)) return "public, max-age=60, must-revalidate";
  if (isHtml(path) || path === "data/content-manifest.json") return "public, max-age=60, must-revalidate";
  if (isHashedAsset(path)) return "public, max-age=31536000, immutable";
  return "public, max-age=300";
}

/** CloudFront paths that serve this HTML file. */
export function htmlPaths(path: string): string[] {
  const p = `/${path.split("/").map(encodeURIComponent).join("/")}`;
  if (path === "index.html") return ["/", "/index.html"];
  if (path.endsWith("/index.html")) {
    const dir = p.slice(0, -"index.html".length);
    return [dir, dir.slice(0, -1), p];
  }
  return [p, p.replace(/\.html?$/i, "")];
}

/** CloudFront paths to purge for a changed or deleted object; unrelated assets keep their cache. */
export function invalidationPaths(path: string): string[] {
  if (isHtml(path)) return htmlPaths(path);
  if (isProtocolMirror(path)) return [`/${path}`];
  return [];
}

export function validatePrefix(prefix: string): string {
  if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*\/$/.test(prefix)) throw new DeployError("config", `SITE_PREFIX ${JSON.stringify(prefix)} must be a relative key prefix ending in /`);
  if (prefix.split("/").some((s) => s === "." || s === "..")) throw new DeployError("config", "SITE_PREFIX may not contain . or ..");
  if (prefix === "data/" || prefix.startsWith("data/")) throw new DeployError("config", "SITE_PREFIX may not be inside data/");
  return prefix;
}

export interface Pointer {
  sha: string;
  run_id: number;
  digest: string; // sha256 hex
}

export function parsePointer(bytes: Uint8Array): Pointer {
  let j: { sha?: unknown; run_id?: unknown; digest?: unknown };
  try {
    j = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new DeployError("pointer", `${POINTER_ASSET} is not JSON`);
  }
  if (typeof j.sha !== "string" || !/^[0-9a-f]{40}$/.test(j.sha)) throw new DeployError("pointer", "sha must be a 40-hex commit");
  if (typeof j.run_id !== "number" || !Number.isSafeInteger(j.run_id) || j.run_id <= 0) throw new DeployError("pointer", "run_id must be a positive integer");
  const m = typeof j.digest === "string" ? /^sha256:([0-9a-f]{64})$/.exec(j.digest) : null;
  if (!m) throw new DeployError("pointer", "digest must be sha256:<64 hex>");
  return { sha: j.sha, run_id: j.run_id, digest: m[1]! };
}

function parseState(bytes: Uint8Array): DeployState {
  const s = JSON.parse(new TextDecoder().decode(bytes)) as DeployState;
  if (typeof s.sha !== "string" || !/^[0-9a-f]{40}$/.test(s.sha) || typeof s.files !== "object" || s.files === null) throw new DeployError("state", "state.json is malformed");
  return s;
}

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// ---------------------------------------------------------------- the deploy

type DeployRejection = DeployError | AttestationError | UnpackError;
type DeployPortFailure = { readonly kind: "port"; readonly cause: unknown };

function isDeployRejection(error: unknown): error is DeployRejection {
  return error instanceof DeployError || error instanceof AttestationError || error instanceof UnpackError;
}

export async function deploy(cfg: DeployConfig, deps: DeployDeps, now: () => Date = () => new Date()): Promise<DeployResult> {
  // site-snapshot-source imports parsePointer before packages are installed.
  const Effect = await import("effect/Effect");
  const log = deps.log ?? (() => {});
  const result = await Effect.runPromise(Effect.result(Effect.gen(() => run(cfg, deps, now, log, Effect))));
  if (result._tag === "Success") return result.success;
  const error = result.failure;
  if (!isDeployRejection(error)) throw error.cause; // infrastructure failure: let Lambda retry / alarm
  const code = error instanceof UnpackError ? "unpack" : error.code;
  log("rejected", { code, reason: error.message });
  return { outcome: "rejected", code, reason: error.message };
}

function* run(
  cfg: DeployConfig, deps: DeployDeps, now: () => Date, log: NonNullable<DeployDeps["log"]>,
  Effect: typeof import("effect/Effect"),
): gen.Return<DeployResult, DeployRejection | DeployPortFailure> {
  const port = <A>(call: () => Promise<A>) => Effect.tryPromise({
    try: call,
    catch: (cause): DeployRejection | DeployPortFailure => isDeployRejection(cause) ? cause : { kind: "port", cause },
  });
  const validate = <A>(check: () => A) => Effect.try({
    try: check,
    catch: (error) => {
      if (isDeployRejection(error)) return error;
      throw error;
    },
  });
  const prefix = yield* validate(() => validatePrefix(cfg.sitePrefix));
  const stateKey = `${prefix}${RESERVED_TOP}/state.json`;
  const limits = cfg.limits ?? DEFAULT_LIMITS;

  // State first (S3, no GitHub call). When the public pointer equals the deployed one there is nothing to do,
  // and the run spends no GitHub API call: the scheduled runs are most runs, and an anonymous caller gets 60 an hour.
  const prev = yield* port(() => deps.store.get(stateKey));
  const state = prev ? yield* validate(() => parseState(prev.body)) : undefined;
  if (state && deps.github.peekPointer) {
    const peeked = yield* port(() => deps.github.peekPointer!().catch(() => undefined));
    let p: Pointer | undefined;
    try {
      p = peeked ? parsePointer(peeked) : undefined;
    } catch {
      p = undefined;
    }
    if (p && p.sha === state.sha && p.digest === state.digest) return { outcome: "up-to-date", sha: p.sha };
  }

  const release = yield* port(() => deps.github.getRelease(cfg.releaseTag));
  if (!release) return { outcome: "no-release" };
  const uploader = cfg.uploader ?? PUBLISH_UPLOADER;
  const asset = (name: string) => {
    const matches = release.assets.filter((a) => a.name === name);
    if (matches.length !== 1) throw new DeployError("release", `release ${cfg.releaseTag} must have exactly one ${name}`);
    // Pointer substitution: a person with contents:write can edit the release, but uploads made by hand show
    // that person as uploader, not the workflow's GITHUB_TOKEN.
    if (matches[0]!.uploader !== uploader) throw new DeployError("uploader", `${name} was uploaded by ${String(matches[0]!.uploader)}, not ${uploader}`);
    return matches[0]!;
  };
  const download = (name: string, limit: number) => port(() => deps.github.downloadAsset(asset(name), limit));
  const pointerBytes = yield* download(POINTER_ASSET, MAX_POINTER_BYTES);
  const pointer = yield* validate(() => parsePointer(pointerBytes));

  if (state && state.sha === pointer.sha && state.digest === pointer.digest) return { outcome: "up-to-date", sha: pointer.sha };

  // Digest first (cheap), then the attestation that binds digest, commit, run, workflow and ref together.
  let tgz: Uint8Array | undefined = yield* download(SITE_ASSET, limits.maxCompressedBytes);
  const digest = sha256(tgz);
  if (digest !== pointer.digest) return yield* Effect.fail(new DeployError("digest", `${SITE_ASSET} sha256 ${digest} does not match ${POINTER_ASSET} ${pointer.digest}`));
  const bundle = new TextDecoder().decode(yield* download(BUNDLE_ASSET, MAX_BUNDLE_BYTES));
  const verified = yield* validate(() => verifyAttestation(
    bundle,
    { repo: cfg.repo, workflowPath: cfg.workflowPath, ref: cfg.ref ?? MAIN_REF, digest, sha: pointer.sha, runId: pointer.run_id, subjectName: SITE_ASSET },
    deps.roots,
  ));
  log("attestation verified", { sha: verified.sha, run_id: verified.runId, signed_at: verified.signedAt.toISOString(), timestamps: verified.timestamps });

  // Rollback floor (MIN_SITE_SHA): holds even when state.json is missing.
  if (cfg.minSha && cfg.minSha !== pointer.sha) {
    const floor = cfg.minSha;
    const status = yield* port(() => deps.github.compare(floor, pointer.sha));
    if (status !== "ahead") return yield* Effect.fail(new DeployError("below-floor", `${pointer.sha} is ${status} relative to MIN_SITE_SHA ${floor}`));
  }

  // Only move forward along main. The same commit with a new digest (a rebuild, e.g. after SITE_ORIGIN changed)
  // is allowed; so is any commit ahead. Either way the workflow run must be newer than the deployed one, so an
  // edited pointer can't swap in an older attested build (run IDs only grow; re-runs keep their ID).
  if (state) {
    if (state.sha !== pointer.sha) {
      const status = yield* port(() => deps.github.compare(state.sha, pointer.sha));
      if (status !== "ahead") return yield* Effect.fail(new DeployError("not-ancestor", `${pointer.sha} is ${status} relative to deployed ${state.sha}`));
    }
    if (!(pointer.run_id > state.run_id)) return yield* Effect.fail(new DeployError("stale-run", `run ${pointer.run_id} is not newer than deployed run ${state.run_id}`));
    if (state.signed_at && verified.signedAt.getTime() < Date.parse(state.signed_at)) return yield* Effect.fail(new DeployError("stale-run", `attestation signed ${verified.signedAt.toISOString()} predates the deployed one (${state.signed_at})`));
  }

  // Unpacked files are views into the decompressed tar; drop the compressed bytes as soon as possible.
  const files = yield* validate(() => untarGz(tgz!, limits));
  tgz = undefined;
  const next: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const f of files) next[f.path] = sha256(f.body);
  const before = (p: string) => (state && Object.hasOwn(state.files, p) ? state.files[p] : undefined);
  const changed = files.filter((f) => before(f.path) !== next[f.path]);

  // Assets before HTML so a fresh page never points at an object that isn't there yet; upload each phase in parallel.
  const assets = changed.filter((f) => !isHtml(f.path));
  const htmlFiles = changed.filter((f) => isHtml(f.path));
  const putFile = (f: SiteFile) =>
    deps.store.put({ key: prefix + f.path, body: f.body, contentType: contentType(f.path), cacheControl: cacheControl(f.path), sha256: next[f.path]! });
  yield* port(() => deps.uploadPhase(assets, putFile));
  yield* port(() => deps.uploadPhase(htmlFiles, putFile));
  const uploaded = assets.length + htmlFiles.length;

  // Stale objects last. Never the deployer's own namespace, never outside the prefix.
  // When state.json exists, diff its recorded file map in memory instead of listing 100k+ S3 keys every run.
  // Only fall back to a full paginated S3 list on cold bootstrap when no prior state exists.
  const reserved = `${prefix}${RESERVED_TOP}/`;
  const stale = state?.files
    ? Object.keys(state.files)
        .filter((rel) => !Object.hasOwn(next, rel))
        .map((rel) => `${prefix}${rel}`)
        .filter((k) => k.startsWith(prefix) && !k.startsWith(reserved))
    : (yield* port(() => deps.store.list(prefix))).filter(
        (k) => k.startsWith(prefix) && !k.startsWith(reserved) && !Object.hasOwn(next, k.slice(prefix.length)),
      );
  if (stale.length) yield* port(() => deps.store.delete(stale));

  // Snapshot-only refreshes can wait for the 60 s HTML and protocol-mirror TTL. Avoid purging the whole CDN every ten minutes.
  const scheduledRefresh = verified.trigger === "schedule" && state?.sha === pointer.sha;
  const touched = scheduledRefresh ? [] : [...changed.map((f) => f.path), ...stale.map((k) => k.slice(prefix.length))];
  let paths = [...new Set(touched.flatMap(invalidationPaths))].sort();
  if (paths.length > MAX_INVALIDATION_PATHS) paths = ["/*"];
  if (paths.length) {
    // Hash invalidated paths into CallerReference so a retry after partial deletion never hits BatchAlreadyExists.
    const pathsHash = sha256(new TextEncoder().encode(paths.join("\0"))).slice(0, 12);
    yield* port(() => deps.cdn.invalidate(paths, `site-${pointer.sha}-${pointer.run_id}-${pathsHash}`));
  }

  const newState: DeployState = { sha: pointer.sha, run_id: pointer.run_id, digest, deployed_at: now().toISOString(), signed_at: verified.signedAt.toISOString(), files: next };
  yield* port(() => deps.store.putState(stateKey, `${JSON.stringify(newState)}\n`, prev?.etag));
  log("deployed", { sha: pointer.sha, uploaded, deleted: stale.length, invalidated: paths.length });
  return { outcome: "deployed", sha: pointer.sha, uploaded, deleted: stale.length, invalidated: paths.length };
}
