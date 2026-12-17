// Maps the hygiene handler's ports (handler.ts) onto lib/github.ts and lib/task-api.ts (ADR 5025).
// - Policy and the maintainer roster come from the DEFAULT BRANCH (trusted), never from the PR head.
// - The PR head tree is fetched once as a tarball and extracted to /tmp; file reads and sizes use it. `validate`
//   runs on the merge result (GitHub's test merge commit, or the merge group's commit), a second tarball. The per-PR
//   GitHub cost stays at roughly thirteen calls (01 REQ-762 hygiene share).
// - Labels are differential and never touch `triage:` or `gate:` (01 §7.4); no PR comments are ever posted.
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, normalize, sep } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Schedule from "effect/Schedule";
import type * as Scope from "effect/Scope";
import type { Designation } from "../../../checker/src/auto-review.ts";
import { loadGovernance, loadRepo } from "../../../checker/src/loader.ts";
import { loadPolicy, type Policy } from "../../../checker/src/policy.ts";
import { validateContent } from "../../../checker/src/validate.ts";
import { FOLLOW_UP_TREE_RULES } from "../../../checker/src/follow-ups.ts";
import { RecordCache } from "../../../checker/src/record-cache.ts";
import { err, type Issue } from "../../../checker/src/issues.ts";
import type { GovernanceRoster, Tier } from "../../../checker/src/model.ts";
import type { CommitInput, PrFile } from "../../../checker/src/pr.ts";
import { BudgetExhaustedError, GitHubClient, RateLimitedError, effectivePrAuthor, type GhPull } from "../lib/github.ts";
import { TaskApiError, type TaskApiClient } from "../lib/task-api.ts";
import { HttpAttemptTimeout, retryDelay, runHttpClient } from "../lib/http-attempt.ts";
import type { Sleep } from "../lib/ports.ts";
import { extractTarGz, safeRelative, type TarLimits } from "../lib/tar.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";
import type { GithubPort, PrDetails, TaskApiPort } from "./handler.ts";
import { ArchiveCheckout } from "./archive-checkout.ts";
import { queuedHead } from "./queue-head.ts";

/** Label namespaces the App may add or remove (01 §7.4). `triage:` is the orchestrator's, `gate:` maintainers'. */
export const APP_LABEL_NAMESPACES = ["kind:", "state:", "sev:", "hygiene:"];
const appLabel = (l: string) => APP_LABEL_NAMESPACES.some((p) => l.startsWith(p));
/** A GitHub login, including an App's (`name[bot]`); anything else is never sent as a query value. */
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$/;

function port<A>(call: () => Promise<A>): Effect.Effect<A, unknown> {
  return Effect.tryPromise({ try: call, catch: (error) => error });
}

// ---------------------------------------------------------------- trusted config from the default branch

export interface TrustedConfig {
  sha: string;
  policy: Policy;
  governance: GovernanceRoster;
}

/** Policy + governance YAML from the default branch, cached for `ttlMs` per warm Lambda. */
export class TrustedConfigLoader {
  private cached: { value: TrustedConfig; at: number; blobs: Map<string, string> } | undefined;
  private readonly runLoad = Effect.fn("hygiene.trustedConfig.load")(
    function* (loader: TrustedConfigLoader, gh: GitHubClient): Effect.fn.Return<TrustedConfig, unknown, Scope.Scope> {
      const c = loader.cached;
      if (c && loader.now() - c.at < loader.ttlMs) return c.value;
      const sha = yield* port(() => gh.getBranchSha(loader.branch)); // BaseBranchMissingError until main exists (ADR 5062)
      if (c && c.value.sha === sha) {
        c.at = loader.now();
        return c.value;
      }
      // A record-only merge advances main without changing any trusted YAML.
      const blobs = new Map<string, string>();
      const dirs = ["policy", "governance"] as const;
      const listings = yield* Effect.forEach(
        dirs,
        (dir) => port(() => gh.listDir(sha, dir)).pipe(Effect.map((entries) => [dir, entries] as const)),
        { concurrency: dirs.length },
      );
      for (const [dir, entries] of listings) {
        // Contents API listings at the 1,000-entry limit may be truncated.
        const files = entries.filter((e) => /^[a-z0-9-]+\.ya?ml$/.test(e.name));
        if (!files.length || entries.length >= 1000) {
          return yield* Effect.fail(new Error(`incomplete trusted directory listing: ${dir}`));
        }
        for (const e of files) {
          if (e.type !== "file" || e.path !== `${dir}/${e.name}` || blobs.has(e.path)) {
            return yield* Effect.fail(new Error(`invalid trusted entry: ${dir}`));
          }
          blobs.set(e.path, typeof e.sha === "string" && /^[a-f0-9]{40}$/.test(e.sha) ? e.sha : "");
        }
      }
      if (c && c.blobs.size === blobs.size && [...blobs].every(([path, id]) => id && c.blobs.get(path) === id)) {
        const value = { ...c.value, sha };
        loader.cached = { value, at: loader.now(), blobs };
        return value;
      }
      const root = yield* Effect.acquireRelease(
        Effect.sync(() => join(loader.scratch, `trusted-${randomUUID()}`)),
        (dir) => Effect.sync(() => rmSync(dir, { recursive: true, force: true })),
      );
      yield* Effect.try({
        try: () => {
          for (const dir of dirs) mkdirSync(join(root, dir), { recursive: true });
        },
        catch: (e) => e,
      });
      const loaded = yield* Effect.forEach(
        [...blobs.keys()],
        (path) => port(async () => {
          const text = await gh.getFileContent(sha, path);
          if (text === undefined) throw new Error(`missing trusted file: ${path}`);
          return [path, text] as const;
        }),
        { concurrency: 6 },
      );
      const value = yield* Effect.try({
        try: (): TrustedConfig => {
          for (const [path, text] of loaded) writeFileSync(join(root, path), text);
          return { sha, policy: loadPolicy(root), governance: loadGovernance(root) };
        },
        catch: (e) => e,
      });
      loader.cached = { value, at: loader.now(), blobs };
      return value;
    },
    Effect.scoped,
  );
  constructor(
    private readonly branch = "main",
    private readonly ttlMs = 5 * 60_000,
    private readonly now: () => number = Date.now,
    private readonly scratch = tmpdir(),
  ) {}

  /** Effect workflow that loads and caches trusted policy and governance YAML with scoped temp-dir cleanup. */
  loadEffect(gh: GitHubClient): Effect.Effect<TrustedConfig, unknown> {
    return this.runLoad(this, gh);
  }

  async load(gh: GitHubClient): Promise<TrustedConfig> {
    return Effect.runPromise(this.loadEffect(gh));
  }
}

// ---------------------------------------------------------------- step times

/**
 * Wall-clock milliseconds per step of one invocation, for the `hygiene.done` log line. On 2026-12-13 a gate run took
 * a median of 64 s with 12 GitHub calls, and nothing recorded where the time went. Times of one step are summed, so
 * steps that run at the same moment can add up to more than `total`. Only numbers are kept.
 */
export class StepTimes {
  private readonly ms: Record<string, number> = {};
  private readonly started: number;
  constructor(private readonly now: () => number = () => performance.now()) {
    this.started = now();
  }
  add(step: string, ms: number): void {
    this.ms[step] = (this.ms[step] ?? 0) + ms;
  }
  count(step: string): void {
    this.add(step, 1);
  }
  /** Times an Effect step and always records its elapsed duration on success, failure, or interruption. */
  timeEffect<A, E, R>(step: string, effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> {
    return Effect.suspend(() => {
      const t = this.now();
      return Effect.ensuring(effect, Effect.sync(() => this.add(step, this.now() - t)));
    });
  }
  async time<T>(step: string, fn: () => Promise<T>): Promise<T> {
    return Effect.runPromise(this.timeEffect(step, port(fn)));
  }
  timeSync<T>(step: string, fn: () => T): T {
    const t = this.now();
    try {
      return fn();
    } finally {
      this.add(step, this.now() - t);
    }
  }
  report(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(this.ms)) out[k] = Math.round(v);
    out.total = Math.round(this.now() - this.started);
    return out;
  }
}

// ---------------------------------------------------------------- PR head tree (tarball → /tmp)

/** Per handler, at most 128 × 64 KiB. Only complete, single regular-file selections from immutable PR heads. */
export class HeadFileCache {
  private readonly entries = new Map<string, { path: string; bytes: Buffer; executable: boolean }>();

  get(sha: string, path: string): Buffer | undefined {
    const file = this.entries.get(sha);
    return file?.path === path ? file.bytes : undefined;
  }

  getEntry(sha: string, path: string): { bytes: Buffer; executable: boolean } | undefined {
    const file = this.entries.get(sha);
    return file?.path === path ? { bytes: file.bytes, executable: file.executable } : undefined;
  }

  remember(sha: string, path: string, abs: string, executable = false): void {
    if (!existsSync(abs)) return;
    const st = statSync(abs);
    if (!st.isFile() || st.size > 64 * 1024) return;
    this.rememberBytes(sha, path, readFileSync(abs), executable);
  }

  rememberBytes(sha: string, path: string, bytes: Buffer, executable = false): void {
    if (bytes.length > 64 * 1024) return;
    this.entries.set(sha, { path, bytes, executable });
    if (this.entries.size > 128) this.entries.delete(this.entries.keys().next().value!);
  }
}

const defaultGetHeadFile = GitHubClient.prototype.getHeadFile;
const defaultGetHeadFileMode = GitHubClient.prototype.getHeadFileMode;
const HEAD_FILE_MISS = Symbol("HeadFileMiss");

function writeSingleHeadFile(targetDir: string, single: string, bytes: Buffer): Effect.Effect<void, unknown> {
  return Effect.try({
    try: () => {
      const abs = join(targetDir, single);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, bytes);
    },
    catch: (e) => e,
  });
}

export class HeadTrees {
  private readonly roots = new Map<string, Promise<string>>();
  private readonly heads = new Map<string, { paths: ReadonlySet<string>; root: Promise<string> }>();
  /** Per head SHA: paths the tarball held as symlinks, hard links or other non-regular entries (never extracted). */
  private readonly specials = new Map<string, Set<string>>();
  /** Per head SHA: regular file paths carrying executable mode bits (`0o111`) in the archive. */
  private readonly executables = new Map<string, Set<string>>();
  private readonly runExtract = Effect.fn("hygiene.headTrees.extract")(
    { self: this },
    function* (
      this: HeadTrees,
      sha: string,
      paths?: ReadonlySet<string>,
      dir?: string,
      checkout?: ArchiveCheckout,
    ): Effect.fn.Return<string, unknown> {
      const targetDir = dir ?? join(this.scratch, `tree-${sha}-${randomUUID()}`);
      return yield* Effect.gen({ self: this }, function* () {
        yield* Effect.try({ try: () => mkdirSync(targetDir, { recursive: true }), catch: (e) => e });
        const t = this.times;
        const single = paths?.size === 1 ? paths.values().next().value : undefined;
        const eligibleSingle = single && single.length <= 512 && /^[a-f0-9]{40}$/.test(sha)
          && safeRelative(`repo/${single}`) === single;
        if (eligibleSingle && this.headFiles) {
          const cached = this.headFiles.getEntry(sha, single);
          if (cached) {
            yield* writeSingleHeadFile(targetDir, single, cached.bytes);
            this.specials.set(sha, new Set());
            this.executables.set(sha, cached.executable ? new Set([single]) : new Set());
            t?.count("head_file_cached");
            return targetDir;
          }
        }
        if (eligibleSingle && typeof this.gh.getHeadFile === "function" && typeof this.gh.getHeadFileMode === "function") {
          const isTransient = (error: unknown) =>
            error !== HEAD_FILE_MISS && !(error instanceof RateLimitedError || error instanceof BudgetExhaustedError);
          const fetchHeadFile = this.gh.getHeadFile === defaultGetHeadFile && typeof this.gh.getHeadFileEffect === "function"
            ? this.gh.getHeadFileEffect(sha, single)
            : port(() => this.gh.getHeadFile(sha, single));
          const fetchHeadFileMode = this.gh.getHeadFileMode === defaultGetHeadFileMode && typeof this.gh.getHeadFileModeEffect === "function"
            ? this.gh.getHeadFileModeEffect(sha, single)
            : port(() => this.gh.getHeadFileMode(sha, single));
          const headFileStep = fetchHeadFile.pipe(
            Effect.catchIf(isTransient, () => Effect.succeed(undefined)),
            Effect.filterOrFail((b): b is Buffer => b !== undefined, () => HEAD_FILE_MISS),
          );
          const headModeStep = fetchHeadFileMode.pipe(
            Effect.catchIf(isTransient, () => Effect.succeed(undefined)),
            Effect.filterOrFail((m): m is "100644" | "100755" => m !== undefined, () => HEAD_FILE_MISS),
          );
          const combined = Effect.all([headFileStep, headModeStep], { concurrency: 2 });
          const pair = yield* (t ? t.timeEffect("head_file", combined) : combined).pipe(
            Effect.catchIf((e) => e === HEAD_FILE_MISS, () => Effect.succeed(undefined)),
          );
          if (pair) {
            const [bytes, mode] = pair;
            const executable = mode === "100755";
            yield* writeSingleHeadFile(targetDir, single, bytes);
            this.specials.set(sha, new Set());
            this.executables.set(sha, executable ? new Set([single]) : new Set());
            this.headFiles?.rememberBytes(sha, single, bytes, executable);
            t?.count("head_file_api");
            return targetDir;
          }
        }
        t?.count("archives");
        const download = port(() => this.gh.downloadArchive(sha));
        const a = yield* (t ? t.timeEffect("archive", download) : download);
        // Includes streamed transfer and decompression even when we only write changed files.
        const unpack = port(() => extractTarGz(a.body, targetDir, this.limits, paths, checkout?.add.bind(checkout)));
        const r = yield* (t ? t.timeEffect(paths ? "extract_head" : "extract", unpack) : unpack);
        this.specials.set(sha, new Set(r.special));
        this.executables.set(sha, new Set(r.executable ?? []));
        if (eligibleSingle && this.headFiles && r.files === 1 && !r.special.includes(single)) {
          const executable = r.executable?.includes(single) ?? false;
          yield* Effect.try({
            try: () => this.headFiles!.remember(sha, single, join(targetDir, single), executable),
            catch: (e) => e,
          });
        }
        return targetDir;
      }).pipe(
        Effect.onError(() => Effect.sync(() => rmSync(targetDir, { recursive: true, force: true }))),
      );
    },
  );

  private readonly runLoadValidationRepo = Effect.fn("hygiene.headTrees.loadValidationRepo")(
    { self: this },
    function* (
      this: HeadTrees,
      sha: string,
      issues: Issue[],
      cache?: RecordCache,
    ): Effect.fn.Return<ReturnType<typeof loadRepo>, unknown, Scope.Scope> {
      const existing = this.roots.get(sha);
      if (existing) {
        const dir = yield* port(() => existing);
        const load = () => loadRepo(dir, issues, cache, undefined, undefined);
        return yield* Effect.try({
          try: () => (this.times ? this.times.timeSync("load", load) : load()),
          catch: (e) => e,
        });
      }
      const { dir, checkout } = yield* Effect.acquireRelease(
        Effect.sync(() => {
          const targetDir = join(this.scratch, `validation-${randomUUID()}`);
          return { dir: targetDir, checkout: new ArchiveCheckout(targetDir) };
        }),
        ({ dir: targetDir }) => Effect.sync(() => rmSync(targetDir, { recursive: true, force: true })),
      );
      yield* this.extractEffect(sha, undefined, dir, checkout);
      this.times?.count(checkout.source ? "tree_memory" : "tree_spill");
      const load = () => loadRepo(dir, issues, cache, undefined, checkout.source);
      return yield* Effect.try({
        try: () => (this.times ? this.times.timeSync("load", load) : load()),
        catch: (e) => e,
      });
    },
    Effect.scoped,
  );

  constructor(
    private readonly gh: GitHubClient,
    private readonly scratch = tmpdir(),
    private readonly limits?: TarLimits,
    readonly times?: StepTimes,
    private readonly headFiles?: HeadFileCache,
  ) {}

  private extractEffect(sha: string, paths?: ReadonlySet<string>, dir?: string, checkout?: ArchiveCheckout): Effect.Effect<string, unknown> {
    return this.runExtract(sha, paths, dir, checkout);
  }

  /** Effect workflow that loads a validation repo for `sha` with scoped scratch-directory cleanup. */
  loadValidationRepoEffect(sha: string, issues: Issue[], cache?: RecordCache): Effect.Effect<ReturnType<typeof loadRepo>, unknown> {
    return this.runLoadValidationRepo(sha, issues, cache);
  }

  /** A complete head already on disk (e.g. a conflict) needs no second download. */
  async loadValidationRepo(sha: string, issues: Issue[], cache?: RecordCache) {
    return Effect.runPromise(this.loadValidationRepoEffect(sha, issues, cache));
  }

  /** Only full roots can serve merged-tree validation, even for an already inspected PR head. */
  root(sha: string): Promise<string> {
    let p = this.roots.get(sha);
    if (!p) {
      p = Effect.runPromise(this.extractEffect(sha));
      this.roots.set(sha, p);
      void p.catch(() => {
        if (this.roots.get(sha) === p) this.roots.delete(sha);
      });
    }
    return p;
  }

  /** PR metadata and contents only need the changed paths, not a second complete checkout. */
  async prepareHead(sha: string, paths: ReadonlySet<string>): Promise<void> {
    if (!paths.size || this.roots.has(sha) || this.heads.has(sha)) return;
    const root = Effect.runPromise(this.extractEffect(sha, paths));
    this.heads.set(sha, { paths, root });
    try {
      await root;
    } catch (e) {
      if (this.heads.get(sha)?.root === root) this.heads.delete(sha);
      throw e;
    }
  }

  async file(sha: string, path: string): Promise<{ abs: string; size: number } | undefined> {
    const head = this.heads.get(sha);
    const root = normalize(await (head?.paths.has(path) ? head.root : this.root(sha)));
    const abs = normalize(join(root, path));
    if (!abs.startsWith(root + sep) || !existsSync(abs)) return undefined;
    const st = statSync(abs);
    return st.isFile() ? { abs, size: st.size } : undefined;
  }

  /** Whether the head tree holds a symlink or other non-regular entry at `path`. */
  async isSpecial(sha: string, path: string): Promise<boolean> {
    const head = this.heads.get(sha);
    await (head?.paths.has(path) ? head.root : this.root(sha));
    return this.specials.get(sha)?.has(path) ?? false;
  }

  /** Whether the head tree holds an executable regular file (`mode & 0o111`) at `path`. */
  async isExecutable(sha: string, path: string): Promise<boolean> {
    const head = this.heads.get(sha);
    await (head?.paths.has(path) ? head.root : this.root(sha));
    return this.executables.get(sha)?.has(path) ?? false;
  }

  cleanup(): void {
    const all = [...this.roots.values(), ...Array.from(this.heads.values(), (h) => h.root)];
    for (const p of all) void p.then((d) => rmSync(d, { recursive: true, force: true })).catch(() => {});
    this.heads.clear();
    this.roots.clear();
    this.specials.clear();
    this.executables.clear();
  }
}

const defaultLoadValidationRepo = HeadTrees.prototype.loadValidationRepo;

function isBinary(abs: string): boolean {
  const b = readFileSync(abs).subarray(0, 8000);
  return b.includes(0);
}

const STATUS: Record<string, PrFile["status"]> = { added: "added", removed: "removed", modified: "modified", renamed: "renamed", changed: "modified", copied: "added" };

/**
 * Validation work kept by a warm instance between invocations (one per handler, like TrustedConfigLoader).
 * - `records`: parsed front matter and per-record checks by file text. Consecutive trees share almost every file, so
 *   a warm evaluation parses and checks only what changed (2026-12-13, Node 22, one core: 19.3 s to 1.2 s per tree,
 *   byte-identical issues, ~360 MB kept; peak memory over two trees fell from 2.8 to 1.8 GB).
 * - `results`: the full issue list of a tree already validated, by commit SHA, trusted policy and roster (by
 *   identity: TrustedConfigLoader keeps both objects while their files are unchanged), the live tiers (by content)
 *   and UTC day (eligibility exceptions expire by date). A retried or re-requested evaluation of the same tree skips
 *   download and validation.
 */
/** Order-independent content key of a tier map (a few thousand entries: well under a millisecond). */
function tiersKey(tiers?: ReadonlyMap<number, Tier>): string {
  if (!tiers?.size) return "-";
  return createHash("sha1").update([...tiers].sort((x, y) => x[0] - y[0]).map(([id, t]) => `${id}=${t}`).join(",")).digest("base64");
}

/** Order-independent content key of a designation map. */
export function designationsKey(designations?: ReadonlyMap<string, Designation>): string {
  if (!designations?.size) return "-";
  return createHash("sha1")
    .update(
      [...designations]
        .sort((x, y) => x[0].localeCompare(y[0]))
        .map(([id, d]) => `${id}=${d.verdict}:${d.severity ?? ""}:${d.duplicate_of ?? ""}:${d.effect}:${d.confirmed ? 1 : 0}:${d.at}:${d.proof_related ? 1 : 0}:${d.prover_verified ? 1 : 0}:${d.confidence ?? ""}:${d.unverified_execution ? 1 : 0}`)
        .join(","),
    )
    .digest("base64");
}

export class TreeValidation {
  readonly records = new RecordCache();
  private readonly results = new Map<string, { policy: Policy; governance: GovernanceRoster; issues: readonly Issue[] }>();
  constructor(private readonly maxResults = 32, private readonly today: () => string = () => new Date().toISOString().slice(0, 10)) {}

  get(
    sha: string,
    trusted: TrustedConfig,
    tiers?: ReadonlyMap<number, Tier>,
    designations?: ReadonlyMap<string, Designation>,
  ): readonly Issue[] | undefined {
    const k = `${sha}:${this.today()}:${tiersKey(tiers)}:${designationsKey(designations)}`;
    const r = this.results.get(k);
    if (!r || r.policy !== trusted.policy || r.governance !== trusted.governance) return undefined;
    this.results.delete(k); // most recently used last
    this.results.set(k, r);
    return r.issues;
  }

  set(
    sha: string,
    trusted: TrustedConfig,
    issues: Issue[],
    tiers?: ReadonlyMap<number, Tier>,
    designations?: ReadonlyMap<string, Designation>,
  ): void {
    const k = `${sha}:${this.today()}:${tiersKey(tiers)}:${designationsKey(designations)}`;
    this.results.delete(k);
    this.results.set(k, { policy: trusted.policy, governance: trusted.governance, issues: Object.freeze([...issues]) });
    while (this.results.size > this.maxResults) this.results.delete(this.results.keys().next().value!);
  }
}

/** Effect workflow for `validateHeadTree`: validates the tree at `sha` with the trusted policy and roster. */
export const validateHeadTreeEffect = Effect.fn("hygiene.validateHeadTree")(function* (
  trees: HeadTrees,
  trusted: TrustedConfig,
  sha: string,
  paths: string[],
  o: { tiers?: ReadonlyMap<number, Tier>; designations?: ReadonlyMap<string, Designation>; memo?: TreeValidation } = {},
): Effect.fn.Return<Issue[], unknown> {
  const t = trees.times;
  const memo = o.memo;
  const known = memo?.get(sha, trusted, o.tiers, o.designations);
  if (known) {
    t?.count("tree_cached");
    return keepTreeIssues([...known], paths);
  }
  const issues: Issue[] = [];
  const cache = memo?.records;
  const repo = yield* (
    trees.loadValidationRepo === defaultLoadValidationRepo
      ? trees.loadValidationRepoEffect(sha, issues, cache)
      : port(() => trees.loadValidationRepo(sha, issues, cache))
  );
  repo.governance = trusted.governance;
  const check = () => validateContent(repo, trusted.policy, { tiers: o.tiers, designations: o.designations, cache });
  const validated = yield* Effect.try({
    try: () => (t ? t.timeSync("validate", check) : check()),
    catch: (e) => e,
  });
  issues.push(...validated);
  memo?.set(sha, trusted, issues, o.tiers, o.designations);
  return keepTreeIssues(issues, paths);
});

/** `validate` on the tree at `sha` with the TRUSTED policy and roster; issues restricted to changed paths. */
export async function validateHeadTree(
  trees: HeadTrees, trusted: TrustedConfig, sha: string, paths: string[],
  o: { tiers?: ReadonlyMap<number, Tier>; designations?: ReadonlyMap<string, Designation>; memo?: TreeValidation } = {},
): Promise<Issue[]> {
  return Effect.runPromise(validateHeadTreeEffect(trees, trusted, sha, paths, o));
}

/** What merging the PR into its base gives: GitHub's test merge commit, a conflict, or a PR that is no longer open. */
export type MergeResult = { state: "merged"; sha: string } | { state: "conflict" } | { state: "closed" };

export interface MergeResultOptions {
  /** Reads of the PR before giving up (GitHub computes the test merge in the background). */
  attempts?: number;
  delayMs?: number;
  sleep?: Sleep;
}

/** Thrown when GitHub has no current test merge yet. The invocation fails, so Lambda retries it; nothing is posted. */
export class MergeResultPendingError extends Error {
  constructor(readonly pr: number) {
    super(`hygiene: merge result of PR ${pr} not yet available`);
    this.name = "MergeResultPendingError";
  }
}

/** Effect workflow for `resolveMergeResult`: polls GitHub's test merge commit using `Schedule` until ready or exhausted. */
export const resolveMergeResultEffect = Effect.fn("hygiene.resolveMergeResult")(function* (
  gh: GitHubClient,
  number: number,
  headSha: string,
  o: MergeResultOptions = {},
): Effect.fn.Return<MergeResult, unknown> {
  const attempts = Math.ceil(o.attempts ?? 8);
  if (!(attempts > 0)) return yield* Effect.fail(new MergeResultPendingError(number));
  const read = Effect.gen(function* (): Effect.gen.Return<MergeResult | undefined, unknown> {
    const p = yield* port(() => gh.getPr(number));
    if (p.state !== "open") return { state: "closed" };
    if (p.head.sha !== headSha) return yield* Effect.fail(new Error("hygiene: PR head changed during evaluation"));
    if (p.mergeable === false) return { state: "conflict" };
    const sha = p.merge_commit_sha;
    if (p.mergeable !== true || typeof sha !== "string" || !/^[0-9a-f]{40}$/.test(sha)) return undefined;
    const parents = yield* port(() => gh.getCommitParents(sha));
    if (parents.length === 2 && parents[1] === headSha) return { state: "merged", sha };
    return undefined;
  });
  const poll = Schedule.recurs(attempts - 1).pipe(
    Schedule.while(({ input }) => input === undefined),
    Schedule.tap(() => retryDelay(o.delayMs ?? 3000, o.sleep)),
  );
  const result = yield* Effect.repeat(read, { schedule: poll });
  if (!result) return yield* Effect.fail(new MergeResultPendingError(number));
  return result;
});

/**
 * The commit GitHub built by merging the PR head into its base (`merge_commit_sha`, the tip of
 * `refs/pull/<n>/merge`): the tree CI's `check` job runs on. It is used only when it is a merge of this head: two
 * parents, the second being `headSha`. The first parent is the base commit GitHub merged into. GitHub builds the test
 * merge when the PR is opened or pushed and does not rebuild it each time the base moves, so that commit can be older
 * than the base tip; the gate then judges the same tree as `check` did. `mergeable: false` is a conflict. While
 * GitHub has not computed it (`mergeable: null`) or it is of another head, the PR is read again; after `attempts`
 * reads this throws MergeResultPendingError. It never falls back to the bare head tree.
 */
export async function resolveMergeResult(gh: GitHubClient, number: number, headSha: string, o: MergeResultOptions = {}): Promise<MergeResult> {
  return runHttpClient(resolveMergeResultEffect(gh, number, headSha, o));
}

/** Effect workflow for `validateMergeTree`: validates either the merge group commit or resolved PR merge tree. */
export const validateMergeTreeEffect = Effect.fn("hygiene.validateMergeTree")(function* (
  gh: GitHubClient,
  trees: HeadTrees,
  trusted: TrustedConfig,
  pr: { number: number; head_sha: string },
  paths: string[],
  o: MergeResultOptions & { groupSha?: string; tiers?: ReadonlyMap<number, Tier>; designations?: ReadonlyMap<string, Designation>; memo?: TreeValidation } = {},
): Effect.fn.Return<Issue[], unknown> {
  const v = { tiers: o.tiers, designations: o.designations, memo: o.memo };
  if (o.groupSha) return yield* validateHeadTreeEffect(trees, trusted, o.groupSha, paths, v);
  const merge = yield* resolveMergeResultEffect(gh, pr.number, pr.head_sha, o);
  if (merge.state === "merged") return yield* validateHeadTreeEffect(trees, trusted, merge.sha, paths, v);
  const issues = yield* validateHeadTreeEffect(trees, trusted, pr.head_sha, paths, v);
  if (merge.state === "conflict") issues.push(err("merge", "tree.merge-conflict", "the PR conflicts with its base, so the merged tree cannot be validated; update the branch"));
  return issues;
});

/**
 * `validate` on the MERGED tree (ADR 0016: tree-wide rules such as `follow-up.rate-limit` and duplicates apply to
 * what `main` would hold after the merge, which is also what CI's `check` validates).
 * - Merge group: the group's own commit (`groupSha`) is the merge result.
 * - Pull request: GitHub's test merge commit, when current (resolveMergeResult). Not yet available: throws, so the
 *   event is retried and no check is posted. Conflict: the head tree is still validated, and `tree.merge-conflict`
 *   is added, so the gate fails until the branch is brought up to date.
 */
export async function validateMergeTree(
  gh: GitHubClient, trees: HeadTrees, trusted: TrustedConfig, pr: { number: number; head_sha: string }, paths: string[],
  o: MergeResultOptions & { groupSha?: string; tiers?: ReadonlyMap<number, Tier>; designations?: ReadonlyMap<string, Designation>; memo?: TreeValidation } = {},
): Promise<Issue[]> {
  return runHttpClient(validateMergeTreeEffect(gh, trees, trusted, pr, paths, o));
}

/**
 * Tree issues the gate acts on: those on paths the PR changed, plus follow-up dedupe/rate-limit/promotion errors,
 * which can land on a record the PR did not touch (ADR 0016; e.g. a back-dated record sorts before older ones).
 */
export function keepTreeIssues(issues: Issue[], paths: string[]): Issue[] {
  const changed = new Set(paths);
  return issues.filter((i) => changed.has(i.path) || FOLLOW_UP_TREE_RULES.has(i.rule));
}

// ---------------------------------------------------------------- GithubPort

/** Extra attempts for a check-run post that failed without an HTTP response. */
export const POST_NETWORK_RETRIES = 3;

/** Effect workflow that posts a completed check run with exponential retry on connection-level TypeError failures. */
export const postCheckRunEffect = Effect.fn("hygiene.github.postCheckRun")(function* (
  gh: Pick<GitHubClient, "createCheckRun">,
  run: Parameters<GithubPort["postCheckRun"]>[0],
): Effect.fn.Return<void, unknown> {
  const completedAt = new Date(yield* Clock.currentTimeMillis).toISOString();
  const body = { ...run, status: "completed" as const, completed_at: completedAt };
  // A connection-level failure ("fetch failed": no HTTP response) is retried. Without this, one dropped connection
  // lost a merge group's result and the queue waited out check_response_timeout (2026-12-13). A duplicate completed
  // run is harmless: GitHub reads the newest run of a name. HTTP errors (rate limits, 4xx, 5xx) are not retried here.
  const post = port(() => gh.createCheckRun(body, { noRetry: true }));
  yield* Effect.retry(post, {
    schedule: Schedule.exponential(250),
    times: POST_NETWORK_RETRIES,
    while: (e) => e instanceof TypeError,
  });
});

export function makeGithubPort(
  gh: GitHubClient,
  trees: HeadTrees,
  trusted: TrustedConfig,
  event: NormalizedEvent,
  opts?: { prBrokerBotUserIds?: ReadonlySet<number> | readonly number[] },
): GithubPort {
  const pulls = new Map<number, Promise<GhPull>>();
  const pull = (n: number) => {
    let p = pulls.get(n);
    if (!p) pulls.set(n, (p = gh.getPr(n)));
    return p;
  };
  const pullEffect = (n: number) => port(() => pull(n));
  const maintainers = new Set(trusted.governance.maintainers.map((m) => m.id));

  const getPrEffect = Effect.fn("hygiene.github.getPr")(function* (n: number): Effect.fn.Return<PrDetails, unknown> {
    const p = yield* pullEffect(n);
    const sameRepository = p.head.repo?.full_name?.toLowerCase() === gh.repo.toLowerCase();
    const { author_id, author_login } = effectivePrAuthor({
      targetRepo: gh.repo,
      user: p.user,
      headRepoFullName: p.head.repo?.full_name,
      headRepoOwner: p.head.repo?.owner,
      ...(opts?.prBrokerBotUserIds !== undefined ? { prBrokerBotUserIds: opts.prBrokerBotUserIds } : {}),
    });
    return { number: p.number, head_sha: p.head.sha, head_ref: p.head.ref, sameRepository, title: p.title, body: p.body, author_id, author_login, state: p.state, draft: Boolean(p.draft), changed_files: p.changed_files };
  });

  const listCommitsEffect = Effect.fn("hygiene.github.listCommits")(function* (n: number): Effect.fn.Return<CommitInput[], unknown> {
    const commits = yield* port(() => gh.listPrCommits(n));
    return commits.map((c) => ({ sha: c.sha, message: c.commit.message }));
  });

  const listFilesEffect = Effect.fn("hygiene.github.listFiles")(function* (n: number): Effect.fn.Return<PrFile[], unknown> {
    const p = yield* pullEffect(n);
    const files = yield* port(() => gh.listPrFiles(n));
    // Only a known conflict needs the complete head tree for validation; unresolved PRs
    // usually resolve to a test merge, and fall back to loadValidationRepo if they conflict.
    if (event.merge_group || p.mergeable !== false) {
      yield* port(() => trees.prepareHead(p.head.sha, new Set(files.filter((f) => f.status !== "removed").map((f) => f.filename))));
    }
    const out: PrFile[] = [];
    for (const f of files) {
      const status = STATUS[f.status] ?? "modified";
      const entry: PrFile = { path: f.filename, status };
      if (status === "renamed" && f.previous_filename) entry.previous = f.previous_filename;
      if (status !== "removed") {
        const local = yield* port(() => trees.file(p.head.sha, f.filename));
        if (local) {
          entry.bytes = local.size;
          entry.binary = yield* Effect.try({ try: () => isBinary(local.abs), catch: (e) => e });
          if (yield* port(() => trees.isExecutable(p.head.sha, f.filename))) entry.executable = true;
        } else {
          entry.tree = (yield* port(() => trees.isSpecial(p.head.sha, f.filename))) ? "special" : "missing";
        }
      }
      out.push(entry);
    }
    return out;
  });

  const readFileEffect = Effect.fn("hygiene.github.readFile")(function* (sha: string, path: string): Effect.fn.Return<string | undefined, unknown> {
    const local = yield* port(() => trees.file(sha, path));
    if (!local) return undefined;
    return yield* Effect.try({
      try: () => (isBinary(local.abs) ? undefined : readFileSync(local.abs, "utf8")),
      catch: (e) => e,
    });
  });

  const readBaseFileEffect = Effect.fn("hygiene.github.readBaseFile")(function* (n: number, path: string): Effect.fn.Return<string | undefined, unknown> {
    const p = yield* pullEffect(n);
    const baseSha = p.base?.sha;
    if (!baseSha) return undefined;
    if (typeof gh.getHeadFile === "function") {
      const fetchBase = gh.getHeadFile === defaultGetHeadFile && typeof gh.getHeadFileEffect === "function"
        ? gh.getHeadFileEffect(baseSha, path)
        : port(() => gh.getHeadFile(baseSha, path));
      const bytes = yield* fetchBase.pipe(
        Effect.catchIf(
          (error) => !(error instanceof RateLimitedError || error instanceof BudgetExhaustedError),
          () => Effect.succeed(undefined),
        ),
      );
      if (bytes) return bytes.includes(0) ? undefined : bytes.toString("utf8");
    }
    const enc = path.split("/").map(encodeURIComponent).join("/");
    const r = yield* port(() => gh.request<unknown>("GET", `/repos/${gh.repo}/contents/${enc}`, { query: { ref: baseSha }, allow: [404] }));
    if (r.status === 404) return undefined;
    const d = r.data as { type?: unknown; encoding?: unknown; content?: unknown } | null;
    if (!d || typeof d !== "object" || d.type !== "file" || d.encoding !== "base64" || typeof d.content !== "string") return undefined;
    const buf = Buffer.from(d.content, "base64");
    return buf.includes(0) ? undefined : buf.toString("utf8");
  });

  const listApprovalsEffect = Effect.fn("hygiene.github.listApprovals")(function* (n: number): Effect.fn.Return<{ user_id: number }[], unknown> {
    const p = yield* pullEffect(n);
    // Latest decisive review per user; only approvals of the current head commit count.
    const last = new Map<number, { state: string; commit_id: string }>();
    for (const r of yield* port(() => gh.listReviews(n))) {
      if (!r.user || r.state === "COMMENTED" || r.state === "PENDING") continue;
      last.set(r.user.id, { state: r.state, commit_id: r.commit_id });
    }
    return [...last.entries()].filter(([, r]) => r.state === "APPROVED" && r.commit_id === p.head.sha).map(([user_id]) => ({ user_id }));
  });

  const prsForMergeGroupEffect = Effect.fn("hygiene.github.prsForMergeGroup")(function* (headSha: string): Effect.fn.Return<number[], unknown> {
    const mg = event.merge_group;
    const nums = new Set<number>();
    const m = /\/pr-(\d+)-[0-9a-f]+$/.exec(mg?.head_ref ?? "");
    if (m) nums.add(Number(m[1]));
    const baseSha = mg?.base_sha;
    if (baseSha) {
      const cmp = yield* port(() => gh.compareCommits(baseSha, headSha));
      for (const c of cmp.commits) {
        const t = /\(#(\d+)\)\s*$/.exec(c.commit.message.split("\n")[0] ?? "");
        if (t) nums.add(Number(t[1]));
      }
    }
    return [...nums].sort((a, b) => a - b);
  });

  const queueHeadChangedEffect = Effect.fn("hygiene.github.queueHeadChanged")(function* (n: number, groupSha: string): Effect.fn.Return<boolean, unknown> {
    // Only the group's own pull request: the pull requests ahead of it in a batch are judged by their own groups.
    const own = /(?:^|\/)pr-([1-9]\d*)-[0-9a-f]{40}$/.exec(event.merge_group?.head_ref ?? event.workflow_run?.head_branch ?? "");
    if (!own || Number(own[1]) !== n) return false;
    return yield* Effect.gen(function* () {
      const p = yield* pullEffect(n);
      const files = yield* port(() => gh.listPrFiles(n));
      if (p.changed_files === undefined || files.length < p.changed_files) return false;
      return (yield* port(() => queuedHead(gh, groupSha, files))) === "changed";
    }).pipe(
      // Any failed read other than BudgetExhaustedError leaves the question open. The gate's other rules still
      // decide; this one never blocks the queue on its own failure.
      Effect.catchIf((e) => !(e instanceof BudgetExhaustedError), () => Effect.succeed(false)),
    );
  });

  const setLabelsEffect = Effect.fn("hygiene.github.setLabels")(function* (
    n: number,
    change: { add: string[]; remove: string[] },
  ): Effect.fn.Return<void, unknown> {
    const p = yield* pullEffect(n);
    const current = new Set((p.labels ?? []).map((l) => l.name));
    const add = change.add.filter((l) => appLabel(l) && !current.has(l));
    yield* port(() => gh.addLabels(n, add));
    const removals = change.remove.filter((l) => appLabel(l) && current.has(l));
    yield* Effect.forEach(removals, (l) => port(() => gh.removeLabel(n, l)), { discard: true });
  });

  const closeEffect = Effect.fn("hygiene.github.close")(function* (n: number): Effect.fn.Return<void, unknown> {
    yield* port(() => gh.closePr(n));
  });

  const commentOnPrEffect = Effect.fn("hygiene.github.commentOnPr")(function* (n: number, body: string): Effect.fn.Return<void, unknown> {
    yield* port(() => gh.commentOnPr(n, body));
  });

  const listOpenPrsByAuthorEffect = Effect.fn("hygiene.github.listOpenPrsByAuthor")(function* (
    login: string,
    label: string,
  ): Effect.fn.Return<number[], unknown> {
    return appLabel(label) && LOGIN.test(login) ? yield* port(() => gh.listOpenPrNumbers(login, label)) : [];
  });

  /** Entry names of a directory on the PR's base commit; empty when it does not exist. */
  const listBaseDirEffect = Effect.fn("hygiene.github.listBaseDir")(function* (n: number, dir: string): Effect.fn.Return<string[], unknown> {
    const p = yield* pullEffect(n);
    const baseSha = p.base?.sha;
    if (!baseSha) return yield* Effect.fail(new Error("hygiene: pull request has no base sha"));
    const entries = yield* port(() => gh.listDir(baseSha, dir));
    return entries.map((e) => e.name);
  });

  return {
    getPr: (n) => Effect.runPromise(getPrEffect(n)),
    listBaseDir: (n, dir) => Effect.runPromise(listBaseDirEffect(n, dir)),
    listCommits: (n) => Effect.runPromise(listCommitsEffect(n)),
    listFiles: (n) => Effect.runPromise(listFilesEffect(n)),
    readFile: (sha, path) => Effect.runPromise(readFileEffect(sha, path)),
    readBaseFile: (n, path) => Effect.runPromise(readBaseFileEffect(n, path)),
    listApprovals: (n) => Effect.runPromise(listApprovalsEffect(n)),
    prsForMergeGroup: (headSha) => Effect.runPromise(prsForMergeGroupEffect(headSha)),
    queueHeadChanged: (n, groupSha) => Effect.runPromise(queueHeadChangedEffect(n, groupSha)),
    async isMaintainer(userId) {
      return maintainers.has(userId);
    },
    postCheckRun: (run) => Effect.runPromise(postCheckRunEffect(gh, run)),
    setLabels: (n, change) => Effect.runPromise(setLabelsEffect(n, change)),
    close: (n) => Effect.runPromise(closeEffect(n)),
    commentOnPr: (n, body) => Effect.runPromise(commentOnPrEffect(n, body)),
    listOpenPrsByAuthor: (login, label) => Effect.runPromise(listOpenPrsByAuthorEffect(login, label)),
  };
}

// ---------------------------------------------------------------- TaskApiPort

export interface SnapshotPerson {
  id: number;
  login: string;
  tier: Tier;
  maintainer?: boolean;
  /** Throughput profile in force (ADR 0020); `limits.open_prs` raises the gate's open-PR limit. */
  throughput?: { profile: string; expires: string; limits: { open_prs?: number | null } } | null;
}

/**
 * People list from the Task API (`GET /internal/people`, falling back to `/api/v1/snapshot` on 404 before API deploy),
 * cached for `ttlMs` with singleflight in-flight deduplication so concurrent PR batches share one fetch.
 */
export class PeopleCache {
  private cached: { at: number; people: Map<number, SnapshotPerson> } | undefined;
  private inFlight: Promise<Map<number, SnapshotPerson>> | undefined;
  private readonly runGet = Effect.fn("hygiene.peopleCache.get")(function* (
    cache: PeopleCache,
    api: TaskApiClient,
    sleep?: Sleep,
    waits: readonly number[] = LEASE_RETRY_WAITS_MS,
  ): Effect.fn.Return<Map<number, SnapshotPerson>, unknown> {
    if (cache.cached && cache.now() - cache.cached.at < cache.ttlMs) return cache.cached.people;
    if (cache.inFlight) {
      const pending = cache.inFlight;
      return yield* Effect.tryPromise({ try: () => pending, catch: (error) => error });
    }
    let resolve!: (people: Map<number, SnapshotPerson>) => void;
    let reject!: (error: unknown) => void;
    const promise = new Promise<Map<number, SnapshotPerson>>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    promise.catch(() => {});
    cache.inFlight = promise;
    const fetchPeople = async (): Promise<{ people?: SnapshotPerson[] }> => {
      if (typeof api.people === "function") {
        try {
          return await api.people<SnapshotPerson>();
        } catch (error) {
          if (!(error instanceof TaskApiError && error.status === 404)) throw error;
        }
      }
      return api.publicGet<{ people?: SnapshotPerson[] }>("/api/v1/snapshot");
    };
    let settled = false;
    return yield* verifyLeasePatientlyEffect(fetchPeople, sleep, waits, taskApiDeadlineAt(api)).pipe(
      Effect.map((snap) => {
        const people = new Map((snap.people ?? []).map((p) => [p.id, p]));
        cache.cached = { at: cache.now(), people };
        return people;
      }),
      Effect.tap((people) => Effect.sync(() => {
        settled = true;
        if (cache.inFlight === promise) cache.inFlight = undefined;
        resolve(people);
      })),
      Effect.tapError((error) => Effect.sync(() => {
        settled = true;
        if (cache.inFlight === promise) cache.inFlight = undefined;
        reject(error);
      })),
      Effect.ensuring(Effect.sync(() => {
        if (!settled) {
          if (cache.inFlight === promise) cache.inFlight = undefined;
          reject(new Error("people-cache-interrupted"));
        }
      })),
    );
  });
  constructor(
    private readonly ttlMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}

  /** Effect workflow that reads and caches the public people snapshot with patient retry. */
  getEffect(api: TaskApiClient, sleep?: Sleep, waits: readonly number[] = LEASE_RETRY_WAITS_MS): Effect.Effect<Map<number, SnapshotPerson>, unknown> {
    return this.runGet(this, api, sleep, waits);
  }

  async get(api: TaskApiClient, sleep?: Sleep, waits: readonly number[] = LEASE_RETRY_WAITS_MS): Promise<Map<number, SnapshotPerson>> {
    return runHttpClient(this.getEffect(api, sleep, waits));
  }
}

/**
 * Live auto-review designations from the Task API (`GET /internal/designations`), cached for `ttlMs` with
 * singleflight in-flight deduplication. Treats HTTP 404 as an empty map so Lambda can deploy before the endpoint is live.
 */
export class DesignationsCache {
  private cached: { at: number; designations: Map<string, Designation> } | undefined;
  private inFlight: Promise<Map<string, Designation>> | undefined;
  private readonly runGet = Effect.fn("hygiene.designationsCache.get")(function* (
    cache: DesignationsCache,
    api: TaskApiClient,
    sleep?: Sleep,
    waits: readonly number[] = LEASE_RETRY_WAITS_MS,
  ): Effect.fn.Return<Map<string, Designation>, unknown> {
    if (cache.cached && cache.now() - cache.cached.at < cache.ttlMs) return cache.cached.designations;
    if (cache.inFlight) {
      const pending = cache.inFlight;
      return yield* Effect.tryPromise({ try: () => pending, catch: (error) => error });
    }
    let resolve!: (designations: Map<string, Designation>) => void;
    let reject!: (error: unknown) => void;
    const promise = new Promise<Map<string, Designation>>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    promise.catch(() => {});
    cache.inFlight = promise;
    const fetchDesignations = async (): Promise<{ designations?: Designation[] }> => {
      if (typeof api.designations !== "function") return { designations: [] };
      try {
        return await api.designations<Designation>();
      } catch (error) {
        if (error instanceof TaskApiError && error.status === 404) return { designations: [] };
        throw error;
      }
    };
    let settled = false;
    return yield* verifyLeasePatientlyEffect(fetchDesignations, sleep, waits, taskApiDeadlineAt(api)).pipe(
      Effect.map((res) => {
        const designations = new Map<string, Designation>(
          (res.designations ?? [])
            .filter((d): d is Designation => !!d && typeof d.object === "string")
            .map((d) => [d.object, d]),
        );
        cache.cached = { at: cache.now(), designations };
        return designations;
      }),
      Effect.tap((designations) => Effect.sync(() => {
        settled = true;
        if (cache.inFlight === promise) cache.inFlight = undefined;
        resolve(designations);
      })),
      Effect.tapError((error) => Effect.sync(() => {
        settled = true;
        if (cache.inFlight === promise) cache.inFlight = undefined;
        reject(error);
      })),
      Effect.ensuring(Effect.sync(() => {
        if (!settled) {
          if (cache.inFlight === promise) cache.inFlight = undefined;
          reject(new Error("designations-cache-interrupted"));
        }
      })),
    );
  });
  constructor(
    private readonly ttlMs = 60_000,
    private readonly now: () => number = Date.now,
  ) {}

  /** Effect workflow that reads and caches live designations with patient retry. */
  getEffect(api: TaskApiClient, sleep?: Sleep, waits: readonly number[] = LEASE_RETRY_WAITS_MS): Effect.Effect<Map<string, Designation>, unknown> {
    return this.runGet(this, api, sleep, waits);
  }

  async get(api: TaskApiClient, sleep?: Sleep, waits: readonly number[] = LEASE_RETRY_WAITS_MS): Promise<Map<string, Designation>> {
    return runHttpClient(this.getEffect(api, sleep, waits));
  }
}

const defaultPeopleCacheGet = PeopleCache.prototype.get;

const NOREPLY = /^(?:(\d+)\+)?([A-Za-z0-9-]+)@users\.noreply\.github\.com$/i;

/**
 * GitHub user IDs of `Co-authored-by:` trailers that can be resolved: the numeric ID in a GitHub noreply address
 * (`<id>+<login>@users.noreply.github.com`), else a login (old-style noreply local part, or the trailer name)
 * found in the people snapshot. Unresolvable co-authors are skipped (they cannot be matched to an approver ID).
 */
export function coAuthorIds(commits: CommitInput[], people: Map<number, SnapshotPerson>): number[] {
  const byLogin = new Map([...people.values()].map((p) => [p.login.toLowerCase(), p.id]));
  const out = new Set<number>();
  for (const c of commits) {
    for (const m of c.message.matchAll(/^co-authored-by:\s*(.*?)\s*<([^>\s]+)>\s*$/gim)) {
      const name = (m[1] ?? "").trim().toLowerCase();
      const nr = NOREPLY.exec(m[2] ?? "");
      const id = nr?.[1] ? Number(nr[1]) : (byLogin.get((nr?.[2] ?? "").toLowerCase()) ?? byLogin.get(name));
      if (id && Number.isSafeInteger(id) && id > 0) out.add(id);
    }
  }
  return [...out].slice(0, 50);
}

export class PersonNotFoundError extends Error {
  constructor(id: number) {
    super(`person ${id} not in snapshot`);
    this.name = "PersonNotFoundError";
  }
}

/**
 * Waits between further lease lookups when the Task API gives no answer. The client's own retries are over in
 * under a second (250 ms, 500 ms), and the API's stalls last longer: on 2026-12-13 it answered 504 for up to a
 * minute at a time and took 5 to 20 s at others, and 180 of 634 gate evaluations between 08:00 and 08:35 UTC
 * ended `lease-unverified` although the lease was fine. A gate evaluation already takes 25 to 40 s of a 180 s
 * invocation, so 17 s more in the worst case is affordable.
 */
export const LEASE_RETRY_WAITS_MS: readonly number[] = [2_000, 5_000, 10_000];

function isRetryableLeaseLookupError(error: unknown): boolean {
  return !(error instanceof TaskApiError && error.status < 500 && error.status !== 429);
}

/** Deadline getter of a TaskApiClient, or undefined for test doubles without a lookup budget. */
function taskApiDeadlineAt(api: TaskApiClient): (() => number | undefined) | undefined {
  return typeof api.deadlineAt === "function" ? () => api.deadlineAt() : undefined;
}

/**
 * Effect workflow for `verifyLeasePatiently`: retries transient Task API lease lookup stalls using
 * the `waits` retry delay schedule (Effect Clock by default, or injected `sleep`), preserving error identity.
 * A shared lookup deadline stops the retry schedule at exhaustion and never sleeps past the remaining budget.
 */
export function verifyLeasePatientlyEffect<T>(
  lookup: () => Promise<T>,
  sleep?: Sleep,
  waits: readonly number[] = LEASE_RETRY_WAITS_MS,
  deadlineAt?: () => number | undefined,
): Effect.Effect<T, unknown> {
  const attempt = Effect.tryPromise({ try: () => lookup(), catch: (e) => e });
  const remainingMs = Effect.map(Clock.currentTimeMillis, (now) => {
    const deadline = deadlineAt?.();
    return deadline === undefined ? undefined : deadline - now;
  });
  const loop = (index: number, lastError: unknown): Effect.Effect<T, unknown> =>
    Effect.gen(function* () {
      const remaining = yield* remainingMs;
      if (remaining !== undefined && remaining <= 0) return yield* Effect.fail(lastError ?? new HttpAttemptTimeout());
      return yield* attempt.pipe(
        Effect.catch((error) => {
          if (index >= waits.length || !isRetryableLeaseLookupError(error)) return Effect.fail(error);
          const wait = waits[index]!;
          return Effect.gen(function* () {
            const left = yield* remainingMs;
            if (left !== undefined) {
              if (left <= 0) return yield* Effect.fail(error);
              // A wait cut short by the deadline ends the retries (the deadline is reached, give or take timer rounding).
              const clipped = left <= wait;
              yield* retryDelay(Math.min(wait, left), sleep);
              const after = yield* remainingMs;
              if (clipped || (after !== undefined && after <= 0)) return yield* Effect.fail(error);
              return yield* loop(index + 1, error);
            }
            yield* retryDelay(wait, sleep);
            return yield* loop(index + 1, error);
          });
        }),
      );
    });
  return loop(0, undefined);
}

/**
 * A lease lookup that outlasts a short Task API stall. An answer from the API is final, whatever it says: only a
 * failure without one (network error, timeout, 5xx, 429) is tried again. After the last wait the error is thrown
 * as before and the gate reports `lease-unverified`.
 */
export async function verifyLeasePatiently<T>(
  lookup: () => Promise<T>,
  sleep?: Sleep,
  waits: readonly number[] = LEASE_RETRY_WAITS_MS,
  deadlineAt?: () => number | undefined,
): Promise<T> {
  return runHttpClient(verifyLeasePatientlyEffect(lookup, sleep, waits, deadlineAt));
}

/** Maps handler ports onto GitHub/Task API clients; `writeApi` carries the separate write budget for event posts. */
export function makeTaskApiPort(
  api: TaskApiClient,
  gh: GitHubClient,
  people: PeopleCache,
  trusted: TrustedConfig,
  event: NormalizedEvent,
  sleep?: Sleep,
  writeApi: TaskApiClient = api,
): TaskApiPort {
  const maintainers = new Set(trusted.governance.maintainers.map((m) => m.id));
  const readPeopleEffect = () => (
    people.get === defaultPeopleCacheGet
      ? people.getEffect(api, sleep)
      : port(() => people.get(api, sleep))
  );

  const postEventEffect = Effect.fn("hygiene.taskApi.postEvent")(function* (
    ev: Parameters<TaskApiPort["postEvent"]>[0],
  ): Effect.fn.Return<void, unknown> {
    // Same webhook delivery, event, PR and evaluated head → same internal delivery, so redeliveries are no-ops at the
    // API. One close webhook can evaluate several waiting PRs, so the source delivery alone is not unique. A digest
    // suffix keeps distinct events distinct even when the readable prefix is truncated to the 100-character limit.
    const base = `${event.delivery}-hyg`.replace(/[^A-Za-z0-9-]/g, "-");
    const digest = createHash("sha256")
      .update(JSON.stringify([event.delivery, ev.type ?? null, ev.pr ?? null, ev.head_sha ?? null]))
      .digest("hex")
      .slice(0, 16);
    const delivery = `${base.slice(0, 100 - 1 - digest.length)}-${digest}`;
    yield* port(() => writeApi.postEvent(ev, delivery));
  });

  const personEffect = Effect.fn("hygiene.taskApi.person")(function* (
    id: number,
  ): Effect.fn.Return<{ tier: Tier; open_prs: number; open_prs_limit?: number }, unknown> {
    const p = (yield* readPeopleEffect()).get(id);
    if (!p) return yield* Effect.fail(new PersonNotFoundError(id));
    // The open-PR cap applies only at admission. Queue reconciliation must not depend on Search.
    // After a closed PR (the re-run for the author's waiting PRs) the count is read from the issues listing:
    // the search index may still count the PR that closed a moment ago, and the waiting PR would fail again.
    // The open-PR cap is admission-only. An unknown GitHub count is a retryable author-unverified hold, never a
    // fail-open zero that would admit a PR over the cap. For a valid login the issues listing is the fallback.
    const countFromListing = () =>
      port(() => gh.listOpenPrNumbers(p.login)).pipe(Effect.map((nums) => nums.length));
    const open_prs = event.merge_group || event.workflow_run?.event === "merge_group"
      ? 0
      : event.kind === "pull_request.closed" && LOGIN.test(p.login)
        ? yield* countFromListing()
        : yield* port(() => gh.searchIssuesCount(`repo:${gh.repo} is:pr is:open author:${p.login}`)).pipe(
            Effect.catch(() =>
              LOGIN.test(p.login)
                ? countFromListing()
                : Effect.fail(new Error("open-pr count unavailable")),
            ),
          );
    const tp = p.throughput;
    const now = yield* Clock.currentTimeMillis;
    const tpActive = tp && (!tp.expires || Date.parse(tp.expires) > now);
    const open_prs_limit = tpActive ? tp.limits.open_prs : undefined;
    return typeof open_prs_limit === "number" ? { tier: p.tier, open_prs, open_prs_limit } : { tier: p.tier, open_prs };
  });

  const approversEffect = Effect.fn("hygiene.taskApi.approvers")(function* (
    pr: number,
    ids: number[],
    subject?: { author: number; commits: CommitInput[] },
  ): Effect.fn.Return<{ user_id: number; tier: Tier; involved: boolean }[], unknown> {
    if (!subject) {
      // No author context: fail closed for non-maintainers (only maintainer approvals can count).
      const all = yield* readPeopleEffect();
      return ids.map((id) => ({ user_id: id, tier: all.get(id)?.tier ?? "T0", involved: !maintainers.has(id) }));
    }
    // No fallback to an empty snapshot: co-authors named only by login would go unresolved and an approver who
    // co-authored the PR would count as uninvolved. A failed read propagates and the handler counts nothing.
    const snapshot = yield* readPeopleEffect();
    const co = coAuthorIds(subject.commits, snapshot);
    // REQ-813 / ADR 5014: tier + involvement from the Task API. Errors propagate; the handler then counts nothing.
    const r = yield* port(() => api.approverInvolvement({ pr, author: subject.author, approvers: ids, co_authors: co.filter((id) => id !== subject.author) }));
    const byId = new Map(r.approvers.map((a) => [a.user_id, a]));
    return ids.map((id) => {
      const a = byId.get(id);
      // Fail closed: only an explicit `involved: false` lets an approval count (a missing or malformed field is involved).
      return { user_id: id, tier: (a?.tier ?? "T0") as Tier, involved: a?.involved !== false };
    });
  });

  const lookupDeadlineAt = taskApiDeadlineAt(api);
  return {
    async verifyLease(q) {
      return verifyLeasePatiently(() => api.verifyLease(q), sleep, LEASE_RETRY_WAITS_MS, lookupDeadlineAt);
    },
    async heldIds(holder) {
      return verifyLeasePatiently(() => api.heldIds(holder), sleep, LEASE_RETRY_WAITS_MS, lookupDeadlineAt);
    },
    postEvent: (ev) => Effect.runPromise(postEventEffect(ev)),
    person: (id) => runHttpClient(personEffect(id)),
    approvers: (pr, ids, subject) => runHttpClient(approversEffect(pr, ids, subject)),
  };
}
