// Cross-worktree persistent cache + bounded async file reader for CLI `validate`.
//
// Two-level SQLite WAL cache under `<git-common-dir>/shrincs-validate/cache.sqlite`:
//   L1 (per worktree): (worktree_id, rel_path) -> (dev, ino, size, mtime_ns, ctime_ns, written_ns, content_sha)
//      Uses bounded async stat() with a 2 s racy-mtime/ctime guard; symlinks always bypass L1.
//   L2 (shared across all worktrees): (content_sha, rel_path, kind, context_sha) -> (parse_error, issues_json, compact_json)
//      Keyed by full 32-byte SHA-256 of file bytes + context_sha (schema version, runtime/yaml versions, all
//      checker/src/*.ts, pin-citations.json, policy/content-lint.yaml, policy/quotes.yaml, and ordered baseline pin files).
//
// Cross-record checks (links, cycles, required links, follow-ups, governance, throughput, baseline/CURRENT,
// --implementer-context, UTC-date activeException) ALWAYS run live over the full compacted set.
// Any SQLite error fails open to uncached bounded-async validation.
//
// SHRINCS_VALIDATE_CACHE      0 or "off" to disable (default: on locally, off when CI is set)
// SHRINCS_VALIDATE_CACHE_DIR  override directory for cache.sqlite (default: <git-common-dir>/shrincs-validate)
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadCampaignsSync } from "./campaigns.ts";
import { parseFrontMatter } from "./frontmatter.ts";
import { PIN_FILE } from "./ids.ts";
import { err, type Issue } from "./issues.ts";
import { isAdapterRecord, isContainedPath, loadGovernance, repoPath, resolveContainedSymlink, safeWalk } from "./loader.ts";
import type {
  CommonFrontMatter,
  DecisionFrontMatter,
  FindingBundle,
  FindingFrontMatter,
  GraveyardFrontMatter,
  LeadFrontMatter,
  PersonFile,
  PinFrontMatter,
  RecordFile,
  RepoContent,
  ReviewFrontMatter,
  TaskFrontMatter,
  WithdrawalFrontMatter,
} from "./model.ts";
import type { Policy } from "./policy.ts";
import { nodeKindOf, type RecordKind } from "./schema.ts";
import { type PrecheckedRecord, streamChecksWhileLoading } from "./validate.ts";
import { gitCommonDir } from "./validation-slot.ts";

const CACHE_SCHEMA_VERSION = "v4";
const IO_CONCURRENCY = 128;
const UNCACHED_CHUNK = 512;
const RACY_NS = 2_000_000_000n; // 2 s racy-mtime/ctime safety margin
const PRUNE_AGE_S = 14 * 86_400;

type Env = Record<string, string | undefined>;
const truthy = (v: string | undefined) => v !== undefined && v !== "" && v !== "0" && v.toLowerCase() !== "false";

const EMPTY_ISSUES: Issue[] = [];
const EMPTY_PRECHECKED: PrecheckedRecord = {
  schema: EMPTY_ISSUES,
  content: EMPTY_ISSUES,
  quotes: EMPTY_ISSUES,
  subagents: EMPTY_ISSUES,
  plainWriting: EMPTY_ISSUES,
  pinCitations: EMPTY_ISSUES,
};

interface WalkItem {
  abs: string;
  rel: string;
  kind: RecordKind | undefined;
  strict: boolean;
  isSymlink: boolean;
  /** For finding children (reviews/decisions/withdrawal): index of the parent finding.md item. */
  parentFindingIdx?: number;
}

function walkItems(
  relPrefix: string,
  dir: string,
  pred: (name: string, rel: string) => boolean,
  kindOf: RecordKind | ((rel: string) => RecordKind | undefined),
  strict = false,
  out: WalkItem[] = [],
  root = dir,
  parentSymlink = false,
  rootRealRef: { value?: string } = {},
  visitedDirs?: Set<string>,
): WalkItem[] {
  if (!existsSync(dir)) return out;
  const getRootReal = () => {
    if (rootRealRef.value === undefined) {
      try {
        rootRealRef.value = realpathSync(root);
      } catch {
        rootRealRef.value = "";
      }
    }
    return rootRealRef.value;
  };
  let effectiveParentSym = parentSymlink;
  if (!parentSymlink) {
    const rr = getRootReal();
    const resolvedDir = resolveContainedSymlink(dir, rr);
    if (!resolvedDir || !resolvedDir.isDir) return out;
    try {
      if (lstatSync(dir).isSymbolicLink() || resolvedDir.real !== resolve(dir)) effectiveParentSym = true;
    } catch {
      return out;
    }
  }
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    const abs = join(dir, ent.name);
    const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
    const sym = effectiveParentSym || ent.isSymbolicLink();
    if (ent.isDirectory()) {
      if (visitedDirs) {
        try {
          const st = statSync(abs);
          const key = `${st.dev}:${st.ino}`;
          if (visitedDirs.has(key)) continue;
          visitedDirs.add(key);
        } catch {
          continue;
        }
      }
      walkItems(rel, abs, pred, kindOf, strict, out, root, sym, rootRealRef, visitedDirs);
    } else if (ent.isFile()) {
      if (pred(ent.name, rel)) {
        out.push({ abs, rel, kind: typeof kindOf === "function" ? kindOf(rel) : kindOf, strict, isSymlink: sym });
      }
    } else if (ent.isSymbolicLink()) {
      const rr = getRootReal();
      if (!rr) continue;
      const resolved = resolveContainedSymlink(abs, rr);
      if (!resolved) continue;
      if (resolved.isDir) {
        let nextVisited = visitedDirs;
        if (!nextVisited) {
          nextVisited = new Set();
          try {
            const stRoot = statSync(rr);
            nextVisited.add(`${stRoot.dev}:${stRoot.ino}`);
            const stCur = statSync(dir);
            nextVisited.add(`${stCur.dev}:${stCur.ino}`);
          } catch {
            // ignore
          }
        }
        if (resolved.dirKey && nextVisited.has(resolved.dirKey)) continue;
        if (resolved.dirKey) nextVisited.add(resolved.dirKey);
        walkItems(rel, abs, pred, kindOf, strict, out, root, true, rootRealRef, nextVisited);
      } else if (pred(ent.name, rel)) {
        out.push({ abs, rel, kind: typeof kindOf === "function" ? kindOf(rel) : kindOf, strict, isSymlink: true });
      }
    }
  }
  return out;
}

/** Walk `findings/<FND>/evidence` relative POSIX filenames without reading file contents (matches `loadRepo`). */
function walkEvidencePaths(relPrefix: string, dir: string, rootReal: string): string[] {
  if (!existsSync(dir)) return [];
  const resolvedDir = resolveContainedSymlink(dir, rootReal);
  if (!resolvedDir || !resolvedDir.isDir) return [];
  const out: string[] = [];
  let visitedDirs: Set<string> | undefined;
  const visit = (cur: string, prefix: string) => {
    const entries = readdirSync(cur, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const abs = join(cur, ent.name);
      const rel = `${prefix}/${ent.name}`;
      if (ent.isDirectory()) {
        if (visitedDirs) {
          try {
            const st = statSync(abs);
            const key = `${st.dev}:${st.ino}`;
            if (visitedDirs.has(key)) continue;
            visitedDirs.add(key);
          } catch {
            continue;
          }
        }
        visit(abs, rel);
      } else if (ent.isFile()) {
        out.push(rel);
      } else if (ent.isSymbolicLink()) {
        if (!rootReal) continue;
        const resolved = resolveContainedSymlink(abs, rootReal);
        if (!resolved) continue;
        if (resolved.isDir) {
          if (!visitedDirs) {
            visitedDirs = new Set();
            try {
              const stRoot = statSync(rootReal);
              visitedDirs.add(`${stRoot.dev}:${stRoot.ino}`);
              const stCur = statSync(cur);
              visitedDirs.add(`${stCur.dev}:${stCur.ino}`);
            } catch {
              // ignore
            }
          }
          if (resolved.dirKey && visitedDirs.has(resolved.dirKey)) continue;
          if (resolved.dirKey) visitedDirs.add(resolved.dirKey);
          visit(abs, rel);
        } else {
          out.push(rel);
        }
      }
    }
  };
  visit(dir, relPrefix);
  return out;
}

interface SqliteStatement {
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
  iterate(...params: unknown[]): IterableIterator<unknown>;
  run(...params: unknown[]): unknown;
}

interface SqliteDatabase {
  exec(sql: string): void;
  query(sql: string): SqliteStatement;
  close(): void;
}

interface BunSqliteMod {
  Database: new (path: string, opts?: { create?: boolean }) => SqliteDatabase;
}

interface WarmRow {
  rel_path: string;
  dev: number;
  ino: number;
  size: number;
  mtime_ns: string;
  ctime_ns: string;
  written_ns: string;
  kind: string;
  parse_error: string | null;
  issues_json: string | null;
  compact_json: string | null;
}

interface L2Row {
  parse_error: string | null;
  issues_json: string | null;
  compact_json: string | null;
}

interface SerializedIssues {
  s?: Issue[];
  c?: Issue[];
  q?: Issue[];
  u?: Issue[];
  w?: Issue[];
  p?: Issue[];
  h?: string;
  b?: string;
  m?: string[];
}

function serializePrechecked(pre: PrecheckedRecord | undefined): string | null {
  if (!pre || pre === EMPTY_PRECHECKED) return null;
  const obj: SerializedIssues = {};
  let any = false;
  if (pre.schema.length) { obj.s = pre.schema; any = true; }
  if (pre.content.length) { obj.c = pre.content; any = true; }
  if (pre.quotes.length) { obj.q = pre.quotes; any = true; }
  if (pre.subagents.length) { obj.u = pre.subagents; any = true; }
  if (pre.plainWriting && pre.plainWriting.length) { obj.w = pre.plainWriting; any = true; }
  if (pre.pinCitations && pre.pinCitations.length) { obj.p = pre.pinCitations; any = true; }
  if (pre.sha256 !== undefined) { obj.h = pre.sha256; any = true; }
  if (pre.webBody !== undefined) { obj.b = pre.webBody; any = true; }
  if (pre.mentionedPriorIds !== undefined) { obj.m = pre.mentionedPriorIds; any = true; }
  return any ? JSON.stringify(obj) : null;
}

function deserializePrechecked(json: string | null): PrecheckedRecord {
  if (!json) return EMPTY_PRECHECKED;
  const obj = JSON.parse(json) as SerializedIssues;
  return {
    schema: obj.s ?? EMPTY_ISSUES,
    content: obj.c ?? EMPTY_ISSUES,
    quotes: obj.q ?? EMPTY_ISSUES,
    subagents: obj.u ?? EMPTY_ISSUES,
    plainWriting: obj.w ?? EMPTY_ISSUES,
    pinCitations: obj.p ?? EMPTY_ISSUES,
    sha256: obj.h,
    webBody: obj.b,
    mentionedPriorIds: obj.m,
  };
}

/** Parse cached JSON; only invoke prototype-key reviver if the payload actually mentions a prototype key. */
function safeJsonParse(json: string): unknown {
  if (!json.includes("__proto__") && !json.includes("constructor") && !json.includes("prototype")) {
    return JSON.parse(json);
  }
  return JSON.parse(json, (key, value) => (key === "__proto__" || key === "constructor" || key === "prototype" ? undefined : value));
}

function sha256Bytes(buf: Uint8Array | string): Buffer {
  return createHash("sha256").update(buf).digest();
}

/** Compute the complete invalidation digest for L2 entries (checker source, runtime/yaml versions, policy, pins). */
function computeContextSha(root: string, pinItems: WalkItem[], pinBuffers: (Buffer | undefined)[]): Buffer {
  const h = createHash("sha256");
  h.update(CACHE_SCHEMA_VERSION);
  h.update("\0");
  h.update((process.versions as Record<string, string | undefined>).bun ?? process.version);
  h.update("\0");
  const srcDir = dirname(fileURLToPath(import.meta.url));
  const pkgPath = resolve(srcDir, "..", "package.json");
  if (existsSync(pkgPath)) h.update(readFileSync(pkgPath));
  h.update("\0");
  const checkerFiles = readdirSync(srcDir)
    .filter((f) => f.endsWith(".ts") || f === "pin-citations.json")
    .sort();
  for (const f of checkerFiles) {
    h.update(f);
    h.update("\0");
    h.update(readFileSync(join(srcDir, f)));
    h.update("\0");
  }
  for (const pol of ["content-lint.yaml", "quotes.yaml"]) {
    const p = join(root, "policy", pol);
    h.update(pol);
    h.update("\0");
    if (existsSync(p)) h.update(readFileSync(p));
    h.update("\0");
  }
  for (let i = 0; i < pinItems.length; i++) {
    h.update(pinItems[i]!.rel);
    h.update("\0");
    const b = pinBuffers[i];
    if (b) h.update(sha256Bytes(b));
    h.update("\0");
  }
  return h.digest();
}

export function resolveCacheDir(root: string, env: Env = process.env): string | undefined {
  const raw = env.SHRINCS_VALIDATE_CACHE?.trim().toLowerCase();
  if (raw === "0" || raw === "off" || raw === "false") return undefined;
  if ((raw === undefined || raw === "") && truthy(env.CI)) return undefined;
  const override = env.SHRINCS_VALIDATE_CACHE_DIR?.trim();
  if (override) return resolve(override);
  const common = gitCommonDir(root);
  return common ? join(common, "shrincs-validate") : undefined;
}

async function openCacheDb(dir: string): Promise<SqliteDatabase | undefined> {
  let mod: BunSqliteMod;
  try {
    const specifier = "bun:sqlite";
    mod = (await import(specifier)) as BunSqliteMod;
  } catch {
    return undefined;
  }
  try {
    mkdirSync(dir, { recursive: true });
    const db = new mod.Database(join(dir, "cache.sqlite"), { create: true });
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = OFF;
      PRAGMA busy_timeout = 5000;
      PRAGMA temp_store = MEMORY;
      PRAGMA cache_size = -64000;
    `);
    const userVer = (db.query("PRAGMA user_version").get() as { user_version?: number } | null)?.user_version ?? 0;
    if (userVer < 4) {
      db.exec(`
        DROP TABLE IF EXISTS l1_stat;
        DROP TABLE IF EXISTS l2_record;
        PRAGMA user_version = 4;
      `);
    }
    db.exec(`
      CREATE TABLE IF NOT EXISTS l1_stat (
        worktree_id TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        dev INTEGER NOT NULL,
        ino INTEGER NOT NULL,
        size INTEGER NOT NULL,
        mtime_ns TEXT NOT NULL,
        ctime_ns TEXT NOT NULL,
        written_ns TEXT NOT NULL,
        content_sha BLOB NOT NULL,
        PRIMARY KEY (worktree_id, rel_path)
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS l2_record (
        context_sha BLOB NOT NULL,
        rel_path TEXT NOT NULL,
        kind TEXT NOT NULL,
        content_sha BLOB NOT NULL,
        parse_error TEXT,
        issues_json TEXT,
        compact_json TEXT,
        last_used_s INTEGER NOT NULL,
        PRIMARY KEY (context_sha, rel_path, kind, content_sha)
      ) WITHOUT ROWID;
    `);
    return db;
  } catch {
    return undefined;
  }
}

async function runPool<T>(count: number, conc: number, fn: (i: number) => Promise<T>): Promise<void> {
  let next = 0;
  const workers = Math.min(conc, count);
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (next < count) {
        const i = next++;
        await fn(i);
      }
    }),
  );
}

export interface ValidatedLoadResult {
  repo: RepoContent;
  prechecked: WeakMap<RecordFile<unknown>, PrecheckedRecord>;
  pinIssuesByPath: Map<string, Issue[]>;
  cacheStats?: { l1Hits: number; l2Hits: number; misses: number };
}

/**
 * Load and stream-validate all records for CLI `validate` using bounded async I/O and (when enabled) the shared
 * cross-worktree SQLite cache. Produces the exact same `RepoContent`, `issues`, `prechecked`, and `pinIssuesByPath`
 * as uncached `loadRepo` + `streamChecksWhileLoading`.
 */
export async function loadValidatedRepoAsync(
  root: string,
  policy: Policy,
  issues: Issue[],
  { env = process.env, onProgress }: { env?: Env; onProgress?: (phase: string) => void } = {},
): Promise<ValidatedLoadResult> {
  const report = (phase: string) => onProgress?.(phase);
  // 1. Discover every file in exact `loadRepo` order (without reading bodies yet; walk findings/*/evidence filenames only).
  const items: WalkItem[] = [];
  const addWalk = (dir: string, re: RegExp, kindOf: RecordKind | ((rel: string) => RecordKind | undefined), strict = false) => {
    const start = items.length;
    walkItems(dir, join(root, dir), (name) => re.test(name), kindOf, strict, items, root);
    return [start, items.length] as const;
  };
  const addAdapters = () => {
    const start = items.length;
    walkItems("crosstest/adapters", join(root, "crosstest/adapters"), (_name, rel) => isAdapterRecord(`/${rel}`), nodeKindOf, true, items, root);
    return [start, items.length] as const;
  };

  // Same order as `loadRepoWith`: nodes (graph, web/digests, web/topics, explainer, proofs, vectors, adapters), pins, tasks, findings, reviews, decisions, leads, graveyard, coverage, people.
  const nodesStart = items.length;
  addWalk("graph", /^(CON|SPC|COD|IMP|QST)-.+\.md$/, nodeKindOf);
  addWalk("web/digests", /^DIG-.+\.md$/, nodeKindOf);
  addWalk("web/topics", /^TOP-.+\.md$/, nodeKindOf);
  addWalk("web/dossiers", /^DOS-.+\.md$/, nodeKindOf);
  addWalk("explainer/modules", /^EXP-.+\.md$/, nodeKindOf);
  addWalk("proofs/registry", /^PRF-.+\.md$/, nodeKindOf);
  addWalk("crosstest/vectors", /^TVS-.+\.md$/, nodeKindOf);
  addAdapters();
  const nodesEnd = items.length;

  const [pinsStart, pinsEnd] = addWalk("baseline", PIN_FILE, "baseline-pin");
  const [tasksStart, tasksEnd] = addWalk("tasks", /^TASK-\d+\.md$/, "task");

  interface FindingSpec {
    dirRel: string;
    findingIdx: number;
    reviewsRange: readonly [number, number];
    decisionsRange: readonly [number, number];
    withdrawalIdx: number;
    evidence: string[];
  }
  let rootReal = "";
  try {
    rootReal = realpathSync(root);
  } catch {
    rootReal = "";
  }
  const findingSpecs: FindingSpec[] = [];
  const fbase = join(root, "findings");
  if (existsSync(fbase) && isContainedPath(fbase, rootReal)) {
    const fbaseSym = lstatSync(fbase).isSymbolicLink();
    for (const name of readdirSync(fbase).sort()) {
      if (!/^FND-\d{6,}$/.test(name)) continue;
      const dir = join(fbase, name);
      if (!isContainedPath(dir, rootReal)) continue;
      const fp = join(dir, "finding.md");
      if (!existsSync(fp) || !isContainedPath(fp, rootReal)) continue;
      const dirRel = `findings/${name}`;
      const findingIdx = items.length;
      const dirSym = fbaseSym || lstatSync(dir).isSymbolicLink();
      items.push({ abs: fp, rel: `${dirRel}/finding.md`, kind: "finding", strict: false, isSymlink: dirSym || lstatSync(fp).isSymbolicLink() });
      const reviewsRange = addWalk(`${dirRel}/reviews`, /^REV-\d+\.md$/, "review");
      const decisionsRange = addWalk(`${dirRel}/decisions`, /^DEC-\d+\.md$/, "decision");
      for (let i = reviewsRange[0]; i < reviewsRange[1]; i++) items[i]!.parentFindingIdx = findingIdx;
      for (let i = decisionsRange[0]; i < decisionsRange[1]; i++) items[i]!.parentFindingIdx = findingIdx;
      const wp = join(dir, "withdrawal.md");
      let withdrawalIdx = -1;
      if (existsSync(wp) && isContainedPath(wp, rootReal)) {
        withdrawalIdx = items.length;
        items.push({ abs: wp, rel: `${dirRel}/withdrawal.md`, kind: "withdrawal", strict: false, isSymlink: dirSym || lstatSync(wp).isSymbolicLink(), parentFindingIdx: findingIdx });
      }
      const evidence = walkEvidencePaths(`${dirRel}/evidence`, join(dir, "evidence"), rootReal);
      findingSpecs.push({ dirRel, findingIdx, reviewsRange, decisionsRange, withdrawalIdx, evidence });
    }
  }

  const [reviewsStart, reviewsEnd] = addWalk("reviews", /^REV-\d+\.md$/, "review");
  const [decisionsStart, decisionsEnd] = addWalk("decisions", /^DEC-\d+\.md$/, "decision");
  const [leadsStart, leadsEnd] = addWalk("leads", /^LEAD-\d+\.md$/, "lead");
  const [graveyardStart, graveyardEnd] = addWalk("graveyard", /^GRV-\d+\.md$/, "graveyard");
  const [coverageStart, coverageEnd] = addWalk("findings/coverage", /^COV-.+\.md$/, "coverage");
  const [peopleStart, peopleEnd] = addWalk("people", /^u\d+\.md$/, "person");

  report(`discovered ${items.length} record files (${pinsEnd - pinsStart} baseline pins)`);

  // 2. Read baseline pins first (few files, needed for quote lint, pin citations, and context_sha).
  const pinItems = items.slice(pinsStart, pinsEnd);
  report(`reading ${pinItems.length} baseline pins`);
  const pinBuffers: (Buffer | undefined)[] = Array.from({ length: pinItems.length });
  const pinData: PinFrontMatter[] = [];
  await runPool(pinItems.length, IO_CONCURRENCY, async (i) => {
    try {
      pinBuffers[i] = await readFile(pinItems[i]!.abs);
    } catch {
      // reported during main pass
    }
  });
  for (let i = 0; i < pinItems.length; i++) {
    const buf = pinBuffers[i];
    if (!buf) continue;
    try {
      pinData.push(parseFrontMatter(buf.toString("utf8"), pinItems[i]!.rel).data as unknown as PinFrontMatter);
    } catch {
      // reported during main pass
    }
  }

  const streamed = streamChecksWhileLoading(pinData, policy);
  const loaded: (RecordFile<unknown> | undefined)[] = Array.from({ length: items.length });
  const cacheDir = resolveCacheDir(root, env);
  report(cacheDir ? `opening validation cache at ${cacheDir}` : "loading records without cache");
  const db = cacheDir ? await openCacheDb(cacheDir) : undefined;
  let cacheStats: { l1Hits: number; l2Hits: number; misses: number } | undefined;

  if (db) {
    try {
      const worktreeId = realpathSync(root);
      const contextSha = computeContextSha(root, pinItems, pinBuffers);
      // One clock read for the whole run: L1 `written_ns` and L2 `last_used_s` describe the same instant.
      const nowMs = Date.now();
      const nowNs = BigInt(nowMs) * 1_000_000n;
      const nowS = Math.floor(nowMs / 1000);

      // Stream the SQLite JOIN cursor directly into `loaded[]`, statting each candidate synchronously on the fly
      // (avoids 35k async stat Promises, a 35k StatInfo array, and 70k BigInt fields on warm runs).
      const idxByRel = new Map<string, number>();
      for (let i = 0; i < items.length; i++) idxByRel.set(items[i]!.rel, i);

      interface StatInfo {
        dev: number;
        ino: number;
        size: number;
        mtimeNs: bigint;
        ctimeNs: bigint;
      }

      const getL2 = db.query("SELECT parse_error, issues_json, compact_json FROM l2_record WHERE context_sha = ? AND rel_path = ? AND kind = ? AND content_sha = ?");

      let l1Hits = 0;
      let l2Hits = 0;
      let misses = 0;

      // Consume L2 hits immediately into `loaded[]` (no intermediate array holding 25k JSON strings).
      const applyRow = (idx: number, it: WalkItem, row: L2Row): void => {
        if (row.parse_error !== null) {
          if (it.strict) throw new Error(`${it.rel}: ${row.parse_error}`);
          issues.push(err(it.rel, "schema.front-matter", row.parse_error));
          return;
        }
        const rec: RecordFile<unknown> = { path: it.rel, data: safeJsonParse(row.compact_json ?? "{}"), body: "" };
        const pre = deserializePrechecked(row.issues_json);
        streamed.results.set(rec, pre);
        if (pre.pinCitations && pre.pinCitations.length > 0) streamed.pinIssuesByPath.set(it.rel, pre.pinCitations);
        loaded[idx] = rec;
      };

      // Deferred parse errors and finding children (replayed in order after reads finish).
      const pendingRows = new Map<number, L2Row>();
      const hitMask = new Uint8Array(items.length);

      for (const w of db
        .query(
          `SELECT l1.rel_path, l1.dev, l1.ino, l1.size, l1.mtime_ns, l1.ctime_ns, l1.written_ns,
                  l2.kind, l2.parse_error, l2.issues_json, l2.compact_json
             FROM l1_stat l1
             JOIN l2_record l2
               ON l2.content_sha = l1.content_sha
              AND l2.rel_path = l1.rel_path
              AND l2.context_sha = ?
            WHERE l1.worktree_id = ?`,
        )
        .iterate(contextSha, worktreeId) as IterableIterator<WarmRow>) {
        const i = idxByRel.get(w.rel_path);
        if (i === undefined || hitMask[i]) continue;
        const it = items[i]!;
        if (it.isSymlink || w.kind !== (it.kind ?? "")) continue;
        let st;
        try {
          st = statSync(it.abs, { bigint: true });
        } catch {
          continue;
        }
        if (
          st.isFile() &&
          w.dev === Number(st.dev) &&
          w.ino === Number(st.ino) &&
          w.size === Number(st.size) &&
          BigInt(w.mtime_ns) === st.mtimeNs &&
          BigInt(w.ctime_ns) === st.ctimeNs &&
          st.mtimeNs < BigInt(w.written_ns) - RACY_NS
        ) {
          hitMask[i] = 1;
          if (it.parentFindingIdx !== undefined || w.parse_error !== null) pendingRows.set(i, w);
          else applyRow(i, it, w);
          l1Hits++;
        }
      }
      idxByRel.clear();

      const toRead: number[] = [];
      for (let i = 0; i < items.length; i++) if (!hitMask[i]) toRead.push(i);
      report(`cache: ${l1Hits} up-to-date file(s), reading and checking ${toRead.length}`);

      // Queue DB writes to flush in one transaction.
      const l1Writes: [string, string, number, number, number, string, string, string, Buffer][] = [];
      const l2Writes: [Buffer, string, string, Buffer, string | null, string | null, string | null, number][] = [];

      // Process misses in bounded chunks so we never hold all raw file buffers in RAM at once.
      for (let offset = 0; offset < toRead.length; offset += UNCACHED_CHUNK) {
        const chunkIndices = toRead.slice(offset, offset + UNCACHED_CHUNK);
        report(`reading and checking records: ${offset}/${toRead.length} changed files (${l1Hits} cached, ${l2Hits} content hits, ${misses} new)`);
        const chunkStats: (StatInfo | undefined)[] = Array.from({ length: chunkIndices.length });
        for (let k = 0; k < chunkIndices.length; k++) {
          const it = items[chunkIndices[k]!]!;
          if (it.isSymlink) continue;
          try {
            const st = statSync(it.abs, { bigint: true });
            if (st.isFile()) {
              chunkStats[k] = { dev: Number(st.dev), ino: Number(st.ino), size: Number(st.size), mtimeNs: st.mtimeNs, ctimeNs: st.ctimeNs };
            }
          } catch {
            // will be handled on read
          }
        }
        const bufs: (Buffer | Error)[] = Array.from({ length: chunkIndices.length });
        await runPool(chunkIndices.length, IO_CONCURRENCY, async (k) => {
          const idx = chunkIndices[k]!;
          try {
            bufs[k] = await readFile(items[idx]!.abs);
          } catch (e) {
            bufs[k] = e as Error;
          }
        });

        for (let k = 0; k < chunkIndices.length; k++) {
          const idx = chunkIndices[k]!;
          const it = items[idx]!;
          const raw = bufs[k]!;
          if (raw instanceof Error) {
            if (it.strict) throw raw;
            pendingRows.set(idx, { parse_error: raw.message.replace(`${it.rel}: `, ""), issues_json: null, compact_json: null });
            continue;
          }
          const contentSha = sha256Bytes(raw);
          const kindStr = it.kind ?? "";
          const l2 = getL2.get(contextSha, it.rel, kindStr, contentSha) as L2Row | null;
          if (l2) {
            if (it.parentFindingIdx !== undefined || l2.parse_error !== null) pendingRows.set(idx, l2);
            else applyRow(idx, it, l2);
            l2Hits++;
          } else {
            misses++;
            try {
              const { data, body } = parseFrontMatter(raw.toString("utf8"), it.rel);
              const rec: RecordFile<unknown> = { path: it.rel, data, body };
              streamed.onRecord(rec, it.kind);
              const pre = streamed.results.get(rec);
              const issuesJson = serializePrechecked(pre);
              const compactJson = JSON.stringify(rec.data);
              loaded[idx] = rec;
              l2Writes.push([contextSha, it.rel, kindStr, contentSha, null, issuesJson, compactJson, nowS]);
            } catch (e) {
              const msg = (e as Error).message;
              if (it.strict) throw e;
              const stripped = msg.replace(`${it.rel}: `, "");
              pendingRows.set(idx, { parse_error: stripped, issues_json: null, compact_json: null });
              l2Writes.push([contextSha, it.rel, kindStr, contentSha, stripped, null, null, nowS]);
            }
          }
          const st = chunkStats[k];
          if (!it.isSymlink && st) {
            l1Writes.push([worktreeId, it.rel, st.dev, st.ino, st.size, st.mtimeNs.toString(), st.ctimeNs.toString(), nowNs.toString(), contentSha]);
          }
        }
      }

      // Replay deferred parse errors and finding children in exact `loadRepo` order.
      if (pendingRows.size > 0) {
        for (let i = 0; i < items.length; i++) {
          const it = items[i]!;
          if (it.parentFindingIdx !== undefined && !loaded[it.parentFindingIdx]) {
            loaded[i] = undefined;
            continue;
          }
          const row = pendingRows.get(i);
          if (row) applyRow(i, it, row);
        }
      }

      report(`read and checked ${items.length} files (${l1Hits} cached, ${l2Hits} content hits, ${misses} new); writing cache`);
      // Flush writes in one transaction (fail-open on busy/error).
      if (l1Writes.length > 0 || l2Writes.length > 0) {
        try {
          const putL1 = db.query(
            "INSERT OR REPLACE INTO l1_stat (worktree_id, rel_path, dev, ino, size, mtime_ns, ctime_ns, written_ns, content_sha) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          );
          const putL2 = db.query(
            "INSERT OR REPLACE INTO l2_record (context_sha, rel_path, kind, content_sha, parse_error, issues_json, compact_json, last_used_s) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          );
          db.exec("BEGIN IMMEDIATE");
          for (const w of l1Writes) putL1.run(...w);
          for (const w of l2Writes) putL2.run(...w);
          if (l2Writes.length > 0) {
            db.query("DELETE FROM l2_record WHERE context_sha != ? AND last_used_s < ?").run(contextSha, nowS - PRUNE_AGE_S);
          }
          db.exec("COMMIT");
        } catch {
          try { db.exec("ROLLBACK"); } catch { /* ignore */ }
        }
      }
      cacheStats = { l1Hits, l2Hits, misses };
    } catch (e) {
      // Rethrow strict adapter parse errors; fail open on SQLite errors.
      if ((e as Error).message?.includes("ADP-")) throw e;
      loaded.fill(undefined);
      issues.length = 0;
      report("cache unavailable; loading records uncached");
      await loadUncachedAsync(items, loaded, issues, streamed.onRecord, report);
    } finally {
      try { db.close(); } catch { /* ignore */ }
    }
  } else {
    await loadUncachedAsync(items, loaded, issues, streamed.onRecord, report);
  }
  report("assembling repository records");

  // 3. Assemble RepoContent in exact `loadRepo` bucket order.
  const sliceLoaded = <F>(start: number, end: number): RecordFile<F>[] => {
    const out: RecordFile<F>[] = [];
    for (let i = start; i < end; i++) {
      const r = loaded[i];
      if (r) out.push(r as RecordFile<F>);
    }
    return out;
  };
  const findings: FindingBundle[] = [];
  for (const spec of findingSpecs) {
    const finding = loaded[spec.findingIdx] as RecordFile<FindingFrontMatter> | undefined;
    if (!finding) continue;
    findings.push({
      dir: spec.dirRel,
      finding,
      reviews: sliceLoaded<ReviewFrontMatter>(spec.reviewsRange[0], spec.reviewsRange[1]),
      decisions: sliceLoaded<DecisionFrontMatter>(spec.decisionsRange[0], spec.decisionsRange[1]),
      withdrawal: spec.withdrawalIdx >= 0 ? (loaded[spec.withdrawalIdx] as RecordFile<WithdrawalFrontMatter> | undefined) : undefined,
      evidence: spec.evidence,
    });
  }

  const currentPath = join(root, "baseline", "CURRENT");
  const baselineCurrent = existsSync(currentPath) && isContainedPath(currentPath, rootReal) ? readFileSync(currentPath, "utf8").trim() : "R0";
  const repo: RepoContent = {
    root,
    baselineCurrent,
    pins: sliceLoaded<PinFrontMatter>(pinsStart, pinsEnd),
    tasks: sliceLoaded<TaskFrontMatter>(tasksStart, tasksEnd),
    findings,
    reviews: sliceLoaded<ReviewFrontMatter>(reviewsStart, reviewsEnd),
    decisions: sliceLoaded<DecisionFrontMatter>(decisionsStart, decisionsEnd),
    leads: sliceLoaded<LeadFrontMatter>(leadsStart, leadsEnd),
    graveyard: sliceLoaded<GraveyardFrontMatter>(graveyardStart, graveyardEnd),
    nodes: sliceLoaded<CommonFrontMatter>(nodesStart, nodesEnd),
    coverage: sliceLoaded<Record<string, unknown>>(coverageStart, coverageEnd),
    people: sliceLoaded<PersonFile>(peopleStart, peopleEnd),
    governance: loadGovernance(root, issues),
    campaigns: loadCampaignsSync(
      root,
      {
        walk: (dir, pred) => safeWalk(dir, pred, root),
        read: (p) => readFileSync(p, "utf8"),
      },
      repoPath,
      issues,
    ),
  };

  return { repo, prechecked: streamed.results, pinIssuesByPath: streamed.pinIssuesByPath, cacheStats };
}

/** Bounded async uncached loader with double-buffered chunk reads (used in CI, when cache is disabled, or on SQLite fallback). */
async function loadUncachedAsync(
  items: WalkItem[],
  loaded: (RecordFile<unknown> | undefined)[],
  issues: Issue[],
  onRecord: (rec: RecordFile<unknown>, kind: RecordKind | undefined) => void,
  report: (phase: string) => void = () => {},
): Promise<void> {
  const readChunk = async (offset: number): Promise<(string | Error)[]> => {
    const end = Math.min(offset + UNCACHED_CHUNK, items.length);
    const texts: (string | Error)[] = Array.from({ length: end - offset });
    await runPool(end - offset, IO_CONCURRENCY, async (k) => {
      try {
        texts[k] = await readFile(items[offset + k]!.abs, "utf8");
      } catch (e) {
        texts[k] = e as Error;
      }
    });
    return texts;
  };
  let nextPromise = items.length > 0 ? readChunk(0) : undefined;
  for (let offset = 0; offset < items.length; offset += UNCACHED_CHUNK) {
    report(`reading and checking records: ${offset}/${items.length} files`);
    const texts = await nextPromise!;
    const nextOffset = offset + UNCACHED_CHUNK;
    // Overlap I/O for the next chunk with synchronous parsing/validation of the current chunk.
    nextPromise = nextOffset < items.length ? readChunk(nextOffset) : undefined;
    for (let k = 0; k < texts.length; k++) {
      const idx = offset + k;
      const it = items[idx]!;
      if (it.parentFindingIdx !== undefined && !loaded[it.parentFindingIdx]) continue;
      const text = texts[k]!;
      try {
        if (text instanceof Error) throw text;
        const { data, body } = parseFrontMatter(text, it.rel);
        const rec: RecordFile<unknown> = { path: it.rel, data, body };
        onRecord(rec, it.kind);
        loaded[idx] = rec;
      } catch (e) {
        if (it.strict) throw e;
        issues.push(err(it.rel, "schema.front-matter", (e as Error).message.replace(`${it.rel}: `, "")));
      }
    }
  }
}
