// Batch worktrees and dependencies (ADR 5098). A batch tree is extracted with `git archive` (no `.git`: the checker
// can never reach the mirror) and gets `node_modules` links into a cache keyed by main's lockfile and workspace
// manifests, installed once per change with `bun install --frozen-lockfile --ignore-scripts`, as ci.yml installs.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { TrainGit } from "./git.ts";
import { parseRawZ } from "./scope.ts";

export class WorkspaceError extends Schema.TaggedError<WorkspaceError>()(
  "TrainWorkspace.Error",
  {
    operation: Schema.String,
    detail: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const RootManifest = Schema.Struct({
  workspaces: Schema.optionalKey(Schema.Array(Schema.String)),
});
const decodeRootManifest = Schema.decodeUnknownEffect(Schema.fromJsonString(RootManifest));

const runCommand = Effect.fn("TrainWorkspace.runCommand")(function* (
  argv: readonly string[],
  cwd: string,
  env: Record<string, string | undefined>,
) {
  return yield* Effect.callback<void, WorkspaceError>((resume) => {
    const child = spawn(argv[0]!, argv.slice(1), {
      cwd,
      env: env as Record<string, string>,
      stdio: ["ignore", "ignore", "pipe"],
    });
    let err = "";
    child.stderr!.on("data", (b: Buffer) => {
      err = (err + b.toString()).slice(-4000);
    });
    child.on("error", (cause) => {
      resume(Effect.fail(new WorkspaceError({ operation: argv[0] ?? "spawn", detail: String(cause), cause })));
    });
    child.on("close", (code) => {
      if (code === 0) resume(Effect.void);
      else resume(Effect.fail(new WorkspaceError({ operation: argv[0] ?? "spawn", detail: `${argv[0]} exited ${code}: ${err.trim().slice(-500)}` })));
    });
    return Effect.sync(() => {
      child.kill("SIGKILL");
    });
  });
});

/** The manifests `bun install` reads: root package.json and bun.lock, plus each workspace's package.json. */
export const manifestPaths = Effect.fn("TrainWorkspace.manifestPaths")(function* (tip: string) {
  const git = yield* TrainGit.Service;
  const shown = yield* git.run(["show", `${tip}:package.json`]);
  const root = yield* decodeRootManifest(shown.stdout).pipe(
    Effect.mapError((cause) => new WorkspaceError({ operation: "manifestPaths", detail: "invalid root package.json", cause })),
  );
  const ws = (root.workspaces ?? []).filter((w) => /^[A-Za-z0-9._/-]+$/.test(w) && !w.includes(".."));
  return ["package.json", "bun.lock", ...ws.map((w) => `${w}/package.json`)];
});

export const depsKey = Effect.fn("TrainWorkspace.depsKey")(function* (tip: string) {
  const git = yield* TrainGit.Service;
  const paths = yield* manifestPaths(tip);
  const h = createHash("sha256");
  const files = new Map<string, string>();
  for (const p of paths) {
    const text = (yield* git.run(["show", `${tip}:${p}`])).stdout;
    files.set(p, text);
    h.update(`${p}\0${text.length}\0${text}\0`);
  }
  return { key: h.digest("hex").slice(0, 32), files };
});

/** `<depsRoot>/<key>` with node_modules installed (once per key). Network: the npm registry through the proxy. */
export const ensureDeps = Effect.fn("TrainWorkspace.ensureDeps")(function* (
  tip: string,
  depsRoot: string,
  env: Record<string, string | undefined>,
) {
  const { key, files } = yield* depsKey(tip);
  const dir = join(depsRoot, key);
  if (existsSync(join(dir, ".complete"))) return { dir, key, installed: false };
  const tmp = `${dir}.tmp-${process.pid}`;
  yield* Effect.try({
    try: () => {
      rmSync(tmp, { recursive: true, force: true });
      for (const [p, text] of files) {
        mkdirSync(dirname(join(tmp, p)), { recursive: true });
        writeFileSync(join(tmp, p), text);
      }
    },
    catch: (cause) => new WorkspaceError({ operation: "ensureDeps.stage", detail: "failed to stage manifests", cause }),
  });
  yield* runCommand(["bun", "install", "--frozen-lockfile", "--ignore-scripts"], tmp, env);
  const nowMs = yield* Clock.currentTimeMillis;
  yield* Effect.try({
    try: () => {
      writeFileSync(join(tmp, ".complete"), new Date(nowMs).toISOString());
      rmSync(dir, { recursive: true, force: true });
      renameSync(tmp, dir);
    },
    catch: (cause) => new WorkspaceError({ operation: "ensureDeps.commit", detail: "failed to commit deps cache", cause }),
  });
  return { dir, key, installed: true };
});

/**
 * `git archive <tip> | tar -x` into `dir`. The archive is the whole repository and grows with every record, so it goes
 * from one process to the other and is never held in memory. Incident 2026-12-17: buffering it (839 MB, twice over
 * while the chunks were joined) took the daemon past its memory limit on almost every batch.
 */
const extractArchive = Effect.fn("TrainWorkspace.extractArchive")(function* (
  mirrorDir: string,
  tip: string,
  dir: string,
  env: Record<string, string | undefined>,
  paths?: readonly string[],
) {
  return yield* Effect.callback<void, WorkspaceError>((resume) => {
    const childEnv = env as Record<string, string>;
    const gitArgs = ["-C", mirrorDir, "archive", "--format=tar", tip, ...(paths && paths.length > 0 ? ["--", ...paths] : [])];
    const git = spawn("git", gitArgs, { env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
    const tar = spawn("tar", ["-x", "-f", "-", "--no-same-owner", "--no-same-permissions"], {
      cwd: dir,
      env: childEnv,
      stdio: ["pipe", "ignore", "pipe"],
    });
    const kill = () => {
      git.kill("SIGKILL");
      tar.kill("SIGKILL");
    };
    let gitErr = "";
    let tarErr = "";
    git.stderr.on("data", (b: Buffer) => {
      gitErr = (gitErr + b.toString()).slice(-4000);
    });
    tar.stderr.on("data", (b: Buffer) => {
      tarErr = (tarErr + b.toString()).slice(-4000);
    });
    const spawnFailed = (operation: string) => (cause: Error) => {
      kill();
      resume(Effect.fail(new WorkspaceError({ operation, detail: String(cause), cause })));
    };
    git.on("error", spawnFailed("git-archive"));
    tar.on("error", spawnFailed("tar"));
    // A tar that exits early breaks the pipe; its exit code below says why. Without the destroy, git's unread output keeps
    // its `close` event from ever firing.
    const stopGit = () => {
      git.stdout.destroy();
      git.kill("SIGKILL");
    };
    tar.stdin.on("error", stopGit);
    git.stdout.pipe(tar.stdin);

    // Both must exit 0: tar accepts an archive cut off at a file boundary, so its exit code alone does not prove the
    // tree is complete.
    let gitExit: string | undefined;
    let tarExit: string | undefined;
    const settle = () => {
      if (gitExit === undefined || tarExit === undefined) return;
      if (gitExit === "0" && tarExit === "0") return resume(Effect.void);
      // When tar fails first, git is only killed by the broken pipe: report tar.
      const tarFirst = tarExit !== "0" && (gitExit === "0" || gitExit === "SIGKILL" || gitExit === "SIGPIPE");
      const detail = tarFirst ? `tar exited ${tarExit}: ${tarErr.trim().slice(-500)}` : `git archive exited ${gitExit}: ${gitErr.trim().slice(-500)}`;
      resume(Effect.fail(new WorkspaceError({ operation: tarFirst ? "tar" : "git-archive", detail })));
    };
    git.on("close", (code, signal) => {
      gitExit = String(code ?? signal);
      settle();
    });
    tar.on("close", (code, signal) => {
      tarExit = String(code ?? signal);
      if (gitExit === undefined) stopGit();
      settle();
    });
    return Effect.sync(kill);
  });
});

const linkNodeModules = Effect.fn("TrainWorkspace.linkNodeModules")(function* (
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
) {
  yield* Effect.try({
    try: () => {
      for (const m of manifests.filter((p) => p.endsWith("package.json"))) {
        const sub = dirname(m) === "." ? "" : dirname(m);
        const target = join(deps.dir, sub, "node_modules");
        if (!existsSync(target)) continue;
        const dst = join(dir, sub, "node_modules");
        rmSync(dst, { recursive: true, force: true });
        if (sub === "") {
          // A real root node_modules of links: tools that write caches there (Vitest's .vite) write into the batch tree,
          // never into the shared, read-only install.
          mkdirSync(dst, { recursive: true });
          for (const entry of readdirSync(target)) symlinkSync(join(target, entry), join(dst, entry));
        } else {
          mkdirSync(dirname(dst), { recursive: true });
          symlinkSync(target, dst);
        }
      }
    },
    catch: (cause) => new WorkspaceError({ operation: "materialize.link", detail: "failed to link node_modules", cause }),
  });
});

/** Extract `tip` into `dir` and link every node_modules the deps install produced. */
export const materialize = Effect.fn("TrainWorkspace.materialize")(function* (
  mirrorDir: string,
  tip: string,
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
  env: Record<string, string | undefined>,
) {
  yield* Effect.try({
    try: () => {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
    },
    catch: (cause) => new WorkspaceError({ operation: "materialize.mkdir", detail: "failed to prepare work dir", cause }),
  });

  yield* extractArchive(mirrorDir, tip, dir, env);
  yield* linkNodeModules(dir, deps, manifests);
});

const BaseTreeState = Schema.Struct({
  sha: Schema.String,
});
const decodeBaseTreeState = Schema.decodeUnknownEffect(Schema.fromJsonString(BaseTreeState));

const MaterializeState = Schema.Struct({
  tip: Schema.String,
  depsDir: Schema.String,
  manifestsKey: Schema.String,
});
const decodeMaterializeState = Schema.decodeUnknownEffect(Schema.fromJsonString(MaterializeState));

const MAX_INCREMENTAL_FILES = 2000;
const ARCHIVE_PATH_CHUNK = 400;
const RAW_DIFF_META = /^:([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([AMDT])$/;

interface ParsedIncrementalDiff {
  readonly write: string[];
  readonly del: string[];
  /** Paths whose file type changed (e.g. file <-> symlink): removed before `tar -x` so extraction cannot collide. */
  readonly delBeforeWrite: string[];
}

function writeStateAtomic(statePath: string, data: unknown): void {
  const tmp = `${statePath}.tmp-${process.pid}`;
  mkdirSync(dirname(statePath), { recursive: true });
  writeFileSync(tmp, JSON.stringify(data));
  renameSync(tmp, statePath);
}

const readDiffRaw = Effect.fn("TrainWorkspace.readDiffRaw")(function* (
  mirrorDir: string,
  oldTip: string,
  newTip: string,
  env: Record<string, string | undefined>,
) {
  return yield* Effect.callback<string, WorkspaceError>((resume) => {
    const chunks: Buffer[] = [];
    let err = "";
    const child = spawn("git", ["-C", mirrorDir, "diff-tree", "-r", "-z", "--raw", "--no-renames", oldTip, newTip], {
      env: env as Record<string, string>,
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout.on("data", (b: Buffer) => chunks.push(b));
    child.stderr.on("data", (b: Buffer) => {
      err = (err + b.toString()).slice(-2000);
    });
    child.on("error", (cause) => resume(Effect.fail(new WorkspaceError({ operation: "git-diff-tree", detail: String(cause), cause }))));
    child.on("close", (code) => {
      if (code === 0) resume(Effect.succeed(Buffer.concat(chunks).toString("utf8")));
      else resume(Effect.fail(new WorkspaceError({ operation: "git-diff-tree", detail: `git diff-tree exited ${code}: ${err.trim().slice(-500)}` })));
    });
    return Effect.sync(() => { child.kill("SIGKILL"); });
  });
});

export function parseRawIncrementalDiff(raw: string): ParsedIncrementalDiff | undefined {
  const parsed = parseRawZ(raw);
  if (Result.isFailure(parsed)) return undefined;
  const write: string[] = [];
  const del: string[] = [];
  const delBeforeWrite: string[] = [];
  for (const { meta, path } of parsed.success) {
    if (!path || path.startsWith("/") || path === ".git" || path.startsWith(".git/") || path.split("/").includes("..")) {
      return undefined;
    }
    const m = RAW_DIFF_META.exec(meta);
    if (!m) return undefined;
    const [, oldMode, newMode, status] = m;
    // Submodule / gitlink transitions fall back to a full extraction.
    if (oldMode === "160000" || newMode === "160000") return undefined;
    if (status === "A" || status === "M") {
      write.push(path);
    } else if (status === "D") {
      del.push(path);
    } else if (status === "T") {
      delBeforeWrite.push(path);
      write.push(path);
    } else {
      return undefined;
    }
  }
  return write.length + del.length <= MAX_INCREMENTAL_FILES ? { write, del, delBeforeWrite } : undefined;
}

function pruneEmptyParents(rootDir: string, relPath: string): void {
  const root = resolve(rootDir);
  let cur = dirname(resolve(root, relPath));
  while (cur.startsWith(`${root}/`)) {
    try {
      rmdirSync(cur);
      cur = dirname(cur);
    } catch {
      break;
    }
  }
}

const applyDiffToDir = Effect.fn("TrainWorkspace.applyDiffToDir")(function* (
  mirrorDir: string,
  targetTip: string,
  dir: string,
  parsed: ParsedIncrementalDiff,
  env: Record<string, string | undefined>,
) {
  for (const p of parsed.del) {
    rmSync(join(dir, p), { recursive: true, force: true });
    pruneEmptyParents(dir, p);
  }
  for (const p of parsed.delBeforeWrite) {
    rmSync(join(dir, p), { recursive: true, force: true });
  }
  for (let i = 0; i < parsed.write.length; i += ARCHIVE_PATH_CHUNK) {
    const chunk = parsed.write.slice(i, i + ARCHIVE_PATH_CHUNK);
    yield* extractArchive(mirrorDir, targetTip, dir, env, chunk);
  }
  // Backdate newly extracted files by 5 s so validate's 2 s racy-mtime guard allows L1 hits on the next rebuild.
  const aged = new Date((yield* Clock.currentTimeMillis) - 5000);
  for (const p of parsed.write) {
    try {
      utimesSync(join(dir, p), aged, aged);
    } catch {
      // Symlinks or unusual entries simply miss L1 and hit L2.
    }
  }
});

/**
 * Maintain a persistent, node_modules-free `base/` tree at `baseSha`, synced incrementally from its previous SHA
 * via `git diff-tree -r -z --raw`. Clears `${baseDir}.state.json` before mutating so an interrupted or dirty `base/`
 * falls back cleanly to a full archive extract.
 */
export const syncBaseTree = Effect.fn("TrainWorkspace.syncBaseTree")(function* (
  mirrorDir: string,
  baseSha: string,
  baseDir: string,
  env: Record<string, string | undefined>,
) {
  const statePath = `${baseDir}.state.json`;
  const prev = existsSync(baseDir) && existsSync(statePath)
    ? yield* Effect.try(() => readFileSync(statePath, "utf8")).pipe(
      Effect.flatMap(decodeBaseTreeState),
      Effect.catch(() => Effect.succeed(undefined)),
    )
    : undefined;

  if (prev) {
    if (prev.sha === baseSha) return { incremental: true, changed: 0 };
    const diffRaw = yield* readDiffRaw(mirrorDir, prev.sha, baseSha, env).pipe(
      Effect.catch(() => Effect.succeed(undefined)),
    );
    const parsed = diffRaw !== undefined ? parseRawIncrementalDiff(diffRaw) : undefined;
    if (parsed) {
      rmSync(statePath, { force: true });
      const applied = yield* applyDiffToDir(mirrorDir, baseSha, baseDir, parsed, env).pipe(
        Effect.as(true),
        Effect.catch(() => Effect.succeed(false)),
      );
      if (applied) {
        writeStateAtomic(statePath, { sha: baseSha });
        return { incremental: true, changed: parsed.write.length + parsed.del.length };
      }
    }
  }

  rmSync(statePath, { force: true });
  yield* Effect.try({
    try: () => {
      rmSync(baseDir, { recursive: true, force: true });
      mkdirSync(baseDir, { recursive: true });
    },
    catch: (cause) => new WorkspaceError({ operation: "syncBaseTree.mkdir", detail: "failed to prepare base dir", cause }),
  });
  yield* extractArchive(mirrorDir, baseSha, baseDir, env);
  writeStateAtomic(statePath, { sha: baseSha });
  return { incremental: false, changed: 0 };
});

/** Unprivileged CoW clone of a synced `base/` directory (`cp -a --reflink=auto`, never `mount -t overlay`). */
const copyTreeReflink = Effect.fn("TrainWorkspace.copyTreeReflink")(function* (
  srcDir: string,
  dstDir: string,
  env: Record<string, string | undefined>,
) {
  yield* Effect.try({
    try: () => {
      rmSync(dstDir, { recursive: true, force: true });
      mkdirSync(dirname(dstDir), { recursive: true });
    },
    catch: (cause) => new WorkspaceError({ operation: "copyTreeReflink.prep", detail: "failed to prepare target dir", cause }),
  });
  yield* runCommand(["cp", "-a", "--reflink=auto", srcDir, dstDir], dirname(dstDir), env);
});

/**
 * Materialize `tip` into `dir` by syncing the persistent `base/` tree to `baseSha`, cloning it via unprivileged CoW
 * (`cp -a --reflink=auto`), applying only the `baseSha..tip` delta via `git diff-tree -r -z --raw`, and linking
 * `node_modules`. Falls back cleanly to a full `materialize` if `base/` is unavailable, the clone fails, or the
 * delta cannot be applied incrementally.
 */
export const materializeFromBase = Effect.fn("TrainWorkspace.materializeFromBase")(function* (
  mirrorDir: string,
  baseSha: string,
  tip: string,
  baseDir: string,
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
  env: Record<string, string | undefined>,
) {
  const fast = yield* Effect.gen(function* () {
    const baseRes = yield* syncBaseTree(mirrorDir, baseSha, baseDir, env);
    let delta: ParsedIncrementalDiff | undefined;
    if (tip !== baseSha) {
      const diffRaw = yield* readDiffRaw(mirrorDir, baseSha, tip, env);
      delta = parseRawIncrementalDiff(diffRaw);
      if (!delta) return undefined;
    }
    yield* copyTreeReflink(baseDir, dir, env);
    if (delta && (delta.write.length > 0 || delta.del.length > 0)) {
      yield* applyDiffToDir(mirrorDir, tip, dir, delta, env);
    }
    yield* linkNodeModules(dir, deps, manifests);
    return {
      fromBase: true,
      baseIncremental: baseRes.incremental,
      changed: delta ? delta.write.length + delta.del.length : 0,
    };
  }).pipe(Effect.catch(() => Effect.succeed(undefined)));

  if (fast) return fast;
  yield* materialize(mirrorDir, tip, dir, deps, manifests, env);
  return { fromBase: false, baseIncremental: false, changed: 0 };
});

export interface MaterializeIncrementalOptions {
  /** Persistent base tree directory synced to `baseSha`; used as CoW fallback whenever `dir` must be recreated. */
  readonly baseDir?: string;
  readonly baseSha?: string;
}

/**
 * Incrementally update a persistent batch worktree `dir` from its previous materialized commit to `tip` using
 * `git diff-tree -r -z --raw`. Keeps inodes and mtimes stable for unchanged files so `validate`'s L1 SQLite stat
 * cache gets ~99.7% hits across batches and rebuilds. When `dir` is missing, dirty, its deps changed, or `prev.tip`
 * is no longer reachable, clones the persistent `base/` tree (`cp -a --reflink=auto`) + delta when provided, or
 * falls back cleanly to a full `materialize`.
 */
export const materializeIncremental = Effect.fn("TrainWorkspace.materializeIncremental")(function* (
  mirrorDir: string,
  tip: string,
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
  env: Record<string, string | undefined>,
  opts?: MaterializeIncrementalOptions,
) {
  const statePath = `${dir}.state.json`;
  const manifestsKey = [...manifests].sort().join("\n");
  const prev = existsSync(dir) && existsSync(statePath)
    ? yield* Effect.try(() => readFileSync(statePath, "utf8")).pipe(
      Effect.flatMap(decodeMaterializeState),
      Effect.catch(() => Effect.succeed(undefined)),
    )
    : undefined;

  const keepBaseWarm = () =>
    opts?.baseDir && opts.baseSha && existsSync(opts.baseDir)
      ? syncBaseTree(mirrorDir, opts.baseSha, opts.baseDir, env).pipe(Effect.ignore)
      : Effect.void;

  if (prev && prev.depsDir === deps.dir && prev.manifestsKey === manifestsKey) {
    if (prev.tip === tip) {
      yield* keepBaseWarm();
      return { incremental: true, changed: 0 };
    }
    const diffRaw = yield* readDiffRaw(mirrorDir, prev.tip, tip, env).pipe(
      Effect.catch(() => Effect.succeed(undefined)),
    );
    const parsed = diffRaw !== undefined ? parseRawIncrementalDiff(diffRaw) : undefined;
    if (parsed) {
      // Clear state before mutating so a partial update never looks valid to the next run.
      rmSync(statePath, { force: true });
      const applied = yield* applyDiffToDir(mirrorDir, tip, dir, parsed, env).pipe(
        Effect.as(true),
        Effect.catch(() => Effect.succeed(false)),
      );
      if (applied) {
        writeStateAtomic(statePath, { tip, depsDir: deps.dir, manifestsKey });
        yield* keepBaseWarm();
        return { incremental: true, changed: parsed.write.length + parsed.del.length };
      }
    }
  }

  rmSync(statePath, { force: true });
  if (opts?.baseDir && opts.baseSha) {
    const res = yield* materializeFromBase(mirrorDir, opts.baseSha, tip, opts.baseDir, dir, deps, manifests, env);
    writeStateAtomic(statePath, { tip, depsDir: deps.dir, manifestsKey });
    return { incremental: res.fromBase && res.baseIncremental, changed: res.changed };
  }

  yield* materialize(mirrorDir, tip, dir, deps, manifests, env);
  writeStateAtomic(statePath, { tip, depsDir: deps.dir, manifestsKey });
  return { incremental: false, changed: 0 };
});

export * as TrainWorkspace from "./workspace.ts";
