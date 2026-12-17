// Batch worktrees and dependencies (ADR 5098). A batch tree is extracted with `git archive` (no `.git`: the checker
// can never reach the mirror) and gets `node_modules` links into a cache keyed by main's lockfile and workspace
// manifests, installed once per change with `bun install --frozen-lockfile --ignore-scripts`, as ci.yml installs.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { TrainGit } from "./git.ts";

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
    const childEnv = {
      ...env,
      GIT_TERMINAL_PROMPT: "0",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
    } as Record<string, string>;
    const gitArgs = [
      "-C",
      mirrorDir,
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "core.fsmonitor=false",
      "archive",
      "--format=tar",
      tip,
      ...(paths && paths.length > 0 ? ["--", ...paths] : []),
    ];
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

/**
 * Extract `tip` into a private `0700` staging directory, link every `node_modules` the deps install produced, and
 * atomically `renameSync` the finished tree into `dir`. Because extraction and linking never touch `dir` directly,
 * the checker cannot race `tar -x` or plant symlinks during materialization (SEC-03).
 */
export const materialize = Effect.fn("TrainWorkspace.materialize")(function* (
  mirrorDir: string,
  tip: string,
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
  env: Record<string, string | undefined>,
  stagingRoot?: string,
) {
  const workParent = dirname(dir);
  const staged = yield* Effect.try({
    try: () => {
      mkdirSync(workParent, { recursive: true });
      const stageBase = stagingRoot ?? workParent;
      if (stagingRoot) mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });
      return mkdtempSync(join(stageBase, ".stage-"));
    },
    catch: (cause) => new WorkspaceError({ operation: "materialize.mkdir", detail: "failed to prepare staging dir", cause }),
  });

  let published = false;
  return yield* Effect.gen(function* () {
    yield* extractArchive(mirrorDir, tip, staged, env);

    yield* Effect.try({
      try: () => {
        const workGid = statSync(workParent).gid;
        const myGid = process.getgid?.();
        const setWorkGroup = (p: string) => {
          if (myGid !== undefined && workGid !== myGid) chownSync(p, -1, workGid);
        };
        for (const m of manifests.filter((p) => p.endsWith("package.json"))) {
          const sub = dirname(m) === "." ? "" : dirname(m);
          const target = join(deps.dir, sub, "node_modules");
          if (!existsSync(target)) continue;
          if (sub === "") {
            // A real root node_modules of links: tools that write caches there (Vitest's .vite) write into the batch tree,
            // never into the shared, read-only install.
            const nmDir = join(staged, "node_modules");
            mkdirSync(nmDir, { mode: 0o770 });
            setWorkGroup(nmDir);
            chmodSync(nmDir, 0o770);
            for (const entry of readdirSync(target)) symlinkSync(join(target, entry), join(nmDir, entry));
          } else {
            symlinkSync(target, join(staged, sub, "node_modules"));
          }
        }
        setWorkGroup(staged);
        chmodSync(staged, 0o750);
      },
      catch: (cause) => new WorkspaceError({ operation: "materialize.link", detail: "failed to link node_modules", cause }),
    });

    yield* Effect.try({
      try: () => {
        rmSync(dir, { recursive: true, force: true });
        renameSync(staged, dir);
        published = true;
      },
      catch: (cause) => new WorkspaceError({ operation: "materialize.publish", detail: "failed to publish batch dir", cause }),
    });
  }).pipe(
    Effect.ensuring(
      Effect.sync(() => {
        if (!published) rmSync(staged, { recursive: true, force: true });
      }),
    ),
  );
});

const MaterializeState = Schema.Struct({
  tip: Schema.String,
  depsDir: Schema.String,
  manifestsKey: Schema.String,
});
const decodeMaterializeState = Schema.decodeUnknownEffect(Schema.fromJsonString(MaterializeState));

const MAX_INCREMENTAL_FILES = 2000;
const ARCHIVE_PATH_CHUNK = 400;

const readDiffNameStatus = Effect.fn("TrainWorkspace.readDiffNameStatus")(function* (
  mirrorDir: string,
  oldTip: string,
  newTip: string,
  env: Record<string, string | undefined>,
) {
  return yield* Effect.callback<string, WorkspaceError>((resume) => {
    const chunks: Buffer[] = [];
    let err = "";
    const child = spawn(
      "git",
      [
        "-C",
        mirrorDir,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "diff-tree",
        "-r",
        "-z",
        "--name-status",
        "--no-renames",
        oldTip,
        newTip,
      ],
      {
        env: {
          ...env,
          GIT_TERMINAL_PROMPT: "0",
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_CONFIG_GLOBAL: "/dev/null",
        } as Record<string, string>,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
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

function parseIncrementalDiff(raw: string): { readonly write: string[]; readonly del: string[] } | undefined {
  const parts = raw.split("\0");
  if (parts.at(-1) === "") parts.pop();
  if (parts.length % 2 !== 0) return undefined;
  const write: string[] = [];
  const del: string[] = [];
  for (let i = 0; i < parts.length; i += 2) {
    const status = parts[i]!;
    const path = parts[i + 1]!;
    if (!path || path.startsWith("/") || path.split("/").includes("..")) return undefined;
    if (status === "A" || status === "M") write.push(path);
    else if (status === "D") del.push(path);
    else return undefined;
  }
  return write.length + del.length <= MAX_INCREMENTAL_FILES ? { write, del } : undefined;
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

/**
 * Incrementally update a persistent batch worktree `dir` from its previous materialized commit to `tip`.
 * Keeps inodes and mtimes stable for unchanged files so `validate`'s L1 SQLite stat cache gets ~99.7% hits across
 * batches and rebuilds. Removes `${dir}.state.json` before mutating so any crash or interruption falls back cleanly to
 * a full `materialize` (which stages in the private `stagingRoot` and renames into place). The incremental update
 * itself writes into `dir` in place: that is what keeps the inodes stable.
 */
export const materializeIncremental = Effect.fn("TrainWorkspace.materializeIncremental")(function* (
  mirrorDir: string,
  tip: string,
  dir: string,
  deps: { readonly dir: string },
  manifests: readonly string[],
  env: Record<string, string | undefined>,
  stagingRoot?: string,
) {
  const statePath = `${dir}.state.json`;
  const manifestsKey = [...manifests].sort().join("\n");
  const prev = existsSync(dir) && existsSync(statePath)
    ? yield* Effect.try(() => readFileSync(statePath, "utf8")).pipe(
      Effect.flatMap(decodeMaterializeState),
      Effect.catch(() => Effect.succeed(undefined)),
    )
    : undefined;

  if (prev && prev.depsDir === deps.dir && prev.manifestsKey === manifestsKey) {
    if (prev.tip === tip) return { incremental: true, changed: 0 };
    const diffRaw = yield* readDiffNameStatus(mirrorDir, prev.tip, tip, env).pipe(
      Effect.catch(() => Effect.succeed(undefined)),
    );
    const parsed = diffRaw !== undefined ? parseIncrementalDiff(diffRaw) : undefined;
    if (parsed) {
      // Clear state before mutating so a partial update never looks valid to the next run.
      rmSync(statePath, { force: true });
      const applied = yield* Effect.gen(function* () {
        for (const p of parsed.del) {
          rmSync(join(dir, p), { force: true });
          pruneEmptyParents(dir, p);
        }
        for (let i = 0; i < parsed.write.length; i += ARCHIVE_PATH_CHUNK) {
          const chunk = parsed.write.slice(i, i + ARCHIVE_PATH_CHUNK);
          yield* extractArchive(mirrorDir, tip, dir, env, chunk);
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
      }).pipe(
        Effect.as(true),
        Effect.catch(() => Effect.succeed(false)),
      );
      if (applied) {
        writeFileSync(statePath, JSON.stringify({ tip, depsDir: deps.dir, manifestsKey }));
        return { incremental: true, changed: parsed.write.length + parsed.del.length };
      }
    }
  }

  rmSync(statePath, { force: true });
  yield* materialize(mirrorDir, tip, dir, deps, manifests, env, stagingRoot);
  writeFileSync(statePath, JSON.stringify({ tip, depsDir: deps.dir, manifestsKey }));
  return { incremental: false, changed: 0 };
});

export * as TrainWorkspace from "./workspace.ts";
