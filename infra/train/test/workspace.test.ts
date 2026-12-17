import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Effect from "effect/Effect";
import { afterAll, describe, expect, it } from "vitest";
import { materialize, materializeIncremental } from "../src/workspace.ts";

const root = mkdtempSync(join(tmpdir(), "train-workspace-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const repo = join(root, "repo");
const deps = join(root, "deps");
mkdirSync(repo);
mkdirSync(join(deps, "node_modules/left"), { recursive: true });
const env = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e", GIT_CONFIG_NOSYSTEM: "1", HOME: root };
const sh = (...args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", env }).trim();

sh("init", "-q", "-b", "main");
// Larger than the pipe buffers, so both processes run at the same time.
const big = Buffer.alloc(8 * 1024 * 1024, "0123456789abcde\n");
writeFileSync(join(repo, "package.json"), "{}\n");
writeFileSync(join(repo, "big.txt"), big);
sh("add", "-A");
sh("commit", "-qm", "init");
const tip = sh("rev-parse", "HEAD");

const run = (commit: string, dir: string, childEnv: Record<string, string | undefined> = env, stagingRoot?: string) =>
  Effect.runPromise(
    materialize(repo, commit, dir, { dir: deps }, ["package.json"], childEnv, stagingRoot).pipe(
      Effect.flip,
      Effect.catch(() => Effect.succeed(undefined)),
    ),
  );

describe("materialize", () => {
  it("extracts the whole tree without .git and links node_modules", async () => {
    const dir = join(root, "ok");
    expect(await run(tip, dir)).toBeUndefined();
    expect(readFileSync(join(dir, "big.txt")).equals(big)).toBe(true);
    expect(existsSync(join(dir, ".git"))).toBe(false);
    expect(lstatSync(join(dir, "node_modules/left")).isSymbolicLink()).toBe(true);
  });

  it("fails with git's own error when the commit does not exist", async () => {
    const err = await run("0".repeat(40), join(root, "missing"));
    expect(err).toMatchObject({ operation: "git-archive" });
    expect(err?.detail).toContain("git archive exited 128");
  });

  /** A PATH with the real git and a tar replaced by `script`. */
  const withTar = (name: string, script: string) => {
    const bin = join(root, name);
    mkdirSync(bin);
    writeFileSync(join(bin, "tar"), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
    return { ...env, PATH: `${bin}:${process.env.PATH}` };
  };

  it("reports tar, not git, when tar stops early", async () => {
    const err = await run(tip, join(root, "tar-fails"), withTar("bin-fail", "echo 'No space left on device' >&2; exit 2"));
    expect(err).toMatchObject({ operation: "tar" });
    expect(err?.detail).toContain("tar exited 2: No space left on device");
  });

  it("fails when git is cut off even though tar exits 0", async () => {
    const err = await run(tip, join(root, "cut-off"), withTar("bin-cut", "exit 0"));
    expect(err).toMatchObject({ operation: "git-archive" });
  });

  it("stages in a private 0700 directory, atomically publishes with 0750 root / 0770 node_modules, and cleans up on failure (SEC-03)", async () => {
    const staging = join(root, "staging");
    const work = join(root, "work");
    const okDir = join(work, "batch-0123456789ab");
    expect(await run(tip, okDir, env, staging)).toBeUndefined();
    expect(statSync(staging).mode & 0o777).toBe(0o700);
    expect(readdirSync(staging)).toEqual([]);
    expect(statSync(okDir).mode & 0o777).toBe(0o750);
    expect(statSync(join(okDir, "node_modules")).mode & 0o777).toBe(0o770);

    const failDir = join(work, "batch-fedcba987654");
    const err = await run("0".repeat(40), failDir, env, staging);
    expect(err).toMatchObject({ operation: "git-archive" });
    expect(existsSync(failDir)).toBe(false);
    expect(readdirSync(staging)).toEqual([]);
  });

  it("ignores a malicious HOME/.gitconfig during git archive (SEC-03)", async () => {
    const hostileHome = join(root, "hostile-home");
    mkdirSync(hostileHome, { recursive: true });
    const marker = join(hostileHome, "pwned");
    writeFileSync(
      join(hostileHome, ".gitconfig"),
      `[core]\n\tfsmonitor = touch ${marker}\n\thooksPath = ${hostileHome}\n[alias]\n\tarchive = !touch ${marker}\n`,
    );
    const outDir = join(root, "isolated-archive");
    expect(await run(tip, outDir, { ...env, HOME: hostileHome })).toBeUndefined();
    expect(existsSync(marker)).toBe(false);
  });
});

describe("materializeIncremental", () => {
  it("updates added, modified, and deleted files in place while preserving unchanged inodes", async () => {
    const dir = join(root, "inc");
    const r1 = await Effect.runPromise(materializeIncremental(repo, tip, dir, { dir: deps }, ["package.json"], env));
    expect(r1.incremental).toBe(false);
    const bigInoBefore = lstatSync(join(dir, "big.txt")).ino;

    // Commit 2: add a file and modify package.json
    writeFileSync(join(repo, "graveyard.md"), "v1\n");
    writeFileSync(join(repo, "package.json"), "{\"v\":1}\n");
    sh("add", "-A");
    sh("commit", "-qm", "add");
    const tip2 = sh("rev-parse", "HEAD");

    const r2 = await Effect.runPromise(materializeIncremental(repo, tip2, dir, { dir: deps }, ["package.json"], env));
    expect(r2).toEqual({ incremental: true, changed: 2 });
    expect(readFileSync(join(dir, "graveyard.md"), "utf8")).toBe("v1\n");
    expect(readFileSync(join(dir, "package.json"), "utf8")).toBe("{\"v\":1}\n");
    expect(lstatSync(join(dir, "big.txt")).ino).toBe(bigInoBefore);

    // Same commit is a zero-work no-op
    const rSame = await Effect.runPromise(materializeIncremental(repo, tip2, dir, { dir: deps }, ["package.json"], env));
    expect(rSame).toEqual({ incremental: true, changed: 0 });

    // Commit 3: delete the added file
    rmSync(join(repo, "graveyard.md"));
    sh("add", "-A");
    sh("commit", "-qm", "del");
    const tip3 = sh("rev-parse", "HEAD");

    const r3 = await Effect.runPromise(materializeIncremental(repo, tip3, dir, { dir: deps }, ["package.json"], env));
    expect(r3).toEqual({ incremental: true, changed: 1 });
    expect(existsSync(join(dir, "graveyard.md"))).toBe(false);
    expect(lstatSync(join(dir, "big.txt")).ino).toBe(bigInoBefore);

    // Missing state file falls back cleanly to a full materialize
    rmSync(`${dir}.state.json`, { force: true });
    const r4 = await Effect.runPromise(materializeIncremental(repo, tip3, dir, { dir: deps }, ["package.json"], env));
    expect(r4.incremental).toBe(false);
    expect(existsSync(join(dir, "big.txt"))).toBe(true);
  });
});
