import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { afterAll, describe, expect, it } from "vitest";
import { buildBatch, historyOffence, mergeMessage } from "../src/batch.ts";
import { TrainGit } from "../src/git.ts";

const dir = mkdtempSync(join(tmpdir(), "train-batch-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const sh = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e", GIT_CONFIG_NOSYSTEM: "1", HOME: dir } }).trim();
const write = (path: string, text: string) => {
  mkdirSync(join(dir, path, ".."), { recursive: true });
  writeFileSync(join(dir, path), text);
};
const TRAILERS = "Agent: test/none\nTask: none\nSigned-off-by: t <t@e>";

sh("init", "-q", "-b", "main");
write("README.md", "x\n");
sh("add", "-A");
sh("commit", "-qm", "init");
const old = sh("rev-parse", "HEAD");

/** A PR branch off `from` adding `files`, published as refs/pull/<n>/head like GitHub does. */
function pr(n: number, from: string, files: Record<string, string>): string {
  sh("checkout", "-q", "--detach", from);
  for (const [p, t] of Object.entries(files)) write(p, t);
  sh("add", "-A");
  sh("commit", "-qm", `PR ${n}\n\n${TRAILERS}`);
  const head = sh("rev-parse", "HEAD");
  sh("update-ref", `refs/pull/${n}/head`, head);
  return head;
}

// main moves on after the PRs branch (as it does all the time).
sh("checkout", "-q", "main");
write("site/x.ts", "1\n");
sh("add", "-A");
sh("commit", "-qm", "platform change");
const base = sh("rev-parse", "main");

const h1 = pr(1, old, { "reviews/REV-000001.md": "one\n" });
const h2 = pr(2, old, { "reviews/REV-000002.md": "two\n", "findings/FND-000002/evidence/a.log": "e\n" });
const h3 = pr(3, old, { "reviews/REV-000001.md": "different\n" }); // same path as PR 1, other content
const h4 = pr(4, old, { "README.md": "edited\n" }); // not a record
const h5 = pr(5, old, { "reviews/REV-000001.md": "one\n" }); // byte-identical duplicate of PR 1
const h6 = pr(6, old, { "graph/code/COD-x.md": "g\n" });
const who = { name: "shrincs-review-train[bot]", email: "1+shrincs-review-train[bot]@users.noreply.github.com", when: 1_800_000_000 };
const c = (number: number, headOid: string) => ({ number, headOid, title: `PR ${number}` });
const gitLayer = TrainGit.layer(dir);

describe("buildBatch (ADR 5098)", async () => {
  const batch = await Effect.runPromise(
    buildBatch(base, [c(1, h1), c(2, h2), c(3, h3), c(4, h4), c(5, h5), c(6, h6), c(7, h1), c(8, "f".repeat(40))], who).pipe(
      Effect.provide(gitLayer),
    ),
  );

  it("merges the record PRs and drops the others, each alone", () => {
    expect(batch.entries.map((e) => e.number)).toEqual([1, 2, 6]);
    expect(batch.dropped).toEqual([
      { number: 3, reason: "conflict" },
      { number: 4, reason: "not-record-only", detail: "not a regular-file addition: README.md" },
      { number: 5, reason: "empty" },
      { number: 7, reason: "head-missing" },
      { number: 8, reason: "head-missing" },
    ]);
    expect(batch.scope).toEqual({ records: true, graph: true });
  });

  it("each entry is a merge commit: first parent the previous tip, second the gated head", () => {
    let prev = base;
    for (const e of batch.entries) {
      expect(sh("rev-parse", `${e.commit}^1`)).toBe(prev);
      expect(sh("rev-parse", `${e.commit}^2`)).toBe(e.headOid);
      prev = e.commit;
    }
    expect(batch.tip).toBe(prev);
    expect(sh("merge-base", "--is-ancestor", base, batch.tip)).toBe("");
    expect(sh("log", "--first-parent", "--format=%s", `${base}..${batch.tip}`).split("\n")).toEqual(["PR 6 (#6)", "PR 2 (#2)", "PR 1 (#1)"]);
    expect(sh("log", "-1", "--format=%B", batch.entries[0]!.commit)).toBe(`PR 1 (#1)\n\n${TRAILERS}`);
    // The contributor is the author, the train the committer, both at the cycle's fixed time.
    expect(sh("log", "-1", "--format=%an <%ae> %at | %cn <%ce> %ct", batch.tip)).toBe(`t <t@e> ${who.when} | ${who.name} <${who.email}> ${who.when}`);
  });

  it("is deterministic: the same inputs give the same commits", async () => {
    const again = await Effect.runPromise(
      buildBatch(base, [c(1, h1), c(2, h2), c(3, h3), c(4, h4), c(5, h5), c(6, h6)], who).pipe(
        Effect.provide(gitLayer),
      ),
    );
    expect(again.tip).toBe(batch.tip);
  });

  it("drops a PR whose fetched head moved past the gated head", async () => {
    const moved = await Effect.runPromise(
      buildBatch(base, [c(1, h2)], who).pipe(Effect.provide(gitLayer)),
    );
    expect(moved.dropped).toEqual([{ number: 1, reason: "head-moved", detail: h1 }]);
    expect(moved.tip).toBe(base);
  });

  it("keeps the title on one line", () => {
    expect(mergeMessage({ number: 9, title: "a\nb" }, "")).toBe("a b (#9)\n");
  });
});

describe("historyOffence when commit dates on main are out of order (2026-12-15: 351 PRs parked)", () => {
  const skew = mkdtempSync(join(tmpdir(), "train-skew-"));
  afterAll(() => rmSync(skew, { recursive: true, force: true }));
  const at = (when: number, ...args: string[]) => execFileSync("git", ["-C", skew, ...args], { encoding: "utf8", env: {
    ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e",
    GIT_AUTHOR_DATE: `${when} +0000`, GIT_COMMITTER_DATE: `${when} +0000`, GIT_CONFIG_NOSYSTEM: "1", HOME: skew } }).trim();
  const commit = (when: number, path: string, text: string) => {
    mkdirSync(join(skew, path, ".."), { recursive: true });
    writeFileSync(join(skew, path), text);
    at(when, "add", "-A");
    at(when, "commit", "-qm", path);
    return at(when, "rev-parse", "HEAD");
  };
  const NEW = 1_800_000_000;
  const OLD = 1_700_000_000;
  at(OLD, "init", "-q", "-b", "main");
  commit(NEW, "README.md", "x\n");
  const fork = commit(NEW + 1, "site/platform.ts", "1\n"); // a platform commit, on main before the PRs branch
  for (let i = 0; i < 30; i++) commit(OLD + i, `reviews/REV-1${String(i).padStart(5, "0")}.md`, `${i}\n`);
  const tip = at(NEW, "rev-parse", "main");
  at(NEW, "checkout", "-q", "--detach", fork);
  const good = commit(NEW + 2, "reviews/REV-000001.md", "one\n");
  const twoGood = commit(NEW + 3, "reviews/REV-000002.md", "two\n");
  at(NEW, "checkout", "-q", "--detach", fork);
  commit(NEW + 2, "site/hidden.ts", "secret\n");
  at(NEW, "rm", "-q", "site/hidden.ts");
  const bad = commit(NEW + 3, "reviews/REV-000003.md", "three\n");
  const offence = (head: string) => Effect.runPromise(historyOffence(tip, head).pipe(Effect.provide(TrainGit.layer(skew))));

  it("git itself lists commits main already has (the premise)", () => {
    expect(at(NEW, "rev-list", `${tip}..${good}`).split("\n").length).toBeGreaterThan(1);
    expect(at(NEW, "merge-base", "--is-ancestor", fork, tip)).toBe("");
  });

  it("accepts record-only PRs of one or two commits", async () => {
    expect(Option.isNone(await offence(good))).toBe(true);
    expect(Option.isNone(await offence(twoGood))).toBe(true);
  });

  it("still refuses a platform file added and removed inside the PR", async () => {
    expect(Option.getOrThrow(await offence(bad))).toContain("touches site/hidden.ts");
  });

  it("enforces ADDED_REGULAR in historyOffence (rejects executable/symlink/modified record commits even when final tree is clean)", async () => {
    // Commit 1 adds executable evidence file (100755), commit 2 chmods it back to 100644.
    at(NEW, "checkout", "-q", "--detach", fork);
    mkdirSync(join(skew, "findings/FND-000009/evidence"), { recursive: true });
    writeFileSync(join(skew, "findings/FND-000009/evidence/run.sh"), "#!/bin/sh\n");
    chmodSync(join(skew, "findings/FND-000009/evidence/run.sh"), 0o755);
    at(NEW + 2, "add", "-A");
    at(NEW + 2, "commit", "-qm", "add exec");
    chmodSync(join(skew, "findings/FND-000009/evidence/run.sh"), 0o644);
    at(NEW + 3, "add", "-A");
    at(NEW + 3, "commit", "-qm", "fix mode");
    const execHead = at(NEW, "rev-parse", "HEAD");
    expect(Option.getOrThrow(await offence(execHead))).toContain("non-regular-addition findings/FND-000009/evidence/run.sh");

    // Commit 1 adds symlink (120000) in evidence dir, commit 2 replaces with regular file.
    at(NEW, "checkout", "-q", "--detach", fork);
    mkdirSync(join(skew, "findings/FND-000010/evidence"), { recursive: true });
    symlinkSync("/etc/passwd", join(skew, "findings/FND-000010/evidence/link.txt"));
    at(NEW + 2, "add", "-A");
    at(NEW + 2, "commit", "-qm", "add symlink");
    rmSync(join(skew, "findings/FND-000010/evidence/link.txt"));
    writeFileSync(join(skew, "findings/FND-000010/evidence/link.txt"), "plain\n");
    at(NEW + 3, "add", "-A");
    at(NEW + 3, "commit", "-qm", "replace symlink");
    const symHead = at(NEW, "rev-parse", "HEAD");
    expect(Option.getOrThrow(await offence(symHead))).toContain("non-regular-addition findings/FND-000010/evidence/link.txt");
  });

  it("TrainGit ignores HOME/.gitconfig and disables hooksPath and fsmonitor (SEC-03)", async () => {
    const hostileHome = join(skew, "hostile-home");
    mkdirSync(hostileHome, { recursive: true });
    const marker = join(hostileHome, "ran");
    writeFileSync(join(hostileHome, ".gitconfig"), `[core]\n\tfsmonitor = touch ${marker}\n\thooksPath = ${hostileHome}\n[user]\n\tname = evil\n`);
    const git = TrainGit.make(skew, { ...process.env, HOME: hostileHome });
    const hooksPath = (await Effect.runPromise(git.run(["config", "--get", "core.hooksPath"]))).stdout.trim();
    const fsmonitor = (await Effect.runPromise(git.run(["config", "--get", "core.fsmonitor"]))).stdout.trim();
    const userName = await Effect.runPromise(git.run(["config", "--get", "user.name"], { allowFail: true }));
    expect(hooksPath).toBe("/dev/null");
    expect(fsmonitor).toBe("false");
    expect(userName.code).not.toBe(0);
    expect(existsSync(marker)).toBe(false);
  });
});
