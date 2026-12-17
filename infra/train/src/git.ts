// Git plumbing on the bare mirror (ADR 5098). No working tree: merge commits are built with `merge-tree --write-tree`
// and `commit-tree`, so what is pushed is fixed before any check reads PR content.
import { execFile } from "node:child_process";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

export const OID = /^[0-9a-f]{40}$/;

export class GitCommandError extends Schema.TaggedError<GitCommandError>()(
  "TrainGit.CommandError",
  {
    command: Schema.String,
    code: Schema.Number,
    stderr: Schema.String,
  },
) {
  override get message() {
    return `git ${this.command} exited ${this.code}: ${this.stderr}`;
  }
}

export class GitParseError extends Schema.TaggedError<GitParseError>()(
  "TrainGit.ParseError",
  {
    operation: Schema.String,
    detail: Schema.String,
  },
) {}

export type GitError = GitCommandError | GitParseError;

export interface GitResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface GitRunOptions {
  readonly env?: Record<string, string>;
  readonly input?: string;
  readonly allowFail?: boolean;
  readonly timeoutMs?: number;
}

export const DEFAULT_GIT_TIMEOUT_MS = 180_000;

export interface Interface {
  readonly run: (args: readonly string[], opts?: GitRunOptions) => Effect.Effect<GitResult, GitCommandError>;
}

export class Service extends Context.Service<Service, Interface>()(
  "@shrincs/train/Git",
) {}

/** `git -C <dir>` with a clean, prompt-free environment. Fails on a non-zero exit unless `allowFail`. */
export function make(dir: string, baseEnv: Record<string, string | undefined> = process.env): Interface {
  const run = Effect.fn("TrainGit.run")(function* (args: readonly string[], opts: GitRunOptions = {}) {
    return yield* Effect.callback<GitResult, GitCommandError>((resume) => {
      const env = {
        ...baseEnv,
        GIT_TERMINAL_PROMPT: "0",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        LC_ALL: "C",
        ...opts.env,
      } as Record<string, string>;
      const timeout = opts.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS;
      const child = execFile(
        "git",
        ["-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
        { env, maxBuffer: 256 * 1024 * 1024, encoding: "utf8", timeout, killSignal: "SIGKILL" },
        (err, stdout, stderr) => {
        const code = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1) : 0;
        if (code !== 0 && !opts.allowFail) {
          resume(Effect.fail(new GitCommandError({
            command: args[0] ?? "git",
            code,
            stderr: stderr.trim().slice(0, 500),
          })));
        } else {
          resume(Effect.succeed({ code, stdout, stderr }));
        }
      });
      if (opts.input !== undefined) child.stdin?.end(opts.input);
      return Effect.sync(() => {
        child.kill("SIGKILL");
      });
    });
  });

  return Service.of({ run });
}

export const layer = (dir: string, baseEnv?: Record<string, string | undefined>) =>
  Layer.sync(Service, () => make(dir, baseEnv));

export const revParse = Effect.fn("TrainGit.revParse")(function* (rev: string) {
  const git = yield* Service;
  const r = yield* git.run(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
  const oid = r.stdout.trim();
  if (!OID.test(oid)) {
    return yield* new GitParseError({ operation: "revParse", detail: `not a commit: ${rev}` });
  }
  return oid;
});

/** Merged tree of `ours` and `theirs`, or `Option.none()` on a conflict (exit 1) or unrelated histories. */
export const mergeTree = Effect.fn("TrainGit.mergeTree")(function* (ours: string, theirs: string) {
  const git = yield* Service;
  const r = yield* git.run(["merge-tree", "--write-tree", "--no-messages", ours, theirs], { allowFail: true });
  if (r.code === 1 || (r.code !== 0 && /unrelated histories/i.test(r.stderr))) return Option.none<string>();
  if (r.code !== 0) {
    return yield* new GitCommandError({ command: "merge-tree", code: r.code, stderr: r.stderr.trim().slice(0, 500) });
  }
  const tree = r.stdout.split("\n")[0]?.trim() ?? "";
  if (!OID.test(tree)) {
    return yield* new GitParseError({ operation: "mergeTree", detail: "git merge-tree: no tree" });
  }
  return Option.some(tree);
});

export interface Identity {
  readonly name: string;
  readonly email: string;
  /** Fixed commit time (seconds since epoch), so a rebuilt batch has the same IDs. */
  readonly when: number;
}

/** `who` commits; `author` (default: `who`) is credited as the author. Both carry `who.when` so rebuilds are identical. */
export const commitTree = Effect.fn("TrainGit.commitTree")(function* (
  tree: string,
  parents: readonly string[],
  message: string,
  who: Identity,
  author?: { readonly name: string; readonly email: string },
) {
  const git = yield* Service;
  const date = `${who.when} +0000`;
  const a = author ?? who;
  const env = {
    GIT_AUTHOR_NAME: a.name,
    GIT_AUTHOR_EMAIL: a.email,
    GIT_AUTHOR_DATE: date,
    GIT_COMMITTER_NAME: who.name,
    GIT_COMMITTER_EMAIL: who.email,
    GIT_COMMITTER_DATE: date,
  };
  const r = yield* git.run(["commit-tree", tree, ...parents.flatMap((p) => ["-p", p]), "-F", "-"], { env, input: message });
  const oid = r.stdout.trim();
  if (!OID.test(oid)) {
    return yield* new GitParseError({ operation: "commitTree", detail: "git commit-tree: no commit" });
  }
  return oid;
});

export const diffRaw = Effect.fn("TrainGit.diffRaw")(function* (from: string, to: string) {
  const git = yield* Service;
  const r = yield* git.run(["diff", "--raw", "-z", "--no-renames", from, to]);
  return r.stdout;
});

export const isAncestor = Effect.fn("TrainGit.isAncestor")(function* (a: string, b: string) {
  const git = yield* Service;
  const r = yield* git.run(["merge-base", "--is-ancestor", a, b], { allowFail: true });
  return r.code === 0;
});

export * as TrainGit from "./git.ts";
