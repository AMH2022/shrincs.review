// Record scope (ADR 5098): the same test `.github/workflows/ci.yml` runs on a merge group (`record-scope` step), over
// `git diff --raw -z --no-renames <base> <head>`. A diff qualifies only if it is nonempty and every change ADDS a
// regular, non-executable file at a record path; in a merge group, evidence files beside a finding count too.
// `infra/train/test/scope.test.ts` checks these patterns against the ones in ci.yml, so the two cannot drift.
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

/** `:000000 100644 0000… <blob> A`: a brand-new regular, non-executable file. */
export const ADDED_REGULAR = /^:000000 100644 0+ [0-9a-f]+ A$/;
export const GRAPH_PATH = /^graph\/code\/COD-[a-z0-9-]+\.md$/;
export const EVIDENCE_PATH = /^findings\/FND-[0-9]{6,}\/evidence\/[A-Za-z0-9_-][A-Za-z0-9._-]*(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$/;
export const RECORD_PATH = /^(graveyard\/GRV-[0-9]{6,}|reviews\/REV-[0-9]{6,}|findings\/coverage\/COV-(LSE-)?[0-9]{6,}|findings\/FND-[0-9]{6,}\/finding|findings\/FND-[0-9]{6,}\/reviews\/REV-[0-9]{6,})\.md$/;

export class ScopeParseError extends Schema.TaggedError<ScopeParseError>()(
  "TrainScope.ParseError",
  {
    message: Schema.String,
  },
) {}

export interface RawChange {
  readonly meta: string;
  readonly path: string;
}

export interface Scope {
  /** Every change is a record addition: the group runs `validate` + `seed`/`baseline-r1` only. */
  readonly records: boolean;
  /** At least one graph code node was added (ci.yml runs the graph seed test on PRs for these). */
  readonly graph: boolean;
  /** The first change that disqualified the diff, for logs. */
  readonly reason?: string;
}

/** Parses `git diff --raw -z --no-renames` output: NUL-separated `meta`, `path` pairs. */
export function parseRawZ(out: string): Result.Result<ReadonlyArray<RawChange>, ScopeParseError> {
  const parts = out.split("\0");
  if (parts.at(-1) === "") parts.pop();
  if (parts.length % 2 !== 0) {
    return Result.fail(new ScopeParseError({ message: "git diff --raw -z: odd field count" }));
  }
  const changes: RawChange[] = [];
  for (let i = 0; i < parts.length; i += 2) {
    changes.push({ meta: parts[i]!, path: parts[i + 1]! });
  }
  return Result.succeed(changes);
}

/** The merge-group classification of ci.yml (`GITHUB_EVENT_NAME == merge_group`). */
export function classify(changes: readonly RawChange[]): Scope {
  if (changes.length === 0) return { records: false, graph: false, reason: "empty diff" };
  let graph = false;
  for (const c of changes) {
    if (!ADDED_REGULAR.test(c.meta)) return { records: false, graph, reason: `not a regular-file addition: ${c.path}` };
    if (GRAPH_PATH.test(c.path)) graph = true;
    else if (EVIDENCE_PATH.test(c.path)) continue;
    else if (!RECORD_PATH.test(c.path)) return { records: false, graph, reason: `not a record path: ${c.path}` };
  }
  return { records: true, graph };
}

export * as TrainScope from "./scope.ts";
