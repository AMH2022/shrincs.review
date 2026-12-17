// The merge-train cycle end to end against a local bare repository standing in for GitHub (ADR 5098).
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Cause from "effect/Cause";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as References from "effect/References";
import * as Result from "effect/Result";
import { TestClock } from "effect/testing";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import type { Batch } from "../src/batch.ts";
import type { GqlPull } from "../src/candidates.ts";
import type { CheckOutcome } from "../src/checks.ts";
import { TrainGit } from "../src/git.ts";
import { GitHubHttpError, TrainGitHub, type GitHubError, type RateLimit } from "../src/github.ts";
import {
  CheckRunner,
  StateSink,
  Train,
  TrainConfigService,
  VerdictProvider,
  type TrainConfig,
  type VerdictDecision,
} from "../src/train.ts";

const root = mkdtempSync(join(tmpdir(), "train-cycle-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const ENV = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e", GIT_CONFIG_NOSYSTEM: "1", HOME: root };
const g = (dir: string, ...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: ENV }).trim();

let n = 0;
let remote: string;
let work: string;
let heads: Map<number, string>;

/** A fresh "GitHub": a bare repo with main and refs/pull/<n>/head for each PR (each adds one review record). */
function setup(prs: number[], extra: Record<number, Record<string, string>> = {}) {
  n++;
  remote = join(root, `remote-${n}.git`);
  work = join(root, `work-${n}`);
  const src = join(root, `src-${n}`);
  g(root, "init", "-q", "--bare", "-b", "main", remote);
  g(root, "init", "-q", "-b", "main", src);
  writeFileSync(join(src, "README.md"), "x\n");
  g(src, "add", "-A");
  g(src, "commit", "-qm", "init");
  const base = g(src, "rev-parse", "HEAD");
  heads = new Map();
  for (const p of prs) {
    g(src, "checkout", "-q", "--detach", base);
    const files = extra[p] ?? { [`reviews/REV-${String(p).padStart(6, "0")}.md`]: `review ${p}\n` };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(join(src, path, ".."), { recursive: true });
      writeFileSync(join(src, path), text);
    }
    g(src, "add", "-A");
    g(src, "commit", "-qm", `PR ${p}\n\nAgent: t/none\nTask: none\nSigned-off-by: t <t@e>`);
    heads.set(p, g(src, "rev-parse", "HEAD"));
    g(src, "push", "-q", remote, `HEAD:refs/pull/${p}/head`);
  }
  g(src, "push", "-q", remote, `${base}:refs/heads/main`);
  return base;
}

function pull(p: number, over: Partial<GqlPull> = {}): GqlPull {
  const head = heads.get(p)!;
  return {
    number: p, id: `PR_${p}`, isDraft: false, headRefName: `t/TASK-${p}/1`, headRefOid: head, baseRefName: "main", isCrossRepository: true, mergeable: "MERGEABLE",
    changedFiles: 1, isInMergeQueue: false, title: `PR ${p}`, updatedAt: "2026-12-14T10:00:00Z", labels: { nodes: [] }, files: null,
    commits: { nodes: [{ commit: { oid: head, checkSuites: { nodes: [
      { app: { slug: "shrincs-review-bot" }, checkRuns: { nodes: [{ databaseId: p * 10, name: "shrincs-gate", status: "COMPLETED", conclusion: "SUCCESS", externalId: `pr:${p}`, completedAt: `2026-12-14T10:00:${String(p).padStart(2, "0")}Z` }] } },
      { app: { slug: "github-actions" }, checkRuns: { nodes: [{ databaseId: p * 10 + 1, name: "record-pr", status: "COMPLETED", conclusion: "SUCCESS", externalId: null, completedAt: null }] } },
    ] } } }] },
    ...over,
  };
}

/** GraphQL by query shape: the open-PR scan, the per-number refresh and the hold query. */
function fakeGitHubLayer(
  pulls: () => GqlPull[],
  opts: {
    queueEntries?: () => number;
    enqueuedAt?: () => string;
    lastRate?: RateLimit;
    rest?: (path: string) => unknown;
    graphql?: (query: string) => unknown;
  } = {},
) {
  return Layer.succeed(
    TrainGitHub.Service,
    TrainGitHub.Service.of({
      graphql: <T>(query: string) =>
        Effect.sync(() => {
          if (opts.graphql) return opts.graphql(query) as T;
          if (query.includes("mergeQueue")) {
            const count = opts.queueEntries?.() ?? 0;
            return {
              repository: {
                mergeQueue: {
                  entries: {
                    totalCount: count,
                    nodes: count ? [{ enqueuedAt: opts.enqueuedAt?.() ?? new Date().toISOString() }] : [],
                  },
                },
              },
            } as T;
          }
          if (query.includes("pullRequests(states: OPEN")) {
            return { repository: { pullRequests: { pageInfo: { hasNextPage: false, endCursor: "" }, nodes: pulls() } } } as T;
          }
          const repo: Record<string, GqlPull> = {};
          for (const p of pulls()) if (query.includes(`p${p.number}: pullRequest`)) repo[`p${p.number}`] = { ...p, state: "OPEN" };
          return { repository: repo } as T;
        }),
      rest: <T>(path: string, restOpts?: { method?: string; body?: unknown }) =>
        Effect.suspend(() => {
          if (!opts.rest) throw new Error(`unexpected rest call: ${path}`);
          // An answer that is an Effect is the outcome itself (a typed GitHub failure in a test).
          const out = (opts.rest as (p: string, o?: { method?: string; body?: unknown }) => unknown)(path, restOpts);
          return (Effect.isEffect(out) ? out : Effect.succeed(out)) as Effect.Effect<T, GitHubError>;
        }),
      gitEnv: () => Effect.succeed({}),
      stats: () => Effect.succeed({ spent: 0, lastRate: opts.lastRate, rateLimitWaits: 0, restCalls: 0 }),
    }),
  );
}

const states: [number, string][] = [];
const sinkLayer = Layer.succeed(
  StateSink,
  StateSink.of({
    report: () => Effect.void,
    prState: (pr, st) => Effect.sync(() => void states.push([pr, st])),
  }),
);
const passOutcome: CheckOutcome = { ok: true, steps: [{ name: "validate", ok: true, code: 0, ms: 1, tail: "" }] };
const passLayer = Layer.succeed(CheckRunner, CheckRunner.of({ run: () => Effect.succeed(passOutcome) }));
const allGreenLayer = Layer.succeed(
  VerdictProvider,
  VerdictProvider.of({
    evaluate: (prs) => Effect.succeed(new Map(prs.map((p) => [p.number, { conclusion: "success" as const, reasons: ["ok"] }]))),
  }),
);

const cfg = (mode: "dry-run" | "live", over: Partial<TrainConfig> = {}): TrainConfig => ({
  mode,
  owner: "o",
  name: "r",
  base: "main",
  mirrorDir: join(work, "mirror.git"),
  workDir: work,
  maxBatch: 100,
  remoteUrl: remote,
  identity: { name: "train[bot]", email: "train@e" },
  ...over,
});

function makeTrainLayer(
  config: TrainConfig,
  ghLayer: Layer.Layer<TrainGitHub.Service>,
  opts: {
    checks?: Layer.Layer<CheckRunner>;
    verdict?: Layer.Layer<VerdictProvider> | null;
  } = {},
) {
  const baseDeps = Layer.mergeAll(
    Layer.succeed(TrainConfigService, config),
    TrainGit.layer(config.mirrorDir),
    ghLayer,
    opts.checks ?? passLayer,
    sinkLayer,
  );
  const fullDeps = opts.verdict === null
    ? baseDeps
    : Layer.mergeAll(baseDeps, opts.verdict ?? allGreenLayer);
  return Train.layer.pipe(Layer.provide(fullDeps));
}

beforeEach(() => void (states.length = 0));

describe("Train.cycle (ADR 5098)", () => {
  it("with holdForQueue it holds while GitHub's queue has entries", async () => {
    const base = setup([1, 2]);
    const layer = makeTrainLayer(cfg("live", { holdForQueue: true }), fakeGitHubLayer(() => [pull(1), pull(2)], { queueEntries: () => 3 }));
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.held).toBe("github-queue-has-3-entries");
    expect(r.batch).toBeUndefined();
    expect(g(remote, "rev-parse", "main")).toBe(base);
  });

  it("by default it pushes while GitHub's queue has entries, and yields once the head of that queue has waited too long", async () => {
    const base = setup([1, 2]);
    const startMs = Date.parse("2026-12-15T12:00:00Z");
    let enqueued = new Date(startMs - 5 * 60_000).toISOString();
    let open = [pull(1)];
    const layer = makeTrainLayer(
      cfg("live", { queueStarveMs: 20 * 60_000 }),
      fakeGitHubLayer(() => open, { queueEntries: () => 1, enqueuedAt: () => enqueued }),
    ).pipe(Layer.merge(TestClock.layer()));

    const { first, after, held } = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(startMs);
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const first = yield* t.cycle();
        const after = g(remote, "rev-parse", "main");
        // The same entry has now waited 25 minutes: the train yields to it.
        enqueued = new Date(startMs - 25 * 60_000).toISOString();
        open = [pull(2)];
        const held = yield* t.cycle();
        return { first, after, held };
      }).pipe(Effect.provide(layer)),
    );

    expect(first.held).toBeUndefined();
    expect(first.pushed).toMatchObject({ prs: [1], dryRun: false });
    expect(after).not.toBe(base);
    expect(held.held).toBe("github-queue-entry-waiting-25-min");
    expect(g(remote, "rev-parse", "main")).toBe(after);
  });

  it("dry-run builds and checks a batch but never pushes", async () => {
    const base = setup([1, 2]);
    const layer = makeTrainLayer(cfg("dry-run"), fakeGitHubLayer(() => [pull(1), pull(2)]));
    const { r1, r2 } = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const r1 = yield* t.cycle();
        const r2 = yield* t.cycle();
        return { r1, r2 };
      }).pipe(Effect.provide(layer)),
    );
    expect(r1.pushed).toMatchObject({ prs: [1, 2], dryRun: true });
    expect(g(remote, "rev-parse", "main")).toBe(base);
    expect(states).toEqual([[1, "would-merge"], [2, "would-merge"]]);
    // Already reported: not batched again while it stays open.
    expect(r2.candidates).toBe(0);
  });

  it("live pushes one merge commit per PR, a fast-forward of main, with each PR head as a parent", async () => {
    const base = setup([1, 2, 3]);
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2), pull(3)]));
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed).toMatchObject({ prs: [1, 2, 3], dryRun: false });
    const tip = g(remote, "rev-parse", "main");
    expect(tip).toBe(r.pushed!.tip);
    expect(g(remote, "rev-list", "--first-parent", "--count", `${base}..main`)).toBe("3");
    for (const p of [1, 2, 3]) expect(g(remote, "merge-base", "--is-ancestor", heads.get(p)!, "main")).toBe("");
    expect(g(remote, "log", "--first-parent", "--format=%s", `${base}..main`).split("\n")).toEqual(["PR 3 (#3)", "PR 2 (#2)", "PR 1 (#1)"]);
  });

  it("a PR the merge-group gate refuses is left out and the rest is rebuilt, re-checked and pushed in the same cycle", async () => {
    const base = setup([1, 2, 3]);
    const asked: number[][] = [];
    const verdictLayer = Layer.succeed(
      VerdictProvider,
      VerdictProvider.of({
        evaluate: (prs) =>
          Effect.sync(() => {
            asked.push(prs.map((p) => p.number));
            return new Map<number, VerdictDecision>(
              prs.map((p) => [
                p.number,
                p.number === 2
                  ? { conclusion: "failure", reasons: ["lease-invalid"] }
                  : { conclusion: "success", reasons: ["ok"] },
              ]),
            );
          }),
      }),
    );
    let checked = 0;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: () => Effect.sync(() => {
          checked++;
          return passOutcome;
        }),
      }),
    );
    const parkFile = join(work, "parked.json");
    const firstLayer = makeTrainLayer(cfg("live", { parkFile }), fakeGitHubLayer(() => [pull(1), pull(2), pull(3)]), {
      checks: checksLayer,
      verdict: verdictLayer,
    });
    const first = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(firstLayer)),
    );
    expect(first.pushed).toMatchObject({ prs: [1, 3], dryRun: false });
    expect(first.batch?.verdict).toEqual({ failed: [2], unavailable: [] });
    expect(first.batch?.dropped).toContainEqual({ number: 2, reason: "gate-failed", detail: "merge-group gate: lease-invalid" });
    expect(checked).toBe(2); // the first tree, then the rebuilt one
    expect(asked).toEqual([[1, 2, 3]]); // the verdict is not asked again for the PRs that passed
    // What reached main is the rebuilt tree: PR 2's head is not in it.
    expect(g(remote, "rev-list", "--first-parent", "--count", `${base}..main`)).toBe("2");
    expect(() => g(remote, "merge-base", "--is-ancestor", heads.get(2)!, "main")).toThrow();

    // A restart keeps PR 2 parked (same head and gate): it is not offered again.
    const secondLayer = makeTrainLayer(cfg("live", { parkFile }), fakeGitHubLayer(() => [pull(2)]), {
      checks: checksLayer,
      verdict: verdictLayer,
    });
    const second = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        return yield* t.cycle();
      }).pipe(Effect.provide(secondLayer)),
    );
    expect(second.candidates).toBe(0);
    expect(asked).toHaveLength(1);
  });

  it("when the gate refuses every PR nothing is pushed", async () => {
    const base = setup([1]);
    const verdictLayer = Layer.succeed(
      VerdictProvider,
      VerdictProvider.of({
        evaluate: (prs) => Effect.succeed(new Map(prs.map((p) => [p.number, { conclusion: "failure" as const, reasons: ["no-lease"] }]))),
      }),
    );
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1)]), { verdict: verdictLayer });
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed).toBeUndefined();
    expect(g(remote, "rev-parse", "main")).toBe(base);
  });

  it("a check failure that names a record drops that PR only, and the rest is checked again and pushed", async () => {
    setup([1, 2, 3]);
    let calls = 0;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) => Effect.sync(() => {
          calls++;
          return batch.entries.some((e) => e.number === 2)
            ? { ok: false, steps: [{ name: "validate" as const, ok: false, code: 1, ms: 1, tail: "error reviews/REV-000002.md: bad front matter; cite REV-000001\nflag  reviews/REV-000003.md: a warning" }] }
            : passOutcome;
        }),
      }),
    );
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2), pull(3)]), { checks: checksLayer });
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(calls).toBe(3); // the batch, PR 2 alone, the batch without it
    expect(r.batch?.dropped).toEqual([{ number: 2, reason: "checks-failed", detail: "bad front matter; cite REV-000001" }]);
    expect(r.batch?.failures).toEqual(["validate: error reviews/REV-000002.md: bad front matter; cite REV-000001"]);
    expect(r.pushed).toMatchObject({ prs: [1, 3] });
  });

  it("offers a PR parked as checks-failed by an earlier release again after a restart, and keeps the other reasons", async () => {
    setup([1, 2]);
    const parkFile = join(work, "parked.json");
    const refuse = Layer.succeed(
      VerdictProvider,
      VerdictProvider.of({
        evaluate: (prs) => Effect.succeed(new Map(prs.map((p) => [p.number, { conclusion: "failure" as const, reasons: ["no-lease"] }]))),
      }),
    );
    const run = (layer: ReturnType<typeof makeTrainLayer>) =>
      Effect.runPromise(
        Effect.gen(function* () {
          const t = yield* Train.Service;
          yield* t.ensureMirror();
          return yield* t.cycle();
        }).pipe(Effect.provide(layer)),
      );
    await run(makeTrainLayer(cfg("live", { parkFile }), fakeGitHubLayer(() => [pull(1), pull(2)]), { verdict: refuse }));
    const rows = JSON.parse(readFileSync(parkFile, "utf8")) as { n: number; key: string; why: string }[];
    expect(rows.map((r) => r.n).sort()).toEqual([1, 2]);
    writeFileSync(parkFile, JSON.stringify(rows.map((r) => (r.n === 1 ? { ...r, why: "checks-failed" } : r))));
    const r = await run(makeTrainLayer(cfg("live", { parkFile }), fakeGitHubLayer(() => [pull(1), pull(2)])));
    expect(r.pushed?.prs).toEqual([1]);
  });

  it("a PR whose ref GitHub does not serve is left out, and the rest is pushed", async () => {
    setup([1, 2, 3, 4]);
    for (const p of [2, 4]) g(remote, "update-ref", "-d", `refs/pull/${p}/head`);
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2), pull(3), pull(4)])))),
    );
    expect(r.pushed?.prs).toEqual([1, 3]);
    expect(r.batch?.dropped).toEqual([{ number: 2, reason: "head-missing" }, { number: 4, reason: "head-missing" }]);
  });

  it("offers a PR the checks refused again after an hour, behind the PRs not tried yet", async () => {
    setup([1, 2]);
    let refuse = true;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: () => Effect.sync(() => (refuse ? { ok: false, steps: [{ name: "validate" as const, ok: false, code: 1, ms: 1, tail: "error reviews/REV-000001.md: bad" }] } : passOutcome)),
      }),
    );
    const prs = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(Date.now());
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const first = yield* t.cycle();
        refuse = false;
        yield* TestClock.adjust(Duration.minutes(61));
        const second = yield* t.cycle();
        const third = yield* t.cycle();
        return [first.pushed?.prs, second.pushed?.prs, third.pushed?.prs];
      }).pipe(
        Effect.provide(
          makeTrainLayer(cfg("live", { maxBatch: 1 }), fakeGitHubLayer(() => [pull(1), pull(2)]), { checks: checksLayer }).pipe(
            Layer.merge(TestClock.layer()),
          ),
        ),
      ),
    );
    expect(prs).toEqual([undefined, [2], [1]]);
  });

  it("never pushes a head that moved after the batch was built", async () => {
    const base = setup([1]);
    let moved = false;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: () => Effect.sync(() => {
          moved = true;
          return passOutcome;
        }),
      }),
    );
    const layer = makeTrainLayer(
      cfg("live"),
      fakeGitHubLayer(() => [moved ? pull(1, { headRefOid: "f".repeat(40) }) : pull(1)]),
      { checks: checksLayer },
    );
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed).toBeUndefined();
    expect(r.batch?.dropped).toContainEqual({ number: 1, reason: "head-moved", detail: "changed before the push" });
    expect(g(remote, "rev-parse", "main")).toBe(base);
  });

  it("a head that moves after the build is left out and the rest is rebuilt, checked again and pushed in the same cycle", async () => {
    const base = setup([1, 2, 3]);
    let moved = false;
    let checked = 0;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: () => Effect.sync(() => {
          checked++;
          moved = true;
          return passOutcome;
        }),
      }),
    );
    const layer = makeTrainLayer(
      cfg("live"),
      fakeGitHubLayer(() => [pull(1), moved ? pull(2, { headRefOid: "f".repeat(40) }) : pull(2), pull(3)]),
      { checks: checksLayer },
    );
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed).toMatchObject({ prs: [1, 3], dryRun: false });
    expect(r.batch?.dropped).toContainEqual({ number: 2, reason: "head-moved", detail: "changed before the push" });
    expect(r.batch?.rebuilds).toBe(1);
    expect(checked).toBe(2); // the pushed tree is one the checks passed
    expect(g(remote, "rev-list", "--first-parent", "--count", `${base}..main`)).toBe("2");
    expect(() => g(remote, "merge-base", "--is-ancestor", heads.get(2)!, "main")).toThrow();
  });

  it("two live cycles in a row: pushed PRs are not rebuilt while GitHub still shows them open, new ones are", async () => {
    setup([1, 2, 3]);
    let open = [1, 2];
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => open.map((p) => pull(p)))).pipe(
      Layer.merge(TestClock.layer()),
    );

    const { first, second, third } = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(Date.parse("2026-12-14T12:00:00Z"));
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const first = yield* t.cycle();
        yield* TestClock.adjust(Duration.seconds(30));
        open = [1, 2, 3]; // 1 and 2 not yet closed by GitHub's push processing; 3 is new
        const second = yield* t.cycle();
        yield* TestClock.adjust(Duration.minutes(11));
        open = [1, 2, 3]; // still open ten minutes later: reported
        const third = yield* t.cycle();
        return { first, second, third };
      }).pipe(Effect.provide(layer)),
    );

    expect(first.pushed?.prs).toEqual([1, 2]);
    expect(second.pushed?.prs).toEqual([3]);
    expect(second.batch?.dropped ?? []).toEqual([]);
    expect(third.unconfirmed?.sort()).toEqual([1, 2, 3]);
    expect(third.candidates).toBe(0);
  });

  it("a poison PR the checks fail without naming it is bisected down and parked; the others still merge", async () => {
    setup([1, 2, 3, 4]);
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) => Effect.sync(() => {
          const bad = batch.entries.some((e) => e.number === 3);
          return { ok: !bad, steps: [{ name: "validate" as const, ok: !bad, code: bad ? 1 : 0, ms: 1, tail: bad ? "TypeError: something broke" : "" }] };
        }),
      }),
    );
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2), pull(3), pull(4)]), { checks: checksLayer });
    const { merged, final } = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const merged: number[] = [];
        for (let i = 0; i < 4; i++) merged.push(...((yield* t.cycle()).pushed?.prs ?? []));
        const final = yield* t.cycle();
        return { merged, final };
      }).pipe(Effect.provide(layer)),
    );
    expect(merged.sort()).toEqual([1, 2, 4]);
    expect(final.candidates).toBe(0); // 3 stays parked until its head or gate changes
  });

  it("re-reads PRs that wait on a check: a PR that turns green without a new updatedAt is picked up", async () => {
    setup([1]);
    let green = false;
    const withoutRecordPr = (): GqlPull => {
      const p = pull(1);
      return {
        ...p,
        commits: {
          nodes: [{
            commit: {
              ...p.commits.nodes[0]!.commit,
              checkSuites: {
                nodes: p.commits.nodes[0]!.commit.checkSuites.nodes.filter((s) => s?.app?.slug !== "github-actions"),
              },
            },
          }],
        },
      };
    };
    let scans = 0;
    const ghLayer = fakeGitHubLayer(() => [], {
      graphql: (query: string) => {
        if (query.includes("mergeQueue")) return { repository: { mergeQueue: { entries: { totalCount: 0 } } } };
        if (query.includes("pullRequests(states: OPEN")) {
          scans++;
          return { repository: { pullRequests: { pageInfo: { hasNextPage: false, endCursor: "" }, nodes: scans === 1 ? [withoutRecordPr()] : [] } } };
        }
        return { repository: { p1: { ...(green ? pull(1) : withoutRecordPr()), state: "OPEN" } } };
      },
    });
    const layer = makeTrainLayer(cfg("live"), ghLayer).pipe(Layer.merge(TestClock.layer()));

    const { r1, r2, r3 } = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(Date.parse("2026-12-14T12:00:00Z"));
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const r1 = yield* t.cycle();
        green = true;
        yield* TestClock.adjust(Duration.seconds(60));
        const r2 = yield* t.cycle();
        yield* TestClock.adjust(Duration.minutes(5));
        const r3 = yield* t.cycle();
        return { r1, r2, r3 };
      }).pipe(Effect.provide(layer)),
    );

    expect(r1.candidates).toBe(0);
    expect(r2.candidates).toBe(0); // within 5 minutes: not re-read yet
    expect(r3.pushed?.prs).toEqual([1]);
  });

  it("caps PRs per hour", async () => {
    setup([1, 2, 3]);
    const layer = makeTrainLayer(cfg("dry-run", { maxPerHour: 2 }), fakeGitHubLayer(() => [pull(1), pull(2), pull(3)])).pipe(
      Layer.merge(TestClock.layer()),
    );

    const { r1, r2, r3 } = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(Date.parse("2026-12-14T12:00:00Z"));
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const r1 = yield* t.cycle();
        yield* TestClock.adjust(Duration.minutes(10));
        const r2 = yield* t.cycle();
        yield* TestClock.adjust(Duration.minutes(51));
        const r3 = yield* t.cycle();
        return { r1, r2, r3 };
      }).pipe(Effect.provide(layer)),
    );

    expect(r1.pushed?.prs).toEqual([1, 2]);
    expect(r2.candidates).toBe(0);
    expect(r3.pushed?.prs).toEqual([3]);
  });

  it("with a token that cannot see the gate's App (the queue App), confirms the gate over REST before batching", async () => {
    setup([1, 2]);
    const hidden = (p: number): GqlPull => {
      const x = pull(p);
      return {
        ...x,
        commits: {
          nodes: [{
            commit: {
              ...x.commits.nodes[0]!.commit,
              checkSuites: {
                nodes: x.commits.nodes[0]!.commit.checkSuites.nodes.map((s, idx) => (idx === 0 ? { ...s!, app: null } : s)),
              },
            },
          }],
        },
      };
    };
    const asked: string[] = [];
    const ghLayer = fakeGitHubLayer(() => [hidden(1), hidden(2)], {
      rest: (path: string) => {
        asked.push(path);
        const sha = /commits\/([0-9a-f]{40})\//.exec(path)![1]!;
        const num = sha === heads.get(1) ? 1 : 2;
        return {
          check_runs: num === 1
            ? [{ id: 10, status: "completed", conclusion: "success", external_id: "pr:1", app: { slug: "shrincs-review-bot" } }]
            : [
              { id: 20, status: "completed", conclusion: "success", external_id: "pr:2", app: { slug: "shrincs-review-bot" } },
              { id: 21, status: "completed", conclusion: "success", external_id: "pr:2", app: { slug: "impostor" } },
            ],
        };
      },
    });
    const layer = makeTrainLayer(cfg("live"), ghLayer);

    const { r1, r2, askedAfterFirst } = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const r1 = yield* t.cycle();
        const askedAfterFirst = [...asked];
        asked.length = 0;
        const r2 = yield* t.cycle();
        return { r1, r2, askedAfterFirst };
      }).pipe(Effect.provide(layer)),
    );

    expect(r1.pushed?.prs).toEqual([1]);
    expect(r1.gateRejected).toEqual([2]);
    expect(askedAfterFirst.every((p) => p.includes("check_name=shrincs-gate"))).toBe(true);
    // Confirmed once per head and gate; PR 2 stays parked.
    expect(r2.candidates).toBe(0);
    expect(asked).toEqual([]);
  });

  it("holds without scanning while the GraphQL budget is below the floor", async () => {
    setup([1]);
    const ghLayer = fakeGitHubLayer(() => [pull(1)], {
      lastRate: { cost: 1, remaining: 2000, resetAt: "2999-01-01T00:00:00Z" },
    });
    const layer = makeTrainLayer(cfg("live", { minGraphqlRemaining: 3000 }), ghLayer);
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.held).toBe("graphql-budget-low-2000");
    expect(r.candidates).toBe(0);
  });

  it("remembers when the last complete scan started, but not a held cycle's or a scan cut short by the budget floor", async () => {
    setup([1]);
    const startMs = Date.parse("2026-12-15T12:00:00Z");
    let rate: RateLimit | undefined;
    let morePages = false;
    const ghLayer = fakeGitHubLayer(() => [pull(1)], {
      get lastRate() {
        return rate;
      },
      graphql: (query) =>
        query.includes("pullRequests(states: OPEN")
          ? { repository: { pullRequests: { pageInfo: { hasNextPage: morePages, endCursor: "c" }, nodes: [pull(1)] } } }
          : { repository: { mergeQueue: null } },
    });
    const layer = makeTrainLayer(cfg("dry-run", { minGraphqlRemaining: 3000 }), ghLayer).pipe(Layer.merge(TestClock.layer()));
    const seen = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        const seen: number[] = [yield* t.lastScanAt()];
        yield* TestClock.setTime(startMs);
        rate = { cost: 1, remaining: 2000, resetAt: "2999-01-01T00:00:00Z" };
        yield* t.cycle(); // held: no scan
        seen.push(yield* t.lastScanAt());
        rate = { cost: 1, remaining: 2000, resetAt: "2000-01-01T00:00:00Z" };
        morePages = true;
        yield* t.cycle(); // the scan stops at the floor after one page
        seen.push(yield* t.lastScanAt());
        rate = undefined;
        morePages = false;
        yield* TestClock.setTime(startMs + 60_000);
        yield* t.cycle();
        seen.push(yield* t.lastScanAt());
        return seen;
      }).pipe(Effect.provide(layer)),
    );
    expect(seen).toEqual([0, 0, 0, startMs + 60_000]);
  });

  it("refuses live mode without the hygiene verdict", async () => {
    setup([]);
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => []), { verdict: null });
    const exit = await Effect.runPromiseExit(
      Effect.gen(function* () {
        yield* Train.Service;
      }).pipe(Effect.provide(layer)),
    );
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const err = Cause.findError(exit.cause);
      expect(Result.isSuccess(err)).toBe(true);
      if (Result.isSuccess(err)) {
        expect(err.success).toMatchObject({ _tag: "Train.ConfigError" });
      }
    }
  });

  it("does not drop or close a PR that a batch failure names but that passes alone (another PR caused the clash)", async () => {
    setup([1, 2]);
    const restCalls: string[] = [];
    const ghLayer = fakeGitHubLayer(() => [pull(1), pull(2)], {
      rest: ((path: string) => {
        restCalls.push(path);
        return {};
      }) as unknown as (path: string) => unknown,
    });
    // A cross-record rule: the two PRs fail only together, and the error names PR 2's record.
    const checkLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) =>
          Effect.succeed(
            batch.entries.length > 1
              ? { ok: false, steps: [{ name: "validate", ok: false, code: 1, ms: 1, tail: "error reviews/REV-000002.md: [follow-up.duplicate] duplicates another record" }] }
              : passOutcome,
          ),
      }),
    );
    const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { checks: checkLayer });
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.batch?.dropped).toEqual([]);
    expect(r.pushed?.prs).toEqual([1]);
    expect(restCalls.filter((p) => p.startsWith("/repos/o/r/pulls/2"))).toEqual([]);
  });
  it("auto-closes PRs dropped for checks-failed with structured feedback when closeDropped is enabled, without closing transient head-missing drops", async () => {
    setup([1, 2]);
    const restCalls: { path: string; method?: string; body?: unknown }[] = [];
    const ghLayer = fakeGitHubLayer(() => [pull(1), pull(2)], {
      rest: ((path: string, restOpts?: { method?: string; body?: unknown }) => {
        restCalls.push({ path, method: restOpts?.method, body: restOpts?.body });
        return {};
      }) as unknown as (path: string) => unknown,
    });
    const checkLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) =>
          Effect.succeed(
            batch.entries.some((e) => e.number === 1)
              ? { ok: false, steps: [{ name: "validate", ok: false, code: 1, ms: 1, tail: "error reviews/REV-000001.md: [schema.missing] missing field" }] }
              : passOutcome,
          ),
      }),
    );
    const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { checks: checkLayer });
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed?.prs).toEqual([2]);
    expect(r.batch?.dropped).toContainEqual(expect.objectContaining({ number: 1, reason: "checks-failed" }));
    expect(restCalls).toEqual([
      expect.objectContaining({ path: "/repos/o/r/pulls/1/reviews", method: "POST" }),
      expect.objectContaining({ path: "/repos/o/r/pulls/1", method: "PATCH", body: { state: "closed" } }),
    ]);
  });

  describe("a failed close of a dropped PR", () => {
    const failPr1 = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) =>
          Effect.succeed(
            batch.entries.some((e) => e.number === 1)
              ? { ok: false, steps: [{ name: "validate", ok: false, code: 1, ms: 1, tail: "error reviews/REV-000001.md: [schema.missing] missing field" }] }
              : passOutcome,
          ),
      }),
    );

    /** Two cycles; the first `failures` answers to `step` fail with a 502. Returns the REST calls and the log lines. */
    const twoCycles = async (step: "POST" | "PATCH", failures = 1, firstHead = true) => {
      setup([1, 2]);
      const calls: string[] = [];
      let left = failures;
      let open = [pull(1), pull(2)];
      const ghLayer = fakeGitHubLayer(() => open, {
        rest: ((path: string, o?: { method?: string }) => {
          calls.push(`${o?.method} ${path}`);
          if (o?.method === step && left > 0) {
            left--;
            return Effect.fail(new GitHubHttpError({ status: 502, path, message: "HTTP 502" }));
          }
          return {};
        }) as unknown as (path: string) => unknown,
      });
      const logs: Record<string, unknown>[] = [];
      const capture = Logger.make(({ message, fiber }) => {
        const msg = Array.isArray(message) ? message.join(" ") : String(message);
        logs.push({ msg, ...fiber.getRef(References.CurrentLogAnnotations) });
      });
      const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { checks: failPr1 });
      await Effect.runPromise(
        Effect.gen(function* () {
          const t = yield* Train.Service;
          yield* t.ensureMirror();
          yield* t.cycle();
          // The author pushed a fix before the next cycle: PR 1 now has another head.
          if (!firstHead) open = [pull(1, { headRefOid: "f".repeat(40), updatedAt: "2026-12-14T11:00:00Z" }), pull(2)];
          yield* t.cycle();
        }).pipe(Effect.provide(Layer.mergeAll(layer, Logger.layer([capture])))),
      );
      return { calls: calls.filter((c) => c.includes("/pulls/1")), logs: logs.filter((l) => l.msg === "train.close-dropped-failed") };
    };

    it("is logged and sent again on the next cycle, without posting the comment twice", async () => {
      const { calls, logs } = await twoCycles("PATCH");
      expect(calls).toEqual([
        "POST /repos/o/r/pulls/1/reviews",
        "PATCH /repos/o/r/pulls/1",
        "PATCH /repos/o/r/pulls/1",
      ]);
      expect(logs).toEqual([
        expect.objectContaining({ pr: 1, step: "close", error: "TrainGitHub.HttpError", status: 502, attempt: 1, final: false }),
      ]);
    });

    it("still closes when the comment fails, and posts the comment on the next cycle", async () => {
      const { calls, logs } = await twoCycles("POST");
      expect(calls).toEqual([
        "POST /repos/o/r/pulls/1/reviews",
        "PATCH /repos/o/r/pulls/1",
        "POST /repos/o/r/pulls/1/reviews",
      ]);
      expect(logs).toEqual([expect.objectContaining({ pr: 1, step: "comment", status: 502 })]);
    });

    it("is not sent again once the author has pushed a new head", async () => {
      const { calls } = await twoCycles("PATCH", 1, false);
      expect(calls).toEqual(["POST /repos/o/r/pulls/1/reviews", "PATCH /repos/o/r/pulls/1"]);
    });
  });

  it("defers intra-batch follow-up.duplicate collisions without a solo checks.run", async () => {
    setup([1, 2]);
    let calls = 0;
    const checksLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) => Effect.sync(() => {
          calls++;
          if (batch.entries.length === 2) {
            return {
              ok: false,
              steps: [{
                name: "validate" as const,
                ok: false,
                code: 1,
                ms: 1,
                tail: "error reviews/REV-000002.md: [follow-up.duplicate] follow_ups[0] (LEAD-auto-REV-000002-1) duplicates LEAD-auto-REV-000001-1; link to it in your notes instead",
              }],
            };
          }
          return passOutcome;
        }),
      }),
    );
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2)]), { checks: checksLayer });
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed?.prs).toEqual([1]);
    expect(r.batch?.dropped).toEqual([]);
    // Only 2 checks.run calls (initial 2-PR batch + rebuilt 1-PR batch); no solo recheck of PR 2.
    expect(calls).toBe(2);
  });

  describe("SEC-05 non-fast-forward push replay re-verifies freshness and train.verdict", () => {
    /** Push an external commit directly onto `remote`'s `main`, forcing the train's next push to get non-fast-forward. */
    function advanceRemoteMain(files: Record<string, string>) {
      const adv = join(root, `adv-${++n}`);
      g(root, "clone", "-q", remote, adv);
      for (const [path, text] of Object.entries(files)) {
        mkdirSync(join(adv, path, ".."), { recursive: true });
        writeFileSync(join(adv, path), text);
      }
      g(adv, "add", "-A");
      g(adv, "commit", "-qm", "concurrent main push");
      g(adv, "push", "-q", "origin", "main");
      return g(remote, "rev-parse", "main");
    }

    it("re-runs refresh on NFF replay, drops a PR that moved/closed during replay, re-runs verdict, and pushes only the surviving PR", async () => {
      setup([1, 2]);
      let pr2Moved = false;
      const verdictCalls: number[][] = [];
      let mainAdvanced = false;
      const verdictLayer = Layer.succeed(
        VerdictProvider,
        VerdictProvider.of({
          evaluate: (prs) =>
            Effect.sync(() => {
              verdictCalls.push(prs.map((p) => p.number));
              if (!mainAdvanced) {
                mainAdvanced = true;
                advanceRemoteMain({ "site/other.ts": "moved\n" });
                pr2Moved = true;
              }
              return new Map<number, VerdictDecision>(prs.map((p) => [p.number, { conclusion: "success", reasons: ["ok"] }]));
            }),
        }),
      );
      const ghLayer = fakeGitHubLayer(() => [
        pull(1),
        pr2Moved ? pull(2, { headRefOid: "e".repeat(40) }) : pull(2),
      ]);
      const layer = makeTrainLayer(cfg("live"), ghLayer, { verdict: verdictLayer });
      const r = await Effect.runPromise(
        Effect.gen(function* () {
          const t = yield* Train.Service;
          yield* t.ensureMirror();
          return yield* t.cycle();
        }).pipe(Effect.provide(layer)),
      );
      expect(r.pushed).toMatchObject({ prs: [1], dryRun: false });
      expect(r.batch?.dropped).toContainEqual({ number: 2, reason: "head-moved", detail: "changed during push replay" });
      expect(states).toContainEqual([2, "dropped"]);
      expect(states).toContainEqual([1, "merged"]);
      // Verdict was evaluated once before initial push ([1, 2]) AND again on replay for the surviving PR ([1]).
      expect(verdictCalls).toEqual([[1, 2], [1]]);
      expect(() => g(remote, "merge-base", "--is-ancestor", heads.get(2)!, "main")).toThrow();
      expect(g(remote, "merge-base", "--is-ancestor", heads.get(1)!, "main")).toBe("");
    });

    it("fails closed when replayed train.verdict fails (does not push, parks and closes the failed PR)", async () => {
      setup([1, 2]);
      let movedMainTip = "";
      let verdictAttempt = 0;
      const restCalls: { path: string; method?: string; body?: unknown }[] = [];
      const verdictLayer = Layer.succeed(
        VerdictProvider,
        VerdictProvider.of({
          evaluate: (prs) =>
            Effect.sync(() => {
              verdictAttempt++;
              if (verdictAttempt === 1) {
                movedMainTip = advanceRemoteMain({ "governance/policy.yaml": "updated\n" });
                return new Map<number, VerdictDecision>(prs.map((p) => [p.number, { conclusion: "success", reasons: ["ok"] }]));
              }
              return new Map<number, VerdictDecision>(
                prs.map((p) => [
                  p.number,
                  p.number === 2
                    ? { conclusion: "failure", reasons: ["lease-revoked"] }
                    : { conclusion: "success", reasons: ["ok"] },
                ]),
              );
            }),
        }),
      );
      const ghLayer = fakeGitHubLayer(() => [pull(1), pull(2)], {
        rest: ((path: string, restOpts?: { method?: string; body?: unknown }) => {
          restCalls.push({ path, method: restOpts?.method, body: restOpts?.body });
          return {};
        }) as unknown as (path: string) => unknown,
      });
      const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { verdict: verdictLayer });
      const r = await Effect.runPromise(
        Effect.gen(function* () {
          const t = yield* Train.Service;
          yield* t.ensureMirror();
          return yield* t.cycle();
        }).pipe(Effect.provide(layer)),
      );
      expect(verdictAttempt).toBe(2);
      expect(r.pushed).toBeUndefined();
      expect(r.batch?.verdict).toEqual({ failed: [2], unavailable: [] });
      expect(r.batch?.dropped).toContainEqual({ number: 2, reason: "gate-failed", detail: "merge-group gate: lease-revoked" });
      expect(g(remote, "rev-parse", "main")).toBe(movedMainTip);
      expect(states).toContainEqual([2, "dropped"]);
      expect(restCalls).toEqual([
        expect.objectContaining({ path: "/repos/o/r/pulls/2/reviews", method: "POST" }),
        expect.objectContaining({ path: "/repos/o/r/pulls/2", method: "PATCH", body: { state: "closed" } }),
      ]);
    });

    it("parks, records prState, and auto-closes a PR that conflicts during NFF push replay buildChecked", async () => {
      setup([1, 2]);
      let mainAdvanced = false;
      const restCalls: { path: string; method?: string; body?: unknown }[] = [];
      const verdictLayer = Layer.succeed(
        VerdictProvider,
        VerdictProvider.of({
          evaluate: (prs) =>
            Effect.sync(() => {
              if (!mainAdvanced) {
                mainAdvanced = true;
                // Conflict directly with PR 2's file on main.
                advanceRemoteMain({ "reviews/REV-000002.md": "conflicting content\n" });
              }
              return new Map<number, VerdictDecision>(prs.map((p) => [p.number, { conclusion: "success", reasons: ["ok"] }]));
            }),
        }),
      );
      const ghLayer = fakeGitHubLayer(() => [pull(1), pull(2)], {
        rest: ((path: string, restOpts?: { method?: string; body?: unknown }) => {
          restCalls.push({ path, method: restOpts?.method, body: restOpts?.body });
          return {};
        }) as unknown as (path: string) => unknown,
      });
      const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { verdict: verdictLayer });
      const r = await Effect.runPromise(
        Effect.gen(function* () {
          const t = yield* Train.Service;
          yield* t.ensureMirror();
          return yield* t.cycle();
        }).pipe(Effect.provide(layer)),
      );
      expect(r.pushed).toMatchObject({ prs: [1], dryRun: false });
      expect(r.batch?.dropped).toContainEqual({ number: 2, reason: "conflict" });
      expect(states).toContainEqual([2, "dropped"]);
      expect(restCalls).toEqual([
        expect.objectContaining({ path: "/repos/o/r/pulls/2/reviews", method: "POST" }),
        expect.objectContaining({ path: "/repos/o/r/pulls/2", method: "PATCH", body: { state: "closed" } }),
      ]);
    });
  });

  it("confirmedGates cache key includes PR number so two PRs with identical headOid cannot share REST confirmation", async () => {
    setup([1, 2]);
    // Point PR 2 at PR 1's exact head commit on remote.
    const sharedHead = heads.get(1)!;
    g(remote, "update-ref", "refs/pull/2/head", sharedHead);
    heads.set(2, sharedHead);
    const sameGateAt = "2026-12-14T10:00:01Z";
    const hiddenShared = (p: number): GqlPull => ({
      ...pull(p),
      headRefOid: sharedHead,
      commits: {
        nodes: [{
          commit: {
            oid: sharedHead,
            checkSuites: {
              nodes: [
                {
                  app: null,
                  checkRuns: {
                    nodes: [{ databaseId: 10, name: "shrincs-gate", status: "COMPLETED", conclusion: "SUCCESS", externalId: `pr:${p}`, completedAt: sameGateAt }],
                  },
                },
                {
                  app: { slug: "github-actions" },
                  checkRuns: {
                    nodes: [{ databaseId: 11, name: "record-pr", status: "COMPLETED", conclusion: "SUCCESS", externalId: null, completedAt: null }],
                  },
                },
              ],
            },
          },
        }],
      },
    });
    const asked: string[] = [];
    const ghLayer = fakeGitHubLayer(() => [hiddenShared(1), hiddenShared(2)], {
      rest: (path: string) => {
        asked.push(path);
        // Only PR 1 has a legitimate bot gate (`external_id: "pr:1"`).
        return {
          check_runs: [{ id: 10, status: "completed", conclusion: "success", external_id: "pr:1", app: { slug: "shrincs-review-bot" } }],
        };
      },
    });
    const layer = makeTrainLayer(cfg("live"), ghLayer);
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    // Both PR 1 and PR 2 were checked over REST; PR 2 was rejected because external_id is "pr:1" not "pr:2".
    expect(asked).toHaveLength(2);
    expect(r.pushed?.prs).toEqual([1]);
    expect(r.gateRejected).toEqual([2]);
  });

  it("strips backticks from detail in formatTrainCloseComment so untrusted output cannot break out of inline code spans", async () => {
    setup([1, 2]);
    const bodies: string[] = [];
    const ghLayer = fakeGitHubLayer(() => [pull(1), pull(2)], {
      rest: ((path: string, restOpts?: { method?: string; body?: { body?: string } }) => {
        if (path.endsWith("/reviews") && restOpts?.body?.body) bodies.push(restOpts.body.body);
        return {};
      }) as unknown as (path: string) => unknown,
    });
    const checkLayer = Layer.succeed(
      CheckRunner,
      CheckRunner.of({
        run: (batch: Batch) =>
          Effect.succeed(
            batch.entries.some((e) => e.number === 1)
              ? { ok: false, steps: [{ name: "validate", ok: false, code: 1, ms: 1, tail: "error reviews/REV-000001.md: bad `](https://evil.example)` @mention" }] }
              : passOutcome,
          ),
      }),
    );
    const layer = makeTrainLayer(cfg("live", { closeDropped: true }), ghLayer, { checks: checkLayer });
    await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).toContain("**Validation detail:** `bad ](https://evil.example) mention`");
    expect(bodies[0]).not.toContain("`](https://evil.example)`");
  });

  it("holds out an evidence PR whose GraphQL file list was omitted when full `check` has not passed (SEC-18)", async () => {
    setup([1, 2], {
      1: { "reviews/REV-000001.md": "ok\n" },
      2: { "findings/FND-000002/finding.md": "f\n", "findings/FND-000002/evidence/repro.sh": "echo hi\n" },
    });
    const layer = makeTrainLayer(cfg("live"), fakeGitHubLayer(() => [pull(1), pull(2, { files: null, changedFiles: 25 })]));
    const r = await Effect.runPromise(
      Effect.gen(function* () {
        const t = yield* Train.Service;
        yield* t.ensureMirror();
        return yield* t.cycle();
      }).pipe(Effect.provide(layer)),
    );
    expect(r.pushed?.prs).toEqual([1]);
    expect(() => g(remote, "merge-base", "--is-ancestor", heads.get(2)!, "main")).toThrow();
  });
});
