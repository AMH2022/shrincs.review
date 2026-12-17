import { lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Option from "effect/Option";
import * as References from "effect/References";
import * as Result from "effect/Result";
import { TestClock } from "effect/testing";
import { afterAll, describe, expect, it, vi } from "vitest";
import { AwsConditionalCheckFailed, AwsRequestError, timeoutFor, TrainAws } from "../src/aws.ts";
import { checkRequest, MAX_CHECKER_REQUEST_BYTES, serve } from "../src/checker-main.ts";
import { TrainDynamoState } from "../src/dynamo-state.ts";
import {
  askChecker,
  CheckerSocketError,
  daemonExitLine,
  drainEvents,
  hygieneVerdictLayer,
  LOCK_RENEW_EVERY,
  LockLost,
  MAX_CHECKER_RESPONSE_BYTES,
  MAX_RECEIVES,
  MAX_STALE_RECEIVES,
  prsFromEvents,
  readHostConfig,
  STALE_MARGIN_MS,
  withLockHeartbeat,
  writeContextFileAtomic,
} from "../src/host.ts";
import { CAUSE_SUMMARY_MAX, causeSummary, flatJsonLogger } from "../src/log.ts";
import { GitHubGraphQLError } from "../src/github.ts";
import { Train, TrainStateError, VerdictProvider } from "../src/train.ts";

const dir = mkdtempSync(join(tmpdir(), "train-host-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("host helpers (ADR 5098)", () => {
  it("reads the env contract and refuses a bad mode or non-positive int", async () => {
    const env = {
      TRAIN_MODE: "dry-run",
      CONTENT_REPO: "o/r",
      TASK_API_BASE: "https://x",
      AWS_REGION: "us-east-1",
      EVENTS_QUEUE_URL: "q",
      STATE_TABLE: "t",
      STATUS_BUCKET: "s",
      BROKER_FUNCTION_NAME: "b",
      HYGIENE_FUNCTION_NAME: "h",
      MIRROR_DIR: "m",
      WORK_DIR: "w",
      CHECKER_SOCKET: "s",
    };
    const cfg = await Effect.runPromise(readHostConfig(env));
    expect(cfg.mode).toBe("dry-run");
    expect(cfg.maxBatch).toBe(100);

    const badMode = await Effect.runPromiseExit(readHostConfig({ ...env, TRAIN_MODE: "yolo" }));
    expect(Exit.isFailure(badMode)).toBe(true);

    const missingFn = await Effect.runPromiseExit(readHostConfig({ ...env, HYGIENE_FUNCTION_NAME: "" }));
    expect(Exit.isFailure(missingFn)).toBe(true);
    if (Exit.isFailure(missingFn)) {
      expect(String(missingFn.cause)).toMatch(/HYGIENE_FUNCTION_NAME/);
    }

    const badInt = await Effect.runPromiseExit(readHostConfig({ ...env, MAX_BATCH: "0" }));
    expect(Exit.isFailure(badInt)).toBe(true);

    const upperBool = await Effect.runPromise(readHostConfig({ ...env, IGNORE_HOLD_IN_DRY_RUN: "TRUE", HTTPS_PROXY: "" }));
    expect(upperBool.ignoreHoldInDryRun).toBe(true);
  });

  it("gives Lambda invokes and SQS long polls their own timeouts", () => {
    expect(timeoutFor("https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/h/invocations")).toBe(330_000);
    expect(timeoutFor("https://sqs.us-east-1.amazonaws.com/")).toBe(40_000);
    expect(timeoutFor("https://dynamodb.us-east-1.amazonaws.com/")).toBe(30_000);
  });

  it("takes PR numbers from train events, ignoring junk and tolerating null fields", () => {
    expect(prsFromEvents([JSON.stringify({ pr: { number: 5 }, check: null }), JSON.stringify({ check: { pull_requests: [7, "x", -1] } }), "not json", JSON.stringify({ push: {} })]).sort()).toEqual([5, 7]);
    // Reviews, and checks on fork PRs (no PR numbers) by head SHA.
    const byHead = (sha: string) => (sha === "a".repeat(40) ? 11 : undefined);
    expect(prsFromEvents([JSON.stringify({ review: { pr: 9 } }), JSON.stringify({ check: { pull_requests: [], head_sha: "a".repeat(40) } }), JSON.stringify({ check: { head_sha: "b".repeat(40) } })], byHead).sort((a, b) => a - b)).toEqual([9, 11]);
  });

  it("the lock is a conditional put: free, expired, or already ours", async () => {
    const calls: unknown[] = [];
    let fail = false;
    const awsLayer = TrainAws.testLayer({
      ddb: (op, p) =>
        Effect.gen(function* () {
          calls.push([op, p]);
          if (fail) {
            return yield* new AwsConditionalCheckFailed({ target: "DynamoDB_20120810.PutItem", body: "held" });
          }
          return {} as never;
        }),
    });

    const layer = TrainDynamoState.layer("tbl").pipe(
      Layer.provide(awsLayer),
      Layer.merge(TestClock.layer()),
    );

    const { first, second } = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(1_000_000);
        const st = yield* TrainDynamoState.Service;
        const first = yield* st.lock("me");
        fail = true;
        const second = yield* st.lock("me");
        return { first, second };
      }).pipe(Effect.provide(layer)),
    );

    expect(first).toBe(true);
    expect(JSON.stringify(calls[0])).toContain("attribute_not_exists(pk) OR #o = :me OR #u < :now");
    expect(second).toBe(false);
  });

  it("asks hygiene 10 PRs at a time and treats a failed chunk as unavailable (absent)", async () => {
    const sent: number[][] = [];
    const awsLayer = TrainAws.testLayer({
      invoke: (_fn, payload) =>
        Effect.gen(function* () {
          const req = payload as { train: { prs: { number: number }[] } };
          const nums = req.train.prs.map((p) => p.number);
          sent.push(nums);
          if (nums.includes(21)) {
            return yield* new AwsRequestError({ service: "lambda", target: "invoke:h", status: 429, body: "throttled" });
          }
          return { verdicts: nums.map((n) => ({ number: n, conclusion: "success", reasons: ["ok"] })) } as never;
        }),
    });

    const prs = Array.from({ length: 25 }, (_, i) => ({ number: i + 1, head_sha: "a".repeat(40) }));
    const v = await Effect.runPromise(
      Effect.gen(function* () {
        const provider = yield* VerdictProvider;
        return yield* provider.evaluate(prs, "train-x");
      }).pipe(Effect.provide(hygieneVerdictLayer("h", "o/r").pipe(Layer.provide(awsLayer)))),
    );
    expect(sent.map((s) => s.length)).toEqual([10, 10, 5]);
    expect(v.size).toBe(20);
    expect(v.has(21)).toBe(false);
  });

  describe("the writer-lease heartbeat", () => {
    it("renews the lease every 30 s while the cycle runs, not every 60 s", async () => {
      const renewals: number[] = [];
      const counts = await Effect.runPromise(
        Effect.gen(function* () {
          const renew = Effect.gen(function* () {
            renewals.push(yield* Clock.currentTimeMillis);
            return true;
          });
          const fiber = yield* Effect.forkChild(withLockHeartbeat(renew, "me", Effect.sleep(Duration.seconds(100)).pipe(Effect.as("done"))));
          const counts: number[] = [];
          for (let i = 0; i < 3; i++) {
            yield* TestClock.adjust(LOCK_RENEW_EVERY);
            counts.push(renewals.length);
          }
          yield* TestClock.adjust(Duration.seconds(10));
          expect(yield* Fiber.join(fiber)).toBe("done");
          return counts;
        }).pipe(Effect.provide(TestClock.layer())),
      );
      expect(counts).toEqual([1, 2, 3]);
      expect(renewals).toEqual([30_000, 60_000, 90_000]);
    });

    it("keeps going when a renewal cannot reach DynamoDB", async () => {
      let calls = 0;
      const renew = Effect.suspend(() =>
        ++calls === 1 ? Effect.fail(new TrainStateError({ operation: "dynamo.lock", cause: "timeout" })) : Effect.succeed(true),
      );
      const out = await Effect.runPromise(
        Effect.gen(function* () {
          const fiber = yield* Effect.forkChild(withLockHeartbeat(renew, "me", Effect.sleep(Duration.seconds(70)).pipe(Effect.as("done"))));
          yield* TestClock.adjust(Duration.seconds(70));
          return yield* Fiber.join(fiber);
        }).pipe(Effect.provide(TestClock.layer())),
      );
      expect(out).toBe("done");
      expect(calls).toBe(2);
    });

    it("stops the cycle with Train.LockLost when another writer has the lock, before it reaches the push", async () => {
      let pushed = false;
      let calls = 0;
      const renew = Effect.sync(() => ++calls < 2);
      const logs: string[] = [];
      const capture = Logger.make(({ message }) => void logs.push(Array.isArray(message) ? message.join(" ") : String(message)));
      const exit = await Effect.runPromise(
        Effect.gen(function* () {
          const cycle = Effect.sleep(Duration.minutes(5)).pipe(Effect.andThen(Effect.sync(() => void (pushed = true))));
          const fiber = yield* Effect.forkChild(Effect.exit(withLockHeartbeat(renew, "me", cycle)));
          yield* TestClock.adjust(Duration.seconds(60));
          return yield* Fiber.join(fiber);
        }).pipe(Effect.provide(Layer.mergeAll(TestClock.layer(), Logger.layer([capture])))),
      );
      expect(Exit.isFailure(exit) && Result.getOrUndefined(Cause.findError(exit.cause))).toMatchObject({ _tag: "Train.LockLost", owner: "me" });
      expect(pushed).toBe(false);
      expect(logs).toContain("train.lock-lost");
    });
  });

  describe("log lines", () => {
    it("summarise a cause on one line: failures as Tag: message, defects, interruptions; bounded", () => {
      const cause = Cause.fromReasons<unknown>([
        Cause.makeFailReason(new TrainStateError({ operation: "dynamo.lock", cause: "x" })),
        Cause.makeFailReason(new CheckerSocketError({ message: "checker:\n timeout" })),
        Cause.makeDieReason(new TypeError("boom")),
        Cause.makeInterruptReason(1),
        Cause.makeInterruptReason(2),
      ]);
      expect(causeSummary(cause)).toBe("Train.StateError; TrainHost.CheckerSocketError: checker: timeout; defect TypeError: boom; interrupted x2");
      expect(causeSummary(Cause.fail("x".repeat(900)))).toHaveLength(CAUSE_SUMMARY_MAX);
      expect(causeSummary(Cause.empty)).toBe("");
    });

    it("add a cause field only when the log has a cause, keeping msg and the annotations", async () => {
      const lines: string[] = [];
      const spy = vi.spyOn(console, "log").mockImplementation((line: string) => void lines.push(line));
      try {
        await Effect.runPromise(
          Effect.gen(function* () {
            yield* Effect.logInfo("train.cycle").pipe(Effect.annotateLogs({ held: "x" }));
            yield* Effect.logError("train.error", Cause.fail(new LockLost({ owner: "me" }))).pipe(Effect.annotateLogs({ error: "e" }));
          }).pipe(Effect.provide(Logger.layer([flatJsonLogger]))),
        );
      } finally {
        spy.mockRestore();
      }
      expect(lines.map((l) => JSON.parse(l))).toEqual([
        { level: "info", msg: "train.cycle", held: "x" },
        { level: "error", msg: "train.error", error: "e", cause: "Train.LockLost" },
      ]);
    });

    it("report a daemon that stopped on a failure as train.startup-failed, but not a SIGTERM interrupt", async () => {
      const failed = await Effect.runPromiseExit(readHostConfig({}));
      expect(daemonExitLine(failed)).toMatchObject({ level: "error", msg: "train.startup-failed", cause: expect.stringMatching(/TRAIN_MODE/) });
      expect(daemonExitLine(Exit.interrupt(1))).toBeUndefined();
      expect(daemonExitLine(Exit.succeed(undefined))).toBeUndefined();
    });
  });

  it("checker accepts only WORK_DIR/batch-<sha12> real directories and CONTEXT_DIR/implementer-context.json (SEC-03)", () => {
    const work = join(dir, "work");
    const contextDir = join(dir, "context");
    mkdirSync(join(work, "batch-0123456789ab"), { recursive: true });
    mkdirSync(contextDir, { recursive: true });
    mkdirSync(join(work, "batch-current"), { recursive: true });
    const ok = checkRequest(
      JSON.stringify({ tree: join(work, "batch-0123456789ab"), context: join(contextDir, "implementer-context.json") }),
      work,
      contextDir,
    );
    const okCurrent = checkRequest(
      JSON.stringify({ tree: join(work, "batch-current"), context: join(contextDir, "implementer-context.json") }),
      work,
      contextDir,
    );
    expect(Result.isSuccess(okCurrent)).toBe(true);
    expect(Result.isSuccess(ok)).toBe(true);
    if (Result.isSuccess(ok)) {
      expect(ok.success).toMatchObject({ context: join(contextDir, "implementer-context.json") });
    }
    // Default contextDir resolves to sibling `../context`.
    const okDefault = checkRequest(
      JSON.stringify({ tree: join(work, "batch-0123456789ab"), context: join(contextDir, "implementer-context.json") }),
      work,
    );
    expect(Result.isSuccess(okDefault)).toBe(true);

    // Symlink at WORK_DIR/batch-<sha12> is rejected.
    const symlinkTarget = join(dir, "real-target");
    mkdirSync(symlinkTarget, { recursive: true });
    symlinkSync(symlinkTarget, join(work, "batch-fedcba987654"));
    const symRes = checkRequest(JSON.stringify({ tree: join(work, "batch-fedcba987654"), context: null }), work, contextDir);
    expect(Result.isFailure(symRes)).toBe(true);

    for (const bad of [
      { tree: "/etc" },
      { tree: join(work, "../work/batch-0123456789ab/..") },
      { tree: join(work, "batch-x") },
      { tree: join(work, "batch-0123456789ab"), context: "/etc/shadow" },
      // Context in WORK_DIR is no longer accepted: must live in read-only CONTEXT_DIR.
      { tree: join(work, "batch-0123456789ab"), context: join(work, "implementer-context.json") },
    ]) {
      const res = checkRequest(JSON.stringify(bad), work, contextDir);
      expect(Result.isFailure(res), JSON.stringify(bad)).toBe(true);
    }
  });

  it("writeContextFileAtomic stages in 0700 stagingDir, sets 0640, and replaces symlinks without following them (SEC-03)", () => {
    const staging = join(dir, "ctx-staging");
    const contextDir = join(dir, "ctx-ro");
    const contextFile = join(contextDir, "implementer-context.json");
    const victim = join(dir, "victim.txt");
    mkdirSync(contextDir, { recursive: true });
    writeFileSync(victim, "ORIGINAL", { mode: 0o600 });
    symlinkSync(victim, contextFile);

    writeContextFileAtomic(staging, contextFile, "{\"ok\":true}");

    expect(lstatSync(contextFile).isSymbolicLink()).toBe(false);
    expect(readFileSync(contextFile, "utf8")).toBe("{\"ok\":true}");
    expect(statSync(contextFile).mode & 0o777).toBe(0o640);
    expect(statSync(staging).mode & 0o777).toBe(0o700);
    // Victim was neither clobbered nor chmodded.
    expect(readFileSync(victim, "utf8")).toBe("ORIGINAL");
    expect(statSync(victim).mode & 0o777).toBe(0o600);
  });

  it("talks to the checker over a Unix socket, caps response/request buffers, and fails fast on EOF, error JSON, or overflow", async () => {
    const sock = join(dir, "c.sock");
    const server = createServer((c) => c.on("data", () => c.end(JSON.stringify({ ok: true, steps: [{ name: "validate", ok: true, code: 0, ms: 1, tail: "" }] }) + "\n")));
    await new Promise<void>((r) => server.listen(sock, r));
    const res = await Effect.runPromise(askChecker(sock, { tree: "t", context: null }));
    expect(res).toMatchObject({ ok: true });
    server.close();

    const eofSock = join(dir, "eof.sock");
    const eofServer = createServer((c) => c.on("data", () => c.end()));
    await new Promise<void>((r) => eofServer.listen(eofSock, r));
    const eofExit = await Effect.runPromiseExit(askChecker(eofSock, { tree: "t", context: null }));
    expect(Exit.isFailure(eofExit)).toBe(true);
    eofServer.close();

    const errSock = join(dir, "err.sock");
    const errServer = createServer((c) => c.on("data", () => c.end(JSON.stringify({ error: "busy" }) + "\n")));
    await new Promise<void>((r) => errServer.listen(errSock, r));
    const errExit = await Effect.runPromiseExit(askChecker(errSock, { tree: "t", context: null }));
    expect(Exit.isFailure(errExit)).toBe(true);
    if (Exit.isFailure(errExit)) expect(String(errExit.cause)).toMatch(/busy/);
    errServer.close();

    // Response exceeding MAX_CHECKER_RESPONSE_BYTES (2 MiB) destroys the socket and fails.
    const bigSock = join(dir, "big.sock");
    const bigServer = createServer((c) => {
      c.on("error", () => {});
      c.on("data", () => {
        c.write("x".repeat(MAX_CHECKER_RESPONSE_BYTES + 1024));
      });
    });
    await new Promise<void>((r) => bigServer.listen(bigSock, r));
    const bigExit = await Effect.runPromiseExit(askChecker(bigSock, { tree: "t", context: null }, 5_000));
    expect(Exit.isFailure(bigExit)).toBe(true);
    if (Exit.isFailure(bigExit)) expect(String(bigExit.cause)).toMatch(/exceeded maximum size/);
    bigServer.close();

    // Checker server destroys client socket when request exceeds MAX_CHECKER_REQUEST_BYTES (64 KiB).
    const srvSock = join(dir, "srv-cap.sock");
    const work = join(dir, "work-cap");
    mkdirSync(work, { recursive: true });
    const srv = serve(srvSock, work, {});
    await new Promise<void>((r) => srv.once("listening", r));
    const closed = await new Promise<boolean>((resolveClose) => {
      const client = createConnection(srvSock);
      let gotData = false;
      client.on("data", () => {
        gotData = true;
      });
      client.on("error", () => {});
      client.on("close", () => resolveClose(!gotData));
      client.on("connect", () => {
        client.write("a".repeat(MAX_CHECKER_REQUEST_BYTES + 1024));
      });
    });
    expect(closed).toBe(true);
    srv.close();
  });

  it("train-host install.sh, systemd unit, and train.nft enforce SEC-03 and SEC-04 isolation invariants", () => {
    const trainHost = join(import.meta.dirname, "../../train-host");
    const installSh = readFileSync(join(trainHost, "install.sh"), "utf8");
    const checkerUnit = readFileSync(join(trainHost, "systemd/shrincs-train-checker.service"), "utf8");
    const nft = readFileSync(join(trainHost, "train.nft"), "utf8");

    // SEC-03: private 0700 staging, 0750 work (not 2770), 0750 read-only context.
    expect(installSh).toMatch(/install -d -o "\$TRAIN_USER" -g "\$TRAIN_USER" -m 0700 "\$DATA_DIR\/staging"/);
    expect(installSh).toMatch(/install -d -o "\$TRAIN_USER" -g "\$WORK_GROUP" -m 0750 "\$DATA_DIR\/work"/);
    expect(installSh).toMatch(/install -d -o "\$TRAIN_USER" -g "\$WORK_GROUP" -m 0750 "\$DATA_DIR\/context"/);
    expect(installSh).not.toMatch(/2770 "\$DATA_DIR\/work"/);

    // SEC-03 + SEC-04 in checker systemd unit.
    expect(checkerUnit).toMatch(/^PrivateNetwork=yes$/m);
    expect(checkerUnit).toMatch(/^Environment=CONTEXT_DIR=\/var\/lib\/shrincs-train\/context$/m);
    expect(checkerUnit).toMatch(/^ReadOnlyPaths=[^\n]*\/var\/lib\/shrincs-train\/context/m);
    expect(checkerUnit).toMatch(/^InaccessiblePaths=[^\n]*\/var\/lib\/shrincs-train\/staging/m);
    expect(checkerUnit).not.toMatch(/^ReadWritePaths=[^\n]*\/var\/lib\/shrincs-train\/(staging|context)/m);

    // SEC-04: nftables rejects loopback port 53 (systemd-resolved) for shrincs-validate before non-lo rule.
    const dnsRule = /meta skuid "shrincs-validate" oifname "lo" meta l4proto \{ udp, tcp \} th dport 53 counter reject/;
    const nonLoRule = /meta skuid "shrincs-validate" oifname != "lo" counter reject/;
    expect(nft).toMatch(dnsRule);
    expect(nft.search(dnsRule)).toBeLessThan(nft.search(nonLoRule));
  });

  describe("draining the events queue", () => {
    // The last complete scan started at SCAN; a message sent more than STALE_MARGIN_MS before it is stale.
    const SCAN = 1_000_000_000;
    const OLD = SCAN - STALE_MARGIN_MS - 1;
    const NEW = SCAN - STALE_MARGIN_MS;
    const msg = (id: string, pr: number, sentMs?: number) => ({
      MessageId: id,
      ReceiptHandle: `rh-${id}`,
      Body: JSON.stringify({ pr: { number: pr } }),
      ...(sentMs === undefined ? {} : { Attributes: { SentTimestamp: String(sentMs) } }),
    });
    const batch = (tag: string, prs: readonly number[], sentMs?: number) => prs.map((n, i) => msg(`${tag}${i}`, n, sentMs));
    const range = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => from + i);

    const run = (opts: {
      readonly receive: (call: number) => Effect.Effect<readonly ReturnType<typeof msg>[]>;
      readonly refreshFails?: boolean;
      readonly scannedFromMs?: number;
    }) => {
      const waits: number[] = [];
      const deletes: string[][] = [];
      const refreshes: number[][] = [];
      const order: string[] = [];
      const logs: Record<string, unknown>[] = [];
      const capture = Logger.make(({ message, fiber }) => {
        const text = Array.isArray(message) ? message.join(" ") : String(message);
        if (text === "train.events") logs.push({ ...fiber.getRef(References.CurrentLogAnnotations) });
      });
      const aws = TrainAws.testLayer({
        sqsReceive: (_url, wait = 20) =>
          Effect.gen(function* () {
            waits.push(wait);
            return { Messages: yield* opts.receive(waits.length - 1) };
          }),
        sqsDelete: (_url, receipts) => Effect.sync(() => void (deletes.push([...receipts]), order.push("delete"))),
      });
      const train = Layer.succeed(Train.Service, {
        refresh: (numbers: readonly number[]) =>
          opts.refreshFails
            ? Effect.fail(new GitHubGraphQLError({ message: "boom" }))
            : Effect.sync(() => (refreshes.push([...numbers]), order.push("refresh"), new Map())),
        numberForHead: () => Effect.succeed(Option.none()),
      } as unknown as Train.Interface);
      const exit = Effect.runPromiseExit(
        drainEvents("q", 20, opts.scannedFromMs ?? 0).pipe(
          Effect.provide(Layer.mergeAll(aws, train, TestClock.layer(), Logger.layer([capture]))),
        ),
      );
      return exit.then((exit) => ({ exit, waits, deletes, refreshes, order, logs }));
    };

    it("deletes stale messages without refreshing their PRs, and refreshes the fresh ones before deleting them", async () => {
      const batches = [[...batch("old", [1, 2, 3], OLD), ...batch("new", [4, 5], NEW), msg("unstamped", 6)]];
      const r = await run({ receive: (i) => Effect.succeed(batches[i] ?? []), scannedFromMs: SCAN });
      expect(Exit.isSuccess(r.exit)).toBe(true);
      expect(r.refreshes.map((p) => [...p].sort((a, b) => a - b))).toEqual([[4, 5, 6]]);
      expect(r.deletes).toEqual([["rh-old0", "rh-old1", "rh-old2"], ["rh-new0", "rh-new1", "rh-unstamped"]]);
      expect(r.order).toEqual(["delete", "refresh", "delete"]);
      expect(r.logs).toEqual([{ received: 6, stale: 3, fresh: 3, prs: 3, deleted: 6 }]);
    });

    it("keeps receiving past MAX_RECEIVES while every batch is full and stale, up to MAX_STALE_RECEIVES", async () => {
      const r = await run({ receive: (i) => Effect.succeed(batch(`r${i}-`, range(1, 10), OLD)), scannedFromMs: SCAN });
      expect(Exit.isSuccess(r.exit)).toBe(true);
      expect(r.waits.length).toBe(MAX_STALE_RECEIVES);
      expect(r.refreshes).toEqual([]);
      expect(r.deletes.flat().length).toBe(MAX_STALE_RECEIVES * 10);
    });

    it("in a mixed backlog keeps receiving full batches until it holds MAX_RECEIVES * 10 fresh messages", async () => {
      // Each batch: 7 stale, 3 fresh (PRs 3i+1..3i+3). 100 fresh are in hand after the 34th receive.
      const r = await run({
        receive: (i) => Effect.succeed([...batch(`o${i}-`, range(1, 7), OLD), ...batch(`n${i}-`, range(3 * i + 1, 3 * i + 3), NEW)]),
        scannedFromMs: SCAN,
      });
      expect(r.waits.length).toBe(34);
      expect(r.refreshes.flat().length).toBe(102);
      expect(r.deletes.flat().length).toBe(340);
    });

    it("stops at a short batch of fresh messages", async () => {
      const batches = [batch("a", range(1, 10), OLD), batch("b", [7, 8], NEW), batch("c", range(1, 10), OLD)];
      const r = await run({ receive: (i) => Effect.succeed(batches[i] ?? []), scannedFromMs: SCAN });
      expect(r.waits).toEqual([20, 0]);
      expect(r.refreshes).toEqual([[7, 8]]);
    });

    it("receives until a short batch, refreshes each PR once, then deletes every receipt", async () => {
      const batches = [batch("a", range(1, 10)), batch("b", range(5, 14)), batch("c", [1, 2, 3])];
      const r = await run({ receive: (i) => Effect.succeed(batches[i] ?? []) });
      expect(Exit.isSuccess(r.exit)).toBe(true);
      expect(r.waits).toEqual([20, 0, 0]);
      expect(r.refreshes.length).toBe(1);
      expect([...r.refreshes[0]!].sort((a, b) => a - b)).toEqual(range(1, 14));
      // One sqsDelete with all 23 receipts; it splits them into DeleteMessageBatch calls of 10 (aws.test.ts).
      expect(r.deletes).toEqual([batches.flat().map((m) => m.ReceiptHandle)]);
    });

    it("stops after MAX_RECEIVES full batches", async () => {
      const r = await run({ receive: (i) => Effect.succeed(batch(`r${i}-`, range(1, 10))) });
      expect(Exit.isSuccess(r.exit)).toBe(true);
      expect(r.waits.length).toBe(MAX_RECEIVES);
      expect(r.deletes.flat().length).toBe(MAX_RECEIVES * 10);
    });

    it("stops early once 30 s have passed since the drain started", async () => {
      const r = await run({
        receive: (i) => TestClock.adjust(Duration.seconds(20)).pipe(Effect.as(batch(`r${i}-`, range(1, 10)))),
      });
      expect(Exit.isSuccess(r.exit)).toBe(true);
      expect(r.waits.length).toBe(2);
      expect(r.deletes.flat().length).toBe(20);
    });

    it("leaves the messages on the queue when the refresh fails", async () => {
      const r = await run({ receive: (i) => Effect.succeed(i === 0 ? batch("a", [1, 2]) : []), refreshFails: true });
      expect(Exit.isFailure(r.exit)).toBe(true);
      expect(r.deletes).toEqual([]);
    });
  });
});
