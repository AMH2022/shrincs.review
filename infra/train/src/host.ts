// The merge-train daemon on its host (ADR 5098), bundled as app/train.js and run by shrincs-merge-train.service.
// Configuration is /etc/shrincs/train.env (infra/train-host/README.md). GitHub tokens come from broker-train, the
// merge-group verdict from hygiene, the checks from the checker over a Unix socket (it has no network). State goes to
// DynamoDB: a single-writer lock, per-PR states and the cycle history the status API reads.
import { chmodSync, chownSync, mkdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join } from "node:path";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Config from "effect/Config";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import { TrainAws, type SqsMessage } from "./aws.ts";
import { CheckOutcome } from "./checks.ts";
import { TrainDynamoState } from "./dynamo-state.ts";
import { TrainGit } from "./git.ts";
import { TrainGitHub } from "./github.ts";
import { causeSummary, flatJsonLogger } from "./log.ts";
import { publish, StatusBook } from "./publish.ts";
import { TrainTokenSource } from "./token-source.ts";
import {
  CheckRunner,
  Mode,
  StateSink,
  Train,
  TrainCheckError,
  TrainConfigService,
  TrainStateError,
  VerdictProvider,
  type CycleReport,
  type PrRecordState,
  type VerdictDecision,
} from "./train.ts";
import { ensureDeps, manifestPaths, materializeIncremental } from "./workspace.ts";

const RepoSlug = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/));
const PositiveIntFromString = Schema.FiniteFromString.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1));

export const hostConfig = Config.all({
  mode: Config.schema(Mode, "TRAIN_MODE"),
  contentRepo: Config.schema(RepoSlug, "CONTENT_REPO"),
  taskApiBase: Config.NonEmptyString("TASK_API_BASE"),
  awsRegion: Config.NonEmptyString("AWS_REGION"),
  eventsQueueUrl: Config.NonEmptyString("EVENTS_QUEUE_URL"),
  stateTable: Config.NonEmptyString("STATE_TABLE"),
  statusBucket: Config.NonEmptyString("STATUS_BUCKET"),
  brokerFunctionName: Config.NonEmptyString("BROKER_FUNCTION_NAME"),
  hygieneFunctionName: Config.NonEmptyString("HYGIENE_FUNCTION_NAME"),
  mirrorDir: Config.NonEmptyString("MIRROR_DIR"),
  workDir: Config.NonEmptyString("WORK_DIR"),
  stagingDir: Config.option(Config.NonEmptyString("STAGING_DIR")),
  contextDir: Config.option(Config.NonEmptyString("CONTEXT_DIR")),
  checkerSocket: Config.NonEmptyString("CHECKER_SOCKET"),
  defaultBranch: Config.NonEmptyString("DEFAULT_BRANCH").pipe(Config.withDefault("main")),
  maxBatch: Config.schema(PositiveIntFromString, "MAX_BATCH").pipe(Config.withDefault(100)),
  maxPerHour: Config.schema(PositiveIntFromString, "MAX_PER_HOUR").pipe(Config.withDefault(1200)),
  minGraphqlRemaining: Config.schema(PositiveIntFromString, "MIN_GRAPHQL_REMAINING").pipe(Config.withDefault(3000)),
  scanPageDelayMs: Config.schema(PositiveIntFromString, "SCAN_PAGE_DELAY_MS").pipe(Config.withDefault(1000)),
  holdForQueue: Config.String("HOLD_FOR_GITHUB_QUEUE").pipe(
    Config.map((v) => v.trim().toLowerCase() === "true" || v === "1"),
    Config.withDefault(false),
  ),
  queueStarveMinutes: Config.schema(PositiveIntFromString, "QUEUE_STARVE_MINUTES").pipe(Config.withDefault(20)),
  ignoreHoldInDryRun: Config.String("IGNORE_HOLD_IN_DRY_RUN").pipe(
    Config.map((v) => v.trim().toLowerCase() === "true" || v === "1"),
    Config.withDefault(false),
  ),
  httpsProxy: Config.option(Config.NonEmptyString("HTTPS_PROXY")),
  hostname: Config.NonEmptyString("HOSTNAME").pipe(Config.withDefault("host")),
  gitIdentityName: Config.NonEmptyString("GIT_IDENTITY_NAME").pipe(Config.withDefault("shrincs-review-train[bot]")),
  gitIdentityEmail: Config.NonEmptyString("GIT_IDENTITY_EMAIL").pipe(
    Config.withDefault("shrincs-review-train[bot]@users.noreply.github.com"),
  ),
});

export type HostConfig = Config.Success<typeof hostConfig>;

export const readHostConfig = (env: Record<string, string | undefined>) =>
  hostConfig.pipe(Effect.provide(ConfigProvider.layer(ConfigProvider.fromEnvRecord(env))));

export class CheckerSocketError extends Schema.TaggedError<CheckerSocketError>()(
  "TrainHost.CheckerSocketError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const CheckerErrorPayload = Schema.Struct({ error: Schema.String });
const decodeCheckOutcome = Schema.decodeUnknownEffect(Schema.fromJsonString(CheckOutcome));
const decodeCheckerError = Schema.decodeUnknownOption(Schema.fromJsonString(CheckerErrorPayload));

export const MAX_CHECKER_RESPONSE_BYTES = 2 * 1024 * 1024;

/** One request to the checker over its socket: a JSON line out, a JSON line back. */
export const askChecker = Effect.fn("TrainHost.askChecker")(function* (
  socket: string,
  req: { readonly tree: string; readonly context: string | null },
  timeoutMs = 15 * 60_000,
) {
  const line = yield* Effect.callback<string, CheckerSocketError>((resume) => {
    const c = createConnection(socket);
    let buf = "";
    let bufBytes = 0;
    let settled = false;
    const finish = (eff: Effect.Effect<string, CheckerSocketError>) => {
      if (settled) return;
      settled = true;
      resume(eff);
    };
    c.on("connect", () => c.write(`${JSON.stringify(req)}\n`));
    c.on("data", (d) => {
      bufBytes += d.length;
      if (bufBytes > MAX_CHECKER_RESPONSE_BYTES) {
        c.destroy();
        finish(Effect.fail(new CheckerSocketError({ message: "checker: response exceeded maximum size" })));
        return;
      }
      buf += d.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl < 0) return;
      c.end();
      finish(Effect.succeed(buf.slice(0, nl)));
    });
    c.on("error", (cause) => {
      c.destroy();
      finish(Effect.fail(new CheckerSocketError({ message: `checker socket error: ${cause.message}`, cause })));
    });
    c.on("close", () => {
      finish(Effect.fail(new CheckerSocketError({ message: "checker: connection closed before response" })));
    });
    return Effect.sync(() => {
      settled = true;
      c.destroy();
    });
  }).pipe(
    Effect.timeoutOption(Duration.millis(timeoutMs)),
    Effect.flatMap(Option.match({
      onNone: () => Effect.fail(new CheckerSocketError({ message: "checker: timeout" })),
      onSome: Effect.succeed,
    })),
  );

  const errPayload = decodeCheckerError(line);
  if (Option.isSome(errPayload)) {
    return yield* new CheckerSocketError({ message: `checker: ${errPayload.value.error}` });
  }

  return yield* decodeCheckOutcome(line).pipe(
    Effect.mapError((cause) => new CheckerSocketError({ message: "checker: bad answer", cause })),
  );
});

const HygieneVerdictResponse = Schema.Struct({
  verdicts: Schema.optionalKey(Schema.Array(Schema.Struct({
    number: Schema.Number,
    conclusion: Schema.Literals(["success", "failure", "unavailable"]),
    reasons: Schema.Array(Schema.String),
  }))),
});
const decodeHygieneVerdictResponse = Schema.decodeUnknownEffect(HygieneVerdictResponse);

/** hygiene's train.verdict, 10 PRs per synchronous invoke, the chunks in parallel. */
export const hygieneVerdictLayer = (fn: string, repo: string) =>
  Layer.effect(
    VerdictProvider,
    Effect.gen(function* () {
      const aws = yield* TrainAws.Service;

      const evaluate = Effect.fn("TrainHost.hygieneVerdict")(function* (
        prs: ReadonlyArray<{ readonly number: number; readonly head_sha: string }>,
        batchId: string,
      ) {
        const chunks: ReadonlyArray<{ readonly number: number; readonly head_sha: string }>[] = [];
        for (let i = 0; i < prs.length; i += 10) chunks.push(prs.slice(i, i + 10));

        const chunkResults = yield* Effect.forEach(
          chunks.map((chunk, i) => [chunk, i] as const),
          ([chunk, i]) =>
            aws.invoke<unknown>(fn, {
              kind: "train.verdict",
              delivery: `${batchId}-${i}`,
              repo,
              train: { prs: chunk },
            }).pipe(
              Effect.flatMap(decodeHygieneVerdictResponse),
              Effect.map((r) =>
                (r.verdicts ?? []).map((v) => [v.number, { conclusion: v.conclusion, reasons: v.reasons }] as const),
              ),
              Effect.catch((e) =>
                Effect.logWarning("train.verdict-unavailable").pipe(
                  Effect.annotateLogs({ chunk: i, error: String(e).slice(0, 200) }),
                  Effect.as([] as ReadonlyArray<readonly [number, VerdictDecision]>),
                ),
              ),
            ),
          { concurrency: "unbounded" },
        );

        return new Map<number, VerdictDecision>(chunkResults.flat()) as ReadonlyMap<number, VerdictDecision>;
      });

      return VerdictProvider.of({ evaluate });
    }),
  );

const TrainEventSchema = Schema.Struct({
  pr: Schema.optionalKey(Schema.NullOr(Schema.Struct({ number: Schema.optionalKey(Schema.Unknown) }))),
  review: Schema.optionalKey(Schema.NullOr(Schema.Struct({ pr: Schema.optionalKey(Schema.Unknown) }))),
  check: Schema.optionalKey(Schema.NullOr(Schema.Struct({
    pull_requests: Schema.optionalKey(Schema.Unknown),
    head_sha: Schema.optionalKey(Schema.Unknown),
  }))),
});
const decodeTrainEvent = Schema.decodeUnknownOption(Schema.fromJsonString(TrainEventSchema));

/**
 * PR numbers named by train events (NormalizedEvent JSON from webhook-ingest): the PR, a review's PR, a check's PRs,
 * and for checks without PR numbers (fork PRs) the PR whose head is the check's SHA, when the train has seen it.
 */
export function prsFromEvents(
  bodies: readonly string[],
  numberForHead: (sha: string) => number | undefined = () => undefined,
): number[] {
  const out = new Set<number>();
  for (const b of bodies) {
    const parsed = decodeTrainEvent(b);
    if (Option.isNone(parsed)) continue;
    const e = parsed.value;
    if (typeof e.pr?.number === "number") out.add(e.pr.number);
    if (typeof e.review?.pr === "number") out.add(e.review.pr);
    if (Array.isArray(e.check?.pull_requests)) {
      for (const p of e.check.pull_requests) {
        if (typeof p === "number") out.add(p);
      }
    }
    if (typeof e.check?.head_sha === "string") {
      const num = numberForHead(e.check.head_sha);
      if (num !== undefined) out.add(num);
    }
  }
  return [...out].filter((x) => Number.isSafeInteger(x) && x > 0);
}

/** Fresh messages per drain: what this many full receives hold (100), so the refreshes cost what they did. */
export const MAX_RECEIVES = 10;
/** Receives per drain in any case: up to 1,000 messages, the stale ones deleted unread. */
export const MAX_STALE_RECEIVES = 100;
/** Stop receiving after this long, well inside the queue's 60 s visibility timeout. */
const DRAIN_BUDGET_MS = 30_000;
/** Slack for GitHub serving a change a little after its webhook: a message this close to the scan stays fresh. */
export const STALE_MARGIN_MS = 60_000;

/**
 * Drain the events queue. A message sent before `scannedFromMs` (the start of the last complete scan, less
 * STALE_MARGIN_MS) is stale: that scan already read its PR, so it is deleted unread. The rest are fresh: each named PR
 * is refreshed once, then those messages are deleted, so a failed refresh leaves them on the queue (at least once).
 * Receiving stops at a short batch, the time budget, MAX_RECEIVES * 10 fresh messages or MAX_STALE_RECEIVES receives.
 * Only fresh messages cost GraphQL, so a stale backlog drains up to 1,000 a pass for no more than before.
 */
export const drainEvents = Effect.fn("TrainHost.drainEvents")(function* (
  url: string,
  firstWaitSeconds: number,
  scannedFromMs: number,
) {
  const aws = yield* TrainAws.Service;
  const train = yield* Train.Service;
  const startMs = yield* Clock.currentTimeMillis;
  const cutoffMs = scannedFromMs - STALE_MARGIN_MS;
  // A message without SentTimestamp gives NaN, which is never below the cutoff: it counts as fresh.
  const isStale = (m: SqsMessage) => Number(m.Attributes?.SentTimestamp) < cutoffMs;
  const stale: SqsMessage[] = [];
  const msgs: SqsMessage[] = [];
  for (let i = 0; i < MAX_STALE_RECEIVES; i++) {
    const got = (yield* aws.sqsReceive(url, i === 0 ? firstWaitSeconds : 0)).Messages ?? [];
    const fresh = got.filter((m) => !isStale(m));
    stale.push(...got.filter(isStale));
    msgs.push(...fresh);
    if (got.length < 10 || (yield* Clock.currentTimeMillis) - startMs >= DRAIN_BUDGET_MS) break;
    if (msgs.length >= MAX_RECEIVES * 10) break;
  }
  if (!stale.length && !msgs.length) return;
  if (stale.length) yield* aws.sqsDelete(url, stale.map((m) => m.ReceiptHandle));
  const headCache = new Map<string, number | undefined>();
  const bodies = msgs.map((m) => m.Body);
  for (const b of bodies) {
    const parsed = decodeTrainEvent(b);
    if (Option.isSome(parsed) && typeof parsed.value.check?.head_sha === "string") {
      const sha = parsed.value.check.head_sha;
      if (!headCache.has(sha)) {
        headCache.set(sha, Option.getOrUndefined(yield* train.numberForHead(sha)));
      }
    }
  }
  const prs = prsFromEvents(bodies, (sha) => headCache.get(sha));
  if (prs.length) yield* train.refresh(prs);
  if (msgs.length) yield* aws.sqsDelete(url, msgs.map((m) => m.ReceiptHandle));
  const received = stale.length + msgs.length;
  yield* Effect.logInfo("train.events").pipe(
    Effect.annotateLogs({ received, stale: stale.length, fresh: msgs.length, prs: prs.length, deleted: received }),
  );
});

/**
 * Stage `implementer-context.json` in the private `0700` staging directory (`O_CREAT|O_EXCL`), set group to the
 * read-only context directory's group (`shrincs-work`) with mode `0640`, and atomically `renameSync` into place.
 * Even if a symlink somehow existed at `contextFile`, POSIX `rename` replaces it rather than following it (SEC-03).
 */
export function writeContextFileAtomic(stagingDir: string, contextFile: string, text: string): void {
  const contextDir = dirname(contextFile);
  mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
  mkdirSync(contextDir, { recursive: true, mode: 0o750 });
  const tmp = join(
    stagingDir,
    `implementer-context.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 10)}.tmp`,
  );
  try {
    writeFileSync(tmp, text, { mode: 0o600, flag: "wx" });
    const contextGid = statSync(contextDir).gid;
    const myGid = process.getgid?.();
    if (myGid !== undefined && contextGid !== myGid) {
      chownSync(tmp, -1, contextGid);
    }
    chmodSync(tmp, 0o640);
    renameSync(tmp, contextFile);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

const fetchContextIndex = Effect.fn("TrainHost.fetchContextIndex")(function* (
  taskApiBase: string,
  stagingDir: string,
  contextFile: string,
  proxy: Option.Option<string>,
) {
  return yield* Effect.tryPromise({
    try: async (signal) => {
      const r = await fetch(`${taskApiBase}/api/v1/implementer/context-index`, {
        signal: AbortSignal.any([signal, AbortSignal.timeout(20_000)]),
        ...(Option.isSome(proxy) ? { proxy: proxy.value } : {}),
      } as RequestInit);
      if (!r.ok) throw new Error(String(r.status));
      const text = await r.text();
      writeContextFileAtomic(stagingDir, contextFile, text);
      return contextFile as string | null;
    },
    catch: (cause) => cause,
  }).pipe(
    Effect.catch(() =>
      Effect.logWarning("train.context-index-unavailable").pipe(Effect.as(null as string | null)),
    ),
  );
});

export class LockLost extends Schema.TaggedError<LockLost>()(
  "Train.LockLost",
  {
    owner: Schema.String,
  },
) {}

/** How often the writer lease is renewed while a cycle runs (the lease is `TrainDynamoState.lock`'s, 300 s). */
export const LOCK_RENEW_EVERY = Duration.seconds(30);
/** The lease length `TrainDynamoState.lock` grants by default; a writer without a confirmed renewal stops at expiry. */
export const LOCK_LEASE_MS = 300_000;

export interface LockHeartbeatOptions {
  /** How long renewals may fail before the lease is treated as expired (default `LOCK_LEASE_MS`). */
  readonly leaseMs?: number;
  /** Clear local ownership before failing with LockLost, so no status write follows a refused or expired lease. */
  readonly onLost?: () => Effect.Effect<void>;
  /**
   * When the lock request that granted this lease started (default: now). `TrainDynamoState.lock` computes expiry
   * before its request returns, so the deadline runs from this instant, not from when `withLockHeartbeat` starts.
   */
  readonly grantRequestedAtMs?: number;
}

/**
 * Runs `work` while renewing the writer lease every `LOCK_RENEW_EVERY`. A renewal that fails to reach DynamoDB is
 * logged (`train.lock-renew-failed`) and the next one tries again, but no renewal can extend the lease past its
 * independent deadline: each renewal request races the deadline, so a slow, hung or late-confirming request cannot
 * extend ownership. Once `leaseMs` has passed since the last timely confirmation (or the grant request started),
 * the writer logs `train.lock-expired` and interrupts `work` with `LockLost`. A renewal DynamoDB refuses means
 * another writer holds the lock: it logs `train.lock-lost` and interrupts `work` with `LockLost`. Before failing it
 * calls `onLost`, so publication stops using a lease this process can no longer confirm. The cycle's push is
 * uninterruptible, so it stops before the push or after it, never inside it.
 */
export const withLockHeartbeat = <A, E, R>(
  renew: Effect.Effect<boolean, TrainStateError>,
  owner: string,
  work: Effect.Effect<A, E, R>,
  options: LockHeartbeatOptions = {},
): Effect.Effect<A, E | LockLost | TrainStateError, R> => {
  const leaseMs = options.leaseMs ?? LOCK_LEASE_MS;
  const renewEveryMs = Duration.toMillis(LOCK_RENEW_EVERY);
  const lost = (msg: string, fields: Record<string, unknown>) =>
    Effect.logWarning(msg).pipe(
      Effect.annotateLogs({ owner, ...fields }),
      Effect.andThen(Effect.suspend(() => options.onLost?.() ?? Effect.void)),
      Effect.andThen(Effect.fail(new LockLost({ owner }))),
    );
  const heartbeat = Effect.gen(function* () {
    const startMs = options.grantRequestedAtMs ?? (yield* Clock.currentTimeMillis);
    let confirmedMs = startMs;
    let nextRenewMs = startMs + renewEveryMs;
    const expire = (nowMs: number) =>
      lost("train.lock-expired", { since_last_renewal_ms: nowMs - confirmedMs, lease_ms: leaseMs });
    for (;;) {
      const deadlineMs = confirmedMs + leaseMs;
      const waitUntilMs = Math.min(nextRenewMs, deadlineMs);
      const nowMs = yield* Clock.currentTimeMillis;
      if (nowMs < waitUntilMs) yield* Effect.sleep(Duration.millis(waitUntilMs - nowMs));
      const beatStartedMs = yield* Clock.currentTimeMillis;
      if (beatStartedMs >= deadlineMs) return yield* expire(beatStartedMs);
      const outcome = yield* Effect.raceFirst(
        renew.pipe(
          Effect.map((ok) => (ok ? ("renewed" as const) : ("refused" as const))),
          Effect.catchTag("Train.StateError", (e) =>
            Effect.logWarning("train.lock-renew-failed").pipe(
              Effect.annotateLogs({ error: String(e.cause).slice(0, 200) }),
              Effect.as("error" as const),
            ),
          ),
        ),
        Effect.sleep(Duration.millis(deadlineMs - beatStartedMs)).pipe(Effect.as("expired" as const)),
      );
      const confirmedAtMs = yield* Clock.currentTimeMillis;
      if (outcome === "refused") return yield* lost("train.lock-lost", {});
      if (outcome === "expired" || confirmedAtMs >= deadlineMs) return yield* expire(confirmedAtMs);
      if (outcome === "renewed") confirmedMs = beatStartedMs;
      nextRenewMs = confirmedAtMs + renewEveryMs;
    }
  });
  return Effect.raceFirst(work, heartbeat);
};

/**
 * Runs `work` under `withLockHeartbeat` with the shared `lockHeld` ref wired as the daemon does: ownership is cleared
 * when the pass ends (including interruption), a renewal is refused, or the lease expires.
 */
export const withHeldLease = <A, E, R>(
  lockHeld: Ref.Ref<boolean>,
  renew: Effect.Effect<boolean, TrainStateError>,
  owner: string,
  work: Effect.Effect<A, E, R>,
  options: Omit<LockHeartbeatOptions, "onLost"> = {},
): Effect.Effect<A, E | LockLost | TrainStateError, R> =>
  Effect.gen(function* () {
    const now = yield* Clock.currentTimeMillis;
    const grantRequestedAtMs = options.grantRequestedAtMs ?? now;
    const leaseMs = options.leaseMs ?? LOCK_LEASE_MS;
    // A delayed acquisition can arrive after another writer has taken over.
    if (now >= grantRequestedAtMs + leaseMs) {
      yield* Effect.logWarning("train.lock-expired").pipe(
        Effect.annotateLogs({ owner, since_last_renewal_ms: now - grantRequestedAtMs, lease_ms: leaseMs }),
      );
      return yield* Effect.fail(new LockLost({ owner }));
    }
    yield* Ref.set(lockHeld, true);
    return yield* withLockHeartbeat(renew, owner, work, {
      grantRequestedAtMs, leaseMs,
      onLost: () => Ref.set(lockHeld, false),
    });
  }).pipe(Effect.ensuring(Ref.set(lockHeld, false)));

/** How often a running cycle refreshes status.json while it is in flight. */
export const STATUS_HEARTBEAT_EVERY = Duration.seconds(30);
/** A cycle still running after this long is reported as stalled (well above normal cycles and a six-minute full scan). */
export const STATUS_STALLED_AFTER_MS = 10 * 60_000;

export interface CycleFailure {
  /** When the cycle failed (ISO). */
  readonly at: string;
  /** When that cycle started (ISO). */
  readonly started_at: string;
  /** One-line failure summary. */
  readonly error: string;
}

export interface PublishFailure {
  readonly at: string;
  readonly error: string;
}

/**
 * What the public status knows independently of PR data: the start and finish of the current or most recent cycle,
 * when fresh status/prs/batches data was last successfully published, and the last cycle or publish failure.
 */
export interface StatusFreshness {
  readonly cycleStartedAtMs: number | null;
  readonly cycleFinishedAtMs: number | null;
  readonly lastSuccessAtMs: number | null;
  readonly lastFailure: CycleFailure | null;
  readonly lastPublishFailure: PublishFailure | null;
}

export interface StatusFields {
  readonly mode: string;
  readonly eligible: number;
  readonly skips: Record<string, number>;
  readonly graphqlRemaining?: number;
}

/** Stable categories allowed in public status documents; detailed errors stay in logs. */
export const PUBLIC_FAILURE = {
  lockLost: "lock_lost",
  state: "state_error",
  check: "check_error",
  cycle: "cycle_error",
  internal: "internal_error",
  publish: "publish_error",
} as const;

export type PublicFailureCategory = (typeof PUBLIC_FAILURE)[keyof typeof PUBLIC_FAILURE];

const PUBLIC_FAILURE_VALUES = new Set<string>(Object.values(PUBLIC_FAILURE));

/** Never put an exception message in a public document, even if a caller passes one. */
export const asPublicFailureCategory = (value: string): PublicFailureCategory =>
  PUBLIC_FAILURE_VALUES.has(value) ? (value as PublicFailureCategory) : PUBLIC_FAILURE.cycle;

/** Classify a cycle failure for public status while the full cause remains in the log. */
export const publicFailureCategory = (cause: Cause.Cause<unknown>): PublicFailureCategory => {
  let category: PublicFailureCategory = PUBLIC_FAILURE.cycle;
  for (const reason of cause.reasons) {
    if (Cause.isDieReason(reason)) return PUBLIC_FAILURE.internal;
    if (Cause.isFailReason(reason)) {
      const error = reason.error;
      const tag = typeof error === "object" && error !== null ? (error as { _tag?: unknown })._tag : undefined;
      if (tag === "Train.LockLost") return PUBLIC_FAILURE.lockLost;
      if (tag === "Train.StateError") category = PUBLIC_FAILURE.state;
      else if (tag === "Train.CheckError") category = PUBLIC_FAILURE.check;
    }
  }
  return category;
};

export interface StatusContext {
  readonly book: StatusBook;
  readonly freshness: Ref.Ref<StatusFreshness>;
  readonly statusBase: Ref.Ref<Record<string, unknown>>;
  readonly publishDocs: (docs: Record<string, unknown>) => Effect.Effect<void, unknown>;
  /** The writer lease still belongs to this process; cleared when a renewal is refused or expires, and at pass end. */
  readonly lockHeld: Ref.Ref<boolean>;
}

export const initialStatusFreshness = (): StatusFreshness => ({
  cycleStartedAtMs: null,
  cycleFinishedAtMs: null,
  lastSuccessAtMs: null,
  lastFailure: null,
  lastPublishFailure: null,
});

export const beginStatusCycle = (f: StatusFreshness, startedAtMs: number): StatusFreshness => ({
  ...f,
  cycleStartedAtMs: startedAtMs,
  cycleFinishedAtMs: null,
});

export const failStatusCycle = (
  f: StatusFreshness,
  startedAtMs: number,
  failedAtMs: number,
  category: string,
): StatusFreshness => ({
  ...f,
  cycleStartedAtMs: startedAtMs,
  cycleFinishedAtMs: failedAtMs,
  lastFailure: {
    at: new Date(failedAtMs).toISOString(),
    started_at: new Date(startedAtMs).toISOString(),
    error: asPublicFailureCategory(category),
  },
});

const isoOrNull = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());

/** Freshness fields shared by every status.json write: cycle start/finish, stall, data age and failures. */
export const statusFreshnessFields = (
  f: StatusFreshness,
  nowMs: number,
  stalledAfterMs = STATUS_STALLED_AFTER_MS,
): Record<string, unknown> => {
  const started = f.cycleStartedAtMs;
  const inProgress = started !== null && f.cycleFinishedAtMs === null;
  const stalled = started !== null && f.cycleFinishedAtMs === null && nowMs - started >= stalledAfterMs;
  const stale = f.lastSuccessAtMs === null || f.lastFailure !== null || f.lastPublishFailure !== null || inProgress;
  return {
    cycle_started_at: isoOrNull(f.cycleStartedAtMs),
    cycle_finished_at: isoOrNull(f.cycleFinishedAtMs),
    cycle_in_progress: inProgress,
    stalled,
    stale,
    last_success_at: isoOrNull(f.lastSuccessAtMs),
    last_success_age_ms: f.lastSuccessAtMs === null ? null : Math.max(0, nowMs - f.lastSuccessAtMs),
    last_failure: f.lastFailure,
    last_publish_failure: f.lastPublishFailure,
  };
};

/**
 * status.json for a cycle start, heartbeat or failure. It keeps the last successful snapshot's updated_at and
 * never advances PR/batches timestamps: only a fresh successful publish may say old data is new.
 */
export const heartbeatStatusDocument = (
  base: Record<string, unknown>,
  freshness: StatusFreshness,
  nowMs: number,
  stalledAfterMs = STATUS_STALLED_AFTER_MS,
): Record<string, unknown> => ({
  ...base,
  updated_at: isoOrNull(freshness.lastSuccessAtMs),
  heartbeat_at: new Date(nowMs).toISOString(),
  ...statusFreshnessFields(freshness, nowMs, stalledAfterMs),
});

export const makeStatusContext = (opts: {
  readonly book: StatusBook;
  readonly mode: Mode;
  readonly publishDocs: StatusContext["publishDocs"];
  readonly lockHeld?: Ref.Ref<boolean>;
}): Effect.Effect<StatusContext> =>
  Effect.gen(function* () {
    const base = opts.book.documents({ mode: opts.mode, eligible: 0, skips: {} }, 0) as Record<
      string,
      Record<string, unknown>
    >;
    const lockHeld = opts.lockHeld ?? (yield* Ref.make(true));
    return {
      book: opts.book,
      freshness: yield* Ref.make(initialStatusFreshness()),
      statusBase: yield* Ref.make<Record<string, unknown>>(base["status.json"] ?? {}),
      publishDocs: opts.publishDocs,
      lockHeld,
    };
  });

const skipWithoutLease = (operation: string) =>
  Effect.logWarning("train.publish-skipped").pipe(Effect.annotateLogs({ operation, reason: "lock_not_held" }));

const logPublishFailed = (error: unknown, extra: Record<string, unknown> = {}) =>
  Effect.logWarning("train.publish-failed").pipe(
    Effect.annotateLogs({ category: PUBLIC_FAILURE.publish, error: causeSummary(Cause.fail(error)), ...extra }),
  );

/** Write status.json only: in-flight, stalled or failed cycles never rewrite prs.json or batches.json. */
export const publishStatusHeartbeat = (ctx: StatusContext, nowMs: number): Effect.Effect<void> =>
  Effect.gen(function* () {
    if (!(yield* Ref.get(ctx.lockHeld))) {
      yield* skipWithoutLease("heartbeat");
      return;
    }
    const freshness = yield* Ref.get(ctx.freshness);
    const base = yield* Ref.get(ctx.statusBase);
    const doc = heartbeatStatusDocument(base, freshness, nowMs);
    yield* ctx.publishDocs({ "status.json": doc }).pipe(
      Effect.catch((e) => logPublishFailed(e, { heartbeat: true })),
    );
  });

export const publishCycleFailure = (
  ctx: StatusContext,
  startedAtMs: number,
  failedAtMs: number,
  category: string,
): Effect.Effect<void> =>
  Effect.gen(function* () {
    if (!(yield* Ref.get(ctx.lockHeld))) {
      yield* skipWithoutLease("cycle-failure");
      return;
    }
    yield* Ref.update(ctx.freshness, (f) => failStatusCycle(f, startedAtMs, failedAtMs, category));
    yield* publishStatusHeartbeat(ctx, failedAtMs);
  });

/**
 * Publish fresh status/prs/batches after a successful cycle. last_success_at advances only after all three puts
 * succeed; a failed put records last_publish_failure and leaves the old last_success_at in place. The documents are
 * separate PUTs, so this is not atomic: an interruption or failed put can leave earlier documents written, and an
 * already-sent PUT cannot be retracted by interrupting this fiber. status.json is written last and only while the
 * writer still holds a confirmed lease when publication starts.
 */
export const publishFreshCycle = (
  ctx: StatusContext,
  startedAtMs: number,
  finishedAtMs: number,
  fields: StatusFields,
): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    if (!(yield* Ref.get(ctx.lockHeld))) {
      yield* skipWithoutLease("fresh-cycle");
      return false;
    }
    const prev = yield* Ref.get(ctx.freshness);
    const freshState: StatusFreshness = {
      ...prev,
      cycleStartedAtMs: startedAtMs,
      cycleFinishedAtMs: finishedAtMs,
      lastSuccessAtMs: finishedAtMs,
      lastFailure: null,
      lastPublishFailure: null,
    };
    const all = ctx.book.documents(fields, finishedAtMs) as Record<string, Record<string, unknown>>;
    const statusDoc = {
      ...(all["status.json"] ?? {}),
      updated_at: new Date(finishedAtMs).toISOString(),
      heartbeat_at: new Date(finishedAtMs).toISOString(),
      ...statusFreshnessFields(freshState, finishedAtMs),
    };
    // Data documents go first: status.json never claims a fresh publish before prs/batches were written.
    const docs: Record<string, unknown> = {};
    if (all["prs.json"]) docs["prs.json"] = all["prs.json"];
    if (all["batches.json"]) docs["batches.json"] = all["batches.json"];
    docs["status.json"] = statusDoc;
    return yield* ctx.publishDocs(docs).pipe(
      Effect.as(true),
      Effect.tap(() => Ref.set(ctx.freshness, freshState)),
      Effect.tap(() => Ref.set(ctx.statusBase, statusDoc)),
      Effect.catch((e) =>
        Effect.gen(function* () {
          const nowMs = yield* Clock.currentTimeMillis;
          yield* logPublishFailed(e);
          if (!(yield* Ref.get(ctx.lockHeld))) {
            yield* skipWithoutLease("publish-failure");
            return false;
          }
          yield* Ref.update(ctx.freshness, (f) => ({
            ...f,
            cycleStartedAtMs: startedAtMs,
            cycleFinishedAtMs: finishedAtMs,
            lastPublishFailure: { at: new Date(nowMs).toISOString(), error: PUBLIC_FAILURE.publish },
          }));
          yield* publishStatusHeartbeat(ctx, nowMs);
          return false;
        }),
      ),
    );
  });

/** Publish a start heartbeat, then refresh status.json every `every` while `work` runs; always stops the loop. */
export const withStatusHeartbeat = <A, E, R>(
  ctx: StatusContext,
  work: Effect.Effect<A, E, R>,
  every: Duration.Duration = STATUS_HEARTBEAT_EVERY,
): Effect.Effect<A, E, R> =>
  Effect.gen(function* () {
    yield* publishStatusHeartbeat(ctx, yield* Clock.currentTimeMillis);
    const fiber = yield* Effect.forkChild(
      Effect.gen(function* () {
        for (;;) {
          yield* Effect.sleep(every);
          yield* publishStatusHeartbeat(ctx, yield* Clock.currentTimeMillis);
        }
      }),
    );
    return yield* Effect.ensuring(work, Fiber.interrupt(fiber));
  });

/** Start a cycle, heartbeat while it runs, publish a failure heartbeat if it fails, and return its exit. */
export const runMonitoredCycle = <A, E, R>(
  ctx: StatusContext,
  startedAtMs: number,
  work: Effect.Effect<A, E, R>,
  heartbeatEvery: Duration.Duration = STATUS_HEARTBEAT_EVERY,
): Effect.Effect<Exit.Exit<A, E>, never, R> =>
  Effect.gen(function* () {
    yield* Ref.update(ctx.freshness, (f) => beginStatusCycle(f, startedAtMs));
    const exit = yield* withStatusHeartbeat(ctx, Effect.exit(work), heartbeatEvery);
    if (Exit.isFailure(exit) && !Cause.hasInterruptsOnly(exit.cause)) {
      const category = publicFailureCategory(exit.cause);
      const detail = causeSummary(exit.cause);
      if (category === PUBLIC_FAILURE.lockLost || !(yield* Ref.get(ctx.lockHeld))) {
        yield* Effect.logWarning("train.failure-status-skipped").pipe(
          Effect.annotateLogs({ category, cause: detail, reason: "lock_not_held" }),
        );
      } else {
        const failedAtMs = yield* Clock.currentTimeMillis;
        yield* Effect.logWarning("train.cycle-failed").pipe(
          Effect.annotateLogs({ category, cause: detail }),
        );
        yield* publishCycleFailure(ctx, startedAtMs, failedAtMs, category);
      }
    }
    return exit;
  });

/** Retry a daemon pass after any non-interrupt failure, logging it and waiting a minute; interrupts pass through. */
export const backoffPassFailures = <E, R>(
  pass: Effect.Effect<void, E, R>,
): Effect.Effect<void, E, R> =>
  pass.pipe(
    Effect.catchCauseIf(
      (cause) => !Cause.hasInterruptsOnly(cause),
      (cause) =>
        Effect.logError("train.error", cause).pipe(
          Effect.annotateLogs({ error: causeSummary(cause) }),
          // A failed pass starts over: never retry faster than once a minute.
          Effect.andThen(Effect.sleep(Duration.seconds(60))),
        ),
    ),
  );

export const runDaemon = (env: Record<string, string | undefined> = process.env) =>
  Effect.gen(function* () {
    const cfg = yield* readHostConfig(env);
    const [owner, name] = cfg.contentRepo.split("/") as [string, string];
    const book = new StatusBook();
    const stagingDir = Option.getOrElse(cfg.stagingDir, () => join(cfg.workDir, "..", "staging"));
    const contextDir = Option.getOrElse(cfg.contextDir, () => join(cfg.workDir, "..", "context"));
    const contextFile = join(contextDir, "implementer-context.json");
    const deps = join(cfg.workDir, "..", "deps");

    const awsLayer = TrainAws.layer({ region: cfg.awsRegion, env });
    const gitLayer = TrainGit.layer(cfg.mirrorDir);
    const tokenLayer = TrainTokenSource.brokerLayer(cfg.brokerFunctionName).pipe(Layer.provide(awsLayer));
    const githubLayer = TrainGitHub.layer({
      proxy: Option.getOrUndefined(cfg.httpsProxy),
    }).pipe(Layer.provide(tokenLayer));
    const dynamoLayer = TrainDynamoState.layer(cfg.stateTable).pipe(Layer.provide(awsLayer));
    const verdictLayer = hygieneVerdictLayer(cfg.hygieneFunctionName, cfg.contentRepo).pipe(Layer.provide(awsLayer));

    const sinkLayer = Layer.effect(
      StateSink,
      Effect.gen(function* () {
        const state = yield* TrainDynamoState.Service;
        return StateSink.of({
          report: Effect.fn("TrainHost.sink.report")(function* (r: CycleReport) {
            book.cycle(r);
            yield* state.report(r);
          }),
          prState: Effect.fn("TrainHost.sink.prState")(function* (
            pr: number,
            st: PrRecordState,
            detail: Record<string, unknown>,
          ) {
            const nowMs = yield* Clock.currentTimeMillis;
            book.set(
              pr,
              {
                state: st as "merged" | "would-merge" | "dropped",
                ...(typeof detail.reason === "string" ? { reason: detail.reason } : {}),
                ...(typeof detail.tip === "string" ? { tip: detail.tip } : {}),
              },
              nowMs,
            );
            yield* state.prState(pr, st, detail);
          }),
        });
      }),
    ).pipe(Layer.provide(dynamoLayer));

    const checkRunnerLayer = Layer.effect(
      CheckRunner,
      Effect.gen(function* () {
        const git = yield* TrainGit.Service;
        return CheckRunner.of({
          run: Effect.fn("TrainHost.checkRunner.run")(function* (batch) {
            return yield* Effect.scoped(
              Effect.gen(function* () {
                const d = yield* ensureDeps(batch.tip, deps, env).pipe(
                  Effect.provideService(TrainGit.Service, git),
                );
                const tree = join(cfg.workDir, "batch-current");
                const manifests = yield* manifestPaths(batch.tip).pipe(
                  Effect.provideService(TrainGit.Service, git),
                );
                yield* materializeIncremental(cfg.mirrorDir, batch.tip, tree, d, manifests, env, stagingDir);
                const ctx = yield* fetchContextIndex(cfg.taskApiBase, stagingDir, contextFile, cfg.httpsProxy);
                return yield* askChecker(cfg.checkerSocket, { tree, context: ctx });
              }),
            ).pipe(
              Effect.mapError((cause) => new TrainCheckError({ message: String(cause).slice(0, 300), cause })),
            );
          }),
        });
      }),
    ).pipe(Layer.provide(gitLayer));

    const trainConfigLayer = Layer.succeed(TrainConfigService, {
      mode: cfg.mode,
      owner,
      name,
      base: cfg.defaultBranch,
      mirrorDir: cfg.mirrorDir,
      workDir: cfg.workDir,
      maxBatch: cfg.maxBatch,
      maxPerHour: cfg.maxPerHour,
      minGraphqlRemaining: cfg.minGraphqlRemaining,
      parkFile: join(cfg.workDir, "..", "parked.json"),
      closeDropped: cfg.mode === "live",
      allowMissingActionsAfterMs: 10 * 60_000,
      holdForQueue: cfg.holdForQueue,
      queueStarveMs: cfg.queueStarveMinutes * 60_000,
      ignoreHoldInDryRun: cfg.ignoreHoldInDryRun,
      scanPageDelayMs: cfg.scanPageDelayMs,
      identity: { name: cfg.gitIdentityName, email: cfg.gitIdentityEmail },
    });

    const appLayer = Train.layer.pipe(
      Layer.provide(Layer.mergeAll(trainConfigLayer, gitLayer, githubLayer, checkRunnerLayer, sinkLayer, verdictLayer)),
      Layer.provideMerge(Layer.mergeAll(awsLayer, githubLayer, dynamoLayer)),
    );

    yield* Effect.gen(function* () {
      const aws = yield* TrainAws.Service;
      const gh = yield* TrainGitHub.Service;
      const state = yield* TrainDynamoState.Service;
      const train = yield* Train.Service;

      const lockHeld = yield* Ref.make(false);
      const statusCtx = yield* makeStatusContext({
        book,
        mode: cfg.mode,
        publishDocs: (docs) =>
          publish(cfg.statusBucket, docs).pipe(Effect.provideService(TrainAws.Service, aws)),
        lockHeld,
      });

      const startMs = yield* Clock.currentTimeMillis;
      const me = `${cfg.hostname}-${process.pid}-${startMs}`;

      yield* train.ensureMirror();
      yield* Effect.logInfo("train.start").pipe(Effect.annotateLogs({ mode: cfg.mode, owner: me }));

      const onePass = Effect.gen(function* () {
        const grantRequestedAtMs = yield* Clock.currentTimeMillis;
        const locked = yield* state.lock(me);
        if (!locked) {
          yield* Ref.set(lockHeld, false);
          yield* Effect.logInfo("train.lock-wait");
          yield* state.status({ mode: cfg.mode, waiting: "lock held by another writer" });
          yield* Effect.sleep(Duration.seconds(30));
          return;
        }
        const cycleStartedMs = yield* Clock.currentTimeMillis;
        const lockedWork = Effect.gen(function* () {
          const exit = yield* runMonitoredCycle(
            statusCtx,
            cycleStartedMs,
            Effect.gen(function* () {
              const r = yield* train.cycle();
              const eligible = yield* train.eligibleCount();
              const skips = yield* train.skipCounts();
              const ghStats = yield* gh.stats();

              yield* state.status({
                mode: cfg.mode,
                eligible,
                skips,
                last: { at: r.at, held: r.held, pushed: r.pushed?.prs.length ?? 0, dry_run: r.pushed?.dryRun, ms: r.ms },
                graphql_remaining: ghStats.lastRate?.remaining,
              });

              const finishedMs = yield* Clock.currentTimeMillis;
              for (const [num, v] of yield* train.verdicts()) {
                const prev = book.prs.get(num);
                if (!prev || prev.state === "eligible" || prev.state === "skipped") {
                  book.set(num, v.ok ? { state: "eligible", head: v.headOid } : { state: "skipped", reason: v.skip }, finishedMs);
                }
              }
              return { r, eligible, skips, finishedMs, graphqlRemaining: ghStats.lastRate?.remaining };
            }),
          );
          if (Exit.isFailure(exit)) return yield* Effect.failCause(exit.cause);
          const { r, eligible, skips, finishedMs, graphqlRemaining } = exit.value;
          const published = yield* publishFreshCycle(statusCtx, cycleStartedMs, finishedMs, {
            mode: cfg.mode,
            eligible,
            skips,
            graphqlRemaining,
          });

          yield* Effect.logInfo("train.cycle").pipe(
            Effect.annotateLogs({
              held: r.held,
              candidates: r.candidates,
              pushed: r.pushed?.prs.length ?? 0,
              dropped: r.batch?.dropped.length ?? 0,
              rebuilds: r.batch?.rebuilds ?? 0,
              failures: r.batch?.failures?.slice(0, 12),
              ms: r.ms,
              points: r.graphqlPoints,
              published,
            }),
          );

          // Pushed or a full batch waiting: go again at once. Otherwise wait for a wake-up (long poll, 20 s).
          const busy = (r.pushed && !r.pushed.dryRun) || r.candidates >= train.config.maxBatch;
          yield* drainEvents(cfg.eventsQueueUrl, busy ? 0 : 20, yield* train.lastScanAt());
        });
        // Renew throughout the locked pass: initial status heartbeat, cycle, reads, publication and the event drain.
        // Ownership is cleared when the pass ends, a renewal is refused, or renewals stay unconfirmed past the lease.
        yield* withHeldLease(lockHeld, state.lock(me), me, lockedWork, { grantRequestedAtMs });
      }).pipe(backoffPassFailures);

      yield* onePass.pipe(Effect.repeat(Schedule.forever));
    }).pipe(Effect.provide(appLayer));
  }).pipe(Effect.provide(Logger.layer([flatJsonLogger])));

/**
 * The log line for a daemon fiber that ended, or undefined when nothing went wrong: it runs forever, and an
 * interruption alone is the SIGINT/SIGTERM stop. Anything else (bad config, a failed layer or mirror setup) is a
 * startup failure the service manager should see.
 */
export const daemonExitLine = (exit: Exit.Exit<unknown, unknown>): Record<string, string> | undefined =>
  Exit.isFailure(exit) && !Cause.hasInterruptsOnly(exit.cause)
    ? { level: "error", msg: "train.startup-failed", cause: causeSummary(exit.cause) }
    : undefined;

if (process.argv[1] && /(?:host\.ts|train\.js)$/.test(process.argv[1])) {
  const fiber = Effect.runFork(runDaemon(process.env));
  fiber.addObserver((exit) => {
    const line = daemonExitLine(exit);
    if (line === undefined) return;
    console.log(JSON.stringify(line));
    process.exit(1);
  });
  const stop = () => {
    void Effect.runPromise(Fiber.interrupt(fiber)).finally(() => process.exit(0));
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

export * as TrainHost from "./host.ts";
