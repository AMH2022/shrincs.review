// dispatcher (03 §2.3 B "Job VM design", §2.3 D step 4; 01 REQ-583, REQ-585; threats T-10, T-11).
// SQS-triggered, reserved concurrency 1, so the cap checks below cannot race each other. Flow per PR event:
//   1. record `latest#<pr>` and re-send the event delayed by the debounce window (2 min);
//   2. when the delayed copy arrives and is still the latest push: cancel obsolete jobs for the PR, diff the touched
//      paths, and for each needed job type check the caps, consume the quota (`/internal/quotas/consume`, which also
//      reports maintainer exact-SHA approvals), launch the VM (Spot first) and stream the tarball to S3;
//   3. ask result-collector to open the `in_progress` check run (the dispatcher's broker scope is contents:read).
// DISPATCH_MODE (CONTRACT §1, ADR 5094): `live` runs PR events and drops `test` messages; `quarantine` drops PR events
// and runs phase 4 `test` messages (fixture from `test-fixtures/` instead of a GitHub tarball, no person, no GitHub).
import { createHash } from "node:crypto";
import { TransformStream } from "node:stream/web";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import { hashRecordMarkdown } from "../../../checker/src/auto-review.ts";
import { validateWitnessManifest } from "../../../checker/src/schema.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";
import {
  BOOT_GRACE_MIN, HOLD_MAX_SECONDS, JOB_TYPES, MAX_EVIDENCE_DIRS, SELFTESTS, TEST_EVIDENCE_DIRS, TEST_PR, TEST_SCENARIOS, TEST_SHA, evidenceDirs, inferObjectId, instanceKey, jobHoursUsed, jobId,
  jobTypesFor, latestKey, recordPathForObject, runningCount, sourcesOf, utcDay, type JobRecord, type Market, type Selftest, type TestScenario, type TestSpec, type WitnessJobMeta,
} from "./jobs.ts";
import type { CompareFile, DispatcherDeps, RunInstancesRequest } from "./ports.ts";

/** CONTRACT §2 test message (after validation). */
export interface TestMessage {
  type: "test";
  test_id: string;
  scenario: TestScenario;
  job_type: string;
  fixture_sha256?: string;
  market: Market;
  selftest: Selftest[];
  hold_seconds: number;
  deadline_minutes?: number;
  eligibility?: { pr: number; head_sha: string; author_id: number };
  deferrals: number;
}

export type DispatchMessage =
  | { type: "event"; event: NormalizedEvent }
  | { type: "debounced"; event: NormalizedEvent; deferrals: number }
  | { type: "requeue"; job_id: string; market: "on-demand"; deferrals?: number }
  | TestMessage
  | { type: "invalid-test"; reason: string };

export interface SqsEvent {
  Records: { messageId: string; body: string }[];
}

const JOB_EVENTS = new Set(["pull_request.opened", "pull_request.synchronize", "pull_request.reopened"]);
const SHA_RE = /^[0-9a-f]{40}$/;
const CAPACITY_ERRORS = new Set(["InsufficientInstanceCapacity", "SpotMaxPriceTooLow", "MaxSpotInstanceCountExceeded", "InsufficientCapacity", "UnfulfillableCapacity"]);
const TTL_DAYS = 30;
/**
 * How long a CANCELLED row whose terminate or collector call failed is retried by later messages: the jobs queue's
 * redelivery window (visibility timeout 1800 s x maxReceiveCount 3, infra/modules/runner-fleet) plus slack.
 */
export const CANCEL_RETRY_WINDOW_MS = 2 * 3600_000;

const TEST_ID_RE = /^p4-[a-z0-9-]{1,48}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const TEST_KEYS = new Set(["type", "test_id", "scenario", "job_type", "fixture_sha256", "market", "selftest", "hold_seconds", "deadline_minutes", "eligibility", "deferrals"]);
const isInt = (v: unknown, min: number, max: number): v is number => typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;

/**
 * Strict validation of a `type: "test"` body (CONTRACT §2): unknown keys, wrong types and out-of-range values are
 * rejected, never defaulted. `fixture_sha256` is required for VM scenarios and refused for `eligibility`;
 * `eligibility` is required for that scenario and refused otherwise. Returns the reason string on rejection.
 */
export function parseTestMessage(o: Record<string, unknown>): TestMessage | string {
  for (const k of Object.keys(o)) if (!TEST_KEYS.has(k)) return `unknown-key:${k.replace(/[^a-z0-9_-]/gi, "?").slice(0, 40)}`;
  if (typeof o.test_id !== "string" || !TEST_ID_RE.test(o.test_id)) return "test_id";
  if (typeof o.scenario !== "string" || !(TEST_SCENARIOS as readonly string[]).includes(o.scenario)) return "scenario";
  const scenario = o.scenario as TestScenario;
  if (typeof o.job_type !== "string" || !Object.hasOwn(JOB_TYPES, o.job_type)) return "job_type";
  const market = o.market ?? "spot";
  if (market !== "spot" && market !== "on-demand") return "market";
  const selftest: unknown = o.selftest ?? [];
  if (!Array.isArray(selftest) || new Set(selftest).size !== selftest.length || !selftest.every((t) => (SELFTESTS as readonly unknown[]).includes(t))) return "selftest";
  const hold = o.hold_seconds ?? 0;
  if (!isInt(hold, 0, HOLD_MAX_SECONDS)) return "hold_seconds";
  if (o.deadline_minutes !== undefined && !isInt(o.deadline_minutes, 5, 25)) return "deadline_minutes";
  const deferrals = o.deferrals ?? 0;
  if (!isInt(deferrals, 0, 1000)) return "deferrals";
  const msg: TestMessage = {
    type: "test", test_id: o.test_id, scenario, job_type: o.job_type, market, selftest: selftest as Selftest[], hold_seconds: hold, deferrals,
    ...(o.deadline_minutes !== undefined ? { deadline_minutes: o.deadline_minutes as number } : {}),
  };
  if (scenario === "eligibility") {
    if (o.fixture_sha256 !== undefined) return "fixture_sha256";
    const e = o.eligibility;
    if (!e || typeof e !== "object" || Array.isArray(e)) return "eligibility";
    const el = e as Record<string, unknown>;
    if (Object.keys(el).some((k) => k !== "pr" && k !== "head_sha" && k !== "author_id")) return "eligibility";
    if (!isInt(el.pr, 1, 2 ** 31) || typeof el.head_sha !== "string" || !SHA_RE.test(el.head_sha) || !isInt(el.author_id, 1, Number.MAX_SAFE_INTEGER)) return "eligibility";
    msg.eligibility = { pr: el.pr, head_sha: el.head_sha, author_id: el.author_id };
  } else {
    if (o.eligibility !== undefined) return "eligibility";
    if (typeof o.fixture_sha256 !== "string" || !SHA256_RE.test(o.fixture_sha256)) return "fixture_sha256";
    msg.fixture_sha256 = o.fixture_sha256;
  }
  return msg;
}

/** Parse a queue body: a bare NormalizedEvent from webhook-ingest, or one of our own envelopes. */
export function parseMessage(body: string): DispatchMessage | undefined {
  let v: unknown;
  try {
    v = JSON.parse(body);
  } catch {
    return undefined;
  }
  if (!v || typeof v !== "object") return undefined;
  const o = v as Record<string, unknown>;
  if (o.type === "test") {
    const t = parseTestMessage(o);
    return typeof t === "string" ? { type: "invalid-test", reason: t } : t;
  }
  if (o.type === "requeue" && typeof o.job_id === "string" && o.market === "on-demand") {
    return { type: "requeue", job_id: o.job_id, market: "on-demand", deferrals: typeof o.deferrals === "number" ? o.deferrals : 0 };
  }
  if (o.type === "debounced" && o.event && typeof o.event === "object") {
    return { type: "debounced", event: o.event as NormalizedEvent, deferrals: typeof o.deferrals === "number" ? o.deferrals : 0 };
  }
  if (o.type === "event" && o.event && typeof o.event === "object") return { type: "event", event: o.event as NormalizedEvent };
  if (typeof o.kind === "string") return { type: "event", event: o as unknown as NormalizedEvent };
  return undefined;
}

/** A PR event the dispatcher acts on: opened/synchronize/reopened, open, matching repo/baseRef, with a well-formed head SHA. */
export function jobWorthy(
  ev: NormalizedEvent,
  opts?: { baseRef?: string; contentRepo?: string },
): ev is NormalizedEvent & { pr: NonNullable<NormalizedEvent["pr"]> } {
  if (
    !JOB_EVENTS.has(ev.kind) ||
    !ev.pr ||
    ev.pr.state !== "open" ||
    !SHA_RE.test(ev.pr.head_sha) ||
    !Number.isInteger(ev.pr.number) ||
    ev.pr.number <= 0 ||
    !Number.isInteger(ev.pr.author_id) ||
    ev.pr.author_id <= 0
  ) {
    return false;
  }
  if (opts?.baseRef && ev.pr.base_ref !== opts.baseRef) return false;
  if (opts?.contentRepo && ev.repo !== opts.contentRepo) return false;
  return true;
}

/**
 * Passes bytes through and errors at end of stream (name `FixtureMismatch`) unless their sha256 is `expected`. Placed
 * before the upload, so a mismatching fixture aborts the PutObject / multipart upload and no input object appears.
 */
export function verifySha256(expected: string): TransformStream<Uint8Array, Uint8Array> {
  const h = createHash("sha256");
  return new TransformStream({
    transform(chunk, ctl) {
      h.update(chunk);
      ctl.enqueue(chunk);
    },
    flush() {
      if (h.digest("hex") !== expected) throw named("FixtureMismatch", "fixture sha256 mismatch");
    },
  });
}

function named(name: string, msg: string): Error {
  const e = new Error(msg);
  e.name = name;
  return e;
}

/** Compute the exact `hashRecord` SHA-256 for a subject record's markdown text (matching API auto-review). */
export function computeJobRecordHash(recordPath: string, rawMarkdown: string): string | undefined {
  try {
    return hashRecordMarkdown(recordPath, rawMarkdown);
  } catch {
    return undefined;
  }
}

/** CONTRACT §3 `job.json`. `instance_id` is the bare instance ID; the host agent refuses unknown keys. */
export function jobFile(job: JobRecord, instanceId: string, evidence: readonly string[]): string {
  return JSON.stringify({
    schema: "shrincs-job-1",
    job_id: job.job_id,
    instance_id: instanceId,
    job_type: job.job_type,
    timeout_minutes: JOB_TYPES[job.job_type]?.timeout_min ?? 90,
    evidence_dirs: [...evidence],
    ...(job.object_id ? { object_id: job.object_id } : {}),
    ...(job.content_hash ? { content_hash: job.content_hash } : {}),
    ...(job.witness ? { witness: job.witness } : {}),
    test: job.test ? { scenario: job.test.scenario, selftest: [...job.test.selftest], hold_seconds: job.test.hold_seconds } : null,
  });
}

/** Errors past `maxBytes` with name `InputTooLarge`; the bytes are streamed through, never held. */
export function limitBytes(maxBytes: number): TransformStream<Uint8Array, Uint8Array> {
  let n = 0;
  return new TransformStream({
    transform(chunk, ctl) {
      n += chunk.byteLength;
      if (n > maxBytes) {
        const e = new Error(`input exceeds ${maxBytes} bytes`);
        e.name = "InputTooLarge";
        ctl.error(e);
        return;
      }
      ctl.enqueue(chunk);
    },
  });
}

export type Outcome = string; // e.g. "debouncing", "superseded", "no-job", "launched:<job>", "deferred:cap-running-vms"

function ttl(now: Date): number {
  return Math.floor(now.getTime() / 1000) + TTL_DAYS * 86400;
}

function iso(d: Date): string {
  return d.toISOString();
}

export class Dispatcher {
  constructor(private readonly d: DispatcherDeps) {}

  handle(msg: DispatchMessage): Promise<Outcome[]> {
    return Effect.runPromise(this.dispatch(msg));
  }

  private readonly dispatch = Effect.fnUntraced({ self: this }, function* (msg: DispatchMessage) {
    const mode = this.d.config.mode;
    if (msg.type === "test" || msg.type === "invalid-test") {
      // Test messages only ever run in quarantine (ADR 5094): in live mode webhook-ingest also holds SendMessage.
      if (mode !== "quarantine") return ["ignored:test-disabled"];
      if (msg.type === "invalid-test") return [`rejected:${msg.reason}`];
      return [yield* this.runTest(msg)];
    }
    if (msg.type === "requeue") return [yield* this.requeue(msg.job_id, msg.deferrals ?? 0)];
    if (mode !== "live") return ["quarantine:ignored"];
    const ev = msg.event;
    if (!jobWorthy(ev, { baseRef: this.d.config.baseRef, contentRepo: this.d.config.contentRepo })) return ["ignored"];
    if (msg.type === "event") {
      // Debounce (03 §2.3 B, 2 minutes): remember the newest head and look again when the window has passed.
      // A late delivery (reconciler redelivery, SQS retry) of an older push must not move `latest` back: it would
      // supersede the newer head and then cancel its jobs. The marker only advances by the PR's `updated_at`.
      // Read-then-put is race-free here because the dispatcher runs with reserved concurrency 1 (header).
      const updatedAt = ev.pr.updated_at;
      const prev = updatedAt === undefined ? undefined : yield* dispatchCall(() => this.d.jobs.getItem(latestKey(ev.pr.number)));
      if (prev && prev.kind === "latest" && prev.head_sha !== ev.pr.head_sha && isOlderPush(updatedAt, prev.updated_at)) return ["superseded"];
      const now = this.d.now();
      yield* dispatchCall(() => this.d.jobs.putItem({
        kind: "latest", job_id: latestKey(ev.pr.number), head_sha: ev.pr.head_sha, at: iso(now), expires_at: ttl(now), ...(updatedAt !== undefined ? { updated_at: updatedAt } : {}),
      }));
      yield* dispatchCall(() => this.d.sqs.sendMessage({ MessageBody: JSON.stringify({ type: "debounced", event: ev, deferrals: 0 }), DelaySeconds: Math.min(900, this.d.config.debounceSeconds) }));
      return ["debouncing"];
    }
    const latest = yield* dispatchCall(() => this.d.jobs.getItem(latestKey(ev.pr.number)));
    if (latest && latest.kind === "latest" && latest.head_sha !== ev.pr.head_sha) return ["superseded"];
    const out: Outcome[] = [];
    const cancelled = yield* this.cancelObsoleteJobs(ev.pr.number, ev.pr.head_sha);
    if (cancelled.length) out.push(`cancelled:${cancelled.join(",")}`);
    // SEC-06 / T-10: verify the PR is still open (and targets baseRef at this head) before diffing or consuming quota.
    if (this.d.github.getPr) {
      const livePr = yield* dispatchCall(() => this.d.github.getPr!(ev.pr.number));
      if (!livePr || livePr.state !== "open") return [...out, "pr-not-open"];
      if (livePr.base_ref !== undefined && this.d.config.baseRef && livePr.base_ref !== this.d.config.baseRef) return [...out, "ignored"];
      if (livePr.head_sha !== undefined && livePr.head_sha !== ev.pr.head_sha) return [...out, "superseded"];
    }
    const { files } = yield* dispatchCall(() => this.d.github.compareCommits(this.d.config.baseRef, ev.pr.head_sha));
    const nonRemoved = files.filter((f) => f.status !== "removed");
    const touched = nonRemoved.map((f) => f.filename);
    const types = jobTypesFor(touched, this.d.config.enabledJobTypes);
    if (types.length === 0) return [...out, "no-job"];
    const evidence = evidenceDirs(touched);
    for (const t of types) {
      // harness-untrusted runs per evidence dir; `FND-*` matching a non-numeric ID leaves nothing to run.
      if (t === "harness-untrusted" && evidence.length === 0) out.push(`no-evidence:${t}`);
      // More than the contract allows: fail the job visibly instead of running a subset (no VM, no quota).
      else if (t === "harness-untrusted" && evidence.length > MAX_EVIDENCE_DIRS) out.push(yield* this.refuse(ev, t, "too-many-evidence-dirs", evidence.length));
      else out.push(yield* this.dispatchOne(ev, t, msg.deferrals, t === "harness-untrusted" ? evidence : [], nonRemoved));
    }
    return out;
  });

  /** REQ-585: at most one job per PR and type; a newer push cancels the job for the old commit. */
  cancelObsolete(pr: number, headSha: string): Promise<string[]> {
    return Effect.runPromise(this.cancelObsoleteJobs(pr, headSha));
  }

  private readonly cancelObsoleteJobs = Effect.fnUntraced({ self: this }, function* (pr: number, headSha: string) {
    const jobs = yield* dispatchCall(() => this.d.jobs.scanJobs());
    const now = this.d.now();
    // Test rows (pr 0) are never obsolete: real PR numbers are >= 1, and the explicit guard keeps it that way.
    // A recent CANCELLED row with a VM and no collected result is a cancellation whose terminate or collector call
    // failed before this message was redelivered: both calls are repeated (terminate is idempotent, the collector
    // claims once). Only inside the jobs queue's retry window: an older row is left to the reaper's orphan sweep, so
    // it can never block a later push. The state is written first because the collector only closes a CANCELLED row.
    const retryable = (j: JobRecord) => j.state === "CANCELLED" && j.instance_id !== undefined && j.collected_at === undefined
      && j.finished_at !== undefined && now.getTime() - Date.parse(j.finished_at) < CANCEL_RETRY_WINDOW_MS;
    const old = jobs.filter((j) => !j.test && j.pr === pr && j.head_sha !== headSha && (j.state === "QUEUED" || j.state === "RUNNING" || retryable(j)));
    const done: string[] = [];
    for (const j of old) {
      if (j.state !== "CANCELLED") {
        const ok = yield* dispatchCall(() => this.d.jobs.updateItem(j.job_id, { state: "CANCELLED", reason: "superseded", finished_at: iso(now) }, { state_in: sourcesOf("CANCELLED") }));
        if (!ok) continue;
      }
      done.push(j.job_id);
      const instanceId = j.instance_id;
      if (instanceId) {
        // An instance EC2 no longer knows (gone about an hour after termination) is terminated.
        yield* dispatchCall(() => this.d.ec2.terminateInstances([instanceId])).pipe(Effect.catchIf(isInstanceNotFound, () => Effect.void));
        yield* dispatchCall(() => this.d.lambda.invokeCollector({ instance_id: instanceId, outcome: "cancelled", reason: "superseded" }));
      }
    }
    return done;
  });

  /** Cap check: running VMs and daily job-hours (03 §2.3 B). Returns a deferral reason or undefined. */
  private readonly capReason = Effect.fnUntraced({ self: this }, function* (jobType: string) {
    const jobs = yield* dispatchCall(() => this.d.jobs.scanJobs());
    const now = this.d.now();
    if (runningCount(jobs, now) >= this.d.config.maxRunningVms) return "cap-running-vms";
    const hours = jobHoursUsed(jobs, utcDay(now)) + (JOB_TYPES[jobType]?.timeout_min ?? 90) / 60;
    if (hours > this.d.config.maxJobHoursPerDay) return "cap-job-hours";
    return undefined;
  });

  private readonly defer = Effect.fnUntraced({ self: this }, function* (body: Record<string, unknown>, deferrals: number, reason: string) {
    if (deferrals >= this.d.config.maxDeferrals) {
      this.d.log("dispatcher: dropped after deferrals", { reason, deferrals });
      return `dropped:${reason}`;
    }
    yield* dispatchCall(() => this.d.sqs.sendMessage({ MessageBody: JSON.stringify({ ...body, deferrals: deferrals + 1 }), DelaySeconds: Math.min(900, this.d.config.capRetrySeconds) }));
    return `deferred:${reason}`;
  });

  private readonly dispatchOne = Effect.fnUntraced({ self: this }, function* (
    ev: NormalizedEvent & { pr: NonNullable<NormalizedEvent["pr"]> },
    jobType: string,
    deferrals: number,
    evidence: string[],
    touchedFiles: readonly CompareFile[] = [],
  ) {
    const pr = ev.pr;
    const id = jobId(pr.number, jobType, pr.head_sha);
    const existing = yield* dispatchCall(() => this.d.jobs.getItem(id));
    if (existing && existing.kind === "job" && existing.state !== "QUEUED") return `exists:${id}`;
    const cap = yield* this.capReason(jobType);
    if (cap) return yield* this.defer({ type: "debounced", event: ev }, deferrals, cap);
    // Eligibility (REQ-585): T1+ within quota, or a maintainer exact-SHA approval. The API decides both and is
    // idempotent by job_id, so a retry after a crash does not consume twice. Unreachable → throw → SQS retry.
    const q = yield* dispatchCall(() => this.d.api.consumeQuota({ job_id: id, person: pr.author_id, job_type: jobType, pr: pr.number, head_sha: pr.head_sha }));
    if (!q.allowed) return `not-eligible:${q.reason}`;
    const touchedPaths = touchedFiles.map((f) => f.filename);
    const objectId = inferObjectId(jobType, touchedPaths);
    let witness: WitnessJobMeta | undefined;
    if (jobType === "harness-untrusted" && this.d.github.getFileText) {
      const witnessPath = evidence.map((d) => `${d}/witness.json`).find((p) => touchedPaths.includes(p));
      if (witnessPath) {
        const text = yield* dispatchCall(() => this.d.github.getFileText!(witnessPath, pr.head_sha)).pipe(
          Effect.catch(() => Effect.succeed(undefined)),
        );
        if (typeof text === "string") {
          const parsed = validateWitnessManifest(text, witnessPath);
          if (parsed.manifest) {
            witness = parsed.manifest;
          }
        }
      }
    }
    const recordPath = objectId ? recordPathForObject(objectId) : undefined;
    let contentHash: string | undefined;
    if (recordPath && this.d.github.getFileText) {
      const recordText = yield* dispatchCall(() => this.d.github.getFileText!(recordPath, pr.head_sha)).pipe(
        Effect.catch(() => Effect.succeed(undefined)),
      );
      if (typeof recordText === "string") {
        contentHash = computeJobRecordHash(recordPath, recordText);
      }
    }
    const now = this.d.now();
    const job: JobRecord = existing && existing.kind === "job" ? existing : {
      kind: "job", job_id: id, pr: pr.number, head_sha: pr.head_sha, job_type: jobType, author_id: pr.author_id,
      market: "spot", attempt: 1, state: "QUEUED", created_at: iso(now), expires_at: ttl(now), evidence_dirs: evidence,
      ...(objectId ? { object_id: objectId } : {}),
      ...(contentHash ? { content_hash: contentHash } : {}),
      ...(witness ? { witness } : {}),
    };
    if (!existing) yield* dispatchCall(() => this.d.jobs.putItem(job, { ifAbsent: true }));
    return yield* this.launch(job, "spot");
  });

  /** A terminal FAILED row for a job refused before launch (no VM, no quota consumed). */
  private readonly refuse = Effect.fnUntraced({ self: this }, function* (ev: NormalizedEvent & { pr: NonNullable<NormalizedEvent["pr"]> }, jobType: string, reason: string, count: number) {
    const pr = ev.pr;
    const id = jobId(pr.number, jobType, pr.head_sha);
    const existing = yield* dispatchCall(() => this.d.jobs.getItem(id));
    if (existing && existing.kind === "job" && existing.state !== "QUEUED") return `exists:${id}`;
    const now = this.d.now();
    this.d.log("dispatcher: job refused", { job_id: id, reason, evidence_dirs: count, max: MAX_EVIDENCE_DIRS });
    if (existing && existing.kind === "job") {
      yield* dispatchCall(() => this.d.jobs.updateItem(id, { state: "FAILED", reason, finished_at: iso(now) }, { state_in: ["QUEUED"] }));
    } else {
      yield* dispatchCall(() => this.d.jobs.putItem({
        kind: "job", job_id: id, pr: pr.number, head_sha: pr.head_sha, job_type: jobType, author_id: pr.author_id,
        market: "spot", attempt: 1, state: "FAILED", reason, created_at: iso(now), finished_at: iso(now), expires_at: ttl(now),
      }, { ifAbsent: true }));
    }
    return `failed:${reason}`;
  });

  /** CONTRACT §2: a phase 4 test message (quarantine only). No person, no GitHub; caps still apply. */
  private readonly runTest = Effect.fnUntraced({ self: this }, function* (m: TestMessage) {
    if (!this.d.config.enabledJobTypes.includes(m.job_type)) return "rejected:job-type-disabled";
    const id = `test-${m.test_id}`;
    const existing = yield* dispatchCall(() => this.d.jobs.getItem(id));
    if (existing && (existing.kind !== "job" || existing.state !== "QUEUED")) return `exists:${id}`;
    if (m.scenario === "eligibility") {
      // Checked before any quota is consumed: a repeated test_id (any existing row) never consumes again, and only
      // the allowlisted test person(s) can be named, so a SendMessage holder cannot drain a real contributor's quota.
      if (existing) return `exists:${id}`;
      const allowed = this.d.config.testPersonIds;
      if (allowed.length === 0) return "rejected:not-configured";
      if (!allowed.includes(m.eligibility!.author_id)) return "rejected:author-not-allowed";
    }
    const now = this.d.now();
    const test: TestSpec = {
      scenario: m.scenario, selftest: m.selftest, hold_seconds: m.hold_seconds,
      ...(m.fixture_sha256 ? { fixture_sha256: m.fixture_sha256 } : {}),
      ...(m.deadline_minutes !== undefined ? { deadline_minutes: m.deadline_minutes } : {}),
    };
    const row: JobRecord = existing && existing.kind === "job" ? existing : {
      kind: "job", job_id: id, pr: TEST_PR, head_sha: TEST_SHA, job_type: m.job_type, author_id: 0, market: m.market, attempt: 1,
      state: "QUEUED", created_at: iso(now), expires_at: ttl(now), evidence_dirs: [...TEST_EVIDENCE_DIRS], test,
    };
    if (m.scenario === "eligibility") {
      // The real Task API decision for the person named in the message; no VM, a terminal row at once.
      const e = m.eligibility!;
      const q = yield* dispatchCall(() => this.d.api.consumeQuota({ job_id: id, person: e.author_id, job_type: m.job_type, pr: e.pr, head_sha: e.head_sha }));
      const verdict = q.allowed ? "eligible" : "not-eligible";
      const done: JobRecord = { ...row, state: q.allowed ? "DONE" : "FAILED", reason: `${verdict}:${q.reason}`, finished_at: iso(now) };
      const inserted = yield* dispatchCall(() => this.d.jobs.putItem(done, { ifAbsent: true }));
      if (!inserted) return `exists:${id}`;
      return `${verdict}:${q.reason}`;
    }
    const cap = yield* this.capReason(m.job_type);
    if (cap) {
      const { deferrals, ...body } = m;
      return yield* this.defer(body, deferrals, cap);
    }
    if (!existing) yield* dispatchCall(() => this.d.jobs.putItem(row, { ifAbsent: true }));
    return yield* this.launch(row, m.market);
  });

  /** Reaper re-enqueue after a Spot interruption: one on-demand re-run that reuses the parent's check run. */
  private readonly requeue = Effect.fnUntraced({ self: this }, function* (parentId: string, deferrals: number) {
    const parent = yield* dispatchCall(() => this.d.jobs.getItem(parentId));
    if (!parent || parent.kind !== "job" || parent.attempt !== 1 || parent.requeued !== true) return "ignored";
    // A test parent re-runs only in quarantine; a real parent only in live.
    if (parent.test && this.d.config.mode !== "quarantine") return "ignored:test-disabled";
    if (!parent.test && this.d.config.mode !== "live") return "quarantine:ignored";
    if (!parent.test) {
      const latest = yield* dispatchCall(() => this.d.jobs.getItem(latestKey(parent.pr)));
      if (latest && latest.kind === "latest" && latest.head_sha !== parent.head_sha) return "superseded";
      if (this.d.github.getPr) {
        const livePr = yield* dispatchCall(() => this.d.github.getPr!(parent.pr));
        if (!livePr || livePr.state !== "open") return "pr-not-open";
        if (livePr.base_ref !== undefined && this.d.config.baseRef && livePr.base_ref !== this.d.config.baseRef) return "ignored";
        if (livePr.head_sha !== undefined && livePr.head_sha !== parent.head_sha) return "superseded";
      }
    }
    const id = parent.test ? `${parent.job_id}-a2` : jobId(parent.pr, parent.job_type, parent.head_sha, 2);
    const existing = yield* dispatchCall(() => this.d.jobs.getItem(id));
    if (existing && existing.kind === "job" && existing.state !== "QUEUED") return `exists:${id}`;
    const cap = yield* this.capReason(parent.job_type);
    if (cap) return yield* this.defer({ type: "requeue", job_id: parentId, market: "on-demand" }, deferrals, cap);
    const now = this.d.now();
    const job: JobRecord = existing && existing.kind === "job" ? existing : {
      kind: "job", job_id: id, pr: parent.pr, head_sha: parent.head_sha, job_type: parent.job_type, author_id: parent.author_id,
      market: "on-demand", attempt: 2, parent_job_id: parent.job_id, state: "QUEUED", created_at: iso(now), expires_at: ttl(now),
      ...(parent.check_run_id !== undefined ? { check_run_id: parent.check_run_id } : {}),
      ...(parent.evidence_dirs ? { evidence_dirs: parent.evidence_dirs } : {}),
      ...(parent.object_id ? { object_id: parent.object_id } : {}),
      ...(parent.content_hash ? { content_hash: parent.content_hash } : {}),
      ...(parent.witness ? { witness: parent.witness } : {}),
      ...(parent.test ? { test: parent.test } : {}),
    };
    if (!existing) yield* dispatchCall(() => this.d.jobs.putItem(job, { ifAbsent: true }));
    return yield* this.launch(job, "on-demand");
  });

  private runRequest(job: JobRecord, market: Market, template: string): RunInstancesRequest {
    const subnets = this.d.config.subnets;
    const h = createHash("sha256").update(job.job_id).digest();
    const tags = [
      { Key: "shrincs:role", Value: "job" },
      { Key: "shrincs:job-id", Value: job.job_id },
      { Key: "shrincs:job-type", Value: job.job_type },
      { Key: "shrincs:pr", Value: String(job.pr) },
      { Key: "shrincs:head-sha", Value: job.head_sha },
      { Key: "shrincs:market", Value: market },
      { Key: "project", Value: "shrincs-review" },
      // The FIS template (quarantine) selects Spot instances by these two tags; real jobs never carry them.
      ...(job.test ? [{ Key: "shrincs:test", Value: "true" }, { Key: "shrincs:test-scenario", Value: job.test.scenario }] : []),
    ];
    return {
      LaunchTemplate: { LaunchTemplateId: template, Version: "$Default" },
      NetworkInterfaces: [{ DeviceIndex: 0, SubnetId: subnets[h.readUInt32BE(0) % subnets.length]!, Groups: [...this.d.config.securityGroupIds], AssociatePublicIpAddress: false, DeleteOnTermination: true }],
      MinCount: 1,
      MaxCount: 1,
      ...(market === "spot" ? { InstanceMarketOptions: { MarketType: "spot" as const, SpotOptions: { SpotInstanceType: "one-time" as const, InstanceInterruptionBehavior: "terminate" as const } } } : {}),
      InstanceInitiatedShutdownBehavior: "terminate",
      TagSpecifications: [{ ResourceType: "instance", Tags: tags }, { ResourceType: "volume", Tags: tags }],
      // ≤64 ASCII characters; one launch per job and market even if this invocation is retried.
      ClientToken: createHash("sha256").update(`${job.job_id}|${market}`).digest("hex").slice(0, 48),
    };
  }

  private launch(job: JobRecord, requested: Market) {
    const d = this.d;
    const template = d.config.launchTemplates[job.job_type];
    return Effect.gen({ self: this }, function* () {
      if (!template || d.config.subnets.length === 0 || d.config.securityGroupIds.length === 0) {
        yield* dispatchCall(() => d.jobs.updateItem(job.job_id, { state: "FAILED", reason: "no-launch-template", finished_at: iso(d.now()) }, { state_in: ["QUEUED"] }));
        return "failed:no-launch-template";
      }
      const run = (market: Market) => dispatchCall(() => d.ec2.runInstances(this.runRequest(job, market, template))).pipe(
        Effect.map(({ InstanceId }) => ({ instanceId: InstanceId, market })),
      );
      // Fall back once for Spot capacity only. All other launch errors go back to SQS.
      const { instanceId, market } = yield* run(requested).pipe(
        Effect.catchIf((e) => requested === "spot" && CAPACITY_ERRORS.has((e as Error).name), () => run("on-demand")),
      );
      const terminate = dispatchCall(() => d.ec2.terminateInstances([instanceId]));
      const claimed = yield* claimInstance(d, job, instanceId, market);
      if (!claimed) {
        yield* terminate;
        return `cancelled-during-launch:${job.job_id}`;
      }
      yield* dispatchCall(() => d.lambda.invokeCollector({ type: "job-started", instance_id: instanceId }));
      // Only staging failures compensate. After job.json the runner owns the VM.
      return yield* stageJob(d, job, instanceId).pipe(Effect.matchEffect({
        onSuccess: () => Effect.succeed(`launched:${job.job_id}`),
        onFailure: (reason) => Effect.gen(function* () {
          d.log("dispatcher: staging failed", { job_id: job.job_id, reason });
          // Both run even if the other fails: a redelivery finds the row RUNNING and returns `exists`, so neither is
          // retried here. A live VM is left to the reaper's orphan sweep, an unclosed row to its no-result rule.
          const [terminated, reported] = yield* Effect.all([
            terminate,
            dispatchCall(() => d.lambda.invokeCollector({ instance_id: instanceId, outcome: "failure", reason })),
          ], { mode: "result" });
          const failed = Result.isFailure(terminated) ? terminated : Result.isFailure(reported) ? reported : undefined;
          if (failed) {
            d.log("dispatcher: staging compensation failed", { job_id: job.job_id, terminate: Result.isSuccess(terminated), collector: Result.isSuccess(reported) });
            return yield* Effect.fail(failed.failure);
          }
          return `failed:${reason}`;
        }),
      }));
    });
  }
}

/** EC2 `InvalidInstanceID.NotFound`: the instance is gone (the EC2 adapter passes the SDK error through). */
function isInstanceNotFound(error: unknown): boolean {
  const e = error as { name?: unknown; Code?: unknown } | null;
  return typeof e === "object" && e !== null && (e.name === "InvalidInstanceID.NotFound" || e.Code === "InvalidInstanceID.NotFound");
}

/**
 * Whether a push whose PR `updated_at` is `at` is strictly older than the recorded `latest`. Unknown or unparseable
 * times (events and markers from before the field existed) never block: the marker then advances as it always did.
 */
export function isOlderPush(at: string | undefined, latestAt: string | undefined): boolean {
  const a = at === undefined ? Number.NaN : Date.parse(at);
  const b = latestAt === undefined ? Number.NaN : Date.parse(latestAt);
  return !Number.isNaN(a) && !Number.isNaN(b) && a < b;
}

/** Keep port errors intact for Spot capacity checks and per-record SQS logging. */
function dispatchCall<A>(call: () => Promise<A>) {
  return Effect.tryPromise({ try: call, catch: (error) => error });
}

const claimInstance = Effect.fnUntraced(function* (d: DispatcherDeps, job: JobRecord, instanceId: string, market: Market) {
  const now = d.now();
  const timeout = JOB_TYPES[job.job_type]?.timeout_min ?? 90;
  const deadlineMin = job.test?.deadline_minutes ?? timeout + BOOT_GRACE_MIN;
  yield* dispatchCall(() => d.jobs.putItem({ kind: "instance", job_id: instanceKey(instanceId), target: job.job_id, expires_at: job.expires_at }));
  return yield* dispatchCall(() => d.jobs.updateItem(job.job_id, {
    state: "RUNNING", instance_id: instanceId, market, started_at: iso(now), day: utcDay(now),
    deadline_at: iso(new Date(now.getTime() + deadlineMin * 60_000)),
  }, { state_in: sourcesOf("RUNNING") }));
});

function stagingReason(error: unknown) {
  const name = (error as Error).name;
  return name === "InputTooLarge" ? "input-too-large" : name === "FixtureMismatch" ? "fixture-mismatch" : "staging-failed";
}

/** T-11: stream both sources through the byte cap; quarantine fixtures also require a matching digest. */
const stageJob = Effect.fnUntraced(function* (d: DispatcherDeps, job: JobRecord, instanceId: string) {
  const { stagingBucket: Bucket, tarballMaxBytes } = d.config;
  // Per-VM prefix is the VM's `${aws:userid}` (CONTRACT §0).
  const prefix = `jobs/${d.config.runnerRoleId}:${instanceId}`;
  const sha = job.test?.fixture_sha256;
  const input = job.test
    ? yield* dispatchCall(() => d.s3.getObjectStream({ Bucket, Key: `test-fixtures/${sha}.tar.gz` }))
    : yield* dispatchCall(() => d.github.downloadTarballArchive(job.head_sha)).pipe(
      Effect.map(({ body, contentLength }) => ({ Body: body, ContentLength: contentLength })),
    );
  if (!input) return yield* Effect.fail(named("FixtureMismatch", "fixture missing"));
  if (input.ContentLength !== undefined && input.ContentLength > tarballMaxBytes) {
    yield* dispatchCall(() => input.Body.cancel());
    return yield* Effect.fail(named("InputTooLarge", job.test ? "fixture too large" : "input too large"));
  }
  yield* dispatchCall(() => {
    const limited = input.Body.pipeThrough(limitBytes(tarballMaxBytes));
    const Body = job.test ? limited.pipeThrough(verifySha256(sha!)) : limited;
    return d.s3.putObject({ Bucket, Key: `${prefix}/input.tar.gz`, Body, ContentType: "application/gzip" });
  });
  // The ready marker, strictly after the input (CONTRACT §3).
  yield* dispatchCall(() => {
    const evidence = job.test ? [...TEST_EVIDENCE_DIRS] : (job.evidence_dirs ?? []);
    return d.s3.putObjectText({ Bucket, Key: `${prefix}/job.json`, Body: jobFile(job, instanceId, evidence), ContentType: "application/json" });
  });
}, Effect.mapError(stagingReason));

/** Lambda SQS entry: one message per batch (batch_size 1); transient errors are reported for SQS retry. */
export function makeHandler(deps: DispatcherDeps) {
  const d = new Dispatcher(deps);
  return async (event: SqsEvent): Promise<{ batchItemFailures: { itemIdentifier: string }[] }> => {
    const failures: { itemIdentifier: string }[] = [];
    for (const r of event.Records ?? []) {
      const msg = parseMessage(r.body);
      if (!msg) {
        deps.log("dispatcher: unparseable message dropped", { messageId: r.messageId });
        continue;
      }
      try {
        const out = await d.handle(msg);
        deps.log("dispatcher: done", { messageId: r.messageId, out });
      } catch (e) {
        deps.log("dispatcher: transient failure", { messageId: r.messageId, error: (e as Error).name });
        failures.push({ itemIdentifier: r.messageId });
      }
    }
    return { batchItemFailures: failures };
  };
}
