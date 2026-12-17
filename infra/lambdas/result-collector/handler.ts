// result-collector (03 §2.3 B Outputs/Logs, §2.3 D step 5; 01 REQ-572, REQ-577; T-12, T-13; ADRs 5030, 5032).
// Inputs:
//   - S3 object-created on `results/<instance-id>/result.tar.zst` (results bucket);
//   - `{type: "job-started", instance_id}` from the dispatcher or reaper → open the `in_progress` check run;
//   - `{instance_id, outcome: "timed_out" | "failure" | "cancelled", reason}` from the reaper or dispatcher.
// Only the instance ID (and an enumerated reason) is taken from an invoke payload; every other fact comes from
// the DynamoDB job row. Check-run text is built only from collector-generated structured fields plus a log link.
// Phase 4 test rows (`job.test`, quarantine only, ADR 5094) are claimed and recorded exactly like real jobs, but never
// reach the checks port (GitHub) and never write to the public artifacts bucket.
import * as Effect from "effect/Effect";
import { checkName, jobByInstance, INSTANCE_ID_RE, type JobRecord, type JobState } from "../dispatcher/jobs.ts";
import type { CollectorDeps, ExecutionAttestedPayload, UpdateCheckRunParams } from "./ports.ts";
import { decompress, parseManifest, readTar, ResultError } from "./result.ts";
import { sanitizeLog, wrapLog } from "./sanitize.ts";

export const ATTESTATION_LOG_EXCERPT_MAX_BYTES = 4096;

/** Truncate UTF-8 text to at most `maxBytes` bytes without splitting a multi-byte character. */
export function truncateUtf8Bytes(text: string, maxBytes: number): string {
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) end--;
  return buf.subarray(0, end).toString("utf8");
}

export const REASONS = [
  "superseded", "input-too-large", "staging-failed", "timeout", "terminated-without-result", "cap-exceeded",
  "spot-interrupted", "orphaned", "fixture-mismatch",
] as const;
export type Reason = (typeof REASONS)[number];

export interface S3Event {
  Records: { eventSource?: string; s3: { bucket: { name: string }; object: { key: string; size?: number } } }[];
}

export type CollectorEvent =
  | S3Event
  | { type: "job-started"; instance_id: string }
  | { instance_id: string; outcome: "timed_out" | "failure" | "cancelled"; reason?: string };

/** The collector Lambda's timeout (infra/modules/runner-fleet, 120 s): no invocation holds a claim longer. */
const WINNER_MAX_RUN_MS = 120_000;

type Conclusion = "success" | "failure" | "timed_out" | "cancelled";

// `results/<runner role unique id>:<instance id>/result.tar.zst`, the VM's `${aws:userid}` (CONTRACT §0).
const KEY_RE = /^results\/(AROA[A-Z0-9]{12,}):(i-[0-9a-f]{8,17})\/result\.tar\.zst$/;

/** Structured check-run output (REQ-577). Never includes text from the job or its log. */
export function checkOutput(job: JobRecord, conclusion: Conclusion | "in_progress"): { title: string; summary: string } {
  const lines = [`job_type: ${job.job_type}`, `job: ${job.job_id}`, `commit: ${job.head_sha}`, `attempt: ${job.attempt}`, `market: ${job.market}`];
  if (conclusion === "in_progress") lines.push("status: in_progress");
  else {
    lines.push(`conclusion: ${conclusion}`);
    if (job.result) {
      lines.push(`result: ${job.result.status}`, `exit_code: ${job.result.exit_code}`, `duration_s: ${job.result.duration_s}`);
      if (job.result.tests) lines.push(`tests: passed=${job.result.tests.passed} failed=${job.result.tests.failed} skipped=${job.result.tests.skipped}`);
    }
    if (job.reason) lines.push(`reason: ${job.reason}`);
    if (job.log_url) lines.push(`log: ${job.log_url}`);
  }
  return {
    title: `${checkName(job.job_type)}: ${conclusion}`,
    summary: "Informational isolated-runner result. The log is untrusted output (REQ-572).\n\n```\n" + lines.join("\n") + "\n```",
  };
}

function iso(d: Date): string {
  return d.toISOString();
}

type CollectorStage =
  | "lookup-job" | "reuse-check" | "open-check" | "store-check" | "reread-job" | "close-late-check"
  | "claim-job" | "read-result" | "release-claim" | "publish-log" | "settle-job" | "complete-check" | "create-completed-check"
  | "mark-check-completed" | "emit-attestation" | "mark-attestation-sent";

/** Outcome of the single-collection guard. A duplicate carries the row as read before the failed claim. */
type Claim =
  | { outcome: "unknown-instance" }
  | { outcome: "claimed"; job: JobRecord }
  | { outcome: "duplicate"; job: JobRecord };

export class Collector {
  constructor(private readonly d: CollectorDeps) {}

  private reportFailure(stage: CollectorStage) {
    // A diagnostic must never replace the port failure that drives redelivery.
    return Effect.try(() => this.d.log("result-collector: failed", { stage })).pipe(Effect.ignore);
  }

  private collectorIO<A>(stage: CollectorStage, run: () => Promise<A>) {
    return Effect.tryPromise({ try: run, catch: (error) => error }).pipe(
      Effect.tapError(() => this.reportFailure(stage)),
    );
  }

  handle(ev: CollectorEvent): Promise<string[]> {
    return Effect.runPromise(this.collectEvent(ev));
  }

  private readonly collectEvent = Effect.fnUntraced(function* (this: Collector, ev: CollectorEvent) {
    if ("Records" in ev && Array.isArray(ev.Records)) {
      return yield* Effect.forEach(ev.Records, ({ s3 }) =>
        this.collectResult(s3.bucket.name, s3.object.key, s3.object.size), { concurrency: 1 });
    }
    const o = ev as Record<string, unknown>;
    if (typeof o.instance_id !== "string" || !INSTANCE_ID_RE.test(o.instance_id)) return ["ignored:bad-input"];
    if (o.type === "job-started") return [yield* this.startCheck(o.instance_id)];
    if (o.outcome === "timed_out" || o.outcome === "failure" || o.outcome === "cancelled") {
      const reason = REASONS.includes(o.reason as Reason) ? (o.reason as Reason) : undefined;
      return [yield* this.closeWithoutResult(o.instance_id, o.outcome, reason)];
    }
    return ["ignored:bad-input"];
  });

  /** Open the `in_progress` check run (ADR 5030). A re-run reuses its parent's check run. */
  started(instanceId: string): Promise<string> {
    return Effect.runPromise(this.startCheck(instanceId));
  }

  private readonly startCheck = Effect.fnUntraced(function* (this: Collector, instanceId: string) {
    const job = yield* this.collectorIO("lookup-job", () => jobByInstance(this.d.jobs, instanceId));
    if (!job) return "unknown-instance";
    if (job.state !== "RUNNING" || job.collected_at) return "not-running";
    if (job.test) return "test-job"; // no check run for a test row
    const out = checkOutput(job, "in_progress");
    const checkId = job.check_run_id;
    if (checkId !== undefined) {
      if (job.attempt === 1) return "check-exists";
      yield* this.collectorIO("reuse-check", () => this.d.checks.updateCheckRun(checkId, { status: "in_progress", output: out }));
      return `check-reused:${checkId}`;
    }
    const { id } = yield* this.collectorIO("open-check", () => this.d.checks.createCheckRun({
      name: checkName(job.job_type), head_sha: job.head_sha, external_id: job.job_id, status: "in_progress",
      started_at: job.started_at ?? iso(this.d.now()), output: out,
    }));
    yield* this.collectorIO("store-check", () => this.d.jobs.updateItem(job.job_id, { check_run_id: id }, { attribute_not_exists: ["check_run_id"] }));
    // A result collected meanwhile completed a different run; close this one the same way so nothing stays open.
    const after = yield* this.collectorIO("reread-job", () => this.d.jobs.getItem(job.job_id));
    if (after && after.kind === "job" && after.collected_at && after.conclusion) {
      yield* this.collectorIO("close-late-check", () => this.d.checks.updateCheckRun(id, this.completion(after, after.conclusion as Conclusion)));
    }
    return `check-created:${id}`;
  });

  private completion(job: JobRecord, conclusion: Conclusion): UpdateCheckRunParams {
    return {
      status: "completed", conclusion, completed_at: job.finished_at ?? iso(this.d.now()), output: checkOutput(job, conclusion),
      ...(job.log_url ? { details_url: job.log_url } : {}),
    };
  }

  /**
   * Record the conclusion, then complete the check run. A failure before the conclusion is recorded releases the
   * claim (so a redelivery or the reaper can collect again); a failure after it keeps the claim, and a redelivery
   * finishes the check run instead (`duplicate`).
   */
  private readonly settle = Effect.fnUntraced(function* (
    this: Collector, job: JobRecord, claimedIn: JobState, conclusion: Conclusion, fields: Partial<JobRecord>,
  ) {
    yield* this.releaseOnFailure(job, claimedIn, this.collectorIO("settle-job", () => this.d.jobs.updateItem(job.job_id, { ...fields, conclusion })));
    return yield* this.completeCheck({ ...job, ...fields, conclusion }, conclusion);
  });

  private readonly completeCheck = Effect.fnUntraced(function* (this: Collector, job: JobRecord, conclusion: Conclusion) {
    if (job.test) return undefined as number | undefined; // test rows never touch GitHub
    const p = this.completion(job, conclusion);
    let id = job.check_run_id;
    if (id !== undefined) yield* this.collectorIO("complete-check", () => this.d.checks.updateCheckRun(id!, p));
    else {
      const created = yield* this.collectorIO("create-completed-check", () => this.d.checks.createCheckRun({ name: checkName(job.job_type), head_sha: job.head_sha, external_id: job.job_id, ...p }));
      id = created.id;
      yield* this.collectorIO("store-check", () => this.d.jobs.updateItem(job.job_id, { check_run_id: created.id }, { attribute_not_exists: ["check_run_id"] }));
    }
    yield* this.collectorIO("mark-check-completed", () => this.d.jobs.updateItem(job.job_id, { check_completed_at: iso(this.d.now()) }, { attribute_not_exists: ["check_completed_at"] }));
    return id;
  });

  private buildAttestationPayload(
    job: JobRecord,
    opts: {
      status: ExecutionAttestedPayload["status"];
      exitCode: number;
      durationS: number;
      toolchainDigest?: string;
      logExcerpt: string;
      checkRunId?: number;
      logUrl?: string;
      at: string;
    },
  ): ExecutionAttestedPayload | undefined {
    if (job.test) return undefined;
    // SEC-07 (T-12): Never trust VM-authored manifest `object_id` / `content_hash` or fall back to `job.head_sha`.
    // Emit `execution.attested` only when the dispatcher recorded both subject ID and content hash in DynamoDB.
    const object = job.object_id;
    const contentHash = job.content_hash;
    if (!object || !contentHash) return undefined;
    const deliveryKey = `exec-${job.job_id}`;
    const checkRunId = opts.checkRunId ?? job.check_run_id;
    const checkUrl = checkRunId !== undefined
      ? `https://github.com/${this.d.config.repo}/runs/${checkRunId}`
      : (opts.logUrl ?? "");
    return {
      type: "execution.attested",
      delivery_key: deliveryKey,
      object,
      content_hash: contentHash,
      job_type: job.job_type,
      status: opts.status,
      exit_code: opts.exitCode,
      duration_s: opts.durationS,
      toolchain_digest: opts.toolchainDigest ?? null,
      log_excerpt: truncateUtf8Bytes(opts.logExcerpt, ATTESTATION_LOG_EXCERPT_MAX_BYTES),
      check_url: checkUrl,
      at: opts.at,
    };
  }

  private readonly emitAttestation = Effect.fnUntraced(function* (
    this: Collector,
    job: JobRecord,
    payload: ExecutionAttestedPayload | undefined,
    checkRunId?: number,
  ) {
    if (job.test || !this.d.api || !payload) return false;
    const resolvedCheckId = checkRunId ?? job.check_run_id;
    const finalPayload: ExecutionAttestedPayload = resolvedCheckId !== undefined
      ? { ...payload, check_url: `https://github.com/${this.d.config.repo}/runs/${resolvedCheckId}` }
      : payload;
    yield* this.collectorIO("emit-attestation", () => this.d.api!.postEvent(finalPayload, finalPayload.delivery_key));
    yield* this.collectorIO("mark-attestation-sent", () => this.d.jobs.updateItem(
      job.job_id,
      { attestation_sent_at: iso(this.d.now()) },
      { attribute_not_exists: ["attestation_sent_at"] },
    ));
    return true;
  });

  /**
   * Clear this collector's claim when `self` fails, unless the conclusion was already recorded (a write that failed
   * after it landed). A failed release takes precedence over the original error.
   */
  private releaseOnFailure<A, E>(job: JobRecord, claimedIn: JobState, self: Effect.Effect<A, E>) {
    return self.pipe(Effect.tapError(() => this.collectorIO("release-claim", () =>
      this.d.jobs.updateItem(job.job_id, { collected_at: undefined }, { state_in: [claimedIn], attribute_not_exists: ["conclusion"] }))));
  }

  /** Single-collection guard: the first of (result, reaper, dispatcher) to claim the row wins. */
  private readonly claim = Effect.fnUntraced(function* (this: Collector, instanceId: string, state: JobState) {
    const job = yield* this.collectorIO("lookup-job", () => jobByInstance(this.d.jobs, instanceId));
    if (!job) {
      const unknown: Claim = { outcome: "unknown-instance" };
      return unknown;
    }
    const claimed = yield* this.collectorIO("claim-job", () => this.d.jobs.updateItem(job.job_id, { collected_at: iso(this.d.now()) },
      { state_in: [state], attribute_not_exists: ["collected_at"] }));
    const claim: Claim = claimed ? { outcome: "claimed", job } : { outcome: "duplicate", job };
    return claim;
  });

  /**
   * A delivery that lost the claim. If the winner recorded a conclusion but its check-run update or attestation
   * delivery never completed (it failed and the event was redelivered), finish the remaining side effects now:
   * the PATCH carries the same recorded fields and the attestation POST is idempotent by delivery_key. Without a
   * check run ID, completing the check waits until the claim is older than the collector's own timeout so a winner
   * still running cannot get a duplicate check run.
   */
  private readonly duplicate = Effect.fnUntraced(function* (this: Collector, job: JobRecord) {
    if (job.test || !job.collected_at || job.conclusion === undefined) return "duplicate";
    let checkRunId = job.check_run_id;
    let checkCompleted = false;
    if (job.check_completed_at === undefined) {
      if (job.check_run_id === undefined && this.d.now().getTime() - Date.parse(job.collected_at) < WINNER_MAX_RUN_MS) return "duplicate";
      checkRunId = yield* this.completeCheck(job, job.conclusion as Conclusion);
      checkCompleted = true;
    }
    let attestationSent = false;
    if (this.d.api && job.attestation && job.attestation_sent_at === undefined) {
      attestationSent = yield* this.emitAttestation(job, job.attestation, checkRunId);
    }
    if (checkCompleted) return "duplicate:check-completed";
    if (attestationSent) return "duplicate:attestation-sent";
    return "duplicate";
  });

  closeWithout(instanceId: string, outcome: "timed_out" | "failure" | "cancelled", reason: Reason | undefined): Promise<string> {
    return Effect.runPromise(this.closeWithoutResult(instanceId, outcome, reason));
  }

  private readonly closeWithoutResult = Effect.fnUntraced(function* (
    this: Collector, instanceId: string, outcome: "timed_out" | "failure" | "cancelled", reason: Reason | undefined,
  ) {
    const claimedIn: JobState = outcome === "cancelled" ? "CANCELLED" : "RUNNING";
    const claim = yield* this.claim(instanceId, claimedIn);
    if (claim.outcome === "unknown-instance") return claim.outcome;
    if (claim.outcome === "duplicate") return yield* this.duplicate(claim.job);
    const job = claim.job;
    const finishedAt = job.finished_at ?? iso(this.d.now());
    const attestation = outcome === "timed_out"
      ? this.buildAttestationPayload(job, {
        status: "timeout",
        exitCode: -1,
        durationS: job.started_at ? Math.max(0, Math.round((Date.parse(finishedAt) - Date.parse(job.started_at)) / 1000)) : 0,
        logExcerpt: "",
        at: finishedAt,
      })
      : undefined;
    const checkRunId = yield* this.settle(job, claimedIn, outcome, {
      state: outcome === "cancelled" ? "CANCELLED" : outcome === "timed_out" ? "TIMED_OUT" : "FAILED",
      reason: reason ?? (outcome === "timed_out" ? "timeout" : job.reason),
      finished_at: finishedAt,
      ...(attestation ? { attestation } : {}),
    });
    yield* this.emitAttestation(job, attestation, checkRunId);
    return `${outcome}:${job.job_id}`;
  });

  fromS3(bucket: string, rawKey: string, size: number | undefined): Promise<string> {
    return Effect.runPromise(this.collectResult(bucket, rawKey, size));
  }

  private readonly readResult = Effect.fnUntraced(function* (
    this: Collector, bucket: string, key: string, size: number | undefined, instanceId: string, job: JobRecord,
  ) {
    const maxBytes = this.d.config.resultMaxBytes;
    if (size !== undefined && size > maxBytes) return yield* Effect.fail(new ResultError("too-large"));
    const obj = yield* Effect.tryPromise({
      try: () => this.d.s3.getObject({ Bucket: bucket, Key: key, maxBytes }),
      catch: (error) => error,
    });
    return yield* Effect.try({
      try: () => {
        if (obj.byteLength > maxBytes) throw new ResultError("too-large");
        const files = readTar(decompress(obj, this.d.config.unpackedMaxBytes));
        const manifest = parseManifest(files.get("manifest.json"), { instance_id: instanceId, job_type: job.job_type });
        return { manifest, logBytes: files.get("log.txt"), invalid: undefined };
      },
      catch: (error) => error,
    });
  });

  private readonly collectResult = Effect.fnUntraced(function* (this: Collector, bucket: string, rawKey: string, size: number | undefined) {
    const key = decodeURIComponent(rawKey.replace(/\+/g, " "));
    const m = KEY_RE.exec(key);
    if (bucket !== this.d.config.resultsBucket || !m || m[1] !== this.d.config.runnerRoleId) return "ignored:key";
    const instanceId = m[2]!;
    const claim = yield* this.claim(instanceId, "RUNNING");
    if (claim.outcome === "unknown-instance") return claim.outcome;
    if (claim.outcome === "duplicate") return yield* this.duplicate(claim.job);
    const job = claim.job;
    const { manifest, logBytes, invalid } = yield* this.readResult(bucket, key, size, instanceId, job).pipe(
      Effect.catchIf((error): error is ResultError => error instanceof ResultError, (error) =>
        Effect.succeed({ manifest: undefined, logBytes: undefined, invalid: `result-${error.code}` })),
      // Only transient reads release the claim. A failed release takes precedence over the read error.
      Effect.tapError(() => this.collectorIO("release-claim", () =>
        this.d.jobs.updateItem(job.job_id, { collected_at: undefined }, { state_in: ["RUNNING"] }))
        .pipe(Effect.andThen(this.reportFailure("read-result")))),
    );
    const now = iso(this.d.now());
    let log_url: string | undefined;
    let sanitizedLogText = "";
    if (manifest && !job.test) {
      const { text, truncated } = sanitizeLog(logBytes ?? new Uint8Array(), this.d.config.logMaxBytes);
      sanitizedLogText = text;
      const logKey = `logs/${job.job_id}/${instanceId}.txt`;
      yield* this.releaseOnFailure(job, "RUNNING", this.collectorIO("publish-log", () => this.d.s3.putObject({
        Bucket: this.d.config.artifactsBucket, Key: logKey, Body: wrapLog(text, { job_id: job.job_id, job_type: job.job_type, pr: job.pr, head_sha: job.head_sha, repo: this.d.config.repo }, truncated),
        ContentType: "text/plain; charset=utf-8", CacheControl: "public, max-age=300", ContentDisposition: "inline",
      })));
      log_url = `${this.d.config.artifactsBaseUrl}/${logKey}`;
    }
    const conclusion: Conclusion = manifest?.status === "passed" ? "success" : "failure";
    const state: JobState = manifest && manifest.status !== "error" ? "DONE" : "FAILED";
    const result = manifest ? { status: manifest.status, exit_code: manifest.exit_code, duration_s: manifest.duration_s, ...(manifest.tests ? { tests: manifest.tests } : {}) } : job.result;
    const attestation = manifest
      ? this.buildAttestationPayload(job, {
        status: manifest.status,
        exitCode: manifest.exit_code,
        durationS: manifest.duration_s,
        toolchainDigest: manifest.toolchain_digest,
        logExcerpt: sanitizedLogText,
        logUrl: log_url,
        at: now,
      })
      : undefined;
    const checkRunId = yield* this.settle(job, "RUNNING", conclusion, {
      state, finished_at: now, ...(result ? { result } : {}),
      ...(invalid ? { reason: invalid } : {}),
      ...(log_url ? { log_url } : {}),
      ...(attestation ? { attestation } : {}),
    });
    yield* this.emitAttestation(job, attestation, checkRunId);
    return `${invalid ?? "collected"}:${job.job_id}`;
  });
}

// Keep IDs and result error codes in the response only, never in log fields or keys.
function collectorOutcomeCounts(out: readonly string[]) {
  const counts = {
    collected: 0, invalid: 0, duplicate: 0, ignored: 0, unknown_instance: 0, not_running: 0, test_job: 0,
    check_created: 0, check_reused: 0, check_exists: 0, timed_out: 0, failure: 0, cancelled: 0, other: 0,
  };
  for (const outcome of out) {
    if (outcome.startsWith("result-")) {
      counts.invalid++;
      continue;
    }
    switch (outcome.split(":", 1)[0]) {
      case "collected": counts.collected++; break;
      case "duplicate": counts.duplicate++; break;
      case "ignored": counts.ignored++; break;
      case "unknown-instance": counts.unknown_instance++; break;
      case "not-running": counts.not_running++; break;
      case "test-job": counts.test_job++; break;
      case "check-created": counts.check_created++; break;
      case "check-reused": counts.check_reused++; break;
      case "check-exists": counts.check_exists++; break;
      case "timed_out": counts.timed_out++; break;
      case "failure": counts.failure++; break;
      case "cancelled": counts.cancelled++; break;
      default: counts.other++;
    }
  }
  return counts;
}

export function makeHandler(deps: CollectorDeps) {
  const c = new Collector(deps);
  return async (event: CollectorEvent) => {
    const out = await c.handle(event);
    deps.log("result-collector: done", { outcomes: collectorOutcomeCounts(out) });
    return { out };
  };
}
