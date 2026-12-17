import { ReadableStream } from "node:stream/web";
import { describe, expect, it } from "vitest";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";
import { createHash } from "node:crypto";
import { hashRecordMarkdown } from "../../../checker/src/auto-review.ts";
import { Dispatcher, jobFile, jobWorthy, limitBytes, makeHandler, parseMessage, parseTestMessage, verifySha256, type DispatchMessage } from "../dispatcher/handler.ts";
import { ACTIVE_JOB_TYPES, JOB_TYPES, canTransition, evidenceDirs, inferObjectId, jobHoursUsed, jobId, jobTypesFor, recordPathForObject, runningCount, sourcesOf, vmMayBeAlive, type JobRecord, type TestSpec } from "../dispatcher/jobs.ts";
import { REQUIRED_ENV, configFromEnv } from "../dispatcher/main.ts";
import type { CompareFile, DispatcherDeps, QuotaConsumeRequest, RunInstancesRequest } from "../dispatcher/ports.ts";
import { Clock, FakeJobsTable } from "./dispatcher-fakes.ts";

const SHA1 = "a".repeat(40);
const SHA2 = "b".repeat(40);
const ROLE = "AROAEXAMPLEROLEID0001";

function prEvent(sha = SHA1, kind = "pull_request.synchronize"): NormalizedEvent {
  return {
    kind, delivery: "d-1", repo: "shrincsnet/shrincs.review", sender: { id: 42, login: "alice" },
    pr: { number: 7, head_sha: sha, base_ref: "main", head_ref: "t/TASK-000001/3/FND-000010", head_repo: "alice/shrincs.review", title: "x", author_id: 42, author_login: "alice", state: "open", merged: false, merge_commit_sha: null },
  };
}

function bytes(n: number): ReadableStream<Uint8Array> {
  let left = n;
  return new ReadableStream<Uint8Array>({
    pull(ctl) {
      if (left <= 0) return ctl.close();
      const c = new Uint8Array(Math.min(left, 64 * 1024));
      left -= c.byteLength;
      ctl.enqueue(c);
    },
  });
}

function setup(over: { files?: CompareFile[]; quota?: (b: QuotaConsumeRequest) => { allowed: boolean; reason: string }; tarball?: number; contentLength?: number; spotError?: string; mode?: "quarantine" | "live"; fixtures?: Record<string, Uint8Array>; fixtureLength?: number; testPersonIds?: number[] } = {}) {
  const clock = new Clock();
  const jobs = new FakeJobsTable();
  const calls = { run: [] as RunInstancesRequest[], terminated: [] as string[], sent: [] as { body: any; delay: number }[], collector: [] as Record<string, unknown>[], put: [] as { Key: string; size: number; sha256?: string }[], quota: [] as QuotaConsumeRequest[], logs: [] as string[], text: [] as { Key: string; Body: string }[], order: [] as string[], gets: [] as string[] };
  let iid = 0;
  const deps: DispatcherDeps = {
    config: {
      mode: over.mode ?? "live", runnerRoleId: ROLE,
      stagingBucket: "shrincs-review-staging", launchTemplates: { "harness-untrusted": "lt-0abc" }, subnets: ["subnet-1", "subnet-2"], securityGroupIds: ["sg-runner"],
      maxRunningVms: 4, maxJobHoursPerDay: 40, debounceSeconds: 120, tarballMaxBytes: 1024 * 1024, enabledJobTypes: ["harness-untrusted"],
      baseRef: "main", capRetrySeconds: 300, maxDeferrals: 2, testPersonIds: over.testPersonIds ?? [77],
    },
    github: {
      compareCommits: async () => ({ files: over.files ?? [{ filename: "findings/FND-000010/evidence/poc.py", status: "added" }, { filename: "findings/FND-000010/finding.md", status: "added" }] }),
      downloadTarballArchive: async () => ({ body: bytes(over.tarball ?? 1000), contentLength: over.contentLength }),
    },
    api: {
      consumeQuota: async (b) => {
        calls.quota.push(b);
        return { job_id: b.job_id, ...(over.quota ? over.quota(b) : { allowed: true, reason: "ok" }) };
      },
    },
    jobs,
    ec2: {
      runInstances: async (r) => {
        calls.run.push(r);
        if (over.spotError && r.InstanceMarketOptions) {
          const e = new Error("no capacity");
          e.name = over.spotError;
          throw e;
        }
        return { InstanceId: `i-${String(++iid).padStart(17, "0")}` };
      },
      terminateInstances: async (ids) => void calls.terminated.push(...ids),
    },
    s3: {
      putObject: async (r) => {
        let size = 0;
        const h = createHash("sha256");
        for await (const c of r.Body) {
          size += c.byteLength;
          h.update(c);
        }
        calls.put.push({ Key: r.Key, size, sha256: h.digest("hex") });
        calls.order.push(r.Key);
      },
      putObjectText: async (r) => {
        calls.text.push({ Key: r.Key, Body: r.Body });
        calls.order.push(r.Key);
      },
      getObjectStream: async (r) => {
        calls.gets.push(`${r.Bucket}/${r.Key}`);
        const f = over.fixtures?.[r.Key];
        if (!f) return undefined;
        return { Body: new ReadableStream<Uint8Array>({ start: (c) => (c.enqueue(f), c.close()) }), ContentLength: over.fixtureLength ?? f.byteLength };
      },
    },
    sqs: { sendMessage: async (m) => void calls.sent.push({ body: JSON.parse(m.MessageBody), delay: m.DelaySeconds }) },
    lambda: { invokeCollector: async (p) => void calls.collector.push(p) },
    now: clock.now,
    log: (m) => void calls.logs.push(m),
  };
  return { deps, jobs, calls, clock, d: new Dispatcher(deps) };
}

/** Fresh event, then its debounced copy. */
async function arrive(d: Dispatcher, calls: { sent: { body: any }[] }, ev: NormalizedEvent) {
  expect(await d.handle({ type: "event", event: ev })).toEqual(["debouncing"]);
  const m = calls.sent.at(-1)!.body as DispatchMessage;
  return m;
}

describe("job model", () => {
  it("allows only forward state transitions", () => {
    expect(canTransition("QUEUED", "RUNNING")).toBe(true);
    expect(canTransition("RUNNING", "TIMED_OUT")).toBe(true);
    expect(canTransition("DONE", "RUNNING")).toBe(false);
    expect(canTransition("CANCELLED", "DONE")).toBe(false);
    expect(sourcesOf("CANCELLED").sort()).toEqual(["QUEUED", "RUNNING"]);
  });
  it("picks job types from touched paths", () => {
    expect(jobTypesFor(["findings/FND-000001/evidence/a.py"], ["harness-untrusted"])).toEqual(["harness-untrusted"]);
    expect(jobTypesFor(["findings/FND-000001/finding.md"], ["harness-untrusted"])).toEqual([]);
    expect(jobTypesFor(["crosstest/vectors/x.jsonl"], ["harness-untrusted"])).toEqual([]);
    expect(jobTypesFor(["crosstest/vectors/x.jsonl"], ["harness-untrusted", "crosstest"])).toEqual(["crosstest"]);
  });
  it("charges running jobs their full timeout and finished jobs their runtime", () => {
    const base = { kind: "job", pr: 1, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, created_at: "", expires_at: 0, day: "2026-12-10" } as const;
    const jobs: JobRecord[] = [
      { ...base, job_id: "a", state: "RUNNING", started_at: "2026-12-10T10:00:00Z" },
      { ...base, job_id: "b", state: "DONE", started_at: "2026-12-10T10:00:00Z", finished_at: "2026-12-10T10:30:00Z" },
      { ...base, job_id: "c", state: "DONE", day: "2026-12-09", started_at: "2026-12-09T10:00:00Z", finished_at: "2026-12-09T11:00:00Z" },
    ];
    expect(jobHoursUsed(jobs, "2026-12-10")).toBeCloseTo(0.75);
  });
});

describe("dispatcher", () => {
  it("debounces, then launches a Spot VM, streams the tarball and asks the collector for the in_progress check", async () => {
    const { d, calls, jobs } = setup();
    const m = await arrive(d, calls, prEvent());
    expect(calls.sent[0]!.delay).toBe(120);
    const out = await d.handle(m);
    const id = jobId(7, "harness-untrusted", SHA1);
    expect(out).toEqual([`launched:${id}`]);
    expect(calls.quota).toEqual([{ job_id: id, person: 42, job_type: "harness-untrusted", pr: 7, head_sha: SHA1 }]);
    const run = calls.run[0]!;
    expect(run.InstanceMarketOptions?.MarketType).toBe("spot");
    expect(run.LaunchTemplate.LaunchTemplateId).toBe("lt-0abc");
    // The template defines network_interfaces: subnet via NetworkInterfaces, never a top-level SubnetId.
    expect(run).not.toHaveProperty("SubnetId");
    expect(run.NetworkInterfaces).toEqual([{ DeviceIndex: 0, SubnetId: expect.stringMatching(/^subnet-[12]$/), Groups: ["sg-runner"], AssociatePublicIpAddress: false, DeleteOnTermination: true }]);
    expect(run.ClientToken.length).toBeLessThanOrEqual(64);
    expect(run.TagSpecifications[0]!.Tags).toContainEqual({ Key: "shrincs:role", Value: "job" });
    const iid = "i-00000000000000001";
    expect(calls.put).toMatchObject([{ Key: `jobs/${ROLE}:${iid}/input.tar.gz`, size: 1000 }]);
    // job.json is the ready marker: written after the input, with the touched evidence dirs (CONTRACT §3).
    expect(calls.order).toEqual([`jobs/${ROLE}:${iid}/input.tar.gz`, `jobs/${ROLE}:${iid}/job.json`]);
    expect(calls.terminated).toEqual([]);
    expect(JSON.parse(calls.text[0]!.Body)).toEqual({
      schema: "shrincs-job-1",
      job_id: id,
      instance_id: iid,
      job_type: "harness-untrusted",
      timeout_minutes: 15,
      evidence_dirs: ["findings/FND-000010/evidence"],
      object_id: "FND-000010",
      test: null,
    });
    expect(run.TagSpecifications[0]!.Tags.map((t) => t.Key)).not.toContain("shrincs:test");
    expect(calls.collector).toEqual([{ type: "job-started", instance_id: iid }]);
    const j = jobs.job(id);
    expect(j).toMatchObject({ state: "RUNNING", instance_id: iid, market: "spot", day: "2026-12-10" });
    expect(Date.parse(j.deadline_at!) - Date.parse(j.started_at!)).toBe(25 * 60_000);
    expect(await jobs.getItem(`instance#${iid}`)).toMatchObject({ target: id });
  });

  it("drops a debounced event that a newer push superseded", async () => {
    const { d, calls } = setup();
    const m1 = await arrive(d, calls, prEvent(SHA1));
    await arrive(d, calls, prEvent(SHA2));
    expect(await d.handle(m1)).toEqual(["superseded"]);
    expect(calls.run).toEqual([]);
    expect(calls.quota).toEqual([]);
  });

  it("cancels the obsolete VM for the old commit on a new push (REQ-585)", async () => {
    const { d, calls, jobs } = setup();
    await d.handle(await arrive(d, calls, prEvent(SHA1)));
    const m2 = await arrive(d, calls, prEvent(SHA2));
    const out = await d.handle(m2);
    expect(out[0]).toBe(`cancelled:${jobId(7, "harness-untrusted", SHA1)}`);
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
    expect(calls.collector).toContainEqual({ instance_id: "i-00000000000000001", outcome: "cancelled", reason: "superseded" });
    expect(jobs.job(jobId(7, "harness-untrusted", SHA1)).state).toBe("CANCELLED");
    expect(jobs.job(jobId(7, "harness-untrusted", SHA2)).state).toBe("RUNNING");
  });

  it("leaves the VM and collector alone if completion wins the cancellation race", async () => {
    const { d, calls, jobs } = setup();
    await d.handle(await arrive(d, calls, prEvent()));
    const id = jobId(7, "harness-untrusted", SHA1);
    const scan = jobs.scanJobs.bind(jobs);
    jobs.scanJobs = async () => {
      const snapshot = await scan();
      await jobs.updateItem(id, { state: "DONE" });
      return snapshot;
    };
    expect(await d.cancelObsolete(7, SHA2)).toEqual([]);
    expect(jobs.job(id).state).toBe("DONE");
    expect(calls.terminated).toEqual([]);
    expect(calls.collector).toHaveLength(1); // initial job-started only
  });

  it("propagates termination errors before notifying the collector or admitting the next head", async () => {
    const { d, calls, deps } = setup();
    await d.handle(await arrive(d, calls, prEvent()));
    const next = await arrive(d, calls, prEvent(SHA2));
    const failure = new Error("termination unavailable");
    deps.ec2.terminateInstances = async () => { throw failure; };
    await expect(d.handle(next)).rejects.toBe(failure);
    expect(calls.collector).toHaveLength(1);
    expect(calls.quota).toHaveLength(1);
    expect(calls.run).toHaveLength(1);
  });

  it("repeats a cancellation's terminate and collector call on redelivery after they failed", async () => {
    const { d, calls, deps, jobs } = setup();
    await d.handle(await arrive(d, calls, prEvent()));
    const next = await arrive(d, calls, prEvent(SHA2));
    const old = jobId(7, "harness-untrusted", SHA1);
    const terminate = deps.ec2.terminateInstances;
    deps.ec2.terminateInstances = async () => { throw new Error("termination unavailable"); };
    await expect(d.handle(next)).rejects.toThrow("termination unavailable");
    expect(jobs.job(old).state).toBe("CANCELLED");
    deps.ec2.terminateInstances = terminate;
    const out = await d.handle(next);
    expect(out[0]).toBe(`cancelled:${old}`);
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
    expect(calls.collector).toContainEqual({ instance_id: "i-00000000000000001", outcome: "cancelled", reason: "superseded" });
    expect(jobs.job(jobId(7, "harness-untrusted", SHA2)).state).toBe("RUNNING");
    // Once the collector has closed the row, a further push does not touch it again.
    await jobs.updateItem(old, { collected_at: "2026-12-10T12:00:00Z" });
    expect(await d.cancelObsolete(7, "c".repeat(40))).toEqual([jobId(7, "harness-untrusted", SHA2)]);
    expect(calls.terminated).toEqual(["i-00000000000000001", "i-00000000000000002"]);
  });

  it("an old CANCELLED row whose VM EC2 no longer knows never blocks a new push", async () => {
    const { d, calls, deps, jobs, clock } = setup();
    await d.handle(await arrive(d, calls, prEvent(SHA1)));
    const first = jobId(7, "harness-untrusted", SHA1);
    // A cancellation whose collector call never landed (left before this fix, or after its retries ran out).
    await jobs.updateItem(first, { state: "CANCELLED", reason: "superseded", finished_at: clock.now().toISOString() });
    const notFound = Object.assign(new Error("The instance ID does not exist"), { name: "InvalidInstanceID.NotFound" });
    deps.ec2.terminateInstances = async () => { throw notFound; };
    // Inside the retry window, terminate reporting NotFound counts as terminated and the collector is asked again.
    clock.advance(30 * 60_000);
    expect(await d.handle(await arrive(d, calls, prEvent(SHA2)))).toEqual([`cancelled:${first}`, `launched:${jobId(7, "harness-untrusted", SHA2)}`]);
    expect(calls.collector).toContainEqual({ instance_id: "i-00000000000000001", outcome: "cancelled", reason: "superseded" });
    // Past the window the row is no longer retried at all.
    clock.advance(3 * 3600_000);
    await jobs.updateItem(jobId(7, "harness-untrusted", SHA2), { collected_at: clock.now().toISOString(), state: "DONE" });
    deps.ec2.terminateInstances = async () => { throw new Error("must not be called"); };
    const invoked = calls.collector.length;
    expect(await d.handle(await arrive(d, calls, prEvent("c".repeat(40))))).toEqual([`launched:${jobId(7, "harness-untrusted", "c".repeat(40))}`]);
    expect(calls.collector.slice(invoked)).toEqual([{ type: "job-started", instance_id: "i-00000000000000003" }]);
  });

  it("a late delivery of an older push does not move latest back or cancel the newer head's jobs", async () => {
    const { d, calls, jobs } = setup();
    const at = (sha: string, updated_at: string) => ({ ...prEvent(sha), pr: { ...prEvent(sha).pr!, updated_at } });
    const a = at(SHA1, "2026-12-10T11:00:00Z");
    const b = at(SHA2, "2026-12-10T11:05:00Z");
    expect(await d.handle(await arrive(d, calls, b))).toEqual([`launched:${jobId(7, "harness-untrusted", SHA2)}`]);
    // A's delivery is redelivered (reconciler) after B was handled.
    expect(await d.handle({ type: "event", event: a })).toEqual(["superseded"]);
    expect(await jobs.getItem("latest#7")).toMatchObject({ head_sha: SHA2, updated_at: "2026-12-10T11:05:00Z" });
    expect(await d.handle({ type: "debounced", event: a, deferrals: 0 })).toEqual(["superseded"]);
    expect(jobs.job(jobId(7, "harness-untrusted", SHA2)).state).toBe("RUNNING");
    expect(calls.terminated).toEqual([]);
    // A newer push still advances, and events without updated_at keep the old behaviour.
    expect(await d.handle({ type: "event", event: at(SHA1, "2026-12-10T11:10:00Z") })).toEqual(["debouncing"]);
    expect(await jobs.getItem("latest#7")).toMatchObject({ head_sha: SHA1 });
    expect(await d.handle({ type: "event", event: prEvent(SHA2) })).toEqual(["debouncing"]);
    expect(await jobs.getItem("latest#7")).toMatchObject({ head_sha: SHA2 });
  });

  it("runs nothing when no touched path needs a job", async () => {
    const { d, calls } = setup({ files: [{ filename: "findings/FND-000010/finding.md", status: "added" }, { filename: "findings/FND-000010/evidence/old.py", status: "removed" }] });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["no-job"]);
    expect(calls.quota).toEqual([]);
  });

  it("does not run for a T0 author or an exhausted quota without a maintainer approval", async () => {
    const { d, calls, jobs } = setup({ quota: () => ({ allowed: false, reason: "below-entry-bar" }) });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["not-eligible:below-entry-bar"]);
    expect(calls.run).toEqual([]);
    expect(await jobs.scanJobs()).toEqual([]);
  });

  it("is idempotent: a redelivered event for a running job launches nothing", async () => {
    const { d, calls } = setup();
    const m = await arrive(d, calls, prEvent());
    await d.handle(m);
    expect(await d.handle(m)).toEqual([`exists:${jobId(7, "harness-untrusted", SHA1)}`]);
    expect(calls.run).toHaveLength(1);
  });

  it("defers when the running-VM cap is full, and drops after the deferral limit", async () => {
    const { d, calls, jobs } = setup();
    for (let i = 0; i < 4; i++) {
      await jobs.putItem({ kind: "job", job_id: `x${i}`, pr: 100 + i, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, state: "RUNNING", created_at: "", expires_at: 0, started_at: "2026-12-10T11:00:00Z", day: "2026-12-10" });
    }
    const m = await arrive(d, calls, prEvent());
    expect(await d.handle(m)).toEqual(["deferred:cap-running-vms"]);
    const again = calls.sent.at(-1)!;
    expect(again).toMatchObject({ delay: 300, body: { type: "debounced", deferrals: 1 } });
    expect(calls.quota).toEqual([]);
    expect(await d.handle({ ...(m as any), deferrals: 2 })).toEqual(["dropped:cap-running-vms"]);
  });

  it("defers when the daily job-hours cap would be exceeded", async () => {
    const { d, calls, jobs } = setup();
    await jobs.putItem({ kind: "job", job_id: "big", pr: 1, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, state: "DONE", created_at: "", expires_at: 0, day: "2026-12-10", started_at: "2026-12-10T00:00:00Z", finished_at: "2026-12-10T11:55:00Z" });
    d["d"].config.maxJobHoursPerDay = 12;
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["deferred:cap-job-hours"]);
  });

  it("falls back to on-demand when Spot has no capacity", async () => {
    const { d, calls, jobs } = setup({ spotError: "InsufficientInstanceCapacity" });
    await d.handle(await arrive(d, calls, prEvent()));
    expect(calls.run).toHaveLength(2);
    expect(calls.run[1]!.InstanceMarketOptions).toBeUndefined();
    expect(jobs.job(jobId(7, "harness-untrusted", SHA1)).market).toBe("on-demand");
  });

  it("falls back for every Spot capacity error code", async () => {
    for (const code of ["SpotMaxPriceTooLow", "MaxSpotInstanceCountExceeded", "InsufficientCapacity", "UnfulfillableCapacity"]) {
      const { d, calls } = setup({ spotError: code });
      await d.handle(await arrive(d, calls, prEvent()));
      expect(calls.run, code).toHaveLength(2);
    }
  });

  it("fails loudly on a non-capacity Spot error: no on-demand fallback, job stays QUEUED, SQS message fails", async () => {
    for (const code of ["UnauthorizedOperation", "InvalidParameterCombination", "RequestLimitExceeded"]) {
      const { d, deps, calls, jobs } = setup({ spotError: code });
      const m = await arrive(d, calls, prEvent());
      await expect(d.handle(m), code).rejects.toThrow("no capacity");
      expect(calls.run, code).toHaveLength(1);
      expect(jobs.job(jobId(7, "harness-untrusted", SHA1)).state).toBe("QUEUED");
      expect(await makeHandler(deps)({ Records: [{ messageId: "m9", body: JSON.stringify(m) }] })).toEqual({ batchItemFailures: [{ itemIdentifier: "m9" }] });
      expect(calls.run.every((r) => r.InstanceMarketOptions)).toBe(true);
    }
  });

  it("terminates a VM that loses the RUNNING claim without starting or staging the job", async () => {
    const { d, calls, deps } = setup();
    deps.jobs.updateItem = async () => false;
    const id = jobId(7, "harness-untrusted", SHA1);
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual([`cancelled-during-launch:${id}`]);
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
    expect(calls.collector).toEqual([]);
    expect(calls.order).toEqual([]);
  });

  it("compensates a failed ready marker after upload, terminating before reporting failure", async () => {
    const { d, calls, deps } = setup();
    const iid = "i-00000000000000001";
    deps.s3.putObjectText = async () => { throw new Error("marker unavailable"); };
    deps.ec2.terminateInstances = async (ids) => {
      calls.terminated.push(...ids);
      calls.order.push("terminate");
    };
    deps.lambda.invokeCollector = async (payload) => {
      calls.collector.push(payload);
      calls.order.push(String(payload.type ?? payload.outcome));
    };
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["failed:staging-failed"]);
    expect(calls.order).toEqual(["job-started", `jobs/${ROLE}:${iid}/input.tar.gz`, "terminate", "failure"]);
    expect(calls.terminated).toEqual([iid]);
    expect(calls.collector.at(-1)).toEqual({ instance_id: iid, outcome: "failure", reason: "staging-failed" });
  });

  it("retries only the record whose compensation failed and leaves the next delivered VM running", async () => {
    const { deps, calls } = setup();
    const putMarker = deps.s3.putObjectText;
    deps.s3.putObjectText = async (r) => {
      if (r.Key.includes("i-00000000000000001")) throw new Error("marker unavailable");
      await putMarker(r);
    };
    deps.ec2.terminateInstances = async (ids) => {
      calls.terminated.push(...ids);
      throw new Error("termination unavailable");
    };
    const Records = [7, 8].map((number) => {
      const event = prEvent();
      event.pr!.number = number;
      return { messageId: String(number), body: JSON.stringify({ type: "debounced", event, deferrals: 0 }) };
    });
    expect(await makeHandler(deps)({ Records })).toEqual({ batchItemFailures: [{ itemIdentifier: "7" }] });
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
    expect(calls.text.map((r) => r.Key)).toEqual([`jobs/${ROLE}:i-00000000000000002/job.json`]);
    // The failure report still reaches the collector although termination failed (the reaper sweeps the VM).
    expect(calls.collector).toEqual([
      { type: "job-started", instance_id: "i-00000000000000001" },
      { instance_id: "i-00000000000000001", outcome: "failure", reason: "staging-failed" },
      { type: "job-started", instance_id: "i-00000000000000002" },
    ]);
  });

  it("reports a staging failure to the collector even when termination fails, then fails the message", async () => {
    const { d, calls, deps, jobs } = setup();
    deps.s3.putObjectText = async () => { throw new Error("marker unavailable"); };
    const failure = new Error("termination unavailable");
    deps.ec2.terminateInstances = async () => { throw failure; };
    const m = await arrive(d, calls, prEvent());
    await expect(d.handle(m)).rejects.toBe(failure);
    expect(calls.collector.at(-1)).toEqual({ instance_id: "i-00000000000000001", outcome: "failure", reason: "staging-failed" });
    expect(calls.logs).toContain("dispatcher: staging compensation failed");
    // The redelivery cannot compensate again (the row is RUNNING); the collector call above is what closes it.
    expect(jobs.job(jobId(7, "harness-untrusted", SHA1)).state).toBe("RUNNING");
    expect(await d.handle(m)).toEqual([`exists:${jobId(7, "harness-untrusted", SHA1)}`]);
  });

  it("terminates the VM even when the staging failure report fails, then fails the message", async () => {
    const { d, calls, deps } = setup();
    deps.s3.putObjectText = async () => { throw new Error("marker unavailable"); };
    const failure = new Error("invoke unavailable");
    deps.lambda.invokeCollector = async (p) => {
      if (p.outcome) throw failure;
      calls.collector.push(p);
    };
    await expect(d.handle(await arrive(d, calls, prEvent()))).rejects.toBe(failure);
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
  });

  it("terminates the VM and reports failure when the tarball exceeds the cap (T-11)", async () => {
    const { d, calls } = setup({ tarball: 2 * 1024 * 1024 });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["failed:input-too-large"]);
    expect(calls.terminated).toEqual(["i-00000000000000001"]);
    expect(calls.collector.at(-1)).toEqual({ instance_id: "i-00000000000000001", outcome: "failure", reason: "input-too-large" });
  });

  it("rejects an oversized Content-Length before streaming", async () => {
    const { d, calls } = setup({ contentLength: 5 * 1024 * 1024 });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["failed:input-too-large"]);
    expect(calls.put).toEqual([]);
  });

  it("re-runs a Spot-interrupted job once on demand, reusing its check run", async () => {
    const { d, calls, jobs } = setup();
    await d.handle(await arrive(d, calls, prEvent()));
    const id = jobId(7, "harness-untrusted", SHA1);
    await jobs.updateItem(id, { state: "FAILED", requeued: true, reason: "spot-interrupted", check_run_id: 99 });
    expect(await d.handle({ type: "requeue", job_id: id, market: "on-demand" })).toEqual([`launched:${jobId(7, "harness-untrusted", SHA1, 2)}`]);
    expect(calls.run[1]!.InstanceMarketOptions).toBeUndefined();
    expect(calls.quota).toHaveLength(1); // the re-run does not consume quota again
    expect(jobs.job(jobId(7, "harness-untrusted", SHA1, 2))).toMatchObject({ attempt: 2, market: "on-demand", check_run_id: 99, parent_job_id: id });
    expect(await d.handle({ type: "requeue", job_id: id, market: "on-demand" })).toEqual([`exists:${jobId(7, "harness-untrusted", SHA1, 2)}`]);
  });

  it("ignores events that are not job-worthy", async () => {
    const { d } = setup();
    expect(await d.handle({ type: "event", event: prEvent(SHA1, "pull_request.closed") })).toEqual(["ignored"]);
    expect(await d.handle({ type: "event", event: { ...prEvent(), pr: { ...prEvent().pr!, head_sha: "nothex" } } })).toEqual(["ignored"]);
  });

  it("parses bare webhook-ingest events and its own envelopes", () => {
    expect(parseMessage(JSON.stringify(prEvent()))?.type).toBe("event");
    expect(parseMessage(JSON.stringify({ type: "requeue", job_id: "j", market: "on-demand" }))).toEqual({ type: "requeue", job_id: "j", market: "on-demand", deferrals: 0 });
    expect(parseMessage("not json")).toBeUndefined();
  });

  it("the SQS handler reports transient failures per message", async () => {
    const { deps, calls } = setup();
    deps.jobs.putItem = async () => { throw new Error("throttled"); };
    const h = makeHandler(deps);
    const r = await h({ Records: [{ messageId: "m1", body: JSON.stringify(prEvent()) }, { messageId: "m2", body: "garbage" }] });
    expect(r.batchItemFailures).toEqual([{ itemIdentifier: "m1" }]);
    expect(calls.logs).toContain("dispatcher: unparseable message dropped");
  });

  it("limitBytes passes small streams and errors on large ones", async () => {
    let n = 0;
    for await (const c of bytes(10).pipeThrough(limitBytes(10))) n += c.byteLength;
    expect(n).toBe(10);
    await expect((async () => { for await (const _ of bytes(11).pipeThrough(limitBytes(10))) void _; })()).rejects.toThrow(/exceeds/);
  });
});

describe("dispatcher main", () => {
  it("parses configuration", async () => {
    const env: Record<string, string> = Object.fromEntries(REQUIRED_ENV.map((k) => [k, "1"]));
    Object.assign(env, { LAUNCH_TEMPLATES: '{"harness-untrusted":"lt-1"}', RUNNER_SUBNETS: "subnet-a, subnet-b", RUNNER_SECURITY_GROUP_IDS: "sg-1", TARBALL_MAX_MIB: "200", MAX_RUNNING_VMS: "4", MAX_JOB_HOURS_PER_DAY: "40", PUSH_DEBOUNCE_SECONDS: "120", DISPATCH_MODE: "quarantine", RUNNER_ROLE_ID: ROLE });
    const c = configFromEnv(env);
    expect(c).toMatchObject({ mode: "quarantine", runnerRoleId: ROLE, subnets: ["subnet-a", "subnet-b"], securityGroupIds: ["sg-1"],tarballMaxBytes: 200 * 1024 * 1024, enabledJobTypes: ["harness-untrusted"], maxRunningVms: 4 });
    expect(configFromEnv({ ...env, DISPATCH_MODE: "live" }).mode).toBe("live");
    expect(REQUIRED_ENV).toContain("DISPATCH_MODE");
    expect(() => configFromEnv({ ...env, DISPATCH_MODE: "Live" })).toThrow(/DISPATCH_MODE/);
    expect(() => configFromEnv({ ...env, RUNNER_ROLE_ID: "i-0123" })).toThrow(/RUNNER_ROLE_ID/);
    expect(() => configFromEnv({})).toThrow(/missing env/);
    expect(c.testPersonIds).toEqual([]);
    expect(configFromEnv({ ...env, TEST_PERSON_IDS: "77, 9001" }).testPersonIds).toEqual([77, 9001]);
    for (const bad of ["0", "-1", "7x", "1.5", "99999999999999999"]) expect(() => configFromEnv({ ...env, TEST_PERSON_IDS: bad }), bad).toThrow(/TEST_PERSON_IDS/);
  });
});

// ---------------------------------------------------------------- quarantine mode and test jobs (CONTRACT §1-§3, ADR 5094)

const FIXTURE = new Uint8Array(Buffer.from("fixture-bytes-".repeat(100)));
const FIX_SHA = createHash("sha256").update(FIXTURE).digest("hex");
const fixtures = { [`test-fixtures/${FIX_SHA}.tar.gz`]: FIXTURE };
const testMsg = (extra: Record<string, unknown> = {}) => ({ type: "test", test_id: "p4-ok-20261211t101500-ab12", scenario: "ok", job_type: "harness-untrusted", fixture_sha256: FIX_SHA, ...extra });
const parsed = (extra: Record<string, unknown> = {}) => parseMessage(JSON.stringify(testMsg(extra)))!;
const IID1 = "i-00000000000000001";

describe("test message parsing (strict)", () => {
  it("accepts a full message and applies only the documented defaults", () => {
    expect(parsed()).toEqual({ type: "test", test_id: "p4-ok-20261211t101500-ab12", scenario: "ok", job_type: "harness-untrusted", fixture_sha256: FIX_SHA, market: "spot", selftest: [], hold_seconds: 0, deferrals: 0 });
    expect(parsed({ market: "on-demand", selftest: ["host-isolation", "second-put"], hold_seconds: 300, deadline_minutes: 5 })).toMatchObject({ market: "on-demand", selftest: ["host-isolation", "second-put"], hold_seconds: 300, deadline_minutes: 5 });
    expect(parsed({ scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 3, head_sha: SHA1, author_id: 9 } })).toMatchObject({ scenario: "eligibility", eligibility: { pr: 3, head_sha: SHA1, author_id: 9 } });
  });
  it("rejects anything outside the contract", () => {
    const bad: [Record<string, unknown>, string][] = [
      [{ extra: 1 }, "unknown-key:extra"],
      [{ test_id: "p4-UPPER" }, "test_id"],
      [{ test_id: "x4-ok" }, "test_id"],
      [{ test_id: `p4-${"a".repeat(49)}` }, "test_id"],
      [{ scenario: "pwn" }, "scenario"],
      [{ job_type: "constructor" }, "job_type"],
      [{ job_type: "nope" }, "job_type"],
      [{ market: "reserved" }, "market"],
      [{ selftest: ["rm-rf"] }, "selftest"],
      [{ selftest: ["second-put", "second-put"] }, "selftest"],
      [{ selftest: "host-isolation" }, "selftest"],
      [{ hold_seconds: 301 }, "hold_seconds"],
      [{ hold_seconds: 900 }, "hold_seconds"],
      [{ hold_seconds: 1.5 }, "hold_seconds"],
      [{ deadline_minutes: 4 }, "deadline_minutes"],
      [{ deadline_minutes: 26 }, "deadline_minutes"],
      [{ fixture_sha256: "A".repeat(64) }, "fixture_sha256"],
      [{ fixture_sha256: undefined }, "fixture_sha256"],
      [{ eligibility: { pr: 1, head_sha: SHA1, author_id: 1 } }, "eligibility"],
      [{ scenario: "eligibility" }, "fixture_sha256"],
      [{ scenario: "eligibility", fixture_sha256: undefined }, "eligibility"],
      [{ scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 0, head_sha: SHA1, author_id: 1 } }, "eligibility"],
      [{ scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 1, head_sha: SHA1, author_id: 1, x: 1 } }, "eligibility"],
    ];
    for (const [extra, reason] of bad) expect(parseTestMessage(JSON.parse(JSON.stringify(testMsg(extra)))), JSON.stringify(extra)).toBe(reason);
    expect(parsed({ extra: 1 })).toEqual({ type: "invalid-test", reason: "unknown-key:extra" });
  });
});

describe("dispatcher mode gating", () => {
  it("quarantine drops PR events and debounced copies without touching GitHub or the table", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine" });
    expect(await d.handle({ type: "event", event: prEvent() })).toEqual(["quarantine:ignored"]);
    expect(await d.handle({ type: "debounced", event: prEvent(), deferrals: 0 })).toEqual(["quarantine:ignored"]);
    expect(calls.sent).toEqual([]);
    expect(calls.quota).toEqual([]);
    expect(jobs.items.size).toBe(0);
  });
  it("live drops test messages, valid or not", async () => {
    const { d, calls, jobs } = setup({ mode: "live", fixtures });
    expect(await d.handle(parsed())).toEqual(["ignored:test-disabled"]);
    expect(await d.handle(parsed({ extra: 1 }))).toEqual(["ignored:test-disabled"]);
    expect(calls.run).toEqual([]);
    expect(calls.gets).toEqual([]);
    expect(jobs.items.size).toBe(0);
  });
  it("quarantine reports an invalid test message as rejected", async () => {
    const { d, calls } = setup({ mode: "quarantine", fixtures });
    expect(await d.handle(parsed({ scenario: "pwn" }))).toEqual(["rejected:scenario"]);
    expect(await d.handle(parsed({ job_type: "crosstest" }))).toEqual(["rejected:job-type-disabled"]);
    expect(calls.run).toEqual([]);
  });
});

describe("dispatcher test jobs (quarantine)", () => {
  it("launches a tagged VM, streams the verified fixture, then writes job.json; no GitHub, no quota", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    expect(await d.handle(parsed({ selftest: ["second-put"], hold_seconds: 30 }))).toEqual(["launched:test-p4-ok-20261211t101500-ab12"]);
    expect(calls.quota).toEqual([]);
    expect(calls.gets).toEqual([`shrincs-review-staging/test-fixtures/${FIX_SHA}.tar.gz`]);
    const tags = calls.run[0]!.TagSpecifications[0]!.Tags;
    expect(tags).toContainEqual({ Key: "shrincs:role", Value: "job" });
    expect(tags).toContainEqual({ Key: "shrincs:test", Value: "true" });
    expect(tags).toContainEqual({ Key: "shrincs:test-scenario", Value: "ok" });
    expect(tags).toContainEqual({ Key: "shrincs:pr", Value: "0" });
    expect(calls.run[0]!.InstanceMarketOptions?.MarketType).toBe("spot");
    expect(calls.put).toEqual([{ Key: `jobs/${ROLE}:${IID1}/input.tar.gz`, size: FIXTURE.byteLength, sha256: FIX_SHA }]);
    expect(calls.order).toEqual([`jobs/${ROLE}:${IID1}/input.tar.gz`, `jobs/${ROLE}:${IID1}/job.json`]);
    expect(JSON.parse(calls.text[0]!.Body)).toEqual({
      schema: "shrincs-job-1", job_id: "test-p4-ok-20261211t101500-ab12", instance_id: IID1, job_type: "harness-untrusted", timeout_minutes: 15,
      evidence_dirs: ["findings/FND-999999/evidence"], test: { scenario: "ok", selftest: ["second-put"], hold_seconds: 30 },
    });
    const j = jobs.job("test-p4-ok-20261211t101500-ab12");
    expect(j).toMatchObject({ pr: 0, head_sha: "0".repeat(40), author_id: 0, state: "RUNNING", attempt: 1, test: { scenario: "ok", fixture_sha256: FIX_SHA, selftest: ["second-put"], hold_seconds: 30 } });
    expect(Date.parse(j.deadline_at!) - Date.parse(j.started_at!)).toBe(25 * 60_000);
    expect(calls.collector).toEqual([{ type: "job-started", instance_id: IID1 }]);
    expect(await jobs.getItem("latest#0")).toBeUndefined();
  });

  it("deadline_minutes overrides the reaper deadline for that row only", async () => {
    const { d, jobs } = setup({ mode: "quarantine", fixtures });
    await d.handle(parsed({ scenario: "hang", deadline_minutes: 6 }));
    const j = jobs.job("test-p4-ok-20261211t101500-ab12");
    expect(Date.parse(j.deadline_at!) - Date.parse(j.started_at!)).toBe(6 * 60_000);
  });

  it("a sha256 mismatch terminates the VM, writes no job.json and fails the row with fixture-mismatch", async () => {
    const other = "f".repeat(64);
    const { d, calls } = setup({ mode: "quarantine", fixtures: { [`test-fixtures/${other}.tar.gz`]: FIXTURE } });
    expect(await d.handle(parsed({ fixture_sha256: other }))).toEqual(["failed:fixture-mismatch"]);
    expect(calls.put).toEqual([]); // the upload stream errored before completing
    expect(calls.text).toEqual([]);
    expect(calls.terminated).toEqual([IID1]);
    expect(calls.collector.at(-1)).toEqual({ instance_id: IID1, outcome: "failure", reason: "fixture-mismatch" });
  });

  it("a missing fixture is a fixture-mismatch; an oversized one is input-too-large before streaming", async () => {
    const a = setup({ mode: "quarantine" });
    expect(await a.d.handle(parsed())).toEqual(["failed:fixture-mismatch"]);
    const b = setup({ mode: "quarantine", fixtures, fixtureLength: 2 * 1024 * 1024 });
    expect(await b.d.handle(parsed())).toEqual(["failed:input-too-large"]);
    expect(b.calls.put).toEqual([]);
    expect(b.calls.text).toEqual([]);
  });

  it("caps still apply to test jobs; the deferred copy is the same message", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    for (let i = 0; i < 4; i++) {
      await jobs.putItem({ kind: "job", job_id: `x${i}`, pr: 100 + i, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, state: "RUNNING", created_at: "", expires_at: 0, started_at: "2026-12-10T11:00:00Z", day: "2026-12-10" });
    }
    expect(await d.handle(parsed())).toEqual(["deferred:cap-running-vms"]);
    const again = calls.sent.at(-1)!;
    expect(again.body).toMatchObject({ type: "test", test_id: "p4-ok-20261211t101500-ab12", fixture_sha256: FIX_SHA, deferrals: 1 });
    expect(parseMessage(JSON.stringify(again.body))).toMatchObject({ type: "test", deferrals: 1 });
    expect(calls.run).toEqual([]);
  });

  it("is idempotent per test_id", async () => {
    const { d, calls } = setup({ mode: "quarantine", fixtures });
    await d.handle(parsed());
    expect(await d.handle(parsed())).toEqual(["exists:test-p4-ok-20261211t101500-ab12"]);
    expect(calls.run).toHaveLength(1);
  });

  it("eligibility: the real quota call, a terminal row, no VM", async () => {
    const el = { scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 5, head_sha: SHA1, author_id: 77 } };
    const ok = setup({ mode: "quarantine", quota: () => ({ allowed: true, reason: "ok" }) });
    expect(await ok.d.handle(parsed(el))).toEqual(["eligible:ok"]);
    expect(ok.calls.quota).toEqual([{ job_id: "test-p4-ok-20261211t101500-ab12", person: 77, job_type: "harness-untrusted", pr: 5, head_sha: SHA1 }]);
    expect(ok.calls.run).toEqual([]);
    expect(ok.jobs.job("test-p4-ok-20261211t101500-ab12")).toMatchObject({ state: "DONE", reason: "eligible:ok", pr: 0, author_id: 0, head_sha: "0".repeat(40) });
    expect(await ok.d.handle(parsed(el))).toEqual(["exists:test-p4-ok-20261211t101500-ab12"]);
    const no = setup({ mode: "quarantine", quota: () => ({ allowed: false, reason: "below-entry-bar" }) });
    expect(await no.d.handle(parsed(el))).toEqual(["not-eligible:below-entry-bar"]);
    expect(no.jobs.job("test-p4-ok-20261211t101500-ab12")).toMatchObject({ state: "FAILED", reason: "not-eligible:below-entry-bar" });
    expect(no.calls.run).toEqual([]);
  });

  it("eligibility: refused unless TEST_PERSON_IDS names the author; no quota call when refused", async () => {
    const el = (author_id: number) => parsed({ scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 5, head_sha: SHA1, author_id } });
    const off = setup({ mode: "quarantine", testPersonIds: [] });
    expect(await off.d.handle(el(77))).toEqual(["rejected:not-configured"]);
    const on = setup({ mode: "quarantine", testPersonIds: [77] });
    expect(await on.d.handle(el(42))).toEqual(["rejected:author-not-allowed"]);
    for (const x of [off, on]) {
      expect(x.calls.quota).toEqual([]);
      expect(x.jobs.items.size).toBe(0);
    }
  });

  it("eligibility: an existing row under the same test_id (even QUEUED) never consumes quota again", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    await jobs.putItem({ kind: "job", job_id: "test-p4-ok-20261211t101500-ab12", pr: 0, head_sha: "0".repeat(40), job_type: "harness-untrusted", author_id: 0, market: "spot", attempt: 1, state: "QUEUED", created_at: "", expires_at: 0 });
    expect(await d.handle(parsed({ scenario: "eligibility", fixture_sha256: undefined, eligibility: { pr: 5, head_sha: SHA1, author_id: 77 } }))).toEqual(["exists:test-p4-ok-20261211t101500-ab12"]);
    expect(calls.quota).toEqual([]);
  });

  it("a Spot-interrupted test parent re-runs once on demand as -a2, keeping `test`; live mode ignores it", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    await d.handle(parsed({ scenario: "spot-requeue", test_id: "p4-spot-1" }));
    expect(calls.run[0]!.TagSpecifications[0]!.Tags).toContainEqual({ Key: "shrincs:test-scenario", Value: "spot-requeue" });
    await jobs.updateItem("test-p4-spot-1", { state: "FAILED", requeued: true, reason: "spot-interrupted" });
    d["d"].config.mode = "live";
    expect(await d.handle({ type: "requeue", job_id: "test-p4-spot-1", market: "on-demand" })).toEqual(["ignored:test-disabled"]);
    d["d"].config.mode = "quarantine";
    expect(await d.handle({ type: "requeue", job_id: "test-p4-spot-1", market: "on-demand" })).toEqual(["launched:test-p4-spot-1-a2"]);
    expect(calls.run[1]!.InstanceMarketOptions).toBeUndefined();
    expect(calls.run[1]!.TagSpecifications[0]!.Tags).toContainEqual({ Key: "shrincs:test", Value: "true" });
    expect(jobs.job("test-p4-spot-1-a2")).toMatchObject({ attempt: 2, market: "on-demand", parent_job_id: "test-p4-spot-1", pr: 0, test: { scenario: "spot-requeue" } });
    expect(calls.put.at(-1)).toMatchObject({ Key: `jobs/${ROLE}:i-00000000000000002/input.tar.gz`, sha256: FIX_SHA });
    expect(calls.quota).toEqual([]);
    expect(await d.handle({ type: "requeue", job_id: "test-p4-spot-1-a2", market: "on-demand" })).toEqual(["ignored"]); // attempt 2 never re-runs
  });

  it("quarantine ignores a requeue of a real job", async () => {
    const { d, jobs } = setup({ mode: "quarantine" });
    await jobs.putItem({ kind: "job", job_id: "r1", pr: 7, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, state: "FAILED", requeued: true, created_at: "", expires_at: 0 });
    expect(await d.handle({ type: "requeue", job_id: "r1", market: "on-demand" })).toEqual(["quarantine:ignored"]);
  });

  it("cancelObsolete never touches test rows, even for pr 0", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    await d.handle(parsed());
    expect(await d.cancelObsolete(0, SHA1)).toEqual([]);
    expect(jobs.job("test-p4-ok-20261211t101500-ab12").state).toBe("RUNNING");
    expect(calls.terminated).toEqual([]);
  });

  it("a DONE test row still counts as a VM until finished_at + hold_seconds + 120 s", async () => {
    const { d, calls, jobs, clock } = setup({ mode: "quarantine", fixtures });
    d["d"].config.maxRunningVms = 1;
    await d.handle(parsed({ hold_seconds: 300 }));
    const id = "test-p4-ok-20261211t101500-ab12";
    await jobs.updateItem(id, { state: "DONE", finished_at: clock.now().toISOString() });
    expect(await d.handle(parsed({ test_id: "p4-second" }))).toEqual(["deferred:cap-running-vms"]);
    clock.advance((300 + 119) * 1000);
    expect(await d.handle(parsed({ test_id: "p4-second" }))).toEqual(["deferred:cap-running-vms"]);
    clock.advance(2000);
    expect(await d.handle(parsed({ test_id: "p4-second" }))).toEqual(["launched:test-p4-second"]);
    expect(calls.run).toHaveLength(2);
  });

  it("vmMayBeAlive: real terminal rows and VM-less test rows do not count; time-less test rows do", () => {
    const now = new Date("2026-12-10T12:00:00Z");
    const base = { kind: "job", pr: 0, head_sha: SHA1, job_type: "harness-untrusted", author_id: 0, market: "spot", attempt: 1, created_at: "", expires_at: 0 } as const;
    const test: TestSpec = { scenario: "ok", selftest: [], hold_seconds: 60 };
    expect(vmMayBeAlive({ ...base, job_id: "a", state: "DONE", started_at: "2026-12-10T11:59:00Z", finished_at: "2026-12-10T11:59:30Z" }, now)).toBe(false);
    expect(vmMayBeAlive({ ...base, job_id: "b", state: "DONE", test: { ...test, scenario: "eligibility" }, finished_at: "2026-12-10T11:59:30Z" }, now)).toBe(false);
    expect(vmMayBeAlive({ ...base, job_id: "c", state: "FAILED", test, instance_id: IID1, started_at: "2026-12-10T11:50:00Z", finished_at: "2026-12-10T11:58:00Z" }, now)).toBe(true);
    expect(vmMayBeAlive({ ...base, job_id: "d", state: "FAILED", test, instance_id: IID1, started_at: "2026-12-10T11:50:00Z", finished_at: "2026-12-10T11:56:59Z" }, now)).toBe(false);
    expect(vmMayBeAlive({ ...base, job_id: "e", state: "TIMED_OUT", test, instance_id: IID1 }, now)).toBe(true);
    expect(runningCount([{ ...base, job_id: "f", state: "RUNNING" }], now)).toBe(1);
  });

  it("a running test VM counts against the caps of real jobs", async () => {
    const { d, calls, jobs } = setup({ mode: "quarantine", fixtures });
    d["d"].config.maxRunningVms = 1;
    await d.handle(parsed());
    d["d"].config.mode = "live";
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["deferred:cap-running-vms"]);
    expect(jobs.job("test-p4-ok-20261211t101500-ab12").state).toBe("RUNNING");
  });
});

describe("job.json and evidence dirs", () => {
  it("derives sorted unique FND-<digits> evidence dirs from touched paths", () => {
    expect(evidenceDirs(["findings/FND-000010/evidence/b.py", "findings/FND-000002/evidence/x/a.py", "findings/FND-000010/evidence/a.py", "findings/FND-abc/evidence/x", "findings/FND-000003/finding.md", "findings/FND-000004/evidence"])).toEqual(["findings/FND-000002/evidence", "findings/FND-000010/evidence"]);
    expect(evidenceDirs(Array.from({ length: 60 }, (_, i) => `findings/FND-${i}/evidence/x`))).toHaveLength(60); // never truncated
  });
  it("more than 50 evidence dirs fails the job visibly: FAILED row, no quota, no VM", async () => {
    const files = Array.from({ length: 51 }, (_, i) => ({ filename: `findings/FND-${i}/evidence/x.py`, status: "added" }));
    const { d, calls, jobs } = setup({ files });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["failed:too-many-evidence-dirs"]);
    expect(calls.quota).toEqual([]);
    expect(calls.run).toEqual([]);
    expect(calls.logs).toContain("dispatcher: job refused");
    expect(jobs.job(jobId(7, "harness-untrusted", SHA1))).toMatchObject({ state: "FAILED", reason: "too-many-evidence-dirs" });
    expect(await d.handle({ type: "debounced", event: prEvent(), deferrals: 0 })).toEqual(["exists:" + jobId(7, "harness-untrusted", SHA1)]);
    // Exactly 50 still runs.
    const ok = setup({ files: files.slice(0, 50) });
    expect(await ok.d.handle(await arrive(ok.d, ok.calls, prEvent()))).toEqual(["launched:" + jobId(7, "harness-untrusted", SHA1)]);
    expect(JSON.parse(ok.calls.text[0]!.Body).evidence_dirs).toHaveLength(50);
  });
  it("a harness PR whose evidence path has no numeric finding ID launches nothing", async () => {
    const { d, calls } = setup({ files: [{ filename: "findings/FND-x/evidence/poc.py", status: "added" }] });
    expect(await d.handle(await arrive(d, calls, prEvent()))).toEqual(["no-evidence:harness-untrusted"]);
    expect(calls.quota).toEqual([]);
    expect(calls.run).toEqual([]);
  });
  it("the on-demand re-run of a real job keeps the parent's evidence dirs", async () => {
    const { d, calls, jobs } = setup();
    await d.handle(await arrive(d, calls, prEvent()));
    const id = jobId(7, "harness-untrusted", SHA1);
    expect(jobs.job(id).evidence_dirs).toEqual(["findings/FND-000010/evidence"]); // stored at first dispatch
    await jobs.updateItem(id, { state: "FAILED", requeued: true });
    await d.handle({ type: "requeue", job_id: id, market: "on-demand" });
    expect(JSON.parse(calls.text.at(-1)!.Body)).toMatchObject({ job_id: jobId(7, "harness-untrusted", SHA1, 2), evidence_dirs: ["findings/FND-000010/evidence"], test: null });
  });
  it("jobFile has exactly the contract keys", () => {
    const j = { kind: "job", job_id: "x", pr: 1, head_sha: SHA1, job_type: "harness-untrusted", author_id: 1, market: "spot", attempt: 1, state: "RUNNING", created_at: "", expires_at: 0 } as JobRecord;
    expect(Object.keys(JSON.parse(jobFile(j, IID1, [])))).toEqual(["schema", "job_id", "instance_id", "job_type", "timeout_minutes", "evidence_dirs", "test"]);
  });
  it("verifySha256 passes matching streams and errors at the end otherwise", async () => {
    const src = () => new ReadableStream<Uint8Array>({ start: (c) => (c.enqueue(FIXTURE), c.close()) });
    let n = 0;
    for await (const c of src().pipeThrough(verifySha256(FIX_SHA))) n += c.byteLength;
    expect(n).toBe(FIXTURE.byteLength);
    await expect((async () => { for await (const _ of src().pipeThrough(verifySha256("0".repeat(64)))) void _; })()).rejects.toThrow(/mismatch/);
  });

  it("promotes crosstest, lean-build, and rocq-build to active phases, hashes exact record markdown, and never falls back to unrelated findings for proof builds", async () => {
    expect(JOB_TYPES.crosstest?.phase).toBe("ACTIVE");
    expect(JOB_TYPES["lean-build"]?.phase).toBe("ACTIVE");
    expect(JOB_TYPES["rocq-build"]?.phase).toBe("ACTIVE");
    expect(ACTIVE_JOB_TYPES).toEqual(["harness-untrusted", "crosstest", "lean-build", "rocq-build"]);
    expect(inferObjectId("crosstest", ["crosstest/vectors/TVS-000001/vectors.jsonl"])).toBe("TVS-000001");
    expect(inferObjectId("lean-build", ["proofs/registry/PRF-000007.md", "proofs/lean/review/A.lean"])).toBe("PRF-000007");
    // Security: proof builds must NOT fall back to an unrelated finding in the same PR.
    expect(inferObjectId("lean-build", ["findings/FND-000042/finding.md", "proofs/lean/review/A.lean"])).toBeUndefined();
    expect(inferObjectId("rocq-build", ["findings/FND-000042/finding.md", "proofs/rocq/A.v"])).toBeUndefined();
    expect(recordPathForObject("FND-000010")).toBe("findings/FND-000010/finding.md");
    expect(recordPathForObject("TVS-000001")).toBe("crosstest/vectors/TVS-000001.md");
    expect(recordPathForObject("ADP-000002")).toBe("crosstest/adapters/ADP-000002/ADP-000002.md");
    expect(recordPathForObject("PRF-000007")).toBe("proofs/registry/PRF-000007.md");

    const witnessObj = {
      schema: "shrincs-witness/1" as const,
      kind: "python" as const,
      entry: "repro.py",
      pins: ["PIN-R4-libshrincs"],
      expected_exit: 0,
      timeout_sec: 90,
    };
    const findingMd = "---\nid: FND-000010\ntype: finding\ntitle: Witness parity\nclaim: Exact hashRecord match\n---\nRepro details.\n";
    const expectedHash = hashRecordMarkdown("findings/FND-000010/finding.md", findingMd);
    const { d, deps, calls, jobs } = setup();
    deps.config.enabledJobTypes = ["harness-untrusted", "crosstest", "lean-build", "rocq-build"];
    deps.config.launchTemplates = { "harness-untrusted": "lt-0abc", crosstest: "lt-ct", "lean-build": "lt-lean", "rocq-build": "lt-rocq" };
    deps.github.compareCommits = async () => ({
      files: [
        { filename: "findings/FND-000010/evidence/repro.py", status: "added", sha: "1".repeat(40) },
        { filename: "findings/FND-000010/evidence/witness.json", status: "added", sha: "2".repeat(40) },
      ],
    });
    deps.github.getFileText = async (p) => {
      if (p.endsWith("/witness.json")) return JSON.stringify(witnessObj);
      if (p === "findings/FND-000010/finding.md") return findingMd;
      return undefined;
    };

    const out = await d.handle(await arrive(d, calls, prEvent()));
    const id = jobId(7, "harness-untrusted", SHA1);
    expect(out).toEqual([`launched:${id}`]);
    const written = JSON.parse(calls.text.at(-1)!.Body);
    expect(written).toMatchObject({
      object_id: "FND-000010",
      content_hash: expectedHash,
      witness: witnessObj,
    });
    await jobs.updateItem(id, { state: "FAILED", requeued: true });
    await d.handle({ type: "requeue", job_id: id, market: "on-demand" });
    expect(JSON.parse(calls.text.at(-1)!.Body)).toMatchObject({
      job_id: jobId(7, "harness-untrusted", SHA1, 2),
      object_id: "FND-000010",
      content_hash: expectedHash,
      witness: witnessObj,
    });
  });

  it("SEC-06: inferObjectId refuses cross-finding mismatches and ambiguous multi-subject PRs", () => {
    // Cross-finding attack: touching FND-000001 alongside FND-999999/evidence must NOT attribute to FND-000001 or FND-999999.
    expect(inferObjectId("harness-untrusted", ["findings/FND-000001/dummy.txt", "findings/FND-999999/evidence/pass.sh"])).toBeUndefined();
    expect(inferObjectId("harness-untrusted", ["findings/FND-000001/finding.md", "findings/FND-999999/evidence/pass.sh"])).toBeUndefined();
    // Multiple evidence dirs must fail closed to undefined.
    expect(inferObjectId("harness-untrusted", ["findings/FND-000001/evidence/a.py", "findings/FND-000002/evidence/b.py"])).toBeUndefined();
    // No evidence dir at all must fail closed to undefined.
    expect(inferObjectId("harness-untrusted", ["findings/FND-000001/finding.md"])).toBeUndefined();
    // Single finding with matching evidence succeeds.
    expect(inferObjectId("harness-untrusted", ["findings/FND-000010/finding.md", "findings/FND-000010/evidence/repro.py"])).toBe("FND-000010");
    // Crosstest: multiple distinct TVS/ADP IDs return undefined; multiple paths for one ID succeed.
    expect(inferObjectId("crosstest", ["crosstest/vectors/TVS-000001.md", "crosstest/vectors/TVS-000001/vectors.jsonl"])).toBe("TVS-000001");
    expect(inferObjectId("crosstest", ["crosstest/vectors/TVS-000001.md", "crosstest/vectors/TVS-000002.md"])).toBeUndefined();
    expect(inferObjectId("crosstest", ["crosstest/vectors/TVS-000001/v.jsonl", "crosstest/adapters/ADP-000002/run.py"])).toBeUndefined();
    // Proofs: multiple distinct PRF IDs return undefined.
    expect(inferObjectId("lean-build", ["proofs/registry/PRF-000001.md", "proofs/registry/PRF-000002.md", "proofs/lean/A.lean"])).toBeUndefined();
    expect(inferObjectId("rocq-build", ["proofs/registry/PRF-000001.md", "proofs/registry/PRF-000002.md", "proofs/rocq/A.v"])).toBeUndefined();
  });

  it("SEC-06 / T-10: enforces baseRef, contentRepo, and live pr.state before consuming quota or launching VMs", async () => {
    // jobWorthy enforces configured baseRef and contentRepo.
    expect(jobWorthy(prEvent(), { baseRef: "main", contentRepo: "shrincsnet/shrincs.review" })).toBe(true);
    expect(jobWorthy({ ...prEvent(), pr: { ...prEvent().pr!, base_ref: "other" } }, { baseRef: "main" })).toBe(false);
    expect(jobWorthy({ ...prEvent(), repo: "evil/fork" }, { contentRepo: "shrincsnet/shrincs.review" })).toBe(false);

    // Dispatcher rejects non-main base_ref and foreign repo events.
    const badBase = setup();
    expect(await badBase.d.handle({ type: "event", event: { ...prEvent(), pr: { ...prEvent().pr!, base_ref: "dev" } } })).toEqual(["ignored"]);
    expect(badBase.calls.sent).toEqual([]);

    const badRepo = setup();
    badRepo.deps.config.contentRepo = "shrincsnet/shrincs.review";
    expect(await badRepo.d.handle({ type: "event", event: { ...prEvent(), repo: "other/repo" } })).toEqual(["ignored"]);
    expect(badRepo.calls.sent).toEqual([]);

    // Closed PR during debounce window: no compare, no quota consumption, no VM launch.
    const closed = setup();
    closed.deps.github.getPr = async () => ({ state: "closed", head_sha: SHA1, base_ref: "main" });
    const closedMsg = await arrive(closed.d, closed.calls, prEvent());
    expect(await closed.d.handle(closedMsg)).toEqual(["pr-not-open"]);
    expect(closed.calls.quota).toEqual([]);
    expect(closed.calls.run).toEqual([]);

    // Live head_sha moved: superseded without consuming quota.
    const moved = setup();
    moved.deps.github.getPr = async () => ({ state: "open", head_sha: SHA2, base_ref: "main" });
    const movedMsg = await arrive(moved.d, moved.calls, prEvent());
    expect(await moved.d.handle(movedMsg)).toEqual(["superseded"]);
    expect(moved.calls.quota).toEqual([]);
    expect(moved.calls.run).toEqual([]);

    // Live PR open & matching: launches normally, and requeue refuses if closed afterwards.
    const live = setup();
    let prState = "open";
    live.deps.github.getPr = async () => ({ state: prState, head_sha: SHA1, base_ref: "main" });
    const liveMsg = await arrive(live.d, live.calls, prEvent());
    const id = jobId(7, "harness-untrusted", SHA1);
    expect(await live.d.handle(liveMsg)).toEqual([`launched:${id}`]);
    await live.jobs.updateItem(id, { state: "FAILED", requeued: true });
    prState = "closed";
    expect(await live.d.handle({ type: "requeue", job_id: id, market: "on-demand" })).toEqual(["pr-not-open"]);
    expect(live.calls.run).toHaveLength(1);
  });
});
