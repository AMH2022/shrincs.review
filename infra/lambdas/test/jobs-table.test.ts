import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { describe, expect, it } from "vitest";
import {
  ACTIVE_STATES,
  computeActiveState,
  DynamoJobsTable,
  JOBS_GSI_ACTIVE_STATE,
  JOBS_GSI_BY_DAY,
  JOBS_GSI_BY_PR,
} from "../dispatcher/jobs-table.ts";
import type { JobRecord } from "../dispatcher/jobs.ts";
import {
  DynamoDbOperationError,
  DynamoTable,
  marshalItem,
  type QueryOptions,
  type QueryableTable,
} from "../lib/aws/dynamodb.ts";
import { describeCommand, type SdkClient } from "../lib/aws/sdk.ts";
import { MemoryTable } from "../lib/fakes.ts";
import type { Condition, Item } from "../lib/ports.ts";

const NOW = new Date("2026-12-17T12:00:00Z");
const SHA = "a".repeat(40);

function makeJob(extra: Partial<JobRecord> = {}): JobRecord {
  return {
    kind: "job",
    job_id: "harness-untrusted-1-" + SHA,
    pr: 1,
    head_sha: SHA,
    job_type: "harness-untrusted",
    author_id: 42,
    market: "spot",
    attempt: 1,
    state: "QUEUED",
    created_at: NOW.toISOString(),
    expires_at: Math.floor(NOW.getTime() / 1000) + 3600,
    ...extra,
  };
}

class MemoryQueryableTable extends MemoryTable implements QueryableTable {
  readonly queries: QueryOptions[] = [];
  scans = 0;

  override async scan(table: string, opts?: { limit?: number }): Promise<Item[]> {
    this.scans++;
    return super.scan(table, opts);
  }

  async query(table: string, opts: QueryOptions): Promise<Item[]> {
    this.queries.push(opts);
    const all = await super.scan(table);
    const matched = all.filter((item) =>
      Object.entries(opts.keyEquals).every(([k, v]) => item[k] === v),
    );
    return opts.limit !== undefined ? matched.slice(0, opts.limit) : matched;
  }
}

describe("DynamoTable.query pagination and Effect error handling", () => {
  it("follows LastEvaluatedKey across all pages without silent 10k truncation", async () => {
    const seen: { name: string; input: Record<string, unknown> }[] = [];
    const pages = [
      { Items: [marshalItem({ job_id: "j1", active_state: "RUNNING" })], LastEvaluatedKey: marshalItem({ job_id: "j1" }) },
      { Items: [], LastEvaluatedKey: marshalItem({ job_id: "j1-empty" }) },
      { Items: [marshalItem({ job_id: "j2", active_state: "RUNNING" })] },
    ];
    const client: SdkClient = {
      async send(cmd: unknown) {
        seen.push(describeCommand(cmd));
        return pages.shift()!;
      },
    };

    const table = new DynamoTable(client);
    const rows = await table.query("jobs", {
      indexName: JOBS_GSI_ACTIVE_STATE,
      keyEquals: { active_state: "RUNNING" },
    });

    expect(rows).toEqual([
      { job_id: "j1", active_state: "RUNNING" },
      { job_id: "j2", active_state: "RUNNING" },
    ]);
    expect(seen).toHaveLength(3);
    expect(seen[0]).toMatchObject({
      name: "QueryCommand",
      input: {
        TableName: "jobs",
        IndexName: JOBS_GSI_ACTIVE_STATE,
        KeyConditionExpression: "#n0 = :v1",
        ExpressionAttributeNames: { "#n0": "active_state" },
        ExpressionAttributeValues: { ":v1": { S: "RUNNING" } },
        ExclusiveStartKey: undefined,
      },
    });
  });

  it("respects explicit limit and preserves exact SDK error identity and Effect error typing", async () => {
    const throttledErr = Object.assign(new Error("throttled"), {
      name: "ThrottlingException",
      $metadata: { httpStatusCode: 400 },
    });
    const client: SdkClient = {
      async send(cmd: unknown) {
        const d = describeCommand(cmd);
        if (d.input.IndexName === "fail") throw throttledErr;
        return {
          Items: [marshalItem({ job_id: "j1" }), marshalItem({ job_id: "j2" })],
          LastEvaluatedKey: marshalItem({ job_id: "j2" }),
        };
      },
    };
    const table = new DynamoTable(client);

    expect(await table.query("jobs", { indexName: JOBS_GSI_BY_PR, keyEquals: { pr: 7 }, limit: 1 })).toEqual([
      { job_id: "j1" },
    ]);
    await expect(table.query("jobs", { indexName: "fail", keyEquals: { pr: 7 } })).rejects.toBe(throttledErr);

    const exit = await Effect.runPromiseExit(table.queryEffect("jobs", { indexName: "fail", keyEquals: { pr: 7 } }));
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const err = Cause.squash(exit.cause);
      expect(err).toBeInstanceOf(DynamoDbOperationError);
      expect((err as DynamoDbOperationError).kind).toBe("throttled");
      expect((err as DynamoDbOperationError).cause).toBe(throttledErr);
    }

    const emptyExit = await Effect.runPromiseExit(table.queryEffect("jobs", { indexName: JOBS_GSI_BY_PR, keyEquals: {} }));
    expect(Exit.isFailure(emptyExit)).toBe(true);
    if (Exit.isFailure(emptyExit)) {
      const err = Cause.squash(emptyExit.cause) as DynamoDbOperationError;
      expect(err.kind).toBe("marshal_failed");
    }
  });
});

describe("DynamoJobsTable sparse GSI maintenance and querying", () => {
  it("computes sparse active_state only for active or pending-followup job states", () => {
    expect(computeActiveState(makeJob({ state: "QUEUED" }))).toBe("QUEUED");
    expect(computeActiveState(makeJob({ state: "RUNNING" }))).toBe("RUNNING");
    expect(computeActiveState(makeJob({ state: "FAILED", requeued: true }))).toBe("REQUEUE_PENDING");
    expect(computeActiveState(makeJob({ state: "FAILED", requeued: true, requeue_sent_at: NOW.toISOString() }))).toBeUndefined();
    expect(computeActiveState(makeJob({ state: "FAILED" }))).toBeUndefined();
    expect(computeActiveState(makeJob({ state: "CANCELLED", instance_id: "i-0123456789abcdef0" }))).toBe("CANCEL_PENDING");
    expect(computeActiveState(makeJob({ state: "CANCELLED", instance_id: "i-0123456789abcdef0", collected_at: NOW.toISOString() }))).toBeUndefined();
    expect(computeActiveState(makeJob({ state: "CANCELLED" }))).toBeUndefined();
    expect(computeActiveState(makeJob({ state: "DONE" }))).toBeUndefined();
    expect(computeActiveState(makeJob({ state: "TIMED_OUT" }))).toBeUndefined();
  });

  it("maintains sparse active_state across putItem and updateItem transitions", async () => {
    const raw = new MemoryQueryableTable({ jobs: ["job_id"] });
    const jobs = new DynamoJobsTable(raw, "jobs", () => NOW);

    const j = makeJob({ job_id: "j-lifecycle", pr: 9, state: "QUEUED" });
    expect(await jobs.putItem(j, { ifAbsent: true })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-lifecycle" }))?.active_state).toBe("QUEUED");

    // Non-job pointer items never receive active_state.
    await jobs.putItem({ kind: "instance", job_id: "instance#i-0123456789abcdef0", target: "j-lifecycle", expires_at: 0 });
    expect((await raw.get("jobs", { job_id: "instance#i-0123456789abcdef0" }))?.active_state).toBeUndefined();

    // QUEUED -> RUNNING
    expect(await jobs.updateItem("j-lifecycle", { state: "RUNNING", instance_id: "i-0123456789abcdef0", day: "2026-12-17" }, { state_in: ["QUEUED"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-lifecycle" }))?.active_state).toBe("RUNNING");

    // RUNNING -> FAILED + requeued (pending requeue confirmation)
    expect(await jobs.updateItem("j-lifecycle", { state: "FAILED", requeued: true, finished_at: NOW.toISOString() }, { state_in: ["RUNNING"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-lifecycle" }))?.active_state).toBe("REQUEUE_PENDING");

    // Setting requeue_sent_at drops item out of sparse GSI
    expect(await jobs.updateItem("j-lifecycle", { requeue_sent_at: NOW.toISOString() }, { state_in: ["FAILED"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-lifecycle" }))?.active_state).toBeUndefined();

    // Cancelled job with VM stays CANCEL_PENDING until collected_at is recorded, and restores if released.
    await jobs.putItem(makeJob({ job_id: "j-cancel", pr: 10, state: "RUNNING", instance_id: "i-abcdef01234567890" }));
    expect(await jobs.updateItem("j-cancel", { state: "CANCELLED", finished_at: NOW.toISOString() }, { state_in: ["RUNNING"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-cancel" }))?.active_state).toBe("CANCEL_PENDING");
    expect(await jobs.updateItem("j-cancel", { collected_at: NOW.toISOString() }, { state_in: ["CANCELLED"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-cancel" }))?.active_state).toBeUndefined();
    expect(await jobs.updateItem("j-cancel", { collected_at: undefined }, { state_in: ["CANCELLED"] })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-cancel" }))?.active_state).toBe("CANCEL_PENDING");

    // Settling to DONE drops active_state immediately.
    await jobs.putItem(makeJob({ job_id: "j-done", pr: 11, state: "RUNNING", day: "2026-12-17" }));
    expect(await jobs.updateItem("j-done", { state: "DONE", conclusion: "success" })).toBe(true);
    expect((await raw.get("jobs", { job_id: "j-done" }))?.active_state).toBeUndefined();
  });

  it("queries by-active-state, by-day, and by-pr GSIs without scanning historical rows", async () => {
    const raw = new MemoryQueryableTable({ jobs: ["job_id"] });
    const jobs = new DynamoJobsTable(raw, "jobs", () => NOW);

    await jobs.putItem(makeJob({ job_id: "j-running", pr: 101, state: "RUNNING", day: "2026-12-17" }));
    await jobs.putItem(makeJob({ job_id: "j-done-today", pr: 101, state: "DONE", day: "2026-12-17" }));
    await jobs.putItem(makeJob({ job_id: "j-old-done", pr: 999, state: "DONE", day: "2026-12-01" }));
    await jobs.putItem(makeJob({ job_id: "j-expired", pr: 101, state: "RUNNING", day: "2026-12-17", expires_at: Math.floor(NOW.getTime() / 1000) - 10 }));

    const active = await jobs.queryActiveJobs();
    expect(active.map((j) => j.job_id)).toEqual(["j-running"]);

    const today = await jobs.queryJobsByDay("2026-12-17");
    expect(today.map((j) => j.job_id).sort()).toEqual(["j-done-today", "j-running"]);

    const pr101 = await jobs.queryJobsByPr(101);
    expect(pr101.map((j) => j.job_id).sort()).toEqual(["j-done-today", "j-running"]);

    // scanJobs() uses GSIs (by-active-state + by-day for today & yesterday), deduplicates, and never runs a full table scan.
    const scanned = await jobs.scanJobs();
    expect(scanned.map((j) => j.job_id).sort()).toEqual(["j-done-today", "j-running"]);
    expect(raw.scans).toBe(0);
    expect(raw.queries.some((q) => q.indexName === JOBS_GSI_ACTIVE_STATE)).toBe(true);
    expect(raw.queries.some((q) => q.indexName === JOBS_GSI_BY_DAY && q.keyEquals.day === "2026-12-17")).toBe(true);
    expect(raw.queries.some((q) => q.indexName === JOBS_GSI_BY_DAY && q.keyEquals.day === "2026-12-16")).toBe(true);
    expect(raw.queries.some((q) => q.indexName === JOBS_GSI_BY_PR && q.keyEquals.pr === 101)).toBe(true);
    expect(ACTIVE_STATES).toEqual(["QUEUED", "RUNNING", "REQUEUE_PENDING", "CANCEL_PENDING"]);
  });

  it("falls back cleanly when backed by a non-queryable ScannableTable or when GSIs are not yet created", async () => {
    // 1. Plain MemoryTable (no query method — existing test fakes).
    const plain = new MemoryTable({ jobs: ["job_id"] });
    const plainJobs = new DynamoJobsTable(plain, "jobs", () => NOW);
    await plainJobs.putItem(makeJob({ job_id: "j-plain", pr: 5, state: "RUNNING", day: "2026-12-17" }));
    expect((await plainJobs.scanJobs()).map((j) => j.job_id)).toEqual(["j-plain"]);
    expect((await plainJobs.queryJobsByPr(5)).map((j) => j.job_id)).toEqual(["j-plain"]);
    expect((await plainJobs.queryJobsByDay("2026-12-17")).map((j) => j.job_id)).toEqual(["j-plain"]);
    expect((await plainJobs.queryActiveJobs()).map((j) => j.job_id)).toEqual(["j-plain"]);

    // 2. QueryableTable where AWS returns ValidationException because GSI is not created yet.
    const backing = new MemoryTable({ jobs: ["job_id"] });
    let scanLimit: number | undefined;
    const preGsiTable: QueryableTable = {
      get: (t, k) => backing.get(t, k),
      put: (t, item, cond?: Condition) => backing.put(t, item, cond),
      update: (t, k, ch, cond?: Condition) => backing.update(t, k, ch, cond),
      scan: (t, opts) => {
        scanLimit = opts?.limit;
        return backing.scan(t, opts);
      },
      query: async () => {
        throw Object.assign(new Error("The table does not have the specified index: by-active-state"), {
          name: "ValidationException",
        });
      },
    };
    const fallbackJobs = new DynamoJobsTable(preGsiTable, "jobs", () => NOW);
    await fallbackJobs.putItem(makeJob({ job_id: "j-fallback", pr: 77, state: "RUNNING", day: "2026-12-17" }));
    expect((await fallbackJobs.scanJobs()).map((j) => j.job_id)).toEqual(["j-fallback"]);
    expect(scanLimit).toBe(Number.POSITIVE_INFINITY);
  });
});
