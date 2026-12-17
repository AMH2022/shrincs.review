// JobsTablePort on the shared lib `ScannableTable` / `QueryableTable` (DynamoDB). `state_in` is enforced by reading
// the row and conditioning the write on the exact state read (optimistic concurrency), because lib `Condition` has no IN.
// Maintains the sparse `active_state` GSI key on job writes and queries the `by-active-state`, `by-day`, and `by-pr`
// GSIs when available so historical rows never cause silent 10k-item scan truncation.
import { classifyDynamoDbError, type QueryableTable } from "../lib/aws/dynamodb.ts";
import type { Item, ScannableTable } from "../lib/ports.ts";
import { utcDay, type JobItem, type JobRecord, type JobsTablePort, type WriteCondition } from "./jobs.ts";

export const JOBS_GSI_ACTIVE_STATE = "by-active-state";
export const JOBS_GSI_BY_DAY = "by-day";
export const JOBS_GSI_BY_PR = "by-pr";

export const ACTIVE_STATES = ["QUEUED", "RUNNING", "REQUEUE_PENDING", "CANCEL_PENDING"] as const;
export type ActiveState = (typeof ACTIVE_STATES)[number];

const ACTIVE_STATE_FIELDS = new Set(["state", "requeued", "requeue_sent_at", "instance_id", "collected_at"]);

/** Compute the sparse `by-active-state` GSI partition key, or undefined once the job is settled. */
export function computeActiveState(j: Partial<JobRecord>): ActiveState | undefined {
  if (j.kind !== undefined && j.kind !== "job") return undefined;
  if (j.state === "QUEUED") return "QUEUED";
  if (j.state === "RUNNING") return "RUNNING";
  if (j.state === "FAILED" && j.requeued === true && j.requeue_sent_at === undefined) return "REQUEUE_PENDING";
  if (j.state === "CANCELLED" && j.instance_id !== undefined && j.collected_at === undefined) return "CANCEL_PENDING";
  return undefined;
}

function isQueryableTable(table: ScannableTable): table is QueryableTable {
  return typeof (table as Partial<QueryableTable>).query === "function";
}

function isMissingIndexError(err: unknown): boolean {
  const kind = classifyDynamoDbError(err);
  if (kind !== "validation" && kind !== "resource_not_found") return false;
  const msg = err instanceof Error ? err.message : String(err ?? "");
  return /index|by-active-state|by-day|by-pr/i.test(msg);
}

export class DynamoJobsTable implements JobsTablePort {
  constructor(
    private readonly table: ScannableTable,
    private readonly name: string,
    private readonly now: () => Date = () => new Date(),
  ) {}

  async getItem(id: string): Promise<JobItem | undefined> {
    return (await this.table.get(this.name, { job_id: id })) as JobItem | undefined;
  }

  putItem(item: JobItem, opts: { ifAbsent?: boolean } = {}): Promise<boolean> {
    const raw: Item = { ...(item as unknown as Item) };
    if (item.kind === "job") {
      const activeState = computeActiveState(item);
      if (activeState !== undefined) raw.active_state = activeState;
      else delete raw.active_state;
    } else {
      delete raw.active_state;
    }
    return this.table.put(this.name, raw, opts.ifAbsent ? { notExists: ["job_id"] } : undefined);
  }

  async updateItem(id: string, set: Record<string, unknown>, cond: WriteCondition = {}): Promise<boolean> {
    const equals: Record<string, unknown> = {};
    let cur: JobItem | undefined;
    let loadedCur = false;
    const loadCur = async (): Promise<JobItem | undefined> => {
      if (!loadedCur) {
        cur = await this.getItem(id);
        loadedCur = true;
      }
      return cur;
    };

    if (cond.state_in) {
      const row = await loadCur();
      const state = row && "state" in row ? row.state : undefined;
      if (!state || !cond.state_in.includes(state)) return false;
      equals.state = state;
    }

    const s: Item = {};
    const remove: string[] = [];
    for (const [k, v] of Object.entries(set)) {
      if (v === undefined) remove.push(k);
      else s[k] = v;
    }

    if (Object.keys(set).some((k) => ACTIVE_STATE_FIELDS.has(k))) {
      let nextActive: ActiveState | undefined;
      if (set.state === "QUEUED" || set.state === "RUNNING") {
        nextActive = set.state;
      } else if (set.state === "DONE" || set.state === "TIMED_OUT") {
        nextActive = undefined;
      } else {
        const row = await loadCur();
        if (row && row.kind === "job") {
          const merged: Partial<JobRecord> = { ...row };
          for (const [k, v] of Object.entries(set)) {
            if (v === undefined) delete (merged as Record<string, unknown>)[k];
            else (merged as Record<string, unknown>)[k] = v;
          }
          nextActive = computeActiveState(merged);
        } else {
          nextActive = computeActiveState(set as Partial<JobRecord>);
        }
      }
      if (nextActive !== undefined) s.active_state = nextActive;
      else if (!remove.includes("active_state")) remove.push("active_state");
    }

    const r = await this.table.update(this.name, { job_id: id }, { ...(Object.keys(s).length ? { set: s } : {}), ...(remove.length ? { remove } : {}) }, {
      exists: ["job_id"], // never create a row by updating
      ...(cond.attribute_not_exists?.length ? { notExists: cond.attribute_not_exists } : {}),
      ...(Object.keys(equals).length ? { equals } : {}),
    });
    return r !== undefined;
  }

  private filterLiveJobs(items: Item[]): JobRecord[] {
    const nowS = Math.floor(this.now().getTime() / 1000);
    // TTL deletion is lazy: filter expired rows here (expires_at 0 means "no TTL" in tests).
    const seen = new Set<string>();
    const out: JobRecord[] = [];
    for (const i of items) {
      if (i.kind !== "job") continue;
      if (Number(i.expires_at) > 0 && Number(i.expires_at) <= nowS) continue;
      const id = typeof i.job_id === "string" ? i.job_id : undefined;
      if (id) {
        if (seen.has(id)) continue;
        seen.add(id);
      }
      out.push(i as unknown as JobRecord);
    }
    return out;
  }

  private async fallbackFullScan(): Promise<JobRecord[]> {
    return this.filterLiveJobs(await this.table.scan(this.name, { limit: Number.POSITIVE_INFINITY }));
  }

  /** Query all currently active/pending jobs via the sparse `by-active-state` GSI. */
  async queryActiveJobs(): Promise<JobRecord[]> {
    if (!isQueryableTable(this.table)) {
      return (await this.fallbackFullScan()).filter((j) => computeActiveState(j) !== undefined);
    }
    try {
      const pages = await Promise.all(
        ACTIVE_STATES.map((activeState) =>
          (this.table as QueryableTable).query(this.name, {
            indexName: JOBS_GSI_ACTIVE_STATE,
            keyEquals: { active_state: activeState },
          }),
        ),
      );
      return this.filterLiveJobs(pages.flat());
    } catch (err) {
      if (isMissingIndexError(err)) {
        return (await this.fallbackFullScan()).filter((j) => computeActiveState(j) !== undefined);
      }
      throw err;
    }
  }

  /** Query all jobs started on a UTC day (`YYYY-MM-DD`) via the `by-day` GSI. */
  async queryJobsByDay(day: string): Promise<JobRecord[]> {
    if (!isQueryableTable(this.table)) {
      return (await this.fallbackFullScan()).filter((j) => j.day === day);
    }
    try {
      const items = await this.table.query(this.name, {
        indexName: JOBS_GSI_BY_DAY,
        keyEquals: { day },
      });
      return this.filterLiveJobs(items);
    } catch (err) {
      if (isMissingIndexError(err)) {
        return (await this.fallbackFullScan()).filter((j) => j.day === day);
      }
      throw err;
    }
  }

  /** Query all jobs for a PR number via the `by-pr` GSI. */
  async queryJobsByPr(pr: number): Promise<JobRecord[]> {
    if (!isQueryableTable(this.table)) {
      return (await this.fallbackFullScan()).filter((j) => j.pr === pr);
    }
    try {
      const items = await this.table.query(this.name, {
        indexName: JOBS_GSI_BY_PR,
        keyEquals: { pr },
      });
      return this.filterLiveJobs(items);
    } catch (err) {
      if (isMissingIndexError(err)) {
        return (await this.fallbackFullScan()).filter((j) => j.pr === pr);
      }
      throw err;
    }
  }

  /**
   * Returns all active/pending jobs plus jobs started today or yesterday (covering daily job-hours caps,
   * recent terminal test rows with `vmMayBeAlive`, and pre-GSI active rows) via GSIs when supported,
   * avoiding silent 10k-item full-table scan truncation.
   */
  async scanJobs(): Promise<JobRecord[]> {
    if (!isQueryableTable(this.table)) {
      return this.fallbackFullScan();
    }
    const now = this.now();
    const today = utcDay(now);
    const yesterday = utcDay(new Date(now.getTime() - 86_400_000));
    try {
      const [activePages, todayItems, yesterdayItems] = await Promise.all([
        Promise.all(
          ACTIVE_STATES.map((activeState) =>
            (this.table as QueryableTable).query(this.name, {
              indexName: JOBS_GSI_ACTIVE_STATE,
              keyEquals: { active_state: activeState },
            }),
          ),
        ),
        this.table.query(this.name, { indexName: JOBS_GSI_BY_DAY, keyEquals: { day: today } }),
        this.table.query(this.name, { indexName: JOBS_GSI_BY_DAY, keyEquals: { day: yesterday } }),
      ]);
      return this.filterLiveJobs([...activePages.flat(), ...todayItems, ...yesterdayItems]);
    } catch (err) {
      if (isMissingIndexError(err)) {
        return this.fallbackFullScan();
      }
      throw err;
    }
  }
}
