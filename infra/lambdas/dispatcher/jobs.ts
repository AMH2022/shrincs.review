// Job model shared by dispatcher, result-collector and reaper (03 §2.3 B "Who may trigger a job", "Lifetime & Spot
// recovery", "Concurrency and cost caps"; 01 REQ-583, REQ-585). One DynamoDB `jobs` table (hash key `job_id`) holds
// three item kinds: job records, `instance#<id>` pointers and `latest#<pr>` push markers (ADR 5031).
import { matchAny } from "../../../checker/src/glob.ts";

export const JOB_STATES = ["QUEUED", "RUNNING", "DONE", "FAILED", "TIMED_OUT", "CANCELLED"] as const;
export type JobState = (typeof JOB_STATES)[number];
export const TERMINAL: ReadonlySet<JobState> = new Set(["DONE", "FAILED", "TIMED_OUT", "CANCELLED"]);

const NEXT: Record<JobState, JobState[]> = {
  QUEUED: ["RUNNING", "FAILED", "CANCELLED"],
  RUNNING: ["DONE", "FAILED", "TIMED_OUT", "CANCELLED"],
  DONE: [],
  FAILED: [],
  TIMED_OUT: [],
  CANCELLED: [],
};

export function canTransition(from: JobState, to: JobState): boolean {
  return NEXT[from].includes(to);
}

/** States a record must be in for a conditional write moving it to `to`. */
export function sourcesOf(to: JobState): JobState[] {
  return JOB_STATES.filter((s) => canTransition(s, to));
}

export type Market = "spot" | "on-demand";

export interface JobTypeSpec {
  /** Touched (non-removed) paths that make a PR need this job. */
  globs: string[];
  timeout_min: number;
  phase: "MVP" | "ACTIVE" | "LATER";
}

/** 03 §2.3 B job types. All four job types are active; ENABLED_JOB_TYPES controls which run in a given environment. */
export const JOB_TYPES: Record<string, JobTypeSpec> = {
  "harness-untrusted": { globs: ["findings/FND-*/evidence/**"], timeout_min: 15, phase: "MVP" },
  crosstest: { globs: ["crosstest/vectors/**", "crosstest/adapters/**", "crosstest/model/**"], timeout_min: 45, phase: "ACTIVE" },
  "lean-build": { globs: ["proofs/lean/**"], timeout_min: 90, phase: "ACTIVE" },
  "rocq-build": { globs: ["proofs/rocq/**"], timeout_min: 90, phase: "ACTIVE" },
};

/** Job types promoted out of LATER and ready for dispatch when enabled via ENABLED_JOB_TYPES. */
export const ACTIVE_JOB_TYPES: readonly string[] = Object.entries(JOB_TYPES)
  .filter(([, spec]) => spec.phase !== "LATER")
  .map(([name]) => name);

/** Boot + staging allowance added to the container timeout before the reaper calls a job overdue. */
export const BOOT_GRACE_MIN = 10;

/** Phase 4 test scenarios (infra/images/runner/CONTRACT.md §2; ADR 5094). Accepted only in quarantine mode. */
export const TEST_SCENARIOS = ["ok", "isolation", "tarbomb-size", "tarbomb-inodes", "spot-requeue", "hang", "eligibility"] as const;
export type TestScenario = (typeof TEST_SCENARIOS)[number];
export const SELFTESTS = ["host-isolation", "second-put", "hang-host"] as const;
export type Selftest = (typeof SELFTESTS)[number];

/** `test` on a job row. Test rows carry `pr: 0`, `head_sha: TEST_SHA`, `author_id: 0` and never touch GitHub. */
export interface TestSpec {
  scenario: TestScenario;
  fixture_sha256?: string;
  selftest: Selftest[];
  hold_seconds: number;
  /** Overrides the reaper deadline (minutes after launch) for this row only. */
  deadline_minutes?: number;
}

/** Upper bound of `hold_seconds` (CONTRACT §2); the host agent clamps to the same value. */
export const HOLD_MAX_SECONDS = 300;
/** Power-off / termination allowance after a test VM's hold, before a finished test row stops counting as a VM. */
export const HOLD_SLACK_SECONDS = 120;

export const TEST_PR = 0;
export const TEST_SHA = "0".repeat(40);
/** Evidence layout the phase 4 fixtures use (CONTRACT §3). */
export const TEST_EVIDENCE_DIRS = ["findings/FND-999999/evidence"] as const;

export interface JobRecord {
  kind: "job";
  job_id: string;
  pr: number;
  head_sha: string;
  job_type: string;
  author_id: number;
  market: Market;
  /** 1 for the first run, 2 for the single on-demand re-run after a Spot interruption. */
  attempt: number;
  parent_job_id?: string;
  state: JobState;
  created_at: string;
  instance_id?: string;
  started_at?: string;
  deadline_at?: string;
  finished_at?: string;
  /** UTC day the job started, for the job-hours cap. */
  day?: string;
  check_run_id?: number;
  /** Set once by the result-collector's single-collection guard. */
  collected_at?: string;
  /** Check-run conclusion the collector posted (success | failure | timed_out | cancelled). */
  conclusion?: string;
  reason?: string;
  /** Collector-validated manifest fields (structured only, REQ-577). */
  result?: { status: string; exit_code: number; duration_s: number; tests?: { passed: number; failed: number; skipped: number } };
  log_url?: string;
  spot_interrupted_at?: string;
  terminated_at?: string;
  requeued?: boolean;
  /** Set by the reaper once the `requeue` message for a `requeued` row was sent (it re-sends until then). */
  requeue_sent_at?: string;
  /** Set by the reaper just before it terminates the VM for its deadline; the job is then reported `timed_out`. */
  timeout_terminated_at?: string;
  /** Set by the collector once the check run was completed for `conclusion` (a redelivery re-completes until then). */
  check_completed_at?: string;
  /** Bounded execution attestation payload persisted on settle so redeliveries can retry a failed API POST. */
  attestation?: JobAttestationPayload;
  /** Set by the collector once `execution.attested` was delivered to the Task API (a redelivery retries until then). */
  attestation_sent_at?: string;
  /** `evidence_dirs` written to job.json (CONTRACT §3); copied to the on-demand re-run. */
  evidence_dirs?: string[];
  /** Subject record ID (`FND-*` | `PRF-*` | `TVS-*` | `ADP-*`) attested by this job. */
  object_id?: string;
  /** Deterministic SHA-256 `hashRecord` content hash of the subject markdown record for attestation binding. */
  content_hash?: string;
  /** Optional validated `witness.json` metadata when present in the finding's evidence dir. */
  witness?: WitnessJobMeta;
  /** Present only on phase 4 test rows (quarantine mode). */
  test?: TestSpec;
  /** DynamoDB TTL (epoch seconds). */
  expires_at: number;
}

export interface JobAttestationPayload {
  type: "execution.attested";
  delivery_key: string;
  object: string;
  content_hash: string;
  job_type: string;
  status: "passed" | "failed" | "skipped" | "timeout" | "error";
  exit_code: number;
  duration_s: number;
  toolchain_digest: string | null;
  log_excerpt: string;
  check_url: string;
  at: string;
}

export interface WitnessJobMeta {
  schema: "shrincs-witness/1";
  kind: "python" | "rust" | "cpp" | "shell";
  entry: string;
  pins: string[];
  expected_exit: number;
  timeout_sec: number;
}

export interface InstancePointer {
  kind: "instance";
  job_id: string; // `instance#<instance-id>`
  target: string; // the job record's job_id
  expires_at: number;
}

export interface LatestPush {
  kind: "latest";
  job_id: string; // `latest#<pr>`
  head_sha: string;
  at: string;
  /** The PR's `updated_at` from the webhook that wrote this marker; `latest` never moves to an older push. */
  updated_at?: string;
  expires_at: number;
}

export type JobItem = JobRecord | InstancePointer | LatestPush;

/** Conditional-write options: the item's `state` must be one of `state_in`; the listed attributes must be absent. */
export interface WriteCondition {
  state_in?: JobState[];
  attribute_not_exists?: string[];
}

/** Narrow port over the DynamoDB `jobs` table (GetItem / PutItem / UpdateItem / Scan names kept). */
export interface JobsTablePort {
  getItem(job_id: string): Promise<JobItem | undefined>;
  /** PutItem. With `ifAbsent`, ConditionExpression `attribute_not_exists(job_id)`; resolves false when it exists. */
  putItem(item: JobItem, opts?: { ifAbsent?: boolean }): Promise<boolean>;
  /**
   * UpdateItem: SET the fields (a field whose value is `undefined` is REMOVEd) under `cond`; resolves false on
   * ConditionalCheckFailedException.
   */
  updateItem(job_id: string, set: Record<string, unknown>, cond?: WriteCondition): Promise<boolean>;
  /** Scan of job records (kind = job) not yet expired. The table stays small: TTL removes old rows. */
  scanJobs(): Promise<JobRecord[]>;
}

export const instanceKey = (id: string) => `instance#${id}`;
export const latestKey = (pr: number) => `latest#${pr}`;

/** Deterministic job ID: the same PR, type and commit map to one job (and one quota consumption). */
export function jobId(pr: number, jobType: string, headSha: string, attempt = 1): string {
  return `${jobType}-${pr}-${headSha.slice(0, 40)}${attempt > 1 ? `-a${attempt}` : ""}`;
}

export const INSTANCE_ID_RE = /^i-[0-9a-f]{8,17}$/;

export async function jobByInstance(table: JobsTablePort, instanceId: string): Promise<JobRecord | undefined> {
  if (!INSTANCE_ID_RE.test(instanceId)) return undefined;
  const p = await table.getItem(instanceKey(instanceId));
  if (!p || p.kind !== "instance") return undefined;
  const j = await table.getItem(p.target);
  return j && j.kind === "job" ? j : undefined;
}

export const MAX_EVIDENCE_DIRS = 50;
const EVIDENCE_RE = /^(findings\/FND-[0-9]{1,9}\/evidence)\/./;
export const EVIDENCE_DIR_RE = /^findings\/FND-[0-9]{1,9}\/evidence$/;

/**
 * Sorted, unique `findings/FND-<digits>/evidence` dirs of the touched paths (CONTRACT §3). Never truncated: the
 * caller refuses more than MAX_EVIDENCE_DIRS (`too-many-evidence-dirs`) rather than run a subset.
 */
export function evidenceDirs(paths: readonly string[]): string[] {
  const s = new Set<string>();
  for (const p of paths) {
    const m = EVIDENCE_RE.exec(p);
    if (m && !p.split("/").includes("..")) s.add(m[1]!);
  }
  return [...s].sort();
}

const FINDING_ID_RE = /^findings\/(FND-[0-9]{1,9})\//;
const ANY_FINDING_DIR_RE = /^findings\/(FND-[^/]+)\//;
const TVS_ID_RE = /^crosstest\/vectors\/(TVS-[0-9]{1,9})(?:\/|\.md$)/;
const ADP_ID_RE = /^crosstest\/adapters\/(ADP-[0-9]{1,9})\//;
const PRF_ID_RE = /^proofs\/registry\/(PRF-[0-9]{1,9})\.md$/;

/** Canonical repo path for a subject record ID (`FND-*` | `TVS-*` | `ADP-*` | `PRF-*`). */
export function recordPathForObject(objectId: string): string | undefined {
  if (/^FND-[0-9]{1,9}$/.test(objectId)) return `findings/${objectId}/finding.md`;
  if (/^TVS-[0-9]{1,9}$/.test(objectId)) return `crosstest/vectors/${objectId}.md`;
  if (/^ADP-[0-9]{1,9}$/.test(objectId)) return `crosstest/adapters/${objectId}/${objectId}.md`;
  if (/^PRF-[0-9]{1,9}$/.test(objectId)) return `proofs/registry/${objectId}.md`;
  return undefined;
}

/**
 * Infer the single unambiguous subject record ID (`FND-*` | `TVS-*` | `ADP-*` | `PRF-*`) from touched PR paths.
 * Returns `undefined` when multiple distinct subjects are touched or (for `harness-untrusted`) when evidence and
 * touched `findings/FND-*` paths do not all belong to the same single finding (SEC-06).
 */
export function inferObjectId(jobType: string, paths: readonly string[]): string | undefined {
  const sorted = [...paths].sort();
  if (jobType === "harness-untrusted") {
    const dirs = evidenceDirs(sorted);
    if (dirs.length !== 1) return undefined;
    const evMatch = FINDING_ID_RE.exec(dirs[0]!);
    if (!evMatch) return undefined;
    const id = evMatch[1]!;
    for (const p of sorted) {
      const m = ANY_FINDING_DIR_RE.exec(p);
      if (m && m[1] !== id) return undefined;
    }
    return id;
  }
  if (jobType === "crosstest") {
    const ids = new Set<string>();
    for (const p of sorted) {
      const m = TVS_ID_RE.exec(p) ?? ADP_ID_RE.exec(p);
      if (m) ids.add(m[1]!);
    }
    return ids.size === 1 ? [...ids][0] : undefined;
  }
  if (jobType === "lean-build" || jobType === "rocq-build") {
    // Only attest a single explicit proof record (`PRF-*`): never fall back to an unrelated finding in the same PR.
    const ids = new Set<string>();
    for (const p of sorted) {
      const m = PRF_ID_RE.exec(p);
      if (m) ids.add(m[1]!);
    }
    return ids.size === 1 ? [...ids][0] : undefined;
  }
  return undefined;
}

export function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** Job types whose globs match any touched path, restricted to the enabled types. */
export function jobTypesFor(paths: string[], enabled: readonly string[]): string[] {
  return enabled.filter((t) => JOB_TYPES[t] && paths.some((p) => matchAny(p, JOB_TYPES[t]!.globs)));
}

/**
 * Job-hours charged to `day`: actual runtime for finished jobs, the full timeout for running ones. A test row is
 * also charged its `hold_seconds` (the VM holds before powering off after the result is in).
 */
export function jobHoursUsed(jobs: JobRecord[], day: string): number {
  let h = 0;
  for (const j of jobs) {
    if (j.day !== day || !j.started_at) continue;
    if (j.state === "RUNNING") h += (JOB_TYPES[j.job_type]?.timeout_min ?? 90) / 60 + (j.test?.hold_seconds ?? 0) / 3600;
    else if (j.finished_at) h += (Math.max(0, Date.parse(j.finished_at) - Date.parse(j.started_at)) / 1000 + (j.test?.hold_seconds ?? 0)) / 3600;
  }
  return h;
}

/**
 * Whether the row's VM may still be running. RUNNING rows always; a terminal test row that had a VM until
 * `finished_at + hold_seconds + HOLD_SLACK_SECONDS` (the row is DONE when the result lands; the VM then holds and
 * powers off). Without `finished_at` the bound starts at the reaper deadline instead. Real rows end with their VM.
 */
export function vmMayBeAlive(j: JobRecord, now: Date): boolean {
  if (j.state === "RUNNING") return true;
  if (!j.test || !TERMINAL.has(j.state) || (!j.instance_id && !j.started_at)) return false;
  const tail = (j.test.hold_seconds + HOLD_SLACK_SECONDS) * 1000;
  let end: number;
  if (j.finished_at) end = Date.parse(j.finished_at);
  else if (j.deadline_at) end = Date.parse(j.deadline_at);
  else if (j.started_at) end = Date.parse(j.started_at) + ((JOB_TYPES[j.job_type]?.timeout_min ?? 90) + BOOT_GRACE_MIN) * 60_000;
  else return true; // had an instance, no time recorded: count it (fail closed on the cap)
  if (Number.isNaN(end)) return true;
  return now.getTime() < end + tail;
}

/** VMs counted against MAX_RUNNING_VMS (see vmMayBeAlive). */
export function runningCount(jobs: JobRecord[], now: Date): number {
  return jobs.filter((j) => vmMayBeAlive(j, now)).length;
}

/** Check-run name for a job type. Never a required check (01 §5.9: harness results are informational). */
export function checkName(jobType: string): string {
  return `shrincs-job/${jobType}`;
}
