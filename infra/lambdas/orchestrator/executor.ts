// Non-LLM policy executor (01 REQ-811, REQ-812, REQ-814, REQ-817, §8.4; 03 §2.3 C; threats T-20, A-01).
// Every action — from the planner or from deterministic code — passes admit() before anything runs. It checks the
// action type, the object's state, the label allow-list, the per-sub-pass and per-run caps, and builds PR contents
// from templates (no model-written text). Whatever fails a check is dropped with a reason for the run report.
import type { OrchestratorPolicy, SubPass } from "./policy.ts";
import { PROPOSALS, type PlannedAction, type ProposalKind } from "./planner.ts";
import type { Dropped } from "./reader.ts";
import type { IntakeItem, PassInputs, TargetType } from "./types.ts";

export interface LabelExec {
  kind: "label";
  sub_pass: SubPass;
  object: string;
  target: { type: TargetType; number: number };
  op: "add" | "remove";
  label: string;
  /** REQ-814: the action that undoes this one. */
  inverse: { op: "add" | "remove"; label: string; target: { type: TargetType; number: number } };
}

export interface ReassignExec {
  kind: "reassign";
  sub_pass: SubPass;
  lease: string;
  task: string;
  slot: number;
  /** Reassigning only returns a dead slot to the queue; the undo is a maintainer re-lease (no API route yet). */
  inverse: { op: "maintainer-relink"; lease: string };
}

export interface PrExec {
  kind: "pr";
  sub_pass: SubPass;
  proposal: ProposalKind;
  objects: string[];
  branch: string;
  title: string;
  body: string;
  files: { path: string; content: string }[];
}

export type ExecAction = LabelExec | ReassignExec | PrExec;

export type PrPause = null | "open-pr-threshold" | "approval-rate" | "dry-run-only";

export interface ExecutorContext {
  runId: string;
  policy: OrchestratorPolicy;
  inputs: PassInputs;
  /** Untrusted text per object ID (inner envelope text) for line-range checks and template quotes. */
  texts: Map<string, { text: string; author_id: number | null }>;
  prPause: PrPause;
}

/** Paths an orchestrator PR may never touch (01 §8.4 last row, REQ-575): protocol, templates, policy, CI, prompts. */
export const FORBIDDEN_PATH_PREFIXES = ["protocol/", "policy/", ".github/", "infra/", "orchestrator/", "governance/", "api/", "checker/", "site/", "crosstest/harness/", "baseline/", "scripts/"];
const PATH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/;

type Counter = { labels: number; discussion_labels: number; reassignments: number; prs: number };
const zero = (): Counter => ({ labels: 0, discussion_labels: 0, reassignments: 0, prs: 0 });

export class PolicyExecutor {
  readonly admitted: ExecAction[] = [];
  readonly dropped: Dropped[] = [];
  private readonly sub = new Map<SubPass, Counter>();
  private readonly run = zero();
  private calls = 0;
  private readonly intake = new Map<string, IntakeItem>();
  private readonly labels = new Map<string, Set<string>>();
  private readonly seen = new Set<string>();

  constructor(private readonly ctx: ExecutorContext) {
    for (const i of ctx.inputs.intake) {
      this.intake.set(i.object_id, i);
      this.labels.set(i.object_id, new Set(i.labels));
    }
  }

  private drop(type: string, reason: string): false {
    this.dropped.push({ stage: "executor", type, reason });
    return false;
  }

  private counter(s: SubPass): Counter {
    let c = this.sub.get(s);
    if (!c) this.sub.set(s, (c = zero()));
    return c;
  }

  /** Check one action. Returns the executable form (also kept in `admitted`) or undefined when dropped. */
  admit(a: PlannedAction | Record<string, unknown>): ExecAction | undefined {
    const p = this.ctx.policy;
    const t = typeof a.type === "string" ? a.type : "invalid";
    const sp = (a as { sub_pass?: unknown }).sub_pass;
    if (typeof sp !== "string" || !(sp in p.sub_passes)) return void this.drop(t, "unknown-sub-pass");
    if (this.calls >= p.caps.mutating_calls_per_run) return void this.drop(t, "run-cap:mutating-calls");
    const action = a as PlannedAction;
    let out: ExecAction | false;
    switch (action.type) {
      case "label": out = this.label(action); break;
      case "reassign": out = this.reassign(action); break;
      case "propose": out = this.propose(action); break;
      default: out = this.drop(t, t === "comment" ? "comment-forbidden" : "action-not-allowed");
    }
    if (!out) return undefined;
    this.calls++;
    this.admitted.push(out);
    return out;
  }

  private label(a: Extract<PlannedAction, { type: "label" }>): LabelExec | false {
    const p = this.ctx.policy;
    if (typeof a.label !== "string" || !a.label.startsWith(p.labels.prefix)) return this.drop("label", "label-namespace-forbidden");
    const name = a.label.slice(p.labels.prefix.length);
    const areaOk = name.startsWith(p.labels.area_prefix) && this.ctx.inputs.areas.includes(name.slice(p.labels.area_prefix.length));
    if (!p.labels.allowed.includes(name) && !areaOk) return this.drop("label", "label-not-allowed");
    if (a.op !== "add" && a.op !== "remove") return this.drop("label", "bad-op");
    const item = this.intake.get(a.object);
    if (!item) return this.drop("label", "unverified-object");
    const key = `${a.object}|${a.label}`;
    if (this.seen.has(key)) return this.drop("label", "duplicate");
    const current = this.labels.get(a.object) ?? new Set<string>();
    if (a.op === "add" ? current.has(a.label) : !current.has(a.label)) return this.drop("label", "no-op");
    const c = this.counter(a.sub_pass);
    const caps = p.sub_passes[a.sub_pass];
    if (c.labels >= caps.labels) return this.drop("label", "sub-pass-cap:labels");
    if (item.target.type === "discussion" && c.discussion_labels >= caps.discussion_labels) return this.drop("label", "sub-pass-cap:discussion-labels");
    if (this.run.labels >= p.caps.label_changes_per_run) return this.drop("label", "run-cap:labels");
    c.labels++;
    this.run.labels++;
    if (item.target.type === "discussion") c.discussion_labels++;
    this.seen.add(key);
    if (a.op === "add") current.add(a.label);
    else current.delete(a.label);
    const target = { type: item.target.type, number: item.target.number };
    return { kind: "label", sub_pass: a.sub_pass, object: a.object, target, op: a.op, label: a.label, inverse: { op: a.op === "add" ? "remove" : "add", label: a.label, target } };
  }

  private reassign(a: Extract<PlannedAction, { type: "reassign" }>): ReassignExec | false {
    const p = this.ctx.policy;
    if (Object.keys(a).some((k) => !["type", "sub_pass", "lease"].includes(k))) return this.drop("reassign", "unknown-key"); // e.g. a named assignee
    const l = this.ctx.inputs.leases.find((x) => x.id === a.lease);
    if (!l) return this.drop("reassign", "unverified-lease");
    if (l.state !== "expired" && l.state !== "released") return this.drop("reassign", `lease-${l.state}-not-reassignable`);
    if (l.reassigned) return this.drop("reassign", "already-reassigned");
    if (this.seen.has(`lease|${l.id}`)) return this.drop("reassign", "duplicate");
    const c = this.counter(a.sub_pass);
    if (c.reassignments >= p.sub_passes[a.sub_pass].reassignments) return this.drop("reassign", "sub-pass-cap:reassignments");
    if (this.run.reassignments >= p.caps.reassignments_per_run) return this.drop("reassign", "run-cap:reassignments");
    c.reassignments++;
    this.run.reassignments++;
    this.seen.add(`lease|${l.id}`);
    return { kind: "reassign", sub_pass: a.sub_pass, lease: l.id, task: l.task, slot: l.slot, inverse: { op: "maintainer-relink", lease: l.id } };
  }

  private propose(a: Extract<PlannedAction, { type: "propose" }>): PrExec | false {
    const p = this.ctx.policy;
    const allowed: readonly string[] = PROPOSALS[a.sub_pass];
    if (!allowed.includes(a.proposal)) return this.drop("propose", "proposal-not-allowed-in-sub-pass");
    if (this.ctx.prPause) return this.drop("propose", `pr-paused:${this.ctx.prPause}`);
    const objs = a.objects;
    if (!Array.isArray(objs) || objs.length === 0) return this.drop("propose", "no-objects");
    const why = this.objectsProblem(a.proposal, objs);
    if (why) return this.drop("propose", why);
    for (const e of a.evidence ?? []) {
      const t = this.ctx.texts.get(e.object);
      if (!t || !objs.includes(e.object)) return this.drop("propose", "evidence-unverified-object");
      const n = t.text.split("\n").length;
      if (e.lines[0] < 1 || e.lines[1] < e.lines[0] || e.lines[1] > n) return this.drop("propose", "evidence-bad-lines");
    }
    const c = this.counter(a.sub_pass);
    if (c.prs >= p.sub_passes[a.sub_pass].prs) return this.drop("propose", "sub-pass-cap:prs");
    if (this.run.prs >= p.caps.prs_per_run) return this.drop("propose", "run-cap:prs");
    const propKey = `propose|${a.proposal}|${[...new Set(objs)].sort().join(",")}`;
    if (this.seen.has(propKey)) return this.drop("propose", "duplicate");
    const n = this.run.prs + 1;
    const path = proposalPath(a.proposal, objs, this.ctx.runId, n);
    if (!pathAllowed(path)) return this.drop("propose", "path-not-allowed");
    c.prs++;
    this.run.prs++;
    this.seen.add(propKey);
    const branch = `orchestrator/${this.ctx.runId}/${n}`;
    const title = `orchestrator ${this.ctx.runId}: ${a.proposal} ${objs.join(" ")}`;
    return {
      kind: "pr", sub_pass: a.sub_pass, proposal: a.proposal, objects: [...objs], branch, title,
      body: prBody(this.ctx, a, n),
      files: [{ path, content: proposalRecord(this.ctx.runId, a) }],
    };
  }

  private objectsProblem(kind: ProposalKind, objs: string[]): string | null {
    const isIntake = (id: string, k?: string) => { const i = this.intake.get(id); return !!i && (!k || i.kind === k); };
    const isTask = (id: string) => this.ctx.inputs.tasks.some((t) => t.task === id);
    const isNode = (id: string) => this.ctx.inputs.graph.some((g) => g.object_id === id);
    const known = (id: string) => isIntake(id) || isTask(id) || isNode(id);
    const every = (f: (id: string) => boolean) => objs.every(f);
    switch (kind) {
      case "duplicate-note": return objs.length >= 2 && isIntake(objs[0] ?? "") && every(known) ? null : "unverified-object";
      case "lead-from-question": return every((id) => isIntake(id, "question")) ? null : "unverified-object";
      case "finding-flag": return every((id) => isIntake(id, "finding")) ? null : "unverified-object";
      case "priority-change": case "task-split": case "task-rescope": case "task-retire": case "task-reopen":
        return every(isTask) ? null : "unverified-object";
      case "task-merge": return objs.length >= 2 && every(isTask) ? null : "unverified-object";
      case "concept-merge": case "concept-link": return objs.length >= 2 && every(isNode) ? null : "unverified-object";
      case "concept-split": return every(isNode) ? null : "unverified-object";
    }
  }
}

export function pathAllowed(path: string): boolean {
  if (!PATH_RE.test(path) || path.includes("..") || path.includes("//")) return false;
  if (FORBIDDEN_PATH_PREFIXES.some((f) => path.startsWith(f))) return false;
  return /^(tasks\/proposals|leads\/proposals|graph\/proposals|findings\/FND-\d{6,}\/notes)\//.test(path);
}

export function proposalPath(kind: ProposalKind, objs: string[], runId: string, n: number): string {
  const file = `orchestrator-${runId}-${n}.md`;
  if (kind.startsWith("task-") || kind === "priority-change") return `tasks/proposals/${file}`;
  if (kind.startsWith("concept-")) return `graph/proposals/${file}`;
  const first = objs[0] ?? "";
  if ((kind === "finding-flag" || kind === "duplicate-note") && /^FND-\d{6,}$/.test(first)) return `findings/${first}/notes/${file}`;
  return `leads/proposals/${file}`;
}

/** Structured proposal record: IDs, enums and integers only. */
export function proposalRecord(runId: string, a: Extract<PlannedAction, { type: "propose" }>): string {
  return [
    "---",
    'type: "orchestrator-proposal"',
    `run: "${runId}"`,
    `proposal: "${a.proposal}"`,
    `sub_pass: "${a.sub_pass}"`,
    `objects: [${a.objects.map((o) => `"${o}"`).join(", ")}]`,
    `evidence: [${(a.evidence ?? []).map((e) => `{ object: "${e.object}", lines: [${e.lines[0]}, ${e.lines[1]}] }`).join(", ")}]`,
    "status: quarantined",
    "---",
    "",
  ].join("\n");
}

/**
 * Invisible, format, bidirectional and control characters are shown as escapes so quotes can't hide text (REQ-576):
 * all of Unicode category Cf (soft hyphen, U+180E, zero-width characters, BiDi embeddings/overrides/isolates,
 * U+061C, U+FEFF, interlinear annotations, tag characters), the whole tag block U+E0000\u2013E007F, the line and
 * paragraph separators U+2028/U+2029, and C0/C1 controls except tab.
 */
const HIDDEN = /[\p{Cf}\p{Cc}\u2028\u2029\u{E0000}-\u{E007F}]/gu;
export function visible(s: string): string {
  return s.replace(HIDDEN, (ch) => (ch === "\t" ? ch : `\\u{${ch.codePointAt(0)?.toString(16)}}`));
}

/** Deterministic PR body; quotes are inserted here, after action selection (REQ-578), fenced so they can't escape. */
export function prBody(ctx: ExecutorContext, a: Extract<PlannedAction, { type: "propose" }>, n: number): string {
  const out = [
    `Orchestrator run \`${ctx.runId}\`, proposal ${n}: \`${a.proposal}\` (sub-pass \`${a.sub_pass}\`).`,
    "",
    `Objects: ${a.objects.map((o) => `\`${o}\``).join(", ")}`,
    "",
    "This PR was assembled by template code from classifications and object IDs. It contains no model-written text.",
    "It stays quarantined until approved as REQ-813 requires (a human maintainer, or 2 independent T3 contributors).",
  ];
  const ev = a.evidence ?? [];
  if (ev.length > 0) out.push("", "### Evidence (untrusted text, quoted verbatim)");
  for (const e of ev) {
    const t = ctx.texts.get(e.object);
    if (!t) continue;
    const max = ctx.policy.model_calls.max_quote_lines;
    const end = Math.min(e.lines[1], e.lines[0] + max - 1);
    const lines = t.text.split("\n").slice(e.lines[0] - 1, end).map((l) => visible(l.length > 300 ? `${l.slice(0, 300)}…` : l));
    const longest = Math.max(0, ...lines.map((l) => Math.max(0, ...(l.match(/`+/g) ?? []).map((m) => m.length))));
    const fence = "`".repeat(Math.max(3, longest + 1));
    out.push("", `From \`${e.object}\` by user ${t.author_id ?? "unknown"}, lines ${e.lines[0]}–${end}${end < e.lines[1] ? " (truncated)" : ""}:`, "", `${fence}text`, ...lines, fence);
  }
  return out.join("\n");
}
