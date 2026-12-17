// Real TaskApiPort / GithubPort for the orchestrator, built on the shared lib clients (infra/lambdas/lib).
// User-written text read here (PR titles/bodies, graph node summaries) is wrapped in a REQ-572 envelope at once and
// only ever reaches the reader step (REQ-578).
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { envelope } from "../../../checker/src/envelope.ts";
import { parseFrontMatter } from "../../../checker/src/frontmatter.ts";
import { parseBranch } from "../../../checker/src/pr.ts";
import { GitHubClient, parseLink, type GhPull } from "../lib/github.ts";
import { httpAttempt, runHttpClient } from "../lib/http-attempt.ts";
import type { FetchLike } from "../lib/ports.ts";
import { TaskApiClient } from "../lib/task-api.ts";
import type { ResearchBrief } from "./council.ts";
import type { PrExec } from "./executor.ts";
import { isFindingId, isLeaseId, isNodeId, isNonNegInt, isPosInt, isTaskId } from "./ids.ts";
import type { GithubPort, RunReport, TaskApiPort } from "./handler.ts";
import type { GraphNodeInput, IntakeItem, OrchestratorPrStats, QueueStats, ReassignableLease, TaskStat } from "./types.ts";

/** Pause scopes that stop the orchestrator (ADR 5041). */
export const PAUSE_SCOPES = new Set(["global", "orchestrator", "kind:orchestrator"]);
const REVIEW_KINDS = new Set(["finding-review", "object-review", "statement-check"]);
const MAX_GRAPH_NODES = 30;
const MAX_ORCH_SEARCH_PAGES = 10; // GitHub Search API caps at 1000 results (10 * 100)
interface GhSearchIssueItem {
  number: number;
  user?: { login?: string } | null;
  labels?: { name: string }[];
  closed_at?: string | null;
  merged_at?: string | null;
  pull_request?: { merged_at?: string | null } | null;
}
interface GhSearchIssuesPage {
  total_count: number;
  incomplete_results?: boolean;
  items: GhSearchIssueItem[];
}
interface CatalogPage {
  tasks: { id: string; kind: string; priority: number; slots: number; active: number; fulfilled: number; state?: string; withheld?: string }[];
}

const defaultPublicGet = TaskApiClient.prototype.publicGet;
const defaultAllReassignableLeases = TaskApiClient.prototype.allReassignableLeases;
const defaultOrchestratorCredential = TaskApiClient.prototype.orchestratorCredential;
const defaultPostEvent = TaskApiClient.prototype.postEvent;
const defaultGhPaginate = GitHubClient.prototype.paginate;
const defaultGhRequest = GitHubClient.prototype.request;
const defaultGhAddLabels = GitHubClient.prototype.addLabels;
const defaultGhRemoveLabel = GitHubClient.prototype.removeLabel;

// Dispatch to a client's native `*Effect` method when present and the Promise wrapper has not been overridden
// (e.g. by a test fake or `vi.spyOn`), eliminating intermediate `tryPromise` -> `runPromise` round-trips.
function dispatchNativeEffect<A>(
  hasEffect: boolean,
  promiseMethod: unknown,
  defaultPromiseMethod: unknown,
  runEffect: () => Effect.Effect<A, unknown>,
  runPromise: () => Promise<A>,
): Effect.Effect<A, unknown> {
  if (hasEffect && (promiseMethod === defaultPromiseMethod || typeof promiseMethod !== "function")) {
    return runEffect();
  }
  return Effect.tryPromise({ try: runPromise, catch: (cause) => cause });
}

export interface TaskApiAdapterOptions {
  api: TaskApiClient;
  github: () => GitHubClient;
  base: string;
  fetch: FetchLike;
  timeoutMs?: number;
}

/**
 * Task API port. Reads use the public snapshot routes and the HMAC-signed grace-lease route; the one mutation
 * (reassign) uses the per-run orchestrator credential from POST /internal/orchestrator/credential (01 §6.1).
 */
export class TaskApiAdapter implements TaskApiPort {
  private credential: { runId: string; token: string } | undefined;
  // Shared while pending and cached on success: the pass reads intake and queue stats concurrently,
  // and both need the same PR listing. Failed or interrupted listings are not kept.
  private intakeCached: IntakeItem[] | undefined;
  private intakePending: Deferred.Deferred<Exit.Exit<IntakeItem[], unknown>> | undefined;
  constructor(private readonly o: TaskApiAdapterOptions) {}

  private readonly runOrchestratorPaused = Effect.fn("TaskApiAdapter.orchestratorPaused")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<boolean, unknown> {
    const api = self.o.api;
    const s = yield* dispatchNativeEffect(
      typeof api.publicGetEffect === "function",
      api.publicGet,
      defaultPublicGet,
      () => api.publicGetEffect<{ pauses?: { scope?: string }[] }>("/api/v1/status"),
      () => api.publicGet<{ pauses?: { scope?: string }[] }>("/api/v1/status"),
    );
    return (s.pauses ?? []).some((p) => typeof p.scope === "string" && PAUSE_SCOPES.has(p.scope));
  });

  /** Effect workflow: whether any orchestrator pause scope is active in `/api/v1/status`. */
  orchestratorPausedEffect(): Effect.Effect<boolean, unknown> {
    return this.runOrchestratorPaused(this);
  }

  orchestratorPaused(): Promise<boolean> {
    return runHttpClient(this.orchestratorPausedEffect());
  }

  private readonly runReassignableLeases = Effect.fn("TaskApiAdapter.reassignableLeases")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<ReassignableLease[], unknown> {
    const api = self.o.api;
    const leases = yield* dispatchNativeEffect(
      typeof api.allReassignableLeasesEffect === "function",
      api.allReassignableLeases,
      defaultAllReassignableLeases,
      () => api.allReassignableLeasesEffect({ maxPages: 2 }),
      () => api.allReassignableLeases({ maxPages: 2 }),
    );
    return leases
      .filter((l) => (l.state === "expired" || l.state === "released") && !l.reassigned && isLeaseId(l.id) && isTaskId(l.task) && isNonNegInt(l.slot))
      .map((l) => ({ id: l.id, task: l.task, slot: l.slot, state: l.state, reassigned: l.reassigned, release_reason: l.release_reason }));
  });

  /** Effect workflow for GET /internal/leases/reassignable (ADR 5014): expired/released slots not yet returned to the queue. */
  reassignableLeasesEffect(): Effect.Effect<ReassignableLease[], unknown> {
    return this.runReassignableLeases(this);
  }

  /** GET /internal/leases/reassignable (ADR 5014): expired/released slots not yet returned to the queue. */
  reassignableLeases(): Promise<ReassignableLease[]> {
    return runHttpClient(this.reassignableLeasesEffect());
  }

  private readonly runListIntake = Effect.fn("TaskApiAdapter.listIntake")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<IntakeItem[], unknown> {
    const gh = self.o.github();
    const pulls = yield* dispatchNativeEffect(
      typeof gh.paginateEffect === "function",
      gh.paginate,
      defaultGhPaginate,
      () => gh.paginateEffect<GhPull>(`/repos/${gh.repo}/pulls`, { state: "open", sort: "created", direction: "desc" }, undefined, 2),
      () => gh.paginate<GhPull>(`/repos/${gh.repo}/pulls`, { state: "open", sort: "created", direction: "desc" }, undefined, 2),
    );
    const byObject = new Map<string, IntakeItem>();
    for (const p of pulls) {
      const labels = (p.labels ?? []).map((l) => l.name);
      const b = parseBranch(p.head.ref);
      if (!labels.includes("state:intake") || b?.kind !== "finding" || !isFindingId(b.finding) || !isPosInt(p.number)) continue;
      // Deduplicate by object_id keeping the canonical (earliest / lowest-numbered) PR.
      const existing = byObject.get(b.finding);
      if (existing && existing.target.number <= p.number) continue;
      byObject.set(b.finding, {
        object_id: b.finding, kind: "finding", target: { type: "pr", number: p.number }, labels,
        text: envelope(`${p.title}\n${p.body ?? ""}`, b.finding, isPosInt(p.user?.id) ? p.user.id : null),
      });
    }
    // Skip canonical PRs that already carry a triage:* label.
    return [...byObject.values()].filter((item) => !item.labels.some((l) => l.startsWith("triage:")));
  });

  private readonly runIntake = Effect.fn("TaskApiAdapter.intake")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<IntakeItem[], unknown> {
    for (;;) {
      if (self.intakeCached !== undefined) return self.intakeCached;
      const existing = self.intakePending;
      if (existing) {
        const exit = yield* Deferred.await(existing);
        if (Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)) {
          // The leader fiber was interrupted before completing; retry as a new leader.
          continue;
        }
        return yield* exit;
      }
      return yield* Effect.uninterruptibleMask((restore) => {
        const inflight = Deferred.makeUnsafe<Exit.Exit<IntakeItem[], unknown>>();
        self.intakePending = inflight;
        return restore(self.runListIntake(self)).pipe(
          Effect.onExit((exit) =>
            Effect.sync(() => {
              if (self.intakePending === inflight) self.intakePending = undefined;
              if (Exit.isSuccess(exit)) self.intakeCached = exit.value;
            }).pipe(Effect.andThen(Deferred.succeed(inflight, exit))),
          ),
        );
      });
    }
  });

  /** Effect workflow: open PRs labelled `state:intake` on `t/…/FND-…` branches, deduplicated in-flight and cached on success. */
  intakeEffect(): Effect.Effect<IntakeItem[], unknown> {
    return this.runIntake(this);
  }

  /** New findings: open PRs labelled `state:intake` on `t/…/FND-…` branches. Title and body are enveloped. */
  intake(): Promise<IntakeItem[]> {
    return runHttpClient(this.intakeEffect());
  }

  async researchBrief(): Promise<ResearchBrief> {
    return (await this.o.api.call<ResearchBrief>("GET", "/internal/orchestrator/research", { idempotent: true })).data;
  }

  private readonly runTaskStats = Effect.fn("TaskApiAdapter.taskStats")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<TaskStat[], unknown> {
    const api = self.o.api;
    const r = yield* dispatchNativeEffect(
      typeof api.publicGetEffect === "function",
      api.publicGet,
      defaultPublicGet,
      () => api.publicGetEffect<CatalogPage>("/api/v1/tasks?state=open"),
      () => api.publicGet<CatalogPage>("/api/v1/tasks?state=open"),
    );
    // The scheduled pass joins distinct-holder counts from the signed research brief.
    return r.tasks.filter((t) => isTaskId(t.id) && (!t.state || t.state === "open") && !t.withheld).map((t) => ({ task: t.id, kind: t.kind, priority: Number(t.priority) || 0, open_slots: Math.max(0, t.slots - t.active - t.fulfilled), releases: {} }));
  });

  /** Effect workflow for task statistics from `/api/v1/tasks`. */
  taskStatsEffect(): Effect.Effect<TaskStat[], unknown> {
    return this.runTaskStats(this);
  }

  taskStats(): Promise<TaskStat[]> {
    return runHttpClient(this.taskStatsEffect());
  }

  private readonly runQueueStats = Effect.fn("TaskApiAdapter.queueStats")(function* (
    self: TaskApiAdapter,
  ): Effect.fn.Return<QueueStats, unknown> {
    const api = self.o.api;
    const q = yield* dispatchNativeEffect(
      typeof api.publicGetEffect === "function",
      api.publicGet,
      defaultPublicGet,
      () => api.publicGetEffect<{ kinds?: { kind: string; open_slots: number }[] }>("/api/v1/queue"),
      () => api.publicGet<{ kinds?: { kind: string; open_slots: number }[] }>("/api/v1/queue"),
    );
    const backlog = (q.kinds ?? []).filter((k) => REVIEW_KINDS.has(k.kind)).reduce((a, k) => a + Math.max(0, Number(k.open_slots) || 0), 0);
    const intake = yield* self.intakeEffect();
    return { review_backlog: backlog, oldest_review_age_hours: 0, intake_last_24h: intake.length, open_findings: intake.length };
  });

  /** Effect workflow for public GET /api/v1/queue: open review slots per kind give the review backlog. */
  queueStatsEffect(): Effect.Effect<QueueStats, unknown> {
    return this.runQueueStats(this);
  }

  /** Public GET /api/v1/queue: open review slots per kind give the review backlog. */
  queueStats(): Promise<QueueStats> {
    return runHttpClient(this.queueStatsEffect());
  }

  private readonly runReassign = Effect.fn("TaskApiAdapter.reassign")(function* (
    self: TaskApiAdapter,
    lease: string,
    reason: string,
    idempotencyKey: string,
    runId: string,
  ): Effect.fn.Return<void, unknown> {
    if (!/^LSE-\d+$/.test(lease)) return yield* Effect.fail(new Error("reassign: bad lease id"));
    if (self.credential?.runId !== runId) {
      const api = self.o.api;
      const cred = yield* dispatchNativeEffect(
        typeof api.orchestratorCredentialEffect === "function",
        api.orchestratorCredential,
        defaultOrchestratorCredential,
        () => api.orchestratorCredentialEffect(runId),
        () => api.orchestratorCredential(runId),
      );
      self.credential = { runId, token: cred.access_token };
    }
    let received: Response | undefined;
    const { res } = yield* httpAttempt(
      self.o.fetch,
      `${self.o.base.replace(/\/+$/, "")}/api/v1/admin/leases/${lease}/reassign`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${self.credential.token}`,
          "content-type": "application/json",
          "idempotency-key": idempotencyKey,
          accept: "application/json",
          "user-agent": "shrincs-review-orchestrator",
        },
        body: JSON.stringify({ reason }),
      },
      self.o.timeoutMs ?? 8000,
      { onHeaders: (response) => { received = response; } },
    ).pipe(
      Effect.catch((error) =>
        received && !received.ok ? Effect.succeed({ res: received, text: "" }) : Effect.fail(error),
      ),
    );
    if (!res.ok) return yield* Effect.fail(new Error(`reassign ${lease}: HTTP ${res.status}`));
  });

  /** Effect workflow to reassign a lease using the per-run orchestrator bearer credential. */
  reassignEffect(lease: string, reason: string, idempotencyKey: string, runId: string): Effect.Effect<void, unknown> {
    return this.runReassign(this, lease, reason, idempotencyKey, runId);
  }

  reassign(lease: string, reason: string, idempotencyKey: string, runId: string): Promise<void> {
    return runHttpClient(this.reassignEffect(lease, reason, idempotencyKey, runId));
  }

  private readonly runPublishRunReport = Effect.fn("TaskApiAdapter.publishRunReport")(function* (
    self: TaskApiAdapter,
    report: RunReport,
  ): Effect.fn.Return<void, unknown> {
    const api = self.o.api;
    yield* dispatchNativeEffect(
      typeof api.postEventEffect === "function",
      api.postEvent,
      defaultPostEvent,
      () => api.postEventEffect({ type: "orchestrator.run", run: report }, `orchestrator-run-${report.id}`),
      () => api.postEvent({ type: "orchestrator.run", run: report }, `orchestrator-run-${report.id}`),
    );
  });

  /** Effect workflow to publish a signed orchestrator run report event to `/internal/events`. */
  publishRunReportEffect(report: RunReport): Effect.Effect<void, unknown> {
    return this.runPublishRunReport(this, report);
  }

  publishRunReport(report: RunReport): Promise<void> {
    return runHttpClient(this.publishRunReportEffect(report));
  }
}

export interface GithubAdapterOptions {
  github: () => GitHubClient;
  defaultBranch?: string;
  /** Commit identity of the orchestrator App bot (UNVERIFIED: the real `<id>+<slug>[bot]` noreply address). */
  committer?: { name: string; email: string };
  model: string;
}

// The client owns retry policy. Keep each dispatch lazy and preserve its rejection at the Promise port.
function githubCall<A>(dispatch: () => Promise<A>) {
  return Effect.tryPromise({ try: dispatch, catch: (cause) => cause });
}

function graphNode(file: { name: string; path: string }, text: string | undefined): GraphNodeInput | undefined {
  if (text === undefined) return;
  let data: Record<string, unknown>;
  try {
    data = parseFrontMatter(text, file.path).data;
  } catch {
    return;
  }
  // The ID must be exactly the file stem and a well-formed concept ID; anything else is dropped (REQ-578).
  const id = data.id;
  if (id !== file.name.replace(/\.md$/, "") || !isNodeId(id, "concept")) return;
  const summary = typeof data.summary === "string" ? data.summary : "";
  const authors = Array.isArray(data.authors) && isPosInt(data.authors[0]) ? data.authors[0] : null;
  const links = Array.isArray(data.links) ? data.links.length : 0;
  return { object_id: id, inbound_links: 0, outbound_links: links, text: envelope(summary, id, authors) };
}

export class GithubAdapter implements GithubPort {
  private readonly branch: string;
  constructor(private readonly o: GithubAdapterOptions) {
    this.branch = o.defaultBranch ?? "main";
  }
  private get gh(): GitHubClient {
    return this.o.github();
  }
  private repoPath(rest: string): string {
    return `/repos/${this.gh.repo}${rest}`;
  }

  private readonly runOrchestratorPrStats = Effect.fn("GithubAdapter.orchestratorPrStats")(function* (
    self: GithubAdapter,
    windowDays: number,
  ): Effect.fn.Return<OrchestratorPrStats, unknown> {
    const gh = self.gh;
    const baseQuery = `repo:${gh.repo} is:pr author:app/shrincs-review-orchestrator`;
    const isOrch = (p: GhSearchIssueItem) => p.user?.login === "shrincs-review-orchestrator[bot]";

    // SEC-34: Query orchestrator PRs directly via GitHub Search API (not unfiltered /pulls)
    // and fail closed if results are incomplete or truncated.
    const searchAll = Effect.fnUntraced(function* (q: string): Effect.fn.Return<GhSearchIssueItem[], unknown> {
      const itemsByNumber = new Map<number, GhSearchIssueItem>();
      let next: string | undefined;
      let expectedTotal = 0;
      for (let page = 0; page < MAX_ORCH_SEARCH_PAGES; page++) {
        const reqOpts = next ? { url: next } : { query: { q, per_page: 100, sort: "updated", order: "desc" } };
        const r = yield* dispatchNativeEffect(
          typeof gh.requestEffect === "function",
          gh.request,
          defaultGhRequest,
          () => gh.requestEffect<GhSearchIssuesPage>("GET", "/search/issues", reqOpts),
          () => gh.request<GhSearchIssuesPage>("GET", "/search/issues", reqOpts),
        );
        const body = r.data;
        if (!body || typeof body.total_count !== "number" || !Number.isInteger(body.total_count) || body.total_count < 0 || !Array.isArray(body.items)) {
          return yield* Effect.fail(new Error("orchestratorPrStats: malformed search response"));
        }
        if (body.incomplete_results) {
          return yield* Effect.fail(new Error("orchestratorPrStats: GitHub search returned incomplete_results"));
        }
        expectedTotal = Math.max(expectedTotal, body.total_count);
        for (const item of body.items) {
          if (isPosInt(item?.number)) itemsByNumber.set(item.number, item);
        }
        next = parseLink(r.headers?.get("link") ?? null).next;
        if (!next || body.items.length === 0) break;
      }
      if (next || itemsByNumber.size < expectedTotal) {
        return yield* Effect.fail(new Error(`orchestratorPrStats: truncated search results (${itemsByNumber.size}/${expectedTotal})`));
      }
      return [...itemsByNumber.values()];
    });

    const openItems = yield* searchAll(`${baseQuery} is:open`);
    const open = openItems.filter(isOrch).length;
    const since = (yield* Clock.currentTimeMillis) - windowDays * 86_400_000;
    const sinceDate = new Date(since).toISOString().slice(0, 10);
    const closedItems = yield* searchAll(`${baseQuery} is:closed closed:>=${sinceDate}`);
    const closed = closedItems.filter((p) => isOrch(p) && p.closed_at && Date.parse(p.closed_at) >= since);
    // REQ-816: bait/moot closures are excluded; any other unmerged close counts as rejected.
    const excluded = (p: GhSearchIssueItem) => (p.labels ?? []).some((l) => /moot|bait/.test(l.name));
    const decided = closed.filter((p) => !excluded(p));
    const approved = decided.filter((p) => Boolean(p.pull_request?.merged_at ?? p.merged_at)).length;
    return { open, approved, rejected_as_malfunction: decided.length - approved };
  });

  /** Effect workflow for orchestrator PR statistics over the trailing `windowDays` window. */
  orchestratorPrStatsEffect(windowDays: number): Effect.Effect<OrchestratorPrStats, unknown> {
    return this.runOrchestratorPrStats(this, windowDays);
  }

  orchestratorPrStats(windowDays: number): Promise<OrchestratorPrStats> {
    return runHttpClient(this.orchestratorPrStatsEffect(windowDays));
  }

  private readonly runAreas = Effect.fn("GithubAdapter.areas")(function* (
    self: GithubAdapter,
  ): Effect.fn.Return<string[], unknown> {
    const entries = yield* githubCall(() => self.gh.listDir(self.branch, "graph/spec"));
    return entries
      .map((e) => /^SPC-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$/.exec(e.name)?.[1])
      .filter((s): s is string => !!s);
  });

  /** Effect workflow listing specification area identifiers under `graph/spec`. */
  areasEffect(): Effect.Effect<string[], unknown> {
    return this.runAreas(this);
  }

  areas(): Promise<string[]> {
    return runHttpClient(this.areasEffect());
  }

  private readonly runGraphNodes = Effect.fn("GithubAdapter.graphNodes")(function* (
    self: GithubAdapter,
  ): Effect.fn.Return<GraphNodeInput[], unknown> {
    const entries = yield* githubCall(() => self.gh.listDir(self.branch, "graph/concepts"));
    const files = entries.filter((e) => /^CON-[a-z0-9-]+\.md$/.test(e.name)).slice(0, MAX_GRAPH_NODES);
    const nodes = yield* Effect.forEach(files, (file) =>
      Effect.map(githubCall(() => self.gh.getFileContent(self.branch, file.path)), (text) => graphNode(file, text)),
      { concurrency: 1 });
    return nodes.filter((node) => node !== undefined);
  });

  /** Effect workflow reading concept nodes (up to 30 per pass, sequential) with enveloped summary text. */
  graphNodesEffect(): Effect.Effect<GraphNodeInput[], unknown> {
    return this.runGraphNodes(this);
  }

  /** Concept nodes (up to 30 per pass, to bound GitHub calls). The summary text is enveloped. */
  graphNodes(): Promise<GraphNodeInput[]> {
    return runHttpClient(this.graphNodesEffect());
  }

  private readonly runSetLabel = Effect.fn("GithubAdapter.setLabel")(function* (
    self: GithubAdapter,
    target: { type: "issue" | "pr" | "discussion"; number: number },
    op: "add" | "remove",
    label: string,
  ): Effect.fn.Return<void, unknown> {
    if (target.type === "discussion") return yield* Effect.fail(new Error("discussion labels are not wired yet"));
    const gh = self.gh;
    if (op === "add") {
      yield* dispatchNativeEffect(
        typeof gh.addLabelsEffect === "function",
        gh.addLabels,
        defaultGhAddLabels,
        () => gh.addLabelsEffect(target.number, [label]),
        () => gh.addLabels(target.number, [label]),
      );
    } else {
      yield* dispatchNativeEffect(
        typeof gh.removeLabelEffect === "function",
        gh.removeLabel,
        defaultGhRemoveLabel,
        () => gh.removeLabelEffect(target.number, label),
        () => gh.removeLabel(target.number, label),
      );
    }
  });

  /** Effect workflow to add or remove a label on an issue or pull request. */
  setLabelEffect(target: { type: "issue" | "pr" | "discussion"; number: number }, op: "add" | "remove", label: string): Effect.Effect<void, unknown> {
    return this.runSetLabel(this, target, op, label);
  }

  setLabel(target: { type: "issue" | "pr" | "discussion"; number: number }, op: "add" | "remove", label: string): Promise<void> {
    return runHttpClient(this.setLabelEffect(target, op, label));
  }

  private readonly runOpenPr = Effect.fn("GithubAdapter.openPr")(function* (
    self: GithubAdapter,
    pr: PrExec,
  ): Effect.fn.Return<number, unknown> {
    if (!pr.branch.startsWith("orchestrator/")) return yield* Effect.fail(new Error("openPr: branch outside orchestrator/**"));
    const gh = self.gh;
    const base = yield* githubCall(() => gh.getRef(`heads/${self.branch}`));
    const post = <T>(rest: string, body: unknown) =>
      dispatchNativeEffect(
        typeof gh.requestEffect === "function",
        gh.request,
        defaultGhRequest,
        () => gh.requestEffect<T>("POST", self.repoPath(rest), { body }),
        () => gh.request<T>("POST", self.repoPath(rest), { body }),
      );
    const tree = yield* post<{ sha: string }>("/git/trees", {
      base_tree: base,
      tree: pr.files.map((f) => ({ path: f.path, mode: "100644", type: "blob", content: f.content })),
    });
    const who = self.o.committer ?? { name: "shrincs-review-orchestrator[bot]", email: "shrincs-review-orchestrator[bot]@users.noreply.github.com" };
    const message = `${pr.title}\n\nAgent: shrincs-review-orchestrator/${self.o.model}\nTask: none\nSigned-off-by: ${who.name} <${who.email}>\n`;
    const commit = yield* post<{ sha: string }>("/git/commits", {
      message, tree: tree.data.sha, parents: [base], author: who, committer: who,
    });
    yield* post("/git/refs", {
      ref: `refs/heads/${pr.branch}`, sha: commit.data.sha,
    });
    const created = yield* post<{ number: number }>("/pulls", {
      title: pr.title, head: pr.branch, base: self.branch, body: pr.body, maintainer_can_modify: false,
    });
    return created.data.number;
  });

  /** Effect workflow: one commit on a new `orchestrator/**` branch (tree → commit → ref), then the PR. */
  openPrEffect(pr: PrExec): Effect.Effect<number, unknown> {
    return this.runOpenPr(this, pr);
  }

  /** One commit on a new `orchestrator/**` branch (tree → commit → ref), then the PR. */
  openPr(pr: PrExec): Promise<number> {
    return runHttpClient(this.openPrEffect(pr));
  }
}
