/**
 * Clean organizational mirror sync, reconciler & publisher worker (`infra/mirror-worker`).
 *
 * Responsibilities:
 * 1. Read-only fetch of each enabled mirror's pinned commit (from `baseline/CURRENT` / `baseline/external/`,
 *    or source branch when `sync_mode: "branch"`) and fast-forward update of the clean mirror repo's default branch
 *    in `shrincsnet/review-*` with zero extra commits.
 * 2. Ensure the standard human-friendly label catalog (`MIRROR_LABELS`) and pinned "Start Here" Welcome Issue exist.
 * 3. Reconcile already-published mirror issues against current live `accepted` status & severity (closing issues whose
 *    finding is no longer `accepted`, refreshing drifted severity/body headers, and reopening if re-accepted).
 * 4. Publish derived `accepted` findings as plain-English Issues / Draft PRs / Fix PRs, hard-gating every title and
 *    body through `lintMirrorText()` (Protocol F5 + jargon check) before any GitHub write.
 * 5. Report every publication to the private Task API via HMAC-v2 `POST /internal/events` (`type: "mirror.published"`),
 *    and emit a complete per-mirror / per-finding tracking ledger for DynamoDB persistence and 6-hour status reporting.
 */
import { signInternal } from "../../../checker/src/internal-hmac.ts";
import {
  MIRROR_LABELS,
  extractMirrorFindingIds,
  isManagedTaxonomyLabel,
  lintMirrorText,
  mirrorLabelsForFinding,
  renderMirrorFindingPost,
  renderMirrorWelcomeIssue,
  type MirrorFindingInput,
  type MirrorLabelSpec,
} from "../../../checker/src/mirror-docs.ts";
import { mirrorPinKeys, type MirrorEntryConfig, type MirrorsConfig } from "../../../checker/src/mirrors.ts";

export interface SyncTargetPin {
  pinKey: string;
  sourceRepo: string;
  branch?: string;
  commit: string;
}

export interface AcceptedFindingForMirror {
  findingId: string;
  pinKey: string;
  /** Optional explicit mirror key binding (when pre-scoped by `findingBelongsToMirror`). */
  mirrorKey?: string;
  title: string;
  severity: string;
  findingType: string;
  summary: string;
  whatTextSays?: string;
  theIssue?: string;
  doesItMatter?: string;
  whatWouldFixIt?: string;
  supportingReviews: number;
  reproSummary?: string;
  fixBranch?: string;
  reproBranch?: string;
  misalignment?: boolean;
  /** Live derived state (e.g. "accepted", "escalated-review", "maintainer-decision", "in-review"). */
  reviewState?: string;
  /** True when shared ahead of final acceptance/prover verification and tagged `review-needed`. */
  reviewNeeded?: boolean;
  /** Plain-English explanation of why the finding is still awaiting review/confirmation. */
  reviewNeededReason?: string;
}

export interface ExistingMirrorIssue {
  number: number;
  url: string;
  kind: "issue" | "draft-pr" | "fix-pr";
  state?: "open" | "closed";
  title?: string;
  body?: string;
  labels?: string[];
  closedByBot?: boolean;
  /** All constituent `FND-*` IDs declared on this mirror issue/PR. */
  findingIds?: string[];
  /** True when this issue/PR is a curated proposal (Decision Issue or curated Draft PR). */
  curated?: boolean;
  /** Optional proposal slug parsed from `<!-- shrincs-proposal-slug: ... -->`. */
  proposalSlug?: string;
}

const PROPOSAL_SLUG_RE = /<!--\s*shrincs-proposal-slug:\s*([^\s>]+)\s*-->/i;

/** Extract the curated proposal slug from `<!-- shrincs-proposal-slug: ... -->`, if present. */
export function extractMirrorProposalSlug(body: string | null | undefined): string | null {
  if (!body) return null;
  const m = PROPOSAL_SLUG_RE.exec(body);
  return m?.[1]?.trim() || null;
}

/** Return all deduplicated `FND-*` IDs associated with an existing mirror issue/PR. */
export function constituentFindingIds(
  issue: Pick<ExistingMirrorIssue, "body" | "findingIds">,
  fallbackFindingId: string,
): string[] {
  if (issue.findingIds && issue.findingIds.length > 0) {
    return [...new Set(issue.findingIds.map((id) => id.trim().toUpperCase()).filter(Boolean))];
  }
  if (issue.body) {
    const extracted = extractMirrorFindingIds(issue.body);
    if (extracted.length > 0) return extracted;
  }
  return [fallbackFindingId.trim().toUpperCase()];
}

/**
 * Return true if an existing mirror issue/PR belongs to the curated proposal pipeline
 * (`<!-- shrincs-proposal-slug: ... -->`, `type: design-decision` label, or >1 constituent `FND-*` IDs)
 * and must never be overwritten by single-finding auto-reconciliation.
 */
export function isCuratedMirrorIssue(
  issue: Pick<ExistingMirrorIssue, "body" | "labels" | "findingIds" | "curated" | "proposalSlug">,
): boolean {
  if (issue.curated) return true;
  if (issue.proposalSlug) return true;
  if (extractMirrorProposalSlug(issue.body)) return true;
  if (issue.labels?.some((l) => l.trim().toLowerCase() === "type: design-decision")) return true;
  const ids = issue.findingIds ?? (issue.body ? extractMirrorFindingIds(issue.body) : []);
  if (ids.length > 1) return true;
  return false;
}

export interface MirrorGitHubAdapter {
  syncCleanBaseBranch: (opts: {
    sourceRepo: string;
    mirrorRepo: string;
    targetCommit: string;
    sourceBranch?: string;
    syncMode: "pin" | "branch";
  }) => Promise<{ syncedCommit: string; updated: boolean }>;
  ensureLabels: (mirrorRepo: string, labels: readonly MirrorLabelSpec[]) => Promise<void>;
  ensureWelcomeIssue: (mirrorRepo: string, title: string, body: string) => Promise<{ number: number; created: boolean }>;
  listPublishedFindingIds: (mirrorRepo: string) => Promise<Map<string, ExistingMirrorIssue>>;
  openIssue: (mirrorRepo: string, title: string, body: string, labels?: readonly string[]) => Promise<{ number: number; url: string }>;
  openPullRequest: (opts: {
    mirrorRepo: string;
    title: string;
    body: string;
    headBranch: string;
    draft: boolean;
    labels?: readonly string[];
  }) => Promise<{ number: number; url: string }>;
  updateIssue?: (mirrorRepo: string, number: number, title: string, body: string, labels?: readonly string[]) => Promise<void>;
  closeIssue?: (mirrorRepo: string, number: number, comment: string) => Promise<void>;
  reopenIssue?: (mirrorRepo: string, number: number, title: string, body: string, comment: string, labels?: readonly string[]) => Promise<void>;
}

export interface MirrorSyncOptions {
  config: MirrorsConfig;
  pinsByKey: ReadonlyMap<string, SyncTargetPin>;
  acceptedFindings: readonly AcceptedFindingForMirror[];
  siteOrigin: string;
  apiBase: string;
  internalHmacSecret: string;
  dryRun?: boolean;
  /** Reconcile existing open/closed issues against live accepted state & rendered body/severity. */
  reconcile?: boolean;
  /** Maximum new issues/PRs to open per mirror in a single run (for GitHub secondary rate-limit safety). */
  maxNewPerMirror?: number;
  /** Maximum total new issues/PRs to open across all mirrors in a single run. */
  maxNewPerRun?: number;
  /** Continue syncing remaining mirrors when one mirror fails (e.g., App not yet installed on a new repo). */
  continueOnMirrorError?: boolean;
  /** Optional filter to process only specific mirror keys. */
  onlyMirrorKeys?: readonly string[];
  /** Optional delay in ms between mutating GitHub API writes. */
  writeDelayMs?: number;
}

export interface MirrorSyncDeps {
  github: MirrorGitHubAdapter;
  fetch: typeof fetch;
  now?: () => Date;
  sleep?: (ms: number) => Promise<void>;
}

export type FindingMirrorStatus = "synced" | "pending" | "closed_held" | "blocked_lint" | "error";

export interface FindingSyncRecord {
  findingId: string;
  mirrorKey: string;
  mirrorRepo: string;
  pinKey: string;
  status: FindingMirrorStatus;
  kind?: "issue" | "draft-pr" | "fix-pr";
  githubNumber?: number;
  githubUrl?: string;
  severity?: string;
  misalignment?: boolean;
  lintRules?: string[];
  error?: string;
}

export interface MirrorRunReport {
  mirrorKey: string;
  mirrorRepo: string;
  sourceRepo: string;
  pinKeys: string[];
  pinnedCommit: string;
  baseBranchUpdated: boolean;
  totalAccepted: number;
  syncedOpen: number;
  publishedCount: number;
  reconciledClosedCount: number;
  reconciledReopenedCount: number;
  reconciledUpdatedCount: number;
  pendingCount: number;
  pendingIds: string[];
  blockedByLintCount: number;
  blockedByLint: Array<{ findingId: string; rules: string[] }>;
  findingRecords: FindingSyncRecord[];
  rateLimited: boolean;
  error?: string;
}

export interface MirrorSyncSummary {
  mirrorsProcessed: number;
  baseBranchesUpdated: number;
  published: Array<{ findingId: string; mirrorRepo: string; kind: "issue" | "draft-pr" | "fix-pr"; number: number; url: string }>;
  reconciledClosed: Array<{ findingId: string; mirrorRepo: string; number: number; url: string }>;
  reconciledReopened: Array<{ findingId: string; mirrorRepo: string; number: number; url: string }>;
  reconciledUpdated: Array<{ findingId: string; mirrorRepo: string; number: number; url: string }>;
  pending: Array<{ findingId: string; mirrorRepo: string; reason: "budget" | "rate-limit" | "curated-triage" }>;
  skippedExisting: number;
  blockedByLint: Array<{ findingId: string; rules: string[] }>;
  rateLimited: boolean;
  errors: Array<{ mirrorKey: string; mirrorRepo: string; message: string }>;
  mirrorReports: MirrorRunReport[];
}

export function isRateLimitError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /\b429\b|secondary rate limit|rate limit exceeded|abuse detection|submitted too quickly/i.test(msg);
}

const HOLD_CLOSE_MARKER = "<!-- shrincs-mirror-action: closed-pending-review -->";

function renderHoldCloseComment(findingIds: string | readonly string[], siteOrigin: string): string {
  const origin = siteOrigin.replace(/\/$/, "");
  const ids = typeof findingIds === "string" ? [findingIds] : [...new Set(findingIds)];
  if (ids.length <= 1) {
    const findingId = ids[0] ?? "FND-000000";
    return [
      `Closing this mirror issue for \`${findingId}\`: it is currently out of scope for this repository's mirror (for example, targeting another implementation or held pending review on [shrincs.review](${origin}/findings/${findingId}/)).`,
      "",
      "Open issues on this mirror are kept strictly limited to confirmed findings directly affecting this repository. If this finding is confirmed in scope for this repository, it will reopen automatically.",
      "",
      HOLD_CLOSE_MARKER,
    ].join("\n");
  }
  const links = ids.map((id) => `[\`${id}\`](${origin}/findings/${id}/)`).join(", ");
  return [
    `Closing this mirror issue for ${links}: none of its grouped findings are currently eligible for this repository's mirror.`,
    "",
    "Open issues on this mirror are kept strictly limited to confirmed findings directly affecting this repository.",
    "",
    HOLD_CLOSE_MARKER,
  ].join("\n");
}

function renderReopenComment(findingId: string, siteOrigin: string): string {
  const origin = siteOrigin.replace(/\/$/, "");
  return [
    `This finding (\`${findingId}\`) is now confirmed again on [shrincs.review](${origin}/findings/${findingId}/). Reopening and refreshing its summary below.`,
  ].join("\n");
}

async function notifyApiPublished(
  opts: MirrorSyncOptions,
  deps: MirrorSyncDeps,
  entry: {
    finding_id: string;
    mirror_key: string;
    mirror_repo: string;
    kind: "issue" | "draft-pr" | "fix-pr";
    github_number: number;
    github_url: string;
    branch: string | null;
    pinned_commit: string;
    state?: "open" | "closed";
  },
): Promise<void> {
  const payload = { type: "mirror.published", state: entry.state ?? "open", ...entry };
  const body = JSON.stringify(payload);
  const path = "/internal/events";
  const ts = String(Math.floor((deps.now ?? (() => new Date()))().getTime() / 1000));
  const delivery = `mirror-pub-${entry.finding_id}-${entry.mirror_key}-${entry.github_number}-${payload.state}`;
  const headers = signInternal(opts.internalHmacSecret, ts, delivery, body, { method: "POST", pathWithQuery: path });
  const res = await deps.fetch(`${opts.apiBase.replace(/\/$/, "")}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body,
  });
  if (!res.ok) throw new Error(`mirror-worker: POST ${path} failed (${res.status})`);
}

function mirrorKindFor(f: AcceptedFindingForMirror, cfg: MirrorsConfig): { kind: "issue" | "draft-pr" | "fix-pr"; branch: string | null } | null {
  if (f.fixBranch) return { kind: "fix-pr", branch: f.fixBranch };
  if (f.reproBranch && cfg.defaults.draft_repro_prs) return { kind: "draft-pr", branch: f.reproBranch };
  if (cfg.defaults.issue_fallback) return { kind: "issue", branch: null };
  return null;
}

export async function runMirrorSyncCycle(opts: MirrorSyncOptions, deps: MirrorSyncDeps): Promise<MirrorSyncSummary> {
  const summary: MirrorSyncSummary = {
    mirrorsProcessed: 0,
    baseBranchesUpdated: 0,
    published: [],
    reconciledClosed: [],
    reconciledReopened: [],
    reconciledUpdated: [],
    pending: [],
    skippedExisting: 0,
    blockedByLint: [],
    rateLimited: false,
    errors: [],
    mirrorReports: [],
  };

  const sleep = deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const writeDelayMs = opts.writeDelayMs ?? 0;
  const onlySet = opts.onlyMirrorKeys && opts.onlyMirrorKeys.length > 0 ? new Set(opts.onlyMirrorKeys) : null;
  let newCreatedTotal = 0;

  for (const mirror of opts.config.mirrors) {
    if (!mirror.enabled) continue;
    if (onlySet && !onlySet.has(mirror.key)) continue;
    if (!mirror.mirror_repo.toLowerCase().startsWith("shrincsnet/")) {
      throw new Error(`mirror-worker: refusing mirror_repo ${mirror.mirror_repo} outside shrincsnet/ (Protocol F4)`);
    }
    const pin = opts.pinsByKey.get(mirror.pin_key);
    if (!pin) continue;

    const pinKeys = mirrorPinKeys(mirror);
    const mirrorKeys = new Set(pinKeys);
    const seenInMirror = new Set<string>();
    const matching = opts.acceptedFindings.filter((f) => {
      if (f.mirrorKey !== undefined) {
        if (f.mirrorKey !== mirror.key) return false;
      } else if (!mirrorKeys.has(f.pinKey)) {
        return false;
      }
      if (seenInMirror.has(f.findingId)) return false;
      seenInMirror.add(f.findingId);
      return true;
    });
    const matchingById = new Map(matching.map((f) => [f.findingId, f]));

    const report: MirrorRunReport = {
      mirrorKey: mirror.key,
      mirrorRepo: mirror.mirror_repo,
      sourceRepo: mirror.source_repo,
      pinKeys,
      pinnedCommit: pin.commit,
      baseBranchUpdated: false,
      totalAccepted: matching.length,
      syncedOpen: 0,
      publishedCount: 0,
      reconciledClosedCount: 0,
      reconciledReopenedCount: 0,
      reconciledUpdatedCount: 0,
      pendingCount: 0,
      pendingIds: [],
      blockedByLintCount: 0,
      blockedByLint: [],
      findingRecords: [],
      rateLimited: false,
    };

    try {
      summary.mirrorsProcessed++;
      const syncMode = mirror.sync_mode ?? opts.config.defaults.sync_mode;
      const synced = opts.dryRun
        ? { syncedCommit: pin.commit, updated: false }
        : await deps.github.syncCleanBaseBranch({
            sourceRepo: mirror.source_repo,
            mirrorRepo: mirror.mirror_repo,
            targetCommit: pin.commit,
            sourceBranch: pin.branch,
            syncMode,
          });
      report.pinnedCommit = synced.syncedCommit;
      report.baseBranchUpdated = synced.updated;
      if (synced.updated) summary.baseBranchesUpdated++;

      const welcome = renderMirrorWelcomeIssue({
        sourceRepo: mirror.source_repo,
        mirrorRepo: mirror.mirror_repo,
        pinnedCommit: synced.syncedCommit,
        siteOrigin: opts.siteOrigin,
        pinKey: mirror.pin_key,
      });
      const welcomeLint = lintMirrorText(`${welcome.title}\n${welcome.body}`);
      if (welcomeLint.length > 0) {
        throw new Error(`mirror-worker: welcome issue failed lint for ${mirror.key}: ${welcomeLint.map((i) => i.rule).join(",")}`);
      }
      if (!opts.dryRun) {
        await deps.github.ensureLabels(mirror.mirror_repo, MIRROR_LABELS);
        await deps.github.ensureWelcomeIssue(mirror.mirror_repo, welcome.title, welcome.body);
      }

      const existing = await deps.github.listPublishedFindingIds(mirror.mirror_repo);

      // Aggregate all constituent finding IDs per GitHub issue/PR number so multi-finding curated
      // Decision Issues and Draft PRs are never prematurely closed or overwritten by single-finding sync.
      const findingIdsByNumber = new Map<number, Set<string>>();
      for (const [fid, ex] of existing) {
        let set = findingIdsByNumber.get(ex.number);
        if (!set) {
          set = new Set<string>();
          findingIdsByNumber.set(ex.number, set);
        }
        set.add(fid);
        for (const id of constituentFindingIds(ex, fid)) set.add(id);
      }

      // Step A: Reconcile existing open issues whose finding is no longer `accepted`.
      if (opts.reconcile) {
        const closedNumbers = new Set<number>();
        for (const [findingId, ex] of existing) {
          if (matchingById.has(findingId)) continue;
          const allIds = [...(findingIdsByNumber.get(ex.number) ?? new Set([findingId]))];
          // For multi-finding curated issues/PRs, only close when ALL constituent findings are no longer eligible.
          if (allIds.some((id) => matchingById.has(id))) continue;
          if (ex.state === "closed") {
            report.findingRecords.push({
              findingId,
              mirrorKey: mirror.key,
              mirrorRepo: mirror.mirror_repo,
              pinKey: mirror.pin_key,
              status: "closed_held",
              kind: ex.kind,
              githubNumber: ex.number,
              githubUrl: ex.url,
            });
            continue;
          }
          if (ex.kind !== "issue" || !deps.github.closeIssue) continue;
          if (ex.labels?.includes("review-needed")) continue;
          const comment = renderHoldCloseComment(allIds, opts.siteOrigin);
          const commentLint = lintMirrorText(comment);
          if (commentLint.length > 0) continue;
          const alreadyClosedInCycle = closedNumbers.has(ex.number);
          if (!opts.dryRun) {
            try {
              if (!alreadyClosedInCycle) {
                await deps.github.closeIssue(mirror.mirror_repo, ex.number, comment);
                closedNumbers.add(ex.number);
              }
              await notifyApiPublished(opts, deps, {
                finding_id: findingId,
                mirror_key: mirror.key,
                mirror_repo: mirror.mirror_repo,
                kind: ex.kind,
                github_number: ex.number,
                github_url: ex.url,
                branch: null,
                pinned_commit: synced.syncedCommit,
                state: "closed",
              });
              if (!alreadyClosedInCycle && writeDelayMs > 0) await sleep(writeDelayMs);
            } catch (err) {
              if (isRateLimitError(err)) {
                report.rateLimited = true;
                summary.rateLimited = true;
                break;
              }
              throw err;
            }
          } else if (!alreadyClosedInCycle) {
            closedNumbers.add(ex.number);
          }
          summary.reconciledClosed.push({ findingId, mirrorRepo: mirror.mirror_repo, number: ex.number, url: ex.url });
          report.reconciledClosedCount++;
          report.findingRecords.push({
            findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: mirror.pin_key,
            status: "closed_held",
            kind: ex.kind,
            githubNumber: ex.number,
            githubUrl: ex.url,
          });
        }
      }

      // Step B: Process every live `accepted` finding for this mirror.
      let newCreatedInMirror = 0;

      for (const f of matching) {
        const target = mirrorKindFor(f, opts.config);
        if (!target) continue;

        const postInput: MirrorFindingInput = {
          findingId: f.findingId,
          title: f.title,
          severity: f.severity,
          findingType: f.findingType,
          sourceRepo: mirror.source_repo,
          pinnedCommit: synced.syncedCommit,
          siteOrigin: opts.siteOrigin,
          summary: f.summary,
          whatTextSays: f.whatTextSays,
          theIssue: f.theIssue,
          doesItMatter: f.doesItMatter,
          whatWouldFixIt: f.whatWouldFixIt,
          supportingReviews: f.supportingReviews,
          reproSummary: f.reproSummary,
          kind: target.kind,
          branch: target.branch ?? undefined,
        };
        const rendered = renderMirrorFindingPost(postInput);
        const desiredTaxonomyLabels = mirrorLabelsForFinding({
          severity: f.severity,
          findingType: f.findingType,
          kind: target.kind,
        });

        const ex = existing.get(f.findingId);
        if (ex) {
          summary.skippedExisting++;

          const exFindingIds = findingIdsByNumber.get(ex.number);
          const isCurated =
            isCuratedMirrorIssue(ex) || (exFindingIds !== undefined && exFindingIds.size > 1);

          // Reconcile drifted severity/body, missing color labels, or bot-closed issue that returned to `accepted`.
          // Never overwrite curated Decision Issues or curated Draft PRs with single-finding bodies/labels.
          if (opts.reconcile && ex.kind === "issue" && !isCurated && !report.rateLimited) {
            const lintIssues = lintMirrorText(`${rendered.title}\n${rendered.body}`);
            if (lintIssues.length === 0) {
              const preservedLabels = (ex.labels ?? []).filter((l) => !isManagedTaxonomyLabel(l));
              const mergedLabels = [...new Set([...preservedLabels, ...desiredTaxonomyLabels])];
              const existingLabelsNorm = [...new Set((ex.labels ?? []).map((l) => l.toLowerCase()))].sort().join(",");
              const mergedLabelsNorm = [...new Set(mergedLabels.map((l) => l.toLowerCase()))].sort().join(",");
              const labelsDrifted = ex.labels !== undefined && existingLabelsNorm !== mergedLabelsNorm;

              if (ex.state === "closed" && ex.closedByBot && deps.github.reopenIssue) {
                if (!opts.dryRun) {
                  try {
                    await deps.github.reopenIssue(
                      mirror.mirror_repo,
                      ex.number,
                      rendered.title,
                      rendered.body,
                      renderReopenComment(f.findingId, opts.siteOrigin),
                      mergedLabels,
                    );
                    await notifyApiPublished(opts, deps, {
                      finding_id: f.findingId,
                      mirror_key: mirror.key,
                      mirror_repo: mirror.mirror_repo,
                      kind: ex.kind,
                      github_number: ex.number,
                      github_url: ex.url,
                      branch: null,
                      pinned_commit: synced.syncedCommit,
                      state: "open",
                    });
                    if (writeDelayMs > 0) await sleep(writeDelayMs);
                  } catch (err) {
                    if (isRateLimitError(err)) {
                      report.rateLimited = true;
                      summary.rateLimited = true;
                    } else {
                      throw err;
                    }
                  }
                }
                if (!report.rateLimited) {
                  summary.reconciledReopened.push({ findingId: f.findingId, mirrorRepo: mirror.mirror_repo, number: ex.number, url: ex.url });
                  report.reconciledReopenedCount++;
                  report.syncedOpen++;
                  report.findingRecords.push({
                    findingId: f.findingId,
                    mirrorKey: mirror.key,
                    mirrorRepo: mirror.mirror_repo,
                    pinKey: f.pinKey,
                    status: "synced",
                    kind: ex.kind,
                    githubNumber: ex.number,
                    githubUrl: ex.url,
                    severity: f.severity,
                    misalignment: f.misalignment,
                  });
                  continue;
                }
              } else if (
                ex.state !== "closed" &&
                deps.github.updateIssue &&
                (labelsDrifted ||
                  (ex.body !== undefined && ex.body.trim() !== rendered.body.trim()) ||
                  (ex.title !== undefined && ex.title.trim() !== rendered.title.trim()))
              ) {
                if (!opts.dryRun) {
                  try {
                    await deps.github.updateIssue(
                      mirror.mirror_repo,
                      ex.number,
                      rendered.title,
                      rendered.body,
                      ex.labels !== undefined ? mergedLabels : undefined,
                    );
                    if (writeDelayMs > 0) await sleep(writeDelayMs);
                  } catch (err) {
                    if (isRateLimitError(err)) {
                      report.rateLimited = true;
                      summary.rateLimited = true;
                    } else {
                      throw err;
                    }
                  }
                }
                if (!report.rateLimited) {
                  summary.reconciledUpdated.push({ findingId: f.findingId, mirrorRepo: mirror.mirror_repo, number: ex.number, url: ex.url });
                  report.reconciledUpdatedCount++;
                }
              }
            }
          }

          if (ex.state !== "closed") report.syncedOpen++;
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "synced",
            kind: ex.kind,
            githubNumber: ex.number,
            githubUrl: ex.url,
            severity: f.severity,
            misalignment: f.misalignment,
          });
          continue;
        }

        const lintIssues = lintMirrorText(`${rendered.title}\n${rendered.body}`);
        if (lintIssues.length > 0) {
          const rules = [...new Set(lintIssues.map((i) => i.rule))];
          summary.blockedByLint.push({ findingId: f.findingId, rules });
          report.blockedByLint.push({ findingId: f.findingId, rules });
          report.blockedByLintCount++;
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "blocked_lint",
            severity: f.severity,
            misalignment: f.misalignment,
            lintRules: rules,
          });
          continue;
        }

        // Respect curated publish mode (wait for consolidated Draft PR / grouped Decision Issue) & creation budgets.
        const publishMode = mirror.publish_mode ?? opts.config.defaults.publish_mode ?? "issues";
        if (publishMode === "curated" && target.kind === "issue") {
          summary.pending.push({ findingId: f.findingId, mirrorRepo: mirror.mirror_repo, reason: "curated-triage" });
          report.pendingCount++;
          report.pendingIds.push(f.findingId);
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "pending",
            severity: f.severity,
            misalignment: f.misalignment,
          });
          continue;
        }

        const overMirrorBudget = opts.maxNewPerMirror !== undefined && newCreatedInMirror >= opts.maxNewPerMirror;
        const overRunBudget = opts.maxNewPerRun !== undefined && newCreatedTotal >= opts.maxNewPerRun;
        if (report.rateLimited || summary.rateLimited || overMirrorBudget || overRunBudget) {
          const reason = report.rateLimited || summary.rateLimited ? "rate-limit" : "budget";
          summary.pending.push({ findingId: f.findingId, mirrorRepo: mirror.mirror_repo, reason });
          report.pendingCount++;
          report.pendingIds.push(f.findingId);
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "pending",
            severity: f.severity,
            misalignment: f.misalignment,
          });
          continue;
        }

        if (opts.dryRun) {
          summary.published.push({
            findingId: f.findingId,
            mirrorRepo: mirror.mirror_repo,
            kind: target.kind,
            number: 0,
            url: `https://github.com/${mirror.mirror_repo}/issues/0`,
          });
          newCreatedInMirror++;
          newCreatedTotal++;
          report.publishedCount++;
          report.syncedOpen++;
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "synced",
            kind: target.kind,
            githubNumber: 0,
            githubUrl: `https://github.com/${mirror.mirror_repo}/issues/0`,
            severity: f.severity,
            misalignment: f.misalignment,
          });
          continue;
        }

        try {
          const created =
            target.kind === "issue"
              ? await deps.github.openIssue(mirror.mirror_repo, rendered.title, rendered.body, desiredTaxonomyLabels)
              : await deps.github.openPullRequest({
                  mirrorRepo: mirror.mirror_repo,
                  title: rendered.title,
                  body: rendered.body,
                  headBranch: target.branch!,
                  draft: target.kind === "draft-pr",
                  labels: desiredTaxonomyLabels,
                });

          await notifyApiPublished(opts, deps, {
            finding_id: f.findingId,
            mirror_key: mirror.key,
            mirror_repo: mirror.mirror_repo,
            kind: target.kind,
            github_number: created.number,
            github_url: created.url,
            branch: target.branch,
            pinned_commit: synced.syncedCommit,
          });

          summary.published.push({
            findingId: f.findingId,
            mirrorRepo: mirror.mirror_repo,
            kind: target.kind,
            number: created.number,
            url: created.url,
          });
          newCreatedInMirror++;
          newCreatedTotal++;
          report.publishedCount++;
          report.syncedOpen++;
          report.findingRecords.push({
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "synced",
            kind: target.kind,
            githubNumber: created.number,
            githubUrl: created.url,
            severity: f.severity,
            misalignment: f.misalignment,
          });

          if (writeDelayMs > 0) await sleep(writeDelayMs);
        } catch (err) {
          if (isRateLimitError(err)) {
            report.rateLimited = true;
            summary.rateLimited = true;
            summary.pending.push({ findingId: f.findingId, mirrorRepo: mirror.mirror_repo, reason: "rate-limit" });
            report.pendingCount++;
            report.pendingIds.push(f.findingId);
            report.findingRecords.push({
              findingId: f.findingId,
              mirrorKey: mirror.key,
              mirrorRepo: mirror.mirror_repo,
              pinKey: f.pinKey,
              status: "pending",
              severity: f.severity,
              misalignment: f.misalignment,
            });
            continue;
          }
          throw err;
        }
      }
    } catch (err) {
      if (!opts.continueOnMirrorError) throw err;
      const message = err instanceof Error ? err.message : String(err);
      report.error = message;
      report.pendingCount = matching.length;
      report.pendingIds = matching.map((f) => f.findingId);
      summary.errors.push({ mirrorKey: mirror.key, mirrorRepo: mirror.mirror_repo, message });
    }

    summary.mirrorReports.push(report);
  }

  return summary;
}

export type { MirrorEntryConfig };
