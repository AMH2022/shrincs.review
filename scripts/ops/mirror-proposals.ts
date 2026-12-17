#!/usr/bin/env bun
/**
 * End-to-end curated mirror proposal & Draft PR consolidation runner (`scripts/ops/mirror-proposals.ts`).
 *
 * Implements the full `Rob1Ham/shrincs-bip` workflow automatically for any mirror in `config/mirrors.yaml`:
 *  1. Strictly screens live `accepted` findings (`findingBelongsToMirror()`), skipping findings already covered
 *     by an open curated Draft PR or grouped Decision Issue.
 *  2. Runs Bedrock 3-bucket consolidation triage (`draft_pr` | `decision_issue` | `dossier_only`).
 *  3. Synthesizes minimal patches in a zero-secret disposable sandbox, runs the repo's real `test_command`,
 *     gates via ADR 0048 `checkPatchCandidate()` + Protocol F5 `lintMirrorText()`, and runs a 3-way combined
 *     compatibility check across verified proposals.
 *  4. Pushes `proposal/<slug>` branches, opens color-labeled Draft PRs and grouped Decision Issues, consolidates
 *     (closes with backlink) superseded raw 1-to-1 issues, publishes the `review-dossier` branch (`review/README.md`,
 *     `review/decisions.md`, `review/screening.tsv`, `review/validation.md`), and updates DynamoDB tracking.
 *
 * Usage:
 *   bun scripts/ops/mirror-proposals.ts --only ext-bdk-hashcover [--max-prs 8] [--max-decisions 5] [--dry-run]
 *   bun scripts/ops/mirror-proposals.ts --all [--max-prs 6] [--consolidate]
 */
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { signInternal } from "../../checker/src/internal-hmac.ts";
import { MIRROR_LABELS, extractMirrorFindingIds, lintMirrorText, mirrorLabelsForFinding } from "../../checker/src/mirror-docs.ts";
import { loadMirrorsConfig, type MirrorEntryConfig } from "../../checker/src/mirrors.ts";
import { makeBedrockConverseComplete } from "../../infra/lambdas/mirror-sync/bedrock.ts";
import { makeDefaultAwsDdbStateClient } from "../../infra/lambdas/mirror-sync/ddb.ts";
import {
  renderCuratedDraftPrBody,
  renderGroupedDecisionIssue,
  renderReviewDossierFiles,
  type PublishedDecisionLink,
  type PublishedPrLink,
} from "../../infra/mirror-patcher/src/render-proposal.ts";
import {
  buildZeroSecretSandboxEnv,
  checkCombinedCompatibility,
  synthesizeAndVerifyProposal,
  verifyBaselineTestCommand,
} from "../../infra/mirror-patcher/src/sandbox.ts";
import { enrichFindingsWithPaths, runMirrorTriage } from "../../infra/mirror-patcher/src/triage.ts";
import type { ProposalPlan, ScreenedFindingEntry, TriageBucket, VerifiedProposal } from "../../infra/mirror-patcher/src/types.ts";
import {
  collectAcceptedFindingsFromSnapshot,
  loadActivePins,
  type PublicSnapshotData,
} from "../../infra/mirror-worker/src/runtime.ts";
import { persistMirrorSyncState } from "../../infra/mirror-worker/src/state.ts";
import type { MirrorRunReport, MirrorSyncSummary } from "../../infra/mirror-worker/src/sync.ts";

const DEFAULT_REGION = process.env.AWS_REGION ?? "us-east-1";
const DEFAULT_SITE_ORIGIN = process.env.SITE_ORIGIN ?? "https://shrincs.review";
const DEFAULT_API_BASE = process.env.TASK_API_BASE ?? "https://shrincs.review";
const DEFAULT_BROKER_FN = process.env.BROKER_FUNCTION_NAME ?? "shrincs-review-broker-mirror";
const DEFAULT_STATE_TABLE = process.env.STATE_TABLE ?? "shrincs-review-mirror-state";
const DEFAULT_HMAC_SECRET_ID = process.env.INTERNAL_HMAC_SECRET_ARN ?? "shrincs-review/internal-hmac";
const DEFAULT_MIRROR_BOT_LOGINS = ["shrincs-mirror-bot[bot]"] as const;

const HARDENED_GIT_ARGS = [
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.symlinks=false",
  "-c",
  "core.quotePath=false",
] as const;

export function resolveMirrorCacheBase(env: NodeJS.ProcessEnv = process.env): string {
  const xdg = env.XDG_CACHE_HOME?.trim();
  const base = xdg ? join(xdg, "shrincs-mirror") : join(homedir(), ".cache", "shrincs-mirror");
  mkdirSync(base, { recursive: true, mode: 0o700 });
  chmodSync(base, 0o700);
  return base;
}

function resolveCacheRoot(): string {
  const root = process.env.MIRROR_CACHE_ROOT?.trim() || join(resolveMirrorCacheBase(), "caches");
  mkdirSync(root, { recursive: true, mode: 0o700 });
  chmodSync(root, 0o700);
  return root;
}

export function gitHubAuthEnv(token: string): Record<string, string> {
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`,
  };
}

interface CliArgs {
  repoRoot: string;
  only?: string[];
  all: boolean;
  maxPrsPerMirror: number;
  maxDecisionsPerMirror: number;
  modelId: string;
  consolidate: boolean;
  skipDossier: boolean;
  triageOnly: boolean;
  verifyToolchains: boolean;
  skipPreflight: boolean;
  includeReviewNeeded: boolean;
  dryRun: boolean;
  testTimeoutSec: number;
}

function parseArgs(argv: string[]): CliArgs {
  const out: CliArgs = {
    repoRoot: resolve(import.meta.dirname, "..", ".."),
    all: false,
    maxPrsPerMirror: 8,
    maxDecisionsPerMirror: 5,
    modelId: process.env.MIRROR_PROPOSAL_MODEL ?? "us.anthropic.claude-sonnet-5-5",
    consolidate: true,
    skipDossier: false,
    triageOnly: false,
    verifyToolchains: false,
    skipPreflight: false,
    includeReviewNeeded: false,
    dryRun: false,
    testTimeoutSec: 300,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = (): string => {
      const v = argv[++i];
      if (!v) throw new Error(`${a} requires a value`);
      return v;
    };
    switch (a) {
      case "--repo-root": out.repoRoot = resolve(val()); break;
      case "--only": out.only = val().split(",").map((s) => s.trim()).filter(Boolean); break;
      case "--all": out.all = true; break;
      case "--max-prs": out.maxPrsPerMirror = Number.parseInt(val(), 10); break;
      case "--max-decisions": out.maxDecisionsPerMirror = Number.parseInt(val(), 10); break;
      case "--model": out.modelId = val(); break;
      case "--no-consolidate": out.consolidate = false; break;
      case "--consolidate": out.consolidate = true; break;
      case "--skip-dossier": out.skipDossier = true; break;
      case "--triage-only": out.triageOnly = true; break;
      case "--verify-toolchains": out.verifyToolchains = true; break;
      case "--skip-preflight": out.skipPreflight = true; break;
      case "--include-review-needed": out.includeReviewNeeded = true; break;
      case "--dry-run": out.dryRun = true; break;
      case "--test-timeout": out.testTimeoutSec = Number.parseInt(val(), 10); break;
      default: throw new Error(`Unknown flag: ${a}`);
    }
  }
  return out;
}

const tokenCache = new Map<string, string>();
function getMirrorToken(mirrorRepo: string): string {
  const hit = tokenCache.get(mirrorRepo);
  if (hit) return hit;
  const shmBase = existsSync("/dev/shm") ? "/dev/shm" : tmpdir();
  const secretDir = mkdtempSync(join(shmBase, "shrincs-prop-broker-"));
  chmodSync(secretDir, 0o700);
  const p = join(secretDir, "response.json");
  try {
    execFileSync(
      "aws",
      [
        "lambda",
        "invoke",
        "--region",
        DEFAULT_REGION,
        "--function-name",
        DEFAULT_BROKER_FN,
        "--cli-binary-format",
        "raw-in-base64-out",
        "--payload",
        JSON.stringify({ action: "token", repo: mirrorRepo }),
        p,
      ],
      { stdio: "ignore" },
    );
    const parsed = JSON.parse(readFileSync(p, "utf8")) as { token?: string; errorMessage?: string };
    if (!parsed.token) throw new Error(`Broker minted no token for ${mirrorRepo}: ${parsed.errorMessage ?? "unknown"}`);
    tokenCache.set(mirrorRepo, parsed.token);
    return parsed.token;
  } finally {
    rmSync(secretDir, { recursive: true, force: true });
  }
}

function getInternalHmacSecret(): string {
  return execFileSync(
    "aws",
    [
      "secretsmanager",
      "get-secret-value",
      "--region",
      DEFAULT_REGION,
      "--secret-id",
      DEFAULT_HMAC_SECRET_ID,
      "--query",
      "SecretString",
      "--output",
      "text",
    ],
    { encoding: "utf8" },
  ).trim();
}

async function ghApi<T>(mirrorRepo: string, method: string, path: string, body?: unknown): Promise<T> {
  const tok = getMirrorToken(mirrorRepo);
  const res = await fetch(`https://api.github.com${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${tok}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "shrincs-mirror-proposals",
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  if (!res.ok) {
    throw new Error(`GitHub ${method} ${path} failed (${res.status}): ${(await res.text()).slice(0, 300)}`);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

async function ensureMirrorLabels(mirrorRepo: string): Promise<void> {
  const existing = await ghApi<Array<{ name: string; color?: string; description?: string | null }>>(
    mirrorRepo,
    "GET",
    `/repos/${mirrorRepo}/labels?per_page=100`,
  );
  const byLower = new Map(existing.map((l) => [l.name.toLowerCase(), l]));
  for (const l of MIRROR_LABELS) {
    const cur = byLower.get(l.name.toLowerCase());
    if (!cur) {
      await ghApi(mirrorRepo, "POST", `/repos/${mirrorRepo}/labels`, { name: l.name, color: l.color, description: l.description });
    } else if (cur.color?.toLowerCase() !== l.color.toLowerCase() || (cur.description ?? "") !== l.description) {
      await ghApi(mirrorRepo, "PATCH", `/repos/${mirrorRepo}/labels/${encodeURIComponent(cur.name)}`, {
        new_name: l.name,
        color: l.color,
        description: l.description,
      });
    }
  }
}

export interface MirrorGitHubItem {
  number: number;
  title: string;
  state: "open" | "closed";
  html_url: string;
  body: string;
  isPr: boolean;
  labels: string[];
  findingIds: string[];
  proposalSlug: string | null;
}

export interface RawMirrorIssueItem {
  number: number;
  title: string;
  state: "open" | "closed";
  html_url: string;
  body?: string;
  user?: { login?: string } | null;
  pull_request?: unknown;
  head?: { repo?: { full_name?: string } | null } | null;
  labels?: Array<{ name?: string } | string>;
}

export interface RawMirrorPullItem {
  number: number;
  user?: { login?: string } | null;
  head?: { repo?: { full_name?: string } | null } | null;
}

/**
 * SEC-13: Filter mirror issues/PRs strictly to items authored by the mirror bot
 * (`shrincs-mirror-bot[bot]` by default) and, for PRs, originating from `mirrorRepo` itself.
 */
export function filterTrustedOpenMirrorItems(
  mirrorRepo: string,
  issues: readonly RawMirrorIssueItem[],
  pullsByNumber?: ReadonlyMap<number, RawMirrorPullItem>,
  botLogins: readonly string[] = DEFAULT_MIRROR_BOT_LOGINS,
): MirrorGitHubItem[] {
  const allowedBots = new Set(botLogins.map((b) => b.trim().toLowerCase()));
  const expectedRepo = mirrorRepo.trim().toLowerCase();
  const out: MirrorGitHubItem[] = [];

  for (const i of issues) {
    const author = i.user?.login?.trim().toLowerCase() ?? "";
    if (!author || !allowedBots.has(author)) continue;

    const isPr = Boolean(i.pull_request);
    if (isPr) {
      const prMeta = pullsByNumber?.get(i.number);
      const headRepo = i.head?.repo?.full_name ?? prMeta?.head?.repo?.full_name ?? "";
      if (!headRepo || headRepo.trim().toLowerCase() !== expectedRepo) continue;
      if (prMeta) {
        const prAuthor = prMeta.user?.login?.trim().toLowerCase() ?? "";
        if (!prAuthor || !allowedBots.has(prAuthor)) continue;
      }
    }

    const body = i.body ?? "";
    const findingIds = extractMirrorFindingIds(body);
    const slugMatch = /<!--\s*shrincs-proposal-slug:\s*([^\s]+)\s*-->/i.exec(body);
    const labels = (i.labels ?? []).map((l) => (typeof l === "string" ? l : l.name ?? "")).filter(Boolean);
    out.push({
      number: i.number,
      title: i.title,
      state: i.state,
      html_url: i.html_url,
      body,
      isPr,
      labels,
      findingIds,
      proposalSlug: slugMatch ? slugMatch[1]! : null,
    });
  }
  return out;
}

async function listOpenMirrorItems(mirrorRepo: string): Promise<MirrorGitHubItem[]> {
  const rawIssues: RawMirrorIssueItem[] = [];
  for (let page = 1; page <= 20; page++) {
    const batch = await ghApi<RawMirrorIssueItem[]>(
      mirrorRepo,
      "GET",
      `/repos/${mirrorRepo}/issues?state=open&per_page=100&page=${page}`,
    );
    rawIssues.push(...batch);
    if (batch.length < 100) break;
  }

  const botLogins = process.env.MIRROR_BOT_LOGINS
    ? process.env.MIRROR_BOT_LOGINS.split(",").map((s) => s.trim()).filter(Boolean)
    : DEFAULT_MIRROR_BOT_LOGINS;
  const allowedBots = new Set(botLogins.map((b) => b.toLowerCase()));
  const needsPullMetadata = rawIssues.some(
    (i) => Boolean(i.pull_request) && allowedBots.has(i.user?.login?.trim().toLowerCase() ?? "") && !i.head?.repo?.full_name,
  );
  const pullsByNumber = new Map<number, RawMirrorPullItem>();
  if (needsPullMetadata) {
    for (let page = 1; page <= 20; page++) {
      const batch = await ghApi<RawMirrorPullItem[]>(
        mirrorRepo,
        "GET",
        `/repos/${mirrorRepo}/pulls?state=open&per_page=100&page=${page}`,
      );
      for (const pr of batch) pullsByNumber.set(pr.number, pr);
      if (batch.length < 100) break;
    }
  }

  return filterTrustedOpenMirrorItems(mirrorRepo, rawIssues, pullsByNumber, botLogins);
}

async function fetchExistingScreeningRows(mirrorRepo: string): Promise<ScreenedFindingEntry[]> {
  const out: ScreenedFindingEntry[] = [];
  try {
    const file = await ghApi<{ content?: string }>(
      mirrorRepo,
      "GET",
      `/repos/${mirrorRepo}/contents/review/screening.tsv?ref=review-dossier`,
    );
    const tsv = Buffer.from(file.content ?? "", "base64").toString("utf8");
    for (const line of tsv.split(/\r?\n/).slice(1)) {
      const cols = line.split("\t");
      const fid = cols[0]?.trim().toUpperCase();
      const bucket = cols[3]?.trim() as TriageBucket | undefined;
      if (!fid || (bucket !== "draft_pr" && bucket !== "decision_issue" && bucket !== "dossier_only")) continue;
      out.push({
        findingId: fid,
        severity: cols[1]?.trim() || "informational",
        findingType: cols[2]?.trim() || "doc-issue",
        bucket,
        proposalSlug: cols[4]?.trim() || null,
        reason: cols[5]?.trim() || "",
      });
    }
  } catch {
    // review-dossier branch may not exist yet
  }
  return out;
}

async function notifyApiPublished(
  internalHmacSecret: string,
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
  for (let attempt = 0; attempt < 3; attempt++) {
    const ts = String(Math.floor(Date.now() / 1000));
    const delivery = `mirror-prop-${entry.finding_id}-${entry.mirror_key}-${entry.github_number}-${payload.state}`;
    const headers = signInternal(internalHmacSecret, ts, delivery, body, { method: "POST", pathWithQuery: path });
    const res = await fetch(`${DEFAULT_API_BASE.replace(/\/$/, "")}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body,
    });
    if (res.ok) return;
    if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < 2) {
      await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
      continue;
    }
    console.warn(`[mirror-proposals] WARN POST /internal/events for ${entry.finding_id} returned ${res.status}`);
    return;
  }
}

function runGit(args: string[], cwd: string, input?: string, extraEnv?: Record<string, string>): string {
  const env = {
    ...buildZeroSecretSandboxEnv(),
    GIT_AUTHOR_NAME: "shrincs-mirror-bot",
    GIT_AUTHOR_EMAIL: "ops+mirror@shrincs.review",
    GIT_COMMITTER_NAME: "shrincs-mirror-bot",
    GIT_COMMITTER_EMAIL: "ops+mirror@shrincs.review",
    ...(extraEnv ?? {}),
  };
  const r = spawnSync("git", [...HARDENED_GIT_ARGS, ...args], { cwd, input, encoding: "utf8", maxBuffer: 10 * 1024 * 1024, env });
  if (r.status !== 0) {
    const cleanErr = (r.stderr || r.stdout || "")
      .replace(/x-access-token:[^@]+@/g, "x-access-token:***@")
      .replace(/AUTHORIZATION:\s*basic\s+\S+/gi, "AUTHORIZATION: basic ***");
    throw new Error(`git ${args[0]} failed: ${cleanErr.slice(0, 400)}`);
  }
  return (r.stdout ?? "").trim();
}

function prepareMirrorClone(mirrorRepo: string): string {
  const root = join(resolveMirrorCacheBase(), "clones");
  mkdirSync(root, { recursive: true, mode: 0o700 });
  chmodSync(root, 0o700);
  const dir = join(root, mirrorRepo.split("/")[1]!);
  const url = `https://github.com/${mirrorRepo}.git`;
  if (!existsSync(join(dir, ".git"))) {
    rmSync(dir, { recursive: true, force: true });
    runGit(["clone", "--quiet", "--depth=1", "--branch", "main", url, dir], root);
  } else {
    runGit(["fetch", "--quiet", "--depth=1", "origin", "main"], dir);
    runGit(["checkout", "--quiet", "-B", "main", "origin/main"], dir);
    runGit(["clean", "--quiet", "-fd"], dir);
  }
  return dir;
}

function pushProposalBranch(mirrorRepo: string, mirrorCloneDir: string, verified: VerifiedProposal): void {
  const scratch = mkdtempSync(join(tmpdir(), "shrincs-push-"));
  chmodSync(scratch, 0o700);
  try {
    runGit(["clone", "--quiet", "--no-hardlinks", mirrorCloneDir, scratch], tmpdir());
    runGit(["checkout", "--quiet", "-B", verified.branch, "main"], scratch);
    runGit(["apply", "-"], scratch, verified.unifiedDiff);
    runGit(["add", "-A"], scratch);
    runGit(["commit", "--quiet", "-m", verified.commitMessage], scratch);
    const tok = getMirrorToken(mirrorRepo);
    const dstUrl = `https://github.com/${mirrorRepo}.git`;
    runGit(["push", "--quiet", "-f", dstUrl, `HEAD:refs/heads/${verified.branch}`], scratch, undefined, gitHubAuthEnv(tok));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function pushDossierBranch(mirrorRepo: string, mirrorCloneDir: string, files: Record<string, string>): void {
  const scratch = mkdtempSync(join(tmpdir(), "shrincs-dossier-"));
  chmodSync(scratch, 0o700);
  try {
    runGit(["clone", "--quiet", "--no-hardlinks", mirrorCloneDir, scratch], tmpdir());
    runGit(["checkout", "--quiet", "-B", "review-dossier", "main"], scratch);
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(scratch, rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, content, "utf8");
    }
    runGit(["add", "review"], scratch);
    runGit(["commit", "--quiet", "-m", "Update review-dossier screening index, decisions, and validation"], scratch);
    const tok = getMirrorToken(mirrorRepo);
    const dstUrl = `https://github.com/${mirrorRepo}.git`;
    runGit(["push", "--quiet", "-f", dstUrl, "HEAD:refs/heads/review-dossier"], scratch, undefined, gitHubAuthEnv(tok));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function processMirror(opts: {
  args: CliArgs;
  mirror: MirrorEntryConfig;
  pinnedCommit: string;
  allMirrorFindings: ReturnType<typeof collectAcceptedFindingsFromSnapshot>;
  llmComplete: ReturnType<typeof makeBedrockConverseComplete>;
  internalHmacSecret: string;
}): Promise<{ report: MirrorRunReport; prsOpened: number; decisionsOpened: number; consolidatedClosed: number }> {
  const { args, mirror, pinnedCommit, allMirrorFindings, llmComplete, internalHmacSecret } = opts;
  const enrichedAll = enrichFindingsWithPaths(args.repoRoot, allMirrorFindings, mirror.key);
  const enrichedById = new Map(enrichedAll.map((f) => [f.findingId, f]));

  const reviewNeededCount = enrichedAll.filter((f) => f.reviewNeeded).length;
  console.log(
    `\n=== [${mirror.key}] ${mirror.mirror_repo} (${enrichedAll.length} clean findings${reviewNeededCount > 0 ? `, incl. ${reviewNeededCount} review-needed` : ""}) ===`,
  );
  if (!args.dryRun) await ensureMirrorLabels(mirror.mirror_repo);

  const openItems = await listOpenMirrorItems(mirror.mirror_repo);
  const curatedCoveredIds = new Set<string>();
  const existingSlugs = new Set<string>();
  const existingPrs: PublishedPrLink[] = [];
  const existingDecisions: PublishedDecisionLink[] = [];
  const rawIssuesByFindingId = new Map<string, MirrorGitHubItem>();

  for (const item of openItems) {
    if (item.proposalSlug) existingSlugs.add(item.proposalSlug.replace(/^(?:proposal|decision)\//, ""));
    const isCuratedDecision = !item.isPr && (item.labels.includes("type: design-decision") || item.proposalSlug?.startsWith("decision/"));
    if (item.isPr) {
      for (const id of item.findingIds) curatedCoveredIds.add(id);
      existingPrs.push({
        slug: item.proposalSlug?.replace(/^proposal\//, "") ?? `pr-${item.number}`,
        branch: item.proposalSlug ?? `pr-${item.number}`,
        number: item.number,
        url: item.html_url,
        title: item.title,
        severity: item.labels.find((l) => l.startsWith("severity: "))?.replace(/^severity:\s*/, "") ?? "informational",
        findingIds: item.findingIds,
        testSummary: "Verified on existing proposal branch",
      });
    } else if (isCuratedDecision) {
      for (const id of item.findingIds) curatedCoveredIds.add(id);
      existingDecisions.push({
        slug: item.proposalSlug?.replace(/^decision\//, "") ?? `decision-${item.number}`,
        number: item.number,
        url: item.html_url,
        title: item.title,
        question: item.title,
        severity: item.labels.find((l) => l.startsWith("severity: "))?.replace(/^severity:\s*/, "") ?? "informational",
        findingIds: item.findingIds,
      });
    } else if (item.findingIds.length === 1) {
      rawIssuesByFindingId.set(item.findingIds[0]!, item);
    }
  }

  const priorScreened = await fetchExistingScreeningRows(mirror.mirror_repo);
  const dossierOnlyIds = new Set(priorScreened.filter((r) => r.bucket === "dossier_only").map((r) => r.findingId));
  const dossierUrl = `https://github.com/${mirror.mirror_repo}/tree/review-dossier/review`;
  const supersededByTarget = new Map<string, { kind: "pr" | "decision" | "dossier"; number?: number; url: string; slug: string }>();
  for (const pr of existingPrs) {
    for (const fid of pr.findingIds) {
      supersededByTarget.set(fid, { kind: "pr", number: pr.number, url: pr.url, slug: pr.branch });
    }
  }
  for (const dec of existingDecisions) {
    for (const fid of dec.findingIds) {
      if (!supersededByTarget.has(fid)) {
        supersededByTarget.set(fid, { kind: "decision", number: dec.number, url: dec.url, slug: `decision/${dec.slug}` });
      }
    }
  }
  for (const fid of dossierOnlyIds) {
    if (!supersededByTarget.has(fid)) {
      supersededByTarget.set(fid, { kind: "dossier", url: dossierUrl, slug: "review-dossier" });
    }
  }

  const unscreened = enrichedAll.filter((f) => !curatedCoveredIds.has(f.findingId) && !dossierOnlyIds.has(f.findingId));
  console.log(
    `[${mirror.key}] already covered by curated PRs/Decisions: ${curatedCoveredIds.size} (${existingPrs.length} PRs, ${existingDecisions.length} decisions), dossier_only: ${dossierOnlyIds.size}; unscreened: ${unscreened.length}; legacy raw 1:1 issues: ${rawIssuesByFindingId.size}`,
  );

  if (unscreened.length === 0) {
    let consolidatedClosed = 0;
    if (args.consolidate && !args.dryRun && rawIssuesByFindingId.size > 0) {
      for (const [fid, rawIssue] of rawIssuesByFindingId) {
        const target = supersededByTarget.get(fid);
        if (!target) continue;
        const note =
          target.kind === "pr"
            ? `Consolidated into verified Draft PR #${target.number} (\`${target.slug}\`): ${target.url}`
            : target.kind === "decision"
              ? `Consolidated into grouped Design-Decision Issue #${target.number}: ${target.url}`
              : `Recorded in the consolidated review dossier (\`review-dossier\` branch): ${target.url}`;
        await ghApi(mirror.mirror_repo, "POST", `/repos/${mirror.mirror_repo}/issues/${rawIssue.number}/comments`, { body: note });
        await ghApi(mirror.mirror_repo, "PATCH", `/repos/${mirror.mirror_repo}/issues/${rawIssue.number}`, {
          state: "closed",
          state_reason: "completed",
        });
        consolidatedClosed++;
        await new Promise((r) => setTimeout(r, 250));
      }
      if (consolidatedClosed > 0) {
        console.log(`[${mirror.key}] consolidated & closed ${consolidatedClosed} superseded raw 1:1 issues`);
      }
    }
    return {
      prsOpened: 0,
      decisionsOpened: 0,
      consolidatedClosed,
      report: {
        mirrorKey: mirror.key,
        mirrorRepo: mirror.mirror_repo,
        sourceRepo: mirror.source_repo,
        pinKeys: [mirror.pin_key, ...(mirror.extra_pin_keys ?? [])],
        pinnedCommit,
        baseBranchUpdated: false,
        totalAccepted: enrichedAll.length,
        syncedOpen: curatedCoveredIds.size,
        publishedCount: 0,
        reconciledClosedCount: consolidatedClosed,
        reconciledReopenedCount: 0,
        reconciledUpdatedCount: 0,
        pendingCount: 0,
        pendingIds: [],
        blockedByLintCount: 0,
        blockedByLint: [],
        findingRecords: enrichedAll.map((f) => {
          const t = supersededByTarget.get(f.findingId);
          return {
            findingId: f.findingId,
            mirrorKey: mirror.key,
            mirrorRepo: mirror.mirror_repo,
            pinKey: f.pinKey,
            status: "synced" as const,
            kind: t?.kind === "pr" ? ("fix-pr" as const) : ("issue" as const),
            githubNumber: t?.number,
            githubUrl: t?.url,
            severity: f.severity,
          };
        }),
        rateLimited: false,
      },
    };
  }

  // Stage 1: 3-bucket consolidation triage via Bedrock
  console.log(`[${mirror.key}] running Bedrock 3-bucket triage (${args.modelId}) on ${unscreened.length} findings...`);
  const manifest = await runMirrorTriage({
    mirror,
    pinnedCommit,
    findings: unscreened,
    llmComplete,
    existingSlugs,
  });

  const prPlans = manifest.proposals.filter((p) => p.bucket === "draft_pr");
  const decisionPlans = manifest.proposals.filter((p) => p.bucket === "decision_issue");
  const dossierPlans = manifest.proposals.filter((p) => p.bucket === "dossier_only");
  console.log(
    `[${mirror.key}] triage complete: ${prPlans.length} draft_pr plans, ${decisionPlans.length} decision_issue plans, ${dossierPlans.length} dossier_only groups`,
  );

  if (args.triageOnly) {
    console.log(JSON.stringify(manifest, null, 2));
    return {
      prsOpened: 0,
      decisionsOpened: 0,
      consolidatedClosed: 0,
      report: {
        mirrorKey: mirror.key,
        mirrorRepo: mirror.mirror_repo,
        sourceRepo: mirror.source_repo,
        pinKeys: [mirror.pin_key, ...(mirror.extra_pin_keys ?? [])],
        pinnedCommit,
        baseBranchUpdated: false,
        totalAccepted: enrichedAll.length,
        syncedOpen: curatedCoveredIds.size,
        publishedCount: 0,
        reconciledClosedCount: 0,
        reconciledReopenedCount: 0,
        reconciledUpdatedCount: 0,
        pendingCount: unscreened.length,
        pendingIds: unscreened.map((f) => f.findingId),
        blockedByLintCount: 0,
        blockedByLint: [],
        findingRecords: [],
        rateLimited: false,
      },
    };
  }

  // Stage 2: Sandboxed patch synthesis & real test execution for Draft PR plans
  const mirrorCloneDir = prepareMirrorClone(mirror.mirror_repo);
  const cacheDir = join(resolveCacheRoot(), mirror.key);
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  chmodSync(cacheDir, 0o700);
  const testCommand = mirror.patch_writer?.test_command ?? "true";
  const docsTestCommand = mirror.patch_writer?.docs_test_command;
  const effectiveTimeoutSec = mirror.patch_writer?.test_timeout_sec ?? args.testTimeoutSec;
  const maxFiles = mirror.patch_writer?.max_files ?? 12;
  const maxChangedLines = mirror.patch_writer?.max_changed_lines ?? 400;

  const verifiedProposals: VerifiedProposal[] = [];
  const fallbackDecisionPlans: ProposalPlan[] = [];
  const selectedPrPlans = prPlans.slice(0, args.maxPrsPerMirror);

  // Systemic baseline preflight: verify `test_command` compiles & passes on unmodified pinned `main` once per pinned commit.
  if (selectedPrPlans.length > 0 && !args.skipPreflight && !args.dryRun && testCommand !== "true") {
    const stampPath = join(cacheDir, `baseline-ok-${pinnedCommit.slice(0, 12)}.stamp`);
    if (!existsSync(stampPath)) {
      console.log(`[${mirror.key}] running baseline toolchain preflight on pinned main (${pinnedCommit.slice(0, 12)})...`);
      const pre = verifyBaselineTestCommand({
        mirrorCloneDir,
        testCommand,
        cacheDir,
        timeoutMs: effectiveTimeoutSec * 1000,
      });
      if (!pre.passed) {
        throw new Error(
          `Baseline preflight failed for ${mirror.key} (\`${testCommand}\`, exit ${pre.exitCode}) — fix the repo's test_command or host toolchain before synthesizing PRs:\n${pre.output.slice(-800)}`,
        );
      }
      writeFileSync(stampPath, `${new Date().toISOString()} exit=0 durationMs=${pre.durationMs}\n`, "utf8");
      console.log(`[${mirror.key}] baseline preflight PASSED in ${(pre.durationMs / 1000).toFixed(1)}s`);
    }
  }

  for (const plan of selectedPrPlans) {
    const planFindings = plan.findingIds.map((id) => enrichedById.get(id)!).filter(Boolean);
    console.log(`[${mirror.key}] synthesizing & testing proposal/${plan.slug} (${plan.findingIds.join(", ")})...`);
    const res = await synthesizeAndVerifyProposal({
      sourceRepo: mirror.source_repo,
      mirrorRepo: mirror.mirror_repo,
      pinnedCommit,
      mirrorCloneDir,
      plan,
      findings: planFindings,
      testCommand,
      docsTestCommand,
      cacheDir,
      limits: { maxFiles, maxChangedLines },
      llmComplete,
      testTimeoutMs: effectiveTimeoutSec * 1000,
      renderPrBody: (rArgs) =>
        renderCuratedDraftPrBody({
          siteOrigin: DEFAULT_SITE_ORIGIN,
          mirrorRepo: mirror.mirror_repo,
          sourceRepo: mirror.source_repo,
          pinnedCommit,
          ...rArgs,
        }),
    });
    if (res.ok) {
      verifiedProposals.push(res.verified);
      console.log(
        `  PASS proposal/${plan.slug} (+${res.verified.addedLines}/-${res.verified.removedLines} across ${res.verified.filesChanged.length} files)`,
      );
    } else {
      console.log(`  FALLBACK proposal/${plan.slug} -> decision_issue (${res.reason.slice(0, 180)})`);
      fallbackDecisionPlans.push({
        ...plan,
        bucket: "decision_issue",
        rationale: `${plan.rationale} (Automated sandbox verification did not produce a green self-contained diff yet; opened as a grouped issue for maintainer direction.)`,
      });
    }
  }

  // 3-way combined compatibility check across newly verified proposals
  const combinedCheck = checkCombinedCompatibility(mirrorCloneDir, verifiedProposals);
  console.log(`[${mirror.key}] combined 3-way check: ${combinedCheck.detail}`);

  // Stage 3: Publish verified Draft PRs & grouped Decision Issues + consolidate superseded raw issues
  const newlyPublishedPrs: PublishedPrLink[] = [];
  const newlyPublishedDecisions: PublishedDecisionLink[] = [];

  for (const v of verifiedProposals) {
    const planFindings = v.plan.findingIds.map((id) => enrichedById.get(id)!).filter(Boolean);
    const prBody = renderCuratedDraftPrBody({
      siteOrigin: DEFAULT_SITE_ORIGIN,
      mirrorRepo: mirror.mirror_repo,
      sourceRepo: mirror.source_repo,
      pinnedCommit,
      plan: v.plan,
      findings: planFindings,
      changeNotes: v.changeNotes,
      testCommand: v.testCommand,
      testSummary: v.testSummary,
    });
    const lint = lintMirrorText(`${v.plan.title}\n${prBody}`);
    if (lint.length > 0) {
      console.warn(`  SKIP PR proposal/${v.plan.slug} due to F5/jargon lint:`, lint.map((i) => i.rule));
      continue;
    }

    const labels = mirrorLabelsForFinding({
      severity: v.plan.severity,
      findingType: v.plan.findingType,
      kind: "fix-pr",
      reviewNeeded: planFindings.some((f) => f.reviewNeeded),
    });
    if (args.dryRun) {
      console.log(`  [dry-run] would push ${v.branch} and open Draft PR "${v.plan.title}" [${labels.join(", ")}]`);
      continue;
    }

    pushProposalBranch(mirror.mirror_repo, mirrorCloneDir, v);
    const created = await ghApi<{ number: number; html_url: string }>(mirror.mirror_repo, "POST", `/repos/${mirror.mirror_repo}/pulls`, {
      title: v.plan.title,
      body: prBody,
      head: v.branch,
      base: "main",
      draft: true,
    });
    await ghApi(mirror.mirror_repo, "POST", `/repos/${mirror.mirror_repo}/issues/${created.number}/labels`, { labels });
    console.log(`  OPENED Draft PR #${created.number} (${v.branch}) [${labels.join(", ")}]`);

    newlyPublishedPrs.push({
      slug: v.plan.slug,
      branch: v.branch,
      number: created.number,
      url: created.html_url,
      title: v.plan.title,
      severity: v.plan.severity,
      findingIds: v.plan.findingIds,
      testSummary: v.testSummary,
    });

    for (const fid of v.plan.findingIds) {
      curatedCoveredIds.add(fid);
      supersededByTarget.set(fid, { kind: "pr", number: created.number, url: created.html_url, slug: v.branch });
      await notifyApiPublished(internalHmacSecret, {
        finding_id: fid,
        mirror_key: mirror.key,
        mirror_repo: mirror.mirror_repo,
        kind: "fix-pr",
        github_number: created.number,
        github_url: created.html_url,
        branch: v.branch,
        pinned_commit: pinnedCommit,
      });
    }
    await new Promise((r) => setTimeout(r, 400));
  }

  const allDecisionPlans = [...decisionPlans, ...fallbackDecisionPlans].slice(0, args.maxDecisionsPerMirror);
  for (const plan of allDecisionPlans) {
    const planFindings = plan.findingIds.map((id) => enrichedById.get(id)!).filter(Boolean);
    const rendered = renderGroupedDecisionIssue({
      siteOrigin: DEFAULT_SITE_ORIGIN,
      sourceRepo: mirror.source_repo,
      pinnedCommit,
      plan,
      findings: planFindings,
    });
    if (args.dryRun) {
      console.log(`  [dry-run] would open grouped Decision Issue "${rendered.title}" [${rendered.labels.join(", ")}]`);
      continue;
    }
    const created = await ghApi<{ number: number; html_url: string }>(mirror.mirror_repo, "POST", `/repos/${mirror.mirror_repo}/issues`, {
      title: rendered.title,
      body: rendered.body,
      labels: rendered.labels,
    });
    console.log(`  OPENED Decision Issue #${created.number} (decision/${plan.slug}) [${rendered.labels.join(", ")}]`);

    newlyPublishedDecisions.push({
      slug: plan.slug,
      number: created.number,
      url: created.html_url,
      title: rendered.title,
      question: plan.question,
      severity: plan.severity,
      findingIds: plan.findingIds,
    });
    for (const fid of plan.findingIds) {
      curatedCoveredIds.add(fid);
      supersededByTarget.set(fid, { kind: "decision", number: created.number, url: created.html_url, slug: `decision/${plan.slug}` });
      await notifyApiPublished(internalHmacSecret, {
        finding_id: fid,
        mirror_key: mirror.key,
        mirror_repo: mirror.mirror_repo,
        kind: "issue",
        github_number: created.number,
        github_url: created.html_url,
        branch: null,
        pinned_commit: pinnedCommit,
      });
    }
    await new Promise((r) => setTimeout(r, 400));
  }

  // Mark dossier_only findings so any legacy raw 1:1 issue for them is also cleanly consolidated into the dossier.
  for (const plan of dossierPlans) {
    for (const fid of plan.findingIds) {
      if (!supersededByTarget.has(fid)) {
        supersededByTarget.set(fid, { kind: "dossier", url: dossierUrl, slug: "review-dossier" });
      }
    }
  }

  // Merge cumulative screening rows across passes so `review/screening.tsv` never drops prior `dossier_only` or PR/decision entries.
  const mergedScreenedById = new Map<string, ScreenedFindingEntry>();
  for (const row of priorScreened) mergedScreenedById.set(row.findingId, row);
  for (const pr of existingPrs) {
    for (const fid of pr.findingIds) {
      if (!mergedScreenedById.has(fid)) {
        const meta = enrichedById.get(fid);
        mergedScreenedById.set(fid, {
          findingId: fid,
          severity: meta?.severity ?? pr.severity,
          findingType: meta?.findingType ?? "spec-bug",
          bucket: "draft_pr",
          proposalSlug: pr.slug,
          reason: `Covered by Draft PR #${pr.number}`,
        });
      }
    }
  }
  for (const dec of existingDecisions) {
    for (const fid of dec.findingIds) {
      if (!mergedScreenedById.has(fid)) {
        const meta = enrichedById.get(fid);
        mergedScreenedById.set(fid, {
          findingId: fid,
          severity: meta?.severity ?? dec.severity,
          findingType: meta?.findingType ?? "spec-bug",
          bucket: "decision_issue",
          proposalSlug: dec.slug,
          reason: `Covered by Decision Issue #${dec.number}`,
        });
      }
    }
  }
  for (const row of manifest.screened) mergedScreenedById.set(row.findingId, row);
  const cumulativeManifest = {
    ...manifest,
    screened: [...mergedScreenedById.values()].sort((a, b) => a.findingId.localeCompare(b.findingId)),
  };

  // Stage 4a: Publish `review-dossier` branch (leaving `main` completely untouched!)
  if (!args.skipDossier && !args.dryRun) {
    const dossierFiles = renderReviewDossierFiles({
      siteOrigin: DEFAULT_SITE_ORIGIN,
      manifest: cumulativeManifest,
      publishedPrs: [...existingPrs, ...newlyPublishedPrs],
      publishedDecisions: [...existingDecisions, ...newlyPublishedDecisions],
      verifiedProposals,
      combinedCheck,
    });
    pushDossierBranch(mirror.mirror_repo, mirrorCloneDir, dossierFiles);
    console.log(`[${mirror.key}] updated review-dossier branch (${Object.keys(dossierFiles).length} files)`);
  }

  // Stage 4b: Consolidate superseded raw 1:1 issues cleanly with a 1-line link to the new PR / Decision Issue / Dossier
  let consolidatedClosed = 0;
  if (args.consolidate && !args.dryRun) {
    for (const [fid, rawIssue] of rawIssuesByFindingId) {
      const target = supersededByTarget.get(fid);
      if (!target) continue;
      const note =
        target.kind === "pr"
          ? `Consolidated into verified Draft PR #${target.number} (\`${target.slug}\`): ${target.url}`
          : target.kind === "decision"
            ? `Consolidated into grouped Design-Decision Issue #${target.number}: ${target.url}`
            : `Recorded in the consolidated review dossier (\`review-dossier\` branch): ${target.url}`;
      await ghApi(mirror.mirror_repo, "POST", `/repos/${mirror.mirror_repo}/issues/${rawIssue.number}/comments`, { body: note });
      await ghApi(mirror.mirror_repo, "PATCH", `/repos/${mirror.mirror_repo}/issues/${rawIssue.number}`, {
        state: "closed",
        state_reason: "completed",
      });
      consolidatedClosed++;
      await new Promise((r) => setTimeout(r, 250));
    }
    if (consolidatedClosed > 0) {
      console.log(`[${mirror.key}] consolidated & closed ${consolidatedClosed} superseded raw 1:1 issues`);
    }
  }

  const remainingPending = enrichedAll.filter((f) => !curatedCoveredIds.has(f.findingId) && !supersededByTarget.has(f.findingId));
  const report: MirrorRunReport = {
    mirrorKey: mirror.key,
    mirrorRepo: mirror.mirror_repo,
    sourceRepo: mirror.source_repo,
    pinKeys: [mirror.pin_key, ...(mirror.extra_pin_keys ?? [])],
    pinnedCommit,
    baseBranchUpdated: false,
    totalAccepted: enrichedAll.length,
    syncedOpen: curatedCoveredIds.size,
    publishedCount: newlyPublishedPrs.length + newlyPublishedDecisions.length,
    reconciledClosedCount: consolidatedClosed,
    reconciledReopenedCount: 0,
    reconciledUpdatedCount: 0,
    pendingCount: remainingPending.length,
    pendingIds: remainingPending.map((f) => f.findingId),
    blockedByLintCount: 0,
    blockedByLint: [],
    findingRecords: enrichedAll.map((f) => {
      const t = supersededByTarget.get(f.findingId);
      const isCovered = curatedCoveredIds.has(f.findingId);
      return {
        findingId: f.findingId,
        mirrorKey: mirror.key,
        mirrorRepo: mirror.mirror_repo,
        pinKey: f.pinKey,
        status: isCovered || t?.kind === "dossier" ? "synced" : "pending",
        kind: t?.kind === "pr" ? "fix-pr" : "issue",
        githubNumber: t?.number,
        githubUrl: t?.url,
        severity: f.severity,
      };
    }),
    rateLimited: false,
  };

  return {
    report,
    prsOpened: newlyPublishedPrs.length,
    decisionsOpened: newlyPublishedDecisions.length,
    consolidatedClosed,
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (!args.all && (!args.only || args.only.length === 0)) {
    throw new Error("Pass --only <key1,key2> or --all");
  }
  const cfg = loadMirrorsConfig(args.repoRoot);
  if (!cfg) throw new Error(`Missing config/mirrors.yaml in ${args.repoRoot}`);
  const pinsByKey = loadActivePins(args.repoRoot);
  const onlySet = args.only ? new Set(args.only) : null;

  if (args.verifyToolchains) {
    let failures = 0;
    for (const mirror of cfg.mirrors) {
      if (!mirror.enabled) continue;
      if (onlySet && !onlySet.has(mirror.key)) continue;
      const pin = pinsByKey.get(mirror.pin_key);
      if (!pin) continue;
      const testCommand = mirror.patch_writer?.test_command ?? "true";
      const timeoutSec = mirror.patch_writer?.test_timeout_sec ?? args.testTimeoutSec;
      const cloneDir = prepareMirrorClone(mirror.mirror_repo);
      const cacheDir = join(resolveCacheRoot(), mirror.key);
      mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
      chmodSync(cacheDir, 0o700);
      process.stdout.write(`[preflight] ${mirror.key} (${mirror.mirror_repo}) ... `);
      const res = verifyBaselineTestCommand({
        mirrorCloneDir: cloneDir,
        testCommand,
        cacheDir,
        timeoutMs: timeoutSec * 1000,
      });
      if (res.passed) {
        writeFileSync(
          join(cacheDir, `baseline-ok-${pin.commit.slice(0, 12)}.stamp`),
          `${new Date().toISOString()} exit=0 durationMs=${res.durationMs}\n`,
          "utf8",
        );
        console.log(`PASS (${(res.durationMs / 1000).toFixed(1)}s)`);
      } else {
        failures++;
        console.log(`FAIL (exit ${res.exitCode}, ${(res.durationMs / 1000).toFixed(1)}s)\n${res.output.slice(-600)}`);
      }
    }
    if (failures > 0) process.exit(1);
    return;
  }

  const snapUrl = `${DEFAULT_API_BASE.replace(/\/$/, "")}/api/v1/snapshot`;
  console.log(`[mirror-proposals] fetching live snapshot from ${snapUrl}...`);
  const snapRes = await fetch(snapUrl, { headers: { "User-Agent": "shrincs-mirror-proposals" } });
  if (!snapRes.ok) throw new Error(`GET ${snapUrl} failed (${snapRes.status})`);
  const snapshot = (await snapRes.json()) as PublicSnapshotData;

  const allAccepted = collectAcceptedFindingsFromSnapshot(args.repoRoot, cfg, snapshot, {
    includeReviewNeeded: args.includeReviewNeeded,
  });
  const llmComplete = makeBedrockConverseComplete({ region: DEFAULT_REGION, modelId: args.modelId });
  const internalHmacSecret = args.dryRun || args.triageOnly ? "dry-run" : getInternalHmacSecret();

  const runId = randomUUID().slice(0, 12);
  const startedAt = new Date().toISOString();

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

  const orderedMirrors = args.only
    ? args.only
        .map((key) => cfg.mirrors.find((m) => m.key === key))
        .filter((m): m is MirrorEntryConfig => Boolean(m && m.enabled))
    : cfg.mirrors.filter((m) => m.enabled);

  for (const mirror of orderedMirrors) {
    const pin = pinsByKey.get(mirror.pin_key);
    if (!pin) continue;

    const mirrorFindings = allAccepted.filter((f) => f.mirrorKey === mirror.key);
    try {
      const res = await processMirror({
        args,
        mirror,
        pinnedCommit: pin.commit,
        allMirrorFindings: mirrorFindings,
        llmComplete,
        internalHmacSecret,
      });
      summary.mirrorsProcessed++;
      summary.mirrorReports.push(res.report);
      for (let i = 0; i < res.prsOpened; i++) {
        summary.published.push({ mirrorRepo: mirror.mirror_repo, findingId: `${mirror.key}-pr-${i + 1}`, kind: "fix-pr", number: 0, url: "" });
      }
      for (let i = 0; i < res.decisionsOpened; i++) {
        summary.published.push({ mirrorRepo: mirror.mirror_repo, findingId: `${mirror.key}-dec-${i + 1}`, kind: "issue", number: 0, url: "" });
      }
      for (let i = 0; i < res.consolidatedClosed; i++) {
        summary.reconciledClosed.push({ mirrorRepo: mirror.mirror_repo, findingId: `${mirror.key}-closed-${i + 1}`, number: 0, url: "" });
      }
      console.log(
        `[${mirror.key}] done: prsOpened=${res.prsOpened}, decisionsOpened=${res.decisionsOpened}, consolidatedClosed=${res.consolidatedClosed}, remainingPending=${res.report.pendingCount}`,
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(`[${mirror.key}] ERROR: ${message}`);
      summary.errors.push({ mirrorKey: mirror.key, mirrorRepo: mirror.mirror_repo, message });
    }
  }

  const finishedAt = new Date().toISOString();
  if (!args.dryRun && !args.triageOnly && summary.mirrorReports.length > 0) {
    const ddb = makeDefaultAwsDdbStateClient(DEFAULT_REGION);
    const { findingItemsWritten } = await persistMirrorSyncState(ddb, DEFAULT_STATE_TABLE, {
      runId,
      trigger: "proposal-pipeline",
      startedAt,
      finishedAt,
      summary,
    });
    console.log(`\n[mirror-proposals] persisted state to ${DEFAULT_STATE_TABLE} (${findingItemsWritten} finding records)`);
  }
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
