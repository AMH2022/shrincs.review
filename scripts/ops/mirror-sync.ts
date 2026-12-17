#!/usr/bin/env bun
/**
 * Operator CLI for clean organizational mirror synchronization & DynamoDB status tracking.
 *
 * Usage:
 *   bun scripts/ops/mirror-sync.ts --status
 *   bun scripts/ops/mirror-sync.ts --sync [--only <key1,key2>] [--max-per-mirror <n>] [--max-per-run <n>] [--dry-run] [--no-reconcile] [--no-git]
 */
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { loadMirrorsConfig } from "../../checker/src/mirrors.ts";
import { makeDefaultAwsDdbStateClient } from "../../infra/lambdas/mirror-sync/ddb.ts";
import {
  collectAcceptedFindingsFromSnapshot,
  createGitHubMirrorAdapter,
  loadActivePins,
  type PublicSnapshotData,
} from "../../infra/mirror-worker/src/runtime.ts";
import { loadMirrorSyncStatus, persistMirrorSyncState } from "../../infra/mirror-worker/src/state.ts";
import { runMirrorSyncCycle, type MirrorGitHubAdapter } from "../../infra/mirror-worker/src/sync.ts";

const DEFAULT_REGION = process.env.AWS_REGION ?? "us-east-1";
const DEFAULT_SITE_ORIGIN = process.env.SITE_ORIGIN ?? "https://shrincs.review";
const DEFAULT_API_BASE = process.env.TASK_API_BASE ?? "https://shrincs.review";
const DEFAULT_BROKER_FN = process.env.BROKER_FUNCTION_NAME ?? "shrincs-review-broker-mirror";
const DEFAULT_STATE_TABLE = process.env.STATE_TABLE ?? "shrincs-review-mirror-state";
const DEFAULT_HMAC_SECRET_ID = process.env.INTERNAL_HMAC_SECRET_ARN ?? "shrincs-review/internal-hmac";

interface CliArgs {
  mode: "status" | "sync";
  repoRoot: string;
  only?: string[];
  maxPerMirror?: number;
  maxPerRun?: number;
  writeDelayMs: number;
  dryRun: boolean;
  reconcile: boolean;
  skipGit: boolean;
  json: boolean;
}

function parseCliArgs(argv: string[]): CliArgs {
  const out: CliArgs = {
    mode: "status",
    repoRoot: resolve(import.meta.dirname, "..", ".."),
    writeDelayMs: 650,
    dryRun: false,
    reconcile: true,
    skipGit: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = (): string => {
      const v = argv[++i];
      if (!v) throw new Error(`${a} requires a value`);
      return v;
    };
    switch (a) {
      case "--status": out.mode = "status"; break;
      case "--sync": out.mode = "sync"; break;
      case "--repo-root": out.repoRoot = resolve(val()); break;
      case "--only": out.only = val().split(",").map((s) => s.trim()).filter(Boolean); break;
      case "--max-per-mirror": out.maxPerMirror = Number.parseInt(val(), 10); break;
      case "--max-per-run": out.maxPerRun = Number.parseInt(val(), 10); break;
      case "--delay-ms": out.writeDelayMs = Number.parseInt(val(), 10); break;
      case "--dry-run": out.dryRun = true; break;
      case "--no-reconcile": out.reconcile = false; break;
      case "--no-git": out.skipGit = true; break;
      case "--json": out.json = true; break;
      default: throw new Error(`Unknown flag: ${a}`);
    }
  }
  return out;
}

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

export function gitHubAuthEnv(token: string): Record<string, string> {
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`,
  };
}

function mintTokenViaAwsCli(mirrorRepo: string): string {
  const shmBase = existsSync("/dev/shm") ? "/dev/shm" : tmpdir();
  const secretDir = mkdtempSync(join(shmBase, "shrincs-broker-"));
  chmodSync(secretDir, 0o700);
  const outPath = join(secretDir, "response.json");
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
        outPath,
      ],
      { stdio: "ignore" },
    );
    const parsed = JSON.parse(readFileSync(outPath, "utf8")) as { token?: string; errorMessage?: string };
    if (!parsed.token) {
      throw new Error(`No token minted for ${mirrorRepo}: ${parsed.errorMessage ?? "unknown broker error"}`);
    }
    return parsed.token;
  } finally {
    rmSync(secretDir, { recursive: true, force: true });
  }
}

function fetchInternalHmacSecret(): string {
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

function runGitOut(args: string[], cwd?: string, extraEnv?: Record<string, string>, input?: string): string {
  const r = spawnSync("git", [...HARDENED_GIT_ARGS, ...args], {
    cwd,
    input,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: "0",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_NOSYSTEM: "1",
      ...extraEnv,
    },
  });
  if (r.status !== 0) {
    const cleanErr = (r.stderr || r.stdout || "")
      .replace(/x-access-token:[^@]+@/g, "x-access-token:***@")
      .replace(/AUTHORIZATION:\s*basic\s+\S+/gi, "AUTHORIZATION: basic ***");
    throw new Error(`git ${args[0]} failed (exit ${r.status}): ${cleanErr.slice(0, 400)}`);
  }
  return (r.stdout ?? "").trim();
}

function makeGitBaseBranchSyncer(getToken: (repo: string) => Promise<string>): MirrorGitHubAdapter["syncCleanBaseBranch"] {
  return async ({ sourceRepo, mirrorRepo, targetCommit, sourceBranch }) => {
    const bareRoot = join(resolveMirrorCacheBase(), "bare");
    mkdirSync(bareRoot, { recursive: true, mode: 0o700 });
    chmodSync(bareRoot, 0o700);
    const bareDir = join(bareRoot, `${mirrorRepo.split("/")[1]}.git`);
    if (!existsSync(bareDir)) runGitOut(["init", "--bare", bareDir]);

    const srcUrl = `https://github.com/${sourceRepo}.git`;
    try {
      runGitOut(["cat-file", "-e", `${targetCommit}^{commit}`], bareDir);
    } catch {
      try {
        runGitOut(["fetch", "--no-tags", "--depth=1", srcUrl, targetCommit], bareDir);
      } catch {
        const fetchRef = sourceBranch ? `refs/heads/${sourceBranch}` : targetCommit;
        runGitOut(["fetch", "--no-tags", srcUrl, `${fetchRef}:refs/remotes/upstream/target`], bareDir);
      }
      runGitOut(["cat-file", "-e", `${targetCommit}^{commit}`], bareDir);
    }

    const idxFile = join(bareRoot, `${mirrorRepo.split("/")[1]}.index`);
    const idxEnv = {
      GIT_INDEX_FILE: idxFile,
      GIT_AUTHOR_NAME: "shrincs-mirror-bot",
      GIT_AUTHOR_EMAIL: "shrincs-mirror-bot@shrincs.review",
      GIT_COMMITTER_NAME: "shrincs-mirror-bot",
      GIT_COMMITTER_EMAIL: "shrincs-mirror-bot@shrincs.review",
    };
    runGitOut(["read-tree", "--empty"], bareDir, idxEnv);
    runGitOut(["read-tree", `${targetCommit}^{tree}`], bareDir, idxEnv);
    runGitOut(["rm", "-rf", "--cached", "--ignore-unmatch", ".github/workflows"], bareDir, idxEnv);
    const cleanTree = runGitOut(["write-tree"], bareDir, idxEnv);

    const tok = await getToken(mirrorRepo);
    const dstUrl = `https://github.com/${mirrorRepo}.git`;
    const authEnv = gitHubAuthEnv(tok);

    let parentSha: string | null = null;
    try {
      runGitOut(["fetch", "--no-tags", "--depth=1", dstUrl, "refs/heads/main:refs/remotes/mirror/main"], bareDir, authEnv);
      parentSha = runGitOut(["rev-parse", "refs/remotes/mirror/main"], bareDir);
      const existingTree = runGitOut(["rev-parse", "refs/remotes/mirror/main^{tree}"], bareDir);
      const existingMsg = runGitOut(["log", "-1", "--format=%B", parentSha], bareDir);
      if (existingTree === cleanTree && existingMsg.includes(`Upstream-Pin-Commit: ${targetCommit}`)) {
        return { syncedCommit: targetCommit, updated: false };
      }
    } catch {
      parentSha = null;
    }

    const commitMsg = [
      `Sync clean review mirror to pinned commit ${targetCommit.slice(0, 12)}`,
      "",
      `Source-Repo: ${sourceRepo}`,
      `Upstream-Pin-Commit: ${targetCommit}`,
      "Workflows-Stripped: true (clean review mirror; GitHub Actions disabled)",
    ].join("\n");
    const commitArgs = ["commit-tree", cleanTree, ...(parentSha ? ["-p", parentSha] : [])];
    const mirrorCommit = runGitOut(commitArgs, bareDir, idxEnv, commitMsg);
    runGitOut(["push", dstUrl, `${mirrorCommit}:refs/heads/main`], bareDir, authEnv);
    return { syncedCommit: targetCommit, updated: true };
  };
}

async function cmdStatus(args: CliArgs): Promise<void> {
  const ddb = makeDefaultAwsDdbStateClient(DEFAULT_REGION);
  const status = await loadMirrorSyncStatus(ddb, DEFAULT_STATE_TABLE, 10);
  if (args.json) {
    console.log(JSON.stringify(status, null, 2));
    return;
  }
  console.log(`\nMirror Sync Status (table: ${DEFAULT_STATE_TABLE}, region: ${DEFAULT_REGION})\n`);
  if (status.mirrors.length === 0) {
    console.log("No sync state recorded yet. Run with --sync to populate.");
    return;
  }
  console.log(
    "MIRROR".padEnd(38) +
      "ACCEPTED".padStart(9) +
      "SYNCED".padStart(8) +
      "PENDING".padStart(9) +
      "CLOSED".padStart(8) +
      "LINT".padStart(6) +
      "  LAST RUN / STATUS",
  );
  for (const m of status.mirrors.sort((a, b) => a.mirrorKey.localeCompare(b.mirrorKey))) {
    const note = m.error ? `ERROR: ${m.error.slice(0, 60)}` : m.rateLimited ? `${m.lastRunAt} (rate-limited)` : m.lastRunAt;
    console.log(
      m.mirrorRepo.padEnd(38) +
        String(m.totalAccepted).padStart(9) +
        String(m.syncedOpen).padStart(8) +
        String(m.pendingCount).padStart(9) +
        String(m.reconciledClosedCount).padStart(8) +
        String(m.blockedByLintCount).padStart(6) +
        `  ${note}`,
    );
  }
  if (status.recentRuns.length > 0) {
    console.log("\nRecent runs:");
    for (const r of status.recentRuns.slice(0, 5)) {
      console.log(
        `  ${r.finishedAt}  trigger=${r.trigger}  pub=${r.publishedCount}  closed=${r.reconciledClosedCount}  updated=${r.reconciledUpdatedCount}  pending=${r.pendingTotal}  errors=${r.errorCount}${r.rateLimited ? "  [RATE-LIMITED]" : ""}`,
      );
    }
  }
}

async function cmdSync(args: CliArgs): Promise<void> {
  const cfg = loadMirrorsConfig(args.repoRoot);
  if (!cfg) throw new Error(`Missing config/mirrors.yaml in ${args.repoRoot}`);
  const pinsByKey = loadActivePins(args.repoRoot);

  const snapUrl = `${DEFAULT_API_BASE.replace(/\/$/, "")}/api/v1/snapshot`;
  console.log(`[mirror-sync] fetching live snapshot from ${snapUrl}...`);
  const snapRes = await fetch(snapUrl, { headers: { "User-Agent": "shrincs-mirror-sync-cli" } });
  if (!snapRes.ok) throw new Error(`GET ${snapUrl} failed (${snapRes.status})`);
  const snapshot = (await snapRes.json()) as PublicSnapshotData;

  const acceptedFindings = collectAcceptedFindingsFromSnapshot(args.repoRoot, cfg, snapshot);
  console.log(`[mirror-sync] derived ${acceptedFindings.length} accepted finding-pin rows across configured mirrors`);

  const internalHmacSecret = args.dryRun ? "dry-run" : fetchInternalHmacSecret();
  const tokenCache = new Map<string, string>();
  const getToken = async (mirrorRepo: string): Promise<string> => {
    const hit = tokenCache.get(mirrorRepo);
    if (hit) return hit;
    const tok = mintTokenViaAwsCli(mirrorRepo);
    tokenCache.set(mirrorRepo, tok);
    return tok;
  };

  const github = createGitHubMirrorAdapter({
    getToken,
    ...(args.skipGit ? {} : { syncBaseBranch: makeGitBaseBranchSyncer(getToken) }),
  });

  const runId = randomUUID().slice(0, 12);
  const startedAt = new Date().toISOString();
  const summary = await runMirrorSyncCycle(
    {
      config: cfg,
      pinsByKey,
      acceptedFindings,
      siteOrigin: DEFAULT_SITE_ORIGIN,
      apiBase: DEFAULT_API_BASE,
      internalHmacSecret,
      dryRun: args.dryRun,
      reconcile: args.reconcile,
      continueOnMirrorError: true,
      maxNewPerMirror: args.maxPerMirror,
      maxNewPerRun: args.maxPerRun,
      onlyMirrorKeys: args.only,
      writeDelayMs: args.writeDelayMs,
    },
    { github, fetch },
  );
  const finishedAt = new Date().toISOString();

  if (!args.dryRun) {
    const ddb = makeDefaultAwsDdbStateClient(DEFAULT_REGION);
    const { findingItemsWritten } = await persistMirrorSyncState(ddb, DEFAULT_STATE_TABLE, {
      runId,
      trigger: "cli",
      startedAt,
      finishedAt,
      summary,
    });
    console.log(`[mirror-sync] persisted state to ${DEFAULT_STATE_TABLE} (${findingItemsWritten} finding records)`);
  }

  console.log(
    JSON.stringify(
      {
        runId,
        dryRun: args.dryRun,
        mirrorsProcessed: summary.mirrorsProcessed,
        baseBranchesUpdated: summary.baseBranchesUpdated,
        published: summary.published.length,
        reconciledClosed: summary.reconciledClosed.length,
        reconciledReopened: summary.reconciledReopened.length,
        reconciledUpdated: summary.reconciledUpdated.length,
        pending: summary.pending.length,
        blockedByLint: summary.blockedByLint.length,
        rateLimited: summary.rateLimited,
        errors: summary.errors,
        mirrors: summary.mirrorReports.map((r) => ({
          key: r.mirrorKey,
          repo: r.mirrorRepo,
          totalAccepted: r.totalAccepted,
          syncedOpen: r.syncedOpen,
          published: r.publishedCount,
          closedHeld: r.reconciledClosedCount,
          reopened: r.reconciledReopenedCount,
          updated: r.reconciledUpdatedCount,
          pending: r.pendingCount,
          blockedByLint: r.blockedByLintCount,
          rateLimited: r.rateLimited,
          error: r.error ?? null,
        })),
      },
      null,
      2,
    ),
  );
}

if (import.meta.main) {
  const args = parseCliArgs(process.argv.slice(2));
  (args.mode === "status" ? cmdStatus(args) : cmdSync(args)).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
