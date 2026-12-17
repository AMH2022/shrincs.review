#!/usr/bin/env bun
/**
 * Systemic one-command mirror onboarding CLI (`scripts/ops/mirror-onboard.ts`).
 *
 * Given ANY mirror entry declared in `config/mirrors.yaml`, this script brings it online end-to-end:
 *   1. Validates `config/mirrors.yaml` + active pin in `config/pins.yaml` + Terraform allowlists.
 *   2. Creates the `shrincsnet/review-*` GitHub repository if missing (public, wiki disabled) and
 *      verifies `shrincs-mirror-bot` GitHub App token access via `shrincs-review-broker-mirror`.
 *   3. Syncs `main` byte-for-byte to `source_repo@pinnedCommit` with `.github/workflows` stripped.
 *   4. Seeds the color-coded label catalog (`severity:*`, `type:*`, `proposal:*`, maintainer feedback)
 *      and the Welcome Issue (`#1`).
 *   5. Runs the systemic baseline toolchain preflight (`verifyBaselineTestCommand`) on clean `main`
 *      using the persistent per-mirror cache (`/var/tmp/shrincs-mirror-caches/<key>`).
 *   6. Optionally runs the initial curated Draft PR + Decision Issue + `review-dossier` pass.
 *
 * Once onboarded, both the 6-hour AWS Lambda (`shrincs-review-mirror-sync`) and the 6-hour proposal
 * timer (`shrincs-mirror-proposals.timer`) include the new repo automatically via `--all`.
 *
 * Usage:
 *   bun scripts/ops/mirror-onboard.ts --key <mirror-key> [--run-proposals] [--max-prs 10] [--skip-preflight]
 */
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { MIRROR_LABELS, renderMirrorWelcomeIssue } from "../../checker/src/mirror-docs.ts";
import { loadMirrorsConfig } from "../../checker/src/mirrors.ts";
import { buildZeroSecretSandboxEnv, verifyBaselineTestCommand } from "../../infra/mirror-patcher/src/sandbox.ts";
import { loadActivePins } from "../../infra/mirror-worker/src/runtime.ts";

const DEFAULT_REGION = process.env.AWS_REGION ?? "us-east-1";
const DEFAULT_BROKER_FN = process.env.BROKER_FUNCTION_NAME ?? "shrincs-review-broker-mirror";
const DEFAULT_SITE_ORIGIN = process.env.SITE_ORIGIN ?? "https://shrincs.review";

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

interface Args {
  repoRoot: string;
  key: string;
  skipPreflight: boolean;
  runProposals: boolean;
  maxPrs: number;
  maxDecisions: number;
}

function parseArgs(argv: string[]): Args {
  const out: Args = {
    repoRoot: resolve(import.meta.dirname, "..", ".."),
    key: "",
    skipPreflight: false,
    runProposals: false,
    maxPrs: 10,
    maxDecisions: 8,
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
      case "--key": out.key = val().trim(); break;
      case "--skip-preflight": out.skipPreflight = true; break;
      case "--run-proposals": out.runProposals = true; break;
      case "--max-prs": out.maxPrs = Number.parseInt(val(), 10); break;
      case "--max-decisions": out.maxDecisions = Number.parseInt(val(), 10); break;
      default: throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!out.key) throw new Error("Usage: bun scripts/ops/mirror-onboard.ts --key <mirror-key> [--run-proposals]");
  return out;
}

function requestBrokerToken(mirrorRepo: string): { ok: true; token: string } | { ok: false; error: string } {
  const shmBase = existsSync("/dev/shm") ? "/dev/shm" : tmpdir();
  const secretDir = mkdtempSync(join(shmBase, "shrincs-onboard-broker-"));
  chmodSync(secretDir, 0o700);
  const tmp = join(secretDir, "response.json");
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
        JSON.stringify({ repo: mirrorRepo, permissions: { contents: "write", issues: "write", pull_requests: "write" } }),
        tmp,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    const parsed = JSON.parse(readFileSync(tmp, "utf8")) as { token?: string; error?: string; errorMessage?: string };
    if (!parsed.token) return { ok: false, error: parsed.error ?? parsed.errorMessage ?? "broker returned no token" };
    return { ok: true, token: parsed.token };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    rmSync(secretDir, { recursive: true, force: true });
  }
}

async function ghApi<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`https://api.github.com${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "shrincs-mirror-onboard",
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`GitHub ${method} ${path} failed (${res.status}): ${text.slice(0, 300)}`);
  return text ? (JSON.parse(text) as T) : (undefined as T);
}

function runGit(args: string[], cwd: string, extraEnv?: Record<string, string>): string {
  const env = {
    ...buildZeroSecretSandboxEnv(),
    GIT_AUTHOR_NAME: "shrincs-mirror-bot",
    GIT_AUTHOR_EMAIL: "ops+mirror@shrincs.review",
    GIT_COMMITTER_NAME: "shrincs-mirror-bot",
    GIT_COMMITTER_EMAIL: "ops+mirror@shrincs.review",
    ...(extraEnv ?? {}),
  };
  const r = spawnSync("git", [...HARDENED_GIT_ARGS, ...args], { cwd, encoding: "utf8", maxBuffer: 10 * 1024 * 1024, env });
  if (r.status !== 0) {
    const cleanErr = (r.stderr || r.stdout || "")
      .replace(/x-access-token:[^@]+@/g, "***")
      .replace(/AUTHORIZATION:\s*basic\s+\S+/gi, "AUTHORIZATION: basic ***");
    throw new Error(`git ${args[0]} failed: ${cleanErr.slice(0, 400)}`);
  }
  return (r.stdout ?? "").trim();
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const cfg = loadMirrorsConfig(args.repoRoot);
  if (!cfg) throw new Error(`Missing config/mirrors.yaml in ${args.repoRoot}`);
  const mirror = cfg.mirrors.find((m) => m.key === args.key);
  if (!mirror) {
    throw new Error(`Mirror key "${args.key}" not found in config/mirrors.yaml (available: ${cfg.mirrors.map((m) => m.key).join(", ")})`);
  }
  if (!mirror.mirror_repo.startsWith("shrincsnet/review-")) {
    throw new Error(`Protocol F4 violation: mirror_repo must be under shrincsnet/review-*, got "${mirror.mirror_repo}"`);
  }

  const pins = loadActivePins(args.repoRoot);
  const pin = pins.get(mirror.pin_key);
  if (!pin) throw new Error(`Active pin "${mirror.pin_key}" not found in config/pins.yaml`);

  console.log(`=== Onboarding mirror [${mirror.key}] ===`);
  console.log(`  source: ${mirror.source_repo} @ ${pin.commit}`);
  console.log(`  mirror: ${mirror.mirror_repo}`);

  // 1. Check Terraform allowlist coverage
  const prodVarsPath = join(args.repoRoot, "infra", "envs", "prod", "variables.tf");
  if (existsSync(prodVarsPath)) {
    const varsText = readFileSync(prodVarsPath, "utf8");
    if (!varsText.includes(`"${mirror.mirror_repo}"`)) {
      console.warn(
        `  WARN: "${mirror.mirror_repo}" is not listed in infra/envs/prod/variables.tf yet — add it to mirror_allowed_repos and apply OpenTofu so the broker & webhook Lambda allow this mirror.`,
      );
    } else {
      console.log(`  [ok] listed in infra/envs/prod/variables.tf`);
    }
  }

  // 2. Ensure GitHub repo exists under shrincsnet/
  const viewRes = spawnSync("gh", ["repo", "view", mirror.mirror_repo, "--json", "name"], { encoding: "utf8" });
  if (viewRes.status !== 0) {
    console.log(`  creating public mirror repo ${mirror.mirror_repo} (wiki disabled)...`);
    execFileSync(
      "gh",
      [
        "repo",
        "create",
        mirror.mirror_repo,
        "--public",
        "--disable-wiki",
        "--description",
        `Clean independent review mirror of ${mirror.source_repo} (curated Draft PRs & findings from shrincs.review)`,
      ],
      { stdio: "inherit" },
    );
  } else {
    console.log(`  [ok] GitHub repo ${mirror.mirror_repo} exists`);
  }

  // 3. Verify broker-mirror GitHub App installation access
  const tokRes = requestBrokerToken(mirror.mirror_repo);
  if (!tokRes.ok) {
    throw new Error(
      `shrincs-review-broker-mirror could not mint a token for ${mirror.mirror_repo}: ${tokRes.error}\n` +
        `Owner action required: add "${mirror.mirror_repo.split("/")[1]}" to the shrincs-mirror-bot GitHub App installation and ensure it is in mirror_allowed_repos.`,
    );
  }
  const token = tokRes.token;
  console.log(`  [ok] broker-mirror token verified for ${mirror.mirror_repo}`);

  // 4. Sync pinned `main` from source_repo@pin.commit with `.github/workflows` stripped
  const scratch = mkdtempSync(join(tmpdir(), "shrincs-onboard-"));
  chmodSync(scratch, 0o700);
  try {
    runGit(["init", "-q", "-b", "main"], scratch);
    runGit(["remote", "add", "upstream", `https://github.com/${mirror.source_repo}.git`], scratch);
    runGit(["fetch", "--quiet", "--depth=1", "upstream", pin.commit], scratch);
    runGit(["checkout", "--quiet", "-B", "main", "FETCH_HEAD"], scratch);
    const wfDir = join(scratch, ".github", "workflows");
    if (existsSync(wfDir)) {
      rmSync(wfDir, { recursive: true, force: true });
      runGit(["add", "-A"], scratch);
      const diff = runGit(["status", "--porcelain"], scratch);
      if (diff) {
        runGit(["commit", "-q", "-m", `Strip upstream .github/workflows on mirror pin ${pin.commit.slice(0, 12)}`], scratch);
      }
    }
    const pushUrl = `https://github.com/${mirror.mirror_repo}.git`;
    runGit(["push", "--quiet", "-f", pushUrl, "HEAD:refs/heads/main"], scratch, gitHubAuthEnv(token));
    console.log(`  [ok] synced main -> ${mirror.source_repo}@${pin.commit.slice(0, 12)} (.github/workflows stripped)`);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  // 5. Seed color-coded label catalog & Welcome Issue
  const existingLabels = await ghApi<Array<{ name: string; color: string }>>(token, "GET", `/repos/${mirror.mirror_repo}/labels?per_page=100`);
  const byName = new Map(existingLabels.map((l) => [l.name.toLowerCase(), l]));
  for (const label of MIRROR_LABELS) {
    const hit = byName.get(label.name.toLowerCase());
    if (!hit) {
      await ghApi(token, "POST", `/repos/${mirror.mirror_repo}/labels`, label);
    } else if (hit.color.toLowerCase() !== label.color.toLowerCase()) {
      await ghApi(token, "PATCH", `/repos/${mirror.mirror_repo}/labels/${encodeURIComponent(label.name)}`, label);
    }
  }
  console.log(`  [ok] synced ${MIRROR_LABELS.length} color-coded labels`);

  const issues = await ghApi<Array<{ number: number; title: string; user?: { login?: string } | null; pull_request?: unknown }>>(
    token,
    "GET",
    `/repos/${mirror.mirror_repo}/issues?state=all&per_page=10`,
  );
  if (!issues.some((i) => !i.pull_request && i.title.startsWith("Start Here:") && (i.user?.login ?? "").toLowerCase() === "shrincs-mirror-bot[bot]")) {
    const welcome = renderMirrorWelcomeIssue({
      sourceRepo: mirror.source_repo,
      mirrorRepo: mirror.mirror_repo,
      pinnedCommit: pin.commit,
      siteOrigin: DEFAULT_SITE_ORIGIN,
      pinKey: mirror.pin_key,
    });
    const created = await ghApi<{ number: number }>(token, "POST", `/repos/${mirror.mirror_repo}/issues`, welcome);
    console.log(`  [ok] created Welcome Issue #${created.number}`);
  } else {
    console.log(`  [ok] Welcome Issue already present`);
  }

  // 6. Run baseline toolchain preflight on clean pinned main
  if (!args.skipPreflight && mirror.patch_writer?.enabled && mirror.patch_writer.test_command) {
    const cloneRoot = join(resolveMirrorCacheBase(), "clones");
    mkdirSync(cloneRoot, { recursive: true, mode: 0o700 });
    chmodSync(cloneRoot, 0o700);
    const cloneDir = join(cloneRoot, mirror.mirror_repo.split("/")[1]!);
    rmSync(cloneDir, { recursive: true, force: true });
    runGit(["clone", "--quiet", "--depth=1", "--branch", "main", `https://github.com/${mirror.mirror_repo}.git`, cloneDir], cloneRoot);
    const cacheDir = join(resolveCacheRoot(), mirror.key);
    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    chmodSync(cacheDir, 0o700);
    console.log(`  running baseline toolchain preflight: \`${mirror.patch_writer.test_command}\` ...`);
    const pre = verifyBaselineTestCommand({
      mirrorCloneDir: cloneDir,
      testCommand: mirror.patch_writer.test_command,
      cacheDir,
      timeoutMs: (mirror.patch_writer.test_timeout_sec ?? 300) * 1000,
    });
    if (!pre.passed) {
      throw new Error(`Baseline preflight FAILED (exit ${pre.exitCode}):\n${pre.output.slice(-800)}`);
    }
    console.log(`  [ok] baseline toolchain preflight PASSED in ${(pre.durationMs / 1000).toFixed(1)}s`);
  }

  // 7. Optionally run initial curated consolidation pass
  if (args.runProposals) {
    console.log(`\nLaunching curated proposal consolidation for ${mirror.key}...`);
    execFileSync(
      "bun",
      [
        join(args.repoRoot, "scripts", "ops", "mirror-proposals.ts"),
        "--only",
        mirror.key,
        "--max-prs",
        String(args.maxPrs),
        "--max-decisions",
        String(args.maxDecisions),
        "--consolidate",
      ],
      { stdio: "inherit" },
    );
  }

  console.log(`\nOnboarding complete for [${mirror.key}] (${mirror.mirror_repo}).`);
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
