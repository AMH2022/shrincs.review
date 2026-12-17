/**
 * Stage 2: Zero-secret sandboxed patch synthesis, real test execution, ADR 0048 mechanical checking,
 * and 3-way combined compatibility verification across proposal branches.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { checkPatchCandidate, type PatchCheckLimits } from "./checker.ts";
import { extractJsonBlock } from "./triage.ts";
import type {
  ChangeNote,
  CombinedCompatibilityResult,
  EnrichedMirrorFinding,
  FileEdit,
  LlmCompleteFn,
  PatchSynthesisOutput,
  ProposalPlan,
  VerifiedProposal,
} from "./types.ts";

const FORBIDDEN_PREFIXES = [".github/workflows/", ".github/actions/", ".git/", ".gitlab-ci.yml", ".circleci/"];

function assertSafeRelativePath(rel: string): string {
  const norm = rel.trim().replace(/^\.?\//, "");
  if (!norm || norm.startsWith("/") || norm.includes("..") || norm.includes("\0")) {
    throw new Error(`Unsafe file path: "${rel}"`);
  }
  const lower = norm.toLowerCase();
  for (const pre of FORBIDDEN_PREFIXES) {
    if (lower === pre || lower.startsWith(pre)) {
      throw new Error(`Forbidden file path: "${norm}"`);
    }
  }
  return norm;
}

/** Apply structured search-and-replace or new-file edits cleanly inside a contained sandbox directory. */
export function applyFileEdits(sandboxDir: string, edits: readonly FileEdit[]): { ok: true; touched: string[] } | { ok: false; error: string } {
  const root = resolve(sandboxDir);
  const touched: string[] = [];

  for (const edit of edits) {
    let rel: string;
    try {
      rel = assertSafeRelativePath(edit.path);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
    const abs = resolve(root, rel);
    if (!abs.startsWith(root + sep)) {
      return { ok: false, error: `Path escapes sandbox root: ${rel}` };
    }

    if (typeof edit.createContent === "string") {
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, edit.createContent, "utf8");
      touched.push(rel);
      continue;
    }

    if (!existsSync(abs)) {
      return { ok: false, error: `Target file does not exist: ${rel}` };
    }
    if (typeof edit.target !== "string" || edit.target.length === 0 || typeof edit.replacement !== "string") {
      return { ok: false, error: `Edit for ${rel} must provide non-empty target and replacement (or createContent)` };
    }

    const original = readFileSync(abs, "utf8");
    const firstIdx = original.indexOf(edit.target);
    if (firstIdx < 0) {
      return { ok: false, error: `Target snippet not found in ${rel}: ${JSON.stringify(edit.target.slice(0, 120))}` };
    }
    if (original.indexOf(edit.target, firstIdx + 1) >= 0) {
      return { ok: false, error: `Target snippet matched multiple times in ${rel}; include more surrounding context` };
    }

    const updated = original.slice(0, firstIdx) + edit.replacement + original.slice(firstIdx + edit.target.length);
    writeFileSync(abs, updated, "utf8");
    touched.push(rel);
  }

  return { ok: true, touched: [...new Set(touched)] };
}

const DOCS_EXT_RE = /\.(?:md|markdown|txt|rst|adoc)$/i;
const CODE_EXT_RE = /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|rs|py|sh|bash|ts|tsx|js|mjs|cjs|v|ml|mli|cmake|toml|json|yaml|yml|kat|csv|lock|nix)$/i;

/** Return true iff every touched path is strictly documentation (never executable code, tests, headers, or build files). */
export function isDocsOnlyDiff(files: readonly string[]): boolean {
  if (files.length === 0) return false;
  return files.every((raw) => {
    const norm = raw.trim().replace(/^\.?\//, "");
    if (!norm) return false;
    const base = norm.split("/").pop() ?? norm;
    if (DOCS_EXT_RE.test(base)) return true;
    if (/^(?:README|CHANGELOG|LICENSE|COPYING|SECURITY|CONTRIBUTING)$/i.test(base)) return true;
    if (/^(?:doc|docs)\//i.test(norm) && !CODE_EXT_RE.test(base)) return true;
    return false;
  });
}

export type SandboxIsolationMode = "auto" | "podman" | "bwrap" | "none";
export type ResolvedSandboxBackend = "podman" | "bwrap" | "none";

export interface SandboxExecutionOptions {
  /**
   * Isolation backend:
   * - `"auto"` (default): prefer rootless `podman` if image is locally available, else `bwrap`,
   *   else host execution with isolated ephemeral HOME (only when `strict` is false).
   * - `"podman"`: require rootless `podman` container isolation (fail closed if unavailable).
   * - `"bwrap"`: require `bwrap` namespace isolation (fail closed if unavailable).
   * - `"none"`: direct execution with isolated ephemeral HOME (rejected when `strict` is true).
   */
  isolation?: SandboxIsolationMode;
  /**
   * Fail closed when no container/namespace isolator (`podman` or `bwrap`) is available.
   * Defaults to `process.env.SHRINCS_SANDBOX_STRICT === "1"`.
   */
  strict?: boolean;
  /** Container image used for rootless `podman` isolation. */
  podmanImage?: string;
  /** Optional probe override for deterministic unit testing without invoking host binaries. */
  probeIsolator?: (backend: "podman" | "bwrap", podmanImage: string) => boolean;
  /** Optional process environment override for reading `SHRINCS_SANDBOX_STRICT` / `SHRINCS_SANDBOX_IMAGE`. */
  env?: NodeJS.ProcessEnv;
}

export interface SandboxCommandSpec {
  backend: ResolvedSandboxBackend;
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
}

const DEFAULT_PODMAN_IMAGE = "docker.io/library/ubuntu:24.04";

/** Build a zero-secret environment for executing untrusted repository test commands.
 * NEVER propagates host `process.env.HOME`; always uses an isolated empty ephemeral HOME directory. */
export function buildZeroSecretSandboxEnv(opts?: { cacheDir?: string; homeDir?: string }): Record<string, string> {
  const hostHome = process.env.HOME;
  const cargoHome = process.env.CARGO_HOME ?? (hostHome ? join(hostHome, ".cargo") : undefined);
  const rustupHome = process.env.RUSTUP_HOME ?? (hostHome ? join(hostHome, ".rustup") : undefined);
  const basePath = process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin";
  const cargoBin = cargoHome ? join(cargoHome, "bin") : null;
  const pathVal = cargoBin && !basePath.split(":").includes(cargoBin) ? `${cargoBin}:${basePath}` : basePath;

  const isolatedHome = opts?.homeDir ? resolve(opts.homeDir) : mkdtempSync(join(tmpdir(), "shrincs-sandbox-home-"));
  mkdirSync(isolatedHome, { recursive: true });

  const env: Record<string, string> = {
    PATH: pathVal,
    HOME: isolatedHome,
    XDG_CONFIG_HOME: join(isolatedHome, ".config"),
    XDG_CACHE_HOME: join(isolatedHome, ".cache"),
    GNUPGHOME: join(isolatedHome, ".gnupg"),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    TMPDIR: "/tmp",
    GIT_TERMINAL_PROMPT: "0",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
  };
  if (cargoHome && existsSync(cargoHome)) env.CARGO_HOME = cargoHome;
  if (rustupHome && existsSync(rustupHome)) env.RUSTUP_HOME = rustupHome;

  if (opts?.cacheDir) {
    const rootCache = resolve(opts.cacheDir);
    const cargoTarget = join(rootCache, "cargo-target");
    const ccacheDir = join(rootCache, "ccache");
    mkdirSync(cargoTarget, { recursive: true });
    mkdirSync(ccacheDir, { recursive: true });
    env.SHRINCS_MIRROR_CACHE_DIR = rootCache;
    env.CARGO_TARGET_DIR = cargoTarget;
    env.CCACHE_DIR = ccacheDir;
    env.CCACHE_BASEDIR = "/tmp";
    env.CCACHE_NOHASHDIR = "1";
    env.CCACHE_SLOPPINESS = "time_macros,include_file_mtime,include_file_ctime";
  }
  return env;
}

/** Probe whether a host container/namespace isolator is installed and functional. */
export function probeSandboxIsolator(backend: "podman" | "bwrap", podmanImage = DEFAULT_PODMAN_IMAGE): boolean {
  if (backend === "podman") {
    const res = spawnSync("podman", ["image", "exists", podmanImage], {
      encoding: "utf8",
      timeout: 5_000,
    });
    return !res.error && res.status === 0;
  }
  const res = spawnSync(
    "bwrap",
    ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--unshare-pid", "--die-with-parent", "--", "true"],
    {
      encoding: "utf8",
      timeout: 5_000,
    },
  );
  return !res.error && res.status === 0;
}

/** Select the sandbox isolation backend, failing closed when strict mode or an explicit isolator is unavailable. */
export function resolveSandboxIsolation(
  options?: SandboxExecutionOptions,
): { ok: true; backend: ResolvedSandboxBackend; podmanImage: string } | { ok: false; error: string } {
  const mode: SandboxIsolationMode = options?.isolation ?? "auto";
  const sourceEnv = options?.env ?? process.env;
  const strict = options?.strict ?? sourceEnv.SHRINCS_SANDBOX_STRICT === "1";
  const podmanImage = options?.podmanImage ?? sourceEnv.SHRINCS_SANDBOX_IMAGE ?? DEFAULT_PODMAN_IMAGE;
  const probe = options?.probeIsolator ?? probeSandboxIsolator;

  if (mode === "none") {
    if (strict) {
      return {
        ok: false,
        error: "Refusing unsandboxed execution (isolation='none') while SHRINCS_SANDBOX_STRICT=1 is enabled.",
      };
    }
    return { ok: true, backend: "none", podmanImage };
  }

  if (mode === "podman") {
    if (probe("podman", podmanImage)) return { ok: true, backend: "podman", podmanImage };
    return {
      ok: false,
      error: `Requested podman sandbox isolation, but rootless podman (with local image ${podmanImage}) is unavailable.`,
    };
  }

  if (mode === "bwrap") {
    if (probe("bwrap", podmanImage)) return { ok: true, backend: "bwrap", podmanImage };
    return {
      ok: false,
      error: "Requested bwrap sandbox isolation, but bwrap (--unshare-net --unshare-pid) is unavailable or blocked on this host.",
    };
  }

  // mode === "auto"
  if (probe("podman", podmanImage)) return { ok: true, backend: "podman", podmanImage };
  if (probe("bwrap", podmanImage)) return { ok: true, backend: "bwrap", podmanImage };
  if (strict) {
    return {
      ok: false,
      error:
        "Sandbox isolation required (SHRINCS_SANDBOX_STRICT=1), but neither rootless podman nor bwrap is available/functional on this host.",
    };
  }
  return { ok: true, backend: "none", podmanImage };
}

/** Build the concrete command + argv + env for executing an untrusted test command under the chosen isolator. */
export function buildSandboxCommandSpec(opts: {
  backend: ResolvedSandboxBackend;
  sandboxDir: string;
  homeDir: string;
  testCommand: string;
  env: Record<string, string>;
  cacheDir?: string;
  podmanImage?: string;
  hostHome?: string;
}): SandboxCommandSpec {
  const absSandbox = resolve(opts.sandboxDir);
  const absHome = resolve(opts.homeDir);
  const absCache = opts.cacheDir ? resolve(opts.cacheDir) : undefined;
  const hostHome = opts.hostHome !== undefined ? opts.hostHome : process.env.HOME;

  if (opts.backend === "podman") {
    const containerWorkdir = "/workspace";
    const containerHome = "/sandbox-home";
    const podmanImage = opts.podmanImage ?? DEFAULT_PODMAN_IMAGE;
    const containerEnv: Record<string, string> = {
      ...opts.env,
      HOME: containerHome,
      XDG_CONFIG_HOME: `${containerHome}/.config`,
      XDG_CACHE_HOME: `${containerHome}/.cache`,
      GNUPGHOME: `${containerHome}/.gnupg`,
    };
    // Do not leak host-home-rooted tool paths into the container.
    if (hostHome) {
      const absHostHome = resolve(hostHome);
      if (containerEnv.CARGO_HOME && resolve(containerEnv.CARGO_HOME).startsWith(absHostHome)) {
        delete containerEnv.CARGO_HOME;
      }
      if (containerEnv.RUSTUP_HOME && resolve(containerEnv.RUSTUP_HOME).startsWith(absHostHome)) {
        delete containerEnv.RUSTUP_HOME;
      }
    }

    const args: string[] = [
      "run",
      "--rm",
      "--network",
      "none",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges",
      "--pids-limit",
      "256",
      "--tmpfs",
      "/tmp:rw,nosuid,nodev",
      "-v",
      `${absSandbox}:${containerWorkdir}:rw`,
      "-v",
      `${absHome}:${containerHome}:rw`,
      "-w",
      containerWorkdir,
    ];
    if (absCache) {
      args.push("-v", `${absCache}:${absCache}:rw`);
    }
    for (const [k, v] of Object.entries(containerEnv)) {
      args.push("-e", `${k}=${v}`);
    }
    args.push(podmanImage, "bash", "-lc", opts.testCommand);
    return {
      backend: "podman",
      command: "podman",
      args,
      cwd: absSandbox,
      // Podman CLI itself needs minimal clean env (keeping PATH/XDG_RUNTIME_DIR/HOME for rootless podman storage).
      env: {
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
        ...(process.env.HOME ? { HOME: process.env.HOME } : {}),
        ...(process.env.XDG_RUNTIME_DIR ? { XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR } : {}),
      },
    };
  }

  if (opts.backend === "bwrap") {
    const args: string[] = [
      "--ro-bind",
      "/",
      "/",
      "--dev",
      "/dev",
      "--proc",
      "/proc",
      "--tmpfs",
      "/tmp",
    ];

    // Mask the host user's HOME directory with an empty tmpfs so ~/.aws, ~/.ssh, ~/.config/gh, ~/.gitconfig
    // are unreadable even by hardcoded absolute path.
    const absHostHome = hostHome ? resolve(hostHome) : undefined;
    if (absHostHome && absHostHome !== "/" && absHostHome !== "/tmp" && existsSync(absHostHome)) {
      args.push("--tmpfs", absHostHome);
      // Re-expose read-only Rust toolchain binaries/registry cache if under host HOME, never credentials.
      if (opts.env.RUSTUP_HOME && resolve(opts.env.RUSTUP_HOME).startsWith(absHostHome + sep) && existsSync(opts.env.RUSTUP_HOME)) {
        const rustupAbs = resolve(opts.env.RUSTUP_HOME);
        args.push("--ro-bind", rustupAbs, rustupAbs);
      }
      if (opts.env.CARGO_HOME && resolve(opts.env.CARGO_HOME).startsWith(absHostHome + sep)) {
        const cargoAbs = resolve(opts.env.CARGO_HOME);
        for (const sub of ["bin", "registry", "git"]) {
          const subPath = join(cargoAbs, sub);
          if (existsSync(subPath)) args.push("--ro-bind", subPath, subPath);
        }
      }
    }

    args.push("--bind", absSandbox, absSandbox);
    args.push("--bind", absHome, absHome);
    if (absCache && absCache !== absSandbox && absCache !== absHome) {
      args.push("--bind", absCache, absCache);
    }

    args.push(
      "--unshare-net",
      "--unshare-pid",
      "--die-with-parent",
      "--new-session",
      "--chdir",
      absSandbox,
      "--clearenv",
    );
    for (const [k, v] of Object.entries(opts.env)) {
      args.push("--setenv", k, v);
    }
    args.push("--", "bash", "-lc", opts.testCommand);
    return {
      backend: "bwrap",
      command: "bwrap",
      args,
      cwd: absSandbox,
      env: opts.env,
    };
  }

  return {
    backend: "none",
    command: "bash",
    args: ["-lc", opts.testCommand],
    cwd: absSandbox,
    env: opts.env,
  };
}

/** Run the repository's configured test command inside an isolated zero-secret sandbox. */
export function runSandboxTestCommand(
  sandboxDir: string,
  testCommand: string,
  timeoutMs = 180_000,
  cacheDir?: string,
  options?: SandboxExecutionOptions,
): { passed: boolean; exitCode: number; output: string; isolation?: ResolvedSandboxBackend } {
  const resolved = resolveSandboxIsolation(options);
  if (!resolved.ok) {
    return {
      passed: false,
      exitCode: 126,
      output: resolved.error,
    };
  }

  const ephemeralHome = mkdtempSync(join(tmpdir(), "shrincs-sandbox-home-"));
  try {
    const sandboxEnv = buildZeroSecretSandboxEnv({ cacheDir, homeDir: ephemeralHome });
    const spec = buildSandboxCommandSpec({
      backend: resolved.backend,
      sandboxDir,
      homeDir: ephemeralHome,
      testCommand,
      env: sandboxEnv,
      cacheDir,
      podmanImage: resolved.podmanImage,
    });
    const res = spawnSync(spec.command, spec.args, {
      cwd: spec.cwd,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
      env: spec.env,
    });
    const errText = res.error ? `${res.error.message}\n` : "";
    const combined = `${errText}${res.stdout ?? ""}\n${res.stderr ?? ""}`.trim();
    const tail = combined.length > 3000 ? combined.slice(-3000) : combined;
    return {
      passed: !res.error && res.status === 0,
      exitCode: res.status ?? 1,
      output: tail,
      isolation: spec.backend,
    };
  } finally {
    rmSync(ephemeralHome, { recursive: true, force: true });
  }
}

/**
 * Systemic preflight gate: verify the mirror's `test_command` compiles and passes on the unmodified pinned `main`
 * commit inside a disposable zero-secret sandbox before attempting patch synthesis.
 */
export function verifyBaselineTestCommand(opts: {
  mirrorCloneDir: string;
  testCommand: string;
  cacheDir?: string;
  timeoutMs?: number;
  sandboxOptions?: SandboxExecutionOptions;
}): { passed: boolean; exitCode: number; output: string; durationMs: number; isolation?: ResolvedSandboxBackend } {
  const started = Date.now();
  const sandboxDir = mkdtempSync(join(tmpdir(), "shrincs-preflight-"));
  const ephemeralHome = mkdtempSync(join(tmpdir(), "shrincs-preflight-home-"));
  try {
    const cloneRes = spawnSync("git", ["clone", "--quiet", "--no-hardlinks", opts.mirrorCloneDir, sandboxDir], {
      encoding: "utf8",
      env: buildZeroSecretSandboxEnv({ homeDir: ephemeralHome }),
    });
    if (cloneRes.status !== 0) {
      return {
        passed: false,
        exitCode: cloneRes.status ?? 1,
        output: `preflight clone failed: ${(cloneRes.stderr || "").slice(0, 400)}`,
        durationMs: Date.now() - started,
      };
    }
    const run = runSandboxTestCommand(
      sandboxDir,
      opts.testCommand,
      opts.timeoutMs ?? 300_000,
      opts.cacheDir,
      opts.sandboxOptions,
    );
    return { ...run, durationMs: Date.now() - started };
  } finally {
    rmSync(sandboxDir, { recursive: true, force: true });
    rmSync(ephemeralHome, { recursive: true, force: true });
  }
}

function readRelevantFiles(sandboxDir: string, targetFiles: readonly string[], maxBytesTotal = 80_000): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = [];
  let total = 0;
  for (const rel of targetFiles) {
    try {
      const safe = assertSafeRelativePath(rel);
      const abs = join(sandboxDir, safe);
      if (!existsSync(abs)) continue;
      let content = readFileSync(abs, "utf8");
      if (content.length > 30_000) {
        content = content.slice(0, 30_000) + "\n... [truncated]";
      }
      if (total + content.length > maxBytesTotal) break;
      total += content.length;
      out.push({ path: safe, content });
    } catch {
      // skip invalid paths
    }
  }
  return out;
}

const PATCH_SYSTEM_PROMPT = `You are a careful, senior open-source engineer writing a minimal, surgical, test-verified Pull Request against a pinned repository commit.
STRICT RULES:
- Make ONLY the smallest, cleanest change needed to address the cited findings (never refactor unrelated code).
- Keep edits under 400 changed lines and <= 8 files.
- Never touch .github/workflows/, .git/, or any CI config.
- Add or update unit tests whenever you change executable code so the fix is directly proven.
- Write plain, developer-friendly prose with zero internal jargon (no "REQ-*", "centipoints", "shrincs-gate", "work packet", "graveyard") and zero bare @mentions or clickable upstream GitHub URLs.
- Return ONLY valid JSON with exact search-and-replace snippets ("target" must appear verbatim and uniquely in the file) or "createContent" for new test files.`;

function buildPatchPrompt(opts: {
  sourceRepo: string;
  plan: ProposalPlan;
  findings: readonly EnrichedMirrorFinding[];
  files: ReadonlyArray<{ path: string; content: string }>;
  testCommand: string;
  priorFailure?: string;
}): string {
  const findingContext = opts.findings.map((f) => ({
    id: f.findingId,
    severity: f.severity,
    type: f.findingType,
    title: f.title,
    summary: f.summary,
    theIssue: (f.theIssue ?? "").slice(0, 1200),
    whatWouldFixIt: (f.whatWouldFixIt ?? "").slice(0, 800),
    pinnedPaths: f.pinnedPaths,
  }));

  const fileBlocks = opts.files
    .map((f) => `--- FILE: ${f.path} ---\n${f.content}\n--- END FILE: ${f.path} ---`)
    .join("\n\n");

  return [
    `Repository: ${opts.sourceRepo}`,
    `Proposal: proposal/${opts.plan.slug} — ${opts.plan.title}`,
    `Question: ${opts.plan.question}`,
    `Edit plan: ${opts.plan.editPlan ?? opts.plan.summary}`,
    `Test command that MUST pass: ${opts.testCommand}`,
    "",
    "Grouped findings:",
    JSON.stringify(findingContext, null, 2),
    "",
    "Current file contents at pinned commit:",
    fileBlocks || "(No target files preloaded; create a focused test or doc file only if appropriate.)",
    ...(opts.priorFailure
      ? ["", "PREVIOUS ATTEMPT FAILED — fix the exact error below and return corrected JSON:", opts.priorFailure.slice(0, 2000)]
      : []),
    "",
    "Respond ONLY with JSON matching this schema:",
    `{
  "commitTitle": "Short imperative commit headline (<= 72 chars)",
  "commitBody": "2-3 sentences explaining the change and which FND-* IDs it resolves.",
  "edits": [
    {
      "path": "relative/path/to/file",
      "target": "exact verbatim unique snippet from file above",
      "replacement": "exact replacement text"
    }
  ],
  "changeNotes": [
    {
      "file": "relative/path/to/file",
      "reason": "1 concise sentence explaining what changed and why",
      "findingIds": ["FND-000001"]
    }
  ],
  "checksNote": "1-2 sentences describing what the test suite verifies for this change."
}`,
  ].join("\n");
}

function parsePatchSynthesis(raw: unknown): PatchSynthesisOutput {
  const obj = (raw && typeof raw === "object" ? raw : {}) as Partial<PatchSynthesisOutput>;
  if (!Array.isArray(obj.edits) || obj.edits.length === 0) {
    throw new Error("Patch synthesis returned zero edits");
  }
  const changeNotes: ChangeNote[] = Array.isArray(obj.changeNotes)
    ? obj.changeNotes
        .filter((n): n is ChangeNote => Boolean(n && typeof n.file === "string" && typeof n.reason === "string"))
        .map((n) => ({
          file: n.file.trim(),
          reason: n.reason.trim(),
          findingIds: Array.isArray(n.findingIds) ? n.findingIds.map(String) : [],
        }))
    : [];
  return {
    edits: obj.edits,
    changeNotes,
    commitTitle: String(obj.commitTitle ?? "Apply reviewed fix").trim().slice(0, 72),
    commitBody: String(obj.commitBody ?? "").trim(),
    checksNote: typeof obj.checksNote === "string" ? obj.checksNote.trim() : undefined,
  };
}

/**
 * Synthesize, test, and mechanically gate a single Draft PR proposal inside a disposable zero-secret sandbox.
 */
export async function synthesizeAndVerifyProposal(opts: {
  sourceRepo: string;
  mirrorRepo: string;
  pinnedCommit: string;
  mirrorCloneDir: string;
  plan: ProposalPlan;
  findings: readonly EnrichedMirrorFinding[];
  testCommand: string;
  docsTestCommand?: string;
  cacheDir?: string;
  limits: PatchCheckLimits;
  llmComplete: LlmCompleteFn;
  renderPrBody: (args: {
    plan: ProposalPlan;
    findings: readonly EnrichedMirrorFinding[];
    changeNotes: readonly ChangeNote[];
    testCommand: string;
    testSummary: string;
    checksNote?: string;
  }) => string;
  maxAttempts?: number;
  testTimeoutMs?: number;
  sandboxOptions?: SandboxExecutionOptions;
}): Promise<{ ok: true; verified: VerifiedProposal } | { ok: false; reason: string }> {
  const maxAttempts = opts.maxAttempts ?? 2;
  let priorFailure: string | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const sandboxDir = mkdtempSync(join(tmpdir(), `shrincs-patch-${opts.plan.slug.slice(0, 20)}-`));
    const ephemeralHome = mkdtempSync(join(tmpdir(), "shrincs-patch-home-"));
    try {
      const gitEnv = buildZeroSecretSandboxEnv({ homeDir: ephemeralHome });
      // Export a clean git checkout of the mirror's frozen main commit into the disposable sandbox.
      const cloneRes = spawnSync("git", ["clone", "--quiet", "--no-hardlinks", opts.mirrorCloneDir, sandboxDir], {
        encoding: "utf8",
        env: gitEnv,
      });
      if (cloneRes.status !== 0) {
        return { ok: false, reason: `sandbox clone failed: ${(cloneRes.stderr || "").slice(0, 300)}` };
      }

      const files = readRelevantFiles(sandboxDir, opts.plan.targetFiles);
      const raw = await opts.llmComplete({
        system: PATCH_SYSTEM_PROMPT,
        prompt: buildPatchPrompt({
          sourceRepo: opts.sourceRepo,
          plan: opts.plan,
          findings: opts.findings,
          files,
          testCommand: opts.testCommand,
          priorFailure,
        }),
        maxTokens: 16000,
      });

      const synth = parsePatchSynthesis(extractJsonBlock(raw));
      const applied = applyFileEdits(sandboxDir, synth.edits);
      if (!applied.ok) {
        priorFailure = `Edit application error: ${applied.error}`;
        continue;
      }

      // Stage new files so `git diff --cached` produces a full unified diff including newly created tests.
      spawnSync("git", ["add", "-A"], { cwd: sandboxDir, env: gitEnv });
      const diffRes = spawnSync("git", ["diff", "--cached"], {
        cwd: sandboxDir,
        encoding: "utf8",
        maxBuffer: 10 * 1024 * 1024,
        env: gitEnv,
      });
      const unifiedDiff = diffRes.stdout ?? "";
      if (!unifiedDiff.trim()) {
        priorFailure = "Applied edits produced an empty git diff.";
        continue;
      }

      const docsOnly = isDocsOnlyDiff(applied.touched);
      let effectiveTestCommand = opts.testCommand;
      let testSummary: string;
      if (docsOnly && !opts.docsTestCommand) {
        effectiveTestCommand = "docs-only (no executable code changed)";
        testSummary =
          "Documentation-only patch verified via clean git apply, ADR 0048 mechanical checks, and Protocol F5/jargon lint (no executable code modified).";
      } else {
        effectiveTestCommand = docsOnly && opts.docsTestCommand ? opts.docsTestCommand : opts.testCommand;
        const testRun = runSandboxTestCommand(
          sandboxDir,
          effectiveTestCommand,
          opts.testTimeoutMs ?? 180_000,
          opts.cacheDir,
          opts.sandboxOptions,
        );
        if (!testRun.passed) {
          priorFailure = `Test command \`${effectiveTestCommand}\` failed (exit ${testRun.exitCode}):\n${testRun.output}`;
          continue;
        }
        testSummary = `\`${effectiveTestCommand}\` passed (exit 0).`;
      }

      const commitMessage = `${synth.commitTitle}\n\n${synth.commitBody || `Addresses ${opts.plan.findingIds.join(", ")}.`}`.trim();
      const prBody = opts.renderPrBody({
        plan: opts.plan,
        findings: opts.findings,
        changeNotes: synth.changeNotes,
        testCommand: effectiveTestCommand,
        testSummary,
        checksNote: synth.checksNote,
      });

      const check = checkPatchCandidate(
        {
          findingId: opts.plan.findingIds[0] ?? "FND-000000",
          mirrorRepo: opts.mirrorRepo,
          pinnedCommit: opts.pinnedCommit,
          unifiedDiff,
          commitMessage,
          prBody,
          testsPassed: true,
          testCommand: effectiveTestCommand,
        },
        opts.limits,
      );
      if (!check.ok) {
        priorFailure = `ADR 0048 patch checker rejected candidate:\n${check.issues.map((i) => `- [${i.rule}] ${i.message}`).join("\n")}`;
        continue;
      }

      return {
        ok: true,
        verified: {
          plan: opts.plan,
          branch: `proposal/${opts.plan.slug}`,
          unifiedDiff,
          filesChanged: check.files,
          addedLines: check.addedLines,
          removedLines: check.removedLines,
          commitMessage,
          changeNotes: synth.changeNotes,
          testCommand: effectiveTestCommand,
          testPassed: true,
          testSummary,
        },
      };
    } catch (err) {
      priorFailure = err instanceof Error ? err.message : String(err);
    } finally {
      rmSync(sandboxDir, { recursive: true, force: true });
      rmSync(ephemeralHome, { recursive: true, force: true });
    }
  }

  return { ok: false, reason: priorFailure ?? "Patch synthesis failed after retries" };
}

/**
 * Verify 3-way combined merge compatibility across a set of verified proposal diffs in a disposable checkout.
 */
export function checkCombinedCompatibility(
  mirrorCloneDir: string,
  proposals: readonly VerifiedProposal[],
): CombinedCompatibilityResult {
  if (proposals.length === 0) {
    return { checkedBranches: [], cleanMerge: true, conflictingBranches: [], changedFiles: [], detail: "No proposals to combine." };
  }
  const scratch = mkdtempSync(join(tmpdir(), "shrincs-combined-"));
  const ephemeralHome = mkdtempSync(join(tmpdir(), "shrincs-combined-home-"));
  try {
    const env = {
      ...buildZeroSecretSandboxEnv({ homeDir: ephemeralHome }),
      GIT_AUTHOR_NAME: "shrincs-mirror-bot",
      GIT_AUTHOR_EMAIL: "ops+mirror@shrincs.review",
      GIT_COMMITTER_NAME: "shrincs-mirror-bot",
      GIT_COMMITTER_EMAIL: "ops+mirror@shrincs.review",
    };
    spawnSync("git", ["clone", "--quiet", "--no-hardlinks", mirrorCloneDir, scratch], { env });
    const conflicting: string[] = [];
    const checked: string[] = [];

    for (const p of proposals) {
      checked.push(p.branch);
      const applyRes = spawnSync("git", ["apply", "--3way", "-"], {
        cwd: scratch,
        input: p.unifiedDiff,
        encoding: "utf8",
        env,
      });
      if (applyRes.status !== 0) {
        conflicting.push(p.branch);
        // Reset conflicted paths back to HEAD so remaining proposals can still be checked.
        spawnSync("git", ["checkout", "--", "."], { cwd: scratch, env });
        spawnSync("git", ["clean", "-fd"], { cwd: scratch, env });
      } else {
        spawnSync("git", ["add", "-A"], { cwd: scratch, env });
        spawnSync("git", ["commit", "-q", "-m", `Combine ${p.branch}`], { cwd: scratch, env });
      }
    }

    const filesRes = spawnSync("git", ["diff", "--name-only", "origin/main..HEAD"], {
      cwd: scratch,
      encoding: "utf8",
      env,
    });
    const changedFiles = (filesRes.stdout ?? "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      checkedBranches: checked,
      cleanMerge: conflicting.length === 0,
      conflictingBranches: conflicting,
      changedFiles,
      detail:
        conflicting.length === 0
          ? `All ${checked.length} proposal branches combined cleanly onto pinned main (${changedFiles.length} total files touched).`
          : `${conflicting.length} of ${checked.length} proposal branches had overlapping hunks: ${conflicting.join(", ")}.`,
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
    rmSync(ephemeralHome, { recursive: true, force: true });
  }
}
