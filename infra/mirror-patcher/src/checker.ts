/**
 * Out-of-runner mechanical patch checker for sandboxed mirror Fix PRs (ADR 0048 defense-in-depth pattern).
 *
 * The sandboxed patch-writer agent runs with ZERO network access and ZERO GitHub/AWS secrets, returning only a
 * unified diff, commit message, and sandbox test transcript. Before the mirror worker ever pushes a branch or opens
 * a Pull Request on `shrincsnet/review-*`, this mechanical checker independently verifies:
 *  1. Sandbox tests passed (`testsPassed === true`).
 *  2. Unified diff touches only safe paths (no `..`, no absolute paths, no `.github/workflows/`, no `.git/`, no secrets).
 *  3. File count and changed-line count stay within `config/mirrors.yaml` `patch_writer` bounds.
 *  4. Commit message and PR description pass `lintMirrorText()` (Protocol F5 + zero internal jargon).
 */
import { posix as posixPath } from "node:path";
import { lintMirrorText } from "../../../checker/src/mirror-docs.ts";

export interface PatchCandidate {
  findingId: string;
  mirrorRepo: string;
  pinnedCommit: string;
  unifiedDiff: string;
  commitMessage: string;
  prBody: string;
  testsPassed: boolean;
  testCommand?: string;
}

export interface PatchCheckLimits {
  maxFiles: number;
  maxChangedLines: number;
  forbiddenPrefixes?: readonly string[];
}

export interface PatchCheckIssue {
  rule: string;
  message: string;
}

export interface PatchCheckResult {
  ok: boolean;
  files: string[];
  addedLines: number;
  removedLines: number;
  issues: PatchCheckIssue[];
}

const DEFAULT_FORBIDDEN_PREFIXES = [
  ".github/workflows/",
  ".github/actions/",
  ".git/",
  ".gitlab-ci.yml",
  ".circleci/",
  ".gitmodules",
  ".gitattributes",
  ".githooks/",
  ".husky/",
];

const ALLOWED_FILE_MODES = new Set(["100644", "100755"]);

const SECRET_PATTERNS: ReadonlyArray<{ re: RegExp; name: string }> = [
  { re: /\bgh[psou]_[A-Za-z0-9]{20,}\b/, name: "GitHub token" },
  { re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/, name: "GitHub fine-grained PAT" },
  { re: /\bAKIA[0-9A-Z]{16}\b/, name: "AWS access key ID" },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, name: "private key block" },
];

function validateDiffPath(rawPath: string): string | null {
  if (!rawPath || rawPath.startsWith("/") || rawPath.includes("\0") || rawPath.includes("\\") || rawPath.includes('"')) {
    return null;
  }
  const rawSegs = rawPath.split("/");
  if (rawSegs.some((s) => s === "..")) return null;
  const norm = posixPath.normalize(rawPath);
  if (!norm || norm === "." || norm.startsWith("/") || norm.endsWith("/")) return null;
  const segs = norm.split("/");
  for (const s of segs) {
    const low = s.toLowerCase();
    if (!s || s === "." || s === ".." || low === ".git") return null;
  }
  return norm;
}

export function parseUnifiedDiffStats(diff: string): {
  files: string[];
  addedLines: number;
  removedLines: number;
  invalidPaths: string[];
  unsafeFeatures: string[];
} {
  const files = new Set<string>();
  const invalidPaths: string[] = [];
  const unsafeFeatures: string[] = [];
  let addedLines = 0;
  let removedLines = 0;
  let inHunk = false;

  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("diff --git ")) {
      inHunk = false;
      if (line.startsWith('diff --git "') || line.includes(' "a/') || line.includes(' "b/')) {
        unsafeFeatures.push(`quoted diff --git header not allowed: ${line.slice(0, 120)}`);
        continue;
      }
      const hdr = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (!hdr) {
        unsafeFeatures.push(`malformed diff --git header: ${line.slice(0, 120)}`);
        continue;
      }
      for (const p of [hdr[1]!, hdr[2]!]) {
        const safe = validateDiffPath(p);
        if (!safe) invalidPaths.push(p);
        else files.add(safe);
      }
      continue;
    }

    if (!inHunk) {
      if (line.startsWith('+++ "') || line.startsWith('--- "')) {
        unsafeFeatures.push(`quoted diff path header not allowed: ${line.slice(0, 120)}`);
        continue;
      }
      if (line.startsWith("+++ ")) {
        const rest = line.slice(4);
        if (rest === "/dev/null") continue;
        if (!rest.startsWith("b/")) {
          invalidPaths.push(rest);
          continue;
        }
        const p = rest.slice(2);
        const safe = validateDiffPath(p);
        if (!safe) invalidPaths.push(p);
        else files.add(safe);
        continue;
      }
      if (line.startsWith("--- ")) {
        const rest = line.slice(4);
        if (rest === "/dev/null") continue;
        if (!rest.startsWith("a/")) {
          invalidPaths.push(rest);
          continue;
        }
        const p = rest.slice(2);
        const safe = validateDiffPath(p);
        if (!safe) invalidPaths.push(p);
        else files.add(safe);
        continue;
      }
      const newFileMode = /^new file mode (\d+)$/.exec(line);
      if (newFileMode) {
        if (!ALLOWED_FILE_MODES.has(newFileMode[1]!)) {
          unsafeFeatures.push(`disallowed new file mode ${newFileMode[1]!} (only 100644/100755 permitted)`);
        }
        continue;
      }
      const newMode = /^new mode (\d+)$/.exec(line);
      if (newMode) {
        if (!ALLOWED_FILE_MODES.has(newMode[1]!)) {
          unsafeFeatures.push(`disallowed file mode change ${newMode[1]!} (only 100644/100755 permitted)`);
        }
        continue;
      }
      if (
        line.startsWith("rename from ") ||
        line.startsWith("rename to ") ||
        line.startsWith("copy from ") ||
        line.startsWith("copy to ")
      ) {
        unsafeFeatures.push(`diff rename/copy header not allowed: ${line.slice(0, 120)}`);
        continue;
      }
      if (line === "GIT binary patch" || /^Binary files .+ differ$/.test(line)) {
        unsafeFeatures.push(`binary patch not allowed: ${line.slice(0, 120)}`);
        continue;
      }
      if (line.startsWith("@@ ")) {
        inHunk = true;
        continue;
      }
      continue;
    }

    if (line.startsWith("+") && !line.startsWith("+++")) addedLines++;
    else if (line.startsWith("-") && !line.startsWith("---")) removedLines++;
  }

  return { files: [...files].sort(), addedLines, removedLines, invalidPaths, unsafeFeatures };
}

export function checkPatchCandidate(candidate: PatchCandidate, limits: PatchCheckLimits): PatchCheckResult {
  const issues: PatchCheckIssue[] = [];

  if (!candidate.mirrorRepo.toLowerCase().startsWith("shrincsnet/")) {
    issues.push({ rule: "patch.f4-org-only", message: `mirrorRepo ${candidate.mirrorRepo} is outside shrincsnet/` });
  }
  if (!candidate.testsPassed) {
    issues.push({ rule: "patch.tests-required", message: "sandbox test suite did not pass" });
  }
  if (!candidate.unifiedDiff.trim()) {
    issues.push({ rule: "patch.empty-diff", message: "unifiedDiff is empty" });
  }

  const stats = parseUnifiedDiffStats(candidate.unifiedDiff);
  if (stats.invalidPaths.length > 0) {
    issues.push({ rule: "patch.unsafe-path", message: `unsafe path(s) in diff: ${stats.invalidPaths.join(", ")}` });
  }
  for (const reason of stats.unsafeFeatures) {
    issues.push({ rule: "patch.unsafe-diff", message: reason });
  }
  if (stats.files.length === 0 && candidate.unifiedDiff.trim()) {
    issues.push({ rule: "patch.no-file-headers", message: "unifiedDiff contains no valid file headers" });
  }
  if (stats.files.length > limits.maxFiles) {
    issues.push({
      rule: "patch.max-files",
      message: `diff touches ${stats.files.length} files (limit ${limits.maxFiles})`,
    });
  }
  const changed = stats.addedLines + stats.removedLines;
  if (changed > limits.maxChangedLines) {
    issues.push({
      rule: "patch.max-lines",
      message: `diff changes ${changed} lines (limit ${limits.maxChangedLines})`,
    });
  }

  const forbidden = [...DEFAULT_FORBIDDEN_PREFIXES, ...(limits.forbiddenPrefixes ?? [])];
  for (const file of stats.files) {
    const norm = file.toLowerCase();
    const segs = norm.split("/");
    let blocked = false;
    for (const pre of forbidden) {
      const preLower = pre.toLowerCase();
      if (preLower.endsWith("/")) {
        if (norm === preLower.slice(0, -1) || norm.startsWith(preLower)) {
          blocked = true;
          break;
        }
      } else if (norm === preLower || norm.startsWith(`${preLower}/`)) {
        blocked = true;
        break;
      }
    }
    if (!blocked && segs.some((s) => s === ".gitmodules" || s === ".gitattributes")) {
      blocked = true;
    }
    if (blocked) {
      issues.push({ rule: "patch.forbidden-path", message: `diff modifies forbidden path "${file}"` });
    }
  }

  for (const { re, name } of SECRET_PATTERNS) {
    if (re.test(candidate.unifiedDiff) || re.test(candidate.commitMessage) || re.test(candidate.prBody)) {
      issues.push({ rule: "patch.secret-detected", message: `potential ${name} detected in patch payload` });
    }
  }

  for (const lint of lintMirrorText(`${candidate.commitMessage}\n${candidate.prBody}`)) {
    issues.push({ rule: `patch.${lint.rule}`, message: lint.message });
  }

  return {
    ok: issues.length === 0,
    files: stats.files,
    addedLines: stats.addedLines,
    removedLines: stats.removedLines,
    issues,
  };
}
