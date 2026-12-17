/**
 * Plain-English, jargon-free GitHub content generator & outbound safety linter for clean organizational mirror forks.
 *
 * All content published to `shrincsnet/review-*` mirrors passes through:
 *  1. F5 outbound notification neutralization (no raw `@mentions`, no external `owner/repo#N`, no clickable external
 *     GitHub issue/PR/discussion/commit URLs that would trigger cross-repo backlink spam to upstream repositories).
 *  2. Internal jargon removal (zero `REQ-*`, `01 §`, `centipoints`, `LSE-*`, `IMN-*`, `shrincs-gate`, `work packet`,
 *     `claim_class`, or unexplained swarm terminology on human-facing mirror pages).
 */

export interface MirrorLabelSpec {
  name: string;
  color: string;
  description: string;
}

/** Standard human-friendly label catalog ensured on every clean mirror fork. */
export const MIRROR_LABELS: readonly MirrorLabelSpec[] = [
  // Maintainer feedback labels
  { name: "useful", color: "0e8a16", description: "Confirmed helpful finding or fix for this library" },
  { name: "already-fixed", color: "1d76db", description: "Already resolved upstream since the pinned commit" },
  { name: "intended-behavior", color: "fbca04", description: "Working as designed or intentionally out of scope" },
  { name: "not-useful", color: "d93f0b", description: "Low-value, noisy, or not helpful for maintainers" },
  { name: "invalid", color: "b60205", description: "Technically incorrect or cannot be reproduced" },
  { name: "severity-too-high", color: "e99695", description: "Real issue, but practical impact is lower than rated" },
  { name: "severity-too-low", color: "c2e0c6", description: "Real issue with higher practical impact than rated" },
  { name: "needs-repro", color: "5319e7", description: "Needs a smaller or clearer reproduction test" },
  { name: "status: second-look-running", color: "0052cc", description: "Independent swarm reviewers are re-checking with maintainer feedback" },
  // Severity labels (color-coded for quick triage)
  { name: "severity: critical", color: "b60205", description: "Highest verified severity is critical" },
  { name: "severity: high", color: "d93f0b", description: "Highest verified severity is high" },
  { name: "severity: medium", color: "fbca04", description: "Highest verified severity is medium" },
  { name: "severity: low", color: "9be9a8", description: "Highest verified severity is low" },
  { name: "severity: informational", color: "bfdadc", description: "Highest verified severity is informational" },
  // Category & proposal labels
  { name: "type: security", color: "c93c37", description: "Security or cryptographic safety issue" },
  { name: "type: crypto-math", color: "8957e5", description: "Cryptographic or mathematical bound issue" },
  { name: "type: discrepancy", color: "f97316", description: "Spec vs. implementation or cross-document mismatch" },
  { name: "type: spec-ambiguity", color: "7057ff", description: "Specification ambiguity or missing normative rule" },
  { name: "type: bug", color: "d73a4a", description: "Implementation bug or crash" },
  { name: "type: vectors-tests", color: "0e8a16", description: "Test vectors or test coverage gap" },
  { name: "type: docs", color: "0075ca", description: "Documentation or diagram correction" },
  { name: "type: design-decision", color: "5319e7", description: "Grouped design question requiring a maintainer choice before proposing code" },
  { name: "proposal: code-fix", color: "1f883d", description: "Draft PR proposing a verified code, spec, or test change" },
  { name: "proposal: repro-test", color: "0969da", description: "Draft PR adding a reproduction test" },
  { name: "review-needed", color: "d4c5f9", description: "Includes findings still awaiting final confirmation, maintainer decision, or prover verification" },
];

const SEVERITY_LABEL_MAP: Record<string, string> = {
  critical: "severity: critical",
  high: "severity: high",
  medium: "severity: medium",
  low: "severity: low",
  informational: "severity: informational",
};

const TYPE_LABEL_MAP: Record<string, string> = {
  sec: "type: security",
  math: "type: crypto-math",
  discrepancy: "type: discrepancy",
  ambiguity: "type: spec-ambiguity",
  "impl-bug": "type: bug",
  "vector-gap": "type: vectors-tests",
  docs: "type: docs",
};

/** Prefix of auto-managed taxonomy labels (maintainer feedback labels are never overwritten). */
export function isManagedTaxonomyLabel(label: string): boolean {
  const lower = label.trim().toLowerCase();
  return lower.startsWith("severity: ") || lower.startsWith("type: ") || lower.startsWith("proposal: ");
}

/** Extract all unique `FND-*` IDs declared by `<!-- shrincs-finding-id(s): ... -->` HTML markers in a mirror issue or PR body. */
export function extractMirrorFindingIds(body: string): string[] {
  const out = new Set<string>();
  for (const m of body.matchAll(/<!--\s*shrincs-finding-id:\s*(FND-\d{6,})\s*-->/gi)) {
    if (m[1]) out.add(m[1].toUpperCase());
  }
  for (const m of body.matchAll(/<!--\s*shrincs-finding-ids:\s*([\s\S]*?)\s*-->/gi)) {
    for (const id of (m[1] ?? "").matchAll(/FND-\d{6,}/gi)) {
      out.add(id[0].toUpperCase());
    }
  }
  return [...out];
}

/** Compute the color-coded severity, category, and proposal labels for a mirror issue or PR. */
export function mirrorLabelsForFinding(opts: {
  severity: string;
  findingType: string;
  kind?: "issue" | "draft-pr" | "fix-pr";
  reviewNeeded?: boolean;
}): string[] {
  const out: string[] = [];
  const sev = SEVERITY_LABEL_MAP[opts.severity.trim().toLowerCase()];
  if (sev) out.push(sev);
  const typ = TYPE_LABEL_MAP[opts.findingType.trim().toLowerCase()];
  if (typ) out.push(typ);
  if (opts.kind === "fix-pr") out.push("proposal: code-fix");
  else if (opts.kind === "draft-pr") out.push("proposal: repro-test");
  if (opts.reviewNeeded) out.push("review-needed");
  return out;
}

export interface MirrorWelcomeInput {
  sourceRepo: string;
  mirrorRepo: string;
  pinnedCommit: string;
  siteOrigin: string;
  pinKey: string;
}

export interface MirrorFindingInput {
  findingId: string;
  title: string;
  severity: string;
  findingType: string;
  sourceRepo: string;
  pinnedCommit: string;
  siteOrigin: string;
  summary: string;
  whatTextSays?: string;
  theIssue?: string;
  doesItMatter?: string;
  whatWouldFixIt?: string;
  supportingReviews: number;
  reproSummary?: string;
  kind: "issue" | "draft-pr" | "fix-pr";
  branch?: string;
}

export interface MirrorLintIssue {
  rule: "f5.mention" | "f5.cross-ref" | "f5.upstream-url" | "docs.jargon";
  match: string;
  message: string;
}

const EXTERNAL_GH_LINK_RE =
  /https?:\/\/(?:www\.)?github\.com\/(?!shrincsnet\/)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/(?:issues|pull|pulls|discussions|commit|commits)\b(?:[^\s)\]`"'<>]*[^\s)\]`"'<>.,;:!?])?/gi;
const EXTERNAL_GH_MD_LINK_RE =
  /\[([^\]]+)\]\((https?:\/\/(?:www\.)?github\.com\/(?!shrincsnet\/)[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:issues|pull|pulls|discussions|commit|commits)[^)\s]*)\)/gi;
const BARE_MENTION_RE = /(?<![A-Za-z0-9_/-])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\/[A-Za-z0-9_.-]+)?)\b/g;
const CROSS_REF_RE = /(?<![A-Za-z0-9_/-])(?!shrincsnet\/)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)#(\d+)\b/gi;
const COMMIT_REF_RE = /(?<![A-Za-z0-9_/-])(?!shrincsnet\/)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@([0-9a-f]{7,40})\b/gi;
const SANITIZE_COMBINED_RE = new RegExp(
  [EXTERNAL_GH_LINK_RE.source, COMMIT_REF_RE.source, CROSS_REF_RE.source, BARE_MENTION_RE.source].join("|"),
  "gi",
);

const JARGON_PATTERNS: ReadonlyArray<{ re: RegExp; label: string }> = [
  { re: /\bREQ-\d{3,}\b/g, label: "internal requirement code (REQ-*)" },
  { re: /\b0[123]\s*§\s*\d+/g, label: "internal spec section code (01/02/03 §)" },
  { re: /\bcentipoints?\b/gi, label: "internal scoring unit (centipoints)" },
  { re: /\bLSE-\d{5,}\b/g, label: "internal lease ID (LSE-*)" },
  { re: /\bIMN-\d{5,}\b/g, label: "internal implementer entry ID (IMN-*)" },
  { re: /\bshrincs-gate\b/gi, label: "internal CI check name (shrincs-gate)" },
  { re: /\bwork packet\b/gi, label: "internal swarm jargon (work packet)" },
  { re: /\bclaim_class\b/gi, label: "internal schema field (claim_class)" },
  { re: /\bnull-result graveyard\b/gi, label: "internal swarm jargon (graveyard)" },
];

interface MarkdownSegment {
  text: string;
  isCode: boolean;
}

const FENCE_OPEN_RE = /^(?: {0,3}(?:> ?)*) {0,3}(`{3,}|~{3,})(.*)$/;
const FENCE_CLOSE_RE = /^(?: {0,3}(?:> ?)*) {0,3}(`{3,}|~{3,})[ \t]*$/;

/**
 * Scan inline CommonMark/GFM code spans (§6.1) within a non-fenced text chunk.
 * Matches exact backtick-run lengths (`N` opening backticks require an exact run of `N` closing backticks
 * within the same paragraph); unmatched backtick runs remain plain text.
 */
function scanInlineCodeSpans(chunk: string, out: MarkdownSegment[]): void {
  let plainStart = 0;
  let i = 0;
  while (i < chunk.length) {
    if (chunk[i] === "\\" && i + 1 < chunk.length && chunk[i + 1] === "`") {
      i += 2;
      continue;
    }
    if (chunk[i] !== "`") {
      i++;
      continue;
    }
    let runLen = 0;
    while (i + runLen < chunk.length && chunk[i + runLen] === "`") runLen++;

    // Search forward for an exact closing run of `runLen` backticks before a blank line (paragraph break).
    let j = i + runLen;
    let matchedEnd = -1;
    while (j < chunk.length) {
      if (chunk[j] === "\n") {
        let k = j + 1;
        while (k < chunk.length && (chunk[k] === " " || chunk[k] === "\t" || chunk[k] === "\r")) k++;
        if (k < chunk.length && chunk[k] === "\n") break;
        j++;
        continue;
      }
      if (chunk[j] === "`") {
        let closeLen = 0;
        while (j + closeLen < chunk.length && chunk[j + closeLen] === "`") closeLen++;
        if (closeLen === runLen) {
          matchedEnd = j + closeLen;
          break;
        }
        j += closeLen;
        continue;
      }
      j++;
    }

    if (matchedEnd !== -1) {
      if (i > plainStart) out.push({ text: chunk.slice(plainStart, i), isCode: false });
      out.push({ text: chunk.slice(i, matchedEnd), isCode: true });
      i = matchedEnd;
      plainStart = matchedEnd;
    } else {
      i += runLen;
    }
  }
  if (plainStart < chunk.length) {
    out.push({ text: chunk.slice(plainStart), isCode: false });
  }
}

/**
 * Partition Markdown into CommonMark/GFM code blocks/spans (`isCode: true`) and live prose (`isCode: false`),
 * handling both backtick and tilde fenced code blocks (§4.5) and arbitrary-length backtick inline code spans (§6.1).
 */
function tokenizeMarkdownCode(md: string): MarkdownSegment[] {
  const out: MarkdownSegment[] = [];
  const lineRe = /[^\n]*(?:\n|$)/g;
  let plainBuf = "";
  let fenceChar: "`" | "~" | null = null;
  let fenceLen = 0;
  let fenceBuf = "";

  const flushPlain = () => {
    if (plainBuf) {
      scanInlineCodeSpans(plainBuf, out);
      plainBuf = "";
    }
  };

  let m: RegExpExecArray | null;
  while ((m = lineRe.exec(md)) !== null) {
    const rawLine = m[0];
    if (rawLine.length === 0) break;
    const strippedLine = rawLine.replace(/\r?\n$/, "");

    if (fenceChar !== null) {
      fenceBuf += rawLine;
      const closeMatch = FENCE_CLOSE_RE.exec(strippedLine);
      if (closeMatch && closeMatch[1]![0] === fenceChar && closeMatch[1]!.length >= fenceLen) {
        out.push({ text: fenceBuf, isCode: true });
        fenceChar = null;
        fenceLen = 0;
        fenceBuf = "";
      }
      continue;
    }

    const openMatch = FENCE_OPEN_RE.exec(strippedLine);
    if (openMatch) {
      const marker = openMatch[1]!;
      const info = openMatch[2] ?? "";
      // Per CommonMark §4.5, info strings for backtick code fences cannot contain backtick characters.
      if (marker[0] === "~" || !info.includes("`")) {
        flushPlain();
        fenceChar = marker[0] as "`" | "~";
        fenceLen = marker.length;
        fenceBuf = rawLine;
        continue;
      }
    }

    plainBuf += rawLine;
  }

  if (fenceChar !== null && fenceBuf) {
    out.push({ text: fenceBuf, isCode: true });
  }
  flushPlain();
  return out;
}

/**
 * Strip inline code spans and fenced code blocks before linting for clickable links / mentions.
 */
function stripCodeSpans(md: string): string {
  return tokenizeMarkdownCode(md)
    .map((seg) => (seg.isCode ? " ".repeat(seg.text.length) : seg.text))
    .join("");
}

/**
 * Sanitize external GitHub notifications (F5) in prose before posting to a clean mirror repo:
 * - wraps external GitHub issue/PR/commit/discussion URLs (including `www.github.com`) in backticks so GitHub never creates upstream backlinks,
 * - defangs bare `@username` mentions to `` `@username` `` so upstream authors are never pinged,
 * - wraps external `owner/repo#123` and `owner/repo@<sha>` references in backticks.
 */
export function sanitizeMirrorOutbound(md: string): string {
  // Pass 1: unwrap external GitHub markdown links `[label](url)` in plain prose so `url` becomes a code span
  // while `label` stays eligible for mention/cross-ref sanitization in Pass 2.
  const unwrapped = tokenizeMarkdownCode(md)
    .map((seg) =>
      seg.isCode
        ? seg.text
        : seg.text.replace(EXTERNAL_GH_MD_LINK_RE, (_m, label: string, url: string) => `${label} (\`${url}\`)`),
    )
    .join("");

  // Pass 2: wrap bare URLs, commit refs, issue/PR cross-refs, and @mentions in plain prose.
  return tokenizeMarkdownCode(unwrapped)
    .map((seg) => {
      if (seg.isCode) return seg.text;
      SANITIZE_COMBINED_RE.lastIndex = 0;
      if (!SANITIZE_COMBINED_RE.test(seg.text)) return seg.text;
      // Escape any unclosed stray backticks in this plain segment so newly inserted code spans cannot desync.
      const safe = seg.text.replace(/(?<!\\)`/g, "\\`");
      SANITIZE_COMBINED_RE.lastIndex = 0;
      return safe.replace(SANITIZE_COMBINED_RE, (match) => `\`${match}\``);
    })
    .join("");
}

/**
 * Lint mirror-bound Markdown for F5 notification leaks and internal jargon.
 * Returns an empty array when safe and human-friendly.
 */
export function lintMirrorText(md: string): MirrorLintIssue[] {
  const issues: MirrorLintIssue[] = [];
  const plain = stripCodeSpans(md);

  for (const m of plain.matchAll(EXTERNAL_GH_LINK_RE)) {
    issues.push({
      rule: "f5.upstream-url",
      match: m[0],
      message: "Clickable external GitHub issue/PR/commit URL would notify the upstream repository; wrap it in backticks.",
    });
  }
  for (const m of plain.matchAll(CROSS_REF_RE)) {
    issues.push({
      rule: "f5.cross-ref",
      match: `${m[1]}#${m[2]}`,
      message: "Bare external owner/repo#N cross-reference would create an upstream backlink; wrap it in backticks.",
    });
  }
  for (const m of plain.matchAll(COMMIT_REF_RE)) {
    issues.push({
      rule: "f5.cross-ref",
      match: `${m[1]}@${m[2]}`,
      message: "Bare external owner/repo@sha commit reference would create an upstream backlink; wrap it in backticks.",
    });
  }
  for (const m of plain.matchAll(BARE_MENTION_RE)) {
    issues.push({
      rule: "f5.mention",
      match: `@${m[1]}`,
      message: "Bare @mention would send an unsolicited GitHub notification; wrap it in backticks.",
    });
  }
  for (const { re, label } of JARGON_PATTERNS) {
    for (const m of md.matchAll(re)) {
      issues.push({
        rule: "docs.jargon",
        match: m[0],
        message: `Remove ${label} from external maintainer-facing documentation.`,
      });
    }
  }
  return issues;
}

const HUMAN_TYPE: Record<string, string> = {
  sec: "Security issue",
  math: "Cryptographic / mathematical issue",
  ambiguity: "Specification ambiguity",
  discrepancy: "Spec vs. implementation mismatch",
  "impl-bug": "Implementation bug",
  "vector-gap": "Missing test vector / test coverage",
  docs: "Documentation error",
};

/** Render the pinned "Start Here" Welcome Issue for a clean organizational mirror fork. */
export function renderMirrorWelcomeIssue(input: MirrorWelcomeInput): { title: string; body: string } {
  const shortSha = input.pinnedCommit.slice(0, 12);
  const findingsUrl = `${input.siteOrigin.replace(/\/$/, "")}/findings/`;
  const title = "Start Here: How to Browse Findings & Give Feedback";
  const body = sanitizeMirrorOutbound(
    [
      `Welcome! This repository (\`${input.mirrorRepo}\`) is a **clean, read-friendly mirror** of \`${input.sourceRepo}\` pinned at commit \`${shortSha}\`.`,
      "",
      "## Why this mirror exists",
      "",
      "- **Zero disruption to your working repository:** Our automated security review never opens issues, pull requests, comments, or notifications in upstream repositories.",
      "- **Clean Git history:** The default branch stays byte-for-byte identical to the pinned commit so you can cleanly inspect, fetch, or cherry-pick any proposed fix branch without extra commits.",
      "- **Only independently verified findings:** Issues and Pull Requests here represent findings that passed independent peer review on [shrincs.review](" +
        findingsUrl +
        "), written in plain English.",
      "",
      "## How to give feedback (10 seconds)",
      "",
      "Your feedback directly teaches the review swarm what is helpful and what is noise. On any Issue or Pull Request here, you can:",
      "",
      "- Add a label: `useful`, `already-fixed`, `intended-behavior`, `not-useful`, `invalid`, `severity-too-high`, `severity-too-low`, or `needs-repro`.",
      "- Or leave a short comment explaining why (optional quick commands like `/useful`, `/not-useful`, `/intended`, `/invalid`, or `/fixed <commit>` also work).",
      "",
      "**Who decides:** Upstream library maintainers and implementers have **final say** on the classification here. Trusted community reviewers can also comment and suggest tags. If a maintainer flags a finding as `invalid`, `intended-behavior`, or `severity-too-high`, the swarm automatically queues a fresh, independent **second look** that incorporates your explanation.",
      "",
      "## Links",
      "",
      `- Full evidence & peer reviews: ${findingsUrl}`,
      `- Pinned target key: \`${input.pinKey}\` (commit \`${input.pinnedCommit}\`)`,
    ].join("\n"),
  );
  return { title, body };
}

/** Render a plain-English GitHub Issue or Pull Request body for an accepted finding on a clean mirror fork. */
export function renderMirrorFindingPost(input: MirrorFindingInput): { title: string; body: string } {
  const shortSha = input.pinnedCommit.slice(0, 12);
  const findingUrl = `${input.siteOrigin.replace(/\/$/, "")}/findings/${input.findingId}/`;
  const humanType = HUMAN_TYPE[input.findingType] ?? input.findingType;
  const prefix = input.kind === "fix-pr" ? "Fix: " : input.kind === "draft-pr" ? "Repro: " : "";
  const title = sanitizeMirrorOutbound(`${prefix}${input.title}`).slice(0, 180);

  const sections: string[] = [
    `> **Confirmed finding from [shrincs.review](${findingUrl})** · Severity: **${input.severity}** · Category: **${humanType}** · Pinned commit: \`${shortSha}\` (\`${input.sourceRepo}\`)`,
    "",
    "## Summary",
    "",
    input.summary.trim(),
  ];

  if (input.theIssue?.trim()) {
    sections.push("", "## What is happening", "", input.theIssue.trim());
  }
  if (input.doesItMatter?.trim()) {
    sections.push("", "## Why it matters", "", input.doesItMatter.trim());
  }
  if (input.reproSummary?.trim()) {
    sections.push("", "## Reproduction", "", input.reproSummary.trim());
  }
  if (input.whatWouldFixIt?.trim()) {
    sections.push("", "## Suggested fix", "", input.whatWouldFixIt.trim());
  }

  sections.push(
    "",
    "## Verification & full record",
    "",
    `- Independently reviewed by **${input.supportingReviews}** reviewer${input.supportingReviews === 1 ? "" : "s"} against \`${input.sourceRepo}\` commit \`${shortSha}\`.`,
    `- Full write-up, evidence files, and peer reviews: ${findingUrl}`,
    "",
    "---",
    "",
    "### Quick maintainer feedback",
    "",
    "Is this helpful for your library? Add a label (`useful`, `already-fixed`, `intended-behavior`, `not-useful`, `invalid`, `severity-too-high`, `needs-repro`) or drop a short comment.",
    "- Upstream maintainers and implementers have final say on the classification.",
    "- Flagging `invalid`, `intended-behavior`, or `severity-too-high` automatically queues an independent second look using your feedback.",
    "",
    `<!-- shrincs-finding-id: ${input.findingId} -->`,
  );

  const body = sanitizeMirrorOutbound(sections.join("\n"));
  return { title, body };
}

/** Render a brief, polite acknowledgement comment when maintainer feedback triggers a swarm action. */
export function renderFeedbackAckComment(opts: {
  findingId: string;
  siteOrigin: string;
  classification: string;
  secondLookTask?: string | null;
  authoritative: boolean;
}): string {
  const findingUrl = `${opts.siteOrigin.replace(/\/$/, "")}/findings/${opts.findingId}/`;
  const lines = [
    opts.authoritative
      ? `Recorded maintainer classification **${opts.classification}** on [${opts.findingId}](${findingUrl}).`
      : `Recorded trusted reviewer note (**${opts.classification}**) on [${opts.findingId}](${findingUrl}). Upstream maintainers and implementers retain final say on the classification.`,
  ];
  if (opts.secondLookTask) {
    lines.push(
      "",
      `Queued an independent **second look** (\`${opts.secondLookTask}\`) so fresh reviewers re-examine this finding with your feedback included.`,
    );
  }
  return sanitizeMirrorOutbound(lines.join("\n"));
}
