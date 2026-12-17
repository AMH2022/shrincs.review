/**
 * Stage 3 & Stage 4: High-craft Draft PR, Grouped Decision Issue, and `review-dossier` branch renderers
 * (modeled on the `Rob1Ham/shrincs-bip` format, hard-gated by Protocol F5 sanitization & jargon linting).
 */
import { lintMirrorText, mirrorLabelsForFinding, sanitizeMirrorOutbound } from "../../../checker/src/mirror-docs.ts";
import type {
  ChangeNote,
  CombinedCompatibilityResult,
  EnrichedMirrorFinding,
  ProposalPlan,
  TriageManifest,
  VerifiedProposal,
} from "./types.ts";

export interface PublishedPrLink {
  slug: string;
  branch: string;
  number: number;
  url: string;
  title: string;
  severity: string;
  findingIds: string[];
  testSummary: string;
}

export interface PublishedDecisionLink {
  slug: string;
  number: number;
  url: string;
  title: string;
  question: string;
  severity: string;
  findingIds: string[];
}

/** Render a dev-friendly Draft PR body matching the `Rob1Ham/shrincs-bip` standard. */
export function renderCuratedDraftPrBody(opts: {
  siteOrigin: string;
  mirrorRepo: string;
  sourceRepo: string;
  pinnedCommit: string;
  plan: ProposalPlan;
  findings: readonly EnrichedMirrorFinding[];
  changeNotes: readonly ChangeNote[];
  testCommand: string;
  testSummary: string;
  checksNote?: string;
}): string {
  const origin = opts.siteOrigin.replace(/\/$/, "");
  const shortSha = opts.pinnedCommit.slice(0, 12);
  const hasReviewNeeded = opts.findings.some((f) => f.reviewNeeded);
  const evidenceLinks = opts.findings
    .map(
      (f) =>
        `[${f.findingId}](${origin}/findings/${f.findingId}/) (${f.severity}${f.reviewNeeded ? ", review-needed" : ""}, ${f.supportingReviews} review${f.supportingReviews === 1 ? "" : "s"})`,
    )
    .join(" · ");

  const lines: string[] = [
    ...(hasReviewNeeded
      ? [
          "> **Review needed:** One or more findings in this draft proposal are still awaiting final confirmation, maintainer decision, or formal prover verification on shrincs.review. Shared with the `review-needed` label so maintainers have the full picture.",
          "",
        ]
      : []),
    `**${opts.plan.question}** ${opts.plan.summary}`,
    "",
    "## Evidence and scope",
    "",
    evidenceLinks || opts.plan.findingIds.map((id) => `[${id}](${origin}/findings/${id}/)`).join(" · "),
    "",
  ];

  for (const f of opts.findings) {
    const statusNote = f.reviewNeeded ? ` — _review-needed: ${f.reviewNeededReason ?? "awaiting final review"}_` : "";
    lines.push(`- **${f.findingId}** (${f.severity}): ${f.title}${statusNote}`);
  }

  if (opts.changeNotes.length > 0) {
    lines.push("", "## Changes and sources", "", "| Proposed file | Reason and source |", "| --- | --- |");
    for (const note of opts.changeNotes) {
      const refs = note.findingIds.map((id) => `[${id}](${origin}/findings/${id}/)`).join(" · ");
      const fileLink = `[${note.file}](https://github.com/${opts.mirrorRepo}/blob/proposal/${opts.plan.slug}/${note.file})`;
      lines.push(`| ${fileLink} | ${note.reason}${refs ? ` ${refs}.` : ""} |`);
    }
  }

  lines.push(
    "",
    "## Checks",
    "",
    ...(opts.checksNote ? [opts.checksNote, ""] : []),
    `- Verified in an isolated zero-secret checkout against \`${opts.sourceRepo}\` pinned commit \`${shortSha}\`.`,
    `- ${opts.testSummary}`,
    `- Passed mechanical diff bounds & secret scan checks.`,
    "",
    "---",
    "",
    "### Maintainer feedback",
    "",
    "AI-assisted draft proposal targeting the frozen pinned base commit. Add a label (`useful`, `already-fixed`, `intended-behavior`, `not-useful`, `invalid`, `severity-too-high`) or leave a short comment — upstream maintainers have final say here.",
    "",
    `<!-- shrincs-finding-ids: ${opts.plan.findingIds.join(", ")} -->`,
    ...(opts.plan.findingIds[0] ? [`<!-- shrincs-finding-id: ${opts.plan.findingIds[0]} -->`] : []),
    `<!-- shrincs-proposal-slug: proposal/${opts.plan.slug} -->`,
  );

  return sanitizeMirrorOutbound(lines.join("\n"));
}

/** Render a grouped Design-Decision Issue (Bucket B, like `Rob1Ham/shrincs-bip` issues `#17-#21`). */
export function renderGroupedDecisionIssue(opts: {
  siteOrigin: string;
  sourceRepo: string;
  pinnedCommit: string;
  plan: ProposalPlan;
  findings: readonly EnrichedMirrorFinding[];
}): { title: string; body: string; labels: string[] } {
  const origin = opts.siteOrigin.replace(/\/$/, "");
  const shortSha = opts.pinnedCommit.slice(0, 12);
  const title = sanitizeMirrorOutbound(opts.plan.title).slice(0, 180);

  const hasReviewNeeded = opts.findings.some((f) => f.reviewNeeded);
  const lines: string[] = [
    ...(hasReviewNeeded
      ? [
          "> **Review needed:** One or more findings in this issue are still awaiting final confirmation, maintainer decision, or formal prover verification on shrincs.review. Shared with the `review-needed` label so maintainers have the full picture.",
          "",
        ]
      : []),
    `**${opts.plan.question}**`,
    "",
    opts.plan.summary,
    "",
    `> **Grouped design question from [shrincs.review](${origin}/findings/)** · Highest severity: **${opts.plan.severity}** · Pinned commit: \`${shortSha}\` (\`${opts.sourceRepo}\`)`,
    "",
    "## Why this is an issue instead of a PR",
    "",
    opts.plan.rationale || "Addressing these findings requires an upstream maintainer design choice before proposing a code or specification patch.",
    "",
    "## Grouped findings",
    "",
    "| Finding | Severity | Summary |",
    "| --- | --- | --- |",
  ];

  for (const f of opts.findings) {
    const cleanTitle = f.title.replace(/\|/g, "\\|");
    const statusTag = f.reviewNeeded ? ` _(review-needed: ${f.reviewNeededReason ?? "awaiting final review"})_` : "";
    lines.push(`| [${f.findingId}](${origin}/findings/${f.findingId}/) | ${f.severity} | ${cleanTitle}${statusTag} |`);
  }

  lines.push(
    "",
    "## How to respond",
    "",
    "A short comment naming your preferred direction (or labeling `intended-behavior`, `useful`, `already-fixed`, or `invalid`) is all that's needed — once decided, we can generate a clean verified PR or close this out.",
    "",
    `<!-- shrincs-finding-ids: ${opts.plan.findingIds.join(", ")} -->`,
    ...(opts.plan.findingIds[0] ? [`<!-- shrincs-finding-id: ${opts.plan.findingIds[0]} -->`] : []),
    `<!-- shrincs-proposal-slug: decision/${opts.plan.slug} -->`,
  );

  const body = sanitizeMirrorOutbound(lines.join("\n"));
  const baseLabels = mirrorLabelsForFinding({
    severity: opts.plan.severity,
    findingType: opts.plan.findingType,
    kind: "issue",
    reviewNeeded: hasReviewNeeded,
  });
  const labels = [
    ...new Set([
      ...baseLabels.filter((l) => l.startsWith("severity: ")),
      "type: design-decision",
      ...(hasReviewNeeded ? ["review-needed"] : []),
    ]),
  ];

  const lint = lintMirrorText(`${title}\n${body}`);
  if (lint.length > 0) {
    throw new Error(`Decision issue failed F5/jargon lint (${opts.plan.slug}): ${lint.map((i) => i.rule).join(",")}`);
  }
  return { title, body, labels };
}

/** Generate the 4 clean dossier files for the mirror's dedicated `review-dossier` branch (never touching `main`). */
export function renderReviewDossierFiles(opts: {
  siteOrigin: string;
  manifest: TriageManifest;
  publishedPrs: readonly PublishedPrLink[];
  publishedDecisions: readonly PublishedDecisionLink[];
  verifiedProposals: readonly VerifiedProposal[];
  combinedCheck: CombinedCompatibilityResult;
}): Record<string, string> {
  const origin = opts.siteOrigin.replace(/\/$/, "");
  const shortSha = opts.manifest.pinnedCommit.slice(0, 12);

  const readme: string[] = [
    `# Independent Review Dossier — \`${opts.manifest.sourceRepo}\``,
    "",
    `Pinned base commit: \`${shortSha}\` · Generated: \`${opts.manifest.generatedAt}\` · Source: [shrincs.review](${origin}/findings/)`,
    "",
    `This branch (\`review-dossier\`) records how **${opts.manifest.screened.length}** confirmed findings were consolidated into **${opts.publishedPrs.length}** verified Draft PRs and **${opts.publishedDecisions.length}** grouped design-decision issues, leaving \`main\` byte-for-byte identical to the pinned commit.`,
    "",
    "## Verified Draft PRs",
    "",
    opts.publishedPrs.length === 0
      ? "_No Draft PRs opened in this cycle._"
      : [
          "| PR | Branch | Severity | Findings | Summary |",
          "| --- | --- | --- | --- | --- |",
          ...opts.publishedPrs.map(
            (p) =>
              `| [#${p.number}](${p.url}) | \`${p.branch}\` | ${p.severity} | ${p.findingIds.map((id) => `[${id}](${origin}/findings/${id}/)`).join(", ")} | ${p.title.replace(/\|/g, "\\|")} |`,
          ),
        ].join("\n"),
    "",
    "## Grouped Design-Decision Issues",
    "",
    opts.publishedDecisions.length === 0
      ? "_No grouped decision issues opened in this cycle._"
      : [
          "| Issue | Severity | Findings | Decision needed |",
          "| --- | --- | --- | --- |",
          ...opts.publishedDecisions.map(
            (d) =>
              `| [#${d.number}](${d.url}) | ${d.severity} | ${d.findingIds.map((id) => `[${id}](${origin}/findings/${id}/)`).join(", ")} | ${d.question.replace(/\|/g, "\\|")} |`,
          ),
        ].join("\n"),
    "",
    "## Dossier Index",
    "",
    "- [decisions.md](decisions.md) — Disposition of every consolidated proposal and decision group",
    "- [screening.tsv](screening.tsv) — Machine-readable screening table covering 100% of screened findings",
    "- [validation.md](validation.md) — Test commands, pass counts, and 3-way combined compatibility check",
    "",
  ];

  const decisions: string[] = [
    `# Proposal & Decision Index — \`${opts.manifest.sourceRepo}\``,
    "",
    "| Bucket | Slug | Severity | Findings | Title / Question | Rationale |",
    "| --- | --- | --- | --- | --- | --- |",
    ...opts.manifest.proposals.map(
      (p) =>
        `| \`${p.bucket}\` | \`${p.slug}\` | ${p.severity} | ${p.findingIds.join(", ")} | ${p.title.replace(/\|/g, "\\|")} | ${p.rationale.replace(/\|/g, "\\|")} |`,
    ),
    "",
  ];

  const screening: string[] = [
    "finding_id\tseverity\tfinding_type\tbucket\tproposal_slug\treason",
    ...opts.manifest.screened.map((s) =>
      [s.findingId, s.severity, s.findingType, s.bucket, s.proposalSlug ?? "", s.reason.replace(/\s+/g, " ")].join("\t"),
    ),
    "",
  ];

  const validation: string[] = [
    `# Verification & Combined Compatibility — \`${opts.manifest.sourceRepo}\``,
    "",
    `Pinned commit: \`${opts.manifest.pinnedCommit}\``,
    "",
    "## Per-Proposal Sandbox Checks",
    "",
    opts.verifiedProposals.length === 0
      ? "_No sandboxed proposals verified in this cycle._"
      : [
          "| Branch | Files changed | Lines (+/-) | Command | Result |",
          "| --- | --- | --- | --- | --- |",
          ...opts.verifiedProposals.map(
            (v) => `| \`${v.branch}\` | ${v.filesChanged.length} | +${v.addedLines}/-${v.removedLines} | \`${v.testCommand}\` | ${v.testPassed ? "PASS" : "FAIL"} |`,
          ),
        ].join("\n"),
    "",
    "## 3-Way Combined Merge Check",
    "",
    `- Status: **${opts.combinedCheck.cleanMerge ? "CLEAN" : "CONFLICTS DETECTED"}**`,
    `- Detail: ${opts.combinedCheck.detail}`,
    ...(opts.combinedCheck.changedFiles.length > 0
      ? [`- Combined changed files (${opts.combinedCheck.changedFiles.length}): ${opts.combinedCheck.changedFiles.map((f) => `\`${f}\``).join(", ")}`]
      : []),
    "",
  ];

  return {
    "review/README.md": sanitizeMirrorOutbound(readme.join("\n")),
    "review/decisions.md": sanitizeMirrorOutbound(decisions.join("\n")),
    "review/screening.tsv": sanitizeMirrorOutbound(screening.join("\n")),
    "review/validation.md": sanitizeMirrorOutbound(validation.join("\n")),
  };
}
