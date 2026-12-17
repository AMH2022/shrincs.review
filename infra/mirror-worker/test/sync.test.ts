import { describe, expect, it } from "vitest";
import type { MirrorsConfig } from "../../../checker/src/mirrors.ts";
import { createGitHubMirrorAdapter } from "../src/runtime.ts";
import { loadMirrorSyncStatus, persistMirrorSyncState, type DdbAttributeValue, type DdbStateClient } from "../src/state.ts";
import {
  extractMirrorProposalSlug,
  isCuratedMirrorIssue,
  runMirrorSyncCycle,
  type ExistingMirrorIssue,
  type MirrorGitHubAdapter,
} from "../src/sync.ts";

const CFG: MirrorsConfig = {
  version: 1,
  mirror_org: "shrincsnet",
  defaults: {
    sync_mode: "pin",
    publish_states: ["accepted"],
    issue_fallback: true,
    draft_repro_prs: true,
    auto_second_look_on: ["invalid", "intended-behavior"],
    patch_writer: { enabled: true, max_files: 12, max_changed_lines: 400 },
  },
  mirrors: [
    {
      key: "libshrincs",
      pin_key: "libshrincs",
      source_repo: "SHRINCS/libshrincs",
      mirror_repo: "shrincsnet/review-libshrincs",
      enabled: true,
      upstream_maintainers: [],
      trusted_reviewers: [],
    },
  ],
};

describe("mirror-worker clean sync & F5/jargon-gated publisher", () => {
  it("syncs pinned base branch, ensures labels + welcome issue, publishes Issue and Fix PR, skips duplicates, and blocks jargon", async () => {
    const openedIssues: Array<{ title: string; body: string }> = [];
    const openedPrs: Array<{ title: string; branch: string; draft: boolean }> = [];
    const apiEvents: unknown[] = [];

    const github: MirrorGitHubAdapter = {
      syncCleanBaseBranch: async ({ targetCommit }) => ({ syncedCommit: targetCommit, updated: true }),
      ensureLabels: async () => {},
      ensureWelcomeIssue: async () => ({ number: 1, created: true }),
      listPublishedFindingIds: async () =>
        new Map([["FND-000001", { number: 2, url: "https://github.com/shrincsnet/review-libshrincs/issues/2", kind: "issue" }]]),
      openIssue: async (_repo, title, body) => {
        openedIssues.push({ title, body });
        return { number: 3, url: "https://github.com/shrincsnet/review-libshrincs/issues/3" };
      },
      openPullRequest: async ({ title, headBranch, draft }) => {
        openedPrs.push({ title, branch: headBranch, draft });
        return { number: 4, url: "https://github.com/shrincsnet/review-libshrincs/pull/4" };
      },
    };

    const res = await runMirrorSyncCycle(
      {
        config: CFG,
        pinsByKey: new Map([
          [
            "libshrincs",
            {
              pinKey: "libshrincs",
              sourceRepo: "SHRINCS/libshrincs",
              branch: "main",
              commit: "e33b4a62a686330f68b043e1c75ff70deeb8db71",
            },
          ],
        ]),
        acceptedFindings: [
          {
            findingId: "FND-000001",
            pinKey: "libshrincs",
            title: "Already published finding",
            severity: "low",
            findingType: "docs",
            summary: "Already mirrored",
            supportingReviews: 2,
          },
          {
            findingId: "FND-000002",
            pinKey: "libshrincs",
            title: "Header length mismatch",
            severity: "high",
            findingType: "impl-bug",
            summary: "Rejects valid roots (see @upstream and https://github.com/SHRINCS/libshrincs/issues/5).",
            supportingReviews: 3,
          },
          {
            findingId: "FND-000003",
            pinKey: "libshrincs",
            title: "Off-by-one padding check",
            severity: "medium",
            findingType: "impl-bug",
            summary: "Allows one extra zero byte in padding verification.",
            supportingReviews: 2,
            fixBranch: "shrincs/fix-fnd-000003",
          },
          {
            findingId: "FND-000004",
            pinKey: "libshrincs",
            title: "Blocked by internal jargon",
            severity: "low",
            findingType: "docs",
            summary: "Mentions REQ-1301 and 500 centipoints directly.",
            supportingReviews: 2,
          },
        ],
        siteOrigin: "https://shrincs.review",
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "test-secret",
      },
      {
        github,
        fetch: (async (_url, init) => {
          apiEvents.push(JSON.parse(String(init?.body ?? "{}")));
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }) as typeof fetch,
      },
    );

    expect(res.mirrorsProcessed).toBe(1);
    expect(res.baseBranchesUpdated).toBe(1);
    expect(res.skippedExisting).toBe(1);
    expect(res.published).toHaveLength(2);
    expect(openedIssues).toHaveLength(1);
    expect(openedIssues[0]!.body).toContain("`@upstream`");
    expect(openedPrs).toEqual([{ title: "Fix: Off-by-one padding check", branch: "shrincs/fix-fnd-000003", draft: false }]);
    expect(res.blockedByLint).toEqual([{ findingId: "FND-000004", rules: ["docs.jargon"] }]);
    expect(apiEvents).toHaveLength(2);
  });

  it("matches findings across extra_pin_keys and deduplicates a finding listed under multiple pins", async () => {
    const openedIssues: string[] = [];
    const github: MirrorGitHubAdapter = {
      syncCleanBaseBranch: async ({ targetCommit }) => ({ syncedCommit: targetCommit, updated: false }),
      ensureLabels: async () => {},
      ensureWelcomeIssue: async () => ({ number: 1, created: false }),
      listPublishedFindingIds: async () => new Map(),
      openIssue: async (_repo, title) => {
        openedIssues.push(title);
        return { number: openedIssues.length + 1, url: `https://github.com/shrincsnet/review-shrincs-bip/issues/${openedIssues.length + 1}` };
      },
      openPullRequest: async () => {
        throw new Error("unexpected PR");
      },
    };

    const res = await runMirrorSyncCycle(
      {
        config: {
          ...CFG,
          mirrors: [
            {
              key: "shrincs-bip",
              pin_key: "bip-src",
              extra_pin_keys: ["bip-impl", "bip-vectors", "bip"],
              source_repo: "SHRINCS/shrincs-bip",
              mirror_repo: "shrincsnet/review-shrincs-bip",
              enabled: true,
              upstream_maintainers: [],
              trusted_reviewers: [],
            },
          ],
        },
        pinsByKey: new Map([
          [
            "bip-src",
            {
              pinKey: "bip-src",
              sourceRepo: "SHRINCS/shrincs-bip",
              branch: "main",
              commit: "aba7b302fbd97059a52f06c3feb2acde9d3f56e0",
            },
          ],
        ]),
        acceptedFindings: [
          {
            findingId: "FND-010001",
            pinKey: "bip-impl",
            title: "Reference script mismatch",
            severity: "medium",
            findingType: "impl-bug",
            summary: "Shared finding across bip-impl and bip.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-010001",
            pinKey: "bip",
            title: "Reference script mismatch",
            severity: "medium",
            findingType: "impl-bug",
            summary: "Shared finding across bip-impl and bip.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-010002",
            pinKey: "bip-vectors",
            title: "Vector generator edge case",
            severity: "low",
            findingType: "impl-bug",
            summary: "Only on bip-vectors.",
            supportingReviews: 2,
          },
        ],
        siteOrigin: "https://shrincs.review",
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "test-secret",
      },
      {
        github,
        fetch: (async () => new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch,
      },
    );

    expect(res.published.map((p) => p.findingId)).toEqual(["FND-010001", "FND-010002"]);
    expect(openedIssues).toHaveLength(2);
  });

  it("reconciles held issues (close), drifted severities (update), creation budgets (pending), and persists DynamoDB tracking state", async () => {
    const closed: Array<{ number: number; comment: string }> = [];
    const updated: Array<{ number: number; title: string; body: string }> = [];
    const opened: string[] = [];

    const github: MirrorGitHubAdapter = {
      syncCleanBaseBranch: async ({ targetCommit }) => ({ syncedCommit: targetCommit, updated: false }),
      ensureLabels: async () => {},
      ensureWelcomeIssue: async () => ({ number: 1, created: false }),
      listPublishedFindingIds: async () =>
        new Map([
          [
            "FND-065001",
            {
              number: 2,
              url: "https://github.com/shrincsnet/review-libshrincs/issues/2",
              kind: "issue",
              state: "open",
              title: "Held finding no longer accepted",
              body: "stale body",
            },
          ],
          [
            "FND-065002",
            {
              number: 3,
              url: "https://github.com/shrincsnet/review-libshrincs/issues/3",
              kind: "issue",
              state: "open",
              title: "Downgraded finding",
              body: "old high-severity body",
            },
          ],
          [
            "FND-065099",
            {
              number: 99,
              url: "https://github.com/shrincsnet/review-libshrincs/issues/99",
              kind: "issue",
              state: "open",
              labels: ["severity: medium", "type: design-decision", "review-needed"],
              title: "Escalated finding tagged review-needed",
              body: "shared with review-needed label",
            },
          ],
        ]),
      openIssue: async (_repo, title) => {
        opened.push(title);
        return { number: 3 + opened.length, url: `https://github.com/shrincsnet/review-libshrincs/issues/${3 + opened.length}` };
      },
      openPullRequest: async () => {
        throw new Error("unexpected PR");
      },
      updateIssue: async (_repo, number, title, body) => {
        updated.push({ number, title, body });
      },
      closeIssue: async (_repo, number, comment) => {
        closed.push({ number, comment });
      },
    };

    const res = await runMirrorSyncCycle(
      {
        config: CFG,
        pinsByKey: new Map([
          [
            "libshrincs",
            {
              pinKey: "libshrincs",
              sourceRepo: "SHRINCS/libshrincs",
              branch: "main",
              commit: "e33b4a62a686330f68b043e1c75ff70deeb8db71",
            },
          ],
        ]),
        acceptedFindings: [
          {
            findingId: "FND-065002",
            pinKey: "libshrincs",
            title: "Downgraded finding",
            severity: "informational",
            findingType: "docs",
            summary: "Now informational.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-065003",
            pinKey: "libshrincs",
            title: "First new finding within budget",
            severity: "medium",
            findingType: "impl-bug",
            summary: "Published in this cycle.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-065004",
            pinKey: "libshrincs",
            title: "Second new finding deferred to next 6h cycle",
            severity: "low",
            findingType: "docs",
            summary: "Deferred by maxNewPerMirror=1.",
            supportingReviews: 2,
          },
        ],
        siteOrigin: "https://shrincs.review",
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "test-secret",
        reconcile: true,
        maxNewPerMirror: 1,
      },
      {
        github,
        fetch: (async () => new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch,
      },
    );

    expect(closed).toHaveLength(1);
    expect(closed[0]!.number).toBe(2);
    expect(updated).toHaveLength(1);
    expect(updated[0]!.number).toBe(3);
    expect(updated[0]!.body).toContain("Severity: **informational**");
    expect(res.published.map((p) => p.findingId)).toEqual(["FND-065003"]);
    expect(res.pending).toEqual([{ findingId: "FND-065004", mirrorRepo: "shrincsnet/review-libshrincs", reason: "budget" }]);

    // Verify DynamoDB tracking persistence + round-trip read.
    const store = new Map<string, Record<string, DdbAttributeValue>>();
    const ddb: DdbStateClient = {
      putItem: async (_t, item) => {
        store.set(`${item.pk?.S}|${item.sk?.S}`, item);
      },
      batchWriteItems: async (_t, items) => {
        for (const item of items) store.set(`${item.pk?.S}|${item.sk?.S}`, item);
      },
      queryByPk: async (_t, pk) => [...store.values()].filter((it) => it.pk?.S === pk),
    };
    const { findingItemsWritten } = await persistMirrorSyncState(ddb, "shrincs-review-mirror-state", {
      runId: "run-test-1",
      trigger: "eventbridge.6h",
      startedAt: "2026-12-16T21:00:00Z",
      finishedAt: "2026-12-16T21:01:00Z",
      summary: res,
    });
    expect(findingItemsWritten).toBe(4);
    const loaded = await loadMirrorSyncStatus(ddb, "shrincs-review-mirror-state");
    expect(loaded.mirrors).toHaveLength(1);
    expect(loaded.mirrors[0]).toMatchObject({
      mirrorKey: "libshrincs",
      totalAccepted: 3,
      syncedOpen: 2,
      pendingCount: 1,
      pendingSample: ["FND-065004"],
      reconciledClosedCount: 1,
      reconciledUpdatedCount: 1,
    });
    expect(loaded.recentRuns).toHaveLength(1);
    expect(loaded.recentRuns[0]!.trigger).toBe("eventbridge.6h");
  });

  it("detects curated proposals via shrincs-proposal-slug, type: design-decision label, or multiple finding IDs", () => {
    expect(extractMirrorProposalSlug("body\n<!-- shrincs-proposal-slug: decision/empty-store -->")).toBe("decision/empty-store");
    expect(isCuratedMirrorIssue({ body: "<!-- shrincs-proposal-slug: decision/foo -->\n<!-- shrincs-finding-id: FND-000001 -->" })).toBe(true);
    expect(isCuratedMirrorIssue({ body: "<!-- shrincs-finding-id: FND-000001 -->", labels: ["severity: low", "type: design-decision"] })).toBe(true);
    expect(isCuratedMirrorIssue({ body: "<!-- shrincs-finding-ids: FND-000001, FND-000002 -->" })).toBe(true);
    expect(isCuratedMirrorIssue({ body: "<!-- shrincs-finding-id: FND-000001 -->", labels: ["severity: low", "type: bug"] })).toBe(false);
  });

  it("protects curated Decision Issues and curated Draft PRs from single-finding overwrite and premature closure", async () => {
    const closed: Array<{ number: number; comment: string }> = [];
    const updated: Array<{ number: number; title: string; body: string }> = [];
    const reopened: Array<{ number: number }> = [];
    const apiEvents: Array<{ finding_id: string; state: string; github_number: number }> = [];

    const multiDecision: ExistingMirrorIssue = {
      number: 17,
      url: "https://github.com/shrincsnet/review-libshrincs/issues/17",
      kind: "issue",
      state: "open",
      title: "Decide fallback policy for malformed headers",
      body: [
        "**Should malformed headers fail closed or return None?**",
        "",
        "<!-- shrincs-finding-ids: FND-070001, FND-070002 -->",
        "<!-- shrincs-finding-id: FND-070001 -->",
        "<!-- shrincs-proposal-slug: decision/header-policy -->",
      ].join("\n"),
      labels: ["severity: high", "type: design-decision"],
    };

    const allDroppedDecision: ExistingMirrorIssue = {
      number: 18,
      url: "https://github.com/shrincsnet/review-libshrincs/issues/18",
      kind: "issue",
      state: "open",
      title: "Retired grouped decision",
      body: [
        "**Retired question**",
        "",
        "<!-- shrincs-finding-ids: FND-070010, FND-070011 -->",
        "<!-- shrincs-proposal-slug: decision/retired-group -->",
      ].join("\n"),
      labels: ["severity: low", "type: design-decision"],
    };

    const singleSlugDecision: ExistingMirrorIssue = {
      number: 19,
      url: "https://github.com/shrincsnet/review-libshrincs/issues/19",
      kind: "issue",
      state: "open",
      title: "Single-finding curated decision",
      body: "<!-- shrincs-finding-id: FND-070003 -->\n<!-- shrincs-proposal-slug: decision/single-choice -->",
      labels: ["severity: medium", "type: design-decision"],
    };

    const curatedDraftPr: ExistingMirrorIssue = {
      number: 20,
      url: "https://github.com/shrincsnet/review-libshrincs/pull/20",
      kind: "draft-pr",
      state: "open",
      title: "Validate key length",
      body: "<!-- shrincs-finding-ids: FND-070004, FND-070005 -->\n<!-- shrincs-proposal-slug: proposal/key-len -->",
      labels: ["severity: medium", "proposal: code-fix"],
    };

    const github: MirrorGitHubAdapter = {
      syncCleanBaseBranch: async ({ targetCommit }) => ({ syncedCommit: targetCommit, updated: false }),
      ensureLabels: async () => {},
      ensureWelcomeIssue: async () => ({ number: 1, created: false }),
      listPublishedFindingIds: async () =>
        new Map<string, ExistingMirrorIssue>([
          ["FND-070001", multiDecision],
          ["FND-070002", multiDecision],
          ["FND-070010", allDroppedDecision],
          ["FND-070011", allDroppedDecision],
          ["FND-070003", singleSlugDecision],
          ["FND-070004", curatedDraftPr],
          ["FND-070005", curatedDraftPr],
        ]),
      openIssue: async () => {
        throw new Error("should not open single-finding issues in curated mode");
      },
      openPullRequest: async () => {
        throw new Error("unexpected PR");
      },
      updateIssue: async (_repo, number, title, body) => {
        updated.push({ number, title, body });
      },
      closeIssue: async (_repo, number, comment) => {
        closed.push({ number, comment });
      },
      reopenIssue: async (_repo, number) => {
        reopened.push({ number });
      },
    };

    const res = await runMirrorSyncCycle(
      {
        config: {
          ...CFG,
          mirrors: [{ ...CFG.mirrors[0]!, publish_mode: "curated" }],
        },
        pinsByKey: new Map([
          [
            "libshrincs",
            {
              pinKey: "libshrincs",
              sourceRepo: "SHRINCS/libshrincs",
              branch: "main",
              commit: "e33b4a62a686330f68b043e1c75ff70deeb8db71",
            },
          ],
        ]),
        // FND-070001 is still eligible while FND-070002 is NOT -> #17 must stay open & un-overwritten.
        // FND-070010 and FND-070011 are BOTH ineligible -> #18 must be closed exactly once.
        // FND-070003 is eligible -> #19 (single-finding curated decision) must NOT be overwritten.
        // FND-070004 is eligible, FND-070005 is not -> #20 (curated Draft PR) must stay untouched.
        acceptedFindings: [
          {
            findingId: "FND-070001",
            pinKey: "libshrincs",
            title: "Header fallback 1",
            severity: "high",
            findingType: "ambiguity",
            summary: "Still eligible.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-070003",
            pinKey: "libshrincs",
            title: "Single curated decision finding",
            severity: "medium",
            findingType: "ambiguity",
            summary: "Still eligible.",
            supportingReviews: 2,
          },
          {
            findingId: "FND-070004",
            pinKey: "libshrincs",
            title: "Draft PR finding 1",
            severity: "medium",
            findingType: "impl-bug",
            summary: "Still eligible.",
            supportingReviews: 2,
          },
        ],
        siteOrigin: "https://shrincs.review",
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "test-secret",
        reconcile: true,
      },
      {
        github,
        fetch: (async (_url, init) => {
          apiEvents.push(JSON.parse(String(init?.body ?? "{}")));
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }) as typeof fetch,
      },
    );

    // Zero curated issues/PRs overwritten in Step B.
    expect(updated).toEqual([]);
    expect(reopened).toEqual([]);
    // #17 stayed open because FND-070001 is still eligible; #18 closed ONCE because both FND-070010 & FND-070011 dropped.
    expect(closed).toHaveLength(1);
    expect(closed[0]!.number).toBe(18);
    expect(closed[0]!.comment).toContain("FND-070010");
    expect(closed[0]!.comment).toContain("FND-070011");
    // Both constituent findings of #18 reported as closed to Task API.
    expect(apiEvents.map((e) => `${e.finding_id}:${e.github_number}:${e.state}`).sort()).toEqual([
      "FND-070010:18:closed",
      "FND-070011:18:closed",
    ]);
    expect(res.reconciledUpdated).toEqual([]);
    expect(res.reconciledClosed.map((c) => c.findingId).sort()).toEqual(["FND-070010", "FND-070011"]);
  });

  it("createGitHubMirrorAdapter.listPublishedFindingIds tags curated issues/PRs with findingIds, proposalSlug, and draft-pr kind", async () => {
    const adapter = createGitHubMirrorAdapter({
      getToken: async () => "ghs_test",
      fetchFn: (async () =>
        new Response(
          JSON.stringify([
            {
              number: 10,
              title: "Legacy single issue",
              state: "open",
              html_url: "https://github.com/shrincsnet/review-libshrincs/issues/10",
              body: "<!-- shrincs-finding-id: FND-080001 -->",
              labels: [{ name: "type: bug" }],
            },
            {
              number: 11,
              title: "Curated Decision Issue",
              state: "open",
              html_url: "https://github.com/shrincsnet/review-libshrincs/issues/11",
              body: "<!-- shrincs-finding-ids: FND-080001, FND-080002 -->\n<!-- shrincs-proposal-slug: decision/group-a -->",
              labels: [{ name: "type: design-decision" }],
            },
            {
              number: 12,
              title: "Curated Draft PR",
              state: "open",
              html_url: "https://github.com/shrincsnet/review-libshrincs/pull/12",
              body: "<!-- shrincs-finding-ids: FND-080003, FND-080004 -->\n<!-- shrincs-proposal-slug: proposal/fix-b -->",
              labels: [{ name: "proposal: code-fix" }],
              pull_request: { url: "https://api.github.com/repos/shrincsnet/review-libshrincs/pulls/12" },
              draft: true,
            },
          ]),
          { status: 200, headers: { "content-type": "application/json" } },
        )) as typeof fetch,
    });

    const map = await adapter.listPublishedFindingIds("shrincsnet/review-libshrincs");
    // Curated Decision Issue #11 wins over legacy single issue #10 for FND-080001.
    expect(map.get("FND-080001")).toMatchObject({
      number: 11,
      kind: "issue",
      curated: true,
      proposalSlug: "decision/group-a",
      findingIds: ["FND-080001", "FND-080002"],
    });
    expect(map.get("FND-080002")?.number).toBe(11);
    expect(map.get("FND-080003")).toMatchObject({
      number: 12,
      kind: "draft-pr",
      curated: true,
      proposalSlug: "proposal/fix-b",
      findingIds: ["FND-080003", "FND-080004"],
    });
    expect(map.get("FND-080004")?.number).toBe(12);
  });
});
