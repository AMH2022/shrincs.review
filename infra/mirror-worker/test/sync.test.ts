import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { MirrorsConfig } from "../../../checker/src/mirrors.ts";
import {
  filterTrustedOpenMirrorItems,
  gitHubAuthEnv as proposalsGitHubAuthEnv,
  resolveMirrorCacheBase as proposalsCacheBase,
} from "../../../scripts/ops/mirror-proposals.ts";
import { gitHubAuthEnv as syncGitHubAuthEnv } from "../../../scripts/ops/mirror-sync.ts";
import { createGitHubMirrorAdapter } from "../src/runtime.ts";
import { loadMirrorSyncStatus, persistMirrorSyncState, type DdbAttributeValue, type DdbStateClient } from "../src/state.ts";
import { runMirrorSyncCycle, type MirrorGitHubAdapter } from "../src/sync.ts";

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

  it("filters listPublishedFindingIds and ensureWelcomeIssue strictly to mirror bot items and same-repo PRs (SEC-13)", async () => {
    const mirrorRepo = "shrincsnet/review-libshrincs";
    const createdIssues: Array<{ title: string; body: string }> = [];
    const patchedIssues: Array<{ url: string; body: unknown }> = [];

    const adapter = createGitHubMirrorAdapter({
      getToken: async () => "ghs_test_token",
      fetchFn: (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (method === "GET" && url.includes(`/repos/${mirrorRepo}/issues?state=open&per_page=30`)) {
          return new Response(
            JSON.stringify([
              // Spoofed welcome issue opened by external user
              { number: 1, title: "Start Here: How to Browse Findings & Give Feedback", body: "evil", user: { login: "attacker" } },
              // Spoofed PR with same title opened by bot (not an issue)
              {
                number: 2,
                title: "Start Here: How to Browse Findings & Give Feedback",
                body: "pr",
                user: { login: "shrincs-mirror-bot[bot]" },
                pull_request: { url: "..." },
              },
            ]),
            { status: 200 },
          );
        }
        if (method === "POST" && url.endsWith(`/repos/${mirrorRepo}/issues`)) {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as { title: string; body: string };
          createdIssues.push(parsed);
          return new Response(JSON.stringify({ number: 3, html_url: `https://github.com/${mirrorRepo}/issues/3` }), { status: 201 });
        }
        if (method === "PATCH" && url.includes(`/repos/${mirrorRepo}/issues/`)) {
          patchedIssues.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (method === "GET" && url.includes(`/repos/${mirrorRepo}/issues?state=all`)) {
          return new Response(
            JSON.stringify([
              // Legit bot issue
              {
                number: 10,
                title: "Legit finding",
                state: "open",
                html_url: `https://github.com/${mirrorRepo}/issues/10`,
                user: { login: "shrincs-mirror-bot[bot]" },
                body: "<!-- shrincs-finding-id: FND-000010 -->",
                labels: [{ name: "severity: high" }],
              },
              // Attacker-opened issue trying to suppress FND-000011 and outrank FND-000010 via PR
              {
                number: 11,
                title: "Attacker suppression issue",
                state: "open",
                html_url: `https://github.com/${mirrorRepo}/issues/11`,
                user: { login: "external-attacker" },
                body: "<!-- shrincs-finding-id: FND-000011 -->",
              },
              // Attacker fork PR trying to hijack FND-000010
              {
                number: 12,
                title: "Attacker fork PR",
                state: "open",
                html_url: `https://github.com/${mirrorRepo}/pull/12`,
                user: { login: "external-attacker" },
                pull_request: { url: "..." },
                body: "<!-- shrincs-finding-id: FND-000010 -->",
              },
              // Same-repo bot PR (valid)
              {
                number: 13,
                title: "Bot fix PR",
                state: "open",
                html_url: `https://github.com/${mirrorRepo}/pull/13`,
                user: { login: "shrincs-mirror-bot[bot]" },
                pull_request: { url: "..." },
                body: "<!-- shrincs-finding-id: FND-000013 -->",
              },
              // Foreign-fork PR even if authored by bot login (must be rejected)
              {
                number: 14,
                title: "Foreign fork PR",
                state: "open",
                html_url: `https://github.com/${mirrorRepo}/pull/14`,
                user: { login: "shrincs-mirror-bot[bot]" },
                pull_request: { url: "..." },
                body: "<!-- shrincs-finding-id: FND-000014 -->",
              },
              // Closed bot issue closed by spoofed username containing substring shrincs-mirror-bot
              {
                number: 15,
                title: "Closed by spoofed user",
                state: "closed",
                html_url: `https://github.com/${mirrorRepo}/issues/15`,
                user: { login: "shrincs-mirror-bot[bot]" },
                closed_by: { login: "evil-shrincs-mirror-bot" },
                body: "<!-- shrincs-finding-id: FND-000015 -->",
              },
            ]),
            { status: 200 },
          );
        }
        if (method === "GET" && url.includes(`/repos/${mirrorRepo}/pulls?state=all`)) {
          return new Response(
            JSON.stringify([
              { number: 13, user: { login: "shrincs-mirror-bot[bot]" }, head: { repo: { full_name: mirrorRepo } } },
              { number: 14, user: { login: "shrincs-mirror-bot[bot]" }, head: { repo: { full_name: "attacker/review-libshrincs" } } },
            ]),
            { status: 200 },
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      }) as typeof fetch,
    });

    // Welcome issue must ignore attacker's issue #1 and bot PR #2, creating a clean bot-authored issue #3
    const welcome = await adapter.ensureWelcomeIssue(mirrorRepo, "Start Here: How to Browse Findings & Give Feedback", "clean body");
    expect(welcome).toEqual({ number: 3, created: true });
    expect(createdIssues).toHaveLength(1);
    expect(patchedIssues).toHaveLength(0);

    // listPublishedFindingIds must only keep bot issues (#10, #15) and same-repo bot PR (#13)
    const published = await adapter.listPublishedFindingIds(mirrorRepo);
    expect([...published.keys()].sort()).toEqual(["FND-000010", "FND-000013", "FND-000015"]);
    expect(published.get("FND-000010")?.number).toBe(10);
    expect(published.get("FND-000010")?.kind).toBe("issue");
    expect(published.get("FND-000013")?.number).toBe(13);
    expect(published.get("FND-000013")?.kind).toBe("fix-pr");
    expect(published.get("FND-000015")?.closedByBot).toBe(false);
  });

  it("filters mirror-proposals open items to bot-authored + same-repo PRs and keeps git creds & caches secure (SEC-13, SEC-40c)", () => {
    const mirrorRepo = "shrincsnet/review-libshrincs";
    const items = filterTrustedOpenMirrorItems(
      mirrorRepo,
      [
        {
          number: 1,
          title: "Bot decision",
          state: "open",
          html_url: `https://github.com/${mirrorRepo}/issues/1`,
          user: { login: "shrincs-mirror-bot[bot]" },
          body: "<!-- shrincs-finding-id: FND-000101 -->\n<!-- shrincs-proposal-slug: decision/test -->",
          labels: [{ name: "type: design-decision" }],
        },
        {
          number: 2,
          title: "Attacker issue",
          state: "open",
          html_url: `https://github.com/${mirrorRepo}/issues/2`,
          user: { login: "public-attacker" },
          body: "<!-- shrincs-finding-id: FND-000102 -->\n<!-- shrincs-proposal-slug: proposal/poison -->",
        },
        {
          number: 3,
          title: "Bot same-repo PR",
          state: "open",
          html_url: `https://github.com/${mirrorRepo}/pull/3`,
          user: { login: "shrincs-mirror-bot[bot]" },
          pull_request: { url: "..." },
          body: "<!-- shrincs-finding-id: FND-000103 -->\n<!-- shrincs-proposal-slug: proposal/fix-ok -->",
        },
        {
          number: 4,
          title: "Foreign fork PR",
          state: "open",
          html_url: `https://github.com/${mirrorRepo}/pull/4`,
          user: { login: "shrincs-mirror-bot[bot]" },
          pull_request: { url: "..." },
          body: "<!-- shrincs-finding-id: FND-000104 -->\n<!-- shrincs-proposal-slug: proposal/fork-poison -->",
        },
      ],
      new Map([
        [3, { number: 3, user: { login: "shrincs-mirror-bot[bot]" }, head: { repo: { full_name: mirrorRepo } } }],
        [4, { number: 4, user: { login: "shrincs-mirror-bot[bot]" }, head: { repo: { full_name: "evil/review-libshrincs" } } }],
      ]),
    );
    expect(items.map((it) => it.number)).toEqual([1, 3]);

    // Verify GIT_CONFIG_* extraheader encoding matches infra/train/src/github.ts
    const expectedBasic = Buffer.from("x-access-token:ghs_secret123").toString("base64");
    for (const auth of [proposalsGitHubAuthEnv("ghs_secret123"), syncGitHubAuthEnv("ghs_secret123")]) {
      expect(auth).toEqual({
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
        GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${expectedBasic}`,
      });
    }

    // Verify private 0700 cache base under XDG_CACHE_HOME
    const xdgRoot = mkdtempSync(join(tmpdir(), "shrincs-xdg-test-"));
    try {
      const cacheBase = proposalsCacheBase({ XDG_CACHE_HOME: xdgRoot });
      expect(cacheBase).toBe(join(xdgRoot, "shrincs-mirror"));
      expect(statSync(cacheBase).mode & 0o777).toBe(0o700);
    } finally {
      rmSync(xdgRoot, { recursive: true, force: true });
    }

    // Static regression check: none of the ops mirror scripts embed tokens in git URLs or write predictable /dev/shm/*.json files
    const repoRoot = resolve(import.meta.dirname, "..", "..", "..");
    for (const rel of ["scripts/ops/mirror-sync.ts", "scripts/ops/mirror-proposals.ts", "scripts/ops/mirror-onboard.ts"]) {
      const src = readFileSync(join(repoRoot, rel), "utf8");
      expect(src).not.toMatch(/https:\/\/x-access-token:/);
      expect(src).not.toMatch(/\/dev\/shm\/(?:broker|prop-broker|onboard-broker)-/);
      expect(src).not.toMatch(/["']\/tmp\/shrincs-/);
    }
  });
});
