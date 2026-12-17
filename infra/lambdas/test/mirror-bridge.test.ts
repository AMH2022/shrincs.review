import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Broker } from "../broker/core.ts";
import { translateMirrorFeedback } from "../mirror-feedback-translator/core.ts";
import { configFromEnv as syncConfigFromEnv, REQUIRED_ENV as SYNC_REQUIRED_ENV, shouldExtractMirrorPath } from "../mirror-sync/main.ts";
import { handleMirrorWebhook, type MirrorFeedbackQueueMessage } from "../mirror-webhook/core.ts";

describe("mirror bridge: multi-repo KMS broker, webhook ingest, and feedback translator", () => {
  it("multi-repo broker mints tokens ONLY for allowlisted shrincsnet/* repos and blocks everything else", async () => {
    const mintedRepos: string[] = [];
    const broker = new Broker(
      {
        app: "mirror",
        mode: "installation-token",
        scope: { contents: "write", pull_requests: "write", issues: "write" },
        keyId: "kms-key-1",
        appId: "12345",
        installationId: "67890",
        contentRepo: "shrincsnet/review-libshrincs",
        allowedRepos: ["shrincsnet/review-libshrincs", "shrincsnet/review-bitcoin-dev"],
      },
      {
        signer: { signRs256: async () => Buffer.from("sig") },
        fetch: async (_url, init) => {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as { repositories?: string[] };
          mintedRepos.push(...(parsed.repositories ?? []));
          return new Response(
            JSON.stringify({
              token: `ghs_tok_${parsed.repositories?.[0]}`,
              expires_at: new Date(Date.now() + 3600_000).toISOString(),
              permissions: { contents: "write", pull_requests: "write", issues: "write", metadata: "read" },
            }),
            { status: 201, headers: { "content-type": "application/json" } },
          );
        },
      },
    );

    const t1 = await broker.installationToken("shrincsnet/review-bitcoin-dev");
    expect(t1.token).toBe("ghs_tok_review-bitcoin-dev");
    expect(mintedRepos).toEqual(["review-bitcoin-dev"]);

    await expect(broker.installationToken("shrincsnet/shrincs.review")).rejects.toThrow(/ALLOWED_REPOS/);
    await expect(broker.installationToken("SHRINCS/libshrincs")).rejects.toThrow(/ALLOWED_REPOS/);
  });

  it("broker rejects non-shrincsnet repos in ALLOWED_REPOS at startup (Protocol F4)", () => {
    expect(
      () =>
        new Broker(
          {
            app: "mirror",
            mode: "installation-token",
            scope: { issues: "write" },
            keyId: "kms-key-1",
            appId: "12345",
            installationId: "67890",
            contentRepo: "shrincsnet/review-libshrincs",
            allowedRepos: ["SHRINCS/libshrincs"],
          },
          { signer: { signRs256: async () => Buffer.from("sig") } },
        ),
    ).toThrow(/shrincsnet/);
  });

  it("mirror webhook verifies HMAC, enforces shrincsnet allowlist, drops bot loops, and extracts finding_id", async () => {
    const secret = "test-mirror-webhook-secret";
    const queued: MirrorFeedbackQueueMessage[] = [];
    const payload = JSON.stringify({
      action: "labeled",
      repository: { full_name: "shrincsnet/review-libshrincs" },
      sender: { id: 4242, login: "upstream-maint", type: "User" },
      issue: {
        number: 12,
        user: { login: "shrincs-mirror-bot[bot]" },
        body: "Finding details...\n\n<!-- shrincs-finding-id: FND-024664 -->",
        labels: [{ name: "intended-behavior" }],
      },
    });
    const sig = `sha256=${createHmac("sha256", secret).update(payload).digest("hex")}`;

    // Bad signature rejected
    const bad = await handleMirrorWebhook(
      { headers: { "x-hub-signature-256": "sha256=deadbeef", "x-github-event": "issues" }, rawBody: payload },
      { webhookSecret: secret, allowedRepos: ["shrincsnet/review-libshrincs"] },
      { enqueue: async (m) => void queued.push(m) },
    );
    expect(bad.statusCode).toBe(401);

    // Valid signature enqueues normalized message
    const ok = await handleMirrorWebhook(
      { headers: { "x-hub-signature-256": sig, "x-github-event": "issues", "x-github-delivery": "deliv-1" }, rawBody: payload },
      { webhookSecret: secret, allowedRepos: ["shrincsnet/review-libshrincs"] },
      { enqueue: async (m) => void queued.push(m) },
    );
    expect(ok.statusCode).toBe(200);
    expect(queued).toHaveLength(1);
    expect(queued[0]!.finding_id).toBe("FND-024664");
    expect(queued[0]!.labels).toEqual(["intended-behavior"]);

    // Translator signs HMAC-v2 request to /internal/events and posts F5-clean ack comment when second-look queues
    const comments: Array<{ repo: string; num: number; body: string }> = [];
    let postedHeaders: Record<string, string> = {};
    const tr = await translateMirrorFeedback(
      queued[0]!,
      {
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "internal-secret",
        siteOrigin: "https://shrincs.review",
        mirrorKeyByRepo: new Map([["shrincsnet/review-libshrincs", "libshrincs"]]),
        postAckComments: true,
      },
      {
        fetch: (async (_url, init) => {
          postedHeaders = (init?.headers ?? {}) as Record<string, string>;
          return new Response(
            JSON.stringify({
              delivery: "mirror-deliv-1",
              result: { recorded: true, authoritative: true, disposition: "intended-behavior", second_look_task: "TASK-914002" },
            }),
            { status: 200 },
          );
        }) as typeof fetch,
        lookupRepoPermission: async () => "maintain",
        postMirrorComment: async (repo, num, body) => void comments.push({ repo, num, body }),
      },
    );
    expect(tr).toEqual({ forwarded: true, finding_id: "FND-024664", second_look_task: "TASK-914002" });
    expect(postedHeaders["x-shrincs-signature-v2-256"]).toBeTruthy();
    expect(comments).toHaveLength(1);
    expect(comments[0]!.body).toContain("TASK-914002");
  });

  it("ignores spoofed finding_id markers on non-bot issues and foreign-fork PRs (SEC-13)", async () => {
    const secret = "test-mirror-webhook-secret";
    const queued: MirrorFeedbackQueueMessage[] = [];

    const sign = (raw: string) => `sha256=${createHmac("sha256", secret).update(raw).digest("hex")}`;

    // 1. External user opens an issue embedding a spoofed finding_id marker
    const spoofedIssue = JSON.stringify({
      action: "created",
      repository: { full_name: "shrincsnet/review-libshrincs" },
      sender: { id: 9001, login: "evil-user", type: "User" },
      issue: {
        number: 77,
        user: { login: "evil-user" },
        body: "Spoofed issue\n<!-- shrincs-finding-id: FND-999999 -->",
        labels: [{ name: "invalid" }],
      },
      comment: { body: "/invalid" },
    });
    const r1 = await handleMirrorWebhook(
      { headers: { "x-hub-signature-256": sign(spoofedIssue), "x-github-event": "issue_comment", "x-github-delivery": "deliv-spoof-1" }, rawBody: spoofedIssue },
      { webhookSecret: secret, allowedRepos: ["shrincsnet/review-libshrincs"] },
      { enqueue: async (m) => void queued.push(m) },
    );
    expect(r1.statusCode).toBe(200);
    expect(queued).toHaveLength(1);
    expect(queued[0]!.finding_id).toBeNull();

    // Translator drops it as unlinked-mirror-thread when no authoritative publication exists
    const tr1 = await translateMirrorFeedback(
      queued[0]!,
      {
        apiBase: "http://10.42.1.10:8080",
        internalHmacSecret: "internal-secret",
        siteOrigin: "https://shrincs.review",
        mirrorKeyByRepo: new Map([["shrincsnet/review-libshrincs", "libshrincs"]]),
      },
      {
        fetch: (async () => {
          throw new Error("should not POST unlinked spoofed thread");
        }) as typeof fetch,
      },
    );
    expect(tr1).toEqual({ forwarded: false, reason: "unlinked-mirror-thread" });

    // 2. Issue with missing user object must also fail closed (finding_id = null)
    const missingAuthor = JSON.stringify({
      action: "labeled",
      repository: { full_name: "shrincsnet/review-libshrincs" },
      sender: { id: 4242, login: "upstream-maint", type: "User" },
      issue: {
        number: 78,
        body: "<!-- shrincs-finding-id: FND-888888 -->",
        labels: [{ name: "invalid" }],
      },
    });
    const r2 = await handleMirrorWebhook(
      { headers: { "x-hub-signature-256": sign(missingAuthor), "x-github-event": "issues", "x-github-delivery": "deliv-spoof-2" }, rawBody: missingAuthor },
      { webhookSecret: secret, allowedRepos: ["shrincsnet/review-libshrincs"] },
      { enqueue: async (m) => void queued.push(m) },
    );
    expect(r2.statusCode).toBe(200);
    expect(queued[1]!.finding_id).toBeNull();

    // 3. External fork PR must not trust body finding_id even if bot login were matched
    const forkPr = JSON.stringify({
      action: "labeled",
      repository: { full_name: "shrincsnet/review-libshrincs" },
      sender: { id: 4242, login: "upstream-maint", type: "User" },
      pull_request: {
        number: 79,
        user: { login: "shrincs-mirror-bot[bot]" },
        head: { repo: { full_name: "attacker/review-libshrincs" } },
        body: "<!-- shrincs-finding-id: FND-777777 -->",
        labels: [{ name: "useful" }],
      },
    });
    const r3 = await handleMirrorWebhook(
      { headers: { "x-hub-signature-256": sign(forkPr), "x-github-event": "pull_request", "x-github-delivery": "deliv-spoof-3" }, rawBody: forkPr },
      { webhookSecret: secret, allowedRepos: ["shrincsnet/review-libshrincs"] },
      { enqueue: async (m) => void queued.push(m) },
    );
    expect(r3.statusCode).toBe(200);
    expect(queued[2]!.finding_id).toBeNull();
  });

  it("mirror-sync exports REQUIRED_ENV, parses defaults, and filters tarball paths to mirror inputs only", () => {
    expect(SYNC_REQUIRED_ENV).toContain("STATE_TABLE");
    expect(SYNC_REQUIRED_ENV).toContain("BROKER_FUNCTION_NAME");
    const cfg = syncConfigFromEnv({
      AWS_REGION: "us-east-1",
      CONTENT_REPO: "shrincsnet/shrincs.review",
      TASK_API_BASE: "https://shrincs.review",
      SITE_ORIGIN: "https://shrincs.review",
      INTERNAL_HMAC_SECRET_ARN: "arn:aws:secretsmanager:us-east-1:123456789012:secret:hmac",
      BROKER_FUNCTION_NAME: "shrincs-review-broker-mirror",
      STATE_TABLE: "shrincs-review-mirror-state",
    });
    expect(cfg.maxNewPerRun).toBe(120);
    expect(cfg.maxNewPerMirror).toBe(30);
    expect(shouldExtractMirrorPath("config/mirrors.yaml")).toBe(true);
    expect(shouldExtractMirrorPath("baseline/R4/PIN-R4-bip-src.md")).toBe(true);
    expect(shouldExtractMirrorPath("findings/FND-000001/finding.md")).toBe(true);
    expect(shouldExtractMirrorPath("tasks/TASK-000001.md")).toBe(false);
    expect(shouldExtractMirrorPath("graveyard/GRV-000001.md")).toBe(false);
  });
});
