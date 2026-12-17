import { createHmac } from "node:crypto";
import { setImmediate } from "node:timers/promises";
import { describe, expect, it } from "vitest";
import { ingest, normalize, signGithub, signInternal, verifyGithubSignature, type NormalizedEvent, type Route } from "../webhook-ingest/core.ts";
import { makeHandler } from "../webhook-ingest/handler.ts";

const secret = `test-${Math.random()}`;

function deps() {
  const store = new Map<string, string>();
  const sent: { route: Route; ev: NormalizedEvent }[] = [];
  return {
    store, sent,
    d: {
      webhookSecret: secret,
      putIfAbsent: async (k: string, b: string) => (store.has(k) ? false : (store.set(k, b), true)),
      send: async (route: Route, ev: NormalizedEvent) => { sent.push({ route, ev }); },
    },
  };
}

function req(event: string, payload: unknown, delivery = "d-1", sig?: string) {
  const body = JSON.stringify(payload);
  return { headers: { "x-github-event": event, "x-github-delivery": delivery, "x-hub-signature-256": sig ?? signGithub(secret, body) }, body };
}

const pr = {
  action: "opened",
  repository: { full_name: "shrincs-review/shrincs.review", default_branch: "main" },
  sender: { id: 7, login: "alice" },
  pull_request: { number: 12, title: "FND-000001 sec: x", state: "open", merged: false, head: { sha: "a".repeat(40), ref: "t/TASK-000001/1/FND-000001", repo: { full_name: "alice/shrincs.review" } }, base: { ref: "main" }, user: { id: 7, login: "alice" } },
};

describe("webhook-ingest", () => {
  it("verifies signatures in constant time and rejects wrong ones", () => {
    expect(verifyGithubSignature(secret, "x", signGithub(secret, "x"))).toBe(true);
    expect(verifyGithubSignature(secret, "x", signGithub("other", "x"))).toBe(false);
    expect(verifyGithubSignature(secret, "x", undefined)).toBe(false);
    expect(verifyGithubSignature(secret, "x", "sha256=short")).toBe(false);
  });

  it("rejects a bad signature before any write", async () => {
    const { d, store } = deps();
    const r = await ingest(req("pull_request", pr, "d-1", "sha256=" + "0".repeat(64)), d);
    expect(r.outcome).toBe("bad-signature");
    expect(store.size).toBe(0);
  });

  it("rejects bodies over 1 MiB", async () => {
    const { d } = deps();
    const r = await ingest({ headers: {}, body: "x".repeat(1024 * 1024 + 1) }, d);
    expect(r.status).toBe(413);
  });

  it("normalizes and fans out a PR event, deduplicating deliveries", async () => {
    const { d, sent } = deps();
    const r1 = await ingest(req("pull_request", pr), d);
    expect(r1.outcome).toBe("accepted");
    expect(r1.routes).toEqual(["hygiene", "api", "jobs"]);
    expect(sent[0]!.ev.pr?.author_id).toBe(7);
    expect(sent[0]!.ev.kind).toBe("pull_request.opened");
    const r2 = await ingest(req("pull_request", pr), d);
    expect(r2.outcome).toBe("duplicate");
    expect(sent.length).toBe(3);
  });

  it("drops self-triggered bot label events", async () => {
    const { d, sent } = deps();
    const r = await ingest(req("pull_request", { ...pr, action: "labeled", sender: { id: 1, login: "shrincs-review-bot[bot]" } }), d);
    expect(r.outcome).toBe("ignored-bot-label");
    expect(sent.length).toBe(0);
  });

  it("routes pushes to the default branch only", async () => {
    const { d } = deps();
    const base = { repository: { full_name: "o/r", default_branch: "main" }, before: "a", after: "b" };
    expect((await ingest(req("push", { ...base, ref: "refs/heads/main" }, "p1"), d)).routes).toEqual(["api", "jobs"]);
    expect((await ingest(req("push", { ...base, ref: "refs/heads/other" }, "p2"), d)).outcome).toBe("ignored-event");
  });

  it("signs internal events over timestamp.delivery.body", () => {
    const h = signInternal("k", "1700000000", "d-9", "{}");
    const expected = createHmac("sha256", "k").update("1700000000.d-9.{}").digest("hex");
    expect(h["x-shrincs-signature-256"]).toBe(`sha256=${expected}`);
  });

  it("authenticates malformed JSON before parsing or writing and returns only the rejection outcome", async () => {
    const { d, store, sent } = deps();
    const h = makeHandler(d);
    const { headers } = req("pull_request", pr);
    const body = "{";
    expect(await h({ headers, body })).toEqual({ statusCode: 401, body: '{"outcome":"bad-signature"}' });
    headers["x-hub-signature-256"] = signGithub(secret, body);
    expect(await h({ headers, body })).toEqual({ statusCode: 400, body: '{"outcome":"bad-request"}' });
    expect(store.size).toBe(0);
    expect(sent).toEqual([]);
  });

  it("joins each send and lock release before propagating the original route failure", async () => {
    const { d } = deps();
    const failure = new Error("api unavailable");
    const steps: string[] = [];
    const h = makeHandler({
      ...d,
      dedup: {
        isDone: async () => false,
        acquire: async () => true,
        routeDone: async () => false,
        markRoute: async (_, route) => { steps.push(`marked ${route}`); },
        finish: async () => { steps.push("finished"); },
        release: async () => { await setImmediate(); steps.push("released"); },
      },
      send: async (route) => {
        steps.push(route);
        await setImmediate();
        if (route === "api") throw failure;
        steps.push(`sent ${route}`);
      },
    });
    await expect(h(req("pull_request", pr))).rejects.toBe(failure);
    expect(steps).toEqual(["hygiene", "sent hygiene", "marked hygiene", "api", "released"]);
  });

  it("lambda handler lower-cases headers, decodes base64 and never echoes the body", async () => {
    const { d } = deps();
    const r = req("pull_request", pr, "d-77");
    const h = makeHandler(d);
    const out = await h({ headers: { "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d-77", "X-Hub-Signature-256": r.headers["x-hub-signature-256"] }, body: Buffer.from(r.body).toString("base64"), isBase64Encoded: true });
    expect(out.statusCode).toBe(202);
    expect(out.body).not.toContain("FND-000001");
  });

  it("attributes allowlisted broker-bot fork PR webhooks to head.repo.owner while rejecting third-party bots and preserving same-repo bot authors (SEC-31)", () => {
    const forkPayload = {
      action: "opened",
      repository: { full_name: "shrincs-review/shrincs.review", default_branch: "main" },
      sender: { id: 999, login: "shrincs-review-bot[bot]" },
      pull_request: {
        number: 50,
        title: "FND-000050 sec: x",
        state: "open",
        merged: false,
        user: { id: 999, login: "shrincs-review-bot[bot]", type: "Bot" },
        head: {
          sha: "b".repeat(40),
          ref: "t/TASK-000001/1/FND-000050",
          repo: { full_name: "alice/shrincs.review", owner: { id: 7, login: "alice" } },
        },
        base: { ref: "main" },
      },
    };
    const forkBot = normalize("pull_request", "d-bot-fork", forkPayload, { prBrokerBotUserIds: new Set([999]) });
    expect(forkBot.pr?.author_id).toBe(7);
    expect(forkBot.pr?.author_login).toBe("alice");

    // Non-allowlisted bot fails closed to pr.user rather than inheriting fork owner identity.
    const unallowlisted = normalize("pull_request", "d-bot-untrusted", forkPayload, { prBrokerBotUserIds: new Set([12345]) });
    expect(unallowlisted.pr?.author_id).toBe(999);
    expect(unallowlisted.pr?.author_login).toBe("shrincs-review-bot[bot]");

    const sameRepoBot = normalize("pull_request", "d-bot-same", {
      action: "opened",
      repository: { full_name: "shrincs-review/shrincs.review", default_branch: "main" },
      sender: { id: 888, login: "shrincs-review-orchestrator[bot]" },
      pull_request: {
        number: 51,
        title: "orchestrator sched: proposal",
        state: "open",
        merged: false,
        user: { id: 888, login: "shrincs-review-orchestrator[bot]", type: "Bot" },
        head: {
          sha: "c".repeat(40),
          ref: "orchestrator/sched/1",
          repo: { full_name: "shrincs-review/shrincs.review", owner: { id: 1, login: "shrincs-review" } },
        },
        base: { ref: "main" },
      },
    }, { prBrokerBotUserIds: new Set([999, 888]) });
    expect(sameRepoBot.pr?.author_id).toBe(888);
    expect(sameRepoBot.pr?.author_login).toBe("shrincs-review-orchestrator[bot]");
    expect(sameRepoBot.pr).not.toHaveProperty("updated_at");
  });

  it("rejects valid JSON payloads that are not non-null plain objects with 400 bad-request (SEC-31)", async () => {
    for (const body of ["null", "[]", "123", '"hello"', "true"]) {
      const { d, store, sent } = deps();
      const headers = {
        "x-github-event": "pull_request",
        "x-github-delivery": "d-non-obj",
        "x-hub-signature-256": signGithub(secret, body),
      };
      expect(await ingest({ headers, body }, d)).toEqual({ status: 400, outcome: "bad-request" });
      expect(store.size).toBe(0);
      expect(sent).toEqual([]);
    }
  });

  it("carries the PR's updated_at so the dispatcher can order pushes", () => {
    const ev = normalize("pull_request", "d-sync", {
      action: "synchronize",
      repository: { full_name: "shrincsnet/shrincs.review" },
      sender: { id: 7, login: "alice" },
      pull_request: { number: 52, state: "open", user: { id: 7, login: "alice" }, head: { sha: "d".repeat(40) }, base: { ref: "main" }, updated_at: "2026-12-10T11:05:00Z" },
    });
    expect(ev.pr?.updated_at).toBe("2026-12-10T11:05:00Z");
  });
});
