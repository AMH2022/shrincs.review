import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AnonymousTokenSource, StaticTokenSource } from "../lib/broker-client.ts";
import type { TokenSource } from "../lib/ports.ts";
import { fakeFetch, jsonResponse, type FakeRoute } from "../lib/fakes.ts";
import { httpAttempt, runHttpClient } from "../lib/http-attempt.ts";
import { API_VERSION, BudgetExhaustedError, DEFAULT_DOWNLOAD_TIMEOUT_MS, DEFAULT_MAX_WAIT_MS, DEFAULT_TIMEOUT_MS, effectivePrAuthor, endpointShape, assertOrgRepo, assertOrgWrite, GitHubClient, GitHubError, RateLimitedError, USER_AGENT, hookDeliveryId, isJsonBody, parseHookDeliveries, parseLink, parsePrBrokerBotUserIds } from "../lib/github.ts";

const API = "https://api.github.test";
const REPO = "shrincsnet/shrincs.review";

function client(routes: FakeRoute[], o: Partial<ConstructorParameters<typeof GitHubClient>[0]> = {}) {
  const f = fakeFetch(...routes);
  const sleeps: number[] = [];
  const gh = new GitHubClient({
    tokens: new StaticTokenSource("ghs_testtoken"), repo: REPO, baseUrl: API, fetch: f, sleep: async (ms) => void sleeps.push(ms), random: () => 1, now: () => 1_700_000_000_000, ...o,
  });
  return { gh, f, sleeps };
}

describe("GitHubClient", () => {
  it("aborts and cancels the unlocked body if the headers callback throws", async () => {
    let signal: AbortSignal | null | undefined;
    let cancellations = 0;
    const response = new Response(new ReadableStream({ cancel() { cancellations++; } }));
    const attempt = httpAttempt(async (_, init) => {
      signal = init?.signal;
      return response;
    }, API, {}, 1000, { onHeaders() { throw new Error("headers failed"); } });
    await expect(runHttpClient(attempt)).rejects.toThrow("headers failed");
    expect(signal?.aborted).toBe(true);
    expect(cancellations).toBe(1);
  });

  it("sends bearer auth, API version, user agent and JSON accept", async () => {
    const { gh, f } = client([(r) => (r.url.pathname === `/repos/${REPO}/pulls/5` ? jsonResponse({ number: 5 }) : undefined)]);
    expect((await gh.getPr(5)).number).toBe(5);
    const h = f.requests[0]!.headers;
    expect(h.authorization).toBe("Bearer ghs_testtoken");
    expect(h["x-github-api-version"]).toBe(API_VERSION);
    expect(h["user-agent"]).toBe(USER_AGENT);
    expect(h.accept).toBe("application/vnd.github+json");
  });

  it("reads with the main token when the read token source fails (its broker is down or not yet callable)", async () => {
    const { gh, f } = client([(r) => (r.url.pathname === `/repos/${REPO}/pulls/5` ? jsonResponse({ number: 5 }) : undefined)],
      { readTokens: { token: async () => { throw new Error("broker: not authorized"); } } });
    expect((await gh.getPr(5)).number).toBe(5);
    await gh.getPr(5);
    expect(f.requests.map((q) => q.headers.authorization)).toEqual(["Bearer ghs_testtoken", "Bearer ghs_testtoken"]);
  });

  describe("read token source", () => {
    const pr = (r: { url: URL }) => r.url.pathname === `/repos/${REPO}/pulls/5`;
    const auth = (f: { requests: { method: string; headers: Record<string, string> }[] }) => f.requests.map((q) => `${q.method} ${q.headers.authorization}`);

    it("reads with the read token and writes with the main token", async () => {
      const { gh, f } = client([(r) => (r.method === "POST" ? jsonResponse({ id: 1 }, 201) : pr(r) ? jsonResponse({ number: 5 }, 200, { "x-ratelimit-limit": "15000", "x-ratelimit-remaining": "9" }) : undefined)],
        { readTokens: new StaticTokenSource("ghs_read") });
      await gh.getPr(5);
      await gh.request("POST", `/repos/${REPO}/check-runs`, { body: { name: "x" } });
      expect(auth(f)).toEqual(["GET Bearer ghs_read", "POST Bearer ghs_testtoken"]);
      expect(gh.rateLimit).toBeUndefined(); // the limit reported is the main token's, and no main-token response carried one
    });

    const limited = () => jsonResponse({ message: "API rate limit exceeded" }, 403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(1_700_003_600) });
    const ok = () => jsonResponse({ number: 5 }, 200, { "x-ratelimit-limit": "15000", "x-ratelimit-remaining": "14000" });

    it("after the read token's rate limit, makes that read and the later ones with the main token, without waiting", async () => {
      const { gh, f, sleeps } = client([(r) => (!pr(r) ? undefined : r.headers.authorization === "Bearer ghs_read" ? limited() : ok())], { readTokens: new StaticTokenSource("ghs_read") });
      expect((await gh.getPr(5)).number).toBe(5);
      await gh.getPr(5);
      expect(auth(f)).toEqual(["GET Bearer ghs_read", "GET Bearer ghs_testtoken", "GET Bearer ghs_testtoken"]);
      expect(sleeps).toEqual([]);
      expect(gh.rateLimit).toEqual({ limit: 15000, remaining: 14000 });
      expect(gh.callsBy).toEqual({ read: 1, main_read: 2, main_write: 0 });
      expect(gh.readRefused).toEqual({ "limited /repos/:repo/pulls/:n": 1 });
    });

    it.each([
      ["a refusal", 403, "Resource not accessible by integration"],
      ["an expired token", 401, "Bad credentials"],
    ])("after %s on one read, makes that read with the main token and keeps the read token for the next", async (_n, status, message) => {
      // The read token may not see pull 6; it can see pull 5.
      const { gh, f } = client([(r) => (r.url.pathname === `/repos/${REPO}/pulls/6` && r.headers.authorization === "Bearer ghs_read" ? jsonResponse({ message }, status)
        : /\/pulls\/[56]$/.test(r.url.pathname) ? ok() : undefined)], { readTokens: new StaticTokenSource("ghs_read") });
      await gh.getPr(6);
      await gh.getPr(5);
      expect(auth(f)).toEqual(["GET Bearer ghs_read", "GET Bearer ghs_testtoken", "GET Bearer ghs_read"]);
      expect(gh.callsBy).toEqual({ read: 2, main_read: 1, main_write: 0 });
      expect(gh.readRefused).toEqual({ [`${status} /repos/:repo/pulls/:n`]: 1 });
    });

    it("with several read tokens, starts at a random one and moves to the next when one is limited or has no token", async () => {
      const dead: TokenSource = { token: () => Promise.reject(new Error("broker down")) };
      const { gh, f } = client([(r) => (!pr(r) ? undefined : r.headers.authorization === "Bearer ghs_b" ? limited() : ok())],
        { readTokens: [new StaticTokenSource("ghs_a"), new StaticTokenSource("ghs_b"), dead, new StaticTokenSource("ghs_d")], random: () => 0.3 });
      await gh.getPr(5);
      await gh.getPr(5);
      expect(auth(f)).toEqual(["GET Bearer ghs_b", "GET Bearer ghs_d", "GET Bearer ghs_d"]); // 0.3 of 4 starts at the second; the third has no token
      expect(gh.callsBy).toEqual({ read: 3, main_read: 0, main_write: 0 });
    });

    it("names an endpoint by its shape", () => {
      expect(endpointShape(`/repos/${REPO}/commits/${"a".repeat(40)}/check-runs`)).toBe("/repos/:repo/commits/:sha/check-runs");
      expect(endpointShape(`/repos/${REPO}/pulls/5/files`)).toBe("/repos/:repo/pulls/:n/files");
    });
  });

  it("sends no Authorization header with the anonymous token source (public repo after launch)", async () => {
    const { gh, f } = client([(r) => (r.url.pathname === `/repos/${REPO}/pulls/5` ? jsonResponse({ number: 5 }) : undefined)], { tokens: new AnonymousTokenSource() });
    await gh.getPr(5);
    expect(f.requests[0]!.headers.authorization).toBeUndefined();
  });

  it("follows Link rel=next pagination with per_page=100", async () => {
    const path = `/repos/${REPO}/pulls/7/files`;
    const { gh, f } = client([(r) => {
      if (r.url.pathname !== path) return undefined;
      const page = Number(r.url.searchParams.get("page") ?? 1);
      const link = page < 3 ? `<${API}${path}?per_page=100&page=${page + 1}>; rel="next", <${API}${path}?per_page=100&page=3>; rel="last"` : "";
      return jsonResponse([{ filename: `f${page}.md`, status: "added" }], 200, link ? { link } : {});
    }]);
    const files = await gh.listPrFiles(7);
    expect(files.map((x) => x.filename)).toEqual(["f1.md", "f2.md", "f3.md"]);
    expect(f.requests[0]!.url.searchParams.get("per_page")).toBe("100");
    expect(gh.used).toBe(3);
  });

  it("refuses to follow pagination links to another origin (token never leaves the API host)", async () => {
    const path = `/repos/${REPO}/pulls/7/commits`;
    const { gh, f } = client([(r) => (r.url.pathname === path ? jsonResponse([{ sha: "a" }], 200, { link: `<https://evil.test${path}?page=2>; rel="next"` }) : undefined)]);
    await expect(gh.listPrCommits(7)).rejects.toThrow(/refusing to send credentials/);
    expect(f.requests.every((r) => r.url.origin === API)).toBe(true);
  });

  it("retries 502 with exponential backoff, then succeeds", async () => {
    let n = 0;
    const { gh, sleeps } = client([() => (++n < 3 ? new Response("bad gateway", { status: 502 }) : jsonResponse({ number: 1 }))], { backoffMs: 100 });
    expect((await gh.getPr(1)).number).toBe(1);
    expect(sleeps).toEqual([100, 200]);
    expect(gh.used).toBe(3);
  });

  it("gives up on persistent 5xx after maxRetries", async () => {
    const { gh } = client([() => new Response("{}", { status: 503 })], { maxRetries: 2 });
    await expect(gh.getPr(1)).rejects.toBeInstanceOf(GitHubError);
    expect(gh.used).toBe(3);
  });

  it.each([503, 429])("never replays check creation on HTTP %i, even without noRetry", async (status) => {
    let attempts = 0;
    const { gh, f, sleeps } = client([() => ++attempts < 3 ? jsonResponse({}, status, { "retry-after": "1" }) : jsonResponse({ id: 7 })]);
    const input = { name: "ci", head_sha: "a".repeat(40) };
    await expect(gh.createCheckRun(input, { noRetry: true })).rejects.toMatchObject({ status });
    expect(f.requests).toHaveLength(1);
    expect(sleeps).toEqual([]);
    await expect(gh.createCheckRun(input)).rejects.toMatchObject({ status });
    expect(f.requests).toHaveLength(2);
    expect(sleeps).toEqual([]);
  });

  it("sends the exact int64 redelivery path once, even on a lost response", async () => {
    const requests: string[] = [];
    const { gh } = client([], { fetch: async (url, init) => {
      requests.push(`${init?.method} ${url} ${init?.redirect}`);
      throw new TypeError("connection lost");
    } });
    await expect(gh.redeliverHookDelivery("9223372036854775807")).rejects.toThrow("connection lost");
    expect(requests).toEqual([`POST ${API}/app/hook/deliveries/9223372036854775807/attempts manual`]);
  });

  it("cancels a rejected download redirect before reporting it", async () => {
    let cancelled = false;
    const { gh } = client([() => new Response(new ReadableStream({ cancel() { cancelled = true; } }), {
      status: 302, headers: { location: "http://other.test/download" },
    })]);
    await expect(gh.downloadReleaseAsset(1)).rejects.toThrow(/non-https/);
    expect(cancelled).toBe(true);
  });

  it("honors a single read attempt even when a reader token is refused", async () => {
    const { gh } = client([() => jsonResponse({}, 401)], { readTokens: new StaticTokenSource("reader") });
    await expect(gh.request("GET", "/user", { noRetry: true })).rejects.toMatchObject({ status: 401 });
    expect(gh.used).toBe(1);
  });

  it("preserves rate-limit accounting and a permanent status when the error body breaks", async () => {
    const { gh } = client([() => new Response(new ReadableStream({
      start(controller) { controller.error(new Error("truncated")); },
    }), { status: 403, headers: { "x-ratelimit-limit": "5000", "x-ratelimit-remaining": "23" } })]);
    await expect(gh.getPr(1)).rejects.toMatchObject({ status: 403 });
    expect(gh.callsBy.main_read).toBe(1);
    expect(gh.rateLimit).toEqual({ limit: 5000, remaining: 23 });
  });

  it("propagates a network failure without replaying a check update with noRetry", async () => {
    const failure = new TypeError("connection reset");
    const { gh, f, sleeps } = client([() => { throw failure; }]);
    await expect(gh.updateCheckRun(7, { status: "completed", conclusion: "success" }, { noRetry: true })).rejects.toBe(failure);
    expect(f.requests).toHaveLength(1);
    expect(sleeps).toEqual([]);
  });

  it("waits Retry-After on a secondary rate limit, then retries", async () => {
    let n = 0;
    const { gh, sleeps } = client([() => (++n === 1 ? jsonResponse({ message: "You have exceeded a secondary rate limit" }, 403, { "retry-after": "7" }) : jsonResponse({ number: 2 }))]);
    expect((await gh.getPr(2)).number).toBe(2);
    expect(sleeps).toEqual([7000]);
  });

  it("waits until x-ratelimit-reset on a primary limit, and refuses waits longer than maxWaitMs", async () => {
    let n = 0;
    const reset = String(1_700_000_000 + 5);
    const { gh, sleeps } = client([() => (++n === 1 ? jsonResponse({ message: "API rate limit exceeded" }, 403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": reset }) : jsonResponse({ number: 3 }))]);
    expect((await gh.getPr(3)).number).toBe(3);
    expect(sleeps).toEqual([6000]);
    const far = client([() => jsonResponse({ message: "secondary rate limit" }, 403, { "retry-after": "3600" })]);
    await expect(far.gh.getPr(3)).rejects.toBeInstanceOf(RateLimitedError);
  });

  it("rejects a 403 secondary-rate-limit 60 s wait under default maxWaitMs (8 s) and waits when maxWaitMs allows it", async () => {
    expect(DEFAULT_MAX_WAIT_MS).toBe(8_000);
    expect(DEFAULT_TIMEOUT_MS).toBe(15_000);
    expect(DEFAULT_DOWNLOAD_TIMEOUT_MS).toBe(30_000);
    const fast = client([() => jsonResponse({ message: "You have exceeded a secondary rate limit." }, 403)]);
    await expect(fast.gh.getPr(4)).rejects.toMatchObject({ name: "RateLimitedError", waitMs: 60_000 });
    expect(fast.sleeps).toEqual([]);
    const retry59 = client([() => jsonResponse({ message: "rate limited" }, 429, { "retry-after": "59" })]);
    await expect(retry59.gh.getPr(4)).rejects.toBeInstanceOf(RateLimitedError);
    expect(retry59.sleeps).toEqual([]);
    // HTTP-date Retry-After within maxWaitMs is honored.
    let m = 0;
    const httpDate = new Date(1_700_000_000_000 + 3000).toUTCString();
    const dated = client([() => (++m === 1 ? jsonResponse({}, 429, { "retry-after": httpDate }) : jsonResponse({ number: 4 }))]);
    expect((await dated.gh.getPr(4)).number).toBe(4);
    expect(dated.sleeps).toEqual([3000]);
    // Explicit larger maxWaitMs still waits out the 60 s secondary limit.
    let n = 0;
    const { gh, sleeps } = client([() => (++n === 1 ? jsonResponse({ message: "You have exceeded a secondary rate limit." }, 403) : jsonResponse({ number: 4 }))], { maxWaitMs: 60_000 });
    await gh.getPr(4);
    expect(sleeps).toEqual([60_000]);
  });

  it("caps 5xx exponential backoff by maxWaitMs and aborts hung requests", async () => {
    let n = 0;
    const { gh, sleeps } = client([() => (++n < 4 ? new Response("err", { status: 502 }) : jsonResponse({ number: 1 }))], { backoffMs: 5_000, maxWaitMs: 8_000 });
    expect((await gh.getPr(1)).number).toBe(1);
    expect(sleeps).toEqual([5_000, 8_000, 8_000]);

    const signals: (AbortSignal | null | undefined)[] = [];
    const hungFetch = (_input: string, init?: RequestInit) => {
      signals.push(init?.signal);
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason ?? new Error("aborted")));
      });
    };
    const timed = new GitHubClient({
      tokens: new StaticTokenSource("ghs_test"), repo: REPO, baseUrl: API, fetch: hungFetch, sleep: async () => {}, timeoutMs: 40, maxRetries: 0,
    });
    await expect(timed.getPr(1)).rejects.toThrow(/timed out|abort/i);
    expect(signals[0]).toBeInstanceOf(AbortSignal);
    expect(signals[0]?.aborted).toBe(true);
  });

  it("does not retry a plain 403/404 and reports the status", async () => {
    const { gh } = client([() => jsonResponse({ message: "Resource not accessible by integration" }, 403)]);
    const e = await gh.getPr(9).catch((x) => x);
    expect(e).toBeInstanceOf(GitHubError);
    expect(e.status).toBe(403);
    expect(gh.used).toBe(1);
  });

  it("stops at the per-invocation budget, counting retries", async () => {
    const { gh, f } = client([() => new Response("", { status: 500 })], { budget: 3, maxRetries: 10 });
    await expect(gh.getPr(1)).rejects.toBeInstanceOf(BudgetExhaustedError);
    expect(f.requests.length).toBe(3);
    await expect(gh.getPr(2)).rejects.toBeInstanceOf(BudgetExhaustedError);
    expect(f.requests.length).toBe(3);
    expect(gh.remaining).toBe(0);
  });

  it("reads raw file content and maps 404 to undefined", async () => {
    const { gh, f } = client([(r) => {
      if (r.url.pathname === `/repos/${REPO}/contents/findings/FND-000001/finding.md`) return new Response("---\nid: x\n---\n", { headers: { "content-type": "text/plain" } });
      if (r.url.pathname.startsWith(`/repos/${REPO}/contents/`)) return jsonResponse({ message: "Not Found" }, 404);
      return undefined;
    }]);
    expect(await gh.getFileContent("abc", "findings/FND-000001/finding.md")).toContain("id: x");
    expect(f.requests[0]!.url.searchParams.get("ref")).toBe("abc");
    expect(f.requests[0]!.headers.accept).toBe("application/vnd.github.raw+json");
    expect(await gh.getFileContent("abc", "missing.md")).toBeUndefined();
  });

  it("returns raw YAML/JSON file bodies served as application/vnd.github.raw+json unparsed (real GitHub type)", async () => {
    const RAW = "application/vnd.github.raw+json; charset=utf-8"; // observed 2026-12-10, GET contents ?ref=main
    const yaml = "# Paths each kind may touch\nplatform:\n  - \"rust-api/**\"\n";
    const json = '{"roots":[]}\n';
    const { gh } = client([(r) => {
      const p = r.url.pathname;
      if (p === `/repos/${REPO}/contents/policy/paths.yaml`) return new Response(yaml, { headers: { "content-type": RAW } });
      if (p === `/repos/${REPO}/contents/policy/content-lint.yaml`) return new Response("# REQ-576 lint\nrules: []\n", { headers: { "content-type": RAW } });
      if (p === `/repos/${REPO}/contents/x/roots.json`) return new Response(json, { headers: { "content-type": RAW } });
      if (p === `/repos/${REPO}/contents/policy`) return jsonResponse([{ name: "paths.yaml", path: "policy/paths.yaml", type: "file", size: 10 }]);
      return undefined;
    }]);
    expect(await gh.getFileContent("main", "policy/paths.yaml")).toBe(yaml);
    expect(await gh.getFileContent("main", "policy/content-lint.yaml")).toMatch(/^# REQ-576/);
    expect(await gh.getFileContent("main", "x/roots.json")).toBe(json); // a .json file stays text
    expect(await gh.getFileContent("main", "policy")).toBeUndefined(); // directory listing (application/json)
  });

  it("classifies JSON bodies by media type, not by the substring json", () => {
    expect(isJsonBody("application/json; charset=utf-8")).toBe(true);
    expect(isJsonBody("application/vnd.github+json")).toBe(true);
    expect(isJsonBody("application/problem+json")).toBe(true);
    expect(isJsonBody("application/vnd.github.raw+json; charset=utf-8")).toBe(false);
    expect(isJsonBody("application/vnd.github.v3.raw")).toBe(false);
    expect(isJsonBody("application/vnd.github.html+json")).toBe(false);
    expect(isJsonBody("text/plain")).toBe(false);
    expect(isJsonBody("")).toBe(false);
  });

  it("creates check runs, sets/removes labels (404 on remove is fine) and closes PRs", async () => {
    const { gh, f } = client([(r) => {
      if (r.method === "POST" && r.url.pathname.endsWith("/check-runs")) return jsonResponse({ id: 11 }, 201);
      if (r.method === "PATCH" && r.url.pathname.endsWith("/check-runs/11")) return jsonResponse({ id: 11 });
      if (r.method === "POST" && r.url.pathname.endsWith("/issues/5/labels")) return jsonResponse([]);
      if (r.method === "DELETE" && r.url.pathname.endsWith("/issues/5/labels/hygiene%3Alease-unverified")) return jsonResponse({ message: "Label does not exist" }, 404);
      if (r.method === "PATCH" && r.url.pathname.endsWith("/pulls/5")) return jsonResponse({ state: "closed" });
      return undefined;
    }]);
    expect((await gh.createCheckRun({ name: "shrincs-gate", head_sha: "a".repeat(40), status: "in_progress" })).id).toBe(11);
    await gh.updateCheckRun(11, { status: "completed", conclusion: "success" });
    await gh.addLabels(5, ["kind:finding"]);
    await gh.removeLabel(5, "hygiene:lease-unverified");
    await gh.closePr(5);
    expect(JSON.parse(f.requests[0]!.body)).toMatchObject({ name: "shrincs-gate", status: "in_progress" });
    expect(JSON.parse(f.requests[4]!.body)).toEqual({ state: "closed" });
  });

  it("lists one author's open PRs with a label, oldest first, leaving plain issues out", async () => {
    const { gh, f } = client([(r) => (r.url.pathname === `/repos/${REPO}/issues`
      ? jsonResponse([{ number: 7, pull_request: { url: "x" } }, { number: 8 }, { number: 9, pull_request: { url: "y" } }]) : undefined)]);
    expect(await gh.listOpenPrNumbers("alice", "hygiene:open-pr-limit")).toEqual([7, 9]);
    const q = f.requests[0]!.url.searchParams;
    expect([q.get("state"), q.get("creator"), q.get("labels"), q.get("sort"), q.get("direction")]).toEqual(["open", "alice", "hygiene:open-pr-limit", "created", "asc"]);
    // Without a label: every open PR of the author (the open-PR count after one of them closed).
    expect(await gh.listOpenPrNumbers("alice")).toEqual([7, 9]);
    expect(f.requests[1]!.url.searchParams.has("labels")).toBe(false);
  });

  it("getHeadFile verifies small regular files by Git blob SHA-1 and rejects special, oversized or tampered replies", async () => {
    const shaOf = (b: Buffer) => createHash("sha1").update(`blob ${b.length}\0`).update(b).digest("hex");
    const bin = Buffer.from([0x61, 0x00, 0xff, 0x0a]);
    const txt = Buffer.from("hello π\n", "utf8");
    const cases: Record<string, () => Response> = {
      "ok.md": () => jsonResponse({ type: "file", encoding: "base64", path: "ok.md", size: txt.length, sha: shaOf(txt), content: txt.toString("base64") + "\n" }),
      "bin.dat": () => jsonResponse({ type: "file", encoding: "base64", path: "bin.dat", size: bin.length, sha: shaOf(bin), content: bin.toString("base64") }),
      "link": () => jsonResponse({ type: "symlink", path: "link", size: 3, sha: shaOf(Buffer.from("foo")), target: "foo" }),
      "sub": () => jsonResponse({ type: "submodule", path: "sub", size: 0, sha: "a".repeat(40) }),
      "dir": () => jsonResponse([{ name: "a.md", type: "file" }]),
      "big.md": () => jsonResponse({ type: "file", encoding: "base64", path: "big.md", size: 65537, sha: "b".repeat(40), content: "" }),
      "none.md": () => jsonResponse({ type: "file", encoding: "none", path: "none.md", size: 4, sha: shaOf(bin), content: "" }),
      "bad-sha.md": () => jsonResponse({ type: "file", encoding: "base64", path: "bad-sha.md", size: txt.length, sha: "0".repeat(40), content: txt.toString("base64") }),
      "bad-size.md": () => jsonResponse({ type: "file", encoding: "base64", path: "bad-size.md", size: txt.length + 1, sha: shaOf(txt), content: txt.toString("base64") }),
      "bad-path.md": () => jsonResponse({ type: "file", encoding: "base64", path: "other.md", size: txt.length, sha: shaOf(txt), content: txt.toString("base64") }),
      "missing.md": () => jsonResponse({ message: "Not Found" }, 404),
    };
    const { gh, f } = client([(r) => {
      const m = new RegExp(`^/repos/${REPO}/contents/(.+)$`).exec(r.url.pathname);
      if (!m) return undefined;
      return cases[decodeURIComponent(m[1]!)]?.();
    }], { readTokens: [new StaticTokenSource("ghs_reader")] });
    const ref = "a".repeat(40);
    expect(await gh.getHeadFile(ref, "ok.md")).toEqual(txt);
    expect(await gh.getHeadFile(ref, "bin.dat")).toEqual(bin);
    for (const p of ["link", "sub", "dir", "big.md", "none.md", "bad-sha.md", "bad-size.md", "bad-path.md", "missing.md"]) {
      expect(await gh.getHeadFile(ref, p)).toBeUndefined();
    }
    expect(f.requests.every((r) => r.headers.authorization === "Bearer ghs_reader")).toBe(true);
  });

  it("getHeadFileMode returns 100644/100755 for blobs and undefined for symlinks, submodules, truncated trees, or missing files", async () => {
    const ref = "a".repeat(40);
    const { gh } = client([(r) => {
      const m = new RegExp(`^/repos/${REPO}/git/trees/(.+)$`).exec(r.url.pathname);
      if (!m) return undefined;
      const spec = decodeURIComponent(m[1]!);
      if (spec === `${ref}:sub/dir`) {
        return jsonResponse({
          truncated: false,
          tree: [
            { path: "regular.md", mode: "100644", type: "blob" },
            { path: "run.sh", mode: "100755", type: "blob" },
            { path: "link", mode: "120000", type: "blob" },
            { path: "mod", mode: "160000", type: "commit" },
          ],
        });
      }
      if (spec === `${ref}:trunc`) return jsonResponse({ truncated: true, tree: [{ path: "a.md", mode: "100644", type: "blob" }] });
      return jsonResponse({ message: "Not Found" }, 404);
    }]);
    expect(await gh.getHeadFileMode(ref, "sub/dir/regular.md")).toBe("100644");
    expect(await gh.getHeadFileMode(ref, "sub/dir/run.sh")).toBe("100755");
    expect(await gh.getHeadFileMode(ref, "sub/dir/link")).toBeUndefined();
    expect(await gh.getHeadFileMode(ref, "sub/dir/mod")).toBeUndefined();
    expect(await gh.getHeadFileMode(ref, "sub/dir/missing.md")).toBeUndefined();
    expect(await gh.getHeadFileMode(ref, "trunc/a.md")).toBeUndefined();
  });

  it("enqueues through GraphQL and surfaces GraphQL errors", async () => {
    let fail = false;
    const { gh, f } = client([(r) => {
      if (r.url.pathname !== "/graphql") return undefined;
      return fail ? jsonResponse({ errors: [{ type: "UNPROCESSABLE", message: "x" }] }) : jsonResponse({ data: { enqueuePullRequest: { mergeQueueEntry: { position: 2, state: "QUEUED" } } } });
    }]);
    expect(await gh.enqueuePullRequest("PR_node", "b".repeat(40))).toEqual({ position: 2, state: "QUEUED" });
    expect(JSON.parse(f.requests[0]!.body).variables).toEqual({ id: "PR_node", oid: "b".repeat(40) });
    fail = true;
    await expect(gh.enqueuePullRequest("PR_node")).rejects.toThrow(/UNPROCESSABLE/);
  });

  it("budgets GraphQL query retries with the main token, identical POST bytes and manual redirects", async () => {
    const sends: RequestInit[] = [];
    const { gh, sleeps } = client([], {
      readTokens: new StaticTokenSource("reader"), maxRetries: 2, budget: 3,
      fetch: async (_, init) => {
        sends.push(init!);
        if (sends.length === 1) throw new TypeError("connection lost");
        if (sends.length === 2) return jsonResponse({}, 429, { "retry-after": "1" });
        return jsonResponse({ data: { node: null } });
      },
    });
    const query = "query($id: ID!) { node(id: $id) { id } }";
    await expect(gh.graphql(query, { id: "PR_1" })).resolves.toEqual({ node: null });
    expect(sleeps).toEqual([500, 1000]);
    expect(gh.used).toBe(3);
    expect(gh.callsBy).toEqual({ read: 0, main_read: 0, main_write: 2 }); // responses only
    for (const send of sends) expect(send).toMatchObject({
      method: "POST", redirect: "manual", headers: { authorization: "Bearer ghs_testtoken" },
      body: JSON.stringify({ query, variables: { id: "PR_1" } }),
    });
    await expect(gh.graphql(query)).rejects.toBeInstanceOf(BudgetExhaustedError);
    expect(sends).toHaveLength(3);
  });

  it("bounds query retries and never replays GraphQL mutations, mixed documents or unclassified POSTs", async () => {
    const { gh, f, sleeps } = client([() => jsonResponse({}, 503)], { maxRetries: 1 });
    const query = "query Viewer { viewer { login } }";
    await expect(gh.graphql(query)).rejects.toMatchObject({ status: 503 });
    expect(f.requests).toHaveLength(2);
    await expect(gh.graphql(query, {}, { noRetry: true })).rejects.toMatchObject({ status: 503 });
    await expect(gh.enqueuePullRequest("PR_1")).rejects.toMatchObject({ status: 503 });
    await expect(gh.graphql(`${query} mutation Edit { edit }`)).rejects.toMatchObject({ status: 503 });
    await expect(gh.request("POST", "/graphql", { body: { query } })).rejects.toMatchObject({ status: 503 });
    await expect(gh.createInstallationToken("42", { permissions: {} })).rejects.toMatchObject({ status: 503 });
    expect(f.requests).toHaveLength(7);
    expect(sleeps).toEqual([500]);
  });

  it("replays REST label set changes and a replacement check completion, never following redirects", async () => {
    const sends: RequestInit[] = [];
    const { gh } = client([], { fetch: async (_, init) => {
      sends.push(init!);
      if (sends.length % 2) return jsonResponse({}, 502);
      return jsonResponse({}, init?.method === "DELETE" ? 404 : 200);
    } });
    await gh.addLabels(7, ["kind:finding"]);
    await gh.removeLabel(7, "kind:finding");
    await gh.updateCheckRun(8, { status: "completed", conclusion: "success", output: { title: "Done", summary: "OK" } });
    expect(sends.map((s) => s.method)).toEqual(["POST", "POST", "DELETE", "DELETE", "PATCH", "PATCH"]);
    expect(sends.every((s) => s.redirect === "manual")).toBe(true);
    expect(gh.used).toBe(6);
  });

  it("keeps progress, append-style updates, close and explicitly single-shot labels out of retries", async () => {
    const { gh, sleeps } = client([() => jsonResponse({}, 503)]);
    const output = { title: "Done", summary: "OK", annotations: [{ path: "file" }] };
    await expect(gh.updateCheckRun(8, { status: "in_progress" })).rejects.toMatchObject({ status: 503 });
    await expect(gh.updateCheckRun(8, { status: "completed", conclusion: "success", output })).rejects.toMatchObject({ status: 503 });
    await expect(gh.closePr(7)).rejects.toMatchObject({ status: 503 });
    await expect(gh.addLabels(7, ["label"], { noRetry: true })).rejects.toMatchObject({ status: 503 });
    await expect(gh.removeLabel(7, "label", { noRetry: true })).rejects.toMatchObject({ status: 503 });
    for (const label of ["", ".", ".."]) await expect(gh.removeLabel(7, label)).rejects.toThrow(/single label/);
    expect(gh.used).toBe(5);
    expect(sleeps).toEqual([]);
  });

  it("downloads a tarball by following the redirect without the Authorization header", async () => {
    const sha = "c".repeat(40);
    const { gh, f } = client([(r) => {
      if (r.url.pathname === `/repos/${REPO}/tarball/${sha}`) return new Response(null, { status: 302, headers: { location: "https://codeload.github.test/x.tar.gz?token=signed" } });
      if (r.url.host === "codeload.github.test") return new Response("TARBYTES", { headers: { "content-length": "8" } });
      return undefined;
    }]);
    const d = await gh.downloadArchive(sha);
    expect(await new Response(d.body).text()).toBe("TARBYTES");
    expect(d.length).toBe(8);
    expect(f.requests[1]!.headers.authorization).toBeUndefined();
    await expect(gh.downloadArchive("main")).rejects.toThrow(/full commit SHA/);
  });

  it("gets a release by tag (404 → undefined) and lists hook deliveries with a cursor", async () => {
    const { gh } = client([(r) => {
      if (r.url.pathname === `/repos/${REPO}/releases/tags/v1`) return jsonResponse({ id: 1, tag_name: "v1", assets: [] });
      if (r.url.pathname.startsWith(`/repos/${REPO}/releases/tags/`)) return jsonResponse({}, 404);
      if (r.url.pathname === "/app/hook/deliveries") return jsonResponse([{ id: 9, guid: "g" }], 200, { link: `<${API}/app/hook/deliveries?per_page=100&cursor=abc>; rel="next"` });
      return undefined;
    }]);
    expect((await gh.getReleaseByTag("v1"))?.id).toBe(1);
    expect(await gh.getReleaseByTag("v2")).toBeUndefined();
    const d = await gh.listHookDeliveries();
    expect(d.deliveries[0]!.id).toBe("9");
    expect(d.next).toBe("abc");
  });

  it("keeps int64 hook delivery IDs exact (a JSON number above 2^53 loses digits)", () => {
    const d = parseHookDeliveries('[{"id":9007199254740993,"guid":"g","status_code":502,"duration":0.5},{"id":12,"guid":"h"}]');
    expect(d.map((x) => x.id)).toEqual(["9007199254740993", "12"]);
    expect(JSON.parse('{"id":9007199254740993}').id).toBe(9007199254740992); // what plain JSON.parse does
    expect(() => parseHookDeliveries('{"message":"x"}')).toThrow(/array/);
    expect(hookDeliveryId(42)).toBe("42");
    expect(() => hookDeliveryId(2 ** 53)).toThrow();
    expect(() => hookDeliveryId("0")).toThrow();
  });

  it("parses Link headers", () => {
    expect(parseLink('<https://a/x?page=2>; rel="next", <https://a/x?page=5>; rel="last"')).toEqual({ next: "https://a/x?page=2", last: "https://a/x?page=5" });
    expect(parseLink(null)).toEqual({});
  });
});

describe("no writes outside the shrincsnet organisation (protocol F4, ADR 0018)", () => {
  it("refuses a client for a repository outside the organisation", () => {
    for (const repo of ["bitcoin/bips", "bitcoin/bitcoin", "SHRINCS/shrincs-bip", "alice/shrincs.review", "shrincsnet", "shrincsnet/a/b"]) {
      expect(() => assertOrgRepo(repo)).toThrow(/outside the shrincsnet organisation/);
      expect(() => new GitHubClient({ tokens: new StaticTokenSource("t"), repo, baseUrl: API })).toThrow(/protocol F4/);
    }
    expect(() => assertOrgRepo("shrincsnet/shrincs.review")).not.toThrow();
    expect(() => assertOrgRepo("ShrincsNet/bitcoin-dev")).not.toThrow();
  });
  it("refuses non-read requests to paths outside the organisation, before any network call", async () => {
    const { gh, f } = client([() => jsonResponse({})]);
    for (const path of ["/repos/bitcoin/bips/issues/2407/comments", "/repos/SHRINCS/shrincs-bip/pulls", "/user/starred/bitcoin/bitcoin", "/repos/alice/shrincs.review/forks", "/gists"]) {
      await expect(gh.request("POST", path, { body: {} })).rejects.toThrow(/protocol F4/);
      await expect(gh.request("PUT", path)).rejects.toThrow(/protocol F4/);
    }
    expect(f.requests).toHaveLength(0);
    expect(() => assertOrgWrite("GET", "/repos/bitcoin/bips/pulls/2407")).not.toThrow(); // reading is fine
    expect(() => assertOrgWrite("POST", "/repos/shrincsnet/shrincs.review/check-runs")).not.toThrow();
    expect(() => assertOrgWrite("POST", "/graphql")).not.toThrow();
    expect(() => assertOrgWrite("POST", "/app/installations/1/access_tokens")).not.toThrow();
  });
});

describe("effectivePrAuthor (SEC-31: allowlisted PR-broker bot fork PR attribution)", () => {
  const BROKER_BOT_ID = 999999;
  const TRUSTED_BOTS = new Set([BROKER_BOT_ID]);
  const bot = { id: BROKER_BOT_ID, login: "shrincs-review-bot[bot]", type: "Bot" };
  const thirdPartyBot = { id: 777777, login: "evil-third-party[bot]", type: "Bot" };

  it("attributes fork PRs opened by an allowlisted PR-broker bot user ID to head.repo.owner", () => {
    expect(effectivePrAuthor({
      targetRepo: REPO,
      user: bot,
      headRepoFullName: "alice/shrincs.review",
      headRepoOwner: { id: 42, login: "alice" },
      prBrokerBotUserIds: TRUSTED_BOTS,
    })).toEqual({ author_id: 42, author_login: "alice" });

    expect(effectivePrAuthor({
      targetRepo: REPO,
      user: { id: BROKER_BOT_ID, login: "shrincs-review-bot[bot]" },
      headRepoFullName: "Alice/Shrincs.Review",
      headRepoOwner: { id: 42, login: "Alice" },
      prBrokerBotUserIds: [BROKER_BOT_ID],
    })).toEqual({ author_id: 42, author_login: "Alice" });
  });

  it("fails closed to pr.user when the allowlist is unset/empty or the bot ID is not allowlisted (SEC-31)", () => {
    const prev = process.env.PR_BROKER_BOT_USER_IDS;
    delete process.env.PR_BROKER_BOT_USER_IDS;
    try {
      // Unset allowlist -> fail closed even for a [bot] user on a fork.
      expect(effectivePrAuthor({
        targetRepo: REPO,
        user: bot,
        headRepoFullName: "alice/shrincs.review",
        headRepoOwner: { id: 42, login: "alice" },
      })).toEqual({ author_id: BROKER_BOT_ID, author_login: "shrincs-review-bot[bot]" });

      // Arbitrary third-party GitHub App installed on a maintainer's fork must NEVER inherit fork-owner privileges.
      expect(effectivePrAuthor({
        targetRepo: REPO,
        user: thirdPartyBot,
        headRepoFullName: "maintainer/shrincs.review",
        headRepoOwner: { id: 1, login: "maintainer" },
        prBrokerBotUserIds: TRUSTED_BOTS,
      })).toEqual({ author_id: 777777, author_login: "evil-third-party[bot]" });

      // Env fallback parses comma-separated numeric IDs and ignores invalid entries.
      process.env.PR_BROKER_BOT_USER_IDS = ` ${BROKER_BOT_ID} , not-a-number , 0 , -5 `;
      expect(parsePrBrokerBotUserIds(process.env.PR_BROKER_BOT_USER_IDS)).toEqual(new Set([BROKER_BOT_ID]));
      expect(effectivePrAuthor({
        targetRepo: REPO,
        user: bot,
        headRepoFullName: "alice/shrincs.review",
        headRepoOwner: { id: 42, login: "alice" },
      })).toEqual({ author_id: 42, author_login: "alice" });
    } finally {
      if (prev === undefined) delete process.env.PR_BROKER_BOT_USER_IDS;
      else process.env.PR_BROKER_BOT_USER_IDS = prev;
    }
  });

  it("keeps the bot's own identity on same-repository bot PRs (e.g. orchestrator)", () => {
    const orchestrator = { id: 888888, login: "shrincs-review-orchestrator[bot]", type: "Bot" };
    expect(effectivePrAuthor({
      targetRepo: REPO,
      user: orchestrator,
      headRepoFullName: "ShrincsNet/shrincs.review",
      headRepoOwner: { id: 1, login: "shrincsnet" },
      prBrokerBotUserIds: new Set([BROKER_BOT_ID, 888888]),
    })).toEqual({ author_id: 888888, author_login: "shrincs-review-orchestrator[bot]" });
  });

  it("keeps pr.user on human-opened fork PRs and when fork owner metadata is missing or invalid", () => {
    expect(effectivePrAuthor({
      targetRepo: REPO,
      user: { id: 55, login: "collaborator", type: "User" },
      headRepoFullName: "alice/shrincs.review",
      headRepoOwner: { id: 42, login: "alice" },
      prBrokerBotUserIds: TRUSTED_BOTS,
    })).toEqual({ author_id: 55, author_login: "collaborator" });

    for (const badOwner of [undefined, null, { id: 0, login: "alice" }, { id: -5, login: "alice" }, { id: 42, login: "" }]) {
      expect(effectivePrAuthor({
        targetRepo: REPO,
        user: bot,
        headRepoFullName: "alice/shrincs.review",
        headRepoOwner: badOwner,
        prBrokerBotUserIds: TRUSTED_BOTS,
      })).toEqual({ author_id: BROKER_BOT_ID, author_login: "shrincs-review-bot[bot]" });
    }
  });
});
