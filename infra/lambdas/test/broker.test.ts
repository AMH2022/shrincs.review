import { createVerify } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Broker, BrokerConfigError, BrokerRequestError, JWT_BACKDATE_S, mintAppJwt, parseScope, withinScope, type BrokerConfig } from "../broker/core.ts";
import { brokerFromEnv } from "../broker/main.ts";
import { BrokerTokenSource } from "../lib/broker-client.ts";
import { FakeInvoker, FakeKmsSigner, fakeFetch, jsonResponse, type FakeRequest, type FakeRoute } from "../lib/fakes.ts";

const API = "https://api.github.test";
const T0 = 1_800_000_000_000;

function verifyJwt(jwt: string, signer: FakeKmsSigner) {
  const [h, c, s] = jwt.split(".");
  const ok = createVerify("RSA-SHA256").update(`${h}.${c}`).verify(signer.publicKey, Buffer.from(s!, "base64url"));
  return { ok, header: JSON.parse(Buffer.from(h!, "base64url").toString()), claims: JSON.parse(Buffer.from(c!, "base64url").toString()) };
}

function setup(over: Partial<BrokerConfig> = {}, granted?: Record<string, string>, route: FakeRoute = () => undefined) {
  const signer = new FakeKmsSigner();
  let now = T0;
  let n = 0;
  const f = fakeFetch(route, (r: FakeRequest) => {
    if (r.method === "POST" && r.url.pathname === "/app/installations/42/access_tokens") {
      const body = JSON.parse(r.body) as { permissions: Record<string, string> };
      return jsonResponse({ token: `ghs_minted${++n}aaaaaaaaaaaaaaaaaaaa`, expires_at: new Date(now + 3600_000).toISOString(), permissions: granted ?? { ...body.permissions, metadata: "read" } }, 201);
    }
    if (r.method === "GET" && r.url.pathname === "/app/hook/deliveries") {
      return jsonResponse([
        { id: 3, guid: "g3", delivered_at: new Date(T0 - 1000).toISOString(), redelivery: false, status: "OK", status_code: 502, event: "pull_request", action: "opened" },
        { id: 2, guid: "g2", delivered_at: new Date(T0 - 99_000_000).toISOString(), redelivery: false, status: "OK", status_code: 200, event: "push", action: null },
      ]);
    }
    if (r.method === "POST" && /^\/app\/hook\/deliveries\/\d+\/attempts$/.test(r.url.pathname)) return r.url.pathname.includes("/13/") ? jsonResponse({ message: "x" }, 422) : jsonResponse({}, 202);
    return undefined;
  });
  const config: BrokerConfig = {
    app: "bot", mode: "installation-token", scope: { contents: "read", checks: "write" }, keyId: "alias/app", appId: "12345", installationId: "42", contentRepo: "shrincsnet/shrincs.review", apiBase: API, ...over,
  };
  const broker = new Broker(config, { signer, fetch: f, sleep: async () => {}, now: () => now });
  return { broker, signer, f, advance: (ms: number) => (now += ms) };
}

describe("broker", () => {
  it("mints an RS256 App JWT with iat −60 s, exp ≤ 10 min, iss = App ID, verifiable with the public key", async () => {
    const signer = new FakeKmsSigner();
    const jwt = await mintAppJwt(signer, "alias/app", "12345", T0);
    const v = verifyJwt(jwt, signer);
    expect(v.ok).toBe(true);
    expect(v.header).toEqual({ alg: "RS256", typ: "JWT" });
    expect(v.claims.iss).toBe("12345");
    expect(v.claims.iat).toBe(T0 / 1000 - JWT_BACKDATE_S);
    expect(v.claims.exp - T0 / 1000).toBeLessThanOrEqual(600);
    expect(v.claims.exp).toBeGreaterThan(T0 / 1000);
    expect(jwt).not.toMatch(/[=+/]/);
    expect(signer.calls[0]!.keyId).toBe("alias/app");
  });

  it("requests a token with the fixed scope and one repository, whatever the caller asks for", async () => {
    const { broker, f, signer } = setup();
    const r = (await broker.handle({ action: "token", permissions: { administration: "write" }, repositories: ["other"] } as never)) as { token: string; permissions: Record<string, string> };
    expect(r.token).toMatch(/^ghs_minted1/);
    const req = f.requests[0]!;
    expect(JSON.parse(req.body)).toEqual({ repositories: ["shrincs.review"], permissions: { contents: "read", checks: "write" } });
    const jwt = req.headers.authorization!.replace(/^Bearer /, "");
    const v = verifyJwt(jwt, signer);
    expect(v.ok).toBe(true);
    expect(v.claims.iss).toBe("12345");
  });

  it("caches the installation token for 50 minutes", async () => {
    const { broker, f, advance } = setup();
    const a = await broker.installationToken();
    advance(49 * 60_000);
    const b = await broker.installationToken();
    expect(b.token).toBe(a.token);
    expect(f.requests.length).toBe(1);
    advance(2 * 60_000);
    const c = await broker.installationToken();
    expect(c.token).not.toBe(a.token);
    expect(f.requests.length).toBe(2);
  });

  it("refuses a token GitHub granted wider than the fixed scope or with missing/malformed permissions", async () => {
    const { broker } = setup({}, { contents: "write", checks: "write", metadata: "read" });
    await expect(broker.installationToken()).rejects.toThrow(/outside the fixed scope/);
    expect(withinScope({ contents: "read", metadata: "read" }, { contents: "write" })).toBe(true);
    expect(withinScope({ issues: "read" }, { contents: "write" })).toBe(false);

    // Malformed / missing permissions in GitHub response must fail closed (never coerce to `{}`).
    for (const badPerms of [undefined, null, [], "write", 42]) {
      const bad = setup({}, undefined, (r) => {
        if (r.method === "POST" && r.url.pathname === "/app/installations/42/access_tokens") {
          return jsonResponse({ token: "ghs_bad_perms", expires_at: new Date(T0 + 3600_000).toISOString(), permissions: badPerms }, 201);
        }
        return undefined;
      });
      await expect(bad.broker.installationToken()).rejects.toThrow(/outside the fixed scope/);
    }
  });

  it("validates BROKER_SCOPE and refuses forbidden permissions", () => {
    expect(parseScope('{"contents":"read"}', "installation-token")).toEqual({ contents: "read" });
    expect(() => parseScope("[]", "installation-token")).toThrow(BrokerConfigError);
    expect(() => parseScope("{}", "installation-token")).toThrow(/empty/);
    expect(() => parseScope('{"workflows":"write"}', "installation-token")).toThrow(/never brokered/);
    for (const perm of [
      "members",
      "actions",
      "actions_variables",
      "organization_secrets",
      "organization_self_hosted_runners",
      "organization_hooks",
      "repository_hooks",
      "dependabot_secrets",
      "codespaces_secrets",
      "organization_personal_access_tokens",
    ]) {
      expect(() => parseScope(JSON.stringify({ [perm]: "read" }), "installation-token")).toThrow(/never brokered/);
    }
    expect(() => parseScope('{"contents":"admin"}', "installation-token")).toThrow(/read or write/);
    expect(parseScope(undefined, "reconciler")).toEqual({});
  });

  it("reconciler mode lists and redelivers itself and never returns a token or JWT", async () => {
    const { broker, f } = setup({ mode: "reconciler", scope: {} });
    await expect(broker.handle({ action: "token" })).rejects.toThrow(/supports only/);
    await expect(broker.handle({})).rejects.toThrow(/supports only/);
    await expect(broker.installationToken()).rejects.toThrow(/never returns tokens/);
    const list = await broker.handle({ action: "list-deliveries", since: new Date(T0 - 3600_000).toISOString() });
    expect(list).toEqual({ deliveries: [{ id: "3", guid: "g3", delivered_at: new Date(T0 - 1000).toISOString(), redelivery: false, status_code: 502, event: "pull_request", action: "opened" }], truncated: false });
    // IDs are decimal strings (int64-exact); safe-integer numbers are still accepted.
    const red = await broker.handle({ action: "redeliver", ids: ["3", 13] });
    expect(red).toEqual({ results: [{ id: "3", ok: true }, { id: "13", ok: false, status: 422 }] });
    for (const bad of [[0], [-1], [1.5], [2 ** 53], ["03"], ["1e3"], ["9223372036854775808"], [null], [{}]])
      await expect(broker.handle({ action: "redeliver", ids: bad })).rejects.toThrow(/positive int64/);
    await expect(broker.handle({ action: "redeliver", ids: ["9223372036854775807"] })).resolves.toEqual({ results: [{ id: "9223372036854775807", ok: true }] });
    const all = JSON.stringify([list, red]);
    expect(all).not.toMatch(/eyJ|ghs_|Bearer/);
    expect(f.requests.every((r) => r.headers.authorization?.startsWith("Bearer eyJ"))).toBe(true);
  });

  it("reconciler mode returns next_cursor when truncated and accepts cursor to continue paging", async () => {
    const signer = new FakeKmsSigner();
    const f = fakeFetch((r: FakeRequest) => {
      if (r.method === "GET" && r.url.pathname === "/app/hook/deliveries") {
        const page = Number(r.url.searchParams.get("cursor") ?? "1");
        const next = page < 3 ? `<${API}/app/hook/deliveries?per_page=100&cursor=${page + 1}>; rel="next"` : "";
        return jsonResponse(
          [{ id: 100 - page, guid: `g${page}`, delivered_at: new Date(T0 - page * 1000).toISOString(), redelivery: false, status: "OK", status_code: 502, event: "push", action: null }],
          200,
          next ? { link: next } : {},
        );
      }
      return undefined;
    });
    const broker = new Broker(
      { app: "bot", mode: "reconciler", scope: {}, keyId: "alias/app", appId: "12345", installationId: "42", contentRepo: "shrincsnet/shrincs.review", apiBase: API },
      { signer, fetch: f, sleep: async () => {}, now: () => T0 },
    );
    const first = (await broker.handle({ action: "list-deliveries", since: new Date(T0 - 3600_000).toISOString(), max_pages: 2 })) as { deliveries: { guid: string }[]; truncated: boolean; next_cursor?: string };
    expect(first.deliveries.map((d) => d.guid)).toEqual(["g1", "g2"]);
    expect(first.truncated).toBe(true);
    expect(first.next_cursor).toBe("3");
    const second = (await broker.handle({ action: "list-deliveries", since: new Date(T0 - 3600_000).toISOString(), max_pages: 2, cursor: first.next_cursor })) as { deliveries: { guid: string }[]; truncated: boolean; next_cursor?: string };
    expect(second.deliveries.map((d) => d.guid)).toEqual(["g3"]);
    expect(second.truncated).toBe(false);
    expect(second.next_cursor).toBeUndefined();
  });

  it("caps empty linked pages at two by default and five at most", async () => {
    const { broker, f } = setup({ mode: "reconciler" }, undefined, ({ url }) => {
      const next = Number(url.searchParams.get("cursor") ?? 0) + 1;
      return jsonResponse([], 200, { link: `<${API}/app/hook/deliveries?cursor=${next}>; rel="next"` });
    });
    await expect(broker.handle({ action: "list-deliveries" })).resolves.toEqual({ deliveries: [], truncated: true, next_cursor: "2" });
    await expect(broker.handle({ action: "list-deliveries", cursor: "2", max_pages: 99 })).resolves.toEqual({ deliveries: [], truncated: true, next_cursor: "7" });
    expect(f.requests.map((r) => r.url.searchParams.get("cursor"))).toEqual([null, "1", "2", "3", "4", "5", "6"]);
  });

  it("includes the since boundary and stops at the first older delivery even on a linked page", async () => {
    const since = new Date(T0).toISOString();
    const { broker, f } = setup({ mode: "reconciler" }, undefined, () =>
      jsonResponse([0, -1, 1].map((ms, i) => ({ id: i + 1, delivered_at: new Date(T0 + ms).toISOString() })), 200,
        { link: `<${API}/app/hook/deliveries?cursor=2>; rel="next"` }));
    await expect(broker.handle({ action: "list-deliveries", since })).resolves.toEqual({
      deliveries: [expect.objectContaining({ id: "1", delivered_at: since })], truncated: false,
    });
    expect(f.requests).toHaveLength(1);
  });

  it("rejects a failed later page with the original error after only the client's read retries", async () => {
    const failure = new Error("page unavailable");
    const { broker, f } = setup({ mode: "reconciler" }, undefined, ({ url }) => {
      if (url.searchParams.has("cursor")) throw failure;
      return jsonResponse([{ id: 1 }], 200, { link: `<${API}/app/hook/deliveries?cursor=2>; rel="next"` });
    });
    await expect(broker.handle({ action: "list-deliveries" })).rejects.toBe(failure);
    expect(f.requests.map((r) => r.url.searchParams.get("cursor"))).toEqual([null, "2", "2", "2", "2", "2"]);
  });

  it("validates the entire batch before dispatch and continues in order without retrying failed writes", async () => {
    const { broker, f } = setup({ mode: "reconciler" }, undefined, ({ url }) => {
      if (url.pathname.includes("/2/")) return jsonResponse({}, 503);
      if (url.pathname.includes("/3/")) throw new Error("transport");
      return jsonResponse({}, 202);
    });
    await expect(broker.handle({ action: "redeliver", ids: Array(26).fill(1) })).rejects.toThrow(/at most 25/);
    await expect(broker.handle({ action: "redeliver", ids: [1, "bad"] })).rejects.toBeInstanceOf(BrokerRequestError);
    expect(f.requests).toHaveLength(0);
    await expect(broker.handle({ action: "redeliver", ids: [2, 3, 1, 1] })).resolves.toStrictEqual({
      results: [{ id: "2", ok: false, status: 503 }, { id: "3", ok: false, status: undefined }, { id: "1", ok: true }, { id: "1", ok: true }],
    });
    expect(f.requests.map((r) => r.url.pathname)).toEqual([2, 3, 1, 1].map((id) => `/app/hook/deliveries/${id}/attempts`));
  });

  it("signs one App JWT per call and reuses it until a minute before exp, never past it", async () => {
    let advance = (_ms: number) => 0;
    const s = setup({ mode: "reconciler" }, undefined, () => {
      advance(3 * 60_000); // each redelivery takes 3 minutes of the test clock
      return jsonResponse({}, 202);
    });
    advance = s.advance;
    await expect(s.broker.handle({ action: "redeliver", ids: [1, 2, 3, 4] })).resolves.toStrictEqual({
      results: [1, 2, 3, 4].map((id) => ({ id: String(id), ok: true })),
    });
    // Sent at +0, +3, +6 and +9 minutes: the JWT minted at +0 (exp +9) serves until +8, then a new one is signed.
    expect(s.signer.calls).toHaveLength(2);
    const auth = s.f.requests.map((r) => r.headers.authorization!);
    expect(auth[1]).toBe(auth[0]);
    expect(auth[2]).toBe(auth[0]);
    expect(auth[3]).not.toBe(auth[0]);
    s.f.requests.forEach((r, i) => {
      const { ok, claims } = verifyJwt(r.headers.authorization!.slice("Bearer ".length), s.signer);
      expect(ok).toBe(true);
      expect(claims.exp * 1000 - (T0 + i * 3 * 60_000)).toBeGreaterThanOrEqual(60_000);
    });
  });

  it("does not keep a failed JWT signature: the next request signs again", async () => {
    const { broker, signer, f } = setup({ mode: "reconciler" }, undefined, () => jsonResponse({}, 202));
    const sign = signer.signRs256.bind(signer);
    let failNext = true;
    signer.signRs256 = async (keyId, message) => {
      if (failNext) {
        failNext = false;
        signer.calls.push({ keyId, bytes: message.length });
        throw new Error("kms unavailable");
      }
      return sign(keyId, message);
    };
    await expect(broker.handle({ action: "redeliver", ids: [1, 2, 3] })).resolves.toStrictEqual({
      results: [{ id: "1", ok: false, status: undefined }, { id: "2", ok: true }, { id: "3", ok: true }],
    });
    expect(signer.calls).toHaveLength(2);
    expect(f.requests.map((r) => r.url.pathname)).toEqual(["/app/hook/deliveries/2/attempts", "/app/hook/deliveries/3/attempts"]);
  });

  it("resync mints only read permissions and projects one bounded page with the fixed label", async () => {
    const { broker, f } = setup({ mode: "reconciler" }, undefined, ({ method }) => method === "GET"
      ? jsonResponse([{ number: 3, pull_request: {}, body: "private" }, { number: "4" }, { number: 5 }], 200, { link: `<${API}/issues?page=11>; rel="next"` })
      : undefined);
    await expect(broker.handle({ action: "list-lease-unverified", page: 99, per_page: 101 })).resolves.toStrictEqual({
      issues: [{ number: 3, pull_request: true }, { number: 5, pull_request: false }],
    });
    expect(f.requests).toHaveLength(2);
    expect(JSON.parse(f.requests[0]!.body)).toEqual({ repositories: ["shrincs.review"], permissions: { issues: "read", pull_requests: "read" } });
    expect(Object.fromEntries(f.requests[1]!.url.searchParams)).toEqual({ state: "open", labels: "hygiene:lease-unverified", page: "10", per_page: "100" });
    await expect(broker.handle({ action: "list-author-unverified", page: 2 })).resolves.toStrictEqual({
      issues: [{ number: 3, pull_request: true }, { number: 5, pull_request: false }],
    });
    expect(f.requests).toHaveLength(3);
    expect(Object.fromEntries(f.requests[2]!.url.searchParams)).toEqual({ state: "open", labels: "hygiene:author-unverified", page: "2", per_page: "100" });
  });

  it("refuses an over-scoped resync token before listing issues", async () => {
    const { broker, f } = setup({ mode: "reconciler" }, { issues: "write" });
    await expect(broker.handle({ action: "list-lease-unverified" })).rejects.toBeInstanceOf(BrokerRequestError);
    expect(f.requests).toHaveLength(1);
  });

  it("reads configuration from env only and rejects bad config", () => {
    const env = { BROKER_APP: "bot", KMS_KEY_ID: "alias/k", GITHUB_APP_ID: "1", GITHUB_INSTALLATION_ID: "2", CONTENT_REPO: "shrincsnet/shrincs.review", AWS_REGION: "us-east-1", BROKER_SCOPE: '{"contents":"read"}' };
    const signer = new FakeKmsSigner();
    expect(brokerFromEnv(env, { signer }).config.scope).toEqual({ contents: "read" });
    expect(brokerFromEnv({ ...env, BROKER_MODE: "reconciler", BROKER_SCOPE: undefined }, { signer }).config.mode).toBe("reconciler");
    expect(() => brokerFromEnv({ ...env, BROKER_SCOPE: undefined }, { signer })).toThrow(/BROKER_SCOPE/);
    expect(() => brokerFromEnv({ ...env, KMS_KEY_ID: "" }, { signer })).toThrow(/KMS_KEY_ID/);
    expect(() => brokerFromEnv({ ...env, GITHUB_APP_ID: "abc" }, { signer })).toThrow(/numeric/);
  });

  it("callers reach the broker through BrokerTokenSource and reuse the token until near expiry", async () => {
    const { broker, advance } = setup();
    const inv = new FakeInvoker({ "shrincs-review-broker-hygiene": (p) => broker.handle(p) });
    let now = T0;
    const src = new BrokerTokenSource(inv, "shrincs-review-broker-hygiene", () => now);
    const t1 = await src.token();
    expect(inv.calls[0]!.payload).toEqual({ action: "token" });
    now += 30 * 60_000;
    expect(await src.token()).toBe(t1);
    expect(inv.calls.length).toBe(1);
    now += 30 * 60_000; // past expiry − 5 min
    advance(60 * 60_000);
    expect(await src.token()).not.toBe(t1);
    expect(inv.calls.length).toBe(2);
  });
});
