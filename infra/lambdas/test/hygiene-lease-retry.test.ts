// The gate's lease lookup waits out a short Task API stall, and never repeats a lookup the API answered.
import { describe, expect, it } from "vitest";
import { LEASE_RETRY_WAITS_MS, PeopleCache, makeGithubPort, verifyLeasePatiently, type TrustedConfig } from "../hygiene/adapters.ts";
import type { GitHubClient } from "../lib/github.ts";
import { TaskApiError, type TaskApiClient } from "../lib/task-api.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";

function fake(outcomes: (Error | { valid: boolean })[]) {
  let calls = 0;
  const waits: number[] = [];
  return {
    lookup: async () => {
      calls++;
      const next = outcomes.shift();
      if (next instanceof Error) throw next;
      return next ?? { valid: true };
    },
    sleep: async (ms: number) => void waits.push(ms),
    waits,
    calls: () => calls,
  };
}
const gateway = () => new TaskApiError(504, "/internal/leases/verify", "http", "");

describe("verifyLeasePatiently", () => {
  it("returns the first answer without waiting", async () => {
    const f = fake([{ valid: true }]);
    await expect(verifyLeasePatiently(f.lookup, f.sleep)).resolves.toEqual({ valid: true });
    expect(f.calls()).toBe(1);
    expect(f.waits).toEqual([]);
  });

  it.each([
    ["a 504", gateway()],
    ["a 429", new TaskApiError(429, "/internal/leases/verify", "rate-limited", "")],
    ["a network error", new TypeError("fetch failed")],
    ["a timeout", new DOMException("The operation was aborted due to timeout", "TimeoutError")],
  ])("asks again after %s and returns the later answer", async (_label, error) => {
    const f = fake([error, error, { valid: false }]);
    await expect(verifyLeasePatiently(f.lookup, f.sleep)).resolves.toEqual({ valid: false });
    expect(f.calls()).toBe(3);
    expect(f.waits).toEqual(LEASE_RETRY_WAITS_MS.slice(0, 2));
  });

  it("gives up after the last wait and throws the last error", async () => {
    const last = gateway();
    const f = fake([gateway(), gateway(), gateway(), last, { valid: true }]);
    await expect(verifyLeasePatiently(f.lookup, f.sleep)).rejects.toBe(last);
    expect(f.calls()).toBe(LEASE_RETRY_WAITS_MS.length + 1);
    expect(f.waits).toEqual([...LEASE_RETRY_WAITS_MS]);
  });

  it.each([400, 401, 403, 404, 409])("does not ask again after an HTTP %i answer", async (status) => {
    const answered = new TaskApiError(status, "/internal/leases/verify", "invalid-input", "");
    const f = fake([answered, { valid: true }]);
    await expect(verifyLeasePatiently(f.lookup, f.sleep)).rejects.toBe(answered);
    expect(f.calls()).toBe(1);
    expect(f.waits).toEqual([]);
  });

  it("waits 17 s in all at most", () => {
    expect(LEASE_RETRY_WAITS_MS.reduce((a, b) => a + b, 0)).toBe(17_000);
  });

  it("PeopleCache.get retries transient snapshot stalls with LEASE_RETRY_WAITS_MS and caches the recovered snapshot", async () => {
    const waits: number[] = [];
    let calls = 0;
    const api = {
      publicGet: async () => {
        calls++;
        if (calls < 3) throw new TaskApiError(504, "/api/v1/snapshot", "http", "");
        return { people: [{ id: 42, login: "alice", tier: "T1" as const }] };
      },
    } as unknown as TaskApiClient;
    const cache = new PeopleCache();
    const map = await cache.get(api, async (ms) => void waits.push(ms));
    expect(map.get(42)).toEqual({ id: 42, login: "alice", tier: "T1" });
    expect(calls).toBe(3);
    expect(waits).toEqual([2_000, 5_000]);
    // Cached read does not call the API again.
    await cache.get(api, async (ms) => void waits.push(ms));
    expect(calls).toBe(3);
  });

  it("PeopleCache.get deduplicates concurrent cold fetches into a singleflight request", async () => {
    let peopleCalls = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const api = {
      people: async () => {
        peopleCalls++;
        await gate;
        return { people: [{ id: 7, login: "bob", tier: "T2" as const }] };
      },
      publicGet: async () => { throw new Error("should not fall back when /internal/people succeeds"); },
    } as unknown as TaskApiClient;
    const cache = new PeopleCache();
    const pending = Promise.all(Array.from({ length: 10 }, () => cache.get(api, async () => {})));
    await Promise.resolve();
    release();
    const maps = await pending;
    expect(peopleCalls).toBe(1);
    expect(maps.every((m) => m.get(7)?.login === "bob")).toBe(true);
  });

  it("PeopleCache.get falls back to /api/v1/snapshot when /internal/people returns 404", async () => {
    let peopleCalls = 0;
    let snapshotCalls = 0;
    const api = {
      people: async () => {
        peopleCalls++;
        throw new TaskApiError(404, "/internal/people", "http", "");
      },
      publicGet: async () => {
        snapshotCalls++;
        return { people: [{ id: 9, login: "carol", tier: "T1" as const }] };
      },
    } as unknown as TaskApiClient;
    const cache = new PeopleCache();
    const map = await cache.get(api, async () => {});
    expect(peopleCalls).toBe(1);
    expect(snapshotCalls).toBe(1);
    expect(map.get(9)?.login).toBe("carol");
  });

  it("makeGithubPort.getPr attributes bot-opened fork PRs to head.repo.owner while keeping same-repo bot identity", async () => {
    const trusted = { governance: { maintainers: [] } } as unknown as TrustedConfig;
    const ev = { delivery: "d-1" } as NormalizedEvent;
    const gh = {
      repo: "shrincsnet/shrincs.review",
      getPr: async (n: number) => n === 1
        ? {
            number: 1, node_id: "PR_1", state: "open", title: "FND-000001 sec: x", body: "form", changed_files: 1,
            user: { id: 999, login: "shrincs-review-bot[bot]", type: "Bot" },
            head: { sha: "a".repeat(40), ref: "t/TASK-000001/1/FND-000001", repo: { full_name: "alice/shrincs.review", owner: { id: 42, login: "alice" } } },
            base: { sha: "b".repeat(40), ref: "main" },
          }
        : {
            number: 2, node_id: "PR_2", state: "open", title: "orchestrator sched: x", body: "form", changed_files: 1,
            user: { id: 888, login: "shrincs-review-orchestrator[bot]", type: "Bot" },
            head: { sha: "c".repeat(40), ref: "orchestrator/sched/1", repo: { full_name: "shrincsnet/shrincs.review", owner: { id: 1, login: "shrincsnet" } } },
            base: { sha: "b".repeat(40), ref: "main" },
          },
    } as unknown as GitHubClient;
    const port = makeGithubPort(gh, {} as never, trusted, ev, { prBrokerBotUserIds: new Set([999]) });
    const forkPr = await port.getPr(1);
    expect(forkPr).toMatchObject({ sameRepository: false, author_id: 42, author_login: "alice" });
    const orchPr = await port.getPr(2);
    expect(orchPr).toMatchObject({ sameRepository: true, author_id: 888, author_login: "shrincs-review-orchestrator[bot]" });

    // SEC-31: without allowlisting bot 999, getPr fails closed to pr.user rather than trusting the fork owner.
    const strictPort = makeGithubPort(gh, {} as never, trusted, ev, { prBrokerBotUserIds: new Set() });
    expect(await strictPort.getPr(1)).toMatchObject({ sameRepository: false, author_id: 999, author_login: "shrincs-review-bot[bot]" });
  });
});
