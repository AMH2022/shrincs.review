import { designationEffect, envelope, hasUnverifiedExecutionCaveat, mergePanelVotes, parseAutoReviewOutput, REASONING_MAX_WORDS, RETRY_NOTE, shortModelName, type AutoReviewJob } from "@shrincs/checker";
import { describe, expect, it, vi } from "vitest";
import { capTotalExcerptBytes, classifyProviderError, handle, MAX_TOTAL_EXCERPT_BYTES, MODEL_CALL_REJECTED, type PanelMember } from "../auto-reviewer/handler.ts";
import { DEFAULT_PANEL, panelModels, PRICES } from "../auto-reviewer/main.ts";
import { fakeFetch, jsonResponse } from "../lib/fakes.ts";
import type { ModelProvider } from "../orchestrator/providers.ts";
import { SessionProvider } from "../orchestrator/session.ts";

const job: AutoReviewJob = {
  job_id: "job", kind: "object", object: "obj", content_hash: "hash", record: envelope("record", "obj", null),
  citations: [], neighbours: [], severity_policy: "", budget_micros: 100, model: "test",
};
const valid = { verdict: "invalid", confidence: 1, citations: [], reasoning: "unsupported" };
const answer = (text: string) => ({
  text, stopReason: "end_turn", usage: { inputTokens: 0, outputTokens: 3, cacheReadTokens: 0, cacheWriteTokens: 0 },
});

function setup() {
  const complete = vi.fn<ModelProvider["complete"]>().mockResolvedValue(answer(JSON.stringify(valid)));
  return {
    provider: { name: "bedrock" as const, model: job.model, complete },
    price: { input: 0, output: 1, cache_read: 0, cache_write: 0 }, maxOutputTokens: 10,
    fetchText: vi.fn<() => Promise<string | null>>(), report: vi.fn(async () => {}), log: vi.fn(),
  };
}

it("fetches six at a time, preserves prompt order and shares URL failures only within a job", async () => {
  const deps = setup();
  const citations = [0, 1, 2, 3, 4, 5, 6, 6, 1, 0].map((path, i) => ({
    pin: `pin-${i}`, path: `${path}.ts`, repo: "org/repo", commit: "a".repeat(40),
  }));
  let active = 0;
  let peak = 0;
  const fetchText = vi.fn(async (url: string) => {
    peak = Math.max(peak, ++active);
    await new Promise<void>((resolve) => setImmediate(resolve));
    if (url.endsWith("/0.ts")) await new Promise<void>((resolve) => setImmediate(resolve));
    active--;
    if (url.endsWith("/1.ts")) throw new Error("offline");
    return "source";
  });
  deps.provider.complete.mockResolvedValue(answer(JSON.stringify({
    ...valid, citations: citations.map((c) => ({ ...c, check: "supports" })),
  })));
  for (const job_id of ["first", "second"]) {
    const event = await handle({ ...job, citations, job_id }, { ...deps, fetchText });
    expect(event).toMatchObject({ ok: true, result: { citations: citations.map((c) => ({
      pin: c.pin, check: c.path === "1.ts" ? "not-found" : "supports",
    })) } });
  }
  expect(peak).toBe(6);
  expect(fetchText).toHaveBeenCalledTimes(14);
  const prompt = deps.provider.complete.mock.calls[0]![0].user;
  expect(prompt.match(/### pin-\d/g)).toEqual(citations.map((c) => `### ${c.pin}`));
  expect(prompt.match(/fetch failed: offline/g)).toHaveLength(2);
});

it("reports shared citation failures as not-found even with unreadable rejection messages", async () => {
  const deps = setup();
  const coerce = vi.fn(() => "unexpected");
  const failures = [null, undefined, { get message() { throw false; } }, { message: { toString: coerce } }, new Error("x".repeat(101))];
  const citations = failures.flatMap((_, i) => ["a", "b"].map((suffix) => ({
    pin: `pin-${i}-${suffix}`, path: `${i}.ts`, repo: "org/repo", commit: "a".repeat(40),
  })));
  for (const failure of failures) deps.fetchText.mockRejectedValueOnce(failure);
  deps.provider.complete.mockResolvedValue(answer(JSON.stringify({
    ...valid, citations: citations.map((c) => ({ ...c, check: "supports" })),
  })));
  const event = await handle({ ...job, citations }, deps);
  expect(deps.fetchText).toHaveBeenCalledTimes(failures.length);
  expect(coerce).not.toHaveBeenCalled();
  expect(deps.provider.complete).toHaveBeenCalledOnce();
  const prompt = deps.provider.complete.mock.calls[0]![0].user;
  expect(prompt.match(/fetch failed: unknown error/g)).toHaveLength(8);
  expect(prompt.match(/fetch failed: x{100}(?!x)/g)).toHaveLength(2);
  expect(event).toMatchObject({
    ok: true, cost_micros: 3, result: { citations: citations.map(({ pin }) => ({ pin, check: "not-found" })) },
  });
  expect(deps.report).toHaveBeenCalledOnce();
  expect(deps.report).toHaveBeenCalledWith(event);
});

it("stops after two invalid answers and reports both charges once", async () => {
  const deps = setup();
  deps.provider.complete.mockResolvedValue(answer("bad"));
  await handle(job, deps);
  expect(deps.provider.complete).toHaveBeenCalledTimes(2);
  expect(deps.report).toHaveBeenCalledTimes(1);
  expect(deps.report).toHaveBeenCalledWith(expect.objectContaining({ error: "model output failed validation twice: not JSON", cost_micros: 6 }));
});

it("charges the invalid answer before checking whether a retry fits", async () => {
  const deps = setup();
  deps.provider.complete.mockResolvedValueOnce(answer("bad"));
  await handle({ ...job, budget_micros: 12 }, deps);
  expect(deps.provider.complete).toHaveBeenCalledTimes(1);
  expect(deps.report).toHaveBeenCalledWith(expect.objectContaining({ ok: false, cost_micros: 3, error: expect.stringMatching(/^budget:/) }));
});

it("charges both attempts and propagates the original report failure without retrying it", async () => {
  const deps = setup();
  deps.provider.complete.mockResolvedValueOnce({ ...answer("bad"), usage: null });
  const error = new Error("report unavailable");
  deps.report.mockRejectedValue(error);
  await expect(handle(job, deps)).rejects.toBe(error);
  const calls = deps.provider.complete.mock.calls;
  expect(calls).toHaveLength(2);
  expect(calls[1]![0].user).toBe(calls[0]![0].user + RETRY_NOTE);
  expect(deps.report).toHaveBeenCalledTimes(1);
  expect(deps.report).toHaveBeenCalledWith(expect.objectContaining({ ok: true, attempts: 2, cost_micros: 13 }));
});

it.each([[400, 0, MODEL_CALL_REJECTED], [500, 10, "model call failed"]] as const)(
  "does not retry a provider %i and strips raw SDK error messages", async (httpStatusCode, cost_micros, prefix) => {
    const deps = setup();
    deps.provider.complete.mockRejectedValue(Object.assign(new Error("refused arn:aws:sts::123456789012:assumed-role/secret"), { $metadata: { httpStatusCode } }));
    const ev = await handle(job, deps);
    expect(ev).toMatchObject({ ok: false, cost_micros, error: `${prefix}: Error (HTTP ${httpStatusCode})` });
    expect(String(ev.error)).not.toContain("123456789012");
    expect(String(ev.error)).not.toContain("arn:aws");
    expect(deps.provider.complete).toHaveBeenCalledTimes(1);
  },
);

it.each([
  [0.1, 10, 500, 100_000],
  [0.001, 10, 500, 16_000],
  [0.001, 16_000, 204, 16_003],
] as const)("reports a failed session's charge once and discards the vote (%#)", async (cost, output, status, cost_micros) => {
  const deps = setup();
  const transport = fakeFetch((r) => {
    if (r.url.pathname === "/api/session") return jsonResponse({ data: { ...JSON.parse(r.body), id: "ses_1" } });
    if (r.url.pathname.endsWith("/generate")) return jsonResponse({ data: {
      text: JSON.stringify({ ...valid, reasoning: "private result" }), cost,
      tokens: { input: 1, output, reasoning: 3, cache: { read: 0, write: 0 } },
    } });
    if (r.url.pathname.endsWith("/interrupt")) return jsonResponse({ interrupted: false });
    if (r.method === "DELETE") return new Response(status === 204 ? null : "private error", { status });
  });
  const provider = new SessionProvider(job.model, async () => "review:private-credential", transport, "review");
  const result = await handle({ ...job, budget_micros: 30_000 }, { ...deps, provider });
  expect(result).toMatchObject({ ok: false, cost_micros, error: "model call failed: SessionFailure" });
  expect(result).not.toHaveProperty("result");
  expect(deps.report).toHaveBeenCalledOnce();
  expect(deps.report).toHaveBeenCalledWith(result);
  expect(JSON.stringify([result, deps.log.mock.calls])).not.toContain("private");
  expect(transport.requests.filter((r) => r.url.pathname.endsWith("/generate"))).toHaveLength(1);
  expect(transport.requests.at(-1)?.method).toBe("DELETE");
});

describe("cheapest-first review panel", () => {
  const findingJob: AutoReviewJob = {
    ...job, kind: "finding", object: "FND-000010", budget_micros: 1_000,
    citations: [{ pin: "PIN-1", path: "a.ts", repo: "org/repo", commit: "a".repeat(40) }],
  };
  const price = { input: 0, output: 1, cache_read: 0, cache_write: 0 };
  const member = (model: string, payload: unknown, fail?: Error): PanelMember & { complete: ReturnType<typeof vi.fn<ModelProvider["complete"]>> } => {
    const complete = fail
      ? vi.fn<ModelProvider["complete"]>().mockRejectedValue(fail)
      : vi.fn<ModelProvider["complete"]>().mockResolvedValue(answer(typeof payload === "string" ? payload : JSON.stringify(payload)));
    return { provider: { name: "bedrock", model, complete }, price, maxOutputTokens: 10, complete };
  };
  const baseOut = {
    verdict: "valid", severity: "low", confidence: 0.9,
    citations: [{ pin: "PIN-1", path: "a.ts", check: "supports" }],
    duplicate_of: null, reasoning: "verified against excerpt", proof_related: false,
  };

  it("skips the tie-breaker when the first two models agree on verdict and severity", async () => {
    const m1 = member("global.amazon.ergo-1.0", baseOut);
    const m2 = member("global.xai.grok-4.7", { ...baseOut, confidence: 0.8 });
    const m3 = member("global.moonshotai.kimi-k3.1", { ...baseOut, verdict: "invalid", severity: null });
    const report = vi.fn(async () => {});
    const ev = await handle(findingJob, { panel: [m1, m2, m3], fetchText: async () => "code", report, log: () => {} });
    expect(m1.complete).toHaveBeenCalledOnce();
    expect(m2.complete).toHaveBeenCalledOnce();
    expect(m3.complete).not.toHaveBeenCalled();
    expect(ev).toMatchObject({
      ok: true, cost_micros: 6, attempts: 2, model: "global.amazon.ergo-1.0+global.xai.grok-4.7",
      result: { verdict: "valid", severity: "low", confidence: 0.85 },
    });
    expect(parseAutoReviewOutput(JSON.stringify(ev.result), "finding", findingJob.citations).ok).toBe(true);
  });

  it("escalates to the tie-breaker on severity or verdict disagreement and merges 2/3 majority", async () => {
    const longWords = Array.from({ length: REASONING_MAX_WORDS }, (_, i) => `w${i}`).join(" ");
    const m1 = member("global.amazon.ergo-1.0", { ...baseOut, severity: "low", proof_related: true });
    const m2 = member("global.xai.grok-4.7", { ...baseOut, verdict: "invalid", severity: null, citations: [{ pin: "PIN-1", path: "a.ts", check: "contradicts" }] });
    const m3 = member("global.moonshotai.kimi-k3.1", { ...baseOut, severity: "medium", reasoning: longWords });
    const ev = await handle(findingJob, { panel: [m1, m2, m3], fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(m3.complete).toHaveBeenCalledOnce();
    expect(ev).toMatchObject({
      ok: true, cost_micros: 9, attempts: 3,
      model: "global.amazon.ergo-1.0+global.xai.grok-4.7+global.moonshotai.kimi-k3.1",
      result: {
        verdict: "valid", severity: "medium", // upper median of [low, medium]
        proof_related: true, // OR across all voters
        citations: [{ pin: "PIN-1", path: "a.ts", check: "supports" }], // 2/3 plurality
      },
    });
    const parsed = parseAutoReviewOutput(JSON.stringify(ev.result), "finding", findingJob.citations);
    expect(parsed.ok).toBe(true);
    expect(String((ev.result as { reasoning: string }).reasoning)).toContain("[Panel 2/3: ergo-1.0:");
  });

  it("recovers via the tie-breaker when one of the cheap models fails", async () => {
    const m1 = member("global.amazon.ergo-1.0", baseOut);
    const m2 = member("global.xai.grok-4.7", null, Object.assign(new Error("denied"), { $metadata: { httpStatusCode: 403 } }));
    const m3 = member("global.moonshotai.kimi-k3.1", baseOut);
    const ev = await handle(findingJob, { panel: [m1, m2, m3], fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(m3.complete).toHaveBeenCalledOnce();
    expect(ev).toMatchObject({
      ok: true, cost_micros: 6, model: "global.amazon.ergo-1.0+global.moonshotai.kimi-k3.1",
      result: { verdict: "valid", severity: "low" },
    });
  });

  it("fails cleanly without guessing on a three-way verdict split", async () => {
    const m1 = member("global.amazon.ergo-1.0", baseOut);
    const m2 = member("global.xai.grok-4.7", { ...baseOut, verdict: "invalid", severity: null });
    const m3 = member("global.moonshotai.kimi-k3.1", { ...baseOut, verdict: "needs-info", severity: null });
    const ev = await handle(findingJob, { panel: [m1, m2, m3], fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(ev).toMatchObject({ ok: false, cost_micros: 9, error: expect.stringMatching(/^panel: no majority/) });
  });

  it("accounts for in-flight parallel calls against the item budget and escalates if tie-breaker still fits", async () => {
    // Each call's worst case is 10 µUSD (maxOutputTokens 10 * output 1). Budget 15 fits m1 (inFlight=10), blocks m2
    // in parallel (10 + 10 > 15), and once m1 settles at actual 3 µUSD, m3 fits (3 + 10 <= 15).
    const m1 = member("global.amazon.ergo-1.0", baseOut);
    const m2 = member("global.xai.grok-4.7", baseOut);
    const m3 = member("global.moonshotai.kimi-k3.1", baseOut);
    const ev = await handle({ ...findingJob, budget_micros: 15 }, { panel: [m1, m2, m3], fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(m1.complete).toHaveBeenCalledOnce();
    expect(m2.complete).not.toHaveBeenCalled();
    expect(m3.complete).toHaveBeenCalledOnce();
    expect(ev).toMatchObject({ ok: true, cost_micros: 6 });
  });

  it("resolves duplicate_of ties to the earliest finding and citation ties conservatively", () => {
    const merged = mergePanelVotes([
      { model: "global.amazon.ergo-1.0", output: { ...baseOut, verdict: "duplicate", severity: null, duplicate_of: "FND-000009", citations: [{ pin: "PIN-1", path: "a.ts", check: "supports" }] } },
      { model: "global.xai.grok-4.7", output: { ...baseOut, verdict: "duplicate", severity: null, duplicate_of: "FND-000003", citations: [{ pin: "PIN-1", path: "a.ts", check: "contradicts" }] } },
    ], 2);
    expect(merged).toMatchObject({
      ok: true,
      value: { verdict: "duplicate", severity: null, duplicate_of: "FND-000003", citations: [{ pin: "PIN-1", path: "a.ts", check: "contradicts" }] },
    });
  });

  it("keeps a panel member's admission that it could not verify execution, whoever leads the merged reasoning", () => {
    type Vote = Parameters<typeof mergePanelVotes>[0][number];
    const vote = (model: string, reasoning: string): Vote => ({ model, output: { ...baseOut, reasoning } as Vote["output"] });
    const merged = mergePanelVotes([
      vote("global.amazon.ergo-1.0", "The vectors match the specification."),
      vote("global.xai.grok-4.7", "Looks right, but the harness output could not be reproduced here."),
    ], 2);
    expect(merged.ok && hasUnverifiedExecutionCaveat(merged.value.reasoning)).toBe(true);
    const clean = mergePanelVotes([
      vote("global.amazon.ergo-1.0", "The vectors match the specification."),
      vote("global.xai.grok-4.7", "I ran the harness and the output matches."),
    ], 2);
    expect(clean.ok && hasUnverifiedExecutionCaveat(clean.value.reasoning)).toBe(false);
  });

  it("parses panelModels and shortModelName cleanly", () => {
    expect(panelModels({}, undefined)).toEqual([...DEFAULT_PANEL]);
    expect(panelModels({ AUTO_REVIEW_MODELS: " a , b , a " }, "ignored")).toEqual(["a", "b"]);
    expect(panelModels({ AUTO_REVIEW_MODEL: "us.anthropic.claude-opus-5-5" }, "ignored")).toEqual(["us.anthropic.claude-opus-5-5"]);
    expect(panelModels({}, "m1+m2")).toEqual(["m1", "m2"]);
    expect(shortModelName("global.xai.grok-4.7")).toBe("grok-4.7");
    expect(shortModelName("global.amazon.ergo-1.0")).toBe("ergo-1.0");
    expect(shortModelName("global.zai.glm-5.4")).toBe("glm-5.4");
  });

  it("supports multi-range same-file citations (FND-009408) in panel handle", async () => {
    const multiCits = [
      { pin: "PIN-1", path: "a.ts", lines: "10-20", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "a.ts", lines: "50-60", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "b.ts", lines: "5-15", repo: "org/repo", commit: "a".repeat(40) },
    ];
    const m1 = member("global.amazon.ergo-1.0", {
      ...baseOut,
      citations: [
        { pin: "PIN-1", path: "a.ts", lines: "10-20", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "50-60", check: "contradicts" },
        { pin: "PIN-1", path: "b.ts", lines: "5-15", check: "supports" },
      ],
    });
    const m2 = member("global.xai.grok-4.7", {
      ...baseOut,
      citations: [
        { pin: "PIN-1", path: "a.ts", lines: "L10-L20", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "L50-L60", check: "supports" },
        { pin: "PIN-1", path: "b.ts", lines: "L5-L15", check: "supports" },
      ],
    });
    const ev = await handle(
      { ...findingJob, citations: multiCits },
      { panel: [m1, m2], fetchText: async () => "line\n".repeat(100), report: async () => {}, log: () => {} },
    );
    expect(ev.ok).toBe(true);
    expect(parseAutoReviewOutput(JSON.stringify(ev.result), "finding", multiCits).ok).toBe(true);
    // Range 50-60 had 1 contradicts vs 1 supports -> tie breaks conservatively to contradicts.
    expect((ev.result as { citations: { path: string; lines?: string; check: string }[] }).citations).toEqual([
      { pin: "PIN-1", path: "a.ts", lines: "10-20", check: "supports" },
      { pin: "PIN-1", path: "a.ts", lines: "50-60", check: "contradicts", panel_counts: { supports: 1, contradicts: 1, "not-found": 0 } },
      { pin: "PIN-1", path: "b.ts", lines: "5-15", check: "supports" },
    ]);
  });

  it("aligns voter line formats and consolidated ranges to the input citations before counting", () => {
    const input = [
      { pin: "PIN-1", path: "a.ts", lines: "10-20", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "a.ts", lines: "50-60", repo: "org/repo", commit: "a".repeat(40) },
    ];
    type Vote = Parameters<typeof mergePanelVotes>[0][number];
    const vote = (model: string, citations: Vote["output"]["citations"]): Vote => ({
      model,
      output: { ...baseOut, verdict: "valid", severity: "low", citations },
    });
    const merged = mergePanelVotes([
      vote("global.amazon.ergo-1.0", [
        { pin: "PIN-1", path: "a.ts", lines: "L10-L20", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "L50-L60", check: "contradicts" },
      ]),
      vote("global.xai.grok-4.7", [
        { pin: "PIN-1", path: "a.ts", lines: "10-20, 50-60", check: "supports" },
      ]),
    ], 2, input);
    // The consolidated range votes for both canonical input citations; the 50-60 contradiction/support tie stays conservative.
    expect(merged).toMatchObject({
      ok: true,
      value: { citations: [
        { pin: "PIN-1", path: "a.ts", lines: "10-20", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "50-60", check: "contradicts" },
      ] },
    });
    expect(merged.ok && parseAutoReviewOutput(JSON.stringify(merged.value), "finding", input).ok).toBe(true);
  });

  it("counts at most one vote per voter per input citation after expanding consolidated ranges", () => {
    const input = [
      { pin: "PIN-1", path: "a.ts", lines: "1-2", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "a.ts", lines: "3-4", repo: "org/repo", commit: "a".repeat(40) },
    ];
    type Vote = Parameters<typeof mergePanelVotes>[0][number];
    const vote = (model: string, citations: Vote["output"]["citations"]): Vote => ({
      model,
      output: { ...baseOut, verdict: "valid", severity: "low", citations },
    });
    const merged = mergePanelVotes([
      vote("global.amazon.ergo-1.0", [
        { pin: "PIN-1", path: "a.ts", lines: "1-2, 3-4", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "L1-L2", check: "supports" },
      ]),
      vote("global.xai.grok-4.7", [
        { pin: "PIN-1", path: "a.ts", lines: "1-2", check: "contradicts" },
        { pin: "PIN-1", path: "a.ts", lines: "3-4", check: "supports" },
      ]),
    ], 2, input);
    // Voter A's two supports for 1-2 collapse to one, so 1-2 ties and stays conservative (contradicts).
    expect(merged).toMatchObject({
      ok: true,
      value: { citations: [
        { pin: "PIN-1", path: "a.ts", lines: "1-2", check: "contradicts" },
        { pin: "PIN-1", path: "a.ts", lines: "3-4", check: "supports" },
      ] },
    });
    expect(merged.ok && parseAutoReviewOutput(JSON.stringify(merged.value), "finding", input).ok).toBe(true);
  });

  it("keeps the most conservative check when one voter repeats an input citation with conflicting checks", () => {
    const input = [
      { pin: "PIN-1", path: "a.ts", lines: "1-2", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "a.ts", lines: "3-4", repo: "org/repo", commit: "a".repeat(40) },
    ];
    type Vote = Parameters<typeof mergePanelVotes>[0][number];
    const vote = (model: string, citations: Vote["output"]["citations"]): Vote => ({
      model,
      output: { ...baseOut, verdict: "valid", severity: "low", citations },
    });
    const merged = mergePanelVotes([
      vote("global.amazon.ergo-1.0", [
        { pin: "PIN-1", path: "a.ts", lines: "1-2, 3-4", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "L1-L2", check: "contradicts" },
      ]),
      vote("global.xai.grok-4.7", [
        { pin: "PIN-1", path: "a.ts", lines: "1-2", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "3-4", check: "supports" },
      ]),
    ], 2, input);
    expect(merged).toMatchObject({
      ok: true,
      value: { citations: [
        { pin: "PIN-1", path: "a.ts", lines: "1-2", check: "contradicts" },
        { pin: "PIN-1", path: "a.ts", lines: "3-4", check: "supports" },
      ] },
    });
  });

  it("scales default maxTokens with citation count when not explicitly overridden and propagates validation error", async () => {
    const mkCits = (n: number) => Array.from({ length: n }, (_, i) => ({
      pin: `PIN-${i}`, path: `f${i}.ts`, repo: "org/repo", commit: "a".repeat(40),
    }));
    const runWithCount = async (n: number) => {
      const citations = mkCits(n);
      const complete = vi.fn<ModelProvider["complete"]>().mockResolvedValue(answer(JSON.stringify({
        ...baseOut, citations: citations.map((c) => ({ pin: c.pin, path: c.path, check: "supports" })),
      })));
      await handle(
        { ...findingJob, budget_micros: 100_000, citations },
        { provider: { name: "bedrock", model: "test", complete }, price, fetchText: async () => "code", report: async () => {}, log: () => {} },
      );
      return complete.mock.calls[0]![0].maxTokens;
    };
    expect(await runWithCount(0)).toBe(4000);
    expect(await runWithCount(20)).toBe(8000);
    expect(await runWithCount(60)).toBe(16000);

    // Validation error string includes parser detail on twice-failed validation.
    const complete = vi.fn<ModelProvider["complete"]>().mockResolvedValue(answer(JSON.stringify({
      ...baseOut, citations: [],
    })));
    const ev = await handle(
      findingJob,
      { provider: { name: "bedrock", model: "test", complete }, price, maxOutputTokens: 10, fetchText: async () => "code", report: async () => {}, log: () => {} },
    );
    expect(ev).toMatchObject({ ok: false, error: "model output failed validation twice: citation PIN-1 a.ts not judged" });
  });

  it("accepts verdict: trivial on findings in panel consensus, rejects trivial on objects, and gates high/critical rejections as provisional", async () => {
    const trivOut = { ...baseOut, verdict: "trivial", severity: null, reasoning: "Factually true comment nit with zero impact." };
    expect(parseAutoReviewOutput(JSON.stringify(trivOut), "finding", findingJob.citations).ok).toBe(true);
    expect(parseAutoReviewOutput(JSON.stringify({ ...trivOut, citations: [] }), "object", [])).toEqual({
      ok: false,
      error: "trivial verdict is only valid for findings",
    });

    const m1 = member("global.amazon.ergo-1.0", trivOut);
    const m2 = member("global.xai.grok-4.7", { ...trivOut, confidence: 0.8 });
    const m3 = member("global.moonshotai.kimi-k3.1", baseOut);
    const ev = await handle(findingJob, { panel: [m1, m2, m3], fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(m3.complete).not.toHaveBeenCalled();
    expect(ev).toMatchObject({ ok: true, result: { verdict: "trivial", severity: null, confidence: 0.85 } });

    // High/critical findings require maintainer confirmation for invalid, out-of-scope, and trivial as well as valid.
    for (const v of ["valid", "invalid", "out-of-scope", "trivial"] as const) {
      const sev = v === "valid" ? "high" : null;
      expect(designationEffect("finding", sev, v, { claimedSeverity: "high" }), `${v} high`).toBe("provisional");
      expect(designationEffect("finding", v === "valid" ? "critical" : null, v, { claimedSeverity: "critical" }), `${v} critical`).toBe("provisional");
      expect(designationEffect("finding", v === "valid" ? "medium" : null, v, { claimedSeverity: "medium" }), `${v} medium`).toBe("decides");
    }
  });

  it("SEC-35: enforces total excerpt byte cap (120 KB) so 20 x 40 KB citations fit Kimi budget", async () => {
    const citations = Array.from({ length: 20 }, (_, i) => ({
      pin: `PIN-${i}`, path: `big-${i}.ts`, repo: "org/repo", commit: "a".repeat(40),
    }));
    const bigFile = "x".repeat(40_000);
    const complete = vi.fn<ModelProvider["complete"]>().mockResolvedValue(answer(JSON.stringify({
      ...baseOut,
      citations: citations.map((c) => ({ pin: c.pin, path: c.path, check: "supports" })),
    })));
    const kimiPrice = PRICES["bedrock:global.moonshotai.kimi-k3.1"]!;
    const ev = await handle(
      { ...findingJob, budget_micros: 2_000_000, citations },
      {
        provider: { name: "bedrock", model: "global.moonshotai.kimi-k3.1", complete },
        price: kimiPrice,
        maxOutputTokens: 16_000,
        fetchText: async () => bigFile,
        report: async () => {},
        log: () => {},
      },
    );
    expect(ev.ok).toBe(true);
    expect(complete).toHaveBeenCalledOnce();
    const sentPrompt = complete.mock.calls[0]![0].user;
    // 20 citations capped to 120 KB total + envelope overhead stays far below 800 KB
    expect(Buffer.byteLength(sentPrompt, "utf8")).toBeLessThan(160_000);

    // Fair-share water-filling keeps small excerpts whole while trimming large ones
    const mixed = capTotalExcerptBytes([
      { pin: "P1", repo: "o/r", commit: "a".repeat(40), path: "small.ts", found: true, text: "small" },
      { pin: "P2", repo: "o/r", commit: "a".repeat(40), path: "big1.ts", found: true, text: "a".repeat(80_000) },
      { pin: "P3", repo: "o/r", commit: "a".repeat(40), path: "big2.ts", found: true, text: "b".repeat(80_000) },
    ]);
    expect(mixed[0]!.text).toBe("small");
    const totalBytes = mixed.reduce((sum, e) => sum + Buffer.byteLength(e.text, "utf8"), 0);
    expect(totalBytes).toBeLessThanOrEqual(MAX_TOTAL_EXCERPT_BYTES);
  });

  it("SEC-35: normalizes c.lines when matching missing excerpts and downgrades valid verdict on all not-found or any contradicts", async () => {
    const twoRanges = [
      { pin: "PIN-1", path: "a.ts", lines: "1-2", repo: "org/repo", commit: "a".repeat(40) },
      { pin: "PIN-1", path: "a.ts", lines: "99-100", repo: "org/repo", commit: "a".repeat(40) },
    ];
    // File has only 5 lines -> range 1-2 found, range 99-100 NOT found.
    // Model formats lines as "L99-L100" and claims "supports"; must still be marked "not-found".
    const single = member("global.amazon.ergo-1.0", {
      ...baseOut,
      citations: [
        { pin: "PIN-1", path: "a.ts", lines: "L1-L2", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "L99-L100", check: "supports" },
      ],
    });
    const evPartial = await handle(
      { ...findingJob, citations: twoRanges },
      { provider: single.provider, price, maxOutputTokens: 10, fetchText: async () => "1\n2\n3\n4\n5\n", report: async () => {}, log: () => {} },
    );
    expect(evPartial).toMatchObject({
      ok: true,
      result: {
        verdict: "valid",
        severity: "low",
        citations: [
          { pin: "PIN-1", path: "a.ts", lines: "L1-L2", check: "supports" },
          { pin: "PIN-1", path: "a.ts", lines: "L99-L100", check: "not-found" },
        ],
      },
    });

    // When ALL citations are not-found, valid verdict is deterministically downgraded to needs-info with severity: null
    const allMissingModel = member("global.amazon.ergo-1.0", {
      ...baseOut,
      citations: [{ pin: "PIN-1", path: "a.ts", check: "supports" }],
    });
    const evAllMissing = await handle(
      findingJob,
      { provider: allMissingModel.provider, price, maxOutputTokens: 10, fetchText: async () => null, report: async () => {}, log: () => {} },
    );
    expect(evAllMissing).toMatchObject({
      ok: true,
      result: { verdict: "needs-info", severity: null, citations: [{ pin: "PIN-1", path: "a.ts", check: "not-found" }] },
    });

    // When ANY citation is contradicts, valid verdict is deterministically downgraded to needs-info with severity: null
    const contradictsModel = member("global.amazon.ergo-1.0", {
      ...baseOut,
      citations: [
        { pin: "PIN-1", path: "a.ts", lines: "1-2", check: "supports" },
        { pin: "PIN-1", path: "a.ts", lines: "3-4", check: "contradicts" },
      ],
    });
    const evContradicts = await handle(
      {
        ...findingJob,
        citations: [
          { pin: "PIN-1", path: "a.ts", lines: "1-2", repo: "org/repo", commit: "a".repeat(40) },
          { pin: "PIN-1", path: "a.ts", lines: "3-4", repo: "org/repo", commit: "a".repeat(40) },
        ],
      },
      { provider: contradictsModel.provider, price, maxOutputTokens: 10, fetchText: async () => "1\n2\n3\n4\n5\n", report: async () => {}, log: () => {} },
    );
    expect(evContradicts).toMatchObject({
      ok: true,
      result: { verdict: "needs-info", severity: null },
    });

    // Empty citations array must NOT vacuously downgrade valid object reviews
    const noCitModel = member("global.amazon.ergo-1.0", { ...baseOut, severity: null, citations: [] });
    const evNoCit = await handle(
      { ...job, citations: [] },
      { provider: noCitModel.provider, price, maxOutputTokens: 10, fetchText: async () => null, report: async () => {}, log: () => {} },
    );
    expect(evNoCit).toMatchObject({ ok: true, result: { verdict: "valid", severity: null } });
  });

  it("strips raw AWS/Bedrock SDK messages (account IDs, ARNs) from ev.error via classifyProviderError", async () => {
    const awsErr = Object.assign(
      new Error("User: arn:aws:sts::999988887777:assumed-role/shrincs-review-auto-reviewer/i-1 is not authorized"),
      { name: "AccessDeniedException", $fault: "client", $metadata: { httpStatusCode: 403 } },
    );
    expect(classifyProviderError(awsErr)).toBe("AccessDeniedException (HTTP 403)");
    const m = member("global.amazon.ergo-1.0", null, awsErr);
    const ev = await handle(findingJob, { provider: m.provider, price, maxOutputTokens: 10, fetchText: async () => "code", report: async () => {}, log: () => {} });
    expect(ev).toMatchObject({
      ok: false,
      cost_micros: 0,
      error: `${MODEL_CALL_REJECTED}: AccessDeniedException (HTTP 403)`,
    });
    expect(String(ev.error)).not.toContain("999988887777");
    expect(String(ev.error)).not.toContain("arn:aws");
  });
});
