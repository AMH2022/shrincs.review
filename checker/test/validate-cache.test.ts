// Cross-worktree SQLite cache + bounded async loader (validate-cache.ts):
// verifies L1 stat hits, cross-worktree L2 hits, invalidation on file/policy/pin/symlink changes,
// strict adapter errors, malformed finding child skipping, corrupt DB fail-open, and CI/env toggles.
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stringify } from "yaml";
import { afterEach, describe, expect, it } from "vitest";
import type { Issue } from "../src/issues.ts";
import { loadRepo } from "../src/loader.ts";
import { loadPolicy } from "../src/policy.ts";
import { loadValidatedRepoAsync, resolveCacheDir } from "../src/validate-cache.ts";
import { checkPriorWorkCitations, validateContent } from "../src/validate.ts";
import { ROOT, bundle, common, conRec, emptyRepo, findingData, pinRec, rec, reviewRec, spcRec } from "./fixtures.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeCheckout(baseDir?: string) {
  const root = realpathSync(baseDir ?? mkdtempSync(join(tmpdir(), "vcache-")));
  if (!baseDir) dirs.push(root);
  cpSync(join(ROOT, "policy"), join(root, "policy"), { recursive: true });
  mkdirSync(join(root, "baseline"), { recursive: true });
  writeFileSync(join(root, "baseline", "CURRENT"), "R0\n");
  const write = (rel: string, data: unknown, body = "Body.\n") => {
    const abs = join(root, rel);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, `---\n${stringify(data)}---\n${body}`);
    // Backdate mtime by 10 s so the 2 s racy-mtime guard allows L1 hits in fast tests.
    const old = new Date(Date.now() - 10_000);
    utimesSync(abs, old, old);
  };
  const pin = pinRec();
  write(pin.path, pin.data, "Pin.\n");
  write("graph/spec/SPC-root.md", spcRec("root").data, "Spec.\n");
  write("graph/concepts/CON-a.md", conRec("a").data, "<!-- hidden -->\n");
  write("findings/FND-000001/finding.md", findingData("FND-000001"), "Finding body.\n");
  const rev = reviewRec("FND-000001", 2, "valid");
  write(rev.path, rev.data, "Review.\n");
  return { root, write };
}

async function runCached(root: string, cacheDir: string) {
  const policy = loadPolicy(root);
  const issues: Issue[] = [];
  const res = await loadValidatedRepoAsync(root, policy, issues, {
    env: { SHRINCS_VALIDATE_CACHE_DIR: cacheDir },
  });
  issues.push(...validateContent(res.repo, policy, { prechecked: res.prechecked, pinIssuesByPath: res.pinIssuesByPath }));
  return { issues, stats: res.cacheStats };
}

function runReference(root: string): Issue[] {
  const policy = loadPolicy(root);
  const issues: Issue[] = [];
  const repo = loadRepo(root, issues);
  issues.push(...validateContent(repo, policy));
  return issues;
}

describe("validate-cache", () => {
  it("resolves cache dir and respects CI / SHRINCS_VALIDATE_CACHE=off", () => {
    const { root } = makeCheckout();
    expect(resolveCacheDir(root, { CI: "true" })).toBeUndefined();
    expect(resolveCacheDir(root, { SHRINCS_VALIDATE_CACHE: "off" })).toBeUndefined();
    expect(resolveCacheDir(root, { SHRINCS_VALIDATE_CACHE: "0" })).toBeUndefined();
    expect(resolveCacheDir(root, { SHRINCS_VALIDATE_CACHE_DIR: "/tmp/custom-cache" })).toBe("/tmp/custom-cache");
  });

  it("matches uncached validation identically across cold, warm L1, and cross-worktree L2 runs", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-db-"));
    dirs.push(cacheDir);
    const { root: wt1, write } = makeCheckout();
    const expected = runReference(wt1);

    // 1. Cold run populates L1 + L2
    const cold = await runCached(wt1, cacheDir);
    expect(cold.issues).toEqual(expected);
    if (cold.stats) expect(cold.stats.misses).toBeGreaterThan(0);

    // 2. Warm run on same worktree hits L1 (0 misses)
    const warm = await runCached(wt1, cacheDir);
    expect(warm.issues).toEqual(expected);
    if (warm.stats) expect(warm.stats).toEqual({ l1Hits: 5, l2Hits: 0, misses: 0 });

    // 3. Brand-new worktree with identical file contents hits L2 (0 misses)
    const wt2 = realpathSync(mkdtempSync(join(tmpdir(), "vcache-wt2-")));
    dirs.push(wt2);
    cpSync(wt1, wt2, { recursive: true });
    const cross = await runCached(wt2, cacheDir);
    expect(cross.issues).toEqual(expected);
    if (cross.stats) expect(cross.stats).toEqual({ l1Hits: 0, l2Hits: 5, misses: 0 });

    // 4. Editing a file invalidates and reflects the new error immediately
    write("graph/concepts/CON-a.md", { ...conRec("a").data, status: "accepted" }, "Clean.\n");
    const edited = await runCached(wt1, cacheDir);
    expect(edited.issues).toEqual(runReference(wt1));
    expect(edited.issues.map((i) => i.rule)).toContain("schema.derived-field");
  });

  it("invalidates L2 when policy or baseline pins change", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-inv-"));
    dirs.push(cacheDir);
    const { root, write } = makeCheckout();

    await runCached(root, cacheDir);
    const warm = await runCached(root, cacheDir);
    if (warm.stats) expect(warm.stats.l1Hits).toBe(5);

    // Modify policy/content-lint.yaml -> context_sha changes -> L2 miss
    const polPath = join(root, "policy", "content-lint.yaml");
    writeFileSync(polPath, `${stringify({ ...loadPolicy(root).contentLint, max_encoded_blob_chars: 199 })}`);
    const afterPol = await runCached(root, cacheDir);
    if (afterPol.stats) expect(afterPol.stats.misses).toBe(5);
    expect(afterPol.issues).toEqual(runReference(root));

    // Modify baseline pin -> context_sha changes -> L2 miss
    write(pinRec().path, pinRec("bip", { summary: "Updated pin summary." }).data, "Pin.\n");
    const afterPin = await runCached(root, cacheDir);
    if (afterPin.stats) expect(afterPin.stats.misses).toBe(5);
    expect(afterPin.issues).toEqual(runReference(root));
  });

  it("bypasses L1 for symlinks so target edits are never stale", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-sym-"));
    dirs.push(cacheDir);
    const { root } = makeCheckout();
    const target = join(root, "tmp-sym-target.md");
    writeFileSync(target, `---\n${stringify(conRec("sym").data)}---\nClean.\n`);
    symlinkSync(target, join(root, "graph/concepts/CON-sym.md"));

    const first = await runCached(root, cacheDir);
    expect(first.issues).toEqual(runReference(root));
    expect(first.issues.filter((i) => i.path === "graph/concepts/CON-sym.md")).toEqual([]);

    // Mutate symlink target without touching the symlink itself
    writeFileSync(target, `---\n${stringify(conRec("sym").data)}---\n<!-- sneaked -->\n`);
    const second = await runCached(root, cacheDir);
    expect(second.issues).toEqual(runReference(root));
    expect(second.issues.filter((i) => i.path === "graph/concepts/CON-sym.md").map((i) => i.rule)).toContain("content.html-comment");
  });

  it("matches loadRepo on malformed findings (skipping child reviews) and fails open on corrupt SQLite DB", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-err-"));
    dirs.push(cacheDir);
    const { root } = makeCheckout();
    // Break finding.md and its child review: loadRepo reports only finding.md, not the child review.
    writeFileSync(join(root, "findings/FND-000001/finding.md"), "not front matter\n");
    writeFileSync(join(root, "findings/FND-000001/reviews/REV-000001.md"), "also broken\n");

    const ref = runReference(root);
    const cached1 = await runCached(root, cacheDir);
    const cached2 = await runCached(root, cacheDir);
    expect(cached1.issues).toEqual(ref);
    expect(cached2.issues).toEqual(ref);

    // Corrupt cache.sqlite -> must fail open to uncached validation with identical results
    writeFileSync(join(cacheDir, "cache.sqlite"), "not a sqlite database");
    const fallback = await runCached(root, cacheDir);
    expect(fallback.issues).toEqual(ref);
  });

  it("preserves mentionedPriorIds across warm L1 and L2 runs after body compaction", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-prior-"));
    dirs.push(cacheDir);
    const { root, write } = makeCheckout();
    // FND-000001 on SPC-root created 2026-12-10; FND-000002 on SPC-root created 2026-12-15 (0.3.7) citing FND-000001 only in prior_art/body.
    write(
      "findings/FND-000002/finding.md",
      {
        ...findingData("FND-000002"),
        created: "2026-12-15",
        updated: "2026-12-15",
        agent: {
          tool: "codex",
          model: "gpt-6-sol",
          autonomy: "assisted",
          operator_reviewed: true,
          protocol_version: "0.3.7",
          guardrail_encountered: false,
        },
        prior_art: "Extends FND-000001 with an independent boundary check.",
      },
      "## What the text says\n\nText.\n\n## The issue\n\nIssue.\n\n## Does it matter\n\nMatters.\n\n## What would fix it\n\nFix.\n\n## Prior work\n\nBuilds on FND-000001.\n",
    );

    const ref = runReference(root);
    expect(ref.filter((i) => i.rule === "prior-work.citation-required")).toEqual([]);

    const cold = await runCached(root, cacheDir);
    expect(cold.issues).toEqual(ref);

    const warm = await runCached(root, cacheDir);
    expect(warm.issues).toEqual(ref);
    if (warm.stats) expect(warm.stats.misses).toBe(0);
  });

  it("handles same-day cross-prefix citations without bogus numeric seq comparison (#37540)", () => {
    const ag037 = {
      tool: "codex",
      model: "gpt-6-sol",
      autonomy: "supervised" as const,
      operator_reviewed: true,
      protocol_version: "0.3.7",
      guardrail_encountered: false,
    };
    const olderFnd = bundle(findingData("FND-000001", { created: "2026-12-14", updated: "2026-12-14", targets: ["SPC-root"], lease: "LSE-000001" }));
    const sameDayFnd = bundle(findingData("FND-000900", { created: "2026-12-15", updated: "2026-12-15", targets: ["SPC-root"], lease: "LSE-000002", agent: ag037, prior_art: "Extends FND-000001." }));
    // GRV-000010 (lower numeric seq than FND-000900) citing same-day FND-000900 must satisfy prior-work citation.
    const sameDayGrvCiting = rec("graveyard/GRV-000010.md", {
      ...common("GRV-000010", "graveyard"),
      created: "2026-12-15",
      updated: "2026-12-15",
      agent: ag037,
      kind: "null-result" as const,
      subject: "SPC-root",
      reason_code: "claim-survived" as const,
      what_was_tried: "Checked boundary.",
      where_it_broke: "Held.",
      lease: "LSE-000003",
      links: [{ type: "about" as const, target: "SPC-root" }, { type: "cites" as const, target: "FND-000900" }],
    });
    const repo1 = emptyRepo({ findings: [olderFnd, sameDayFnd], graveyard: [sameDayGrvCiting as never] });
    expect(checkPriorWorkCitations(repo1).filter((i) => i.path === "graveyard/GRV-000010.md")).toEqual([]);

    // Same-day cross-prefix with no older-day records must NOT trigger prior-work.citation-required via raw seq < comparison.
    const sameDayGrvHigherSeq = rec("graveyard/GRV-000900.md", {
      ...common("GRV-000900", "graveyard"),
      created: "2026-12-15",
      updated: "2026-12-15",
      agent: ag037,
      kind: "null-result" as const,
      subject: "SPC-root",
      reason_code: "claim-survived" as const,
      what_was_tried: "Checked boundary.",
      where_it_broke: "Held.",
      lease: "LSE-000004",
      links: [{ type: "about" as const, target: "SPC-root" }],
    });
    const sameDayFndLowerSeq = bundle(findingData("FND-000010", { created: "2026-12-15", updated: "2026-12-15", targets: ["SPC-root"], lease: "LSE-000005", agent: ag037 }));
    const repo2 = emptyRepo({ findings: [sameDayFndLowerSeq], graveyard: [sameDayGrvHigherSeq as never] });
    expect(checkPriorWorkCitations(repo2)).toEqual([]);

    // Same-day same-prefix earlier seq still emits a flag (not error).
    const sameDayFndLaterSeq = bundle(findingData("FND-000020", { created: "2026-12-15", updated: "2026-12-15", targets: ["SPC-root"], lease: "LSE-000006", agent: ag037 }));
    const repo3 = emptyRepo({ findings: [sameDayFndLowerSeq, sameDayFndLaterSeq] });
    const samePrefixIssues = checkPriorWorkCitations(repo3).filter((i) => i.path === "findings/FND-000020/finding.md");
    expect(samePrefixIssues).toHaveLength(1);
    expect(samePrefixIssues[0]?.level).toBe("flag");
  });

  it("reads the clock once per run, so L1 written_ns and L2 last_used_s name the same instant", () => {
    // bun:sqlite exists only under Bun, so the cached run happens in a Bun child whose clock jumps 1 s per read.
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-db-"));
    dirs.push(cacheDir);
    const { root } = makeCheckout();
    const script = `
      let t = 1_700_000_000_500;
      Date.now = () => (t += 1000);
      const { loadPolicy } = await import(${JSON.stringify(join(ROOT, "checker/src/policy.ts"))});
      const { loadValidatedRepoAsync } = await import(${JSON.stringify(join(ROOT, "checker/src/validate-cache.ts"))});
      const { Database } = await import("bun:sqlite");
      const [root, dir] = process.argv.slice(-2);
      const res = await loadValidatedRepoAsync(root, loadPolicy(root), [], { env: { SHRINCS_VALIDATE_CACHE_DIR: dir } });
      const db = new Database(dir + "/cache.sqlite", { readonly: true });
      const written = db.query("SELECT DISTINCT written_ns AS v FROM l1_stat").all().map((r) => Math.floor(Number(BigInt(r.v) / 1_000_000_000n)));
      const used = db.query("SELECT DISTINCT last_used_s AS v FROM l2_record").all().map((r) => r.v);
      console.log(JSON.stringify({ stats: res.cacheStats, written, used }));
    `;
    const r = spawnSync("bun", ["-e", script, root, cacheDir], { encoding: "utf8" });
    expect(r.error, "bun must be on PATH for this test").toBeUndefined();
    expect(r.stderr).toBe("");
    const out = JSON.parse(r.stdout) as { stats?: { misses: number }; written: number[]; used: number[] };
    expect(out.stats?.misses).toBeGreaterThan(0);
    expect(out.written).toHaveLength(1);
    expect(out.used).toEqual(out.written);
  });

  it("populates FindingBundle.evidence identically to loadRepo and validates evidence_path & witness.json", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "vcache-ev-"));
    const outsideDir = mkdtempSync(join(tmpdir(), "vcache-outside-"));
    dirs.push(cacheDir, outsideDir);
    const { root, write } = makeCheckout();

    const evDir = join(root, "findings/FND-000001/evidence");
    mkdirSync(join(evDir, "sub"), { recursive: true });
    writeFileSync(join(evDir, "repro.py"), "print('ok')\n");
    writeFileSync(join(evDir, "sub/trace.txt"), "trace\n");
    // Contained symlink inside evidence/ should be included; escaping symlink should be ignored (matches loadRepo).
    const internalTarget = join(root, "tmp-contained-evidence.txt");
    writeFileSync(internalTarget, "contained\n");
    symlinkSync(internalTarget, join(evDir, "a-link.txt"));
    const externalTarget = join(outsideDir, "secret.txt");
    writeFileSync(externalTarget, "outside\n");
    symlinkSync(externalTarget, join(evDir, "escape.txt"));

    const validWitness = JSON.stringify({
      schema: "shrincs-witness/1",
      kind: "python",
      entry: "repro.py",
      pins: [pinRec().data.id],
      expected_exit: 0,
      timeout_sec: 10,
    });
    writeFileSync(join(evDir, "witness.json"), validWitness);

    // Finding with valid evidence_receipts[].evidence_path pointing into findings/FND-000001/evidence/
    write(
      "findings/FND-000001/finding.md",
      findingData("FND-000001", {
        evidence_receipts: [
          {
            method: "runner",
            claim: "Reproducer script demonstrates issue",
            pin_index: 0,
            result: "supports",
            limitations: "Single boundary vector",
            evidence_path: "findings/FND-000001/evidence/repro.py",
          },
          {
            method: "runner",
            claim: "Trace output confirms state transition",
            pin_index: 0,
            result: "supports",
            limitations: "Local run",
            evidence_path: "findings/FND-000001/evidence/sub/trace.txt",
          },
        ],
      }),
      "Finding body.\n",
    );

    const refRepo = loadRepo(root);
    const expectedEvidence = refRepo.findings[0]!.evidence;
    expect(expectedEvidence).toEqual([
      "findings/FND-000001/evidence/a-link.txt",
      "findings/FND-000001/evidence/repro.py",
      "findings/FND-000001/evidence/sub/trace.txt",
      "findings/FND-000001/evidence/witness.json",
    ]);

    const policy = loadPolicy(root);
    const expectedIssues = runReference(root);
    expect(expectedIssues.filter((i) => i.rule === "receipt.missing-file" || i.rule.startsWith("witness."))).toEqual([]);

    // Cold run + warm L1 run must both match loadRepo().findings[0].evidence and issues identically.
    for (let pass = 0; pass < 2; pass++) {
      const issues: Issue[] = [];
      const res = await loadValidatedRepoAsync(root, policy, issues, { env: { SHRINCS_VALIDATE_CACHE_DIR: cacheDir } });
      issues.push(...validateContent(res.repo, policy, { prechecked: res.prechecked, pinIssuesByPath: res.pinIssuesByPath }));
      expect(res.repo.findings[0]!.evidence).toEqual(expectedEvidence);
      expect(issues).toEqual(expectedIssues);
    }

    // Invalid witness.json must NOT be silently bypassed on cached/async runs.
    writeFileSync(join(evDir, "witness.json"), JSON.stringify({
      schema: "shrincs-witness/1",
      kind: "python",
      entry: "missing.py",
      pins: [pinRec().data.id],
      expected_exit: 0,
      timeout_sec: 10,
    }));
    const refBadWitness = runReference(root);
    expect(refBadWitness.map((i) => i.rule)).toContain("witness.entry-missing");
    const cachedBadWitness = await runCached(root, cacheDir);
    expect(cachedBadWitness.issues).toEqual(refBadWitness);

    // Removing a referenced evidence file on a warm cache run must immediately report receipt.missing-file.
    rmSync(join(evDir, "sub/trace.txt"));
    const refMissing = runReference(root);
    expect(refMissing.map((i) => i.rule)).toContain("receipt.missing-file");
    const cachedMissing = await runCached(root, cacheDir);
    expect(cachedMissing.issues).toEqual(refMissing);
  });
});
