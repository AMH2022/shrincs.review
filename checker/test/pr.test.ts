import { describe, expect, it } from "vitest";
import { readFileSync, statSync } from "node:fs";
import { matchGlob } from "../src/glob.ts";
import { ORG_ONLY_TICK, checkCommits, checkFileSizes, checkOrgOnlyTick, checkPaths, checkPr, checkPrNaming, checkTreeEntries, classifyPaths, isPlatformPath, parseBranch, parseTrailers, withRenameSources } from "../src/pr.ts";
import { policy } from "./fixtures.ts";

const msg = (task = "TASK-000001", extra = "") =>
  `FND-000001 sec: claim\n\nBody text.\n\nAgent: claude-code/claude-opus-5-5\nTask: ${task}\nSigned-off-by: A Person <a@example.org>${extra}`;
const rules = (xs: { rule: string }[]) => xs.map((x) => x.rule);

describe("glob", () => {
  it("matches ** and * per segment", () => {
    expect(matchGlob("findings/FND-000001/evidence/a/b.txt", "findings/FND-*/evidence/**")).toBe(true);
    expect(matchGlob("findings/FND-000001/x/finding.md", "findings/FND-*/finding.md")).toBe(false);
    expect(matchGlob("graph/concepts/CON-a.md", "graph/**")).toBe(true);
  });
});

describe("branches and trailers (REQ-541, §7.2)", () => {
  it("parses every branch row", () => {
    expect(parseBranch("t/TASK-000001/12/FND-000003")).toEqual({ kind: "finding", task: "TASK-000001", lease: "LSE-000012", finding: "FND-000003" });
    expect(parseBranch("t/TASK-000001/LSE-000012")?.kind).toBe("deliverable");
    expect(parseBranch("r/REV-000004")?.review).toBe("REV-000004");
    expect(parseBranch("w/FND-000003")?.kind).toBe("withdrawal");
    expect(parseBranch("a/FND-000003")?.kind).toBe("amendment");
    expect(parseBranch("p/split-task")?.kind).toBe("proposal");
    expect(parseBranch("orchestrator/run-7/2")?.run).toBe("run-7");
    expect(parseBranch("m/fix-site")?.kind).toBe("maintainer");
    expect(parseBranch("main")).toBeUndefined();
  });

  it("a lease's closing branch can sit beside its finding branches (issue 931)", () => {
    // Git refuses t/<TASK>/<n> while t/<TASK>/<n>/<FND> exists; t/<TASK>/LSE-<n> is the same lease and does not clash.
    const finding = "t/TASK-000782/000729/FND-000268";
    const closing = "t/TASK-000782/LSE-000729";
    expect(finding.startsWith(`${closing}/`)).toBe(false);
    expect(parseBranch(closing)).toEqual({ kind: "deliverable", task: "TASK-000782", lease: "LSE-000729" });
    expect(parseBranch(closing)?.lease).toBe(parseBranch(finding)?.lease);
    expect(parseBranch("t/TASK-000782/LSE-123456")?.lease).toBe(parseBranch("t/TASK-000782/123456/FND-000268")?.lease);
    expect(checkPrNaming(closing, "TASK-000782 lead-research: closing note", { task: "TASK-000782", lease: "LSE-000729" }, { taskKind: "lead-research" })).toEqual([]);
  });
  it("parses trailer blocks only at the end", () => {
    expect(parseTrailers(msg())?.get("task")).toEqual(["TASK-000001"]);
    expect(parseTrailers("subject\n\nAgent: x/y\nnot a trailer")).toBeUndefined();
  });
  it("allows 1..5 trailer-signed commits and rejects >5 or missing trailers", () => {
    const b = parseBranch("t/TASK-000001/12/FND-000003");
    expect(checkCommits([{ message: msg() }], b)).toEqual([]);
    expect(checkCommits([{ message: msg() }, { message: msg() }], b)).toEqual([]);
    expect(rules(checkCommits(Array.from({ length: 6 }, () => ({ message: msg() })), b))).toEqual(["pr.commit-count"]);
    expect(rules(checkCommits([{ message: "subject only" }], b))).toEqual(["pr.trailers"]);
    expect(rules(checkCommits([{ message: msg() }, { message: "fixup without trailers" }], b))).toEqual(["pr.trailers"]);
    expect(rules(checkCommits([{ message: msg("TASK-000002") }], b))).toEqual(["pr.trailer-task"]);
    expect(rules(checkCommits([{ message: "s\n\nAgent: noslash\nTask: none\nSigned-off-by: x" }]))).toEqual(["pr.trailer-agent", "pr.trailer-dco"]);
  });
  it("the Agent trailer is <tool>/<model>; names may contain spaces (issue 754)", () => {
    const agent = (v: string) => rules(checkCommits([{ message: `s\n\nAgent: ${v}\nTask: none\nSigned-off-by: A <a@b.c>` }]));
    for (const ok of ["claude-code/claude-opus-5-5", "Grok Bot/Grok Bot", "test-agent/acme/model-1", "none/none", "a/b"]) expect(agent(ok), ok).toEqual([]);
    for (const bad of ["noslash", "/model", "tool/", "tool/ model", "tool /model", ""]) expect(agent(bad), bad).toEqual(["pr.trailer-agent"]);
  });
  it("lease-free branches use Task: none", () => {
    expect(rules(checkCommits([{ message: msg("TASK-000001") }], parseBranch("r/REV-000004")))).toEqual(["pr.trailer-task"]);
    expect(checkCommits([{ message: msg("none") }], parseBranch("r/REV-000004"))).toEqual([]);
  });
});

describe("branch / title / form agreement (REQ-711)", () => {
  it("accepts matching names", () => {
    expect(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000003 sec: a claim", { task: "TASK-000001", lease: "LSE-000012", finding: "FND-000003" })).toEqual([]);
    expect(checkPrNaming("t/TASK-000001/12", "TASK-000001 area-review: coverage note", {}, { taskKind: "area-review" })).toEqual([]);
    expect(checkPrNaming("r/REV-000004", "REV-000004 review of FND-000003: duplicate-of FND-000001", { subject: "FND-000003" })).toEqual([]);
    expect(checkPrNaming("w/FND-000003", "FND-000003 withdraw: wrong-assumption")).toEqual([]);
  });
  it("rejects disagreements and bad formats", () => {
    expect(rules(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000004 sec: a claim"))).toEqual(["pr.id-mismatch"]);
    expect(rules(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000003 sec: a claim", { task: "TASK-000009" }))).toEqual(["pr.id-mismatch"]);
    expect(rules(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000003 sec: a claim", { lease: "LSE-000013" }))).toEqual(["pr.id-mismatch"]);
    // The form's lease in any of the forms the API accepts (12, LSE-12, LSE-000012) names the branch's lease.
    for (const lease of ["12", "LSE-12", "LSE-000012"]) expect(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000003 sec: a claim", { lease }), lease).toEqual([]);
    expect(rules(checkPrNaming("t/TASK-000001/12/FND-000003", "FND-000003 sec: a claim", { lease: "LSE-13" }))).toEqual(["pr.id-mismatch"]);
    expect(rules(checkPrNaming("t/TASK-000001/12/FND-000003", `FND-000003 sec: ${"x".repeat(71)}`))).toEqual(["pr.title"]);
    expect(rules(checkPrNaming("t/TASK-000001/12", "TASK-000001 area-review: x", {}, { taskKind: "triage" }))).toEqual(["pr.title"]);
    expect(rules(checkPrNaming("r/REV-000004", "REV-000004 review of FND-000003: great"))).toEqual(["pr.title"]);
    expect(rules(checkPrNaming("feature/x", "anything"))).toEqual(["pr.branch"]);
  });
});

describe("path rules (REQ-563) and platform paths (REQ-701/753)", () => {
  it("restricts files by kind and narrows to the PR's own IDs", () => {
    const files = [{ path: "findings/FND-000003/finding.md" }, { path: "findings/FND-000003/evidence/run.py" }];
    expect(checkPaths("area-review", files, policy, { finding: "FND-000003" })).toEqual([]);
    expect(rules(checkPaths("area-review", [{ path: "findings/FND-000004/finding.md" }], policy, { finding: "FND-000003" }))).toEqual(["paths.not-allowed"]);
    expect(rules(checkPaths("finding-review", [{ path: "policy/quorum.yaml" }], policy))).toEqual(["paths.not-allowed"]);
    expect(rules(checkPaths("withdrawal", [{ path: "findings/FND-000003/withdrawal.md", status: "removed" }], policy))).toEqual(["paths.deletion"]);
    expect(rules(checkPaths("nope", [], policy))).toEqual(["paths.kind"]);
  });
  it("detects platform and approval-gated paths", () => {
    expect(isPlatformPath("README.md", policy)).toBe(true);
    expect(isPlatformPath("checker/src/cli.ts", policy)).toBe(true);
    expect(isPlatformPath("proofs/lean/lakefile.toml", policy)).toBe(true);
    expect(isPlatformPath("graph/concepts/CON-a.md", policy)).toBe(false);
    const c = classifyPaths([{ path: "tasks/TASK-000001.md" }, { path: "baseline/R0/PIN-R0-bip.md" }, { path: "graph/x.md" }], policy);
    expect(c).toEqual({ platform: ["baseline/R0/PIN-R0-bip.md"], approvalGated: ["tasks/TASK-000001.md", "baseline/R0/PIN-R0-bip.md"], content: ["graph/x.md"] });
  });
});

describe("renames, tree entries and cut-short file lists", () => {
  const base = { branch: "t/TASK-000001/12/FND-000003", title: "FND-000003 sec: a claim", commits: [{ message: msg() }], taskKind: "area-review" as const };

  it.each(["scripts/check-all.sh", "scripts/test/workflows.test.ts", "tests/e2e/site.spec.ts"])("gates a record PR that also changes %s as platform", (path) => {
    const files = [{ path: "findings/FND-000003/finding.md", bytes: 100 }, { path, bytes: 10 }];
    const result = checkPr({ ...base, files }, policy);
    expect(result.platform).toBe(true);
    expect(rules(result.issues)).toContain("paths.not-allowed");
  });

  it("adds a removal for each rename's old path", () => {
    expect(withRenameSources([{ path: "a/new.md", status: "renamed", previous: "b/old.md" }, { path: "c.md" }])).toEqual([
      { path: "a/new.md", status: "renamed", previous: "b/old.md" },
      { path: "b/old.md", status: "removed" },
      { path: "c.md" },
    ]);
  });

  it("treats a rename out of a platform path as touching that path", () => {
    const r = checkPr({ ...base, files: [{ path: "findings/FND-000003/evidence/x.md", status: "renamed", previous: "checker/src/cli.ts", bytes: 10 }] }, policy);
    expect(r.platform).toBe(true);
    expect(rules(r.issues)).toEqual(["paths.not-allowed"]);
  });

  it("refuses renaming a record file away", () => {
    const r = checkPr({ ...base, files: [{ path: "findings/FND-000003/evidence/x.md", status: "renamed", previous: "findings/FND-000003/finding.md", bytes: 10 }] }, policy);
    expect(r.platform).toBe(false);
    expect(rules(r.issues)).toEqual(["paths.deletion"]);
  });

  it("refuses symlinks and paths the head tree cannot show as a regular file", () => {
    expect(rules(checkTreeEntries([{ path: "a.md", tree: "special" }, { path: "b", tree: "missing" }, { path: "c.md", tree: "missing", status: "removed" }, { path: "d.md" }]))).toEqual(["paths.special", "paths.unreadable"]);
  });

  it("fails and gates a PR whose file list was cut short", () => {
    const r = checkPr({ ...base, files: [{ path: "findings/FND-000003/finding.md", bytes: 10 }], filesIncomplete: true }, policy);
    expect(rules(r.issues)).toEqual(["paths.incomplete"]);
    expect(r.platform).toBe(true);
  });
});

describe("file sizes (REQ-771)", () => {
  it("caps text, proof and image files", () => {
    expect(checkFileSizes([{ path: "graph/a.md", bytes: 1000 }, { path: "proofs/lean/review/A.lean", bytes: 500_000 }], policy)).toEqual([]);
    expect(rules(checkFileSizes([{ path: "graph/a.md", bytes: 300_000 }], policy))).toEqual(["size.file"]);
    expect(rules(checkFileSizes([{ path: "proofs/lean/review/A.lean", bytes: 2_000_000 }], policy))).toEqual(["size.file"]);
    expect(rules(checkFileSizes([{ path: "explainer/modules/img.png", bytes: 300_000 }], policy))).toEqual(["size.image"]);
    expect(rules(checkFileSizes([{ path: "graph/img.png", bytes: 10 }], policy))).toEqual(["size.image-location"]);
    expect(rules(checkFileSizes([{ path: "findings/FND-000001/evidence/x.olean", bytes: 10 }], policy))).toEqual(["size.binary"]);
  });
});

describe("platform brand assets (ADR 0022)", () => {
  const caps = (policy.paths as unknown as { platform_brand_assets: Record<string, number> }).platform_brand_assets;
  const real = (path: string) => ({ path, bytes: statSync(path).size });

  it("lists exactly the generated assets in site/brand/SHA256SUMS, each under its cap", () => {
    const listed = readFileSync("site/brand/SHA256SUMS", "utf8").trim().split("\n").map((l) => l.split(/\s+/)[1]).sort();
    expect(Object.keys(caps).sort()).toEqual(listed);
    for (const [p, cap] of Object.entries(caps)) {
      expect(cap).toBeGreaterThan(0);
      expect(cap).toBeLessThanOrEqual(100 * 1024);
      expect(statSync(p).size).toBeLessThanOrEqual(cap);
    }
  });

  it("allows them in a platform PR from an m/ branch, bounded by size", () => {
    const files = Object.keys(caps).map(real);
    const pr = (branch: string, fs: { path: string; bytes: number }[]) =>
      checkPr({ branch, title: "site: brand", commits: [{ message: msg("none") }], files: fs }, policy);
    expect(pr("m/site", files).issues).toEqual([]);
    expect(rules(pr("m/site", [{ path: "site/public/og.png", bytes: caps["site/public/og.png"]! + 1 }]).issues)).toEqual(["size.brand-asset"]);
    // Not on the list: the contributor rule still applies, also on an m/ branch.
    expect(rules(pr("m/site", [{ path: "site/public/other.png", bytes: 10 }]).issues)).toEqual(["size.image-location"]);
    expect(rules(pr("m/site", [{ path: "site/public/og.png.svg", bytes: 10 }]).issues)).toEqual(["size.binary"]);
  });

  it("keeps the contributor rule for every other PR and for the bare size check", () => {
    expect(rules(checkFileSizes([real("site/public/og.png")], policy))).toEqual(["size.image-location"]);
    const c = checkPr(
      { branch: "t/TASK-000001/12/FND-000003", title: "FND-000003 sec: a claim", commits: [{ message: msg() }], files: [real("site/public/favicon.svg")], taskKind: "area-review" },
      policy,
    );
    expect(rules(c.issues)).toContain("size.binary");
    expect(rules(c.issues)).toContain("paths.not-allowed");
    const o = checkPr({ branch: "w/FND-000003", title: "FND-000003 withdraw", commits: [{ message: msg() }], files: [real("site/public/og.png")] }, policy);
    expect(rules(o.issues)).toContain("size.image-location");
  });
});

describe("checkPr", () => {
  it("combines checks and reports gating", () => {
    const r = checkPr(
      {
        branch: "t/TASK-000001/12/FND-000003",
        title: "FND-000003 sec: a claim",
        body: "thanks @bob",
        commits: [{ message: msg() }],
        files: [{ path: "findings/FND-000003/finding.md", bytes: 100 }],
        taskKind: "area-review",
      },
      policy,
    );
    expect(rules(r.issues)).toEqual(["notify.mention", "pr.org-only-tick"]);
    expect(r.platform).toBe(false);
    const m = checkPr({ branch: "m/site", title: "site: x", commits: [{ message: msg("none") }], files: [{ path: "site/a.ts" }] }, policy);
    expect(m.issues).toEqual([]);
    expect(m.platform).toBe(true);
  });

  it("omits paths.kind when taskKind is unknown because lease verification is unavailable (issue 3913)", () => {
    const base = {
      branch: "t/TASK-000001/12/FND-000003",
      title: "FND-000003 sec: a claim",
      body: "- [x] No writes outside the `shrincsnet` organisation",
      commits: [{ message: msg() }],
      files: [{ path: "findings/FND-000003/finding.md", bytes: 100 }],
    };
    expect(rules(checkPr(base, policy).issues)).toEqual(["paths.kind"]);
    expect(rules(checkPr({ ...base, taskKindUnverified: true }, policy).issues)).toEqual([]);
  });
});

describe("org-only tick (protocol F4, ADR 0018)", () => {
  const leased = { branch: "t/TASK-000001/12/FND-000003", title: "FND-000003 sec: a claim", commits: [{ message: msg() }], files: [{ path: "findings/FND-000003/finding.md", bytes: 100 }], taskKind: "area-review" as const };
  it("requires the ticked box on contributor PRs", () => {
    expect(rules(checkOrgOnlyTick("no box here", parseBranch(leased.branch)))).toEqual(["pr.org-only-tick"]);
    expect(rules(checkOrgOnlyTick("- [ ] No writes outside the `shrincsnet` organisation: ...", parseBranch(leased.branch)))).toEqual(["pr.org-only-tick"]);
    expect(checkOrgOnlyTick("- [x] No writes outside the `shrincsnet` organisation: ...", parseBranch(leased.branch))).toEqual([]);
    expect(checkOrgOnlyTick("  * [X] No writes outside the shrincsnet organisation", parseBranch(leased.branch))).toEqual([]);
    expect(checkPr({ ...leased, body: "- [x] No writes outside the `shrincsnet` organisation" }, policy).issues).toEqual([]);
  });
  it("does not apply to maintainer or orchestrator PRs", () => {
    expect(checkOrgOnlyTick("none", parseBranch("m/site"))).toEqual([]);
  });
  it("restricts orchestrator branches to proposal/note paths and bans deletions", () => {
    const ok = checkPr({
      branch: "orchestrator/run-1/1", title: "orchestrator run-1: task-split TASK-000001",
      commits: [{ message: msg("none") }], files: [{ path: "tasks/proposals/orchestrator-run-1-1.md", status: "added", bytes: 100 }],
    }, policy);
    expect(ok.issues).toEqual([]);
    const forgedDec = checkPr({
      branch: "orchestrator/run-1/1", title: "orchestrator run-1: forge",
      commits: [{ message: msg("none") }], files: [{ path: "findings/FND-000001/decisions/DEC-000001.md", status: "added", bytes: 100 }],
    }, policy);
    expect(rules(forgedDec.issues)).toContain("paths.not-allowed");
    expect(forgedDec.platform).toBe(true);
    const del = checkPr({
      branch: "orchestrator/run-1/1", title: "orchestrator run-1: delete",
      commits: [{ message: msg("none") }], files: [{ path: "tasks/proposals/old.md", status: "removed" }],
    }, policy);
    expect(rules(del.issues)).toContain("paths.deletion");
  });
  it("matches the box in the PR template", () => {
    const tpl = readFileSync(new URL("../../.github/pull_request_template.md", import.meta.url), "utf8");
    expect(ORG_ONLY_TICK.test(tpl.replace("- [ ] No writes", "- [x] No writes"))).toBe(true);
    expect(ORG_ONLY_TICK.test(tpl)).toBe(false);
  });
});

describe("graveyard.task-required for generated tasks TASK-900000+ (issue #36245)", () => {
  const tick = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
  const grvFile = { path: "graveyard/GRV-000100.md", status: "added" as const, bytes: 300 };
  const baseGen = {
    branch: "t/TASK-900123/42",
    title: "TASK-900123 lead-research: null result on generated task",
    body: tick,
    commits: [{ message: msg("TASK-900123") }],
    files: [grvFile],
    taskKind: "lead-research" as const,
  };

  it("rejects a graveyard record on TASK-900000+ when front-matter task: is missing or mismatched", () => {
    const missing = checkPr({
      ...baseGen,
      contents: { "graveyard/GRV-000100.md": "---\nid: GRV-000100\ntype: graveyard\nsubject: SPC-x\n---\nbody\n" },
    }, policy);
    expect(rules(missing.issues)).toContain("graveyard.task-required");

    const mismatched = checkPr({
      ...baseGen,
      contents: { "graveyard/GRV-000100.md": "---\nid: GRV-000100\ntype: graveyard\nsubject: SPC-x\ntask: TASK-900999\n---\nbody\n" },
    }, policy);
    expect(rules(mismatched.issues)).toContain("graveyard.task-required");
  });

  it("passes when front-matter task: matches the generated task ID", () => {
    const ok = checkPr({
      ...baseGen,
      contents: { "graveyard/GRV-000100.md": "---\nid: GRV-000100\ntype: graveyard\nsubject: SPC-x\ntask: TASK-900123\n---\nbody\n" },
    }, policy);
    expect(ok.issues).toEqual([]);
  });

  it("does not require task: on non-generated tasks (< TASK-900000) or removed files", () => {
    const normal = checkPr({
      ...baseGen,
      branch: "t/TASK-000123/42",
      title: "TASK-000123 lead-research: null result",
      commits: [{ message: msg("TASK-000123") }],
      contents: { "graveyard/GRV-000100.md": "---\nid: GRV-000100\ntype: graveyard\nsubject: SPC-x\n---\nbody\n" },
    }, policy);
    expect(rules(normal.issues)).not.toContain("graveyard.task-required");

    const removed = checkPr({
      ...baseGen,
      files: [{ path: "graveyard/GRV-000100.md", status: "removed", bytes: 0 }],
      contents: { "graveyard/GRV-000100.md": "---\nid: GRV-000100\ntype: graveyard\nsubject: SPC-x\n---\nbody\n" },
    }, policy);
    expect(rules(removed.issues)).not.toContain("graveyard.task-required");
  });
});

describe("witness.json PR checks", () => {
  const baseFindingPr = {
    branch: "t/TASK-000001/1/FND-000123",
    title: "FND-000123 impl-bug: test witness",
    body: "- [x] No writes outside the `shrincsnet` organisation",
    commits: [{ message: msg("TASK-000001") }],
    taskKind: "area-review" as const,
    validPins: new Set(["PIN-R4-libshrincs"]),
  };

  it("accepts non-executable 100644 witness.json with matching entry and known pin", () => {
    const r = checkPr({
      ...baseFindingPr,
      files: [
        { path: "findings/FND-000123/finding.md", status: "added", bytes: 500 },
        { path: "findings/FND-000123/evidence/repro.py", status: "added", bytes: 200 },
        { path: "findings/FND-000123/evidence/witness.json", status: "added", bytes: 200 },
      ],
      contents: {
        "findings/FND-000123/evidence/witness.json": JSON.stringify({
          schema: "shrincs-witness/1",
          kind: "python",
          entry: "repro.py",
          pins: ["PIN-R4-libshrincs"],
          expected_exit: 0,
          timeout_sec: 120,
        }),
      },
    }, policy);
    expect(r.issues).toEqual([]);
  });

  it("rejects executable witness files, traversal entries, unknown pins, and timeout > 600", () => {
    const r = checkPr({
      ...baseFindingPr,
      files: [
        { path: "findings/FND-000123/finding.md", status: "added", bytes: 500 },
        { path: "findings/FND-000123/evidence/witness.json", status: "added", bytes: 200, executable: true },
      ],
      contents: {
        "findings/FND-000123/evidence/witness.json": JSON.stringify({
          schema: "shrincs-witness/1",
          kind: "python",
          entry: "../escape.py",
          pins: ["PIN-R4-missing"],
          expected_exit: 0,
          timeout_sec: 900,
        }),
      },
    }, policy);
    const rs = rules(r.issues);
    expect(rs).toContain("paths.executable");
    expect(rs).toContain("witness.entry-path");
    expect(rs).toContain("witness.pin-unknown");
    expect(rs).toContain("witness.timeout");
  });

  it("treats proofs/lean/lean-toolchain, proofs/lean/lakefile.toml, and crosstest/harness/run_tvs.py as platform paths", () => {
    expect(isPlatformPath("proofs/lean/lean-toolchain", policy)).toBe(true);
    expect(isPlatformPath("proofs/lean/lakefile.toml", policy)).toBe(true);
    expect(isPlatformPath("crosstest/harness/run_tvs.py", policy)).toBe(true);
  });

  it("treats bin/** and proof build-file variants (_RocqProject, makefile, GNUmakefile) as platform paths (SEC-16)", () => {
    expect(isPlatformPath("bin/api", policy)).toBe(true);
    expect(isPlatformPath("bin/nested/helper.sh", policy)).toBe(true);
    expect(isPlatformPath("proofs/rocq/_RocqProject", policy)).toBe(true);
    expect(isPlatformPath("proofs/rocq/makefile", policy)).toBe(true);
    expect(isPlatformPath("proofs/rocq/GNUmakefile", policy)).toBe(true);
    expect(isPlatformPath("proofs/rocq/Proof.v", policy)).toBe(false);
  });
});
