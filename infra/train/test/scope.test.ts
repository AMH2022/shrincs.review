import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as Result from "effect/Result";
import { describe, expect, it } from "vitest";
import { ADDED_REGULAR, classify, EVIDENCE_PATH, GRAPH_PATH, parseRawZ, RECORD_PATH } from "../src/scope.ts";

const ROOT = join(import.meta.dirname, "../../..");
const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
const add = (path: string) => ({ meta: ":000000 100644 0000000000000000000000000000000000000000 " + "a".repeat(40) + " A", path });

describe("record scope matches ci.yml's merge-group classification (ADR 5098)", () => {
  it("uses ci.yml's exact patterns (with EVIDENCE_PATH strictly tightening against dotfiles)", () => {
    // The bash `[[ $x =~ … ]]` patterns in the record-scope step, compared as source text.
    expect(ci).toContain(`[[ $change =~ ${ADDED_REGULAR.source.replace(/ /g, "\\ ")} ]]`);
    expect(ci).toContain(`[[ $path =~ ${GRAPH_PATH.source.replace(/\\\//g, "/")} ]]`);
    expect(ci).toContain(`[[ ! $path =~ ${RECORD_PATH.source.replace(/\\\//g, "/")} ]]`);
    // EVIDENCE_PATH must remain a strict subset of ci.yml's evidence pattern while rejecting dotfile segments (SEC-03).
    const ciEvidence = /\$path =~ (\^findings\/FND-\[0-9\]\{6,\}\/evidence\/[^\s]+) \]\]/.exec(ci)?.[1];
    expect(ciEvidence).toBeDefined();
    const ciEvidenceRe = new RegExp(ciEvidence!);
    for (const ok of [
      "findings/FND-001234/evidence/log.txt",
      "findings/FND-001234/evidence/sub/a_1-2.log",
      "findings/FND-001234/evidence/_witness.json",
    ]) {
      expect(EVIDENCE_PATH.test(ok), ok).toBe(true);
      expect(ciEvidenceRe.test(ok), ok).toBe(true);
    }
    for (const bad of [
      "findings/FND-001234/evidence/.gitconfig",
      "findings/FND-001234/evidence/sub/.env",
      "findings/FND-001234/evidence/.hidden/log.txt",
      "findings/FND-001234/evidence/..",
      "findings/FND-001234/evidence/a/../b",
      "findings/FND-001234/evidence/a/./b",
      "findings/FND-001234/evidence/a//b",
      "findings/FND-001234/evidence/a/",
    ]) {
      expect(EVIDENCE_PATH.test(bad), bad).toBe(false);
      expect(classify([add(bad)]).records, bad).toBe(false);
    }
  });

  it("classifies like the workflow", () => {
    expect(classify([])).toMatchObject({ records: false });
    expect(classify([add("reviews/REV-000123.md")])).toEqual({ records: true, graph: false });
    expect(classify([add("findings/FND-001234/evidence/log.txt"), add("findings/FND-001234/finding.md")])).toEqual({ records: true, graph: false });
    expect(classify([add("graph/code/COD-wots-sign.md")])).toEqual({ records: true, graph: true });
    expect(classify([add("findings/coverage/COV-LSE-000001.md")]).records).toBe(true);
    for (const p of ["reviews/REV-123.md", "tasks/TASK-000001.md", "README.md", "reviews/REV-000123.txt", "graph/code/COD-Upper.md"]) {
      expect(classify([add(p)]).records, p).toBe(false);
    }
    const exec = { meta: ":000000 100755 " + "0".repeat(40) + " " + "a".repeat(40) + " A", path: "reviews/REV-000123.md" };
    expect(classify([exec]).records).toBe(false);
    const modify = { meta: ":100644 100644 " + "b".repeat(40) + " " + "a".repeat(40) + " M", path: "reviews/REV-000123.md" };
    expect(classify([modify]).records).toBe(false);
  });

  it("parses NUL-separated raw output", () => {
    const out = `${add("reviews/REV-000001.md").meta}\0reviews/REV-000001.md\0${add("a b/c").meta}\0a b/c\0`;
    const parsed = parseRawZ(out);
    expect(Result.isSuccess(parsed)).toBe(true);
    if (Result.isSuccess(parsed)) {
      expect(parsed.success.map((c) => c.path)).toEqual(["reviews/REV-000001.md", "a b/c"]);
    }
    const bad = parseRawZ("x\0");
    expect(Result.isFailure(bad)).toBe(true);
    if (Result.isFailure(bad)) {
      expect(bad.failure._tag).toBe("TrainScope.ParseError");
    }
  });
});
