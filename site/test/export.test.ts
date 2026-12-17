import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const REPO_ROOT = join(import.meta.dirname, "../..");
const FIXTURE_CONTENT = join(REPO_ROOT, "tests/fixtures/content");
const FIXTURE_SNAPSHOT = join(REPO_ROOT, "tests/fixtures/api-snapshot.json");
const EXPORT_MODULE = join(REPO_ROOT, "site/src/lib/export.ts");

interface ExportRun {
  files: { name: string; sha256: string; path: string; body: string }[];
  manifest: {
    schema: string;
    generated_from_snapshot: string;
    ledger_entry_count: number;
    ledger_max_seq: number | null;
    files: { name: string; sha256: string; path: string; bytes: number; records: number }[];
  };
}

function runExportWithSnapshot(snapshotPath: string): ExportRun {
  const script = `
    import { exportFiles, manifestBody } from ${JSON.stringify(EXPORT_MODULE)};
    process.stdout.write(JSON.stringify({
      files: exportFiles.map((f) => ({ name: f.name, sha256: f.sha256, path: f.path, body: f.body })),
      manifest: JSON.parse(manifestBody),
    }));
  `;
  const stdout = execFileSync("bun", ["-e", script], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      CONTENT_ROOT: FIXTURE_CONTENT,
      API_SNAPSHOT: snapshotPath,
      SITE_SHARD_COUNT: "1",
      SITE_SHARD_INDEX: "0",
      SITE_SAMPLE_ROUTES: "0",
    },
    maxBuffer: 64 * 1024 * 1024,
    encoding: "utf8",
  });
  return JSON.parse(stdout) as ExportRun;
}

describe("content-addressed data exports", () => {
  it("keeps shard SHA-256 hashes stable across snapshot metadata ticks while updating content-manifest.json", () => {
    const dir = mkdtempSync(join(tmpdir(), "site-export-test-"));
    try {
      const base = JSON.parse(readFileSync(FIXTURE_SNAPSHOT, "utf8")) as Record<string, unknown>;
      const snapA = join(dir, "snap-a.json");
      const snapB = join(dir, "snap-b.json");

      writeFileSync(
        snapA,
        JSON.stringify({
          ...base,
          generated_at: "2026-12-16T10:03:00Z",
          ledger_entry_count: 100,
          ledger_max_seq: 100,
        }),
      );
      writeFileSync(
        snapB,
        JSON.stringify({
          ...base,
          generated_at: "2026-12-16T10:13:00Z",
          ledger_entry_count: 250,
          ledger_max_seq: 250,
        }),
      );

      const runA = runExportWithSnapshot(snapA);
      const runB = runExportWithSnapshot(snapB);

      expect(runA.files.length).toBeGreaterThan(5);
      expect(runA.files.map((f) => ({ name: f.name, sha256: f.sha256, path: f.path }))).toEqual(
        runB.files.map((f) => ({ name: f.name, sha256: f.sha256, path: f.path })),
      );

      for (const f of runA.files) {
        const digest = createHash("sha256").update(f.body).digest("hex");
        expect(f.sha256).toBe(digest);
        expect(f.path).toBe(`/data/content/${digest}.json`);
        const parsed = JSON.parse(f.body) as Record<string, unknown>;
        expect(parsed.name).toBe(f.name);
        expect(Array.isArray(parsed.records)).toBe(true);
        expect(parsed).not.toHaveProperty("generated_from_snapshot");
        expect(parsed).not.toHaveProperty("ledger_entry_count");
        expect(parsed).not.toHaveProperty("ledger_max_seq");
      }

      expect(runA.manifest.schema).toBe("shrincs-content-manifest/1");
      expect(runA.manifest.generated_from_snapshot).toBe("2026-12-16T10:03:00Z");
      expect(runA.manifest.ledger_entry_count).toBe(100);
      expect(runA.manifest.ledger_max_seq).toBe(100);

      expect(runB.manifest.schema).toBe("shrincs-content-manifest/1");
      expect(runB.manifest.generated_from_snapshot).toBe("2026-12-16T10:13:00Z");
      expect(runB.manifest.ledger_entry_count).toBe(250);
      expect(runB.manifest.ledger_max_seq).toBe(250);
      expect(runB.manifest.files).toEqual(runA.manifest.files);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
