import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { SHARD_MERGE_DIRS } from "../../scripts/site/build.ts";

const PAGES_ROOT = join(import.meta.dirname, "../src/pages");

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const abs = join(dir, name);
    if (statSync(abs).isDirectory()) out.push(...collectFiles(abs));
    else out.push(abs);
  }
  return out;
}

/** Static output directory prefix before the first dynamic `[param]` segment for a page under `site/src/pages/`. */
function routeOutputDir(pageAbsPath: string): string {
  const rel = relative(PAGES_ROOT, pageAbsPath).split(sep);
  const staticParts: string[] = [];
  for (const seg of rel) {
    if (seg.includes("[")) break;
    staticParts.push(seg);
  }
  return staticParts.join("/");
}

describe("sharded site route merge contract", () => {
  it("merges every output directory produced by a page that calls partitionShardedRoute", () => {
    const shardedPages = collectFiles(PAGES_ROOT).filter((file) =>
      /\bpartitionShardedRoute\s*\(/.test(readFileSync(file, "utf8")),
    );
    expect(shardedPages.length).toBeGreaterThanOrEqual(4);

    const shardedDirs = [...new Set(shardedPages.map(routeOutputDir))].sort();
    const mergedDirs = SHARD_MERGE_DIRS.map((d) => d.split(sep).join("/")).sort();

    for (const dir of shardedDirs) {
      expect(mergedDirs, `scripts/site/build.ts SHARD_MERGE_DIRS is missing sharded route directory "${dir}"`).toContain(dir);
    }
    expect(mergedDirs).toEqual(shardedDirs);
  });

  it("guards QST-* static paths in questions/[id].astro with isPrimaryShard()", () => {
    const src = readFileSync(join(PAGES_ROOT, "questions/[id].astro"), "utf8");
    expect(src).toMatch(/\bisPrimaryShard\s*\(\s*\)/);
    expect(src).toMatch(/qstPaths\s*=\s*isPrimaryShard\s*\(\s*\)/);
  });
});
