// Workflow policy (03 §2.3 D/E, T-22, T-24, T-25; 01 REQ-1310) and GitHub App manifests (03 §2.3 D, REQ-761).
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const ROOT = resolve(import.meta.dirname, "..", "..");
const WF_DIR = join(ROOT, ".github", "workflows");
const APPS_DIR = join(ROOT, ".github", "apps");

/** The reviewed pin table. A bump is a CODEOWNERS-reviewed edit here and in the workflow. */
const PINS: Record<string, { sha: string; version: string }> = {
  "actions/cache": { sha: "55cc8345863c7cc4c66a329aec7e433d2d1c52a9", version: "v6.1.0" },
  "actions/checkout": { sha: "3d3c42e5aac5ba805825da76410c181273ba90b1", version: "v7.0.1" },
  "actions/setup-node": { sha: "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce", version: "v7.2.0" },
  "actions/upload-artifact": { sha: "cf430e030ddbb5b0abf93d22962f4752f3646cd9", version: "v7.0.2" },
  "actions/download-artifact": { sha: "9000827ccba6bdab643e8b6fd33ac0654aef8333", version: "v8.0.2" },
  "actions/attest-build-provenance": { sha: "4d101475d8b20a2381f78447822ac1eab6504dd8", version: "v4.2.2" },
  "oven-sh/setup-bun": { sha: "0c5077e51419868618aeaa5fe8019c62421857d6", version: "v2.2.0" },
  "opentofu/setup-opentofu": { sha: "a1320f892987e89d278cc92dc5adc984fb93aca4", version: "v2.0.2" },
};

/** The only job allowed more than `contents: read`, and exactly what it may hold. */
const ELEVATED: Record<string, Record<string, string>> = {
  "site.yml#site-publish": { contents: "write", "id-token": "write", attestations: "write" },
};

type Step = { uses?: string; run?: string; with?: Record<string, unknown>; [k: string]: unknown };
type Job = { permissions?: unknown; "timeout-minutes"?: unknown; steps?: Step[]; concurrency?: unknown; uses?: string; [k: string]: unknown };
type Workflow = { on?: unknown; permissions?: unknown; jobs?: Record<string, Job>; [k: string]: unknown };

const files = existsSync(WF_DIR) ? readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f)).sort() : [];
const raw = new Map(files.map((f) => [f, readFileSync(join(WF_DIR, f), "utf8")]));
const parsed = new Map(files.map((f) => [f, parse(raw.get(f)!) as Workflow]));

/** Check one `uses:` reference; returns an error string or undefined. */
function checkUses(ref: string): string | undefined {
  if (ref.startsWith("./")) return undefined;
  const m = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/[A-Za-z0-9_./-]+)?@([0-9a-f]{40})$/.exec(ref);
  if (!m) return `not a local path or owner/repo@<40-hex>: ${ref}`;
  const pin = PINS[m[1]!];
  if (!pin) return `action not on the reviewed list: ${m[1]}`;
  if (pin.sha !== m[3]) return `${m[1]} pinned to ${m[3]}, reviewed commit is ${pin.sha}`;
  return undefined;
}

/** Permission map of a job or workflow; `undefined` when absent. Strings like `read-all` are returned as-is. */
function perms(p: unknown): Record<string, string> | string | undefined {
  if (p === undefined || p === null) return undefined;
  if (typeof p === "string") return p;
  return p as Record<string, string>;
}

function allJobs(): [string, string, Job][] {
  const out: [string, string, Job][] = [];
  for (const [f, wf] of parsed) for (const [id, job] of Object.entries(wf.jobs ?? {})) out.push([f, id, job]);
  return out;
}

describe("workflow files", () => {
  it("exist and parse", () => {
    expect(files).toEqual(expect.arrayContaining(["ci.yml", "site.yml"]));
    for (const [f, wf] of parsed) expect(wf && typeof wf === "object" && wf.jobs, f).toBeTruthy();
  });

  it("pin every action to a reviewed full commit SHA (T-24)", () => {
    for (const [f, , job] of allJobs()) {
      const refs = [job.uses, ...(job.steps ?? []).map((s) => s.uses)].filter((u): u is string => typeof u === "string");
      for (const r of refs) expect(checkUses(r), `${f}: ${r}`).toBeUndefined();
    }
    // Also catch `uses:` the parser could miss (e.g. inside strings).
    for (const [f, text] of raw) {
      for (const m of text.matchAll(/^\s*-?\s*uses:\s*["']?([^\s"'#]+)/gm)) expect(checkUses(m[1]!), `${f}: ${m[1]}`).toBeUndefined();
    }
  });

  it("comment the version next to each pin", () => {
    for (const [f, text] of raw) {
      for (const m of text.matchAll(/uses:\s*([^\s@]+)@([0-9a-f]{40})(.*)$/gm)) {
        const pin = PINS[m[1]!];
        if (pin) expect(m[3], `${f}: ${m[1]}`).toContain(`# ${pin.version}`);
      }
    }
  });

  it("check the pin table itself", () => {
    expect(checkUses("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1")).toBeUndefined();
    expect(checkUses("./.github/actions/local")).toBeUndefined();
    expect(checkUses("actions/checkout@v4")).toBeDefined();
    expect(checkUses("actions/checkout@0000000000000000000000000000000000000000")).toBeDefined();
    expect(checkUses("evil/action@3d3c42e5aac5ba805825da76410c181273ba90b1")).toBeDefined();
    expect(checkUses("docker://alpine")).toBeDefined();
  });

  it("never use pull_request_target or workflow_run triggers that run untrusted code (REQ-1310)", () => {
    for (const [f, text] of raw) expect(text, f).not.toMatch(/pull_request_target/);
  });

  it("reference no secrets and no cloud credentials", () => {
    for (const [f, text] of raw) {
      expect(text, f).not.toMatch(/\bsecrets\./);
      expect(text, f).not.toMatch(/secrets:\s*inherit/);
      expect(text, f).not.toMatch(/aws-actions\//);
      expect(text, f).not.toMatch(/\bAWS_/);
      expect(text, f).not.toMatch(/role-to-assume|azure\/login|google-github-actions/);
    }
  });

  it("never interpolate github.event.* into run: scripts or runner.* into job-level env:", () => {
    for (const [f, id, job] of allJobs()) {
      if (job.env && typeof job.env === "object") {
        expect(JSON.stringify(job.env), `${f}#${id} job.env`).not.toMatch(/\$\{\{[^}]*\brunner\./);
      }
      for (const s of job.steps ?? []) if (typeof s.run === "string") expect(s.run, f).not.toMatch(/\$\{\{[^}]*github\.event/);
    }
    for (const [f, text] of raw) expect(text, f).not.toMatch(/\$\{\{[^}]*github\.(head_ref|event\.(pull_request|issue|comment|review|head_commit|discussion))/);
  });

  it("set timeout-minutes on every job", () => {
    for (const [f, id, job] of allJobs()) {
      expect(typeof job["timeout-minutes"], `${f}#${id}`).toBe("number");
      expect(job["timeout-minutes"] as number, `${f}#${id}`).toBeLessThanOrEqual(60);
    }
  });

  it("default to contents: read and grant more only where listed", () => {
    for (const [f, wf] of parsed) {
      const top = perms(wf.permissions);
      expect(top === undefined || (typeof top === "object" && (Object.keys(top).length === 0 || JSON.stringify(top) === '{"contents":"read"}')), `${f} top-level`).toBe(true);
      expect(top, `${f}: top-level permissions must be set`).toBeDefined();
    }
    for (const [f, id, job] of allJobs()) {
      const key = `${f}#${id}`;
      const p = perms(job.permissions);
      expect(typeof p, `${key}: per-job permissions must be an explicit map`).toBe("object");
      const allowed = ELEVATED[key] ?? { contents: "read" };
      for (const [scope, level] of Object.entries(p as Record<string, string>)) {
        if (level === "none") continue;
        expect(allowed[scope], `${key}: ${scope}: ${level} is not allowed`).toBeDefined();
        if (allowed[scope] === "read") expect(level, `${key}: ${scope}`).toBe("read");
      }
    }
    // id-token: write appears only in the attestation job.
    for (const [f, id, job] of allJobs()) {
      const p = perms(job.permissions) as Record<string, string>;
      if (p["id-token"] === "write") expect(`${f}#${id}`).toBe("site.yml#site-publish");
    }
  });

  it("checkout never persists credentials", () => {
    for (const [f, id, job] of allJobs()) {
      for (const s of job.steps ?? []) {
        if (s.uses?.startsWith("actions/checkout@")) expect(s.with?.["persist-credentials"], `${f}#${id}`).toBe(false);
      }
    }
  });

  it("ci.yml runs on pull_request, merge_group and push to main and build/**", () => {
    const on = parsed.get("ci.yml")!.on as Record<string, unknown>;
    expect(Object.keys(on)).toEqual(expect.arrayContaining(["pull_request", "merge_group", "push"]));
    expect(on.pull_request, "queue admission needs the skipped ci-merge-group result on all PRs").toBeNull();
    const push = on.push as { branches?: string[] };
    expect(push.branches).toEqual(expect.arrayContaining(["main", "build/**"]));
    const jobs = parsed.get("ci.yml")!.jobs!;
    expect(jobs["ci-merge-group"], "ci-merge-group job").toBeDefined();
    expect(jobs["ci-merge-group"]!.if).toBe("github.event_name == 'merge_group' && always()");
    expect(jobs["ci-merge-group"]!.needs).toEqual(["queue-build", "queue-test", "queue-rust"]);
    for (const lane of ["queue-build", "queue-test"]) {
      expect(jobs[lane]!.if).toBe("github.event_name == 'merge_group'");
      expect(jobs[lane]!.needs).toBeUndefined();
      const steps = jobs[lane]!.steps!;
      expect(steps[1]).toEqual(jobs["record-pr"]!.steps![1]);
      expect(steps.some(step => step["continue-on-error"])).toBe(false);
      for (const step of steps) {
        if (["bun run lint", "bun run typecheck", "bun run test", "bun run build"].includes(step.run ?? "")) {
          expect(step.if).toBe("steps.scope.outputs.records != 'true' && steps.scope.outputs.tasks != 'true'");
        } else if (step.run?.startsWith("bunx vitest")) {
          expect(step.if).toBe("steps.scope.outputs.records == 'true' || steps.scope.outputs.tasks == 'true'");
        } else expect(step.if).toBeUndefined();
      }
    }
    // It always reports, also when there is nothing to do: a skipped job would fail the verdict of a group of records.
    const rust = jobs["queue-rust"]!;
    expect(rust.if).toBe("github.event_name == 'merge_group'");
    expect(rust.needs).toBeUndefined();
    expect(rust.steps![1]).toEqual(jobs["record-pr"]!.steps![1]);
    for (const step of rust.steps!.slice(2)) expect(step.if, String(step.name ?? step.run ?? step.uses)).toBe("steps.scope.outputs.records != 'true' && steps.scope.outputs.tasks != 'true'");
    for (const lane of ["check-rust", "queue-rust"]) {
      const runs = jobs[lane]!.steps!.map((s) => s.run ?? "");
      for (const run of ["bun install --frozen-lockfile --ignore-scripts", "cargo clippy --locked --all-targets -- -D warnings", "cargo test --locked"]) expect(runs, lane).toContain(run);
      expect(jobs[lane]!.steps!.some((step) => step["continue-on-error"])).toBe(false);
    }
    expect(jobs["queue-test"]!.steps!.map(s => s.run)).toEqual(expect.arrayContaining([
      "bun run test", "bunx vitest run scripts/test/seed.test.ts scripts/test/baseline-r1.test.ts scripts/test/baseline-r3.test.ts scripts/test/baseline-r4.test.ts",
    ]));
    expect(jobs["queue-build"]!.steps!.map(s => s.run)).toEqual(expect.arrayContaining([
      "bun run lint", "bun run typecheck", "bun run validate ${IC_ARG:-}", "bun run build",
    ]));
    expect(jobs["record-pr"]!.if).toBe("github.event_name == 'pull_request'");
    expect(jobs["record-pr"]!.outputs).toEqual({
      records: "${{ steps.scope.outputs.records }}",
      tasks: "${{ steps.scope.outputs.tasks }}",
    });
    // !cancelled() overrides the implicit success() when record-pr is skipped on pushes and merge groups.
    expect(jobs["check-unit"]!.needs).toEqual(["record-pr", "push-scope"]);
    expect(jobs["check-e2e"]!.needs).toEqual(["record-pr", "push-scope"]);
    expect(jobs["check-rust"]!.needs).toEqual(["record-pr", "push-scope"]);
    expect(jobs.check!.needs).toEqual(["record-pr", "push-scope", "check-unit", "check-e2e", "check-rust"]);
    expect(jobs.infra!.needs).toEqual(["record-pr", "push-scope"]);
    const skipFastTrack = "${{ !cancelled() && github.event_name != 'merge_group' && needs.record-pr.outputs.records != 'true' && needs.record-pr.outputs.tasks != 'true' && needs.push-scope.outputs.records != 'true' && needs.push-scope.outputs.tasks != 'true' }}";
    expect(jobs["check-unit"]!.if).toBe(skipFastTrack);
    expect(jobs["check-e2e"]!.if).toBe(skipFastTrack);
    expect(jobs["check-rust"]!.if).toBe(skipFastTrack);
    expect(jobs.check!.if).toBe("${{ always() && !cancelled() && github.event_name != 'merge_group' && needs.record-pr.outputs.records != 'true' && needs.record-pr.outputs.tasks != 'true' && needs.push-scope.outputs.records != 'true' && needs.push-scope.outputs.tasks != 'true' }}");
    expect(jobs.infra!.if).toBe(skipFastTrack);
    // ADR 5098: a push to main that only adds records (a merge-train batch) or task proposals is classified, not re-checked.
    expect(jobs["push-scope"]!.if).toBe("github.event_name == 'push' && github.ref == 'refs/heads/main'");
    expect(jobs["push-scope"]!.outputs).toEqual({
      records: "${{ steps.scope.outputs.records }}",
      tasks: "${{ steps.scope.outputs.tasks }}",
    });
    expect(jobs["push-scope"]!.steps![1]).toEqual(jobs["record-pr"]!.steps![1]);
    expect(jobs["push-scope"]!.steps!.length).toBe(2);
    // The ruleset checklist names these jobs; keep the set stable.
    expect(Object.keys(jobs).sort()).toEqual(["check", "check-e2e", "check-rust", "check-unit", "ci-merge-group", "infra", "push-scope", "queue-build", "queue-rust", "queue-test", "record-pr"]);
    expect(on, "ci.yml has no manual trigger").not.toHaveProperty("workflow_dispatch");
    const checkUnit = (jobs["check-unit"]?.steps ?? []).map((s) => s.run ?? "").join("\n");
    for (const step of ["bun install --frozen-lockfile --ignore-scripts", "bun run lint", "bun run typecheck", "bun run validate", "bun run test"]) {
      expect(checkUnit, step).toContain(step);
    }
    const checkE2e = (jobs["check-e2e"]?.steps ?? []).map((s) => s.run ?? "").join("\n");
    for (const step of ["bun install --frozen-lockfile --ignore-scripts", "bunx playwright install --with-deps chromium", "bun run build", "scripts/e2e-build.sh", "bun run e2e"]) {
      expect(checkE2e, step).toContain(step);
    }
    const infra = JSON.stringify(jobs.infra);
    for (const s of ["tofu fmt -check", "infra/bootstrap", "infra/envs/prod", "-backend=false", "validate", '"1.13.11"']) expect(infra, s).toContain(s);
  });

  it("rejects a failed, cancelled, skipped or missing result in any queue job or check lane", () => {
    const jobs = parsed.get("ci.yml")!.jobs!;
    const gates = [
      [jobs["ci-merge-group"]!.steps![0]!, { BUILD_RESULT: "queue-build", TEST_RESULT: "queue-test", RUST_RESULT: "queue-rust" }],
      [jobs.check!.steps![0]!, { UNIT_RESULT: "check-unit", E2E_RESULT: "check-e2e", RUST_RESULT: "check-rust" }],
    ] as const;
    const results = ["success", "failure", "cancelled", "skipped", ""];
    for (const [gate, lanes] of gates) {
      expect(gate.env).toEqual(Object.fromEntries(Object.entries(lanes).map(([name, job]) => [name, `\${{ needs.${job}.result }}`])));
      const verdict = (env: Record<string, string>) => spawnSync("bash", ["-e", "-c", gate.run!], { env }).status;
      const good = Object.fromEntries(Object.keys(lanes).map((name) => [name, "success"]));
      expect(verdict(good)).toBe(0);
      for (const name of Object.keys(lanes)) for (const result of results.slice(1)) expect(verdict({ ...good, [name]: result }), `${name}=${result}`).toBe(1);
    }
  });

  it("the compiler is the same in CI and on the host", () => {
    const channel = /^channel = "([\d.]+)"$/m.exec(readFileSync(join(ROOT, "rust-api/rust-toolchain.toml"), "utf8"))![1]!;
    expect(readFileSync(join(ROOT, "scripts/package/rust-api.Dockerfile"), "utf8")).toContain(`FROM rust:${channel.replace(/\.0$/, "")}-bookworm@`);
  });

  it("site.yml: read-only build, separate publish job that runs no repo code (T-25)", () => {
    const wf = parsed.get("site.yml")!;
    const on = wf.on as Record<string, { branches?: string[] }>;
    expect(Object.keys(on).sort()).toEqual(["push", "schedule", "workflow_dispatch"]);
    expect(on.push!.branches).toEqual(["main"]);
    // Record pushes do not rebuild the site; the schedule and every other push do.
    expect((on.push as { "paths-ignore"?: string[] })["paths-ignore"]).toEqual([
      "graveyard/**",
      "reviews/**",
      "findings/**",
      "graph/**",
      "tasks/**",
      "leads/**",
      "decisions/**",
      "coverage/**",
    ]);
    expect(wf.on).toMatchObject({ schedule: [{ cron: "3,13,23,33,43,53 * * * *" }] });
    // Manual dispatch can target any branch, so both jobs refuse non-main refs.
    for (const id of ["build", "site-publish"]) {
      expect(wf.jobs![id]!.if, id).toBe("github.ref == 'refs/heads/main' && (github.event_name != 'schedule' || vars.SITE_SCHEDULE_ENABLED == 'true')");
    }
    const build = wf.jobs!.build!;
    expect(build.permissions).toEqual({ contents: "read" });
    const pub = wf.jobs!["site-publish"]!;
    expect(pub.needs).toBe("build");
    expect(pub.concurrency).toEqual({ group: "site-publish", "cancel-in-progress": false });
    const steps = pub.steps ?? [];
    for (const s of steps) {
      expect(s.uses?.startsWith("actions/checkout@") ?? false, "publish must not check out repo code").toBe(false);
      expect(s.uses?.startsWith("./") ?? false).toBe(false);
      expect(s.run ?? "", "publish must not run repo tooling").not.toMatch(/\b(bun|npm|npx|bunx|node|yarn|pnpm|make|bash \S+\.sh)\b/);
    }
    expect(steps.map((s) => s.uses?.split("@")[0])).toEqual(expect.arrayContaining(["actions/download-artifact", "actions/attest-build-provenance"]));
    const att = steps.find((s) => s.uses?.startsWith("actions/attest-build-provenance@"))!;
    expect(att.with?.["subject-path"]).toBe("site.tgz");
    const script = steps.map((s) => s.run ?? "").join("\n");
    for (const asset of ["site.tgz", "site.tgz.sigstore.json", "site-current.json", "site-current"]) expect(script).toContain(asset);
    for (const field of ['"sha"', '"run_id"', '"digest"']) expect(script).toContain(field);
    // Same commit with a new digest republishes; behind/diverged never does.
    expect(script).toContain('if [ "$prev" = "$GITHUB_SHA" ]');
    expect(script).toContain('if [ "$status" != "ahead" ]');
    expect(script).toContain('"$GITHUB_RUN_ID" -le "$prev_run"');
    expect(script).not.toContain("site-current.json --output previous.json --clobber || true");
    // Ruleset T1-protected-tags-site-current has maintainers as its only bypass (ADR 5091): the job changes release
    // assets only and never writes a git ref, so it does not depend on a bypass for GITHUB_TOKEN.
    expect(script).not.toMatch(/git\/refs|git push|gh api -X (PATCH|POST|DELETE)|--method (PATCH|POST|DELETE)/);
    expect(script).toMatch(/gh release create site-current[\s\S]*\|\| \{[^}]*exit 1; \}/);
  });

  it("site.yml: API snapshot is fresh, else the last good published one, else the build fails (ADR 5097)", async () => {
    const steps = parsed.get("site.yml")!.jobs!.build!.steps ?? [];
    const idx = (name: string) => steps.findIndex((s) => s.name === name);
    const download = steps[idx("download the published site (last good API snapshot)")]!;
    const resolveStep = steps[idx("resolve API snapshot (fresh, else last good, else fail)")]!;
    // The token step runs gh only, never repo code; the repo-code step gets no token.
    expect(download.run).toMatch(/gh release download site-current .*--pattern site-current\.json --pattern site\.tgz/);
    expect(download.run ?? "").not.toMatch(/\b(bun|npm|npx|bunx|node|yarn|pnpm|make|bash \S+\.sh)\b/);
    expect(download.env).toMatchObject({ GH_TOKEN: "${{ github.token }}" });
    expect(resolveStep.run).toContain("bun scripts/ops/site-snapshot-source.ts");
    expect(JSON.stringify(resolveStep.env)).not.toMatch(/token|secrets/i);
    expect(resolveStep.env).toMatchObject({ API_SNAPSHOT_URL: "${{ vars.API_SNAPSHOT_URL }}", SITE_ORIGIN_VAR: "${{ vars.SITE_ORIGIN }}", SITE_ALLOW_EMPTY_SNAPSHOT: "${{ vars.SITE_ALLOW_EMPTY_SNAPSHOT }}" });
    // Fail fast (before install), then build, then embed the snapshot used so the next build can fall back on it.
    expect(idx("download the published site (last good API snapshot)")).toBeLessThan(idx("resolve API snapshot (fresh, else last good, else fail)"));
    expect(idx("resolve API snapshot (fresh, else last good, else fail)")).toBeLessThan(idx("install"));
    expect(idx("build")).toBeLessThan(idx("embed the API snapshot this build used"));
    expect(idx("embed the API snapshot this build used")).toBeLessThan(idx("pack site.tgz"));
    const { EMBEDDED_SNAPSHOT } = await import("../ops/site-snapshot-source.ts");
    expect(steps[idx("embed the API snapshot this build used")]!.run).toContain(`site/dist/${EMBEDDED_SNAPSHOT}`);
    expect(raw.get("site.yml")).not.toContain("building with the empty API snapshot");
  });

  it("gates scheduled freshness checks with the site build while allowing manual checks on upstream main", () => {
    const monitor = parsed.get("site-freshness.yml")!;
    expect(Object.keys(monitor.on as Record<string, unknown>).sort()).toEqual(["schedule", "workflow_dispatch"]);
    const buildGate = parsed.get("site.yml")!.jobs!.build!.if;
    expect(monitor.jobs!["check-pages"]!.if).toBe(`github.repository == 'shrincsnet/shrincs.review' && ${buildGate}`);
  });

  it("site-deployer expectations match what site.yml produces", async () => {
    const h = await import("../../infra/lambdas/site-deployer/handler.ts");
    const a = await import("../../infra/lambdas/site-deployer/attestation.ts");
    const ingest = await import("../../infra/lambdas/webhook-ingest/main.ts");
    const script = (parsed.get("site.yml")!.jobs!["site-publish"]!.steps ?? []).map((s) => s.run ?? "").join("\n");
    for (const asset of [h.POINTER_ASSET, h.SITE_ASSET, h.BUNDLE_ASSET]) expect(script).toContain(asset);
    expect(h.MAIN_REF).toBe("refs/heads/main");
    expect(ingest.DEFAULT_SITE_WORKFLOW).toBe(".github/workflows/site.yml");
    // Assets are uploaded with GITHUB_TOKEN (gh reads GH_TOKEN = github.token), so the uploader is the Actions bot.
    expect(h.PUBLISH_UPLOADER).toBe("github-actions[bot]");
    expect(raw.get("site.yml")).toMatch(/GH_TOKEN: \$\{\{ github\.token \}\}/);
    // Every trigger site.yml has is one the attestation verifier accepts.
    const on = Object.keys(parsed.get("site.yml")!.on as Record<string, unknown>);
    for (const t of on) expect(a.ALLOWED_TRIGGERS, t).toContain(t);
  });
});

// ------------------------------------------------------------------ GitHub App manifests

interface Manifest {
  name: string;
  url: string;
  hook_attributes?: { url: string; active?: boolean };
  redirect_url?: string;
  callback_urls?: string[];
  public: boolean;
  default_permissions: Record<string, string>;
  default_events: string[];
  request_oauth_on_install: boolean;
  setup_on_update: boolean;
}

const manifest = (name: string) => JSON.parse(readFileSync(join(APPS_DIR, `${name}.json`), "utf8")) as Manifest;
const FORBIDDEN = ["administration", "organization_administration", "workflows", "secrets", "environments", "organization_secrets", "actions_variables", "organization_self_hosted_runners"];

/**
 * 03 §2.3 D, App 1 table, plus `merge_queues: read`: GitHub rejects a manifest that subscribes to `merge_group`
 * without it ("Default events are not supported by permissions: merge_group"), and the bot needs the event
 * (hygiene posts `shrincs-gate` on `merge_group.checks_requested`; merge-queue re-checks on `destroyed`). ADR 5090.
 */
const BOT_PERMISSIONS = { metadata: "read", contents: "write", checks: "write", pull_requests: "write", issues: "write", discussions: "write", actions: "read", members: "read", merge_queues: "read" };
/** 03 §2.3 D event list, minus installation/installation_repositories, which GitHub delivers to every App with a webhook. */
const BOT_EVENTS = ["pull_request", "pull_request_review", "pull_request_review_comment", "issues", "issue_comment", "discussion", "discussion_comment", "check_suite", "check_run", "workflow_run", "merge_group", "push"];
/**
 * Webhook event → the permissions, any one of which (at read or higher) lets an App subscribe to it, from
 * GitHub's "Webhook events and payloads" availability notes (ADR 5090). The manifest key for the "Merge queues"
 * permission is `merge_queues` (UNVERIFIED against the manifest docs; the registration screen confirms it).
 * An event missing from this map fails the test: add its permission here before subscribing to it.
 */
const EVENT_PERMISSIONS: Record<string, string[]> = {
  check_run: ["checks"],
  check_suite: ["checks"],
  discussion: ["discussions"],
  discussion_comment: ["discussions"],
  issue_comment: ["issues", "pull_requests"],
  issues: ["issues"],
  merge_group: ["merge_queues"],
  pull_request: ["pull_requests"],
  pull_request_review: ["pull_requests"],
  pull_request_review_comment: ["pull_requests"],
  push: ["contents"],
  workflow_run: ["actions"],
};

/** Events a manifest subscribes to that none of its permissions cover. */
function unsupportedEvents(m: Pick<Manifest, "default_permissions" | "default_events">): string[] {
  return m.default_events.filter((e) => {
    const need = EVENT_PERMISSIONS[e];
    return !need || !need.some((p) => m.default_permissions[p] === "read" || m.default_permissions[p] === "write");
  });
}

const ORCH_PERMISSIONS = { metadata: "read", contents: "write", pull_requests: "write", issues: "write", discussions: "write" };

const noWebhook = (m: Manifest) => m.hook_attributes === undefined || m.hook_attributes.active === false;

describe("GitHub App manifests (03 §2.3 D)", () => {
  const names = ["shrincs-review-login", "shrincs-review-bot", "shrincs-review-orchestrator", "shrincs-review-train", "shrincs-mirror-bot"];

  it("exist with the manifest fields and the right names", () => {
    for (const n of names) {
      const m = manifest(n);
      expect(m.name).toBe(n);
      expect(m.url).toMatch(/^https:\/\//);
      expect(typeof m.public).toBe("boolean");
      expect(m.request_oauth_on_install).toBe(false);
      expect(m.setup_on_update).toBe(false);
      expect(Array.isArray(m.default_events)).toBe(true);
    }
    expect(readdirSync(APPS_DIR).filter((f) => f.endsWith(".json")).sort()).toEqual(names.map((n) => `${n}.json`).sort());
  });

  it("no App has administration, workflows, secrets or environments", () => {
    for (const n of names) for (const p of FORBIDDEN) expect(manifest(n).default_permissions[p], `${n}: ${p}`).toBeUndefined();
  });

  it("App 0 login: no permissions, no events, no webhook, callback /auth/github/callback", () => {
    const m = manifest("shrincs-review-login");
    expect(m.default_permissions).toEqual({});
    expect(m.default_events).toEqual([]);
    expect(noWebhook(m)).toBe(true);
    expect(m.callback_urls).toEqual(["https://SITE_HOST/auth/github/callback"]);
  });

  it("App 1 bot: exactly the permission table and event list, webhook placeholder, no user authorization", () => {
    const m = manifest("shrincs-review-bot");
    expect(m.default_permissions).toEqual(BOT_PERMISSIONS);
    expect([...m.default_events].sort()).toEqual([...BOT_EVENTS].sort());
    // Shipped inactive with a placeholder: the function URL exists only after the first apply (runbook step 5.4).
    expect(m.hook_attributes).toEqual({ url: "https://example.invalid/", active: false });
    expect(m.callback_urls ?? []).toEqual([]);
    expect(m.public).toBe(false);
  });

  it("every default event is covered by a permission the App holds (GitHub rejects the manifest otherwise)", () => {
    for (const n of names) expect(unsupportedEvents(manifest(n)), n).toEqual([]);
    const bot = manifest("shrincs-review-bot");
    expect(bot.default_events).toContain("merge_group");
    expect(bot.default_permissions.merge_queues).toBe("read");
  });

  it("the event check rejects the manifest GitHub rejected (merge_group without merge_queues)", () => {
    const bot = manifest("shrincs-review-bot");
    const without = Object.fromEntries(Object.entries(bot.default_permissions).filter(([k]) => k !== "merge_queues"));
    expect(unsupportedEvents({ default_permissions: without, default_events: bot.default_events })).toEqual(["merge_group"]);
    expect(unsupportedEvents({ default_permissions: { metadata: "read" }, default_events: ["star"] })).toEqual(["star"]);
    expect(unsupportedEvents({ default_permissions: { pull_requests: "read" }, default_events: ["issue_comment"] })).toEqual([]);
  });

  it("the README permission table lists merge queues for the bot", () => {
    const row = readFileSync(join(APPS_DIR, "README.md"), "utf8").split("\n").find((l) => l.startsWith("| `shrincs-review-bot.json`")) ?? "";
    expect(row).toMatch(/merge queues R/);
  });

  it("App 2 orchestrator: its permission list, no workflows, no webhook, no events", () => {
    const m = manifest("shrincs-review-orchestrator");
    expect(m.default_permissions).toEqual(ORCH_PERMISSIONS);
    expect(m.default_events).toEqual([]);
    expect(noWebhook(m)).toBe(true);
    expect(m.callback_urls ?? []).toEqual([]);
    expect(m.public).toBe(false);
  });
});

describe("App: merge train (ADR 5098)", () => {
  it("has exactly what broker-train can mint: contents and pull requests write, checks and merge queues read; no webhook", () => {
    const m = manifest("shrincs-review-train");
    expect(m.default_permissions).toEqual({ metadata: "read", contents: "write", pull_requests: "write", checks: "read", merge_queues: "read" });
    expect(m.default_events).toEqual([]);
    expect(m.hook_attributes).toBeUndefined();
    expect(m.callback_urls ?? []).toEqual([]);
    expect(m.public).toBe(false);
  });
});

describe("ci.yml: record PR routing", () => {
  const jobs = parsed.get("ci.yml")!.jobs!;
  const steps = jobs["record-pr"]!.steps!;

  it.each(["record-pr", "check-unit", "queue-build"])("%s validates with the implementer context index", (job) => {
    const runs = jobs[job]!.steps!.map(s => s.run ?? "");
    const context = runs.findIndex(run => run.includes("https://shrincs.review/api/v1/implementer/context-index"));
    expect(runs[context]).toContain("IC_ARG=--implementer-context=$RUNNER_TEMP/implementer-context.json");
    expect(runs.indexOf("bun run validate ${IC_ARG:-}")).toBeGreaterThan(context);
  });

  it("runs the workflow's classifier against real merge trees, including mixed and non-regular additions", () => {
    expect(steps[0]!.with?.["fetch-depth"]).toBe(2);
    expect(steps.find(s => s.name === "validate")?.if).toBe("steps.scope.outputs.records == 'true' || steps.scope.outputs.tasks == 'true'");
    expect(steps.find(s => s.name === "graph consistency")?.if).toBe("steps.scope.outputs.graph == 'true' && steps.scope.outputs.tasks != 'true'");
    expect(steps.find(s => s.name === "task proposal invariants")?.if).toBe("steps.scope.outputs.tasks == 'true'");
    const script = steps.find(s => s.id === "scope")!.run!;
    const cwd = mkdtempSync(join(tmpdir(), "record-pr-"));
    const output = join(cwd, "output");
    // Keep Git hooks' GIT_DIR and GIT_INDEX_FILE out of the temporary repository.
    const env = { PATH: process.env.PATH, RUNNER_TEMP: cwd, GITHUB_OUTPUT: output, GIT_CONFIG_GLOBAL: "/dev/null" };
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=CI", "-c", "user.email=ci@example.org", ...args], { cwd, env, encoding: "utf8" }).trim();
    function route(group?: { base: string; head: string }, push?: { before: string; after: string; ref?: string }) {
      writeFileSync(output, "");
      execFileSync("bash", ["-eo", "pipefail", "-c", script], { cwd, stdio: "pipe", env: {
        ...env, GITHUB_EVENT_NAME: push ? "push" : group ? "merge_group" : "pull_request",
        GROUP_BASE: group?.base, GROUP_HEAD: group?.head,
        ...(push ? { PUSH_BEFORE: push.before, PUSH_AFTER: push.after, GITHUB_REF: push.ref ?? "refs/heads/main" } : {}),
      } });
      return readFileSync(output, "utf8");
    }
    try {
      git("init", "-q");
      expect(route(), "missing merge parents").toBe("");
      const empty = git("hash-object", "-w", "--stdin");
      const existing = "reviews/REV-000001.md";
      const review = "reviews/REV-000002.md";
      const graph = "graph/code/COD-net-node.md";
      writeFileSync(join(cwd, "original"), "original review");
      const original = git("hash-object", "-w", "original");
      git("update-index", "--add", "--cacheinfo", `100644,${original},${existing}`);
      const base = git("commit-tree", git("write-tree"), "-m", "base");
      function classify(additions: string[], mode = "100644", removeExisting = false, blob = original) {
        git("read-tree", base);
        if (removeExisting) git("update-index", "--force-remove", existing);
        for (const path of additions) git("update-index", "--add", "--cacheinfo", `${mode},${blob},${path}`);
        const tree = git("write-tree");
        const head = git("commit-tree", tree, "-p", base, "-m", "head");
        git("update-ref", "HEAD", git("commit-tree", tree, "-p", base, "-p", head, "-m", "merge"));
        return route();
      }
      expect(classify([review, "findings/coverage/COV-LSE-000123.md", "findings/FND-000123/finding.md"])).toBe("graph=false\nrecords=true\n");
      expect(classify([graph, review])).toBe("graph=true\nrecords=true\n");
      const graveyard = "graveyard/GRV-000123.md";
      expect(classify([graveyard])).toBe("graph=false\nrecords=true\n");
      const head = git("rev-parse", "HEAD");
      expect(route({ base, head })).toBe("graph=false\nrecords=true\n");
      expect(route({ base: "bad", head })).toBe("");
      expect(route({ base: "f".repeat(40), head })).toBe("");
      expect(route({ base, head: base })).toBe("");
      expect(route({ base: head, head })).toBe("");
      // A last-entry-only diff would miss platform code earlier in the group.
      classify(["site/src/page.ts"]);
      const earlier = git("rev-parse", "HEAD");
      git("update-index", "--add", "--cacheinfo", `100644,${original},${graveyard}`);
      const mixed = git("commit-tree", git("write-tree"), "-p", earlier, "-m", "record");
      git("update-ref", "HEAD", mixed);
      expect(route({ base: earlier, head: mixed })).toBe("graph=false\nrecords=true\n");
      expect(route({ base, head: mixed })).toBe("");
      expect(route({ base: head, head: mixed }), "unrelated base").toBe("");
      // Evidence beside a finding is a record addition in a merge group only; a PR that adds it runs the full suite.
      const evidence = ["findings/FND-000123/finding.md", "findings/FND-000123/evidence/check.py", "findings/FND-000123/evidence/out/run-1.txt"];
      expect(classify(evidence), "evidence in a PR").toBe("");
      const withEvidence = git("rev-parse", "HEAD");
      expect(route({ base, head: withEvidence }), "evidence in a merge group").toBe("graph=false\nrecords=true\n");
      for (const [path, mode] of [
        ["findings/FND-000123/evidence/run.sh", "100755"], ["findings/FND-000123/evidence/link", "120000"],
        ["findings/FND-000123/evidence/a b.txt", "100644"], ["findings/FND-000123/evidence/x.txt\n", "100644"],
        ["findings/FND-000123/notes.md", "100644"], ["findings/evidence/x.txt", "100644"], ["findings/FND-12/evidence/x.txt", "100644"],
      ] as const) {
        classify([path], mode);
        expect(route({ base, head: git("rev-parse", "HEAD") }), JSON.stringify(path)).toBe("");
      }
      // A push to main (a merge-train batch, ADR 5098) is judged as a merge group over before..after.
      git("update-ref", "HEAD", withEvidence);
      expect(route(undefined, { before: base, after: withEvidence }), "train push").toBe("graph=false\nrecords=true\n");
      expect(route(undefined, { before: base, after: withEvidence, ref: "refs/heads/build/x" }), "other branch").toBe("");
      expect(route(undefined, { before: "0".repeat(40), after: withEvidence }), "new branch").toBe("");
      expect(route(undefined, { before: base, after: base }), "empty push").toBe("");
      expect(route(undefined, { before: "f".repeat(40), after: withEvidence }), "unknown before").toBe("");
      git("update-ref", "HEAD", base);
      expect(route(undefined, { before: base, after: withEvidence }), "HEAD is not after").toBe("");
      classify(["site/src/page.ts"]);
      expect(route(undefined, { before: base, after: git("rev-parse", "HEAD") }), "platform push").toBe("");
      expect(classify([])).toBe("");
      expect(classify([existing], "100644", false, empty), "edit").toBe("");
      expect(classify([], "100644", true), "deletion").toBe("");
      expect(classify([review], "100644", true), "rename").toBe("");
      expect(classify([existing], "100755"), "mode change").toBe("");
      for (const mode of ["100755", "120000"]) expect(classify([graph], mode)).toBe("");
      for (const path of ["site/src/page.ts", "protocol/README.md", "reviews/REV-000003.md\n", "findings/FND-000123/evidence/results.md"]) {
        expect(classify([graph, path]), path).toBe("");
      }
      // Task proposals (regular 100644 additions or updates to tasks/TASK-<6+ digits>.md, optionally alongside record additions)
      // classify as tasks=true (never records=true, keeping ADR 5098 train scope distinct), while executable/short/mixed-code fail.
      expect(classify(["tasks/TASK-038015.md"])).toBe("graph=false\ntasks=true\n");
      expect(classify(["tasks/TASK-038015.md", review, graph])).toBe("graph=true\ntasks=true\n");
      expect(classify(["tasks/TASK-12.md"])).toBe("");
      expect(classify(["tasks/TASK-038015.md"], "100755")).toBe("");
      expect(classify(["tasks/TASK-038015.md", "site/src/page.ts"])).toBe("");
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});
