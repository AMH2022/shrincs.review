// infra/host/src: SigV4 against AWS's published vectors, proxy selection, secrets env file, S3 put headers,
// snapshot (VACUUM INTO + zstd) and data export upload ordering, all with a fake transport.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { zstdDecompressSync } from "node:zlib";
import { writeFileSync } from "node:fs";
import * as Cause from "effect/Cause";
import { afterAll, describe, expect, it } from "vitest";
import { bypassProxy, getCredentials, proxyFor, s3ObjectUrl, s3Put, type Fetch } from "../../infra/host/src/aws.ts";
import { parseEnvFile, parseSecretArns, renderSecretsEnv } from "../../infra/host/src/envfile.ts";
import { cleanSnapshotTmp, exportAndUpload, fetchSecrets, makeSnapshot, makeSnapshotFile, planUploads, retainUntil, secretsBackoffMs, snapshot, snapshotKey } from "../../infra/host/src/hostctl.ts";
import { sign, signingKey } from "../../infra/host/src/sigv4.ts";

const tmp = mkdtempSync(join(tmpdir(), "host-aws-test-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const EXAMPLE = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const VECTOR_DATE = new Date("2015-08-30T12:36:00Z");

describe("SigV4", () => {
  it("derives the documented signing key", () => {
    expect(signingKey(EXAMPLE.secretAccessKey, "20150830", "us-east-1", "iam").toString("hex")).toBe("c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9");
  });
  it("matches the IAM ListUsers example from the AWS documentation", () => {
    const h = sign({
      method: "GET", url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
      headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" }, region: "us-east-1", service: "iam", credentials: EXAMPLE, date: VECTOR_DATE,
    });
    expect(h.authorization).toBe("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7");
  });
  it("matches the get-vanilla test-suite vector", () => {
    const h = sign({ method: "GET", url: "https://example.amazonaws.com/", headers: {}, region: "us-east-1", service: "service", credentials: EXAMPLE, date: VECTOR_DATE });
    expect(h.authorization).toBe("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
  });
});

describe("proxy selection", () => {
  const env = { HTTPS_PROXY: "http://10.42.1.10:3128", NO_PROXY: "169.254.169.254,localhost,.s3.us-east-1.amazonaws.com,s3.us-east-1.amazonaws.com" };
  it("sends Secrets Manager through the proxy and S3/IMDS direct", () => {
    expect(proxyFor("https://secretsmanager.us-east-1.amazonaws.com/", env)).toBe("http://10.42.1.10:3128");
    expect(proxyFor("https://b.s3.us-east-1.amazonaws.com/k", env)).toBeUndefined();
    expect(proxyFor("http://169.254.169.254/latest/api/token", env)).toBeUndefined();
    expect(bypassProxy("evil-s3.us-east-1.amazonaws.com", ".s3.us-east-1.amazonaws.com")).toBe(false);
  });
  it("builds virtual-hosted S3 URLs and rejects bad input", () => {
    expect(s3ObjectUrl("my-bucket", "us-east-1", "data/api/a b.json")).toBe("https://my-bucket.s3.us-east-1.amazonaws.com/data/api/a%20b.json");
    expect(() => s3ObjectUrl("Bad_Bucket", "us-east-1", "k")).toThrow();
    expect(() => s3ObjectUrl("bucket", "us-east-1", "../k")).toThrow();
  });
});

describe("env files", () => {
  it("parses api.env and SECRET_ARNS", () => {
    expect(parseEnvFile("# c\nA=1\n\nB_C=x=y\n")).toEqual({ A: "1", B_C: "x=y" });
    expect(() => parseEnvFile("lower=1")).toThrow();
    const arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:shrincs/internal-hmac-AbCdEf";
    expect(parseSecretArns(`INTERNAL_HMAC_KEY=${arn}`)).toEqual([["INTERNAL_HMAC_KEY", arn]]);
    expect(() => parseSecretArns("X=not-an-arn")).toThrow();
    expect(() => parseSecretArns(`X=${arn},X=${arn}`)).toThrow(/duplicate/);
  });
  it("refuses secret values that would need quoting", () => {
    expect(renderSecretsEnv([["K", "abc123+/="]])).toContain("K=abc123+/=\n");
    expect(() => renderSecretsEnv([["K", "a\nB=1"]])).toThrow();
    expect(() => renderSecretsEnv([["K", "a b"]])).toThrow();
    expect(() => renderSecretsEnv([["K", "$(x)"]])).toThrow();
  });
});

interface Call { url: string; method: string; headers: Record<string, string>; body?: Uint8Array | string; proxy?: string }
function fakeAws(secrets: Record<string, string> = {}): { f: Fetch; calls: Call[] } {
  const calls: Call[] = [];
  const f: Fetch = async (url, init) => {
    calls.push({ url, ...init });
    const ok = (s: string) => ({ status: 200, text: async () => s });
    if (url.endsWith("/latest/api/token")) return ok("tok");
    if (url.endsWith("/security-credentials/")) return ok("shrincs-web\n");
    if (url.includes("/security-credentials/shrincs-web")) return ok(JSON.stringify({ AccessKeyId: "ASIAX", SecretAccessKey: "sk", Token: "st", Expiration: "2030-01-01T00:00:00Z" }));
    if (url.startsWith("https://secretsmanager.")) {
      const id = (JSON.parse(String(init.body)) as { SecretId: string }).SecretId;
      return id in secrets ? ok(JSON.stringify({ SecretString: secrets[id] })) : { status: 400, text: async () => "{}" };
    }
    if (url.includes(".s3.")) return ok("");
    return { status: 404, text: async () => "" };
  };
  return { f, calls };
}

describe("hostctl", () => {
  const arn = (n: string) => `arn:aws:secretsmanager:us-east-1:123456789012:secret:shrincs/${n}-AbCdEf`;

  it("gets instance-role credentials with IMDSv2", async () => {
    const { f, calls } = fakeAws();
    const c = await getCredentials(f, {});
    expect(c).toMatchObject({ accessKeyId: "ASIAX", sessionToken: "st" });
    expect(calls[0]).toMatchObject({ method: "PUT" });
    expect(calls[1]?.headers["x-aws-ec2-metadata-token"]).toBe("tok");
  });

  it("fetches secrets into a 0600 env file and refuses non-tmpfs paths", async () => {
    const names = ["GITHUB_CLIENT_SECRET", "INTERNAL_HMAC_KEY", "ADDRESS_HASH_KEY", "BOT_REQUEST_KEY"];
    const { f, calls } = fakeAws(Object.fromEntries(names.map((n) => [arn(n), `${n.toLowerCase()}-value`])));
    const env = { AWS_REGION: "us-east-1", SECRET_ARNS: names.map((n) => `${n}=${arn(n)}`).join(",") };
    await expect(fetchSecrets(env, f, join(tmp, "s.env"))).rejects.toThrow(/tmpfs/);
    const out = join(tmp, "secrets", "api-secrets.env");
    await fetchSecrets({ ...env, SHRINCS_ALLOW_DISK_SECRETS: "1" }, f, out);
    const text = readFileSync(out, "utf8");
    expect(text).toContain("INTERNAL_HMAC_KEY=internal_hmac_key-value\n");
    expect(calls.filter((c) => c.url.startsWith("https://secretsmanager.")).every((c) => c.headers["x-amz-target"] === "secretsmanager.GetSecretValue" && c.headers.authorization?.includes("/secretsmanager/aws4_request"))).toBe(true);
    await expect(fetchSecrets({ ...env, SECRET_ARNS: `INTERNAL_HMAC_KEY=${arn("INTERNAL_HMAC_KEY")}` }, f, out)).rejects.toThrow(/lacks/);
  });

  it("retries fetch-secrets before the next event-loop turn after sleep resolves", async () => {
    const names = ["GITHUB_CLIENT_SECRET", "INTERNAL_HMAC_KEY", "ADDRESS_HASH_KEY", "BOT_REQUEST_KEY"];
    const env = { AWS_REGION: "us-east-1", SECRET_ARNS: names.map((n) => `${n}=${arn(n)}`).join(","), SHRINCS_ALLOW_DISK_SECRETS: "1", SECRETS_FETCH_ATTEMPTS: "2" };
    const events: string[] = [];
    const dead: Fetch = async () => { events.push("fetch"); throw new Error("proxy down"); };
    await expect(fetchSecrets(env, dead, join(tmp, "order.env"), async () => {
      events.push("sleep");
      setImmediate(() => events.push("next turn"));
    }, () => events.push("log"))).rejects.toThrow("fetch-secrets failed after 2 attempts: proxy down");
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(events).toEqual(["fetch", "log", "sleep", "fetch", "next turn"]);
  });

  it("retries fetch-secrets with backoff while the proxy is not up, then gives up loudly", async () => {
    const names = ["GITHUB_CLIENT_SECRET", "INTERNAL_HMAC_KEY", "ADDRESS_HASH_KEY", "BOT_REQUEST_KEY"];
    const { f, calls } = fakeAws(Object.fromEntries(names.map((n) => [arn(n), "v"])));
    let down = 2;
    const flaky: Fetch = async (url, init) => {
      if (url.startsWith("https://secretsmanager.") && String(init.body).includes(arn(names[1]!)) && down-- > 0) throw new Error("connect ECONNREFUSED proxy");
      return f(url, init);
    };
    const waits: number[] = [];
    const env = { AWS_REGION: "us-east-1", SECRET_ARNS: names.map((n) => `${n}=${arn(n)}`).join(","), SHRINCS_ALLOW_DISK_SECRETS: "1" };
    await fetchSecrets(env, flaky, join(tmp, "retry", "s.env"), async (ms) => { waits.push(ms); }, () => {});
    expect(waits).toEqual([2000, 4000]);
    expect(calls.filter((c) => c.url.endsWith("/latest/api/token"))).toHaveLength(3);
    expect(calls.filter((c) => String(c.body).includes(arn(names[0]!)))).toHaveLength(3);
    expect(secretsBackoffMs(10)).toBe(30_000);
    let attempts = 0;
    const dead: Fetch = async () => { throw new Error(`proxy down ${++attempts}`); };
    waits.length = 0;
    const logs: string[] = [];
    const out = join(tmp, "retry", "s2.env");
    await expect(fetchSecrets({ ...env, SECRETS_FETCH_ATTEMPTS: "7" }, dead, out, async (ms) => { waits.push(ms); }, (s) => logs.push(s)))
      .rejects.toThrow("fetch-secrets failed after 7 attempts: proxy down 7");
    expect(waits).toEqual([2000, 4000, 8000, 16000, 30000, 30000]);
    expect(logs).toEqual(waits.map((ms, i) => `hostctl: fetch-secrets attempt ${i + 1}/7 failed (proxy down ${i + 1}); retrying in ${ms / 1000}s`));
    const stopped = new Error("sleep stopped");
    await expect(fetchSecrets(env, dead, out, async () => { throw stopped; }, () => {})).rejects.toBe(stopped);
    expect(attempts).toBe(8);
    const done = Cause.Done();
    await expect(fetchSecrets(env, dead, out, async () => { throw done; }, () => {})).rejects.toBe(done);
    await expect(fetchSecrets(env, dead, out, async () => { throw stopped; }, () => { throw done; })).rejects.toBe(done);
    expect(attempts).toBe(10);
  });

  it("S3 puts carry Content-MD5, the signed payload hash and Object Lock headers", async () => {
    const { f, calls } = fakeAws();
    const body = Buffer.from("hello");
    await s3Put({ fetch: f, region: "us-east-1", credentials: { accessKeyId: "A", secretAccessKey: "S" } }, "bkt", "backups/web-snapshots/x.zst", body, {
      lock: { mode: "GOVERNANCE", retainUntil: new Date("2027-01-10T00:00:00Z") }, ifNoneMatch: true,
    });
    const h = calls[0]!.headers;
    expect(h["content-md5"]).toBe("XUFAKrxLKna5cZ2REBfFkg==");
    expect(h["x-amz-content-sha256"]).toBe("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    expect(h["x-amz-object-lock-mode"]).toBe("GOVERNANCE");
    expect(h["x-amz-object-lock-retain-until-date"]).toBe("2027-01-10T00:00:00Z");
    expect(h["if-none-match"]).toBe("*");
    expect(h.authorization).toMatch(/SignedHeaders=[^,]*x-amz-object-lock-mode/);
  });

  it("snapshots with VACUUM INTO + zstd and a 30-day Governance lock", async () => {
    const dataDir = join(tmp, "data");
    mkdirSync(dataDir, { recursive: true });
    const dbPath = join(dataDir, "api.sqlite");
    const db = new DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('a'), ('b');");
    const { f, calls } = fakeAws();
    const now = new Date("2026-12-10T14:15:00Z");
    const url = await snapshot({ AWS_REGION: "us-east-1", DB_PATH: dbPath, BACKUP_BUCKET: "shrincs-review-backups-123" }, f, now);
    db.close();
    expect(url).toBe(`s3://shrincs-review-backups-123/${snapshotKey(now)}`);
    expect(snapshotKey(now)).toBe("backups/web-snapshots/2026/12/10/api-20261210T141500Z.sqlite.zst");
    const put = calls.find((c) => c.method === "PUT" && c.url.includes(".s3."))!;
    expect(put.headers["x-amz-object-lock-retain-until-date"]).toBe(retainUntil(now, 30).toISOString().replace(/\.\d{3}Z$/, "Z"));
    expect(retainUntil(now, 30).getTime() - now.getTime()).toBeGreaterThan(30 * 86_400_000);
    const restored = join(tmp, "restored.sqlite");
    writeFileSync(restored, zstdDecompressSync(Buffer.from(put.body as Uint8Array)));
    const r = new DatabaseSync(restored, { readOnly: true });
    expect(r.prepare("SELECT COUNT(*) AS n FROM t").get()).toEqual({ n: 2 });
    r.close();
    expect(readdirSync(join(dataDir, "tmp"))).toEqual([]);
  });

  it("sweeps leftover snapshot files before running and cleans up scratch files when snapshot creation fails", async () => {
    const dataDir = join(tmp, "cleanup-data");
    const tmpDir = join(dataDir, "tmp");
    mkdirSync(tmpDir, { recursive: true });
    for (const stale of ["snapshot-1000.sqlite", "snapshot-1000.sqlite-journal", "snapshot-1001.sqlite-wal", "snapshot-1001.sqlite-shm", "snapshot-1002.sqlite.zst"]) {
      writeFileSync(join(tmpDir, stale), "leftover");
    }
    writeFileSync(join(tmpDir, "keep.txt"), "unrelated");

    const badDb = join(dataDir, "corrupt.sqlite");
    writeFileSync(badDb, "not-a-sqlite-db");
    const scratch = join(tmpDir, "snapshot-2000.sqlite");
    writeFileSync(scratch, "partial");
    writeFileSync(`${scratch}-journal`, "partial-journal");
    await expect(makeSnapshot(badDb, scratch)).rejects.toThrow();
    expect(existsSync(scratch)).toBe(false);
    expect(existsSync(`${scratch}-journal`)).toBe(false);

    const dbPath = join(dataDir, "api.sqlite");
    const db = new DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL; CREATE TABLE items (id INTEGER PRIMARY KEY); INSERT INTO items VALUES (1);");
    const { f } = fakeAws();
    await snapshot({ AWS_REGION: "us-east-1", DB_PATH: dbPath, BACKUP_BUCKET: "shrincs-review-backups-123" }, f, new Date("2026-12-15T13:15:00Z"));
    db.close();
    expect(readdirSync(tmpDir)).toEqual(["keep.txt"]);
    expect(cleanSnapshotTmp(join(dataDir, "missing-tmp"))).toBe(0);
  });

  it("streams zstd compression to disk and streams snapshot PUT upload without buffering in memory", async () => {
    const dataDir = join(tmp, "stream-data");
    mkdirSync(dataDir, { recursive: true });
    const dbPath = join(dataDir, "api.sqlite");
    const db = new DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL; CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);");
    const ins = db.prepare("INSERT INTO items (body) VALUES (?)");
    for (let i = 0; i < 200; i++) ins.run(`row-${i}-payload`);

    const scratch = join(dataDir, "tmp", "snapshot-direct.sqlite");
    const compressed = await makeSnapshotFile(dbPath, scratch);
    expect(existsSync(scratch)).toBe(false); // uncompressed copy removed immediately after streaming compression
    expect(existsSync(compressed.zstPath)).toBe(true);
    expect(compressed.bytes).toBeGreaterThan(0);
    expect(compressed.md5Base64).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(compressed.sha256Hex).toMatch(/^[0-9a-f]{64}$/);
    rmSync(compressed.zstPath, { force: true });

    const { f } = fakeAws();
    let streamedUrl = "";
    let streamedHeaders: Record<string, string> = {};
    const streamedChunks: Uint8Array[] = [];
    const transport: typeof fetch = async (input, init) => {
      streamedUrl = String(input);
      streamedHeaders = (init?.headers ?? {}) as Record<string, string>;
      const body = init?.body as ReadableStream<Uint8Array> | undefined;
      if (!body) throw new Error("streamed upload sent no request body");
      const reader = body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) streamedChunks.push(value);
      }
      return new Response("", { status: 200 });
    };

    const now = new Date("2026-12-17T13:30:00Z");
    const url = await snapshot(
      { AWS_REGION: "us-east-1", DB_PATH: dbPath, BACKUP_BUCKET: "shrincs-review-backups-123" },
      f,
      now,
      { streamUpload: true, transport },
    );
    db.close();

    expect(url).toBe(`s3://shrincs-review-backups-123/${snapshotKey(now)}`);
    expect(streamedUrl).toContain(snapshotKey(now));
    const body = Buffer.concat(streamedChunks);
    expect(Number(streamedHeaders["content-length"])).toBe(body.length);
    expect(streamedHeaders["content-md5"]).toBe(createHash("md5").update(body).digest("base64"));
    expect(streamedHeaders["x-amz-content-sha256"]).toBe(createHash("sha256").update(body).digest("hex"));
    expect(streamedHeaders["x-amz-object-lock-mode"]).toBe("GOVERNANCE");
    expect(streamedHeaders["if-none-match"]).toBe("*");

    const restored = join(tmp, "restored-stream.sqlite");
    writeFileSync(restored, zstdDecompressSync(body));
    const r = new DatabaseSync(restored, { readOnly: true });
    expect(r.prepare("SELECT COUNT(*) AS n FROM items").get()).toEqual({ n: 200 });
    r.close();
    expect(readdirSync(join(dataDir, "tmp"))).toEqual([]);
  });

  /** What `shrincs-api ctl export` leaves: content-addressed files and the manifest that names them. `status` is new every time. */
  const writing = (kinds: string[]) => {
    let n = 0;
    return (_env: unknown, dir: string) => {
      n++;
      mkdirSync(join(dir, "api"), { recursive: true });
      const files = kinds.map((kind) => {
        const text = JSON.stringify(kind === "status" ? { kind, n } : { kind }), sha256 = createHash("sha256").update(text).digest("hex"), path = `api/${kind}-${sha256}.json`;
        writeFileSync(join(dir, path), text);
        return { kind, path, sha256, bytes: text.length };
      });
      writeFileSync(join(dir, "api-manifest.json"), JSON.stringify({ schema: "shrincs-api-manifest/1", files }));
    };
  };

  it("checkpoints each successful segment before the next PUT and stops before publishing on failure", async () => {
    const env = { AWS_REGION: "us-east-1", SITE_BUCKET: "shrincs-review-site-123", EXPORT_DIR: join(tmp, "partial") };
    const { f } = fakeAws();
    const failed = new Error("segment failed");
    const puts: string[] = [];
    const state = () => JSON.parse(readFileSync(join(env.EXPORT_DIR, ".uploaded.json"), "utf8")) as string[];
    const failSecond: Fetch = async (url, init) => {
      if (url.includes(".s3.")) {
        puts.push(new URL(url).pathname.slice("/data/".length));
        if (puts.length === 2) {
          expect(state()).toEqual([puts[0]]);
          throw failed;
        }
      }
      return f(url, init);
    };
    await expect(exportAndUpload(env, failSecond, writing(["audit", "ledger", "status"]))).rejects.toBe(failed);
    const manifest = JSON.parse(readFileSync(join(env.EXPORT_DIR, "api-manifest.json"), "utf8")) as { files: { path: string }[] };
    expect(puts).toEqual(manifest.files.slice(0, 2).map((file) => file.path));
    expect(state()).toEqual([puts[0]]);
  });

  it("uploads what the API wrote, segments before the manifest and once each, and keeps only what the manifest names", async () => {
    expect(planUploads([{ path: "api/a.json" }, { path: "api/b.json" }], new Set(["api/a.json"])).map((x) => x.path)).toEqual(["api/b.json"]);
    const env = { AWS_REGION: "us-east-1", SITE_BUCKET: "shrincs-review-site-123", EXPORT_DIR: join(tmp, "export") };
    const write = writing(["audit", "follow-ups", "status"]);
    const { f, calls } = fakeAws();
    expect((await exportAndUpload(env, f, write)).uploaded).toBe(3);
    const puts = calls.filter((c) => c.method === "PUT" && c.url.includes(".s3.")).map((c) => new URL(c.url).pathname);
    expect(puts.length).toBe(4);
    expect(puts.at(-1)).toBe("/data/api-manifest.json");
    expect(puts.slice(0, -1).every((p) => p.startsWith("/data/api/"))).toBe(true);
    const { f: f2, calls: calls2 } = fakeAws();
    // Only segments whose content changed (status carries a timestamp) are uploaded again.
    expect((await exportAndUpload(env, f2, write)).uploaded).toBe(1);
    expect(calls2.filter((c) => c.method === "PUT" && c.url.includes(".s3.")).at(-1)!.url).toContain("/data/api-manifest.json");
    expect(readdirSync(join(env.EXPORT_DIR, "api")).length).toBe(3);
  });

  it("uploads nothing when the API could not write the export, or when the manifest names another kind of file", async () => {
    const env = { AWS_REGION: "us-east-1", SITE_BUCKET: "shrincs-review-site-123", EXPORT_DIR: join(tmp, "bad-export") };
    const { f, calls } = fakeAws();
    await expect(exportAndUpload(env, f, () => { throw new Error("ctl export failed"); })).rejects.toThrow("ctl export failed");
    for (const files of [[], [{ path: "../../etc/passwd" }], [{ path: "api/../x.json" }]]) {
      await expect(exportAndUpload(env, f, (_env, dir) => { mkdirSync(dir, { recursive: true }); writeFileSync(join(dir, "api-manifest.json"), JSON.stringify({ files })); })).rejects.toThrow(/unexpected files/);
    }
    expect(calls).toEqual([]);
  });
});
