// Lambda entrypoint for `dispatcher` (Node 22, ESM; SQS, reserved concurrency 1). Ports are mapped onto the shared
// adapters in infra/lambdas/lib; GitHub uses an installation token from `broker-dispatcher` (contents:read).
import type { ReadableStream as WebReadableStream } from "node:stream/web";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import { DynamoTable } from "../lib/aws/dynamodb.ts";
import { Ec2Compute } from "../lib/aws/ec2.ts";
import { LambdaInvoker } from "../lib/aws/lambda.ts";
import { S3ObjectStore, type S3ObjectStoreEffect } from "../lib/aws/s3.ts";
import { CachedSecretStore } from "../lib/aws/secrets.ts";
import { SqsQueue } from "../lib/aws/sqs.ts";
import { BrokerTokenSource } from "../lib/broker-client.ts";
import { DEFAULT_REPO, intEnv, makeLogger, readEnv, type Logger } from "../lib/env.ts";
import { GitHubClient } from "../lib/github.ts";
import { runHttpClient } from "../lib/http-attempt.ts";
import type { Compute, FetchLike, FunctionInvoker, Queue, ReadableObjectStore, ScannableTable, SecretStore, StreamingObjectStore, TokenSource } from "../lib/ports.ts";
import { TaskApiClient } from "../lib/task-api.ts";
import { makeHandler, type SqsEvent } from "./handler.ts";
import { DynamoJobsTable } from "./jobs-table.ts";
import type { DispatcherConfig, DispatcherDeps, QuotaConsumeRequest, RunInstancesRequest } from "./ports.ts";

export const REQUIRED_ENV = [
  "AWS_REGION",
  "CONTENT_REPO",
  "TASK_API_BASE",
  "INTERNAL_HMAC_SECRET_ARN",
  "BROKER_FUNCTION_NAME", // broker-dispatcher (contents:read)
  "COLLECTOR_FUNCTION_NAME",
  "JOBS_TABLE",
  "JOB_QUEUE_URL",
  "STAGING_BUCKET",
  "LAUNCH_TEMPLATES", // JSON {job_type: launch-template-id}
  "RUNNER_SUBNETS", // comma-separated
  "RUNNER_SECURITY_GROUP_IDS", // comma-separated; the runner SG (NetworkInterfaces replaces the template's)
  "MAX_RUNNING_VMS",
  "MAX_JOB_HOURS_PER_DAY",
  "PUSH_DEBOUNCE_SECONDS",
  "TARBALL_MAX_MIB",
  "DISPATCH_MODE", // quarantine | live (CONTRACT §1, ADR 5094)
  "RUNNER_ROLE_ID", // unique ID of shrincs-runner-io: per-VM keys are jobs/<id>:<instance-id>/ (CONTRACT §0)
] as const;

export const RUNNER_ROLE_ID_RE = /^AROA[A-Z0-9]{12,}$/;

export function configFromEnv(env: Record<string, string | undefined>): DispatcherConfig {
  const missing = REQUIRED_ENV.filter((k) => !env[k]);
  if (missing.length) throw new Error(`dispatcher: missing env ${missing.join(", ")}`);
  const int = (k: string, min: number) => {
    const n = Number(env[k]);
    if (!Number.isInteger(n) || n < min) throw new Error(`dispatcher: ${k} must be an integer ≥ ${min}`);
    return n;
  };
  const templates = JSON.parse(env.LAUNCH_TEMPLATES!) as Record<string, string>;
  const mode = env.DISPATCH_MODE;
  if (mode !== "quarantine" && mode !== "live") throw new Error("dispatcher: DISPATCH_MODE must be quarantine or live");
  if (!RUNNER_ROLE_ID_RE.test(env.RUNNER_ROLE_ID!)) throw new Error("dispatcher: RUNNER_ROLE_ID must be an IAM role unique ID (AROA...)");
  return {
    mode,
    stagingBucket: env.STAGING_BUCKET!,
    runnerRoleId: env.RUNNER_ROLE_ID!,
    launchTemplates: templates,
    subnets: env.RUNNER_SUBNETS!.split(",").map((s) => s.trim()).filter(Boolean),
    securityGroupIds: env.RUNNER_SECURITY_GROUP_IDS!.split(",").map((s) => s.trim()).filter(Boolean),
    maxRunningVms: int("MAX_RUNNING_VMS", 0),
    maxJobHoursPerDay: int("MAX_JOB_HOURS_PER_DAY", 0),
    debounceSeconds: int("PUSH_DEBOUNCE_SECONDS", 0),
    tarballMaxBytes: int("TARBALL_MAX_MIB", 1) * 1024 * 1024,
    enabledJobTypes: (env.ENABLED_JOB_TYPES ?? "harness-untrusted").split(",").map((s) => s.trim()).filter(Boolean),
    baseRef: env.BASE_REF ?? "main",
    contentRepo: env.CONTENT_REPO!,
    capRetrySeconds: env.CAP_RETRY_SECONDS ? int("CAP_RETRY_SECONDS", 1) : 300,
    maxDeferrals: env.MAX_DEFERRALS ? int("MAX_DEFERRALS", 0) : 24,
    testPersonIds: personIds(env.TEST_PERSON_IDS),
  };
}

/** TEST_PERSON_IDS: comma-separated positive integers; anything else is a configuration error. */
function personIds(v: string | undefined): number[] {
  const parts = (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return parts.map((p) => {
    if (!/^[1-9][0-9]{0,15}$/.test(p) || !Number.isSafeInteger(Number(p))) throw new Error("dispatcher: TEST_PERSON_IDS must be comma-separated positive integers");
    return Number(p);
  });
}

export interface DispatcherPorts {
  secrets: SecretStore;
  invoker: FunctionInvoker;
  table: ScannableTable;
  compute: Compute;
  store: StreamingObjectStore & ReadableObjectStore;
  queue: Queue;
  tokens?: TokenSource;
  fetch?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  logger?: Logger;
}

/** Effect workflow for `makeDispatcherHandler`, using Effect `Clock` and native `*Effect` client calls. */
export function makeDispatcherHandlerEffect(env: Record<string, string | undefined>, ports: DispatcherPorts) {
  const config = configFromEnv(env);
  const e = readEnv(REQUIRED_ENV, ["GITHUB_API_BASE", "GITHUB_CALL_BUDGET"] as const, { ...env, CONTENT_REPO: env.CONTENT_REPO ?? DEFAULT_REPO });
  const log = ports.logger ?? makeLogger({ fn: "dispatcher" });
  const tokens = ports.tokens ?? new BrokerTokenSource(ports.invoker, e.BROKER_FUNCTION_NAME);
  // REQ-762: checks/dispatcher share 25 %; one message needs a compare and a tarball download.
  const budget = intEnv(e.GITHUB_CALL_BUDGET, 20, 2, 500);
  const storeEffect = ports.store as StreamingObjectStore & ReadableObjectStore & Partial<S3ObjectStoreEffect>;

  const runInstancesEffect = Effect.fn("dispatcher.ec2.runInstances")(function* (r: RunInstancesRequest) {
    const tags = Object.fromEntries((r.TagSpecifications[0]?.Tags ?? []).map((t) => [t.Key, t.Value]));
    const id = yield* Effect.tryPromise({
      try: () => ports.compute.runInstance({
        launchTemplate: { id: r.LaunchTemplate.LaunchTemplateId, version: r.LaunchTemplate.Version },
        networkInterface: { subnetId: r.NetworkInterfaces[0].SubnetId, securityGroupIds: r.NetworkInterfaces[0].Groups },
        market: r.InstanceMarketOptions ? "spot" : "on-demand",
        tags,
        clientToken: r.ClientToken,
      }),
      catch: (error) => error,
    });
    return { InstanceId: id };
  });

  const terminateInstancesEffect = Effect.fn("dispatcher.ec2.terminateInstances")(function* (ids: string[]) {
    yield* Effect.tryPromise({
      try: () => ports.compute.terminate(ids),
      catch: (error) => error,
    });
  });

  const putObjectEffect = Effect.fn("dispatcher.s3.putObject")(function* (r: { Bucket: string; Key: string; Body: WebReadableStream<Uint8Array>; ContentType: string }) {
    const body = r.Body as unknown as ReadableStream<Uint8Array>;
    if (typeof storeEffect.putStreamEffect === "function") {
      yield* storeEffect.putStreamEffect(r.Bucket, r.Key, body, { contentType: r.ContentType }).pipe(
        Effect.mapError((error) => error.cause),
      );
      return;
    }
    yield* Effect.tryPromise({
      try: () => ports.store.putStream(r.Bucket, r.Key, body, { contentType: r.ContentType }),
      catch: (error) => error,
    });
  });

  const putObjectTextEffect = Effect.fn("dispatcher.s3.putObjectText")(function* (r: { Bucket: string; Key: string; Body: string; ContentType: string }) {
    if (typeof storeEffect.putEffect === "function") {
      yield* storeEffect.putEffect(r.Bucket, r.Key, r.Body, { contentType: r.ContentType }).pipe(
        Effect.mapError((error) => error.cause),
      );
      return;
    }
    yield* Effect.tryPromise({
      try: () => ports.store.put(r.Bucket, r.Key, r.Body, { contentType: r.ContentType }),
      catch: (error) => error,
    });
  });

  const getObjectStreamEffect = Effect.fn("dispatcher.s3.getObjectStream")(function* (r: { Bucket: string; Key: string }) {
    const o = typeof storeEffect.getStreamEffect === "function"
      ? yield* storeEffect.getStreamEffect(r.Bucket, r.Key).pipe(Effect.mapError((error) => error.cause))
      : yield* Effect.tryPromise({
        try: () => ports.store.getStream(r.Bucket, r.Key),
        catch: (error) => error,
      });
    return o ? { Body: o.body as unknown as WebReadableStream<Uint8Array>, ...(o.length !== undefined ? { ContentLength: o.length } : {}) } : undefined;
  });

  const sendMessageEffect = Effect.fn("dispatcher.sqs.sendMessage")(function* (m: { MessageBody: string; DelaySeconds: number }) {
    yield* Effect.tryPromise({
      try: () => ports.queue.send(e.JOB_QUEUE_URL, m.MessageBody, { delaySeconds: m.DelaySeconds }),
      catch: (error) => error,
    });
  });

  const invokeCollectorEffect = Effect.fn("dispatcher.lambda.invokeCollector")(function* (p: Record<string, unknown>) {
    yield* Effect.tryPromise({
      try: () => ports.invoker.invokeAsync(e.COLLECTOR_FUNCTION_NAME, p),
      catch: (error) => error,
    });
  });

  return Effect.fn("dispatcher.invoke")(function* (
    event: SqsEvent,
  ): Effect.fn.Return<{ batchItemFailures: { itemIdentifier: string }[] }, unknown> {
    return yield* Clock.clockWith((clock) => Effect.gen(function* () {
      const invocationNow = ports.now ?? (() => new Date(clock.currentTimeMillisUnsafe()));
      const api = new TaskApiClient({
        base: e.TASK_API_BASE,
        secret: () => ports.secrets.getString(e.INTERNAL_HMAC_SECRET_ARN),
        fetch: ports.fetch,
        sleep: ports.sleep,
        now: invocationNow,
      });
      const jobs = new DynamoJobsTable(ports.table, e.JOBS_TABLE, invocationNow);
      const gh = new GitHubClient({ tokens, repo: e.CONTENT_REPO, baseUrl: e.GITHUB_API_BASE, fetch: ports.fetch, sleep: ports.sleep, budget });

      const compareCommitsEffect = Effect.fn("dispatcher.github.compareCommits")(function* (base: string, head: string) {
        const res = yield* gh.requestEffect<{ files?: { filename: string; status: string; sha?: string }[] }>(
          "GET",
          `/repos/${e.CONTENT_REPO}/compare/${base}...${head}`,
        );
        return { files: (res.data.files ?? []).map((f) => ({ filename: f.filename, status: f.status, ...(typeof f.sha === "string" ? { sha: f.sha } : {}) })) };
      });

      const getFileTextEffect = Effect.fn("dispatcher.github.getFileText")(function* (path: string, ref: string) {
        const encoded = path.split("/").map(encodeURIComponent).join("/");
        const res = yield* gh.requestEffect<{ content?: string; encoding?: string }>(
          "GET",
          `/repos/${e.CONTENT_REPO}/contents/${encoded}?ref=${encodeURIComponent(ref)}`,
        );
        if (typeof res.data.content !== "string") return undefined;
        return res.data.encoding === "base64"
          ? Buffer.from(res.data.content.replace(/\s+/g, ""), "base64").toString("utf8")
          : res.data.content;
      });

      const downloadTarballArchiveEffect = Effect.fn("dispatcher.github.downloadTarballArchive")(function* (ref: string) {
        const d = yield* gh.downloadArchiveEffect(ref, "tarball");
        return { body: d.body as unknown as WebReadableStream<Uint8Array>, contentLength: d.length };
      });

      const consumeQuotaEffect = Effect.fn("dispatcher.api.consumeQuota")(function* (b: QuotaConsumeRequest) {
        return yield* api.consumeQuotaEffect(b);
      });

      const deps: DispatcherDeps = {
        config,
        github: {
          compareCommits: (base, head) => runHttpClient(compareCommitsEffect(base, head)),
          downloadTarballArchive: (ref) => runHttpClient(downloadTarballArchiveEffect(ref)),
          getFileText: (path, ref) => runHttpClient(getFileTextEffect(path, ref)),
        },
        api: { consumeQuota: (b) => runHttpClient(consumeQuotaEffect(b)) },
        jobs,
        ec2: {
          runInstances: (r) => Effect.runPromise(runInstancesEffect(r)),
          terminateInstances: (ids) => Effect.runPromise(terminateInstancesEffect(ids)),
        },
        s3: {
          putObject: (r) => Effect.runPromise(putObjectEffect(r)),
          putObjectText: (r) => Effect.runPromise(putObjectTextEffect(r)),
          getObjectStream: (r) => Effect.runPromise(getObjectStreamEffect(r)),
        },
        sqs: { sendMessage: (m) => Effect.runPromise(sendMessageEffect(m)) },
        lambda: { invokeCollector: (p) => Effect.runPromise(invokeCollectorEffect(p)) },
        now: invocationNow,
        log: (msg, data) => log.info(msg, data),
      };

      const result = yield* Effect.tryPromise({
        try: () => makeHandler(deps)(event),
        catch: (error) => error,
      });
      log.info("dispatcher.github", { github_calls: gh.used });
      return result;
    }));
  });
}

/** Map the dispatcher ports onto the shared lib adapters. */
export function makeDispatcherHandler(env: Record<string, string | undefined>, ports: DispatcherPorts) {
  const handleEffect = makeDispatcherHandlerEffect(env, ports);
  return (event: SqsEvent) => runHttpClient(handleEffect(event));
}

let cached: ReturnType<typeof makeDispatcherHandler> | undefined;

export async function handler(event: SqsEvent) {
  cached ??= makeDispatcherHandler(process.env, {
    secrets: new CachedSecretStore(), invoker: new LambdaInvoker(), table: new DynamoTable(), compute: new Ec2Compute(), store: new S3ObjectStore(), queue: new SqsQueue(),
  });
  return cached(event);
}
