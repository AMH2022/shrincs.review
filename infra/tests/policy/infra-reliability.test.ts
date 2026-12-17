// Infrastructure reliability, concurrency isolation, observability, and DynamoDB GSI policy checks (W1-PR5).
import { spawnSync } from "node:child_process";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { INFRA, read, resources, stripComments } from "./hcl.ts";

const code = (p: string): string => stripComments(read(join(INFRA, p)));
const block = (path: string, type: string, name: string): string => {
  const b = resources(code(path), type).find((r) => r.name === name);
  if (!b) throw new Error(`missing ${type}.${name} in ${path}`);
  return b.body;
};
const variableDefault = (path: string, name: string): string | undefined => {
  const m = new RegExp(`variable\\s+"${name}"\\s*\\{[\\s\\S]*?\\n\\s*default\\s*=\\s*([^\\n]+)`).exec(code(path));
  return m?.[1]?.trim();
};

describe("Lambda concurrency isolation and account limit math", () => {
  const ACCOUNT_LIMIT = 400;
  const MIN_UNRESERVED = 100;

  it("caps hygiene, mirror-webhook, and reserves dedicated concurrency for brokers", () => {
    const gabVars = "modules/github-app-broker/variables.tf";
    const gabMain = code("modules/github-app-broker/main.tf");
    const mbVars = "modules/mirror-bridge/variables.tf";
    const mbMain = code("modules/mirror-bridge/main.tf");

    const hygieneDefault = Number(variableDefault(gabVars, "hygiene_reserved_concurrency"));
    expect(hygieneDefault).toBeGreaterThanOrEqual(1);
    expect(hygieneDefault).toBeLessThanOrEqual(80);
    expect(gabMain).toMatch(/hygiene\s*=\s*\{\s*memory\s*=\s*8192,\s*timeout\s*=\s*300,\s*reserved\s*=\s*var\.hygiene_reserved_concurrency\s*\}/);

    const brokerDefault = Number(variableDefault(gabVars, "broker_reserved_concurrency"));
    expect(brokerDefault).toBeGreaterThanOrEqual(1);
    expect(gabMain).toMatch(/reserved_concurrent_executions\s*=\s*lookup\(var\.broker_reserved_concurrency_overrides,\s*each\.key,\s*var\.broker_reserved_concurrency\)/);

    const overridesBlock = /variable\s+"broker_reserved_concurrency_overrides"\s*\{[\s\S]*?default\s*=\s*\{([\s\S]*?)\n\s*\}/.exec(code(gabVars))?.[1] ?? "";
    for (const critical of ["hygiene", "merge", "collector", "reporter", "train"]) {
      expect(overridesBlock, critical).toMatch(new RegExp(`(?:"${critical}"|${critical})\\s*=\\s*[1-9]\\d*`));
    }

    expect(Number(variableDefault(mbVars, "webhook_reserved_concurrency"))).toBeGreaterThanOrEqual(1);
    expect(Number(variableDefault(mbVars, "broker_reserved_concurrency"))).toBeGreaterThanOrEqual(1);
    expect(Number(variableDefault(mbVars, "translator_reserved_concurrency"))).toBeGreaterThanOrEqual(1);
    expect(Number(variableDefault(mbVars, "sync_reserved_concurrency"))).toBeGreaterThanOrEqual(1);
    for (const fn of ["broker_mirror", "mirror_webhook", "mirror_translator", "mirror_sync"]) {
      expect(block("modules/mirror-bridge/main.tf", "aws_lambda_function", fn), fn).toMatch(/reserved_concurrent_executions\s*=\s*var\./);
    }
    expect(mbMain).not.toMatch(/reserved_concurrent_executions\s*=\s*-1/);
  });

  it("keeps worst-case total reserved concurrency across all modules safely under the 400 account limit (>= 100 unreserved)", () => {
    const gabVars = "modules/github-app-broker/variables.tf";
    const mbVars = "modules/mirror-bridge/variables.tf";

    const brokerDefault = Number(variableDefault(gabVars, "broker_reserved_concurrency"));
    const overridesBlock = /variable\s+"broker_reserved_concurrency_overrides"\s*\{[\s\S]*?default\s*=\s*\{([\s\S]*?)\n\s*\}/.exec(code(gabVars))?.[1] ?? "";
    const overrides = new Map<string, number>();
    for (const m of overridesBlock.matchAll(/(?:"([^"]+)"|([a-z0-9_-]+))\s*=\s*(\d+)/g)) {
      overrides.set((m[1] ?? m[2])!, Number(m[3]));
    }

    const fixedBrokers = [
      "hygiene",
      "merge",
      "hygiene-read",
      "reconciler",
      "sweeper",
      "dispatcher",
      "collector",
      "webhost",
      "deployer",
      "reporter",
      "orchestrator",
      "train",
    ];
    const brokerTotal = fixedBrokers.reduce((sum, name) => sum + (overrides.get(name) ?? brokerDefault), 0);

    const totalReserved =
      5 + // envs/mail forwarder
      1 + // web-host site-deployer
      (1 + 5 + 1) + // runner-fleet: dispatcher, result-collector, reaper
      1 + // orchestrator
      Number(variableDefault("envs/prod/variables.tf", "auto_reviewer_reserved_concurrency")) +
      Number(variableDefault(gabVars, "webhook_reserved_concurrency")) +
      Number(variableDefault(gabVars, "hygiene_reserved_concurrency")) +
      Number(variableDefault(gabVars, "merge_queue_reserved_concurrency")) +
      1 + // reconciler
      1 + // sweeper
      brokerTotal +
      Number(variableDefault(mbVars, "broker_reserved_concurrency")) +
      Number(variableDefault(mbVars, "webhook_reserved_concurrency")) +
      Number(variableDefault(mbVars, "translator_reserved_concurrency")) +
      Number(variableDefault(mbVars, "sync_reserved_concurrency"));

    expect(totalReserved).toBeLessThanOrEqual(ACCOUNT_LIMIT - MIN_UNRESERVED);
    expect(ACCOUNT_LIMIT - totalReserved).toBeGreaterThanOrEqual(MIN_UNRESERVED);
  });
});

describe("result-collector memory, DLQ, and DynamoDB jobs GSIs", () => {
  const rf = "modules/runner-fleet/main.tf";

  it("bumps result-collector memory to 1536 MB and attaches an SQS on_failure DLQ", () => {
    expect(code(rf)).toMatch(/"result-collector"\s*=\s*\{\s*memory\s*=\s*1536,\s*timeout\s*=\s*120,\s*reserved\s*=\s*5\s*\}/);
    const dlq = block(rf, "aws_sqs_queue", "collector_dlq");
    expect(dlq).toMatch(/sqs_managed_sse_enabled\s*=\s*true/);
    const cfg = block(rf, "aws_lambda_function_event_invoke_config", "collector");
    expect(cfg).toMatch(/function_name\s*=\s*aws_lambda_function\.fn\["result-collector"\]\.function_name/);
    expect(cfg).toMatch(/on_failure\s*\{\s*destination\s*=\s*aws_sqs_queue\.collector_dlq\.arn\s*\}/);
    const policy = block(rf, "aws_iam_role_policy", "collector");
    expect(policy).toMatch(/Action\s*=\s*"sqs:SendMessage",\s*Resource\s*=\s*aws_sqs_queue\.collector_dlq\.arn/);
    expect(code("modules/runner-fleet/outputs.tf")).toMatch(/aws_sqs_queue\.collector_dlq\.name/);
  });

  it("defines sparse by-active-state, by-day, and by-pr GSIs on jobs table and grants /index/* IAM access", () => {
    const table = block(rf, "aws_dynamodb_table", "jobs");
    expect(table).toMatch(/global_secondary_index\s*\{[^}]*name\s*=\s*"by-active-state"[^}]*hash_key\s*=\s*"active_state"/);
    expect(table).toMatch(/global_secondary_index\s*\{[^}]*name\s*=\s*"by-day"[^}]*hash_key\s*=\s*"day"/);
    expect(table).toMatch(/global_secondary_index\s*\{[^}]*name\s*=\s*"by-pr"[^}]*hash_key\s*=\s*"pr"/);
    for (const rolePolicy of ["dispatcher", "collector", "reaper"]) {
      expect(block(rf, "aws_iam_role_policy", rolePolicy), rolePolicy).toContain("${aws_dynamodb_table.jobs.arn}/index/*");
    }
  });
});

describe("mirror-reconciler-15m EventBridge wiring", () => {
  const mb = "modules/mirror-bridge/main.tf";

  it("attaches event target and Lambda invoke permission to mirror_reconciler rule", () => {
    const target = block(mb, "aws_cloudwatch_event_target", "mirror_reconciler");
    expect(target).toMatch(/rule\s*=\s*aws_cloudwatch_event_rule\.mirror_reconciler\.name/);
    expect(target).toMatch(/arn\s*=\s*aws_lambda_function\.mirror_sync\.arn/);
    expect(target).toMatch(/action\s*=\s*"reconcile"/);
    expect(target).toMatch(/maxNewPerRun\s*=\s*0/);
    expect(target).toMatch(/maxNewPerMirror\s*=\s*0/);

    const perm = block(mb, "aws_lambda_permission", "mirror_reconciler");
    expect(perm).toMatch(/action\s*=\s*"lambda:InvokeFunction"/);
    expect(perm).toMatch(/function_name\s*=\s*aws_lambda_function\.mirror_sync\.function_name/);
    expect(perm).toMatch(/principal\s*=\s*"events\.amazonaws\.com"/);
    expect(perm).toMatch(/source_arn\s*=\s*aws_cloudwatch_event_rule\.mirror_reconciler\.arn/);
  });
});

describe("egress-proxy logrotate + auto-recover and api-host alert shipper + 24G cgroup", () => {
  it("configures bounded Squid logrotate and StatusCheckFailed_System auto-recover on egress-proxy", () => {
    const ci = read(join(INFRA, "modules/egress-proxy/cloud-init.yaml.tftpl"));
    expect(ci).toContain("path: /etc/logrotate.d/squid");
    expect(ci).toContain("su proxy proxy");
    expect(ci).toContain("maxsize 100M");
    expect(ci).toContain("rotate 7");
    expect(ci).toContain("compress");
    expect(ci).toContain("/usr/sbin/squid -k rotate");

    const alarm = block("modules/egress-proxy/main.tf", "aws_cloudwatch_metric_alarm", "proxy_recover");
    expect(alarm).toMatch(/metric_name\s*=\s*"StatusCheckFailed_System"/);
    expect(alarm).toMatch(/dimensions\s*=\s*\{\s*InstanceId\s*=\s*aws_instance\.proxy\.id\s*\}/);
    expect(alarm).toMatch(/alarm_actions\s*=\s*\["arn:aws:automate:\$\{var\.region\}:ec2:recover"\]/);
  });

  it("sets shrincs-api.service MemoryMax=24G and wires sanitized journal ALERT shipping in web-host cloud-init", () => {
    const unit = read(join(INFRA, "host/systemd/shrincs-api.service"));
    expect(unit).toMatch(/^MemoryMax=24G$/m);

    const ci = read(join(INFRA, "modules/web-host/cloud-init.yaml.tftpl"));
    expect(ci).toContain("path: /usr/local/sbin/shrincs-alert-shipper");
    expect(ci).toContain("path: /etc/systemd/system/shrincs-alert-shipper.service");
    expect(ci).toContain("_SYSTEMD_UNIT=shrincs-api.service");
    expect(ci).toContain("^ALERT api-(worker-failed |shutdown-failed:)");
    expect(ci).toContain("ALERT api-worker-failed");
    expect(ci).toContain("ALERT api-shutdown-failed");
    expect(ci).toContain("shrincs-alert-shipper.service");

    // Extract the embedded Python script and syntax-check it when python3 is available.
    const m = /path: \/usr\/local\/sbin\/shrincs-alert-shipper\n[\s\S]*?content: \|\n([\s\S]*?)\n  - path: \/etc\/systemd\/system\/shrincs-alert-shipper\.service/.exec(ci);
    expect(m).not.toBeNull();
    const pyScript = (m?.[1] ?? "").replace(/^      /gm, "");
    const check = spawnSync("python3", ["-c", "import ast, sys; ast.parse(sys.stdin.read())"], { input: pyScript, encoding: "utf8" });
    if (check.error === undefined) {
      expect(check.status, check.stderr).toBe(0);
    }

    // Verify rendered cloud-init plus boot scripts stays well below EC2's 16 KiB gzipped user_data ceiling.
    const bootScripts = ["wait-egress.sh", "ensure-packages.sh", "first-boot.sh", "check-no-ssh.sh"]
      .map((f) => read(join(INFRA, "modules/web-host/boot", f)))
      .join("\n");
    const installScript = read(join(INFRA, "modules/web-host/install-release.sh.tftpl"));
    const approxGzipBytes = gzipSync(Buffer.from(ci + bootScripts + installScript, "utf8")).length;
    expect(approxGzipBytes).toBeLessThan(12_000);
  });
});
