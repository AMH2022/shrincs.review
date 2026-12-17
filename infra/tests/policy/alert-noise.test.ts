// Alert email volume (2026-12-15). Every alarm notification reaches the maintainer as email through SES, whose
// sandbox quota (200 a day) is shared with real outages. Per-item failure alarms must wait for a sustained failure, and
// no alarm may email on OK. Measured 2026-12-13..15: 1,481 alert emails in about 55 hours.
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { INFRA, read, rel, resources, stripComments, tfFiles } from "./hcl.ts";

const code = (path: string) => stripComments(read(join(INFRA, path)));
const alarm = (path: string, name: string) => {
  const b = resources(code(path), "aws_cloudwatch_metric_alarm").find((r) => r.name === name);
  if (!b) throw new Error(`missing aws_cloudwatch_metric_alarm.${name} in ${path}`);
  return b.body;
};

describe("per-invocation error and throttle alarms need a sustained failure", () => {
  const obs = "modules/observability/main.tf";

  it("the observability window is 6 of the last 12 five-minute periods", () => {
    expect(code(obs)).toMatch(/sustained_periods\s*=\s*12\b/);
    expect(code(obs)).toMatch(/sustained_datapoints\s*=\s*6\b/);
  });

  for (const name of ["lambda_errors", "lambda_throttles"]) {
    it(`${name} uses it`, () => {
      const b = alarm(obs, name);
      expect(b).toMatch(/period\s*=\s*300\b/);
      expect(b).toMatch(/evaluation_periods\s*=\s*local\.sustained_periods/);
      expect(b).toMatch(/datapoints_to_alarm\s*=\s*local\.sustained_datapoints/);
      expect(b).toMatch(/threshold\s*=\s*1\b/);
    });
  }

  it("webhook_throttles uses a tighter 2-of-3 window because GitHub does not auto-redeliver dropped webhooks (SEC-24)", () => {
    const b = alarm(obs, "webhook_throttles");
    expect(b).toMatch(/period\s*=\s*300\b/);
    expect(b).toMatch(/evaluation_periods\s*=\s*3\b/);
    expect(b).toMatch(/datapoints_to_alarm\s*=\s*2\b/);
    expect(b).toMatch(/threshold\s*=\s*1\b/);
  });

  it("auto-review-failed and auto-reviewer errors use the same window; budget exhaustion still alarms at once", () => {
    const ar = "modules/auto-reviewer/main.tf";
    expect(code(ar)).toMatch(/"auto-review-failed"\s*=\s*\{[^}]*sustained = true/);
    expect(code(ar)).toMatch(/"auto-review-budget-exhausted"\s*=\s*\{[^}]*sustained = false/);
    expect(alarm(ar, "alert")).toMatch(/evaluation_periods\s*=\s*each\.value\.sustained \? 12 : 1/);
    expect(alarm(ar, "alert")).toMatch(/datapoints_to_alarm\s*=\s*each\.value\.sustained \? 6 : 1/);
    expect(alarm(ar, "errors")).toMatch(/evaluation_periods\s*=\s*12\b[\s\S]*datapoints_to_alarm\s*=\s*6\b/);
  });

  it("the mail-forwarder errors alarm, whose own email needs the forwarder, uses the same window", () => {
    expect(alarm("envs/mail/main.tf", "forwarder_errors")).toMatch(/evaluation_periods\s*=\s*12\b[\s\S]*datapoints_to_alarm\s*=\s*6\b/);
  });
});

describe("alarms that stay immediate: security, data loss and cost", () => {
  const obs = "modules/observability/main.tf";
  for (const name of ["webhook_bad_signature", "sqs_age", "sqs_dlq", "api_alert", "site_deployer_rejected", "logs_ingested", "site_bytes_out"]) {
    it(`${name} alarms on its first breaching period`, () => {
      expect(alarm(obs, name)).toMatch(/evaluation_periods\s*=\s*1\b/);
      expect(alarm(obs, name)).not.toMatch(/datapoints_to_alarm/);
    });
  }
  it("the merge-train DLQ alarm too", () => {
    expect(alarm("modules/merge-train/main.tf", "events_dlq")).toMatch(/evaluation_periods\s*=\s*1\b/);
  });
});

describe("health checks", () => {
  const b = alarm("modules/observability/main.tf", "health");
  it("alarm after 5 failed minutes in a row", () => {
    expect(b).toMatch(/period\s*=\s*60\b/);
    expect(b).toMatch(/evaluation_periods\s*=\s*5\b/);
    expect(b).not.toMatch(/datapoints_to_alarm/);
  });
  it("email on ALARM only", () => {
    expect(b).toMatch(/alarm_actions\s*=\s*\[aws_sns_topic\.alerts\.arn\]/);
  });
});

it("no alarm in infra emails on OK or INSUFFICIENT_DATA", () => {
  const alarms = tfFiles().flatMap((p) => resources(stripComments(read(p)), "aws_cloudwatch_metric_alarm").map((r) => ({ ...r, path: rel(p) })));
  expect(alarms.length).toBeGreaterThan(10);
  for (const r of alarms) expect(r.body, `${r.path} ${r.name}`).not.toMatch(/ok_actions|insufficient_data_actions/);
});
