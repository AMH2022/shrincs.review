import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { INFRA, jsonencodeLiteral, read, rel, resources, stripComments, tfFiles, walk } from "./hcl.ts";

const tf = tfFiles().map((p) => ({ path: rel(p), text: read(p), code: stripComments(read(p)) }));
const allText = walk()
  .filter((p) => !rel(p).startsWith("tests/policy/"))
  .map((p) => ({ path: rel(p), text: read(p) }));

describe("no secrets in IaC (03 §4.1: state holds no secret values)", () => {
  it("never sets secret values", () => {
    for (const f of tf) {
      expect(f.code, f.path).not.toMatch(/secret_string|secret_binary|aws_secretsmanager_secret_version/);
      expect(f.code, f.path).not.toMatch(/key_material_base64/);
    }
  });

  it("contains no private key material or AWS access keys", () => {
    for (const f of allText) {
      expect(f.text, f.path).not.toMatch(/-----BEGIN [A-Z ]*PRIVATE KEY-----/);
      expect(f.text, f.path).not.toMatch(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/);
      expect(f.text, f.path).not.toMatch(/aws_secret_access_key\s*=/i);
    }
  });

  it("has no .env or tfvars files", () => {
    for (const f of allText) expect(f.path, f.path).not.toMatch(/(^|\/)\.env|\.tfvars$/);
  });
});

describe("IMDSv2 everywhere (03 §3.3)", () => {
  const blocks = tf.flatMap((f) => resources(f.code, "aws_launch_template|aws_instance").map((b) => ({ ...b, path: f.path })));
  it("finds instances and launch templates", () => {
    expect(blocks.length).toBeGreaterThanOrEqual(3); // API host, egress proxy, runner launch templates
  });
  for (const b of blocks) {
    it(`${b.path} ${b.type}.${b.name} requires IMDSv2 with hop limit 1`, () => {
      expect(b.body).toMatch(/http_tokens\s*=\s*"required"/);
      expect(b.body).toMatch(/http_put_response_hop_limit\s*=\s*1\b/);
    });
  }
  it("account IMDS defaults require tokens", () => {
    const boot = tf.filter((f) => f.path.startsWith("bootstrap/")).map((f) => f.code).join("\n");
    const d = resources(boot, "aws_ec2_instance_metadata_defaults");
    expect(d.length).toBe(1);
    expect(d[0]?.body).toMatch(/http_tokens\s*=\s*"required"/);
    expect(boot).toMatch(/aws_ebs_encryption_by_default[\s\S]*enabled\s*=\s*true/);
  });
});

describe("S3 buckets block public access and enforce TLS", () => {
  const dirs = [...new Set(tf.map((f) => f.path.replace(/\/[^/]+$/, "")))];
  for (const d of dirs) {
    const code = tf.filter((f) => f.path.startsWith(d + "/") && !f.path.slice(d.length + 1).includes("/")).map((f) => f.code).join("\n");
    const pabs = resources(code, "aws_s3_bucket_public_access_block");
    const policies = resources(code, "aws_s3_bucket_policy");
    const lifecycles = resources(code, "aws_s3_bucket_lifecycle_configuration");
    for (const b of resources(code, "aws_s3_bucket")) {
      it(`${d}: aws_s3_bucket.${b.name} has a full public access block, TlsOnly policy and MPU abort lifecycle`, () => {
        const pab = pabs.find((p) => new RegExp(`aws_s3_bucket\\.${b.name}\\.(id|bucket)\\b`).test(p.body));
        expect(pab, `no PAB for ${b.name}`).toBeDefined();
        for (const k of ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]) {
          expect(pab?.body).toMatch(new RegExp(`${k}\\s*=\\s*true`));
        }
        const pol = policies.find((p) => new RegExp(`aws_s3_bucket\\.${b.name}\\.(id|bucket)\\b`).test(p.body));
        expect(pol, `no TlsOnly bucket policy for ${b.name}`).toBeDefined();
        expect(pol?.body).toMatch(/"aws:SecureTransport"\s*=\s*"false"/);
        const lc = lifecycles.find((l) => new RegExp(`aws_s3_bucket\\.${b.name}\\.(id|bucket)\\b`).test(l.body));
        expect(lc, `no lifecycle configuration for ${b.name}`).toBeDefined();
        expect(lc?.body).toMatch(/abort_incomplete_multipart_upload/);
      });
    }
  }
});

describe("edge WAFv2 and security EventBridge feeds", () => {
  it("site CloudFront distribution wires a CLOUDFRONT WAFv2 WebACL with auth and api rate limits", () => {
    const web = tf.find((t) => t.path === "modules/web-host/main.tf")?.code ?? "";
    const waf = resources(web, "aws_wafv2_web_acl").find((r) => r.name === "site");
    expect(waf).toBeDefined();
    expect(waf?.body).toMatch(/scope\s*=\s*"CLOUDFRONT"/);
    expect(waf?.body).toMatch(/AWSManagedRulesCommonRuleSet/);
    expect(waf?.body).toMatch(/SizeRestrictions_BODY/);
    expect(waf?.body).toMatch(/search_string\s*=\s*"\/auth\/"/);
    expect(waf?.body).toMatch(/search_string\s*=\s*"\/api\/"/);
    const dist = resources(web, "aws_cloudfront_distribution").find((r) => r.name === "site");
    expect(dist?.body).toMatch(/web_acl_id\s*=\s*var\.enable_waf \? aws_wafv2_web_acl\.site\[0\]\.arn : null/);
  });

  it("observability routes GuardDuty, Access Analyzer, protocol-signing SSM reads, root/storage and compute/edge changes to alerts", () => {
    const obs = tf.find((t) => t.path === "modules/observability/main.tf")?.code ?? "";
    for (const r of ["guardduty_findings", "access_analyzer_findings", "protocol_signing_access", "root_and_storage_changes", "compute_edge_changes"]) {
      expect(resources(obs, "aws_cloudwatch_event_rule").some((b) => b.name === r), r).toBe(true);
      expect(resources(obs, "aws_cloudwatch_event_target").some((b) => b.name === r), r).toBe(true);
    }
    expect(obs).toMatch(/\/shrincs\/protocol-signing\//);
    const proto = resources(obs, "aws_cloudwatch_event_rule").find((b) => b.name === "protocol_signing_access")?.body ?? "";
    expect(proto).toContain('"GetParameterHistory"');
    expect(proto).toContain('"DeleteParameters"');
    expect(proto).toMatch(/\bnames\s*=\s*\[\{\s*prefix\s*=\s*"\/shrincs\/protocol-signing\/"\s*\}\]/);
    expect(proto).toMatch(/\bpath\s*=\s*\["\/",\s*"\/shrincs",\s*"\/shrincs\/"\]/);
  });

  it("artifacts CloudFront distribution wires a per-IP rate-limiting WAFv2 WebACL and site WAF caps /* (SEC-21)", () => {
    const web = tf.find((t) => t.path === "modules/web-host/main.tf")?.code ?? "";
    const siteWaf = resources(web, "aws_wafv2_web_acl").find((r) => r.name === "site");
    expect(siteWaf?.body).toMatch(/name\s*=\s*"rate-limit-default"/);
    const artWaf = resources(web, "aws_wafv2_web_acl").find((r) => r.name === "artifacts");
    expect(artWaf).toBeDefined();
    expect(artWaf?.body).toMatch(/scope\s*=\s*"CLOUDFRONT"/);
    expect(artWaf?.body).toMatch(/rate_based_statement/);
    const artDist = resources(web, "aws_cloudfront_distribution").find((r) => r.name === "artifacts");
    expect(artDist?.body).toMatch(/web_acl_id\s*=\s*var\.enable_artifacts_waf \? aws_wafv2_web_acl\.artifacts\[0\]\.arn : null/);
  });

  it("CloudFront response headers enforce >=1yr HSTS+includeSubDomains, API no-referrer, Permissions-Policy, and artifacts sandbox+DENY (SEC-22)", () => {
    const web = tf.find((t) => t.path === "modules/web-host/main.tf")?.code ?? "";
    const webVars = tf.find((t) => t.path === "modules/web-host/variables.tf")?.code ?? "";
    expect(webVars).toMatch(/variable "hsts_max_age_seconds"[\s\S]*?default\s*=\s*31536000\b/);
    expect(webVars).toMatch(/variable "hsts_include_subdomains"[\s\S]*?default\s*=\s*true\b/);
    const apiPol = resources(web, "aws_cloudfront_response_headers_policy").find((r) => r.name === "api")?.body ?? "";
    expect(apiPol).toMatch(/referrer_policy\s*=\s*"no-referrer"/);
    expect(apiPol).toContain("Permissions-Policy");
    const artPol = resources(web, "aws_cloudfront_response_headers_policy").find((r) => r.name === "artifacts")?.body ?? "";
    expect(artPol).toMatch(/content_security_policy\s*=\s*"sandbox; frame-ancestors 'none'"/);
    expect(artPol).toMatch(/frame_option\s*=\s*"DENY"/);
    expect(artPol).toMatch(/referrer_policy\s*=\s*"no-referrer"/);
    expect(artPol).toContain("Permissions-Policy");
    const siteDist = resources(web, "aws_cloudfront_distribution").find((r) => r.name === "site")?.body ?? "";
    expect(siteDist).toMatch(/for_each\s*=\s*local\.api_paths[\s\S]*?response_headers_policy_id\s*=\s*aws_cloudfront_response_headers_policy\.api\.id/);
  });

  it("mirror-bridge isolates single-caller brokers, scopes logs, reserves concurrency, and avoids wildcard managed policies (SEC-17)", () => {
    const mb = tf.find((t) => t.path === "modules/mirror-bridge/main.tf")?.code ?? "";
    expect(mb).not.toMatch(/AWSLambdaBasicExecutionRole/);
    const trBroker = resources(mb, "aws_lambda_function").find((r) => r.name === "broker_mirror_translator")?.body ?? "";
    const syBroker = resources(mb, "aws_lambda_function").find((r) => r.name === "broker_mirror_sync")?.body ?? "";
    expect(trBroker).toMatch(/reserved_concurrent_executions\s*=/);
    expect(trBroker).not.toMatch(/contents\s*=\s*"write"/);
    expect(syBroker).toMatch(/contents\s*=\s*"write"/);
    expect(resources(mb, "aws_lambda_permission").map((r) => r.name).sort()).toEqual([
      "broker_mirror_sync_caller",
      "broker_mirror_translator_caller",
      "mirror_webhook_url",
      "mirror_webhook_url_invoke",
    ]);
    for (const fn of resources(mb, "aws_lambda_function")) {
      expect(fn.body, fn.name).toMatch(/reserved_concurrent_executions\s*=/);
    }
    for (const esm of resources(mb, "aws_lambda_event_source_mapping")) {
      expect(esm.body, esm.name).toMatch(/maximum_concurrency\s*=\s*2\b/);
    }
  });

  it("orchestrator replaces AWSLambdaVPCAccessExecutionRole with minimal ENI permissions and scopes scheduler trust (SEC-20)", () => {
    const orch = tf.find((t) => t.path === "modules/orchestrator/main.tf")?.code ?? "";
    expect(orch).not.toMatch(/AWSLambdaVPCAccessExecutionRole/);
    expect(orch).toMatch(/ec2:CreateNetworkInterface/);
    expect(orch).toMatch(/ec2:DeleteNetworkInterface/);
    expect(orch).toMatch(/scheduler\.amazonaws\.com[\s\S]*?aws:SourceAccount/);
  });

  it("hygiene and brokers reserve concurrency by default; GitHub rulesets enforce last-push approval and refs/tags/* (SEC-19, SEC-23)", () => {
    const gabVars = tf.find((t) => t.path === "modules/github-app-broker/variables.tf")?.code ?? "";
    expect(gabVars).toMatch(/variable "hygiene_reserved_concurrency"[\s\S]*?default\s*=\s*40\b/);
    expect(gabVars).toMatch(/variable "broker_reserved_concurrency"[\s\S]*?default\s*=\s*10\b/);
    const gh = tf.find((t) => t.path === "modules/github/main.tf")?.code ?? "";
    const mainRuleset = resources(gh, "github_repository_ruleset").find((r) => r.name === "main")?.body ?? "";
    expect(mainRuleset).toMatch(/require_last_push_approval\s*=\s*true\b/);
    const allTags = resources(gh, "github_repository_ruleset").find((r) => r.name === "all_tags")?.body ?? "";
    expect(allTags).toMatch(/include\s*=\s*\["refs\/tags\/\*"\]/);
  });

  it("runner nftables, squid private_dst, release installers, S3/IAM/SES conditions and systemd units enforce defense-in-depth (SEC-25, SEC-26)", () => {
    const nft = read(join(INFRA, "images/runner/agent/nftables.conf"));
    expect(nft).toContain("meta skuid { 1001, 100000-165535 } counter name runner_dropped drop");
    const squid = read(join(INFRA, "modules/egress-proxy/squid.conf.tftpl"));
    expect(squid).toContain("acl private_dst dst 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16");
    expect(squid).toMatch(/http_access deny private_dst[\s\S]*http_access allow CONNECT/);
    for (const p of ["modules/web-host/install-release.sh.tftpl", "modules/merge-train/install-release.sh.tftpl"]) {
      const s = read(join(INFRA, p));
      expect(s, p).toContain("-K -");
      expect(s, p).not.toContain('--user "$AK:$SK"');
    }
    const rf = tf.find((t) => t.path === "modules/runner-fleet/main.tf")?.code ?? "";
    expect(rf).toMatch(/StringNotEquals\s*=\s*\{\s*"s3:if-none-match"\s*=\s*"\*"\s*\}/);
    expect(rf).toMatch(/budgets\.amazonaws\.com[\s\S]*?aws:SourceAccount/);
    const web = tf.find((t) => t.path === "modules/web-host/main.tf")?.code ?? "";
    expect(web).toMatch(/dlm\.amazonaws\.com[\s\S]*?aws:SourceAccount/);
    const mail = tf.find((t) => t.path === "envs/mail/main.tf")?.code ?? "";
    expect(mail).toMatch(/test\s*=\s*"Null"\s+variable\s*=\s*"ses:Recipients"\s+values\s*=\s*\["false"\]/);
    for (const unit of ["shrincs-api.service", "litestream.service", "shrincs-export.service", "shrincs-snapshot.service"]) {
      expect(read(join(INFRA, "host/systemd", unit)), unit).toMatch(/^ProtectProc=invisible$/m);
    }
    expect(read(join(INFRA, "host/systemd/shrincs-api.service"))).toMatch(/^ExecStartPost=\/bin\/rm -f \/run\/shrincs\/api-secrets\.env$/m);
    const install = read(join(INFRA, "host/install.sh"));
    expect(install).toContain('runuser -u "$SVC_USER"');
    expect(install).toContain('chmod 0600 "${CFG[DB_PATH]}"');
    expect(install).toContain('grep -Fvx "$VERSION"');
  });
});

describe("site content security policy (03 §2.3 A)", () => {
  const REPO = join(INFRA, "..");
  const literal = (text: string, re: RegExp, where: string): string => {
    const m = re.exec(text);
    expect(m, `no CSP string in ${where}`).not.toBeNull();
    return m?.[1] ?? "";
  };
  const web = tf.find((t) => t.path === "modules/web-host/main.tf")?.code ?? "";
  const served = literal(web, /\bsite_csp\s*=\s*"([^"]+)"/, "modules/web-host/main.tf");

  it("lets the browser fetch from the site's own origin only", () => {
    const directives = new Map(served.split(";").map((d) => d.trim().split(/\s+/)).map(([name, ...values]) => [name, values.join(" ")]));
    expect(directives.get("connect-src")).toBe("'self'");
    expect(served).not.toMatch(/https?:/);
    expect(resources(web, "aws_cloudfront_response_headers_policy").find((r) => r.name === "site")?.body).toMatch(/content_security_policy\s*=\s*local\.site_csp\b/);
  });

  // The smoke check and the e2e specs that serve pages under production's policy keep their own copy of it.
  for (const [path, re] of [
    ["scripts/smoke/checks.ts", /export const EXPECTED_CSP = "([^"]+)";/],
    ["tests/e2e/graph.spec.ts", /const CSP = "([^"]+)";/],
    ["tests/e2e/steps.spec.ts", /const CSP = "([^"]+)";/],
  ] as const) {
    it(`${path} pins the policy the site is served with`, () => {
      expect(literal(read(join(REPO, path)), re, path)).toBe(served);
    });
  }
});

describe("providers pinned exactly", () => {
  it("never uses ~> or open ranges in provider versions", () => {
    for (const f of tf) expect(f.code, f.path).not.toMatch(/~>/);
  });
  for (const root of ["bootstrap/versions.tf", "envs/prod/versions.tf", "envs/mail/versions.tf"]) {
    it(`${root} pins every provider to = x.y.z`, () => {
      const f = tf.find((t) => t.path === root);
      expect(f).toBeDefined();
      const versions = [...(f?.code ?? "").matchAll(/^\s*version\s*=\s*"([^"]*)"/gm)].map((m) => m[1]);
      expect(versions.length).toBeGreaterThan(0);
      for (const v of versions) expect(v).toMatch(/^= \d+\.\d+\.\d+$/);
    });
  }
  it("modules declare no provider versions (roots own the pins)", () => {
    for (const f of tf.filter((t) => t.path.startsWith("modules/"))) expect(f.code, f.path).not.toMatch(/^\s*version\s*=/m);
  });
});

describe("repository slug is configuration (03 §2.3 D, ADR 0001)", () => {
  const SLUG = "shrincsnet/shrincs.review";
  it("appears only as variable defaults in envs/prod/variables.tf", () => {
    // Docs and the host api.env.sample (an illustration of the contract) may show the default slug.
    for (const f of allText.filter((t) => !t.path.endsWith(".md") && !t.path.endsWith(".sample"))) {
      const lines = f.text.split("\n").filter((l) => l.includes(SLUG));
      if (lines.length === 0) continue;
      expect(f.path).toBe("envs/prod/variables.tf");
      for (const l of lines) expect(l, f.path).toMatch(/^\s*default\s*=\s*"shrincsnet\/shrincs\.review"\s*$/);
    }
  });
  it("defines content_repo and platform_repo", () => {
    const v = tf.find((t) => t.path === "envs/prod/variables.tf")?.code ?? "";
    expect(v).toMatch(/variable\s+"content_repo"/);
    expect(v).toMatch(/variable\s+"platform_repo"/);
  });
});

describe("runner isolation in IaC (03 §2.3 B, §3.1)", () => {
  const runnerFiles = tf.filter((f) => f.path.startsWith("modules/runner-fleet/"));
  it("runner-fleet has no 0.0.0.0/0 anywhere", () => {
    for (const f of runnerFiles) expect(f.code, f.path).not.toMatch(/0\.0\.0\.0\/0|::\/0/);
  });
  it("runner SG has no ingress rules", () => {
    for (const f of runnerFiles) {
      expect(f.code).not.toMatch(/aws_vpc_security_group_ingress_rule/);
      for (const sg of resources(f.code, "aws_security_group")) expect(sg.body).not.toMatch(/\bingress\b/);
    }
  });
  it("runner security groups and egress rules never target 0.0.0.0/0", () => {
    for (const f of tf) {
      for (const b of resources(f.code, "aws_security_group|aws_vpc_security_group_egress_rule|aws_security_group_rule")) {
        if (/runner/.test(b.name) || /aws_security_group\.runner/.test(b.body)) {
          expect(b.body, `${f.path} ${b.name}`).not.toMatch(/0\.0\.0\.0\/0/);
        }
      }
    }
  });
  it("runner VPC has no internet gateway, NAT or peering", () => {
    const net = tf.find((t) => t.path === "modules/network/main.tf")?.code ?? "";
    for (const kind of ["aws_internet_gateway", "aws_nat_gateway", "aws_vpc_peering_connection", "aws_route"]) {
      for (const b of resources(net, kind)) expect(b.body, `${kind}.${b.name}`).not.toMatch(/aws_vpc\.runners/);
    }
    expect(net).not.toMatch(/aws_nat_gateway|aws_vpc_peering_connection/);
    const rt = resources(net, "aws_route_table").find((b) => b.name === "runners");
    expect(rt?.body).not.toMatch(/\broute\s*\{/);
  });
});

describe("sensitive-changes EventBridge rule (03 §2.3 G; narrowed by the operator 2026-12-10, changes only since 2026-12-15)", () => {
  const obs = read(`${INFRA}modules/observability/main.tf`);
  const rule = resources(obs, "aws_cloudwatch_event_rule").find((b) => b.name === "sensitive_changes");
  const KMS_CONTROL = [
    "CreateKey", "PutKeyPolicy", "EnableKey", "DisableKey", "ScheduleKeyDeletion", "CancelKeyDeletion", "ImportKeyMaterial",
    "DeleteImportedKeyMaterial", "EnableKeyRotation", "DisableKeyRotation", "RotateKeyOnDemand", "CreateGrant", "RevokeGrant",
    "CreateAlias", "DeleteAlias", "UpdateAlias", "UpdateKeyDescription", "ReplicateKey", "UpdatePrimaryRegion", "TagResource", "UntagResource",
  ];
  const OTHER = ["iam.amazonaws.com", "route53.amazonaws.com", "route53domains.amazonaws.com", "cloudtrail.amazonaws.com", "guardduty.amazonaws.com"];
  type Branch = Record<string, unknown[]>;
  const pattern = jsonencodeLiteral(rule?.body ?? "") as { "detail-type": unknown[]; detail: Branch & { $or?: Branch[] } };

  // The subset of EventBridge matching this pattern uses: exact strings and booleans, `anything-but: {prefix}`, and `$or`
  // in `detail`. A field the event lacks never matches.
  const fieldMatches = (allowed: unknown[], v: string | boolean | undefined) =>
    v !== undefined && allowed.some((a) => {
      if (typeof a === "string" || typeof a === "boolean") return a === v;
      if (typeof v !== "string") return false;
      const prefix = (a as { "anything-but"?: { prefix?: unknown } })["anything-but"]?.prefix;
      return typeof prefix === "string" && !v.startsWith(prefix);
    });
  const matches = (eventSource: string, eventName: string, readOnly = false) => {
    const d: Record<string, string | boolean> = { eventSource, eventName, readOnly };
    const branches = pattern.detail.$or ?? [pattern.detail];
    return fieldMatches(pattern["detail-type"], "AWS API Call via CloudTrail") && branches.some((b) => Object.entries(b).every(([k, allowed]) => fieldMatches(allowed, d[k])));
  };

  it("is exactly the operator's pattern: detail-type plus detail.$or (non-KMS mutating non-Get*, KMS control plane only)", () => {
    expect(pattern).toEqual({
      "detail-type": ["AWS API Call via CloudTrail"],
      detail: {
        $or: [
          { eventSource: OTHER, eventName: [{ "anything-but": { prefix: "Get" } }], readOnly: [false] },
          { eventSource: ["kms.amazonaws.com"], eventName: KMS_CONTROL },
        ],
      },
    });
    expect(rule?.body).toMatch(/name\s+= "\$\{var\.name_prefix\}-sensitive-changes"/);
  });

  it("no KMS data-plane call can match; KMS control-plane and other non-Get* changes still alert", () => {
    for (const n of ["Decrypt", "Encrypt", "Sign", "Verify", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext", "GenerateDataKeyPair", "ReEncrypt", "GetPublicKey", "DescribeKey", "ListAliases", "GenerateMac"]) {
      expect(matches("kms.amazonaws.com", n), n).toBe(false);
    }
    for (const n of KMS_CONTROL) expect(matches("kms.amazonaws.com", n), n).toBe(true);
    for (const s of OTHER) {
      expect(matches(s, "GetRole"), s).toBe(false);
      expect(matches(s, "PutRolePolicy"), s).toBe(true);
    }
    expect(matches("s3.amazonaws.com", "PutBucketPolicy")).toBe(false);
  });

  it("read-only calls never alert: CloudTrail searches and IAM listings were 856 of 1,481 alert emails (2026-12-13..15)", () => {
    expect(matches("cloudtrail.amazonaws.com", "LookupEvents", true)).toBe(false);
    for (const n of ["ListAttachedRolePolicies", "ListRolePolicies", "ListRoles", "ListPolicies"]) expect(matches("iam.amazonaws.com", n, true), n).toBe(false);
    for (const n of ["ListHostedZones", "ListResourceRecordSets"]) expect(matches("route53.amazonaws.com", n, true), n).toBe(false);
    // Changes still alert, including turning off the trail or the detector.
    for (const [s, n] of [["cloudtrail.amazonaws.com", "StopLogging"], ["cloudtrail.amazonaws.com", "DeleteTrail"], ["guardduty.amazonaws.com", "DeleteDetector"], ["route53.amazonaws.com", "ChangeResourceRecordSets"], ["iam.amazonaws.com", "CreateAccessKey"]] as const) {
      expect(matches(s, n), `${s} ${n}`).toBe(true);
    }
  });
});
