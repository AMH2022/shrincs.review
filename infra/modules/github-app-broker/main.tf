# github-app-broker: KMS-held GitHub App keys, one broker per caller with a fixed scope,
# webhook-ingest (function URL), reconciler, hygiene, merge-queue, and the shared internal HMAC secret.
# 03 §2.3 D ("Where private keys live", "Webhook flow"), §2.3 E, §3.2. REQ-751, REQ-1306, REQ-1308.
# Threats T-08, T-09, T-14, T-15, T-31, A-05.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  lambda_arn = "arn:aws:lambda:${var.region}:${local.account_id}:function"

  # "queue" once both IDs are set (after the key import, key-rotation runbook); "bot" until then.
  queue_app = var.queue_app_id != "" && var.queue_installation_id != "" ? "queue" : "bot"

  # Merge train (ADR 5098): its own App (merge_train_app = "train"), or for the first run the queue App, whose key is
  # already imported and which is already a bypass actor on Ruleset M (owner decision 2026-12-14). The scope stays within
  # what that App holds: the queue App has no checks or merge_queues permission, so the train then reads those through
  # what contents and pull_requests read give it, and confirms each gate's App over REST before a batch.
  train_app         = var.merge_train_app == "queue" ? "queue" : "train"
  train_read        = var.merge_train_app == "queue" ? { contents = "read", pull_requests = "read" } : { contents = "read", pull_requests = "read", checks = "read", merge_queues = "read" }
  train_permissions = var.merge_train_mode == "live" ? merge(local.train_read, { contents = "write", pull_requests = "write" }) : local.train_read

  hygiene_permissions = merge(
    { contents = "read", checks = "write", issues = "write", pull_requests = "write", discussions = "write" },
    var.verify_merge_group_ci ? { actions = "read", merge_queues = "read" } : {},
  )

  # Fixed scope per broker; the broker never trusts a scope requested in the caller's event.
  # `enabled` uses only plan-time-known values; caller ARNs may be unknown until apply.
  fixed_broker_defs = {
    hygiene = { enabled = true, app = "bot", caller = aws_iam_role.fn["hygiene"].arn, mode = "installation-token", permissions = local.hygiene_permissions }
    # The merge-queue Lambda mints from its own App once one is configured, so its GitHub calls do not spend the
    # hourly limit the gate needs (2026-12-13: one shared installation limit ran out and the queue froze). The gate
    # stays on the bot App: Ruleset M accepts `shrincs-gate` only from it.
    merge = { enabled = true, app = local.queue_app, caller = aws_iam_role.fn["merge-queue"].arn, mode = "installation-token", permissions = { contents = "write", pull_requests = "write" } }
    # The gate's reads (GET only) mint from the queue App once one is configured: they then spend that installation's
    # hourly limit, and the bot App's limit is left for the check runs and comments only it may write (2026-12-13:
    # the gate alone used 15,000 calls in about half an hour, and merge groups went without a result until the
    # reset). Read scope only; the repository is public.
    "hygiene-read" = { enabled = local.queue_app == "queue", app = "queue", caller = aws_iam_role.fn["hygiene"].arn, mode = "installation-token", permissions = { contents = "read", pull_requests = "read" } }
    reconciler     = { enabled = true, app = "bot", caller = aws_iam_role.fn["reconciler"].arn, mode = "reconciler", permissions = {} }
    sweeper        = { enabled = true, app = "bot", caller = aws_iam_role.fn["sweeper"].arn, mode = "installation-token", permissions = { pull_requests = "write", issues = "write", discussions = "write", checks = "read", contents = "read" } }
    dispatcher     = { enabled = var.enable_runner_fleet, app = "bot", caller = var.callers.dispatcher, mode = "installation-token", permissions = { contents = "read" } }
    collector      = { enabled = var.enable_runner_fleet, app = "bot", caller = var.callers.collector, mode = "installation-token", permissions = { checks = "write" } }
    webhost        = { enabled = var.enable_prelaunch_brokers, app = "bot", caller = var.callers.webhost, mode = "installation-token", permissions = { contents = "read" } }
    deployer       = { enabled = var.enable_prelaunch_brokers || var.enable_deployer_broker, app = "bot", caller = var.callers.deployer, mode = "installation-token", permissions = { contents = "read" } }
    # API host bug reports (POST /api/v1/reports/bug, MCP report_bug): issues only, never pre-launch-gated.
    reporter     = { enabled = true, app = "bot", caller = var.callers.reporter, mode = "installation-token", permissions = { issues = "write" } }
    orchestrator = { enabled = var.enable_orchestrator, app = "orchestrator", caller = var.callers.orchestrator, mode = "installation-token", permissions = { contents = "write", pull_requests = "write", issues = "write", discussions = "write" } }
    # Merge-train host (ADR 5098): read-only in dry-run; contents and pull_requests write only when live.
    train = { enabled = var.enable_merge_train, app = local.train_app, caller = var.callers.train, mode = "installation-token", permissions = local.train_permissions }
    # broker-backup is disabled (owner decision): no caller exists.
  }
  # One read-only broker per extra reader App (var.reader_apps): the gate spreads its reads over all of them.
  reader_broker_defs = { for app, ids in var.reader_apps : "hygiene-read-${app}" => { enabled = true, app = app, caller = aws_iam_role.fn["hygiene"].arn, mode = "installation-token", permissions = { contents = "read", pull_requests = "read" } } }
  broker_defs        = merge(local.fixed_broker_defs, local.reader_broker_defs)
  # Brokers the gate may ask for a read token: dedicated reader_apps only when configured (leaving the queue App to
  # merge-queue), else falling back to hygiene-read when enabled.
  hygiene_read_candidates = length(var.reader_apps) > 0 ? sort(keys(local.reader_broker_defs)) : ["hygiene-read"]
  hygiene_read_brokers    = [for k in local.hygiene_read_candidates : k if contains(keys(local.brokers), k)]
  # The train App's key exists only while the train is enabled (ADR 5098).
  train_keyed = var.enable_merge_train && var.merge_train_app == "train"
  app_keys    = merge(var.app_keys, { for app, ids in var.reader_apps : "${app}-1" => { app = app } }, local.train_keyed ? { "train-1" = { app = "train" } } : {})
  active_keys = merge(var.active_keys, { for app, ids in var.reader_apps : app => "${app}-1" }, local.train_keyed ? { train = "train-1" } : {})
  brokers     = { for k, v in local.broker_defs : k => v if v.enabled }

  # Key-policy principals allowed to sign with each App's key.
  signers = { for app in concat(["bot", "orchestrator", "queue", "train"], keys(var.reader_apps)) : app => [for k, r in aws_iam_role.broker : r.arn if local.brokers[k].app == app] }
  # Everything an administrator needs, including GetParametersForImport/ImportKeyMaterial; no Sign/Verify.
  kms_admin_actions = [
    "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*", "kms:Revoke*",
    "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource", "kms:UntagResource",
    "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:ImportKeyMaterial",
  ]

  app_ids = merge({
    bot          = { app_id = var.bot_app_id, installation_id = var.bot_installation_id }
    orchestrator = { app_id = var.orchestrator_app_id, installation_id = var.orchestrator_installation_id }
    queue        = { app_id = var.queue_app_id, installation_id = var.queue_installation_id }
    train        = { app_id = var.train_app_id, installation_id = var.train_installation_id }
  }, var.reader_apps)

  fn_names = toset(["webhook-ingest", "hygiene", "merge-queue", "reconciler", "sweeper"])
  zips     = merge({ for n in local.fn_names : n => "${var.lambda_dist_dir}/${n}.zip" }, { broker = "${var.lambda_dist_dir}/broker.zip" })

  queue_arns = [for a in [var.jobs_queue_arn, var.orchestrator_events_queue_arn, var.train_events_queue_arn] : a if a != null && a != ""]

  # Exactly the REQUIRED_ENV of each infra/lambdas/<name>/main.ts (AWS_REGION is set by Lambda itself),
  # plus the common env on aws_lambda_function.fn. A queue that does not exist yet is "disabled".
  fn_env = {
    "webhook-ingest" = {
      WEBHOOK_SECRET_ARN          = aws_secretsmanager_secret.webhook.arn
      AUDIT_BUCKET                = aws_s3_bucket.audit.bucket
      JOB_QUEUE_URL               = var.jobs_queue_url == null ? "disabled" : var.jobs_queue_url
      ORCHESTRATOR_QUEUE_URL      = var.orchestrator_events_queue_url == null ? "disabled" : var.orchestrator_events_queue_url
      TRAIN_QUEUE_URL             = var.train_events_queue_url == null ? "disabled" : var.train_events_queue_url
      HYGIENE_FUNCTION_NAME       = "${var.name_prefix}-hygiene"
      MERGE_QUEUE_FUNCTION_NAME   = "${var.name_prefix}-merge-queue"
      SITE_DEPLOYER_FUNCTION_NAME = var.site_deployer_function_name
      MAX_BODY_BYTES              = tostring(var.webhook_max_body_bytes)
      BOT_SENDER_LOGINS           = join(",", var.bot_sender_logins)
    }
    hygiene = {
      BROKER_FUNCTION_NAME       = "${var.name_prefix}-broker-hygiene"
      VERIFY_MERGE_GROUP_CI      = tostring(var.verify_merge_group_ci)
      QUEUE_CI_BUCKET            = aws_s3_bucket.audit.id
      ORCHESTRATOR_BOT_USER_ID   = var.orchestrator_bot_user_id
      DISCUSSION_QUEUE_URL       = aws_sqs_queue.discussions.url
      DISCUSSION_RATE_PER_MINUTE = tostring(var.discussion_rate_per_minute)
      DISCUSSION_RATE_PER_HOUR   = tostring(var.discussion_rate_per_hour)
      # Empty when no queue App is configured: the gate then reads with its own token.
      READ_BROKER_FUNCTION_NAME = join(",", [for k in local.hygiene_read_brokers : "${var.name_prefix}-broker-${k}"])
    }
    "merge-queue" = {
      BROKER_FUNCTION_NAME   = "${var.name_prefix}-broker-merge"
      HYGIENE_FUNCTION_NAME  = "${var.name_prefix}-hygiene"
      QUEUE_CI_BUCKET        = aws_s3_bucket.audit.bucket
      WAIT_FOR_CHECKS        = "true"
      REQUIRE_CI_MERGE_GROUP = "true"
      MAX_QUEUE_REMOVALS     = "5"
      MAX_SCAN_PAGES         = "50"
      MAX_ENQUEUE_PER_RUN    = "250"
      MAX_API_CALLS_PER_RUN  = "1500"
      DIRECT_MERGE_RECORDS   = "false"
      DIRECT_MERGE_PACE_MS   = "150"
      # ADR 5098: leave record-only PRs to the merge train. Exclusive with DIRECT_MERGE_RECORDS (the Lambda refuses both).
      HAND_OFF_RECORDS_TO_TRAIN = tostring(var.merge_train_handoff)
    }
    reconciler = {
      BROKER_FUNCTION_NAME  = "${var.name_prefix}-broker-reconciler"
      HYGIENE_FUNCTION_NAME = "${var.name_prefix}-hygiene"
      CHECKPOINT_BUCKET     = aws_s3_bucket.audit.bucket
    }
    sweeper = {
      BROKER_FUNCTION_NAME     = "${var.name_prefix}-broker-sweeper"
      CHECKPOINT_BUCKET        = aws_s3_bucket.audit.bucket
      MAX_API_CALLS_PER_RUN    = "2500"
      RESWEEP_INTERVAL_MINUTES = "45"
      CONFLICT_CLOSE_DAYS      = "0.25"
      STALE_WARN_DAYS          = "0.25"
      STALE_CLOSE_DAYS         = "0.5"
    }
  }
  fn_settings = {
    # hygiene has 2048 MB: at 512 MB a gate evaluation took 30 to 50 s on 2026-12-12, some reached the 60 s
    # timeout, and memory peaked at 373 MB. Lambda CPU scales with memory.
    # hygiene has 180 s: an evaluation reads and validates the whole tree, which grew from 419 to 1,319 tasks on
    # 2026-12-13. From 04:00 to 04:30 UTC the median evaluation ended at the 60 s timeout (about 550 timeouts),
    # each one a gate that was never posted. hygiene/queue-attempt.ts holds its reservation longer than this.
    # Raised 2026-12-13 (owner: "expand all memory and overhead so our deployments don't choke"): in the previous
    # 24 h hygiene peaked at 2048/2048 MB and 158/180 s, merge-queue reached its 120 s timeout, webhook-ingest
    # 26/30 s and sweeper 241/256 MB. Hygiene is the costly one (about 930,000 billed seconds a day), so it gets
    # 3 GB rather than more.
    "webhook-ingest" = { memory = 512, timeout = 60, reserved = var.webhook_reserved_concurrency }
    # Raised 2026-12-15 to 8192 MB: with the merge train asking for verdicts 10 PRs at a time (ADR 5098) a typical
    # invocation used 1,900 MB and some reached 3,070/3,072 MB and died with Runtime.OutOfMemory; the train then
    # parks those PRs for two minutes, and verdicts took one to two minutes. Capped via hygiene_reserved_concurrency
    # so burst traffic cannot consume the unreserved pool and deadlock broker-* calls.
    hygiene       = { memory = 8192, timeout = 300, reserved = var.hygiene_reserved_concurrency }
    "merge-queue" = { memory = 512, timeout = 300, reserved = var.merge_queue_reserved_concurrency }
    reconciler    = { memory = 512, timeout = 300, reserved = 1 }
    sweeper       = { memory = 1024, timeout = 600, reserved = 1 }
  }
}

# ---------------------------------------------------------------- KMS: imported App keys (no key material here)

# The owner imports key material from /dev/shm on the admin box (runbook key-rotation.md). IaC never sees it.
resource "aws_kms_external_key" "app" {
  for_each    = local.app_keys
  description = "${var.name_prefix} GitHub App ${each.value.app} key (${each.key}), imported, non-exportable"
  key_spec    = "RSA_2048"
  key_usage   = "SIGN_VERIFY"
  # `enabled` is deliberately not set (ADR 5005). A key without imported material is PendingImport and AWS
  # cannot enable it, so `enabled = true` planned false -> true on every plan (orchestrator-1 before its App
  # exists). Left unset, the provider reads the real state: false while PendingImport, true once
  # `aws kms import-key-material` has run. Disable a key with `aws kms disable-key` (kill-switches runbook).
  # Administration (including the key-material import) for the account, never Sign/Verify; kms:Sign only for
  # this App's broker roles, and an explicit Deny for every other principal.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "AccountAdministrationNoSigning"
          Effect    = "Allow"
          Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
          Action    = local.kms_admin_actions
          Resource  = "*"
        },
      ],
      length(local.signers[each.value.app]) == 0 ? [] : [
        {
          Sid       = "SignOnlyThisAppsBrokers"
          Effect    = "Allow"
          Principal = { AWS = local.signers[each.value.app] }
          Action    = ["kms:Sign", "kms:DescribeKey", "kms:GetPublicKey"]
          Resource  = "*"
        },
      ],
      [
        merge(
          {
            Sid       = "DenySignToEveryoneElse"
            Effect    = "Deny"
            Principal = { AWS = "*" }
            Action    = "kms:Sign"
            Resource  = "*"
          },
          length(local.signers[each.value.app]) == 0 ? {} : {
            Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.signers[each.value.app] } }
          },
        ),
      ],
    )
  })
  tags = { "shrincs:role" = "broker", "shrincs:app" = each.value.app }
}

resource "aws_kms_alias" "app" {
  for_each      = local.active_keys
  name          = "alias/${var.name_prefix}-${each.key}-app"
  target_key_id = aws_kms_external_key.app[each.value].id
}

# ---------------------------------------------------------------- secret containers (empty; filled out of band)

resource "aws_secretsmanager_secret" "webhook" {
  name                    = "${var.name_prefix}/github-webhook-secret"
  description             = "GitHub App webhook secret. Readable by webhook-ingest only. Value set from the admin box."
  recovery_window_in_days = 7
  tags                    = { "shrincs:role" = "webhook-ingest" }
}

# The ONE internal HMAC key (checker/src/internal-hmac.ts) shared by the API host and the internal callers.
resource "aws_secretsmanager_secret" "internal_hmac" {
  name                    = "${var.name_prefix}/internal-hmac"
  description             = "Shared internal HMAC key for /internal/* (checker/src/internal-hmac.ts). Value set from the admin box."
  recovery_window_in_days = 7
  tags                    = { "shrincs:role" = "internal-hmac" }
}

# ---------------------------------------------------------------- audit bucket (webhook payloads, dedup)

resource "aws_s3_bucket" "audit" {
  bucket = "${var.name_prefix}-webhook-audit-${local.account_id}"
  tags   = { "shrincs:role" = "webhook-ingest" }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Versioned so an overwrite of audit/ never loses the original. Object Lock is not used: the bucket also
# holds the dedup/ markers and the reconciler/sweeper checkpoints, which are deleted or rewritten.
resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TlsOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket     = aws_s3_bucket.audit.id
  depends_on = [aws_s3_bucket_versioning.audit]
  rule {
    id     = "abort-incomplete-mpu"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
  rule {
    id     = "audit-1y"
    status = "Enabled"
    filter {
      prefix = "audit/"
    }
    expiration {
      days = var.audit_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = var.audit_retention_days
    }
  }
  rule {
    # Kept as long as audit/: once a marker expires, a captured body could be replayed.
    id     = "dedup-retention"
    status = "Enabled"
    filter {
      prefix = "dedup/"
    }
    expiration {
      days = var.audit_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }
  rule {
    id     = "queue-ci-attempts"
    status = "Enabled"
    filter {
      prefix = "queue-ci/"
    }
    expiration {
      days = 7
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }
  dynamic "rule" {
    for_each = toset(["reconciler/", "sweeper/", "merge-queue/"])
    content {
      id     = "checkpoint-versions-${trimsuffix(rule.value, "/")}"
      status = "Enabled"
      filter {
        prefix = rule.value
      }
      noncurrent_version_expiration {
        noncurrent_days = 7
      }
    }
  }
}

# ---------------------------------------------------------------- Discussion-creation token bucket

resource "aws_sqs_queue" "discussions" {
  name                       = "${var.name_prefix}-discussions"
  visibility_timeout_seconds = 360 # 6x the hygiene timeout
  sqs_managed_sse_enabled    = true
}

# ---------------------------------------------------------------- Lambda plumbing

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  for_each           = local.fn_names
  name               = "${var.name_prefix}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = { "shrincs:role" = each.key }
}

resource "aws_iam_role" "broker" {
  for_each           = local.brokers
  name               = "${var.name_prefix}-broker-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = { "shrincs:role" = "broker" }
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.fn_names
  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = var.lambda_log_retention_days
}

resource "aws_cloudwatch_log_group" "broker" {
  for_each          = local.brokers
  name              = "/aws/lambda/${var.name_prefix}-broker-${each.key}"
  retention_in_days = var.lambda_log_retention_days
}

resource "aws_iam_role_policy" "broker" {
  for_each = local.brokers
  name     = "broker"
  role     = aws_iam_role.broker[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SignWithOwnAppKeyOnly"
        Effect   = "Allow"
        Action   = ["kms:Sign", "kms:DescribeKey"]
        Resource = [for k, key in aws_kms_external_key.app : key.arn if local.app_keys[k].app == each.value.app]
      },
      {
        Sid      = "Logs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.broker[each.key].arn}:*"
      }
    ]
  })
}

# One broker.zip, deployed once per caller with a fixed-scope configuration.
resource "aws_lambda_function" "broker" {
  for_each                       = local.brokers
  function_name                  = "${var.name_prefix}-broker-${each.key}"
  role                           = aws_iam_role.broker[each.key].arn
  filename                       = local.zips.broker
  source_code_hash               = fileexists(local.zips.broker) ? filebase64sha256(local.zips.broker) : null
  handler                        = "index.handler"
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = lookup(var.broker_reserved_concurrency_overrides, each.key, var.broker_reserved_concurrency)

  environment {
    # infra/lambdas/broker/main.ts: BROKER_SCOPE is required unless BROKER_MODE=reconciler.
    variables = merge(
      {
        BROKER_NAME            = each.key
        BROKER_MODE            = each.value.mode
        BROKER_APP             = each.value.app
        KMS_KEY_ID             = aws_kms_alias.app[each.value.app].name
        GITHUB_APP_ID          = local.app_ids[each.value.app].app_id
        GITHUB_INSTALLATION_ID = local.app_ids[each.value.app].installation_id
        CONTENT_REPO           = var.content_repo
        TOKEN_CACHE_SECONDS    = tostring(var.token_cache_seconds)
      },
      each.value.mode == "reconciler" ? {} : { BROKER_SCOPE = jsonencode(each.value.permissions) },
    )
  }
  lifecycle {
    precondition {
      condition     = local.app_ids[each.value.app].app_id != "" && local.app_ids[each.value.app].installation_id != ""
      error_message = "broker-${each.key} needs the ${each.value.app} App ID and installation ID (register the App first; its webhook can be set later)."
    }
  }
  depends_on = [aws_cloudwatch_log_group.broker]
  tags       = { "shrincs:role" = "broker" }
}

# Each broker's resource policy allows exactly one caller role.
resource "aws_lambda_permission" "broker_caller" {
  for_each      = local.brokers
  statement_id  = "only-caller"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.broker[each.key].function_name
  principal     = each.value.caller
}

# ---------------------------------------------------------------- webhook-ingest, hygiene, merge-queue, reconciler

resource "aws_iam_role_policy" "webhook_ingest" {
  name = "webhook-ingest"
  role = aws_iam_role.fn["webhook-ingest"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        { Sid = "Secrets", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = [aws_secretsmanager_secret.webhook.arn, aws_secretsmanager_secret.internal_hmac.arn] },
        # dedup/<delivery> markers (create-if-absent, removed again on a failed fan-out); audit/ is write-only.
        { Sid = "DedupMarkers", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${aws_s3_bucket.audit.arn}/dedup/*" },
        { Sid = "AuditWriteOnly", Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.audit.arn}/audit/*" },
        # Without ListBucket a missing marker is 403, not 404, and every delivery would fail (ADR 5026).
        { Sid = "DedupList", Effect = "Allow", Action = "s3:ListBucket", Resource = aws_s3_bucket.audit.arn, Condition = { StringLike = { "s3:prefix" = ["dedup/*"] } } },
        { Sid = "FanOut", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = [aws_lambda_function.fn["hygiene"].arn, aws_lambda_function.fn["merge-queue"].arn, "${local.lambda_arn}:${var.site_deployer_function_name}"] },
        { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.fn["webhook-ingest"].arn}:*" },
      ],
      length(local.queue_arns) == 0 ? [] : [{ Sid = "Queues", Effect = "Allow", Action = "sqs:SendMessage", Resource = local.queue_arns }],
    )
  })
}

resource "aws_iam_role_policy" "hygiene" {
  name = "hygiene"
  role = aws_iam_role.fn["hygiene"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        { Sid = "BrokerHygieneOnly", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = [for k in concat(["hygiene"], local.hygiene_read_brokers) : aws_lambda_function.broker[k].arn] },
        { Sid = "InternalHmac", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.internal_hmac.arn },
        { Sid = "DiscussionBucket", Effect = "Allow", Action = ["sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], Resource = aws_sqs_queue.discussions.arn },
        { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.fn["hygiene"].arn}:*" },
      ],
      var.verify_merge_group_ci ? [{ Sid = "QueueCiAttempts", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/queue-ci/*" }] : [],
    )
  })
}

resource "aws_iam_role_policy" "merge_queue" {
  name = "merge-queue"
  role = aws_iam_role.fn["merge-queue"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "BrokerMergeOnly", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.broker["merge"].arn },
      # Gate backstop (ADR 5034): ask hygiene again for the gate of a merge group at the head of the queue.
      { Sid = "GroupGateViaHygiene", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.fn["hygiene"].arn },
      { Sid = "ScanCursor", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/merge-queue/*" },
      { Sid = "ScanCursorList", Effect = "Allow", Action = "s3:ListBucket", Resource = aws_s3_bucket.audit.arn, Condition = { StringLike = { "s3:prefix" = ["merge-queue/*"] } } },
      { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.fn["merge-queue"].arn}:*" }
    ]
  })
}

resource "aws_iam_role_policy" "reconciler" {
  name = "reconciler"
  role = aws_iam_role.fn["reconciler"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "BrokerReconcilerOnly", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.broker["reconciler"].arn },
      { Sid = "ResyncViaHygiene", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.fn["hygiene"].arn },
      { Sid = "InternalHmac", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.internal_hmac.arn },
      { Sid = "Checkpoint", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/reconciler/*" },
      { Sid = "CheckpointList", Effect = "Allow", Action = "s3:ListBucket", Resource = aws_s3_bucket.audit.arn, Condition = { StringLike = { "s3:prefix" = ["reconciler/*"] } } },
      { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.fn["reconciler"].arn}:*" }
    ]
  })
}

# The stale-PR sweeper (03 §3.2): part of the base deploy, its own broker-sweeper, hourly.
resource "aws_iam_role_policy" "sweeper" {
  name = "sweeper"
  role = aws_iam_role.fn["sweeper"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "BrokerSweeperOnly", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.broker["sweeper"].arn },
      { Sid = "InternalHmac", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.internal_hmac.arn },
      { Sid = "Checkpoint", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.audit.arn}/sweeper/*" },
      { Sid = "CheckpointList", Effect = "Allow", Action = "s3:ListBucket", Resource = aws_s3_bucket.audit.arn, Condition = { StringLike = { "s3:prefix" = ["sweeper/*"] } } },
      { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.fn["sweeper"].arn}:*" }
    ]
  })
}

resource "aws_lambda_function" "fn" {
  for_each                       = local.fn_names
  function_name                  = "${var.name_prefix}-${each.key}"
  role                           = aws_iam_role.fn[each.key].arn
  filename                       = local.zips[each.key]
  source_code_hash               = fileexists(local.zips[each.key]) ? filebase64sha256(local.zips[each.key]) : null
  handler                        = "index.handler"
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  memory_size                    = local.fn_settings[each.key].memory
  timeout                        = local.fn_settings[each.key].timeout
  reserved_concurrent_executions = local.fn_settings[each.key].reserved

  # The gate unpacks each PR head and merge group under /tmp and a warm instance keeps them: on 2026-12-13 the default
  # 512 MB filled and it failed with ENOSPC on most merge groups until the size was raised. The sweeper unpacks main
  # once per run: more than the 1 GiB lib/tar.ts allows, as every small file takes whole disk blocks.
  ephemeral_storage {
    size = lookup({ hygiene = 10240, sweeper = 3072 }, each.key, 512)
  }

  environment {
    variables = merge(
      {
        CONTENT_REPO             = var.content_repo
        PLATFORM_REPO            = var.platform_repo
        TASK_API_BASE            = var.task_api_base
        INTERNAL_HMAC_SECRET_ARN = aws_secretsmanager_secret.internal_hmac.arn
      },
      local.fn_env[each.key],
      each.key == "webhook-ingest" && length(var.bot_sender_ids) > 0 ? { BOT_SENDER_IDS = join(",", var.bot_sender_ids) } : {},
    )
  }

  depends_on = [aws_cloudwatch_log_group.fn]
  tags       = { "shrincs:role" = each.key }
}

# Public, unauthenticated at the AWS layer; HMAC is verified in code before any write.
# The URL is deliberately NOT exported as an output (03 §2.3 D step 1). Read it with
# `aws lambda get-function-url-config` when registering the App webhook.
resource "aws_lambda_function_url" "webhook" {
  function_name      = aws_lambda_function.fn["webhook-ingest"].function_name
  authorization_type = "NONE"
}

# Merge train (ADR 5098): the train host's role may invoke hygiene synchronously for train.verdict. Hygiene's handler
# answers that kind with an evaluation only (no check run, label or comment).
resource "aws_lambda_permission" "hygiene_train_verdict" {
  count         = var.enable_merge_train ? 1 : 0
  statement_id  = "merge-train-verdict"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["hygiene"].function_name
  principal     = var.callers.train
}

resource "aws_lambda_permission" "webhook_url" {
  statement_id           = "public-function-url"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn["webhook-ingest"].function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

# Invocation through the function URL only (never a direct Invoke by another account).
resource "aws_lambda_permission" "webhook_url_invoke" {
  statement_id             = "public-function-url-invoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.fn["webhook-ingest"].function_name
  principal                = "*"
  invoked_via_function_url = true
}

resource "aws_lambda_event_source_mapping" "discussions" {
  event_source_arn = aws_sqs_queue.discussions.arn
  function_name    = aws_lambda_function.fn["hygiene"].arn
  batch_size       = 1
  scaling_config {
    maximum_concurrency = 2 # SQS minimum; the per-minute/per-hour bucket is enforced in code
  }
}

resource "aws_cloudwatch_event_rule" "scheduled" {
  for_each            = { "merge-queue" = var.merge_queue_schedule, reconciler = var.reconciler_schedule, sweeper = var.sweeper_schedule }
  name                = "${var.name_prefix}-${each.key}"
  schedule_expression = each.value
}

resource "aws_cloudwatch_event_target" "scheduled" {
  for_each = aws_cloudwatch_event_rule.scheduled
  rule     = each.value.name
  arn      = aws_lambda_function.fn[each.key].arn
}

# A failed reconciler run has already saved its checkpoint and ends with one summarised error (ADR 5061); the next
# scheduled run is the retry, so the two default async retries would only multiply broker calls and alarm noise.
resource "aws_lambda_function_event_invoke_config" "reconciler" {
  function_name          = aws_lambda_function.fn["reconciler"].function_name
  maximum_retry_attempts = 0
}

resource "aws_lambda_permission" "scheduled" {
  for_each      = aws_cloudwatch_event_rule.scheduled
  statement_id  = "events-schedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn[each.key].function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value.arn
}
