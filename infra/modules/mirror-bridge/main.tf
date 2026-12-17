# Dedicated AWS mediation infrastructure for clean organizational GitHub mirror forks (`shrincsnet/review-*`).
# Follows shrincs.review's production security model (03 §2.3 D):
#  - Non-exportable aws_kms_external_key for shrincs-mirror-bot (ADR 5005; zero private keys in Terraform state)
#  - Fixed-scope multi-repo token broker constrained strictly to `allowed_mirror_repos` under `shrincsnet/` (Protocol F4)
#  - Isolated webhook Function URL (intentionally not output) -> SQS -> feedback translator -> HMAC-v2 POST /internal/events
#  - DynamoDB single-writer lock & finding<->PR/Issue state table

data "aws_caller_identity" "current" {}

locals {
  prefix            = "${var.name_prefix}-mirror"
  account_id        = data.aws_caller_identity.current.account_id
  allowed_repos_csv = join(",", var.allowed_mirror_repos)
  mirror_key_map = {
    for r in var.allowed_mirror_repos :
    r => trimprefix(split("/", r)[1], "review-")
  }
  kms_admin_actions = [
    "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
    "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
    "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    "kms:ImportKeyMaterial", "kms:DeleteImportedKeyMaterial",
  ]
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# ---- IAM Roles ----
resource "aws_iam_role" "broker_mirror" {
  name               = "${local.prefix}-broker-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "broker_mirror_logs" {
  role       = aws_iam_role.broker_mirror.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role" "mirror_webhook" {
  name               = "${local.prefix}-webhook-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "mirror_webhook_logs" {
  role       = aws_iam_role.mirror_webhook.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role" "mirror_translator" {
  name               = "${local.prefix}-translator-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "mirror_translator_logs" {
  role       = aws_iam_role.mirror_translator.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role" "mirror_sync" {
  name               = "${local.prefix}-sync-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "mirror_sync_logs" {
  role       = aws_iam_role.mirror_sync.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# ---- KMS external key for shrincs-mirror-bot RSA-2048 signing (imported out-of-band on admin box, ADR 5005) ----
resource "aws_kms_external_key" "mirror_app" {
  description             = "shrincs-mirror-bot GitHub App RSA-2048 signing key (clean mirror forks only)"
  key_spec                = "RSA_2048"
  key_usage               = "SIGN_VERIFY"
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministrationNoSigning"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
        Action    = local.kms_admin_actions
        Resource  = "*"
      },
      {
        Sid       = "SignOnlyMirrorBroker"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.broker_mirror.arn }
        Action    = ["kms:Sign", "kms:GetPublicKey"]
        Resource  = "*"
      },
      {
        Sid       = "DenyAllOtherSigners"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["kms:Sign"]
        Resource  = "*"
        Condition = {
          ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.broker_mirror.arn }
        }
      },
    ]
  })
  tags = var.tags
}

resource "aws_kms_alias" "mirror_app" {
  name          = "alias/${local.prefix}-github-app"
  target_key_id = aws_kms_external_key.mirror_app.id
}

resource "aws_iam_role_policy" "broker_mirror_kms" {
  name = "${local.prefix}-broker-kms"
  role = aws_iam_role.broker_mirror.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Sign", "kms:GetPublicKey"]
      Resource = aws_kms_external_key.mirror_app.arn
    }]
  })
}

# ---- Secrets Manager empty container for shrincs-mirror-bot webhook secret (populated out-of-band) ----
resource "aws_secretsmanager_secret" "mirror_webhook" {
  name        = "${var.name_prefix}/mirror-webhook-secret"
  description = "HMAC webhook secret for shrincs-mirror-bot on shrincsnet/review-* clean mirrors"
  tags        = var.tags
}

# ---- DynamoDB state & single-writer lock table ----
resource "aws_dynamodb_table" "mirror_state" {
  name         = "${local.prefix}-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = var.tags
}

# ---- SQS queues (feedback events + sync triggers, each with DLQ) ----
resource "aws_sqs_queue" "feedback_dlq" {
  name                      = "${local.prefix}-feedback-dlq"
  message_retention_seconds = 1209600
  tags                      = var.tags
}

resource "aws_sqs_queue" "feedback" {
  name                       = "${local.prefix}-feedback-events"
  visibility_timeout_seconds = 180
  message_retention_seconds  = 604800
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.feedback_dlq.arn
    maxReceiveCount     = 5
  })
  tags = var.tags
}

resource "aws_sqs_queue" "sync_dlq" {
  name                      = "${local.prefix}-sync-dlq"
  message_retention_seconds = 1209600
  tags                      = var.tags
}

resource "aws_sqs_queue" "sync" {
  name                       = "${local.prefix}-sync-jobs"
  visibility_timeout_seconds = 900
  message_retention_seconds  = 604800
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.sync_dlq.arn
    maxReceiveCount     = 3
  })
  tags = var.tags
}

# ---- Lambda 1: Multi-repo KMS Token Broker (`broker-mirror`) ----
resource "aws_lambda_function" "broker_mirror" {
  function_name                  = "${var.name_prefix}-broker-mirror"
  role                           = aws_iam_role.broker_mirror.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "index.handler"
  filename                       = "${var.lambda_dist_dir}/broker.zip"
  source_code_hash               = fileexists("${var.lambda_dist_dir}/broker.zip") ? filebase64sha256("${var.lambda_dist_dir}/broker.zip") : null
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = var.broker_reserved_concurrency
  environment {
    variables = {
      BROKER_APP             = "mirror"
      BROKER_MODE            = "installation-token"
      BROKER_SCOPE           = jsonencode({ contents = "write", issues = "write", pull_requests = "write" })
      KMS_KEY_ID             = aws_kms_external_key.mirror_app.arn
      GITHUB_APP_ID          = var.mirror_app_id
      GITHUB_INSTALLATION_ID = var.mirror_installation_id
      CONTENT_REPO           = var.allowed_mirror_repos[0]
      ALLOWED_REPOS          = local.allowed_repos_csv
    }
  }
  tags = var.tags
}

# ---- Lambda 2: Isolated Mirror Webhook Ingest (`mirror-webhook` + Function URL) ----
resource "aws_iam_role_policy" "mirror_webhook_access" {
  name = "${local.prefix}-webhook-access"
  role = aws_iam_role.mirror_webhook.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = aws_secretsmanager_secret.mirror_webhook.arn
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.feedback.arn
      },
    ]
  })
}

resource "aws_lambda_function" "mirror_webhook" {
  function_name                  = "${local.prefix}-webhook"
  role                           = aws_iam_role.mirror_webhook.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "index.handler"
  filename                       = "${var.lambda_dist_dir}/mirror-webhook.zip"
  source_code_hash               = fileexists("${var.lambda_dist_dir}/mirror-webhook.zip") ? filebase64sha256("${var.lambda_dist_dir}/mirror-webhook.zip") : null
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = var.webhook_reserved_concurrency
  environment {
    variables = {
      WEBHOOK_SECRET_ARN = aws_secretsmanager_secret.mirror_webhook.arn
      FEEDBACK_QUEUE_URL = aws_sqs_queue.feedback.url
      ALLOWED_REPOS      = local.allowed_repos_csv
      BOT_LOGINS         = "shrincs-mirror-bot[bot],shrincs-review-bot[bot]"
    }
  }
  tags = var.tags
}

# Public Function URL (intentionally not exported as a Terraform output per 03 §2.3 D; fetch via AWS CLI).
resource "aws_lambda_function_url" "mirror_webhook" {
  function_name      = aws_lambda_function.mirror_webhook.function_name
  authorization_type = "NONE"
}

# ---- Lambda 3: SQS Feedback Translator (`mirror-feedback-translator`) ----
resource "aws_iam_role_policy" "mirror_translator_access" {
  name = "${local.prefix}-translator-access"
  role = aws_iam_role.mirror_translator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.feedback.arn
      },
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = var.internal_hmac_secret_arn
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.broker_mirror.arn
      },
    ]
  })
}

resource "aws_lambda_function" "mirror_translator" {
  function_name                  = "${local.prefix}-feedback-translator"
  role                           = aws_iam_role.mirror_translator.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "index.handler"
  filename                       = "${var.lambda_dist_dir}/mirror-feedback-translator.zip"
  source_code_hash               = fileexists("${var.lambda_dist_dir}/mirror-feedback-translator.zip") ? filebase64sha256("${var.lambda_dist_dir}/mirror-feedback-translator.zip") : null
  memory_size                    = 256
  timeout                        = 60
  reserved_concurrent_executions = var.translator_reserved_concurrency
  environment {
    variables = {
      TASK_API_BASE            = var.task_api_base
      INTERNAL_HMAC_SECRET_ARN = var.internal_hmac_secret_arn
      SITE_ORIGIN              = var.site_origin
      MIRROR_KEY_MAP_JSON      = jsonencode(length(var.mirror_key_map) > 0 ? var.mirror_key_map : local.mirror_key_map)
      BROKER_FUNCTION_NAME     = aws_lambda_function.broker_mirror.function_name
      POST_ACK_COMMENTS        = var.post_ack_comments ? "true" : "false"
    }
  }
  tags = var.tags
}

resource "aws_lambda_event_source_mapping" "feedback_sqs" {
  event_source_arn        = aws_sqs_queue.feedback.arn
  function_name           = aws_lambda_function.mirror_translator.arn
  batch_size              = 5
  function_response_types = ["ReportBatchItemFailures"]
}

# ---- Lambda 4: Scheduled Mirror Sync, Reconciler & State Tracker (`mirror-sync`) ----
resource "aws_iam_role_policy" "mirror_sync_access" {
  name = "${local.prefix}-sync-access"
  role = aws_iam_role.mirror_sync.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.sync.arn
      },
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = var.internal_hmac_secret_arn
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.broker_mirror.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:BatchWriteItem", "dynamodb:GetItem", "dynamodb:Query"]
        Resource = aws_dynamodb_table.mirror_state.arn
      },
    ]
  })
}

resource "aws_lambda_function" "mirror_sync" {
  function_name                  = "${local.prefix}-sync"
  role                           = aws_iam_role.mirror_sync.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "index.handler"
  filename                       = "${var.lambda_dist_dir}/mirror-sync.zip"
  source_code_hash               = fileexists("${var.lambda_dist_dir}/mirror-sync.zip") ? filebase64sha256("${var.lambda_dist_dir}/mirror-sync.zip") : null
  memory_size                    = 4096
  timeout                        = 900
  reserved_concurrent_executions = var.sync_reserved_concurrency
  ephemeral_storage {
    size = 2048
  }
  environment {
    variables = {
      CONTENT_REPO             = var.content_repo
      TASK_API_BASE            = var.task_api_base
      SITE_ORIGIN              = var.site_origin
      INTERNAL_HMAC_SECRET_ARN = var.internal_hmac_secret_arn
      BROKER_FUNCTION_NAME     = aws_lambda_function.broker_mirror.function_name
      STATE_TABLE              = aws_dynamodb_table.mirror_state.name
      MAX_NEW_PER_RUN          = tostring(var.sync_max_new_per_run)
      MAX_NEW_PER_MIRROR       = tostring(var.sync_max_new_per_mirror)
    }
  }
  tags = var.tags
}

resource "aws_lambda_event_source_mapping" "sync_sqs" {
  event_source_arn        = aws_sqs_queue.sync.arn
  function_name           = aws_lambda_function.mirror_sync.arn
  batch_size              = 1
  function_response_types = ["ReportBatchItemFailures"]
}

# ---- EventBridge 6-hour sync schedule & 15-minute reconciler schedule ----
resource "aws_cloudwatch_event_rule" "mirror_sync_hourly" {
  name                = "${local.prefix}-sync-hourly"
  description         = "Periodic clean mirror reconciliation, accepted-finding publisher, and DynamoDB tracking trigger"
  schedule_expression = var.sync_schedule
  state               = var.enabled ? "ENABLED" : "DISABLED"
  tags                = var.tags
}

resource "aws_sqs_queue_policy" "sync_eventbridge" {
  queue_url = aws_sqs_queue.sync.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridgeMirrorSync"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.sync.arn
      Condition = {
        ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.mirror_sync_hourly.arn }
      }
    }]
  })
}

resource "aws_cloudwatch_event_target" "mirror_sync_sqs" {
  rule = aws_cloudwatch_event_rule.mirror_sync_hourly.name
  arn  = aws_sqs_queue.sync.arn
  input = jsonencode({
    source = "eventbridge.6h"
    action = "sync-all"
  })
}

resource "aws_cloudwatch_event_rule" "mirror_reconciler" {
  name                = "${local.prefix}-reconciler-15m"
  description         = "15-minute webhook delivery replay and mirror label reconciliation backstop"
  schedule_expression = var.reconcile_schedule
  state               = var.enabled ? "ENABLED" : "DISABLED"
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "mirror_reconciler" {
  rule = aws_cloudwatch_event_rule.mirror_reconciler.name
  arn  = aws_lambda_function.mirror_sync.arn
  input = jsonencode({
    source          = "eventbridge.15m"
    action          = "reconcile"
    maxNewPerRun    = 0
    maxNewPerMirror = 0
  })
}

resource "aws_lambda_permission" "mirror_reconciler" {
  statement_id  = "AllowEventBridgeMirrorReconciler"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.mirror_sync.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.mirror_reconciler.arn
}
