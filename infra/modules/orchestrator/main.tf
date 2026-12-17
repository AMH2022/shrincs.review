# orchestrator: component C. A Lambda in the private orchestrator subnet; internet only through the egress
# proxy. Hourly EventBridge Scheduler pass plus debounced passes from an SQS event queue.
# 03 §2.3 C, §3.2 (orchestrator row). 01 REQ-801, REQ-812, REQ-816, REQ-817. Threats T-20, T-21, A-01, A-10.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  fn_name    = "${var.name_prefix}-orchestrator"
  zip        = "${var.lambda_dist_dir}/orchestrator.zip"
  broker_arn = "arn:aws:lambda:${var.region}:${local.account_id}:function:${var.broker_function_name}"

  # Provider API-key secrets exist only for the enabled non-Bedrock providers (Bedrock uses IAM).
  key_providers = toset([for p in var.providers_enabled : p if p != "bedrock"])
  use_bedrock   = contains(var.providers_enabled, "bedrock")

  bedrock_resources = concat(
    ["arn:aws:bedrock:${var.region}:${local.account_id}:inference-profile/${var.bedrock_inference_profile_id}"],
    var.bedrock_foundation_model_arns,
  )

  # Non-LLM policy executor: only triage: labels, never comments (01 §7.4, REQ-817).
  executor_policy = {
    allowed_label_prefixes = ["triage:"]
    denied_label_prefixes  = ["kind:", "state:", "sev:", "hygiene:", "gate:"]
    allow_comments         = false
    allowed_branch_prefix  = "orchestrator/"
    caps                   = var.executor_caps
  }

  # S3 and DynamoDB go through the gateway endpoints, never the proxy.
  no_proxy = join(",", ["dynamodb.${var.region}.amazonaws.com", "s3.${var.region}.amazonaws.com", ".s3.${var.region}.amazonaws.com"])
}

# ---------------------------------------------------------------- network: egress only to the proxy (+ gateway endpoints)

data "aws_ec2_managed_prefix_list" "dynamodb" {
  name = "com.amazonaws.${var.region}.dynamodb"
}

resource "aws_security_group" "orchestrator" {
  name        = "${var.name_prefix}-orchestrator"
  description = "Orchestrator: no inbound; egress only to the egress proxy and the DynamoDB gateway endpoint"
  vpc_id      = var.vpc_id
  tags        = { "shrincs:role" = "orchestrator" }
}

resource "aws_vpc_security_group_egress_rule" "to_proxy" {
  security_group_id = aws_security_group.orchestrator.id
  ip_protocol       = "tcp"
  from_port         = var.proxy_port
  to_port           = var.proxy_port
  cidr_ipv4         = var.proxy_cidr
  description       = "egress proxy (03 §2.3 C allow-list)"
}

resource "aws_vpc_security_group_egress_rule" "to_dynamodb" {
  security_group_id = aws_security_group.orchestrator.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = data.aws_ec2_managed_prefix_list.dynamodb.id
  description       = "DynamoDB gateway endpoint (budget ledger)"
}

resource "aws_vpc_security_group_egress_rule" "dns" {
  for_each          = toset(["udp", "tcp"])
  security_group_id = aws_security_group.orchestrator.id
  ip_protocol       = each.value
  from_port         = 53
  to_port           = 53
  cidr_ipv4         = var.vpc_resolver_cidr
}

# ---------------------------------------------------------------- secrets (empty containers) + executor policy

resource "aws_secretsmanager_secret" "provider_key" {
  for_each                = local.key_providers
  name                    = "${var.name_prefix}/orchestrator/${each.key}-api-key"
  description             = "Dedicated ${each.key} project API key with a provider hard cap. Readable by the orchestrator role only. Value set from the admin box."
  recovery_window_in_days = 7
  tags                    = { "shrincs:role" = "orchestrator" }
}

resource "aws_ssm_parameter" "executor_policy" {
  name        = "/${var.name_prefix}/orchestrator/executor-policy"
  description = "Label allow-list and per-run caps for the orchestrator policy executor (not secret)."
  type        = "String"
  value       = jsonencode(local.executor_policy)
}

# ---------------------------------------------------------------- event queue + budget ledger

resource "aws_sqs_queue" "events" {
  name                       = "${var.name_prefix}-orchestrator-events"
  visibility_timeout_seconds = 5400 # 6x the 15-minute function timeout
  message_retention_seconds  = 86400
  sqs_managed_sse_enabled    = true
}

# Budget ledger and debounce state (pk/sk strings, on-demand).
resource "aws_dynamodb_table" "budget" {
  name         = "${var.name_prefix}-orchestrator-budget"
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
  point_in_time_recovery {
    enabled = true
  }
  server_side_encryption {
    enabled = true
  }
  tags = { "shrincs:role" = "orchestrator" }
}

# ---------------------------------------------------------------- role

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "orchestrator" {
  name               = local.fn_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = { "shrincs:role" = "orchestrator" }
}

resource "aws_cloudwatch_log_group" "orchestrator" {
  name              = "/aws/lambda/${local.fn_name}"
  retention_in_days = var.lambda_log_retention_days
}

data "aws_iam_policy_document" "orchestrator" {
  # Minimal VPC ENI lifecycle permissions replacing managed AWSLambdaVPCAccessExecutionRole
  # (which also granted wildcard logs:* and unscoped ec2:DeleteNetworkInterface on "*", SEC-20).
  statement {
    sid       = "VpcDescribeNetworkInterfaces"
    actions   = ["ec2:DescribeNetworkInterfaces"]
    resources = ["*"]
  }
  statement {
    sid     = "VpcCreateNetworkInterface"
    actions = ["ec2:CreateNetworkInterface"]
    resources = [
      "arn:aws:ec2:${var.region}:${local.account_id}:network-interface/*",
      "arn:aws:ec2:${var.region}:${local.account_id}:subnet/${var.subnet_id}",
      "arn:aws:ec2:${var.region}:${local.account_id}:security-group/${aws_security_group.orchestrator.id}",
    ]
  }
  statement {
    sid       = "VpcDeleteNetworkInterface"
    actions   = ["ec2:DeleteNetworkInterface"]
    resources = ["arn:aws:ec2:${var.region}:${local.account_id}:network-interface/*"]
    condition {
      test     = "ArnEquals"
      variable = "ec2:Subnet"
      values   = ["arn:aws:ec2:${var.region}:${local.account_id}:subnet/${var.subnet_id}"]
    }
  }
  statement {
    sid       = "BrokerOrchestratorOnly"
    actions   = ["lambda:InvokeFunction"]
    resources = [local.broker_arn]
  }
  statement {
    sid       = "ExecutorPolicy"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.executor_policy.arn]
  }
  statement {
    sid       = "BudgetLedger"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query", "dynamodb:ConditionCheckItem", "dynamodb:TransactWriteItems"]
    resources = [aws_dynamodb_table.budget.arn]
  }
  statement {
    sid       = "EventQueue"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
    resources = [aws_sqs_queue.events.arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.orchestrator.arn}:*"]
  }
  statement {
    sid       = "InternalHmac"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.internal_hmac_secret_arn]
  }
  dynamic "statement" {
    for_each = var.session_secret_arn == null ? [] : [var.session_secret_arn]
    content {
      sid       = "SessionCredential"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = [statement.value]
    }
  }
  dynamic "statement" {
    for_each = var.session_secret_arn == null && length(local.key_providers) > 0 ? [1] : []
    content {
      sid       = "ProviderKeys"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = [for s in aws_secretsmanager_secret.provider_key : s.arn]
    }
  }
  dynamic "statement" {
    for_each = var.session_secret_arn == null && local.use_bedrock ? [1] : []
    content {
      sid       = "BedrockOpusInferenceProfileOnly"
      actions   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse", "bedrock:ConverseStream"]
      resources = local.bedrock_resources
    }
  }
}

resource "aws_iam_role_policy" "orchestrator" {
  name   = "orchestrator"
  role   = aws_iam_role.orchestrator.id
  policy = data.aws_iam_policy_document.orchestrator.json

  lifecycle {
    precondition {
      condition = var.session_secret_arn == null || (
        can(regex("^arn:aws:secretsmanager:${var.region}:${local.account_id}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$", var.session_secret_arn)) &&
        var.session_secret_arn != var.internal_hmac_secret_arn
      )
      error_message = "Use a dedicated full session secret ARN in the worker's account and region."
    }
    precondition {
      condition     = !var.research_council_enabled || var.session_secret_arn != null
      error_message = "Question review requires an orchestrator session secret."
    }
  }
}

# ---------------------------------------------------------------- function

resource "aws_lambda_function" "orchestrator" {
  function_name                  = local.fn_name
  role                           = aws_iam_role.orchestrator.arn
  filename                       = local.zip
  source_code_hash               = fileexists(local.zip) ? filebase64sha256(local.zip) : null
  handler                        = "index.handler"
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  memory_size                    = 1024
  timeout                        = 900 # 15-minute pass (03 §2.3 C)
  reserved_concurrent_executions = 1

  vpc_config {
    subnet_ids         = [var.subnet_id]
    security_group_ids = [aws_security_group.orchestrator.id]
  }

  environment {
    # REQUIRED_ENV of infra/lambdas/orchestrator/config.ts (AWS_REGION is set by Lambda), plus optional settings.
    variables = merge({
      ORCHESTRATOR_ENABLED     = var.schedule_enabled ? "true" : "false"
      INTERNAL_HMAC_SECRET_ARN = var.internal_hmac_secret_arn
      CONTENT_REPO             = var.content_repo
      PLATFORM_REPO            = var.platform_repo
      TASK_API_BASE            = var.task_api_base
      BROKER_FUNCTION_NAME     = var.broker_function_name
      HTTPS_PROXY              = var.proxy_url
      HTTP_PROXY               = var.proxy_url
      NO_PROXY                 = local.no_proxy
      ORCHESTRATOR_PROVIDERS   = jsonencode(var.providers_enabled)
      BEDROCK_MODEL_ID         = var.bedrock_inference_profile_id
      PROVIDER_KEY_SECRET_ARNS = jsonencode({ for k, s in aws_secretsmanager_secret.provider_key : k => s.arn })
      BUDGET_TABLE             = aws_dynamodb_table.budget.name
      # Same number as the Bedrock AWS Budget (root llm_monthly_cap_usd); the in-code guard is the hard stop (ADR 5040).
      ORCHESTRATOR_MONTHLY_CAP_USD = tostring(var.monthly_cap_usd)
      EVENTS_QUEUE_URL             = aws_sqs_queue.events.url
      EXECUTOR_POLICY_PARAM        = aws_ssm_parameter.executor_policy.name
      EVENT_DEBOUNCE_MINUTES       = tostring(var.event_debounce_minutes)
      MAX_EVENT_PASSES_PER_DAY     = tostring(var.max_event_passes_per_day)
      MAX_TOTAL_PASSES_PER_DAY     = tostring(var.max_total_passes_per_day)
      PAUSED                       = var.schedule_enabled ? "false" : "true"
      },
      var.session_secret_arn == null ? {} : { SESSION_SECRET_ARN = var.session_secret_arn },
      var.research_council_enabled ? { RESEARCH_COUNCIL_ENABLED = "true" } : {}
    )
  }

  depends_on = [aws_cloudwatch_log_group.orchestrator, aws_iam_role_policy.orchestrator]
  tags       = { "shrincs:role" = "orchestrator" }
}

# Event passes: the function debounces in code against the budget table (<= 1 pass / 30 min, <= 24 a day).
resource "aws_lambda_event_source_mapping" "events" {
  event_source_arn                   = aws_sqs_queue.events.arn
  function_name                      = aws_lambda_function.orchestrator.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 300
  enabled                            = var.schedule_enabled
  scaling_config {
    maximum_concurrency = 2 # SQS minimum; reserved concurrency 1 serializes the passes
  }
}

# ---------------------------------------------------------------- EventBridge Scheduler: hourly pass

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name_prefix}-orchestrator-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

resource "aws_iam_role_policy" "scheduler" {
  name = "invoke-orchestrator"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.orchestrator.arn }]
  })
}

resource "aws_scheduler_schedule" "hourly" {
  name                = "${var.name_prefix}-orchestrator-hourly"
  schedule_expression = var.schedule_expression
  state               = var.schedule_enabled ? "ENABLED" : "DISABLED"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.orchestrator.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ pass = "scheduled" })
  }
}
