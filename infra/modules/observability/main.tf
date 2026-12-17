# observability: alarms, SNS, LLM budget, CloudTrail change alerts.
# 03 §2.3 G (Monitoring, Threat detection), §2.3 H (cost-exhaustion paths), §7.3 mitigation (6).
# Threats T-09, T-10, T-28, T-30, A-10.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

locals {
  # ALERT markers emitted by the API host (rust-api/src/api_workers.rs, server.rs, snapshot_service.rs) -> metric -> alarm.
  api_alerts = {
    "api-worker-failed"   = { metric = "ApiWorkerFailed" }
    "api-shutdown-failed" = { metric = "ApiShutdownFailed" }
  }

  # Per-invocation Lambda errors and throttles alarm only when they persist: at least 6 of the last 12 five-minute
  # periods (half an hour). With 1 of 1, single failed items and retried throttles flapped these alarms ALARM/OK up
  # to 100 times in 48 hours, and every flap was an email (2026-12-13..15). A function that keeps failing still alarms
  # within 30 minutes, and stays in ALARM (one email) through short gaps.
  sustained_periods    = 12
  sustained_datapoints = 6
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
}

data "aws_caller_identity" "current" {}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Optional out-of-band external alert endpoint (outside @shrincs.review / same-account SES) so security
# and outage alerts still arrive if SES quotas or the mail-forwarder path are disrupted (SEC-24).
resource "aws_sns_topic_subscription" "secondary_email" {
  count     = var.secondary_alert_email == null || var.secondary_alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.secondary_alert_email
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EventBridge"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
      {
        Sid       = "CloudWatch"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
      {
        Sid       = "BudgetsAlertsOnly"
        Effect    = "Allow"
        Principal = { Service = "budgets.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      }
    ]
  })
}

# GuardDuty and IAM Access Analyzer are phase-0 controls in infra/bootstrap (owner decision).

# ---------------------------------------------------------------- Lambda / SQS alarms

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  for_each            = toset(var.lambda_function_names)
  alarm_name          = "${each.value}-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = each.value }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = local.sustained_periods
  datapoints_to_alarm = local.sustained_datapoints
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "lambda_throttles" {
  for_each            = toset([for fn in var.lambda_function_names : fn if fn != var.webhook_function_name])
  alarm_name          = "${each.value}-throttles"
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  dimensions          = { FunctionName = each.value }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = local.sustained_periods
  datapoints_to_alarm = local.sustained_datapoints
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# Webhook throttling drops GitHub deliveries (GitHub does not auto-redeliver, T-09), so alert faster
# than general Lambda errors: 2 of the last 3 five-minute periods instead of 6 of 12 (SEC-24).
resource "aws_cloudwatch_metric_alarm" "webhook_throttles" {
  alarm_name          = "${var.webhook_function_name}-throttles"
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  dimensions          = { FunctionName = var.webhook_function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# Signature failures: a flood or a leaked URL (T-09).
resource "aws_cloudwatch_log_metric_filter" "webhook_bad_signature" {
  name           = "${var.name_prefix}-webhook-bad-signature"
  log_group_name = "/aws/lambda/${var.webhook_function_name}"
  pattern        = "\"bad-signature\"" # outcome string logged by webhook-ingest
  metric_transformation {
    name      = "WebhookBadSignature"
    namespace = "Shrincs/Webhook"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "webhook_bad_signature" {
  alarm_name          = "${var.name_prefix}-webhook-bad-signature"
  namespace           = "Shrincs/Webhook"
  metric_name         = "WebhookBadSignature"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 10
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "sqs_age" {
  for_each            = toset(var.sqs_queue_names)
  alarm_name          = "${each.value}-oldest-message-age"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = each.value }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.sqs_max_age_seconds
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "sqs_dlq" {
  for_each            = toset(var.sqs_dlq_names)
  alarm_name          = "${each.value}-visible-messages"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = each.value }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "orchestrator_passes" {
  count               = var.orchestrator_function_name == null ? 0 : 1
  alarm_name          = "${var.name_prefix}-orchestrator-passes-per-day"
  namespace           = "AWS/Lambda"
  metric_name         = "Invocations"
  dimensions          = { FunctionName = var.orchestrator_function_name }
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.max_orchestrator_passes_per_day
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- runner caps (metrics published by the reaper)

resource "aws_cloudwatch_metric_alarm" "running_vms_over_cap" {
  count               = var.runner_alarms_enabled ? 1 : 0
  alarm_name          = "${var.name_prefix}-job-vms-over-cap"
  namespace           = "Shrincs/Runners"
  metric_name         = "RunningVMs" # published by the reaper (interface: Shrincs/Runners RunningVMs)
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = var.max_running_vms
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "oldest_vm" {
  count               = var.runner_alarms_enabled ? 1 : 0
  alarm_name          = "${var.name_prefix}-job-vm-too-old"
  namespace           = "Shrincs/Runners"
  metric_name         = "OldestVmAgeMinutes" # published by the reaper
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.max_vm_age_minutes
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- cost floods without compute (T-30)

resource "aws_cloudwatch_metric_alarm" "logs_ingested" {
  alarm_name          = "${var.name_prefix}-logs-ingested-bytes-per-day"
  namespace           = "AWS/Logs"
  metric_name         = "IncomingBytes"
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.logs_ingested_bytes_per_day
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "artifacts_bytes_out" {
  alarm_name          = "${var.name_prefix}-artifacts-bytes-downloaded-per-day"
  namespace           = "AWS/CloudFront"
  metric_name         = "BytesDownloaded"
  dimensions          = { DistributionId = var.artifacts_distribution_id, Region = "Global" }
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.artifacts_bytes_downloaded_per_day
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "site_bytes_out" {
  count               = var.site_distribution_id == "" ? 0 : 1
  alarm_name          = "${var.name_prefix}-site-bytes-downloaded-per-day"
  namespace           = "AWS/CloudFront"
  metric_name         = "BytesDownloaded"
  dimensions          = { DistributionId = var.site_distribution_id, Region = "Global" }
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.site_bytes_downloaded_per_day
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- health checks

resource "aws_cloudwatch_metric_alarm" "health" {
  for_each            = var.health_check_ids
  alarm_name          = "${var.name_prefix}-healthz-${replace(each.key, ".", "-")}"
  namespace           = "AWS/Route53"
  metric_name         = "HealthCheckStatus"
  dimensions          = { HealthCheckId = each.value }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 5
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  # ALARM only: an outage of 5 minutes or more. Short failed checks (deploys, restarts) flapped this alarm 31 times in
  # 48 hours, and the OK action doubled the mail. Recovery shows on the alarm itself.
  alarm_actions = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- sensitive control-plane changes (CloudTrail)

# Two branches (`$or`): every mutating (`readOnly: false`) non-`Get*` call to IAM, Route 53, Route 53 Domains, CloudTrail and GuardDuty, and only the
# KMS control-plane calls below. KMS data-plane calls (Decrypt, Sign, GenerateDataKey, Encrypt, ...) are not alerts:
# they run on every API request and emailed ops on each one, which used up the SES sandbox quota (200/day) and so
# also stopped real alarms. This matches the rule the operator narrowed by hand on 2026-12-10 (README).
resource "aws_cloudwatch_event_rule" "sensitive_changes" {
  name        = "${var.name_prefix}-sensitive-changes"
  description = "IAM, KMS key policy, Route 53, Route 53 Domains, CloudTrail and GuardDuty changes (03 §2.3 G)"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      "$or" = [
        {
          eventSource = [
            "iam.amazonaws.com",
            "route53.amazonaws.com",
            "route53domains.amazonaws.com",
            "cloudtrail.amazonaws.com",
            "guardduty.amazonaws.com",
          ]
          eventName = [
            { "anything-but" = { prefix = "Get" } },
          ]
          # Changes only. Read-only calls such as cloudtrail:LookupEvents and iam:List* also reach EventBridge; every
          # CloudTrail search an operator ran was an email per page (856 of 1,481 alert mails, 2026-12-13..15).
          readOnly = [false]
        },
        {
          eventSource = ["kms.amazonaws.com"]
          eventName = [
            "CreateKey",
            "PutKeyPolicy",
            "EnableKey",
            "DisableKey",
            "ScheduleKeyDeletion",
            "CancelKeyDeletion",
            "ImportKeyMaterial",
            "DeleteImportedKeyMaterial",
            "EnableKeyRotation",
            "DisableKeyRotation",
            "RotateKeyOnDemand",
            "CreateGrant",
            "RevokeGrant",
            "CreateAlias",
            "DeleteAlias",
            "UpdateAlias",
            "UpdateKeyDescription",
            "ReplicateKey",
            "UpdatePrimaryRegion",
            "TagResource",
            "UntagResource",
          ]
        },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "sensitive_changes" {
  rule = aws_cloudwatch_event_rule.sensitive_changes.name
  arn  = aws_sns_topic.alerts.arn
}

# Threat detection feeds (GuardDuty & Access Analyzer live in bootstrap, alerts route here).
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "${var.name_prefix}-guardduty-findings"
  description = "GuardDuty findings of medium severity or higher (>= 4.0)"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 4] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_findings" {
  rule = aws_cloudwatch_event_rule.guardduty_findings.name
  arn  = aws_sns_topic.alerts.arn
}

resource "aws_cloudwatch_event_rule" "access_analyzer_findings" {
  name        = "${var.name_prefix}-access-analyzer-findings"
  description = "Active IAM Access Analyzer external-access findings"
  event_pattern = jsonencode({
    source        = ["aws.access-analyzer"]
    "detail-type" = ["Access Analyzer Finding"]
    detail = {
      status = ["ACTIVE"]
    }
  })
}

resource "aws_cloudwatch_event_target" "access_analyzer_findings" {
  rule = aws_cloudwatch_event_rule.access_analyzer_findings.name
  arn  = aws_sns_topic.alerts.arn
}

# Alert immediately on any read or mutation of the custodial protocol-signing keys in Parameter Store,
# including plural GetParameters (`names`), GetParameterHistory, DeleteParameters, and recursive
# GetParametersByPath from ancestor paths ("/", "/shrincs", "/shrincs/") (SEC-14).
resource "aws_cloudwatch_event_rule" "protocol_signing_access" {
  name        = "${var.name_prefix}-protocol-signing-access"
  description = "Any SSM GetParameter*/PutParameter/DeleteParameter* call touching /shrincs/protocol-signing/* or ancestor paths"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ssm.amazonaws.com"]
      eventName = [
        "GetParameter",
        "GetParameters",
        "GetParametersByPath",
        "GetParameterHistory",
        "PutParameter",
        "DeleteParameter",
        "DeleteParameters",
      ]
      requestParameters = {
        "$or" = [
          { name = [{ prefix = "/shrincs/protocol-signing/" }] },
          { names = [{ prefix = "/shrincs/protocol-signing/" }] },
          { path = [{ prefix = "/shrincs/protocol-signing" }] },
          { path = ["/", "/shrincs", "/shrincs/"] },
        ]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "protocol_signing_access" {
  rule = aws_cloudwatch_event_rule.protocol_signing_access.name
  arn  = aws_sns_topic.alerts.arn
}

# Root account activity and mutating control-plane changes to S3 policies, EventBridge, SNS and Secrets Manager.
resource "aws_cloudwatch_event_rule" "root_and_storage_changes" {
  name        = "${var.name_prefix}-root-and-storage-changes"
  description = "Root identity activity and mutating S3/EventBridge/SNS/SecretsManager security changes"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
    detail = {
      "$or" = [
        {
          userIdentity = { type = ["Root"] }
        },
        {
          eventSource = ["s3.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "PutBucketPolicy",
            "DeleteBucketPolicy",
            "PutBucketPublicAccessBlock",
            "DeleteBucketPublicAccessBlock",
            "PutAccountPublicAccessBlock",
            "PutBucketLifecycle",
            "DeleteBucketLifecycle",
            "PutObjectLockConfiguration",
          ]
        },
        {
          eventSource = ["events.amazonaws.com"]
          readOnly    = [false]
          eventName   = ["PutRule", "DeleteRule", "DisableRule", "PutTargets", "RemoveTargets"]
        },
        {
          eventSource = ["sns.amazonaws.com"]
          readOnly    = [false]
          eventName   = ["SetTopicAttributes", "Subscribe", "Unsubscribe", "DeleteTopic"]
        },
        {
          eventSource = ["secretsmanager.amazonaws.com"]
          readOnly    = [false]
          eventName   = ["PutSecretValue", "UpdateSecret", "DeleteSecret", "PutResourcePolicy", "DeleteResourcePolicy"]
        },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "root_and_storage_changes" {
  rule = aws_cloudwatch_event_rule.root_and_storage_changes.name
  arn  = aws_sns_topic.alerts.arn
}

# Mutating control-plane changes on compute, edge, WAF, and host access (SEC-24).
resource "aws_cloudwatch_event_rule" "compute_edge_changes" {
  name        = "${var.name_prefix}-compute-edge-changes"
  description = "Mutating Lambda, CloudFront, WAFv2, EC2 SG/launch-template, and SSM Session/RunCommand calls"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      "$or" = [
        {
          eventSource = ["lambda.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "UpdateFunctionCode",
            "UpdateFunctionCode20150331v2",
            "UpdateFunctionConfiguration",
            "UpdateFunctionConfiguration20150331v2",
            "AddPermission",
            "AddPermission20150331v2",
            "CreateFunctionUrlConfig",
            "UpdateFunctionUrlConfig",
          ]
        },
        {
          eventSource = ["cloudfront.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "UpdateDistribution",
            "UpdateDistribution2020_05_31",
            "UpdateDistributionWithStagingConfig",
          ]
        },
        {
          eventSource = ["wafv2.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "UpdateWebACL",
            "DisassociateWebACL",
            "DeleteWebACL",
          ]
        },
        {
          eventSource = ["ec2.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "AuthorizeSecurityGroupIngress",
            "CreateLaunchTemplateVersion",
            "ModifyLaunchTemplate",
          ]
        },
        {
          eventSource = ["ssm.amazonaws.com"]
          readOnly    = [false]
          eventName = [
            "StartSession",
            "SendCommand",
          ]
        },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "compute_edge_changes" {
  rule = aws_cloudwatch_event_rule.compute_edge_changes.name
  arn  = aws_sns_topic.alerts.arn
}

# ---------------------------------------------------------------- LLM (Bedrock share) budget
# Alerts only (ADR 5080): no Budgets action. The orchestrator enforces the same cap in code (ADR 5040).

resource "aws_budgets_budget" "bedrock" {
  name         = "${var.name_prefix}-bedrock"
  budget_type  = "COST"
  limit_amount = tostring(var.llm_monthly_cap_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    # Marketplace bills the configured Opus model under its own service name in Cost Explorer.
    name   = "Service"
    values = ["Amazon Bedrock", "Claude Opus 5.5 (Amazon Bedrock Edition)"]
  }

  notification {
    comparison_operator       = "GREATER_THAN"
    threshold                 = 80
    threshold_type            = "PERCENTAGE"
    notification_type         = "ACTUAL"
    subscriber_sns_topic_arns = [aws_sns_topic.alerts.arn]
  }

  notification {
    comparison_operator       = "GREATER_THAN"
    threshold                 = 100
    threshold_type            = "PERCENTAGE"
    notification_type         = "FORECASTED"
    subscriber_sns_topic_arns = [aws_sns_topic.alerts.arn]
  }
}

# A rejected site release (attestation, progression or unpack failure) more than 3 times in an hour.
resource "aws_cloudwatch_log_metric_filter" "site_deployer_rejected" {
  name           = "${var.name_prefix}-site-deployer-rejected"
  log_group_name = "/aws/lambda/${var.site_deployer_function_name}"
  pattern        = "{ $.msg = \"site-deployer.rejected\" }" # exactly one line per rejection
  metric_transformation {
    name      = "SiteDeployerRejected"
    namespace = "Shrincs/Site"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "site_deployer_rejected" {
  alarm_name          = "${var.name_prefix}-site-deployer-rejected"
  namespace           = "Shrincs/Site"
  metric_name         = "SiteDeployerRejected"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 3
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- API host worker / shutdown alerts

resource "aws_cloudwatch_log_metric_filter" "api_alert" {
  for_each       = local.api_alerts
  name           = "${var.name_prefix}-${each.key}"
  log_group_name = var.api_log_group_name
  pattern        = "\"ALERT ${each.key}\""
  metric_transformation {
    name      = each.value.metric
    namespace = "Shrincs/Api"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "api_alert" {
  for_each            = local.api_alerts
  alarm_name          = "${var.name_prefix}-${each.key}"
  alarm_description   = "ALERT ${each.key} logged by the API host."
  namespace           = "Shrincs/Api"
  metric_name         = each.value.metric
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
