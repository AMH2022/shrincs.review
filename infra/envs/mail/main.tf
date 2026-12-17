# Mail root (ADRs 5081-5083): the operator-created SES receiving pieces brought under OpenTofu by `import`, plus the
# mail-forwarder Lambda. Separate state key from envs/prod: nothing here can touch the website, and nothing in
# envs/prod touches mail. Runbook: infra/docs/runbooks/mail.md.
#
# NOT managed here, on purpose: the apex MX, the Easy DKIM CNAMEs and the apex SPF TXT (Route 53, operator-created;
# modules/dns never touches them either), the SES domain identity, and the receipt RULE itself (its actions stay as
# the operator built them; this root only reads its output). Importing the rule would mean re-declaring every action
# exactly, and a mismatch would rewrite live mail routing.

locals {
  mail_bucket = coalesce(var.mail_bucket_name, "${var.name_prefix}-mail-${var.account_id}")
  topic_arn   = "arn:aws:sns:${var.region}:${var.account_id}:${var.inbound_topic_name}"
  fn          = "${var.name_prefix}-mail-forwarder"
  zip         = "${var.lambda_dist_dir}/mail-forwarder.zip"
  # Any rule in the operator's rule set may write (the rule name is not fixed here).
  ses_rule_arns = "arn:aws:ses:${var.region}:${var.account_id}:receipt-rule-set/${var.receipt_rule_set_name}:receipt-rule/*"
}

check "mail_forwarder_zip_present" {
  assert {
    condition     = fileexists(local.zip)
    error_message = "${local.zip} is missing; run `bun run package -- --lambdas-only` first."
  }
}

# ---------------------------------------------------------------- imports (operator-created, ADR 5083)
# Import blocks are no-ops once the resources are in state. The first plan must show "will be imported" for these
# five and at most tag/policy updates in place; any replace or destroy here means STOP (runbook step 3).

import {
  to = aws_ses_receipt_rule_set.inbound
  id = var.receipt_rule_set_name
}

import {
  to = aws_ses_active_receipt_rule_set.inbound
  id = var.receipt_rule_set_name
}

import {
  to = aws_s3_bucket.mail
  id = local.mail_bucket
}

import {
  to = aws_s3_bucket_policy.mail
  id = local.mail_bucket
}

import {
  to = aws_sns_topic.inbound
  id = local.topic_arn
}

resource "aws_ses_receipt_rule_set" "inbound" {
  rule_set_name = var.receipt_rule_set_name
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ses_active_receipt_rule_set" "inbound" {
  rule_set_name = aws_ses_receipt_rule_set.inbound.rule_set_name
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket" "mail" {
  bucket = local.mail_bucket
  lifecycle {
    prevent_destroy = true
  }
}

# New buckets have this by default (and bootstrap sets it account-wide); declared so it can't drift.
resource "aws_s3_bucket_public_access_block" "mail" {
  bucket                  = aws_s3_bucket.mail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "mail" {
  bucket = aws_s3_bucket.mail.id
  rule {
    id     = "inbound-mail-90d"
    status = "Enabled"
    filter {
      prefix = var.mail_object_prefix
    }
    expiration {
      days = 90
    }
  }
  rule {
    id     = "abort-incomplete-mpu"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# SES must keep writing (aws:SourceAccount + aws:SourceArn, the documented confused-deputy guard). TLS only.
resource "aws_s3_bucket_policy" "mail" {
  bucket = aws_s3_bucket.mail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowSESPuts"
        Effect    = "Allow"
        Principal = { Service = "ses.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.mail.arn}/${var.mail_object_prefix}*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.account_id }
          ArnLike      = { "aws:SourceArn" = local.ses_rule_arns }
        }
      },
      {
        Sid       = "TlsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.mail.arn, "${aws_s3_bucket.mail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
  lifecycle {
    prevent_destroy = true
  }
}

# Only the name is declared; its policy and the owner's existing email subscription are left as they are.
resource "aws_sns_topic" "inbound" {
  name = var.inbound_topic_name
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [policy, kms_master_key_id, delivery_policy, display_name]
  }
}

# ---------------------------------------------------------------- mail-forwarder Lambda (ADR 5082)

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "forwarder" {
  name               = local.fn
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = { "shrincs:role" = "mail-forwarder" }
}

resource "aws_cloudwatch_log_group" "forwarder" {
  name              = "/aws/lambda/${local.fn}"
  retention_in_days = var.lambda_log_retention_days
}

data "aws_iam_policy_document" "forwarder" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.forwarder.arn}:*"]
  }
  statement {
    sid       = "ReadReceivedMail"
    actions   = ["s3:GetObject"] # GetObject also covers HeadObject
    resources = ["${aws_s3_bucket.mail.arn}/${var.mail_object_prefix}*"]
  }
  statement {
    sid     = "SendAsForwarderOnly"
    actions = ["ses:SendRawEmail"]
    # The sending identity, plus the recipient identity that the SES sandbox also authorizes against.
    resources = [
      "arn:aws:ses:${var.region}:${var.account_id}:identity/${var.mail_domain}",
      "arn:aws:ses:${var.region}:${var.account_id}:identity/${var.forward_to}",
    ]
    condition {
      test     = "StringEquals"
      variable = "ses:FromAddress"
      values   = [var.forward_from]
    }
    condition {
      test     = "Null"
      variable = "ses:Recipients"
      values   = ["false"]
    }
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "ses:Recipients"
      values   = [var.forward_to]
    }
  }
  dynamic "statement" {
    for_each = var.mail_kms_key_arn == "" ? [] : [1]
    content {
      sid       = "DecryptMailObjects"
      actions   = ["kms:Decrypt"]
      resources = [var.mail_kms_key_arn]
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["s3.${var.region}.amazonaws.com"]
      }
    }
  }
}

resource "aws_iam_role_policy" "forwarder" {
  name   = "mail-forwarder"
  role   = aws_iam_role.forwarder.id
  policy = data.aws_iam_policy_document.forwarder.json
}

resource "aws_lambda_function" "forwarder" {
  function_name                  = local.fn
  role                           = aws_iam_role.forwarder.arn
  filename                       = local.zip
  source_code_hash               = fileexists(local.zip) ? filebase64sha256(local.zip) : null
  handler                        = "index.handler"
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  memory_size                    = 512 # SES inbound accepts up to 40 MB; the message is held in memory
  timeout                        = 60
  reserved_concurrent_executions = 5

  environment {
    # REQUIRED_ENV of infra/lambdas/mail-forwarder/main.ts plus optional settings (AWS_REGION is set by Lambda).
    variables = merge({
      MAIL_BUCKET   = aws_s3_bucket.mail.bucket
      FORWARD_TO    = var.forward_to
      FORWARD_FROM  = var.forward_from
      MAX_RAW_BYTES = tostring(var.max_raw_bytes)
    }, var.mail_object_prefix == "" ? {} : { MAIL_PREFIX = var.mail_object_prefix })
  }

  depends_on = [aws_cloudwatch_log_group.forwarder, aws_iam_role_policy.forwarder]
  tags       = { "shrincs:role" = "mail-forwarder" }
}

resource "aws_lambda_permission" "sns" {
  statement_id  = "sns-mail-inbound"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.forwarder.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.inbound.arn
}

# Added NEXT TO the owner's existing raw-JSON email subscription, which keeps working until the owner retires it
# (runbook step 6).
resource "aws_sns_topic_subscription" "forwarder" {
  topic_arn  = aws_sns_topic.inbound.arn
  protocol   = "lambda"
  endpoint   = aws_lambda_function.forwarder.arn
  depends_on = [aws_lambda_permission.sns]
}

# Sustained errors only (6 of the last 12 five-minute periods). Its email goes through this forwarder, so at 1 of 1
# every burst of SES throttling flapped it and queued more mail behind the same quota (15 alarms, 2026-12-13..15).
resource "aws_cloudwatch_metric_alarm" "forwarder_errors" {
  count               = var.alarm_topic_arn == "" ? 0 : 1
  alarm_name          = "${local.fn}-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.forwarder.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 12
  datapoints_to_alarm = 6
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alarm_topic_arn]
}
