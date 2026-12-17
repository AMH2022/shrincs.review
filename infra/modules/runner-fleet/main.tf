# runner-fleet: component B. One EC2 VM per job, one container per VM, separate checker VM.
# 03 §2.3 B, §3.2 (dispatcher, result-collector, reaper, build VM, checker VM), §3.3, §2.3 H.
# REQ-1307, REQ-585, REQ-332, REQ-577. Threats T-10, T-11, T-12, T-13, T-16, T-17, T-18, A-04, A-10.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

data "aws_caller_identity" "current" {}

data "aws_ec2_managed_prefix_list" "s3" {
  name = "com.amazonaws.${var.region}.s3"
}

locals {
  # CONTRACT §1 / ADR 5094: quarantine runs only operator test messages; live runs PR events.
  quarantine     = var.mode == "quarantine"
  account_id     = data.aws_caller_identity.current.account_id
  template_arns  = [for t in aws_launch_template.job : t.arn]
  instance_types = sort(distinct([for t in var.job_templates : t.instance_type]))
  lambda_names   = toset(["dispatcher", "result-collector", "reaper"])
  zips           = { for n in local.lambda_names : n => "${var.lambda_dist_dir}/${n}.zip" }
  lambda_arn     = "arn:aws:lambda:${var.region}:${local.account_id}:function"
  collector_fn   = "${var.name_prefix}-result-collector"
  broker_arns = {
    dispatcher = "${local.lambda_arn}:${var.broker_dispatcher_function_name}"
    collector  = "${local.lambda_arn}:${var.broker_collector_function_name}"
  }
  fn_settings = {
    dispatcher         = { memory = 512, timeout = 300, reserved = 1 }
    "result-collector" = { memory = 1536, timeout = 120, reserved = 5 }
    reaper             = { memory = 256, timeout = 120, reserved = 1 }
  }
  # Exactly the REQUIRED_ENV of infra/lambdas/<name>/main.ts (AWS_REGION is set by Lambda), on top of
  # the common env and caps on aws_lambda_function.fn.
  fn_env = {
    dispatcher = {
      BROKER_FUNCTION_NAME     = var.broker_dispatcher_function_name
      INTERNAL_HMAC_SECRET_ARN = var.internal_hmac_secret_arn
      COLLECTOR_FUNCTION_NAME  = local.collector_fn
      DISPATCH_MODE            = var.mode
      RUNNER_ROLE_ID           = aws_iam_role.runner_io.unique_id
      # Persons an eligibility test message may name (CONTRACT §2, ADR 5094); quarantine only, empty = refused.
      TEST_PERSON_IDS = local.quarantine ? join(",", [for i in var.test_person_ids : tostring(i)]) : ""
    }
    "result-collector" = {
      BROKER_FUNCTION_NAME     = var.broker_collector_function_name
      INTERNAL_HMAC_SECRET_ARN = var.internal_hmac_secret_arn
      ARTIFACTS_BUCKET         = var.artifacts_bucket_name
      ARTIFACTS_BASE_URL       = var.artifacts_origin
      RUNNER_ROLE_ID           = aws_iam_role.runner_io.unique_id
    }
    reaper = { COLLECTOR_FUNCTION_NAME = local.collector_fn }
  }
  caps = {
    MAX_RUNNING_VMS            = tostring(var.max_running_vms)
    MAX_JOB_HOURS_PER_DAY      = tostring(var.max_job_hours_per_day)
    PER_USER_JOBS_PER_DAY      = tostring(var.per_user_jobs_per_day)
    MAX_CONSECUTIVE_FAIL_HEAVY = tostring(var.max_consecutive_failing_heavy_builds)
    PUSH_DEBOUNCE_SECONDS      = tostring(var.push_debounce_seconds)
    TARBALL_MAX_MIB            = tostring(var.tarball_max_mib)
    RESULT_MAX_MIB             = tostring(var.result_max_mib)
  }
}

# ---------------------------------------------------------------- buckets

resource "aws_s3_bucket" "staging" {
  bucket = var.staging_bucket_name
  tags   = { "shrincs:role" = "job" }
}

# Unversioned on purpose: If-None-Match: * makes the result upload single-use (03 §2.3 B).
resource "aws_s3_bucket" "results" {
  bucket = var.results_bucket_name
  tags   = { "shrincs:role" = "job" }
}

resource "aws_s3_bucket_public_access_block" "staging" {
  bucket                  = aws_s3_bucket.staging.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "runner" {
  for_each = { staging = aws_s3_bucket.staging.id, results = aws_s3_bucket.results.id }
  bucket   = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "runner" {
  for_each = { staging = aws_s3_bucket.staging.id, results = aws_s3_bucket.results.id }
  bucket   = each.value
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "staging" {
  bucket = aws_s3_bucket.staging.id
  rule {
    id     = "job-inputs"
    status = "Enabled"
    filter {
      prefix = "jobs/"
    }
    expiration {
      days = var.staging_retention_days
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

resource "aws_s3_bucket_policy" "staging" {
  bucket = aws_s3_bucket.staging.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TlsOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.staging.arn, "${aws_s3_bucket.staging.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    id     = "results"
    status = "Enabled"
    filter {
      prefix = "results/"
    }
    expiration {
      days = var.results_retention_days # sanitized public logs are kept 180 days in the artifacts bucket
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

resource "aws_s3_bucket_policy" "results" {
  bucket = aws_s3_bucket.results.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "TlsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.results.arn, "${aws_s3_bucket.results.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # S3 conditional-write enforcement: a put without If-None-Match is denied (s3:if-none-match key).
        Sid       = "ResultPutMustBeConditional"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.results.arn}/results/*"
        Condition = { Null = { "s3:if-none-match" = "true" } }
      },
      {
        Sid       = "ResultPutOnlyViaRunnerEndpoint"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.results.arn}/results/*"
        Condition = { StringNotEquals = { "aws:SourceVpce" = var.runner_s3_endpoint_id } }
      }
    ]
  })
}

# ---------------------------------------------------------------- runner SG: no inbound, S3 + resolver only

resource "aws_security_group" "runner" {
  name        = "${var.name_prefix}-runner"
  description = "Job and checker VMs: zero inbound; egress only to S3 prefix list and VPC resolver"
  vpc_id      = var.runner_vpc_id
  tags        = { "shrincs:role" = "job" }
}

resource "aws_vpc_security_group_egress_rule" "runner_s3" {
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = data.aws_ec2_managed_prefix_list.s3.id
  description       = "S3 gateway endpoint only"
}

resource "aws_vpc_security_group_egress_rule" "runner_dns_udp" {
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "udp"
  from_port         = 53
  to_port           = 53
  cidr_ipv4         = var.runner_vpc_resolver_cidr
  description       = "Resolver; DNS Firewall allows bucket FQDNs only"
}

resource "aws_vpc_security_group_egress_rule" "runner_dns_tcp" {
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "tcp"
  from_port         = 53
  to_port           = 53
  cidr_ipv4         = var.runner_vpc_resolver_cidr
  description       = "Resolver; DNS Firewall allows bucket FQDNs only"
}

# ---------------------------------------------------------------- shrincs-runner-io instance profile

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "runner_io" {
  name               = "shrincs-runner-io"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
  tags               = { "shrincs:role" = "job" }
}

# Only: read toolchains + its own input, write exactly one result key. Zero EC2/KMS/Secrets/SQS rights.
# Per-VM keys use `${aws:userid}`, which for an instance-profile session is `<role unique id>:<instance id>`
# (`${ec2:InstanceId}` is not a documented IAM policy variable). CONTRACT §0.
resource "aws_iam_role_policy" "runner_io" {
  name = "runner-io"
  role = aws_iam_role.runner_io.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadToolchainsAndOwnInput"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = ["${aws_s3_bucket.staging.arn}/toolchains/*", "${aws_s3_bucket.staging.arn}/jobs/$${aws:userid}/*"]
        Condition = {
          StringEquals = { "aws:SourceVpce" = var.runner_s3_endpoint_id }
        }
      },
      {
        Sid      = "PutOwnResultOnce"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.results.arn}/results/$${aws:userid}/result.tar.zst"
        Condition = {
          StringEquals = { "aws:SourceVpce" = var.runner_s3_endpoint_id }
        }
      }
    ]
  })
}

resource "aws_iam_instance_profile" "runner_io" {
  name = "shrincs-runner-io"
  role = aws_iam_role.runner_io.name
}

# ---------------------------------------------------------------- launch templates (job + checker)

resource "aws_launch_template" "job" {
  for_each      = var.job_templates
  name          = "${var.name_prefix}-${each.key}"
  image_id      = var.runner_ami_id
  instance_type = each.value.instance_type

  instance_initiated_shutdown_behavior = "terminate"
  update_default_version               = true

  iam_instance_profile {
    arn = aws_iam_instance_profile.runner_io.arn
  }

  # IMDSv2 required, hop limit 1: containers inside the VM can't reach IMDS (03 §2.3 B, §3.3).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  network_interfaces {
    associate_public_ip_address = false
    security_groups             = [aws_security_group.runner.id]
    delete_on_termination       = true
  }

  block_device_mappings {
    device_name = "/dev/sda1"
    ebs {
      volume_type           = "gp3"
      volume_size           = var.root_volume_gib
      encrypted             = true
      delete_on_termination = true
    }
  }

  # Non-secret job-class config for the host agent baked into the AMI.
  user_data = base64encode(jsonencode({
    job_type        = each.key
    role            = each.value.role
    timeout_minutes = each.value.timeout_minutes
    memory_gib      = each.value.memory_gib
    cpus            = each.value.cpus
    swap            = false
    container       = var.container_limits
    staging_bucket  = aws_s3_bucket.staging.bucket
    results_bucket  = aws_s3_bucket.results.bucket
    result_max_mib  = var.result_max_mib
    runner_role_id  = aws_iam_role.runner_io.unique_id
    mode            = var.mode # the host agent honours job.json `test` only in quarantine (CONTRACT §4, §6 step 8)
  }))

  tag_specifications {
    resource_type = "instance"
    tags          = { "shrincs:role" = each.value.role, "shrincs:job-type" = each.key, project = "shrincs-review" }
  }

  tag_specifications {
    resource_type = "volume"
    tags          = { "shrincs:role" = each.value.role, "shrincs:job-type" = each.key, project = "shrincs-review" }
  }

  tags = { "shrincs:role" = each.value.role }
}

# ---------------------------------------------------------------- queue + jobs table

resource "aws_sqs_queue" "jobs_dlq" {
  name                      = "${var.name_prefix}-jobs-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "collector_dlq" {
  name                      = "${var.name_prefix}-result-collector-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "jobs" {
  name                       = "${var.name_prefix}-jobs"
  visibility_timeout_seconds = 1800 # 6x dispatcher timeout
  message_retention_seconds  = 86400
  sqs_managed_sse_enabled    = true
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.jobs_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_dynamodb_table" "jobs" {
  name         = "${var.name_prefix}-jobs"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "job_id"
  attribute {
    name = "job_id"
    type = "S"
  }
  attribute {
    name = "active_state"
    type = "S"
  }
  attribute {
    name = "day"
    type = "S"
  }
  attribute {
    name = "pr"
    type = "N"
  }
  # Sparse GSIs: avoid full table scans (and silent 10k-item truncation) as historical rows accumulate before TTL.
  global_secondary_index {
    name            = "by-active-state"
    hash_key        = "active_state"
    range_key       = "job_id"
    projection_type = "ALL"
  }
  global_secondary_index {
    name            = "by-day"
    hash_key        = "day"
    range_key       = "job_id"
    projection_type = "ALL"
  }
  global_secondary_index {
    name            = "by-pr"
    hash_key        = "pr"
    range_key       = "job_id"
    projection_type = "ALL"
  }
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
  point_in_time_recovery {
    enabled = true
  }
  server_side_encryption {
    enabled = true
  }
  tags = { "shrincs:role" = "job" }
}

# ---------------------------------------------------------------- Lambda roles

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
  for_each           = local.lambda_names
  name               = "${var.name_prefix}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = { "shrincs:role" = each.key }
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.lambda_names
  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = var.lambda_log_retention_days
}

resource "aws_iam_role_policy" "logs" {
  for_each = local.lambda_names
  name     = "logs"
  role     = aws_iam_role.fn[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.fn[each.key].arn}:*"
    }]
  })
}

# dispatcher: RunInstances only with our launch templates, runner subnets and SG, with required tags.
resource "aws_iam_role_policy" "dispatcher" {
  name = "dispatcher"
  role = aws_iam_role.fn["dispatcher"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "RunFromOurTemplatesOnly"
        Effect   = "Allow"
        Action   = "ec2:RunInstances"
        Resource = "arn:aws:ec2:${var.region}:${local.account_id}:instance/*"
        # The dispatcher passes TagSpecifications (shrincs:role) explicitly in the RunInstances call, so the
        # request-tag condition holds regardless of the tags the launch template adds. The instance may
        # carry only the shrincs-runner-io profile.
        # Instance type and IMDS settings are checked here too, so a request that overrides the template fails.
        Condition = {
          ArnLike       = { "ec2:LaunchTemplate" = local.template_arns }
          StringLike    = { "aws:RequestTag/shrincs:role" = ["job", "checker"] }
          ArnEquals     = { "ec2:InstanceProfile" = aws_iam_instance_profile.runner_io.arn }
          StringEquals  = { "ec2:InstanceType" = local.instance_types, "ec2:MetadataHttpTokens" = "required" }
          NumericEquals = { "ec2:MetadataHttpPutResponseHopLimit" = "1" }
        }
      },
      {
        # Spot launches (instance_market_options in the templates) also create a spot-instances-request.
        Sid       = "SpotRequestsFromOurTemplatesOnly"
        Effect    = "Allow"
        Action    = "ec2:RunInstances"
        Resource  = "arn:aws:ec2:${var.region}:${local.account_id}:spot-instances-request/*"
        Condition = { ArnLike = { "ec2:LaunchTemplate" = local.template_arns } }
      },
      {
        Sid      = "VolumesAndEnisFromOurTemplatesOnly"
        Effect   = "Allow"
        Action   = "ec2:RunInstances"
        Resource = ["arn:aws:ec2:${var.region}:${local.account_id}:volume/*", "arn:aws:ec2:${var.region}:${local.account_id}:network-interface/*"]
        Condition = {
          ArnLike = { "ec2:LaunchTemplate" = local.template_arns }
        }
      },
      {
        Sid    = "RunInRunnerNetworkOnly"
        Effect = "Allow"
        Action = "ec2:RunInstances"
        Resource = concat(
          [for s in var.runner_subnet_ids : "arn:aws:ec2:${var.region}:${local.account_id}:subnet/${s}"],
          ["arn:aws:ec2:${var.region}:${local.account_id}:security-group/${aws_security_group.runner.id}"],
          ["arn:aws:ec2:${var.region}::image/${var.runner_ami_id}"],
          local.template_arns,
        )
      },
      {
        Sid       = "TagOnCreateOnly"
        Effect    = "Allow"
        Action    = "ec2:CreateTags"
        Resource  = ["arn:aws:ec2:${var.region}:${local.account_id}:instance/*", "arn:aws:ec2:${var.region}:${local.account_id}:volume/*", "arn:aws:ec2:${var.region}:${local.account_id}:spot-instances-request/*"]
        Condition = { StringEquals = { "ec2:CreateAction" = "RunInstances" } }
      },
      {
        Sid       = "CancelObsoleteJobs"
        Effect    = "Allow"
        Action    = "ec2:TerminateInstances"
        Resource  = "arn:aws:ec2:${var.region}:${local.account_id}:instance/*"
        Condition = { StringEquals = { "ec2:ResourceTag/shrincs:role" = "job" } }
      },
      {
        Sid      = "Describe"
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstances"]
        Resource = "*"
      },
      {
        # Owner decision: job VMs carry the shrincs-runner-io profile, so the dispatcher needs PassRole for
        # exactly that one role, to EC2 only; the statements above tie it to our launch templates.
        Sid       = "PassRunnerIoOnly"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = aws_iam_role.runner_io.arn
        Condition = { StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" } }
      },
      {
        Sid      = "StageInput"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:AbortMultipartUpload"] # tarballs stream as multipart uploads (ADR 5037)
        Resource = "${aws_s3_bucket.staging.arn}/jobs/*"
      },
      {
        Sid      = "JobsTable"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = [aws_dynamodb_table.jobs.arn, "${aws_dynamodb_table.jobs.arn}/index/*"]
      },
      {
        Sid      = "Queue"
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
        Resource = aws_sqs_queue.jobs.arn
      },
      {
        Sid      = "Requeue"
        Effect   = "Allow"
        Action   = "sqs:SendMessage"
        Resource = aws_sqs_queue.jobs.arn
      },
      {
        Sid      = "InvokeCollector"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = "${local.lambda_arn}:${local.collector_fn}"
      },
      {
        Sid      = "BrokerDispatcherOnly"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = local.broker_arns.dispatcher
      },
      {
        Sid      = "InternalHmacKey"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = var.internal_hmac_secret_arn
      }
      ],
      # Quarantine only (ADR 5094): read the operator-uploaded phase 4 fixtures. Live mode has no s3:GetObject at all.
      local.quarantine ? [{
        Sid      = "ReadTestFixturesQuarantineOnly"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.staging.arn}/test-fixtures/*"
    }] : [])
  })
}

resource "aws_iam_role_policy" "collector" {
  name = "result-collector"
  role = aws_iam_role.fn["result-collector"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "ReadResults", Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.results.arn}/results/*" },
      { Sid = "WritePublicLogs", Effect = "Allow", Action = "s3:PutObject", Resource = "arn:aws:s3:::${var.artifacts_bucket_name}/logs/*" },
      { Sid = "SingleCollectionGuard", Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Query", "dynamodb:Scan"], Resource = [aws_dynamodb_table.jobs.arn, "${aws_dynamodb_table.jobs.arn}/index/*"] },
      { Sid = "FailureDlq", Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.collector_dlq.arn },
      { Sid = "BrokerCollectorOnly", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = local.broker_arns.collector },
      { Sid = "InternalHmacKey", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = var.internal_hmac_secret_arn }
    ]
  })
}

resource "aws_iam_role_policy" "reaper" {
  name = "reaper"
  role = aws_iam_role.fn["reaper"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "Describe", Effect = "Allow", Action = "ec2:DescribeInstances", Resource = "*" },
      {
        Sid       = "KillJobVmsOnly"
        Effect    = "Allow"
        Action    = "ec2:TerminateInstances"
        Resource  = "arn:aws:ec2:${var.region}:${local.account_id}:instance/*"
        Condition = { StringEquals = { "ec2:ResourceTag/shrincs:role" = ["job", "checker"] } }
      },
      { Sid = "JobsTable", Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Query", "dynamodb:Scan"], Resource = [aws_dynamodb_table.jobs.arn, "${aws_dynamodb_table.jobs.arn}/index/*"] },
      { Sid = "RequeueSpotOnce", Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn },
      # Owner decision: the reaper asks result-collector (the only caller of broker-collector) to mark
      # timed_out/failure; it never calls a broker itself (one caller per broker, 03 §2.3 D step 3).
      { Sid = "AskCollectorToClose", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = "${local.lambda_arn}:${local.collector_fn}" },
      {
        Sid       = "RunnerMetrics"
        Effect    = "Allow"
        Action    = "cloudwatch:PutMetricData"
        Resource  = "*"
        Condition = { StringEquals = { "cloudwatch:namespace" = "Shrincs/Runners" } }
      }
    ]
  })
}

# ---------------------------------------------------------------- Lambda functions

resource "aws_lambda_function" "fn" {
  for_each                       = local.lambda_names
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

  environment {
    variables = merge(local.caps, {
      JOBS_TABLE       = aws_dynamodb_table.jobs.name
      JOB_QUEUE_URL    = aws_sqs_queue.jobs.url
      STAGING_BUCKET   = aws_s3_bucket.staging.bucket
      RESULTS_BUCKET   = aws_s3_bucket.results.bucket
      LAUNCH_TEMPLATES = jsonencode({ for k, t in aws_launch_template.job : k => t.id })
      RUNNER_SUBNETS   = join(",", var.runner_subnet_ids)
      CONTENT_REPO     = var.content_repo
      PLATFORM_REPO    = var.platform_repo
      TASK_API_BASE    = var.task_api_base

      # RunInstances passes NetworkInterfaces (the templates define network_interfaces), which replaces the
      # template's security groups, so the dispatcher restates the runner SG.
      RUNNER_SECURITY_GROUP_IDS = aws_security_group.runner.id
    }, local.fn_env[each.key])
  }

  depends_on = [aws_cloudwatch_log_group.fn]
  tags       = { "shrincs:role" = each.key }
}

resource "aws_lambda_event_source_mapping" "dispatcher" {
  event_source_arn = aws_sqs_queue.jobs.arn
  function_name    = aws_lambda_function.fn["dispatcher"].arn
  batch_size       = 1
}

resource "aws_lambda_function_event_invoke_config" "collector" {
  function_name = aws_lambda_function.fn["result-collector"].function_name
  destination_config {
    on_failure {
      destination = aws_sqs_queue.collector_dlq.arn
    }
  }
  depends_on = [aws_iam_role_policy.collector]
}

resource "aws_lambda_permission" "collector_s3" {
  statement_id   = "results-object-created"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.fn["result-collector"].function_name
  principal      = "s3.amazonaws.com"
  source_arn     = aws_s3_bucket.results.arn
  source_account = local.account_id
}

resource "aws_s3_bucket_notification" "results" {
  bucket = aws_s3_bucket.results.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.fn["result-collector"].arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "results/"
    filter_suffix       = "/result.tar.zst"
  }
  depends_on = [aws_lambda_permission.collector_s3]
}

# ---------------------------------------------------------------- reaper triggers (schedule + spot/state events)

resource "aws_cloudwatch_event_rule" "reaper_schedule" {
  name                = "${var.name_prefix}-reaper"
  schedule_expression = var.reaper_schedule
}

resource "aws_cloudwatch_event_rule" "spot_interruption" {
  name = "${var.name_prefix}-spot-interruption"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["EC2 Spot Instance Interruption Warning"]
  })
}

resource "aws_cloudwatch_event_rule" "instance_state" {
  name = "${var.name_prefix}-instance-terminated"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["EC2 Instance State-change Notification"]
    detail        = { state = ["shutting-down", "terminated"] }
  })
}

resource "aws_cloudwatch_event_target" "reaper" {
  for_each = {
    schedule = aws_cloudwatch_event_rule.reaper_schedule.name
    spot     = aws_cloudwatch_event_rule.spot_interruption.name
    state    = aws_cloudwatch_event_rule.instance_state.name
  }
  rule = each.value
  arn  = aws_lambda_function.fn["reaper"].arn
}

resource "aws_lambda_permission" "reaper_events" {
  for_each = {
    schedule = aws_cloudwatch_event_rule.reaper_schedule.arn
    spot     = aws_cloudwatch_event_rule.spot_interruption.arn
    state    = aws_cloudwatch_event_rule.instance_state.arn
  }
  statement_id  = "events-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["reaper"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}

# ---------------------------------------------------------------- FIS Spot-interruption test (quarantine only, ADR 5094)
# Phase 4 `spot-requeue`: the operator starts this template after inject.sh launched a Spot test VM. It interrupts only
# Spot instances tagged shrincs:test-scenario=spot-requeue AND shrincs:test=true (FIS ANDs multiple resource tags:
# UNVERIFIED against AWS), and the role it assumes can interrupt only instances carrying both tags.

data "aws_iam_policy_document" "fis_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["fis.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "fis_spot_test" {
  count              = local.quarantine ? 1 : 0
  name               = "${var.name_prefix}-fis-spot-requeue-test"
  assume_role_policy = data.aws_iam_policy_document.fis_assume.json
  tags               = { "shrincs:role" = "test" }
}

resource "aws_iam_role_policy" "fis_spot_test" {
  count = local.quarantine ? 1 : 0
  name  = "interrupt-test-spot-only"
  role  = aws_iam_role.fis_spot_test[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InterruptTestSpotOnly"
        Effect   = "Allow"
        Action   = "ec2:SendSpotInstanceInterruptions"
        Resource = "arn:aws:ec2:${var.region}:${local.account_id}:instance/*"
        Condition = { StringEquals = {
          "ec2:ResourceTag/shrincs:test"          = "true"
          "ec2:ResourceTag/shrincs:test-scenario" = "spot-requeue"
        } }
      },
      {
        # DescribeInstances has no resource-level permissions or resource-tag condition keys (a tag condition would
        # never match and FIS could not resolve its target), so it is read-only on "*".
        Sid      = "ResolveTargets"
        Effect   = "Allow"
        Action   = "ec2:DescribeInstances"
        Resource = "*"
      }
    ]
  })
}

resource "aws_fis_experiment_template" "spot_requeue" {
  count       = local.quarantine ? 1 : 0
  description = "Phase 4 spot-requeue test: interrupt the tagged Spot test VM (quarantine only, ADR 5094)"
  role_arn    = aws_iam_role.fis_spot_test[0].arn

  action {
    name      = "interrupt-test-spot"
    action_id = "aws:ec2:send-spot-instance-interruptions"
    parameter {
      key   = "durationBeforeInterruption"
      value = "PT2M"
    }
    target {
      key   = "SpotInstances"
      value = "test-spot-instances"
    }
  }

  target {
    name           = "test-spot-instances"
    resource_type  = "aws:ec2:spot-instance"
    selection_mode = "ALL"
    resource_tag {
      key   = "shrincs:test-scenario"
      value = "spot-requeue"
    }
    resource_tag {
      key   = "shrincs:test"
      value = "true"
    }
  }

  stop_condition {
    source = "none"
  }

  tags = { Name = "${var.name_prefix}-spot-requeue-test", "shrincs:role" = "test" }
}

# ---------------------------------------------------------------- Budgets action: deny RunInstances at the hard ceiling
# The ONLY budget-driven action in the repo (ADR 5080). Its blast radius is the job dispatcher role: CI/runner work
# stalls, while the website (CloudFront, S3 site bucket, API host, DNS, webhook path) is never touched. The deny
# policy names only ec2:RunInstances; the action role may attach only that policy, and only to the dispatcher.

resource "aws_iam_policy" "deny_run_instances" {
  name = "${var.name_prefix}-budget-deny-run-instances"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "ec2:RunInstances", Resource = "*" }]
  })
}

data "aws_iam_policy_document" "budgets_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["budgets.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "budgets_action" {
  name               = "${var.name_prefix}-budgets-action"
  assume_role_policy = data.aws_iam_policy_document.budgets_assume.json
}

resource "aws_iam_role_policy" "budgets_action" {
  name = "attach-deny-to-dispatcher"
  role = aws_iam_role.budgets_action.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
      Resource  = aws_iam_role.fn["dispatcher"].arn
      Condition = { ArnEquals = { "iam:PolicyARN" = aws_iam_policy.deny_run_instances.arn } }
    }]
  })
}

resource "aws_budgets_budget" "hard_ceiling" {
  name         = "${var.name_prefix}-hard-ceiling"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_hard_ceiling_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
}

resource "aws_budgets_budget_action" "deny_dispatcher" {
  budget_name        = aws_budgets_budget.hard_ceiling.name
  action_type        = "APPLY_IAM_POLICY"
  approval_model     = "AUTOMATIC"
  notification_type  = "ACTUAL"
  execution_role_arn = aws_iam_role.budgets_action.arn

  action_threshold {
    action_threshold_type  = "PERCENTAGE"
    action_threshold_value = 100
  }

  definition {
    iam_action_definition {
      policy_arn = aws_iam_policy.deny_run_instances.arn
      roles      = [aws_iam_role.fn["dispatcher"].name]
    }
  }

  subscriber {
    address           = var.alert_email
    subscription_type = "EMAIL"
  }
}
