# egress-proxy: the only internet path for private hosts (API host, orchestrator). Per-source allow-lists.
# 03 §2.1 principle 5, §2.3 C (Network), §3.2 (egress proxy row). Owner decision: no NAT gateway. ADR 5002.
# Threats T-19, T-20 (no URL-fetching reach), A-01.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

locals {
  lines = { for k, f in { orchestrator = "allowlist-orchestrator.txt", api = "allowlist-api.txt", train = "allowlist-train.txt" } :
    k => [for l in split("\n", trimspace(file("${path.module}/${f}"))) : trimspace(l) if trimspace(l) != ""]
  }

  # Each source subnet gets its own list. Plain HTTP is GET/HEAD to the apt archive only, for the hosts that boot
  # stock Ubuntu with pinned packages (API host, merge-train host).
  sources = merge(
    {
      api = {
        cidr            = var.api_client_cidr
        connect_domains = distinct(concat(local.lines.api, var.api_extra_domains))
        http_domains    = var.apt_domains
      }
    },
    var.orchestrator_client_cidr == null ? {} : {
      orchestrator = {
        cidr            = var.orchestrator_client_cidr
        connect_domains = concat(local.lines.orchestrator, var.orchestrator_sessions ? ["sessions.shrincs.review"] : [])
        http_domains    = []
      }
    },
    # ADR 5098. null (merge train off) leaves the rendered squid.conf, and so the proxy's user data, unchanged.
    var.train_client_cidr == null ? {} : {
      train = {
        cidr            = var.train_client_cidr
        connect_domains = local.lines.train
        http_domains    = var.apt_domains
      }
    },
  )

  private_ip = cidrhost(var.subnet_cidr, var.host_number)

  squid_conf = templatefile("${path.module}/squid.conf.tftpl", {
    listen_port = var.listen_port
    sources     = local.sources
  })

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    packages   = var.apt_packages
    squid_conf = local.squid_conf
    # Shared with the API host (ADR 5071): phase-exit evidence that nothing listens on tcp/22.
    check_no_ssh_script = file("${path.module}/../web-host/boot/check-no-ssh.sh")
  })
}

resource "aws_security_group" "proxy" {
  name        = "${var.name_prefix}-egress-proxy"
  description = "Egress proxy: listen port from the private client subnets only"
  vpc_id      = var.vpc_id
  tags        = { "shrincs:role" = "proxy" }
}

resource "aws_vpc_security_group_ingress_rule" "clients" {
  for_each          = { for k, s in local.sources : k => s.cidr }
  security_group_id = aws_security_group.proxy.id
  ip_protocol       = "tcp"
  from_port         = var.listen_port
  to_port           = var.listen_port
  cidr_ipv4         = each.value
  description       = "proxy clients: ${each.key} subnet"
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.proxy.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
  description       = "CONNECT to allow-listed names only; enforced by squid ACLs"
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.proxy.id
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
  description       = "apt archive (signed packages); enforced by squid ACLs"
}

resource "aws_vpc_security_group_egress_rule" "dns" {
  for_each          = toset(["udp", "tcp"])
  security_group_id = aws_security_group.proxy.id
  ip_protocol       = each.value
  from_port         = 53
  to_port           = 53
  cidr_ipv4         = var.vpc_resolver_cidr
}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "proxy" {
  name               = "${var.name_prefix}-egress-proxy"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
  tags               = { "shrincs:role" = "proxy" }
}

# SSM only (03 §3.2).
resource "aws_iam_role_policy" "ssm" {
  name   = "ssm-agent"
  role   = aws_iam_role.proxy.id
  policy = data.aws_iam_policy_document.ssm_agent.json
}

# Least-privilege Session Manager / Run Command agent rights (replaces AmazonSSMManagedInstanceCore, which also
# grants ssm:GetParameter* and other reads). No Parameter Store access.
data "aws_iam_policy_document" "ssm_agent" {
  statement {
    sid = "SsmAgentCore"
    actions = [
      "ssm:UpdateInstanceInformation",
      "ssm:ListInstanceAssociations",
      "ssm:UpdateInstanceAssociationStatus",
      "ssm:DescribeInstanceProperties",
    ]
    resources = ["*"]
  }
  statement {
    sid = "SessionManagerChannels"
    actions = [
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
    ]
    resources = ["*"]
  }
  statement {
    sid = "RunCommandMessages"
    actions = [
      "ec2messages:AcknowledgeMessage",
      "ec2messages:DeleteMessage",
      "ec2messages:FailMessage",
      "ec2messages:GetEndpoint",
      "ec2messages:GetMessages",
      "ec2messages:SendReply",
    ]
    resources = ["*"]
  }
}


resource "aws_iam_instance_profile" "proxy" {
  name = "${var.name_prefix}-egress-proxy"
  role = aws_iam_role.proxy.name
}

resource "aws_instance" "proxy" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  private_ip                  = local.private_ip
  associate_public_ip_address = true # public subnet; reaches the internet through the IGW
  vpc_security_group_ids      = [aws_security_group.proxy.id]
  iam_instance_profile        = aws_iam_instance_profile.proxy.name
  source_dest_check           = true
  # No key pair: SSM Session Manager only.

  credit_specification {
    cpu_credits = "standard"
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gib
    encrypted   = true
  }

  user_data                   = local.user_data
  user_data_replace_on_change = true # the proxy is stateless; a changed allow-list rebuilds it

  # Its egress rules and the public route (boot_dependencies) exist before cloud-init installs squid.
  depends_on = [
    terraform_data.boot_dependencies,
    aws_vpc_security_group_egress_rule.https,
    aws_vpc_security_group_egress_rule.http,
    aws_vpc_security_group_egress_rule.dns,
  ]

  tags = { Name = "${var.name_prefix}-egress-proxy", "shrincs:role" = "proxy" }

  lifecycle {
    ignore_changes = [ami]
  }
}

resource "terraform_data" "boot_dependencies" {
  input = var.boot_dependencies
}

# Auto-recover on system status-check failure (03 §2.3 G).
resource "aws_cloudwatch_metric_alarm" "proxy_recover" {
  alarm_name          = "${var.name_prefix}-egress-proxy-auto-recover"
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed_System"
  dimensions          = { InstanceId = aws_instance.proxy.id }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = ["arn:aws:automate:${var.region}:ec2:recover"]
}
