# No secret values here. Secrets are empty containers filled out of band from the admin box.

variable "account_id" {
  type    = string
  default = "097610387654" # UNVERIFIED: operator confirms; changes if a dedicated member account is used (Q-I1)
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name_prefix" {
  type    = string
  default = "shrincs-review"
}

# ---------------------------------------------------------------- repositories (ADR 0001: configuration)

variable "content_repo" {
  description = "CONTENT_REPO (03 §2.3 D). The only place the repository slug is written."
  type        = string
  default     = "shrincsnet/shrincs.review"
  validation {
    condition     = can(regex("^shrincsnet/[A-Za-z0-9._-]+$", var.content_repo))
    error_message = "No writes outside the shrincsnet organisation (protocol F4, ADR 0018)."
  }
}

variable "platform_repo" {
  description = "PLATFORM_REPO (03 §2.3 D)."
  type        = string
  default     = "shrincsnet/shrincs.review"
  validation {
    condition     = can(regex("^shrincsnet/[A-Za-z0-9._-]+$", var.platform_repo))
    error_message = "No writes outside the shrincsnet organisation (protocol F4, ADR 0018)."
  }
}

variable "github_owner" {
  description = "GitHub organization (owner decision: shrincsnet)."
  type        = string
  default     = "shrincsnet"
  validation {
    condition     = var.github_owner == "shrincsnet"
    error_message = "No writes outside the shrincsnet organisation (protocol F4, ADR 0018)."
  }
}

# ---------------------------------------------------------------- hostnames (owner decision; ADR 5003)

variable "zone_name" {
  description = "Existing Route 53 public zone, read with a data source and never managed here."
  type        = string
  default     = "shrincs.review"
}

variable "site_hostnames" {
  description = "Names the site distribution serves; the first is canonical (SITE_ORIGIN, TASK_API_BASE). With launch = false it must not contain the apex or www."
  type        = list(string)
  default     = ["staging.shrincs.review"]
  validation {
    condition     = length(var.site_hostnames) > 0
    error_message = "site_hostnames needs at least one name."
  }
}

variable "artifacts_hostname" {
  description = "Cookie-less host for untrusted job logs."
  type        = string
  default     = "artifacts.shrincs.review"
}

variable "launch" {
  description = "false: no record at the apex or www is created or changed. true: apex + www (www -> apex redirect), apex CAA and DMARC. The apex MX (SES inbound) is never managed here (ADR 5081)."
  type        = bool
  default     = false
}

variable "enable_deployer_broker" {
  description = "Keep broker-deployer (contents:read) after the public flip so the site-deployer is not limited to GitHub's anonymous 60 calls an hour per IP address. Owner decision 2026-12-12; off until set in the tfvars."
  type        = bool
  default     = false
}

variable "enable_prelaunch_brokers" {
  description = "true until the phase 5b public flip (C32): broker-webhost and broker-deployer exist (contents:read on the private repo)."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------- feature switches (a first deploy omits these)

variable "enable_runner_fleet" {
  type    = bool
  default = false
}

variable "runner_fleet_mode" {
  description = "quarantine (default): phase 4 operator test jobs only, no PR events, no GitHub brokers for the fleet; live: PR events run. Only matters with enable_runner_fleet = true (CONTRACT §1, ADR 5094)."
  type        = string
  default     = "quarantine"
  validation {
    condition     = contains(["quarantine", "live"], var.runner_fleet_mode)
    error_message = "runner_fleet_mode must be quarantine or live."
  }
}

variable "runner_test_person_ids" {
  description = "Quarantine only: person IDs a phase 4 eligibility test message may name (runner-fleet test_person_ids). Default []: the eligibility scenario is refused. Set to a test person that is not a real contributor (runbook runner-fleet §4)."
  type        = list(number)
  default     = []
  validation {
    condition     = alltrue([for i in var.runner_test_person_ids : i >= 1 && floor(i) == i])
    error_message = "runner_test_person_ids must be positive integers."
  }
}

variable "enable_orchestrator" {
  type    = bool
  default = false
}

variable "orchestrator_session_secret_arn" {
  description = "Optional full secret ARN for server sessions in the orchestrator."
  type        = string
  default     = null
}

variable "research_council_enabled" {
  description = "Enable advisory question review when the orchestrator has session access."
  type        = bool
  default     = false
}

variable "enable_merge_train" {
  description = "ADR 5098: the merge-train host (modules/merge-train), its subnet source on the egress proxy, broker-train, the train events queue and webhook-ingest's train route. Default off."
  type        = bool
  default     = false
}

variable "merge_train_mode" {
  description = "ADR 5098: dry-run (read-only broker-train; the host never pushes) or live (contents and pull_requests write). Owner's call, after the dry run."
  type        = string
  default     = "dry-run"
  validation {
    condition     = contains(["dry-run", "live"], var.merge_train_mode)
    error_message = "merge_train_mode is dry-run or live."
  }
}

variable "merge_train_app" {
  description = "ADR 5098: train (the shrincs-review-train App) or queue (the existing shrincs-review-queue App: key already in KMS, already a Ruleset M bypass actor; the owner's choice for the first run)."
  type        = string
  default     = "train"
  validation {
    condition     = contains(["train", "queue"], var.merge_train_app)
    error_message = "merge_train_app is train or queue."
  }
}

variable "merge_train_handoff" {
  description = "ADR 5098 cutover: the merge-queue Lambda stops enqueuing record-only PRs and leaves them to the train. Needs enable_merge_train and merge_train_mode = live. Default off."
  type        = bool
  default     = false
}

variable "merge_train_release_version" {
  description = "Merge-train release installed at first boot (s3://<artifacts bucket>/releases/merge-train/<version>.tar.gz)."
  type        = string
  default     = ""
}

variable "merge_train_release_sha256" {
  description = "sha256 of that tarball (lower-case hex)."
  type        = string
  default     = ""
}

variable "train_app_id" {
  description = "Merge-train GitHub App ID (not secret). Required with enable_merge_train, in dry-run too (ADR 5098)."
  type        = string
  default     = ""
}

variable "train_installation_id" {
  type    = string
  default = ""
}

variable "enable_auto_reviewer" {
  description = "ADR 0035: the auto-reviewer Lambda, its Bedrock-scoped role, the API host invoke grant and the ALERT alarms. Default off."
  type        = bool
  default     = false
}

variable "auto_reviewer_session_secret_arn" {
  description = "Optional full secret ARN for server sessions in the automatic reviewer."
  type        = string
  default     = null
}

variable "auto_reviewer_reserved_concurrency" {
  description = "Reserved concurrent executions for auto-reviewer Lambda (default 20, aligned with AUTO_REVIEW_MAX_IN_FLIGHT)."
  type        = number
  default     = 20
}

variable "verify_merge_group_ci" {
  description = "ADR 0036: have hygiene verify CI on the live merge group SHA before passing shrincs-gate."
  type        = bool
  default     = false
}

variable "require_ci_merge_group" {
  description = "ADR 0027: production requires ci-merge-group on Ruleset M. False is rejected during the ADR 0036 canary."
  type        = bool
  default     = true
  nullable    = false
}

variable "enable_github" {
  description = "Apply modules/github (rulesets, labels) by hand with the offline admin App."
  type        = bool
  default     = false
}

variable "github_admin_app_id" {
  description = "Offline-key shrincs-review-admin App ID (enable_github sessions only)."
  type        = string
  default     = ""
}

variable "github_admin_installation_id" {
  type    = string
  default = ""
}

variable "github_admin_app_pem_file" {
  description = "Path (tmpfs) of the admin App private key for an enable_github session. A path, not the key."
  type        = string
  default     = ""
}

# ---------------------------------------------------------------- operator values

variable "alert_email" {
  description = "Alert address for SNS alarms and the Budgets action (03 §5.1 action 12). Mail to the domain is received by SES and forwarded (ADR 5081, 5082)."
  type        = string
  default     = "ops+alerts@shrincs.review"
}

variable "secondary_alert_email" {
  description = "Optional out-of-band external alert address (outside @shrincs.review / same-account SES) so alerts still arrive if SES or mail-forwarder fails (SEC-24)."
  type        = string
  default     = null
}

variable "caa_iodef_email" {
  description = "CAA iodef address. null = alert_email."
  type        = string
  default     = "ops+caa@shrincs.review"
}

variable "dmarc_rua_email" {
  description = "DMARC aggregate-report address (rua) in the launch-time _dmarc record. Empty = no rua tag (ADR 5081)."
  type        = string
  default     = "ops+dmarc@shrincs.review"
}

variable "ubuntu_ami_id" {
  description = "Override for the stock Ubuntu 24.04 LTS arm64 AMI used by the API host and the egress proxy. Empty = newest Canonical (owner 099720109477) image."
  type        = string
  default     = ""
}

variable "runner_ami_id" {
  description = "Baked runner AMI (infra/images/runner). Required when enable_runner_fleet = true."
  type        = string
  default     = ""
}

variable "api_release_version" {
  description = "API host release version: s3://<artifacts bucket>/releases/api-host/<version>.tar.gz."
  type        = string
}

variable "api_release_sha256" {
  description = "sha256 of that tarball (lower-case hex)."
  type        = string
}

variable "api_port" {
  type    = number
  default = 8080
}

variable "vpc_origin_service_sg_id" {
  description = "CloudFront-VPCOrigins-Service-SG ID, known after the first apply (see infra/README.md)."
  type        = string
  default     = ""
}

variable "github_login_client_id" {
  description = "OAuth client ID of shrincs-review-login (not secret)."
  type        = string
  default     = ""
}

variable "bot_app_id" {
  description = "shrincs-review-bot App ID (not secret; known after registration)."
  type        = string
  default     = ""
}

variable "bot_installation_id" {
  type    = string
  default = ""
}

variable "orchestrator_app_id" {
  type    = string
  default = ""
}

variable "orchestrator_installation_id" {
  type    = string
  default = ""
}

variable "reader_apps" {
  description = "Extra read-only GitHub Apps for the gate's reads: name => App ID and installation ID (not secret)."
  type        = map(object({ app_id = string, installation_id = string }))
  default     = {}
}

variable "queue_app_id" {
  description = "shrincs-review-queue App ID. Empty keeps the merge-queue broker on the bot App."
  type        = string
  default     = ""
}

variable "queue_installation_id" {
  type    = string
  default = ""
}

variable "orchestrator_providers" {
  description = "Model providers for the orchestrator (owner decision: Bedrock only today)."
  type        = list(string)
  default     = ["bedrock"]
}

variable "budget_hard_ceiling_usd" {
  description = "Runner hard ceiling (owner decision, session 3: $3,000/month, ADR 5080). At 100% of actual account spend a Budgets action denies ec2:RunInstances to the job dispatcher only; the website is never touched."
  type        = number
  default     = 3000
  validation {
    condition     = var.budget_hard_ceiling_usd > 0
    error_message = "budget_hard_ceiling_usd must be positive."
  }
}

variable "llm_monthly_cap_usd" {
  description = "Combined LLM cap, USD/month (03 §2.3 C, Q-K6: $1,000). Feeds the Bedrock AWS Budget (alerts only) and the orchestrator's in-code monthly guard (ORCHESTRATOR_MONTHLY_CAP_USD, ADR 5040)."
  type        = number
  default     = 1000
  validation {
    condition     = var.llm_monthly_cap_usd > 0
    error_message = "llm_monthly_cap_usd must be positive."
  }
}

variable "lambda_dist_dir" {
  description = "Directory with <function>.zip for every Lambda, relative to infra/envs/prod (repo-root dist/lambda)."
  type        = string
  default     = "../../../dist/lambda"
}

variable "site_attestation_workflow" {
  description = "Workflow file (in platform_repo) whose artifact attestation the site deployer requires."
  type        = string
  default     = ".github/workflows/site.yml"
}

variable "api_subnet_az" {
  description = "AZ of the private API subnet. CloudFront VPC origins are not available in every AZ ID; the operator checks the AZ ID (`aws ec2 describe-availability-zones --query 'AvailabilityZones[].[ZoneName,ZoneId]'`) against the VPC-origin documentation before the first apply. Changing it replaces the subnet and the API host."
  type        = string
  default     = "us-east-1a"
}

# Exact apt pins (noble-updates). Override in tfvars when Ubuntu publishes a new revision.
variable "api_apt_packages" {
  description = "API host apt pins, name => exact version."
  type        = map(string)
  default = {
    sqlite3 = "3.45.1-1ubuntu2.12"     # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
    zstd    = "1.5.5+dfsg2-2ubuntu0.1" # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
  }
}

variable "proxy_apt_packages" {
  description = "Egress proxy apt pins, name => exact version."
  type        = map(string)
  default = {
    squid = "6.14-0ubuntu0.24.04.5" # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
  }
}

variable "orchestrator_bot_user_id" {
  description = "GitHub user ID of the orchestrator App bot, not the App ID. Empty blocks orchestrator proposals."
  type        = string
  default     = "367549378" # shrincs-review-orchestrator[bot]
}

variable "bot_sender_ids" {
  description = "Optional numeric user IDs of shrincs-review-bot[bot] and shrincs-review-orchestrator[bot] (webhook-ingest BOT_SENDER_IDS)."
  type        = list(string)
  default     = []
}

variable "min_site_sha" {
  description = "Optional floor for the deployed site commit (site-deployer MIN_SITE_SHA); empty leaves it unset."
  type        = string
  default     = ""
}

variable "enable_waf" {
  # Off until the owner turns it on: the WebACL blocks an IP above 2,000 /api/ or 300 /auth/ requests in five
  # minutes and applies AWS's IP reputation list, and many contributor agents share one address.
  description = "Attach the CloudFront WAFv2 WebACL (managed rules + /api, /auth, and catch-all rate limits) to the site distribution."
  type        = bool
  default     = false
}

variable "enable_artifacts_waf" {
  description = "Attach the per-IP rate-limiting CloudFront WAFv2 WebACL to the artifacts distribution (T-30 / SEC-21)."
  type        = bool
  default     = true
}

variable "github_main_bypass_app_id" {
  description = "Optional explicit numeric GitHub App ID for the Ruleset M bypass actor (defaults to the live merge-train App when enable_merge_train && merge_train_mode == \"live\", SEC-23)."
  type        = number
  default     = null
  nullable    = true
}

# ---- Clean organizational mirror bridge (shrincsnet/review-*) ----

variable "enable_mirror_bridge" {
  description = "Provision the shrincs-mirror-bot KMS key, broker, webhook ingest Function URL, feedback translator, and state table."
  type        = bool
  default     = false
}

variable "mirror_bridge_schedules_enabled" {
  description = "Enable recurring EventBridge mirror sync and reconciliation triggers."
  type        = bool
  default     = false
}

variable "mirror_app_id" {
  description = "GitHub App ID of shrincs-mirror-bot (non-secret)."
  type        = string
  default     = "6251738"
}

variable "mirror_installation_id" {
  description = "GitHub App Installation ID of shrincs-mirror-bot installed on shrincsnet/review-* mirrors (non-secret)."
  type        = string
  default     = "193715370"
}

variable "mirror_allowed_repos" {
  description = "Allowlist of clean mirror repositories inside shrincsnet/."
  type        = list(string)
  default = [
    "shrincsnet/review-bitcoin-dev",
    "shrincsnet/review-bdk-dev",
    "shrincsnet/review-rust-miniscript-dev",
    "shrincsnet/review-libshrincs",
    "shrincsnet/review-bdk-hashcover",
    "shrincsnet/review-shrincs-bip",
    "shrincsnet/review-aws-lc",
    "shrincsnet/review-schnorr448",
  ]
}

variable "mirror_key_map" {
  description = "Map of shrincsnet/review-* repository name to config/mirrors.yaml key."
  type        = map(string)
  default = {
    "shrincsnet/review-bitcoin-dev"         = "net-node"
    "shrincsnet/review-bdk-dev"             = "net-wallet"
    "shrincsnet/review-rust-miniscript-dev" = "net-miniscript"
    "shrincsnet/review-libshrincs"          = "libshrincs"
    "shrincsnet/review-bdk-hashcover"       = "ext-bdk-hashcover"
    "shrincsnet/review-shrincs-bip"         = "shrincs-bip"
    "shrincsnet/review-aws-lc"              = "ext-aws-lc-p521"
    "shrincsnet/review-schnorr448"          = "ext-schnorr448"
  }
}
