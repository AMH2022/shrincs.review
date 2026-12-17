variable "name_prefix" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "bucket_names" {
  description = "Bucket names, computed in the root so the S3 gateway endpoint policy can list them."
  type = object({
    site      = string
    artifacts = string
    backups   = string
  })
}

# ---- network ----

variable "vpc_id" {
  type = string
}

variable "subnet_id" {
  description = "PRIVATE API subnet (no route to the internet; S3/DynamoDB gateway endpoints only)."
  type        = string
}

variable "vpc_resolver_cidr" {
  description = "VPC resolver /32 for outbound DNS."
  type        = string
}

variable "proxy_url" {
  description = "Egress proxy URL (HTTPS_PROXY) for apt, the SSM agent and the release's services."
  type        = string
}

variable "proxy_cidr" {
  description = "Egress proxy address as a /32, the only non-endpoint egress the API host SG allows."
  type        = string
}

variable "proxy_port" {
  type    = number
  default = 3128
}

variable "vpc_origin_service_sg_id" {
  description = "ID of CloudFront-VPCOrigins-Service-SG in this VPC (AWS creates it with the first VPC origin). Empty = rely on the CloudFront origin-facing prefix list only."
  type        = string
  default     = ""
}

# ---- API host ----

variable "ami_id" {
  description = "Stock Ubuntu 24.04 LTS arm64 AMI (Canonical, owner 099720109477), resolved in the root module."
  type        = string
}

variable "instance_type" {
  description = "API host type (03 §2.3 A, REQ-1321). m8g.2xlarge (Graviton 4, 32 GiB) since 2026-12-14: on t4g.xlarge (16 GiB) the API was killed for memory twice that night (peak 11.9 GiB) and its one busy core was the limit; Graviton 4 is faster per core. t4g.xlarge since 2026-12-13 (t4g.medium, 4 GiB: 30 memory kills in one morning)."
  type        = string
  default     = "m8g.2xlarge"
}

variable "root_volume_gib" {
  description = "Encrypted gp3 root volume size (03 §2.3 A)."
  type        = number
  default     = 64
}

variable "api_port" {
  description = "Port the API listens on; CloudFront reaches it over HTTP inside the VPC."
  type        = number
  default     = 8080
}

variable "api_release_version" {
  description = "API host release: s3://<artifacts bucket>/releases/api-host/<version>.tar.gz."
  type        = string
  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.api_release_version))
    error_message = "api_release_version may contain only letters, digits, '.', '_' and '-'."
  }
}

variable "api_release_sha256" {
  description = "Lower-case hex sha256 of the release tarball; verified before unpacking."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.api_release_sha256))
    error_message = "api_release_sha256 must be 64 lower-case hex characters."
  }
}

variable "api_apt_packages" {
  description = "Pinned apt packages (name => exact version) installed by cloud-init through the proxy."
  type        = map(string)
  default = {
    sqlite3 = "3.45.1-1ubuntu2.12"     # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
    zstd    = "1.5.5+dfsg2-2ubuntu0.1" # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
  }
}

variable "github_login_client_id" {
  description = "OAuth client ID of shrincs-review-login (not secret; known after the App is registered)."
  type        = string
  default     = ""
}

variable "job_quota_per_day" {
  description = "Isolated-runner jobs per identity per UTC day (owner decision: 5)."
  type        = number
  default     = 5
}

variable "internal_hmac_secret_arn" {
  description = "Shared internal HMAC secret container (github-app-broker module)."
  type        = string
}

variable "content_repo" {
  type = string
}

variable "platform_repo" {
  type = string
}

# ---- edge ----

variable "zone_id" {
  description = "Existing Route 53 hosted zone (data source in the root) used for ACM DNS validation."
  type        = string
}

variable "site_hostnames" {
  description = "Configured site names; the first is canonical (SITE_ORIGIN, TASK_API_BASE)."
  type        = list(string)
}

variable "site_aliases" {
  description = "Every name the site distribution answers for (site_hostnames plus apex and www at launch)."
  type        = list(string)
}

variable "redirect_hostnames" {
  description = "Names that 301 to the canonical name (www at launch)."
  type        = list(string)
  default     = []
}

variable "artifacts_hostname" {
  description = "Cookie-less origin for untrusted job logs (03 §2.3 A, G)."
  type        = string
}

variable "price_class" {
  type    = string
  default = "PriceClass_100"
}

variable "hsts_max_age_seconds" {
  description = "HSTS max-age in seconds (default 1 year, no preload until committed, SEC-22)."
  type        = number
  default     = 31536000
}

variable "hsts_include_subdomains" {
  description = "Include subdomains in CloudFront Strict-Transport-Security headers (SEC-22)."
  type        = bool
  default     = true
}

# ---- retention ----

variable "log_retention_days" {
  description = "API host logs contain IPs: 30-day retention (03 §2.3 G, REQ-1318)."
  type        = number
  default     = 30
}

variable "lambda_log_retention_days" {
  type    = number
  default = 30
}

variable "artifact_log_retention_days" {
  description = "Public job logs retained 180 days (03 §6 Q-I13)."
  type        = number
  default     = 180
}

variable "wal_retention_days" {
  description = "Litestream WAL prefix: versioned, non-locked 7-day lifecycle (03 §2.3 G)."
  type        = number
  default     = 7
}

variable "snapshot_lock_days" {
  description = "Object Lock Governance retention for the 15-minute VACUUM INTO snapshots (03 §2.3 G)."
  type        = number
  default     = 30
}

variable "ebs_snapshot_keep" {
  description = "DLM daily snapshots kept (03 §2.3 G)."
  type        = number
  default     = 7
}

variable "snapshot_time_utc" {
  type    = string
  default = "04:00"
}

# ---- brokers and the site deployer ----

variable "enable_prelaunch_brokers" {
  description = "Pre-launch (C32): the API host and the site deployer may invoke their own contents:read broker."
  type        = bool
  default     = true
}

variable "broker_webhost_function_name" {
  type = string
}

variable "broker_reporter_function_name" {
  description = "broker-reporter (bot App, fixed scope {issues: write}): the API host files bug reports through it."
  type        = string
}

variable "enable_deployer_broker" {
  description = "The site-deployer may invoke broker-deployer after the public flip (see the github-app-broker variable of the same name)."
  type        = bool
  default     = false
}

variable "broker_deployer_function_name" {
  type = string
}

variable "lambda_dist_dir" {
  description = "Directory holding <name>.zip for each Lambda (relative to the root module directory)."
  type        = string
}

variable "deployer_schedule" {
  type    = string
  default = "rate(5 minutes)"
}

variable "site_release_tag" {
  description = "Rolling release pointer published by the site-publish workflow (03 §2.3 A)."
  type        = string
  default     = "site-current"
}

variable "attestation_signer_workflow" {
  description = "Workflow identity the deployer requires on the artifact attestation, <owner>/<repo>/.github/workflows/<file>."
  type        = string
}

variable "site_workflow_path" {
  description = "Site build workflow in the content repo (site-deployer WORKFLOW_PATH)."
  type        = string
  default     = ".github/workflows/site.yml"
}

variable "boot_dependencies" {
  description = "IDs the API host must wait for before it boots: the egress proxy instance, the S3 gateway endpoint, the API subnet's route-table association."
  type        = list(string)
  default     = []
}

variable "min_site_sha" {
  description = "Optional site-deployer MIN_SITE_SHA (a commit the deployed site must descend from); empty leaves it unset."
  type        = string
  default     = ""
  validation {
    condition     = var.min_site_sha == "" || can(regex("^[0-9a-f]{40}$", var.min_site_sha))
    error_message = "min_site_sha must be empty or a 40-hex commit SHA."
  }
}

variable "enable_waf" {
  description = "Attach an AWS WAFv2 WebACL (managed rules + /api, /auth, and catch-all rate limits) to the site CloudFront distribution."
  type        = bool
  default     = true
}

variable "enable_artifacts_waf" {
  description = "Attach a per-IP rate-limiting AWS WAFv2 WebACL to the artifacts CloudFront distribution (T-30 / SEC-21)."
  type        = bool
  default     = true
}

variable "site_noncurrent_retention_days" {
  description = "Days to retain noncurrent object versions in the versioned site bucket before expiration."
  type        = number
  default     = 14
}
