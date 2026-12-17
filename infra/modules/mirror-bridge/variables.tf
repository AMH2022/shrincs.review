variable "name_prefix" {
  type        = string
  default     = "shrincs-review"
  description = "Resource name prefix matching prod OpenTofu conventions."
}

variable "enabled" {
  type        = bool
  default     = false
  description = "Enable recurring EventBridge mirror sync and reconciliation schedules after App + mirror repos are provisioned."
}

variable "mirror_app_id" {
  type        = string
  description = "Numeric GitHub App ID of shrincs-mirror-bot (non-secret)."
}

variable "mirror_installation_id" {
  type        = string
  description = "Numeric GitHub App Installation ID of shrincs-mirror-bot on the shrincsnet mirror repos (non-secret)."
}

variable "content_repo" {
  type        = string
  description = "Canonical content repository holding config/mirrors.yaml, baseline pins, and findings."
}

variable "lambda_dist_dir" {
  type        = string
  description = "Directory containing packaged Lambda zips (broker.zip, mirror-webhook.zip, mirror-feedback-translator.zip, mirror-sync.zip)."
}

variable "task_api_base" {
  type        = string
  description = "Base URL of the Task API for signed POST /internal/events delivery."
}

variable "site_origin" {
  type        = string
  default     = "https://shrincs.review"
  description = "Public origin URL of shrincs.review used in mirror feedback acknowledgement comments."
}

variable "internal_hmac_secret_arn" {
  type        = string
  description = "ARN of the shared shrincs-review/internal-hmac Secrets Manager secret."
}

variable "allowed_mirror_repos" {
  type        = list(string)
  description = "Explicit allowlist of shrincsnet/* clean mirror repositories (Protocol F4)."
  validation {
    condition     = length(var.allowed_mirror_repos) > 0 && alltrue([for r in var.allowed_mirror_repos : can(regex("^shrincsnet/[A-Za-z0-9_.-]+$", r))])
    error_message = "Every mirror repo must live under shrincsnet/ (Protocol F4)."
  }
}

variable "mirror_key_map" {
  type        = map(string)
  default     = {}
  description = "Optional explicit map of mirror repo full name (`shrincsnet/review-...`) to `config/mirrors.yaml` key."
}

variable "post_ack_comments" {
  type        = bool
  default     = true
  description = "Post a brief plain-English acknowledgement comment on the mirror PR/Issue when maintainer feedback queues a second-look review."
}

variable "sync_schedule" {
  type        = string
  default     = "rate(6 hours)"
  description = "EventBridge schedule expression for clean mirror finding sync, reconciliation, and DynamoDB tracking."
}

variable "sync_max_new_per_run" {
  type        = number
  default     = 120
  description = "Maximum new mirror issues/PRs created in a single scheduled sync invocation (GitHub rate-limit guard)."
}

variable "sync_max_new_per_mirror" {
  type        = number
  default     = 30
  description = "Maximum new mirror issues/PRs created per mirror repository in a single scheduled sync invocation."
}

variable "reconcile_schedule" {
  type        = string
  default     = "rate(15 minutes)"
  description = "EventBridge schedule expression for missed webhook delivery replay and label reconciliation."
}

variable "broker_reserved_concurrency" {
  description = "Dedicated reserved concurrency for broker-mirror so unreserved bursts cannot starve mirror token minting."
  type        = number
  default     = 5
  validation {
    condition     = var.broker_reserved_concurrency >= 1
    error_message = "broker_reserved_concurrency must be at least 1."
  }
}

variable "webhook_reserved_concurrency" {
  description = "Reserved concurrency cap for the public mirror-webhook Function URL so webhook floods cannot exhaust the account's unreserved pool."
  type        = number
  default     = 10
  validation {
    condition     = var.webhook_reserved_concurrency >= 1
    error_message = "webhook_reserved_concurrency must be at least 1."
  }
}

variable "translator_reserved_concurrency" {
  description = "Reserved concurrency cap for the SQS-driven mirror-feedback-translator Lambda."
  type        = number
  default     = 5
  validation {
    condition     = var.translator_reserved_concurrency >= 1
    error_message = "translator_reserved_concurrency must be at least 1."
  }
}

variable "sync_reserved_concurrency" {
  description = "Reserved concurrency for the 4 GiB single-writer mirror-sync Lambda."
  type        = number
  default     = 1
  validation {
    condition     = var.sync_reserved_concurrency >= 1
    error_message = "sync_reserved_concurrency must be at least 1."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}
