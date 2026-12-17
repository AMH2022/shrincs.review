variable "name_prefix" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "content_repo" {
  description = "owner/name of the content repo (03 §2.3 D: CONTENT_REPO)."
  type        = string
}

variable "platform_repo" {
  description = "owner/name of the platform repo (03 §2.3 D: PLATFORM_REPO)."
  type        = string
}

variable "task_api_base" {
  description = "https origin of the Task API, reached through CloudFront (https://<canonical hostname>)."
  type        = string
}

variable "lambda_dist_dir" {
  description = "Directory holding <name>.zip for each Lambda (relative to the root module directory)."
  type        = string
}

variable "app_keys" {
  description = "KMS keys for imported GitHub App private keys (RSA_2048, SIGN_VERIFY, no key material in IaC). Add a new entry to rotate (03 §2.3 D step 5)."
  type        = map(object({ app = string }))
  default = {
    "bot-1"          = { app = "bot" }
    "orchestrator-1" = { app = "orchestrator" }
    "queue-1"        = { app = "queue" }
  }
}

variable "active_keys" {
  description = "Which app_keys entry each App's alias points at. Flip this to switch the broker alias during rotation."
  type        = map(string)
  default = {
    bot          = "bot-1"
    orchestrator = "orchestrator-1"
    queue        = "queue-1"
  }
}

variable "bot_app_id" {
  description = "shrincs-review-bot App ID (not secret; known after registration)."
  type        = string
  default     = ""
}

variable "bot_installation_id" {
  description = "Installation ID of shrincs-review-bot on the org (not secret)."
  type        = string
  default     = ""
}

variable "orchestrator_app_id" {
  type    = string
  default = ""
}

variable "orchestrator_installation_id" {
  type    = string
  default = ""
}

variable "queue_app_id" {
  description = "shrincs-review-queue App ID (not secret). Empty keeps the merge-queue broker on the bot App."
  type        = string
  default     = ""
}

variable "queue_installation_id" {
  description = "Installation ID of shrincs-review-queue on the org (not secret)."
  type        = string
  default     = ""
}

variable "reader_apps" {
  description = "Extra read-only GitHub Apps the gate reads with, each with its own hourly limit: name (letters and digits) => App ID and installation ID (not secret). Each gets a KMS key <name>-1 (import the private key, key-rotation runbook) and a broker hygiene-read-<name> with contents and pull requests read."
  type        = map(object({ app_id = string, installation_id = string }))
  default     = {}
}

variable "callers" {
  description = "Caller role ARN for brokers whose caller lives in another module. null when that caller is disabled."
  type = object({
    dispatcher   = optional(string)
    collector    = optional(string)
    orchestrator = optional(string)
    webhost      = optional(string)
    reporter     = optional(string) # API host role (broker-reporter, issues: write)
    deployer     = optional(string)
    train        = optional(string) # merge-train host role (broker-train, ADR 5098)
  })
}

variable "enable_prelaunch_brokers" {
  description = "broker-webhost and broker-deployer exist only pre-launch (C32); deleted at the phase 5b public flip."
  type        = bool
  default     = true
}

variable "enable_deployer_broker" {
  description = "Keeps broker-deployer (contents:read) after the public flip, so the site-deployer reads GitHub with an installation token instead of anonymously (60 calls an hour per IP address, shared with other AWS tenants). Owner decision 2026-12-12."
  type        = bool
  default     = false
}

variable "enable_runner_fleet" {
  description = "Creates broker-dispatcher and broker-collector."
  type        = bool
  default     = false
}

variable "verify_merge_group_ci" {
  description = "ADR 0036: enable merge group CI verification and grant hygiene read access to Actions runs."
  type        = bool
  default     = false
}

variable "enable_merge_train" {
  description = "Creates broker-train for the merge-train host and the train App's KMS key (ADR 5098)."
  type        = bool
  default     = false
}

variable "merge_train_mode" {
  description = "dry-run: broker-train mints read-only tokens (contents, pull_requests, checks, merge_queues). live: contents and pull_requests write (ADR 5098)."
  type        = string
  default     = "dry-run"
  validation {
    condition     = contains(["dry-run", "live"], var.merge_train_mode)
    error_message = "merge_train_mode is dry-run or live."
  }
}

variable "merge_train_app" {
  description = "Which App broker-train mints from: train (shrincs-review-train) or queue (shrincs-review-queue, for the first run; owner decision 2026-12-14)."
  type        = string
  default     = "train"
  validation {
    condition     = contains(["train", "queue"], var.merge_train_app)
    error_message = "merge_train_app is train or queue."
  }
}

variable "merge_train_handoff" {
  description = "ADR 5098: the merge-queue Lambda leaves record-only PRs to the merge train (HAND_OFF_RECORDS_TO_TRAIN). The owner's cutover step."
  type        = bool
  default     = false
}

variable "train_app_id" {
  description = "Merge-train App ID (not secret). Required while enable_merge_train is true, in dry-run too."
  type        = string
  default     = ""
}

variable "train_installation_id" {
  description = "Installation ID of the merge-train App (not secret)."
  type        = string
  default     = ""
}

variable "enable_orchestrator" {
  description = "Creates broker-orchestrator."
  type        = bool
  default     = false
}

variable "token_cache_seconds" {
  description = "In-memory installation-token cache (03 §2.3 D step 3: 50 minutes)."
  type        = number
  default     = 3000
}

variable "broker_reserved_concurrency" {
  description = "Default dedicated reserved concurrency for each GitHub App token broker not listed in broker_reserved_concurrency_overrides (prevents unreserved-pool deadlock)."
  type        = number
  default     = 2
  validation {
    condition     = var.broker_reserved_concurrency == -1 || var.broker_reserved_concurrency >= 1
    error_message = "broker_reserved_concurrency must be -1 (unreserved) or at least 1."
  }
}

variable "broker_reserved_concurrency_overrides" {
  description = "Per-broker dedicated reserved concurrency overrides for high-throughput or critical callers."
  type        = map(number)
  default = {
    hygiene        = 10
    merge          = 5
    "hygiene-read" = 5
    collector      = 5
    reporter       = 5
    train          = 5
  }
  validation {
    condition     = alltrue([for v in values(var.broker_reserved_concurrency_overrides) : v >= 1])
    error_message = "Every broker_reserved_concurrency_overrides value must be at least 1."
  }
}

variable "jobs_queue_arn" {
  type    = string
  default = null
}

variable "jobs_queue_url" {
  type    = string
  default = null
}

variable "train_events_queue_arn" {
  description = "Merge-train events queue (ADR 5098). null = no train: webhook-ingest gets TRAIN_QUEUE_URL = \"disabled\"."
  type        = string
  default     = null
}

variable "train_events_queue_url" {
  description = "URL of the merge-train events queue, or null."
  type        = string
  default     = null
}

variable "orchestrator_events_queue_arn" {
  type    = string
  default = null
}

variable "orchestrator_events_queue_url" {
  type    = string
  default = null
}

variable "webhook_reserved_concurrency" {
  description = "03 §2.3 D webhook flow step 1 (raised from 20 to 100 for high-volume review bursts; account limit 400)."
  type        = number
  default     = 100
}

variable "hygiene_reserved_concurrency" {
  description = "Reserved concurrency cap for the 8 GiB hygiene Lambda so burst traffic cannot starve brokers or exhaust the account's unreserved concurrency pool."
  type        = number
  default     = 50
  validation {
    condition     = var.hygiene_reserved_concurrency >= 1
    error_message = "hygiene_reserved_concurrency must be at least 1."
  }
}

variable "merge_queue_reserved_concurrency" {
  description = "Reserved concurrency for merge-queue webhook enqueueing and scheduled scans (raised from 1 to 10 to prevent webhook throttling)."
  type        = number
  default     = 10
}

variable "webhook_max_body_bytes" {
  description = "Reject bodies over 1 MiB before any other work (03 §2.3 D)."
  type        = number
  default     = 1048576
}

variable "discussion_rate_per_minute" {
  description = "Outbound Discussion creation token bucket (03 §2.3 D step 3)."
  type        = number
  default     = 6
}

variable "discussion_rate_per_hour" {
  type    = number
  default = 350
}

variable "merge_queue_schedule" {
  description = "Backstop scan of open PRs; a passing gate enqueues its PR by webhook (ADR 5034). Keep SCAN_INTERVAL_MS in infra/lambdas/merge-queue/handler.ts equal to it."
  type        = string
  default     = "rate(5 minutes)"
}

variable "reconciler_schedule" {
  type    = string
  default = "rate(15 minutes)"
}

variable "audit_retention_days" {
  description = "Webhook audit payloads kept 1 year (03 §6 Q-I13)."
  type        = number
  default     = 365
}

variable "bot_sender_logins" {
  description = "Self-triggered label events from these senders are dropped early (03 §2.3 D step 2)."
  type        = list(string)
  default     = ["shrincs-review-bot[bot]", "shrincs-review-orchestrator[bot]"]
}

variable "lambda_log_retention_days" {
  type    = number
  default = 30
}

variable "sweeper_schedule" {
  description = "Stale-PR sweeper schedule (03 §3.2)."
  type        = string
  default     = "rate(1 hour)"
}

variable "site_deployer_function_name" {
  description = "The site-deployer Lambda (modules/web-host) that webhook-ingest invokes on site-relevant pushes."
  type        = string
}

variable "orchestrator_bot_user_id" {
  description = "GitHub user ID of the orchestrator App bot. Empty blocks orchestrator proposals."
  type        = string
  default     = ""
  nullable    = false
  validation {
    condition     = can(regex("^([1-9][0-9]*)?$", var.orchestrator_bot_user_id))
    error_message = "Expected a positive decimal GitHub user ID or an empty string."
  }
}

variable "bot_sender_ids" {
  description = "Numeric GitHub user IDs of the bot accounts (webhook-ingest BOT_SENDER_IDS); empty leaves it unset."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for i in var.bot_sender_ids : can(regex("^[0-9]+$", i))])
    error_message = "bot_sender_ids must be numeric user IDs."
  }
}
