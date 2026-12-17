variable "account_id" {
  description = "Target account (03 §1.1). A dedicated member account in o-tgrpltm4zn is preferred (Q-I1)."
  type        = string
  default     = "097610387654" # UNVERIFIED: operator confirms the account (changes if a dedicated member account is used)
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "state_bucket_name" {
  description = "Defaults to shrincs-review-tofu-state-<account_id>. Must equal the bucket in envs/prod/backend.tf."
  type        = string
  default     = null
}

variable "trail_bucket_name" {
  description = "Defaults to shrincs-review-cloudtrail-<account_id>."
  type        = string
  default     = null
}

variable "trail_lock_days" {
  description = "CloudTrail bucket Object Lock in COMPLIANCE mode (03 §2.3 G: for example 90 days)."
  type        = number
  default     = 90
}

variable "monthly_budget_usd" {
  description = "Account budget (owner decision, session 3: $3,000/month, ADR 5080). Alerts only: no Budgets action is attached."
  type        = number
  default     = 3000
  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "monthly_budget_usd must be positive."
  }
}

variable "budget_alert_thresholds_usd" {
  description = "Email alerts on actual spend (owner decision, session 3: $500, $1,000, $2,000 and $3,000 a month; ADR 5080)."
  type        = list(number)
  default     = [500, 1000, 2000, 3000]
}

variable "alert_email" {
  description = "Budget alert address (03 §5.1 action 12). Mail to the domain is received by SES (ADR 5081)."
  type        = string
  default     = "ops+alerts@shrincs.review"
}

variable "backups_bucket_arn" {
  description = "Optional ARN of the web-host backups S3 bucket to include in CloudTrail S3 data events (null/empty = management events only)."
  type        = string
  default     = null
}
