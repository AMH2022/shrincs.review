variable "name_prefix" {
  type = string
}

variable "alert_email" {
  description = "SNS email subscription; the owner confirms it (03 §5.1 actions 2 and 12)."
  type        = string
}

variable "secondary_alert_email" {
  description = "Optional out-of-band external alert email (outside @shrincs.review / same-account SES) so alerts still arrive if SES or mail-forwarder is disrupted."
  type        = string
  default     = null
}

variable "lambda_function_names" {
  description = "Functions that get an Errors alarm."
  type        = list(string)
}

variable "webhook_function_name" {
  type = string
}

variable "orchestrator_function_name" {
  description = "null when the orchestrator is not deployed."
  type        = string
  default     = null
}

variable "runner_alarms_enabled" {
  type    = bool
  default = false
}

variable "sqs_queue_names" {
  description = "Queues that get an age-of-oldest-message alarm."
  type        = list(string)
}

variable "sqs_dlq_names" {
  description = "Dead-letter queues that alarm immediately on any visible message."
  type        = list(string)
  default     = []
}

variable "health_check_ids" {
  type = map(string)
}

variable "artifacts_distribution_id" {
  type = string
}

variable "site_distribution_id" {
  description = "CloudFront distribution ID for the main site (cost-flood BytesDownloaded alarm)."
  type        = string
  default     = ""
}

variable "site_bytes_downloaded_per_day" {
  type    = number
  default = 536870912000 # 500 GiB/day
}

variable "max_running_vms" {
  type    = number
  default = 4
}

variable "max_vm_age_minutes" {
  description = "Longest job timeout (90 min) plus margin."
  type        = number
  default     = 105
}

variable "max_orchestrator_passes_per_day" {
  type    = number
  default = 48
}

variable "sqs_max_age_seconds" {
  type    = number
  default = 900
}

variable "logs_ingested_bytes_per_day" {
  type    = number
  default = 5368709120 # 5 GiB/day
}

variable "artifacts_bytes_downloaded_per_day" {
  type    = number
  default = 53687091200 # 50 GiB/day
}

variable "llm_monthly_cap_usd" {
  description = "Combined LLM cap, USD/month (Q-K6; root variable llm_monthly_cap_usd). AWS Budgets sees only the Bedrock share. Alerts only."
  type        = number
  default     = 1000
}

variable "site_deployer_function_name" {
  description = "site-deployer Lambda; its `site-deployer.rejected` log lines feed an alarm."
  type        = string
}

variable "api_log_group_name" {
  description = "API host log group (modules/web-host log_group_name); API worker and shutdown ALERT filters read it."
  type        = string
}
