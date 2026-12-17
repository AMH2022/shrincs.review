variable "content_repo" {
  description = "owner/name of the repo the rulesets and labels apply to (03 §2.3 D: CONTENT_REPO)."
  type        = string
}

variable "maintainers_team_slug" {
  description = "Team created by the owner (03 §5.1 action 4)."
  type        = string
  default     = "maintainers"
}

variable "bot_app_id" {
  description = "Numeric App ID of shrincs-review-bot (source pin for the required check shrincs-gate). Not secret; known after registration."
  type        = number
}

variable "orchestrator_app_id" {
  description = "Numeric App ID of shrincs-review-orchestrator (ruleset B1 bypass actor)."
  type        = number
}

variable "merge_train_bypass_app_id" {
  description = "Optional numeric GitHub App ID (shrincs-review-queue or shrincs-review-train) authorized as a live merge-train bypass actor on Ruleset M (ADR 5098 / SEC-23)."
  type        = number
  default     = null
  nullable    = true
}

variable "required_check" {
  description = "The single universal required check (03 §2.3 D Ruleset M)."
  type        = string
  default     = "shrincs-gate"
}

variable "require_ci_merge_group" {
  description = "ADR 0027 (PROPOSED): also require `ci-merge-group` on Ruleset M. Default false keeps ADR 5092 (informational)."
  type        = bool
  default     = false
}

variable "ci_merge_group_check" {
  description = "Check name of the merge-queue batch job in .github/workflows/ci.yml (job name = check name)."
  type        = string
  default     = "ci-merge-group"
}

variable "ci_merge_group_integration_id" {
  description = "Integration ID of GitHub Actions for the ci-merge-group required check (15368, UNVERIFIED; null = any source)."
  type        = number
  default     = 15368
  nullable    = true
}

variable "merge_queue" {
  description = "Merge queue (01 REQ-751: up to 50 PRs or every 15 minutes, squash only)."
  type = object({
    max_entries_to_build              = number
    max_entries_to_merge              = number
    min_entries_to_merge_wait_minutes = number
    check_response_timeout_minutes    = number
  })
  default = {
    max_entries_to_build              = 50
    max_entries_to_merge              = 50
    min_entries_to_merge_wait_minutes = 15
    check_response_timeout_minutes    = 20
  }
}

variable "severity_levels" {
  description = "C25 severity levels, used for sev:claimed-<level> and sev:verified-<level>."
  type        = list(string)
  default     = ["informational", "low", "medium", "high", "critical"]
}

variable "spec_areas" {
  description = "Spec areas for triage:area-<spec-area> labels. Empty until the area list is fixed."
  type        = list(string)
  default     = []
}
