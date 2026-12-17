# github: rulesets M / B1 / B2 / T1 and the label set, applied BY HAND with the offline-key admin App
# (03 §2.3 D "Org settings to apply", §4; Q-I7). Org-level settings that the provider can't express
# safely are in the README checklist. Threats T-21, T-22, T-23, T-24, T-31.

terraform {
  required_providers {
    github = { source = "integrations/github" }
  }
}

locals {
  repo_name = split("/", var.content_repo)[1]

  labels = merge(
    { for l in ["finding", "review", "proof", "vectors", "adapter", "model", "explainer", "graph", "proposal", "orchestrator", "platform"] : "kind:${l}" => "App-set from derived state" },
    { for l in ["intake", "intake-rejected", "in-review", "contested", "escalated-review", "maintainer-decision", "accepted", "refuted", "duplicate", "withdrawn", "reopened", "rescoped", "redacted"] : "state:${l}" => "App-set from derived state" },
    { for l in var.severity_levels : "sev:claimed-${l}" => "Severity the finder asserts" },
    { for l in var.severity_levels : "sev:verified-${l}" => "Severity the review quorum supports" },
    { for l in ["lease-unverified", "author-unverified", "content-flag", "echo-review", "stale-warning", "superseded", "conflict", "first-run-approval"] : "hygiene:${l}" => "App-set hygiene signal" },
    { for l in concat(["needs-info", "duplicate-candidate", "needs-expert", "off-topic", "over-limit"], [for a in var.spec_areas : "area-${a}"]) : "triage:${l}" => "Triage only; no severity, verdict or points meaning" },
    { "gate:ok-to-run" = "Maintainers only; mirrors an exact-SHA runner approval (REQ-585)" },
  )
}

data "github_team" "maintainers" {
  slug = var.maintainers_team_slug
}

# ---------------------------------------------------------------- labels (01 §7.4)

resource "github_issue_label" "this" {
  for_each    = local.labels
  repository  = local.repo_name
  name        = each.key
  description = each.value
  color       = lookup({ kind = "1d76db", state = "5319e7", sev = "b60205", hygiene = "fbca04", triage = "c5def5", gate = "0e8a16" }, split(":", each.key)[0], "ededed")
}

# ---------------------------------------------------------------- Ruleset M (main): repo admins bypass (always)
# Owner decision 2026-12-10 (ADR 0010, 5092 "Update"): the sole maintainer can't satisfy Code Owners review on their
# own PRs, so the repository Admin role bypasses M always. `bypass_mode = "pull_request"` did not offer the merge
# option while a merge queue is required. Trade-off: an admin can merge without checks. Mitigations: the org audit
# log and the post-merge trailer audit (docs/runbooks/creating-main.md).
# Update 2026-12-12 (ADR 0010): three maintainers hold the Admin role. Platform PRs take another maintainer's
# approval and the merge queue; this bypass is the fallback only.

resource "github_repository_ruleset" "main" {
  name        = "M-main"
  repository  = local.repo_name
  target      = "branch"
  enforcement = "active"

  bypass_actors {
    actor_id    = 5 # built-in repository role IDs: 2 = maintain, 4 = write, 5 = admin
    actor_type  = "RepositoryRole"
    bypass_mode = "always"
  }

  # Optional live merge-train bypass actor (shrincs-review-queue or shrincs-review-train App, ADR 5098 / SEC-23).
  dynamic "bypass_actors" {
    for_each = var.merge_train_bypass_app_id == null ? [] : [var.merge_train_bypass_app_id]
    content {
      actor_id    = bypass_actors.value
      actor_type  = "Integration"
      bypass_mode = "always"
    }
  }

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion         = true
    non_fast_forward = true

    pull_request {
      allowed_merge_methods             = ["squash"] # REQ-541/751: one squash commit keeps the trailers
      required_approving_review_count   = 0          # approvals are counted by shrincs-gate; CODEOWNERS paths still need maintainers
      require_code_owner_review         = true
      dismiss_stale_reviews_on_push     = true
      require_last_push_approval        = true
      required_review_thread_resolution = false
    }

    required_status_checks {
      strict_required_status_checks_policy = false
      required_check {
        context        = var.required_check
        integration_id = var.bot_app_id
      }
      # ADR 0027 (PROPOSED): optionally make the merge-queue batch verification binding, so a batch that fails
      # `bun run test` cannot land. Off by default (ADR 5092 behaviour). Trade-off: a red `main` stalls the queue.
      dynamic "required_check" {
        for_each = var.require_ci_merge_group ? [1] : []
        content {
          context        = var.ci_merge_group_check
          integration_id = var.ci_merge_group_integration_id
        }
      }
    }

    merge_queue {
      merge_method                      = "SQUASH"
      grouping_strategy                 = "ALLGREEN"
      max_entries_to_build              = var.merge_queue.max_entries_to_build
      max_entries_to_merge              = var.merge_queue.max_entries_to_merge
      min_entries_to_merge              = 1
      min_entries_to_merge_wait_minutes = var.merge_queue.min_entries_to_merge_wait_minutes
      check_response_timeout_minutes    = var.merge_queue.check_response_timeout_minutes
    }
  }
}

# ---------------------------------------------------------------- Ruleset B1 (orchestrator/**)

resource "github_repository_ruleset" "orchestrator_branches" {
  name        = "B1-orchestrator-branches"
  repository  = local.repo_name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/heads/orchestrator/**"]
      exclude = []
    }
  }

  bypass_actors {
    actor_id    = data.github_team.maintainers.id
    actor_type  = "Team"
    bypass_mode = "always"
  }

  bypass_actors {
    actor_id    = var.orchestrator_app_id
    actor_type  = "Integration"
    bypass_mode = "always"
  }

  rules {
    creation         = true
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}

# ---------------------------------------------------------------- Ruleset B2 (all other branches)

resource "github_repository_ruleset" "other_branches" {
  name        = "B2-other-branches"
  repository  = local.repo_name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~ALL"]
      exclude = ["~DEFAULT_BRANCH", "refs/heads/orchestrator/**", "refs/heads/gh-readonly-queue/**"]
    }
  }

  bypass_actors {
    actor_id    = data.github_team.maintainers.id
    actor_type  = "Team"
    bypass_mode = "always"
  }

  rules {
    creation         = true
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}

# ---------------------------------------------------------------- Ruleset T1 (protocol-v*, site-current)
# Two rulesets, matching 03 §2.3 D's two targets. Both have the maintainers team as the only bypass.

resource "github_repository_ruleset" "tags" {
  name        = "T1-protected-tags-protocol"
  repository  = local.repo_name
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/tags/protocol-v*"]
      exclude = []
    }
  }

  # Protocol tags are cut by maintainers only; no workflow or App may bypass.
  bypass_actors {
    actor_id    = data.github_team.maintainers.id
    actor_type  = "Team"
    bypass_mode = "always"
  }

  rules {
    creation         = true
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}

resource "github_repository_ruleset" "site_current_tag" {
  name        = "T1-protected-tags-site-current"
  repository  = local.repo_name
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/tags/site-current"]
      exclude = []
    }
  }

  # Maintainers only. site-publish never moves this tag: it replaces the release assets, and site-current.json
  # names the commit (ADR 5091). The release and its tag are created once, before this ruleset or by a maintainer.
  bypass_actors {
    actor_id    = data.github_team.maintainers.id
    actor_type  = "Team"
    bypass_mode = "always"
  }

  rules {
    creation         = true
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}

# Catch-all tag protection so compromised contents:write Apps cannot create arbitrary v*/release-* tags (SEC-23).
resource "github_repository_ruleset" "all_tags" {
  name        = "T2-protected-tags-all"
  repository  = local.repo_name
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/tags/*"]
      exclude = []
    }
  }

  bypass_actors {
    actor_id    = data.github_team.maintainers.id
    actor_type  = "Team"
    bypass_mode = "always"
  }

  rules {
    creation         = true
    update           = true
    deletion         = true
    non_fast_forward = true
  }
}
