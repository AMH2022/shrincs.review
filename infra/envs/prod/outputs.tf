# The webhook-ingest function URL is intentionally not output (03 §2.3 D).

output "canonical_origin" {
  value = local.task_api
}

output "site_aliases" {
  value = local.site_aliases
}

output "api_host_instance_id" {
  value = module.web_host.instance_id
}

output "api_env" {
  description = "Rendered /etc/shrincs/api.env (non-secret)."
  value       = module.web_host.api_env
}

output "distribution_domain" {
  value = module.web_host.distribution_domain
}

output "artifacts_bucket" {
  description = "Upload the API host release to releases/api-host/<version>.tar.gz here before apply."
  value       = module.web_host.artifacts_bucket
}

output "egress_allow_lists" {
  value = module.egress_proxy.allowed_domains
}

output "secret_containers" {
  description = "Empty secrets to fill from the admin box with `aws secretsmanager put-secret-value`."
  value = merge(
    module.web_host.host_secret_arns,
    {
      internal-hmac         = module.github_app_broker.internal_hmac_secret_arn
      github-webhook-secret = module.github_app_broker.webhook_secret_arn
    },
    try(module.orchestrator[0].provider_key_secret_arns, {}),
  )
}

output "app_key_ids" {
  description = "KMS key IDs awaiting imported App key material."
  value       = module.github_app_broker.app_key_ids
}

output "brokers" {
  value = module.github_app_broker.brokers
}

output "dns_records" {
  value = module.dns.managed_record_names
}

output "launch_template_ids" {
  value = one(module.runner_fleet[*].launch_template_ids)
}

output "runner_fis_spot_requeue_template_id" {
  description = "FIS template for the phase 4 spot-requeue test; null unless the fleet is enabled in quarantine mode."
  value       = one(module.runner_fleet[*].fis_spot_requeue_template_id)
}

output "site_bucket" {
  value = module.web_host.site_bucket
}

output "distribution_id" {
  value = module.web_host.distribution_id
}

output "artifacts_distribution_id" {
  value = module.web_host.artifacts_distribution_id
}

output "backups_bucket" {
  value = module.web_host.backups_bucket
}

output "site_deployer_function_name" {
  value = module.web_host.deployer_function_name
}

output "egress_proxy_instance_id" {
  value = module.egress_proxy.instance_id
}

output "lambda_function_names" {
  description = "Base-deploy Lambda names (webhook-ingest, hygiene, merge-queue, reconciler, sweeper)."
  value       = module.github_app_broker.function_names
}

# Runner fleet names for the operator scripts (infra/images/runner/bake.sh, infra/tests/phase4). Outputs only.
output "bake_subnet_id" {
  value = module.network.bake_subnet_id
}

output "runner_fleet_mode" {
  value = var.enable_runner_fleet ? var.runner_fleet_mode : null
}

output "runner_jobs_table_name" {
  value = one(module.runner_fleet[*].jobs_table_name)
}

output "runner_jobs_queue_url" {
  value = one(module.runner_fleet[*].jobs_queue_url)
}

output "runner_staging_bucket" {
  value = var.enable_runner_fleet ? local.buckets.staging : null
}

output "runner_results_bucket" {
  value = var.enable_runner_fleet ? local.buckets.results : null
}

output "runner_role_id" {
  value = one(module.runner_fleet[*].runner_role_id)
}

output "auto_reviewer_function_name" {
  description = "ADR 0035: AUTO_REVIEW_FUNCTION_NAME for /etc/shrincs/api.env (null when enable_auto_reviewer = false)."
  value       = one(module.auto_reviewer[*].function_name)
}

# Merge train (ADR 5098). Outputs only.
output "merge_train_instance_id" {
  value = one(module.merge_train[*].instance_id)
}

output "merge_train_state_table_name" {
  value = one(module.merge_train[*].state_table_name)
}

output "merge_train_mode" {
  value = var.enable_merge_train ? var.merge_train_mode : null
}

output "mirror_bridge_kms_key_id" {
  value = one(module.mirror_bridge[*].kms_key_id)
}

output "mirror_bridge_webhook_secret_arn" {
  value = one(module.mirror_bridge[*].webhook_secret_arn)
}

output "mirror_bridge_webhook_function_name" {
  description = "Use `aws lambda get-function-url-config --function-name <name> --query FunctionUrl --output text` to retrieve the webhook URL."
  value       = one(module.mirror_bridge[*].webhook_function_name)
}

output "mirror_bridge_broker_function_name" {
  value = one(module.mirror_bridge[*].broker_function_name)
}

output "mirror_bridge_broker_translator_function_name" {
  value = one(module.mirror_bridge[*].broker_translator_function_name)
}

output "mirror_bridge_broker_sync_function_name" {
  value = one(module.mirror_bridge[*].broker_sync_function_name)
}
