# Root module: wires the modules (03 §4.2). Applied by hand from the admin box (C4). ADRs 5001-5004.

data "aws_route53_zone" "this" {
  name         = var.zone_name
  private_zone = false
}

# Stock Ubuntu 24.04 LTS arm64 from Canonical (owner 099720109477) unless overridden.
data "aws_ami" "ubuntu" {
  count       = var.ubuntu_ami_id == "" ? 1 : 0
  owners      = ["099720109477"]
  most_recent = true
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-arm64-server-*"]
  }
  filter {
    name   = "architecture"
    values = ["arm64"]
  }
  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

locals {
  apex       = var.zone_name
  www        = "www.${var.zone_name}"
  canonical  = var.site_hostnames[0]
  task_api   = "https://${local.canonical}"
  ubuntu_ami = var.ubuntu_ami_id != "" ? var.ubuntu_ami_id : data.aws_ami.ubuntu[0].id

  # launch = false: the site answers only for site_hostnames. launch = true adds the apex and www.
  site_aliases       = distinct(concat(var.site_hostnames, var.launch ? [local.apex, local.www] : []))
  redirect_hostnames = var.launch ? [local.www] : []

  buckets = {
    site      = "${var.name_prefix}-site-${var.account_id}"
    artifacts = "${var.name_prefix}-artifacts-${var.account_id}"
    backups   = "${var.name_prefix}-backups-${var.account_id}"
    staging   = "${var.name_prefix}-staging-${var.account_id}"
    results   = "${var.name_prefix}-results-${var.account_id}"
  }

  brokers = module.github_app_broker.broker_function_names

  # CONTRACT §1 / ADR 5094: only a live fleet takes PR events from webhook-ingest and gets its GitHub brokers.
  runner_fleet_live = var.enable_runner_fleet && var.runner_fleet_mode == "live"
}

# Guard rails that need more than one variable.
resource "terraform_data" "guards" {
  lifecycle {
    precondition {
      condition     = var.orchestrator_session_secret_arn == null || var.orchestrator_session_secret_arn != var.auto_reviewer_session_secret_arn
      error_message = "The orchestrator and the automatic reviewer require separate session credentials."
    }
    precondition {
      condition     = !var.research_council_enabled || (var.enable_orchestrator && var.orchestrator_session_secret_arn != null)
      error_message = "An advisory council requires the scheduled worker and its session credential."
    }
    precondition {
      condition     = var.require_ci_merge_group
      error_message = "ADR 0036 canary only: production requires ci-merge-group even when hygiene verification is enabled."
    }
    precondition {
      condition     = var.launch || alltrue([for h in var.site_hostnames : h != local.apex && h != local.www])
      error_message = "With launch = false, site_hostnames must not contain the apex or www (they serve another site until cutover)."
    }
    precondition {
      condition     = !var.enable_runner_fleet || var.runner_ami_id != ""
      error_message = "enable_runner_fleet = true needs runner_ami_id."
    }
    precondition {
      condition     = !var.enable_merge_train || (var.merge_train_app == "train" ? (var.train_app_id != "" && var.train_installation_id != "") : (var.queue_app_id != "" && var.queue_installation_id != ""))
      error_message = "ADR 5098: enable_merge_train needs the App it mints from: train_app_id and train_installation_id (merge_train_app = train), or the queue App's IDs (merge_train_app = queue)."
    }
    precondition {
      condition     = !var.merge_train_handoff || (var.enable_merge_train && var.merge_train_mode == "live")
      error_message = "ADR 5098: merge_train_handoff leaves record PRs to the train, so the train must be enabled and live; otherwise nothing would merge them."
    }
    precondition {
      condition     = alltrue([for h in concat(var.site_hostnames, [var.artifacts_hostname]) : h == local.apex || endswith(h, ".${local.apex}")])
      error_message = "Every hostname must be in the ${local.apex} zone."
    }
  }
}

check "lambda_zips_present" {
  assert {
    condition = alltrue([for n in ["webhook-ingest", "hygiene", "broker", "merge-queue", "reconciler", "sweeper", "site-deployer", "edge-not-found"] :
    fileexists("${var.lambda_dist_dir}/${n}.zip")])
    error_message = "Lambda zips are missing under ${var.lambda_dist_dir}; build them before apply."
  }
}

module "network" {
  source                = "../../modules/network"
  name_prefix           = var.name_prefix
  region                = var.region
  runner_bucket_names   = [local.buckets.staging, local.buckets.results]
  main_vpc_bucket_names = [local.buckets.site, local.buckets.artifacts, local.buckets.backups, local.buckets.staging]
  api_subnet_az         = var.api_subnet_az
}

module "egress_proxy" {
  source                   = "../../modules/egress-proxy"
  name_prefix              = var.name_prefix
  vpc_id                   = module.network.main_vpc_id
  subnet_id                = module.network.public_subnet_ids[0]
  subnet_cidr              = "10.42.0.0/24" # equals network public_subnet_cidrs[0]
  vpc_resolver_cidr        = module.network.main_vpc_resolver_cidr
  api_client_cidr          = module.network.api_subnet_cidr
  orchestrator_client_cidr = var.enable_orchestrator ? module.network.orchestrator_subnet_cidr : null
  orchestrator_sessions    = var.enable_orchestrator && var.orchestrator_session_secret_arn != null
  train_client_cidr        = var.enable_merge_train ? module.network.train_subnet_cidr : null # ADR 5098; null leaves squid.conf unchanged
  # broker-reporter (always) and broker-webhost (pre-launch) are invoked through the Lambda API endpoint (ADR 5002).
  api_extra_domains = ["lambda.${var.region}.amazonaws.com"]
  ami_id            = local.ubuntu_ami
  apt_packages      = var.proxy_apt_packages
  boot_dependencies = [module.network.public_default_route_id]
}

module "web_host" {
  source                        = "../../modules/web-host"
  name_prefix                   = var.name_prefix
  region                        = var.region
  bucket_names                  = { site = local.buckets.site, artifacts = local.buckets.artifacts, backups = local.buckets.backups }
  vpc_id                        = module.network.main_vpc_id
  subnet_id                     = module.network.api_subnet_id
  vpc_resolver_cidr             = module.network.main_vpc_resolver_cidr
  proxy_url                     = module.egress_proxy.proxy_url
  proxy_cidr                    = "${module.egress_proxy.private_ip}/32"
  vpc_origin_service_sg_id      = var.vpc_origin_service_sg_id
  ami_id                        = local.ubuntu_ami
  api_port                      = var.api_port
  api_release_version           = var.api_release_version
  api_release_sha256            = var.api_release_sha256
  api_apt_packages              = var.api_apt_packages
  boot_dependencies             = [module.egress_proxy.instance_id, module.network.main_s3_endpoint_id, module.network.api_route_table_association_id]
  github_login_client_id        = var.github_login_client_id
  internal_hmac_secret_arn      = module.github_app_broker.internal_hmac_secret_arn
  content_repo                  = var.content_repo
  platform_repo                 = var.platform_repo
  zone_id                       = data.aws_route53_zone.this.zone_id
  site_hostnames                = var.site_hostnames
  site_aliases                  = local.site_aliases
  redirect_hostnames            = local.redirect_hostnames
  artifacts_hostname            = var.artifacts_hostname
  enable_prelaunch_brokers      = var.enable_prelaunch_brokers
  broker_webhost_function_name  = local.brokers["webhost"]
  broker_reporter_function_name = local.brokers["reporter"]
  enable_deployer_broker        = var.enable_deployer_broker
  broker_deployer_function_name = var.enable_prelaunch_brokers || var.enable_deployer_broker ? local.brokers["deployer"] : "none" # none: anonymous reads of the public repo
  lambda_dist_dir               = var.lambda_dist_dir
  attestation_signer_workflow   = "${var.platform_repo}/${var.site_attestation_workflow}"
  site_workflow_path            = var.site_attestation_workflow
  min_site_sha                  = var.min_site_sha
  enable_waf                    = var.enable_waf
  enable_artifacts_waf          = var.enable_artifacts_waf
}

module "github_app_broker" {
  source                        = "../../modules/github-app-broker"
  name_prefix                   = var.name_prefix
  region                        = var.region
  content_repo                  = var.content_repo
  platform_repo                 = var.platform_repo
  task_api_base                 = local.task_api
  lambda_dist_dir               = var.lambda_dist_dir
  enable_prelaunch_brokers      = var.enable_prelaunch_brokers
  enable_deployer_broker        = var.enable_deployer_broker
  enable_runner_fleet           = local.runner_fleet_live # broker-dispatcher, broker-collector
  verify_merge_group_ci         = var.verify_merge_group_ci
  enable_orchestrator           = var.enable_orchestrator
  bot_app_id                    = var.bot_app_id
  bot_installation_id           = var.bot_installation_id
  bot_sender_ids                = var.bot_sender_ids
  orchestrator_bot_user_id      = var.orchestrator_bot_user_id
  orchestrator_app_id           = var.orchestrator_app_id
  orchestrator_installation_id  = var.orchestrator_installation_id
  queue_app_id                  = var.queue_app_id
  queue_installation_id         = var.queue_installation_id
  reader_apps                   = var.reader_apps
  jobs_queue_arn                = local.runner_fleet_live ? one(module.runner_fleet[*].jobs_queue_arn) : null # quarantine: JOB_QUEUE_URL = "disabled", no SendMessage
  jobs_queue_url                = local.runner_fleet_live ? one(module.runner_fleet[*].jobs_queue_url) : null
  orchestrator_events_queue_arn = one(module.orchestrator[*].events_queue_arn)
  orchestrator_events_queue_url = one(module.orchestrator[*].events_queue_url)
  enable_merge_train            = var.enable_merge_train
  merge_train_mode              = var.merge_train_mode
  merge_train_app               = var.merge_train_app
  merge_train_handoff           = var.merge_train_handoff
  train_app_id                  = var.train_app_id
  train_installation_id         = var.train_installation_id
  train_events_queue_arn        = one(module.merge_train[*].events_queue_arn)
  train_events_queue_url        = one(module.merge_train[*].events_queue_url)
  site_deployer_function_name   = "${var.name_prefix}-site-deployer" # deterministic name of module.web_host's deployer
  callers = {
    dispatcher   = one(module.runner_fleet[*].dispatcher_role_arn)
    collector    = one(module.runner_fleet[*].collector_role_arn)
    orchestrator = one(module.orchestrator[*].role_arn)
    webhost      = module.web_host.role_arn
    reporter     = module.web_host.role_arn
    pulls        = module.web_host.role_arn
    deployer     = module.web_host.deployer_role_arn
    train        = one(module.merge_train[*].role_arn)
  }
}

module "runner_fleet" {
  count                           = var.enable_runner_fleet ? 1 : 0
  source                          = "../../modules/runner-fleet"
  mode                            = var.runner_fleet_mode
  test_person_ids                 = var.runner_test_person_ids
  name_prefix                     = var.name_prefix
  region                          = var.region
  runner_vpc_id                   = module.network.runner_vpc_id
  runner_subnet_ids               = module.network.runner_subnet_ids
  runner_vpc_resolver_cidr        = module.network.runner_vpc_resolver_cidr
  runner_s3_endpoint_id           = module.network.runner_s3_endpoint_id
  staging_bucket_name             = local.buckets.staging
  results_bucket_name             = local.buckets.results
  artifacts_bucket_name           = local.buckets.artifacts
  artifacts_origin                = "https://${var.artifacts_hostname}"
  runner_ami_id                   = var.runner_ami_id
  broker_dispatcher_function_name = local.brokers["dispatcher"]
  broker_collector_function_name  = local.brokers["collector"]
  internal_hmac_secret_arn        = module.github_app_broker.internal_hmac_secret_arn
  task_api_base                   = local.task_api
  content_repo                    = var.content_repo
  platform_repo                   = var.platform_repo
  lambda_dist_dir                 = var.lambda_dist_dir
  budget_hard_ceiling_usd         = var.budget_hard_ceiling_usd
  alert_email                     = var.alert_email
}

module "orchestrator" {
  count                    = var.enable_orchestrator ? 1 : 0
  source                   = "../../modules/orchestrator"
  name_prefix              = var.name_prefix
  region                   = var.region
  vpc_id                   = module.network.main_vpc_id
  subnet_id                = module.network.orchestrator_subnet_id
  vpc_resolver_cidr        = module.network.main_vpc_resolver_cidr
  proxy_url                = module.egress_proxy.proxy_url
  proxy_cidr               = "${module.egress_proxy.private_ip}/32"
  broker_function_name     = local.brokers["orchestrator"]
  content_repo             = var.content_repo
  platform_repo            = var.platform_repo
  task_api_base            = local.task_api
  lambda_dist_dir          = var.lambda_dist_dir
  providers_enabled        = var.orchestrator_providers
  session_secret_arn       = var.orchestrator_session_secret_arn
  research_council_enabled = var.research_council_enabled
  internal_hmac_secret_arn = module.github_app_broker.internal_hmac_secret_arn
  monthly_cap_usd          = var.llm_monthly_cap_usd
}

# ADR 5098: the record-PR merge train host. Private, no ingress, egress through the proxy's train source; GitHub tokens
# only from broker-train (read-only while merge_train_mode = "dry-run").
module "merge_train" {
  count                 = var.enable_merge_train ? 1 : 0
  source                = "../../modules/merge-train"
  name_prefix           = var.name_prefix
  region                = var.region
  mode                  = var.merge_train_mode
  vpc_id                = module.network.main_vpc_id
  subnet_id             = module.network.train_subnet_id
  vpc_resolver_cidr     = module.network.main_vpc_resolver_cidr
  proxy_url             = module.egress_proxy.proxy_url
  proxy_cidr            = "${module.egress_proxy.private_ip}/32"
  ami_id                = local.ubuntu_ami
  artifacts_bucket_name = local.buckets.artifacts
  site_bucket_name      = local.buckets.site
  release_version       = var.merge_train_release_version
  release_sha256        = var.merge_train_release_sha256
  boot_dependencies     = [module.egress_proxy.instance_id, module.network.main_s3_endpoint_id, module.network.main_dynamodb_endpoint_id, module.network.train_route_table_association_id]
  broker_function_name  = local.brokers["train"]
  hygiene_function_name = "${var.name_prefix}-hygiene" # deterministic name of module.github_app_broker's hygiene
  content_repo          = var.content_repo
  platform_repo         = var.platform_repo
  task_api_base         = local.task_api
  alerts_topic_arn      = module.observability.alerts_topic_arn
}

# ADR 0035: automatic AI review. Additive only: a new function, role, log group, alarms and a separate policy on the
# API host role. The host learns the function name from AUTO_REVIEW_FUNCTION_NAME in /etc/shrincs/api.env (by hand).
module "auto_reviewer" {
  count                    = var.enable_auto_reviewer ? 1 : 0
  source                   = "../../modules/auto-reviewer"
  name_prefix              = var.name_prefix
  region                   = var.region
  task_api_base            = local.task_api
  internal_hmac_secret_arn = module.github_app_broker.internal_hmac_secret_arn
  lambda_dist_dir          = var.lambda_dist_dir
  api_host_role_name       = module.web_host.role_name
  api_log_group_name       = module.web_host.log_group_name
  alerts_topic_arn         = module.observability.alerts_topic_arn
  reserved_concurrency     = var.auto_reviewer_reserved_concurrency
  session_secret_arn       = var.auto_reviewer_session_secret_arn
}

module "dns" {
  source                        = "../../modules/dns"
  zone_id                       = data.aws_route53_zone.this.zone_id
  apex_domain                   = local.apex
  launch                        = var.launch
  site_hostnames                = var.site_hostnames
  artifacts_hostname            = var.artifacts_hostname
  cloudfront_zone_id            = module.web_host.cloudfront_zone_id
  site_distribution_domain      = module.web_host.distribution_domain
  artifacts_distribution_domain = module.web_host.artifacts_distribution_domain
  caa_iodef_email               = var.caa_iodef_email == null ? var.alert_email : var.caa_iodef_email
  dmarc_rua_email               = var.dmarc_rua_email
  health_check_hostname         = local.canonical
}

module "observability" {
  source                = "../../modules/observability"
  name_prefix           = var.name_prefix
  alert_email           = var.alert_email
  secondary_alert_email = var.secondary_alert_email
  lambda_function_names = concat(
    module.github_app_broker.all_function_names,
    [module.web_host.deployer_function_name],
    flatten(module.runner_fleet[*].all_function_names),
    module.orchestrator[*].function_name,
    flatten(module.mirror_bridge[*].all_function_names),
  )
  webhook_function_name       = module.github_app_broker.function_names["webhook-ingest"]
  site_deployer_function_name = module.web_host.deployer_function_name
  api_log_group_name          = module.web_host.log_group_name
  orchestrator_function_name  = one(module.orchestrator[*].function_name)
  runner_alarms_enabled       = var.enable_runner_fleet
  sqs_queue_names = concat(
    flatten(module.runner_fleet[*].queue_names),
    flatten(module.mirror_bridge[*].queue_names),
  )
  sqs_dlq_names             = flatten(module.mirror_bridge[*].dlq_names)
  health_check_ids          = module.dns.health_check_ids
  artifacts_distribution_id = module.web_host.artifacts_distribution_id
  site_distribution_id      = module.web_host.distribution_id
  llm_monthly_cap_usd       = var.llm_monthly_cap_usd
}

module "github" {
  count               = var.enable_github ? 1 : 0
  source              = "../../modules/github"
  content_repo        = var.content_repo
  bot_app_id          = var.bot_app_id
  orchestrator_app_id = var.orchestrator_app_id
  merge_train_bypass_app_id = var.github_main_bypass_app_id != null ? var.github_main_bypass_app_id : (
    var.enable_merge_train && var.merge_train_mode == "live"
    ? tonumber(var.merge_train_app == "queue" ? var.queue_app_id : var.train_app_id)
    : null
  )

  # Keep the native check even for targeted ruleset applies. A follow-up must
  # match a reviewed canary SHA-256 to both hygiene.zip and the already-running
  # verifier-enabled Lambda before allowing removal. Planned values aren't proof.
  depends_on             = [terraform_data.guards]
  require_ci_merge_group = true
}

# Clean organizational mirror bridge (`shrincsnet/review-*`, Protocol F4).
module "mirror_bridge" {
  count                    = var.enable_mirror_bridge ? 1 : 0
  source                   = "../../modules/mirror-bridge"
  name_prefix              = var.name_prefix
  content_repo             = var.content_repo
  enabled                  = var.mirror_bridge_schedules_enabled
  mirror_app_id            = var.mirror_app_id
  mirror_installation_id   = var.mirror_installation_id
  lambda_dist_dir          = var.lambda_dist_dir
  task_api_base            = local.task_api
  site_origin              = local.task_api
  internal_hmac_secret_arn = module.github_app_broker.internal_hmac_secret_arn
  allowed_mirror_repos     = var.mirror_allowed_repos
  mirror_key_map           = var.mirror_key_map
}
