variable "name_prefix" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_id" {
  type = string
}

variable "subnet_id" {
  description = "Public subnet in the main VPC."
  type        = string
}

variable "subnet_cidr" {
  description = "CIDR of subnet_id; the proxy gets the fixed address cidrhost(subnet_cidr, host_number) so clients can be configured at plan time."
  type        = string
}

variable "host_number" {
  type    = number
  default = 10
}

variable "vpc_resolver_cidr" {
  type = string
}

variable "api_client_cidr" {
  description = "API host subnet. Gets allowlist-api.txt over CONNECT plus plain-HTTP GET/HEAD to apt_domains."
  type        = string
}

variable "orchestrator_client_cidr" {
  description = "Orchestrator subnet. Null removes the orchestrator source."
  type        = string
  default     = null
}

variable "orchestrator_sessions" {
  description = "Allow the orchestrator subnet to reach the fixed HTTPS session server."
  type        = bool
  default     = false
}

variable "train_client_cidr" {
  description = "Merge-train subnet (ADR 5098). Gets exactly allowlist-train.txt over CONNECT plus plain-HTTP GET/HEAD to apt_domains. null = no train source."
  type        = string
  default     = null
}

variable "api_extra_domains" {
  description = "Additions for the API host source (for example lambda.us-east-1.amazonaws.com while broker-webhost exists). Changes go through a CODEOWNERS-reviewed infra PR."
  type        = list(string)
  default     = []
}

variable "apt_domains" {
  description = "Plain-HTTP apt archive for the API host (Ubuntu ports archive for arm64)."
  type        = list(string)
  default     = ["ports.ubuntu.com"]
}

variable "ami_id" {
  description = "Stock Ubuntu 24.04 LTS arm64 AMI (Canonical, owner 099720109477), resolved in the root module."
  type        = string
}

variable "instance_type" {
  description = "03 §2.3 C, §2.3 H."
  type        = string
  default     = "t4g.nano"
}

variable "root_volume_gib" {
  description = "03 §2.3 H: 8 GiB."
  type        = number
  default     = 8
}

variable "listen_port" {
  type    = number
  default = 3128
}

variable "apt_packages" {
  description = "Pinned apt packages (name => exact version) installed by cloud-init."
  type        = map(string)
  default = {
    squid = "6.14-0ubuntu0.24.04.5" # verified 2026-12-10: operator, ports.ubuntu.com noble-updates/noble-security arm64 Packages indexes
  }
}

variable "boot_dependencies" {
  description = "IDs the proxy must wait for before it boots (the public subnet's default route)."
  type        = list(string)
  default     = []
}
