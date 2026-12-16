variable "region" {
  description = "Your project's region."
  type        = string
  default     = "ap-southeast-2"
}

variable "multi_region_trail" {
  description = "Record events from every region. The Free plan may block multi-region features, so this is off by default. Global (IAM, STS) events are still captured via include_global_service_events."
  type        = bool
  default     = false
}

variable "config_enabled" {
  description = "Whether the AWS Config recorder is actually recording. Costs about $0.003 per configuration item, so leave this false except during a provenance session. Toggle with: make config-on / make config-off"
  type        = bool
  default     = false
}

variable "alarm_email" {
  description = "Email for the CIS-style CloudWatch alarms (root use, console login without MFA, CloudTrail or IAM changes). Leave empty to skip the subscription; put the real address in terraform.tfvars (ignored by Git), not here."
  type        = string
  default     = ""
}

variable "lab_vpc_id" {
  description = "VPC id of the currently-built lab, so Flow Logs can be attached to it. Leave empty when the lab is not up; flow log resources are then skipped entirely. Get it with: cd infra/lab && terraform output -raw vpc_id"
  type        = string
  default     = ""
}
