variable "region" {
  description = "The one region PathTrace uses. IAM events are recorded in us-east-1, so keep it there."
  type        = string
  default     = "us-east-1"
}

variable "admin_user_name" {
  description = "Your daily IAM user (created by hand in Lesson 1). The roles in this stack trust only this user, and only with MFA."
  type        = string
  default     = "pt-admin"
}

variable "alert_emails" {
  description = "Emails that get budget alerts. Put them in terraform.tfvars (ignored by Git), never in committed files."
  type        = list(string)

  validation {
    condition     = length(var.alert_emails) > 0
    error_message = "Give at least one email address."
  }
}

variable "budget_limits_usd" {
  description = "Monthly cost budgets. An alert fires at 80% and 100% of each. The highest one also triggers the spend-stop action."
  type        = list(number)
  default     = [5, 10, 20]
}

variable "enable_budget_action" {
  description = "Attach the spend-stop deny policy to pt-deployer and pt-apply when the highest budget is crossed. Set false if your account plan rejects budget actions."
  type        = bool
  default     = true
}

variable "enable_anomaly_detection" {
  description = "Cost Anomaly Detection with a daily email. Needs Cost Explorer turned on once in the console first."
  type        = bool
  default     = false
}
