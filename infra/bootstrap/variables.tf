variable "region" {
  description = "Your project's region. AWS picks it from your contact country (India: ap-southeast-2) and it cannot be changed. Check it in AWS Settings, Project, Additional Info."
  type        = string
  default     = "ap-southeast-2"
}

variable "admin_principal_arns" {
  description = "Who may assume pt-deployer, pt-reader and pt-apply. Leave empty to trust exactly the identity that runs this stack (your 'aws login' session role)."
  type        = list(string)
  default     = []
}

variable "require_mfa" {
  description = "Require an IAM-MFA flag when assuming the roles. Off by default: a console-credentials session ('aws login') is protected by the MFA on your Builder ID, and may not carry the IAM flag. Turn on only if you sign in as an IAM user with an MFA device."
  type        = bool
  default     = false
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

