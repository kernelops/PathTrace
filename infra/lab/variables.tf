variable "region" {
  description = "Your project's region (fixed by AWS for your account)."
  type        = string
  default     = "ap-southeast-2"
}

variable "env" {
  description = "Which lab this is: vuln (all planted paths), clean (all fixed) or nearmiss (decoys only)."
  type        = string

  validation {
    condition     = contains(["vuln", "clean", "nearmiss"], var.env)
    error_message = "env must be vuln, clean or nearmiss."
  }
}

variable "planted" {
  description = "Planted attack paths to switch on, e.g. [\"P1\", \"P6\"]. Empty means the hardened version of everything."
  type        = set(string)
  default     = []

  validation {
    condition     = alltrue([for p in var.planted : contains([for i in range(1, 13) : "P${i}"], p)])
    error_message = "planted may only contain P1 to P12."
  }
}

variable "decoys" {
  description = "Decoys to switch on, e.g. [\"D1\"]. Decoys look dangerous but are blocked."
  type        = set(string)
  default     = []

  validation {
    condition     = alltrue([for d in var.decoys : contains([for i in range(1, 7) : "D${i}"], d)])
    error_message = "decoys may only contain D1 to D6."
  }
}

variable "my_ip" {
  description = "Your public IP as x.x.x.x/32. Only used for demo-only rules (the SSRF app). Leave empty until needed."
  type        = string
  default     = ""
}

variable "enable_ssrf_demo" {
  description = "Deploy the SSRF demo app for path P2. Only ever reachable from my_ip."
  type        = bool
  default     = false
}

variable "enable_rds" {
  description = "Create the optional RDS database used as the target of P4. Costs money by the hour: a few hours at most."
  type        = bool
  default     = false
}
