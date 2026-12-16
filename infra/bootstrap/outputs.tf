output "tfstate_bucket" {
  description = "Bucket that holds the Terraform state of every stack."
  value       = aws_s3_bucket.tfstate.id
}

output "role_arns" {
  description = "ARNs of PathTrace's own roles."
  value = {
    deployer = aws_iam_role.deployer.arn
    reader   = aws_iam_role.reader.arn
    apply    = aws_iam_role.apply.arn
  }
}

output "lab_boundary_arn" {
  description = "Attach this as permissions_boundary to every user and role in the lab."
  value       = aws_iam_policy.lab_containment.arn
}

output "attacker_user" {
  value = aws_iam_user.attacker.arn
}

# Paste into ~/.aws/config (never into Git). pt-admin is the profile made with "aws configure" (README step 3).
locals {
  mfa_line = var.require_mfa ? "mfa_serial     = MFA_SERIAL   # replace with your pt-admin MFA device ARN" : "# no mfa_serial needed (require_mfa = false)"
}

output "aws_config_snippet" {
  description = "Role profiles to add to ~/.aws/config."
  value       = <<-EOT
    [profile pt-deployer]
    role_arn       = ${aws_iam_role.deployer.arn}
    source_profile = pt-admin
    ${local.mfa_line}
    region         = ${var.region}

    [profile pt-reader]
    role_arn       = ${aws_iam_role.reader.arn}
    source_profile = pt-admin
    ${local.mfa_line}
    region         = ${var.region}

    [profile pt-apply]
    role_arn         = ${aws_iam_role.apply.arn}
    source_profile   = pt-admin
    ${local.mfa_line}
    duration_seconds = 900
    region           = ${var.region}
  EOT
}
