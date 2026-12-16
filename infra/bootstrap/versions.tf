terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # No backend block on purpose. The first apply uses local state, because the
  # bucket that will hold the state does not exist yet. README.md, step 6, shows
  # how to move the state into that bucket afterwards (backend.tf.example).
}

provider "aws" {
  region = var.region
  # Credentials come from the AWS_PROFILE environment variable (the pt-admin profile, see README.md).

  default_tags {
    tags = {
      "pathtrace:scope" = "bootstrap" # not "lab": the response plane only touches scope=lab
      "pathtrace:stack" = "bootstrap"
      "managed-by"      = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# Turns the session you are running as (assumed-role/.../session) into the role itself.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  account_id = data.aws_caller_identity.current.account_id

  # Everything in the lab lives under this IAM path. The containment boundary only
  # lets lab principals touch IAM objects under it.
  lab_path = "/pathtrace/"

  lab_boundary_name = "pt-lab-containment"
  lab_boundary_arn  = "arn:aws:iam::${local.account_id}:policy${local.lab_path}${local.lab_boundary_name}"

  # Names fixed here so policies can mention buckets that later stacks create.
  tfstate_bucket        = "pt-tfstate-${local.account_id}"
  evidence_bucket       = "pt-evidence-${local.account_id}"
  athena_results_bucket = "pt-athena-results-${local.account_id}"
  evidence_trail_name   = "pt-evidence-trail"

  # Lab buckets are named pt-<purpose>-<account id> (see infra/lab, phase N2).
  lab_bucket_arns = [
    "arn:aws:s3:::pt-customer-data-*",
    "arn:aws:s3:::pt-public-assets-*",
    "arn:aws:s3:::pt-decoy-*",
  ]

  admin_principals = length(var.admin_principal_arns) > 0 ? var.admin_principal_arns : [data.aws_iam_session_context.current.issuer_arn]

  # Roles and policies that only pt-admin may change (the deployer is denied them).
  core_role_arns = [for r in ["pt-deployer", "pt-reader", "pt-apply", "pt-budget-action"] : "arn:aws:iam::${local.account_id}:role/${r}"]
  core_policy_arns = [
    for p in ["pt-deployer-boundary", "pt-spend-stop", "pt-reader-extra", "pt-apply-fixes"] :
    "arn:aws:iam::${local.account_id}:policy/${p}"
  ]
}
