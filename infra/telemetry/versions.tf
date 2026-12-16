terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # State lives in the bucket made by infra/bootstrap. backend.hcl is written by scripts/tf_backend.sh.
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      "pathtrace:scope" = "telemetry"
      "pathtrace:stack" = "telemetry"
      "managed-by"      = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id      = data.aws_caller_identity.current.account_id
  evidence_bucket = "pt-evidence-${local.account_id}"
  trail_name      = "pt-evidence-trail"

  # The sensitive bucket the lab creates. Naming it here lets the trail record object-level reads on it,
  # even when the lab is not currently built (the selector is only a filter).
  customer_bucket_arn = "arn:aws:s3:::pt-customer-data-${local.account_id}"
}
