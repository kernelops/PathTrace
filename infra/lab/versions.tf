terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  # State lives in the bucket made by infra/bootstrap. Bucket and key come from backend.hcl,
  # which scripts/tf_backend.sh writes. Each environment has its own state file.
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  # Every resource gets these tags. The response plane only touches pathtrace:scope = lab.
  default_tags {
    tags = {
      "pathtrace:scope" = "lab"
      "pathtrace:env"   = var.env
      "managed-by"      = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

# The lab boundary is made in infra/bootstrap. Fail early if it is missing.
data "aws_iam_policy" "lab_boundary" {
  arn = local.lab_boundary_arn
}
