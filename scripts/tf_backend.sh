#!/usr/bin/env bash
# Writes <stack-dir>/backend.hcl so a stack stores its Terraform state in the state bucket.
# Usage: scripts/tf_backend.sh <stack-dir> <state-key>      e.g.  scripts/tf_backend.sh infra/lab lab/terraform.tfstate
# Needs AWS credentials (AWS_PROFILE) that may call sts:GetCallerIdentity.
set -euo pipefail
dir="${1:?stack directory}"; key="${2:?state key}"
account="$(aws sts get-caller-identity --query Account --output text)"
cat > "$dir/backend.hcl" <<HCL
bucket = "pt-tfstate-${account}"
key    = "${key}"
region = "${AWS_REGION:-ap-southeast-2}"
HCL
echo "wrote $dir/backend.hcl (ignored by Git)"
