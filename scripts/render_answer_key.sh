#!/usr/bin/env bash
# Fills the SUFFIX and SNAPSHOT_ID placeholders in labs/answer_key.yaml with the real values and
# writes labs/answer_key.local.yaml (git-ignored). Experiment E1 reads the rendered file.
#
# Needs lab credentials (run `. scripts/deployer_env.sh` first) and a built lab (make up ENV=vuln).
set -euo pipefail
cd "$(dirname "$0")/.."

account="$(aws sts get-caller-identity --query Account --output text)"
snapshot="$(cd infra/lab && terraform output -raw backup_snapshot 2>/dev/null || echo SNAPSHOT_ID)"

sed -e "s/SUFFIX/${account}/g" -e "s/SNAPSHOT_ID/${snapshot}/g" \
  labs/answer_key.yaml > labs/answer_key.local.yaml

echo "wrote labs/answer_key.local.yaml (account ${account}, snapshot ${snapshot})"
