#!/usr/bin/env bash
# Turns the commented example actions in labs/replay_manual.yaml into a real replay set for this account,
# with SUFFIX replaced by the account id, and writes labs/replay_manual.local.yaml (git-ignored).
# `make fix` and `make verify` use the local file when it exists, so verifier check V3 has normal use to test.
#
# Needs any credentials that can call sts:GetCallerIdentity (. scripts/reader_env.sh is enough).
set -euo pipefail
cd "$(dirname "$0")/.."
account="$(aws sts get-caller-identity --query Account --output text)"
{
  echo "# Rendered from labs/replay_manual.yaml by scripts/render_replay.sh. Local only: holds the account id."
  echo "actions:"
  sed -n 's/^#   - /  - /p' labs/replay_manual.yaml | sed "s/SUFFIX/${account}/g"
} > labs/replay_manual.local.yaml
count="$(grep -c '^  - ' labs/replay_manual.local.yaml)"
echo "wrote labs/replay_manual.local.yaml (${count} actions)"
