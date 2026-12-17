#!/usr/bin/env bash
# Gives THIS terminal temporary pt-apply credentials: the only role that may change lab resources,
# and only with the calls a PathTrace patch can make. Use it just before `make apply` / `make undo`.
# Asks for your MFA code once; the AWS CLI caches the assumed-role session.
#
# Usage (note the dot: it must be sourced so the credentials stay in your terminal):
#     . scripts/apply_env.sh
# This file never calls "exit", so it cannot close your terminal.
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
export AWS_PAGER=""
_pt_creds="$(aws configure export-credentials --profile pt-apply --format env)" || {
  echo "could not get credentials (check your MFA code and the pt-apply profile)" >&2
  return 1 2>/dev/null
}
eval "$_pt_creds"
unset _pt_creds
export AWS_REGION="${AWS_REGION:-ap-southeast-2}"
echo "pt-apply (lab fixes only) credentials loaded until: ${AWS_CREDENTIAL_EXPIRATION:-about one hour from now}"
aws sts get-caller-identity --query Arn --output text
