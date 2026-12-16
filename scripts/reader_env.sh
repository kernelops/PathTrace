#!/usr/bin/env bash
# Gives THIS terminal temporary pt-reader credentials (read-only). Asks for your MFA code once;
# the AWS CLI caches the assumed-role session, so repeated runs do not prompt again.
#
# Use this before `make collect` / `make sweep`, so the collector never has to prompt for MFA
# from inside Python (where a prompt is easy to miss and hard to retry).
#
# Usage (note the dot: it must be sourced so the credentials stay in your terminal):
#     . scripts/reader_env.sh
# This file never calls "exit", so it cannot close your terminal.

unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
export AWS_PAGER=""
_pt_creds="$(aws configure export-credentials --profile pt-reader --format env)" || {
  echo "could not get credentials (check your MFA code and the pt-reader profile)" >&2
  return 1 2>/dev/null
}
eval "$_pt_creds"
unset _pt_creds
export AWS_REGION="${AWS_REGION:-ap-southeast-2}"
echo "pt-reader (read-only) credentials loaded until: ${AWS_CREDENTIAL_EXPIRATION:-about one hour from now}"
aws sts get-caller-identity --query Arn --output text
