#!/usr/bin/env bash
# Gives THIS terminal temporary pt-deployer credentials (asks for your MFA code), valid for one hour.
# Terraform cannot ask for an MFA code itself, so we fetch the credentials with the AWS CLI first.
#
# Usage (note the dot: it must be sourced, not run):
#     . scripts/deployer_env.sh
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  echo "Run this with a leading dot:  . scripts/deployer_env.sh" >&2
  exit 1
fi
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
export AWS_PAGER=""
_creds="$(aws configure export-credentials --profile pt-deployer --format env)" || { echo "could not get credentials" >&2; return 1; }
eval "$_creds"; unset _creds
export AWS_REGION="${AWS_REGION:-ap-southeast-2}"
echo "pt-deployer credentials loaded until: ${AWS_CREDENTIAL_EXPIRATION:-about one hour from now}"
aws sts get-caller-identity --query Arn --output text
