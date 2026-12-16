#!/usr/bin/env bash
# Gives THIS terminal temporary pt-deployer credentials (asks for your MFA code), valid for one hour.
# Terraform cannot ask for an MFA code itself, so we fetch the credentials with the AWS CLI first.
#
# Usage (note the dot: it must be sourced so the credentials stay in your terminal):
#     . scripts/deployer_env.sh
# This file never calls "exit", so it cannot close your terminal.

unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
export AWS_PAGER=""
_pt_creds="$(aws configure export-credentials --profile pt-deployer --format env)" || {
  echo "could not get credentials (check your MFA code and the pt-deployer profile)" >&2
  return 1 2>/dev/null
}
eval "$_pt_creds"
unset _pt_creds
export AWS_REGION="${AWS_REGION:-ap-southeast-2}"
echo "pt-deployer credentials loaded until: ${AWS_CREDENTIAL_EXPIRATION:-about one hour from now}"
aws sts get-caller-identity --query Arn --output text
