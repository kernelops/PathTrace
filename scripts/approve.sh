#!/usr/bin/env bash
# Answer an approval request from the email (phase N6, task N6.2).
#
# The approval API sits behind a Cognito sign-in, so a link in an email cannot be opened without a token. This
# script signs in, takes the id from the link, and calls the endpoint with the token in a header.
#
#   scripts/approve.sh approve  "https://abc.execute-api.ap-southeast-2.amazonaws.com/approve?id=..."
#   scripts/approve.sh deny     "<the deny link>"
#
# Environment: PT_USER (your email), PT_CLIENT_ID (stack output UserPoolClientId), AWS_REGION (default
# ap-southeast-2). The password is asked for here and is never put in the command line or a file.
# Nothing is changed unless you answer approve; silence for 15 minutes counts as a denial.
set -euo pipefail

answer="${1:-}"
link="${2:-}"
case "$answer" in approve | deny) ;; *) echo "usage: $0 approve|deny <link from the email>" >&2; exit 2 ;; esac
: "${PT_USER:?set PT_USER to your email}"
: "${PT_CLIENT_ID:?set PT_CLIENT_ID to the stack output UserPoolClientId}"
REGION="${AWS_REGION:-ap-southeast-2}"

base="${link%%\?*}"
base="${base%/approve}"
base="${base%/deny}"
id="${link#*id=}"
id="${id%%&*}"
case "$id" in *[!A-Za-z0-9_-]* | "") echo "that link has no valid id" >&2; exit 2 ;; esac

read -r -s -p "Password for $PT_USER: " password
echo
token="$(aws cognito-idp initiate-auth --region "$REGION" --client-id "$PT_CLIENT_ID" \
  --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters "USERNAME=$PT_USER,PASSWORD=$password" \
  --query AuthenticationResult.IdToken --output text)"
unset password

curl --silent --show-error --fail-with-body \
  --header "Authorization: Bearer $token" \
  "$base/$answer?id=$id"
echo
