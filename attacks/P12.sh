#!/usr/bin/env bash
# P12: partner-role trusts any AWS principal with no ExternalId (static finding: the account's own
# org policy stops outside accounts from actually using it, so we confirm the configuration).
. "$(dirname "$0")/lib.sh"; need_creds
trust="$(aws iam get-role --role-name partner-role --query 'Role.AssumeRolePolicyDocument' --output json 2>/dev/null)"
if echo "$trust" | grep -q '"AWS": *"\*"' || echo "$trust" | grep -q '"AWS":"\*"'; then
  pass "partner-role trusts Principal \"*\" (open cross-account trust)"
else echo "  (trust is pinned to one account + ExternalId: hardened)"; exit 2; fi
