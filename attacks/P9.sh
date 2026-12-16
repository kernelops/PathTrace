#!/usr/bin/env bash
# P9: intern-role -> analyst-role -> data-role -> customer-data. Verifies the trust chain exists.
# (Live assumption needs leaked intern-role session creds; here we confirm the configuration.)
. "$(dirname "$0")/lib.sh"; need_creds
chain_ok=1
analyst_trust="$(aws iam get-role --role-name analyst-role --query 'Role.AssumeRolePolicyDocument' --output json 2>/dev/null)"
data_trust="$(aws iam get-role --role-name data-role --query 'Role.AssumeRolePolicyDocument' --output json 2>/dev/null)"
echo "$analyst_trust" | grep -q 'intern-role' || chain_ok=0
echo "$data_trust"    | grep -q 'analyst-role' || chain_ok=0
if [ "$chain_ok" = 1 ]; then pass "three-hop trust chain present: intern -> analyst -> data"
else echo "  (chain broken: hardened)"; exit 2; fi
