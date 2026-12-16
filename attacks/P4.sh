#!/usr/bin/env bash
# P4: the function URL needs no sign-in and the function reads any secret.
. "$(dirname "$0")/lib.sh"
code="$(curl -s -o /tmp/p4.out -w '%{http_code}' --max-time 10 "$(tf function_url)?name=db-creds")"
if [ "$code" = 200 ] && grep -qi 'password\|username' /tmp/p4.out; then
  pass "read the secret through the open function URL (HTTP 200)"
else
  echo "  (HTTP $code: the URL needs AWS credentials, hardened)"; exit 2
fi
