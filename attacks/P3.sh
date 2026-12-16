#!/usr/bin/env bash
# P3: the orders API has no authorizer, so anyone can read the customers table.
. "$(dirname "$0")/lib.sh"
url="$(tf api_url)/orders?scan=1"
code="$(curl -s -o /tmp/p3.out -w '%{http_code}' --max-time 10 "$url")"
if [ "$code" = 200 ] && grep -qi '"email"\|customer' /tmp/p3.out; then
  pass "read customer rows from the open API (HTTP 200)"; head -c 200 /tmp/p3.out; echo
else
  echo "  (HTTP $code: the route needs a login, hardened)"; exit 2
fi
