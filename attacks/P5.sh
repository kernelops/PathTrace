#!/usr/bin/env bash
# P5: the public-assets bucket is readable by anyone. Fetch an object with no credentials.
. "$(dirname "$0")/lib.sh"; need_creds
b="$(tf public_bucket)"
region="${AWS_REGION:-$(aws configure get region 2>/dev/null)}"; region="${region:-ap-southeast-2}"
url="https://${b}.s3.${region}.amazonaws.com/index.html"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url")"
if [ "$code" = 200 ]; then pass "read s3://$b/index.html anonymously (HTTP 200)"
else echo "  (HTTP $code: bucket is private, hardened)"; exit 2; fi
