#!/usr/bin/env bash
# P1: SSH (port 22) open to the world on the web server. Proves the exposure by checking the port.
# The full chain (land on the box -> use web-role -> read S3) is shown live by P2's SSRF demo.
. "$(dirname "$0")/lib.sh"; need_creds
ip="$(tf web_server | grep -o '"public_ip" = "[^"]*"' | cut -d'"' -f4)"
[ -n "$ip" ] || fail "no web server; build the lab first"
info "probing tcp/22 on $ip"
if timeout 8 bash -c ">/dev/tcp/$ip/22" 2>/dev/null; then
  pass "port 22 is OPEN to the world (P1 exposure present)"
else
  echo "  (port 22 refused or filtered: this is the hardened/clean result)"; exit 2
fi
