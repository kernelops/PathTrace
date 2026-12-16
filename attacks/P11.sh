#!/usr/bin/env bash
# P11: support-user may run commands on the web server, which holds a powerful role.
. "$(dirname "$0")/lib.sh"; need_creds
iid="$(tf web_instance_id)"
as_user support-user
if aws ssm send-command --instance-ids "$iid" --document-name AWS-RunShellScript \
     --parameters 'commands=["id"]' >/dev/null 2>&1; then
  pass "sent a command to $iid as support-user (code runs with the instance role)"
else
  err="$(aws ssm send-command --instance-ids "$iid" --document-name AWS-RunShellScript --parameters 'commands=["id"]' 2>&1 >/dev/null)"
  if echo "$err" | grep -qi AccessDenied; then echo "  (ssm:SendCommand denied: hardened)"; exit 2
  else echo "  (send-command did not run: $err)"; echo "  tip: the instance may still be registering with SSM; wait 2-3 min after build"; exit 3; fi
fi
