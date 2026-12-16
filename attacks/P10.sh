#!/usr/bin/env bash
# P10: the backup snapshot is shared with everyone.
. "$(dirname "$0")/lib.sh"; need_creds
snap="$(tf backup_snapshot)"
groups="$(aws ec2 describe-snapshot-attribute --snapshot-id "$snap" --attribute createVolumePermission \
  --query 'CreateVolumePermissions' --output text 2>/dev/null)"
if echo "$groups" | grep -qi all; then pass "snapshot $snap is public (any AWS account can copy it)"
else echo "  (snapshot is private: hardened, or AWS blocked public sharing)"; exit 2; fi
