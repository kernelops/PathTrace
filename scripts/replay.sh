#!/usr/bin/env bash
# Send archived events through the rules again (phase N6, task N6.4; build.md Phase 6, step 8).
#
# After a live detonation the events are in the EventBridge archive. Replaying them tests a rule change
# without attacking again. Replayed events carry a replay-name, which the ingest function reads: the run is
# kept, but it is left out of MTTD and MTTR.
#
#   scripts/replay.sh <minutes back> [name]      e.g. scripts/replay.sh 60 after-rule-fix
#
# Environment: STACK (default pathtrace-response), AWS_REGION (default ap-southeast-2).
set -euo pipefail

minutes="${1:?usage: $0 <minutes back> [replay name]}"
case "$minutes" in *[!0-9]* | "") echo "minutes must be a whole number" >&2; exit 2 ;; esac
name="${2:-replay-$(date -u +%Y%m%dT%H%M%SZ)}"
STACK="${STACK:-pathtrace-response}"
REGION="${AWS_REGION:-ap-southeast-2}"

account="$(aws sts get-caller-identity --query Account --output text)"
archive_arn="arn:aws:events:$REGION:$account:archive/$STACK-archive"
bus_arn="arn:aws:events:$REGION:$account:event-bus/default"
start="$(date -u -d "-$minutes minutes" +%Y-%m-%dT%H:%M:%SZ)"
end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

aws events start-replay --region "$REGION" --replay-name "$name" \
  --event-source-arn "$archive_arn" \
  --destination "{\"Arn\":\"$bus_arn\"}" \
  --event-start-time "$start" --event-end-time "$end"
echo "replay $name started for $start to $end"
