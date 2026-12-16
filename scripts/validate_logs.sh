#!/usr/bin/env bash
# Checks that the CloudTrail log files have not been tampered with, using CloudTrail's own digest
# signatures. Run this before trusting provenance results (phase N5's integrity gate does this
# automatically once it exists; until then, run it by hand).
#
# Usage: scripts/validate_logs.sh [days back, default 2]
set -euo pipefail
days="${1:-2}"
start="$(date -u -d "-${days} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-${days}d +%Y-%m-%dT%H:%M:%SZ)"
trail_arn="$(cd infra/telemetry && terraform output -raw trail_arn)"

echo "Validating $trail_arn from $start to now..."
aws cloudtrail validate-logs --trail-arn "$trail_arn" --start-time "$start"
