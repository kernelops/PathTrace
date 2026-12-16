#!/usr/bin/env bash
# Run Stratus Red Team techniques against the lab and record the answers (phase N6, task N6.4).
#
#   scripts/detonate.sh aws.defense-evasion.cloudtrail-stop aws.exfiltration.ec2-share-ebs-snapshot
#
# For each technique: show it (read what it creates and costs), warm up, detonate, wait for the response
# plane, clean up. Cleanup runs even if a step fails or you press Ctrl-C. Run it only in the lab account, with
# the lab built (make up) and the kill switch set the way you want the answer to be:
#
#   aws ssm put-parameter --name /pathtrace/response/enabled --type String --value true --overwrite
#
# Confirm each technique name with `stratus list --platform aws`; names change between versions. Read what
# `stratus show` prints before you answer yes. Environment: WAIT seconds to let the plane react (default 90).
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: $0 <technique> [<technique> ...]" >&2; exit 2; }
command -v stratus > /dev/null || { echo "stratus is not installed (https://stratus-red-team.cloud)" >&2; exit 2; }
WAIT="${WAIT:-90}"

current=""
cleanup() {
  if [ -n "$current" ]; then
    echo "cleaning up $current"
    stratus cleanup "$current" || echo "cleanup of $current failed; run: stratus cleanup $current" >&2
    current=""
  fi
}
trap cleanup EXIT INT TERM

for technique in "$@"; do
  case "$technique" in *[!A-Za-z0-9._-]* | "") echo "bad technique name: $technique" >&2; exit 2 ;; esac
  stratus show "$technique"
  read -r -p "Detonate $technique in the lab account? [y/N] " answer
  [ "$answer" = y ] || { echo "skipped $technique"; continue; }
  current="$technique"
  stratus warmup "$technique"
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  stratus detonate "$technique"
  echo "detonated $technique at $started; waiting $WAIT s for the response plane"
  sleep "$WAIT"
  cleanup
done
echo "done. Export the runs: pathtrace respond export --out responses.json && pathtrace respond summary"
