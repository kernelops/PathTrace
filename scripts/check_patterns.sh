#!/usr/bin/env bash
# Test every EventBridge rule pattern with AWS's own matcher (phase N6, task N6.1; build.md Phase 6, Tests).
#
# For each compiled rule that has a pattern, AWS (`aws events test-event-pattern`) must give the same answer as
# the local matcher (pathtrace.detect.patterns) on the rule's two samples, and the positive sample must match.
#
# Why "the same answer" and not "the negative must not match": a pattern is a coarse pre-filter. A negative
# sample is a near miss that the rule's predicate rejects, and where it can be it still passes the pattern, so
# the samples also prove that the predicate adds precision (tests/unit/detect_cases.py). What this script
# proves is that the local matcher, which the offline engine and the tests rely on, means what EventBridge
# means. A disagreement is a pattern that behaves differently offline and in AWS.
#
# Rules with no pattern (delivery "global": IAM, STS and sign-in events) are skipped. EventBridge never sees
# them in this account; the poller finds them (docs/aws-account-notes.md).
#
#   scripts/check_patterns.sh                 # needs AWS credentials; EventBridge allowed in the region
#   AWS_REGION=ap-southeast-2 scripts/check_patterns.sh
#
# Environment: PY (python3), AWS_CMD (aws), COMPILED, SAMPLES override the defaults below.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PY:-python3}"
AWS_CMD="${AWS_CMD:-aws}"
REGION="${AWS_REGION:-ap-southeast-2}"
COMPILED="${COMPILED:-infra/response/detections.json}"
SAMPLES="${SAMPLES:-data/fixtures/detections}"

# One tab-separated line per rule and sample: rule, kind, what the local matcher says, the file, the pattern.
listing="$(PYTHONPATH="${PYTHONPATH:-src}" "$PY" - "$COMPILED" "$SAMPLES" <<'PYEOF'
import json
import sys
from pathlib import Path

from pathtrace.detect.patterns import matches

with open(sys.argv[1], encoding="utf-8") as handle:
    rules = json.load(handle)["rules"]
samples = Path(sys.argv[2])
skipped = []
for rule_id, meta in rules.items():
    if "pattern" not in meta or "aws" not in meta["runs_in"]:
        skipped.append(rule_id)
        continue
    pattern = json.dumps(meta["pattern"], separators=(",", ":"))
    for kind in ("positive", "negative"):
        sample = samples / f"{rule_id}.{kind}.json"
        if not sample.is_file():
            print(f"{rule_id}\t{kind}\tmissing\t{sample.as_posix()}\t{pattern}")
            continue
        with open(sample, encoding="utf-8") as handle:
            expected = str(matches(meta["pattern"], json.load(handle))).lower()
        print(f"{rule_id}\t{kind}\t{expected}\t{sample.as_posix()}\t{pattern}")
print("skipped:", " ".join(skipped), file=sys.stderr)
PYEOF
)"

passed=0
failed=0
while IFS=$'\t' read -r rule kind expected sample pattern; do
  [ -n "$rule" ] || continue
  if [ "$expected" = missing ]; then
    echo "FAIL $rule: no $kind sample at $sample" >&2
    failed=$((failed + 1))
    continue
  fi
  if [ "$kind" = positive ] && [ "$expected" != true ]; then
    echo "FAIL $rule: the positive sample does not match the pattern even in the local matcher" >&2
    failed=$((failed + 1))
    continue
  fi
  result="$("$AWS_CMD" events test-event-pattern --region "$REGION" \
    --event-pattern "$pattern" --event "file://$sample" --query Result --output text)"
  result="$(printf '%s' "$result" | tr '[:upper:]' '[:lower:]' | tr -d '\r')"
  if [ "$result" = "$expected" ]; then
    passed=$((passed + 1))
  else
    echo "FAIL $rule: AWS says the $kind sample gives $result, the local matcher says $expected" >&2
    failed=$((failed + 1))
  fi
done <<< "$listing"

echo "check_patterns: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
