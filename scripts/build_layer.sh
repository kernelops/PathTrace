#!/usr/bin/env bash
# Build the Lambda layer of the response plane (phase N6): infra/response/build/layer.
#
#   python/pydantic ...      the one third-party package the Lambdas need, built for Lambda (Linux x86_64,
#                            Python 3.12) whatever machine this runs on. boto3 is in the Lambda runtime.
#   python/pathtrace/        this repository's package
#   detections.json          the compiled rules, read at /opt/detections.json
#
# Run it before `sam build` (the Makefile target response-up does). It refuses to build when the compiled
# rules or the EventBridge block of the template are out of date, so the layer and the rules cannot drift.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PY:-python3}"
OUT=infra/response/build/layer

PYTHONPATH=src "$PY" -m pathtrace.cli rules compile --check
PYTHONPATH=src "$PY" -m pathtrace.cli respond template --check

rm -rf "$OUT"
mkdir -p "$OUT/python"
"$PY" -m pip install --quiet --no-compile --target "$OUT/python" \
  --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 --only-binary=:all: \
  "pydantic>=2.7,<3"
cp -R src/pathtrace "$OUT/python/pathtrace"
rm -rf "$OUT/python/pathtrace/web" "$OUT/python/pathtrace/mitre"  # the Lambdas never import them
find "$OUT" -name __pycache__ -type d -prune -exec rm -rf {} +
cp infra/response/detections.json "$OUT/detections.json"
echo "layer built in $OUT"
