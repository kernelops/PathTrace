#!/usr/bin/env bash
# Collects your real lab results into one dashboard workspace: data/live (git-ignored, it holds the account id).
#
#   scripts/make_live_workspace.sh            then   pathtrace dashboard --workspace data/live
#
# What it copies, when it exists:
#   data/snapshots/<env>-*.json           the newest KEEP (default 2) scans of each env, for the trend chart.
#                                         Each scan takes about 30-50 s to load, so more scans = slower pages.
#   data/provenance/<env>.json            N5's answer, attached to the newest scan of that env
#   data/bundles/pt-*/                    N7's verified fixes (Verification page)
#   data/bundles/responses.json           N6's runs, from `pathtrace respond export` (Response page)
#   labs/replay_manual.local.yaml         normal use, for the verifier (from scripts/render_replay.sh)
#   data/hygiene.json                     leftovers and spend, from `make sweep SPEND=1` (Hygiene page)
# Needs no AWS. Run it again after a new collect, provenance or export to refresh the folder.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=data/live
# Start fresh, but keep cache/: saved graphs and fixes are checked against their inputs and reused when current.
mkdir -p "$OUT"
find "$OUT" -mindepth 1 -maxdepth 1 ! -name cache -exec rm -rf {} +
mkdir -p "$OUT/snapshots" "$OUT/provenance" "$OUT/bundles" "$OUT/cache"

shopt -s nullglob
snaps=(data/snapshots/*.json)
if [ "${#snaps[@]}" -eq 0 ]; then
  echo "no snapshots in data/snapshots; run: . scripts/reader_env.sh && make collect ENV=vuln" >&2
  return 1 2>/dev/null || exit 1
fi
KEEP="${KEEP:-2}"
copied=0
for env in $(for s in "${snaps[@]}"; do basename "$s" | sed -E 's/-[0-9]{8}T[0-9]{6}Z\.json$//'; done | sort -u); do
  for s in $(ls -t data/snapshots/"$env"-*.json | head -"$KEEP"); do cp "$s" "$OUT/snapshots/"; copied=$((copied + 1)); done
done

for prov in data/provenance/*.json; do
  env="$(basename "$prov" .json)"
  newest="$(ls -t data/snapshots/"$env"-*.json 2>/dev/null | head -1 || true)"
  if [ -n "$newest" ]; then
    cp "$prov" "$OUT/provenance/$(basename "$newest")"
    if [ "$prov" -ot "$newest" ]; then
      echo "note: $prov is older than $newest; run make provenance ENV=$env for current answers" >&2
    fi
  fi
done

for bundle in data/bundles/pt-*/; do cp -R "$bundle" "$OUT/bundles/"; done
[ -f data/bundles/responses.json ] && cp data/bundles/responses.json "$OUT/responses.json"
[ -f labs/replay_manual.local.yaml ] && cp labs/replay_manual.local.yaml "$OUT/replay.yaml"
[ -f data/hygiene.json ] && cp data/hygiene.json "$OUT/hygiene.json"

echo "workspace ready in $OUT:"
echo "  $copied scan(s) (newest $KEEP per env; KEEP=5 for more), $(ls "$OUT/provenance" | wc -l) provenance file(s), $(ls "$OUT/bundles" | wc -l) fix bundle(s)," \
  "responses: $([ -f "$OUT/responses.json" ] && echo yes || echo no), replay set: $([ -f "$OUT/replay.yaml" ] && echo yes || echo no)"
echo "next: pathtrace precompute --workspace $OUT  (saves every fix; make live-dashboard does both)"
