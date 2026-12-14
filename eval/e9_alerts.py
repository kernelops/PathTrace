"""E9, alert prioritisation (metric M13): raw severity against the path-aware ranking.

    python eval/e9_alerts.py

Offline, the scenario is constructed. The *attack* events (`data/fixtures/demo/events/vuln.json`, the attack
on path P1) are the truth: alerts built from them are on the path. The *noise* is the positive fixture of
each of the 20 detection rules, which describe other activity. That is a small, hand-made mix, enough to run
the harness and to show the two rankings side by side. The real measure of M13 is the Stratus Red Team
detonations of E4 (N9) with the same truth file, passed with `--attack` and `--noise`.

Writes e9_alert_ranking.csv and e9_alerts.svg to --out, and updates docs/evidence/metrics.csv.
Exit code 1 when the path-aware ranking is not higher, 2 for bad input.
"""

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from pathtrace.cli import _read_events
from pathtrace.detect.context import Context
from pathtrace.detect.rules import load_rules
from pathtrace.evaluation import answer_key, charts, e9_rank, metrics, outputs
from pathtrace.normalise import NormaliseError, load_snapshot
from pathtrace.paths import AttackPathEngine

DETECTIONS = outputs.REPO / "data" / "fixtures" / "detections"


def _context(path: Path | None) -> Context | None:
    return Context.from_dict(json.loads(path.read_text(encoding="utf-8"))) if path else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", type=Path, default=outputs.DEMO / "snapshots" / "vuln.json")
    ap.add_argument("--key", type=Path, default=outputs.KEY, help="for the assumed-breach identities")
    ap.add_argument("--attack", type=Path, nargs="+", default=[outputs.DEMO / "events" / "vuln.json"])
    ap.add_argument("--attack-context", type=Path, default=outputs.DEMO / "context.json")
    ap.add_argument("--noise", type=Path, nargs="+", default=sorted(DETECTIONS.glob("PT-D*.positive.json")))
    ap.add_argument("--noise-context", type=Path, default=DETECTIONS / "context.json")
    ap.add_argument("--otx", type=Path, default=outputs.DEMO / "otx", help="folder of recorded OTX answers")
    ap.add_argument("--top", type=int, default=e9_rank.TOP)
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    ap.add_argument("--metrics", type=Path, default=outputs.METRICS_CSV)
    ap.add_argument("--basis", default="synthetic lab, constructed alert mix")
    args = ap.parse_args(argv)
    try:
        snapshot = load_snapshot(args.snapshot)
        engine = AttackPathEngine(assumed_breach=answer_key.load(args.key).assumed_breach)
        graph = engine.build(snapshot)
        paths = engine.find_paths(graph)
        attack = _read_events([str(p) for p in args.attack])
        noise = _read_events([str(p) for p in args.noise])
        batches = [
            e9_rank.Batch(attack, _context(args.attack_context)),
            e9_rank.Batch(noise, _context(args.noise_context)),
        ]
        joined, after = e9_rank.detect_and_correlate(
            load_rules(), batches, paths, graph, otx_dir=args.otx if args.otx.is_dir() else None
        )
        result = e9_rank.rank_alerts(joined, after, {e.event_id for e in attack}, args.top)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError,
        ValidationError,
        NormaliseError,
    ) as exc:
        print(f"e9_alerts: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "e9_alert_ranking.csv", e9_rank.ranking_rows(result))
    outputs.write_text(
        args.out / "e9_alerts.svg",
        charts.bar_chart(
            f"E9: share of the top {result.k} alerts on a real path",
            ["raw severity (expected)", "raw severity (time tie-break)", "path-aware"],
            [result.raw_expected_share or 0.0, result.raw_share or 0.0, result.aware_share or 0.0],
            ylabel="share on a path",
            ymax=1.0,
        ),
    )
    print(f"{len(result.alerts)} alerts, {result.truth_total} on the attack path (truth)")
    print(
        f"M13: top {result.k} on a real path: raw severity {metrics.percent(result.raw_expected_share, 1)} "
        f"expected ({metrics.percent(result.raw_share, 1)} with the time tie-break), path-aware "
        f"{metrics.percent(result.aware_share, 1)}"
    )
    print(
        f"correlator: link precision {metrics.percent(result.link_precision)}, "
        f"link recall {metrics.percent(result.link_recall)}"
    )
    if str(args.metrics).lower() != "none":
        wins = result.path_aware_wins
        metrics.update(
            args.metrics,
            [
                metrics.MetricRow(
                    "M13",
                    f"path-aware {metrics.percent(result.aware_share)} vs raw "
                    f"{metrics.percent(result.raw_expected_share)} "
                    f"(top {result.k} of {len(result.alerts)})",
                    "not measured" if wins is None else ("target met" if wins else "target missed"),
                    args.basis,
                    "eval/e9_alerts.py",
                    f"{result.truth_total} true alerts; "
                    f"link precision {metrics.percent(result.link_precision)}, "
                    f"recall {metrics.percent(result.link_recall)}. "
                    "Offline mix is constructed; live E4 runs replace it",
                )
            ],
        )
    return 0 if result.path_aware_wins else 1


if __name__ == "__main__":
    sys.exit(main())
