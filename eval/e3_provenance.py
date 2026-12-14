"""E3: provenance coverage and the path-completing event (metrics M4 and M5).

    python eval/e3_provenance.py --truth truth.json --annotated annotated_paths.json

`truth.json` records, for each scripted scenario, which change made each edge possible (the format is in
`pathtrace/evaluation/e3.py`). `annotated_paths.json` is the resolver's output: a list of `Path` documents.
It is produced by the provenance resolver (phase N5) after the scripted changes were run in the lab, so this
experiment cannot run until N5 exists.

Writes e3_edges.csv, e3_scenarios.csv and e3_coverage.svg to --out, and updates docs/evidence/metrics.csv.
Exit code 1 when M5 is below 100 percent, 2 for bad input.
"""

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from pathtrace.evaluation import charts, e3, metrics, outputs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--truth", type=Path, required=True)
    ap.add_argument("--annotated", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    ap.add_argument("--metrics", type=Path, default=outputs.METRICS_CSV)
    ap.add_argument("--basis", default="real lab")
    args = ap.parse_args(argv)
    try:
        scenarios = e3.load_truth(args.truth)
        annotated = e3.load_annotated(args.annotated)
        result = e3.run_e3(scenarios, annotated)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, ValidationError) as exc:
        print(f"e3: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "e3_edges.csv", e3.edge_rows(result))
    outputs.write_csv(args.out / "e3_scenarios.csv", e3.scenario_rows(result))
    outputs.write_text(
        args.out / "e3_coverage.svg",
        charts.bar_chart(
            "E3: provenance",
            ["edges confirmed (M4)", "right event", "completing event (M5)"],
            [result.coverage or 0.0, result.correct_event_rate or 0.0, result.completing_accuracy or 0.0],
            ylabel="share",
            target=1.0,
            ymax=1.1,
        ),
    )
    covered = metrics.percent(result.coverage, 1)
    print(f"M4: {covered} of {len(result.eligible)} edges created after the trail are confirmed")
    print(f"    {metrics.percent(result.correct_event_rate, 1)} are confirmed with the right event")
    print(f"    {result.false_confirmed} edge(s) from before the trail were wrongly marked confirmed")
    accuracy = metrics.percent(result.completing_accuracy, 1)
    print(f"M5: {accuracy} of {len(result.scenarios)} scenarios name the right completing event")
    if str(args.metrics).lower() != "none":
        ok = result.completing_accuracy == 1.0
        coverage_note = "aim 80% or better" + ("; met" if (result.coverage or 0) >= 0.8 else "; not met")
        metrics.update(
            args.metrics,
            [
                metrics.MetricRow(
                    "M4",
                    f"{metrics.percent(result.coverage, 1)} of {len(result.eligible)} edges",
                    "measured",
                    args.basis,
                    "eval/e3_provenance.py",
                    f"{coverage_note}; right event {metrics.percent(result.correct_event_rate, 1)}; "
                    f"{result.false_confirmed} pre-trail edge(s) wrongly confirmed",
                ),
                metrics.MetricRow(
                    "M5",
                    f"{metrics.percent(result.completing_accuracy, 1)} of {len(result.scenarios)} scenarios",
                    "target met" if ok else "target missed",
                    args.basis,
                    "eval/e3_provenance.py",
                ),
            ],
        )
    return 0 if result.completing_accuracy == 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
