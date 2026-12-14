"""E2: the IAM evaluator against the policy simulator (metric M3).

    python eval/e2_evaluator.py --source snapshot.json --probes probes.json --results simulator_results.json

`probes.json` comes from `pathtrace probes`, and `simulator_results.json` from `pathtrace simulate` run
against the real account (N4.5, handoff H6). There is no offline stand-in: the evaluator checked against
itself would agree with itself.

Writes e2_summary.csv, e2_disagreements.csv and e2_causes.svg to --out, and updates docs/evidence/metrics.csv.
Exit code 1 when the target is missed or there are fewer than 300 probes, 2 for bad input.
"""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from pathtrace.evaluation import charts, e2, metrics, outputs
from pathtrace.iam_eval.crosscheck import read_results
from pathtrace.iam_eval.probes import read_probes
from pathtrace.normalise import NormaliseError, load_snapshot


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", type=Path, required=True, help="the snapshot the probes were made from")
    ap.add_argument("--probes", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    ap.add_argument("--metrics", type=Path, default=outputs.METRICS_CSV)
    ap.add_argument("--basis", default="real lab")
    args = ap.parse_args(argv)
    try:
        snapshot = load_snapshot(args.source)
        probes, context = read_probes(args.probes)
        results = read_results(args.results)
        result = e2.run_e2(snapshot, probes, results, context)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError) as exc:
        print(f"e2: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "e2_summary.csv", e2.summary_rows(result))
    result.check.write_csv(args.out / "e2_disagreements.csv")
    causes = e2.cause_rows(result)
    outputs.write_csv(args.out / "e2_causes.csv", causes, ["cause", "count"])
    outputs.write_text(
        args.out / "e2_causes.svg",
        charts.bar_chart(
            "E2: disagreements with the simulator, by cause",
            [str(c["cause"]) for c in causes] or ["none"],
            [float(str(c["count"])) for c in causes] or [0.0],
            ylabel="probes",
        ),
    )
    print(result.check.summary())
    if not result.enough:
        print(f"Only {result.probes} probes; the plan asks for at least {e2.MIN_PROBES}.")
    if str(args.metrics).lower() != "none":
        agreement = result.agreement
        metrics.update(
            args.metrics,
            [
                metrics.MetricRow(
                    "M3",
                    f"{metrics.percent(agreement, 1)} of {result.check.comparable} comparable probes",
                    "target met" if result.meets_target else "target missed",
                    args.basis,
                    "eval/e2_evaluator.py",
                    f"{result.probes} probes; {result.check.disagree} disagree ({result.check.by_cause()}); "
                    f"{result.check.conditional} conditional not scored",
                )
            ],
        )
    return 0 if result.meets_target else 1


if __name__ == "__main__":
    sys.exit(main())
