"""E9, scalability (metric M14): time to build the graph and search it, on synthetic accounts.

    python eval/e9_scale.py                       # measures what fits in 120 s a run, predicts 1k, 10k, 50k
    python eval/e9_scale.py --budget 600 --ladder 100 200 400 800 1000 2000

The sizes that fit the time budget are measured. The rest are predicted from a power law fitted to them, and
marked `predicted` everywhere, because a prediction is not a measurement.

Writes e9_scale.csv and e9_scale.svg to --out, and updates docs/evidence/metrics.csv.
"""

import argparse
import sys
from pathlib import Path

from pathtrace.evaluation import answer_key, charts, e9_scale, metrics, outputs
from pathtrace.normalise import load_snapshot


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--snapshot", type=Path, default=outputs.DEMO / "snapshots" / "vuln.json", help="the base account"
    )
    ap.add_argument("--key", type=Path, default=outputs.KEY, help="for the assumed-breach identities")
    ap.add_argument(
        "--ladder",
        type=int,
        nargs="+",
        default=list(e9_scale.LADDER),
        help="node counts to try, smallest first",
    )
    ap.add_argument(
        "--targets", type=int, nargs="+", default=list(e9_scale.TARGET_SIZES), help="sizes to report"
    )
    ap.add_argument(
        "--budget", type=float, default=e9_scale.DEFAULT_BUDGET_S, help="seconds one run may take"
    )
    ap.add_argument("--exposed-every", type=int, default=20, help="every n-th unit is open to the internet")
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    ap.add_argument("--metrics", type=Path, default=outputs.METRICS_CSV)
    ap.add_argument("--basis", default="synthetic accounts built from the lab")
    args = ap.parse_args(argv)
    try:
        base = load_snapshot(args.snapshot)
        breach = answer_key.load(args.key).assumed_breach
        result = e9_scale.run_scale(
            base,
            breach,
            ladder=args.ladder,
            targets=args.targets,
            budget_s=args.budget,
            exposed_every=args.exposed_every,
            log=lambda line: print(line, flush=True),
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"e9_scale: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "e9_scale.csv", e9_scale.rows(result))
    measured = [(float(p.nodes), p.total_s) for p in result.measured]
    predicted = [(float(p.nodes), p.total_s) for p in result.predicted]
    series = {"measured": measured}
    if predicted:
        series["predicted"] = [measured[-1], *predicted]
    outputs.write_text(
        args.out / "e9_scale.svg",
        charts.line_chart(
            "E9: build and search time against account size",
            series,
            xlabel="nodes in the graph",
            ylabel="seconds",
            log_x=True,
            log_y=True,
            dashed=["predicted"],
        ),
    )
    for p in result.points:
        build, search = e9_scale.human(p.build_s), e9_scale.human(p.search_s)
        shown = f"{p.nodes} nodes ({p.kind}): build {build}, search {search}"
        print(shown + (f", {p.paths} paths" if p.paths is not None else ""))
    if result.build_fit:
        print(
            f"build time grows as nodes^{result.build_fit.b:.2f}, search as nodes^{result.search_fit.b:.2f}"
            if result.search_fit
            else ""
        )
    if result.skipped:
        print(f"not measured because they would exceed the budget: {result.skipped}")
    if str(args.metrics).lower() != "none":
        by_target = {
            t: next((p for p in result.points if abs(p.nodes - t) <= 0.1 * t), None) for t in args.targets
        }
        text = "; ".join(
            f"{p.nodes} nodes: {e9_scale.human(p.total_s)} ({p.kind})"
            for p in by_target.values()
            if p is not None
        )
        exponent = f"build time ~ nodes^{result.build_fit.b:.2f}" if result.build_fit else "no fit"
        metrics.update(
            args.metrics,
            [
                metrics.MetricRow(
                    "M14",
                    text,
                    "measured",
                    args.basis,
                    "eval/e9_scale.py",
                    f"{exponent}; sizes marked predicted are extrapolated from a fit, not measured",
                )
            ],
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
