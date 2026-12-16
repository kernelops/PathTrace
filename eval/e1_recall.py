"""E1: recall and false positives on the three labs (metrics M1 and M2).

    python eval/e1_recall.py                                    # the synthetic lab in data/fixtures/demo
    python eval/e1_recall.py --snapshots snapshots/ --key labs/answer_key.yaml

Writes e1_paths.csv, e1_findings.csv and e1_recall.svg to --out, and updates docs/evidence/metrics.csv.
Exit code 1 when a target is missed, 2 for bad input.
"""

import argparse
import sys
from pathlib import Path

from pathtrace.evaluation import answer_key, charts, e1, metrics, outputs
from pathtrace.paths import load_assumed_breach


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--snapshots", type=Path, default=outputs.DEMO / "snapshots", help="folder with vuln, nearmiss, clean"
    )
    ap.add_argument("--key", type=Path, default=outputs.KEY, help="the answer key")
    ap.add_argument("--assumed-breach", type=Path, help="identities to start from, when the key names none")
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    ap.add_argument(
        "--metrics", type=Path, default=outputs.METRICS_CSV, help="metrics.csv to update; 'none' to skip"
    )
    ap.add_argument("--basis", default="synthetic lab", help="what the snapshots are, for the metrics table")
    args = ap.parse_args(argv)
    try:
        key = answer_key.load(args.key)
        labs = outputs.load_labs(args.snapshots)
        breach = key.assumed_breach or (
            load_assumed_breach(args.assumed_breach) if args.assumed_breach else []
        )
        if not breach:
            raise ValueError("no assumed-breach identities: put them in the key or pass --assumed-breach")
        result = e1.run_e1(labs, key, breach)
    except (OSError, ValueError, KeyError, answer_key.AnswerKeyError) as exc:
        print(f"e1: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "e1_paths.csv", e1.path_rows(result))
    outputs.write_csv(args.out / "e1_findings.csv", e1.finding_rows(result))
    shares = [result.path_recall or 0.0, result.finding_recall or 0.0]
    outputs.write_text(
        args.out / "e1_recall.svg",
        charts.bar_chart(
            "E1: planted issues found",
            ["planted paths", "planted findings"],
            shares,
            ylabel="share found",
            target=1.0,
            ymax=1.1,
        ),
    )
    found = sum(p.found for p in result.paths)
    findings_found = sum(f.found for f in result.findings if f.check_ran)
    ran = sum(f.check_ran for f in result.findings)
    vuln = result.labs["vuln"]
    path_share = metrics.percent(result.path_recall)
    finding_share = metrics.percent(result.finding_recall)
    print(f"M1 paths:    {found} of {len(result.paths)} planted paths found ({path_share})")
    print(f"M1 findings: {findings_found} of {ran} planted findings found ({finding_share})")
    for f in result.not_assessable:
        print(f"             not assessable, the check did not run: {f.spec.label()}")
    not_run = ", ".join(result.checks_not_run) or "none"
    print(
        f"             checks run {result.checks_run_of_applicable} of "
        f"{result.checks_applicable} applicable; "
        f"did not run: {not_run}"
    )
    if result.not_applicable_checks:
        print(f"             not applicable on this account type: {', '.join(result.not_applicable_checks)}")
    print(f"M2:          {result.paths_on_clean} paths on clean, {result.paths_on_nearmiss} on the decoys")
    wrong = [o.label for o in result.paths if o.cut_ok is False]
    checked = sum(o.cut_ok is True for o in result.paths)
    print(f"cheapest fix as expected: {checked} checked, differing: {', '.join(wrong) or 'none'}")
    print(f"vuln paths matching no planted path: {len(result.unmatched_vuln_paths)} of {len(vuln.paths)}")
    if result.unexpected_clean:
        print(
            "unexpected findings on clean: "
            + ", ".join(f"{f.check_id} {f.resource_arn}" for f in result.unexpected_clean)
        )

    if str(args.metrics).lower() != "none":
        m1_ok = result.path_recall == 1.0 and result.finding_recall in (1.0, None)
        m2_ok = result.false_positive_paths == 0
        skipped = ", ".join(result.checks_not_run)
        not_applicable = ", ".join(result.not_applicable_checks)
        metrics.update(
            args.metrics,
            [
                metrics.MetricRow(
                    "M1",
                    f"paths {found}/{len(result.paths)}; findings {findings_found}/{ran}",
                    "target met" if m1_ok else "target missed",
                    args.basis,
                    "eval/e1_recall.py",
                    f"{result.checks_run_of_applicable} of {result.checks_applicable} applicable checks "
                    f"could run on this snapshot; not run: {skipped or 'none'}"
                    + (f"; not applicable on this account type: {not_applicable}" if not_applicable else ""),
                ),
                metrics.MetricRow(
                    "M2",
                    f"{result.paths_on_clean} on clean, {result.paths_on_nearmiss} on decoys",
                    "target met" if m2_ok else "target missed",
                    args.basis,
                    "eval/e1_recall.py",
                ),
            ],
        )
    ok = (
        result.path_recall == 1.0
        and result.finding_recall in (1.0, None)
        and result.false_positive_paths == 0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
