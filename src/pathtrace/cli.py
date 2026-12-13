"""Command-line entry point: `pathtrace <command>`.

Commands are added as phases are built (scan, collect, sweep, verify, ...).
"""

import argparse
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pathtrace import __doc__ as about

SEVERITY_ORDER = ("critical", "high", "medium", "low")


def _printable(text: str) -> str:
    """Names in a snapshot come from AWS. Strip control characters so they cannot drive the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _scan(args: argparse.Namespace) -> int:
    """Run the posture checks on a saved snapshot. Later phases add the graph and path steps."""
    from pydantic import ValidationError

    from pathtrace.normalise import load_snapshot
    from pathtrace.posture.engine import run_checks
    from pathtrace.posture.store import FindingsStore

    try:
        snapshot = load_snapshot(args.source)
        only = [c.strip().upper() for c in args.only.split(",")] if args.only else None
        result = run_checks(snapshot, only=only)
    except (OSError, ValidationError, KeyError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2

    previous_id = scan_id = diff = None
    if args.db:
        with FindingsStore(args.db) as store:
            earlier = store.scans(args.env)
            scan_id = store.add_scan(args.env, datetime.now(UTC), result, args.source)
            if earlier:
                previous_id = earlier[0].id
                diff = store.diff(previous_id, scan_id)

    if args.format == "json":
        document: dict[str, Any] = {
            "snapshot": {"collected_at": snapshot.collected_at.isoformat(), "region": snapshot.region},
            "scan_id": scan_id,
            "checks_run": result.checks_run,
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "skipped": [{"check_id": s.check_id, "reason": s.reason} for s in result.skipped],
        }
        if diff is not None:
            document["diff_against_scan"] = previous_id
            document["diff"] = {
                name: [[f.check_id, f.resource_arn] for f in getattr(diff, name)]
                for name in ("new", "fixed", "unchanged", "not_assessed")
            }
        print(json.dumps(document, indent=2))
        return 0

    print(f"Snapshot {args.source} ({snapshot.region}, collected {snapshot.collected_at.isoformat()})")
    print(
        f"{len(result.checks_run)} checks ran, {len(result.findings)} findings, {len(result.skipped)} skipped"
    )
    ranked = sorted(
        result.findings, key=lambda f: (SEVERITY_ORDER.index(f.severity.value), f.check_id, f.resource_arn)
    )
    if ranked:
        print()
        for f in ranked:
            print(f"  {f.severity.value:<8} {f.check_id}  {_printable(f.resource_arn)}")
    if result.skipped:
        print("\nSkipped (the snapshot lacks the data these checks need):")
        for s in result.skipped:
            print(f"  {s.check_id}  {_printable(s.reason)}")
    if diff is not None:
        print(
            f"\nAgainst scan {previous_id}: {len(diff.new)} new, {len(diff.fixed)} fixed, "
            f"{len(diff.unchanged)} unchanged, {len(diff.not_assessed)} not assessed"
        )
    if scan_id is not None:
        print(f"Saved as scan {scan_id} in {args.db}")
    return 0


def _probes(args: argparse.Namespace) -> int:
    """Write the simulator probe file (handoff H5)."""
    from pydantic import ValidationError

    from pathtrace.iam_eval.probes import generate_probes, write_probes
    from pathtrace.normalise import load_snapshot

    try:
        snapshot = load_snapshot(args.source)
    except (OSError, ValidationError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    probes = generate_probes(snapshot, count=args.count, seed=args.seed)
    write_probes(args.out, probes)
    print(f"Wrote {len(probes)} probes to {args.out}")
    if len(probes) < args.count:
        print(
            f"pathtrace: warning: this snapshot supports only {len(probes)} of {args.count} probes",
            file=sys.stderr,
        )
    return 0


def _simulate(args: argparse.Namespace) -> int:
    """Run a probe file through iam:SimulatePrincipalPolicy. Calls AWS: Nishant only (task N4.5)."""
    import boto3
    from botocore.config import Config

    from pathtrace.iam_eval.crosscheck import write_results
    from pathtrace.iam_eval.probes import read_probes
    from pathtrace.iam_eval.simulator import run_probes

    try:
        probes, context = read_probes(args.probes)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    session = boto3.Session(profile_name=args.profile)
    account = args.account or session.client("sts").get_caller_identity()["Account"]
    iam = session.client("iam", config=Config(retries={"mode": "adaptive", "max_attempts": 10}))
    results = run_probes(iam, probes, context, account)
    write_results(args.out, results)
    failed = sum(1 for r in results if r.error)
    print(
        f"Ran {len(results)} probes, {failed} failed. Results in {args.out} (no account id is stored in it)."
    )
    return 0


def _crosscheck(args: argparse.Namespace) -> int:
    """Compare the evaluator with the simulator's answers (metric M3)."""
    from pydantic import ValidationError

    from pathtrace.iam_eval import IamEvaluator
    from pathtrace.iam_eval.crosscheck import compare, read_results
    from pathtrace.iam_eval.probes import read_probes
    from pathtrace.normalise import load_snapshot

    try:
        snapshot = load_snapshot(args.source)
        probes, context = read_probes(args.probes)
        results = read_results(args.results)
        evaluator = IamEvaluator(snapshot)
    except (OSError, ValueError, KeyError, TypeError, ValidationError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    check = compare(probes, results, evaluator, context)
    print(check.summary())
    if args.csv:
        check.write_csv(args.csv)
        print(f"Disagreements written to {args.csv}")
    return 0 if check.meets_target() else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pathtrace", description=about)
    parser.add_argument("--version", action="version", version="pathtrace 0.1.0")
    commands = parser.add_subparsers(dest="command", metavar="<command>")

    scan = commands.add_parser("scan", help="run the posture checks on a saved snapshot (offline)")
    scan.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
    scan.add_argument(
        "--env", default="unknown", help="label for this scan, for example vuln (default: unknown)"
    )
    scan.add_argument(
        "--db", metavar="FILE", help="SQLite file: save the scan and compare with the previous one"
    )
    scan.add_argument("--only", metavar="C08,C09", help="run only these checks")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.set_defaults(handler=_scan)

    probes = commands.add_parser(
        "probes", help="write the simulator probe file for the evaluator cross-check (H5)"
    )
    probes.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
    probes.add_argument("--out", required=True, metavar="FILE", help="probe file to write")
    probes.add_argument("--count", type=int, default=300, help="how many probes (default: 300)")
    probes.add_argument(
        "--seed", type=int, default=7, help="random seed, so the same snapshot gives the same probes"
    )
    probes.set_defaults(handler=_probes)

    simulate = commands.add_parser(
        "simulate", help="run a probe file through the AWS policy simulator (needs AWS)"
    )
    simulate.add_argument(
        "--probes", required=True, metavar="FILE", help="probe file from `pathtrace probes`"
    )
    simulate.add_argument("--out", required=True, metavar="FILE", help="results file to write")
    simulate.add_argument("--profile", default="pt-reader", help="AWS CLI profile (default: pt-reader)")
    simulate.add_argument("--account", help="real account id; read from the profile when left out")
    simulate.set_defaults(handler=_simulate)

    crosscheck = commands.add_parser(
        "crosscheck", help="compare the evaluator with the simulator's answers (M3)"
    )
    crosscheck.add_argument(
        "--from", dest="source", required=True, metavar="FILE", help="snapshot the probes came from"
    )
    crosscheck.add_argument("--probes", required=True, metavar="FILE")
    crosscheck.add_argument(
        "--results", required=True, metavar="FILE", help="results file from `pathtrace simulate`"
    )
    crosscheck.add_argument(
        "--csv", metavar="FILE", help="write the disagreements here (docs/evidence/m3_disagreements.csv)"
    )
    crosscheck.set_defaults(handler=_crosscheck)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
