"""Command-line entry point: `pathtrace <command>`.

Commands are added as phases are built (scan, collect, sweep, verify, ...).
"""

import argparse
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pathtrace import __doc__ as about

SEVERITY_ORDER = ("critical", "high", "medium", "low")


def _printable(text: str) -> str:
    """Names in a snapshot come from AWS. Strip control characters so they cannot drive the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


DEFAULT_BREACH_FILE = "labs/assumed_breach.yaml"


def _attack_paths(snapshot: Any, args: argparse.Namespace) -> dict[str, Any]:
    """Build the graph and find attack paths. Returns what to print; never raises for missing data."""
    import os

    from pathtrace.paths import AttackPathEngine, load_assumed_breach

    if args.no_paths:
        return {"skipped": "turned off with --no-paths"}
    breach_file = args.assumed_breach or (
        DEFAULT_BREACH_FILE if os.path.exists(DEFAULT_BREACH_FILE) else None
    )
    try:
        names = load_assumed_breach(breach_file) if breach_file else []
        engine = AttackPathEngine(assumed_breach=names)
        graph = engine.build(snapshot)
        paths = engine.find_paths(graph)
    except (OSError, ValueError) as exc:
        return {"skipped": _printable(str(exc))}
    return {"graph": graph, "paths": paths, "warnings": engine.warnings, "assumed_breach_file": breach_file}


def _print_paths(found: dict[str, Any]) -> None:
    from pathtrace.paths import score

    if "skipped" in found:
        print(f"\nAttack paths: skipped ({found['skipped']})")
        return
    graph, paths = found["graph"], found["paths"]
    print(
        f"\nAttack paths: {len(paths)} found in a graph of {len(graph.nodes)} nodes, {len(graph.edges)} edges"
    )
    for path in paths[:10]:
        label = score.band(path.score).value + (", conditional" if path.conditional else "")
        cut = ", ".join(
            f"{c.type} {c.src} -> {c.dst}" + (f" [{c.key}]" if c.key else "") for c in path.best_cut
        )
        route = f"{path.entry} -> {path.target} ({len(path.edges)} hops)"
        print(f"  {path.score:5.1f} {label:<9} {path.path_id}  {route}")
        print(f"        fix: {_printable(cut) if cut else 'no edge on this path can be removed'}")
    if len(paths) > 10:
        print(f"  ... and {len(paths) - 10} more (use --format json for all)")
    for warning in found["warnings"]:
        print(f"  note: {_printable(warning)}")


def _scan(args: argparse.Namespace) -> int:
    """Run the posture checks and the attack-path analysis on a saved snapshot."""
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

    found = _attack_paths(snapshot, args)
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
        if "skipped" in found:
            document["attack_paths"] = {"skipped": found["skipped"]}
        else:
            document["attack_paths"] = {
                "warnings": found["warnings"],
                "paths": [
                    p.model_dump(mode="json", exclude={"edges"})
                    | {"route": [[e.type, e.key, e.dst] for e in p.edges]}
                    for p in found["paths"]
                ],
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
    _print_paths(found)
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


DEFAULT_COMPILED_RULES = "infra/response/detections.json"


def _read_events(paths: list[str]) -> list[Any]:
    """Read CloudTrail or EventBridge records from JSON files (one document, a list, or one per line)."""
    from pathtrace.normalise import to_events

    events: list[Any] = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        try:
            documents = [json.loads(text)]
        except json.JSONDecodeError:
            documents = [json.loads(line) for line in text.splitlines() if line.strip()]
        for document in documents:
            events += to_events(document)
    return events


def _detect(args: argparse.Namespace) -> int:
    """Run the detection rules over saved events and print the alerts."""
    from pydantic import ValidationError

    from pathtrace.detect.context import Context
    from pathtrace.detect.offline import OfflineEngine
    from pathtrace.detect.rules import load_rules
    from pathtrace.normalise import NormaliseError

    try:
        rules = load_rules(Path(args.rules) if args.rules else None)
        context = Context()
        if args.context:
            with open(args.context, encoding="utf-8") as handle:
                context = Context.from_dict(json.load(handle))
        events = _read_events(args.events)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    detection = OfflineEngine(rules, context, prefilter=not args.no_prefilter).run(events)
    if args.format == "json":
        document = {
            "events": len(events),
            "alerts": [a.model_dump(mode="json") for a in detection.alerts],
            "skipped": [{"rule_id": s.rule_id, "reason": s.reason} for s in detection.skipped],
        }
        print(json.dumps(document, indent=2))
        return 0
    print(f"{len(events)} events, {len(rules)} rules, {len(detection.alerts)} alerts")
    for alert in detection.alerts:
        who = alert.actor.arn or alert.actor.access_key or alert.actor.type
        print(
            f"  {alert.severity.value:<8} {alert.rule_id}  {alert.attack_technique:<10} "
            f"{alert.time.isoformat()}  {_printable(str(who))}"
        )
    if detection.skipped:
        print("\nNot run (the context file lacks what these rules need):")
        for skip in detection.skipped:
            print(f"  {skip.rule_id}  {_printable(skip.reason)}")
    return 0


def _rules_compile(args: argparse.Namespace) -> int:
    """Write (or with --check, verify) the compiled rule file the AWS side reads (handoff H7)."""
    from pydantic import ValidationError

    from pathtrace.detect import compiler
    from pathtrace.detect.rules import load_rules

    try:
        rules = load_rules(Path(args.rules) if args.rules else None)
    except (OSError, ValueError, ValidationError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    if args.check:
        if compiler.is_current(rules, args.out):
            print(f"{args.out} is up to date ({len(rules)} rules)")
            return 0
        print(f"pathtrace: {args.out} is out of date; run `pathtrace rules compile`", file=sys.stderr)
        return 1
    compiler.write(rules, args.out)
    print(f"Wrote {len(rules)} rules to {args.out}")
    return 0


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
    scan.add_argument(
        "--assumed-breach",
        metavar="FILE",
        help=f"identities to start from as if leaked (default: {DEFAULT_BREACH_FILE})",
    )
    scan.add_argument(
        "--no-paths", action="store_true", help="posture checks only: skip the graph and attack paths"
    )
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
    detect = commands.add_parser(
        "detect", help="run the detection rules over saved CloudTrail events (offline)"
    )
    detect.add_argument(
        "--events", nargs="+", required=True, metavar="FILE", help="CloudTrail or EventBridge JSON files"
    )
    detect.add_argument(
        "--context", metavar="FILE", help="account facts the rules need (privileged roles, instance IPs, ...)"
    )
    detect.add_argument("--rules", metavar="DIR", help="rule files (default: rules/detections)")
    detect.add_argument("--format", choices=("text", "json"), default="text")
    detect.add_argument(
        "--no-prefilter",
        action="store_true",
        help="skip the EventBridge pattern and run only the predicates",
    )
    detect.set_defaults(handler=_detect)

    rules = commands.add_parser("rules", help="work with the detection rule files")
    rules_commands = rules.add_subparsers(dest="rules_command", metavar="<subcommand>", required=True)
    compile_ = rules_commands.add_parser(
        "compile", help=f"compile the rules for AWS (default output: {DEFAULT_COMPILED_RULES})"
    )
    compile_.add_argument("--rules", metavar="DIR", help="rule files (default: rules/detections)")
    compile_.add_argument("--out", default=DEFAULT_COMPILED_RULES, metavar="FILE")
    compile_.add_argument(
        "--check", action="store_true", help="exit 1 if the output file is not what the rules compile to"
    )
    compile_.set_defaults(handler=_rules_compile)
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
