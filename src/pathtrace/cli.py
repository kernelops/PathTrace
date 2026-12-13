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
