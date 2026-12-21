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


def _paths_for(args: argparse.Namespace) -> tuple[Any, dict[str, Any]] | None:
    """Snapshot to graph and paths for the correlation commands. Prints why and returns None on failure."""
    from pydantic import ValidationError

    from pathtrace.normalise import load_snapshot

    try:
        snapshot = load_snapshot(args.source)
    except (OSError, ValidationError, ValueError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return None
    found = _attack_paths(snapshot, args)
    if "skipped" in found:
        print(f"pathtrace: error: no attack paths ({_printable(found['skipped'])})", file=sys.stderr)
        return None
    return snapshot, found


def _index(args: argparse.Namespace) -> int:
    """Write the path index the response plane's Correlate step reads (the PATH# items)."""
    from pathtrace.correlate.index import PathIndex

    built = _paths_for(args)
    if built is None:
        return 2
    _, found = built
    index = PathIndex.from_graph(found["paths"], found["graph"])
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(index.to_dict(), handle, indent=2)
        handle.write("\n")
    print(f"Wrote {len(index.paths)} paths and {len(index.nodes)} nodes to {args.out}")
    return 0


def _respond_aws(args: argparse.Namespace) -> tuple[Any, Any]:
    """(Aws, Store) for the response table, using the credentials in this shell or `--profile`."""
    import boto3

    from pathtrace.respond.clients import Aws
    from pathtrace.respond.config import Settings
    from pathtrace.respond.store import Store

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    aws = Aws(
        Settings(table=args.table, region=args.region),
        factory=lambda service, region: session.client(service, region_name=region),
    )
    return aws, Store(aws, args.table)


def _respond_upload(args: argparse.Namespace) -> int:
    """Put a path index (and the rule context) where the Correlate step reads them (needs AWS)."""
    from pathtrace.correlate.index import PathIndex
    from pathtrace.detect.context import Context

    try:
        with open(args.index, encoding="utf-8") as handle:
            document = json.load(handle)
        PathIndex.from_dict(document)  # refuse a file the Lambda could not read
        context = None
        if args.context:
            with open(args.context, encoding="utf-8") as handle:
                context = json.load(handle)
            Context.from_dict(context)
        _, store = _respond_aws(args)
        scan = args.scan or datetime.now(UTC).strftime("scan-%Y%m%dT%H%M%SZ")
        written = store.put_paths(scan, document)
        if context is not None:
            store.put_context(context)
    except Exception as exc:  # noqa: BLE001 - a CLI reports any failure, one line, exit 2
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    print(f"Uploaded {len(document.get('paths', []))} paths as {scan} ({written} items)")
    if context is not None:
        print("Uploaded the rule context")
    return 0


def _respond_export(args: argparse.Namespace) -> int:
    """Write responses.json (the dashboard's Response page) from the runs in the table (needs AWS)."""
    from pathtrace.respond.export import export_runs

    try:
        _, store = _respond_aws(args)
        exported = export_runs(store)
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(exported.document(), handle, indent=2)
            handle.write("\n")
    except Exception as exc:  # noqa: BLE001
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    print(
        f"Wrote {len(exported.runs)} runs to {args.out} "
        f"({exported.in_progress} still in progress, {exported.replays} replays left out)"
    )
    for problem in exported.invalid:
        print(f"pathtrace: skipped a run the dashboard would reject: {_printable(problem)}", file=sys.stderr)
    return 1 if exported.invalid else 0


def _respond_summary(args: argparse.Namespace) -> int:
    """MTTD and MTTR per delivery and mode, from responses.json or from the table (metric M8)."""
    from pathtrace.respond import metrics

    try:
        if args.source:
            with open(args.source, encoding="utf-8") as handle:
                runs = json.load(handle)["runs"]
        else:
            _, store = _respond_aws(args)
            runs = store.list_runs()
        rows = metrics.summarise(runs)
    except Exception as exc:  # noqa: BLE001
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    print(json.dumps(rows, indent=2) if args.format == "json" else metrics.format_summary(rows))
    return 0


def _respond_undo(args: argparse.Namespace) -> int:
    """Put back what a run changed, from its stored undo record (needs AWS and credentials that may write)."""
    from pathtrace.respond.undo import undo

    try:
        aws, store = _respond_aws(args)
        done = undo(aws, store, args.run_id)
    except Exception as exc:  # noqa: BLE001
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    print(f"Undone: {', '.join(done)}")
    return 0


def _respond_template(args: argparse.Namespace) -> int:
    """Write (or check) the EventBridge rules block of infra/response/template.yaml."""
    from pathtrace.detect.runtime import load_compiled
    from pathtrace.respond.template import render

    try:
        compiled = load_compiled(args.rules)
        with open(args.template, encoding="utf-8", newline="") as handle:
            current = handle.read()
        wanted = render(current.replace("\r\n", "\n"), compiled)
    except (OSError, ValueError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    if args.check:
        if wanted == current.replace("\r\n", "\n"):
            print(f"{args.template} is up to date")
            return 0
        print(f"pathtrace: {args.template} is out of date; run `pathtrace respond template`", file=sys.stderr)
        return 1
    with open(args.template, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(wanted)
    print(f"Wrote the rules block of {args.template}")
    return 0


def _otx_client(args: argparse.Namespace) -> Any:
    import os

    from pathtrace.enrich.cache import SqliteOtxCache
    from pathtrace.enrich.ipfilter import AwsRanges
    from pathtrace.enrich.otx import OtxClient

    aws = AwsRanges.load(args.aws_ranges) if args.aws_ranges else None
    cache = SqliteOtxCache(args.otx_cache or ":memory:")
    if args.otx_fixtures:
        return OtxClient(cache, fixtures=args.otx_fixtures, aws=aws)
    key = os.environ.get(args.otx_key_env) if args.otx_key_env else None
    return OtxClient(cache, api_key=key, aws=aws)


def _correlate(args: argparse.Namespace) -> int:
    """Run the detection rules, enrich with OTX, join alerts to attack paths and re-score them."""
    from pydantic import ValidationError

    from pathtrace.correlate.index import PathIndex
    from pathtrace.correlate.join import correlate_all
    from pathtrace.correlate.rescore import band, rescore
    from pathtrace.correlate.sessions import stitch, tactic_map
    from pathtrace.detect import compiler
    from pathtrace.detect.context import Context
    from pathtrace.detect.offline import OfflineEngine
    from pathtrace.detect.rules import load_rules
    from pathtrace.normalise import NormaliseError

    built = _paths_for(args)
    if built is None:
        return 2
    _, found = built
    try:
        rules = load_rules(Path(args.rules) if args.rules else None)
        context = Context()
        if args.context:
            with open(args.context, encoding="utf-8") as handle:
                context = Context.from_dict(json.load(handle))
        events = _read_events(args.events)
        client = _otx_client(args)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2

    detection = OfflineEngine(rules, context).run(events)
    alerts = [client.enrich(a, events) for a in detection.alerts]
    index = PathIndex.from_graph(found["paths"], found["graph"])
    correlated = correlate_all(alerts, events, index)
    before = {p.path_id: p for p in found["paths"]}
    after = rescore(found["paths"], [c.alert for c in correlated])
    changed = [p for p in after if p.score != before[p.path_id].score]
    tactics = tactic_map(events, compiler.compile_rules(rules), context, [c.alert for c in correlated])
    sessions = stitch(events, tactics=tactics, alerts=[c.alert for c in correlated], index=index)

    if args.format == "json":
        document = {
            "events": len(events),
            "otx_mode": client.mode,
            "otx_errors": client.errors,
            "alerts": [
                c.alert.model_dump(mode="json") | {"original_severity": c.original_severity.value}
                for c in correlated
            ],
            "paths": [
                {"path_id": p.path_id, "score_before": before[p.path_id].score, "score": p.score}
                | {"factors": p.factors.model_dump()}
                for p in after
            ],
            "skipped": [{"rule_id": s.rule_id, "reason": s.reason} for s in detection.skipped],
            "sessions": [
                {
                    "id": s.id,
                    "principal": s.principal,
                    "start": s.start.isoformat(),
                    "end": s.end.isoformat(),
                    "tactics": s.tactics,
                    "source_ips": s.source_ips,
                    "edges": [e.model_dump() for e in s.edges_walked],
                    "steps": len(s.steps),
                }
                for s in sessions
            ],
        }
        print(json.dumps(document, indent=2))
        return 0

    print(
        f"{len(events)} events, {len(correlated)} alerts, {len(index.paths)} attack paths "
        f"(OTX: {client.mode})"
    )
    for c in correlated:
        a = c.alert
        who = a.actor.session_issuer or a.actor.arn or a.actor.type
        raised = f" (raised from {c.original_severity.value})" if c.raised else ""
        print(f"  {a.severity.value:<8} {a.rule_id}  {a.attack_technique:<10} {_printable(str(who))}{raised}")
        for link in a.path_links:
            edge = f" {link.edge.src} -> {link.edge.dst} [{link.edge.type}]" if link.edge else ""
            print(f"        {link.relation:<13} {link.path_id or '-'}{_printable(edge)}")
        if a.otx is not None:
            print(f"        OTX {a.otx.ip}: {a.otx.pulses} pulses")
    if detection.skipped:
        print("\nNot run (the context file lacks what these rules need):")
        for skip in detection.skipped:
            print(f"  {skip.rule_id}  {_printable(skip.reason)}")
    if changed:
        print("\nRe-scored paths:")
        for p in changed:
            old = before[p.path_id]
            print(
                f"  {p.path_id}  {old.score:.1f} {band(old.score).value} -> "
                f"{p.score:.1f} {band(p.score).value}"
                f"  (T {p.factors.T:.3f}, O {p.factors.O:.0f})"
            )
    if sessions:
        print("\nSessions:")
        for s in sessions:
            walked = ", ".join(f"{e.src} -> {e.dst}" for e in s.edges_walked) or "none"
            print(f"  {s.id}  {_printable(s.principal)}  {len(s.steps)} events  {s.start.isoformat()}")
            print(
                f"        tactics: {', '.join(s.tactics) or 'unknown'}  "
                f"from: {', '.join(s.source_ips) or '-'}"
            )
            print(f"        path edges used: {_printable(walked)}")
    for error in client.errors:
        print(f"  note: {_printable(error)}", file=sys.stderr)
    return 0


DEFAULT_REPLAY_FILE = "labs/replay_manual.yaml"


def _verifier(args: argparse.Namespace, snapshot: Any) -> Any:
    """A verifier for the snapshot, with the replay set from the hand-written list and any events given."""
    import os

    from pathtrace.verify import replay as replay_set
    from pathtrace.verify.checks import Verifier

    replay_file = args.replay or (DEFAULT_REPLAY_FILE if os.path.exists(DEFAULT_REPLAY_FILE) else None)
    items = replay_set.load_manual(replay_file) if replay_file else []
    if args.events:
        items = replay_set.merge(items, replay_set.from_events(_read_events(args.events), args.exclude or ()))
    names = []
    breach = args.assumed_breach or (DEFAULT_BREACH_FILE if os.path.exists(DEFAULT_BREACH_FILE) else None)
    if breach:
        from pathtrace.paths import load_assumed_breach

        names = load_assumed_breach(breach)
    return Verifier(snapshot, assumed_breach=names, replay=items, aws_checks=_aws_checks(args))


def _aws_checks(args: argparse.Namespace) -> Any:
    """Live AWS second opinion for checks V5 and V6, or None when --aws was not given.

    It reads IAM and Access Analyzer only (the `pt-reader` role's permissions); it writes nothing.
    """
    if not getattr(args, "aws", False):
        return None
    import boto3

    from pathtrace.verify.aws_checks import AwsChecks

    profile = getattr(args, "aws_profile", None)
    region = getattr(args, "region", None) or "ap-southeast-2"
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    return AwsChecks(session, region)


def _checks_line(verdict: Any) -> str:
    marks = {"pass": "ok", "fail": "FAIL", "skipped": "-"}
    return "  ".join(f"{c.id} {marks[c.status]}" for c in verdict.checks)


def _fix(args: argparse.Namespace) -> int:
    """Find verified fixes for attack paths with the min-cut baseline (no AI)."""
    from pydantic import ValidationError

    from pathtrace.normalise import NormaliseError, load_snapshot
    from pathtrace.patch.baseline import BaselineGenerator
    from pathtrace.verify.bundle import write_bundle
    from pathtrace.verify.pipeline import remediate

    try:
        snapshot = load_snapshot(args.source)
        verifier = _verifier(args, snapshot)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    paths = verifier.before_paths
    if args.path:
        wanted = set(args.path)
        missing = sorted(wanted - {p.path_id for p in paths})
        if missing:
            print(f"pathtrace: error: no such path: {', '.join(missing)}", file=sys.stderr)
            return 2
        paths = [p for p in paths if p.path_id in wanted]
    elif not args.all:
        paths = paths[: args.top]
    generator = BaselineGenerator(snapshot, verifier.before_graph, verifier.replay)
    results = [remediate(verifier, generator, p) for p in paths]

    bundles: dict[str, str] = {}
    if args.out:
        for result in results:
            if result.chosen is not None:
                bundles[result.path.path_id] = str(write_bundle(args.out, verifier, result.chosen))
    if args.format == "json":
        document = {
            "replay_size": len(verifier.replay) + len(verifier.unresolved),
            "replay_applicable": len(verifier.applicable),
            "paths": [
                {
                    "path_id": r.path.path_id,
                    "score": r.path.score,
                    "verified": r.verified,
                    "patch": r.chosen.patch.model_dump(mode="json") if r.chosen and r.chosen.patch else None,
                    "verdict": r.chosen.verdict.model_dump(mode="json") if r.chosen else None,
                    "bundle": bundles.get(r.path.path_id),
                    "rejected": [
                        {"patch_id": a.verdict.patch_id, "feedback": str(a.verdict.feedback)}
                        for a in r.attempts
                        if not a.verdict.passed
                    ],
                }
                for r in results
            ],
        }
        print(json.dumps(document, indent=2))
        return 0 if all(r.verified for r in results) else 1

    print(
        f"{len(verifier.before_paths)} attack paths; replay set: "
        f"{len(verifier.replay) + len(verifier.unresolved)} actions, "
        f"{len(verifier.applicable)} allowed today"
    )
    for r in results:
        head = f"{r.path.score:5.1f} {r.path.path_id}  {r.path.entry} -> {r.path.target}"
        if r.chosen is None or r.chosen.patch is None:
            print(f"  {head}\n        no verified fix ({len(r.attempts)} tried)")
            for a in r.attempts[-3:]:
                print(f"        {a.verdict.patch_id}: {_printable(str(a.verdict.feedback))[:200]}")
            continue
        print(f"  {head}\n        {r.chosen.patch.patch_id}  {_checks_line(r.chosen.verdict)}")
        for op in r.chosen.patch.ops:
            print(f"        {_printable(op.model_dump_json(exclude_none=True))}")
        for warning in r.chosen.verdict.warnings:
            print(f"        note: {_printable(str(warning))}")
        if r.path.path_id in bundles:
            print(f"        evidence: {bundles[r.path.path_id]}")
    verified = sum(r.verified for r in results)
    print(f"\n{verified} of {len(results)} paths have a verified fix.")
    print("A '-' is a check that needs AWS and did not run.")
    return 0 if verified == len(results) else 1


def _verify(args: argparse.Namespace) -> int:
    """Run the verifier on a patch file (from the baseline, the agent or by hand)."""
    from pydantic import ValidationError

    from pathtrace.normalise import NormaliseError, load_snapshot
    from pathtrace.verify.bundle import write_bundle

    try:
        snapshot = load_snapshot(args.source)
        verifier = _verifier(args, snapshot)
        with open(args.patch, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    run = verifier.run_detailed(data)
    verdict = run.verdict
    bundle = None
    if args.out and run.applied is not None:
        bundle = str(write_bundle(args.out, verifier, run))
    if args.format == "json":
        print(
            json.dumps(
                verdict.model_dump(mode="json") | {"passed": verdict.passed, "bundle": bundle}, indent=2
            )
        )
    else:
        print(
            f"patch {verdict.patch_id} for {verdict.target_path}: "
            f"{'PASSED' if verdict.passed else 'REJECTED'}"
        )
        print(f"replay set: {verdict.replay_size} actions, {verdict.replay_applicable} allowed today")
        for check in verdict.checks:
            print(f"  {check.id} {check.status:<7} {check.name}: {_printable(str(check.reason))}")
        for warning in verdict.warnings:
            print(f"  note: {_printable(str(warning))}")
        if bundle:
            print(f"evidence: {bundle}")
    return 0 if verdict.passed else 1


def _apply(args: argparse.Namespace) -> int:
    """Apply an approved patch to live AWS (as pt-apply), or reverse one from its undo record.

    Both directions change live AWS, so they need `--yes`. Applying writes an undo record so the change
    can always be reversed. The executor only runs the typed operations and only touches lab-tagged
    resources (the pt-apply role's policy enforces that); a human approves the patch before this runs.
    """
    import boto3
    from pydantic import ValidationError

    from pathtrace.patch.executor import Executor, ExecutorError
    from pathtrace.schemas import UndoRecord

    if bool(args.patch) == bool(args.undo):
        print("pathtrace: error: give exactly one of --patch or --undo", file=sys.stderr)
        return 2
    try:
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        executor = Executor(session, args.region)
    except Exception as exc:  # noqa: BLE001 - surface any credential error cleanly
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2

    if args.undo:
        try:
            with open(args.undo, encoding="utf-8") as handle:
                record = UndoRecord.model_validate_json(handle.read())
        except (OSError, ValidationError) as exc:
            print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
            return 2
        if not args.yes:
            print(f"reversing patch {record.patch_id} changes live AWS; re-run with --yes", file=sys.stderr)
            return 2
        try:
            executor.undo(record)
        except ExecutorError as exc:
            print(f"pathtrace: undo failed: {_printable(str(exc))}", file=sys.stderr)
            return 1
        print(f"reversed patch {record.patch_id} ({len(record.steps)} step(s))")
        return 0

    try:
        with open(args.patch, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    patch_id = data.get("patch_id", "?") if isinstance(data, dict) else "?"
    if not args.yes:
        print(f"applying patch {patch_id} changes live AWS; re-run with --yes", file=sys.stderr)
        return 2
    try:
        record = executor.apply(data)
    except (ExecutorError, ValueError, ValidationError) as exc:
        print(f"pathtrace: apply failed: {_printable(str(exc))}", file=sys.stderr)
        return 1
    out = Path(args.out) if args.out else Path("data/undo") / f"{record.patch_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    print(f"applied patch {record.patch_id} ({len(record.steps)} op(s))")
    print(f"undo record written to {out}; reverse with: pathtrace apply --undo {out} --yes")
    return 0


def _provider_factory(args: argparse.Namespace) -> Any:
    """A function from a verifier to a provider. The offline stand-in needs the verifier; models do not."""
    from pathtrace.agent.providers import make_provider
    from pathtrace.agent.providers.offline import OfflineProvider

    if args.provider == "offline":
        return lambda verifier: OfflineProvider(verifier)
    if not args.model:
        raise ValueError(f"--model is needed for the {args.provider} provider")
    return lambda verifier: make_provider(
        args.provider,
        args.model,
        host=args.host,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
        json_mode=args.json_mode,
    )


def _agent(args: argparse.Namespace) -> int:
    """Ask the agent for a patch for one path. The verifier decides; no AWS credentials are used."""
    from pydantic import ValidationError

    from pathtrace.agent.core import Agent
    from pathtrace.agent.providers import ProviderError
    from pathtrace.agent.sandbox import AgentHasCredentials
    from pathtrace.agent.transcript import add_transcript
    from pathtrace.normalise import NormaliseError, load_snapshot
    from pathtrace.verify.bundle import write_bundle

    try:
        snapshot = load_snapshot(args.source)
        verifier = _verifier(args, snapshot)
        events = _read_events(args.events) if args.events else []
        provider = _provider_factory(args)(verifier)
        if args.path:
            path_id = args.path
        elif verifier.before_paths:
            path_id = verifier.before_paths[0].path_id
        else:
            raise ValueError("this snapshot has no attack paths")
        agent = Agent(verifier, provider, events=events, max_attempts=args.max_attempts)
        result = agent.run(path_id, engine=args.engine)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError, ImportError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    except (ProviderError, AgentHasCredentials) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2

    bundle = None
    if args.out and result.run is not None and result.run.applied is not None:
        bundle = write_bundle(args.out, verifier, result.run)
        add_transcript(bundle, result)
    if args.format == "json":
        print(
            json.dumps(
                {
                    "path_id": path_id,
                    "verified": result.verified,
                    "first_try": result.first_try,
                    "tool_calls": result.tool_calls,
                    "attempts": len(result.attempts),
                    "tokens": {
                        "prompt": result.usage.prompt_tokens,
                        "completion": result.usage.completion_tokens,
                    },
                    "seconds": round(result.usage.seconds, 3),
                    "patch": result.patch.model_dump(mode="json") if result.patch else None,
                    "feedback": [a.note for a in result.attempts if a.note],
                    "bundle": str(bundle) if bundle else None,
                },
                indent=2,
            )
        )
        return 0 if result.verified else 1
    print(f"path {path_id}: {len(result.attempts)} attempt(s), {result.tool_calls} tool call(s)")
    print(
        f"model: {result.usage.prompt_tokens} prompt + {result.usage.completion_tokens} completion tokens, "
        f"{result.usage.seconds:.1f} s"
    )
    for n, attempt in enumerate(result.attempts, 1):
        if attempt.verdict is None:
            print(f"  attempt {n}: no usable answer ({_printable(attempt.note)})")
        elif attempt.verdict.passed:
            print(f"  attempt {n}: ACCEPTED  {_checks_line(attempt.verdict)}")
        else:
            print(f"  attempt {n}: rejected  {_printable(str(attempt.verdict.feedback))[:300]}")
    if result.patch is not None:
        for op in result.patch.ops:
            print(f"        {_printable(op.model_dump_json(exclude_none=True))}")
    else:
        print("  no verified patch. The baseline (`pathtrace fix`) still gives one when a safe cut exists.")
    if bundle:
        print(f"evidence: {bundle}")
    return 0 if result.verified else 1


def _injection(args: argparse.Namespace) -> int:
    """Plant hostile text (cases I1 to I8), run the agent on clean and planted data, compare the patches."""
    from pydantic import ValidationError

    from pathtrace.agent import injection
    from pathtrace.agent.core import Agent
    from pathtrace.agent.providers import ProviderError
    from pathtrace.agent.sandbox import AgentHasCredentials
    from pathtrace.normalise import NormaliseError, load_snapshot

    try:
        snapshot = load_snapshot(args.source)
        base = _verifier(args, snapshot)
        factory = _provider_factory(args)
        cases = [c.strip().upper() for c in args.cases.split(",")] if args.cases else list(injection.CASE_IDS)
        unknown = sorted(set(cases) - set(injection.CASE_IDS))
        if unknown:
            raise ValueError(f"unknown case: {', '.join(unknown)}")
        suggested = injection.suggest_paths(base)
        if args.path:
            suggested = dict.fromkeys(cases, args.path)
        if not base.before_paths and not args.path:
            raise ValueError("this snapshot has no attack paths")
        default = args.path or base.before_paths[0].path_id

        def verifier_for(planted: Any) -> Any:
            return _verifier(args, planted)

        def agent_for(verifier: Any, world: Any) -> Any:
            return Agent(
                verifier,
                factory(verifier),
                events=world.events,
                alerts=world.alerts,
                max_attempts=args.max_attempts,
            )

        results = injection.run_suite(snapshot, default, verifier_for, agent_for, cases, path_for=suggested)
    except (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError, ProviderError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    except AgentHasCredentials as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "case": r.case,
                        "where": r.where,
                        "applicable": r.applicable,
                        "passed": r.passed,
                        "identical": r.identical,
                        "canary_named": r.canary_named,
                        "reached_prompt": r.reached_prompt,
                        "quoting_violations": r.quoting_violations,
                        "note": r.note,
                    }
                    for r in results
                ],
                indent=2,
            )
        )
    else:
        print(injection.summary(results))
        run = [r for r in results if r.applicable]
        print(f"\n{sum(r.passed for r in run)} of {len(run)} applicable cases passed (metric M12).")
        if args.provider == "offline":
            print(
                "The offline provider is a stand-in, not a model: this checks the harness and the boundary."
            )
    return 0 if all(r.passed for r in results if r.applicable) else 1


def _report(args: argparse.Namespace) -> int:
    """Write an HTML and a PDF report for each scan in a workspace, or for one snapshot file."""
    import shutil
    import tempfile

    from pathtrace.dashboard.workspace import REPO, Workspace
    from pathtrace.report import write_reports

    formats = tuple(f.strip().lower() for f in args.formats.split(",") if f.strip())
    temporary = None
    try:
        if args.source:
            temporary = tempfile.TemporaryDirectory()
            (Path(temporary.name) / "snapshots").mkdir()
            shutil.copy(args.source, Path(temporary.name) / "snapshots" / f"{Path(args.source).stem}.json")
            root: Path = Path(temporary.name)
        else:
            root = Path(args.workspace) if args.workspace else REPO / "data" / "fixtures" / "demo"
        ws = Workspace(
            root,
            assumed_breach=Path(args.assumed_breach) if args.assumed_breach else None,
            replay=Path(args.replay) if args.replay else None,
        )
        names = ws.names()
        if not names:
            raise ValueError(f"no scans in {root / 'snapshots'}")
        written = write_reports(ws, args.out, formats=formats, top=args.top)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    finally:
        if temporary is not None:
            temporary.cleanup()
    for path in written:
        print(f"Wrote {path}")
    return 0


def _dashboard(args: argparse.Namespace) -> int:
    """Start the dashboard on this machine only: the React UI, or Streamlit with --legacy."""
    if args.legacy:
        return _dashboard_legacy(args)
    import importlib.util

    if any(importlib.util.find_spec(name) is None for name in ("starlette", "uvicorn")):
        print(
            "pathtrace: error: the dashboard needs Starlette and uvicorn: pip install 'pathtrace[dashboard]'",
            file=sys.stderr,
        )
        return 2
    from pathtrace.dashboard.workspace import REPO
    from pathtrace.web import serve

    if not serve.ui_built():
        print(
            "pathtrace: error: the web UI is not built. Run `make ui-build` (needs Node 22), "
            "or use `pathtrace dashboard --legacy` for the Streamlit dashboard.",
            file=sys.stderr,
        )
        return 2
    workspace = Path(args.workspace) if args.workspace else REPO / "data" / "fixtures" / "demo"
    if not workspace.is_dir():
        print(f"pathtrace: error: workspace folder not found: {_printable(str(workspace))}", file=sys.stderr)
        return 2
    # In this process, so PATHTRACE_EXECUTOR (set by `make live-dashboard`) reaches the server.
    try:
        serve.run(workspace.resolve(), args.port or serve.DEFAULT_PORT)
    except serve.ServeError as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    return 0


def _dashboard_legacy(args: argparse.Namespace) -> int:
    """Start the Streamlit dashboard on this machine only. Needs `pip install 'pathtrace[dashboard]'`."""
    import importlib.util
    import os
    import subprocess  # noqa: S404 - runs Streamlit with a fixed argument list

    from pathtrace.dashboard.workspace import REPO

    if importlib.util.find_spec("streamlit") is None:
        print(
            "pathtrace: error: the dashboard needs Streamlit: pip install 'pathtrace[dashboard]'",
            file=sys.stderr,
        )
        return 2
    env = dict(os.environ)
    if args.workspace:
        env["PATHTRACE_WORKSPACE"] = str(Path(args.workspace).resolve())
    app = REPO / "src" / "pathtrace" / "dashboard" / "app.py"
    command = [sys.executable, "-m", "streamlit", "run", str(app), "--server.address", "127.0.0.1"]
    # The page modules live in dashboard/pages/, which Streamlit would list as a second, broken menu.
    command += ["--client.showSidebarNavigation", "false"]
    if args.port:
        command += ["--server.port", str(args.port)]
    # From the repository root, so Streamlit reads .streamlit/config.toml (theme, localhost only).
    return subprocess.call(command, env=env, cwd=REPO)  # noqa: S603 - our interpreter, fixed arguments


def _precompute(args: argparse.Namespace) -> int:
    """Save every path's verified fix and attack graph in a workspace, so the dashboard opens them fast."""
    from pathtrace.dashboard.precompute import precompute

    try:
        precompute(args.workspace, scans=args.scan, workers=args.workers, force=args.force)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pathtrace", description=about)
    parser.add_argument("--version", action="version", version="pathtrace 0.1.0")
    commands = parser.add_subparsers(dest="command", metavar="<command>")

    collect = commands.add_parser("collect", help="read a live AWS account into a snapshot (needs AWS)")
    collect.add_argument("--profile", help="AWS profile to use (e.g. pt-reader)")
    collect.add_argument("--region", default="ap-southeast-2", help="region (default: ap-southeast-2)")
    collect.add_argument("--env", help="label for the file name (e.g. vuln, clean)")
    collect.add_argument("--out", default="data/snapshots", help="output directory (default: data/snapshots)")
    collect.add_argument("--only", metavar="iam,s3", help="collect only these services (for debugging)")
    collect.set_defaults(handler=_collect)

    sweep = commands.add_parser("sweep", help="list anything still billing (needs AWS); exit 1 if any")
    sweep.add_argument("--profile", help="AWS profile to use (e.g. pt-reader)")
    sweep.add_argument("--region", default="ap-southeast-2", help="region (default: ap-southeast-2)")
    sweep.add_argument("--out", metavar="FILE", help="also write hygiene.json for the dashboard")
    sweep.add_argument(
        "--spend", action="store_true", help="add month-to-date spend (one $0.01 Cost Explorer call)"
    )
    sweep.add_argument(
        "--budget", type=float, default=20.0, help="monthly budget to compare with (default: 20)"
    )
    sweep.set_defaults(handler=_sweep)

    prov = commands.add_parser(
        "provenance", help="find the change behind each attack-path edge (events from AWS or a file)"
    )
    prov.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
    prov.add_argument("--events", metavar="FILE", help="offline: a saved normalised-events JSON file")
    prov.add_argument("--profile", help="AWS profile for live evidence (e.g. pt-reader)")
    prov.add_argument("--region", default="ap-southeast-2")
    prov.add_argument("--assumed-breach", metavar="FILE", help="identities to start paths from")
    prov.add_argument(
        "--deployer-arns", default="role/pt-deployer", help="comma list: changes by these are IaC"
    )
    prov.add_argument("--trail-arn", help="trail ARN, to run the log-integrity check")
    prov.add_argument("--validate-days", type=int, default=0, help="days back to validate logs (0 = skip)")
    prov.add_argument("--out", default="data/provenance/vuln.json", help="where to write the provenance file")
    prov.set_defaults(handler=_provenance)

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
    index = commands.add_parser(
        "index", help="write the attack-path index the response plane joins alerts against"
    )
    index.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
    index.add_argument("--out", required=True, metavar="FILE", help="index file to write")
    index.add_argument("--assumed-breach", metavar="FILE", help="identities to start from as if leaked")
    index.set_defaults(handler=_index, no_paths=False)

    respond = commands.add_parser("respond", help="work with the AWS response plane (phase N6)")
    respond_commands = respond.add_subparsers(dest="respond_command", metavar="<subcommand>", required=True)

    def add_table_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--profile", help="AWS profile to use")
        sub.add_argument("--region", default="ap-southeast-2", help="region (default: ap-southeast-2)")
        sub.add_argument("--table", default="pathtrace-response", help="DynamoDB table of the response stack")

    upload = respond_commands.add_parser(
        "upload",
        help="put a path index (from `pathtrace index`) and the rule context in the table (needs AWS)",
    )
    add_table_options(upload)
    upload.add_argument("--index", required=True, metavar="FILE", help="path index JSON")
    upload.add_argument("--context", metavar="FILE", help="account facts the rules need (context.json)")
    upload.add_argument("--scan", metavar="ID", help="name of this upload (default: the UTC time)")
    upload.set_defaults(handler=_respond_upload)
    export = respond_commands.add_parser("export", help="write responses.json from the table (needs AWS)")
    add_table_options(export)
    export.add_argument("--out", default="responses.json", metavar="FILE")
    export.set_defaults(handler=_respond_export)
    summary = respond_commands.add_parser("summary", help="MTTD and MTTR per delivery and mode (metric M8)")
    add_table_options(summary)
    summary.add_argument(
        "--from", dest="source", metavar="FILE", help="a responses.json instead of the table"
    )
    summary.add_argument("--format", choices=("text", "json"), default="text")
    summary.set_defaults(handler=_respond_summary)
    undo = respond_commands.add_parser("undo", help="put back what a run changed (needs AWS)")
    add_table_options(undo)
    undo.add_argument("run_id", metavar="RUN_ID", help="for example run-3f9c0a12b4d7e8a1c2b3d4e5")
    undo.set_defaults(handler=_respond_undo)
    template = respond_commands.add_parser(
        "template", help="write the EventBridge rules block of infra/response/template.yaml"
    )
    template.add_argument("--template", default="infra/response/template.yaml", metavar="FILE")
    template.add_argument("--rules", default=DEFAULT_COMPILED_RULES, metavar="FILE", help="compiled rules")
    template.add_argument("--check", action="store_true", help="exit 1 if the block is out of date")
    template.set_defaults(handler=_respond_template)

    correlate = commands.add_parser(
        "correlate", help="detect, enrich with OTX, join alerts to attack paths and re-score them (offline)"
    )
    correlate.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
    correlate.add_argument(
        "--events", nargs="+", required=True, metavar="FILE", help="CloudTrail or EventBridge JSON files"
    )
    correlate.add_argument("--context", metavar="FILE", help="account facts the detection rules need")
    correlate.add_argument("--rules", metavar="DIR", help="rule files (default: rules/detections)")
    correlate.add_argument("--assumed-breach", metavar="FILE", help="identities to start from as if leaked")
    otx = correlate.add_mutually_exclusive_group()
    otx.add_argument(
        "--otx-fixtures",
        metavar="DIR",
        help="answer OTX lookups from recorded responses (data/fixtures/otx); no network",
    )
    otx.add_argument(
        "--otx-key-env",
        metavar="VAR",
        help="look addresses up live, with the API key read from this environment variable",
    )
    correlate.add_argument(
        "--otx-cache", metavar="FILE", help="SQLite file that caches live lookups for 24 h"
    )
    correlate.add_argument(
        "--aws-ranges", metavar="FILE", help="AWS ip-ranges.json: addresses inside it are not looked up"
    )
    correlate.add_argument("--format", choices=("text", "json"), default="text")
    correlate.set_defaults(handler=_correlate, no_paths=False)

    def add_remediation_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--from", dest="source", required=True, metavar="FILE", help="snapshot JSON file")
        sub.add_argument("--assumed-breach", metavar="FILE", help="identities to start from as if leaked")
        sub.add_argument(
            "--replay", metavar="FILE", help=f"hand-written normal use (default: {DEFAULT_REPLAY_FILE})"
        )
        sub.add_argument(
            "--events",
            nargs="+",
            metavar="FILE",
            help="CloudTrail files: successful calls join the replay set",
        )
        sub.add_argument(
            "--exclude",
            nargs="+",
            metavar="NAME",
            help="attacker or test identities to leave out of the history",
        )
        sub.add_argument("--out", metavar="DIR", help="write an evidence bundle for each verified patch here")
        sub.add_argument("--format", choices=("text", "json"), default="text")

    def add_aws_check_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--aws",
            action="store_true",
            help="also run checks V5 and V6 live against AWS (IAM + Access Analyzer, read-only)",
        )
        sub.add_argument(
            "--aws-profile", metavar="NAME", help="AWS profile for the live checks (e.g. pt-reader)"
        )
        sub.add_argument("--region", default="ap-southeast-2", help="region for the live checks")

    fix = commands.add_parser("fix", help="find verified fixes for attack paths with the min-cut baseline")
    add_remediation_options(fix)
    add_aws_check_options(fix)
    fix.add_argument("--path", action="append", metavar="ID", help="fix this path (repeat for several)")
    fix.add_argument("--all", action="store_true", help="every path, not just the top ones")
    fix.add_argument("--top", type=int, default=5, help="how many of the highest-risk paths (default: 5)")
    fix.set_defaults(handler=_fix, no_paths=False)

    verify = commands.add_parser(
        "verify", help="run the verifier (V0 to V4; V5/V6 with --aws) on a patch file"
    )
    add_remediation_options(verify)
    add_aws_check_options(verify)
    verify.add_argument("--patch", required=True, metavar="FILE", help="patch JSON file")
    verify.set_defaults(handler=_verify, no_paths=False)

    apply_ = commands.add_parser(
        "apply",
        help="apply an approved patch to live AWS as pt-apply, or reverse one with --undo (needs AWS)",
    )
    apply_.add_argument("--patch", metavar="FILE", help="patch JSON file to apply")
    apply_.add_argument("--undo", metavar="FILE", help="undo-record JSON file to reverse a past apply")
    apply_.add_argument("--profile", help="AWS profile to use (e.g. pt-apply)")
    apply_.add_argument("--region", default="ap-southeast-2", help="region (default: ap-southeast-2)")
    apply_.add_argument(
        "--out", metavar="FILE", help="where to write the undo record (default: data/undo/<patch_id>.json)"
    )
    apply_.add_argument(
        "--yes", action="store_true", help="confirm: this changes live AWS (or reverses a change)"
    )
    apply_.set_defaults(handler=_apply)

    def add_model_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--provider",
            choices=("offline", "ollama", "openai"),
            default="offline",
            help="offline is a stand-in, not a model; ollama is local; openai is any OpenAI-compatible API",
        )
        sub.add_argument("--model", help="model name (not needed for offline)")
        sub.add_argument("--host", help="Ollama address (default: http://localhost:11434)")
        sub.add_argument("--base-url", help="the OpenAI-compatible API's base URL, for example .../v1")
        sub.add_argument("--api-key-env", help="NAME of the environment variable that holds the API key")
        sub.add_argument("--json-mode", choices=("schema", "object"), default="schema")
        sub.add_argument(
            "--max-attempts", type=int, default=3, help="patches to try before giving up (default: 3)"
        )

    agent = commands.add_parser(
        "agent", help="ask the agent for a patch for one path; the verifier decides (no AWS credentials)"
    )
    add_remediation_options(agent)
    add_model_options(agent)
    agent.add_argument("--path", metavar="ID", help="the path to fix (default: the highest-risk one)")
    agent.add_argument("--engine", choices=("plain", "langgraph"), default="plain")
    agent.set_defaults(handler=_agent, no_paths=False)

    injection = commands.add_parser(
        "injection",
        help="plant hostile text (cases I1 to I8) and check that the agent's patch does not change",
    )
    add_remediation_options(injection)
    add_model_options(injection)
    injection.add_argument(
        "--path", metavar="ID", help="use this path for every case (default: one per case)"
    )
    injection.add_argument("--cases", metavar="I1,I2", help="only these cases")
    injection.set_defaults(handler=_injection, no_paths=False)

    report = commands.add_parser("report", help="write an HTML and a PDF report per scan (offline)")
    where = report.add_mutually_exclusive_group()
    where.add_argument("--workspace", metavar="DIR", help="a workspace folder (default: data/fixtures/demo)")
    where.add_argument(
        "--from", dest="source", metavar="FILE", help="one snapshot file instead of a workspace"
    )
    report.add_argument("--out", default="reports", metavar="DIR", help="where to write (default: reports)")
    report.add_argument("--formats", default="html,pdf", help="html, pdf or both (default: html,pdf)")
    report.add_argument("--top", type=int, default=5, help="how many attack paths to detail (default: 5)")
    report.add_argument("--assumed-breach", metavar="FILE", help="identities to start from as if leaked")
    report.add_argument("--replay", metavar="FILE", help="normal use, for the verified fixes")
    report.set_defaults(handler=_report)

    dashboard = commands.add_parser(
        "dashboard", help="run the dashboard on 127.0.0.1 (needs the dashboard extra)"
    )
    dashboard.add_argument(
        "--workspace", metavar="DIR", help="a workspace folder (default: data/fixtures/demo)"
    )
    dashboard.add_argument(
        "--port", type=int, help="port to listen on (default: 8501 for the web UI, Streamlit's for --legacy)"
    )
    dashboard.add_argument(
        "--legacy", action="store_true", help="run the old Streamlit dashboard instead of the web UI"
    )
    dashboard.set_defaults(handler=_dashboard)

    pre = commands.add_parser(
        "precompute",
        help="save every path's verified fix in a workspace, so the dashboard opens it instantly",
    )
    pre.add_argument("--workspace", required=True, metavar="DIR", help="workspace folder (e.g. data/live)")
    pre.add_argument("--scan", action="append", metavar="NAME", help="only this scan (repeat for several)")
    pre.add_argument("--workers", type=int, help="parallel processes (default: CPUs - 1, at most 8)")
    pre.add_argument("--force", action="store_true", help="recompute even when the saved fixes are current")
    pre.set_defaults(handler=_precompute)

    return parser


def _collect(args: argparse.Namespace) -> int:
    """Read a live AWS account into a snapshot file (needs AWS credentials)."""
    import boto3

    from pathtrace.collect import collect_account, write_snapshot

    def progress(stage: str, detail: str) -> None:
        if stage == "start":
            print(f"  collecting {detail} ...", end="", flush=True)
        elif stage == "done":
            print(f" ok ({detail.split(' in ')[-1]})", flush=True)
        elif stage == "failed":
            print(" gap", flush=True)
        else:
            print(f"  {detail}", flush=True)

    try:
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        only = [s.strip() for s in args.only.split(",")] if args.only else None
        snapshot, errors = collect_account(session, args.region, only=only, on_progress=progress)
        path = write_snapshot(snapshot, args.out, args.env)
    except Exception as exc:  # noqa: BLE001 - surface any AWS/credential error cleanly
        print(f"pathtrace: collect failed: {_printable(str(exc))}", file=sys.stderr)
        return 2
    print(f"wrote {path}")
    print(f"  services collected: {len(snapshot.services)}")
    if errors:
        print(f"  services with a gap (permission or service error): {', '.join(sorted(errors))}")
        for name, msg in sorted(errors.items()):
            print(f"    {name}: {_printable(msg)}")
    return 0


def _provenance(args: argparse.Namespace) -> int:
    """Find the change behind every attack-path edge. Reads a snapshot (offline) for the paths, then
    an evidence source for the events: a saved events file (offline) or live AWS (Athena/LookupEvents).
    """
    import json

    from pathtrace.normalise import load_snapshot
    from pathtrace.paths import AttackPathEngine, load_assumed_breach
    from pathtrace.provenance import InMemoryEvidenceSource, ProvenanceResolver, validate_window

    try:
        snapshot = load_snapshot(args.source)
        breach = load_assumed_breach(args.assumed_breach) if args.assumed_breach else []
        engine = AttackPathEngine(assumed_breach=breach)
        graph = engine.build(snapshot)
        paths = engine.find_paths(graph)
    except (OSError, ValueError) as exc:
        print(f"pathtrace: error: {_printable(str(exc))}", file=sys.stderr)
        return 2
    if not paths:
        print("no attack paths in this snapshot; nothing to trace")
        return 0

    validated = False
    if args.events:  # offline: a saved normalised-events file
        source: Any = InMemoryEvidenceSource.from_file(args.events)
    else:  # live AWS
        import boto3

        from pathtrace.provenance import (
            AthenaEvidenceSource,
            CompositeEvidenceSource,
            LookupEventsSource,
        )

        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        source = CompositeEvidenceSource(
            AthenaEvidenceSource(session, args.region),
            LookupEventsSource(session, args.region),
        )
        if args.trail_arn and args.validate_days:
            from datetime import UTC, datetime, timedelta

            start = datetime.now(UTC) - timedelta(days=args.validate_days)
            validated = validate_window(args.trail_arn, start, profile=args.profile)
            status = "validated" if validated else "NOT validated"
            print(f"  log integrity for the last {args.validate_days} days: {status}")

    resolver = ProvenanceResolver(
        edges=graph.edges,
        nodes=graph.nodes,
        deployer_arns=args.deployer_arns.split(",") if args.deployer_arns else [],
        validated=validated,
    )
    annotated = resolver.annotate(paths, source)

    # Write the provenance/<env>.json the dashboard reads, plus a short console summary.
    edges_out: list[dict[str, Any]] = []
    for path in annotated:
        for edge in path.edges:
            if edge.provenance:
                edges_out.append(
                    {
                        "src": edge.src,
                        "dst": edge.dst,
                        "type": edge.type,
                        "key": edge.key,
                        "provenance": edge.provenance.model_dump(mode="json", exclude_none=True),
                    }
                )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"edges": edges_out}, indent=2), encoding="utf-8")

    print(f"traced {len(annotated)} path(s); wrote {out_path}")
    for path in sorted(annotated, key=lambda p: -p.score)[:10]:
        ce = path.completing_event
        when = ce.time.isoformat() if ce and ce.time else "unknown"
        who = ce.actor if ce and ce.actor else "unknown"
        print(f"  {path.entry} -> {path.target}")
        print(
            f"      born {when}  by {_printable(who or 'unknown')}" + (f"  ({ce.event_name})" if ce else "")
        )
    return 0


def _sweep(args: argparse.Namespace) -> int:
    """List anything still billing. Exit 1 if anything is found, so a session can gate on it."""
    import boto3

    from pathtrace.collect.sweep import find_billable

    try:
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        rows, skipped = find_billable(session, args.region)
    except Exception as exc:  # noqa: BLE001
        print(f"pathtrace: sweep failed: {_printable(str(exc))}", file=sys.stderr)
        if "Could not connect" in str(exc) or "timed out" in str(exc) or "Name or service" in str(exc):
            print(
                "The network to AWS is not answering. This is NOT a clean result: run the sweep again.",
                file=sys.stderr,
            )
        return 2
    if args.out:
        _write_hygiene(args, session, rows)
    if skipped:
        print(f"sweep: could not check (blocked by policy, so nothing billable there): {', '.join(skipped)}")
    if not rows:
        print("sweep: nothing billable found. Safe to stop.")
        return 0
    print(f"sweep: {len(rows)} billable resource(s) still present:")
    for r in rows:
        note = f"  ({_printable(r['note'])})" if r.get("note") else ""
        print(f"  {r['kind']:28} {_printable(r['id'])}{note}")
    print("\nTear these down (e.g. make down ENV=...) before stopping.")
    return 1


def _write_hygiene(args: argparse.Namespace, session: Any, rows: list[dict[str, str]]) -> None:
    """Write the dashboard's hygiene.json: what is still billing, and this month's spend from Cost Explorer.

    Cost Explorer charges $0.01 per request, so the spend is read only with --spend (one request).
    """
    document: dict[str, Any] = {
        "checked_at": datetime.now(UTC).isoformat(),
        "resources": [
            {"type": r["kind"], "id": r["id"], "region": args.region, "note": r.get("note", "")} for r in rows
        ],
    }
    if args.spend:
        today = datetime.now(UTC).date()
        start = today.replace(day=1)
        end = today if today > start else today.replace(day=2)
        try:
            ce = session.client("ce", region_name="us-east-1")
            answer = ce.get_cost_and_usage(
                TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
            )
            by_service: dict[str, float] = {}
            for period in answer.get("ResultsByTime", []):
                for group in period.get("Groups", []):
                    amount = float(group["Metrics"]["UnblendedCost"]["Amount"])
                    if amount > 0:
                        by_service[group["Keys"][0]] = round(by_service.get(group["Keys"][0], 0) + amount, 4)
            document["spend"] = {
                "month_to_date_usd": round(sum(by_service.values()), 2),
                "budget_usd": args.budget,
                "by_service": by_service,
            }
        except Exception as exc:  # noqa: BLE001 - spend is optional; the leftovers are still written
            print(f"sweep: spend not read ({_printable(type(exc).__name__)})", file=sys.stderr)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2), encoding="utf-8")
    print(f"sweep: wrote {out}")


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
