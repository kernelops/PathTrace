"""Weight sensitivity of the risk score (build.md Phase 10 step 2).

    python eval/sensitivity.py

Each weight is varied by plus and minus 50 percent, one at a time, and the paths are ranked again. Reports
whether the top five change. The paths are those of the vuln lab *after* the S6 re-score by the attack
events, so the threat and observed weights have an effect too.

Writes sensitivity.csv and sensitivity.svg to --out.
"""

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from pathtrace.cli import _read_events
from pathtrace.detect.context import Context
from pathtrace.detect.rules import load_rules
from pathtrace.evaluation import answer_key, charts, e9_rank, outputs, sensitivity
from pathtrace.normalise import NormaliseError, load_snapshot
from pathtrace.paths import AttackPathEngine


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", type=Path, default=outputs.DEMO / "snapshots" / "vuln.json")
    ap.add_argument("--key", type=Path, default=outputs.KEY, help="for the assumed-breach identities")
    ap.add_argument("--events", type=Path, nargs="*", default=[outputs.DEMO / "events" / "vuln.json"])
    ap.add_argument("--context", type=Path, default=outputs.DEMO / "context.json")
    ap.add_argument("--otx", type=Path, default=outputs.DEMO / "otx")
    ap.add_argument("--top", type=int, default=sensitivity.TOP)
    ap.add_argument("--out", type=Path, default=outputs.DEFAULT_OUT)
    args = ap.parse_args(argv)
    try:
        snapshot = load_snapshot(args.snapshot)
        engine = AttackPathEngine(assumed_breach=answer_key.load(args.key).assumed_breach)
        graph = engine.build(snapshot)
        paths = engine.find_paths(graph)
        if args.events:
            events = _read_events([str(p) for p in args.events])
            context = Context.from_dict(json.loads(args.context.read_text(encoding="utf-8")))
            _, paths = e9_rank.detect_and_correlate(
                load_rules(),
                [e9_rank.Batch(events, context)],
                paths,
                graph,
                otx_dir=args.otx if args.otx.is_dir() else None,
            )
        result = sensitivity.run_sensitivity(paths, graph, top=args.top)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, ValidationError, NormaliseError) as exc:
        print(f"sensitivity: error: {exc}", file=sys.stderr)
        return 2

    outputs.write_csv(args.out / "sensitivity.csv", sensitivity.rows(result))
    # One bar per weight: the lower of the two rank correlations (+50 and -50 percent).
    names = sorted({v.weight for v in result.variations})
    worst = {n: min(v.tau for v in result.variations if v.weight == n) for n in names}
    outputs.write_text(
        args.out / "sensitivity.svg",
        charts.bar_chart(
            "Weight sensitivity: rank correlation with the default ranking (worst of +50% and -50%)",
            names,
            [worst[n] for n in names],
            ylabel="Kendall tau",
            ymax=1.0,
        ),
    )
    changed = result.top_set_changes
    print(
        f"{len(paths)} paths; default top {result.top}: "
        + ", ".join(p for p, _ in result.baseline[: result.top])
    )
    print(
        f"{len(result.variations)} variations; the top-{result.top} set changed in {len(changed)}; "
        f"lowest tau {result.min_tau:.3f}"
    )
    for v in changed:
        entered, left = ", ".join(v.entered) or "-", ", ".join(v.left) or "-"
        print(f"  {v.weight} x{v.factor}: entered {entered}; left {left}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
