"""MTTD and MTTR: published to CloudWatch, and summarised for the report (phase N6, task N6.3; metric M8).

Lambda-safe: standard library and boto3 (`publish`, `count`). `summarise` is plain arithmetic over run
documents and is also used offline, by `pathtrace respond summary`.

MTTD is t2 - t0 (the event's own time to the alert being recorded) and MTTR is t4 - t0 (to the check passing).
They are published once with the dimensions `Mode` and `Delivery` and once without, so a graph can
show either. Regional events and polled IAM events are reported separately because their detection time is
not the same kind of number (docs/aws-account-notes.md): the second waits for CloudTrail, the first does not.

A replayed event is a test of a rule change, not an incident, so it is left out.
"""

import math
import statistics
from collections.abc import Iterable, Mapping
from typing import Any

from pathtrace.respond.clients import Aws
from pathtrace.respond.runs import durations, parse

TARGET_SECONDS = 120.0  # build-split.md: aim under two minutes


def publish(aws: Aws, run: Mapping[str, Any]) -> list[str]:
    """Put MTTD and MTTR for a finished run. Returns the metric names that were sent."""
    if run.get("replay"):
        return []
    values = durations(run)
    data: list[dict[str, Any]] = []
    for name, key in (("MTTD", "mttd"), ("MTTR", "mttr")):
        if key not in values:
            continue
        stamp = parse(run["t2"] if key == "mttd" else run["t4"])
        dims = [{"Name": "Mode", "Value": run["mode"]}, {"Name": "Delivery", "Value": run["delivery"]}]
        for dimensions in (dims, []):
            data.append(
                {
                    "MetricName": name,
                    "Dimensions": dimensions,
                    "Timestamp": stamp,
                    "Value": values[key],
                    "Unit": "Seconds",
                }
            )
    if data:
        aws.client("cloudwatch").put_metric_data(Namespace=aws.settings.metrics_namespace, MetricData=data)
    return sorted({d["MetricName"] for d in data})


def count(aws: Aws, name: str, value: int = 1, **dimensions: str) -> None:
    """A counter, for example `RulesSkipped` (a rule that could not run is a gap in coverage) or `Dropped`."""
    aws.client("cloudwatch").put_metric_data(
        Namespace=aws.settings.metrics_namespace,
        MetricData=[
            {
                "MetricName": name,
                "Dimensions": [{"Name": k, "Value": v} for k, v in dimensions.items()],
                "Value": float(value),
                "Unit": "Count",
            }
        ],
    )


def _percentile(sorted_values: list[float], fraction: float) -> float:
    """Nearest-rank percentile. With ten runs the 95th is the slowest one, which is the honest answer."""
    rank = max(1, math.ceil(round(fraction * len(sorted_values), 9)))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def _stats(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "mean": round(statistics.fmean(ordered), 2),
        "median": round(statistics.median(ordered), 2),
        "p95": round(_percentile(ordered, 0.95), 2),
        "max": round(ordered[-1], 2),
    }


def summarise(runs: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One row per (delivery, mode) that has a measured run: counts and MTTD and MTTR statistics in seconds.

    Replays and runs that were only recorded (no t4) are left out of MTTR, and runs without t2 out of MTTD.
    """
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for run in runs:
        if not run.get("replay"):
            groups.setdefault((run.get("delivery", "regional"), run["mode"]), []).append(run)
    rows: list[dict[str, Any]] = []
    for (delivery, mode), members in sorted(groups.items()):
        row: dict[str, Any] = {"delivery": delivery, "mode": mode, "runs": len(members)}
        for key in ("mttd", "mttr"):
            found = [d[key] for r in members if key in (d := durations(r))]
            if found:
                row[key] = _stats(found)
        if "mttd" in row or "mttr" in row:
            rows.append(row)
    return rows


def format_summary(rows: list[dict[str, Any]]) -> str:
    """The rows as a plain table, with the two-minute aim marked."""
    if not rows:
        return "no measured runs"
    lines = [
        f"{'delivery':9} {'mode':7} {'metric':5} {'n':>3} {'mean':>8} {'median':>8} {'p95':>8} {'max':>8}"
        f"  aim <{TARGET_SECONDS:.0f}s"
    ]
    for row in rows:
        for key in ("mttd", "mttr"):
            if key in row:
                s = row[key]
                met = "met" if s["p95"] < TARGET_SECONDS else "not met"
                lines.append(
                    f"{row['delivery']:9} {row['mode']:7} {key.upper():5} {s['n']:>3} {s['mean']:>8} "
                    f"{s['median']:>8} {s['p95']:>8} {s['max']:>8}  {met}"
                )
    return "\n".join(lines)
