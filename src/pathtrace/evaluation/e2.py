"""E2: the IAM evaluator against the AWS policy simulator (plan 16.2; metric M3).

The comparison itself is `iam_eval.crosscheck.compare` (phase S3). This module adds what the experiment needs
around it: a check that there were enough probes, the spread of the probes (so a high agreement on 300 probes
of one kind is not mistaken for a general result), and rows for the CSV and the chart.

The simulator's answers come from a real account (N4.5, handoff H6). Without them this experiment cannot be
run, and the evaluator agreeing with itself says nothing, so there is no offline stand-in.
"""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from pathtrace.iam_eval import IamEvaluator
from pathtrace.iam_eval.crosscheck import TARGET, CrossCheck, SimulatorResult, compare
from pathtrace.iam_eval.probes import Probe
from pathtrace.schemas import Snapshot

MIN_PROBES = 300


@dataclass
class E2Result:
    check: CrossCheck
    probes: int
    by_kind: dict[str, int]
    principals: int
    actions: int

    @property
    def enough(self) -> bool:
        return self.probes >= MIN_PROBES

    @property
    def agreement(self) -> float | None:
        return self.check.agreement

    @property
    def meets_target(self) -> bool:
        return self.enough and self.check.meets_target(TARGET)


def run_e2(
    snapshot: Snapshot,
    probes: Sequence[Probe],
    results: Sequence[SimulatorResult],
    context: dict[str, object] | None = None,
) -> E2Result:
    check = compare(probes, results, IamEvaluator(snapshot), context)
    return E2Result(
        check=check,
        probes=len(probes),
        by_kind=dict(sorted(Counter(p.kind for p in probes).items())),
        principals=len({p.principal for p in probes}),
        actions=len({p.action for p in probes}),
    )


def cause_rows(result: E2Result) -> list[dict[str, object]]:
    """The disagreements by cause, for the chart: every one needs an explanation (the M3 target)."""
    causes = result.check.by_cause()
    return [{"cause": cause, "count": count} for cause, count in sorted(causes.items())]


def summary_rows(result: E2Result) -> list[dict[str, object]]:
    c = result.check
    return [
        {"measure": "probes", "value": result.probes},
        {"measure": "comparable", "value": c.comparable},
        {"measure": "agree", "value": c.agree},
        {"measure": "disagree", "value": c.disagree},
        {"measure": "conditional (not scored)", "value": c.conditional},
        {"measure": "not run", "value": c.not_run},
        {"measure": "agreement", "value": "" if c.agreement is None else round(c.agreement, 4)},
        {"measure": "principals", "value": result.principals},
        {"measure": "distinct actions", "value": result.actions},
        *({"measure": f"probes on {k}", "value": v} for k, v in result.by_kind.items()),
    ]
