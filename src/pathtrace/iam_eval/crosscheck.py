"""Compare the evaluator with the AWS policy simulator (metric M3, task S3.2).

Input: the probe file (see probes.py) and the simulator's answers (handoff H6):

    {"version": 1, "results": [{"id": "p0001", "decision": "allowed",
                                "missing_context": [], "error": null}, ...]}

`decision` is the simulator's `EvalDecision`: `allowed`, `explicitDeny` or `implicitDeny`.

Every probe ends up in exactly one bucket:

* **agree** or **disagree**: both engines gave a definite answer;
* **conditional**: the evaluator said CONDITIONAL, which is a deliberate "I cannot tell", so there is
  nothing to compare. It is counted and reported, not hidden and not scored;
* **not run**: the simulator returned an error for the probe.

Each disagreement is classified, as plan section 9.2 requires:

* `evaluator_bug`: the default, and the only class that must be fixed;
* `unsupported_feature`: the evaluator names something it does not model;
* `simulator_limit`: a known difference in what the simulator does (see `classify`).

The classification is a first pass by rule. Read the CSV and correct a row with `overrides` if needed.
"""

import csv
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pathtrace.iam_eval.evaluate import IamEvaluator, Verdict
from pathtrace.iam_eval.probes import FORMAT_VERSION, Probe
from pathtrace.schemas import Decision

SIMULATOR_LABEL = {
    Decision.ALLOW: "allowed",
    Decision.EXPLICIT_DENY: "explicitDeny",
    Decision.IMPLICIT_DENY: "implicitDeny",
}
TARGET = 0.95

Outcome = Literal["agree", "disagree", "conditional", "not_run"]
Cause = Literal["evaluator_bug", "unsupported_feature", "simulator_limit"]


@dataclass(frozen=True)
class SimulatorResult:
    id: str
    decision: str
    missing_context: tuple[str, ...] = ()
    error: str | None = None


def read_results(path: str | Path) -> list[SimulatorResult]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("version") != FORMAT_VERSION:
        raise ValueError(f"unsupported results file version: {document.get('version')!r}")
    results = [
        SimulatorResult(
            id=item["id"],
            decision=item.get("decision", ""),
            missing_context=tuple(item.get("missing_context") or ()),
            error=item.get("error"),
        )
        for item in document["results"]
    ]
    if len({r.id for r in results}) != len(results):
        raise ValueError("result ids are not unique")
    return results


def write_results(path: str | Path, results: Iterable[SimulatorResult]) -> None:
    document = {
        "version": FORMAT_VERSION,
        "results": [
            {"id": r.id, "decision": r.decision, "missing_context": list(r.missing_context), "error": r.error}
            for r in results
        ],
    }
    Path(path).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


@dataclass
class Row:
    probe: Probe
    evaluator: Decision
    simulator: str
    outcome: Outcome
    verdict: Verdict
    cause: Cause | None = None
    note: str = ""


def classify(probe: Probe, verdict: Verdict, sim: SimulatorResult) -> tuple[Cause, str]:
    """Why do the two engines differ? A first guess by rule; `evaluator_bug` unless a known reason applies."""
    action = probe.action.lower()
    if sim.missing_context:
        return (
            "simulator_limit",
            f"the simulator answered without these context keys: {', '.join(sim.missing_context)}",
        )
    if probe.kind == "key":
        return (
            "simulator_limit",
            "the simulator treats a KMS key policy like any resource policy; KMS needs the key to grant",
        )
    if probe.kind == "role" and action.startswith("sts:") and probe.resource_policy is not None:
        return (
            "simulator_limit",
            "the simulator treats a role trust policy like any resource policy; trust has its own rules",
        )
    if verdict.unresolved:
        return "unsupported_feature", f"the evaluator could not resolve: {', '.join(verdict.unresolved)}"
    return "evaluator_bug", "no known reason for the difference"


@dataclass
class CrossCheck:
    rows: list[Row] = field(default_factory=list)

    def _count(self, outcome: Outcome) -> int:
        return sum(1 for r in self.rows if r.outcome == outcome)

    @property
    def agree(self) -> int:
        return self._count("agree")

    @property
    def disagree(self) -> int:
        return self._count("disagree")

    @property
    def conditional(self) -> int:
        return self._count("conditional")

    @property
    def not_run(self) -> int:
        return self._count("not_run")

    @property
    def comparable(self) -> int:
        return self.agree + self.disagree

    @property
    def agreement(self) -> float | None:
        """M3: agreeing probes over probes where both engines gave a definite answer."""
        return self.agree / self.comparable if self.comparable else None

    @property
    def agreement_on_allow_vs_deny(self) -> float | None:
        """Like `agreement`, but explicit and implicit deny count as the same answer."""
        comparable = [r for r in self.rows if r.outcome in ("agree", "disagree")]
        if not comparable:
            return None
        same = sum(1 for r in comparable if (r.evaluator is Decision.ALLOW) == (r.simulator == "allowed"))
        return same / len(comparable)

    @property
    def disagreements(self) -> list[Row]:
        return [r for r in self.rows if r.outcome == "disagree"]

    def by_cause(self) -> dict[str, int]:
        counts = {"evaluator_bug": 0, "unsupported_feature": 0, "simulator_limit": 0}
        for row in self.disagreements:
            counts[row.cause or "evaluator_bug"] += 1
        return counts

    def meets_target(self, target: float = TARGET) -> bool:
        return self.agreement is not None and self.agreement >= target

    def summary(self, target: float = TARGET) -> str:
        total = len(self.rows)
        lines = [f"{total} probes"]
        if self.agreement is None:
            lines.append("no probe could be compared")
        else:
            verdict = "meets" if self.meets_target(target) else "is below"
            lines.append(
                f"M3 agreement: {self.agree}/{self.comparable} = {self.agreement:.1%} "
                f"({verdict} the {target:.0%} target)"
            )
            lines.append(f"  allow-versus-deny agreement: {self.agreement_on_allow_vs_deny:.1%}")
        lines.append(f"conditional (evaluator cannot tell, not scored): {self.conditional}")
        if self.not_run:
            lines.append(f"not run (simulator error): {self.not_run}")
        if self.disagree:
            causes = ", ".join(f"{name} {count}" for name, count in self.by_cause().items())
            lines.append(f"{self.disagree} disagreements: {causes}")
        return "\n".join(lines)

    def write_csv(self, path: str | Path) -> None:
        """The disagreements, for docs/evidence/m3_disagreements.csv."""
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(
                [
                    "id",
                    "principal",
                    "action",
                    "resource",
                    "evaluator",
                    "simulator",
                    "cause",
                    "note",
                    "evaluator_reasons",
                ]
            )
            for row in self.disagreements:
                writer.writerow(
                    [
                        row.probe.id,
                        row.probe.principal,
                        row.probe.action,
                        row.probe.resource,
                        row.evaluator.value,
                        row.simulator,
                        row.cause,
                        row.note,
                        " | ".join(row.verdict.reasons),
                    ]
                )


def compare(
    probes: Iterable[Probe],
    results: Iterable[SimulatorResult],
    evaluator: IamEvaluator,
    context: Mapping[str, Any] | None = None,
    overrides: Mapping[str, tuple[Cause, str]] | None = None,
) -> CrossCheck:
    """Run every probe through the evaluator and compare with the simulator's answer."""
    answers = {r.id: r for r in results}
    check = CrossCheck()
    for probe in probes:
        sim = answers.get(probe.id)
        if sim is None or sim.error or sim.decision not in SIMULATOR_LABEL.values():
            verdict = Verdict(Decision.IMPLICIT_DENY, [])
            note = (
                "no result for this probe"
                if sim is None
                else (sim.error or f"unknown decision {sim.decision!r}")
            )
            check.rows.append(
                Row(probe, verdict.decision, sim.decision if sim else "", "not_run", verdict, note=note)
            )
            continue
        # Without a resource policy in the probe, the simulator uses identity policies and boundary only.
        verdict = evaluator.explain(
            probe.principal,
            probe.action,
            probe.resource,
            context,
            use_resource_policy=probe.resource_policy is not None,
        )
        if verdict.decision is Decision.CONDITIONAL:
            check.rows.append(
                Row(
                    probe,
                    verdict.decision,
                    sim.decision,
                    "conditional",
                    verdict,
                    note=", ".join(verdict.unresolved),
                )
            )
            continue
        if SIMULATOR_LABEL[verdict.decision] == sim.decision:
            check.rows.append(Row(probe, verdict.decision, sim.decision, "agree", verdict))
            continue
        cause, note = (overrides or {}).get(probe.id) or classify(probe, verdict, sim)
        check.rows.append(Row(probe, verdict.decision, sim.decision, "disagree", verdict, cause, note))
    return check
