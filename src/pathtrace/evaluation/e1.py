"""E1: recall and false positives on the three labs (plan 16.2; metrics M1 and M2).

Scan `vuln`, `nearmiss` (the six decoys) and `clean`, and compare with the answer key.

* **M1** is the share of planted paths that were found, and the share of planted findings that the posture
  checks reported. Checks that could not run on a snapshot are counted and named, because a check that did
  not run neither found nor missed anything.
* **M2** is the number of paths reported on the clean lab and on the decoys. The target is zero.

Two more things are reported but are not M1 or M2: whether the cheapest fix of a found path is the one the key
expects, and the paths on `vuln` that match no planted path (more routes to the same data, or a finding for
the key to explain).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from pathtrace.evaluation.answer_key import SEVERITY_ORDER, AnswerKey, FindingSpec, PathSpec
from pathtrace.paths import AttackPathEngine
from pathtrace.paths.score import band
from pathtrace.posture import run_checks
from pathtrace.schemas import Finding, Snapshot
from pathtrace.schemas import Path as AttackPath

LABS = ("vuln", "nearmiss", "clean")


@dataclass
class PathOutcome:
    label: str
    found: bool
    path_ids: list[str] = field(default_factory=list)
    best_score: float | None = None
    severity_ok: bool | None = None  # None when the key sets no minimum
    cut_ok: bool | None = None  # None when the key names no expected cut


@dataclass
class FindingOutcome:
    spec: FindingSpec
    found: bool
    resources: list[str] = field(default_factory=list)
    check_ran: bool = True


@dataclass
class LabScan:
    name: str
    paths: list[AttackPath]
    findings: list[Finding]
    checks_run: list[str]
    skipped: dict[str, str]
    warnings: list[str] = field(default_factory=list)


@dataclass
class E1Result:
    labs: dict[str, LabScan]
    paths: list[PathOutcome]
    findings: list[FindingOutcome]
    tolerated_clean: list[FindingOutcome]
    unexpected_clean: list[Finding]
    unmatched_vuln_paths: list[AttackPath]
    paths_on_clean: int
    paths_on_nearmiss: int
    not_applicable_checks: list[str] = field(default_factory=list)  # from the key, whatever the scan did

    @property
    def path_recall(self) -> float | None:
        return _ratio(sum(p.found for p in self.paths), len(self.paths))

    @property
    def finding_recall(self) -> float | None:
        """Planted findings found, out of those whose check could run on the snapshot."""
        ran = [f for f in self.findings if f.check_ran]
        return _ratio(sum(f.found for f in ran), len(ran))

    @property
    def not_assessable(self) -> list[FindingOutcome]:
        return [f for f in self.findings if not f.check_ran]

    @property
    def checks_applicable(self) -> int:
        """How many of the scan's checks can apply to this account type (the key says which cannot)."""
        vuln = self.labs["vuln"]
        everything = {*vuln.checks_run, *vuln.skipped}
        return len(everything - set(self.not_applicable_checks))

    @property
    def checks_run_of_applicable(self) -> int:
        return len(set(self.labs["vuln"].checks_run) - set(self.not_applicable_checks))

    @property
    def checks_not_run(self) -> list[str]:
        """Applicable checks that could not run on the snapshot."""
        return sorted(set(self.labs["vuln"].skipped) - set(self.not_applicable_checks))

    @property
    def false_positive_paths(self) -> int:
        """M2: paths reported on the clean lab and on the decoys."""
        return self.paths_on_clean + self.paths_on_nearmiss


def _ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def scan_lab(name: str, snapshot: Snapshot, breach: Sequence[str]) -> LabScan:
    engine = AttackPathEngine(assumed_breach=breach)
    graph = engine.build(snapshot)
    result = run_checks(snapshot)
    return LabScan(
        name=name,
        paths=engine.find_paths(graph),
        findings=result.findings,
        checks_run=list(result.checks_run),
        skipped={s.check_id: s.reason for s in result.skipped},
        warnings=list(engine.warnings),
    )


def _match_finding(spec: FindingSpec, scan: LabScan) -> FindingOutcome:
    hits = [
        f
        for f in scan.findings
        if f.check_id == spec.check_id and (spec.resource is None or spec.resource in f.resource_arn)
    ]
    ran = spec.check_id in scan.checks_run
    return FindingOutcome(spec, bool(hits), [f.resource_arn for f in hits], ran)


def _path_outcome(spec: PathSpec, paths: Sequence[AttackPath]) -> PathOutcome:
    matched = [p for p in paths if spec.matches(p)]
    if not matched:
        return PathOutcome(spec.id, False)
    top = max(p.score for p in matched)
    severity_ok = None
    if spec.min_severity:
        severity_ok = SEVERITY_ORDER.index(band(top).value) >= SEVERITY_ORDER.index(spec.min_severity)
    cut_ok = None
    if spec.cut:
        wanted = {c.ref() for c in spec.cut}
        cut_ok = any(wanted <= set(p.best_cut) for p in matched)
    return PathOutcome(spec.id, True, [p.path_id for p in matched], top, severity_ok, cut_ok)


def run_e1(snapshots: Mapping[str, Snapshot], key: AnswerKey, breach: Sequence[str]) -> E1Result:
    """Scan the labs and compare. `snapshots` needs `vuln`; `nearmiss` and `clean` are used when present."""
    if "vuln" not in snapshots:
        raise ValueError("E1 needs the vuln lab")
    labs = {name: scan_lab(name, snapshots[name], breach) for name in LABS if name in snapshots}
    vuln = labs["vuln"]
    outcomes = [_path_outcome(spec, vuln.paths) for spec in key.paths]
    matched_ids = {pid for o in outcomes for pid in o.path_ids}
    findings = [_match_finding(spec, vuln) for spec in key.vuln_findings]
    clean = labs.get("clean")
    tolerated: list[FindingOutcome] = []
    unexpected: list[Finding] = []
    if clean is not None:
        tolerated = [_match_finding(spec, clean) for spec in key.clean_findings]
        unexpected = [
            f
            for f in clean.findings
            if not any(
                s.check_id == f.check_id and (s.resource is None or s.resource in f.resource_arn)
                for s in key.clean_findings
            )
        ]
    return E1Result(
        labs=labs,
        paths=outcomes,
        findings=findings,
        tolerated_clean=tolerated,
        unexpected_clean=unexpected,
        unmatched_vuln_paths=[p for p in vuln.paths if p.path_id not in matched_ids],
        paths_on_clean=len(clean.paths) if clean else 0,
        paths_on_nearmiss=len(labs["nearmiss"].paths) if "nearmiss" in labs else 0,
        not_applicable_checks=list(key.not_applicable_checks),
    )


def path_rows(result: E1Result) -> list[dict[str, object]]:
    return [
        {
            "path": o.label,
            "found": o.found,
            "matching_paths": len(o.path_ids),
            "best_score": "" if o.best_score is None else o.best_score,
            "severity_ok": "" if o.severity_ok is None else o.severity_ok,
            "cheapest_fix_as_expected": "" if o.cut_ok is None else o.cut_ok,
        }
        for o in result.paths
    ]


def finding_rows(result: E1Result) -> list[dict[str, object]]:
    return [
        {
            "finding": f.spec.label(),
            "found": f.found if f.check_ran else "",
            "status": "found" if f.found else ("missed" if f.check_ran else "check did not run"),
            "resources": ";".join(f.resources),
        }
        for f in result.findings
    ]
