"""What a report says (phase S9, task S9.2; build.md Phase 9 step 5; plan section 14).

One report per scan: a summary, the top attack paths with provenance and the baseline's verified fix,
findings by CIS area, alerts joined to paths, and the limitations that apply to *this* scan. It is built
from the same views the dashboard shows (`dashboard/views.py`), so the two cannot disagree, and it is plain
data. `report/html.py` and `report/pdf.py` turn it into files.

The limitations are not boilerplate. Each one is added only when it applies: checks that could not run, a
small replay set, edges with no provenance, fixes whose V5 and V6 did not run, threat intelligence that came
from a recorded fixture. A reader should be able to tell from the report what it does not know.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace

DEFAULT_TOP = 5


@dataclass
class PathSection:
    detail: dict[str, Any]
    provenance: dict[str, Any] | None
    fix: dict[str, Any] | None


@dataclass
class Report:
    scan: str
    generated: str
    overview: dict[str, Any]
    findings: dict[str, Any]
    paths: list[PathSection] = field(default_factory=list)
    alerts: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    hygiene: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _limitations(report: Report) -> list[str]:
    notes = [
        "Risk scores use default weights (plan section 9.4). They rank paths and do not measure probability.",
        "The cheapest fix is optimal only for the fix-cost model in the path engine (graph/README.md).",
        "Service control policies and resource control policies are not modelled. A path that an "
        "organisation policy blocks is still reported, and a project account created from AWS's new "
        "sign-up has such policies that cannot be edited (for example, an open role trust cannot be used "
        "from outside the organisation).",
    ]
    o = report.overview
    if o["checks_skipped"]:
        notes.append(
            f"{o['checks_skipped']} of {o['checks_run'] + o['checks_skipped']} posture checks could not run, "
            "because the snapshot lacks the data they need. A check that did not run is not a pass."
        )
    if o["conditional_paths"]:
        notes.append(
            f"{o['conditional_paths']} path(s) depend on a condition the evaluator cannot resolve. They are "
            "reported as conditional and are not counted in the severity totals."
        )
    fixes = [p.fix for p in report.paths if p.fix]
    if fixes:
        sizes = {f["replay_size"] for f in fixes}
        applicable = {f["replay_applicable"] for f in fixes}
        notes.append(
            f"Fixes are verified against a replay set of {max(sizes)} actions "
            f"({max(applicable)} allowed today). "
            "A small replay set makes the check that normal use still works weak."
        )
        if any(not f["complete"] for f in fixes):
            notes.append(
                "V5 (policy lint) and V6 (AWS second opinion) need AWS and did not run for these fixes. "
                "A fix is "
                "verified offline by V0 to V4 only, and must be approved by a person before it is applied."
            )
        if any(op["op"] == "sg.revoke_ingress" for f in fixes for op in (f["patch"] or {}).get("ops", [])):
            notes.append(
                "AWS has no second opinion on security-group fixes on the Free plan (Reachability "
                "Analyzer is not available). Those fixes are checked offline by V0 to V4 and, on the live "
                "lab, by re-attacking."
            )
        if any(not f["verified"] for f in fixes):
            notes.append("For at least one path no baseline fix passed the verifier; it needs a person.")
    if report.paths and not any(p.provenance and p.provenance["available"] for p in report.paths):
        notes.append("No provenance data was available, so who made each path possible is unknown.")
    elif any(p.provenance and p.provenance["confidence"].get("unknown") for p in report.paths):
        notes.append(
            "Some edges have unknown provenance: the change predates the evidence window or is not logged."
        )
    if report.alerts.get("available"):
        polled = _polled_rules()
        if any(a["rule_id"] in polled for a in report.alerts["alerts"]):
            notes.append(
                "Alerts for IAM calls and console sign-ins (rules "
                + ", ".join(sorted({a["rule_id"] for a in report.alerts["alerts"]} & polled))
                + ") are recorded in us-east-1, where this account cannot run EventBridge, so they are "
                "found by polling CloudTrail and are detected later than regional events. Their MTTD is "
                "reported separately."
            )
        if report.alerts.get("otx_mode") == "fixture":
            notes.append("Threat-intelligence answers come from recorded fixtures, not live OTX.")
        notes.append(
            "OTX is crowd-sourced. No pulses does not mean an address is safe, and it never lowers a score."
        )
    if report.alerts.get("skipped"):
        notes.append(f"{len(report.alerts['skipped'])} detection rule(s) did not run for lack of context.")
    return notes


def _polled_rules() -> set[str]:
    """The detection rules whose events reach PathTrace by polling CloudTrail in us-east-1."""
    from pathtrace.detect.rules import load_rules

    return {r.id for r in load_rules() if r.polled}


def build_report(ws: Workspace, name: str, *, top: int = DEFAULT_TOP, now: datetime | None = None) -> Report:
    scan = ws.scan(name)
    sections = []
    for path in scan.paths[:top]:
        detail = views.path_detail(ws, name, path.path_id)
        assert detail is not None
        sections.append(
            PathSection(
                detail, views.provenance(ws, name, path.path_id), views.propose_fix(ws, name, path.path_id)
            )
        )
    report = Report(
        scan=name,
        generated=(now or datetime.now(UTC)).isoformat(timespec="seconds"),
        overview=views.overview(ws, name),
        findings=views.findings(ws, name),
        paths=sections,
        alerts=views.alerts(ws, name),
        response=views.response(ws),
        hygiene=views.hygiene(ws),
        problems=views.problems(ws),
    )
    report.limitations = _limitations(report)
    return report
