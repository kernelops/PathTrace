"""The Response page: every field of every response run, the approval queue, undo, the audit log.

The runs come from `responses.json`. A click on Approve, Deny or Undo is kept by the approval gate
(`Approvals.status`) for the session, and it overrides the file's status here, as in the Streamlit page.
"""

from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.approvals import Approvals
from pathtrace.dashboard.inputs import ResponseRun
from pathtrace.dashboard.workspace import Workspace
from pathtrace.detect.rules import load_rules
from pathtrace.mitre.mapping import techniques_for_rule
from pathtrace.web.payloads import iso, stats
from pathtrace.web.payloads.session import executor_info

STATUSES = ("awaiting_approval", "approved", "done", "denied", "failed", "undone")


def _titles() -> dict[str, str]:
    return {r.id: r.title for r in load_rules()}


def effective_status(run: ResponseRun, gate: Approvals) -> str:
    return gate.status.get(run.run_id) or run.status


def run_row(run: ResponseRun, gate: Approvals, titles: dict[str, str] | None = None) -> dict[str, Any]:
    """Every `ResponseRun` field, the gate's overlay, and what a person can do with the run right now."""
    titles = _titles() if titles is None else titles
    status = effective_status(run, gate)
    record = gate.undo_records.get(run.run_id)
    undo = record.model_dump(mode="json") if record else run.undo
    patch_id = str(run.patch.get("patch_id", "")) if run.patch else ""
    undo_patch_id = str(undo.get("patch_id", "")) if undo else ""
    waiting = run.status == "awaiting_approval" and not gate.status.get(run.run_id)
    can_undo = undo is not None and status in ("done", "approved")
    return {
        "run_id": run.run_id,
        "rule_id": run.rule_id,
        "title": titles.get(run.rule_id, ""),
        "severity": run.severity,
        "resource": str(run.resource),
        "action": run.action,
        "mode": run.mode,
        "status": status,
        "file_status": run.status,
        "delivery": run.delivery,
        "t0": iso(run.t0),
        "t1": iso(run.t1),
        "t2": iso(run.t2),
        "t3": iso(run.t3),
        "t4": iso(run.t4),
        "time": iso(run.t0),
        "mttd_s": run.mttd,
        "mttr_s": run.mttr,
        "steps": run.steps(),
        "detail": str(run.detail),
        "patch": run.patch,
        "patch_id": patch_id,
        "patch_ops": list(run.patch.get("ops", [])) if run.patch else [],
        "has_patch": run.patch is not None,
        "undo": undo,
        "undo_patch_id": undo_patch_id,
        "has_undo": undo is not None,
        "can_approve": waiting and run.patch is not None,
        "can_deny": waiting,
        "undo_available": can_undo,
        "approve_prompt": gate.confirmation_prompt(patch_id or run.run_id, "apply") if patch_id else None,
        "undo_prompt": gate.confirmation_prompt(undo_patch_id or run.run_id, "undo") if undo else None,
        "techniques": techniques_for_rule(run.rule_id),
    }


def build(ws: Workspace, gate: Approvals, executor_error: str | None) -> dict[str, Any]:
    base = views.response(ws)  # MTTD and MTTR statistics, by delivery, slowest step
    executor = executor_info(gate, executor_error)
    file = ws.responses()
    if file is None:
        return {
            "available": False,
            "reason": "no responses.json in the workspace",
            "runs": [],
            "queue": [],
            "undoable": [],
            "counts": {},
            "executor": executor,
            "log": list(gate.log),
            "statuses": list(STATUSES),
            "mttd": None,
            "mttr": None,
            "by_delivery": {},
            "by_mode": {},
            "slowest_step": None,
        }
    titles = _titles()
    rows = [run_row(r, gate, titles) for r in sorted(file.runs, key=lambda r: r.t0, reverse=True)]
    by_mode = {}
    for mode in ("auto", "human", "notify"):
        group = [r for r in file.runs if r.mode == mode]
        if group:
            by_mode[mode] = {
                "runs": len(group),
                "mttd": stats([r.mttd for r in group if r.mttd is not None]),
                "mttr": stats([r.mttr for r in group if r.mttr is not None]),
            }
    return {
        **base,
        "available": True,
        "runs": rows,
        "queue": [r for r in rows if r["can_approve"] or r["can_deny"]],
        "undoable": [r for r in rows if r["undo_available"]],
        "counts": {s: sum(r["status"] == s for r in rows) for s in STATUSES},
        "by_mode": by_mode,
        "executor": executor,
        "log": list(gate.log),
        "statuses": list(STATUSES),
    }


def log(gate: Approvals) -> dict[str, Any]:
    """The audit log of this server session: who clicked what, and the statuses and undo records it set."""
    return {
        "log": list(gate.log),
        "status": dict(gate.status),
        "undo_records": {k: v.model_dump(mode="json") for k, v in gate.undo_records.items()},
        "session_only": True,
    }
