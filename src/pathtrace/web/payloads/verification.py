"""The Verification page: the verifier's result for the baseline fix to a path, before and after graphs."""

from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.verify.result import CHECKS, REQUIRED
from pathtrace.web.payloads import paths


def _checks(ran: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One card for each of V0 to V6, with a clear 'not run' for a check the verifier did not report."""
    by_id = {c["id"]: c for c in ran}
    return [
        {
            **by_id.get(
                cid,
                {"id": cid, "name": name, "status": "not run", "reason": "the verifier did not report it"},
            ),
            "required": cid in REQUIRED,
        }
        for cid, name in CHECKS.items()
    ]


def build(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    data = views.verification(ws, name, path_id)
    if data is None:
        return None
    scan = ws.scan(name)
    path = scan.path(path_id)
    assert path is not None  # noqa: S101 - views.verification found it
    checks = _checks(data["checks"])
    patch = data["patch"]
    removed = data["removed"]
    before = paths.chain(ws, name, path_id)
    after = paths.chain(ws, name, path_id, removed=removed)
    offline = [c["id"] for c in checks if c["status"] in ("skipped", "not run") and c["id"] not in REQUIRED]
    return {
        **{k: v for k, v in data.items() if k not in ("dot_before", "dot_after")},
        "scan": name,
        "route": f"{views.short_name(path.entry)} → {views.short_name(path.target)}",
        "path_score": path.score,
        "checks": checks,
        "summary": {
            "checks_passed": sum(c["status"] == "pass" for c in checks),
            "checks_failed": sum(c["status"] == "fail" for c in checks),
            "checks_total": len(checks),
            "replay_allowed": f"{data['replay_applicable']} of {data['replay_size']}",
            "candidates_tried": len(data["tried"]),
            "complete": data["complete"],
            "verified": data["verified"],
            "edges_removed": len(removed),
        },
        "patch_ops": list(patch.get("ops", [])) if patch else [],
        "not_run_offline": offline,
        "offline_note": (
            f"{', '.join(offline)} did not run offline (they need a policy linter or the live lab); "
            "the patch counts as verified when V0 to V4 pass."
            if offline
            else None
        ),
        "before": before,
        "after": after,
    }
