"""`GET /api/session`: what the page needs before anything else. Takes no lock and builds no scan."""

from importlib import metadata
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.approvals import ENV_VAR, Approvals
from pathtrace.dashboard.workspace import Workspace
from pathtrace.mitre.data import load_attack


def executor_info(gate: Approvals, error: str | None) -> dict[str, Any]:
    """Whether Approve and Undo can be used, what they will ask for, and why not when they cannot."""
    bundle = gate.bundle
    why = f"Executor not loaded: {error}" if error else gate.why_disabled
    return {
        "enabled": gate.enabled,
        "label": bundle.label if bundle else None,
        "mfa_required": gate.mfa_required,
        "confirmation": ("mfa" if gate.mfa_required else "patch_id") if gate.enabled else None,
        "why_disabled": "" if gate.enabled else why,
        "error": error,
        "env_var": ENV_VAR,
    }


def _version() -> str:
    try:
        return metadata.version("pathtrace")
    except metadata.PackageNotFoundError:
        return "dev"


def build(
    ws: Workspace,
    scans: list[dict[str, Any]],
    gate: Approvals,
    *,
    token: str,
    executor_error: str | None,
    warm: dict[str, Any],
    ui_built: bool,
) -> dict[str, Any]:
    source = load_attack().source
    root = ws.root
    return {
        "workspace": root.name,
        "scans": scans,
        "default_scan": scans[-1]["name"] if scans else None,  # scans are oldest first: open the newest
        "files": {
            "responses": (root / "responses.json").is_file(),
            "hygiene": (root / "hygiene.json").is_file(),
            "context": (root / "context.json").is_file(),
            "otx": (root / "otx").is_dir(),
            "replay": (root / "replay.yaml").is_file(),
            "bundles": (root / "bundles").is_dir(),
            "cache": (root / "cache").is_dir(),
        },
        "problems": views.problems(ws),
        "executor": executor_info(gate, executor_error),
        "token": token,
        "attack": {
            "name": source.get("name"),
            "version": source.get("version"),
            "url": source.get("url"),
            "modified": source.get("modified"),
        },
        "server": {"host": "127.0.0.1", "version": _version()},
        "warm": dict(warm),
        "ui_built": ui_built,
    }
