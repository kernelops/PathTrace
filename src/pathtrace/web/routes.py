"""The API and the static files.

Every route reads, except `POST /api/response/runs/{run_id}/approve`, `/deny` and `/undo`. Those three
look the run up on the server and hand it to the approval gate in `pathtrace.dashboard.approvals`,
unchanged: the client sends a confirmation and a scan name, never a patch. The gate refuses without an
executor, runs the verifier first, and asks for a fresh MFA code (or the patch id, when the executor says
no MFA).

A scan, path, run or technique named in a URL is looked up in what the workspace holds before it is used.
It is never turned into a file name.
"""

import json
import logging
import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import FileResponse, PlainTextResponse, Response
from starlette.routing import Route

from pathtrace.dashboard import views
from pathtrace.dashboard.approvals import ApprovalError
from pathtrace.dashboard.inputs import ResponseRun
from pathtrace.dashboard.workspace import Workspace
from pathtrace.mitre.data import TECHNIQUE_ID
from pathtrace.patch.dsl import parse_patch
from pathtrace.web.jsonutil import json_response
from pathtrace.web.payloads import (
    alerts,
    auto_response,
    findings,
    mitre,
    overview,
    paths,
    provenance,
    response,
    session,
    verification,
)

if TYPE_CHECKING:
    from pathtrace.web.app import WebContext

log = logging.getLogger("pathtrace.web")

MAX_BODY = 64 * 1024
NOT_BUILT = "The UI is not built. Run `make ui-build` (or `cd ui && npm ci && npm run build`)."
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def _ctx(request: Request) -> "WebContext":
    return request.app.state.ctx  # type: ignore[no-any-return]


def _error(message: str, status: int = 404) -> Response:
    return json_response({"error": message}, status)


def _find_run(ws: Workspace, run_id: str) -> ResponseRun | None:
    file = ws.responses()
    return next((r for r in (file.runs if file else []) if r.run_id == run_id), None)


def _verify_hook(ws: Workspace, scan: str) -> Callable[[Any], Any]:
    """The verifier the gate runs before Approve (as `dashboard/app.py` builds it for Streamlit)."""

    def verify(patch: Any) -> Any:
        verifier = ws.verifier(scan)
        if patch.target_path not in {p.path_id for p in verifier.before_paths}:
            return None
        return verifier.run(patch)

    return verify


# ---------- reads that need no scan ----------


def health(request: Request) -> Response:
    return json_response({"ok": True})


def get_session(request: Request) -> Response:
    ctx = _ctx(request)
    return json_response(
        session.build(
            ctx.ws,
            ctx.scans(),
            ctx.approvals,
            token=ctx.token,
            executor_error=ctx.executor_error,
            warm=ctx.warm,
            ui_built=(ctx.static_dir / "index.html").is_file(),
        )
    )


def hygiene(request: Request) -> Response:
    ctx = _ctx(request)
    with ctx.lock:
        return json_response(views.hygiene(ctx.ws))


def get_response(request: Request) -> Response:
    ctx = _ctx(request)
    with ctx.lock:
        return json_response(response.build(ctx.ws, ctx.approvals, ctx.executor_error))


def response_log(request: Request) -> Response:
    ctx = _ctx(request)
    with ctx.lock:
        return json_response(response.log(ctx.approvals))


def response_run(request: Request) -> Response:
    ctx = _ctx(request)
    with ctx.lock:
        data = auto_response.run_detail(ctx.ws, ctx.approvals, request.path_params["run_id"])
    return json_response(data) if data else _error("unknown run")


def auto_response_page(request: Request) -> Response:
    ctx = _ctx(request)
    with ctx.lock:
        return json_response(auto_response.build(ctx.ws, ctx.approvals))


def mitre_sources(request: Request) -> Response:
    return json_response(mitre.sources())


# ---------- reads for one scan ----------


def _scan_page(builder: Callable[[Workspace, str], Any]) -> Callable[[Request], Response]:
    def endpoint(request: Request) -> Response:
        ctx = _ctx(request)
        name = request.path_params["scan"]
        if name not in ctx.scan_names():
            return _error("unknown scan")
        with ctx.lock:
            return json_response(builder(ctx.ws, name))

    return endpoint


def _path_page(
    builder: Callable[[Workspace, str, str], Any], missing: str = "unknown path"
) -> Callable[[Request], Response]:
    def endpoint(request: Request) -> Response:
        ctx = _ctx(request)
        name, path_id = request.path_params["scan"], request.path_params["path_id"]
        if name not in ctx.scan_names():
            return _error("unknown scan")
        with ctx.lock:
            if ctx.ws.scan(name).path(path_id) is None:
                return _error("unknown path")
            data = builder(ctx.ws, name, path_id)
        return json_response(data) if data is not None else _error(missing)

    return endpoint


def bundle_zip(request: Request) -> Response:
    ctx = _ctx(request)
    name, path_id = request.path_params["scan"], request.path_params["path_id"]
    if name not in ctx.scan_names():
        return _error("unknown scan")
    with ctx.lock:
        if ctx.ws.scan(name).path(path_id) is None:
            return _error("unknown path")
        data = views.bundle_zip(ctx.ws, name, path_id)
    if data is None:
        return _error("this path has no verified fix to bundle")
    filename = SAFE_NAME.sub("_", path_id) + "-evidence.zip"
    return Response(
        data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )


# ---------- ATT&CK (the scan is optional: the newest by default) ----------


def _chosen_scan(ctx: "WebContext", request: Request) -> tuple[str | None, Response | None]:
    names = ctx.scan_names()
    wanted = request.query_params.get("scan")
    if wanted is None:
        return (names[-1] if names else None), None
    return (wanted, None) if wanted in names else (None, _error("unknown scan"))


def mitre_page(request: Request) -> Response:
    ctx = _ctx(request)
    name, refused = _chosen_scan(ctx, request)
    if refused:
        return refused
    with ctx.lock:
        return json_response(mitre.build(ctx.ws, name))


def mitre_technique(request: Request) -> Response:
    ctx = _ctx(request)
    technique = request.path_params["technique_id"]
    if not TECHNIQUE_ID.match(technique):
        return _error("unknown technique")
    name, refused = _chosen_scan(ctx, request)
    if refused:
        return refused
    with ctx.lock:
        data = mitre.detail(ctx.ws, name, technique)
    return json_response(data) if data else _error("unknown technique")


# ---------- the verifier's pre-check for a run waiting for approval (read only) ----------


def response_verify(request: Request) -> Response:
    ctx = _ctx(request)
    run_id = request.path_params["run_id"]
    name, refused = _chosen_scan(ctx, request)
    if refused:
        return refused
    with ctx.lock:
        run = _find_run(ctx.ws, run_id)
        if run is None:
            return _error("unknown run")
        out: dict[str, Any] = {"run_id": run_id, "scan": name, "status": "cannot_check", "passed": False}
        if name is None:
            return json_response({**out, "feedback": "the workspace has no scan to check the patch against"})
        if run.patch is None:
            return json_response({**out, "feedback": "this run carries no patch"})
        try:
            patch = parse_patch(run.patch)
        except (ValueError, ValidationError) as exc:
            return json_response({**out, "feedback": f"the patch is not valid: {str(exc)[:160]}"})
        verdict = _verify_hook(ctx.ws, name)(patch)
        if verdict is None:
            return json_response(
                {
                    **out,
                    "patch_id": patch.patch_id,
                    "feedback": "the verifier cannot check this patch: its path is not in this scan",
                }
            )
        return json_response(
            {
                **out,
                "patch_id": patch.patch_id,
                "status": "pass" if verdict.passed else "fail",
                "passed": verdict.passed,
                "complete": verdict.complete,
                "feedback": str(verdict.feedback),
                "checks": [
                    {"id": c.id, "name": c.name, "status": c.status, "reason": str(c.reason)}
                    for c in verdict.checks
                ],
                "warnings": [str(w) for w in verdict.warnings],
                "replay_size": verdict.replay_size,
                "replay_applicable": verdict.replay_applicable,
            }
        )


# ---------- the writes: Approve, Deny, Undo ----------


async def _body(request: Request) -> tuple[dict[str, Any], Response | None]:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        return {}, json_response({"ok": False, "error": "the request is too large"}, 413)
    if not raw.strip():
        return {}, None
    try:
        data = json.loads(raw)
    except ValueError:
        return {}, json_response({"ok": False, "error": "the body is not valid JSON"}, 400)
    if not isinstance(data, dict):
        return {}, json_response({"ok": False, "error": "the body must be a JSON object"}, 400)
    return data, None


def _refused(message: str, status: int = 422) -> Response:
    return json_response({"ok": False, "error": message}, status)


def _executor_failed(exc: Exception) -> Response:
    log.exception("the executor failed", exc_info=exc)
    return _refused(f"the executor failed: {type(exc).__name__}: {str(exc)[:200]}", 500)


def _done(ctx: "WebContext", run: ResponseRun, **extra: Any) -> Response:
    return json_response(
        {
            "ok": True,
            "run_id": run.run_id,
            "status": response.effective_status(run, ctx.approvals),
            "run": response.run_row(run, ctx.approvals),
            "log": list(ctx.approvals.log),
            **extra,
        }
    )


def _approve(ctx: "WebContext", run_id: str, confirmation: str, scan: str) -> Response:
    with ctx.lock:
        if scan not in ctx.scan_names():
            return _refused("unknown scan", 404)
        run = _find_run(ctx.ws, run_id)
        if run is None:
            return _refused("unknown run", 404)
        gate = ctx.approvals
        gate.verify = _verify_hook(ctx.ws, scan)
        try:
            record = gate.approve(run, confirmation)
        except ApprovalError as exc:
            return _refused(str(exc))
        except Exception as exc:  # noqa: BLE001 - whatever the executor raises, the page gets a message
            return _executor_failed(exc)
        return _done(ctx, run, undo_record=record.model_dump(mode="json"))


def _deny(ctx: "WebContext", run_id: str) -> Response:
    with ctx.lock:
        run = _find_run(ctx.ws, run_id)
        if run is None:
            return _refused("unknown run", 404)
        try:
            ctx.approvals.deny(run)
        except ApprovalError as exc:
            return _refused(str(exc))
        return _done(ctx, run)


def _undo(ctx: "WebContext", run_id: str, confirmation: str) -> Response:
    with ctx.lock:
        run = _find_run(ctx.ws, run_id)
        if run is None:
            return _refused("unknown run", 404)
        try:
            ctx.approvals.undo(run, confirmation)
        except ApprovalError as exc:
            return _refused(str(exc))
        except Exception as exc:  # noqa: BLE001
            return _executor_failed(exc)
        return _done(ctx, run)


async def approve(request: Request) -> Response:
    body, bad = await _body(request)
    if bad:
        return bad
    confirmation, scan = body.get("confirmation"), body.get("scan")
    if not isinstance(confirmation, str) or not isinstance(scan, str):
        return _refused('send {"confirmation": text, "scan": scan name}')
    return await run_in_threadpool(_approve, _ctx(request), request.path_params["run_id"], confirmation, scan)


async def deny(request: Request) -> Response:
    _, bad = await _body(request)
    if bad:
        return bad
    return await run_in_threadpool(_deny, _ctx(request), request.path_params["run_id"])


async def undo(request: Request) -> Response:
    body, bad = await _body(request)
    if bad:
        return bad
    confirmation = body.get("confirmation")
    if not isinstance(confirmation, str):
        return _refused('send {"confirmation": text}')
    return await run_in_threadpool(_undo, _ctx(request), request.path_params["run_id"], confirmation)


# ---------- the built UI ----------
# A sub-technique id has a dot (/mitre/T1078.004) but is a page of the app, not a file.
APP_ROUTE = re.compile(r"mitre/T\d{4}(?:\.\d{3})?")


def static(request: Request) -> Response:
    """Files of the built UI. Any other path without an extension gets index.html (the app routes itself)."""
    relative = request.path_params["path"]
    if relative == "api" or relative.startswith("api/"):
        return _error("unknown API route")
    root = _ctx(request).static_dir
    index = root / "index.html"
    if not index.is_file():
        return PlainTextResponse(NOT_BUILT, status_code=503)
    if relative:
        try:
            candidate = (root / relative).resolve()
        except (OSError, ValueError):
            return PlainTextResponse("not found", status_code=404)
        if candidate.is_file() and candidate.is_relative_to(root.resolve()):
            immutable = relative.startswith("assets/")
            cache = "public, max-age=31536000, immutable" if immutable else "no-cache"
            return FileResponse(candidate, headers={"Cache-Control": cache})
        if "." in relative.rsplit("/", 1)[-1] and not APP_ROUTE.fullmatch(relative):
            return PlainTextResponse("not found", status_code=404)
    return FileResponse(index, headers={"Cache-Control": "no-cache"})


def build_routes() -> list[Route]:
    scan = "/api/scans/{scan}"
    path = scan + "/paths/{path_id}"
    run = "/api/response/runs/{run_id}"
    return [
        Route("/api/health", health),
        Route("/api/session", get_session),
        Route("/api/hygiene", hygiene),
        Route(scan + "/overview", _scan_page(overview.build)),
        Route(scan + "/findings", _scan_page(findings.build)),
        Route(scan + "/alerts", _scan_page(alerts.build)),
        Route(scan + "/paths", _scan_page(paths.rows)),
        Route(scan + "/graph", _scan_page(paths.merged_graph)),
        Route(scan + "/account-graph", _scan_page(paths.account_graph)),
        Route(path, _path_page(paths.detail)),
        Route(path + "/provenance", _path_page(provenance.build)),
        Route(path + "/verification", _path_page(verification.build)),
        Route(path + "/bundle.zip", bundle_zip),
        Route("/api/response", get_response),
        Route("/api/response/log", response_log),
        Route(run, response_run),
        Route(run + "/verify", response_verify),
        Route(run + "/approve", approve, methods=["POST"]),
        Route(run + "/deny", deny, methods=["POST"]),
        Route(run + "/undo", undo, methods=["POST"]),
        Route("/api/auto-response", auto_response_page),
        Route("/api/mitre", mitre_page),
        Route("/api/mitre/sources", mitre_sources),
        Route("/api/mitre/techniques/{technique_id}", mitre_technique),
        Route("/{path:path}", static),
    ]
