"""The web app: one workspace, one approval gate, one lock, one token.

    app = create_app("data/fixtures/demo")

`Workspace` keeps plain dict caches and is not thread-safe, so every call into it from a route holds
`WebContext.lock`. `/api/session`, `/api/health` and the static files never take it, because a first look at
a real scan can take about a minute and the page has to load while that happens.
"""

import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import Response

from pathtrace.dashboard import approvals
from pathtrace.dashboard.workspace import READ_ERRORS, Workspace
from pathtrace.normalise import load_snapshot
from pathtrace.web import routes
from pathtrace.web.jsonutil import json_response
from pathtrace.web.security import ALLOWED_HOSTS, SECURITY_HEADERS, SecurityHeaders, WriteGuard, new_token

log = logging.getLogger("pathtrace.web")

STATIC = Path(__file__).resolve().parent / "static"


@dataclass
class WebContext:
    ws: Workspace
    approvals: approvals.Approvals
    token: str
    static_dir: Path
    executor_spec: str = ""
    executor_error: str | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    warm: dict[str, Any] = field(default_factory=lambda: {"state": "off", "scan": None})
    _scan_info: tuple[tuple[Any, ...], list[dict[str, Any]]] = field(default_factory=lambda: ((), []))
    _scan_lock: threading.Lock = field(default_factory=threading.Lock)

    def scans(self) -> list[dict[str, Any]]:
        """The saved scans, oldest first, with what the picker shows. Re-read only when a file changes."""
        folder = self.ws.root / "snapshots"
        files = sorted(folder.glob("*.json")) if folder.is_dir() else []
        signature = tuple((f.name, f.stat().st_mtime_ns, f.stat().st_size) for f in files)
        with self._scan_lock:
            if self._scan_info[0] != signature or not files:
                info = []
                for name in self.ws.names():
                    try:
                        snapshot = load_snapshot(folder / f"{name}.json")
                    except READ_ERRORS:  # names() has already listed it under problems
                        continue
                    info.append(
                        {
                            "name": name,
                            "collected_at": snapshot.collected_at.isoformat(),
                            "region": snapshot.region,
                            "has_events": (self.ws.root / "events" / f"{name}.json").is_file(),
                            "has_provenance": (self.ws.root / "provenance" / f"{name}.json").is_file(),
                        }
                    )
                self._scan_info = (signature, info)
            return list(self._scan_info[1])

    def scan_names(self) -> list[str]:
        return [s["name"] for s in self.scans()]


def _warm_up(ctx: WebContext) -> None:
    """Build the newest scan in the background, so the first page does not wait for it."""
    names = ctx.scan_names()
    if not names:
        return
    ctx.warm.update(state="running", scan=names[-1])
    try:
        with ctx.lock:
            ctx.ws.scan(names[-1])
    except Exception:  # noqa: BLE001 - the page that needs the scan reports the error itself
        log.exception("warm-up of scan %s failed", names[-1])
        ctx.warm["state"] = "failed"
    else:
        ctx.warm["state"] = "done"


async def server_error(request: Request, exc: Exception) -> Response:
    """A 500 that still carries the security headers (this handler sits outside the middleware)."""
    log.exception("unhandled error on %s", request.url.path, exc_info=exc)
    why = (
        f"the workspace data could not be read: {str(exc)[:200]}"
        if isinstance(exc, READ_ERRORS)
        else "internal error"
    )
    return json_response({"error": why}, 500, SECURITY_HEADERS)


def create_app(
    workspace_root: str | Path,
    *,
    executor_spec: str | None = None,
    warm: bool = True,
    static_dir: Path | None = None,
) -> Starlette:
    """The app for one workspace folder.

    `executor_spec` is what `PATHTRACE_EXECUTOR` holds ("demo", "demo-mfa" or "package.module:factory");
    None reads the environment variable, and "" means no executor whatever the environment says. A spec
    that cannot be loaded is kept as `executor_error` and leaves the server read-only.
    """
    spec = os.environ.get(approvals.ENV_VAR, "") if executor_spec is None else executor_spec
    bundle, error = None, None
    try:
        bundle = approvals.load_executor(spec)
    except Exception as exc:  # noqa: BLE001 - a factory can fail in any way; the server still starts, read-only
        error = f"{type(exc).__name__}: {str(exc)[:300]}"
    ctx = WebContext(
        ws=Workspace(workspace_root),
        approvals=approvals.Approvals(bundle),
        token=new_token(),
        static_dir=static_dir or STATIC,
        executor_spec=spec,
        executor_error=error,
    )
    app = Starlette(
        routes=routes.build_routes(),
        middleware=[
            Middleware(SecurityHeaders),
            Middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS),
            Middleware(GZipMiddleware, minimum_size=1024),
            Middleware(WriteGuard, token=ctx.token),
        ],
        exception_handlers={Exception: server_error},
    )
    app.state.ctx = ctx
    if warm:
        ctx.warm["state"] = "starting"
        threading.Thread(target=_warm_up, args=(ctx,), name="pathtrace-warm", daemon=True).start()
    return app
