"""Who may talk to the server, and what the browser may do with its pages.

* Host must be 127.0.0.1 or localhost (stops DNS rebinding: a page on another name cannot reach this server).
* Anything that is not GET or HEAD must come from this origin, as JSON, with the per-process token that
  `GET /api/session` hands out. A page on another origin cannot read that token (there is no CORS), so it
  cannot make a request that passes.
* Every response carries a Content-Security-Policy and the other headers below. The policy allows scripts
  and connections from this origin only, so an injected inline handler or a request to another host is
  refused by the browser even if account text ever reached the page as markup.

There is no CORS middleware at all.
"""

import secrets
from collections.abc import Mapping

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
TOKEN_HEADER = "x-pathtrace-token"  # noqa: S105 - the name of a header, not a secret
SAFE_METHODS = frozenset({"GET", "HEAD"})

CSP = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    )
)
SECURITY_HEADERS: Mapping[str, str] = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def new_token() -> str:
    return secrets.token_urlsafe(32)


class SecurityHeaders:
    """Adds the headers to every response, errors included."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict) -> None:  # type: ignore[type-arg]
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


class WriteGuard:
    """Refuses a write (any method but GET and HEAD) that is not same-origin JSON with the token."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.token = token

    def refusal(self, headers: Headers) -> str | None:
        host = headers.get("host", "")
        if headers.get("origin") != f"http://{host}":
            return "this request does not come from the PathTrace page (Origin)"
        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return "a write must be sent as application/json"
        if not secrets.compare_digest(headers.get(TOKEN_HEADER, "").encode(), self.token.encode()):
            return "missing or wrong session token: reload the page"
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in SAFE_METHODS:
            why = self.refusal(Headers(scope=scope))
            if why:
                await JSONResponse({"ok": False, "error": why}, status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)
