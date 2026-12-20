"""Fixtures for the web tests. Nothing optional is imported at module level: the test modules skip themselves
with `pytest.importorskip` when the dashboard extra (starlette, httpx) is not installed."""

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
BASE = "http://127.0.0.1:8501"
SCAN = "vuln"
SSH_PATH = "path-86003668"


@pytest.fixture
def make_app() -> Callable[..., Any]:
    """`make_app(root=DEMO, executor="")`: an app with no warm-up thread and, by default, no executor."""

    def make(root: Path = DEMO, executor: str = "", **kwargs: Any) -> Any:
        from pathtrace.web.app import create_app

        kwargs.setdefault("warm", False)
        return create_app(root, executor_spec=executor, **kwargs)

    return make


@pytest.fixture
def demo_app(make_app: Callable[..., Any]) -> Any:
    return make_app()


@pytest.fixture
def client(demo_app: Any) -> Any:
    from starlette.testclient import TestClient

    return TestClient(demo_app, base_url=BASE)


@pytest.fixture
def client_for(make_app: Callable[..., Any]) -> Callable[..., Any]:
    """`client_for(executor="demo", root=DEMO)`: (client, app) for a fresh app."""
    from starlette.testclient import TestClient

    def build(executor: str = "", root: Path = DEMO, **kwargs: Any) -> tuple[Any, Any]:
        app = make_app(root, executor, **kwargs)
        return TestClient(app, base_url=BASE, raise_server_exceptions=False), app

    return build


@pytest.fixture
def post() -> Callable[..., Any]:
    """`post(client, url, body)`: a write as the page sends it (same origin, JSON, session token)."""

    def send(
        client: Any,
        url: str,
        body: Any = None,
        *,
        token: str | None = "",
        origin: str | None = BASE,
        content_type: str | None = "application/json",
    ) -> Any:
        headers: dict[str, str] = {}
        if token == "":
            token = client.app.state.ctx.token
        if token is not None:
            headers["X-PathTrace-Token"] = token
        if origin is not None:
            headers["Origin"] = origin
        if content_type is not None:
            headers["Content-Type"] = content_type
        return client.post(url, content=json.dumps({} if body is None else body), headers=headers)

    return send


@pytest.fixture
def demo_copy(tmp_path: Path) -> Path:
    """A writable copy of the demo workspace, for tests that change a file in it."""
    target = tmp_path / "demo"
    shutil.copytree(DEMO, target)
    return target
