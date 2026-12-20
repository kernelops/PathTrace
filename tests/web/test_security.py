"""Who may reach the server, and what every response says to the browser."""

import inspect
import socket
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")
pytest.importorskip("uvicorn")

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from pathtrace.web import __main__ as web_main  # noqa: E402
from pathtrace.web import serve  # noqa: E402
from pathtrace.web.jsonutil import dumps  # noqa: E402
from pathtrace.web.security import CSP  # noqa: E402

from .conftest import BASE  # noqa: E402

WEB = Path(__file__).resolve().parents[2] / "src" / "pathtrace" / "web"
POSTS = ("approve", "deny", "undo")


def test_the_content_security_policy_is_the_planned_one():
    assert CSP == (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )


def test_a_foreign_host_header_is_refused(client):
    assert client.get("/api/health", headers={"host": "evil.example"}).status_code == 400
    assert client.get("/api/health", headers={"host": "evil.example:8501"}).status_code == 400
    assert client.get("/api/health", headers={"host": "127.0.0.1.evil.example"}).status_code == 400
    assert client.get("/api/health", headers={"host": "localhost:8501"}).status_code == 200
    assert client.get("/api/health").status_code == 200


def test_every_response_carries_the_security_headers(client_for):
    client, _ = client_for()

    def check(response):
        headers = response.headers
        assert headers["content-security-policy"] == CSP
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"

    check(client.get("/api/health"))  # 200
    check(client.get("/api/scans/nope/overview"))  # 404 from a route
    check(client.get("/api/nothing"))  # 404 from the catch-all
    check(client.get("/"))  # 503: the UI is not built, or the page when it is
    check(client.get("/api/health", headers={"host": "evil.example"}))  # 400 from the host check
    check(client.post("/api/response/runs/run-2/deny"))  # 403 from the write guard
    check(client.put("/api/health"))  # 403, a method that is not a read
    check(client.get("/api/session"))
    check(client.get("/api/auto-response"))


def test_an_unexpected_error_is_a_plain_500_that_still_has_the_headers(client_for, monkeypatch):
    client, _ = client_for()

    def boom(*_args):
        raise RuntimeError("secret detail that must not reach the page")

    monkeypatch.setattr("pathtrace.web.payloads.response.build", boom)
    response = client.get("/api/response")
    assert response.status_code == 500 and response.json() == {"error": "internal error"}
    assert response.headers["content-security-policy"] == CSP


def test_a_write_needs_this_origin_json_and_the_token(client, post):
    url = "/api/response/runs/run-3/deny"  # a run that is not waiting: a request that gets through says 422
    ok = post(client, url)
    assert ok.status_code == 422 and ok.json()["ok"] is False
    for refused in (
        post(client, url, origin="http://evil.example"),
        post(client, url, origin="http://127.0.0.1:9999"),
        post(client, url, origin="https://127.0.0.1:8501"),
        post(client, url, origin=None),
        post(client, url, token=None),
        post(client, url, token="wrong"),  # noqa: S106
        post(client, url, content_type="text/plain"),
        post(client, url, content_type="application/x-www-form-urlencoded"),
        post(client, url, content_type=None),
    ):
        assert refused.status_code == 403, refused.text
        assert refused.json()["ok"] is False


def test_the_token_is_per_process_and_comes_from_the_session(make_app, client):
    from starlette.testclient import TestClient

    token = client.get("/api/session").json()["token"]
    assert token == client.app.state.ctx.token and len(token) >= 32
    other = TestClient(make_app(), base_url=BASE).get("/api/session").json()["token"]
    assert other != token


def test_no_method_but_get_and_head_is_routed_except_the_three_writes(demo_app):
    found = {}
    for route in demo_app.routes:
        methods = getattr(route, "methods", None) or set()
        for method in methods - {"GET", "HEAD"}:
            found.setdefault(method, []).append(route.path)
    assert set(found) == {"POST"}
    assert sorted(p.rsplit("/", 1)[-1] for p in found["POST"]) == sorted(POSTS)
    assert all(p.startswith("/api/response/runs/{run_id}/") for p in found["POST"])


def test_other_methods_are_not_allowed_even_with_the_token(client, post):
    for method in ("put", "delete", "patch"):
        headers = {"X-PathTrace-Token": client.app.state.ctx.token, "Origin": BASE}
        headers["Content-Type"] = "application/json"
        assert getattr(client, method)("/api/hygiene", headers=headers).status_code == 405
    assert post(client, "/api/hygiene", {}).status_code == 405  # a POST to a read route


def test_there_is_no_cors(client, demo_app):
    assert "CORSMiddleware" not in [m.cls.__name__ for m in demo_app.user_middleware]
    response = client.get("/api/health", headers={"Origin": "http://evil.example"})
    assert not any(h.lower().startswith("access-control-") for h in response.headers)
    preflight = client.options(
        "/api/response/runs/run-2/approve",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 403
    assert not any(h.lower().startswith("access-control-") for h in preflight.headers)


def test_the_web_package_never_names_boto3():
    files = [p for p in WEB.rglob("*") if p.is_file() and p.suffix in (".py", ".json", ".html", ".js")]
    assert len(files) >= 15
    assert [str(p.relative_to(WEB)) for p in files if "boto3" in p.read_text(encoding="utf-8")] == []


def test_the_api_has_no_route_that_writes_except_approve_deny_and_undo(demo_app):
    paths = [r.path for r in demo_app.routes if "POST" in (getattr(r, "methods", None) or ())]
    assert len(paths) == 3


def test_json_never_carries_nan():
    assert dumps({"x": float("nan"), "y": [float("inf"), 1.5]}) == b'{"x":null,"y":[null,1.5]}'


def test_the_server_binds_127_0_0_1_only(make_app):
    assert "host" not in inspect.signature(serve.run).parameters
    with pytest.raises(SystemExit):
        web_main.main(["--host", "0.0.0.0"])  # noqa: S104 - proves the option does not exist
    server = uvicorn.Server(serve.make_config(make_app(), 0))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        assert server.started
        sockets = [s for srv in server.servers for s in srv.sockets]
        assert [s.getsockname()[0] for s in sockets] == ["127.0.0.1"]
        port = sockets[0].getsockname()[1]
        with httpx.Client(trust_env=False) as http:
            reply = http.get(f"http://127.0.0.1:{port}/api/health")
            assert reply.status_code == 200 and reply.json() == {"ok": True}
            assert "content-security-policy" in reply.headers
            assert (
                http.get(f"http://127.0.0.1:{port}/api/health", headers={"Host": "evil.example"}).status_code
                == 400
            )
    finally:
        server.should_exit = True
        thread.join(15)


def test_a_busy_port_is_a_clear_error():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        with pytest.raises(serve.ServeError, match=f"port {port}.*--port"):
            serve.check_port(port)
    serve.check_port(port)  # free again


def test_python_m_pathtrace_web_refuses_a_missing_workspace(capsys, tmp_path):
    assert web_main.main(["--workspace", str(tmp_path / "nope"), "--port", "8599"]) == 2
    assert "workspace folder not found" in capsys.readouterr().err
