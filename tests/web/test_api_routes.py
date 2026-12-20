"""Every read route on the demo workspace, the 404s, and what the session and static files do not wait for."""

import io
import json
import threading
import time
import zipfile

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from .conftest import SCAN, SSH_PATH  # noqa: E402

SCAN_ROUTES = ("overview", "findings", "alerts", "paths", "graph", "account-graph")
PATH_ROUTES = ("", "/provenance", "/verification")
GLOBAL_ROUTES = (
    "/api/health",
    "/api/session",
    "/api/hygiene",
    "/api/response",
    "/api/response/log",
    "/api/response/runs/run-2",
    "/api/response/runs/run-2/verify?scan=vuln",
    "/api/auto-response",
    "/api/mitre",
    "/api/mitre?scan=vuln",
    "/api/mitre/sources",
    "/api/mitre/techniques/T1190",
    "/api/mitre/techniques/T1685.002?scan=vuln",
)


@pytest.mark.parametrize("name", SCAN_ROUTES)
def test_every_scan_route_answers_for_every_scan(client, name):
    for scan in ("vuln", "nearmiss", "clean"):
        response = client.get(f"/api/scans/{scan}/{name}")
        assert response.status_code == 200, (scan, name, response.text[:200])
        assert response.headers["content-type"] == "application/json"
        assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("suffix", PATH_ROUTES)
def test_every_path_route_answers(client, suffix):
    response = client.get(f"/api/scans/{SCAN}/paths/{SSH_PATH}{suffix}")
    assert response.status_code == 200, response.text[:200]
    assert response.json()["path_id"] == SSH_PATH


@pytest.mark.parametrize("url", GLOBAL_ROUTES)
def test_every_other_route_answers(client, url):
    response = client.get(url)
    assert response.status_code == 200, response.text[:200]
    assert isinstance(response.json(), dict)


def test_head_is_answered_without_a_body(client):
    response = client.head("/api/health")
    assert response.status_code == 200 and response.content == b""


def test_the_bundle_is_a_zip_attachment(client):
    response = client.get(f"/api/scans/{SCAN}/paths/{SSH_PATH}/bundle.zip")
    assert response.status_code == 200 and response.headers["content-type"] == "application/zip"
    assert response.headers["content-disposition"] == f'attachment; filename="{SSH_PATH}-evidence.zip"'
    names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
    assert any(n.endswith("manifest.json") for n in names)


@pytest.mark.parametrize(
    "url",
    [
        "/api/scans/nope/overview",
        "/api/scans/nope/graph",
        "/api/scans/nope/paths/x",
        f"/api/scans/{SCAN}/paths/path-nope",
        f"/api/scans/{SCAN}/paths/path-nope/provenance",
        f"/api/scans/{SCAN}/paths/path-nope/verification",
        f"/api/scans/{SCAN}/paths/path-nope/bundle.zip",
        "/api/response/runs/run-nope",
        "/api/response/runs/run-nope/verify",
        "/api/response/runs/run-2/verify?scan=nope",
        "/api/mitre?scan=nope",
        "/api/mitre/techniques/T9999",
        "/api/mitre/techniques/not-an-id",
        "/api/mitre/techniques/T1190?scan=nope",
        "/api/nothing",
        "/api",
    ],
)
def test_an_unknown_scan_path_run_or_technique_is_a_404_with_an_error(client, url):
    response = client.get(url)
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert list(response.json()) == ["error"]


@pytest.mark.parametrize(
    "segment",
    [
        "..%2f..%2fsnapshots",
        "..%2f..%2f..%2fpyproject.toml",
        "%2e%2e%2fsnapshots%2fvuln",
        "vuln%00",
        "vuln%2f..",
    ],
)
def test_a_traversal_in_a_url_segment_never_reaches_a_file(client, segment):
    for url in (
        f"/api/scans/{segment}/overview",
        f"/api/scans/{SCAN}/paths/{segment}",
        f"/api/scans/{SCAN}/paths/{segment}/bundle.zip",
        f"/api/response/runs/{segment}",
        f"/api/mitre/techniques/{segment}",
    ):
        response = client.get(url)
        assert response.status_code == 404, (url, response.status_code)
        assert "root:" not in response.text and "snapshots" not in response.text


def test_the_session_names_the_scans_oldest_first_and_opens_the_newest(client):
    data = client.get("/api/session").json()
    assert [s["name"] for s in data["scans"]] == ["vuln", "nearmiss", "clean"]
    assert data["default_scan"] == "clean" and data["workspace"] == "demo"
    assert data["scans"][0]["has_events"] and data["scans"][0]["has_provenance"]
    assert data["files"]["responses"] and data["files"]["hygiene"]
    assert data["attack"]["version"] == "20.1" and data["executor"]["enabled"] is False
    assert data["problems"] == [] and "token" in data
    assert str(client.app.state.ctx.ws.root) not in json.dumps(data)  # the folder name, not its location


def test_the_session_and_health_do_not_wait_for_the_workspace_lock(client):
    ctx = client.app.state.ctx
    answered = []

    def ask():
        answered.append((client.get("/api/session").status_code, client.get("/api/health").status_code))

    with ctx.lock:
        worker = threading.Thread(target=ask)
        worker.start()
        worker.join(10)
    assert answered == [(200, 200)]


def test_a_data_route_waits_for_the_lock(client):
    ctx = client.app.state.ctx
    done = threading.Event()

    def ask():
        client.get("/api/hygiene")
        done.set()

    with ctx.lock:
        worker = threading.Thread(target=ask)
        worker.start()
        assert not done.wait(0.5)  # blocked while another thread is inside the workspace
    assert done.wait(10)
    worker.join(10)


def test_the_scan_list_is_read_again_only_when_a_file_changes(demo_copy, make_app, monkeypatch):
    app = make_app(demo_copy)
    ctx = app.state.ctx
    calls = []
    real = ctx.ws.names
    monkeypatch.setattr(ctx.ws, "names", lambda: calls.append(1) or real())
    first = ctx.scans()
    assert ctx.scans() == first and len(calls) == 1
    snap = demo_copy / "snapshots" / "clean.json"
    snap.write_text(snap.read_text(encoding="utf-8") + " ", encoding="utf-8")
    ctx.scans()
    assert len(calls) == 2


def test_the_newest_scan_is_built_in_the_background(make_app):
    app = make_app(warm=True)
    deadline = time.monotonic() + 60
    ctx = app.state.ctx
    while ctx.warm["state"] not in ("done", "failed") and time.monotonic() < deadline:
        time.sleep(0.05)
    assert ctx.warm == {"state": "done", "scan": "clean"}
    assert "clean" in ctx.ws._scans


def test_an_empty_workspace_still_answers(tmp_path, client_for):
    client, _ = client_for(root=tmp_path)
    session = client.get("/api/session").json()
    assert session["scans"] == [] and session["default_scan"] is None
    assert client.get("/api/response").json()["available"] is False
    assert client.get("/api/auto-response").json()["runs"] == []
    assert client.get("/api/hygiene").json() == {"available": False}
    mitre = client.get("/api/mitre")
    assert mitre.status_code == 200 and len(mitre.json()["techniques"]) >= 104
    assert client.get("/api/scans/vuln/overview").status_code == 404


def test_an_executor_that_cannot_load_leaves_the_server_read_only(client_for):
    client, _ = client_for(executor="no_such_module_anywhere:factory")
    executor = client.get("/api/session").json()["executor"]
    assert executor["enabled"] is False and "ModuleNotFoundError" in executor["error"]
    assert executor["why_disabled"].startswith("Executor not loaded")
    assert client.get("/api/response").status_code == 200


def test_the_verifier_pre_check_is_read_only(client_for):
    client, app = client_for(executor="demo")
    ok = client.get("/api/response/runs/run-2/verify?scan=vuln").json()
    assert ok["status"] == "pass" and ok["passed"] and ok["patch_id"] == "pt-86003668-01"
    assert [c["id"] for c in ok["checks"]][:5] == ["V0", "V1", "V2", "V3", "V4"]
    assert app.state.ctx.approvals.bundle.executor.applied == [] and app.state.ctx.approvals.status == {}
    nothing = client.get("/api/response/runs/run-0/verify?scan=vuln").json()
    assert nothing["status"] == "cannot_check" and "no patch" in nothing["feedback"]


def test_a_patch_the_verifier_rejects_shows_as_a_failed_pre_check(demo_copy, client_for):
    file = demo_copy / "responses.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    run = next(r for r in data["runs"] if r["run_id"] == "run-2")
    run["patch"]["ops"] = [
        {"op": "sg.revoke_ingress", "sg": "sg-web", "protocol": "tcp", "port": 80, "cidr": "0.0.0.0/0"}
    ]
    file.write_text(json.dumps(data), encoding="utf-8")
    client, _ = client_for(root=demo_copy)
    result = client.get("/api/response/runs/run-2/verify?scan=vuln").json()
    assert result["status"] == "fail" and not result["passed"] and result["feedback"]


def test_a_run_in_detail_has_the_derived_fields(client):
    data = client.get("/api/response/runs/run-4").json()
    assert data["run_id"] == "run-4" and data["undo"] and data["undo_available"]
    assert data["effective_route"] == "remediate" and data["state_path_basis"] == "inferred from status"
    assert data["before_state"] and data["safeguards"] and data["technique"]
    assert data["lambda"] == "RemediateS3Fn" and data["operation"] == "s3.set_public_access_block"
