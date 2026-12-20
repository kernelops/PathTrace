"""Approve, Deny and Undo through HTTP. These mirror `tests/unit/test_dashboard_approvals.py`: the gate is the
same code, so what it refused there it must refuse here, and nothing may be applied before it says yes."""

import json

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from .conftest import SCAN  # noqa: E402

PATCH_ID = "pt-86003668-01"
WAITING, DONE, DENIED, UNDOABLE = "run-2", "run-0", "run-3", "run-4"


def approve(post, client, run=WAITING, confirmation=PATCH_ID, **extra):
    body = {"confirmation": confirmation, "scan": SCAN, **extra}
    return post(client, f"/api/response/runs/{run}/approve", body)


def executor_of(app):
    return app.state.ctx.approvals.bundle.executor


# ---------- no executor, no buttons ----------


def test_without_an_executor_approve_and_undo_are_refused_and_nothing_changes(client_for, post):
    client, app = client_for(executor="")
    refused = approve(post, client, confirmation="123456")
    assert (
        refused.status_code == 422
        and refused.json()["ok"] is False
        and "No executor" in refused.json()["error"]
    )
    undo = post(client, f"/api/response/runs/{UNDOABLE}/undo", {"confirmation": "pt-auto-4"})
    assert undo.status_code == 422 and "No executor" in undo.json()["error"]
    gate = app.state.ctx.approvals
    assert gate.status == {} and gate.log == []
    statuses = {r["run_id"]: r["status"] for r in client.get("/api/response").json()["runs"]}
    assert statuses[WAITING] == "awaiting_approval" and statuses[UNDOABLE] == "done"


def test_deny_is_only_a_record_and_needs_no_executor(client_for, post):
    client, app = client_for(executor="")
    reply = post(client, f"/api/response/runs/{WAITING}/deny")
    assert reply.status_code == 200 and reply.json()["status"] == "denied"
    assert app.state.ctx.approvals.log[0].endswith(f"denied {WAITING}")


# ---------- the verifier comes first ----------


@pytest.fixture
def rejecting(demo_copy):
    """A workspace where the waiting run's patch is one the verifier rejects (the path stays open)."""
    file = demo_copy / "responses.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    run = next(r for r in data["runs"] if r["run_id"] == WAITING)
    run["patch"]["ops"] = [
        {"op": "sg.revoke_ingress", "sg": "sg-web", "protocol": "tcp", "port": 80, "cidr": "0.0.0.0/0"}
    ]
    file.write_text(json.dumps(data), encoding="utf-8")
    return demo_copy


def test_a_patch_the_verifier_rejects_is_never_applied(client_for, post, rejecting):
    client, app = client_for(executor="demo", root=rejecting)
    reply = approve(post, client)
    assert reply.status_code == 422 and "verifier rejects" in reply.json()["error"]
    assert executor_of(app).applied == [] and app.state.ctx.approvals.status == {}


def test_the_verifier_runs_before_the_confirmation_is_looked_at(client_for, post, rejecting):
    client, app = client_for(executor="demo", root=rejecting)
    reply = approve(post, client, confirmation="wrong")
    assert "verifier rejects" in reply.json()["error"]  # not "type the patch id"
    assert executor_of(app).applied == []


def test_a_scan_the_patch_does_not_belong_to_cannot_check_it(client_for, post):
    client, app = client_for(executor="demo")
    reply = post(client, f"/api/response/runs/{WAITING}/approve", {"confirmation": PATCH_ID, "scan": "clean"})
    assert reply.status_code == 422 and "cannot check" in reply.json()["error"]
    assert executor_of(app).applied == []


# ---------- the confirmation ----------


def test_without_mfa_the_patch_id_confirms_and_spaces_around_it_are_fine(client_for, post):
    client, app = client_for(executor="demo")
    for wrong in ("", "123456", "pt-86003668-02", "PT-86003668-01", "yes", "pt-86003668-01 extra"):
        reply = approve(post, client, confirmation=wrong)
        assert reply.status_code == 422 and f"type the patch id {PATCH_ID}" in reply.json()["error"], wrong
    assert executor_of(app).applied == [] and app.state.ctx.approvals.status == {}
    ok = approve(post, client, confirmation=f"  {PATCH_ID}\n")
    assert ok.status_code == 200
    body = ok.json()
    assert body["ok"] and body["status"] == "approved" and body["run"]["status"] == "approved"
    assert (
        body["undo_record"]["patch_id"] == PATCH_ID
        and body["undo_record"]["steps"][0]["op"] == "sg.revoke_ingress"
    )
    assert f"approved {WAITING} ({PATCH_ID})" in body["log"][0]
    assert executor_of(app).applied == [PATCH_ID]  # exactly one apply


def test_with_mfa_a_six_digit_code_confirms_and_nothing_else_does(client_for, post):
    client, app = client_for(executor="demo-mfa")
    session = client.get("/api/session").json()["executor"]
    assert session["mfa_required"] is True and session["confirmation"] == "mfa"
    for wrong in ("", "12345", "1234567", "abcdef", "12 456", PATCH_ID):
        reply = approve(post, client, confirmation=wrong)
        assert reply.status_code == 422 and "six digits" in reply.json()["error"], wrong
    assert executor_of(app).applied == []
    assert approve(post, client, confirmation="123456").status_code == 200
    assert executor_of(app).applied == [PATCH_ID]


def test_a_missing_or_mistyped_confirmation_or_scan_is_refused_before_the_gate(client_for, post):
    client, app = client_for(executor="demo")
    url = f"/api/response/runs/{WAITING}/approve"
    for body in (
        {},
        {"scan": SCAN},
        {"confirmation": PATCH_ID},
        {"confirmation": 123456, "scan": SCAN},
        {"confirmation": None, "scan": SCAN},
    ):
        reply = post(client, url, body)
        assert reply.status_code == 422 and reply.json()["ok"] is False, body
    assert post(client, url, [1, 2]).status_code == 400
    raw = client.post(
        url,
        content="{not json",
        headers={
            "Origin": "http://127.0.0.1:8501",
            "Content-Type": "application/json",
            "X-PathTrace-Token": app.state.ctx.token,
        },
    )
    assert raw.status_code == 400 and raw.json()["ok"] is False
    unknown_scan = post(client, url, {"confirmation": PATCH_ID, "scan": "nope"})
    assert unknown_scan.status_code == 404
    assert executor_of(app).applied == []


def test_the_client_never_sends_a_patch(client_for, post):
    client, app = client_for(executor="demo")
    evil = {"patch_id": "pt-evil", "ops": [{"op": "ec2.terminate_instance", "instance": "i-web"}]}
    reply = approve(post, client, patch=evil, ops=evil["ops"], patch_id="pt-evil")
    assert reply.status_code == 200
    assert executor_of(app).applied == [
        PATCH_ID
    ]  # the server's own patch for the run, not the one in the body


# ---------- which runs can be approved, denied and undone ----------


def test_only_a_waiting_run_with_a_patch_can_be_approved(client_for, post):
    client, app = client_for(executor="demo")
    for run in (DONE, DENIED, UNDOABLE):
        reply = approve(post, client, run=run)
        assert reply.status_code == 422 and "not waiting for approval" in reply.json()["error"], run
    assert (
        post(client, "/api/response/runs/run-nope/approve", {"confirmation": "x", "scan": SCAN}).status_code
        == 404
    )
    assert executor_of(app).applied == []


def test_a_run_cannot_be_approved_twice(client_for, post):
    client, app = client_for(executor="demo")
    assert approve(post, client).status_code == 200
    again = approve(post, client)
    assert again.status_code == 422 and "not waiting for approval" in again.json()["error"]
    assert executor_of(app).applied == [PATCH_ID]


def test_denying_closes_the_request(client_for, post):
    client, app = client_for(executor="demo")
    reply = post(client, f"/api/response/runs/{WAITING}/deny")
    assert (
        reply.status_code == 200
        and reply.json()["status"] == "denied"
        and reply.json()["run"]["can_approve"] is False
    )
    assert approve(post, client).status_code == 422
    assert post(client, f"/api/response/runs/{WAITING}/deny").status_code == 422
    assert post(client, f"/api/response/runs/{DONE}/deny").status_code == 422
    assert post(client, "/api/response/runs/run-nope/deny").status_code == 404
    assert executor_of(app).applied == []


def test_an_applied_run_with_an_undo_record_is_undone_once(client_for, post):
    client, app = client_for(executor="demo")
    url = f"/api/response/runs/{UNDOABLE}/undo"
    wrong = post(client, url, {"confirmation": PATCH_ID})  # the id of another patch
    assert wrong.status_code == 422 and "type the patch id pt-auto-4" in wrong.json()["error"]
    assert post(client, url, {}).status_code == 422
    assert executor_of(app).undone == []
    ok = post(client, url, {"confirmation": "pt-auto-4"})
    assert (
        ok.status_code == 200
        and ok.json()["status"] == "undone"
        and ok.json()["run"]["undo_available"] is False
    )
    assert executor_of(app).undone == ["pt-auto-4"]
    again = post(client, url, {"confirmation": "pt-auto-4"})
    assert again.status_code == 422 and "nothing to undo" in again.json()["error"]
    assert executor_of(app).undone == ["pt-auto-4"]


def test_a_run_without_an_undo_record_has_nothing_to_undo(client_for, post):
    client, app = client_for(executor="demo-mfa")
    reply = post(client, f"/api/response/runs/{DONE}/undo", {"confirmation": "123456"})
    assert reply.status_code == 422 and "nothing to undo" in reply.json()["error"]
    assert post(client, f"/api/response/runs/{UNDOABLE}/undo", {"confirmation": "12"}).status_code == 422
    assert executor_of(app).undone == []
    assert post(client, "/api/response/runs/run-nope/undo", {"confirmation": "x"}).status_code == 404


def test_a_run_approved_here_can_be_undone_with_its_own_patch_id(client_for, post):
    client, app = client_for(executor="demo")
    assert approve(post, client).status_code == 200
    reply = post(client, f"/api/response/runs/{WAITING}/undo", {"confirmation": PATCH_ID})
    assert reply.status_code == 200 and reply.json()["status"] == "undone"
    assert executor_of(app).undone == [PATCH_ID]


# ---------- what the other pages see afterwards ----------


def test_a_click_shows_in_the_response_page_and_the_log(client_for, post):
    client, _ = client_for(executor="demo")
    approve(post, client)
    data = client.get("/api/response").json()
    row = next(r for r in data["runs"] if r["run_id"] == WAITING)
    assert row["status"] == "approved" and row["file_status"] == "awaiting_approval" and row["undo_available"]
    assert row["undo"]["patch_id"] == PATCH_ID
    assert data["queue"] == [] and data["counts"]["approved"] == 1
    log = client.get("/api/response/log").json()
    assert log["status"] == {WAITING: "approved"} and PATCH_ID in log["undo_records"][WAITING]["patch_id"]
    assert len(log["log"]) == 1
    assert client.get(f"/api/response/runs/{WAITING}").json()["status"] == "approved"


def test_an_executor_that_fails_leaves_the_run_waiting(client_for, post, monkeypatch):
    from pathtrace.dashboard.approvals import DemoExecutor

    real, calls = DemoExecutor.apply, []

    def fails_once(self, patch):
        calls.append(patch.patch_id)
        if len(calls) == 1:
            raise RuntimeError("AWS said no")
        return real(self, patch)

    monkeypatch.setattr(DemoExecutor, "apply", fails_once)
    client, app = client_for(executor="demo")
    reply = approve(post, client)
    assert reply.status_code == 500 and reply.json()["ok"] is False
    assert "RuntimeError: AWS said no" in reply.json()["error"]
    assert app.state.ctx.approvals.status == {}
    assert approve(post, client).status_code == 200  # it is still waiting, so a person can try again


# ---------- the guard in front of the gate ----------


def test_a_bad_token_or_origin_is_refused_before_anything_runs(client_for, post):
    client, app = client_for(executor="demo")
    for kwargs in (
        {"token": None},
        {"token": "wrong"},
        {"origin": "http://evil.example"},
        {"origin": None},
        {"content_type": "text/plain"},
    ):
        for url, body in (
            (f"/api/response/runs/{WAITING}/approve", {"confirmation": PATCH_ID, "scan": SCAN}),
            (f"/api/response/runs/{WAITING}/deny", {}),
            (f"/api/response/runs/{UNDOABLE}/undo", {"confirmation": "pt-auto-4"}),
        ):
            assert post(client, url, body, **kwargs).status_code == 403
    gate = app.state.ctx.approvals
    assert (
        executor_of(app).applied == []
        and executor_of(app).undone == []
        and gate.status == {}
        and gate.log == []
    )
