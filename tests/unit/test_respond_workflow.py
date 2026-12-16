"""The whole response workflow, run in-process: ingest, the real state machine, the real handlers, Moto.

What no test here can show is AWS itself: EventBridge delivery, SQS retries, Step Functions timing, the
Cognito authorizer, IAM conditions. Those are for the live runs (docs/build.md Phase 6, exit criteria).
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from moto import mock_aws

from pathtrace.detect.runtime import load_compiled
from pathtrace.respond import metrics, pipeline, runtime
from pathtrace.respond.export import export_runs
from pathtrace.respond.remediations import REMEDIATIONS
from tests.fakes.fake_response_plane import Clock, Plane
from tests.unit.detect_cases import cases, record, user
from tests.unit.respond_world import (
    answer,
    http_event,
    latest_approval_id,
    open_ssh_envelope,
    run_workflow,
    start,
)
from tests.unit.test_respond_remediations import key_status, live_rules, make_group, make_user

COMPILED = load_compiled("infra/response/detections.json")
EVENT_AT = datetime(2026, 12, 14, 11, 59, 30, tzinfo=UTC)
FULL = [
    "CheckKillSwitch",
    "KillSwitchChoice",
    "Enrich",
    "Correlate",
    "Decide",
    "RouteChoice",
    "ChooseAction",
]


@pytest.fixture
def plane():
    with mock_aws():
        built = Plane.build(COMPILED, clock=Clock(tick=0.5))
        yield built
        runtime.set_runtime(None)


def switch(plane, value):
    plane.aws.client("ssm").put_parameter(
        Name="/pathtrace/response/enabled", Value=value, Type="String", Overwrite=True
    )


def metric_names(plane):
    listed = plane.aws.client("cloudwatch").list_metrics(Namespace="PathTrace/Response")["Metrics"]
    return {m["MetricName"] for m in listed}


def open_group(plane, name="g1"):
    group, ids = make_group(plane, name=name)
    return group, ids, open_ssh_envelope(group, name=f"open-{name}", at=EVENT_AT, rule_id=ids[0])


# ---------- the live scenario of the exit criteria, offline ----------


def test_an_open_ssh_rule_is_closed_automatically_and_the_email_says_so(plane):
    switch(plane, "true")
    group, ids, body = open_group(plane)
    state = start(plane, body, sent=EVENT_AT + timedelta(seconds=1))
    run = state["run"]
    assert (run["rule_id"], run["action"], run["mode"], run["delivery"]) == (
        "PT-D03",
        "revoke_sg_rule",
        "auto",
        "regional",
    )
    assert run["resource"] == group and run["status"] == "received"

    result = run_workflow(plane, state)
    assert result.status == "SUCCEEDED", (
        result.path,
        result.output.get("error"),
        result.output.get("notify_error"),
    )
    assert result.path == [*FULL, "Remediate_revoke_sg_rule", "VerifyAction", "Notify", "Done"]
    assert live_rules(plane, group) == []

    stored = plane.rt.store.get_run(run["key"])
    assert stored["status"] == "done"
    times = [stored[t] for t in ("t0", "t1", "t2", "t3", "t4")]
    assert times == sorted(times) and all(times), times
    assert stored["undo"]["steps"][0]["op"] == "sg.revoke_ingress"

    (mail,) = plane.emails()
    assert "PT-D03" in mail["subject"] and "revoke_sg_rule done" in mail["subject"]
    assert f"pathtrace respond undo {run['run_id']}" in mail["body"]
    assert "Detection time (MTTD)" in mail["body"] and "Response time (MTTR)" in mail["body"]
    assert {"MTTD", "MTTR"} <= metric_names(plane)


def test_t1_is_the_time_sqs_received_the_event_and_t0_the_events_own_time(plane):
    switch(plane, "true")
    _, _, body = open_group(plane)
    run = start(plane, body, sent=EVENT_AT + timedelta(seconds=3))["run"]
    assert run["t0"] == "2026-12-14T11:59:30.000Z" and run["t1"] == "2026-12-14T11:59:33.000Z"
    assert run["t2"] > run["t1"]


# ---------- the kill switch ----------


@pytest.mark.parametrize("value", ["false", "FALSE", "yes", "1", ""])
def test_the_kill_switch_off_means_the_event_is_recorded_and_nothing_changes(plane, value):
    if value:
        switch(plane, value)
    group, _, body = open_group(plane)
    state = start(plane, body)
    result = run_workflow(plane, state)
    assert result.path == ["CheckKillSwitch", "KillSwitchChoice", "RecordOnly", "Done"]
    assert len(live_rules(plane, group)) == 1
    stored = plane.rt.store.get_run(state["run"]["key"])
    assert stored["status"] == "done" and "kill switch" in stored["detail"] and stored["t3"] is None
    assert plane.rt.store.get_undo(state["run"]["run_id"]) is None
    (mail,) = plane.emails()
    assert "recorded only" in mail["subject"]


def test_a_missing_kill_switch_parameter_also_means_off(plane):
    group, _, body = open_group(plane)
    state = start(plane, body)
    assert "RecordOnly" in run_workflow(plane, state).path
    assert len(live_rules(plane, group)) == 1


# ---------- cooldown ----------


def test_the_same_group_opened_again_within_the_cooldown_is_only_recorded(plane):
    switch(plane, "true")
    group, ids, body = open_group(plane)
    run_workflow(plane, start(plane, body))
    plane.aws.client("ec2").authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    again = open_ssh_envelope(group, name="open-again", at=EVENT_AT + timedelta(seconds=40))
    state = start(plane, again)
    result = run_workflow(plane, state)
    assert result.path[-3:] == ["RouteChoice", "RecordOnly", "Done"]
    assert "cooldown" in plane.rt.store.get_run(state["run"]["key"])["detail"]
    assert len(live_rules(plane, group)) == 1  # the plane did not fight a person


def test_after_the_cooldown_the_plane_acts_again(plane):
    switch(plane, "true")
    group, _, body = open_group(plane)
    run_workflow(plane, start(plane, body))
    plane.aws.client("ec2").authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    plane.clock.advance(601)
    later = open_ssh_envelope(group, name="open-later", at=EVENT_AT + timedelta(seconds=700))
    assert "Remediate_revoke_sg_rule" in run_workflow(plane, start(plane, later)).path
    assert live_rules(plane, group) == []


# ---------- the approval flow ----------


def polled_key_event(plane, user_name, key_id, name="key-1"):
    rec = record(
        name,
        "iam.amazonaws.com",
        "CreateAccessKey",
        identity=user("dev-priya"),
        request={"userName": user_name},
        response={"accessKey": {"userName": user_name, "accessKeyId": key_id, "status": "Active"}},
        at=EVENT_AT,
    )
    plane.cloudtrail.items = [
        {
            "EventId": rec["eventID"],
            "EventName": rec["eventName"],
            "EventTime": rec["eventTime"],
            "EventSource": rec["eventSource"],
            "CloudTrailEvent": json.dumps(rec),
        }
    ]


def start_polled(plane):
    summary = pipeline.poll_once(plane.rt)
    assert len(summary["started"]) == 1, summary
    return plane.sfn.started[-1]["input"]


def test_a_polled_iam_event_asks_a_person_and_acts_when_they_approve(plane):
    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    assert (state["run"]["delivery"], state["run"]["mode"], state["run"]["action"]) == (
        "global",
        "human",
        "disable_access_key",
    )

    result = run_workflow(plane, state, answer(plane, "/approve"))
    assert result.status == "SUCCEEDED"
    assert result.path[4:8] == ["Decide", "RouteChoice", "RequestApproval", "ChooseAction"]
    assert (
        result.path[-4:] == ["VerifyAction", "Notify", "Done"][-4:]
        or "Remediate_disable_access_key" in result.path
    )
    assert key_status(plane, "victim", key_id) == "Inactive"

    stored = plane.rt.store.get_run(state["run"]["key"])
    assert stored["status"] == "done" and "approved by a@example.com" in stored["detail"]
    ask, outcome = plane.emails()
    assert "approval needed" in ask["subject"] and "disable_access_key done" in outcome["subject"]


def test_the_approval_email_has_two_links_with_a_random_id_and_never_the_task_token(plane):
    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    seen = {}

    def waiter(token):
        seen["token"], seen["id"] = token, latest_approval_id(plane)
        return ("timeout",)

    run_workflow(plane, state, waiter)
    ask = plane.emails()[0]
    approval_id = seen["id"]
    base = "https://abc.execute-api.ap-southeast-2.amazonaws.com"
    assert f"Approve: {base}/approve?id={approval_id}" in ask["body"]
    assert f"Deny:    {base}/deny?id={approval_id}" in ask["body"]
    assert seen["token"] not in ask["body"] and "token" not in ask["body"].lower().replace("sign-in", "")
    assert len(approval_id) >= 30 and "15 minutes" in ask["body"]


def test_a_denial_changes_nothing_and_is_recorded_as_denied(plane):
    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    result = run_workflow(plane, state, answer(plane, "/deny"))
    assert result.status == "SUCCEEDED" and "RecordDenied" in result.path
    assert not any(p.startswith("Remediate_") for p in result.path)
    assert key_status(plane, "victim", key_id) == "Active"
    stored = plane.rt.store.get_run(state["run"]["key"])
    assert stored["status"] == "denied" and "denied by a@example.com" in stored["detail"]
    assert plane.rt.store.get_undo(state["run"]["run_id"]) is None


def test_no_answer_is_treated_as_a_denial(plane):
    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    result = run_workflow(plane, state, lambda token: ("timeout",))
    assert "RecordDenied" in result.path and key_status(plane, "victim", key_id) == "Active"
    stored = plane.rt.store.get_run(state["run"]["key"])
    assert stored["status"] == "denied" and "no answer in time" in stored["detail"]


def test_an_answer_that_comes_after_the_workflow_gave_up_is_refused_and_changes_nothing(plane):
    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    held = {}

    def waiter(token):
        held["id"], held["token"] = latest_approval_id(plane), token
        return ("timeout",)

    run_workflow(plane, state, waiter)
    plane.sfn.expired.add(held["token"])
    from pathtrace.respond.handlers.approve_callback import handler

    late = handler(http_event("/approve", held["id"]), None)
    assert late["statusCode"] == 410 and key_status(plane, "victim", key_id) == "Active"


def test_an_approval_link_works_once(plane):
    from pathtrace.respond.handlers.approve_callback import handler

    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    ids = {}

    def waiter(token):
        ids["id"] = latest_approval_id(plane)
        first = handler(http_event("/approve", ids["id"]), None)
        ids["first"] = first["statusCode"]
        return plane.sfn.answers.get(token, ("timeout",))

    run_workflow(plane, state, waiter)
    assert ids["first"] == 200
    replay = handler(http_event("/deny", ids["id"]), None)
    assert replay["statusCode"] == 410
    assert (
        key_status(plane, "victim", key_id) == "Inactive"
    )  # the replayed deny did not undo or redo anything


def test_an_approval_after_its_fifteen_minutes_is_not_honoured(plane):
    from pathtrace.respond.handlers.approve_callback import handler

    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    held = {}

    def waiter(token):
        held["id"] = latest_approval_id(plane)
        plane.clock.advance(901)
        held["reply"] = handler(http_event("/approve", held["id"]), None)
        return plane.sfn.answers.get(token, ("timeout",))

    result = run_workflow(plane, state, waiter)
    assert held["reply"]["statusCode"] == 410 and "RecordDenied" in result.path
    assert key_status(plane, "victim", key_id) == "Active"


@pytest.mark.parametrize(
    ("event", "code"),
    [
        (http_event("/approve", "x" * 30, email=None), 403),
        (http_event("/approve", "short"), 400),
        (http_event("/approve", "../../etc/passwd" + "a" * 20), 400),
        (http_event("/approve", "a" * 30), 410),
        (http_event("/other", "a" * 30), 404),
    ],
)
def test_the_approval_endpoint_refuses_what_it_should(plane, event, code):
    from pathtrace.respond.handlers.approve_callback import handler

    runtime.set_runtime(plane.rt)
    assert handler(event, None)["statusCode"] == code


def test_an_answer_without_a_signed_in_identity_does_not_use_up_the_approval(plane):
    from pathtrace.respond.handlers.approve_callback import handler

    switch(plane, "true")
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    state = start_polled(plane)
    seen = {}

    def waiter(token):
        approval = latest_approval_id(plane)
        seen["anonymous"] = handler(http_event("/approve", approval, email=None), None)["statusCode"]
        handler(http_event("/approve", approval), None)
        return plane.sfn.answers.get(token, ("timeout",))

    run_workflow(plane, state, waiter)
    assert seen["anonymous"] == 403 and key_status(plane, "victim", key_id) == "Inactive"


def test_the_page_never_echoes_what_it_was_given(plane):
    from pathtrace.respond.handlers.approve_callback import handler

    runtime.set_runtime(plane.rt)
    reply = handler(http_event("/approve", "<script>alert(1)</script>" + "a" * 20), None)
    assert reply["statusCode"] == 400 and "<script>" not in reply["body"]


# ---------- failures and the steps that must not stop a response ----------


def test_a_failed_check_fails_the_run_and_says_so(plane, monkeypatch):
    switch(plane, "true")
    group, _, body = open_group(plane)
    state = start(plane, body)
    monkeypatch.setattr(REMEDIATIONS["revoke_sg_rule"], "verify", lambda *a: "the rule is still present")
    result = run_workflow(plane, state)
    assert result.status == "FAILED" and result.error == "ResponseFailed"
    assert result.path[-3:] == ["VerifyAction", "NotifyFailure", "Failed"]
    stored = plane.rt.store.get_run(state["run"]["key"])
    assert stored["status"] == "failed" and "VerificationFailed" in stored["detail"]
    assert stored["t3"] is not None and stored["t4"] is None
    (mail,) = plane.emails()
    assert "FAILED" in mail["subject"]
    assert plane.rt.store.get_undo(state["run"]["run_id"]) is not None  # the change can be reversed


def test_a_failing_remediation_is_reported_and_leaves_its_undo_record(plane, monkeypatch):
    switch(plane, "true")
    group, _, body = open_group(plane)
    state = start(plane, body)

    def boom(self, target, before, aws):
        raise RuntimeError("EC2 is down")

    monkeypatch.setattr(type(REMEDIATIONS["revoke_sg_rule"]), "apply", boom)
    result = run_workflow(plane, state)
    assert result.status == "FAILED" and result.path[-3:] == [
        "Remediate_revoke_sg_rule",
        "NotifyFailure",
        "Failed",
    ]
    assert plane.rt.store.get_run(state["run"]["key"])["status"] == "failed"
    assert len(live_rules(plane, group)) == 1


def test_a_broken_otx_lookup_does_not_stop_the_response(plane):
    switch(plane, "true")

    class Broken:
        errors: list[str] = []

        def lookup(self, ip):
            raise RuntimeError("OTX is down")

        def enrich(self, alert, events):
            raise RuntimeError("OTX is down")

    plane.rt._otx = (True, Broken())
    group, _, body = open_group(plane)
    result = run_workflow(plane, start(plane, body))
    assert result.status == "SUCCEEDED" and "Remediate_revoke_sg_rule" in result.path
    assert live_rules(plane, group) == []


def test_a_notify_only_rule_is_recorded_and_emailed_without_a_change(plane):
    switch(plane, "true")
    root = cases()["PT-D09"]["positive"]
    state = start(plane, root)
    assert state["run"]["rule_id"] == "PT-D09" and state["run"]["mode"] == "notify"
    result = run_workflow(plane, state)
    assert result.path[-3:] == ["RouteChoice", "RecordOnly", "Done"]
    assert plane.rt.store.get_run(state["run"]["key"])["status"] == "done"
    assert len(plane.emails()) == 1


def test_a_rule_whose_action_needs_a_person_to_judge_is_recorded_not_acted_on(plane):
    switch(plane, "true")
    state = start(plane, cases()["PT-D20"]["positive"])
    assert state["run"]["action"] == "restore_auth"
    stored_before = plane.rt.store.get_run(state["run"]["key"])
    assert stored_before["status"] == "received"
    result = run_workflow(plane, state)
    assert "RecordOnly" in result.path and "RequestApproval" not in result.path
    assert "restore_auth" in plane.rt.store.get_run(state["run"]["key"])["detail"]


def test_a_severity_below_the_minimum_is_recorded_not_acted_on(plane):
    switch(plane, "true")
    plane.aws.settings = type(plane.aws.settings)(
        **{**plane.aws.settings.__dict__, "auto_min_severity": "critical"}
    )
    group, _, body = open_group(plane)
    result = run_workflow(plane, start(plane, body))
    assert "RecordOnly" in result.path and len(live_rules(plane, group)) == 1


# ---------- duplicates and replays ----------


def test_the_same_event_delivered_twice_starts_one_workflow(plane):
    switch(plane, "true")
    _, _, body = open_group(plane)
    start(plane, body)
    from tests.unit.respond_world import deliver

    assert deliver(plane, body) == {"batchItemFailures": []}
    assert len(plane.sfn.started) == 1


def test_an_event_that_fails_to_start_a_workflow_can_be_delivered_again(plane, monkeypatch):
    _, _, body = open_group(plane)
    from tests.unit.respond_world import deliver

    real = plane.sfn.start_execution

    def down(**kwargs):
        raise RuntimeError("Step Functions is down")

    monkeypatch.setattr(plane.sfn, "start_execution", down)
    assert deliver(plane, body)["batchItemFailures"] == [{"itemIdentifier": "m-1"}]
    assert plane.rt.store.list_runs() == []  # the half-made run was removed, so the retry is not a duplicate
    monkeypatch.setattr(plane.sfn, "start_execution", real)
    assert deliver(plane, body) == {"batchItemFailures": []} and len(plane.sfn.started) == 1


def test_a_message_that_is_not_an_event_is_reported_alone(plane):
    from tests.unit.respond_world import sqs_record

    runtime.set_runtime(plane.rt)
    from pathtrace.respond.handlers.ingest import handler

    _, _, good = open_group(plane)
    batch = {
        "Records": [sqs_record({"hello": "world"}, message_id="bad"), sqs_record(good, message_id="good")]
    }
    assert handler(batch, None)["batchItemFailures"] == [{"itemIdentifier": "bad"}]
    assert len(plane.sfn.started) == 1


def test_a_replayed_event_is_run_but_kept_out_of_the_metrics(plane):
    switch(plane, "true")
    group, _, body = open_group(plane)
    body["replay-name"] = "after-rule-fix"
    state = start(plane, body)
    assert state["run"]["replay"] is True
    run_workflow(plane, state)
    assert live_rules(plane, group) == []  # the response still ran
    assert not {"MTTD", "MTTR"} & metric_names(plane)
    assert export_runs(plane.rt.store).replays == 1
    assert metrics.summarise(plane.rt.store.list_runs()) == []


# ---------- M8: ten runs ----------


def test_ten_runs_give_mttd_and_mttr_for_regional_and_global_delivery_separately(plane):
    switch(plane, "true")
    for n in range(10):
        plane.clock.advance(700)  # past the cooldown, and a new moment each time
        at = plane.clock() - timedelta(seconds=20 + n)
        group, ids = make_group(plane, name=f"web-{n}")
        body = open_ssh_envelope(group, name=f"m8-{n}", at=at, rule_id=ids[0])
        state = start(plane, body, sent=at + timedelta(seconds=2))
        assert run_workflow(plane, state).status == "SUCCEEDED"
    key_id = make_user(plane, "victim")
    polled_key_event(plane, "victim", key_id)
    plane.clock.advance(300)  # LookupEvents shows an event minutes after the call
    run_workflow(plane, start_polled(plane), answer(plane, "/approve"))

    rows = metrics.summarise(plane.rt.store.list_runs())
    by = {(r["delivery"], r["mode"]): r for r in rows}
    assert set(by) == {("regional", "auto"), ("global", "human")}
    regional, polled = by[("regional", "auto")], by[("global", "human")]
    assert regional["runs"] == 10 and regional["mttd"]["n"] == 10 and regional["mttr"]["n"] == 10
    assert 20 <= regional["mttd"]["median"] < 40 and regional["mttr"]["max"] < 120
    assert polled["mttd"]["median"] > regional["mttd"]["max"]  # the polled path is slower, and is not hidden
    table = metrics.format_summary(rows)
    assert "regional" in table and "global" in table and "met" in table

    exported = export_runs(plane.rt.store)
    assert len(exported.runs) == 11 and not exported.invalid
    assert {r["status"] for r in exported.runs} == {"done"}
