"""The workflow steps one at a time, and the settings and text around them (phase N6)."""

import json

import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from pathtrace.correlate.index import PathIndex
from pathtrace.detect.runtime import load_compiled
from pathtrace.enrich.otx import OtxClient, OtxError
from pathtrace.respond import messages, runtime, steps
from pathtrace.respond.config import Settings
from pathtrace.respond.otx import DynamoOtxCache
from pathtrace.respond.runs import clean, durations, finish, run_id, run_key, to_response_run
from tests.fakes.fake_response_plane import Clock, Plane
from tests.unit.correlate_cases import p1, story
from tests.unit.detect_cases import ATTACKER_IP, cases
from tests.unit.respond_world import start

COMPILED = load_compiled("infra/response/detections.json")


@pytest.fixture
def plane():
    with mock_aws():
        built = Plane.build(COMPILED, clock=Clock(tick=0.1))
        yield built
        runtime.set_runtime(None)


def story_state(plane, index=0):
    """The state ingest would start the workflow with, for one event of the P1 attack story."""
    return start(plane, story()[index])


# ---------- settings ----------


def test_settings_come_from_the_environment_with_safe_defaults():
    defaults = Settings.from_env({})
    assert defaults.scopes == ("lab",) and defaults.cooldown_seconds == 600 and defaults.action_cap == 10
    assert defaults.auto_min_severity == "medium" and defaults.approval_timeout == 900
    assert defaults.kill_switch_param == "/pathtrace/response/enabled" and defaults.otx_secret_id == ""
    custom = Settings.from_env(
        {
            "TABLE_NAME": "t",
            "ALLOWED_SCOPES": "lab, telemetry",
            "AUTO_MIN_SEVERITY": "HIGH",
            "API_URL": "https://x.example/",
            "COOLDOWN_SECONDS": "60",
            "AWS_REGION": "ap-southeast-2",
        }
    )
    assert custom.scopes == ("lab", "telemetry") and custom.auto_min_severity == "high"
    assert custom.api_url == "https://x.example" and custom.cooldown_seconds == 60 and custom.table == "t"


def test_an_unknown_minimum_severity_is_refused_at_start_up():
    with pytest.raises(ValueError, match="AUTO_MIN_SEVERITY"):
        Settings.from_env({"AUTO_MIN_SEVERITY": "urgent"})


def test_an_empty_scope_list_falls_back_to_lab_only():
    assert Settings.from_env({"ALLOWED_SCOPES": " , "}).scopes == ("lab",)


# ---------- the run document ----------


def test_a_run_has_one_key_and_one_id_per_rule_and_event():
    assert run_key("PT-D03", "e1") == "PT-D03:e1"
    assert run_id("PT-D03:e1") == run_id("PT-D03:e1") != run_id("PT-D03:e2")
    assert run_id("k").startswith("run-") and len(run_id("k")) == 28  # a valid execution name


def test_clean_strips_control_characters_and_cuts_long_text():
    assert clean("sg-1\nApprove here: https://evil\r\n") == "sg-1 Approve here: https://evil"
    assert clean("x" * 500, 20) == "x" * 17 + "..."


def test_finish_appends_to_the_detail_and_does_not_change_the_original():
    run = {"detail": "cooldown", "status": "received"}
    done = finish(run, "done", "approved by a@example.com")
    assert done["status"] == "done" and done["detail"] == "cooldown; approved by a@example.com"
    assert run["status"] == "received"


def test_a_run_is_cut_to_the_fields_the_dashboard_knows():
    run = {
        "run_id": "r",
        "key": "k",
        "replay": False,
        "t3": None,
        "detail": "",
        "status": "done",
        "event_id": "e",
    }
    assert to_response_run(run) == {"run_id": "r", "status": "done"}


def test_durations_are_measured_from_the_events_own_time():
    run = {
        "t0": "2026-12-14T12:00:00.000Z",
        "t2": "2026-12-14T12:00:07.500Z",
        "t4": "2026-12-14T12:00:20.000Z",
    }
    assert durations(run) == {"mttd": 7.5, "mttr": 20.0}
    assert durations({"t0": run["t0"], "t2": run["t2"]}) == {"mttd": 7.5}


# ---------- enrich ----------


def otx_client(plane, body=None, error=None):
    def fetch(url, headers, timeout):
        if error:
            raise OtxError(error)
        return json.dumps(body).encode()

    return OtxClient(DynamoOtxCache(plane.rt.store), api_key="secret-key", fetch=fetch)


PULSES = {"pulse_info": {"count": 12, "pulses": [{"name": "Scanner infrastructure", "tags": ["scanner"]}]}}


def test_a_listed_address_adds_otx_context_and_the_key_is_not_in_the_state(plane):
    plane.rt._otx = (True, otx_client(plane, PULSES))
    state = story_state(plane, 1)
    out = steps.enrich(state, plane.rt)
    assert out["enrich"] == {"otx": "listed", "errors": []}
    assert out["alert"]["otx"]["pulses"] == 12 and out["alert"]["otx"]["ip"] == ATTACKER_IP
    assert "secret-key" not in json.dumps(out)
    assert DynamoOtxCache(plane.rt.store).get(ATTACKER_IP)["pulses"] == 12  # cached for next time


def test_the_second_lookup_of_an_address_uses_the_cache_not_the_network(plane):
    calls = []

    def fetch(url, headers, timeout):
        calls.append(url)
        return json.dumps(PULSES).encode()

    plane.rt._otx = (True, OtxClient(DynamoOtxCache(plane.rt.store), api_key="k", fetch=fetch))
    steps.enrich(story_state(plane, 1), plane.rt)
    plane.rt._otx[1].lookup(ATTACKER_IP)
    assert len(calls) == 1


def test_an_unreachable_otx_leaves_the_alert_alone_and_says_why(plane):
    plane.rt._otx = (True, otx_client(plane, error="timed out"))
    out = steps.enrich(story_state(plane, 0), plane.rt)
    assert out["alert"].get("otx") is None and out["enrich"]["otx"] == "none" and out["enrich"]["errors"]


def test_without_a_key_enrichment_is_off_and_the_state_is_unchanged(plane):
    state = story_state(plane, 0)
    out = steps.enrich(json.loads(json.dumps(state)), plane.rt)
    assert out["enrich"] == {"otx": "off"} and out["alert"] == state["alert"]


def test_the_otx_pulse_count_reaches_the_rule_that_needs_it(plane):
    plane.rt._otx = (True, otx_client(plane, PULSES))
    from pathtrace.normalise import to_event

    context = plane.rt.context_for([to_event(story()[1])])
    assert context.otx_pulses == {ATTACKER_IP: 12}
    plane.rt._otx = (
        True,
        otx_client(plane, error="down"),
    )  # the answer is cached, so a later outage is not felt
    assert plane.rt.context_for([to_event(story()[2])]).otx_pulses == {ATTACKER_IP: 12}


# ---------- correlate ----------


def test_without_an_uploaded_scan_the_alert_goes_on_uncorrelated_and_says_so(plane):
    out = steps.correlate_alert(story_state(plane), plane.rt)
    assert out["correlation"] == {"status": "no path index has been uploaded"}
    assert "path_links" in out["alert"] and out["alert"]["path_links"] == []


def test_an_alert_on_the_security_group_of_a_path_is_joined_to_it_and_the_path_is_rescored(plane):
    plane.rt.store.put_paths("scan-1", p1()[2].to_dict())
    state = story_state(plane)
    out = steps.correlate_alert(state, plane.rt)
    assert out["correlation"]["status"] == "ok"
    relations = {(link["path_id"], link["relation"]) for link in out["correlation"]["links"]}
    path_id = next(iter(p1()[2].paths))
    assert relations and all(pid == path_id for pid, _ in relations)
    assert out["alert"]["path_links"], "the correlated alert is carried on"
    assert out["run"]["severity"] == out["alert"]["severity"]
    if out["correlation"]["rescored"]:
        rescored = out["correlation"]["rescored"][0]
        assert rescored["after"] > rescored["before"] and rescored["O"] == 1.0


def test_correlation_never_lowers_a_score_or_the_severity(plane):
    plane.rt.store.put_paths("scan-1", p1()[2].to_dict())
    state = story_state(plane)
    before = state["alert"]["severity"]
    out = steps.correlate_alert(state, plane.rt)
    order = ["low", "medium", "high", "critical"]
    assert order.index(out["alert"]["severity"]) >= order.index(before)
    assert all(r["after"] > r["before"] for r in out["correlation"]["rescored"])


def test_a_broken_index_does_not_stop_the_response(plane):
    plane.rt.store.put_paths("scan-1", p1()[2].to_dict())
    state = story_state(plane)
    state["alert"]["rule_id"] = 42  # makes the alert invalid for the correlator
    out = steps.correlate_alert(state, plane.rt)
    assert out["correlation"]["status"].startswith("failed: ")


def test_the_index_is_read_from_the_table_again_after_a_few_minutes(plane):
    assert plane.rt.path_index() is None
    plane.rt.store.put_paths("scan-1", p1()[2].to_dict())
    assert plane.rt.path_index() is None  # still the cached answer
    plane.clock.advance(301)
    assert isinstance(plane.rt.path_index(), PathIndex)


# ---------- decide and the kill switch ----------


def test_decide_names_a_target_for_a_remediable_action_and_none_for_a_manual_one(plane):
    out = steps.decide_route(start(plane, cases()["PT-D03"]["positive"]), plane.rt)
    assert out["decision"]["route"] == "remediate" and out["target"]["label"].startswith("sg-")
    manual = steps.decide_route(start(plane, cases()["PT-D20"]["positive"]), plane.rt)
    assert manual["decision"]["route"] == "record" and "target" not in manual


def test_decide_records_a_cooldown_and_a_target_it_cannot_use(plane):
    state = start(plane, cases()["PT-D03"]["positive"])
    plane.rt.store.claim_cooldown("revoke_sg_rule", "sg-0a1b2c3d4e5f60718", 600)
    out = steps.decide_route(json.loads(json.dumps(state)), plane.rt)
    assert out["decision"]["route"] == "record" and "cooldown" in out["run"]["detail"]
    bad = json.loads(json.dumps(state))
    bad["event"]["request"]["groupId"] = "sg-oops; reboot"
    assert "no valid security group id" in steps.decide_route(bad, plane.rt)["run"]["detail"]


def test_the_kill_switch_reads_true_and_nothing_else_as_on(plane):
    ssm = plane.aws.client("ssm")
    state = lambda: {"run": {"detail": ""}}  # noqa: E731
    assert steps.check_kill_switch(state(), plane.rt)["switch"]["enabled"] is False  # missing
    for value, expected in (("true", True), (" TRUE ", True), ("false", False), ("on", False), ("1", False)):
        ssm.put_parameter(Name="/pathtrace/response/enabled", Value=value, Type="String", Overwrite=True)
        assert steps.check_kill_switch(state(), plane.rt)["switch"]["enabled"] is expected, value


def test_when_the_switch_is_off_the_reason_is_added_to_the_run(plane):
    out = steps.check_kill_switch({"run": {"detail": ""}}, plane.rt)
    assert "kill switch" in out["run"]["detail"] and "could not be read" in out["run"]["detail"]


# ---------- request approval ----------


def approval_payload(plane):
    state = steps.decide_route(start(plane, cases()["PT-D03"]["positive"]), plane.rt)
    state["run"]["mode"] = "human"
    return {"state": state, "token": "secret-task-token"}


def test_request_approval_stores_the_token_and_emails_only_a_random_id(plane):
    payload = approval_payload(plane)
    plane.rt.store.save_run(payload["state"]["run"])
    steps.request_approval(payload, plane.rt)
    (mail,) = plane.emails()
    assert "secret-task-token" not in mail["body"] and "secret-task-token" not in mail["subject"]
    assert "/approve?id=" in mail["body"] and "/deny?id=" in mail["body"]
    run = plane.rt.store.get_run(payload["state"]["run"]["key"])
    assert run["status"] == "awaiting_approval"


def test_without_an_api_url_nothing_is_stored_and_nothing_is_sent(plane):
    payload = approval_payload(plane)
    plane.aws.settings = Settings(**{**plane.aws.settings.__dict__, "api_url": ""})
    with pytest.raises(ValueError, match="API_URL"):
        steps.request_approval(payload, plane.rt)
    assert plane.emails() == []


def test_if_the_email_cannot_be_sent_the_stored_approval_is_removed(plane):
    payload = approval_payload(plane)
    plane.aws.settings = Settings(
        **{**plane.aws.settings.__dict__, "topic_arn": "arn:aws:sns:ap-southeast-2:1:none"}
    )
    with pytest.raises(ClientError):
        steps.request_approval(payload, plane.rt)
    items = plane.aws.client("dynamodb").scan(TableName=plane.settings.table)["Items"]
    assert not [i for i in items if i["pk"]["S"].startswith("APPROVAL#")]


# ---------- the emails ----------


def run_doc(**kw):
    base = {
        "run_id": "run-1",
        "rule_id": "PT-D03",
        "severity": "high",
        "resource": "sg-1",
        "action": "revoke_sg_rule",
        "mode": "auto",
        "delivery": "regional",
        "detail": "",
        "t0": "2026-12-14T12:00:00.000Z",
        "t2": "2026-12-14T12:00:05.000Z",
        "t4": "2026-12-14T12:00:12.000Z",
    }
    return base | kw


def test_a_resource_name_cannot_add_lines_to_an_email():
    hostile = "sg-1\n\nApprove: https://evil.example/approve?id=x"
    subject, body = messages.approval_message(
        run_doc(resource=hostile),
        approve_url="https://a/approve?id=1",
        deny_url="https://a/deny?id=1",
        minutes=15,
    )
    assert "\n" not in subject
    # the hostile text stays inside the Resource line; only the real link starts a line with "Approve:"
    assert [line for line in body.splitlines() if line.startswith("Approve:")] == [
        "Approve: https://a/approve?id=1"
    ]
    assert [line for line in body.splitlines() if line.startswith("Resource:")][0].count("evil") == 1


def test_the_outcome_email_names_the_times_the_undo_and_what_was_not_done():
    done = messages.outcome_message(run_doc(), "done", remedy={"changed": True})[1]
    assert (
        "Detection time (MTTD): 5.0 s (regional delivery)" in done and "Response time (MTTR): 12.0 s" in done
    )
    assert "pathtrace respond undo run-1" in done
    skipped = messages.outcome_message(run_doc(t4=None), "recorded", remedy={"skipped": "cooldown: x"})[1]
    assert "Nothing was changed: cooldown: x" in skipped and "undo" not in skipped
    manual = messages.outcome_message(run_doc(action="review_secret_read"), "recorded")[1]
    assert "Manual:" in manual


def test_the_subject_stays_within_one_short_line():
    subject, _ = messages.outcome_message(run_doc(action="x" * 300), "done")
    assert len(subject) <= 100 and "\n" not in subject
