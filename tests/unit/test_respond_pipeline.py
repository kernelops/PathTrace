"""The two doors into the workflow: events from SQS, and the poller that reads CloudTrail in us-east-1."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from moto import mock_aws

from pathtrace.detect.runtime import load_compiled
from pathtrace.respond import metrics, pipeline, runtime
from pathtrace.respond.pipeline import sent_time
from tests.fakes.fake_response_plane import Clock, Plane
from tests.unit.detect_cases import cases, polled_cases
from tests.unit.respond_world import deliver, start

COMPILED = load_compiled("infra/response/detections.json")


@pytest.fixture
def plane():
    with mock_aws():
        built = Plane.build(COMPILED, clock=Clock(tick=0.1))
        runtime.set_runtime(built.rt)
        yield built
        runtime.set_runtime(None)


def metric_dimensions(plane, name):
    listed = plane.aws.client("cloudwatch").list_metrics(Namespace="PathTrace/Response", MetricName=name)
    return {tuple((d["Name"], d["Value"]) for d in m["Dimensions"]) for m in listed["Metrics"]}


def polled(rule_id, kind="positive"):
    return polled_cases()[rule_id][kind]


# ---------- ingest ----------


def test_sqs_sent_time_is_read_from_the_message_attributes():
    record = {"attributes": {"SentTimestamp": "1781179171000"}}
    assert sent_time(record) == datetime.fromtimestamp(1781179171, tz=UTC)
    for bad in (
        {},
        {"attributes": {}},
        {"attributes": {"SentTimestamp": "soon"}},
        {"attributes": {"SentTimestamp": None}},
    ):
        assert sent_time(bad) is None


def test_every_regional_rule_fires_through_ingest_on_its_positive_sample(plane):
    regional = [
        r
        for r, meta in COMPILED["rules"].items()
        if "pattern" in meta and "aws" in meta["runs_in"] and not meta["needs"]
    ]
    assert len(regional) >= 9
    for rule_id in regional:
        before = len(plane.sfn.started)
        assert deliver(plane, cases()[rule_id]["positive"]) == {"batchItemFailures": []}
        fired = {e["input"]["run"]["rule_id"] for e in plane.sfn.started[before:]}
        assert rule_id in fired, f"{rule_id} did not start a workflow"


def test_no_negative_sample_starts_a_workflow(plane):
    for rule_id, meta in COMPILED["rules"].items():
        if "pattern" in meta and "aws" in meta["runs_in"] and not meta["needs"]:
            deliver(plane, cases()[rule_id]["negative"])
    assert plane.sfn.started == []


def test_a_rule_that_cannot_run_for_want_of_context_is_counted_as_a_gap(plane):
    deliver(plane, cases()["PT-D03"]["positive"])  # D10 and D11 also match the pattern and need more
    assert ("Rule", "PT-D10") in {d for dims in metric_dimensions(plane, "RulesSkipped") for d in dims}


def test_context_uploaded_with_the_scan_lets_those_rules_run(plane):
    from tests.unit.detect_cases import CONTEXT

    plane.rt.store.put_context(CONTEXT.to_dict())
    deliver(plane, cases()["PT-D13"]["positive"])
    assert {e["input"]["run"]["rule_id"] for e in plane.sfn.started} == {"PT-D13"}


def test_the_state_carries_the_normalised_event_and_the_alert(plane):
    state = start(plane, cases()["PT-D03"]["positive"])
    assert state["event"]["api"] == {
        "service": "ec2.amazonaws.com",
        "operation": "AuthorizeSecurityGroupIngress",
    }
    assert state["alert"]["rule_id"] == "PT-D03" and state["alert"]["event_ids"] == [
        state["event"]["event_id"]
    ]
    assert state["run"]["event_id"] == state["event"]["event_id"] and state["run"]["delivery"] == "regional"


# ---------- the poller ----------


def test_the_first_poll_asks_for_the_overlap_and_reads_every_call_in_one_query(plane):
    summary = pipeline.poll_once(plane.rt)
    assert summary["polled"] is True and summary["fetched"] == 0 and summary["started"] == []
    (call,) = plane.cloudtrail.calls
    assert "LookupAttributes" not in call  # rules about every call need an unfiltered read
    assert call["MaxResults"] == 50
    assert call["EndTime"] - call["StartTime"] == timedelta(minutes=15)


def test_polled_global_events_start_runs_marked_global(plane):
    plane.cloudtrail.items = [polled("PT-D05"), polled("PT-D06")]
    summary = pipeline.poll_once(plane.rt)
    assert summary["fetched"] == 2 and summary["alerts"] == 2 and len(summary["started"]) == 2
    runs = {e["input"]["run"]["rule_id"]: e["input"]["run"] for e in plane.sfn.started}
    assert set(runs) == {"PT-D05", "PT-D06"} and {r["delivery"] for r in runs.values()} == {"global"}


def test_a_poll_follows_the_pages_until_there_are_none(plane):
    plane.cloudtrail.items = [
        polled("PT-D05"),
        polled("PT-D06"),
        polled("PT-D07"),
        polled("PT-D08"),
        polled("PT-D05", "negative"),
    ]
    pipeline.poll_once(plane.rt)
    assert len(plane.cloudtrail.calls) == 3 and [c.get("NextToken") for c in plane.cloudtrail.calls] == [
        None,
        "2",
        "4",
    ]
    assert len(plane.sfn.started) == 4


def test_an_event_the_last_poll_returned_again_is_not_run_again(plane):
    plane.cloudtrail.items = [polled("PT-D05")]
    first = pipeline.poll_once(plane.rt)
    plane.clock.advance(60)
    second = pipeline.poll_once(plane.rt)  # the overlap makes CloudTrail return it again
    assert len(first["started"]) == 1 and second["started"] == [] and second["duplicates"] == 1
    assert len(plane.sfn.started) == 1


def test_an_event_that_arrives_by_both_doors_makes_one_run(plane):
    deliver(plane, cases()["PT-D09"]["positive"])  # EventBridge
    plane.cloudtrail.items = [polled("PT-D09")]  # and the poller sees the same CloudTrail event
    summary = pipeline.poll_once(plane.rt)
    assert summary["alerts"] >= 1 and summary["started"] == []
    assert len(plane.sfn.started) == 1 and plane.sfn.started[0]["input"]["run"]["delivery"] == "regional"


def test_the_watermark_moves_to_the_newest_event_and_never_back(plane):
    plane.cloudtrail.items = [polled("PT-D05")]
    pipeline.poll_once(plane.rt)
    mark = plane.rt.store.get_watermark()
    assert mark is not None
    plane.clock.advance(3600)
    plane.cloudtrail.items = []
    pipeline.poll_once(plane.rt)
    later = plane.rt.store.get_watermark()
    assert later > mark
    calls = plane.cloudtrail.calls
    assert (
        calls[-1]["StartTime"] < later
    )  # the next window starts before the watermark: late events are caught


def test_a_quiet_stretch_is_not_reported_as_a_gap(plane):
    for _ in range(20):  # more than three hours with no events, polled every ten minutes
        pipeline.poll_once(plane.rt)
        plane.clock.advance(600)
    spans = [c["EndTime"] - c["StartTime"] for c in plane.cloudtrail.calls[1:]]
    assert max(spans) <= timedelta(minutes=41) and min(spans) >= timedelta(minutes=39)  # it does not grow
    assert not metric_dimensions(plane, "PollTruncated")


def test_a_poll_that_hit_the_page_limit_is_counted(plane, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_PAGES", 2)
    plane.cloudtrail.items = [polled("PT-D05", "negative")] * 7
    summary = pipeline.poll_once(plane.rt)
    assert summary["truncated"] is True and metric_dimensions(plane, "PollTruncated")


def test_rules_that_need_context_the_poller_lacks_are_listed_in_the_summary_and_counted(plane):
    plane.cloudtrail.items = [polled("PT-D05")]
    summary = pipeline.poll_once(plane.rt)
    assert {"PT-D10", "PT-D11"} <= set(summary["skipped_rules"])
    names = {d for dims in metric_dimensions(plane, "RulesSkipped") for d in dims}
    assert ("Rule", "PT-D11") in names


def test_a_failed_poll_does_not_move_the_watermark_or_forget_the_events(plane, monkeypatch):
    plane.cloudtrail.items = [polled("PT-D05")]

    def down(**kwargs):
        raise RuntimeError("Step Functions is down")

    monkeypatch.setattr(plane.sfn, "start_execution", down)
    with pytest.raises(RuntimeError):
        pipeline.poll_once(plane.rt)
    assert (
        plane.rt.store.get_watermark() is None
        and plane.rt.store.known(["d327dd8b-90ad-5e7f-afde-dab856f6a88f"]) == set()
    )
    monkeypatch.undo()
    assert len(pipeline.poll_once(plane.rt)["started"]) == 1  # the next poll still finds it


def test_a_polled_item_that_is_not_a_cloudtrail_record_is_skipped_not_fatal(plane):
    plane.cloudtrail.items = [{"EventId": "x", "CloudTrailEvent": "not json"}, polled("PT-D05")]
    summary = pipeline.poll_once(plane.rt)
    assert summary["fetched"] == 2 and len(summary["started"]) == 1


def test_the_poll_handler_returns_the_summary(plane):
    from pathtrace.respond.handlers.poll import handler

    plane.cloudtrail.items = [polled("PT-D05")]
    assert handler({}, None)["started"]


def test_a_rule_set_with_nothing_to_poll_does_nothing(plane):
    rules = {k: v for k, v in COMPILED["rules"].items() if "poll" not in v}
    plane.rt._compiled = {**COMPILED, "rules": rules}
    assert pipeline.poll_once(plane.rt) == {"polled": False} and plane.cloudtrail.calls == []


# ---------- metrics published by the pipeline ----------


def test_the_summary_json_of_a_poll_is_plain_data(plane):
    plane.cloudtrail.items = [polled("PT-D05")]
    json.dumps(pipeline.poll_once(plane.rt))
    assert metrics.summarise([]) == []
