"""Rules fed by polling CloudTrail in us-east-1: delivery, the compiled form, channels and the poller."""

import ast
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pathtrace.detect import compiler, poll
from pathtrace.detect.rules import load_rule, load_rules
from pathtrace.detect.runtime import evaluate, load_compiled, reaches
from pathtrace.normalise import to_event
from tests.unit.detect_cases import CONTEXT, OUT, cases, polled_cases
from tests.unit.test_detect_rules import write_rule

ROOT = Path(__file__).resolve().parents[2]
RULES = load_rules()
COMPILED = load_compiled(ROOT / "infra" / "response" / "detections.json")
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
GLOBAL = {"PT-D05", "PT-D06", "PT-D07", "PT-D08"}
BOTH = {"PT-D09", "PT-D10", "PT-D11"}


def items(kind: str, rules=GLOBAL | BOTH) -> list[dict]:
    return [polled_cases()[r][kind] for r in sorted(rules)]


# ---------- which rules are delivered how ----------


def test_the_iam_rules_are_polled_and_the_rules_about_every_call_are_both():
    by_delivery = {d: {r.id for r in RULES if r.delivery == d} for d in ("regional", "global", "both")}
    assert by_delivery["global"] == GLOBAL and by_delivery["both"] == BOTH
    assert by_delivery["regional"] == {r.id for r in RULES} - GLOBAL - BOTH


def test_every_global_rule_watches_a_service_that_is_recorded_in_us_east_1():
    for rule in RULES:
        if rule.delivery == "global":
            assert rule.eventbridge["detail"]["eventSource"] == ["iam.amazonaws.com"], rule.id


def test_the_regional_rules_name_services_that_are_recorded_in_the_accounts_region():
    for rule in RULES:
        sources = (rule.eventbridge or {}).get("detail", {}).get("eventSource") or []
        if rule.delivery == "regional":
            assert not {"iam.amazonaws.com", "signin.amazonaws.com", "sts.amazonaws.com"} & set(sources), (
                rule.id
            )


def test_a_polled_rule_must_run_in_aws(tmp_path):
    with pytest.raises(ValueError, match="must still run in AWS"):
        load_rule(write_rule(tmp_path, delivery="global", runs_in=["offline"], eventbridge=None))


def test_an_unknown_delivery_is_refused(tmp_path):
    with pytest.raises(ValueError, match="delivery"):
        load_rule(write_rule(tmp_path, delivery="sometimes"))


def test_the_default_is_regional_and_a_rule_knows_how_it_is_fed(tmp_path):
    rule = load_rule(write_rule(tmp_path))
    assert rule.delivery == "regional" and rule.event_bridge_rule and not rule.polled
    by_id = {r.id: r for r in RULES}
    assert by_id["PT-D05"].polled and not by_id["PT-D05"].event_bridge_rule
    assert by_id["PT-D10"].polled and by_id["PT-D10"].event_bridge_rule


# ---------- the compiled file ----------


def test_a_global_rule_has_no_eventbridge_pattern_and_a_both_rule_keeps_it():
    rules = COMPILED["rules"]
    for rule_id in GLOBAL:
        assert "pattern" not in rules[rule_id] and "state" not in rules[rule_id]
        assert rules[rule_id]["delivery"] == "global" and rules[rule_id]["poll"]["lookups"]
    for rule_id in BOTH:
        assert "pattern" in rules[rule_id] and "poll" in rules[rule_id]
    assert "poll" not in rules["PT-D03"] and rules["PT-D03"]["delivery"] == "regional"


def test_the_event_names_become_lookup_queries():
    rules = COMPILED["rules"]
    names = [q["AttributeValue"] for q in rules["PT-D05"]["poll"]["lookups"]]
    assert names == ["CreateUser", "CreateAccessKey", "CreateLoginProfile"]
    assert {q["AttributeKey"] for q in rules["PT-D05"]["poll"]["lookups"]} == {"EventName"}
    assert [q["AttributeValue"] for q in rules["PT-D07"]["poll"]["lookups"]] == ["CreatePolicyVersion"]


def test_a_rule_about_every_call_needs_an_unfiltered_read():
    for rule_id in BOTH:
        assert COMPILED["rules"][rule_id]["poll"]["lookups"] == [], rule_id


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ({"detail": {"eventName": ["A", "B"], "eventSource": ["x.amazonaws.com"]}}, ["A", "B"]),
        ({"detail": {"eventSource": ["x.amazonaws.com"]}}, ["x.amazonaws.com"]),
        (
            {"detail": {"eventName": [{"prefix": "Create"}], "eventSource": ["x.amazonaws.com"]}},
            ["x.amazonaws.com"],
        ),
        ({"detail": {"eventName": [{"prefix": "Create"}]}}, []),
        ({"$or": [{"detail": {"eventName": ["A"]}}], "detail": {"eventName": ["A"]}}, []),
        ({"detail": {"sourceIPAddress": [{"cidr": "0.0.0.0/0"}]}}, []),
        ({"detail-type": ["x"]}, []),
        (None, []),
    ],
)
def test_lookups_for(pattern, expected):
    assert [q["AttributeValue"] for q in compiler.lookups_for(pattern)] == expected


def test_the_compiled_file_is_still_stable_and_current():
    assert compiler.is_current(RULES, ROOT / "infra" / "response" / "detections.json")


# ---------- channels ----------


def event_of(rule_id: str, kind: str = "positive"):
    return to_event(polled_cases()[rule_id][kind])


@pytest.mark.parametrize("rule_id", sorted(GLOBAL))
def test_a_global_rule_fires_only_on_the_global_channel(rule_id):
    event = event_of(rule_id)
    assert {a.rule_id for a in evaluate(event, COMPILED, CONTEXT, channel="global").alerts} == {rule_id}
    assert not evaluate(event, COMPILED, CONTEXT, channel="regional").alerts
    assert {a.rule_id for a in evaluate(event, COMPILED, CONTEXT).alerts} == {
        rule_id
    }  # no channel: every rule


@pytest.mark.parametrize("rule_id", sorted(BOTH))
def test_a_both_rule_fires_on_either_channel(rule_id):
    event = event_of(rule_id)
    for channel in ("global", "regional", None):
        fired = {a.rule_id for a in evaluate(event, COMPILED, CONTEXT, channel=channel).alerts}
        assert rule_id in fired, channel


def test_a_regional_rule_does_not_fire_on_the_global_channel():
    event = to_event(cases()["PT-D03"]["positive"])
    assert {a.rule_id for a in evaluate(event, COMPILED, CONTEXT, channel="regional").alerts} == {"PT-D03"}
    assert not evaluate(event, COMPILED, CONTEXT, channel="global").alerts


def test_reaches():
    assert reaches({"delivery": "both"}, "global") and reaches({"delivery": "both"}, "regional")
    assert reaches({"delivery": "global"}, "global") and not reaches({"delivery": "global"}, "regional")
    assert reaches({}, "regional") and not reaches({}, "global")  # a file with no delivery is regional


def test_the_polled_events_were_recorded_in_us_east_1_and_the_regional_ones_were_not():
    assert {event_of(r).region for r in GLOBAL} == {"us-east-1"}
    assert to_event(cases()["PT-D03"]["positive"]).region == "ap-southeast-2"


# ---------- the plan, the window and the requests ----------


def test_the_plan_from_the_real_rules():
    plan = poll.poll_plan(COMPILED)
    assert plan.region == "us-east-1" and plan.needed
    assert plan.rule_ids == tuple(sorted(GLOBAL | BOTH))
    assert plan.unfiltered  # D09, D10 and D11 look at every call
    assert ("EventName", "CreateUser") in plan.lookups


def test_a_plan_without_the_rules_about_every_call_is_filtered():
    only_iam = {**COMPILED, "rules": {k: v for k, v in COMPILED["rules"].items() if k in GLOBAL}}
    plan = poll.poll_plan(only_iam)
    assert not plan.unfiltered and len(plan.lookups) == len({q for q in plan.lookups}) >= 4
    start, end = NOW - timedelta(minutes=5), NOW
    requests = poll.lookup_requests(plan, start, end)
    assert len(requests) == len(plan.lookups)
    first = requests[0]
    assert first["StartTime"] == start and first["EndTime"] == end and first["MaxResults"] == 50
    assert first["LookupAttributes"] == [{"AttributeKey": "EventName", "AttributeValue": "CreateUser"}]


def test_an_unfiltered_plan_makes_one_request_without_attributes():
    plan = poll.poll_plan(COMPILED)
    requests = poll.lookup_requests(plan, NOW - timedelta(minutes=1), NOW)
    assert len(requests) == 1 and "LookupAttributes" not in requests[0]


def test_nothing_to_poll_means_no_requests():
    regional_only = {**COMPILED, "rules": {"PT-D03": COMPILED["rules"]["PT-D03"]}}
    plan = poll.poll_plan(regional_only)
    assert not plan.needed and poll.lookup_requests(plan, NOW, NOW) == []


def test_the_first_poll_asks_for_the_overlap():
    assert poll.poll_window(None, NOW) == (NOW - timedelta(minutes=15), NOW)


def test_a_later_poll_starts_before_the_watermark_so_late_events_are_not_missed():
    watermark = NOW - timedelta(minutes=2)
    assert poll.poll_window(watermark, NOW) == (watermark - timedelta(minutes=15), NOW)
    assert poll.poll_window(watermark, NOW, overlap=timedelta(minutes=1))[0] == watermark - timedelta(
        minutes=1
    )


def test_a_watermark_from_long_ago_is_cut_to_the_maximum_span():
    start, end = poll.poll_window(NOW - timedelta(days=3), NOW)
    assert end - start == poll.DEFAULT_MAX_SPAN


# ---------- evaluating what a poll returned ----------


def test_polled_items_raise_the_alerts_of_the_rules_they_match():
    result = poll.evaluate_polled(items("positive"), COMPILED, CONTEXT)
    assert sorted(a.rule_id for a in result.evaluation.alerts) == sorted(GLOBAL | BOTH)
    assert result.fetched == 7 and result.invalid == 0 and result.duplicates == 0
    assert len(result.new_ids) == 7 and result.newest is not None


def test_negative_items_raise_nothing():
    result = poll.evaluate_polled(items("negative"), COMPILED, CONTEXT)
    assert not result.evaluation.alerts and len(result.new_ids) == 7


def test_events_an_earlier_poll_returned_are_dropped_not_alerted_twice():
    first = poll.evaluate_polled(items("positive"), COMPILED, CONTEXT)
    again = poll.evaluate_polled(items("positive"), COMPILED, CONTEXT, seen=first.new_ids)
    assert (
        not again.evaluation.alerts and again.duplicates == 7 and again.new_ids == [] and again.newest is None
    )


def test_a_repeat_inside_one_batch_counts_once():
    one = items("positive", {"PT-D05"})
    result = poll.evaluate_polled(one + one, COMPILED, CONTEXT)
    assert [a.rule_id for a in result.evaluation.alerts] == ["PT-D05"] and result.duplicates == 1


def test_items_that_are_not_api_records_are_counted_and_skipped():
    junk = [{"EventId": "x"}, {"CloudTrailEvent": "not json"}, {"CloudTrailEvent": "[]"}]
    result = poll.evaluate_polled([*junk, *items("positive", {"PT-D05"})], COMPILED, CONTEXT)
    assert result.fetched == 4 and result.invalid == 3 and len(result.new_ids) == 1


def test_a_rule_whose_context_is_missing_is_reported_once_not_silenced():
    result = poll.evaluate_polled(items("positive"), COMPILED, None)
    skipped = [s.rule_id for s in result.evaluation.skipped]
    assert "PT-D10" in skipped and "PT-D11" in skipped and len(skipped) == len(set(skipped))
    assert {a.rule_id for a in result.evaluation.alerts} >= {"PT-D05", "PT-D06"}


def test_newest_is_the_latest_event_time_for_the_next_watermark():
    result = poll.evaluate_polled(items("positive"), COMPILED, CONTEXT)
    times = [to_event(i).time for i in items("positive")]
    assert result.newest == max(times)


def test_fresh_events_come_oldest_first():
    events = [to_event(i) for i in items("positive")]
    fresh, dropped = poll.fresh_events(reversed(events), set())
    assert [e.time for e in fresh] == sorted(e.time for e in events) and dropped == 0


# ---------- the committed samples and Lambda safety ----------


def test_the_polled_samples_are_committed_and_named_so_the_pattern_check_ignores_them():
    names = {p.name for p in OUT.iterdir()}
    for rule_id in GLOBAL | BOTH:
        assert f"{rule_id}.polled-positive.json" in names and f"{rule_id}.polled-negative.json" in names
    assert not any(n.endswith(".positive.json") and "polled" in n for n in names)
    sample = json.loads((OUT / "PT-D05.polled-positive.json").read_text(encoding="utf-8"))
    assert {"EventId", "EventName", "CloudTrailEvent"} <= set(sample)
    assert json.loads(sample["CloudTrailEvent"])["awsRegion"] == "us-east-1"


def test_the_poller_imports_only_the_standard_library_and_the_lambda_safe_modules():
    allowed = (
        "pathtrace.schemas",
        "pathtrace.normalise",
        "pathtrace.detect.context",
        "pathtrace.detect.runtime",
    )
    tree = ast.parse((ROOT / "src" / "pathtrace" / "detect" / "poll.py").read_text(encoding="utf-8"))
    names = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module]
    names += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    for name in names:
        top = name.split(".")[0]
        assert top in sys.stdlib_module_names or top == "pathtrace", name
        if top == "pathtrace":
            assert name.startswith(allowed), name


def test_importing_the_poller_does_not_load_yaml_or_the_rule_loader():
    code = (
        "import sys, pathtrace.detect.poll;"
        "bad = [m for m in ('yaml', 'pathtrace.detect.rules', 'pathtrace.detect.compiler',"
        " 'pathtrace.detect.offline', 'pathtrace.detect.patterns') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    done = subprocess.run(  # noqa: S603 - our own interpreter and a fixed program
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_offline_envelope_keeps_the_region_the_call_was_recorded_in():
    from pathtrace.detect.offline import envelope_from_event

    assert envelope_from_event(event_of("PT-D05"))["region"] == "us-east-1"
    assert envelope_from_event(to_event(cases()["PT-D03"]["positive"]))["region"] == "ap-southeast-2"
    no_region = to_event(cases()["PT-D03"]["positive"]).model_copy(update={"region": None})
    assert "region" not in envelope_from_event(no_region)
