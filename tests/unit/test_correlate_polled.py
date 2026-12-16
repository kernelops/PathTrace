"""IAM events arrive by polling, minutes after regional ones and out of order. Correlation must not mind."""

from datetime import timedelta
from pathlib import Path

from pathtrace.correlate.join import correlate_all
from pathtrace.correlate.rescore import rescore
from pathtrace.correlate.sessions import stitch, tactic_map
from pathtrace.detect.offline import OfflineEngine
from pathtrace.detect.poll import evaluate_polled
from pathtrace.detect.rules import load_rules
from pathtrace.detect.runtime import load_compiled
from pathtrace.normalise import to_event
from tests.unit.correlate_cases import WEB_ROLE, p1, story_events
from tests.unit.detect_cases import ATTACKER_IP, CONTEXT, T0, lookup_item, record

ROOT = Path(__file__).resolve().parents[2]
COMPILED = load_compiled(ROOT / "infra" / "response" / "detections.json")
GRAPH, PATHS, INDEX = p1()
PATH = PATHS[0]
WHEN = T0 + timedelta(minutes=14, seconds=40)  # between the attacker's ListBuckets and GetObject


def late_iam_item() -> dict:
    """The attacker, holding the instance role's credentials, lists IAM roles (recorded in us-east-1)."""
    return lookup_item(
        record(
            "late-iam-list",
            "iam.amazonaws.com",
            "ListRoles",
            identity=WEB_ROLE,
            ip=ATTACKER_IP,
            read_only=True,
            at=WHEN,
        )
    )


def test_the_late_iam_event_is_recorded_in_us_east_1_and_the_regional_ones_are_not():
    assert to_event(late_iam_item()).region == "us-east-1"
    assert {e.region for e in story_events()} == {"ap-southeast-2"}


def test_the_polled_event_lands_in_the_right_place_in_the_attackers_session():
    regional = story_events()
    polled = to_event(late_iam_item())
    arrived_last = stitch([*regional, polled], index=INDEX)  # it arrives after everything else
    attacker = next(s for s in arrived_last if "web-role" in s.principal)
    assert [s.operation for s in attacker.steps] == ["ListBuckets", "ListRoles", "GetObject"]
    assert attacker.steps[1].service == "iam.amazonaws.com"
    assert len(arrived_last) == 2  # the story is still two sessions: the attacker's and the developer's


def test_the_order_events_arrive_in_does_not_change_the_sessions():
    events = [*story_events(), to_event(late_iam_item())]
    forward = stitch(events, index=INDEX)
    backward = stitch(list(reversed(events)), index=INDEX)
    assert [s.id for s in forward] == [s.id for s in backward]
    assert [[st.event_id for st in s.steps] for s in forward] == [
        [st.event_id for st in s.steps] for s in backward
    ]


def test_the_polled_event_raises_alerts_that_join_the_same_path_as_the_regional_ones():
    result = evaluate_polled([late_iam_item()], COMPILED, CONTEXT)
    assert {a.rule_id for a in result.evaluation.alerts} == {"PT-D10", "PT-D11"}
    events = [*story_events(), to_event(late_iam_item())]
    joined = correlate_all(result.evaluation.alerts, events, INDEX)
    for correlated in joined:
        assert any(link.relation == "uses-edge" and link.path_id == PATH.path_id for link in correlated.links)


def test_the_re_score_is_the_same_whichever_alerts_arrive_first():
    events = [*story_events(), to_event(late_iam_item())]
    regional = OfflineEngine(load_rules(), CONTEXT).run(story_events()).alerts
    polled = evaluate_polled([late_iam_item()], COMPILED, CONTEXT).evaluation.alerts
    one = rescore(list(PATHS), [c.alert for c in correlate_all([*regional, *polled], events, INDEX)])
    two = rescore(list(PATHS), [c.alert for c in correlate_all([*polled, *regional], events, INDEX)])
    assert [(p.path_id, p.score) for p in one] == [(p.path_id, p.score) for p in two]
    assert one[0].factors.O == 1.0 and one[0].score >= PATH.score


def test_a_polled_alert_alone_still_marks_the_path_as_in_use():
    polled = evaluate_polled([late_iam_item()], COMPILED, CONTEXT).evaluation.alerts
    events = [*story_events(), to_event(late_iam_item())]
    after = rescore(list(PATHS), [c.alert for c in correlate_all(polled, events, INDEX)])
    assert after[0].factors.O == 1.0


def test_the_iam_step_gets_a_tactic_from_the_compiled_rules():
    events = [*story_events(), to_event(late_iam_item())]
    tactics = tactic_map(events, COMPILED, CONTEXT)
    assert tactics[to_event(late_iam_item()).event_id] != "unknown"
