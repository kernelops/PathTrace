"""Each of the 20 rules fires on its positive sample and stays quiet on its negative one.

The samples are EventBridge envelopes in `data/fixtures/detections/`, written by `detect_cases.py`. They are
hand-made from CloudTrail's documented record shapes until recorded events arrive (handoffs H4 and H8).
"""

import json

import pytest

from pathtrace.detect.context import Context
from pathtrace.detect.offline import OfflineEngine, envelope_from_event
from pathtrace.detect.patterns import matches
from pathtrace.detect.rules import load_rules
from pathtrace.normalise import to_event, to_events
from tests.unit import detect_cases
from tests.unit.detect_cases import CONTEXT, OUT, cases

RULES = load_rules()
BY_ID = {r.id: r for r in RULES}
AWS_RULES = [r for r in RULES if "aws" in r.runs_in]
CASES = cases()


def as_list(sample):
    return sample if isinstance(sample, list) else [sample]


def fired(sample, rule_id: str | None = None, *, prefilter: bool = True) -> set[str]:
    detection = OfflineEngine(RULES, CONTEXT, prefilter=prefilter).run(to_events(as_list(sample)))
    return {a.rule_id for a in detection.alerts}


# ---------- the committed samples ----------


def test_the_committed_samples_are_up_to_date():
    """If this fails, run `python -m tests.unit.detect_cases --write`."""
    expected = detect_cases.files()
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in OUT.iterdir()}
    assert on_disk == expected


def test_every_rule_has_a_positive_and_a_negative_sample():
    assert sorted(CASES) == sorted(BY_ID)
    for case in CASES.values():
        assert case["positive"] and case["negative"]


def test_the_sample_context_is_the_one_on_disk():
    on_disk = json.loads((OUT / "context.json").read_text(encoding="utf-8"))
    assert Context.from_dict(on_disk) == CONTEXT


def test_no_sample_holds_a_real_looking_secret_or_address():
    text = "".join(p.read_text(encoding="utf-8") for p in OUT.iterdir()).replace("0.0.0.0/0", "")
    assert "AKIA" not in text  # a long-term access key id
    import re

    for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
        assert ip.startswith(("203.0.113.", "198.51.100.", "10.", "192.168.")), ip


# ---------- fires / does not fire ----------


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_the_positive_sample_fires_its_rule_and_only_its_rule(rule_id):
    assert fired(CASES[rule_id]["positive"]) == {rule_id}


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_the_negative_sample_fires_nothing(rule_id):
    assert fired(CASES[rule_id]["negative"]) == set()


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_the_predicate_alone_agrees_with_the_pattern_and_predicate_together(rule_id):
    """Skipping the pattern must not change a sample's result: the pattern is a pre-filter, not the logic."""
    for kind in ("positive", "negative"):
        sample = CASES[rule_id][kind]
        assert (rule_id in fired(sample, prefilter=False)) == (kind == "positive")


@pytest.mark.parametrize("rule", AWS_RULES, ids=lambda r: r.id)
def test_the_positive_sample_passes_its_own_eventbridge_pattern(rule):
    assert matches(rule.eventbridge, CASES[rule.id]["positive"])


@pytest.mark.parametrize("rule", AWS_RULES, ids=lambda r: r.id)
def test_the_pattern_is_never_stricter_than_the_predicate(rule):
    """If the predicate says yes, the pattern must too. Otherwise AWS would drop an event the logic wants."""
    for case in CASES.values():
        for kind in ("positive", "negative"):
            for raw in as_list(case[kind]):
                event = to_event(raw)
                if rule.impl.bind(CONTEXT).matches(event):
                    assert matches(rule.eventbridge, raw), f"{rule.id} predicate fired but pattern did not"


@pytest.mark.parametrize("rule", AWS_RULES, ids=lambda r: r.id)
def test_the_rebuilt_envelope_gives_the_same_pattern_result_as_the_real_one(rule):
    """The offline engine rebuilds an envelope from a normalised event. It must agree with AWS's own."""
    for case in CASES.values():
        for kind in ("positive", "negative"):
            for raw in as_list(case[kind]):
                rebuilt = envelope_from_event(to_event(raw))
                assert matches(rule.eventbridge, rebuilt) == matches(rule.eventbridge, raw), (
                    f"{rule.id} disagrees on {raw['detail']['eventName']}"
                )


def test_some_negatives_pass_the_pattern_so_the_predicates_are_doing_real_work():
    """A negative that the pattern already rejects proves little. Most should be rejected by the predicate."""
    passed = [r.id for r in AWS_RULES if matches(r.eventbridge, CASES[r.id]["negative"]) and r.id != "PT-D09"]
    assert len(passed) >= 12, passed


# ---------- failed calls and unrelated events ----------


@pytest.mark.parametrize("rule", AWS_RULES, ids=lambda r: r.id)
def test_a_failed_call_does_not_fire_a_state_changing_rule(rule):
    if rule.id in {"PT-D09", "PT-D10", "PT-D11", "PT-D13"}:
        pytest.skip("refused calls are part of the signal for this rule")
    raw = CASES[rule.id]["positive"]
    failed = json.loads(json.dumps(raw))
    failed["detail"]["errorCode"] = "AccessDenied"
    failed["detail"]["errorMessage"] = "User is not authorized"
    assert rule.id not in fired(failed)


def test_an_ordinary_event_fires_nothing():
    quiet = detect_cases.envelope(
        detect_cases.record("quiet", "s3.amazonaws.com", "ListBuckets", identity=detect_cases.role_session())
    )
    assert fired(quiet) == set()
