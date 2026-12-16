"""The 20 rule files, the loader that checks them, and the compiled file the AWS side reads."""

import json
import re
from pathlib import Path

import pytest
import yaml

from pathtrace.detect import compiler
from pathtrace.detect.predicates import REGISTRY
from pathtrace.detect.rules import STATE_ALL, default_rules_dir, load_rule, load_rules
from pathtrace.schemas import Alert

ROOT = Path(__file__).resolve().parents[2]
COMPILED = ROOT / "infra" / "response" / "detections.json"
RULES = load_rules()
IDS = [f"PT-D{n:02d}" for n in range(1, 21)]


def write_rule(tmp_path: Path, **changes) -> Path:
    base = yaml.safe_load((default_rules_dir() / "PT-D03.yml").read_text(encoding="utf-8"))
    base.update(changes)
    path = tmp_path / f"{base['id']}.yml"
    path.write_text(yaml.safe_dump(base), encoding="utf-8")
    return path


# ---------- the shipped rules ----------


def test_there_are_twenty_rules_with_ids_d01_to_d20():
    assert [r.id for r in RULES] == IDS


def test_every_predicate_is_used_by_exactly_one_rule():
    used = [r.predicate for r in RULES]
    assert sorted(used) == sorted(REGISTRY)


def test_every_alert_technique_fits_the_alert_schema():
    for rule in RULES:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", rule.attack.technique), rule.id


def test_no_rule_uses_an_attack_id_that_mitre_has_revoked():
    revoked = {"T1562.007", "T1562.008"}  # replaced by T1686.001 (cloud firewall) and T1685.002 (cloud logs)
    for rule in RULES:
        assert not ({rule.attack.technique, *rule.attack.also} & revoked), rule.id


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_a_rule_that_runs_in_aws_has_a_pattern_and_a_windowed_rule_does_not(rule):
    if "aws" in rule.runs_in:
        assert rule.eventbridge is not None and rule.window is None
    if rule.window is not None:
        assert rule.runs_in == ["offline"]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_a_state_changing_pattern_ignores_failed_calls(rule):
    """A refused call changed nothing. Four rules about sign-ins and stolen credentials differ."""
    if rule.eventbridge is None or rule.id in {"PT-D09", "PT-D10", "PT-D11", "PT-D13"}:
        return
    assert rule.eventbridge["detail"]["errorCode"] == [{"exists": False}], rule.id


def test_read_only_rules_ask_for_the_all_management_events_state():
    wanted = {r.id for r in RULES if r.read_only_events}
    assert wanted == {"PT-D09", "PT-D11", "PT-D13"}
    states = {r.id: r.state for r in RULES}
    assert {states[i] for i in wanted} == {STATE_ALL}
    assert {s for i, s in states.items() if i not in wanted} == {"ENABLED"}


def test_the_two_volume_rules_run_offline_only():
    windowed = {r.id: r for r in RULES if r.window is not None}
    assert set(windowed) == {"PT-D12", "PT-D19"}
    assert all(r.runs_in == ["offline"] for r in windowed.values())


def test_a_windowed_rule_needs_the_set_it_excludes():
    by_id = {r.id: r for r in RULES}
    assert "broad_readers" in by_id["PT-D12"].needs
    assert {"sensitive_buckets", "baseline_principals"} <= set(by_id["PT-D19"].needs)


def test_the_context_fields_rules_need_are_the_ones_the_plan_expects():
    needs = {r.id: set(r.needs) for r in RULES if r.needs}
    assert needs["PT-D10"] == {"otx_pulses"}
    assert needs["PT-D11"] == {"instance_ips"}
    assert needs["PT-D13"] == {"secret_readers"}
    assert needs["PT-D16"] == {"privileged_roles", "privileged_functions"}


def test_the_default_directory_holds_only_the_rule_files():
    names = sorted(p.name for p in default_rules_dir().iterdir())
    assert names == [f"{i}.yml" for i in IDS]


# ---------- the loader refuses what could fail quietly ----------


def test_the_loader_reads_a_valid_rule(tmp_path):
    assert load_rule(write_rule(tmp_path)).id == "PT-D03"


def test_the_predicate_may_be_named_with_or_without_its_module(tmp_path):
    short = load_rule(write_rule(tmp_path, predicate="sg_world_admin_port"))
    assert short.predicate == "sg_world_admin_port"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"predicate": "pathtrace.detect.predicates.nothing_like_this"}, "not a predicate"),
        ({"predicate": "os.system"}, "not a predicate"),
        ({"predicate": "pathtrace.detect.rules.load_rules"}, "not a predicate"),
        ({"id": "D03"}, "id"),
        ({"attack": {"tactic": "defense-impairment", "technique": "T1562.008x"}}, "ATT&CK technique"),
        ({"attack": {"tactic": "made-up", "technique": "T1686.001"}}, "tactic"),
        ({"eventbridge": None}, "needs an eventbridge pattern"),
        ({"eventbridge": {"detail": {"eventName": "Typo"}}}, "list"),
        ({"eventbridge": {"detail": {"eventName": [{"prefx": "A"}]}}}, "prefx"),
        ({"severity": "urgent"}, "severity"),
        ({"response": {"action": "Revoke SG", "mode": "auto"}}, "action"),
        ({"response": {"action": "revoke_sg_rule", "mode": "sometimes"}}, "mode"),
        ({"surprise": 1}, "surprise"),
        ({"window": {"seconds": 60, "threshold": 5}}, "offline only"),
    ],
)
def test_a_bad_rule_is_refused_with_a_reason(tmp_path, changes, message):
    with pytest.raises(ValueError, match=message):
        load_rule(write_rule(tmp_path, **changes))


def test_a_file_must_be_named_after_its_id(tmp_path):
    path = write_rule(tmp_path)
    renamed = path.rename(tmp_path / "PT-D04.yml")
    with pytest.raises(ValueError, match="named PT-D04"):
        load_rule(renamed)


def test_a_file_that_is_not_a_mapping_is_refused(tmp_path):
    path = tmp_path / "PT-D03.yml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="one YAML mapping"):
        load_rule(path)


def test_an_empty_or_missing_directory_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="no detection rules"):
        load_rules(tmp_path)
    with pytest.raises(FileNotFoundError):
        load_rules(tmp_path / "nope")


# ---------- the compiled file ----------


def test_the_compiled_file_is_up_to_date():
    """If this fails, run `pathtrace rules compile`."""
    assert compiler.is_current(RULES, COMPILED)


def test_the_compiled_file_has_every_rule_and_the_fields_n6_reads():
    data = json.loads(COMPILED.read_text(encoding="utf-8"))
    assert data["version"] == 2 and data["global_region"] == "us-east-1"
    assert list(data["rules"]) == IDS
    for rule_id, entry in data["rules"].items():
        assert {"title", "severity", "attack", "runs_in", "predicate", "needs", "response"} <= set(entry)
        in_eventbridge = "aws" in entry["runs_in"] and entry["delivery"] in ("regional", "both")
        assert ("pattern" in entry) == in_eventbridge, rule_id
        assert ("poll" in entry) == ("aws" in entry["runs_in"] and entry["delivery"] in ("global", "both")), (
            rule_id
        )
        assert ("state" in entry) == ("pattern" in entry), rule_id
        assert entry["predicate"] in REGISTRY


def test_the_compiled_file_is_stable_and_plain_json(tmp_path):
    first = compiler.render(RULES)
    assert first == compiler.render(list(reversed(RULES)))
    assert first.endswith("\n") and "\r" not in first
    assert not COMPILED.read_bytes().startswith(b"\xef\xbb\xbf")


def test_write_then_check(tmp_path):
    target = tmp_path / "out" / "detections.json"
    target.parent.mkdir()
    assert not compiler.is_current(RULES, target)
    compiler.write(RULES, target)
    assert compiler.is_current(RULES, target)
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert not compiler.is_current(RULES, target)


def test_an_alert_built_for_each_rule_passes_the_alert_schema():
    from pathtrace.detect.runtime import alert_for
    from pathtrace.normalise import to_event
    from tests.unit.detect_cases import cases

    compiled = compiler.compile_rules(RULES)["rules"]
    for rule_id, case in cases().items():
        raw = case["positive"]
        first = raw[0] if isinstance(raw, list) else raw
        alert = alert_for(rule_id, compiled[rule_id], [to_event(first)])
        assert isinstance(alert, Alert)
        assert alert.rule_id == rule_id
