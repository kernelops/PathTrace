"""The committed ATT&CK subset: shape, release, and every technique the detection rules use."""

import json
import re

import pytest

from pathtrace.detect.rules import load_rules
from pathtrace.mitre import data
from pathtrace.mitre.data import load_attack, load_mappings

RULES = load_rules()


def test_the_subset_is_attack_20_1_with_its_source_and_copyright():
    source = load_attack().source
    assert source["version"] == "20.1"
    assert source["url"].startswith("https://") and "enterprise-attack-20.1.json" in source["url"]
    assert re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
    assert "MITRE Corporation" in source["copyright"]


def test_there_are_at_least_104_techniques_and_all_15_tactics():
    attack = load_attack()
    assert len(attack.techniques) >= 104
    assert len(attack.tactics) == 15
    used = {t for tech in attack.techniques for t in tech["tactics"]}
    assert len(used) == 12


def test_ids_have_the_right_form_and_every_parent_is_present():
    attack = load_attack()
    known = attack.by_id
    for tech in attack.techniques:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", tech["id"])
        assert (tech["parent"] is not None) == ("." in tech["id"])
        if tech["parent"]:
            assert tech["parent"] in known
        assert tech["tactics"], tech["id"]
        assert len(tech["description"]) <= 400
        assert tech["url"].startswith("https://attack.mitre.org/techniques/")


def test_all_twenty_rule_techniques_resolve_and_the_rules_tactic_is_one_of_theirs():
    known = load_attack().by_id
    assert len(RULES) == 20
    for rule in RULES:
        for tid in (rule.attack.technique, *rule.attack.also):
            assert tid in known, f"{rule.id}: {tid}"
        assert rule.attack.tactic in known[rule.attack.technique]["tactics"], rule.id


def test_the_revoked_ids_the_rules_replaced_are_gone():
    known = load_attack().by_id
    assert "T1562.007" not in known
    assert "T1562.008" not in known
    assert {"T1686.001", "T1685.002"} <= set(known)


def test_every_mapping_id_is_in_the_dataset():
    known = load_attack().by_id
    mappings = load_mappings()
    rows = [
        *mappings.paths.values(),
        *mappings.escalation.values(),
        *mappings.edges,
        *mappings.checks.values(),
    ]
    assert {e.technique for row in rows for e in row.techniques} <= set(known)


def test_a_mapping_to_an_unknown_technique_is_refused(tmp_path, monkeypatch):
    folder = tmp_path / "mitre"
    folder.mkdir()
    for name in ("attack-iaas.json", "attack_paths.yml", "graph.yml", "posture_checks.yml"):
        text = (data.MITRE_DIR / name).read_text(encoding="utf-8")
        if name == "attack_paths.yml":
            text = text.replace("technique: T1190", "technique: T9999", 1)
        (folder / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(data, "MITRE_DIR", folder)
    monkeypatch.setattr(data, "ATTACK_FILE", folder / "attack-iaas.json")
    data.load_attack.cache_clear()
    data.load_mappings.cache_clear()
    try:
        with pytest.raises(ValueError, match="T9999"):
            data.load_mappings()
    finally:
        monkeypatch.undo()
        data.load_attack.cache_clear()
        data.load_mappings.cache_clear()


def test_the_dataset_file_is_sorted_json_with_a_trailing_newline():
    text = data.ATTACK_FILE.read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert json.dumps(json.loads(text), indent=2, sort_keys=True, ensure_ascii=False) + "\n" == text
