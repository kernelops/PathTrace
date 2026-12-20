"""The ATT&CK subset builder, on a small made-up STIX bundle (no network, no real ATT&CK file)."""

from pathtrace.mitre.build import clean_description, subset_from_stix


def pattern(tid: str, name: str, platforms: list[str], tactics: list[str], **extra) -> dict:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{tid}",
        "name": name,
        "description": extra.pop("description", f"{name}.\n\nSecond paragraph."),
        "external_references": [
            {"source_name": "mitre-attack", "external_id": tid, "url": f"https://attack.mitre.org/{tid}"},
            {"source_name": "someone else", "external_id": "X1"},
        ],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
        "x_mitre_platforms": platforms,
        **extra,
    }


def tactic(sid: str, shortname: str, name: str, external_id: str) -> dict:
    return {
        "type": "x-mitre-tactic",
        "id": f"x-mitre-tactic--{sid}",
        "name": name,
        "x_mitre_shortname": shortname,
        "external_references": [
            {"source_name": "mitre-attack", "external_id": external_id, "url": f"https://x/{external_id}"}
        ],
    }


BUNDLE = {
    "type": "bundle",
    "objects": [
        {
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--1",
            "name": "Enterprise ATT&CK",
            "x_mitre_version": "99.9",
            "x_mitre_attack_spec_version": "3.3.0",
            "modified": "2030-01-01T00:00:00.000Z",
        },
        {
            "type": "marking-definition",
            "id": "marking-definition--1",
            "definition": {"statement": "(c) MITRE"},
        },
        tactic("b", "collection", "Collection", "TA0009"),
        tactic("a", "initial-access", "Initial Access", "TA0001"),
        {
            "type": "x-mitre-matrix",
            "id": "x-mitre-matrix--1",
            "tactic_refs": ["x-mitre-tactic--a", "x-mitre-tactic--b"],
        },
        pattern("T1001", "Kept on IaaS", ["IaaS", "Linux"], ["collection"]),
        pattern("T1002", "Revoked", ["IaaS"], ["collection"], revoked=True),
        pattern("T1003", "Deprecated", ["IaaS"], ["collection"], x_mitre_deprecated=True),
        pattern("T1004", "Windows only", ["Windows"], ["initial-access"]),
        pattern("T1005", "Windows only but named", ["Windows"], ["initial-access"]),
        pattern(
            "T1001.001",
            "A sub-technique",
            ["IaaS"],
            ["collection", "initial-access"],
            x_mitre_is_subtechnique=True,
        ),
        {"type": "relationship", "id": "relationship--1"},
    ],
}


def build(**kw):
    return subset_from_stix(BUNDLE, platform="IaaS", keep={"T1005"}, **kw)


def test_keeps_iaas_and_named_techniques_and_drops_the_rest():
    ids = [t["id"] for t in build()["techniques"]]
    assert ids == ["T1001", "T1001.001", "T1005"]


def test_a_revoked_or_deprecated_technique_is_dropped_even_when_named():
    data = subset_from_stix(BUNDLE, platform="IaaS", keep={"T1002", "T1003"})
    assert {t["id"] for t in data["techniques"]} == {"T1001", "T1001.001"}


def test_tactics_follow_the_matrix_order_not_the_file_order():
    data = build()
    assert [t["shortname"] for t in data["tactics"]] == ["initial-access", "collection"]
    assert data["tactics"][0] == {
        "id": "TA0001",
        "shortname": "initial-access",
        "name": "Initial Access",
        "url": "https://x/TA0001",
    }
    sub = next(t for t in data["techniques"] if t["id"] == "T1001.001")
    assert sub["tactics"] == ["initial-access", "collection"]


def test_a_technique_carries_its_parent_platforms_and_url():
    by_id = {t["id"]: t for t in build()["techniques"]}
    assert by_id["T1001.001"]["parent"] == "T1001"
    assert by_id["T1001"]["parent"] is None
    assert by_id["T1001"]["platforms"] == ["IaaS", "Linux"]
    assert by_id["T1001"]["url"] == "https://attack.mitre.org/T1001"
    assert by_id["T1001"]["description"] == "Kept on IaaS."


def test_a_sub_technique_brings_a_parent_that_is_not_on_the_platform():
    bundle = {
        "objects": [
            pattern("T2000", "Parent", ["Windows"], ["collection"]),
            pattern("T2000.001", "Child", ["IaaS"], ["collection"], x_mitre_is_subtechnique=True),
        ]
    }
    data = subset_from_stix(bundle, platform="IaaS")
    assert [t["id"] for t in data["techniques"]] == ["T2000", "T2000.001"]


def test_the_source_block_names_the_release_and_the_copyright():
    data = build(url="https://example/file.json", sha256="abc", generated_at="2030-02-02T00:00:00Z")
    assert data["source"] == {
        "name": "Enterprise ATT&CK",
        "version": "99.9",
        "spec_version": "3.3.0",
        "modified": "2030-01-01T00:00:00.000Z",
        "url": "https://example/file.json",
        "sha256": "abc",
        "copyright": "(c) MITRE",
        "generated_at": "2030-02-02T00:00:00Z",
    }


def test_the_description_is_the_first_paragraph_without_citations_or_links():
    text = (
        "Adversaries may [Exploit](https://attack.mitre.org/T1190) a <code>Thing</code>.(Citation: A B 2020) "
        "More (Citation: X).\n\nSecond paragraph."
    )
    assert clean_description(text) == "Adversaries may Exploit a Thing. More."


def test_a_long_description_is_cut_at_400_characters():
    cut = clean_description("word " * 200)
    assert len(cut) <= 400
    assert cut.endswith("…")
