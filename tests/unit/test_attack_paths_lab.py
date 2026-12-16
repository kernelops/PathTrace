"""The whole lab: P1 to P12 are found on "vuln", nothing is found on "clean" or "nearmiss".

The lab is a synthetic copy built from the plan (see lab_builder.py), standing in for Nishant's real snapshots
until handoff H3. Each path and each decoy is also tested on its own, so a path cannot be found only because
another weakness happens to be switched on.
"""

import time

import pytest

from pathtrace.interfaces import PathEngine
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Graph, Path, Snapshot
from tests.fakes.fake_evaluator import FakeEvaluator
from tests.unit.lab_builder import (
    ALL_DECOYS,
    ALL_PATHS,
    DATA,
    DECOY_BREACH,
    EXPECTED,
    VULN_BREACH,
    lab,
)

BREACH = VULN_BREACH + DECOY_BREACH


def snapshot(services) -> Snapshot:
    return Snapshot(
        collected_at="2026-12-02T15:00:00Z", region="ap-southeast-2", account_hash="0" * 64, services=services
    )


def analyse(planted=frozenset(), decoys=frozenset(), breach=BREACH):
    engine = AttackPathEngine(assumed_breach=breach)
    graph = engine.build(snapshot(lab(planted, decoys)))
    return engine, graph, engine.find_paths(graph)


def matching(paths: list[Path], label: str) -> list[Path]:
    want = EXPECTED[label]
    needed = set(want["edges"])
    return [
        p
        for p in paths
        if p.entry == want["entry"]
        and p.target == want["target"]
        and needed <= {(e.type, e.src, e.dst) for e in p.edges}
    ]


@pytest.fixture(scope="module")
def vuln():
    return analyse(ALL_PATHS, frozenset())


# ---------- the headline results ----------


@pytest.mark.parametrize("label", sorted(EXPECTED, key=lambda x: int(x[1:])))
def test_each_planted_path_is_found_on_vuln(vuln, label):
    assert matching(vuln[2], label), f"{label} not found"


@pytest.mark.parametrize("label", sorted(EXPECTED, key=lambda x: int(x[1:])))
def test_each_planted_path_is_found_when_it_is_the_only_weakness(label):
    """With every other weakness hardened, the flag for this one path is what creates it."""
    _, _, paths = analyse({label}, frozenset())
    assert matching(paths, label), f"{label} alone did not produce its path"


def test_clean_has_no_paths_from_the_internet_or_an_outside_account():
    _, _, paths = analyse()
    assert [p for p in paths if p.entry in ("internet", "external-principal")] == []


def test_clean_has_no_paths_even_from_the_weakest_identities_the_lab_assumes_breached():
    """In the hardened lab the escalation paths are closed too: PassRole is pinned, trusts are narrowed."""
    _, _, paths = analyse(breach=("dev-priya", "ci-bot", "contractor", "support-user", "intern-role"))
    assert [(p.entry, p.target) for p in paths if p.entry not in ("internet", "external-principal")] == []


def test_nearmiss_has_no_paths():
    _, _, paths = analyse(frozenset(), ALL_DECOYS, breach=DECOY_BREACH)
    assert paths == []


# The identity a decoy is built around. The hardened lab still has legitimate readers of the bucket, so
# tested by starting from its own identity (or, for network and bucket decoys, from the internet).
DECOY_ENTRY = {
    "D1": (),
    "D2": ("d2-role",),
    "D3": (),
    "D4": ("d4-role",),
    "D5": ("d5-role",),
    "D6": ("d6-user",),
}


@pytest.mark.parametrize("decoy", sorted(ALL_DECOYS))
def test_each_decoy_alone_produces_no_path(decoy):
    _, _, paths = analyse(frozenset(), {decoy}, breach=DECOY_ENTRY[decoy])
    assert paths == [], [(p.entry, p.target) for p in paths]


@pytest.mark.parametrize("decoy", ["D1", "D2", "D3", "D5", "D6"])
def test_decoys_do_not_hide_real_paths(decoy):
    """Switching a decoy on next to the weaknesses must not remove a single planted path."""
    _, _, paths = analyse(ALL_PATHS, {decoy})
    for label in EXPECTED:
        if (
            decoy == "D1"
            and EXPECTED[label]["target"] == f"s3:{DATA}"
            and EXPECTED[label]["entry"] != "internet"
        ):
            # D1's bucket policy has a Deny that depends on the caller's VPC endpoint. A caller not known
            # to be outside it gets a CONDITIONAL answer, so a path that ends at that bucket via an identity
            # is still reported, as conditional. The plan draws these dashed.
            found = [
                p
                for p in paths
                if p.entry == EXPECTED[label]["entry"] and p.target == EXPECTED[label]["target"]
            ]
            assert found, f"{label} disappeared when D1 was added"
            continue
        assert matching(paths, label), f"{label} disappeared when {decoy} was added"


def test_a_customer_key_hides_p1_until_the_role_may_decrypt():
    """D4 encrypts the bucket with a customer key whose policy does not grant decrypt. A real block, so
    P1 (a role with s3:* and no kms:Decrypt) is no longer a path to the data. The lab's vuln environment must
    either use an AWS-managed key or give the role decrypt rights."""
    _, _, paths = analyse({"P1"}, {"D4"})
    assert not matching(paths, "P1")


# ---------- why the decoys are blocked ----------


def test_d1_the_public_bucket_policy_is_closed_by_its_vpc_endpoint_deny():
    _, graph, _ = analyse(frozenset(), {"D1"})
    assert not [e for e in graph.edges if e.src == "internet" and e.dst == f"s3:{DATA}"]


def test_d3_the_private_instance_is_not_reachable_so_it_has_no_foothold():
    _, graph, _ = analyse(frozenset(), {"D3"})
    assert not [e for e in graph.edges if e.type == "attached-to" and e.dst == "ec2:batch"]
    assert [
        e for e in graph.edges if e.type == "uses" and e.src == "ec2:batch"
    ]  # the role is real, just unreachable


def test_d4_the_key_policy_withholds_decrypt():
    _, graph, _ = analyse(frozenset(), {"D4"})
    assert not [e for e in graph.edges if e.src == "role:d4-role" and e.type == "can-access"]


def test_d5_a_role_that_can_only_write_is_not_a_reader():
    _, graph, _ = analyse(frozenset(), {"D5"})
    assert not [e for e in graph.edges if e.src == "role:d5-role" and e.type == "can-access"]


def test_d6_lambda_cannot_assume_the_role():
    _, graph, _ = analyse(frozenset(), {"D6"})
    assert not [e for e in graph.edges if e.src == "user:d6-user" and e.type == "can-become"]


def test_d2_the_boundary_stops_the_wildcard_role():
    _, graph, _ = analyse(frozenset(), {"D2"})
    assert not [e for e in graph.edges if e.src == "role:d2-role" and e.type == "can-access"]


# ---------- the fixes ----------


def cut_of(paths, label):
    [first, *_] = sorted(matching(paths, label), key=lambda p: -p.score)
    return [(c.type, c.src, c.dst, c.key) for c in first.best_cut]


def test_best_cut_for_p1_is_the_ssh_rule(vuln):
    """The answer key's expected cut: close tcp/22 from the internet."""
    p1 = [p for p in matching(vuln[2], "P1") if p.edges[0].key == "tcp/22"][0]
    assert [(c.type, c.src, c.dst, c.key) for c in p1.best_cut] == [
        ("reaches", "internet", "sg:pt-web", "tcp/22")
    ]


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("P3", ("exposes", "internet", "api:orders:GET_/orders", "route")),  # add an authorizer
        ("P4", ("exposes", "internet", "lambda:url-fn", "url")),  # AuthType AWS_IAM
        ("P5", ("exposes", "internet", "s3:pt-public-assets-suffix", "public-read")),  # Block Public Access
        ("P6", ("can-become", "user:dev-priya", "role:dev-fn-role", "E3")),  # limit PassRole
        ("P7", ("can-become", "user:ci-bot", "admin:user:ci-bot", "E1")),
        ("P8", ("can-become", "user:contractor", "role:admin-role", "E5")),
        ("P10", ("exposes", "internet", "snapshot:snap-0p10", "public-share")),  # unshare the snapshot
        ("P12", ("can-assume", "external-principal", "role:partner-role", None)),  # pin the trust
    ],
)
def test_the_best_cut_is_the_fix_the_plan_names(vuln, label, expected):
    assert expected in cut_of(vuln[2], label)


def test_p2_is_fixed_by_requiring_imdsv2_not_by_closing_the_web_port(vuln):
    p2 = [p for p in matching(vuln[2], "P2") if p.edges[0].key == "tcp/80"][0]
    assert [(c.type, c.key) for c in p2.best_cut] == [("attached-to", "imds-ssrf")]


def test_removing_a_paths_cut_really_breaks_that_path(vuln):
    """Apply each path's own cut to the graph, search again, and the path is gone."""
    engine, graph, paths = vuln
    for path in paths:
        if not path.best_cut:
            continue
        gone = set(path.best_cut)
        reduced = Graph(nodes=graph.nodes, edges=[e for e in graph.edges if e.ref() not in gone])
        again = {p.path_id for p in AttackPathEngine(assumed_breach=BREACH).find_paths(reduced)}
        assert path.path_id not in again, path.path_id


def test_every_path_on_vuln_has_a_cut(vuln):
    assert all(p.best_cut for p in vuln[2])


def test_the_global_cut_stops_every_route(vuln):
    engine, graph, paths = vuln
    cut = set(engine.best_cut(graph, paths))
    assert cut
    reduced = Graph(nodes=graph.nodes, edges=[e for e in graph.edges if e.ref() not in cut])
    assert AttackPathEngine(assumed_breach=BREACH).find_paths(reduced) == []


# ---------- ranking and scores ----------


def test_paths_are_ranked_by_score(vuln):
    scores = [p.score for p in vuln[2]]
    assert scores == sorted(scores, reverse=True)


def test_the_ssh_path_to_the_bucket_scores_43(vuln):
    ssh = [p for p in matching(vuln[2], "P1") if p.edges[0].key == "tcp/22"][0]
    assert round(ssh.score) == 43
    assert ssh.factors.model_dump() == {"E": 1.0, "I": 0.9, "A": 0.4828, "T": 0.0, "O": 0.0}


def test_a_foothold_that_needs_no_credential_scores_higher_than_ssh(vuln):
    ssh = [p for p in matching(vuln[2], "P1") if p.edges[0].key == "tcp/22"][0]
    ssrf = [p for p in vuln[2] if p.edges[0].key == "tcp/80" and p.target == f"s3:{DATA}"][0]
    assert ssrf.score > ssh.score


def test_exposure_depends_on_where_the_attacker_starts(vuln):
    by_entry = {p.entry: p.factors.E for p in vuln[2]}
    assert by_entry["internet"] == 1.0
    assert by_entry["external-principal"] == 0.7
    assert by_entry["user:dev-priya"] == 0.4


# ---------- the graph itself ----------


def test_every_node_and_edge_carries_evidence(vuln):
    _, graph, _ = vuln
    assert all(n.evidence for n in graph.nodes), [n.id for n in graph.nodes if not n.evidence]
    assert all(e.evidence for e in graph.edges), [
        (e.src, e.dst, e.type) for e in graph.edges if not e.evidence
    ]


def test_entries_and_targets_are_marked(vuln):
    _, graph, _ = vuln
    entries = {n.id: n.attrs["entry"] for n in graph.nodes if n.attrs.get("entry")}
    assert entries["internet"] == "internet" and entries["external-principal"] == "external"
    assert entries["user:dev-priya"] == "assumed-breach" and entries["role:intern-role"] == "assumed-breach"
    targets = {n.id for n in graph.nodes if n.attrs.get("target")}
    assert {f"s3:{DATA}", "ddb:customers", "secret:db-creds", "snapshot:snap-0p10"} <= targets


def test_the_build_is_deterministic(vuln):
    _, graph, _ = vuln
    again = AttackPathEngine(assumed_breach=BREACH).build(snapshot(lab(ALL_PATHS, frozenset())))
    assert again.model_dump_json() == graph.model_dump_json()


def test_graph_and_paths_survive_a_json_round_trip(vuln):
    _, graph, paths = vuln
    assert Graph.model_validate_json(graph.model_dump_json()) == graph
    assert [Path.model_validate_json(p.model_dump_json()) for p in paths] == paths


def test_build_and_search_on_vuln_take_well_under_ten_seconds():
    started = time.perf_counter()
    analyse(ALL_PATHS, frozenset())
    assert time.perf_counter() - started < 10


def test_a_name_that_is_not_in_the_snapshot_is_reported_not_fatal():
    engine = AttackPathEngine(assumed_breach=["no-such-user"])
    engine.build(snapshot(lab(frozenset(), frozenset())))
    assert any("no-such-user" in w for w in engine.warnings)


def test_a_snapshot_without_network_data_says_so():
    services = lab(frozenset(), frozenset())
    del services["ec2_vpc"]
    engine = AttackPathEngine()
    engine.build(snapshot(services))
    assert any("ec2_vpc" in w for w in engine.warnings)


def test_a_snapshot_without_iam_data_cannot_be_analysed():
    services = lab(frozenset(), frozenset())
    services["iam"] = {"not_collected": "AccessDenied"}
    with pytest.raises(ValueError, match="no IAM data"):
        AttackPathEngine().build(snapshot(services))


# ---------- other evaluators ----------


def test_the_engine_works_with_any_evaluator_that_satisfies_the_interface():
    """A fake that allows one read is enough for the P1 path, so S4 does not need the real evaluator."""
    services = lab({"P1"}, frozenset())
    reader = "arn:aws:iam::111122223333:role/pathtrace/web-role"
    fake = FakeEvaluator(allowed=[(reader, "s3:GetObject", "*")])
    engine = AttackPathEngine(evaluator_factory=lambda snap: fake)
    graph = engine.build(snapshot(services))
    paths = engine.find_paths(graph)
    assert matching(paths, "P1")
    assert isinstance(engine, PathEngine)
