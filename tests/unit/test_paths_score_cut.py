"""The risk score (plan section 9.4), the minimum cut, and path search on small hand-built graphs."""

import pytest

from pathtrace.paths import AttackPathEngine, score
from pathtrace.paths.cut import cut_cost, minimum_cut, path_cut
from pathtrace.paths.search import find_paths, path_id
from pathtrace.schemas import Edge, EdgeRef, Factors, Graph, Node, Severity


def node(node_id, **attrs):
    return Node(id=node_id, type="x", attrs=attrs)


def edge(src, dst, type_="uses", key=None, **attrs):
    return Edge(
        src=src, dst=dst, type=type_, key=key, attrs=attrs, conditional=attrs.pop("conditional", False)
    )


def ref(src, dst, type_="uses", key=None):
    return EdgeRef(src=src, dst=dst, type=type_, key=key)


# ---------- the worked example from the plan ----------


def p1_edges():
    return [
        edge("internet", "sg", "reaches", "tcp/22", fix_cost=1),
        edge("sg", "ec2", "attached-to", "shell", via=["tcp/22"], auth=0.7),
        edge("ec2", "role"),
        edge("role", "data", "can-access", privilege="write", fix_cost=2),
    ]


def test_p1_static_score_is_43():
    f = score.factors(
        node("internet", entry="internet"), p1_edges(), node("data", sensitivity="pii", target=True)
    )
    assert f.E == 1.0
    assert f.I == 0.9  # pii 1.0 x write 0.9
    assert f.A == pytest.approx(0.4828, abs=1e-4)  # 1 / (1 + 0.15 x 3), times 0.7 for SSH
    assert round(score.risk(f)) == 43


def test_p1_with_a_listed_address_using_the_open_port_is_71():
    f = score.factors(node("internet", entry="internet"), p1_edges(), node("data", sensitivity="pii"))
    live = f.model_copy(update={"T": score.threat_factor(12), "O": 1.0})
    assert live.T == pytest.approx(0.557, abs=1e-3)  # log10(13) / 2
    assert round(score.risk(live)) == 71


def test_zero_pulses_never_lowers_a_score():
    assert score.threat_factor(0) == 0.0
    assert score.threat_factor(-3) == 0.0
    f = score.factors(node("internet", entry="internet"), p1_edges(), node("data", sensitivity="pii"))
    assert score.risk(f.model_copy(update={"T": score.threat_factor(0)})) == score.risk(f)


def test_the_score_is_capped_at_100():
    assert score.risk(Factors(E=1, I=1, A=1, T=1, O=1)) == 100


@pytest.mark.parametrize(
    ("entry", "expected"), [("internet", 1.0), ("external", 0.7), ("assumed-breach", 0.4)]
)
def test_exposure_by_entry_kind(entry, expected):
    assert score.exposure(node("e", entry=entry)) == expected


@pytest.mark.parametrize(
    ("sensitivity", "privilege", "expected"),
    [
        ("pii", "read", 0.7),
        ("pii", "write", 0.9),
        ("pii", "admin", 1.0),
        ("internal", "read", 0.42),
        ("public", "read", 0.21),
    ],
)
def test_impact_is_sensitivity_times_privilege(sensitivity, privilege, expected):
    value = score.impact(
        node("d", sensitivity=sensitivity), edge("r", "d", "can-access", privilege=privilege)
    )
    assert value == pytest.approx(expected)


def test_ease_falls_with_hops_and_with_authentication():
    one = [edge("a", "b")]
    four = [edge("a", "b"), edge("b", "c"), edge("c", "d"), edge("d", "e")]
    assert score.ease(one) == 1.0
    assert score.ease(four) == pytest.approx(1 / 1.45)
    assert score.ease([edge("a", "b", auth=0.7)]) == pytest.approx(0.7)
    assert score.ease([edge("a", "b", auth=0.7), edge("b", "c", auth=0.9)]) == pytest.approx(
        0.7 / 1.15
    )  # the weakest factor


@pytest.mark.parametrize(
    ("value", "band"),
    [
        (0, "low"),
        (24.9, "low"),
        (25, "medium"),
        (49.9, "medium"),
        (50, "high"),
        (74.9, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_bands(value, band):
    assert score.band(value) is Severity(band)


# ---------- the minimum cut ----------


def graph(nodes, edges):
    return Graph(nodes=[node(n, **(a if isinstance(a, dict) else {})) for n, a in nodes.items()], edges=edges)


def test_the_cheapest_edge_on_a_single_route_is_cut():
    g = graph(
        {"s": {}, "a": {}, "t": {}},
        [edge("s", "a", "reaches", fix_cost=3), edge("a", "t", "can-access", fix_cost=1)],
    )
    assert minimum_cut(g, ["s"], ["t"]) == [ref("a", "t", "can-access")]


def test_two_routes_need_one_cut_each_unless_they_share_an_edge():
    g = graph(
        {"s": {}, "a": {}, "b": {}, "t": {}},
        [
            edge("s", "a", "reaches", fix_cost=1),
            edge("s", "b", "reaches", fix_cost=1),
            edge("a", "t", "can-access", fix_cost=5),
            edge("b", "t", "can-access", fix_cost=5),
        ],
    )
    assert minimum_cut(g, ["s"], ["t"]) == [ref("s", "a", "reaches"), ref("s", "b", "reaches")]
    shared = graph(
        {"s": {}, "a": {}, "b": {}, "m": {}, "t": {}},
        [
            edge("s", "a", "reaches", fix_cost=4),
            edge("s", "b", "reaches", fix_cost=4),
            edge("a", "m", "uses", fix_cost=4),
            edge("b", "m", "uses", fix_cost=4),
            edge("m", "t", "can-access", fix_cost=3),
        ],
    )
    assert minimum_cut(shared, ["s"], ["t"]) == [ref("m", "t", "can-access")]


def test_an_edge_with_no_cost_cannot_be_cut():
    g = graph({"s": {}, "a": {}, "t": {}}, [edge("s", "a", "uses"), edge("a", "t", "can-access", fix_cost=9)])
    assert minimum_cut(g, ["s"], ["t"]) == [ref("a", "t", "can-access")]


def test_when_nothing_can_be_cut_the_answer_is_empty():
    g = graph({"s": {}, "t": {}}, [edge("s", "t", "uses")])
    assert minimum_cut(g, ["s"], ["t"]) == []


def test_a_disconnected_pair_has_nothing_to_cut():
    g = graph({"s": {}, "t": {}}, [])
    assert minimum_cut(g, ["s"], ["t"]) == []


def test_parallel_edges_between_a_pair_cost_the_sum_and_all_are_returned():
    g = graph(
        {"s": {}, "t": {}},
        [edge("s", "t", "reaches", "a", fix_cost=1), edge("s", "t", "reaches", "b", fix_cost=2)],
    )
    assert minimum_cut(g, ["s"], ["t"]) == [ref("s", "t", "reaches", "a"), ref("s", "t", "reaches", "b")]
    assert cut_cost(g, minimum_cut(g, ["s"], ["t"])) == 3


def test_equal_costs_prefer_the_edge_nearest_the_entry():
    g = graph(
        {"s": {}, "a": {}, "t": {}},
        [edge("s", "a", "can-become", "E3", fix_cost=2), edge("a", "t", "can-access", fix_cost=2)],
    )
    assert minimum_cut(g, ["s"], ["t"]) == [ref("s", "a", "can-become", "E3")]


def test_a_port_does_not_pay_for_the_other_open_ports_of_its_group():
    """Closing SSH costs 1 even though port 80 is also open, because the shell only comes from 22."""
    g = graph(
        {"internet": {}, "sg": {}, "ec2": {}, "role": {}, "data": {}},
        [
            edge("internet", "sg", "reaches", "tcp/22", fix_cost=1),
            edge("internet", "sg", "reaches", "tcp/80", fix_cost=2),
            edge("sg", "ec2", "attached-to", "shell", via=["tcp/22"]),
            edge("ec2", "role"),
            edge("role", "data", "can-access", fix_cost=2),
        ],
    )
    assert minimum_cut(g, ["internet"], ["data"]) == [ref("internet", "sg", "reaches", "tcp/22")]


def test_both_footholds_must_be_cut_to_stop_every_route_and_imds_is_the_cheaper_web_fix():
    g = graph(
        {"internet": {}, "sg": {}, "ec2": {}, "role": {}, "data": {}},
        [
            edge("internet", "sg", "reaches", "tcp/22", fix_cost=1),
            edge("internet", "sg", "reaches", "tcp/80", fix_cost=2),
            edge("sg", "ec2", "attached-to", "shell", via=["tcp/22"]),
            edge("sg", "ec2", "attached-to", "imds-ssrf", via=["tcp/80"], fix_cost=1),
            edge("ec2", "role"),
            edge("role", "data", "can-access", fix_cost=5),
        ],
    )
    cut = minimum_cut(g, ["internet"], ["data"])
    assert set(cut) == {
        ref("internet", "sg", "reaches", "tcp/22"),
        ref("sg", "ec2", "attached-to", "imds-ssrf"),
    }
    assert cut_cost(g, cut) == 2


def test_conditional_edges_are_ignored_unless_asked_for():
    g = graph(
        {"s": {}, "a": {}, "t": {}},
        [
            edge("s", "a", "reaches", fix_cost=1),
            Edge(src="a", dst="t", type="can-access", attrs={"fix_cost": 1}, conditional=True),
        ],
    )
    assert minimum_cut(g, ["s"], ["t"]) == []
    assert minimum_cut(g, ["s"], ["t"], include_conditional=True) == [ref("s", "a", "reaches")]


def test_cut_cost_is_none_when_a_member_cannot_be_removed():
    g = graph({"s": {}, "t": {}}, [edge("s", "t", "uses")])
    assert cut_cost(g, [ref("s", "t", "uses")]) is None


def test_a_single_path_cut_is_its_cheapest_edge_and_nearest_on_a_tie():
    edges = p1_edges()
    assert path_cut(edges) == [ref("internet", "sg", "reaches", "tcp/22")]
    tie = [edge("a", "b", "can-become", "E3", fix_cost=2), edge("b", "c", "can-access", fix_cost=2)]
    assert path_cut(tie) == [ref("a", "b", "can-become", "E3")]
    assert path_cut([edge("a", "b")]) == []


# ---------- search ----------


def test_search_finds_a_path_from_each_entry_to_each_target():
    g = graph(
        {
            "internet": {"entry": "internet"},
            "u": {"entry": "assumed-breach"},
            "r": {},
            "t": {"target": True, "sensitivity": "pii"},
        },
        [
            edge("internet", "r", "exposes", fix_cost=1),
            edge("u", "r", "can-become", "E3", fix_cost=2),
            edge("r", "t", "can-access", privilege="read", fix_cost=2),
        ],
    )
    paths = find_paths(g)
    assert {(p.entry, p.target) for p in paths} == {("internet", "t"), ("u", "t")}
    assert paths[0].entry == "internet"  # exposure 1.0 outranks an assumed-breach identity at 0.4


def test_a_path_stops_at_the_first_identity_that_can_read_the_target():
    g = graph(
        {"u": {"entry": "assumed-breach"}, "a": {}, "b": {}, "t": {"target": True, "sensitivity": "pii"}},
        [
            edge("u", "a", "can-assume"),
            edge("a", "t", "can-access", privilege="read"),
            edge("a", "b", "can-assume"),
            edge("b", "t", "can-access", privilege="read"),
        ],
    )
    assert [[e.dst for e in p.edges] for p in find_paths(g)] == [["a", "t"]]


def test_hop_limit():
    chain = [f"n{i}" for i in range(12)]
    nodes = {
        c: (
            {"entry": "internet"}
            if c == "n0"
            else {"target": True, "sensitivity": "pii"}
            if c == "n11"
            else {}
        )
        for c in chain
    }
    g = graph(nodes, [edge(a, b, "can-assume") for a, b in zip(chain, chain[1:], strict=False)])
    assert find_paths(g, max_hops=8) == []
    assert len(find_paths(g, max_hops=11)) == 1


def test_a_foothold_edge_is_only_used_after_the_port_that_enables_it():
    """Parallel footholds must not be mixed: the SSRF foothold needs port 80, not port 22."""
    g = graph(
        {"internet": {"entry": "internet"}, "sg": {}, "ec2": {}, "t": {"target": True, "sensitivity": "pii"}},
        [
            edge("internet", "sg", "reaches", "tcp/22", fix_cost=1),
            edge("internet", "sg", "reaches", "tcp/80", fix_cost=2),
            edge("sg", "ec2", "attached-to", "shell", via=["tcp/22"]),
            edge("sg", "ec2", "attached-to", "imds-ssrf", via=["tcp/80"], fix_cost=1),
            edge("ec2", "t", "can-access", privilege="read"),
        ],
    )
    combos = {(p.edges[0].key, p.edges[1].key) for p in find_paths(g)}
    assert combos == {("tcp/22", "shell"), ("tcp/80", "imds-ssrf")}


def test_conditional_paths_are_found_in_a_second_pass_and_flagged():
    g = graph(
        {"internet": {"entry": "internet"}, "a": {}, "t": {"target": True, "sensitivity": "pii"}},
        [
            edge("internet", "a", "reaches"),
            Edge(src="a", dst="t", type="can-access", attrs={"privilege": "read"}, conditional=True),
        ],
    )
    [path] = find_paths(g)
    assert path.conditional


def test_a_definite_path_is_not_repeated_in_the_conditional_pass():
    g = graph(
        {"internet": {"entry": "internet"}, "t": {"target": True, "sensitivity": "pii"}},
        [edge("internet", "t", "exposes", privilege="read")],
    )
    assert len(find_paths(g)) == 1


def test_path_ids_are_stable_and_depend_on_the_route():
    a = [edge("x", "y", "uses"), edge("y", "z", "can-access")]
    assert path_id(a) == path_id(list(a))
    assert path_id(a) != path_id(a[:1])
    assert path_id(a).startswith("path-") and len(path_id(a)) == 13


def test_an_empty_graph_has_no_paths():
    assert find_paths(Graph(nodes=[], edges=[])) == []


# ---------- the engine ----------


def test_the_engine_satisfies_the_interface():
    from pathtrace.interfaces import PathEngine

    assert isinstance(AttackPathEngine(), PathEngine)


def test_engine_best_cut_with_no_paths_is_empty():
    assert AttackPathEngine().best_cut(Graph(nodes=[], edges=[]), []) == []
