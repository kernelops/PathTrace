"""Joining alerts to attack paths, re-scoring, the path index and session stitching.

Most tests use path P1 from the handmade snapshot:
internet -reaches-> sg:pt-web -attached-to-> ec2:web-server -uses-> role:web-role -can-access-> bucket
"""

import json
from datetime import timedelta

import pytest

from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.join import NO_PATH, correlate, correlate_all
from pathtrace.correlate.rescore import (
    OBSERVATION_WINDOW,
    band,
    rescore,
    risk,
    threat_factor,
)
from pathtrace.correlate.sessions import SESSION_GAP, UNKNOWN_TACTIC, stitch, tactic_map
from pathtrace.detect import compiler
from pathtrace.detect.context import Context
from pathtrace.detect.offline import OfflineEngine
from pathtrace.detect.rules import load_rules
from pathtrace.normalise import to_event, to_events
from pathtrace.paths import score as engine_score
from pathtrace.schemas import (
    Actor,
    Alert,
    EdgeRef,
    Factors,
    OtxContext,
    PathLink,
    Provenance,
    Severity,
)
from tests.fakes.fake_provenance_resolver import FakeProvenanceResolver
from tests.unit.correlate_cases import SG_ID, p1, story_events
from tests.unit.detect_cases import (
    ACCOUNT,
    ATTACKER_IP,
    CONTEXT,
    INSTANCE_ID,
    SENSITIVE,
    T0,
    envelope,
    record,
    role_session,
    user,
)

GRAPH, PATHS, INDEX = p1()
PATH = PATHS[0]
SSH = EdgeRef(src="internet", dst="sg:pt-web", type="reaches", key="tcp/22")
USES = EdgeRef(src="ec2:web-server", dst="role:web-role", type="uses")
ACCESS = EdgeRef(src="role:web-role", dst="s3:pt-customer-data-suffix", type="can-access")
WEB_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/pathtrace/web-role"


def make_alert(*, severity=Severity.MEDIUM, actor=None, resources=(), events=("e1",), otx=None, links=()):
    return Alert(
        rule_id="PT-D11",
        attack_technique="T1552.005",
        severity=severity,
        time=T0,
        event_ids=list(events),
        actor=actor or Actor(type="IAMUser", arn=f"arn:aws:iam::{ACCOUNT}:user/pathtrace/someone-else"),
        resources=list(resources),
        otx=otx,
        path_links=list(links),
    )


def relations(correlated):
    return [(link.path_id, link.relation, link.edge) for link in correlated.links]


# ---------- the path index ----------


def test_the_index_knows_which_paths_use_each_edge_and_node():
    assert INDEX.edge_paths[USES] == [PATH.path_id]
    assert INDEX.node_paths["role:web-role"] == [PATH.path_id]
    assert set(INDEX.nodes) == {
        "internet",
        "sg:pt-web",
        "ec2:web-server",
        "role:web-role",
        "s3:pt-customer-data-suffix",
    }


def test_arns_resolve_to_nodes():
    assert INDEX.node_for_arn(WEB_ROLE_ARN) == "role:web-role"
    assert INDEX.node_for_arn(f"arn:aws:s3:::{SENSITIVE}") == "s3:pt-customer-data-suffix"
    assert INDEX.node_for_arn(f"arn:aws:s3:::{SENSITIVE}/customers.csv") == "s3:pt-customer-data-suffix"
    assert INDEX.node_for_arn("arn:aws:s3:::someone-elses-bucket/x") is None
    assert INDEX.node_for_arn(None) is None and INDEX.node_for_arn("") is None


def test_an_instance_profile_session_names_the_role_and_the_instance():
    nodes = INDEX.actor_nodes(Actor.model_validate(to_event(story_json()[1]).actor.model_dump()))
    assert nodes == {"role:web-role", "ec2:web-server"}


def story_json():
    from tests.unit.correlate_cases import story

    return story()


def test_a_session_without_an_issuer_resolves_through_the_role_name():
    actor = Actor(type="AssumedRole", arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/web-role/some-session")
    assert INDEX.actor_nodes(actor) == {"role:web-role"}


def test_request_ids_resolve_to_nodes():
    assert INDEX.resource_nodes([], {"groupId": SG_ID}) == {"sg:pt-web"}
    assert INDEX.resource_nodes([], {"BucketName": SENSITIVE}) == {"s3:pt-customer-data-suffix"}
    assert INDEX.resource_nodes([], {"instanceId": INSTANCE_ID}) == {"ec2:web-server"}
    assert INDEX.resource_nodes([], {"roleName": "web-role"}) == {"role:web-role"}
    assert INDEX.resource_nodes([], {"groupId": "sg-unknown"}) == set()
    assert INDEX.resource_nodes([], None) == set()


def test_the_published_index_has_no_evidence_and_no_planted_tag():
    document = INDEX.to_dict()
    text = json.dumps(document)
    assert "pathtrace:planted" not in text and "planted" not in text
    for path in document["paths"]:
        for edge in path["edges"]:
            assert edge.get("evidence", {}) == {} and edge.get("attrs", {}) == {} and "planted" not in edge
    assert document["version"] == 1


def test_the_index_survives_a_json_round_trip():
    again = PathIndex.from_dict(json.loads(json.dumps(INDEX.to_dict())))
    assert list(again.paths) == list(INDEX.paths)
    assert again.paths[PATH.path_id].score == PATH.score
    assert again.node_for_arn(WEB_ROLE_ARN) == "role:web-role"
    assert again.edge_paths == INDEX.edge_paths


def test_an_index_of_an_unknown_version_is_refused():
    with pytest.raises(ValueError, match="version"):
        PathIndex.from_dict({"version": 99, "paths": [], "nodes": {}})


# ---------- the four relations ----------


def test_unrelated_alerts_still_get_a_link_saying_so():
    result = correlate(make_alert(), [], INDEX)
    assert [(link.path_id, link.relation) for link in result.links] == [(NO_PATH, "unrelated")]
    assert result.alert.severity is Severity.MEDIUM and not result.raised
    assert not result.path_completing and not result.in_progress


def test_uses_edge_when_the_role_credentials_of_an_instance_are_used():
    actor = Actor.model_validate(to_event(story_json()[1]).actor.model_dump())
    result = correlate(make_alert(actor=actor), [], INDEX)
    assert relations(result) == [(PATH.path_id, "uses-edge", USES)]
    assert result.in_progress and not result.path_completing
    assert result.alert.severity is Severity.MEDIUM  # the plan changes O, not the alert, for a used edge


def test_uses_edge_for_a_read_of_the_target_by_the_role():
    actor = Actor(type="AssumedRole", arn=None, session_issuer=WEB_ROLE_ARN)
    result = correlate(
        make_alert(actor=actor, resources=[f"arn:aws:s3:::{SENSITIVE}/customers.csv"]), [], INDEX
    )
    assert relations(result) == [(PATH.path_id, "uses-edge", ACCESS)]


def test_uses_edge_from_the_events_resources_and_request():
    events = to_events(story_json())
    alert = make_alert(actor=events[2].actor, events=[events[2].event_id])
    result = correlate(alert, events, INDEX)
    assert {link.edge for link in result.links} == {USES, ACCESS}
    assert {link.relation for link in result.links} == {"uses-edge"}


def test_adjacent_when_a_path_node_is_touched_but_no_edge():
    # The security group is on the path; dev-priya is not. Nothing is an edge between them.
    result = correlate(make_alert(severity=Severity.LOW, resources=[], events=("e1",)), [], INDEX)
    events = story_events()
    alert = make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor)
    result = correlate(alert, events, INDEX)
    assert relations(result) == [(PATH.path_id, "adjacent", None)]


def test_adjacent_raises_the_severity_by_one_band_and_no_more():
    events = story_events()
    low = correlate(
        make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor), events, INDEX
    )
    assert low.alert.severity is Severity.MEDIUM and low.raised and low.original_severity is Severity.LOW
    # P1 is Medium (43), so an adjacent High alert is not pulled up to Critical.
    high = correlate(
        make_alert(severity=Severity.HIGH, events=[events[0].event_id], actor=events[0].actor), events, INDEX
    )
    assert high.alert.severity is Severity.HIGH and not high.raised
    medium = correlate(
        make_alert(severity=Severity.MEDIUM, events=[events[0].event_id], actor=events[0].actor),
        events,
        INDEX,
    )
    assert medium.alert.severity is Severity.MEDIUM  # capped at the path's own band


def test_creates_edge_through_the_resolver():
    events = story_events()
    resolver = FakeProvenanceResolver(edge_events={events[0].event_id: [SSH]})
    alert = make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor)
    result = correlate(alert, events, INDEX, resolver=resolver)
    assert (PATH.path_id, "creates-edge", SSH) in relations(result)
    assert result.path_completing
    assert result.alert.severity is Severity.MEDIUM  # at least the path's severity (43 is Medium)
    assert result.raised


def test_creates_edge_through_the_provenance_on_the_path():
    events = story_events()
    marked = Provenance(confidence="inferred", event_id=events[0].event_id, reason="from the event order")
    edges = [e.model_copy(update={"provenance": marked}) if e.ref() == SSH else e for e in PATH.edges]
    index = PathIndex([PATH.model_copy(update={"edges": edges})], INDEX.nodes)
    alert = make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor)
    result = correlate(alert, events, index)
    assert (PATH.path_id, "creates-edge", SSH) in relations(result)


def test_creates_edge_takes_the_path_severity_when_the_path_is_worse():
    events = story_events()
    hot = PATH.model_copy(update={"score": 80.0})
    index = PathIndex([hot], INDEX.nodes)
    resolver = FakeProvenanceResolver(edge_events={events[0].event_id: [SSH]})
    alert = make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor)
    assert correlate(alert, events, index, resolver=resolver).alert.severity is Severity.CRITICAL


def test_creates_never_lowers_an_alert():
    events = story_events()
    resolver = FakeProvenanceResolver(edge_events={events[0].event_id: [SSH]})
    alert = make_alert(severity=Severity.CRITICAL, events=[events[0].event_id], actor=events[0].actor)
    assert correlate(alert, events, INDEX, resolver=resolver).alert.severity is Severity.CRITICAL


def test_an_edge_is_never_both_created_and_used_by_the_same_alert():
    events = story_events()
    resolver = FakeProvenanceResolver(edge_events={events[2].event_id: [ACCESS]})
    alert = make_alert(events=[events[2].event_id], actor=events[2].actor)
    result = correlate(alert, events, INDEX, resolver=resolver)
    assert (PATH.path_id, "creates-edge", ACCESS) in relations(result)
    assert (PATH.path_id, "uses-edge", ACCESS) not in relations(result)
    assert (PATH.path_id, "uses-edge", USES) in relations(result)


def test_links_come_strongest_first():
    events = story_events()
    resolver = FakeProvenanceResolver(edge_events={events[2].event_id: [ACCESS]})
    alert = make_alert(events=[events[2].event_id], actor=events[2].actor)
    kinds = [link.relation for link in correlate(alert, events, INDEX, resolver=resolver).links]
    assert kinds == sorted(kinds, key=["creates-edge", "uses-edge", "adjacent", "unrelated"].index)


def test_an_alert_that_already_has_links_is_not_correlated_twice():
    events = story_events()
    alert = make_alert(severity=Severity.LOW, events=[events[0].event_id], actor=events[0].actor)
    once = correlate(alert, events, INDEX)
    twice = correlate(once.alert, events, INDEX)
    assert twice.alert == once.alert and twice.alert.severity is Severity.MEDIUM


def test_events_that_belong_to_other_alerts_are_ignored():
    events = story_events()
    alert = make_alert(events=["not-in-the-pool"])
    assert relations(correlate(alert, events, INDEX)) == [(NO_PATH, "unrelated", None)]


def test_correlating_never_changes_the_original_alert():
    alert = make_alert(
        severity=Severity.LOW, actor=story_events()[0].actor, events=[story_events()[0].event_id]
    )
    correlate(alert, story_events(), INDEX)
    assert alert.path_links == [] and alert.severity is Severity.LOW


def test_a_batch_is_correlated_alert_by_alert():
    events = story_events()
    out = correlate_all(
        [make_alert(), make_alert(actor=events[2].actor, events=[events[2].event_id])], events, INDEX
    )
    assert [c.links[0].relation for c in out] == ["unrelated", "uses-edge"]


# ---------- re-scoring ----------


def linked(relation, pulses=None, *, when=T0, path=PATH):
    otx = OtxContext(ip=ATTACKER_IP, pulses=pulses) if pulses is not None else None
    link = PathLink(path_id=path.path_id, relation=relation)
    return make_alert(otx=otx, links=[link]).model_copy(update={"time": when})


def test_the_worked_example_goes_from_43_to_71():
    """Plan section 9.4: P1 is 43 (Medium); a listed address (12 pulses) using the path makes it 71 (High)."""
    assert round(PATH.score) == 43 and band(PATH.score) is Severity.MEDIUM
    (after,) = rescore(PATHS, [linked("uses-edge", 12)])
    assert round(after.score) == 71 and band(after.score) is Severity.HIGH
    assert after.factors.T == pytest.approx(0.557, abs=0.001) and after.factors.O == 1.0


def test_the_example_from_the_story_events_end_to_end():
    from pathtrace.enrich.cache import SqliteOtxCache
    from pathtrace.enrich.otx import OtxClient
    from tests.unit.test_enrich import FIXTURES

    events = story_events()
    detection = OfflineEngine(load_rules(), CONTEXT).run(events)
    client = OtxClient(SqliteOtxCache(), fixtures=FIXTURES)
    alerts = [client.enrich(a, events) for a in detection.alerts]
    correlated = correlate_all(alerts, events, INDEX)
    assert all(c.links for c in correlated)  # every alert carries path links
    (after,) = rescore(PATHS, [c.alert for c in correlated])
    assert round(PATH.score) == 43 and round(after.score) == 71


def test_zero_pulses_never_lowers_a_score_and_leaves_t_at_zero():
    (after,) = rescore(PATHS, [linked("adjacent", 0), linked("unrelated", 0)])
    assert after.score == PATH.score and after.factors.T == 0
    (still,) = rescore(PATHS, [linked("creates-edge", 0)])
    assert still.score == PATH.score and still.factors.T == 0


def test_no_pulses_does_not_clear_activity_already_seen():
    (after,) = rescore(PATHS, [linked("uses-edge", 0)])
    assert after.factors.T == 0 and after.factors.O == 1.0 and after.score > PATH.score


def test_an_alert_with_no_otx_context_still_sets_observed():
    (after,) = rescore(PATHS, [linked("uses-edge")])
    assert after.factors.T == 0 and after.factors.O == 1.0
    assert after.score == pytest.approx(PATH.score * 1.5, abs=0.02)


def test_creates_edge_raises_t_but_not_o():
    (after,) = rescore(PATHS, [linked("creates-edge", 12)])
    assert after.factors.T > 0 and after.factors.O == 0


def test_adjacent_and_unrelated_alerts_change_nothing():
    (after,) = rescore(PATHS, [linked("adjacent", 99), linked("unrelated", 99)])
    assert after == PATH


def test_an_alert_older_than_24_hours_does_not_count_as_observed():
    now = T0 + OBSERVATION_WINDOW + timedelta(minutes=1)
    (stale,) = rescore(PATHS, [linked("uses-edge", 12)], now=now)
    assert stale.factors.O == 0 and stale.factors.T > 0
    (fresh,) = rescore(PATHS, [linked("uses-edge", 12)], now=T0 + timedelta(hours=23))
    assert fresh.factors.O == 1.0


def test_the_strongest_threat_among_several_alerts_wins():
    (after,) = rescore(PATHS, [linked("uses-edge", 3), linked("uses-edge", 99), linked("uses-edge", 10)])
    assert after.factors.T == pytest.approx(threat_factor(99), abs=0.0001)


def test_a_score_never_goes_down_even_if_the_stored_one_was_higher():
    high = PATH.model_copy(update={"score": 99.0})
    (after,) = rescore([high], [linked("uses-edge", 1)])
    assert after.score == 99.0


def test_the_same_paths_come_back_with_the_same_edges():
    out = rescore(PATHS, [linked("uses-edge", 50)])
    assert [p.path_id for p in out] == [p.path_id for p in PATHS]
    assert [p.edges for p in out] == [p.edges for p in PATHS]
    assert out[0].entry == PATH.entry and out[0].target == PATH.target


def test_the_input_paths_are_not_modified():
    before = PATH.model_dump()
    rescore(PATHS, [linked("uses-edge", 12)])
    assert PATH.model_dump() == before


def test_paths_come_back_highest_first():
    low = PATH.model_copy(update={"path_id": "path-zzz", "score": 10.0})
    out = rescore([low, PATH], [])
    assert [p.path_id for p in out] == [PATH.path_id, "path-zzz"]


def test_the_lambda_copy_of_the_formula_matches_the_engines():
    for pulses in (0, 1, 3, 12, 99, 1000, 10**6):
        assert threat_factor(pulses) == engine_score.threat_factor(pulses)
    for f in (
        Factors(E=1, I=0.9, A=0.4828),
        Factors(E=1, I=0.9, A=0.4828, T=0.557, O=1),
        Factors(E=0.7, I=1, A=1, T=1, O=1),
        Factors(E=0, I=0, A=0, T=1, O=1),
    ):
        assert risk(f) == engine_score.risk(f)
    for value in (0, 24.99, 25, 49.9, 50, 74.99, 75, 100):
        assert band(value) == engine_score.band(value)


def test_t_is_capped_at_one_and_o_is_zero_or_one():
    assert threat_factor(10**9) == 1.0 and threat_factor(0) == 0.0
    (after,) = rescore(PATHS, [linked("uses-edge", 10**9)])
    assert after.factors.T == 1.0


# ---------- sessions ----------

COMPILED = compiler.compile_rules(load_rules())
SOLO = Context(account_id=ACCOUNT)


def listing(name, at, who=None, ip="203.0.113.10", **kw):
    return to_event(
        envelope(
            record(
                name, "s3.amazonaws.com", "ListBuckets", identity=who or user("dev-priya"), at=at, ip=ip, **kw
            )
        )
    )


def test_events_of_one_session_are_grouped_and_ordered():
    a, b, c = (listing(f"s{n}", T0 + timedelta(minutes=n * 10)) for n in (2, 0, 1))
    (session,) = stitch([a, b, c])
    assert [s.event_id for s in session.steps] == [b.event_id, c.event_id, a.event_id]
    assert session.start == b.time and session.end == a.time


def test_a_gap_of_more_than_30_minutes_starts_a_new_session():
    first = listing("g1", T0)
    edge = listing("g2", T0 + SESSION_GAP)  # exactly 30 minutes: still the same session
    later = listing("g3", T0 + SESSION_GAP + SESSION_GAP + timedelta(seconds=1))
    sessions = stitch([first, edge, later])
    assert [len(s.steps) for s in sessions] == [2, 1]
    assert sessions[0].id != sessions[1].id


def test_the_gap_is_measured_from_the_last_event_not_the_first():
    events = [listing(f"r{n}", T0 + timedelta(minutes=25 * n)) for n in range(5)]
    assert len(stitch(events)) == 1  # two hours long, never silent for more than 30 minutes


def test_different_identities_and_different_keys_are_different_sessions():
    one = listing("d1", T0)
    two = listing("d2", T0, who=role_session("app-role"))
    other_key = listing("d3", T0, who={**user("dev-priya"), "accessKeyId": "ASIA-ANOTHER"})
    assert len(stitch([one, two, other_key])) == 3


def test_sessions_of_one_role_with_the_same_key_are_one_session():
    one = listing("k1", T0, who=role_session("app-role", "a"))
    two = listing("k2", T0 + timedelta(minutes=1), who=role_session("app-role", "b"))
    assert len(stitch([one, two])) == 1  # same issuing role and the same (redacted) key


def test_session_ids_are_stable():
    events = [listing("i1", T0), listing("i2", T0 + timedelta(minutes=1))]
    assert [s.id for s in stitch(events)] == [s.id for s in stitch(list(reversed(events)))]


def test_an_event_no_rule_recognises_has_the_unknown_tactic():
    (session,) = stitch([listing("u1", T0)])
    assert session.steps[0].tactic == UNKNOWN_TACTIC and session.tactics == []


def test_tactics_come_from_the_detection_rules():
    events = story_events()
    tactics = tactic_map(events, COMPILED, CONTEXT)
    assert tactics[events[0].event_id] == "defense-impairment"  # D03
    assert tactics[events[2].event_id] == "credential-access"  # D11 (critical) outranks D10 (initial-access)
    assert events[3].event_id not in tactics


def test_alerts_decide_the_tactic_first_so_windowed_rules_are_covered():
    events = story_events()
    alert = make_alert(events=[events[3].event_id]).model_copy(update={"rule_id": "PT-D12"})
    assert tactic_map(events, COMPILED, CONTEXT, [alert])[events[3].event_id] == "discovery"


def test_a_rule_with_missing_context_names_no_tactic():
    events = story_events()
    assert events[2].event_id not in tactic_map(events, COMPILED, SOLO)


def test_the_story_becomes_two_sessions_and_the_attackers_one_walks_two_edges():
    events = story_events()
    tactics = tactic_map(events, COMPILED, CONTEXT)
    detection = OfflineEngine(load_rules(), CONTEXT).run(events)
    sessions = stitch(events, tactics=tactics, alerts=detection.alerts, index=INDEX)
    assert len(sessions) == 2
    attacker = next(s for s in sessions if s.principal == WEB_ROLE_ARN)
    assert attacker.source_ips == [ATTACKER_IP]
    assert attacker.edges_walked == [USES, ACCESS]
    assert attacker.tactics == ["credential-access"]
    assert {r for step in attacker.steps for r in step.rules} == {"PT-D10", "PT-D11"}
    developer = next(s for s in sessions if s.principal != WEB_ROLE_ARN)
    assert developer.edges_walked == [] and developer.tactics == ["defense-impairment"]


def test_steps_record_refused_calls_and_the_edges_a_resolver_names():
    events = story_events()
    resolver = FakeProvenanceResolver(edge_events={events[0].event_id: [SSH]})
    refused = listing("denied", T0 + timedelta(minutes=1), error="AccessDenied")
    sessions = stitch([events[0], refused], index=INDEX, resolver=resolver)
    steps = [s for session in sessions for s in session.steps]
    assert steps[0].edges == (SSH,) and steps[1].refused


def test_stitching_without_an_index_gives_steps_with_no_edges():
    (session,) = stitch(story_events()[1:3])
    assert session.edges_walked == []


def test_lambda_modules_import_only_what_a_layer_can_carry():
    import ast
    import sys
    from pathlib import Path

    allowed = (
        "pathtrace.schemas",
        "pathtrace.correlate",
        "pathtrace.detect.runtime",
        "pathtrace.detect.context",
        "pathtrace.detect.predicates",
        "pathtrace.enrich.ipfilter",
        "pathtrace.enrich.otx",
        "pathtrace.interfaces",
    )
    root = Path(__file__).resolve().parents[2] / "src" / "pathtrace"
    files = [*(root / "correlate").glob("*.py"), root / "enrich" / "ipfilter.py", root / "enrich" / "otx.py"]
    assert len(files) >= 7
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                assert top in sys.stdlib_module_names or top in {"pydantic", "pydantic_core", "pathtrace"}, (
                    path.name,
                    name,
                )
                if top == "pathtrace":
                    assert name.startswith(allowed), f"{path.name} imports {name}"


def test_importing_the_lambda_modules_loads_no_yaml_sqlite_or_graph_code():
    import subprocess
    import sys

    code = (
        "import sys, pathtrace.correlate.join, pathtrace.correlate.rescore, pathtrace.correlate.sessions,"
        " pathtrace.enrich.otx;"
        "bad = [m for m in ('yaml', 'sqlite3', 'pathtrace.graph', 'pathtrace.paths',"
        " 'pathtrace.enrich.cache', 'pathtrace.detect.rules') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # noqa: S603
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_engine_does_not_read_the_planted_tag():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "src" / "pathtrace"
    for folder in ("correlate", "enrich"):
        for path in (root / folder).glob("*.py"):
            assert "pathtrace:planted" not in path.read_text(encoding="utf-8"), path.name
            assert ".planted" not in path.read_text(encoding="utf-8"), path.name
