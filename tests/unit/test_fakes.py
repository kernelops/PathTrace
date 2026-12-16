"""Every interface has a fake, the fake matches the interface, and the fake behaves."""

import inspect
import pathlib
from datetime import UTC, datetime, timedelta

import pytest

from pathtrace import interfaces
from pathtrace.interfaces import (
    AwsChecks,
    CollectorPlugin,
    Evaluator,
    EvidenceSource,
    Executor,
    LlmProvider,
    OtxCache,
    PathEngine,
    ProvenanceResolver,
    RulePredicate,
)
from pathtrace.schemas import (
    Decision,
    EdgeRef,
    Event,
    Graph,
    Patch,
    Path,
    PolicyIssue,
    Provenance,
    Snapshot,
    TimeWindow,
)
from tests.fakes.fake_aws_checks import FakeAwsChecks
from tests.fakes.fake_collector import FakeCollector
from tests.fakes.fake_evaluator import FakeEvaluator
from tests.fakes.fake_evidence_source import FakeEvidenceSource
from tests.fakes.fake_executor import FakeExecutor
from tests.fakes.fake_llm_provider import FakeLlmProvider
from tests.fakes.fake_otx_cache import FakeOtxCache
from tests.fakes.fake_path_engine import FakePathEngine
from tests.fakes.fake_provenance_resolver import FakeProvenanceResolver
from tests.fakes.fake_rule_predicate import FakeRulePredicate

SAMPLES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "schemas"

# The ten interfaces in docs/build-split.md, Shared interfaces.
FAKES = {
    CollectorPlugin: FakeCollector,
    Evaluator: FakeEvaluator,
    PathEngine: FakePathEngine,
    EvidenceSource: FakeEvidenceSource,
    ProvenanceResolver: FakeProvenanceResolver,
    RulePredicate: FakeRulePredicate,
    OtxCache: FakeOtxCache,
    AwsChecks: FakeAwsChecks,
    Executor: FakeExecutor,
    LlmProvider: FakeLlmProvider,
}


def load(name, cls):
    return cls.model_validate_json((SAMPLES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture
def event() -> Event:
    return load("event", Event)


@pytest.fixture
def path() -> Path:
    return load("path", Path)


# ---------- conformance ----------


def test_the_ten_interfaces_from_the_split_doc_exist():
    protocols = {
        name
        for name, obj in vars(interfaces).items()
        if inspect.isclass(obj) and getattr(obj, "_is_protocol", False)
    }
    assert {p.__name__ for p in FAKES} == protocols - {"Protocol"}
    assert len(FAKES) == 10


@pytest.mark.parametrize("protocol", FAKES, ids=lambda p: p.__name__)
def test_fake_satisfies_its_interface(protocol):
    assert isinstance(FAKES[protocol](), protocol)


@pytest.mark.parametrize("protocol", FAKES, ids=lambda p: p.__name__)
def test_fake_methods_take_the_same_arguments_as_the_interface(protocol):
    fake = FAKES[protocol]
    methods = [n for n, f in inspect.getmembers(protocol, inspect.isfunction) if not n.startswith("_")]
    assert methods, f"{protocol.__name__} has no methods"
    for name in methods:
        want = list(inspect.signature(getattr(protocol, name)).parameters)
        got = list(inspect.signature(getattr(fake, name)).parameters)
        assert got == want, f"{fake.__name__}.{name}{got} differs from {protocol.__name__}.{name}{want}"


# ---------- behaviour ----------


def test_fake_collector_returns_a_copy_and_records_regions():
    fake = FakeCollector("iam", {"users": []})
    out = fake.collect(object(), "us-east-1")
    out["users"].append("x")
    assert fake.collect(object(), "eu-west-1") == {"users": []}
    assert fake.regions == ["us-east-1", "eu-west-1"]
    assert fake.name == "iam"


def test_fake_evaluator_allows_only_what_the_table_lists():
    fake = FakeEvaluator(
        allowed=[("role:web", "s3:GetObject", "arn:aws:s3:::data/*"), ("role:web", "s3:List*", "*")],
        denied=[("role:web", "s3:GetObject", "arn:aws:s3:::data/secret")],
        conditional=[("role:web", "kms:Decrypt", "*")],
    )
    assert fake.decide("role:web", "s3:GetObject", "arn:aws:s3:::data/a") is Decision.ALLOW
    assert (
        fake.decide("role:web", "s3:getobject", "arn:aws:s3:::data/a") is Decision.ALLOW
    )  # actions ignore case
    assert fake.decide("role:web", "s3:ListBucket", "arn:aws:s3:::data") is Decision.ALLOW
    assert fake.decide("role:web", "s3:GetObject", "arn:aws:s3:::data/secret") is Decision.EXPLICIT_DENY
    assert fake.decide("role:web", "kms:Decrypt", "*") is Decision.CONDITIONAL
    assert fake.decide("role:web", "s3:PutObject", "arn:aws:s3:::data/a") is Decision.IMPLICIT_DENY
    assert fake.decide("role:other", "s3:GetObject", "arn:aws:s3:::data/a") is Decision.IMPLICIT_DENY


def test_fake_path_engine_serves_canned_results(path):
    cut = [EdgeRef(src="internet", dst="sg:pt-web", type="reaches", key="tcp/22")]
    low = path.model_copy(update={"path_id": "low", "score": 10.0})
    fake = FakePathEngine(graph=Graph(nodes=[], edges=[]), paths=[low, path], cut=cut)
    snapshot = load("snapshot", Snapshot)
    graph = fake.build(snapshot)
    assert fake.snapshots == [snapshot]
    assert [p.path_id for p in fake.find_paths(graph)] == ["P1", "low"]  # highest score first
    assert fake.best_cut(graph, [path]) == cut


def test_fake_evidence_source_filters_by_resource_name_and_window(event):
    sg = event.resources[0]
    other = event.model_copy(update={"event_id": "e2", "resources": ["arn:other"]})
    late = event.model_copy(update={"event_id": "e3", "time": event.time + timedelta(hours=2)})
    revoke = event.model_copy(
        update={
            "event_id": "e4",
            "time": event.time + timedelta(minutes=5),
            "api": event.api.model_copy(update={"operation": "RevokeSecurityGroupIngress"}),
        }
    )
    fake = FakeEvidenceSource([late, other, revoke, event])
    window = TimeWindow(start=event.time, end=event.time + timedelta(hours=1))
    names = ["AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"]
    assert [e.event_id for e in fake.events_for(sg, names, window)] == [event.event_id, "e4"]  # oldest first
    assert fake.events_for(sg, ["AuthorizeSecurityGroupIngress"], window) == [event]
    assert fake.events_for("arn:nothing", names, window) == []


def test_fake_provenance_resolver_marks_the_completing_change(path):
    bare = path.model_copy(
        update={
            "edges": [e.model_copy(update={"provenance": None}) for e in path.edges],
            "birth_time": None,
            "completing_event": None,
        }
    )
    reaches, can_access = bare.edges[0].ref(), bare.edges[3].ref()
    early = Provenance(
        confidence="confirmed", validated=True, event_id="e1", time=datetime(2026, 12, 1, tzinfo=UTC)
    )
    late = Provenance(
        confidence="confirmed", validated=True, event_id="e2", time=datetime(2026, 12, 2, tzinfo=UTC)
    )
    fake = FakeProvenanceResolver({can_access: early, reaches: late}, {"e2": [reaches]})

    [out] = fake.annotate([bare], FakeEvidenceSource())
    assert out.edges[0].provenance == late
    assert out.edges[1].provenance.confidence == "unknown"  # nothing recorded: stated, not guessed
    assert out.birth_time == late.time
    assert out.completing_event == late
    assert bare.completing_event is None  # the input is not changed

    event = load("event", Event).model_copy(update={"event_id": "e2"})
    assert fake.match_event_to_edge(event) == [reaches]
    assert fake.match_event_to_edge(event.model_copy(update={"event_id": "zzz"})) == []


def test_fake_rule_predicate_matches_on_operation(event):
    assert FakeRulePredicate(["AuthorizeSecurityGroupIngress"]).matches(event)
    assert not FakeRulePredicate(["DeleteTrail"]).matches(event)
    assert not FakeRulePredicate().matches(event)


def test_fake_otx_cache_expires_entries():
    now = [datetime(2026, 12, 2, 12, 0, tzinfo=UTC)]
    cache = FakeOtxCache(now=lambda: now[0])
    assert cache.get("203.0.113.10") is None
    cache.put("203.0.113.10", {"pulses": 12}, ttl_hours=24)
    assert cache.get("203.0.113.10") == {"pulses": 12}
    now[0] += timedelta(hours=23)
    assert cache.get("203.0.113.10") == {"pulses": 12}
    now[0] += timedelta(hours=2)
    assert cache.get("203.0.113.10") is None


def test_fake_aws_checks_returns_configured_answers_and_records_calls():
    issue = PolicyIssue(finding_type="SECURITY_WARNING", code="PASS_ROLE_WITH_STAR_IN_RESOURCE", message="m")
    fake = FakeAwsChecks(issues=[issue], simulate_result=Decision.ALLOW)
    assert fake.validate_policy({"Version": "2012-10-17"}, "identity") == [issue]
    assert fake.simulate([{}], "iam:PassRole", "*") is Decision.ALLOW
    assert fake.calls == ["validate_policy", "simulate"]
    quiet = FakeAwsChecks()
    assert quiet.validate_policy({}, "resource") == []
    assert quiet.simulate([], "s3:GetObject", "*") is Decision.IMPLICIT_DENY


def test_fake_aws_checks_answers_the_access_analyzer_check_apis():
    quiet = FakeAwsChecks()
    assert quiet.check_no_new_access({"Version": "2012-10-17"}, {"Version": "2012-10-17"}, "identity") is True
    assert quiet.check_access_not_granted({}, ["iam:PassRole"], "identity") is True
    strict = FakeAwsChecks(no_new_access=False, access_not_granted=False)
    assert strict.check_no_new_access({}, {}, "resource") is False
    assert strict.check_access_not_granted({}, ["s3:GetObject"], "resource") is False
    assert strict.calls == ["check_no_new_access", "check_access_not_granted"]
    scoped = FakeAwsChecks()
    scoped.check_access_not_granted({}, ["iam:PassRole"], "identity", ["arn:aws:iam::1:role/r"])
    assert scoped.asked == [(("iam:PassRole",), ("arn:aws:iam::1:role/r",))]


def test_fake_executor_applies_and_undoes_once():
    patch = load("patch", Patch)
    fake = FakeExecutor(now=lambda: datetime(2026, 12, 2, 16, 0, tzinfo=UTC))
    record = fake.apply(patch)
    assert record.patch_id == patch.patch_id
    assert [s["op"] for s in record.steps] == ["sg.revoke_ingress"]
    fake.undo(record)
    assert fake.undone == [patch.patch_id]
    with pytest.raises(ValueError, match="already undone"):
        fake.undo(record)
    stranger = record.model_copy(update={"patch_id": "never-applied"})
    with pytest.raises(ValueError, match="never applied"):
        fake.undo(stranger)


def test_fake_llm_provider_replays_responses_in_order_and_records_calls():
    fake = FakeLlmProvider([{"n": 1}, {"n": 2}])
    messages = [{"role": "user", "content": "propose a patch"}]
    assert fake.complete(messages, {"type": "object"}) == {"n": 1}
    assert fake.complete(messages, {"type": "object"}) == {"n": 2}
    assert len(fake.calls) == 2
    assert fake.calls[0] == (messages, {"type": "object"})
    with pytest.raises(RuntimeError, match="no more"):
        fake.complete(messages, {})
