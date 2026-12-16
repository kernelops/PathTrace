"""The provenance resolver, offline. Proves it finds the creating event of each edge, picks the
newest relevant change, computes the path birth time and the completing event, and labels origin
and confidence. The live AWS sources are exercised against the real lab in experiment E3.
"""

from datetime import UTC, datetime

from pathtrace.provenance import InMemoryEvidenceSource, ProvenanceResolver, match_event_to_edge
from pathtrace.schemas import Actor, Api, Edge, Event, Factors
from pathtrace.schemas import Path as AttackPath


def _event(eid, name, time, *, actor_arn, agent, resources=(), request=None):
    return Event(
        event_id=eid,
        time=time,
        actor=Actor(type="IAMUser", arn=actor_arn),
        api=Api(service="ec2.amazonaws.com", operation=name),
        user_agent=agent,
        resources=list(resources),
        request=request,
    )


def _p1_path():
    edges = [
        Edge(src="internet", dst="sg:pt-web", type="reaches", key="tcp/22", evidence={"GroupId": "sg-0123"}),
        Edge(src="sg:pt-web", dst="ec2:web-server", type="attached-to", evidence={"InstanceId": "i-0abc"}),
        Edge(src="ec2:web-server", dst="role:web-role", type="uses", evidence={"InstanceId": "i-0abc"}),
        Edge(
            src="role:web-role",
            dst="s3:pt-customer-data-x",
            type="can-access",
            evidence={"RoleName": "web-role"},
        ),
    ]
    return AttackPath(
        path_id="P1",
        entry="internet",
        target="s3:pt-customer-data-x",
        edges=edges,
        score=43.0,
        factors=Factors(E=1.0, I=0.9, A=0.48),
    )


T = datetime(2026, 12, 2, 14, 7, 11, tzinfo=UTC)


def test_resolver_finds_the_completing_change_and_labels_it():
    path = _p1_path()
    events = [
        # old IaC build of the instance and its role (earlier)
        _event(
            "ev-run",
            "RunInstances",
            datetime(2026, 11, 28, 9, 0, tzinfo=UTC),
            actor_arn="arn:aws:iam::111122223333:role/pt-deployer",
            agent="terraform/1.9",
            request={"instanceId": "i-0abc"},
            resources=["arn:aws:ec2:::instance/i-0abc"],
        ),
        _event(
            "ev-policy",
            "PutRolePolicy",
            datetime(2026, 11, 30, 9, 41, tzinfo=UTC),
            actor_arn="arn:aws:iam::111122223333:user/ci-bot",
            agent="aws-cli/2.22",
            request={"roleName": "web-role"},
        ),
        # the SSH rule opened by hand on 2 Dec: this is the path-completing change
        _event(
            "ev-ssh",
            "AuthorizeSecurityGroupIngress",
            T,
            actor_arn="arn:aws:iam::111122223333:user/dev-priya",
            agent="console.amazonaws.com",
            request={"groupId": "sg-0123"},
        ),
        # a noise event for a different group, must be ignored
        _event(
            "ev-other",
            "AuthorizeSecurityGroupIngress",
            datetime(2026, 12, 3, 0, 0, tzinfo=UTC),
            actor_arn="arn:aws:iam::111122223333:user/someone",
            agent="console.amazonaws.com",
            request={"groupId": "sg-9999"},
        ),
    ]
    source = InMemoryEvidenceSource(events)
    resolver = ProvenanceResolver(deployer_arns=["role/pt-deployer"], validated=True)
    [annotated] = resolver.annotate([path], source)

    by_type = {e.type: e.provenance for e in annotated.edges}
    # the reaches edge is explained by the SSH authorize, by dev-priya, from the console (manual, drift)
    ssh = by_type["reaches"]
    assert ssh.event_name == "AuthorizeSecurityGroupIngress"
    assert ssh.event_id == "ev-ssh"
    assert ssh.actor.endswith("dev-priya")
    assert ssh.origin == "manual" and ssh.drift is True
    assert ssh.confidence == "confirmed"  # validated window, found in the S3 trail

    # the instance edges come from the Terraform RunInstances: origin iac, not drift
    uses = by_type["uses"]
    assert uses.event_name == "RunInstances" and uses.origin == "iac" and uses.drift is False

    # the path was born when the newest edge appeared (the SSH rule, 2 Dec 14:07)
    assert annotated.birth_time == T
    assert annotated.completing_event is not None
    assert annotated.completing_event.event_id == "ev-ssh"


def test_unknown_when_no_event_is_found():
    path = _p1_path()
    source = InMemoryEvidenceSource([])  # no events at all
    [annotated] = ProvenanceResolver(validated=True).annotate([path], source)
    assert all(e.provenance.confidence == "unknown" for e in annotated.edges)
    assert annotated.birth_time is None and annotated.completing_event is None


def test_without_validation_the_best_label_is_inferred():
    path = _p1_path()
    events = [
        _event(
            "ev-ssh",
            "AuthorizeSecurityGroupIngress",
            T,
            actor_arn="arn:aws:iam::111122223333:user/dev-priya",
            agent="console.amazonaws.com",
            request={"groupId": "sg-0123"},
        ),
    ]
    [annotated] = ProvenanceResolver(validated=False).annotate([path], InMemoryEvidenceSource(events))
    reaches = next(e.provenance for e in annotated.edges if e.type == "reaches")
    assert reaches.confidence == "inferred"  # found, but the logs were not validated


def test_match_event_to_edge_reverse_lookup():
    edges = _p1_path().edges
    event = _event(
        "ev-ssh",
        "AuthorizeSecurityGroupIngress",
        T,
        actor_arn="arn:aws:iam::111122223333:user/dev-priya",
        agent="console",
        request={"groupId": "sg-0123"},
    )
    refs = match_event_to_edge(event, edges)
    assert any(r.type == "reaches" and r.dst == "sg:pt-web" for r in refs)
