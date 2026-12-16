"""Escalation rules E1 to E8, each tested from both sides: the actor's permissions and the target's trust."""

import pytest

from pathtrace.graph.build import build_graph
from pathtrace.graph.judge import Judge
from pathtrace.iam_eval import IamEvaluator
from pathtrace.schemas import Snapshot
from tests.unit.iam_helpers import (
    ACCOUNT,
    REGION,
    account,
    allow,
    arn_policy,
    deny,
    doc,
    managed,
    role,
    stmt,
    user,
)

LAMBDA = doc(stmt("Allow", "sts:AssumeRole", principal={"Service": "lambda.amazonaws.com"}))
EC2 = doc(stmt("Allow", "sts:AssumeRole", principal={"Service": "ec2.amazonaws.com"}))
DATA_TAGS = [{"Key": "data-classification", "Value": "pii"}]
READS = {"r": doc(allow("s3:GetObject", "arn:aws:s3:::data/*"))}


def graph_of(users=(), roles=(), policies=(), functions=(), instances=(), breach=()):
    services = account(
        users=users,
        roles=roles,
        policies=policies,
        functions=functions,
        buckets=[{"Name": "data", "Arn": "arn:aws:s3:::data", "TagSet": DATA_TAGS}],
    )
    services["ec2_vpc"] = {"instances": list(instances), "security_groups": []}
    snapshot = Snapshot(
        collected_at="2026-12-02T15:00:00Z", region=REGION, account_hash="0" * 64, services=services
    )
    graph, _ = build_graph(snapshot, Judge(IamEvaluator(snapshot)), breach)
    return graph


def becomes(graph, technique):
    return {(e.src, e.dst) for e in graph.edges if e.type == "can-become" and e.key == technique}


def reader(name="victim", trust=None, **kw):
    return role(name, trust=trust, inline=READS, **kw)


PASS_AND_LAMBDA = {
    "p": doc(allow("iam:PassRole", "*"), allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"))
}


# ---------- E3: PassRole + Lambda ----------


def test_e3_fires_when_the_role_trusts_lambda():
    g = graph_of(users=[user("actor", inline=PASS_AND_LAMBDA)], roles=[reader(trust=LAMBDA)])
    assert becomes(g, "E3") == {("user:actor", "role:victim")}


def test_e3_does_not_fire_when_only_ec2_can_assume_the_role_decoy_d6():
    g = graph_of(users=[user("actor", inline=PASS_AND_LAMBDA)], roles=[reader(trust=EC2)])
    assert becomes(g, "E3") == set()


@pytest.mark.parametrize(
    "inline",
    [
        {"p": doc(allow("iam:PassRole", "*"), allow("lambda:CreateFunction", "*"))},  # cannot run the code
        {
            "p": doc(allow("iam:PassRole", "*"), allow("lambda:InvokeFunction", "*"))
        },  # cannot create the function
        {"p": doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"))},  # cannot pass the role
    ],
)
def test_e3_needs_all_three_permissions(inline):
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=LAMBDA)])
    assert becomes(g, "E3") == set()


def test_e3_passrole_must_name_the_role():
    inline = {
        "p": doc(
            allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/other"),
            allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"),
        )
    }
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=LAMBDA)])
    assert becomes(g, "E3") == set()


def test_e3_a_boundary_that_denies_passrole_stops_it():
    boundary = managed("B", doc(allow("lambda:*"), allow("iam:GetRole")))
    g = graph_of(
        users=[user("actor", inline=PASS_AND_LAMBDA, boundary="B")],
        roles=[reader(trust=LAMBDA)],
        policies=[boundary],
    )
    assert becomes(g, "E3") == set()


# ---------- E4: PassRole + RunInstances ----------


def with_profile(r):
    r["InstanceProfileList"] = [{"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/p"}]
    return r


E4_PERMS = {"p": doc(allow(["iam:PassRole", "ec2:RunInstances"], "*"))}


def test_e4_fires_when_the_role_trusts_ec2_and_has_an_instance_profile():
    g = graph_of(users=[user("actor", inline=E4_PERMS)], roles=[with_profile(reader(trust=EC2))])
    assert becomes(g, "E4") == {("user:actor", "role:victim")}


def test_e4_needs_an_instance_profile():
    g = graph_of(users=[user("actor", inline=E4_PERMS)], roles=[reader(trust=EC2)])
    assert becomes(g, "E4") == set()


def test_e4_needs_the_role_to_trust_ec2():
    g = graph_of(users=[user("actor", inline=E4_PERMS)], roles=[with_profile(reader(trust=LAMBDA))])
    assert becomes(g, "E4") == set()


# ---------- E5: UpdateAssumeRolePolicy ----------


def test_e5_fires_on_the_role_it_may_edit_only():
    inline = {"p": doc(allow("iam:UpdateAssumeRolePolicy", f"arn:aws:iam::{ACCOUNT}:role/victim"))}
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(), reader("other")])
    assert becomes(g, "E5") == {("user:actor", "role:victim")}


# ---------- E6: take over a user ----------


@pytest.mark.parametrize(
    "action", ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]
)
def test_e6_each_takeover_action(action):
    g = graph_of(users=[user("actor", inline={"p": doc(allow(action, "*"))}), user("victim")])
    assert becomes(g, "E6") == {("user:actor", "user:victim")}


def test_e6_never_targets_the_actor_itself():
    g = graph_of(users=[user("actor", inline={"p": doc(allow("iam:CreateAccessKey", "*"))})])
    assert becomes(g, "E6") == set()


# ---------- E7: UpdateFunctionCode ----------


def function(name="fn", role_name="victim"):
    return {
        "FunctionName": name,
        "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{name}",
        "Role": f"arn:aws:iam::{ACCOUNT}:role/{role_name}",
    }


def test_e7_fires_for_the_functions_execution_role():
    inline = {"p": doc(allow("lambda:UpdateFunctionCode", "*"))}
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=LAMBDA)], functions=[function()])
    assert becomes(g, "E7") == {("user:actor", "role:victim")}


def test_e7_needs_a_function_with_a_role_in_the_snapshot():
    inline = {"p": doc(allow("lambda:UpdateFunctionCode", "*"))}
    g = graph_of(
        users=[user("actor", inline=inline)], roles=[reader()], functions=[function(role_name="gone")]
    )
    assert becomes(g, "E7") == set()


# ---------- E8: SSM on an instance ----------


def instance(profile=True):
    out = {
        "InstanceId": "i-1",
        "State": {"Name": "running"},
        "SubnetId": "s",
        "VpcId": "v",
        "SecurityGroups": [],
    }
    if profile:
        out["IamInstanceProfile"] = {"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/p"}
    return out


@pytest.mark.parametrize("action", ["ssm:SendCommand", "ssm:StartSession"])
def test_e8_fires_on_an_instance_with_a_role(action):
    g = graph_of(
        users=[user("actor", inline={"p": doc(allow(action, "*"))})],
        roles=[with_profile(reader())],
        instances=[instance()],
    )
    assert becomes(g, "E8") == {("user:actor", "role:victim")}


def test_e8_needs_an_instance_profile():
    g = graph_of(
        users=[user("actor", inline={"p": doc(allow("ssm:SendCommand", "*"))})],
        roles=[with_profile(reader())],
        instances=[instance(profile=False)],
    )
    assert becomes(g, "E8") == set()


# ---------- E1 and E2: becoming an admin ----------


def customer_policy(name="mine", statements=None):
    p = managed(
        name,
        doc(*(statements or [allow(["iam:CreatePolicyVersion"], f"arn:aws:iam::{ACCOUNT}:policy/{name}")])),
    )
    return p


def test_e1_fires_on_a_customer_managed_policy_the_actor_holds():
    actor = user("actor", attached=["mine"])
    g = graph_of(users=[actor], policies=[customer_policy()])
    assert becomes(g, "E1") == {("user:actor", "admin:user:actor")}
    assert any(
        e.src == "admin:user:actor" and e.type == "can-access" and e.attrs["privilege"] == "admin"
        for e in g.edges
    )


def test_e1_ignores_policies_the_actor_cannot_edit():
    g = graph_of(
        users=[user("actor", attached=["mine"])],
        policies=[customer_policy(statements=[allow("s3:ListAllMyBuckets")])],
    )
    assert becomes(g, "E1") == set()


def test_e1_ignores_aws_managed_policies():
    actor = user("actor")
    actor["AttachedManagedPolicies"] = [
        {"PolicyName": "PowerUser", "PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess"}
    ]
    assert becomes(graph_of(users=[actor]), "E1") == set()


def test_e1_an_admin_gains_nothing():
    admin = user("actor", inline={"p": doc(allow("*", "*"))}, attached=["mine"])
    assert becomes(graph_of(users=[admin], policies=[customer_policy()]), "E1") == set()


def test_e1_the_boundary_still_applies_to_the_new_admin():
    """The escalated identity keeps its boundary: an admin whose boundary denies the data reads nothing."""
    boundary = managed("B", doc(allow("*"), deny("s3:*")))
    g = graph_of(
        users=[user("actor", attached=["mine"], boundary="B")], policies=[customer_policy(), boundary]
    )
    assert becomes(g, "E1") == {("user:actor", "admin:user:actor")}
    assert not any(e.src == "admin:user:actor" and e.type == "can-access" for e in g.edges)


def test_e2_attach_policy_on_self():
    g = graph_of(users=[user("actor", inline={"p": doc(allow("iam:AttachUserPolicy", "*"))})])
    assert becomes(g, "E2") == {("user:actor", "admin:user:actor")}


def test_e2_attach_policy_on_a_role_the_actor_can_assume():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": f"arn:aws:iam::{ACCOUNT}:user/actor"}))
    inline = {"p": doc(allow("iam:AttachRolePolicy", f"arn:aws:iam::{ACCOUNT}:role/victim"))}
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=trust)])
    assert ("user:actor", "admin:role:victim") in becomes(g, "E2")


def test_e2_does_not_reach_roles_the_actor_cannot_assume():
    inline = {"p": doc(allow("iam:AttachRolePolicy", f"arn:aws:iam::{ACCOUNT}:role/victim"))}
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=LAMBDA)])
    assert becomes(g, "E2") == set()


# ---------- edge evidence ----------


def test_escalation_edges_say_what_permission_and_what_trust_made_them():
    g = graph_of(users=[user("actor", inline=PASS_AND_LAMBDA)], roles=[reader(trust=LAMBDA)])
    [edge] = [e for e in g.edges if e.key == "E3"]
    actions = {p["action"] for p in edge.evidence["permissions"]}
    assert actions == {"lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"}
    assert edge.evidence["trust"]["decision"] == "allow"
    assert edge.attrs["technique"] == "E3" and edge.attrs["fix_cost"] == 2
    assert not edge.conditional


def test_an_unresolved_condition_makes_the_escalation_conditional_not_definite():
    inline = {
        "p": doc(
            allow("iam:PassRole", "*", condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}}),
            allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"),
        )
    }
    g = graph_of(users=[user("actor", inline=inline)], roles=[reader(trust=LAMBDA)])
    [edge] = [e for e in g.edges if e.key == "E3"]
    assert edge.conditional


def test_a_policy_arn_helper_matches_the_lab_account():
    assert arn_policy("x") == f"arn:aws:iam::{ACCOUNT}:policy/x"


# ---------- E6 on a project account: login profiles are denied by AWS ----------


def e6_edge(g):
    return next(e for e in g.edges if e.type == "can-become" and e.key == "E6")


def test_e6_through_login_profiles_only_is_kept_but_marked_as_blocked_by_aws():
    g = graph_of(
        users=[user("actor", inline={"p": doc(allow("iam:CreateLoginProfile", "*"))}), user("victim")]
    )
    edge = e6_edge(g)
    assert becomes(g, "E6") == {("user:actor", "user:victim")}  # still derived: org policies are not modelled
    assert edge.evidence["blocked_on_project_accounts"] == ["iam:CreateLoginProfile"]
    assert "project account" in edge.evidence["note"]


def test_e6_through_an_access_key_is_not_marked():
    g = graph_of(users=[user("actor", inline={"p": doc(allow("iam:CreateAccessKey", "*"))}), user("victim")])
    assert "blocked_on_project_accounts" not in e6_edge(g).evidence and "note" not in e6_edge(g).evidence


def test_e6_with_both_lists_the_blocked_action_but_has_no_note_because_the_access_key_still_works():
    inline = {"p": doc(allow(["iam:CreateAccessKey", "iam:UpdateLoginProfile"], "*"))}
    g = graph_of(users=[user("actor", inline=inline), user("victim")])
    edge = e6_edge(g)
    assert edge.evidence["blocked_on_project_accounts"] == ["iam:UpdateLoginProfile"]
    assert "note" not in edge.evidence
    assert [p["action"] for p in edge.evidence["permissions"]] == [
        "iam:CreateAccessKey",
        "iam:UpdateLoginProfile",
    ]


# ---------- groups cannot be created on this account, so the graph is tested with them here ----------


def test_a_user_gets_access_through_a_group_policy_and_the_path_is_found():
    from tests.unit.iam_helpers import group

    services = account(
        users=[user("grp-user", groups=["readers"])],
        groups=[group("readers", inline={"r": doc(allow("s3:GetObject", "arn:aws:s3:::data/*"))})],
        buckets=[{"Name": "data", "Arn": "arn:aws:s3:::data", "TagSet": DATA_TAGS}],
    )
    services["ec2_vpc"] = {"instances": [], "security_groups": []}
    snapshot = Snapshot(
        collected_at="2026-12-02T15:00:00Z", region=REGION, account_hash="0" * 64, services=services
    )
    graph, warnings = build_graph(snapshot, Judge(IamEvaluator(snapshot)), ("grp-user",))
    reads = {(e.src, e.dst) for e in graph.edges if e.type == "can-access"}
    assert ("user:grp-user", "s3:data") in reads and warnings == []


def test_a_group_deny_stops_the_path_for_its_members():
    from tests.unit.iam_helpers import group

    services = account(
        users=[user("grp-user", inline={"p": doc(allow("s3:*", "*"))}, groups=["blocked"])],
        groups=[group("blocked", inline={"d": doc(deny("s3:GetObject", "arn:aws:s3:::data/*"))})],
        buckets=[{"Name": "data", "Arn": "arn:aws:s3:::data", "TagSet": DATA_TAGS}],
    )
    services["ec2_vpc"] = {"instances": [], "security_groups": []}
    snapshot = Snapshot(
        collected_at="2026-12-02T15:00:00Z", region=REGION, account_hash="0" * 64, services=services
    )
    graph, _ = build_graph(snapshot, Judge(IamEvaluator(snapshot)), ("grp-user",))
    assert ("user:grp-user", "s3:data") not in {(e.src, e.dst) for e in graph.edges if e.type == "can-access"}
