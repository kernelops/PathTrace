"""The IAM evaluator. Each test cites the AWS documentation page its rule comes from.

Pages:
  EVAL   IAM User Guide, "Policy evaluation logic" and "...for requests within a single account"
  BOUND  IAM User Guide, "Permissions boundaries for IAM entities"
  PRIN   IAM User Guide, "AWS JSON policy elements: Principal"
  ELEM   IAM User Guide, "AWS JSON policy elements: NotAction, NotResource" and "Condition"
  KMS    AWS KMS Developer Guide, "Key policies in AWS KMS"
  S3     Amazon S3 User Guide, "Blocking public access" and "Access control list overview"
"""

import pytest

from pathtrace.iam_eval import IamEvaluator
from pathtrace.normalise import load_snapshot
from pathtrace.schemas import Decision
from tests.unit.iam_helpers import (
    ACCOUNT,
    ALL_USERS,
    FULL_BLOCK,
    OTHER,
    REGION,
    ROOT_ARN,
    account,
    allow,
    arn_role,
    arn_session,
    arn_user,
    bkt,
    bucket,
    deny,
    doc,
    evaluator,
    group,
    kms_key,
    managed,
    obj,
    role,
    stmt,
    user,
)

ALLOW, EXPLICIT, IMPLICIT, COND = (
    Decision.ALLOW,
    Decision.EXPLICIT_DENY,
    Decision.IMPLICIT_DENY,
    Decision.CONDITIONAL,
)
S3_GET = "s3:GetObject"


def decide(ev: IamEvaluator, principal: str, action: str, resource: str, ctx=None) -> Decision:
    return ev.decide(principal, action, resource, ctx)


# ============================================================
# EVAL: identity-based and resource-based policies together
# ============================================================


def carlos():
    """EVAL, example: carlossalazar may use his own bucket but is denied any bucket with 'log' in its name."""
    identity = doc(
        allow(["s3:ListAllMyBuckets", "s3:GetBucketLocation"], "arn:aws:s3:::*", sid="AllowS3ListRead"),
        allow(
            "s3:*",
            ["arn:aws:s3:::amzn-carlossalazar", "arn:aws:s3:::amzn-carlossalazar/*"],
            sid="AllowS3Self",
        ),
        deny("s3:*", "arn:aws:s3:::*log*", sid="DenyS3Logs"),
    )
    bucket_policy = doc(
        stmt(
            "Allow",
            "s3:*",
            ["arn:aws:s3:::amzn-carlossalazar", "arn:aws:s3:::amzn-carlossalazar/*"],
            principal={"AWS": arn_user("carlossalazar")},
        )
    )
    return evaluator(
        users=[user("carlossalazar", inline={"p": identity})],
        buckets=[bucket("amzn-carlossalazar", policy=bucket_policy), bucket("amzn-carlossalazar-logs")],
    )


def test_eval_deny_in_the_identity_policy_beats_every_allow():
    ev = carlos()
    assert decide(ev, arn_user("carlossalazar"), "s3:PutObject", obj("amzn-carlossalazar-logs")) is EXPLICIT


def test_eval_allowed_by_both_identity_and_resource_policy():
    ev = carlos()
    assert decide(ev, arn_user("carlossalazar"), "s3:PutObject", obj("amzn-carlossalazar")) is ALLOW


def test_eval_identity_allow_alone_is_enough_in_one_account():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(S3_GET, "*"))})], buckets=[bucket("data")])
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is ALLOW


def test_eval_resource_allow_alone_is_enough_in_one_account():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_user("amy")}))
    ev = evaluator(users=[user("amy")], buckets=[bucket("data", policy=policy)])
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is ALLOW


def test_eval_explicit_deny_in_the_resource_policy_beats_an_identity_allow():
    policy = doc(stmt("Deny", S3_GET, obj("data", "*"), principal="*"))
    ev = evaluator(
        users=[user("amy", inline={"p": doc(allow("s3:*"))})], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is EXPLICIT


def test_eval_explicit_deny_in_the_identity_policy_beats_a_resource_allow():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_user("amy")}))
    ev = evaluator(
        users=[user("amy", inline={"p": doc(deny(S3_GET))})], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is EXPLICIT


def test_eval_default_is_implicit_deny():
    ev = evaluator(users=[user("amy")], buckets=[bucket("data")])
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is IMPLICIT


def test_eval_unrelated_action_is_implicit_deny():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(S3_GET))})])
    assert decide(ev, arn_user("amy"), "s3:PutObject", obj("data")) is IMPLICIT


def test_eval_a_principal_missing_from_the_snapshot_is_implicit_deny():
    ev = evaluator(users=[user("amy")])
    assert decide(ev, arn_user("nobody"), S3_GET, obj("data")) is IMPLICIT


def test_eval_resource_policy_for_someone_else_does_not_help():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_user("bob")}))
    ev = evaluator(users=[user("amy")], buckets=[bucket("data", policy=policy)])
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is IMPLICIT


# ============================================================
# BOUND: permissions boundaries
# ============================================================

SHIRLEY_BOUNDARY = managed("ShirleyBoundary", doc(allow(["s3:*", "cloudwatch:*", "ec2:*"])))


def shirley(identity: dict):
    return evaluator(
        users=[user("shirley", inline={"p": identity}, boundary="ShirleyBoundary")],
        policies=[SHIRLEY_BOUNDARY],
        buckets=[bucket("data")],
    )


def test_bound_identity_and_boundary_must_both_allow():
    ev = shirley(doc(allow("s3:*")))
    assert decide(ev, arn_user("shirley"), S3_GET, obj("data")) is ALLOW


def test_bound_identity_allow_outside_the_boundary_is_denied():
    """BOUND: Shirley's policy allows iam:CreateUser but the boundary does not, so the operation fails."""
    ev = shirley(doc(allow("iam:CreateUser")))
    assert decide(ev, arn_user("shirley"), "iam:CreateUser", "*") is IMPLICIT


def test_bound_boundary_grants_nothing_on_its_own():
    ev = shirley(doc(allow("sqs:SendMessage")))
    assert decide(ev, arn_user("shirley"), S3_GET, obj("data")) is IMPLICIT


def test_bound_explicit_deny_in_the_boundary_wins():
    boundary = managed("B", doc(allow("*"), deny("s3:*", "arn:aws:s3:::logs*")))
    ev = evaluator(
        users=[user("nikhil", inline={"p": doc(allow("s3:*"))}, boundary="B")],
        policies=[boundary],
        buckets=[bucket("logs-x")],
    )
    assert decide(ev, arn_user("nikhil"), "s3:PutObject", obj("logs-x")) is EXPLICIT


def test_bound_boundary_applies_to_roles_too():
    ev = evaluator(
        roles=[role("r", inline={"p": doc(allow("iam:*"))}, boundary="ShirleyBoundary")],
        policies=[SHIRLEY_BOUNDARY],
    )
    assert decide(ev, arn_role("r"), "iam:CreateUser", "*") is IMPLICIT


def test_bound_no_boundary_means_no_extra_limit():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow("iam:*"))})])
    assert decide(ev, arn_user("amy"), "iam:CreateUser", "*") is ALLOW


def test_bound_a_boundary_missing_from_the_snapshot_cannot_give_a_clean_allow():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow("*"))}, boundary="Gone")])
    verdict = ev.explain(arn_user("amy"), S3_GET, obj("data"))
    assert verdict.decision is COND
    assert any("boundary" in u for u in verdict.unresolved)


# ---- resource policies and boundaries (BOUND, "Evaluating effective permissions with boundaries") ----


def test_bound_resource_policy_naming_an_iam_user_is_not_limited_by_the_boundary():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_user("amy")}))
    boundary = managed("OnlyEc2", doc(allow("ec2:*")))
    ev = evaluator(
        users=[user("amy", boundary="OnlyEc2")], policies=[boundary], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is ALLOW


def test_bound_resource_policy_naming_a_role_arn_is_limited_by_the_boundary():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_role("r")}))
    boundary = managed("OnlyEc2", doc(allow("ec2:*")))
    ev = evaluator(
        roles=[role("r", boundary="OnlyEc2")], policies=[boundary], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_role("r"), S3_GET, obj("data")) is IMPLICIT


def test_bound_resource_policy_naming_a_role_arn_grants_when_the_boundary_allows():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": arn_role("r")}))
    boundary = managed("S3Only", doc(allow("s3:*")))
    ev = evaluator(
        roles=[role("r", boundary="S3Only")], policies=[boundary], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_role("r"), S3_GET, obj("data")) is ALLOW


def test_bound_resource_policy_naming_a_role_session_is_not_limited_by_the_boundary():
    session = arn_session("r")
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": session}))
    boundary = managed("OnlyEc2", doc(allow("ec2:*")))
    ev = evaluator(
        roles=[role("r", boundary="OnlyEc2")], policies=[boundary], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, session, S3_GET, obj("data")) is ALLOW


def test_bound_a_session_uses_its_roles_identity_policies_and_boundary():
    ev = evaluator(
        roles=[role("r", inline={"p": doc(allow("s3:*"))}, boundary="OnlyEc2")],
        policies=[managed("OnlyEc2", doc(allow("ec2:*")))],
    )
    assert decide(ev, arn_session("r"), S3_GET, obj("data")) is IMPLICIT
    ev = evaluator(roles=[role("r", inline={"p": doc(allow("s3:*"))})])
    assert decide(ev, arn_session("r"), S3_GET, obj("data")) is ALLOW


def test_bound_boundary_denies_still_apply_to_a_resource_grant():
    """BOUND, Nikhil: an explicit deny in the boundary stops a bucket-policy allow."""
    policy = doc(stmt("Allow", "s3:PutObject", obj("logs", "*"), principal={"AWS": arn_user("nikhil")}))
    boundary = managed("B", doc(allow("*"), deny("s3:*", ["arn:aws:s3:::logs", "arn:aws:s3:::logs/*"])))
    ev = evaluator(
        users=[user("nikhil", boundary="B")], policies=[boundary], buckets=[bucket("logs", policy=policy)]
    )
    assert decide(ev, arn_user("nikhil"), "s3:PutObject", obj("logs")) is EXPLICIT


def test_bound_implicit_deny_in_a_boundary_does_not_limit_a_secret_policy_that_names_the_user():
    """BOUND, Nikhil: a Secrets Manager resource policy that allows him works despite the boundary."""
    secret_arn = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:db-AbCdEf"
    secret = {
        "ARN": secret_arn,
        "ResourcePolicy": doc(
            stmt("Allow", "secretsmanager:GetSecretValue", "*", principal={"AWS": arn_user("nikhil")})
        ),
    }
    boundary = managed("B", doc(allow("s3:*")))
    ev = evaluator(users=[user("nikhil", boundary="B")], policies=[boundary], secrets=[secret])
    assert decide(ev, arn_user("nikhil"), "secretsmanager:GetSecretValue", secret_arn) is ALLOW


def test_bound_wildcard_principal_is_limited_by_the_boundary():
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal="*"))
    boundary = managed("OnlyEc2", doc(allow("ec2:*")))
    ev = evaluator(
        users=[user("amy", boundary="OnlyEc2")], policies=[boundary], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is IMPLICIT


def test_bound_account_principal_delegates_so_it_needs_an_identity_allow_too():
    """PRIN: naming the account delegates authority; it grants nothing without an identity-based allow."""
    policy = doc(stmt("Allow", S3_GET, obj("data", "*"), principal={"AWS": ROOT_ARN}))
    ev = evaluator(
        users=[user("amy"), user("bob", inline={"p": doc(allow(S3_GET))})],
        buckets=[bucket("data", policy=policy)],
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is IMPLICIT
    assert decide(ev, arn_user("bob"), S3_GET, obj("data")) is ALLOW


# ============================================================
# ELEM: wildcards, NotAction, NotResource
# ============================================================


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("s3:Get*", "s3:GetObject", ALLOW),
        ("s3:Get*", "s3:PutObject", IMPLICIT),
        ("s3:*", "s3:DeleteBucket", ALLOW),
        ("s3:*", "ec2:DescribeInstances", IMPLICIT),
        ("*", "iam:CreateUser", ALLOW),
        ("s3:GetObject", "S3:GETOBJECT", ALLOW),  # action names are not case-sensitive
        ("s3:Get?bject", "s3:GetObject", ALLOW),
        ("s3:Get?bject", "s3:GetObject2", IMPLICIT),
        ("*:*", "ec2:RunInstances", ALLOW),
        ("s3:*Object", "s3:PutObject", ALLOW),
    ],
)
def test_elem_action_wildcards(pattern, action, expected):
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(pattern))})])
    assert decide(ev, arn_user("amy"), action, "*") is expected


@pytest.mark.parametrize(
    ("pattern", "resource", "expected"),
    [
        ("arn:aws:s3:::data/*", obj("data", "a/b.txt"), ALLOW),
        ("arn:aws:s3:::data/*", bkt("data"), IMPLICIT),  # the bucket itself is not an object
        ("arn:aws:s3:::data", bkt("data"), ALLOW),
        ("arn:aws:s3:::data*", bkt("data-2"), ALLOW),
        ("arn:aws:s3:::*", obj("anything"), ALLOW),
        ("arn:aws:s3:::data/?.txt", obj("data", "a.txt"), ALLOW),
        ("arn:aws:s3:::data/?.txt", obj("data", "ab.txt"), IMPLICIT),
        ("*", obj("data"), ALLOW),
        ("arn:aws:s3:::DATA/*", obj("data"), IMPLICIT),  # resource ARNs are case-sensitive
    ],
)
def test_elem_resource_wildcards(pattern, resource, expected):
    ev = evaluator(users=[user("amy", inline={"p": doc(allow("s3:*", pattern))})])
    assert decide(ev, arn_user("amy"), S3_GET, resource) is expected


def test_elem_not_action_allows_everything_except_the_listed_actions():
    ev = evaluator(users=[user("amy", inline={"p": doc(stmt("Allow", not_action="iam:*", resource="*"))})])
    assert decide(ev, arn_user("amy"), S3_GET, "*") is ALLOW
    assert decide(ev, arn_user("amy"), "iam:CreateUser", "*") is IMPLICIT


def test_elem_deny_not_action_denies_everything_else():
    """ELEM: a Deny with NotAction blocks every action except those listed."""
    inline = doc(allow("*"), stmt("Deny", not_action=["s3:*"], resource="*"))
    ev = evaluator(users=[user("amy", inline={"p": inline})])
    assert decide(ev, arn_user("amy"), S3_GET, "*") is ALLOW
    assert decide(ev, arn_user("amy"), "ec2:RunInstances", "*") is EXPLICIT


def test_elem_not_resource_allows_everything_except_the_listed_resources():
    inline = doc(stmt("Allow", "s3:*", not_resource=["arn:aws:s3:::secret", "arn:aws:s3:::secret/*"]))
    ev = evaluator(users=[user("amy", inline={"p": inline})])
    assert decide(ev, arn_user("amy"), S3_GET, obj("public")) is ALLOW
    assert decide(ev, arn_user("amy"), S3_GET, obj("secret")) is IMPLICIT


def test_elem_deny_not_resource_blocks_everything_outside_the_listed_resources():
    """The lab containment boundary uses this: IAM is denied outside the /pathtrace/ path."""
    inline = doc(allow("iam:*"), stmt("Deny", "iam:*", not_resource="arn:aws:iam::*:role/pathtrace/*"))
    ev = evaluator(users=[user("amy", inline={"p": inline})])
    assert decide(ev, arn_user("amy"), "iam:GetRole", arn_role("web", "/pathtrace/")) is ALLOW
    assert decide(ev, arn_user("amy"), "iam:GetRole", arn_role("web", "/other/")) is EXPLICIT


def test_elem_statement_needs_action_and_resource_to_match():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(S3_GET, obj("a", "*")))})])
    assert decide(ev, arn_user("amy"), S3_GET, obj("b")) is IMPLICIT


def test_elem_list_of_resources_is_an_or():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(S3_GET, [obj("a", "*"), obj("b", "*")]))})])
    assert decide(ev, arn_user("amy"), S3_GET, obj("b")) is ALLOW


# ============================================================
# groups and managed policies
# ============================================================


def test_user_inherits_group_policies():
    ev = evaluator(
        users=[user("amy", groups=["devs"])], groups=[group("devs", inline={"p": doc(allow(S3_GET))})]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is ALLOW


def test_group_deny_applies_to_members():
    ev = evaluator(
        users=[user("amy", inline={"p": doc(allow("*"))}, groups=["g"])],
        groups=[group("g", inline={"d": doc(deny("s3:Delete*"))})],
    )
    assert decide(ev, arn_user("amy"), "s3:DeleteObject", obj("data")) is EXPLICIT


def test_managed_policy_attached_by_arn():
    ev = evaluator(
        roles=[role("r", attached=["ReadData"])], policies=[managed("ReadData", doc(allow(S3_GET)))]
    )
    assert decide(ev, arn_role("r"), S3_GET, obj("data")) is ALLOW


def test_only_the_default_policy_version_counts():
    policy = {
        "PolicyName": "P",
        "Arn": f"arn:aws:iam::{ACCOUNT}:policy/P",
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": False, "Document": doc(allow("*"))},
            {"VersionId": "v2", "IsDefaultVersion": True, "Document": doc(allow(S3_GET))},
        ],
    }
    ev = evaluator(roles=[role("r", attached=["P"])], policies=[policy])
    assert decide(ev, arn_role("r"), "ec2:RunInstances", "*") is IMPLICIT
    assert decide(ev, arn_role("r"), S3_GET, "*") is ALLOW


def test_aws_managed_administrator_access_is_known_even_when_not_listed():
    admin = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
    r = role("r")
    r["AttachedManagedPolicies"] = [admin]
    ev = IamEvaluator(account(roles=[r]))
    assert decide(ev, arn_role("r"), "ec2:RunInstances", "*") is ALLOW


def test_an_attached_policy_missing_from_the_snapshot_makes_the_answer_conditional():
    r = role("r", inline={"p": doc(allow("*"))})
    r["AttachedManagedPolicies"] = [{"PolicyName": "Mystery", "PolicyArn": "arn:aws:iam::aws:policy/Mystery"}]
    verdict = IamEvaluator(account(roles=[r])).explain(arn_role("r"), S3_GET, "*")
    assert verdict.decision is COND
    assert any("Mystery" in u for u in verdict.unresolved)


def test_a_deny_still_wins_when_another_policy_is_missing():
    r = role("r", inline={"p": doc(deny(S3_GET))})
    r["AttachedManagedPolicies"] = [{"PolicyName": "Mystery", "PolicyArn": "arn:aws:iam::aws:policy/Mystery"}]
    assert decide(IamEvaluator(account(roles=[r])), arn_role("r"), S3_GET, "*") is EXPLICIT


def test_the_account_root_user_can_do_anything_not_denied():
    ev = evaluator(buckets=[bucket("data", policy=doc(stmt("Deny", S3_GET, "*", principal="*")))])
    assert decide(ev, ROOT_ARN, "iam:CreateUser", "*") is ALLOW
    assert decide(ev, ROOT_ARN, S3_GET, obj("data")) is EXPLICIT


# ============================================================
# ELEM: conditions
# ============================================================


def cond_user(condition: dict, effect: str = "Allow", **kw):
    return evaluator(
        users=[user("amy", inline={"p": doc(stmt(effect, "s3:*", "*", condition=condition))}, **kw)]
    )


def test_cond_ip_address_inside_and_outside():
    ev = cond_user({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:SourceIp": "203.0.113.7"}) is ALLOW
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:SourceIp": "198.51.100.7"}) is IMPLICIT


def test_cond_a_key_the_caller_did_not_give_makes_the_answer_conditional():
    ev = cond_user({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
    verdict = ev.explain(arn_user("amy"), S3_GET, "*")
    assert verdict.decision is COND
    assert verdict.unresolved == ["aws:SourceIp"]


def test_cond_deny_with_an_unresolved_condition_cannot_be_ignored():
    inline = doc(allow("s3:*"), deny("s3:*", condition={"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}))
    ev = evaluator(users=[user("amy", inline={"p": inline})])
    assert decide(ev, arn_user("amy"), S3_GET, "*") is COND
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:SourceIp": "203.0.113.9"}) is ALLOW
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:SourceIp": "198.51.100.9"}) is EXPLICIT


def test_cond_secure_transport_is_assumed_true_and_a_deny_on_false_is_resolved():
    """ELEM / S3: the common 'deny requests that do not use TLS' statement."""
    policy = doc(
        stmt(
            "Deny",
            "s3:*",
            [bkt("data"), obj("data", "*")],
            principal="*",
            condition={"Bool": {"aws:SecureTransport": "false"}},
        )
    )
    ev = evaluator(
        users=[user("amy", inline={"p": doc(allow("s3:*"))})], buckets=[bucket("data", policy=policy)]
    )
    assert decide(ev, arn_user("amy"), S3_GET, obj("data")) is ALLOW
    assert decide(ev, arn_user("amy"), S3_GET, obj("data"), {"aws:SecureTransport": False}) is EXPLICIT


def test_cond_string_equals_on_a_principal_tag():
    ev = cond_user({"StringEquals": {"aws:PrincipalTag/team": "blue"}}, tags={"team": "blue"})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is ALLOW
    ev = cond_user({"StringEquals": {"aws:PrincipalTag/team": "blue"}}, tags={"team": "red"})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is IMPLICIT


def test_cond_a_missing_principal_tag_is_known_to_be_absent():
    ev = cond_user({"StringEquals": {"aws:PrincipalTag/team": "blue"}})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is IMPLICIT
    ev = cond_user({"Null": {"aws:PrincipalTag/team": "true"}})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is ALLOW


def test_cond_resource_tag_on_a_bucket():
    inline = doc(allow("s3:*", "*", condition={"StringEquals": {"aws:ResourceTag/env": "dev"}}))
    ev = evaluator(
        users=[user("amy", inline={"p": inline})],
        buckets=[bucket("dev-data", tags={"env": "dev"}), bucket("prod-data", tags={"env": "prod"})],
    )
    assert decide(ev, arn_user("amy"), "s3:ListBucket", bkt("dev-data")) is ALLOW
    assert decide(ev, arn_user("amy"), "s3:ListBucket", bkt("prod-data")) is IMPLICIT


def test_cond_policy_variable_username_gives_each_user_a_home_folder():
    """ELEM / policy variables: the 'home directory' example."""
    inline = doc(allow("s3:*", "arn:aws:s3:::company/home/${aws:username}/*"))
    ev = evaluator(users=[user("alice", inline={"p": inline}), user("bob", inline={"p": inline})])
    assert decide(ev, arn_user("alice"), S3_GET, obj("company", "home/alice/a.txt")) is ALLOW
    assert decide(ev, arn_user("alice"), S3_GET, obj("company", "home/bob/a.txt")) is IMPLICIT


def test_cond_unsupported_operator_is_conditional():
    ev = cond_user({"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T00:00:00Z"}})
    verdict = ev.explain(arn_user("amy"), S3_GET, "*")
    assert verdict.decision is COND
    assert verdict.unresolved == ["operator DateGreaterThan"]


def test_cond_mfa_age_is_not_modelled_so_it_is_conditional():
    ev = cond_user({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is COND


def test_cond_requested_region_is_conditional_until_given():
    ev = cond_user({"StringEquals": {"aws:RequestedRegion": "us-east-1"}})
    assert decide(ev, arn_user("amy"), S3_GET, "*") is COND
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:RequestedRegion": "us-east-1"}) is ALLOW
    assert decide(ev, arn_user("amy"), S3_GET, "*", {"aws:RequestedRegion": "eu-west-1"}) is IMPLICIT


# ============================================================
# S3: public access, ACLs, Block Public Access
# ============================================================

PUBLIC_POLICY = doc(stmt("Allow", S3_GET, obj("pub", "*"), principal="*"))


def test_s3_anonymous_caller_can_read_a_public_bucket():
    ev = evaluator(buckets=[bucket("pub", policy=PUBLIC_POLICY)])
    assert decide(ev, "*", S3_GET, obj("pub")) is ALLOW


def test_s3_restrict_public_buckets_blocks_anonymous_callers():
    ev = evaluator(buckets=[bucket("pub", policy=PUBLIC_POLICY, block=FULL_BLOCK)])
    assert decide(ev, "*", S3_GET, obj("pub")) is IMPLICIT


def test_s3_account_level_block_public_access_also_applies():
    ev = evaluator(buckets=[bucket("pub", policy=PUBLIC_POLICY)], account_block=FULL_BLOCK)
    assert decide(ev, "*", S3_GET, obj("pub")) is IMPLICIT


def test_s3_block_public_access_does_not_stop_callers_in_the_account():
    ev = evaluator(users=[user("amy")], buckets=[bucket("pub", policy=PUBLIC_POLICY, block=FULL_BLOCK)])
    assert decide(ev, arn_user("amy"), S3_GET, obj("pub")) is ALLOW


def test_s3_a_public_acl_grant_lets_anonymous_callers_list_the_bucket():
    ev = evaluator(buckets=[bucket("acl", acl_grants=[ALL_USERS])])
    assert decide(ev, "*", "s3:ListBucket", bkt("acl")) is ALLOW
    assert decide(ev, "*", S3_GET, obj("acl")) is IMPLICIT  # READ on the bucket does not cover objects


def test_s3_ignore_public_acls_disables_the_grant():
    ev = evaluator(buckets=[bucket("acl", acl_grants=[ALL_USERS], block={"IgnorePublicAcls": True})])
    assert decide(ev, "*", "s3:ListBucket", bkt("acl")) is IMPLICIT


def test_s3_restrict_public_buckets_does_not_affect_acls():
    ev = evaluator(buckets=[bucket("acl", acl_grants=[ALL_USERS], block={"RestrictPublicBuckets": True})])
    assert decide(ev, "*", "s3:ListBucket", bkt("acl")) is ALLOW


def test_s3_a_bucket_missing_from_a_collected_listing_has_no_policy():
    ev = evaluator(users=[user("amy", inline={"p": doc(allow(S3_GET))})])
    assert decide(ev, arn_user("amy"), S3_GET, obj("unknown")) is ALLOW


def test_s3_data_that_was_not_collected_is_unknown_not_closed():
    services = account(users=[user("amy", inline={"p": doc(allow(S3_GET))})])
    services["s3"] = {"not_collected": "AccessDenied"}
    verdict = IamEvaluator(services).explain(arn_user("amy"), S3_GET, obj("unknown"))
    assert verdict.decision is COND
    assert any("s3 resource policy is not in the snapshot" in u for u in verdict.unresolved)


# ============================================================
# KMS: the key policy must grant
# ============================================================


def default_key_policy(extra=()):
    """KMS, 'Default key policy': enable IAM policies by delegating to the account root."""
    return doc(
        stmt("Allow", "kms:*", "*", principal={"AWS": ROOT_ARN}, sid="EnableIAMUserPermissions"), *extra
    )


def key_arn(key_id: str = "k1") -> str:
    return f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"


def test_kms_default_key_policy_lets_identity_policies_grant_access():
    ev = evaluator(
        roles=[role("r", inline={"p": doc(allow("kms:Decrypt"))})], keys=[kms_key("k1", default_key_policy())]
    )
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn()) is ALLOW


def test_kms_without_the_root_delegation_an_identity_allow_is_not_enough():
    """KMS: 'unlike other resources, a KMS key is never accessible unless the key policy allows it'."""
    policy = doc(stmt("Allow", "kms:*", "*", principal={"AWS": arn_role("admin")}))
    ev = evaluator(
        roles=[role("r", inline={"p": doc(allow("kms:*"))}), role("admin")], keys=[kms_key("k1", policy)]
    )
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn()) is IMPLICIT


def test_kms_key_policy_naming_the_role_grants_without_an_identity_policy():
    policy = doc(stmt("Allow", "kms:Decrypt", "*", principal={"AWS": arn_role("r")}))
    ev = evaluator(roles=[role("r")], keys=[kms_key("k1", policy)])
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn()) is ALLOW


def test_kms_key_policy_deny_wins_over_the_delegation():
    policy = default_key_policy([stmt("Deny", "kms:Decrypt", "*", principal="*")])
    ev = evaluator(roles=[role("r", inline={"p": doc(allow("kms:*"))})], keys=[kms_key("k1", policy)])
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn()) is EXPLICIT


def test_kms_grants_give_access():
    grant = {"GranteePrincipal": arn_role("r"), "Operations": ["Decrypt"]}
    policy = doc(stmt("Allow", "kms:*", "*", principal={"AWS": arn_role("admin")}))
    ev = evaluator(roles=[role("r"), role("admin")], keys=[kms_key("k1", policy, [grant])])
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn()) is ALLOW
    assert decide(ev, arn_role("r"), "kms:Encrypt", key_arn()) is IMPLICIT


def test_kms_decoy_d4_object_read_allowed_but_the_key_refuses():
    """Decoy D4: s3:GetObject is allowed, the SSE-KMS key policy does not grant kms:Decrypt."""
    key_policy = doc(stmt("Allow", "kms:*", "*", principal={"AWS": arn_role("admin")}))
    inline = doc(allow(["s3:GetObject", "kms:Decrypt"]))
    ev = evaluator(
        roles=[role("reader", inline={"p": inline}), role("admin")],
        buckets=[bucket("data")],
        keys=[kms_key("k1", key_policy)],
    )
    assert decide(ev, arn_role("reader"), S3_GET, obj("data")) is ALLOW
    assert decide(ev, arn_role("reader"), "kms:Decrypt", key_arn()) is IMPLICIT


def test_kms_a_key_missing_from_a_collected_listing_grants_nothing():
    ev = evaluator(roles=[role("r", inline={"p": doc(allow("kms:*"))})])
    assert decide(ev, arn_role("r"), "kms:Decrypt", key_arn("unknown")) is IMPLICIT


def test_kms_data_that_was_not_collected_gives_a_conditional_answer():
    services = account(roles=[role("r", inline={"p": doc(allow("kms:*"))})])
    services["kms"] = {"not_collected": "AccessDenied"}
    assert IamEvaluator(services).decide(arn_role("r"), "kms:Decrypt", key_arn()) is COND


def test_a_resource_in_another_account_is_unknown():
    ev = evaluator(roles=[role("r", inline={"p": doc(allow("kms:*"))})])
    foreign = f"arn:aws:kms:{REGION}:{OTHER}:key/k9"
    assert decide(ev, arn_role("r"), "kms:Decrypt", foreign) is COND


def test_kms_actions_on_other_resources_are_not_treated_as_key_access():
    ev = evaluator(roles=[role("r", inline={"p": doc(allow("kms:ListKeys"))})])
    assert decide(ev, arn_role("r"), "kms:ListKeys", "*") is ALLOW


# ============================================================
# PRIN: role trust policies (sts:AssumeRole)
# ============================================================


def target(trust: dict, **kw):
    return role("target", trust=trust, **kw)


def assume(ev, who: str):
    return decide(ev, who, "sts:AssumeRole", arn_role("target"))


def test_trust_naming_a_user_grants_assume_role_without_an_identity_policy():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": arn_user("amy")}))
    ev = evaluator(users=[user("amy")], roles=[target(trust)])
    assert assume(ev, arn_user("amy")) is ALLOW


def test_trust_naming_the_account_needs_an_identity_allow():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": ROOT_ARN}))
    ev = evaluator(
        users=[user("amy"), user("bob", inline={"p": doc(allow("sts:AssumeRole"))})], roles=[target(trust)]
    )
    assert assume(ev, arn_user("amy")) is IMPLICIT
    assert assume(ev, arn_user("bob")) is ALLOW


def test_trust_with_a_wildcard_principal_needs_an_identity_allow_in_the_same_account():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": "*"}))
    ev = evaluator(
        users=[user("amy"), user("bob", inline={"p": doc(allow("sts:AssumeRole"))})], roles=[target(trust)]
    )
    assert assume(ev, arn_user("amy")) is IMPLICIT
    assert assume(ev, arn_user("bob")) is ALLOW


def test_trust_for_someone_else_does_not_help():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": arn_user("bob")}))
    ev = evaluator(users=[user("amy", inline={"p": doc(allow("sts:*"))}), user("bob")], roles=[target(trust)])
    assert assume(ev, arn_user("amy")) is IMPLICIT


def test_trust_naming_a_role_is_limited_by_that_roles_boundary():
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": arn_role("src")}))
    boundary = managed("OnlyEc2", doc(allow("ec2:*")))
    ev = evaluator(roles=[role("src", boundary="OnlyEc2"), target(trust)], policies=[boundary])
    assert assume(ev, arn_role("src")) is IMPLICIT


def test_trust_a_service_principal_decoy_d6():
    """Decoy D6: Lambda cannot assume a role whose trust policy names only EC2."""
    ec2_only = doc(stmt("Allow", "sts:AssumeRole", principal={"Service": "ec2.amazonaws.com"}))
    lambda_ok = doc(stmt("Allow", "sts:AssumeRole", principal={"Service": "lambda.amazonaws.com"}))
    ev_ec2 = evaluator(roles=[target(ec2_only)])
    ev_lambda = evaluator(roles=[target(lambda_ok)])
    assert assume(ev_ec2, "lambda.amazonaws.com") is IMPLICIT
    assert assume(ev_lambda, "lambda.amazonaws.com") is ALLOW


def test_trust_condition_external_id_is_unresolved_until_given():
    trust = doc(
        stmt(
            "Allow",
            "sts:AssumeRole",
            principal={"AWS": arn_user("amy")},
            condition={"StringEquals": {"sts:ExternalId": "abc"}},
        )
    )
    ev = evaluator(users=[user("amy")], roles=[target(trust)])
    assert assume(ev, arn_user("amy")) is COND
    assert (
        decide(ev, arn_user("amy"), "sts:AssumeRole", arn_role("target"), {"sts:ExternalId": "abc"}) is ALLOW
    )
    assert (
        decide(ev, arn_user("amy"), "sts:AssumeRole", arn_role("target"), {"sts:ExternalId": "zzz"})
        is IMPLICIT
    )


def test_trust_open_to_another_account_is_conditional_not_allow():
    """P12: the caller's own account must allow too, and that account is not in the snapshot."""
    trust = doc(stmt("Allow", "sts:AssumeRole", principal={"AWS": "*"}))
    ev = evaluator(roles=[target(trust)])
    outside = f"arn:aws:iam::{OTHER}:user/mallory"
    verdict = ev.explain(outside, "sts:AssumeRole", arn_role("target"))
    assert verdict.decision is COND
    assert any("own account" in u for u in verdict.unresolved)


def test_trust_for_an_external_account_with_a_deny_is_a_deny():
    trust = doc(
        stmt("Allow", "sts:AssumeRole", principal={"AWS": "*"}), stmt("Deny", "sts:AssumeRole", principal="*")
    )
    ev = evaluator(roles=[target(trust)])
    assert decide(ev, f"arn:aws:iam::{OTHER}:user/mallory", "sts:AssumeRole", arn_role("target")) is EXPLICIT


# ---- cross-account callers: the resource side may allow, their own account decides the rest ----

OUTSIDER = f"arn:aws:iam::{OTHER}:user/mallory"


def bucket_policy_for(principal):
    return doc(stmt("Allow", S3_GET, obj("data", "*"), principal=principal))


@pytest.mark.parametrize(
    "principal",
    [{"AWS": f"arn:aws:iam::{OTHER}:root"}, {"AWS": OTHER}, {"AWS": OUTSIDER}, {"AWS": "*"}],
    ids=["account-root", "bare-account-id", "named-user", "wildcard"],
)
def test_cross_account_resource_allow_is_conditional(principal):
    """EVAL: a cross-account request needs both accounts to allow; we only see this account's side."""
    ev = evaluator(buckets=[bucket("data", policy=bucket_policy_for(principal))])
    verdict = ev.explain(OUTSIDER, S3_GET, obj("data"))
    assert verdict.decision is COND
    assert any("own account" in u for u in verdict.unresolved)


def test_cross_account_caller_not_named_by_the_policy_is_denied():
    ev = evaluator(
        buckets=[bucket("data", policy=bucket_policy_for({"AWS": f"arn:aws:iam::{OTHER}:user/someone-else"}))]
    )
    assert decide(ev, OUTSIDER, S3_GET, obj("data")) is IMPLICIT


def test_cross_account_caller_from_an_unnamed_account_is_denied():
    ev = evaluator(
        buckets=[bucket("data", policy=bucket_policy_for({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}))]
    )
    assert decide(ev, OUTSIDER, S3_GET, obj("data")) is IMPLICIT


# ============================================================
# other resource policies
# ============================================================


def test_sqs_policy_allows_a_service_with_a_source_arn_condition():
    queue_arn = f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"
    topic = f"arn:aws:sns:{REGION}:{ACCOUNT}:t"
    policy = doc(
        stmt(
            "Allow",
            "sqs:SendMessage",
            queue_arn,
            principal={"Service": "sns.amazonaws.com"},
            condition={"ArnEquals": {"aws:SourceArn": topic}},
        )
    )
    ev = evaluator(queues=[{"QueueArn": queue_arn, "Policy": policy}])
    assert decide(ev, "sns.amazonaws.com", "sqs:SendMessage", queue_arn, {"aws:SourceArn": topic}) is ALLOW
    assert (
        decide(
            ev,
            "sns.amazonaws.com",
            "sqs:SendMessage",
            queue_arn,
            {"aws:SourceArn": "arn:aws:sns:us-east-1:111122223333:other"},
        )
        is IMPLICIT
    )
    assert decide(ev, "sns.amazonaws.com", "sqs:SendMessage", queue_arn) is COND


def test_lambda_resource_policy_covers_aliases_of_the_function():
    fn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:orders"
    policy = doc(
        stmt("Allow", "lambda:InvokeFunction", fn, principal={"Service": "apigateway.amazonaws.com"})
    )
    ev = evaluator(functions=[{"FunctionArn": fn, "Policy": policy}])
    assert decide(ev, "apigateway.amazonaws.com", "lambda:InvokeFunction", fn) is ALLOW
    assert (
        decide(ev, "apigateway.amazonaws.com", "lambda:InvokeFunction", fn + ":live") is IMPLICIT
    )  # policy names the bare ARN only


def test_a_service_caller_has_no_source_arn_unless_given():
    queue_arn = f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"
    policy = doc(
        stmt(
            "Allow",
            "sqs:SendMessage",
            queue_arn,
            principal="*",
            condition={"ArnLike": {"aws:SourceArn": "arn:aws:sns:*"}},
        )
    )
    ev = evaluator(users=[user("amy")], queues=[{"QueueArn": queue_arn, "Policy": policy}])
    assert (
        decide(ev, arn_user("amy"), "sqs:SendMessage", queue_arn) is IMPLICIT
    )  # a user call has no SourceArn


# ============================================================
# the lab fixtures (S1.4)
# ============================================================

HANDMADE = "data/fixtures/handmade"
LAB = "arn:aws:iam::111122223333:{}/pathtrace/{}"
DATA = "pt-customer-data-suffix"


def test_p1_web_role_can_read_the_customer_bucket():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/p1.json"))
    assert ev.decide(LAB.format("role", "web-role"), "s3:GetObject", f"arn:aws:s3:::{DATA}/a.csv") is ALLOW
    assert (
        ev.decide(
            LAB.format("role", "web-role"),
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:111122223333:table/x",
        )
        is IMPLICIT
    )


def test_p1_containment_boundary_stops_iam_outside_the_lab_path():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/p1.json"))
    outside = "arn:aws:iam::111122223333:role/elsewhere/x"
    assert ev.decide(LAB.format("role", "web-role"), "iam:GetRole", outside) is EXPLICIT


def test_p6_user_can_pass_the_admin_role_and_create_a_lambda():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/p6.json"))
    priya, fn_role = LAB.format("user", "dev-priya"), LAB.format("role", "dev-fn-role")
    assert ev.decide(priya, "iam:PassRole", fn_role) is ALLOW
    assert ev.decide(priya, "lambda:CreateFunction", "*") is ALLOW
    assert ev.decide(priya, "s3:GetObject", f"arn:aws:s3:::{DATA}/a.csv") is IMPLICIT


def test_p6_the_admin_role_is_still_held_by_the_containment_boundary():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/p6.json"))
    fn_role = LAB.format("role", "dev-fn-role")
    assert ev.decide(fn_role, "s3:GetObject", f"arn:aws:s3:::{DATA}/a.csv") is ALLOW
    assert ev.decide(fn_role, "iam:CreateRole", "arn:aws:iam::111122223333:role/elsewhere/x") is EXPLICIT
    assert ev.decide(fn_role, "budgets:ViewBudget", "*") is EXPLICIT


def test_p6_a_session_of_the_admin_role_gets_the_same_answers():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/p6.json"))
    session = "arn:aws:sts::111122223333:assumed-role/dev-fn-role/pt-p6-escalate"
    assert ev.decide(session, "s3:GetObject", f"arn:aws:s3:::{DATA}/a.csv") is ALLOW


def test_d1_decoy_the_public_bucket_is_closed_outside_the_vpc_endpoint():
    ev = IamEvaluator(load_snapshot(f"{HANDMADE}/d1.json"))
    key = f"arn:aws:s3:::{DATA}/secret.csv"
    assert ev.decide("*", "s3:GetObject", key) is COND  # not known where the caller is
    assert ev.decide("*", "s3:GetObject", key, {"aws:SourceVpce": None}) is EXPLICIT
    assert ev.decide("*", "s3:GetObject", key, {"aws:SourceVpce": "vpce-0a1b2c3d4e5f60009"}) is ALLOW
    assert ev.decide("*", "s3:GetObject", key, {"aws:SourceVpce": "vpce-other"}) is EXPLICIT


def test_the_evaluator_needs_iam_data():
    with pytest.raises(ValueError, match="no IAM data"):
        IamEvaluator({"s3": {"buckets": []}})


def test_the_evaluator_satisfies_the_interface():
    from pathtrace.interfaces import Evaluator

    assert isinstance(evaluator(), Evaluator)


def test_explain_gives_reasons():
    ev = carlos()
    verdict = ev.explain(arn_user("carlossalazar"), "s3:PutObject", obj("amzn-carlossalazar-logs"))
    assert verdict.decision is EXPLICIT
    assert "DenyS3Logs" in verdict.reasons[0]


def test_allows_is_true_only_for_a_definite_allow():
    ev = cond_user({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
    assert not ev.allows(arn_user("amy"), S3_GET, "*")  # CONDITIONAL is not an allow
    assert ev.allows(arn_user("amy"), S3_GET, "*", {"aws:SourceIp": "203.0.113.1"})


def test_organisation_policies_are_not_modelled_so_an_allow_means_the_identity_policy_allows_it():
    """AWS denies `iam:CreateLoginProfile` on a project account; the evaluator cannot know, and says ALLOW."""
    ev = evaluator(
        users=[
            user("amy", inline={"p": doc(allow("iam:CreateLoginProfile", "*"))}),
            user("bob"),
        ]
    )
    assert decide(ev, arn_user("amy"), "iam:CreateLoginProfile", arn_user("bob")) is ALLOW
    verdict = ev.explain(arn_user("amy"), "iam:CreateLoginProfile", arn_user("bob"))
    assert verdict.unresolved == []  # nothing marks the answer as uncertain: the limit is documented instead
