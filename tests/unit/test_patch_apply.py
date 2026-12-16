"""Each of the 14 operations, applied to a copy of the synthetic lab's snapshot."""

import copy
import json

import pytest

from pathtrace.patch.apply_snapshot import KEEP_STATEMENT, PatchError, apply_ops, apply_patch
from pathtrace.patch.dsl import parse_patch
from pathtrace.schemas import Snapshot
from tests.unit.remediation_cases import ACCOUNT, DATA, lab_snapshot, make_snapshot

SNAP = lab_snapshot()
PRIV = f"arn:aws:iam::{ACCOUNT}:role/pathtrace"


def run(*ops: dict, snapshot: Snapshot = SNAP):
    patch = parse_patch(
        {
            "patch_id": "pt-1",
            "target_path": "path-1",
            "generator": "baseline",
            "rationale": "t",
            "ops": list(ops),
        }
    )
    return apply_patch(snapshot, patch)


def services(applied) -> dict:
    return applied.snapshot.services


def sg(applied, group="sg-web") -> dict:
    return next(g for g in services(applied)["ec2_vpc"]["security_groups"] if g["GroupId"] == group)


def role(applied, name) -> dict:
    details = services(applied)["iam"]["authorization_details"]
    return next(r for r in details["RoleDetailList"] if r["RoleName"] == name)


def user(applied, name) -> dict:
    details = services(applied)["iam"]["authorization_details"]
    return next(u for u in details["UserDetailList"] if u["UserName"] == name)


def inline(record: dict, name: str, key: str) -> dict:
    return next(p for p in record[key] if p["PolicyName"] == name)["PolicyDocument"]


def bucket(applied, name) -> dict:
    return next(b for b in services(applied)["s3"]["buckets"] if b["Name"] == name)


# ---------- the snapshot is a copy ----------


def test_the_original_snapshot_is_never_changed():
    before = json.dumps(SNAP.model_dump(mode="json"), sort_keys=True)
    run({"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "0.0.0.0/0"})
    run({"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0})
    assert json.dumps(SNAP.model_dump(mode="json"), sort_keys=True) == before


def test_statements_that_were_shared_between_two_roles_are_separated_in_the_copy():
    """The lab builds two roles from one statement object. A real snapshot has no such sharing."""
    applied = run(
        {
            "op": "iam.policy.restrict_resource",
            "principal": "data-role",
            "policy": "data",
            "index": 0,
            "new_resources": [f"arn:aws:s3:::{DATA}/app/*"],
        }
    )
    assert inline(role(applied, "data-role"), "data", "RolePolicyList")["Statement"][0]["Resource"] == (
        f"arn:aws:s3:::{DATA}/app/*"
    )
    assert inline(role(applied, "partner-role"), "data", "RolePolicyList")["Statement"][0]["Resource"] == (
        f"arn:aws:s3:::{DATA}/*"
    )


# ---------- security groups, instances ----------


def test_revoke_ingress_removes_the_cidr_and_keeps_other_rules():
    applied = run({"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "0.0.0.0/0"})
    ports = [p["FromPort"] for p in sg(applied)["IpPermissions"]]
    assert ports == [80]


def test_revoke_ingress_keeps_a_rule_that_still_has_other_sources():
    changed = copy.deepcopy(dict(SNAP.services))
    rule = next(p for p in changed["ec2_vpc"]["security_groups"][0]["IpPermissions"] if p["FromPort"] == 22)
    rule["IpRanges"].append({"CidrIp": "203.0.113.0/24"})
    applied = run(
        {"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "0.0.0.0/0"},
        snapshot=SNAP.model_copy(update={"services": changed}),
    )
    left = next(p for p in sg(applied)["IpPermissions"] if p["FromPort"] == 22)
    assert [r["CidrIp"] for r in left["IpRanges"]] == ["203.0.113.0/24"]


def test_revoke_ingress_handles_ipv6_and_all_protocols():
    changed = copy.deepcopy(dict(SNAP.services))
    group = changed["ec2_vpc"]["security_groups"][0]
    group["IpPermissions"] = [
        {"IpProtocol": "-1", "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ]
    applied = run(
        {"op": "sg.revoke_ingress", "sg": "sg-web", "protocol": "-1", "cidr": "::/0"},
        snapshot=SNAP.model_copy(update={"services": changed}),
    )
    assert [p["IpProtocol"] for p in sg(applied)["IpPermissions"]] == ["tcp"]


def test_revoke_ingress_refuses_a_rule_that_is_not_there():
    for op in (
        {"op": "sg.revoke_ingress", "sg": "sg-web", "port": 3306, "cidr": "0.0.0.0/0"},
        {"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "10.0.0.0/8"},
        {"op": "sg.revoke_ingress", "sg": "sg-web", "protocol": "udp", "port": 22, "cidr": "0.0.0.0/0"},
        {"op": "sg.revoke_ingress", "sg": "sg-missing", "port": 22, "cidr": "0.0.0.0/0"},
    ):
        with pytest.raises(PatchError):
            run(op)


def test_replace_cidr_swaps_a_world_rule_for_a_narrow_one():
    applied = run(
        {
            "op": "sg.replace_cidr",
            "sg": "sg-web",
            "port": 22,
            "old_cidr": "0.0.0.0/0",
            "new_cidr": "203.0.113.0/24",
        }
    )
    rule = next(p for p in sg(applied)["IpPermissions"] if p["FromPort"] == 22)
    assert [r["CidrIp"] for r in rule["IpRanges"]] == ["203.0.113.0/24"]
    with pytest.raises(PatchError, match="no ingress rule"):
        run(
            {
                "op": "sg.replace_cidr",
                "sg": "sg-web",
                "port": 8080,
                "old_cidr": "0.0.0.0/0",
                "new_cidr": "10.0.0.0/8",
            }
        )


def test_require_imdsv2_sets_tokens_to_required():
    applied = run({"op": "ec2.require_imdsv2", "instance": "i-web"})
    instance = next(i for i in services(applied)["ec2_vpc"]["instances"] if i["InstanceId"] == "i-web")
    assert instance["MetadataOptions"]["HttpTokens"] == "required"
    with pytest.raises(PatchError, match="no instance"):
        run({"op": "ec2.require_imdsv2", "instance": "i-nope"})


# ---------- S3, snapshots, functions, APIs, keys ----------


def test_public_access_block_turns_on_all_four_settings():
    applied = run({"op": "s3.set_public_access_block", "bucket": "pt-public-assets-suffix"})
    assert bucket(applied, "pt-public-assets-suffix")["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    with pytest.raises(PatchError, match="no bucket"):
        run({"op": "s3.set_public_access_block", "bucket": "elsewhere"})


def test_a_bucket_statement_is_removed_and_the_last_one_leaves_no_policy():
    applied = run({"op": "s3.remove_policy_statement", "bucket": "pt-public-assets-suffix", "index": 0})
    assert bucket(applied, "pt-public-assets-suffix")["Policy"] is None
    with pytest.raises(PatchError, match="no statement at index 4"):
        run({"op": "s3.remove_policy_statement", "bucket": "pt-public-assets-suffix", "index": 4})
    with pytest.raises(PatchError, match="no bucket policy"):
        run({"op": "s3.remove_policy_statement", "bucket": DATA, "index": 0})


def test_a_bucket_policy_given_as_json_text_is_handled():
    changed = copy.deepcopy(dict(SNAP.services))
    target = next(b for b in changed["s3"]["buckets"] if b["Name"] == "pt-public-assets-suffix")
    first = target["Policy"]["Statement"][0]
    target["Policy"] = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{**first, "Sid": "Public"}, {**first, "Sid": "Other", "Effect": "Deny"}],
        }
    )
    applied = run(
        {"op": "s3.remove_policy_statement", "bucket": "pt-public-assets-suffix", "sid": "Public"},
        snapshot=SNAP.model_copy(update={"services": changed}),
    )
    left = bucket(applied, "pt-public-assets-suffix")["Policy"]["Statement"]
    assert [s["Sid"] for s in left] == ["Other"]


def test_unshare_removes_the_public_group_and_keeps_named_accounts():
    changed = copy.deepcopy(dict(SNAP.services))
    changed["ebs"]["snapshots"][0]["CreateVolumePermissions"] = [{"Group": "all"}, {"UserId": "444455556666"}]
    changed["ebs"]["images"] = [{"ImageId": "ami-1", "Public": True, "LaunchPermissions": [{"Group": "all"}]}]
    base = SNAP.model_copy(update={"services": changed})
    applied = run({"op": "ebs.unshare_snapshot", "resource": "snap-0p10"}, snapshot=base)
    assert services(applied)["ebs"]["snapshots"][0]["CreateVolumePermissions"] == [{"UserId": "444455556666"}]
    image = services(run({"op": "ebs.unshare_snapshot", "resource": "ami-1"}, snapshot=base))["ebs"][
        "images"
    ][0]
    assert image["Public"] is False and image["LaunchPermissions"] == []
    with pytest.raises(PatchError):
        run({"op": "ebs.unshare_snapshot", "resource": "snap-nope"})


def test_a_function_url_is_put_behind_iam():
    applied = run({"op": "lambda.url.set_auth", "function": "url-fn"})
    function = next(f for f in services(applied)["lambda"]["functions"] if f["FunctionName"] == "url-fn")
    assert function["UrlConfigs"][0]["AuthType"] == "AWS_IAM"
    by_arn = run(
        {"op": "lambda.url.set_auth", "function": f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:url-fn"}
    )
    assert (
        next(f for f in services(by_arn)["lambda"]["functions"] if f["FunctionName"] == "url-fn")[
            "UrlConfigs"
        ][0]["AuthType"]
        == "AWS_IAM"
    )
    with pytest.raises(PatchError, match="no function URL"):
        run({"op": "lambda.url.set_auth", "function": "orders-fn"})
    with pytest.raises(PatchError, match="no function"):
        run({"op": "lambda.url.set_auth", "function": "nope"})


def test_an_api_route_gets_an_authorizer_by_api_name_or_id():
    for api in ("orders", "a1"):
        applied = run(
            {
                "op": "apigw.require_authorizer",
                "api": api,
                "route": "GET /orders",
                "authorization_type": "JWT",
            }
        )
        assert services(applied)["apigw"]["apis"][0]["Routes"][0]["AuthorizationType"] == "JWT"
    with pytest.raises(PatchError, match="no route"):
        run({"op": "apigw.require_authorizer", "api": "orders", "route": "GET /missing"})


def test_a_rest_api_method_gets_an_authorizer():
    changed = copy.deepcopy(dict(SNAP.services))
    changed["apigw"]["rest_apis"] = [
        {
            "id": "rest1",
            "name": "legacy",
            "resources": [{"path": "/pets", "resourceMethods": {"GET": {"authorizationType": "NONE"}}}],
        }
    ]
    applied = run(
        {"op": "apigw.require_authorizer", "api": "legacy", "route": "GET /pets"},
        snapshot=SNAP.model_copy(update={"services": changed}),
    )
    assert (
        services(applied)["apigw"]["rest_apis"][0]["resources"][0]["resourceMethods"]["GET"][
            "authorizationType"
        ]
        == "AWS_IAM"
    )


def kms_snapshot() -> Snapshot:
    changed = copy.deepcopy(dict(SNAP.services))
    changed["kms"] = {
        "keys": [
            {
                "KeyId": "key-1",
                "Arn": f"arn:aws:kms:ap-southeast-2:{ACCOUNT}:key/key-1",
                "Policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "Admin",
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                            "Action": "kms:*",
                            "Resource": "*",
                        },
                        {
                            "Sid": "Everyone",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "kms:Decrypt",
                            "Resource": "*",
                        },
                    ],
                },
            }
        ]
    }
    return SNAP.model_copy(update={"services": changed})


def test_a_key_policy_statement_is_removed_but_never_the_last_one():
    base = kms_snapshot()
    applied = run({"op": "kms.key_policy.remove_statement", "key": "key-1", "sid": "Everyone"}, snapshot=base)
    assert [s["Sid"] for s in services(applied)["kms"]["keys"][0]["Policy"]["Statement"]] == ["Admin"]
    last = run({"op": "kms.key_policy.remove_statement", "key": "key-1", "sid": "Everyone"}, snapshot=base)
    with pytest.raises(PatchError, match="only statement"):
        run({"op": "kms.key_policy.remove_statement", "key": "key-1", "sid": "Admin"}, snapshot=last.snapshot)
    with pytest.raises(PatchError, match="no KMS key"):
        run({"op": "kms.key_policy.remove_statement", "key": "key-2", "sid": "Admin"}, snapshot=base)


# ---------- IAM ----------


def test_remove_statement_by_index_removes_the_whole_statement():
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0}
    )
    statements = inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"]
    assert [s["Action"] for s in statements] == [["lambda:CreateFunction", "lambda:InvokeFunction"]]


def test_remove_statement_with_actions_removes_only_those():
    applied = run(
        {
            "op": "iam.policy.remove_statement",
            "principal": "dev-priya",
            "policy": "dev",
            "index": 1,
            "actions": ["lambda:CreateFunction"],
        }
    )
    statements = inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"]
    assert statements[1]["Action"] == "lambda:InvokeFunction" and statements[0]["Action"] == "iam:PassRole"


def test_actions_are_matched_without_regard_to_case_and_a_missing_one_is_an_error():
    applied = run(
        {
            "op": "iam.policy.remove_statement",
            "principal": "dev-priya",
            "policy": "dev",
            "index": 0,
            "actions": ["IAM:passrole"],
        }
    )
    assert len(inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"]) == 1
    with pytest.raises(PatchError, match="does not grant"):
        run(
            {
                "op": "iam.policy.remove_statement",
                "principal": "dev-priya",
                "policy": "dev",
                "index": 0,
                "actions": ["s3:GetObject"],
            }
        )


def test_removing_the_last_statement_leaves_a_harmless_one_not_an_empty_policy():
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "contractor", "policy": "c", "index": 0},
    )
    assert inline(user(applied, "contractor"), "c", "UserPolicyList")["Statement"] == [KEEP_STATEMENT]


def test_a_statement_can_be_picked_by_sid():
    changed = copy.deepcopy(dict(SNAP.services))
    doc = inline(
        next(
            u
            for u in changed["iam"]["authorization_details"]["UserDetailList"]
            if u["UserName"] == "dev-priya"
        ),
        "dev",
        "UserPolicyList",
    )
    doc["Statement"][0]["Sid"] = "Pass"
    base = SNAP.model_copy(update={"services": changed})
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "sid": "Pass"},
        snapshot=base,
    )
    assert len(inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"]) == 1
    with pytest.raises(PatchError, match="no statement with Sid"):
        run(
            {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "sid": "Nope"},
            snapshot=base,
        )


def test_a_customer_managed_policy_is_edited_through_its_default_version():
    applied = run(
        {
            "op": "iam.policy.remove_statement",
            "principal": "ci-bot",
            "policy": "ci-policy",
            "index": 0,
            "actions": ["iam:CreatePolicyVersion"],
        }
    )
    policy = next(
        p
        for p in services(applied)["iam"]["authorization_details"]["Policies"]
        if p["PolicyName"] == "ci-policy"
    )
    document = next(v for v in policy["PolicyVersionList"] if v["IsDefaultVersion"])["Document"]
    assert document["Statement"][0]["Action"] == "iam:SetDefaultPolicyVersion"


def test_an_aws_managed_policy_cannot_be_edited():
    with pytest.raises(PatchError, match="AWS-managed"):
        run(
            {
                "op": "iam.policy.remove_statement",
                "principal": "dev-fn-role",
                "policy": "AdministratorAccess",
                "index": 0,
            }
        )


def test_a_policy_the_principal_does_not_have_is_an_error():
    with pytest.raises(PatchError, match="not an inline or attached"):
        run({"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "nope", "index": 0})
    with pytest.raises(PatchError, match="no user, role or group"):
        run({"op": "iam.policy.remove_statement", "principal": "nobody", "policy": "dev", "index": 0})


def test_a_users_group_policy_is_reachable_through_the_user():
    changed = copy.deepcopy(dict(SNAP.services))
    details = changed["iam"]["authorization_details"]
    details["GroupDetailList"] = [
        {
            "GroupName": "devs",
            "Arn": f"arn:aws:iam::{ACCOUNT}:group/devs",
            "GroupPolicyList": [
                {
                    "PolicyName": "g",
                    "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]},
                }
            ],
            "AttachedManagedPolicies": [],
        }
    ]
    next(u for u in details["UserDetailList"] if u["UserName"] == "dev-priya")["GroupList"] = ["devs"]
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "g", "index": 0},
        snapshot=SNAP.model_copy(update={"services": changed}),
    )
    group = services(applied)["iam"]["authorization_details"]["GroupDetailList"][0]
    assert group["GroupPolicyList"][0]["PolicyDocument"]["Statement"] == [KEEP_STATEMENT]


def test_restrict_resource_narrows_an_allow_statement():
    applied = run(
        {"op": "iam.policy.restrict_resource", "principal": "dev-priya", "policy": "dev", "index": 0,
         "new_resources": [f"arn:aws:iam::{ACCOUNT}:role/pathtrace/pt-low-role"]}
    )  # fmt: skip
    first = inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"][0]
    assert first["Resource"] == f"arn:aws:iam::{ACCOUNT}:role/pathtrace/pt-low-role"
    many = run(
        {
            "op": "iam.policy.restrict_resource",
            "principal": "dev-priya",
            "policy": "dev",
            "index": 0,
            "new_resources": ["arn:aws:iam::1:role/a", "arn:aws:iam::1:role/b"],
        }
    )
    assert isinstance(
        inline(user(many, "dev-priya"), "dev", "UserPolicyList")["Statement"][0]["Resource"], list
    )


def test_restrict_resource_refuses_deny_and_notresource_statements():
    changed = copy.deepcopy(dict(SNAP.services))
    doc = inline(
        next(
            u
            for u in changed["iam"]["authorization_details"]["UserDetailList"]
            if u["UserName"] == "dev-priya"
        ),
        "dev",
        "UserPolicyList",
    )
    doc["Statement"] += [
        {"Effect": "Deny", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::x"},
    ]
    base = SNAP.model_copy(update={"services": changed})
    for index, message in ((2, "only an Allow"), (3, "NotResource")):
        with pytest.raises(PatchError, match=message):
            run(
                {
                    "op": "iam.policy.restrict_resource",
                    "principal": "dev-priya",
                    "policy": "dev",
                    "index": index,
                    "new_resources": ["arn:aws:s3:::y"],
                },
                snapshot=base,
            )


def test_set_trust_replaces_the_document_and_only_for_a_role():
    new = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    applied = run({"op": "iam.role.set_trust", "role": "partner-role", "trust_policy": new})
    assert role(applied, "partner-role")["AssumeRolePolicyDocument"] == new
    assert role(applied, "partner-role")["AssumeRolePolicyDocument"] == new
    with pytest.raises(PatchError, match="not a role"):
        run({"op": "iam.role.set_trust", "role": "dev-priya", "trust_policy": new})
    assert applied.changed[0].kind == "resource"


def test_attach_policy_names_resolve_to_customer_or_aws_arns_and_attaching_twice_is_harmless():
    aws = run({"op": "iam.role.attach_policy", "role": "web-role", "policy": "AmazonSSMManagedInstanceCore"})
    assert {
        "PolicyName": "AmazonSSMManagedInstanceCore",
        "PolicyArn": "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
    } in role(aws, "web-role")["AttachedManagedPolicies"]
    customer = run({"op": "iam.role.attach_policy", "role": "web-role", "policy": "ci-policy"})
    assert (
        role(customer, "web-role")["AttachedManagedPolicies"][0]["PolicyArn"]
        == f"arn:aws:iam::{ACCOUNT}:policy/pathtrace/ci-policy"
    )
    twice = apply_ops(
        aws.snapshot,
        parse_patch(
            {
                "patch_id": "p",
                "target_path": "x",
                "generator": "baseline",
                "rationale": "r",
                "ops": [
                    {
                        "op": "iam.role.attach_policy",
                        "role": "web-role",
                        "policy": "AmazonSSMManagedInstanceCore",
                    }
                ],
            }
        ).ops,
    )
    assert len(role(twice, "web-role")["AttachedManagedPolicies"]) == 1


def test_a_boundary_is_set_on_a_user_or_role_but_not_a_group():
    applied = run({"op": "iam.boundary.set", "principal": "ci-bot", "boundary_policy": "pt-lab-containment"})
    assert (
        user(applied, "ci-bot")["PermissionsBoundary"]["PermissionsBoundaryArn"]
        == f"arn:aws:iam::{ACCOUNT}:policy/pt-lab-containment"
    )
    changed = copy.deepcopy(dict(SNAP.services))
    changed["iam"]["authorization_details"]["GroupDetailList"] = [
        {"GroupName": "g", "Arn": f"arn:aws:iam::{ACCOUNT}:group/g"}
    ]
    with pytest.raises(PatchError, match="group"):
        run(
            {"op": "iam.boundary.set", "principal": "g", "boundary_policy": "pt-lab-containment"},
            snapshot=SNAP.model_copy(update={"services": changed}),
        )


# ---------- documents the verifier will lint ----------


def test_changed_policy_documents_are_reported_for_the_linter():
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0},
        {"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "0.0.0.0/0"},
    )
    assert [(c.op_index, c.kind, c.principal) for c in applied.changed] == [(0, "identity", "dev-priya")]
    assert applied.changed[0].document["Statement"]


def test_a_snapshot_without_the_service_says_so():
    bare = make_snapshot().model_copy(update={"services": {"iam": {"not_collected": "AccessDenied"}}})
    with pytest.raises(PatchError, match="no 'ec2_vpc' data"):
        run({"op": "sg.revoke_ingress", "sg": "sg-web", "port": 22, "cidr": "0.0.0.0/0"}, snapshot=bare)
    with pytest.raises(PatchError, match="no 'iam' data"):
        run({"op": "iam.policy.remove_statement", "principal": "a", "policy": "b", "index": 0}, snapshot=bare)


def test_operations_apply_in_order():
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0},
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0},
    )  # the second removes what is now the first statement
    assert inline(user(applied, "dev-priya"), "dev", "UserPolicyList")["Statement"] == [KEEP_STATEMENT]


# ---------- the document as it was, for Access Analyzer CheckNoNewAccess ----------


def test_remove_statement_keeps_a_copy_of_the_document_before():
    applied = run(
        {"op": "iam.policy.remove_statement", "principal": "dev-priya", "policy": "dev", "index": 0}
    )
    changed = applied.changed[0]
    assert changed.before is not None and changed.before != changed.document
    assert len(changed.before["Statement"]) > len(
        [s for s in changed.document["Statement"] if s != KEEP_STATEMENT]
    )
    original = next(
        u
        for u in SNAP.services["iam"]["authorization_details"]["UserDetailList"]
        if u["UserName"] == "dev-priya"
    )["UserPolicyList"][0]["PolicyDocument"]
    assert changed.before == original  # and the snapshot it came from was not touched


def test_restrict_resource_keeps_the_wide_resource_in_before():
    applied = run(
        {
            "op": "iam.policy.restrict_resource",
            "principal": "dev-priya",
            "policy": "dev",
            "index": 0,
            "new_resources": [f"arn:aws:iam::{ACCOUNT}:role/pathtrace/pt-low-role"],
        }
    )
    changed = applied.changed[0]
    assert changed.before["Statement"][0]["Resource"] == "*"
    assert changed.document["Statement"][0]["Resource"].endswith("pt-low-role")


def test_set_trust_keeps_the_old_trust_policy_in_before():
    new = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    applied = run({"op": "iam.role.set_trust", "role": "partner-role", "trust_policy": new})
    changed = applied.changed[0]
    assert changed.document == new and changed.before != new
    assert changed.before["Statement"][0]["Principal"] == {"AWS": "*"}


def test_a_bucket_policy_and_a_key_policy_keep_their_before_copies():
    bucket_patch = run({"op": "s3.remove_policy_statement", "bucket": "pt-public-assets-suffix", "index": 0})
    # removing the last statement leaves no document to check, so there is nothing to compare
    assert bucket_patch.changed == []
    base = kms_snapshot()
    key_patch = run(
        {"op": "kms.key_policy.remove_statement", "key": "key-1", "sid": "Everyone"}, snapshot=base
    )
    changed = key_patch.changed[0]
    assert [s["Sid"] for s in changed.before["Statement"]] == ["Admin", "Everyone"]
    assert [s["Sid"] for s in changed.document["Statement"]] == ["Admin"]
