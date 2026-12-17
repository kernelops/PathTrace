"""The live executor, with a recording fake AWS client. Proves each operation makes the right API
call, captures the prior state, and that undo reverses it. The real apply/undo against the lab is
experiment E6; these tests pin the behaviour so a wrong call is caught before it touches AWS.
"""

import json

import pytest

from pathtrace.patch.dsl import parse_patch
from pathtrace.patch.executor import Executor


class FakeClient:
    """Records every call; returns canned reads set up per test."""

    def __init__(self, name, reads):
        self.name = name
        self.reads = reads
        self.calls = []

    def __getattr__(self, method):
        def call(**kwargs):
            self.calls.append((method, kwargs))
            return self.reads.get(method, {})

        return call


class FakeSession:
    def __init__(self, reads=None):
        self.reads = reads or {}
        self.clients = {}

    def client(self, service, region_name=None):
        if service not in self.clients:
            self.clients[service] = FakeClient(service, self.reads.get(service, {}))
        return self.clients[service]


def _patch(op: dict):
    return parse_patch(
        {
            "patch_id": "t",
            "target_path": "P1",
            "generator": "baseline",
            "rationale": "test",
            "ops": [op],
        }
    )


def test_sg_revoke_ingress_calls_revoke_and_undo_reauthorizes():
    ex = Executor(FakeSession(), "ap-southeast-2")
    record = ex.apply(_patch({"op": "sg.revoke_ingress", "sg": "sg-0abc", "port": 22, "cidr": "0.0.0.0/0"}))
    ec2 = ex._clients["ec2"]
    assert (
        "revoke_security_group_ingress",
        {
            "GroupId": "sg-0abc",
            "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
            ],
        },
    ) in ec2.calls
    assert record.steps[0]["op"] == "sg.revoke_ingress"
    ex.undo(record)
    assert any(m == "authorize_security_group_ingress" for m, _ in ec2.calls)


def test_s3_public_access_block_saves_previous_and_sets_all_true():
    session = FakeSession(
        {"s3": {"get_public_access_block": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": False}}}}
    )
    ex = Executor(session, "ap-southeast-2")
    record = ex.apply(_patch({"op": "s3.set_public_access_block", "bucket": "pt-public-assets-x"}))
    put = [kw for m, kw in ex._clients["s3"].calls if m == "put_public_access_block"]
    assert put and put[0]["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] is True
    assert record.steps[0]["before"]["config"] == {"BlockPublicAcls": False}


def test_lambda_url_set_auth_to_aws_iam_and_undo_restores_none():
    session = FakeSession({"lambda": {"get_function_url_config": {"AuthType": "NONE"}}})
    ex = Executor(session, "ap-southeast-2")
    record = ex.apply(_patch({"op": "lambda.url.set_auth", "function": "url-fn"}))
    lam = ex._clients["lambda"]
    assert ("update_function_url_config", {"FunctionName": "url-fn", "AuthType": "AWS_IAM"}) in lam.calls
    ex.undo(record)
    assert ("update_function_url_config", {"FunctionName": "url-fn", "AuthType": "NONE"}) in lam.calls


def test_ebs_unshare_snapshot_removes_public_group():
    session = FakeSession(
        {"ec2": {"describe_snapshot_attribute": {"CreateVolumePermissions": [{"Group": "all"}]}}}
    )
    ex = Executor(session, "ap-southeast-2")
    record = ex.apply(_patch({"op": "ebs.unshare_snapshot", "resource": "snap-0abc"}))
    ec2 = ex._clients["ec2"]
    mod = [kw for m, kw in ec2.calls if m == "modify_snapshot_attribute"]
    assert mod and mod[0]["CreateVolumePermission"] == {"Remove": [{"Group": "all"}]}
    # undo re-adds, because it was public before
    ex.undo(record)
    assert any(kw.get("CreateVolumePermission") == {"Add": [{"Group": "all"}]} for _, kw in ec2.calls)


def test_iam_role_set_trust_saves_old_document():
    old = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}],
    }
    session = FakeSession({"iam": {"get_role": {"Role": {"AssumeRolePolicyDocument": old}}}})
    ex = Executor(session, "ap-southeast-2")
    new_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    record = ex.apply(_patch({"op": "iam.role.set_trust", "role": "partner-role", "trust_policy": new_trust}))
    iam = ex._clients["iam"]
    assert any(m == "update_assume_role_policy" for m, _ in iam.calls)
    assert record.steps[0]["before"]["document"] == old
    ex.undo(record)
    restored = [kw for m, kw in iam.calls if m == "update_assume_role_policy"][-1]
    assert json.loads(restored["PolicyDocument"]) == old


def test_iam_restrict_resource_on_inline_role_policy():
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "s3", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    }
    session = FakeSession({"iam": {"get_role_policy": {"PolicyDocument": doc}}})
    ex = Executor(session, "ap-southeast-2")
    record = ex.apply(
        _patch(
            {
                "op": "iam.policy.restrict_resource",
                "principal": "web-role",
                "policy": "app",
                "sid": "s3",
                "new_resources": ["arn:aws:s3:::pt-customer-data-x/app/*"],
            }
        )
    )
    put = [kw for m, kw in ex._clients["iam"].calls if m == "put_role_policy"]
    assert put
    written = json.loads(put[0]["PolicyDocument"])
    assert written["Statement"][0]["Resource"] == ["arn:aws:s3:::pt-customer-data-x/app/*"]
    # undo puts the original back
    ex.undo(record)
    restored = json.loads(
        [kw for m, kw in ex._clients["iam"].calls if m == "put_role_policy"][-1]["PolicyDocument"]
    )
    assert restored["Statement"][0]["Resource"] == "*"


def test_unknown_statement_sid_is_an_error():
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "other", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    }
    session = FakeSession({"iam": {"get_role_policy": {"PolicyDocument": doc}}})
    ex = Executor(session, "ap-southeast-2")
    with pytest.raises(Exception, match="Sid"):
        ex.apply(
            _patch(
                {
                    "op": "iam.policy.restrict_resource",
                    "principal": "web-role",
                    "policy": "app",
                    "sid": "missing",
                    "new_resources": ["arn:aws:s3:::x/*"],
                }
            )
        )


def test_revoking_a_rule_that_does_not_exist_is_an_error_not_a_silent_success():
    unmatched = {"Return": True, "UnknownIpPermissions": [{"IpProtocol": "tcp", "FromPort": 22}]}
    session = FakeSession({"ec2": {"revoke_security_group_ingress": unmatched}})
    ex = Executor(session, "ap-southeast-2")
    with pytest.raises(Exception, match="no matching ingress rule"):
        ex.apply(_patch({"op": "sg.revoke_ingress", "sg": "sg-0abc", "port": 22, "cidr": "0.0.0.0/0"}))
