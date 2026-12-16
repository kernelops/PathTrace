"""Edge cases for the detection predicates: CloudTrail's loose shapes, near misses and failed calls."""

import json

import pytest

from pathtrace.detect.context import Context, MissingContext
from pathtrace.detect.predicates import REGISTRY, _lambda_operation, is_public_ip, resolve
from pathtrace.normalise import to_event
from tests.unit.detect_cases import (
    ACCOUNT,
    APP_ROLE,
    ATTACKER_IP,
    CONTEXT,
    INSTANCE_ID,
    INSTANCE_IP,
    LOW_ROLE,
    PRIVILEGED_ROLE,
    SENSITIVE,
    admin_doc,
    policy,
    record,
    role_session,
    root_user,
    user,
)

EC2, IAM, S3 = "ec2.amazonaws.com", "iam.amazonaws.com", "s3.amazonaws.com"


def fires(name: str, source: str, operation: str, ctx: Context = CONTEXT, **kw) -> bool:
    event = to_event(record(f"{name}-{operation}", source, operation, **kw))
    return resolve(name).fn(event, ctx)


# ---------- the registry ----------


def test_there_are_twenty_predicates_and_resolving_an_unknown_one_fails():
    assert len(REGISTRY) == 20
    with pytest.raises(KeyError, match="no predicate named"):
        resolve("os.system")


def test_a_bound_predicate_refuses_a_context_that_lacks_what_it_needs():
    with pytest.raises(MissingContext) as caught:
        REGISTRY["otx_listed_address"].bind(Context())
    assert "otx_pulses" in str(caught.value)


def test_a_bound_predicate_satisfies_the_rule_predicate_interface():
    from pathtrace.interfaces import RulePredicate

    bound = REGISTRY["flow_logs_deleted"].bind()
    assert isinstance(bound, RulePredicate)
    assert bound.matches(to_event(record("x", EC2, "DeleteFlowLogs")))


# ---------- D01, D02, D18 ----------


@pytest.mark.parametrize(
    ("operation", "req", "expected"),
    [
        ("StopLogging", {"name": "t"}, True),
        ("DeleteTrail", {"name": "t"}, True),
        ("UpdateTrail", {"isMultiRegionTrail": False}, True),
        ("UpdateTrail", {"enableLogFileValidation": "false"}, True),
        ("UpdateTrail", {"s3BucketName": "elsewhere"}, False),
        (
            "PutEventSelectors",
            {"eventSelectors": [{"readWriteType": "All", "includeManagementEvents": True}]},
            False,
        ),
        (
            "PutEventSelectors",
            {"eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": True}]},
            True,
        ),
        ("PutEventSelectors", {"eventSelectors": [{"includeManagementEvents": False}]}, True),
        (
            "PutEventSelectors",
            {
                "advancedEventSelectors": [
                    {"fieldSelectors": [{"field": "eventCategory", "equals": ["Data"]}]}
                ]
            },
            True,
        ),
        (
            "PutEventSelectors",
            {
                "advancedEventSelectors": {
                    "items": [
                        {"fieldSelectors": {"items": [{"field": "eventCategory", "equals": ["Management"]}]}}
                    ]
                }
            },
            False,
        ),
    ],
)
def test_cloudtrail_tampering(operation, req, expected):
    assert fires("cloudtrail_tampered", "cloudtrail.amazonaws.com", operation, request=req) is expected


def test_stopping_a_trail_with_a_refused_call_is_not_tampering():
    assert not fires("cloudtrail_tampered", "cloudtrail.amazonaws.com", "StopLogging", error="AccessDenied")


@pytest.mark.parametrize(
    "operation", ["StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteDeliveryChannel"]
)
def test_config_recorder_changes(operation):
    assert fires("config_recorder_stopped", "config.amazonaws.com", operation)


def test_starting_the_config_recorder_is_fine():
    assert not fires("config_recorder_stopped", "config.amazonaws.com", "StartConfigurationRecorder")


def test_deleting_flow_logs():
    assert fires("flow_logs_deleted", EC2, "DeleteFlowLogs", request={"DeleteFlowLogsRequest": {}})
    assert not fires("flow_logs_deleted", EC2, "DescribeFlowLogs")


# ---------- D03 ----------


def sg_request(port=22, cidr="0.0.0.0/0", protocol="tcp"):
    return {
        "groupId": "sg-1",
        "ipPermissions": {
            "items": [
                {
                    "ipProtocol": protocol,
                    "fromPort": port,
                    "toPort": port,
                    "ipRanges": {"items": [{"cidrIp": cidr}]},
                }
            ]
        },
    }


@pytest.mark.parametrize(
    ("req", "expected"),
    [
        (sg_request(22), True),
        (sg_request(3389), True),
        (sg_request(22, "::/0"), True),
        (sg_request(443), False),
        (sg_request(22, "10.0.0.0/8"), False),
        (sg_request(22, "203.0.113.0/24"), False),
        (sg_request(22, protocol="udp"), False),
        (sg_request(0, protocol="-1"), True),
        (sg_request(0, protocol=-1), True),
        ({"groupId": "sg-1", "ipPermissions": {"items": []}}, False),
    ],
)
def test_world_open_admin_ports_on_authorize(req, expected):
    assert fires("sg_world_admin_port", EC2, "AuthorizeSecurityGroupIngress", request=req) is expected


def test_a_range_that_spans_an_admin_port_counts():
    request = sg_request(22)
    request["ipPermissions"]["items"][0].update(fromPort=1, toPort=1024)
    assert fires("sg_world_admin_port", EC2, "AuthorizeSecurityGroupIngress", request=request)


def test_the_simple_one_rule_form_counts():
    request = {"groupId": "sg-1", "ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "cidrIp": "0.0.0.0/0"}
    assert fires("sg_world_admin_port", EC2, "AuthorizeSecurityGroupIngress", request=request)


def test_modify_security_group_rules_is_read_from_its_nested_request():
    def modify(port, cidr):
        return {
            "ModifySecurityGroupRulesRequest": {
                "GroupId": "sg-1",
                "SecurityGroupRule": {
                    "items": [
                        {
                            "SecurityGroupRuleId": "sgr-1",
                            "SecurityGroupRule": {
                                "IpProtocol": "tcp",
                                "FromPort": port,
                                "ToPort": port,
                                "CidrIpv4": cidr,
                            },
                        }
                    ]
                },
            }
        }

    assert fires("sg_world_admin_port", EC2, "ModifySecurityGroupRules", request=modify(22, "0.0.0.0/0"))
    assert not fires("sg_world_admin_port", EC2, "ModifySecurityGroupRules", request=modify(22, "10.0.0.0/8"))
    assert not fires("sg_world_admin_port", EC2, "ModifySecurityGroupRules", request=modify(80, "0.0.0.0/0"))


def test_a_refused_security_group_change_is_ignored():
    assert not fires(
        "sg_world_admin_port",
        EC2,
        "AuthorizeSecurityGroupIngress",
        request=sg_request(),
        error="UnauthorizedOperation",
    )


def test_a_security_group_request_of_an_unexpected_shape_does_not_raise():
    for request in (
        None,
        {},
        {"ipPermissions": "oops"},
        {"ipPermissions": [None, 3]},
        {"ipPermissions": {"items": [{"ipRanges": 5}]}},
    ):
        assert not fires("sg_world_admin_port", EC2, "AuthorizeSecurityGroupIngress", request=request)


# ---------- D04 ----------


def block(**flags):
    base = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    return {"bucketName": "b", "PublicAccessBlockConfiguration": base | flags}


def test_public_access_block_weakened_or_removed():
    assert fires(
        "public_access_exposed", S3, "PutBucketPublicAccessBlock", request=block(BlockPublicPolicy=False)
    )
    assert not fires("public_access_exposed", S3, "PutBucketPublicAccessBlock", request=block())
    assert fires("public_access_exposed", S3, "DeleteBucketPublicAccessBlock", request={"bucketName": "b"})
    assert fires(
        "public_access_exposed",
        "s3.amazonaws.com",
        "PutAccountPublicAccessBlock",
        request=block(RestrictPublicBuckets="false"),
    )


def test_a_bucket_policy_that_allows_everyone():
    public = policy(
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
    )
    aws_star = policy(
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject", "Resource": "*"}
    )
    guarded = policy(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}},
        }
    )
    named = policy({"Effect": "Allow", "Principal": {"AWS": APP_ROLE}, "Action": "s3:*", "Resource": "*"})
    deny = policy({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"})
    for doc, expected in ((public, True), (aws_star, True), (guarded, False), (named, False), (deny, False)):
        request = {"bucketName": "b", "bucketPolicy": doc}
        assert fires("public_access_exposed", S3, "PutBucketPolicy", request=request) is expected
    as_text = {"bucketName": "b", "bucketPolicy": json.dumps(public)}
    assert fires("public_access_exposed", S3, "PutBucketPolicy", request=as_text)


def test_a_public_acl():
    assert fires(
        "public_access_exposed", S3, "PutBucketAcl", request={"bucketName": "b", "x-amz-acl": "public-read"}
    )
    assert not fires(
        "public_access_exposed", S3, "PutBucketAcl", request={"bucketName": "b", "x-amz-acl": "private"}
    )
    grant = {
        "AccessControlPolicy": {
            "AccessControlList": {
                "Grant": [
                    {
                        "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                        "Permission": "READ",
                    }
                ]
            }
        }
    }
    assert fires("public_access_exposed", S3, "PutBucketAcl", request={"bucketName": "b"} | grant)


# ---------- D05 to D08 ----------


def test_credentials_for_another_user():
    key = "CreateAccessKey"
    assert fires("credentials_for_another_user", IAM, key, request={"userName": "someone-else"})
    assert not fires("credentials_for_another_user", IAM, key, request={"userName": "dev-priya"})
    assert not fires("credentials_for_another_user", IAM, key)  # no userName: the caller's own key
    assert fires("credentials_for_another_user", IAM, "CreateUser", request={"userName": "new"})
    assert fires(
        "credentials_for_another_user", IAM, "CreateLoginProfile", request={"userName": "someone-else"}
    )
    assert not fires(
        "credentials_for_another_user", IAM, key, request={"userName": "x"}, error="AccessDenied"
    )


def test_an_assumed_role_creating_a_key_for_a_user_is_flagged():
    assert fires(
        "credentials_for_another_user",
        IAM,
        "CreateAccessKey",
        identity=role_session(),
        request={"userName": "dev-priya"},
    )


def test_admin_policy_attachments():
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    for operation in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
        assert fires("admin_policy_attached", IAM, operation, request={"policyArn": admin})
    assert fires(
        "admin_policy_attached",
        IAM,
        "AttachUserPolicy",
        request={"policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"},
    )
    assert not fires(
        "admin_policy_attached",
        IAM,
        "AttachUserPolicy",
        request={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
    )
    assert not fires(
        "admin_policy_attached", IAM, "AttachUserPolicy", request={"policyArn": admin + "Reader"}
    )


def test_inline_admin_policies():
    assert fires(
        "admin_policy_attached", IAM, "PutUserPolicy", request={"policyDocument": json.dumps(admin_doc())}
    )
    assert fires("admin_policy_attached", IAM, "PutRolePolicy", request={"policyDocument": admin_doc()})
    narrow = policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
    assert not fires("admin_policy_attached", IAM, "PutRolePolicy", request={"policyDocument": narrow})
    deny = policy({"Effect": "Deny", "Action": "*", "Resource": "*"})
    assert not fires("admin_policy_attached", IAM, "PutRolePolicy", request={"policyDocument": deny})
    assert not fires("admin_policy_attached", IAM, "PutRolePolicy", request={"policyDocument": "not json"})


def test_a_policy_version_that_is_now_broad():
    wide = {
        "setAsDefault": True,
        "policyDocument": json.dumps(policy({"Effect": "Allow", "Action": "iam:*", "Resource": "*"})),
    }
    assert fires("policy_version_widened", IAM, "CreatePolicyVersion", request=wide)
    assert not fires(
        "policy_version_widened", IAM, "CreatePolicyVersion", request=wide | {"setAsDefault": False}
    )
    narrow = {
        "setAsDefault": True,
        "policyDocument": json.dumps(policy({"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"})),
    }
    assert not fires("policy_version_widened", IAM, "CreatePolicyVersion", request=narrow)
    assert fires(
        "policy_version_widened", IAM, "CreatePolicyVersion", request=wide | {"setAsDefault": "true"}
    )


def trust(*principals, condition=None):
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": list(principals)}}
    if condition:
        statement["Condition"] = condition
    return {"roleName": "r", "policyDocument": json.dumps(policy(statement))}


def test_trust_policy_that_lets_in_anyone_or_another_account():
    assert fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=trust("*"))
    assert fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=trust("444455556666"))
    assert fires(
        "trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=trust("arn:aws:iam::444455556666:root")
    )
    assert not fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=trust(ACCOUNT))
    assert not fires(
        "trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=trust(f"arn:aws:iam::{ACCOUNT}:root")
    )


def test_a_trust_policy_for_another_account_with_a_guard_is_accepted():
    guarded = trust("444455556666", condition={"StringEquals": {"sts:ExternalId": "abc"}})
    assert not fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=guarded)
    org = trust("444455556666", condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})
    assert not fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=org)
    assert fires(
        "trust_policy_widened",
        IAM,
        "UpdateAssumeRolePolicy",
        request=trust("*", condition={"StringEquals": {"sts:ExternalId": "abc"}}),
    )


def test_a_service_principal_in_a_trust_policy_is_not_another_account():
    statement = {
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"},
    }
    request = {"roleName": "r", "policyDocument": json.dumps(policy(statement))}
    assert not fires("trust_policy_widened", IAM, "UpdateAssumeRolePolicy", request=request)


def test_without_an_account_id_the_callers_account_is_used():
    no_account = Context()
    assert not fires(
        "trust_policy_widened", IAM, "UpdateAssumeRolePolicy", ctx=no_account, request=trust(ACCOUNT)
    )
    assert fires(
        "trust_policy_widened", IAM, "UpdateAssumeRolePolicy", ctx=no_account, request=trust("444455556666")
    )


# ---------- D09 to D11 ----------


def test_root_activity_and_console_logins_without_mfa():
    assert fires("root_or_no_mfa_login", S3, "ListBuckets", identity=root_user())
    assert fires(
        "root_or_no_mfa_login",
        "signin.amazonaws.com",
        "ConsoleLogin",
        response={"ConsoleLogin": "Success"},
        additional={"MFAUsed": "No"},
    )
    assert not fires(
        "root_or_no_mfa_login",
        "signin.amazonaws.com",
        "ConsoleLogin",
        response={"ConsoleLogin": "Success"},
        additional={"MFAUsed": "Yes"},
    )
    assert not fires(
        "root_or_no_mfa_login",
        "signin.amazonaws.com",
        "ConsoleLogin",
        response={"ConsoleLogin": "Failure"},
        additional={"MFAUsed": "No"},
    )
    assert not fires(
        "root_or_no_mfa_login",
        "signin.amazonaws.com",
        "ConsoleLogin",
        identity=role_session(),
        response={"ConsoleLogin": "Success"},
        additional={"MFAUsed": "No"},
    )
    assert not fires(
        "root_or_no_mfa_login", "signin.amazonaws.com", "ConsoleLogin", response={"ConsoleLogin": "Success"}
    )


def test_otx_lists_only_count_for_public_addresses():
    ctx = Context(otx_pulses={ATTACKER_IP: 3, "10.0.0.5": 9, "203.0.113.1": 0})
    assert fires("otx_listed_address", S3, "ListBuckets", ctx=ctx, ip=ATTACKER_IP, error="AccessDenied")
    assert not fires("otx_listed_address", S3, "ListBuckets", ctx=ctx, ip="10.0.0.5")
    assert not fires("otx_listed_address", S3, "ListBuckets", ctx=ctx, ip="203.0.113.1")
    assert not fires("otx_listed_address", S3, "ListBuckets", ctx=ctx, ip="203.0.113.77")
    assert not fires("otx_listed_address", S3, "ListBuckets", ctx=ctx, ip="s3.amazonaws.com")


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("198.51.100.7", True),  # the sanitiser's stand-in for a real address
        ("203.0.113.10", True),
        ("8.8.8.8", True),
        ("2001:db8::1", True),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("224.0.0.1", False),
        ("::1", False),
        ("fe80::1", False),
        ("fc00::1", False),
        ("ec2.amazonaws.com", False),
        ("AWS Internal", False),
        (None, False),
    ],
)
def test_which_addresses_count_as_public(address, public):
    assert is_public_ip(address) is public


def test_instance_credentials_used_from_somewhere_else():
    session = role_session("pt-web-role", INSTANCE_ID)
    assert fires("instance_credentials_off_instance", S3, "ListBuckets", identity=session, ip=ATTACKER_IP)
    assert fires(
        "instance_credentials_off_instance",
        S3,
        "ListBuckets",
        identity=session,
        ip=ATTACKER_IP,
        error="AccessDenied",
    )
    assert not fires("instance_credentials_off_instance", S3, "ListBuckets", identity=session, ip=INSTANCE_IP)
    assert not fires(
        "instance_credentials_off_instance", S3, "ListBuckets", identity=role_session(), ip=ATTACKER_IP
    )
    assert not fires(
        "instance_credentials_off_instance", S3, "ListBuckets", identity=session, ip="ec2.amazonaws.com"
    )


def test_an_instance_with_no_listed_address_alerts_until_the_next_snapshot():
    ctx = Context(instance_ips={})
    session = role_session("pt-web-role", INSTANCE_ID)
    assert fires(
        "instance_credentials_off_instance", S3, "ListBuckets", ctx=ctx, identity=session, ip=INSTANCE_IP
    )


# ---------- D13 and D19 ----------


def test_secret_reads_by_someone_who_does_not_normally_read_them():
    assert fires(
        "secret_read_by_unusual_principal",
        "secretsmanager.amazonaws.com",
        "GetSecretValue",
        identity=role_session("pt-low-role"),
    )
    assert not fires(
        "secret_read_by_unusual_principal",
        "secretsmanager.amazonaws.com",
        "GetSecretValue",
        identity=role_session("app-role"),
    )
    assert not fires(
        "secret_read_by_unusual_principal",
        "secretsmanager.amazonaws.com",
        "DescribeSecret",
        identity=role_session("pt-low-role"),
    )
    assert fires(
        "secret_read_by_unusual_principal",
        "ssm.amazonaws.com",
        "GetParameter",
        identity=role_session("pt-low-role"),
        request={"name": "/p", "withDecryption": True},
    )
    assert not fires(
        "secret_read_by_unusual_principal",
        "ssm.amazonaws.com",
        "GetParameter",
        identity=role_session("pt-low-role"),
        request={"name": "/p", "withDecryption": False},
    )
    assert not fires(
        "secret_read_by_unusual_principal",
        "ssm.amazonaws.com",
        "GetParameter",
        identity=role_session("pt-low-role"),
        request={"name": "/p"},
    )


def test_sensitive_object_reads():
    request = {"bucketName": SENSITIVE, "key": "k"}
    assert fires("sensitive_object_read", S3, "GetObject", request=request)
    assert fires(
        "sensitive_object_read",
        S3,
        "GetObject",
        request={"key": "k"},
        resources=[f"arn:aws:s3:::{SENSITIVE}/k"],
    )
    assert not fires("sensitive_object_read", S3, "GetObject", request={"bucketName": "other", "key": "k"})
    assert not fires("sensitive_object_read", S3, "PutObject", request=request)
    assert not fires("sensitive_object_read", S3, "GetObject", request=request, error="AccessDenied")


def test_object_reads_are_not_recon_but_refused_calls_and_listings_are():
    assert not fires("recon_call", S3, "GetObject", request={"bucketName": "b"})
    assert fires("recon_call", S3, "GetObject", request={"bucketName": "b"}, error="AccessDenied")
    assert fires("recon_call", IAM, "ListRoles")
    assert fires("recon_call", EC2, "DescribeInstances")
    assert fires("recon_call", IAM, "GetAccountAuthorizationDetails")
    assert not fires("recon_call", EC2, "RunInstances")
    assert not fires("recon_call", EC2, "DescribeInstances", error="ThrottlingException")


# ---------- D14 to D17, D20 ----------

SNAP = {"snapshotId": "snap-1", "attributeType": "CREATE_VOLUME_PERMISSION"}


@pytest.mark.parametrize(
    ("req", "expected"),
    [
        (SNAP | {"createVolumePermission": {"add": {"items": [{"group": "all"}]}}}, True),
        (SNAP | {"createVolumePermission": {"add": {"items": [{"userId": "444455556666"}]}}}, True),
        (SNAP | {"createVolumePermission": {"add": {"items": [{"userId": ACCOUNT}]}}}, False),
        (SNAP | {"createVolumePermission": {"remove": {"items": [{"group": "all"}]}}}, False),
        (SNAP | {"operationType": "add", "userIds": {"items": ["444455556666"]}}, True),
        (SNAP | {"operationType": "add", "userGroups": {"items": ["all"]}}, True),
        (SNAP | {"operationType": "remove", "userGroups": {"items": ["all"]}}, False),
        ({"snapshotId": "snap-1"}, False),
    ],
)
def test_ebs_snapshot_sharing(req, expected):
    assert fires("snapshot_shared_outside", EC2, "ModifySnapshotAttribute", request=req) is expected


def test_image_and_rds_sharing():
    assert fires(
        "snapshot_shared_outside",
        EC2,
        "ModifyImageAttribute",
        request={"launchPermission": {"add": {"items": [{"group": "all"}]}}},
    )
    assert fires(
        "snapshot_shared_outside",
        "rds.amazonaws.com",
        "ModifyDBSnapshotAttribute",
        request={"attributeName": "restore", "valuesToAdd": ["all"]},
    )
    assert fires(
        "snapshot_shared_outside",
        "rds.amazonaws.com",
        "ModifyDBSnapshotAttribute",
        request={"valuesToAdd": ["444455556666"]},
    )
    assert not fires(
        "snapshot_shared_outside",
        "rds.amazonaws.com",
        "ModifyDBSnapshotAttribute",
        request={"valuesToAdd": [ACCOUNT]},
    )


def test_disabling_or_deleting_a_kms_key():
    assert fires("kms_key_disabled_or_deleted", "kms.amazonaws.com", "DisableKey")
    assert fires("kms_key_disabled_or_deleted", "kms.amazonaws.com", "ScheduleKeyDeletion")
    assert not fires("kms_key_disabled_or_deleted", "kms.amazonaws.com", "EnableKey")


@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        ("CreateFunction20150331", "CreateFunction"),
        ("UpdateFunctionCode20150331v2", "UpdateFunctionCode"),
        ("UpdateFunctionConfiguration20141111", "UpdateFunctionConfiguration"),
        ("CreateFunctionUrlConfig", "CreateFunctionUrlConfig"),
        ("Invoke", "Invoke"),
    ],
)
def test_lambda_operation_names_lose_their_date_and_version(operation, expected):
    assert _lambda_operation(to_event(record("x", "lambda.amazonaws.com", operation))) == expected


def test_lambda_changes_that_touch_a_privileged_role_or_function():
    lam = "lambda.amazonaws.com"
    assert fires(
        "privileged_lambda_change",
        lam,
        "CreateFunction20150331",
        request={"functionName": "f", "role": PRIVILEGED_ROLE},
    )
    assert fires(
        "privileged_lambda_change",
        lam,
        "UpdateFunctionConfiguration20141111",
        request={"functionName": "f", "role": PRIVILEGED_ROLE},
    )
    assert not fires(
        "privileged_lambda_change",
        lam,
        "CreateFunction20150331",
        request={"functionName": "f", "role": LOW_ROLE},
    )
    assert fires(
        "privileged_lambda_change", lam, "UpdateFunctionCode20150331v2", request={"functionName": "admin-fn"}
    )
    assert fires(
        "privileged_lambda_change",
        lam,
        "UpdateFunctionCode20150331v2",
        request={"functionName": f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:admin-fn"},
    )
    assert not fires(
        "privileged_lambda_change", lam, "UpdateFunctionCode20150331v2", request={"functionName": "other-fn"}
    )
    assert not fires(
        "privileged_lambda_change",
        lam,
        "UpdateFunctionCode20150331v2",
        request={"functionName": "admin-fn-2"},
    )
    assert not fires(
        "privileged_lambda_change",
        lam,
        "CreateFunction20150331",
        request={"role": PRIVILEGED_ROLE},
        error="AccessDenied",
    )


def test_imds_options():
    assert fires(
        "imdsv1_allowed",
        EC2,
        "ModifyInstanceMetadataOptions",
        request={"instanceId": "i-1", "httpTokens": "optional"},
    )
    assert not fires(
        "imdsv1_allowed",
        EC2,
        "ModifyInstanceMetadataOptions",
        request={"instanceId": "i-1", "httpTokens": "required"},
    )
    assert not fires(
        "imdsv1_allowed",
        EC2,
        "ModifyInstanceMetadataOptions",
        request={"instanceId": "i-1", "httpTokens": "optional", "httpEndpoint": "disabled"},
    )
    assert not fires(
        "imdsv1_allowed",
        EC2,
        "ModifyInstanceMetadataOptions",
        request={"instanceId": "i-1", "httpPutResponseHopLimit": 2},
    )


def test_unauthenticated_entry_points():
    lam, api = "lambda.amazonaws.com", "apigateway.amazonaws.com"
    assert fires(
        "unauthenticated_entrypoint", lam, "CreateFunctionUrlConfig20150331v2", request={"authType": "NONE"}
    )
    assert fires(
        "unauthenticated_entrypoint", lam, "UpdateFunctionUrlConfig20150331v2", request={"authType": "none"}
    )
    assert not fires(
        "unauthenticated_entrypoint",
        lam,
        "CreateFunctionUrlConfig20150331v2",
        request={"authType": "AWS_IAM"},
    )
    assert fires("unauthenticated_entrypoint", api, "UpdateRoute", request={"authorizationType": "NONE"})
    assert not fires("unauthenticated_entrypoint", api, "UpdateRoute", request={"authorizationType": "JWT"})
    assert fires("unauthenticated_entrypoint", api, "DeleteAuthorizer", request={"apiId": "a"})
    assert not fires(
        "unauthenticated_entrypoint", api, "DeleteAuthorizer", request={"apiId": "a"}, error="AccessDenied"
    )


# ---------- shapes ----------


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_no_predicate_raises_on_an_event_with_nothing_in_it(name):
    for source in (EC2, IAM, S3, "lambda.amazonaws.com", "unknown.amazonaws.com"):
        for operation in (
            "Anything",
            "CreateFunction20150331",
            "PutBucketPolicy",
            "CreateAccessKey",
            "ConsoleLogin",
        ):
            event = to_event(record("empty", source, operation, request=None, response=None))
            assert resolve(name).fn(event, CONTEXT) in (True, False)


@pytest.mark.parametrize("name", sorted(REGISTRY))
def test_no_predicate_raises_on_a_request_of_the_wrong_type(name):
    for request in ({"policyDocument": 5, "ipPermissions": 3, "bucketPolicy": [1]}, {"x": None}, {}):
        for source, operation in (
            (EC2, "AuthorizeSecurityGroupIngress"),
            (IAM, "PutUserPolicy"),
            (S3, "PutBucketPolicy"),
        ):
            event = to_event(record("odd", source, operation, request=request, identity=user()))
            assert resolve(name).fn(event, CONTEXT) in (True, False)
