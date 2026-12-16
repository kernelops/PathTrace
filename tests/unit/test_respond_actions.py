"""Which part of an event each action acts on, and what it refuses (phase N6)."""

import pytest

from pathtrace.respond.actions import ACTIONS, MANUAL, TargetError, extract_target
from pathtrace.respond.decision import decide
from pathtrace.schemas import Actor
from tests.unit.respond_events import ACCOUNT, REGION, event, open_ssh

SG = "sg-0a1b2c3d4e5f60718"
RULE = "sgr-0123456789abcdef0"


def target(action, ev):
    return extract_target(action, ev, REGION)


# ---------- the tables agree with the rules ----------


def test_every_action_a_rule_names_is_either_remediated_or_manual():
    from pathtrace.detect.runtime import load_compiled

    compiled = load_compiled("infra/response/detections.json")
    named = {meta["response"]["action"] for meta in compiled["rules"].values()}
    assert named <= set(ACTIONS) | set(MANUAL), sorted(named - set(ACTIONS) - set(MANUAL))
    assert not set(ACTIONS) & set(MANUAL)


def test_the_ten_automatic_actions_are_exactly_the_ones_with_a_remediation():
    assert len(ACTIONS) == 10
    assert {s.function for s in ACTIONS.values()} == {
        "RemediateSgFn",
        "RemediateLoggingFn",
        "RemediateS3Fn",
        "RemediateAccessKeyFn",
        "RemediateAdminPolicyFn",
        "RemediateSessionsFn",
        "RemediateSnapshotFn",
        "RemediateKmsFn",
        "RemediateImdsFn",
        "RemediateConfigFn",
    }


# ---------- security group ----------


def test_a_security_group_target_names_the_group_the_rule_ids_and_the_rule():
    found = target("revoke_sg_rule", open_ssh(SG, RULE))
    assert found["group_id"] == SG and found["label"] == SG
    assert found["rule_ids"] == [RULE]
    assert found["rules"] == [{"cidr": "0.0.0.0/0", "protocol": "tcp", "from": 22, "to": 22}]


def test_without_a_rule_id_in_the_response_the_target_still_names_the_rule_shape():
    found = target("revoke_sg_rule", open_ssh(SG))
    assert found["rule_ids"] == [] and found["rules"][0]["cidr"] == "0.0.0.0/0"


def test_a_modify_request_gives_the_group_and_rule_id_from_the_request():
    ev = event(
        "ec2.amazonaws.com",
        "ModifySecurityGroupRules",
        {
            "ModifySecurityGroupRulesRequest": {
                "GroupId": SG,
                "SecurityGroupRule": {
                    "items": [
                        {
                            "SecurityGroupRuleId": RULE,
                            "SecurityGroupRule": {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "CidrIpv4": "0.0.0.0/0",
                            },
                        }
                    ]
                },
            }
        },
    )
    found = target("revoke_sg_rule", ev)
    assert found["group_id"] == SG and found["rule_ids"] == [RULE]


def test_a_rule_that_does_not_open_an_admin_port_to_the_world_is_not_a_target():
    ev = event(
        "ec2.amazonaws.com",
        "AuthorizeSecurityGroupIngress",
        {
            "groupId": SG,
            "ipPermissions": {
                "items": [
                    {
                        "ipProtocol": "tcp",
                        "fromPort": 443,
                        "toPort": 443,
                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                    }
                ]
            },
        },
    )
    with pytest.raises(TargetError, match="admin port"):
        target("revoke_sg_rule", ev)


@pytest.mark.parametrize(
    "group_id", ["sg-1", "sg-../../x", "sg-0a1b2c3d4e5f60718; rm -rf /", "", "SG-0a1b2c3d4e5f60718", None]
)
def test_a_hostile_group_id_is_refused(group_id):
    ev = open_ssh(SG).model_copy(update={"request": {**open_ssh(SG).request, "groupId": group_id}})
    with pytest.raises(TargetError):
        target("revoke_sg_rule", ev)


def test_a_hostile_rule_id_is_refused():
    with pytest.raises(TargetError, match="rule id"):
        target("revoke_sg_rule", open_ssh(SG, "sgr-xyz; drop"))


def test_an_event_from_another_region_is_refused():
    with pytest.raises(TargetError, match="us-east-1"):
        target("revoke_sg_rule", open_ssh(SG).model_copy(update={"region": "us-east-1"}))


def test_an_event_without_a_region_is_accepted_because_a_saved_event_may_lack_one():
    assert target("revoke_sg_rule", open_ssh(SG).model_copy(update={"region": None}))["group_id"] == SG


def test_the_wrong_operation_for_an_action_is_refused():
    with pytest.raises(TargetError, match="not one this action can undo"):
        target("revoke_sg_rule", event("ec2.amazonaws.com", "DeleteSecurityGroup", {"groupId": SG}))


# ---------- the other nine ----------


def test_stop_logging_targets_the_trail_but_delete_trail_has_nothing_to_start():
    stop = event("cloudtrail.amazonaws.com", "StopLogging", {"name": "pt-evidence-trail"})
    assert target("start_logging", stop) == {"label": "pt-evidence-trail", "trail": "pt-evidence-trail"}
    arn = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/pt-evidence-trail"
    assert (
        target("start_logging", event("cloudtrail.amazonaws.com", "StopLogging", {"name": arn}))["label"]
        == "pt-evidence-trail"
    )
    for operation in ("DeleteTrail", "UpdateTrail", "PutEventSelectors"):
        with pytest.raises(TargetError):
            target(
                "start_logging", event("cloudtrail.amazonaws.com", operation, {"name": "pt-evidence-trail"})
            )


def test_a_public_access_block_target_is_the_bucket():
    ev = event("s3.amazonaws.com", "PutBucketPublicAccessBlock", {"bucketName": "pt-customer-data-x1"})
    assert target("reenable_public_access_block", ev)["bucket"] == "pt-customer-data-x1"
    with pytest.raises(TargetError):
        target(
            "reenable_public_access_block",
            event("s3.amazonaws.com", "PutBucketAcl", {"bucketName": "Bad_Name"}),
        )


def test_an_access_key_target_comes_from_the_response_and_createuser_has_none():
    ev = event(
        "iam.amazonaws.com",
        "CreateAccessKey",
        {"userName": "victim"},
        {"accessKey": {"userName": "victim", "accessKeyId": "AKIAABCDEFGHIJKLMNOP", "status": "Active"}},
    )
    found = target("disable_access_key", ev)
    assert found == {
        "label": "victim/AKIAABCDEFGHIJKLMNOP",
        "user": "victim",
        "access_key_id": "AKIAABCDEFGHIJKLMNOP",
    }
    with pytest.raises(TargetError):
        target("disable_access_key", event("iam.amazonaws.com", "CreateAccessKey", {"userName": "victim"}))
    with pytest.raises(TargetError):
        target("disable_access_key", event("iam.amazonaws.com", "CreateUser", {"userName": "victim"}))


@pytest.mark.parametrize(
    ("operation", "field", "kind"),
    [
        ("AttachRolePolicy", "roleName", "role"),
        ("AttachUserPolicy", "userName", "user"),
        ("AttachGroupPolicy", "groupName", "group"),
    ],
)
def test_an_admin_policy_target_names_the_principal_and_the_policy(operation, field, kind):
    arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    found = target(
        "detach_admin_policy", event("iam.amazonaws.com", operation, {field: "web-role", "policyArn": arn})
    )
    assert found == {"label": f"{kind}/web-role", "kind": kind, "name": "web-role", "policy_arn": arn}


def test_only_an_administrator_policy_is_detached():
    ev = event(
        "iam.amazonaws.com",
        "AttachRolePolicy",
        {"roleName": "web-role", "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"},
    )
    with pytest.raises(TargetError, match="administrator"):
        target("detach_admin_policy", ev)


def test_revoke_sessions_targets_the_role_behind_the_session():
    actor = Actor(
        type="AssumedRole",
        arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/web-role/i-0abc123def4567890",
        session_issuer=f"arn:aws:iam::{ACCOUNT}:role/pathtrace/web-role",
    )
    found = target("revoke_sessions", event("s3.amazonaws.com", "ListBuckets", actor=actor))
    assert found["role"] == "web-role" and found["role_arn"].endswith("role/pathtrace/web-role")
    with pytest.raises(TargetError, match="not a role session"):
        target("revoke_sessions", event("s3.amazonaws.com", "ListBuckets"))


def test_a_snapshot_target_lists_the_accounts_the_event_added():
    ev = event(
        "ec2.amazonaws.com",
        "ModifySnapshotAttribute",
        {
            "snapshotId": "snap-0123456789abcdef0",
            "createVolumePermission": {"add": {"items": [{"group": "all"}, {"userId": "999988887777"}]}},
        },
    )
    assert target("unshare_snapshot", ev) == {
        "label": "snap-0123456789abcdef0",
        "snapshot_id": "snap-0123456789abcdef0",
        "user_ids": ["999988887777"],
    }
    with pytest.raises(TargetError):
        target("unshare_snapshot", event("ec2.amazonaws.com", "ModifyImageAttribute", {"imageId": "ami-1"}))


def test_a_kms_target_takes_the_key_id_from_an_arn_and_keeps_the_deletion_window():
    key = "1234abcd-12ab-34cd-56ef-1234567890ab"
    ev = event(
        "kms.amazonaws.com",
        "ScheduleKeyDeletion",
        {"keyId": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key}", "pendingWindowInDays": 14},
    )
    assert target("cancel_key_deletion", ev) == {"label": key, "key_id": key, "pending_days": 14}
    with pytest.raises(TargetError):
        target("cancel_key_deletion", event("kms.amazonaws.com", "DisableKey", {"keyId": "alias/prod"}))


def test_the_instance_and_recorder_targets():
    ev = event("ec2.amazonaws.com", "ModifyInstanceMetadataOptions", {"instanceId": "i-0abc123def4567890"})
    assert target("enforce_imdsv2", ev)["instance_id"] == "i-0abc123def4567890"
    stop = event(
        "config.amazonaws.com", "StopConfigurationRecorder", {"configurationRecorderName": "pt-recorder"}
    )
    assert target("start_config_recorder", stop)["recorder"] == "pt-recorder"
    with pytest.raises(TargetError):
        target(
            "start_config_recorder",
            event(
                "config.amazonaws.com",
                "DeleteConfigurationRecorder",
                {"configurationRecorderName": "pt-recorder"},
            ),
        )


def test_an_action_with_no_remediation_has_no_target():
    with pytest.raises(TargetError, match="no remediation"):
        target("review_secret_read", open_ssh(SG))


# ---------- the decision ----------


def route(**kw):
    base = {
        "mode": "auto",
        "action": "revoke_sg_rule",
        "severity": "high",
        "auto_min": "medium",
        "target_error": None,
        "in_cooldown": False,
    }
    return decide(**(base | kw)).route


def test_an_automatic_rule_at_or_above_the_minimum_severity_acts():
    assert route() == "remediate"
    assert route(severity="medium") == "remediate"
    assert route(severity="critical") == "remediate"


def test_an_automatic_rule_below_the_minimum_severity_is_only_recorded():
    assert route(severity="low") == "record"
    assert route(severity="medium", auto_min="high") == "record"


def test_a_human_rule_asks_whatever_the_severity():
    assert route(mode="human", action="disable_access_key", severity="low") == "approve"


@pytest.mark.parametrize("mode", ["auto", "human"])
def test_a_cooldown_or_a_bad_target_or_a_manual_action_means_record_only(mode):
    assert route(mode=mode, in_cooldown=True) == "record"
    assert route(mode=mode, target_error="the event has no valid security group id") == "record"
    assert route(mode=mode, action="review_secret_read") == "record"
    assert route(mode=mode, action="something_new") == "record"


def test_a_notify_rule_never_acts_even_with_a_remediable_action():
    assert route(mode="notify") == "record"
