"""The ten remediations and their safeguards, on Moto (phase N6).

Each remediation is tried on a resource inside the lab scope and on one outside it. The second must change
nothing, leave no undo record and take no cooldown: the plane must never act on what it was not given.
"""

import json

import pytest
from moto import mock_aws

from pathtrace.respond import steps
from pathtrace.respond.remediations import (
    REMEDIATIONS,
    VerificationFailed,
    run_remediation,
    undo_run,
    verify_remediation,
)
from tests.fakes.fake_response_plane import REGION, Plane

LAB = [{"Key": "pathtrace:scope", "Value": "lab"}]
OTHER = [{"Key": "pathtrace:scope", "Value": "prod"}]


@pytest.fixture
def plane():
    with mock_aws():
        yield Plane.build()


def state(action, target, mode="auto"):
    return {
        "run": {
            "run_id": "run-test",
            "key": "PT-D00:e1",
            "action": action,
            "mode": mode,
            "rule_id": "PT-D03",
            "severity": "high",
            "resource": target["label"],
            "delivery": "regional",
            "t0": "2026-12-14T11:59:30.000Z",
            "t1": "2026-12-14T11:59:31.000Z",
            "t2": "2026-12-14T11:59:32.000Z",
            "t3": None,
            "t4": None,
            "detail": "",
        },
        "target": target,
        "decision": {"route": "remediate" if mode == "auto" else "approve", "reason": ""},
    }


def run(plane, action, target):
    return run_remediation(state(action, target), plane.aws, plane.rt.store)


def assert_untouched(plane, result, target):
    assert result["remedy"]["changed"] is False and result["remedy"]["skipped"]
    assert plane.rt.store.get_undo("run-test") is None
    assert plane.rt.store.in_cooldown(result["run"]["action"], target["label"]) is False


# ---------- security group ----------


def make_group(plane, tags=LAB, port=22, cidr="0.0.0.0/0", name=None):
    ec2 = plane.aws.client("ec2")
    group = ec2.create_security_group(
        GroupName=name or f"web-{port}-{len(tags)}",
        Description="t",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}] if tags else [],
    )["GroupId"]
    reply = ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": cidr, "Description": "ssh"}],
            }
        ],
    )
    return group, [r["SecurityGroupRuleId"] for r in reply["SecurityGroupRules"]]


def sg_target(group, rule_ids, port=22, cidr="0.0.0.0/0"):
    return {
        "label": group,
        "group_id": group,
        "rule_ids": rule_ids,
        "rules": [{"cidr": cidr, "protocol": "tcp", "from": port, "to": port}],
    }


def live_rules(plane, group):
    reply = plane.aws.client("ec2").describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [group]}]
    )
    return [r for r in reply["SecurityGroupRules"] if not r["IsEgress"]]


def test_the_rule_that_was_added_is_revoked_and_the_check_sees_it_gone(plane):
    group, ids = make_group(plane)
    target = sg_target(group, ids)
    result = run(plane, "revoke_sg_rule", target)
    assert result["remedy"]["changed"] is True and result["remedy"]["after"] == {"revoked": ids}
    assert result["run"]["t3"] is not None and live_rules(plane, group) == []
    assert verify_remediation(result, plane.aws)["run"]["t4"] is not None


def test_only_the_named_rule_is_revoked_not_the_others_in_the_group(plane):
    group, ids = make_group(plane)
    plane.aws.client("ec2").authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    run(plane, "revoke_sg_rule", sg_target(group, ids))
    assert [r["FromPort"] for r in live_rules(plane, group)] == [443]


def test_without_rule_ids_the_rule_is_found_by_its_shape(plane):
    group, _ = make_group(plane)
    result = run(plane, "revoke_sg_rule", sg_target(group, []))
    assert result["remedy"]["changed"] is True and live_rules(plane, group) == []


def test_a_rule_that_is_no_longer_open_to_the_world_is_left_alone(plane):
    group, ids = make_group(plane, cidr="10.0.0.0/8")  # someone already narrowed it
    result = run(plane, "revoke_sg_rule", sg_target(group, ids, cidr="0.0.0.0/0"))
    assert result["remedy"]["skipped"] == "the rule is already gone"
    assert len(live_rules(plane, group)) == 1


def test_a_group_outside_the_lab_scope_is_never_touched(plane):
    group, ids = make_group(plane, tags=OTHER)
    target = sg_target(group, ids)
    result = run(plane, "revoke_sg_rule", target)
    assert "out of scope" in result["remedy"]["skipped"]
    assert len(live_rules(plane, group)) == 1
    assert_untouched(plane, result, target)


def test_a_group_with_no_tag_is_out_of_scope(plane):
    group, ids = make_group(plane, tags=[])
    assert "out of scope" in run(plane, "revoke_sg_rule", sg_target(group, ids))["remedy"]["skipped"]


def test_undo_puts_the_rule_back_and_the_record_was_written_first(plane):
    group, ids = make_group(plane)
    target = sg_target(group, ids)
    result = run(plane, "revoke_sg_rule", target)
    record = plane.rt.store.get_undo("run-test")
    assert record["patch_id"] == "run-test" and record["steps"][0]["op"] == "sg.revoke_ingress"
    assert undo_run(record, plane.aws) == ["sg.revoke_ingress"]
    back = live_rules(plane, group)
    assert [(r["FromPort"], r["CidrIpv4"], r["Description"]) for r in back] == [(22, "0.0.0.0/0", "ssh")]
    assert result["remedy"]["before"]["rules"][0]["id"] == ids[0]


def test_verification_fails_when_the_rule_is_still_there(plane):
    group, ids = make_group(plane)
    result = run(plane, "revoke_sg_rule", sg_target(group, ids))
    plane.aws.client("ec2").authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    # the same shape again has a new id, so point the check at the live id to model a revoke that did nothing
    result["remedy"]["after"] = {"revoked": [live_rules(plane, group)[0]["SecurityGroupRuleId"]]}
    with pytest.raises(VerificationFailed, match="still present"):
        verify_remediation(result, plane.aws)


def test_a_run_that_changed_nothing_has_no_t4(plane):
    group, ids = make_group(plane, tags=OTHER)
    result = verify_remediation(run(plane, "revoke_sg_rule", sg_target(group, ids)), plane.aws)
    assert result["run"]["t4"] is None


# ---------- the safeguards around every change ----------


def test_the_undo_record_exists_before_the_change_is_made(plane, monkeypatch):
    group, ids = make_group(plane)
    seen = {}

    def boom(target, before, aws):
        seen["undo"] = plane.rt.store.get_undo("run-test")
        raise RuntimeError("the API call failed")

    monkeypatch.setattr(REMEDIATIONS["revoke_sg_rule"], "apply", boom)
    with pytest.raises(RuntimeError):
        run(plane, "revoke_sg_rule", sg_target(group, ids))
    assert seen["undo"] is not None  # written before apply ran
    assert len(live_rules(plane, group)) == 1  # and nothing changed


def test_the_same_resource_is_changed_once_per_cooldown(plane):
    group, ids = make_group(plane)
    target = sg_target(group, ids)
    first = run(plane, "revoke_sg_rule", target)
    plane.aws.client("ec2").authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    second = run(plane, "revoke_sg_rule", sg_target(group, []))
    assert first["remedy"]["changed"] is True
    assert "cooldown" in second["remedy"]["skipped"] and len(live_rules(plane, group)) == 1
    plane.clock.advance(601)
    assert run(plane, "revoke_sg_rule", sg_target(group, []))["remedy"]["changed"] is True


def test_at_most_the_cap_of_automatic_changes_per_hour(plane):
    plane.aws.settings = type(plane.aws.settings)(**{**plane.aws.settings.__dict__, "action_cap": 2})
    results = []
    for n in range(3):
        group, ids = make_group(plane, name=f"web-{n}")
        results.append(run(plane, "revoke_sg_rule", sg_target(group, ids)))
    assert [r["remedy"]["changed"] for r in results] == [True, True, False]
    assert "action cap" in results[2]["remedy"]["skipped"]
    plane.clock.advance(3600)
    group, ids = make_group(plane, name="web-later")
    assert run(plane, "revoke_sg_rule", sg_target(group, ids))["remedy"]["changed"] is True


def test_a_resource_that_does_not_exist_is_skipped_not_a_failure(plane):
    result = run(plane, "revoke_sg_rule", sg_target("sg-0123456789abcdef0", []))
    assert "not found" in result["remedy"]["skipped"]


def test_the_step_refuses_an_action_that_is_not_this_functions(plane):
    group, ids = make_group(plane)
    with pytest.raises(ValueError, match="only does start_logging"):
        steps.remediate(state("revoke_sg_rule", sg_target(group, ids)), plane.rt, "start_logging")


def test_the_step_refuses_a_run_that_decide_did_not_send(plane):
    group, ids = make_group(plane)
    bad = state("revoke_sg_rule", sg_target(group, ids))
    bad["decision"]["route"] = "record"
    with pytest.raises(ValueError, match="Decide did not send"):
        steps.remediate(bad, plane.rt, "revoke_sg_rule")


def test_the_step_refuses_an_approval_run_without_an_approval(plane):
    group, ids = make_group(plane)
    pending = state("revoke_sg_rule", sg_target(group, ids), mode="human")
    with pytest.raises(ValueError, match="needs a person's approval"):
        steps.remediate(pending, plane.rt, "revoke_sg_rule")
    pending["approval"] = {"approved": True, "by": "a@example.com"}
    plane.aws.client("ssm").put_parameter(Name="/pathtrace/response/enabled", Value="true", Type="String")
    assert steps.remediate(pending, plane.rt, "revoke_sg_rule")["remedy"]["changed"] is True


def test_the_kill_switch_is_read_again_just_before_the_change(plane):
    group, ids = make_group(plane)
    ssm = plane.aws.client("ssm")
    ssm.put_parameter(Name="/pathtrace/response/enabled", Value="true", Type="String")
    ssm.put_parameter(Name="/pathtrace/response/enabled", Value="false", Type="String", Overwrite=True)
    result = steps.remediate(state("revoke_sg_rule", sg_target(group, ids)), plane.rt, "revoke_sg_rule")
    assert result["remedy"]["changed"] is False and "kill switch" in result["remedy"]["skipped"]
    assert len(live_rules(plane, group)) == 1 and plane.rt.store.get_undo("run-test") is None


# ---------- ec2: snapshot and instance ----------


def make_snapshot(plane, tags=LAB, public=True):
    ec2 = plane.aws.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1)["VolumeId"]
    snapshot = ec2.create_snapshot(
        VolumeId=volume, TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}] if tags else []
    )["SnapshotId"]
    if public:
        ec2.modify_snapshot_attribute(
            SnapshotId=snapshot, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
        )
    return snapshot


def snapshot_grants(plane, snapshot):
    reply = plane.aws.client("ec2").describe_snapshot_attribute(
        SnapshotId=snapshot, Attribute="createVolumePermission"
    )
    return reply["CreateVolumePermissions"]


def test_a_public_snapshot_is_unshared_and_undo_shares_it_again(plane):
    snapshot = make_snapshot(plane)
    target = {"label": snapshot, "snapshot_id": snapshot, "user_ids": []}
    result = run(plane, "unshare_snapshot", target)
    assert result["remedy"]["changed"] is True and snapshot_grants(plane, snapshot) == []
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert snapshot_grants(plane, snapshot) == [{"Group": "all"}]


def test_a_snapshot_that_is_not_shared_is_left_alone(plane):
    snapshot = make_snapshot(plane, public=False)
    result = run(plane, "unshare_snapshot", {"label": snapshot, "snapshot_id": snapshot, "user_ids": []})
    assert result["remedy"]["skipped"] == "the snapshot is not shared any more"


def test_a_snapshot_outside_the_lab_is_not_touched(plane):
    snapshot = make_snapshot(plane, tags=OTHER)
    target = {"label": snapshot, "snapshot_id": snapshot, "user_ids": []}
    result = run(plane, "unshare_snapshot", target)
    assert "out of scope" in result["remedy"]["skipped"] and snapshot_grants(plane, snapshot) == [
        {"Group": "all"}
    ]
    assert_untouched(plane, result, target)


def make_instance(plane, tags=LAB, tokens="optional"):
    ec2 = plane.aws.client("ec2")
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    made = ec2.run_instances(
        ImageId=ami,
        MinCount=1,
        MaxCount=1,
        MetadataOptions={"HttpTokens": tokens},
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags}] if tags else [],
    )
    return made["Instances"][0]["InstanceId"]


def tokens_of(plane, instance):
    reply = plane.aws.client("ec2").describe_instances(InstanceIds=[instance])
    return reply["Reservations"][0]["Instances"][0]["MetadataOptions"]["HttpTokens"]


def test_imdsv2_is_required_and_undo_restores_the_old_setting(plane):
    instance = make_instance(plane)
    target = {"label": instance, "instance_id": instance}
    result = run(plane, "enforce_imdsv2", target)
    assert result["remedy"]["changed"] is True and tokens_of(plane, instance) == "required"
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert tokens_of(plane, instance) == "optional"


def test_an_instance_that_already_requires_imdsv2_is_left_alone(plane):
    instance = make_instance(plane, tokens="required")
    result = run(plane, "enforce_imdsv2", {"label": instance, "instance_id": instance})
    assert result["remedy"]["skipped"] == "the instance already requires IMDSv2"


def test_an_instance_outside_the_lab_is_not_touched(plane):
    instance = make_instance(plane, tags=OTHER)
    target = {"label": instance, "instance_id": instance}
    result = run(plane, "enforce_imdsv2", target)
    assert "out of scope" in result["remedy"]["skipped"] and tokens_of(plane, instance) == "optional"
    assert_untouched(plane, result, target)


# ---------- s3, kms, cloudtrail, config ----------


def make_bucket(plane, name, tags=LAB, block=None):
    s3 = plane.aws.client("s3")
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
    if tags:
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": tags})
    if block is not None:
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=block)


ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def test_public_access_block_is_switched_fully_on_and_undo_restores_the_weaker_setting(plane):
    weak = {**ALL_ON, "RestrictPublicBuckets": False}
    make_bucket(plane, "pt-customer-data", block=weak)
    result = run(
        plane, "reenable_public_access_block", {"label": "pt-customer-data", "bucket": "pt-customer-data"}
    )
    s3 = plane.aws.client("s3")
    assert result["remedy"]["changed"] is True
    assert s3.get_public_access_block(Bucket="pt-customer-data")["PublicAccessBlockConfiguration"] == ALL_ON
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert s3.get_public_access_block(Bucket="pt-customer-data")["PublicAccessBlockConfiguration"] == weak


def test_a_bucket_with_no_block_at_all_gets_one_and_undo_removes_it(plane):
    make_bucket(plane, "pt-public-assets")
    target = {"label": "pt-public-assets", "bucket": "pt-public-assets"}
    run(plane, "reenable_public_access_block", target)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    with pytest.raises(Exception, match="NoSuchPublicAccessBlockConfiguration"):
        plane.aws.client("s3").get_public_access_block(Bucket="pt-public-assets")


def test_a_bucket_that_is_fully_blocked_is_left_alone(plane):
    make_bucket(plane, "pt-ok", block=ALL_ON)
    result = run(plane, "reenable_public_access_block", {"label": "pt-ok", "bucket": "pt-ok"})
    assert "already on" in result["remedy"]["skipped"]


def test_a_bucket_outside_the_lab_or_untagged_is_not_touched(plane):
    make_bucket(plane, "someone-elses", tags=OTHER)
    make_bucket(plane, "untagged", tags=[])
    for name in ("someone-elses", "untagged"):
        target = {"label": name, "bucket": name}
        result = run(plane, "reenable_public_access_block", target)
        assert "out of scope" in result["remedy"]["skipped"]
        assert_untouched(plane, result, target)


def make_key(plane, tags=LAB):
    kms = plane.aws.client("kms")
    return kms.create_key(Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in tags])["KeyMetadata"][
        "KeyId"
    ]


def key_state(plane, key):
    return plane.aws.client("kms").describe_key(KeyId=key)["KeyMetadata"]["KeyState"]


def test_a_key_scheduled_for_deletion_is_restored_and_undo_schedules_it_again(plane):
    key = make_key(plane)
    plane.aws.client("kms").schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
    target = {"label": key, "key_id": key, "pending_days": 7}
    result = run(plane, "cancel_key_deletion", target)
    assert result["remedy"]["changed"] is True and key_state(plane, key) == "Enabled"
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert key_state(plane, key) == "PendingDeletion"


def test_a_disabled_key_is_enabled_and_an_enabled_key_is_left_alone(plane):
    key = make_key(plane)
    kms = plane.aws.client("kms")
    target = {"label": key, "key_id": key, "pending_days": 7}
    assert run(plane, "cancel_key_deletion", target)["remedy"]["skipped"] == "the key is already enabled"
    kms.disable_key(KeyId=key)
    assert run(plane, "cancel_key_deletion", target)["remedy"]["changed"] is True
    assert key_state(plane, key) == "Enabled"


def test_a_key_outside_the_lab_is_not_touched(plane):
    key = make_key(plane, tags=OTHER)
    plane.aws.client("kms").disable_key(KeyId=key)
    target = {"label": key, "key_id": key, "pending_days": 7}
    result = run(plane, "cancel_key_deletion", target)
    assert "out of scope" in result["remedy"]["skipped"] and key_state(plane, key) == "Disabled"
    assert_untouched(plane, result, target)


def make_trail(plane, name="pt-evidence-trail", tags=None):
    plane.aws.client("s3").create_bucket(
        Bucket=f"{name}-bucket", CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    ct = plane.aws.client("cloudtrail")
    arn = ct.create_trail(Name=name, S3BucketName=f"{name}-bucket")["TrailARN"]
    ct.add_tags(ResourceId=arn, TagsList=tags or [{"Key": "pathtrace:scope", "Value": "telemetry"}])
    return name


def test_a_stopped_trail_is_started_and_the_telemetry_scope_is_allowed_for_logging(plane):
    plane.aws.settings = type(plane.aws.settings)(
        **{**plane.aws.settings.__dict__, "scopes": ("lab", "telemetry")}
    )
    name = make_trail(plane)
    target = {"label": name, "trail": name}
    result = run(plane, "start_logging", target)
    ct = plane.aws.client("cloudtrail")
    assert result["remedy"]["changed"] is True and ct.get_trail_status(Name=name)["IsLogging"] is True
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert ct.get_trail_status(Name=name)["IsLogging"] is False


def test_the_telemetry_trail_is_out_of_scope_where_only_lab_is_allowed(plane):
    name = make_trail(plane)
    target = {"label": name, "trail": name}
    result = run(plane, "start_logging", target)
    assert "out of scope" in result["remedy"]["skipped"]
    assert_untouched(plane, result, target)


def test_a_trail_that_is_already_logging_is_left_alone(plane):
    plane.aws.settings = type(plane.aws.settings)(
        **{**plane.aws.settings.__dict__, "scopes": ("lab", "telemetry")}
    )
    name = make_trail(plane)
    plane.aws.client("cloudtrail").start_logging(Name=name)
    assert (
        run(plane, "start_logging", {"label": name, "trail": name})["remedy"]["skipped"]
        == "the trail is already logging"
    )


def make_recorder(plane, name="pt-recorder", recording=False):
    config = plane.aws.client("config")
    plane.aws.client("s3").create_bucket(
        Bucket="pt-config", CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    config.put_configuration_recorder(
        ConfigurationRecorder={"name": name, "roleARN": "arn:aws:iam::123456789012:role/config"}
    )
    config.put_delivery_channel(DeliveryChannel={"name": "pt-channel", "s3BucketName": "pt-config"})
    if recording:
        config.start_configuration_recorder(ConfigurationRecorderName=name)
    return name


def recording(plane, name):
    status = plane.aws.client("config").describe_configuration_recorder_status(
        ConfigurationRecorderNames=[name]
    )
    return status["ConfigurationRecordersStatus"][0]["recording"]


def test_a_stopped_recorder_is_started_and_undo_stops_it(plane):
    name = make_recorder(plane)
    result = run(plane, "start_config_recorder", {"label": name, "recorder": name})
    assert result["remedy"]["changed"] is True and recording(plane, name) is True
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert recording(plane, name) is False


def test_a_recorder_whose_name_does_not_start_with_the_prefix_is_not_touched(plane):
    name = make_recorder(plane, name="other-recorder")
    target = {"label": name, "recorder": name}
    result = run(plane, "start_config_recorder", target)
    assert "out of scope" in result["remedy"]["skipped"] and recording(plane, name) is False
    assert_untouched(plane, result, target)


# ---------- iam ----------


def make_user(plane, name, path="/pathtrace/"):
    iam = plane.aws.client("iam")
    iam.create_user(UserName=name, Path=path)
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


def key_status(plane, user, key_id):
    keys = plane.aws.client("iam").list_access_keys(UserName=user)["AccessKeyMetadata"]
    return next(k["Status"] for k in keys if k["AccessKeyId"] == key_id)


def test_the_new_access_key_is_made_inactive_and_undo_activates_it(plane):
    key_id = make_user(plane, "victim")
    target = {"label": f"victim/{key_id}", "user": "victim", "access_key_id": key_id}
    result = run(plane, "disable_access_key", target)
    assert result["remedy"]["changed"] is True and key_status(plane, "victim", key_id) == "Inactive"
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert key_status(plane, "victim", key_id) == "Active"


def test_a_key_of_a_user_outside_the_lab_path_is_not_touched(plane):
    key_id = make_user(plane, "outsider", path="/")
    target = {"label": f"outsider/{key_id}", "user": "outsider", "access_key_id": key_id}
    result = run(plane, "disable_access_key", target)
    assert "out of scope" in result["remedy"]["skipped"] and key_status(plane, "outsider", key_id) == "Active"
    assert_untouched(plane, result, target)


def test_a_key_that_does_not_exist_or_is_already_inactive_is_left_alone(plane):
    key_id = make_user(plane, "victim")
    base = {"label": "x", "user": "victim"}
    assert (
        "does not exist"
        in run(plane, "disable_access_key", {**base, "access_key_id": "AKIAZZZZZZZZZZZZZZZZ"})["remedy"][
            "skipped"
        ]
    )
    plane.aws.client("iam").update_access_key(UserName="victim", AccessKeyId=key_id, Status="Inactive")
    assert (
        "already inactive"
        in run(plane, "disable_access_key", {**base, "access_key_id": key_id})["remedy"]["skipped"]
    )


# Moto does not carry the AWS managed policies, so a customer policy with the same name stands in.
ADMIN = "arn:aws:iam::123456789012:policy/AdministratorAccess"
ADMIN_DOCUMENT = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
)


def make_admin_policy(plane):
    plane.aws.client("iam").create_policy(PolicyName="AdministratorAccess", PolicyDocument=ADMIN_DOCUMENT)


@pytest.mark.parametrize("kind", ["user", "role"])
def test_the_admin_policy_is_detached_and_undo_attaches_it_again(plane, kind):
    make_admin_policy(plane)
    iam = plane.aws.client("iam")
    if kind == "user":
        iam.create_user(UserName="dev", Path="/pathtrace/")
        iam.attach_user_policy(UserName="dev", PolicyArn=ADMIN)
    else:
        trust = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        )
        iam.create_role(RoleName="dev", Path="/pathtrace/", AssumeRolePolicyDocument=trust)
        iam.attach_role_policy(RoleName="dev", PolicyArn=ADMIN)
    target = {"label": f"{kind}/dev", "kind": kind, "name": "dev", "policy_arn": ADMIN}
    result = run(plane, "detach_admin_policy", target)
    listing = getattr(iam, f"list_attached_{kind}_policies")
    arg = {f"{kind.title()}Name": "dev"}
    assert result["remedy"]["changed"] is True and listing(**arg)["AttachedPolicies"] == []
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert [p["PolicyArn"] for p in listing(**arg)["AttachedPolicies"]] == [ADMIN]


def test_an_admin_policy_on_a_principal_outside_the_lab_path_is_not_detached(plane):
    make_admin_policy(plane)
    iam = plane.aws.client("iam")
    iam.create_user(UserName="outsider", Path="/")
    iam.attach_user_policy(UserName="outsider", PolicyArn=ADMIN)
    target = {"label": "user/outsider", "kind": "user", "name": "outsider", "policy_arn": ADMIN}
    result = run(plane, "detach_admin_policy", target)
    assert "out of scope" in result["remedy"]["skipped"]
    assert len(iam.list_attached_user_policies(UserName="outsider")["AttachedPolicies"]) == 1
    assert_untouched(plane, result, target)


TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)


def test_revoking_sessions_adds_a_deny_before_now_and_undo_removes_it(plane):
    iam = plane.aws.client("iam")
    iam.create_role(RoleName="web-role", Path="/pathtrace/", AssumeRolePolicyDocument=TRUST)
    target = {
        "label": "web-role",
        "role": "web-role",
        "role_arn": "arn:aws:iam::111122223333:role/pathtrace/web-role",
    }
    result = run(plane, "revoke_sessions", target)
    document = iam.get_role_policy(RoleName="web-role", PolicyName="pt-revoke-sessions")["PolicyDocument"]
    statement = document["Statement"][0]
    assert statement["Effect"] == "Deny" and statement["Action"] == "*"
    assert statement["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-12-14T12:00:00Z"
    verify_remediation(result, plane.aws)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    assert iam.list_role_policies(RoleName="web-role")["PolicyNames"] == []


def test_revoking_again_later_moves_the_cutoff_and_undo_restores_the_earlier_one(plane):
    iam = plane.aws.client("iam")
    iam.create_role(RoleName="web-role", Path="/pathtrace/", AssumeRolePolicyDocument=TRUST)
    target = {"label": "web-role", "role": "web-role", "role_arn": "x"}
    run(plane, "revoke_sessions", target)
    plane.clock.advance(3600)
    run(plane, "revoke_sessions", target)
    undo_run(plane.rt.store.get_undo("run-test"), plane.aws)
    document = iam.get_role_policy(RoleName="web-role", PolicyName="pt-revoke-sessions")["PolicyDocument"]
    assert (
        document["Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-12-14T12:00:00Z"
    )


def test_a_role_outside_the_lab_path_keeps_its_sessions(plane):
    iam = plane.aws.client("iam")
    iam.create_role(RoleName="prod-role", Path="/", AssumeRolePolicyDocument=TRUST)
    target = {"label": "prod-role", "role": "prod-role", "role_arn": "x"}
    result = run(plane, "revoke_sessions", target)
    assert "out of scope" in result["remedy"]["skipped"]
    assert iam.list_role_policies(RoleName="prod-role")["PolicyNames"] == []
    assert_untouched(plane, result, target)


# ---------- the registry ----------


def test_every_action_has_a_remediation_and_an_undo():
    from pathtrace.respond.actions import ACTIONS

    assert set(REMEDIATIONS) == set(ACTIONS)
    for remediation in REMEDIATIONS.values():
        assert callable(remediation.before) and callable(remediation.apply)
        assert callable(remediation.verify) and callable(remediation.undo)
