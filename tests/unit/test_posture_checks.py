# The "passwords" in this file are fake test data.
# ruff: noqa: S105, S106
"""The 25 posture checks: each fires on a failing snapshot and stays quiet on a passing one."""

import copy
import json

import pytest
import yaml

from pathtrace.normalise import load_snapshot
from pathtrace.posture.engine import (
    Hit,
    ScanContext,
    default_rules_dir,
    load_checks,
    load_metadata,
    run_checks,
)
from pathtrace.schemas import Severity
from tests.unit.posture_cases import (
    ACCOUNT,
    CASES,
    FULL_ADMIN,
    FULL_BLOCK,
    NO_BLOCK,
    NOW,
    OTHER_ACCOUNT,
    PUBLIC_ALLOW,
    ROOT,
    ago,
    bucket,
    credential_report,
    function,
    iam,
    nacl_entry,
    policy,
    role,
    sg,
    snapshot,
    ssh_from,
    user,
)

IDS = sorted(CASES)


def run(check_id: str, **services):
    return run_checks(snapshot(**services), only=[check_id])


def hits(check_id: str, **services):
    result = run(check_id, **services)
    assert not result.skipped, result.skipped
    return result.findings


# ---------- every check, one failing and one passing snapshot ----------


def test_there_are_25_checks_with_a_case_each():
    assert IDS == [f"C{n:02d}" for n in range(1, 26)]
    assert sorted(load_checks()) == IDS


@pytest.mark.parametrize("check_id", IDS)
def test_check_fires_on_the_failing_snapshot(check_id):
    result = run(check_id, **CASES[check_id][0])
    assert result.skipped == []
    assert result.checks_run == [check_id]
    assert result.findings
    assert {f.check_id for f in result.findings} == {check_id}


@pytest.mark.parametrize("check_id", IDS)
def test_check_is_quiet_on_the_passing_snapshot(check_id):
    result = run(check_id, **CASES[check_id][1])
    assert result.skipped == []
    assert result.checks_run == [check_id]  # it ran: a pass means "looked and found nothing"
    assert result.findings == []


@pytest.mark.parametrize("check_id", IDS)
def test_findings_carry_the_check_metadata(check_id):
    meta = load_metadata()[check_id]
    [finding, *_] = run(check_id, **CASES[check_id][0]).findings
    assert finding.severity == meta.severity
    assert finding.title == meta.title
    assert finding.cis_ref == meta.cis_ref
    assert finding.fix_hint
    assert finding.created_at == NOW  # age checks use the collection time, so a saved snapshot is repeatable
    assert finding.resource_arn


@pytest.mark.parametrize("check_id", IDS)
def test_checks_do_not_change_the_snapshot(check_id):
    fail = CASES[check_id][0]
    before = copy.deepcopy(fail)
    run(check_id, **fail)
    assert fail == before


# ---------- metadata files ----------

PLAN_SEVERITY = {  # plan section 8
    "C01": "critical", "C02": "high", "C03": "medium", "C04": "high", "C05": "high",
    "C06": "critical", "C07": "medium", "C08": "high", "C09": "medium", "C10": "medium",
    "C11": "medium", "C12": "high", "C13": "low", "C14": "high", "C15": "high",
    "C16": "medium", "C17": "critical", "C18": "high", "C19": "medium", "C20": "medium",
    "C21": "medium", "C22": "high", "C23": "high", "C24": "low", "C25": "high",
}  # fmt: skip


def test_metadata_matches_the_checks_and_the_plan():
    meta = load_metadata()
    assert sorted(meta) == IDS
    for check_id, info in meta.items():
        assert info.severity == Severity(PLAN_SEVERITY[check_id]), check_id
        assert info.level == ("core" if int(check_id[1:]) <= 15 else "extended"), check_id


def test_every_metadata_file_is_named_after_its_check():
    for path in default_rules_dir().glob("C*.yml"):
        assert yaml.safe_load(path.read_text(encoding="utf-8"))["id"] == path.stem


def test_checks_without_a_cis_control_say_why():
    for info in load_metadata().values():
        if info.cis_ref is None and info.cis_area != "Beyond CIS":
            assert info.note or info.id in {"C22"}, f"{info.id} has no CIS reference and no note"


# ---------- engine behaviour ----------


def test_missing_service_is_skipped_not_passed():
    result = run_checks(snapshot(s3={"buckets": []}), only=["C08"])
    assert result.checks_run == []
    assert [s.check_id for s in result.skipped] == ["C08"]
    assert "ec2_vpc" in result.skipped[0].reason


def test_not_collected_marker_is_skipped_with_the_reason():
    result = run_checks(snapshot(ec2_vpc={"not_collected": "AccessDenied"}), only=["C08"])
    assert [s.check_id for s in result.skipped] == ["C08"]
    assert "AccessDenied" in result.skipped[0].reason


def test_missing_key_is_skipped():
    result = run_checks(snapshot(ec2_vpc={"vpcs": []}), only=["C11"])  # no flow_logs key
    assert "flow_logs" in result.skipped[0].reason


def test_key_marked_not_collected_is_skipped():
    result = run_checks(
        snapshot(ec2_vpc={"security_groups": {"not_collected": "AccessDenied"}}), only=["C08"]
    )
    assert "AccessDenied" in result.skipped[0].reason


def test_unexpected_shape_is_skipped_not_a_crash():
    result = run_checks(
        snapshot(ec2_vpc={"security_groups": [{"no_group_id": 1, "IpPermissions": 5}]}), only=["C08"]
    )
    assert [s.check_id for s in result.skipped] == ["C08"]
    assert "unexpected snapshot shape" in result.skipped[0].reason


def test_unknown_check_id_is_an_error():
    with pytest.raises(KeyError, match="C99"):
        run_checks(snapshot(), only=["C99"])


def test_run_all_checks_on_an_empty_snapshot_skips_everything():
    result = run_checks(snapshot())
    assert result.findings == []
    assert sorted(s.check_id for s in result.skipped) == IDS


def test_scan_context_helpers():
    ctx = ScanContext.from_snapshot(snapshot(s3={"buckets": [], "extra": None}))
    assert ctx.require("s3", "extra") is None  # present but empty is fine
    assert ctx.optional("s3", "missing", "default") == "default"
    assert ctx.account_scope.startswith("account:")
    assert ACCOUNT not in ctx.account_scope


def test_two_hits_on_one_resource_become_one_finding(monkeypatch):
    from pathtrace.posture import engine

    def doubled(ctx):
        yield Hit("arn:one", {"n": 1})
        yield Hit("arn:one", {"n": 2})
        yield Hit("arn:two", {"n": 3}, fix_hint="custom hint")

    monkeypatch.setitem(engine._REGISTRY, "C08", doubled)
    findings = run("C08").findings
    assert [f.resource_arn for f in findings] == ["arn:one", "arn:two"]
    assert findings[0].evidence == {"occurrences": [{"n": 1}, {"n": 2}]}
    assert findings[1].fix_hint == "custom hint"


# ---------- C01 to C04 ----------


def test_c01_reports_both_problems():
    [f] = hits(
        "C01",
        iam=iam(report=credential_report({**ROOT, "mfa_active": "false", "access_key_2_active": "true"})),
    )
    assert len(f.evidence["problems"]) == 2


def test_c01_needs_a_root_row():
    result = run("C01", iam=iam(report=credential_report(user("alice"))))
    assert "root" in result.skipped[0].reason


def test_c02_ignores_the_root_user():
    assert (
        hits(
            "C02",
            iam=iam(report=credential_report({**ROOT, "password_enabled": "true", "mfa_active": "false"})),
        )
        == []
    )


@pytest.mark.parametrize(
    ("rotated", "used", "expect"),
    [
        (100, 1, True),  # too old
        (10, 1, False),
        (60, 50, True),  # used, but not for 50 days
        (60, None, True),  # never used, 60 days since it was made
        (30, None, False),
        (91, 1, True),
        (90, 1, False),  # exactly 90 days is allowed
    ],
)
def test_c03_age_and_idle_limits(rotated, used, expect):
    fields = {"access_key_1_active": "true", "access_key_1_last_rotated": ago(rotated)}
    if used is not None:
        fields["access_key_1_last_used_date"] = ago(used)
    found = hits("C03", iam=iam(report=credential_report(ROOT, user("ci-bot", **fields))))
    assert bool(found) is expect


def test_c03_ignores_inactive_keys():
    fields = {"access_key_1_active": "false", "access_key_1_last_rotated": ago(500)}
    assert hits("C03", iam=iam(report=credential_report(ROOT, user("old", **fields)))) == []


def test_c04_reports_aws_managed_admin_even_when_the_policy_list_omits_it():
    r = role("dev-fn-role", attached=[("AdministratorAccess", "arn:aws:iam::aws:policy/AdministratorAccess")])
    [f] = hits("C04", iam=iam(roles=[r]))
    assert f.resource_arn.endswith(":role/dev-fn-role")
    assert f.evidence["policies"][0]["kind"] == "managed"


def test_c04_reads_the_default_version_of_a_customer_policy():
    arn = f"arn:aws:iam::{ACCOUNT}:policy/everything"
    managed = {
        "PolicyName": "everything",
        "Arn": arn,
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": False, "Document": FULL_ADMIN},
            {
                "VersionId": "v2",
                "IsDefaultVersion": True,
                "Document": policy({"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}),
            },
        ],
    }
    assert hits("C04", iam=iam(roles=[role("r", attached=[("everything", arn)])], policies=[managed])) == []


@pytest.mark.parametrize(
    "statement",
    [
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::data/*"},
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
    ],
)
def test_c04_needs_allow_with_star_action_and_star_resource(statement):
    assert hits("C04", iam=iam(roles=[role("r", inline=[("p", policy(statement))])])) == []


# ---------- C05 to C07 ----------


def test_c05_account_level_block_covers_buckets():
    covered = {
        "buckets": [bucket(PublicAccessBlockConfiguration=NO_BLOCK)],
        "account_public_access_block": FULL_BLOCK,
    }
    assert hits("C05", s3=covered) == []


def test_c05_reports_the_account_when_its_block_is_off():
    open_account = {"buckets": [bucket()], "account_public_access_block": None}
    [f] = hits("C05", s3=open_account)
    assert f.evidence["scope"] == "account"
    assert f.resource_arn.startswith("account:")


def test_c05_without_the_account_key_checks_buckets_only():
    assert hits("C05", s3={"buckets": [bucket()]}) == []


def test_c05_one_flag_off_is_enough():
    partial = {**FULL_BLOCK, "RestrictPublicBuckets": False}
    assert len(hits("C05", s3={"buckets": [bucket(PublicAccessBlockConfiguration=partial)]})) == 1


def test_c06_acl_grant_to_all_users():
    acl = {
        "Grants": [
            {
                "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                "Permission": "READ",
            }
        ]
    }
    [f] = hits("C06", s3={"buckets": [bucket(Acl=acl)]})
    assert f.evidence["acl_grants"]


def test_c06_private_acl_and_named_principal_are_fine():
    acl = {"Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}]}
    named = policy({**PUBLIC_ALLOW, "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/web-role"}})
    assert hits("C06", s3={"buckets": [bucket(Acl=acl, Policy=named)]}) == []


def test_c06_still_reports_decoy_d1_because_reachability_is_not_its_job():
    d1 = policy(
        PUBLIC_ALLOW,
        {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-1"}},
        },
    )
    assert len(hits("C06", s3={"buckets": [bucket(Policy=d1)]})) == 1


def test_c06_world_wide_source_ip_condition_does_not_narrow_access():
    wide = {**PUBLIC_ALLOW, "Condition": {"IpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}}}
    narrow = {**PUBLIC_ALLOW, "Condition": {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}}
    assert len(hits("C06", s3={"buckets": [bucket(Policy=policy(wide))]})) == 1
    assert hits("C06", s3={"buckets": [bucket(Policy=policy(narrow))]}) == []


def test_c06_reads_a_policy_given_as_a_json_string():
    assert len(hits("C06", s3={"buckets": [bucket(Policy=json.dumps(policy(PUBLIC_ALLOW)))]})) == 1


def test_c07_empty_rules_count_as_missing():
    assert len(hits("C07", s3={"buckets": [bucket(ServerSideEncryptionConfiguration={"Rules": []})]})) == 1


# ---------- C08 to C13 ----------


@pytest.mark.parametrize(
    "permission",
    [
        ssh_from("0.0.0.0/0", protocol="-1", port=None),  # all protocols, from the world
        ssh_from("::/0", key="CidrIpv6"),
        ssh_from("0.0.0.0/0", port=3389),
        {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ],
)
def test_c08_fires(permission):
    assert len(hits("C08", ec2_vpc={"security_groups": [sg(perms=[permission])]})) == 1


@pytest.mark.parametrize(
    "permission",
    [
        ssh_from("10.0.0.0/8"),  # private source (build.md example)
        ssh_from("203.0.113.7/32"),  # one named address
        ssh_from("0.0.0.0/0", port=80),
        ssh_from("0.0.0.0/0", port=443),
    ],
)
def test_c08_does_not_fire(permission):
    assert hits("C08", ec2_vpc={"security_groups": [sg(perms=[permission])]}) == []


def test_c09_only_looks_at_default_groups():
    assert hits("C09", ec2_vpc={"security_groups": [sg("pt-web", perms=[ssh_from("10.0.0.0/8")])]}) == []


def test_c09_egress_rules_count():
    egress = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert len(hits("C09", ec2_vpc={"security_groups": [sg("default", egress=egress)]})) == 1


def test_c10_account_default_encryption_off():
    [f] = hits("C10", ebs={"volumes": [], "ebs_encryption_by_default": False})
    assert f.evidence["scope"] == "account"


def test_c10_without_the_account_key_checks_volumes_only():
    assert hits("C10", ebs={"volumes": [{"VolumeId": "vol-1", "Encrypted": True}]}) == []


def test_c11_inactive_flow_log_does_not_count():
    flow = {"ResourceId": "vpc-1", "FlowLogStatus": "ERROR"}
    assert len(hits("C11", ec2_vpc={"vpcs": [{"VpcId": "vpc-1"}], "flow_logs": [flow]})) == 1


def test_c12_no_trail_at_all():
    [f] = hits("C12", logging={"trails": []})
    assert f.resource_arn.startswith("account:")


@pytest.mark.parametrize("fields", [{"LogFileValidationEnabled": False}, {"IsLogging": False}])
def test_c12_other_problems(fields):
    from tests.unit.posture_cases import trail

    assert len(hits("C12", logging={"trails": [trail(**fields)]})) == 1


def test_c12_unknown_logging_status_is_not_a_problem():
    from tests.unit.posture_cases import trail

    good = trail()
    del good["IsLogging"]
    assert hits("C12", logging={"trails": [good]}) == []


def test_c13_ignores_aws_managed_keys():
    from tests.unit.posture_cases import key

    assert hits("C13", kms={"keys": [key(manager="AWS", rotation=False)]}) == []


# ---------- C14 to C20 ----------


def test_c15_options_routes_and_rest_apis():
    http = {
        "ApiId": "a1",
        "Name": "orders",
        "ProtocolType": "HTTP",
        "Routes": [{"RouteId": "r1", "RouteKey": "OPTIONS /orders"}],
    }
    rest = {
        "id": "x1",
        "name": "legacy",
        "resources": [
            {
                "id": "res1",
                "path": "/pets",
                "resourceMethods": {
                    "GET": {"authorizationType": "NONE"},
                    "OPTIONS": {"authorizationType": "NONE"},
                },
            }
        ],
    }
    found = hits("C15", apigw={"apis": [http], "rest_apis": [rest]})
    assert [f.evidence["route"] for f in found] == ["GET /pets"]


def test_c15_needs_one_of_the_two_keys():
    assert "apigw.apis" in run("C15", apigw={}).skipped[0].reason


def test_c16_ignores_terminated_instances():
    from tests.unit.posture_cases import instance

    assert hits("C16", ec2_vpc={"instances": [instance("optional", state="terminated")]}) == []


def test_c17_public_image_and_named_account_share():
    snaps = [{"SnapshotId": "snap-1", "CreateVolumePermissions": [{"UserId": OTHER_ACCOUNT}]}]
    found = hits("C17", ebs={"snapshots": snaps, "images": [{"ImageId": "ami-1", "Public": True}]})
    assert [f.evidence["kind"] for f in found] == ["image"]  # sharing with a named account is not public


def test_c18_conditioned_wildcard_is_not_reported():
    from tests.unit.posture_cases import key

    st = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "kms:*",
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:CallerAccount": ACCOUNT}},
    }
    assert hits("C18", kms={"keys": [key(key_policy=policy(st))]}) == []


def test_c19_no_recorder_at_all():
    assert len(hits("C19", logging={"config_recorders": []})) == 1


def test_c20_first_matching_rule_wins():
    deny_first = [nacl_entry(50, "deny"), nacl_entry(100, "allow")]
    allow_first = [nacl_entry(50, "allow"), nacl_entry(100, "deny")]
    unsorted = [nacl_entry(100, "allow"), nacl_entry(50, "deny")]  # order in the list must not matter
    for entries, expected in ((deny_first, 0), (allow_first, 1), (unsorted, 0)):
        found = hits("C20", ec2_vpc={"network_acls": [{"NetworkAclId": "acl-1", "Entries": entries}]})
        assert len(found) == expected


def test_c20_narrow_source_and_egress_rules_do_not_count():
    entries = [
        nacl_entry(100, "allow", cidr="10.0.0.0/8"),
        nacl_entry(110, "allow", egress=True),
        nacl_entry(32767, "deny"),
    ]
    assert hits("C20", ec2_vpc={"network_acls": [{"NetworkAclId": "acl-1", "Entries": entries}]}) == []


def test_c20_reports_which_ports():
    entries = [nacl_entry(90, "deny", protocol="6", ports=(22, 22)), nacl_entry(100, "allow")]
    [f] = hits("C20", ec2_vpc={"network_acls": [{"NetworkAclId": "acl-1", "Entries": entries}]})
    assert f.evidence["ports"] == [3389]


# ---------- C21 to C25 ----------


def test_c21_never_stores_the_secret_value():
    secret = "hunter2-correct-horse"
    [f] = run("C21", **{"lambda": {"functions": [function(env={"DB_PASSWORD": secret})]}}).findings
    assert secret not in json.dumps(f.model_dump(mode="json"))
    assert f.evidence["variables"][0]["name"] == "DB_PASSWORD"


def test_c21_credential_shaped_value_is_flagged_whatever_the_name():
    pem_header = (
        "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    )  # built in pieces so secret scanners ignore this file
    env = {"NOTES": "key is AKIAABCDEFGHIJKLMNOP ok", "KEY": pem_header + "abc"}
    [f] = run("C21", **{"lambda": {"functions": [function(env=env)]}}).findings
    assert {v["name"] for v in f.evidence["variables"]} == {"NOTES", "KEY"}


@pytest.mark.parametrize(
    "env", [{"LOG_LEVEL": "debug"}, {"TOKEN_TTL": ""}, {"API_KEY": "/prod/orders/api-key"}]
)
def test_c21_ordinary_variables_and_references_pass(env):
    assert run("C21", **{"lambda": {"functions": [function(env=env)]}}).findings == []


def trust(principal, **extra):
    return policy({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **extra})


def test_c22_external_account_needs_an_external_id():
    external = {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}
    assert len(hits("C22", iam=iam(roles=[role("partner", trust=trust(external))]))) == 1
    with_id = trust(external, Condition={"StringEquals": {"sts:ExternalId": "abc123"}})
    assert hits("C22", iam=iam(roles=[role("partner", trust=with_id)])) == []


def test_c22_bare_account_id_is_understood():
    assert len(hits("C22", iam=iam(roles=[role("partner", trust=trust({"AWS": OTHER_ACCOUNT}))]))) == 1


def test_c22_wildcard_with_an_organisation_condition_is_fine():
    guarded = trust({"AWS": "*"}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}})
    assert hits("C22", iam=iam(roles=[role("shared", trust=guarded)])) == []


def test_c22_service_and_same_account_principals_are_fine():
    for principal in (
        {"Service": "lambda.amazonaws.com"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:user/dev"},
        {"Federated": "cognito-identity.amazonaws.com"},
    ):
        assert hits("C22", iam=iam(roles=[role("r", trust=trust(principal))])) == []


def test_c23_topics_are_checked_too():
    topic = {
        "TopicArn": "arn:aws:sns:ap-southeast-2:111122223333:t",
        "Policy": policy(
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish", "Resource": "*"}
        ),
    }
    [f] = hits("C23", messaging={"topics": [topic]})
    assert f.evidence["kind"] == "topic"


def test_c23_needs_one_of_the_two_keys():
    assert "messaging.queues" in run("C23", messaging={}).skipped[0].reason


def test_c24_only_sensitive_tables_count():
    from tests.unit.posture_cases import table

    assert hits("C24", dynamodb={"tables": [table(classification="public", pitr="DISABLED")]}) == []
    assert len(hits("C24", dynamodb={"tables": [table(classification="PII", pitr="DISABLED")]})) == 1


def test_c25_reports_unencrypted_storage():
    db = {
        "DBInstanceIdentifier": "db1",
        "DBInstanceArn": "arn:aws:rds:ap-southeast-2:111122223333:db:db1",
        "PubliclyAccessible": False,
        "StorageEncrypted": False,
    }
    [f] = hits("C25", rds={"instances": [db]})
    assert f.evidence["problems"] == ["storage is not encrypted"]


# ---------- the three hand-made fixtures (S1.4) ----------

HANDMADE = "data/fixtures/handmade"


def scan(name: str):
    return run_checks(load_snapshot(f"{HANDMADE}/{name}.json"))


def ids(result) -> set[str]:
    return {f.check_id for f in result.findings}


def test_p1_fixture_finds_the_open_ssh_rule():
    result = scan("p1")
    assert ids(result) == {
        "C08",
        "C09",
        "C20",
    }  # C09, C20: the lab VPC's default security group and network ACL
    [c08] = [f for f in result.findings if f.check_id == "C08"]
    assert c08.evidence["rules"][0]["ports"] == [22]
    assert c08.resource_arn.endswith("security-group/sg-0a1b2c3d4e5f60718")


def test_p6_fixture_finds_the_admin_role():
    result = scan("p6")
    assert ids(result) == {"C04"}
    assert result.findings[0].resource_arn.endswith(":role/pathtrace/dev-fn-role")


def test_d1_fixture_is_flagged_by_the_posture_checks_even_though_it_is_not_reachable():
    result = scan("d1")
    assert {"C05", "C06"} <= ids(result)


def test_checks_that_need_missing_services_are_reported_as_skipped():
    skipped = {s.check_id for s in scan("p1").skipped}
    assert {"C10", "C11", "C12", "C13", "C14", "C15", "C17", "C19", "C21", "C23", "C24", "C25"} <= skipped
    assert not (skipped & {"C01", "C04", "C08"})


# ---------- a project account: no root user, no console users ----------


def test_c01_is_skipped_with_the_reason_when_the_account_has_no_root_user():
    from pathtrace.posture import run_checks
    from tests.unit.posture_cases import credential_report, iam, snapshot, user

    report = credential_report(user("dev1", access_key_1_active="true"))  # no <root_account> row
    result = run_checks(snapshot(iam=iam(report=report)), only=["C01"])
    assert result.findings == [] and "C01" not in result.checks_run
    assert [(s.check_id, "project account has no root user" in s.reason) for s in result.skipped] == [
        ("C01", True)
    ]


def test_c02_passes_when_nobody_has_a_console_password_and_says_nothing_more_than_that():
    from pathtrace.posture import run_checks
    from tests.unit.posture_cases import credential_report, iam, snapshot, user

    report = credential_report(user("dev1", access_key_1_active="true"))
    result = run_checks(snapshot(iam=iam(report=report)), only=["C02"])
    assert result.findings == [] and result.checks_run == ["C02"] and result.skipped == []


def test_the_rule_notes_for_c01_c02_and_c12_explain_the_free_plan_account():
    from pathtrace.posture.engine import load_metadata

    notes = {rule_id: meta.note or "" for rule_id, meta in load_metadata().items()}
    assert (
        "no root user" in notes["C01"] and "login profile" in notes["C02"] and "multi-region" in notes["C12"]
    )
