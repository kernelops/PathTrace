"""Hand-made fixtures (S1.4): they load, contain no real data, and show the scenario they claim to."""

import ipaddress
import json
import pathlib
import re

import pytest

from pathtrace.schemas import Snapshot

ROOT = pathlib.Path(__file__).resolve().parents[2]
HANDMADE = ROOT / "data" / "fixtures" / "handmade"
SCHEMA_SAMPLES = ROOT / "tests" / "fixtures" / "schemas"

PLACEHOLDER_ACCOUNT = "111122223333"
DOCUMENTATION_NETS = [ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24")]
NAMES = ["p1", "p6", "d1"]


def load(name: str) -> Snapshot:
    return Snapshot.model_validate_json((HANDMADE / f"{name}.json").read_text(encoding="utf-8"))


def data(name: str) -> dict:
    return load(name).model_dump(mode="json")["services"]


def committed_test_data() -> list[pathlib.Path]:
    return sorted([*HANDMADE.glob("*.json"), *SCHEMA_SAMPLES.glob("*.json")])


# ---------- nothing real ----------


@pytest.mark.parametrize("path", committed_test_data(), ids=lambda p: p.name)
def test_only_placeholder_account_ids(path):
    ids = set(re.findall(r"(?<![\w-])\d{12}(?![\w-])", path.read_text(encoding="utf-8")))
    assert ids <= {PLACEHOLDER_ACCOUNT}, f"unexpected 12-digit ids in {path.name}: {ids}"


@pytest.mark.parametrize("path", committed_test_data(), ids=lambda p: p.name)
def test_only_documentation_or_private_ips(path):
    for text in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", path.read_text(encoding="utf-8")):
        ip = ipaddress.ip_address(text)
        ok = ip.is_private or ip.is_unspecified or any(ip in net for net in DOCUMENTATION_NETS)
        assert ok, f"{text} in {path.name} is not a documentation or private address"


@pytest.mark.parametrize("path", committed_test_data(), ids=lambda p: p.name)
def test_no_access_key_ids(path):
    assert not re.search(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", path.read_text(encoding="utf-8"))


# ---------- shape ----------


@pytest.mark.parametrize("name", NAMES)
def test_loads_as_a_snapshot(name):
    snap = load(name)
    assert snap.region == "ap-southeast-2"
    assert {"iam", "ec2_vpc", "s3"} <= set(snap.services)


@pytest.mark.parametrize("name", NAMES)
def test_lab_principals_are_in_the_lab_path_with_the_boundary(name):
    details = data(name)["iam"]["authorization_details"]
    for entry in [*details["UserDetailList"], *details["RoleDetailList"]]:
        assert entry["Path"] == "/pathtrace/"
        assert entry["PermissionsBoundary"]["PermissionsBoundaryArn"].endswith("/pt-lab-containment")
    boundary = [p for p in details["Policies"] if p["PolicyName"] == "pt-lab-containment"]
    assert len(boundary) == 1


@pytest.mark.parametrize("name", NAMES)
def test_policy_documents_are_decoded_json(name):
    details = data(name)["iam"]["authorization_details"]
    for role in details["RoleDetailList"]:
        assert isinstance(role["AssumeRolePolicyDocument"], dict)
        assert all(isinstance(p["PolicyDocument"], dict) for p in role["RolePolicyList"])


# ---------- scenarios ----------


def test_p1_world_open_ssh_on_an_instance_that_can_reach_the_bucket():
    s = data("p1")
    [sg] = [g for g in s["ec2_vpc"]["security_groups"] if g["GroupName"] == "pt-web"]
    perm = sg["IpPermissions"][0]
    assert (perm["FromPort"], perm["ToPort"], perm["IpRanges"][0]["CidrIp"]) == (22, 22, "0.0.0.0/0")

    [instance] = s["ec2_vpc"]["instances"]
    assert instance["PublicIpAddress"] == "203.0.113.25"
    assert instance["SecurityGroups"][0]["GroupId"] == sg["GroupId"]

    [public_rt] = [
        r
        for r in s["ec2_vpc"]["route_tables"]
        if any(a["SubnetId"] == instance["SubnetId"] for a in r["Associations"])
    ]
    [igw] = s["ec2_vpc"]["internet_gateways"]
    assert any(
        r.get("GatewayId") == igw["InternetGatewayId"] and r["DestinationCidrBlock"] == "0.0.0.0/0"
        for r in public_rt["Routes"]
    )

    [role] = s["iam"]["authorization_details"]["RoleDetailList"]
    assert role["InstanceProfileList"][0]["Arn"] == instance["IamInstanceProfile"]["Arn"]
    [inline] = role["RolePolicyList"]
    assert inline["PolicyDocument"]["Statement"][0]["Action"] == "s3:*"


def test_p6_user_can_pass_a_lambda_admin_role():
    details = data("p6")["iam"]["authorization_details"]
    [user] = details["UserDetailList"]
    actions = {
        a
        for st in user["UserPolicyList"][0]["PolicyDocument"]["Statement"]
        for a in ([st["Action"]] if isinstance(st["Action"], str) else st["Action"])
    }
    assert {"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"} <= actions

    [role] = details["RoleDetailList"]
    assert role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] == {
        "Service": "lambda.amazonaws.com"
    }
    assert [p["PolicyName"] for p in role["AttachedManagedPolicies"]] == ["AdministratorAccess"]
    assert any(p["PolicyName"] == "AdministratorAccess" for p in details["Policies"])


def test_d1_public_policy_is_closed_by_a_deny_outside_the_vpc_endpoint():
    s = data("d1")
    [bucket] = s["s3"]["buckets"]
    allow, deny = bucket["Policy"]["Statement"]
    assert allow["Effect"] == "Allow" and allow["Principal"] == "*"
    assert deny["Effect"] == "Deny"
    [endpoint] = s["ec2_vpc"]["vpc_endpoints"]
    assert deny["Condition"]["StringNotEquals"]["aws:SourceVpce"] == endpoint["VpcEndpointId"]
    assert not any(bucket["PublicAccessBlockConfiguration"].values())  # block is off, as in the decoy
    assert s["ec2_vpc"]["instances"] == []


@pytest.mark.parametrize(("name", "tag"), [("p1", "P1"), ("p6", "P6"), ("d1", "D1")])
def test_planted_resources_carry_the_answer_key_tag(name, tag):
    """The tag is the answer key in the account. The engine must never read it (S4.1)."""
    assert f'"Key": "pathtrace:planted", "Value": "{tag}"' in json.dumps(data(name)).replace(
        '"Key":"', '"Key": "'
    ).replace('","Value":"', '", "Value": "')
