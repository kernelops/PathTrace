"""Synthetic accounts of a chosen size, for the scalability metric M14 (phase S10, task S10.1).

`scaled_snapshot(base, units)` returns the base account (the lab) plus `units` extra *service units*. A unit
is what most of a real account is made of: one instance, the role it runs as, one bucket the role may read,
and one user who may read the same bucket, all with least-privilege policies on their own resources. Every
`exposed_every`-th unit sits in the public subnet behind a security group with SSH open to the world, so the
account has attack paths in proportion to its size (5 percent by default), not just the lab's.

Copying the lab itself was tried first and rejected: each copy brings its own administrator roles, and an
administrator can reach every resource in the account, so the graph grew with the square of the number of
copies. That measures a pathological account, not a large one. The wildcard roles that the lab does have
still reach every unit's bucket here, as they would in a real account, so the edges and paths still grow with
the size.

The account is a fixture of this evaluation. It is built from the lab plus a fixed pattern, with names that
cannot clash with the lab's, and it carries no data. The same `units` and `exposed_every` always give the same
snapshot.
"""

import copy
from typing import Any

from pathtrace.schemas import Snapshot

ACCOUNT = "111122223333"
REGION = "ap-southeast-2"
LAB_PATH = "/pathtrace/"
CLASSES = ("pii", "internal", "public")
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
WORLD_SSH = {
    "IpProtocol": "tcp",
    "FromPort": 22,
    "ToPort": 22,
    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    "Ipv6Ranges": [],
}
VPC_HTTPS = {
    "IpProtocol": "tcp",
    "FromPort": 443,
    "ToPort": 443,
    "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
    "Ipv6Ranges": [],
}


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _read(bucket: str) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}


def _tags(**extra: str) -> list[dict[str, str]]:
    return [{"Key": "pathtrace:scope", "Value": "synthetic"}] + [
        {"Key": k, "Value": v} for k, v in extra.items()
    ]


def _security_group(group_id: str, name: str, vpc: str, permission: dict[str, Any]) -> dict[str, Any]:
    return {
        "GroupId": group_id,
        "GroupName": name,
        "VpcId": vpc,
        "OwnerId": ACCOUNT,
        "IpPermissions": [permission],
        "Tags": _tags(),
    }


def _unit(
    i: int, exposed: bool, subnets: tuple[str, str], vpc: str, groups: tuple[str, str]
) -> dict[str, Any]:
    name = f"unit-{i:05d}"
    bucket, role_name, user_name = f"{name}-data", f"{name}-role", f"{name}-user"
    profile = f"arn:aws:iam::{ACCOUNT}:instance-profile/synthetic/{name}"
    instance_id = f"i-{i:08x}"
    public_ip = f"198.51.{(i // 250) % 250}.{i % 250 + 1}" if exposed else None
    return {
        "bucket": {
            "Name": bucket,
            "Arn": f"arn:aws:s3:::{bucket}",
            "Policy": None,
            "PublicAccessBlockConfiguration": FULL_BLOCK,
            "TagSet": [{"Key": "data-classification", "Value": CLASSES[i % len(CLASSES)]}],
        },
        "role": {
            "RoleName": role_name,
            "Path": "/synthetic/",
            "Arn": f"arn:aws:iam::{ACCOUNT}:role/synthetic/{role_name}",
            "AssumeRolePolicyDocument": _doc(
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}
            ),
            "RolePolicyList": [{"PolicyName": "read", "PolicyDocument": _doc(_read(bucket))}],
            "AttachedManagedPolicies": [],
            "Tags": [],
            "InstanceProfileList": [{"Arn": profile}],
        },
        "user": {
            "UserName": user_name,
            "UserId": f"AIDA{i:016d}",
            "Path": "/synthetic/",
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/synthetic/{user_name}",
            "UserPolicyList": [{"PolicyName": "read", "PolicyDocument": _doc(_read(bucket))}],
            "AttachedManagedPolicies": [],
            "GroupList": [],
            "Tags": [],
        },
        "instance": {
            "InstanceId": instance_id,
            "arn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{instance_id}",
            "State": {"Name": "running"},
            "SubnetId": subnets[0] if exposed else subnets[1],
            "VpcId": vpc,
            "SecurityGroups": [{"GroupId": groups[0] if exposed else groups[1]}],
            "PublicIpAddress": public_ip,
            "NetworkInterfaces": [{"Association": {"PublicIp": public_ip}} if public_ip else {}],
            "IamInstanceProfile": {"Arn": profile},
            "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required"},
            "Tags": _tags(Name=name),
        },
    }


def scaled_snapshot(base: Snapshot, units: int, *, exposed_every: int = 20) -> Snapshot:
    """The base account plus `units` service units. `exposed_every` of 0 makes none of them reachable."""
    if units < 0:
        raise ValueError("units cannot be negative")
    services = copy.deepcopy(base.services)
    if units == 0:
        return base.model_copy(update={"services": services})
    vpc = "vpc-synthetic"
    subnets, groups = ("subnet-syn-pub", "subnet-syn-priv"), ("sg-syn-open", "sg-syn-private")
    ec2 = services["ec2_vpc"]
    ec2["vpcs"].append({"VpcId": vpc, "OwnerId": ACCOUNT})
    ec2["subnets"] += [{"SubnetId": s, "VpcId": vpc} for s in subnets]
    ec2["internet_gateways"].append({"InternetGatewayId": "igw-syn"})
    ec2["route_tables"] += [
        {
            "RouteTableId": "rtb-syn-pub",
            "VpcId": vpc,
            "Associations": [{"SubnetId": subnets[0]}],
            "Routes": [
                {"DestinationCidrBlock": "10.1.0.0/16", "GatewayId": "local"},
                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-syn", "State": "active"},
            ],
        },
        {
            "RouteTableId": "rtb-syn-priv",
            "VpcId": vpc,
            "Associations": [{"SubnetId": subnets[1]}],
            "Routes": [{"DestinationCidrBlock": "10.1.0.0/16", "GatewayId": "local"}],
        },
    ]
    allow_all = {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}
    ec2["network_acls"].append(
        {
            "NetworkAclId": "acl-syn",
            "VpcId": vpc,
            "IsDefault": True,
            "Associations": [{"SubnetId": s} for s in subnets],
            "Entries": [{**allow_all, "Egress": egress} for egress in (False, True)],
        }
    )
    ec2["security_groups"] += [
        _security_group(groups[0], "syn-open", vpc, WORLD_SSH),
        _security_group(groups[1], "syn-private", vpc, VPC_HTTPS),
    ]
    iam = services["iam"]["authorization_details"]
    for i in range(units):
        exposed = bool(exposed_every) and i % exposed_every == 0
        unit = _unit(i, exposed, subnets, vpc, groups)
        services["s3"]["buckets"].append(unit["bucket"])
        iam["RoleDetailList"].append(unit["role"])
        iam["UserDetailList"].append(unit["user"])
        ec2["instances"].append(unit["instance"])
    return base.model_copy(update={"services": services})


def units_for(nodes: int, per_unit: float, base_nodes: int) -> int:
    """How many units bring an account of `base_nodes` nodes to about `nodes`."""
    return max(0, round((nodes - base_nodes) / per_unit))
