# The "passwords" in this file are fake test data and credential-report column names.
# ruff: noqa: S105, S106
"""One failing and one passing snapshot for each of the 25 posture checks.

`CASES[check_id] = (failing_services, passing_services)`. Each passing case holds every key the check
reads, so a pass means "looked and found nothing", never "could not look".
"""

import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Any

from pathtrace.schemas import Snapshot

NOW = datetime(2026, 12, 2, 15, 0, tzinfo=UTC)
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "999988887777"
HASH = "0" * 64
REGION = "ap-southeast-2"


def snapshot(**services: Any) -> Snapshot:
    return Snapshot(collected_at=NOW, region=REGION, account_hash=HASH, services=services)


def ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()


# ---------- builders ----------

_COLUMNS = (
    "user,arn,user_creation_time,password_enabled,password_last_used,mfa_active,"
    "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date"
).split(",")


def credential_report(*rows: dict[str, str]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_COLUMNS, restval="N/A", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        full = {
            "password_enabled": "false",
            "mfa_active": "false",
            "access_key_1_active": "false",
            "access_key_2_active": "false",
        }
        writer.writerow({**full, **row})
    return buffer.getvalue()


ROOT = {"user": "<root_account>", "arn": f"arn:aws:iam::{ACCOUNT}:root", "mfa_active": "true"}


def user(name: str, **fields: str) -> dict[str, str]:
    return {"user": name, "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", **fields}


def iam(*, report: str | None = None, users=(), roles=(), policies=()) -> dict[str, Any]:
    return {
        "credential_report": report if report is not None else credential_report(ROOT),
        "authorization_details": {
            "UserDetailList": list(users),
            "GroupDetailList": [],
            "RoleDetailList": list(roles),
            "Policies": list(policies),
        },
    }


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def role(name: str, *, inline=(), attached=(), trust=None) -> dict[str, Any]:
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "AssumeRolePolicyDocument": trust
        or policy(
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ),
        "RolePolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in inline],
        "AttachedManagedPolicies": [{"PolicyName": n, "PolicyArn": a} for n, a in attached],
    }


FULL_ADMIN = policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
READ_ONE = policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/app/*"})
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
NO_BLOCK = dict.fromkeys(FULL_BLOCK, False)
ENCRYPTION = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}


def bucket(name="data", **fields: Any) -> dict[str, Any]:
    base = {
        "Name": name,
        "Arn": f"arn:aws:s3:::{name}",
        "PublicAccessBlockConfiguration": FULL_BLOCK,
        "ServerSideEncryptionConfiguration": ENCRYPTION,
        "Policy": None,
    }
    return {**base, **fields}


def sg(name="pt-web", *, perms=(), egress=(), gid="sg-0123456789abcdef0") -> dict[str, Any]:
    return {
        "GroupId": gid,
        "GroupName": name,
        "VpcId": "vpc-1",
        "OwnerId": ACCOUNT,
        "arn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/{gid}",
        "IpPermissions": list(perms),
        "IpPermissionsEgress": list(egress),
    }


def ssh_from(cidr: str, port=22, protocol="tcp", key="CidrIp") -> dict[str, Any]:
    ranges = {"IpRanges": [{"CidrIp": cidr}]} if key == "CidrIp" else {"Ipv6Ranges": [{"CidrIpv6": cidr}]}
    return {"IpProtocol": protocol, "FromPort": port, "ToPort": port, **ranges}


def nacl_entry(number, action, cidr="0.0.0.0/0", protocol="-1", ports=None, egress=False) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "RuleNumber": number,
        "Protocol": protocol,
        "RuleAction": action,
        "Egress": egress,
        "CidrBlock": cidr,
    }
    if ports:
        entry["PortRange"] = {"From": ports[0], "To": ports[1]}
    return entry


def instance(tokens: str, state="running") -> dict[str, Any]:
    return {
        "InstanceId": "i-0abc",
        "arn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0abc",
        "State": {"Name": state},
        "MetadataOptions": {"HttpTokens": tokens, "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 1},
    }


def key(manager="CUSTOMER", rotation=True, key_policy=None) -> dict[str, Any]:
    return {
        "KeyId": "key-1",
        "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-1",
        "KeyManager": manager,
        "KeyState": "Enabled",
        "KeySpec": "SYMMETRIC_DEFAULT",
        "KeyRotationEnabled": rotation,
        "Policy": key_policy,
    }


def function(env=None, url_auth=None) -> dict[str, Any]:
    return {
        "FunctionName": "orders-fn",
        "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:orders-fn",
        "Environment": {"Variables": env or {}},
        "UrlConfigs": []
        if url_auth is None
        else [{"FunctionUrl": "https://abc.lambda-url.ap-southeast-2.on.aws/", "AuthType": url_auth}],
    }


def table(classification="pii", pitr="ENABLED") -> dict[str, Any]:
    return {
        "TableName": "customers",
        "TableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/customers",
        "Tags": [{"Key": "data-classification", "Value": classification}],
        "ContinuousBackups": {"PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": pitr}},
    }


def trail(**fields: Any) -> dict[str, Any]:
    base = {
        "Name": "pt-evidence-trail",
        "TrailARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/pt-evidence-trail",
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
        "IsLogging": True,
    }
    return {**base, **fields}


PUBLIC_ALLOW = {
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::data/*",
}
VPC = {"VpcId": "vpc-1", "OwnerId": ACCOUNT}


# ---------- the cases ----------

CASES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "C01": (
        {
            "iam": iam(
                report=credential_report({**ROOT, "mfa_active": "false", "access_key_1_active": "true"})
            )
        },
        {"iam": iam(report=credential_report(ROOT))},
    ),
    "C02": (
        {
            "iam": iam(
                report=credential_report(ROOT, user("alice", password_enabled="true", mfa_active="false"))
            )
        },
        {
            "iam": iam(
                report=credential_report(
                    ROOT,
                    user("alice", password_enabled="true", mfa_active="true"),
                    user("ci-bot", password_enabled="false", mfa_active="false"),  # no console password
                )
            )
        },
    ),
    "C03": (
        {
            "iam": iam(
                report=credential_report(
                    ROOT,
                    user(
                        "ci-bot",
                        access_key_1_active="true",
                        access_key_1_last_rotated=ago(100),
                        access_key_1_last_used_date=ago(1),
                    ),
                )
            )
        },
        {
            "iam": iam(
                report=credential_report(
                    ROOT,
                    user(
                        "ci-bot",
                        access_key_1_active="true",
                        access_key_1_last_rotated=ago(10),
                        access_key_1_last_used_date=ago(1),
                    ),
                )
            )
        },
    ),
    "C04": (
        {"iam": iam(roles=[role("admin-role", inline=[("all", FULL_ADMIN)])])},
        {"iam": iam(roles=[role("web-role", inline=[("read", READ_ONE)])])},
    ),
    "C05": (
        {"s3": {"buckets": [bucket(PublicAccessBlockConfiguration=NO_BLOCK)]}},
        {"s3": {"buckets": [bucket()]}},
    ),
    "C06": (
        {"s3": {"buckets": [bucket(Policy=policy(PUBLIC_ALLOW))]}},
        {
            "s3": {
                "buckets": [
                    bucket(
                        Policy=policy(
                            {**PUBLIC_ALLOW, "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}
                        )
                    )
                ]
            }
        },
    ),
    "C07": (
        {"s3": {"buckets": [bucket(ServerSideEncryptionConfiguration=None)]}},
        {"s3": {"buckets": [bucket()]}},
    ),
    "C08": (
        {"ec2_vpc": {"security_groups": [sg(perms=[ssh_from("0.0.0.0/0")])]}},
        {"ec2_vpc": {"security_groups": [sg(perms=[ssh_from("10.0.0.0/8")])]}},
    ),
    "C09": (
        {"ec2_vpc": {"security_groups": [sg("default", perms=[{"IpProtocol": "-1", "IpRanges": []}])]}},
        {"ec2_vpc": {"security_groups": [sg("default")]}},
    ),
    "C10": (
        {"ebs": {"volumes": [{"VolumeId": "vol-1", "Encrypted": False}], "ebs_encryption_by_default": True}},
        {"ebs": {"volumes": [{"VolumeId": "vol-1", "Encrypted": True}], "ebs_encryption_by_default": True}},
    ),
    "C11": (
        {"ec2_vpc": {"vpcs": [VPC], "flow_logs": []}},
        {"ec2_vpc": {"vpcs": [VPC], "flow_logs": [{"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE"}]}},
    ),
    "C12": (
        {"logging": {"trails": [trail(IsMultiRegionTrail=False)]}},
        {"logging": {"trails": [trail()]}},
    ),
    "C13": (
        {"kms": {"keys": [key(rotation=False)]}},
        {"kms": {"keys": [key(rotation=True)]}},
    ),
    "C14": (
        {"lambda": {"functions": [function(url_auth="NONE")]}},
        {"lambda": {"functions": [function(url_auth="AWS_IAM")]}},
    ),
    "C15": (
        {
            "apigw": {
                "apis": [
                    {
                        "ApiId": "a1",
                        "Name": "orders",
                        "ProtocolType": "HTTP",
                        "Routes": [{"RouteId": "r1", "RouteKey": "GET /orders", "AuthorizationType": "NONE"}],
                    }
                ]
            }
        },
        {
            "apigw": {
                "apis": [
                    {
                        "ApiId": "a1",
                        "Name": "orders",
                        "ProtocolType": "HTTP",
                        "Routes": [{"RouteId": "r1", "RouteKey": "GET /orders", "AuthorizationType": "JWT"}],
                    }
                ]
            }
        },
    ),
    "C16": (
        {"ec2_vpc": {"instances": [instance("optional")]}},
        {"ec2_vpc": {"instances": [instance("required")]}},
    ),
    "C17": (
        {
            "ebs": {
                "snapshots": [{"SnapshotId": "snap-1", "CreateVolumePermissions": [{"Group": "all"}]}],
                "images": [],
            }
        },
        {
            "ebs": {
                "snapshots": [{"SnapshotId": "snap-1", "CreateVolumePermissions": []}],
                "images": [{"ImageId": "ami-1", "Public": False}],
            }
        },
    ),
    "C18": (
        {
            "kms": {
                "keys": [
                    key(
                        key_policy=policy(
                            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}
                        )
                    )
                ]
            }
        },
        {
            "kms": {
                "keys": [
                    key(
                        key_policy=policy(
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                                "Action": "kms:*",
                                "Resource": "*",
                            }
                        )
                    )
                ]
            }
        },
    ),
    "C19": (
        {"logging": {"config_recorders": [{"name": "pt-recorder", "recording": False}]}},
        {"logging": {"config_recorders": [{"name": "pt-recorder", "recording": True}]}},
    ),
    "C20": (
        {
            "ec2_vpc": {
                "network_acls": [
                    {
                        "NetworkAclId": "acl-1",
                        "Entries": [nacl_entry(100, "allow"), nacl_entry(32767, "deny")],
                    }
                ]
            }
        },
        {
            "ec2_vpc": {
                "network_acls": [
                    {
                        "NetworkAclId": "acl-1",
                        "Entries": [
                            nacl_entry(90, "deny", protocol="6", ports=(22, 22)),
                            nacl_entry(91, "deny", protocol="6", ports=(3389, 3389)),
                            nacl_entry(100, "allow"),
                        ],
                    }
                ]
            }
        },
    ),
    "C21": (
        {"lambda": {"functions": [function(env={"DB_PASSWORD": "hunter2-correct-horse"})]}},
        {
            "lambda": {
                "functions": [
                    function(
                        env={
                            "DB_PASSWORD": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:db-creds",
                            "STAGE": "prod",
                        }
                    )
                ]
            }
        },
    ),
    "C22": (
        {
            "iam": iam(
                roles=[
                    role(
                        "partner-role",
                        trust=policy(
                            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
                        ),
                    )
                ]
            )
        },
        {
            "iam": iam(
                roles=[
                    role(
                        "partner-role",
                        trust=policy(
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                                "Action": "sts:AssumeRole",
                            }
                        ),
                    )
                ]
            )
        },
    ),
    "C23": (
        {
            "messaging": {
                "queues": [
                    {
                        "QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:q",
                        "Policy": policy(
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "sqs:SendMessage",
                                "Resource": "*",
                            }
                        ),
                    }
                ],
                "topics": [],
            }
        },
        {
            "messaging": {
                "queues": [
                    {
                        "QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:q",
                        "Policy": policy(
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "sqs:SendMessage",
                                "Resource": "*",
                                "Condition": {
                                    "ArnEquals": {"aws:SourceArn": f"arn:aws:sns:{REGION}:{ACCOUNT}:t"}
                                },
                            }
                        ),
                    }
                ],
                "topics": [],
            }
        },
    ),
    "C24": (
        {"dynamodb": {"tables": [table(pitr="DISABLED")]}},
        {"dynamodb": {"tables": [table(pitr="ENABLED")]}},
    ),
    "C25": (
        {
            "rds": {
                "instances": [
                    {
                        "DBInstanceIdentifier": "db1",
                        "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:db1",
                        "PubliclyAccessible": True,
                        "StorageEncrypted": True,
                    }
                ]
            }
        },
        {
            "rds": {
                "instances": [
                    {
                        "DBInstanceIdentifier": "db1",
                        "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:db1",
                        "PubliclyAccessible": False,
                        "StorageEncrypted": True,
                    }
                ]
            }
        },
    ),
}
