"""One collector per AWS service. Each returns the service's raw JSON under the keys the posture
checks (ctx.require("<service>", "<key>")) and the graph builder (_service("<service>")) read.

Every plugin is read-only. Per-resource reads that may legitimately not exist (a bucket with no
policy, a function with no URL) use `optional(...)`; a hard failure (a denied permission) propagates
up and the runner records it as a visible gap for that whole service.
"""

from __future__ import annotations

import time
from typing import Any

import boto3

from pathtrace.collect.base import client, optional, paginate, plugin


# ---------------------------------------------------------------------------
# IAM
# ---------------------------------------------------------------------------
@plugin("iam")
def iam(session: boto3.Session, region: str) -> dict[str, Any]:
    iam = client(session, "iam", "us-east-1")  # IAM is global; us-east-1 is its home endpoint
    merged: dict[str, list] = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    for page in iam.get_paginator("get_account_authorization_details").paginate():
        for key in merged:
            merged[key].extend(page.get(key, []))

    # The credential report is a CSV; c01-c03 parse it. Ask for it, then poll until it is ready.
    # The report is generated asynchronously. The first ever call in an account takes the longest;
    # after that it is usually ready immediately. If it is not ready in time, leave it empty: the
    # three checks that need it (C01-C03) then report "did not run" rather than a wrong answer.
    report = ""
    try:
        for attempt in range(8):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                report = iam.get_credential_report()["Content"].decode("utf-8")
                break
            time.sleep(1.5 * (attempt + 1))
    except Exception:  # noqa: BLE001 - a denied or slow report must not fail the whole collection
        report = ""

    return {
        "authorization_details": merged,
        "credential_report": report,
        "account_summary": optional(lambda: iam.get_account_summary().get("SummaryMap"), absent={}),
        "password_policy": optional(
            lambda: iam.get_account_password_policy().get("PasswordPolicy"), absent=None
        ),
    }


# ---------------------------------------------------------------------------
# S3  (buckets are global; collect all, note each bucket's region)
# ---------------------------------------------------------------------------
@plugin("s3")
def s3(session: boto3.Session, region: str) -> dict[str, Any]:
    s3c = client(session, "s3", region)
    account_id = session.client("sts").get_caller_identity()["Account"]
    buckets: list[dict[str, Any]] = []
    for b in s3c.list_buckets().get("Buckets", []):
        name = b["Name"]
        loc = optional(lambda n=name: s3c.get_bucket_location(Bucket=n).get("LocationConstraint"))
        bucket_region = loc or "us-east-1"
        bc = client(session, "s3", bucket_region)
        policy_raw = optional(lambda n=name, c=bc: c.get_bucket_policy(Bucket=n).get("Policy"))
        enc = optional(
            lambda n=name, c=bc: c.get_bucket_encryption(Bucket=n).get("ServerSideEncryptionConfiguration")
        )
        pab = optional(
            lambda n=name, c=bc: c.get_public_access_block(Bucket=n).get("PublicAccessBlockConfiguration")
        )
        acl = optional(lambda n=name, c=bc: c.get_bucket_acl(Bucket=n))
        tags = optional(lambda n=name, c=bc: c.get_bucket_tagging(Bucket=n).get("TagSet"), absent=[])
        buckets.append(
            {
                "Name": name,
                "Arn": f"arn:aws:s3:::{name}",
                "Region": bucket_region,
                "Policy": _json(policy_raw),
                "ServerSideEncryptionConfiguration": enc,
                "PublicAccessBlockConfiguration": pab,
                "Acl": {"Grants": (acl or {}).get("Grants", [])} if acl else None,
                "TagSet": tags,
            }
        )
    control = client(session, "s3control", region)
    account_pab = optional(
        lambda: control.get_public_access_block(AccountId=account_id).get("PublicAccessBlockConfiguration")
    )
    return {"buckets": buckets, "account_public_access_block": account_pab}


# ---------------------------------------------------------------------------
# EC2 / VPC
# ---------------------------------------------------------------------------
@plugin("ec2_vpc")
def ec2_vpc(session: boto3.Session, region: str) -> dict[str, Any]:
    ec2 = client(session, "ec2", region)
    instances: list[dict[str, Any]] = []
    for res in paginate(ec2, "describe_instances", "Reservations"):
        for inst in res.get("Instances", []):
            inst["arn"] = f"arn:aws:ec2:{region}:{inst.get('OwnerId', '')}:instance/{inst['InstanceId']}"
            instances.append(inst)
    return {
        "vpcs": paginate(ec2, "describe_vpcs", "Vpcs"),
        "subnets": paginate(ec2, "describe_subnets", "Subnets"),
        "internet_gateways": paginate(ec2, "describe_internet_gateways", "InternetGateways"),
        "route_tables": paginate(ec2, "describe_route_tables", "RouteTables"),
        "network_acls": paginate(ec2, "describe_network_acls", "NetworkAcls"),
        "security_groups": paginate(ec2, "describe_security_groups", "SecurityGroups"),
        "instances": instances,
        "vpc_endpoints": paginate(ec2, "describe_vpc_endpoints", "VpcEndpoints"),
        "flow_logs": paginate(ec2, "describe_flow_logs", "FlowLogs"),
    }


# ---------------------------------------------------------------------------
# EBS (volumes, snapshots, images, account default encryption)
# ---------------------------------------------------------------------------
@plugin("ebs")
def ebs(session: boto3.Session, region: str) -> dict[str, Any]:
    ec2 = client(session, "ec2", region)
    snapshots = paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"])
    for snap in snapshots:
        perms = optional(
            lambda s=snap: ec2.describe_snapshot_attribute(
                SnapshotId=s["SnapshotId"], Attribute="createVolumePermission"
            ).get("CreateVolumePermissions"),
            absent=[],
        )
        snap["CreateVolumePermissions"] = perms or []
    images = paginate(ec2, "describe_images", "Images", Owners=["self"])
    for img in images:
        perms = optional(
            lambda i=img: ec2.describe_image_attribute(
                ImageId=i["ImageId"], Attribute="launchPermission"
            ).get("LaunchPermissions"),
            absent=[],
        )
        img["LaunchPermissions"] = perms or []
    return {
        "volumes": paginate(ec2, "describe_volumes", "Volumes"),
        "snapshots": snapshots,
        "images": images,
        "ebs_encryption_by_default": ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"),
    }


# ---------------------------------------------------------------------------
# KMS
# ---------------------------------------------------------------------------
@plugin("kms")
def kms(session: boto3.Session, region: str) -> dict[str, Any]:
    kmsc = client(session, "kms", region)
    aliases = paginate(kmsc, "list_aliases", "Aliases")
    by_key: dict[str, list] = {}
    for a in aliases:
        if a.get("TargetKeyId"):
            by_key.setdefault(a["TargetKeyId"], []).append(a)
    keys: list[dict[str, Any]] = []
    for k in paginate(kmsc, "list_keys", "Keys"):
        kid = k["KeyId"]
        meta = optional(lambda i=kid: kmsc.describe_key(KeyId=i).get("KeyMetadata"), absent={}) or {}
        policy = optional(lambda i=kid: kmsc.get_key_policy(KeyId=i, PolicyName="default").get("Policy"))
        rotation = optional(
            lambda i=kid: kmsc.get_key_rotation_status(KeyId=i).get("KeyRotationEnabled"), absent=None
        )
        grants = optional(lambda i=kid: paginate(kmsc, "list_grants", "Grants", KeyId=i), absent=[])
        keys.append(
            {
                "KeyId": kid,
                "Arn": meta.get("Arn") or k.get("KeyArn"),
                "KeyManager": meta.get("KeyManager"),
                "KeyState": meta.get("KeyState"),
                "KeyRotationEnabled": rotation,
                "Policy": _json(policy),
                "Grants": grants or [],
                "Aliases": by_key.get(kid, []),
            }
        )
    return {"keys": keys}


# ---------------------------------------------------------------------------
# Lambda
# ---------------------------------------------------------------------------
@plugin("lambda")
def lambda_(session: boto3.Session, region: str) -> dict[str, Any]:
    lam = client(session, "lambda", region)
    functions = paginate(lam, "list_functions", "Functions")
    for fn in functions:
        name = fn["FunctionName"]
        url = optional(lambda n=name: lam.get_function_url_config(FunctionName=n))
        if url:
            fn["UrlConfigs"] = [{"FunctionUrl": url.get("FunctionUrl"), "AuthType": url.get("AuthType")}]
        tags = optional(lambda a=fn["FunctionArn"]: lam.list_tags(Resource=a).get("Tags"), absent={})
        fn["Tags"] = tags or {}
    return {"functions": functions}


# ---------------------------------------------------------------------------
# API Gateway (v2 HTTP + v1 REST)
# ---------------------------------------------------------------------------
@plugin("apigw")
def apigw(session: boto3.Session, region: str) -> dict[str, Any]:
    v2 = client(session, "apigatewayv2", region)
    apis: list[dict[str, Any]] = []
    for api in v2.get_apis().get("Items", []):
        aid = api["ApiId"]
        api["Routes"] = v2.get_routes(ApiId=aid).get("Items", [])
        api["Integrations"] = v2.get_integrations(ApiId=aid).get("Items", [])
        api["Authorizers"] = v2.get_authorizers(ApiId=aid).get("Items", [])
        apis.append(api)

    v1 = client(session, "apigateway", region)
    rest: list[dict[str, Any]] = []
    for api in paginate(v1, "get_rest_apis", "items"):
        aid = api["id"]
        resources = paginate(v1, "get_resources", "items", restApiId=aid, embed=["methods"])
        api["resources"] = resources
        rest.append(api)
    return {"apis": apis, "rest_apis": rest}


# ---------------------------------------------------------------------------
# DynamoDB
# ---------------------------------------------------------------------------
@plugin("dynamodb")
def dynamodb(session: boto3.Session, region: str) -> dict[str, Any]:
    ddb = client(session, "dynamodb", region)
    tables: list[dict[str, Any]] = []
    for name in paginate(ddb, "list_tables", "TableNames"):
        desc = ddb.describe_table(TableName=name).get("Table", {})
        desc["ContinuousBackups"] = optional(
            lambda n=name: ddb.describe_continuous_backups(TableName=n).get("ContinuousBackupsDescription"),
            absent={},
        )
        arn = desc.get("TableArn")
        desc["Tags"] = optional(lambda a=arn: ddb.list_tags_of_resource(ResourceArn=a).get("Tags"), absent=[])
        tables.append(desc)
    return {"tables": tables}


# ---------------------------------------------------------------------------
# Secrets Manager (+ SSM parameters metadata)
# ---------------------------------------------------------------------------
@plugin("secrets_ssm")
def secrets_ssm(session: boto3.Session, region: str) -> dict[str, Any]:
    sm = client(session, "secretsmanager", region)
    secrets = paginate(sm, "list_secrets", "SecretList")
    for s in secrets:
        s["ResourcePolicy"] = _json(
            optional(lambda a=s["ARN"]: sm.get_resource_policy(SecretId=a).get("ResourcePolicy"))
        )
    ssm = client(session, "ssm", region)
    params = optional(lambda: paginate(ssm, "describe_parameters", "Parameters"), absent=[])
    return {"secrets": secrets, "parameters": params or []}


# ---------------------------------------------------------------------------
# SQS + SNS
# ---------------------------------------------------------------------------
@plugin("messaging")
def messaging(session: boto3.Session, region: str) -> dict[str, Any]:
    sqs = client(session, "sqs", region)
    queues: list[dict[str, Any]] = []
    for url in sqs.list_queues().get("QueueUrls", []):
        attrs = (
            optional(
                lambda u=url: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["All"]).get("Attributes"),
                absent={},
            )
            or {}
        )
        queues.append(
            {"QueueUrl": url, "QueueArn": attrs.get("QueueArn"), "Policy": _json(attrs.get("Policy"))}
        )
    sns = client(session, "sns", region)
    topics: list[dict[str, Any]] = []
    for t in paginate(sns, "list_topics", "Topics"):
        arn = t["TopicArn"]
        attrs = (
            optional(lambda a=arn: sns.get_topic_attributes(TopicArn=a).get("Attributes"), absent={}) or {}
        )
        topics.append({"TopicArn": arn, "Policy": _json(attrs.get("Policy"))})
    return {"queues": queues, "topics": topics}


# ---------------------------------------------------------------------------
# RDS
# ---------------------------------------------------------------------------
@plugin("rds")
def rds(session: boto3.Session, region: str) -> dict[str, Any]:
    rdsc = client(session, "rds", region)
    return {"instances": paginate(rdsc, "describe_db_instances", "DBInstances")}


# ---------------------------------------------------------------------------
# Logging: CloudTrail trails (+ status) and Config recorders (+ recording status)
# ---------------------------------------------------------------------------
@plugin("logging")
def logging_(session: boto3.Session, region: str) -> dict[str, Any]:
    ct = client(session, "cloudtrail", region)
    trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
    for trail in trails:
        name = trail.get("TrailARN") or trail["Name"]
        status = optional(lambda n=name: ct.get_trail_status(Name=n), absent={}) or {}
        trail["IsLogging"] = status.get("IsLogging")

    cfg = client(session, "config", region)
    recorders = (
        optional(lambda: cfg.describe_configuration_recorders().get("ConfigurationRecorders"), absent=[])
        or []
    )
    statuses = (
        optional(
            lambda: cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus"),
            absent=[],
        )
        or []
    )
    recording = {s["name"]: s.get("recording") for s in statuses}
    config_recorders = [{"name": r["name"], "recording": recording.get(r["name"])} for r in recorders]
    return {"trails": trails, "config_recorders": config_recorders}


# ---------------------------------------------------------------------------
def _json(value: Any) -> Any:
    """Parse a JSON policy string into a dict. Policies arrive as strings from several APIs; the
    checks and evaluator expect dicts. A value that is already a dict (or None) is returned as is."""
    if isinstance(value, str):
        import json

        try:
            return json.loads(value)
        except ValueError:
            return value
    return value
