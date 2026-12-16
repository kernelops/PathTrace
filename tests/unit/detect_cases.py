"""A positive and a negative sample event for each of the 20 detection rules.

The samples are EventBridge envelopes, the shape `aws events test-event-pattern` takes, so the committed
JSON in `data/fixtures/detections/` doubles as the input for Nishant's `scripts/check_patterns.sh` (handoff
H7). They are hand-made from CloudTrail's documented record shapes until the recorded events (H4, H8)
arrive. A windowed rule (D12, D19) has a list of events, because a burst is the signal.

Run `python -m tests.unit.detect_cases --write` to regenerate the files. A test fails when they are out of
date.

* a positive makes the rule fire, in the pattern and the predicate;
* a negative is a near miss where the rule does not fire. Where it can be, the negative still passes the
  EventBridge pattern, so the file also proves that the predicate adds precision the pattern lacks.
"""

import json
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pathtrace.detect.context import Context

ACCOUNT = "111122223333"
REGION = "ap-southeast-2"
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "fixtures" / "detections"
T0 = datetime(2026, 12, 2, 14, 7, 11, tzinfo=UTC)
API, SIGN_IN = "AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"

ATTACKER_IP, LAB_IP = "198.51.100.7", "203.0.113.10"  # documentation ranges stand in for real addresses
INSTANCE_ID, INSTANCE_IP = "i-0abc123def4567890", "203.0.113.25"
OTHER_IP = "203.0.113.99"  # not on the OTX list, not an instance address
PRIVILEGED_ROLE = f"arn:aws:iam::{ACCOUNT}:role/pathtrace/dev-fn-role"
LOW_ROLE = f"arn:aws:iam::{ACCOUNT}:role/pathtrace/pt-low-role"
APP_ROLE = f"arn:aws:iam::{ACCOUNT}:role/pathtrace/app-role"
SENSITIVE = "pt-customer-data-suffix"

CONTEXT = Context(
    account_id=ACCOUNT,
    privileged_roles=frozenset({PRIVILEGED_ROLE}),
    privileged_functions=frozenset({"admin-fn"}),
    instance_ips={INSTANCE_ID: frozenset({INSTANCE_IP})},
    sensitive_buckets=frozenset({SENSITIVE}),
    baseline_principals=frozenset({APP_ROLE}),
    secret_readers=frozenset({APP_ROLE}),
    broad_readers=frozenset({f"arn:aws:iam::{ACCOUNT}:role/pt-reader"}),
    otx_pulses={ATTACKER_IP: 12},
)


# ---------- building records and envelopes ----------


def uid(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"pathtrace/detections/{name}"))


def user(name: str = "dev-priya") -> dict[str, Any]:
    return {
        "type": "IAMUser",
        "principalId": "AIDADEVPRIYA000000001",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/pathtrace/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": "ASIA-REDACTED",
        "userName": name,
    }


def role_session(role: str = "app-role", session: str = "session-1") -> dict[str, Any]:
    return {
        "type": "AssumedRole",
        "principalId": f"AROAEXAMPLE000000001:{session}",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
        "accountId": ACCOUNT,
        "accessKeyId": "ASIA-REDACTED",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/pathtrace/{role}",
                "accountId": ACCOUNT,
            }
        },
    }


def root_user() -> dict[str, Any]:
    return {
        "type": "Root",
        "principalId": ACCOUNT,
        "arn": f"arn:aws:iam::{ACCOUNT}:root",
        "accountId": ACCOUNT,
    }


# AWS records IAM calls and console sign-ins in us-east-1, whatever region the account uses
# (docs/aws-account-notes.md). Every other service is recorded in the account's own region.
GLOBAL_REGION = "us-east-1"
GLOBAL_SOURCES = frozenset({"iam.amazonaws.com", "signin.amazonaws.com"})


def region_of(source: str) -> str:
    return GLOBAL_REGION if source in GLOBAL_SOURCES else REGION


def record(
    name: str,
    source: str,
    operation: str,
    *,
    identity: dict[str, Any] | None = None,
    request: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
    error: str | None = None,
    ip: str = LAB_IP,
    agent: str = "aws-cli/2.22.0",
    additional: dict[str, Any] | None = None,
    resources: list[str] | None = None,
    at: datetime = T0,
    read_only: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "eventVersion": "1.10",
        "userIdentity": identity or user(),
        "eventTime": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": operation,
        "awsRegion": region_of(source),
        "sourceIPAddress": ip,
        "userAgent": agent,
        "requestParameters": request,
        "responseElements": response,
        "requestID": uid(name + "-request"),
        "eventID": uid(name),
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if error:
        out["errorCode"], out["errorMessage"] = error, "The request failed."
    if additional is not None:
        out["additionalEventData"] = additional
    if resources:
        out["resources"] = [{"accountId": ACCOUNT, "type": "AWS::Resource", "ARN": arn} for arn in resources]
    return out


def envelope(rec: dict[str, Any], detail_type: str = API) -> dict[str, Any]:
    """The event EventBridge delivers for a CloudTrail record."""
    return {
        "version": "0",
        "id": uid("envelope-" + rec["eventID"]),
        "detail-type": detail_type,
        "source": "aws." + rec["eventSource"].split(".")[0],
        "account": ACCOUNT,
        "time": rec["eventTime"],
        "region": rec["awsRegion"],
        "resources": [r["ARN"] for r in rec.get("resources", [])],
        "detail": rec,
    }


def perm(port: int, cidr: str = "0.0.0.0/0") -> dict[str, Any]:
    return {
        "items": [
            {"ipProtocol": "tcp", "fromPort": port, "toPort": port, "ipRanges": {"items": [{"cidrIp": cidr}]}}
        ]
    }


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def admin_doc() -> dict[str, Any]:
    return policy({"Effect": "Allow", "Action": "*", "Resource": "*"})


def burst(prefix: str, count: int, step: int, make: Any) -> list[dict[str, Any]]:
    return [envelope(make(f"{prefix}-{n}", T0 + timedelta(seconds=n * step))) for n in range(count)]


# ---------- the cases ----------


def cases() -> dict[str, dict[str, Any]]:
    sg = "sg-0a1b2c3d4e5f60718"
    snapshot = {"snapshotId": "snap-0123456789abcdef0", "attributeType": "CREATE_VOLUME_PERMISSION"}
    out: dict[str, dict[str, Any]] = {}

    def add(rule: str, positive: Any, negative: Any) -> None:
        out[rule] = {"positive": positive, "negative": negative}

    def one(name: str, source: str, operation: str, **kw: Any) -> dict[str, Any]:
        return envelope(record(name, source, operation, **kw))

    add(
        "PT-D01",
        one("d01-pos", "cloudtrail.amazonaws.com", "StopLogging", request={"name": "pt-evidence-trail"}),
        one(
            "d01-neg",
            "cloudtrail.amazonaws.com",
            "UpdateTrail",
            request={
                "name": "pt-evidence-trail",
                "isMultiRegionTrail": True,
                "enableLogFileValidation": True,
            },
        ),
    )
    add(
        "PT-D02",
        one(
            "d02-pos",
            "ec2.amazonaws.com",
            "DeleteFlowLogs",
            request={"DeleteFlowLogsRequest": {"FlowLogId": {"content": "fl-0123"}}},
        ),
        one("d02-neg", "ec2.amazonaws.com", "DeleteFlowLogs", error="Client.UnauthorizedOperation"),
    )
    add(
        "PT-D03",
        one(
            "d03-pos",
            "ec2.amazonaws.com",
            "AuthorizeSecurityGroupIngress",
            request={"groupId": sg, "ipPermissions": perm(22)},
            resources=[f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/{sg}"],
            agent="console.amazonaws.com",
        ),
        one(
            "d03-neg",
            "ec2.amazonaws.com",
            "AuthorizeSecurityGroupIngress",
            request={"groupId": sg, "ipPermissions": perm(443)},
        ),
    )
    add(
        "PT-D04",
        one(
            "d04-pos",
            "s3.amazonaws.com",
            "PutBucketPublicAccessBlock",
            request={
                "bucketName": SENSITIVE,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": False,
                },
            },
        ),
        one(
            "d04-neg",
            "s3.amazonaws.com",
            "PutBucketPublicAccessBlock",
            request={
                "bucketName": SENSITIVE,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        ),
    )
    add(
        "PT-D05",
        one("d05-pos", "iam.amazonaws.com", "CreateAccessKey", request={"userName": "victim"}),
        one("d05-neg", "iam.amazonaws.com", "CreateAccessKey", request=None),
    )
    add(
        "PT-D06",
        one(
            "d06-pos",
            "iam.amazonaws.com",
            "AttachRolePolicy",
            request={"roleName": "web-role", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        one(
            "d06-neg",
            "iam.amazonaws.com",
            "AttachRolePolicy",
            request={"roleName": "web-role", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        ),
    )
    add(
        "PT-D07",
        one(
            "d07-pos",
            "iam.amazonaws.com",
            "CreatePolicyVersion",
            request={
                "policyArn": f"arn:aws:iam::{ACCOUNT}:policy/pathtrace/ci-policy",
                "policyDocument": json.dumps(admin_doc()),
                "setAsDefault": True,
            },
        ),
        one(
            "d07-neg",
            "iam.amazonaws.com",
            "CreatePolicyVersion",
            request={
                "policyArn": f"arn:aws:iam::{ACCOUNT}:policy/pathtrace/ci-policy",
                "setAsDefault": True,
                "policyDocument": json.dumps(
                    policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/*"})
                ),
            },
        ),
    )
    add(
        "PT-D08",
        one(
            "d08-pos",
            "iam.amazonaws.com",
            "UpdateAssumeRolePolicy",
            request={
                "roleName": "partner-role",
                "policyDocument": json.dumps(
                    policy({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
                ),
            },
        ),
        one(
            "d08-neg",
            "iam.amazonaws.com",
            "UpdateAssumeRolePolicy",
            request={
                "roleName": "partner-role",
                "policyDocument": json.dumps(
                    policy(
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/pathtrace/app-role"},
                            "Action": "sts:AssumeRole",
                        }
                    )
                ),
            },
        ),
    )
    add(
        "PT-D09",
        envelope(
            record(
                "d09-pos",
                "signin.amazonaws.com",
                "ConsoleLogin",
                response={"ConsoleLogin": "Success"},
                additional={"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com/console/home"},
                agent="Mozilla/5.0",
            ),
            SIGN_IN,
        ),
        envelope(
            record(
                "d09-neg",
                "signin.amazonaws.com",
                "ConsoleLogin",
                response={"ConsoleLogin": "Success"},
                additional={"MFAUsed": "Yes"},
                agent="Mozilla/5.0",
            ),
            SIGN_IN,
        ),
    )
    add(
        "PT-D10",
        envelope(
            record(
                "d10-pos",
                "signin.amazonaws.com",
                "ConsoleLogin",
                ip=ATTACKER_IP,
                response={"ConsoleLogin": "Success"},
                additional={"MFAUsed": "Yes"},
                agent="Mozilla/5.0",
            ),
            SIGN_IN,
        ),
        envelope(
            record(
                "d10-neg",
                "signin.amazonaws.com",
                "ConsoleLogin",
                ip=LAB_IP,
                response={"ConsoleLogin": "Success"},
                additional={"MFAUsed": "Yes"},
                agent="Mozilla/5.0",
            ),
            SIGN_IN,
        ),
    )
    stolen = role_session("web-role", INSTANCE_ID)
    add(
        "PT-D11",
        one("d11-pos", "s3.amazonaws.com", "ListBuckets", identity=stolen, ip=OTHER_IP, read_only=True),
        one("d11-neg", "s3.amazonaws.com", "ListBuckets", identity=stolen, ip=INSTANCE_IP, read_only=True),
    )
    scanner = user("recon-user")
    add(
        "PT-D12",
        burst(
            "d12-pos",
            25,
            5,
            lambda n, at: record(
                n, "ec2.amazonaws.com", "DescribeInstances", identity=scanner, at=at, read_only=True
            ),
        ),
        burst(
            "d12-neg",
            5,
            300,
            lambda n, at: record(
                n, "ec2.amazonaws.com", "DescribeInstances", identity=scanner, at=at, read_only=True
            ),
        ),
    )
    add(
        "PT-D13",
        one(
            "d13-pos",
            "secretsmanager.amazonaws.com",
            "GetSecretValue",
            identity=role_session("batch-role"),
            request={"secretId": "db-creds"},
            read_only=True,
        ),
        one(
            "d13-neg",
            "secretsmanager.amazonaws.com",
            "GetSecretValue",
            identity=role_session("app-role"),
            request={"secretId": "db-creds"},
            read_only=True,
        ),
    )
    add(
        "PT-D14",
        one(
            "d14-pos",
            "ec2.amazonaws.com",
            "ModifySnapshotAttribute",
            request={**snapshot, "createVolumePermission": {"add": {"items": [{"group": "all"}]}}},
        ),
        one(
            "d14-neg",
            "ec2.amazonaws.com",
            "ModifySnapshotAttribute",
            request={**snapshot, "createVolumePermission": {"remove": {"items": [{"group": "all"}]}}},
        ),
    )
    key = {"keyId": "1234abcd-12ab-34cd-56ef-1234567890ab"}
    add(
        "PT-D15",
        one("d15-pos", "kms.amazonaws.com", "ScheduleKeyDeletion", request={**key, "pendingWindowInDays": 7}),
        one(
            "d15-neg",
            "kms.amazonaws.com",
            "ScheduleKeyDeletion",
            request={**key, "pendingWindowInDays": 7},
            error="AccessDeniedException",
        ),
    )
    add(
        "PT-D16",
        one(
            "d16-pos",
            "lambda.amazonaws.com",
            "CreateFunction20150331",
            request={"functionName": "pt-p6-escalate", "role": PRIVILEGED_ROLE, "runtime": "python3.12"},
        ),
        one(
            "d16-neg",
            "lambda.amazonaws.com",
            "CreateFunction20150331",
            request={"functionName": "pt-p6-escalate", "role": LOW_ROLE, "runtime": "python3.12"},
        ),
    )
    add(
        "PT-D17",
        one(
            "d17-pos",
            "ec2.amazonaws.com",
            "ModifyInstanceMetadataOptions",
            request={"instanceId": INSTANCE_ID, "httpTokens": "optional", "httpEndpoint": "enabled"},
        ),
        one(
            "d17-neg",
            "ec2.amazonaws.com",
            "ModifyInstanceMetadataOptions",
            request={"instanceId": INSTANCE_ID, "httpTokens": "required", "httpEndpoint": "enabled"},
        ),
    )
    add(
        "PT-D18",
        one(
            "d18-pos",
            "config.amazonaws.com",
            "StopConfigurationRecorder",
            request={"configurationRecorderName": "pt-recorder"},
        ),
        one(
            "d18-neg",
            "config.amazonaws.com",
            "StopConfigurationRecorder",
            request={"configurationRecorderName": "pt-recorder"},
            error="AccessDeniedException",
        ),
    )

    def reader(who: dict[str, Any]) -> Any:
        return lambda n, at: record(
            n,
            "s3.amazonaws.com",
            "GetObject",
            identity=who,
            at=at,
            request={"bucketName": SENSITIVE, "key": "customers.csv"},
            resources=[f"arn:aws:s3:::{SENSITIVE}/customers.csv"],
            read_only=True,
        )

    add(
        "PT-D19",
        burst("d19-pos", 30, 4, reader(role_session("batch-role"))),
        burst("d19-neg", 30, 4, reader(role_session("app-role"))),
    )
    add(
        "PT-D20",
        one(
            "d20-pos",
            "lambda.amazonaws.com",
            "UpdateFunctionUrlConfig20150331v2",
            request={"functionName": "url-fn", "authType": "NONE"},
        ),
        one(
            "d20-neg",
            "lambda.amazonaws.com",
            "UpdateFunctionUrlConfig20150331v2",
            request={"functionName": "url-fn", "authType": "AWS_IAM"},
        ),
    )
    return out


# ---------- samples for the rules that are fed by polling LookupEvents (docs/aws-account-notes.md) ----------

POLLED_RULES = ("PT-D05", "PT-D06", "PT-D07", "PT-D08", "PT-D09", "PT-D10", "PT-D11")


def lookup_item(rec: dict[str, Any]) -> dict[str, Any]:
    """One item of a CloudTrail `LookupEvents` answer: a summary plus the record as a string."""
    who = rec["userIdentity"]
    return {
        "EventId": rec["eventID"],
        "EventName": rec["eventName"],
        "ReadOnly": str(bool(rec.get("readOnly"))).lower(),
        "AccessKeyId": who.get("accessKeyId", ""),
        "EventTime": rec["eventTime"],
        "EventSource": rec["eventSource"],
        "Username": who.get("userName") or str(who.get("arn", "")).rsplit("/", 1)[-1],
        "Resources": [
            {"ResourceType": r["type"], "ResourceName": r["ARN"]} for r in rec.get("resources", [])
        ],
        "CloudTrailEvent": json.dumps(rec, sort_keys=True),
    }


def polled_cases() -> dict[str, dict[str, Any]]:
    """The positive and negative sample of each polled rule, as `LookupEvents` items.

    D05 to D10 reuse the EventBridge samples, which are IAM and sign-in calls already recorded in us-east-1.
    D11 watches calls of every service, so it gets its own: stolen instance credentials used against IAM.
    """
    out: dict[str, dict[str, Any]] = {}
    for rule, case in cases().items():
        if rule in POLLED_RULES and rule != "PT-D11":
            out[rule] = {kind: lookup_item(case[kind]["detail"]) for kind in ("positive", "negative")}
    stolen = role_session("web-role", INSTANCE_ID)
    out["PT-D11"] = {
        "positive": lookup_item(
            record(
                "d11-iam-pos", "iam.amazonaws.com", "ListRoles", identity=stolen, ip=OTHER_IP, read_only=True
            )
        ),
        "negative": lookup_item(
            record(
                "d11-iam-neg",
                "iam.amazonaws.com",
                "ListRoles",
                identity=stolen,
                ip=INSTANCE_IP,
                read_only=True,
            )
        ),
    }
    return out


def files() -> dict[str, str]:
    """File name to contents, for everything in `data/fixtures/detections/`."""
    out = {"context.json": json.dumps(CONTEXT.to_dict(), indent=2) + "\n"}
    for rule, case in cases().items():
        for kind in ("positive", "negative"):
            out[f"{rule}.{kind}.json"] = json.dumps(case[kind], indent=2) + "\n"
    # Named `polled-positive`, not `.positive.json`, so check_patterns.sh does not run them against a pattern.
    for rule, case in polled_cases().items():
        for kind in ("positive", "negative"):
            out[f"{rule}.polled-{kind}.json"] = json.dumps(case[kind], indent=2) + "\n"
    return out


def write() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in files().items():
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files())} files to {OUT}")


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        print(__doc__)
