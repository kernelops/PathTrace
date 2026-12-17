"""The sweeper: list anything in the account that is billed by the hour, so a session never ends
with something left running by mistake. Read-only. `pathtrace sweep` prints the list and exits
non-zero if anything is found, so it can gate the end of a session (see the Makefile `sweep` target).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from pathtrace.collect.base import optional, paginate

# The sweep is the check that nothing is still billing, so it must not hang on a bad connection: give up on a
# stalled call after a few seconds and say so, instead of waiting for ever (and never read that as "clean").
SWEEP_CFG = Config(connect_timeout=8, read_timeout=30, retries={"mode": "standard", "max_attempts": 3})

# A service the account's SCP or this role is not allowed to read cannot be billing anything, so the
# sweep skips it and says so, instead of failing. On the Free plan an SCP explicitly denies several
# managed services (GuardDuty, WAF and others); that is expected, not a problem to stop on.
_DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthFailure")


def _c(session: boto3.Session, service: str, region: str) -> Any:
    return session.client(service, region_name=region, config=SWEEP_CFG)


def find_billable(session: boto3.Session, region: str) -> tuple[list[dict[str, str]], list[str]]:
    """Return (rows, skipped): one row per billable-while-idle resource still present, and the names
    of services the sweep could not read because a policy blocks them (so they hold nothing billable)."""
    found: list[dict[str, str]] = []
    skipped: list[str] = []

    def add(kind: str, ident: str, note: str = "") -> None:
        found.append({"kind": kind, "id": ident, "note": note})

    def reachable(service: str, call: Callable[[], Any], *, absent: Any) -> Any:
        """A sweep read that treats a policy block as 'nothing here', noting the service as skipped.
        A missing field (the call returns None) is coalesced to the `absent` default."""
        try:
            result = optional(call, absent=absent)
        except ClientError as err:
            if err.response.get("Error", {}).get("Code") in _DENIED:
                if service not in skipped:
                    skipped.append(service)
                return absent
            raise
        return result if result is not None else absent

    ec2 = _c(session, "ec2", region)

    for res in reachable("ec2", lambda: paginate(ec2, "describe_instances", "Reservations"), absent=[]):
        for inst in res.get("Instances", []):
            state = (inst.get("State") or {}).get("Name")
            if state not in ("terminated", "shutting-down"):
                add("ec2 instance", inst["InstanceId"], f"state={state}")

    for addr in reachable("ec2", lambda: ec2.describe_addresses().get("Addresses"), absent=[]):
        if not addr.get("AssociationId"):
            add("elastic ip (idle)", addr.get("AllocationId", addr.get("PublicIp", "?")))

    for nat in reachable("ec2", lambda: paginate(ec2, "describe_nat_gateways", "NatGateways"), absent=[]):
        if nat.get("State") not in ("deleted", "deleting"):
            add("nat gateway", nat["NatGatewayId"], "billed per hour, no free tier")

    for ep in reachable("ec2", lambda: paginate(ec2, "describe_vpc_endpoints", "VpcEndpoints"), absent=[]):
        if ep.get("VpcEndpointType") in ("Interface", "GatewayLoadBalancer"):
            add("interface vpc endpoint", ep["VpcEndpointId"], "billed per hour")

    for vol in reachable("ec2", lambda: paginate(ec2, "describe_volumes", "Volumes"), absent=[]):
        add("ebs volume", vol["VolumeId"], f"{vol.get('Size')} GiB")

    snaps = reachable(
        "ec2", lambda: paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"]), absent=[]
    )
    for snap in snaps:
        add("ebs snapshot", snap["SnapshotId"])

    rds = _c(session, "rds", region)
    for db in reachable("rds", lambda: paginate(rds, "describe_db_instances", "DBInstances"), absent=[]):
        add("rds instance", db["DBInstanceIdentifier"], f"status={db.get('DBInstanceStatus')}")

    elbv2 = _c(session, "elbv2", region)
    lbs = reachable("elbv2", lambda: paginate(elbv2, "describe_load_balancers", "LoadBalancers"), absent=[])
    for lb in lbs:
        add("load balancer", lb.get("LoadBalancerName", "?"))

    kms = _c(session, "kms", region)
    for k in reachable("kms", lambda: paginate(kms, "list_keys", "Keys"), absent=[]):
        meta = reachable("kms", lambda i=k["KeyId"]: kms.describe_key(KeyId=i).get("KeyMetadata"), absent={})
        if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") not in (
            "PendingDeletion",
            "Disabled",
        ):
            add("kms key (customer)", k["KeyId"], "~$1/month until deletion is scheduled")

    sm = _c(session, "secretsmanager", region)
    for s in reachable("secretsmanager", lambda: paginate(sm, "list_secrets", "SecretList"), absent=[]):
        add("secret", s.get("Name", s.get("ARN", "?")), "$0.40/month")

    cfg = _c(session, "config", region)
    recorders = reachable(
        "config",
        lambda: cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus"),
        absent=[],
    )
    for r in recorders:
        if r.get("recording"):
            add("config recorder (recording)", r.get("name", "?"), "billed per configuration item")

    wafv2 = _c(session, "wafv2", region)
    acls = reachable("wafv2", lambda: wafv2.list_web_acls(Scope="REGIONAL").get("WebACLs"), absent=[])
    for acl in acls:
        add("waf web acl", acl.get("Name", "?"), "billed per month")

    gd = _c(session, "guardduty", region)
    for det in reachable("guardduty", lambda: gd.list_detectors().get("DetectorIds"), absent=[]):
        add("guardduty detector", det)

    return found, skipped
