"""The sweeper: list anything in the account that is billed by the hour, so a session never ends
with something left running by mistake. Read-only. `pathtrace sweep` prints the list and exits
non-zero if anything is found, so it can gate the end of a session (see the Makefile `sweep` target).
"""

from __future__ import annotations

from typing import Any

import boto3

from pathtrace.collect.base import BOTO_CFG, optional, paginate


def _c(session: boto3.Session, service: str, region: str) -> Any:
    return session.client(service, region_name=region, config=BOTO_CFG)


def find_billable(session: boto3.Session, region: str) -> list[dict[str, str]]:
    """Return one row per billable-while-idle resource still present."""
    found: list[dict[str, str]] = []

    def add(kind: str, ident: str, note: str = "") -> None:
        found.append({"kind": kind, "id": ident, "note": note})

    ec2 = _c(session, "ec2", region)

    for res in optional(lambda: paginate(ec2, "describe_instances", "Reservations"), absent=[]) or []:
        for inst in res.get("Instances", []):
            state = (inst.get("State") or {}).get("Name")
            if state not in ("terminated", "shutting-down"):
                add("ec2 instance", inst["InstanceId"], f"state={state}")

    for addr in optional(lambda: ec2.describe_addresses().get("Addresses"), absent=[]) or []:
        if not addr.get("AssociationId"):
            add("elastic ip (idle)", addr.get("AllocationId", addr.get("PublicIp", "?")))

    for nat in optional(lambda: paginate(ec2, "describe_nat_gateways", "NatGateways"), absent=[]) or []:
        if nat.get("State") not in ("deleted", "deleting"):
            add("nat gateway", nat["NatGatewayId"], "billed per hour, no free tier")

    for ep in optional(lambda: paginate(ec2, "describe_vpc_endpoints", "VpcEndpoints"), absent=[]) or []:
        if ep.get("VpcEndpointType") in ("Interface", "GatewayLoadBalancer"):
            add("interface vpc endpoint", ep["VpcEndpointId"], "billed per hour")

    for vol in optional(lambda: paginate(ec2, "describe_volumes", "Volumes"), absent=[]) or []:
        add("ebs volume", vol["VolumeId"], f"{vol.get('Size')} GiB")

    snaps = optional(lambda: paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"]), absent=[])
    for snap in snaps or []:
        add("ebs snapshot", snap["SnapshotId"])

    rds = _c(session, "rds", region)
    for db in optional(lambda: paginate(rds, "describe_db_instances", "DBInstances"), absent=[]) or []:
        add("rds instance", db["DBInstanceIdentifier"], f"status={db.get('DBInstanceStatus')}")

    elbv2 = _c(session, "elbv2", region)
    for lb in optional(lambda: paginate(elbv2, "describe_load_balancers", "LoadBalancers"), absent=[]) or []:
        add("load balancer", lb.get("LoadBalancerName", "?"))

    kms = _c(session, "kms", region)
    for k in optional(lambda: paginate(kms, "list_keys", "Keys"), absent=[]) or []:
        meta = optional(lambda i=k["KeyId"]: kms.describe_key(KeyId=i).get("KeyMetadata"), absent={}) or {}
        if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") not in (
            "PendingDeletion",
            "Disabled",
        ):
            add("kms key (customer)", k["KeyId"], "~$1/month until deletion is scheduled")

    sm = _c(session, "secretsmanager", region)
    for s in optional(lambda: paginate(sm, "list_secrets", "SecretList"), absent=[]) or []:
        add("secret", s.get("Name", s.get("ARN", "?")), "$0.40/month")

    cfg = _c(session, "config", region)
    recorders = (
        optional(
            lambda: cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus"),
            absent=[],
        )
        or []
    )
    for r in recorders:
        if r.get("recording"):
            add("config recorder (recording)", r.get("name", "?"), "billed per configuration item")

    wafv2 = _c(session, "wafv2", region)
    acls = optional(lambda: wafv2.list_web_acls(Scope="REGIONAL").get("WebACLs"), absent=[]) or []
    for acl in acls:
        add("waf web acl", acl.get("Name", "?"), "billed per month")

    gd = _c(session, "guardduty", region)
    for det in optional(lambda: gd.list_detectors().get("DetectorIds"), absent=[]) or []:
        add("guardduty detector", det)

    return found
