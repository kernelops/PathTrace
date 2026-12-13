"""C20: a network ACL allows inbound admin ports (22, 3389) from anywhere.

Network ACL rules are evaluated in rule-number order and the first rule that matches wins. A rule
matches "from anywhere" only when its CIDR is 0.0.0.0/0 or ::/0, so a narrower rule is skipped.
"""

from collections.abc import Iterator
from typing import Any

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import WORLD_V4, WORLD_V6, fallback_arn

ADMIN_PORTS = (22, 3389)


def _covers(entry: dict[str, Any], port: int) -> bool:
    if entry.get("Protocol") == "-1":
        return True
    if entry.get("Protocol") != "6":  # only TCP carries SSH and RDP
        return False
    ports = entry.get("PortRange") or {}
    return ports.get("From", 0) <= port <= ports.get("To", 65535)


def exposed_ports(entries: list[dict[str, Any]]) -> list[int]:
    ingress = sorted((e for e in entries if not e.get("Egress")), key=lambda e: e["RuleNumber"])
    exposed = []
    for port in ADMIN_PORTS:
        for entry in ingress:
            from_anywhere = entry.get("CidrBlock") == WORLD_V4 or entry.get("Ipv6CidrBlock") == WORLD_V6
            if from_anywhere and _covers(entry, port):
                if entry.get("RuleAction") == "allow":
                    exposed.append(port)
                break  # first match decides
    return exposed


@check("C20")
def nacl_allows_admin_ports(ctx: ScanContext) -> Iterator[Hit]:
    for acl in ctx.require("ec2_vpc", "network_acls"):
        ports = exposed_ports(acl.get("Entries") or [])
        if ports:
            arn = acl.get("arn") or fallback_arn(
                ctx.region, "ec2", f"network-acl/{acl['NetworkAclId']}", acl.get("OwnerId")
            )
            yield Hit(
                arn, {"NetworkAclId": acl["NetworkAclId"], "IsDefault": acl.get("IsDefault"), "ports": ports}
            )
