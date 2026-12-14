"""Can the internet reach an instance? (build.md Phase 4, step 3.)

The internet reaches an instance on a port when all of these hold:

1. the instance has a public address (IPv4 public or Elastic IP, or an IPv6 address);
2. its subnet's route table sends 0.0.0.0/0 (or ::/0) to an internet gateway;
3. the subnet's network ACL allows the port in, and allows return traffic out on an ephemeral port
   (network ACLs are stateless and are evaluated in rule-number order, first match wins);
4. a security group on the instance allows the port in from 0.0.0.0/0 (or ::/0).

Only world-open rules count. A rule for one named public address is "restricted", not open, and is
reported by the posture checks rather than modelled as an internet path. A network ACL rule counts as
matching "the internet" only when its CIDR covers the whole internet; a narrower rule says nothing about an
arbitrary attacker.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pathtrace.posture.helpers import WORLD_V4, WORLD_V6, as_list

ADMIN_PORTS = (22, 3389)
EPHEMERAL_SAMPLE = (1024, 32768, 49152, 65535)
_PROTOCOL = {"tcp": "6", "udp": "17", "-1": "-1"}


@dataclass(frozen=True)
class Exposure:
    """A world-open security group rule that reaches an instance through the whole network path."""

    instance_id: str
    group_id: str
    protocol: str  # "tcp", "udp" or "-1"
    from_port: int | None
    to_port: int | None
    family: str  # "v4" or "v6"
    ports: tuple[int, ...]  # the sampled ports the network ACL lets through (always includes a usable one)
    evidence: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False)

    @property
    def admin_ports(self) -> tuple[int, ...]:
        return tuple(p for p in self.ports if p in ADMIN_PORTS)

    @property
    def key(self) -> str:
        """A short name for the rule, used as the edge key: `tcp/22`, `tcp/80-90`, `all`."""
        if self.protocol == "-1":
            return "all"
        name = "tcp" if self.protocol == "tcp" else "udp"
        if self.from_port == self.to_port:
            return f"{name}/{self.from_port}"
        return f"{name}/{self.from_port}-{self.to_port}"


# ---------- instance facts ----------


def has_public_address(instance: Mapping[str, Any], family: str) -> bool:
    interfaces = as_list(instance.get("NetworkInterfaces"))
    if family == "v6":
        return any(as_list(i.get("Ipv6Addresses")) for i in interfaces) or bool(instance.get("Ipv6Address"))
    if instance.get("PublicIpAddress"):
        return True
    return any((i.get("Association") or {}).get("PublicIp") for i in interfaces)


def imds_v1_enabled(instance: Mapping[str, Any]) -> bool:
    """The metadata service answers plain GET requests, so a server-side request forgery can steal keys."""
    options = instance.get("MetadataOptions") or {}
    return options.get("HttpEndpoint") != "disabled" and options.get("HttpTokens") != "required"


# ---------- routes ----------


def _route_table(ec2: Mapping[str, Any], subnet_id: str, vpc_id: str | None) -> Mapping[str, Any] | None:
    tables = as_list(ec2.get("route_tables"))
    for table in tables:
        if any(a.get("SubnetId") == subnet_id for a in as_list(table.get("Associations"))):
            return table
    for table in tables:  # a subnet with no explicit association uses the VPC's main table
        if (vpc_id is None or table.get("VpcId") == vpc_id) and any(
            a.get("Main") for a in as_list(table.get("Associations"))
        ):
            return table
    return None


def has_igw_route(table: Mapping[str, Any] | None, family: str) -> bool:
    if table is None:
        return False
    key, world = (
        ("DestinationCidrBlock", WORLD_V4) if family == "v4" else ("DestinationIpv6CidrBlock", WORLD_V6)
    )
    return any(
        r.get(key) == world
        and str(r.get("GatewayId", "")).startswith("igw-")
        and r.get("State", "active") == "active"
        for r in as_list(table.get("Routes"))
    )


# ---------- network ACLs ----------


def _nacl(ec2: Mapping[str, Any], subnet_id: str, vpc_id: str | None) -> Mapping[str, Any] | None:
    acls = as_list(ec2.get("network_acls"))
    for acl in acls:
        if any(a.get("SubnetId") == subnet_id for a in as_list(acl.get("Associations"))):
            return acl
    for acl in acls:
        if acl.get("IsDefault") and (vpc_id is None or acl.get("VpcId") in (None, vpc_id)):
            return acl
    return None


def nacl_allows(
    acl: Mapping[str, Any] | None, *, egress: bool, protocol: str, port: int, family: str
) -> bool:
    """First rule that matches traffic from or to anywhere on this port decides. No match means deny."""
    if acl is None:
        return True  # no ACL data: do not invent a block
    wanted = _PROTOCOL.get(protocol, protocol)
    world_key, world = ("CidrBlock", WORLD_V4) if family == "v4" else ("Ipv6CidrBlock", WORLD_V6)
    for entry in sorted(
        (e for e in as_list(acl.get("Entries")) if bool(e.get("Egress")) is egress),
        key=lambda e: e["RuleNumber"],
    ):
        if entry.get(world_key) != world:
            continue
        rule_protocol = str(entry.get("Protocol"))
        if rule_protocol not in ("-1", wanted):
            continue
        if rule_protocol != "-1":
            ports = entry.get("PortRange") or {}
            if not ports.get("From", 0) <= port <= ports.get("To", 65535):
                continue
        return entry.get("RuleAction") == "allow"
    return False


# ---------- the whole path ----------


def _ports_to_check(protocol: str, low: int | None, high: int | None) -> list[int]:
    if protocol == "-1" or low is None or high is None:
        return [22, 80, 443, 3389]
    return sorted({low, high, *(p for p in ADMIN_PORTS if low <= p <= high)})


def internet_exposures(services: Mapping[str, Any]) -> list[Exposure]:
    """Every world-open security group rule that reaches a running instance from the internet."""
    ec2 = services.get("ec2_vpc") or {}
    groups = {g["GroupId"]: g for g in as_list(ec2.get("security_groups"))}
    found: list[Exposure] = []
    for instance in as_list(ec2.get("instances")):
        if (instance.get("State") or {}).get("Name", "running") != "running":
            continue
        subnet_id, vpc_id = instance.get("SubnetId"), instance.get("VpcId")
        table = _route_table(ec2, subnet_id, vpc_id)
        acl = _nacl(ec2, subnet_id, vpc_id)
        for family in ("v4", "v6"):
            if not (has_public_address(instance, family) and has_igw_route(table, family)):
                continue
            for ref in as_list(instance.get("SecurityGroups")):
                group = groups.get(ref.get("GroupId"))
                if group is None:
                    continue
                for permission in as_list(group.get("IpPermissions")):
                    ranges = (
                        [r.get("CidrIp") for r in as_list(permission.get("IpRanges"))]
                        if family == "v4"
                        else [r.get("CidrIpv6") for r in as_list(permission.get("Ipv6Ranges"))]
                    )
                    if (WORLD_V4 if family == "v4" else WORLD_V6) not in ranges:
                        continue
                    protocol = permission.get("IpProtocol")
                    if protocol not in ("tcp", "udp", "-1"):
                        continue  # ICMP and other protocols are not a foothold
                    low, high = permission.get("FromPort"), permission.get("ToPort")
                    open_ports = tuple(
                        port
                        for port in _ports_to_check(protocol, low, high)
                        if nacl_allows(acl, egress=False, protocol=protocol, port=port, family=family)
                        and any(
                            nacl_allows(acl, egress=True, protocol=protocol, port=eph, family=family)
                            for eph in EPHEMERAL_SAMPLE
                        )
                    )
                    if open_ports:
                        found.append(
                            Exposure(
                                instance["InstanceId"],
                                group["GroupId"],
                                protocol,
                                low if protocol != "-1" else None,
                                high if protocol != "-1" else None,
                                family,
                                open_ports,
                                {
                                    "route_table": (table or {}).get("RouteTableId"),
                                    "network_acl": (acl or {}).get("NetworkAclId"),
                                    "permission": permission,
                                },
                            )
                        )
    return found


def unique(exposures: Iterable[Exposure]) -> list[Exposure]:
    """One exposure per (instance, group, rule key, family): the same rule can be listed twice."""
    seen: dict[tuple[str, str, str, str], Exposure] = {}
    for item in exposures:
        seen.setdefault((item.instance_id, item.group_id, item.key, item.family), item)
    return list(seen.values())
