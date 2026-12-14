"""Can the internet reach an instance? One test per link in the chain (build.md Phase 4, step 3)."""

import pytest

from pathtrace.graph.network import Exposure, imds_v1_enabled, internet_exposures, nacl_allows, unique

VPC, PUB, IGW = "vpc-1", "subnet-pub", "igw-1"
ALLOW_ALL = [
    {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": e, "CidrBlock": "0.0.0.0/0"}
    for e in (False, True)
]


def rule(port, cidr="0.0.0.0/0", protocol="tcp", key="CidrIp"):
    ranges = {"IpRanges": [{"CidrIp": cidr}]} if key == "CidrIp" else {"Ipv6Ranges": [{"CidrIpv6": cidr}]}
    return {"IpProtocol": protocol, "FromPort": port, "ToPort": port, **ranges}


def services(
    *,
    perms=None,
    public_ip="203.0.113.5",
    route=True,
    nacl=ALLOW_ALL,
    state="running",
    instance_extra=None,
    route_extra=None,
):
    perms = [rule(22)] if perms is None else perms
    routes = [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}]
    if route:
        routes.append({"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": IGW, "State": "active"})
    routes += route_extra or []
    instance = {
        "InstanceId": "i-1",
        "State": {"Name": state},
        "SubnetId": PUB,
        "VpcId": VPC,
        "SecurityGroups": [{"GroupId": "sg-1"}],
        "PublicIpAddress": public_ip,
        "NetworkInterfaces": [],
        "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required"},
        **(instance_extra or {}),
    }
    return {
        "ec2_vpc": {
            "instances": [instance],
            "security_groups": [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": perms}],
            "route_tables": [
                {"RouteTableId": "rtb-1", "VpcId": VPC, "Associations": [{"SubnetId": PUB}], "Routes": routes}
            ],
            "network_acls": [
                {
                    "NetworkAclId": "acl-1",
                    "VpcId": VPC,
                    "IsDefault": True,
                    "Associations": [{"SubnetId": PUB}],
                    "Entries": nacl,
                }
            ],
        }
    }


def reached(**kw):
    return unique(internet_exposures(services(**kw)))


def test_the_whole_chain_open_gives_an_exposure():
    [exp] = reached()
    assert (exp.instance_id, exp.group_id, exp.key, exp.family) == ("i-1", "sg-1", "tcp/22", "v4")
    assert exp.admin_ports == (22,)


def test_no_public_address_means_no_exposure():
    assert reached(public_ip=None) == []


def test_an_elastic_ip_on_the_interface_counts_as_public():
    extra = {"PublicIpAddress": None, "NetworkInterfaces": [{"Association": {"PublicIp": "203.0.113.9"}}]}
    assert len(reached(instance_extra=extra)) == 1


def test_no_route_to_an_internet_gateway_means_no_exposure():
    assert reached(route=False) == []


def test_a_route_to_something_other_than_an_igw_does_not_count():
    table_via_nat = {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "nat-1", "State": "active"}
    assert reached(route=False, route_extra=[table_via_nat]) == []


def test_a_blackholed_igw_route_does_not_count():
    assert (
        reached(
            route=False,
            route_extra=[{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": IGW, "State": "blackhole"}],
        )
        == []
    )


def test_a_subnet_without_its_own_table_uses_the_main_table():
    data = services()
    table = data["ec2_vpc"]["route_tables"][0]
    table["Associations"] = [{"Main": True}]
    assert len(unique(internet_exposures(data))) == 1


@pytest.mark.parametrize(
    "perms",
    [
        [rule(22, "10.0.0.0/8")],  # private source
        [rule(22, "203.0.113.7/32")],  # one named address: restricted, not open
        [rule(22, protocol="icmp")],
    ],
)
def test_only_world_open_tcp_udp_or_all_rules_count(perms):
    assert reached(perms=perms) == []


def test_all_protocols_from_the_world_exposes_the_admin_and_web_ports():
    [exp] = reached(perms=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}])
    assert exp.key == "all"
    assert set(exp.ports) == {22, 80, 443, 3389}


def test_a_port_range_names_the_admin_ports_inside_it():
    [exp] = reached(
        perms=[{"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    )
    assert exp.key == "tcp/20-25"
    assert exp.admin_ports == (22,)


def test_a_stopped_instance_is_not_exposed():
    assert reached(state="stopped") == []


def test_ipv6_needs_an_address_and_a_route_of_its_own():
    v6 = rule(22, "::/0", key="CidrIpv6")
    assert reached(perms=[v6]) == []  # an IPv4-only instance
    data = services(
        perms=[v6], public_ip=None, instance_extra={"NetworkInterfaces": [{"Ipv6Addresses": ["2001:db8::1"]}]}
    )
    data["ec2_vpc"]["route_tables"][0]["Routes"].append(
        {"DestinationIpv6CidrBlock": "::/0", "GatewayId": IGW, "State": "active"}
    )
    data["ec2_vpc"]["network_acls"][0]["Entries"] = [
        {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": e, "Ipv6CidrBlock": "::/0"}
        for e in (False, True)
    ]
    [exp] = unique(internet_exposures(data))
    assert exp.family == "v6"


# ---------- network ACLs: stateless, ordered ----------


def entry(number, action, *, egress=False, protocol="-1", ports=None, cidr="0.0.0.0/0"):
    e = {
        "RuleNumber": number,
        "Protocol": protocol,
        "RuleAction": action,
        "Egress": egress,
        "CidrBlock": cidr,
    }
    if ports:
        e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e


def test_a_deny_for_the_port_blocks_even_though_an_allow_follows():
    acl = [entry(90, "deny", protocol="6", ports=(22, 22)), *ALLOW_ALL]
    assert reached(nacl=acl) == []


def test_rule_number_order_matters_not_list_order():
    allow_first = [entry(50, "allow"), entry(100, "deny", protocol="6", ports=(22, 22))]
    assert len(reached(nacl=[*allow_first, entry(50, "allow", egress=True)])) == 1
    deny_first = [entry(100, "allow"), entry(50, "deny", protocol="6", ports=(22, 22))]
    assert reached(nacl=[*deny_first, entry(100, "allow", egress=True)]) == []


def test_network_acls_are_stateless_so_return_traffic_needs_an_outbound_rule():
    inbound_only = [entry(100, "allow")]  # nothing allowed out
    assert reached(nacl=inbound_only) == []
    assert (
        len(
            reached(nacl=[*inbound_only, entry(100, "allow", egress=True, protocol="6", ports=(1024, 65535))])
        )
        == 1
    )


def test_a_narrow_acl_rule_says_nothing_about_an_arbitrary_attacker():
    acl = [entry(100, "allow", cidr="10.0.0.0/8"), entry(110, "allow", egress=True)]
    assert reached(nacl=acl) == []  # only 10.0.0.0/8 may connect


def test_no_matching_rule_is_a_deny():
    assert not nacl_allows({"Entries": []}, egress=False, protocol="tcp", port=22, family="v4")


def test_no_acl_data_does_not_invent_a_block():
    assert nacl_allows(None, egress=False, protocol="tcp", port=22, family="v4")


# ---------- IMDS ----------


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"HttpEndpoint": "enabled", "HttpTokens": "optional"}, True),
        ({"HttpEndpoint": "enabled", "HttpTokens": "required"}, False),
        ({"HttpEndpoint": "disabled", "HttpTokens": "optional"}, False),
        ({}, True),  # nothing recorded: the default allows IMDSv1
    ],
)
def test_imds_v1(options, expected):
    assert imds_v1_enabled({"MetadataOptions": options}) is expected


def test_exposure_keys():
    assert Exposure("i", "g", "tcp", 80, 90, "v4", (80,)).key == "tcp/80-90"
    assert Exposure("i", "g", "udp", 53, 53, "v4", (53,)).key == "udp/53"
    assert Exposure("i", "g", "-1", None, None, "v4", (22,)).key == "all"


def test_the_same_rule_listed_twice_is_one_exposure():
    data = services(perms=[rule(22), rule(22)])
    assert len(internet_exposures(data)) == 2
    assert len(unique(internet_exposures(data))) == 1
