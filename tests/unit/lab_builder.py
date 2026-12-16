"""A synthetic copy of the PathTrace lab, built from the plan (sections 6.2 and 6.3) and build.md Phase 1.

`lab(planted, decoys)` returns snapshot services for any mix of the twelve planted paths P1 to P12 and the six
decoys D1 to D6. The hardened version of each resource is the default, as in the Terraform: a flag swaps in
the weak setting. So `lab(ALL_PATHS, set())` is "vuln", `lab(set(), set())` is "clean" and
`lab(set(), ALL_DECOYS)` is "nearmiss".

This stands in for Nishant's real snapshots (handoff H3) until they arrive. It follows build.md for names and
settings; where the plan is silent the choice is noted.
"""

from typing import Any

from tests.unit.iam_helpers import (
    ACCOUNT,
    OTHER,
    REGION,
    ROOT_ARN,
    account,
    allow,
    bucket,
    deny,
    doc,
    kms_key,
    managed,
    role,
    stmt,
    user,
)

ALL_PATHS = frozenset(f"P{n}" for n in range(1, 13))
ALL_DECOYS = frozenset(f"D{n}" for n in range(1, 7))
LAB = "/pathtrace/"
DATA = "pt-customer-data-suffix"
PUBLIC = "pt-public-assets-suffix"
OTHER_BUCKET = "pt-other-bucket"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/customers"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:db-creds-AbCdEf"
PROFILE = f"arn:aws:iam::{ACCOUNT}:instance-profile/pathtrace/web-profile"
KEY_D4 = "key-d4"

# Assumed-breach identities from build.md, and the decoy identities (the lab's own names for them are not
# fixed yet, so these are this builder's).
VULN_BREACH = ("dev-priya", "ci-bot", "contractor", "support-user", "intern-role")
DECOY_BREACH = ("d2-role", "d4-role", "d5-role", "d6-user", "batch-role")


def tags(label: str | None = None, **extra: str) -> list[dict[str, str]]:
    out = [{"Key": "pathtrace:scope", "Value": "lab"}]
    if label:
        out.append({"Key": "pathtrace:planted", "Value": label})
    return out + [{"Key": k, "Value": v} for k, v in extra.items()]


def lab_arn(kind: str, name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:{kind}{LAB}{name}"


def _lab_boundary() -> dict:
    """The containment boundary, reduced to what matters here: IAM only inside the lab path."""
    return managed(
        "pt-lab-containment",
        doc(
            allow("*"),
            stmt(
                "Deny",
                "iam:*",
                not_resource=[f"arn:aws:iam::*:{k}{LAB}*" for k in ("user", "role", "policy", "group")],
            ),
        ),
    )


def _lab_user(name: str, label: str | None = None, **kw: Any) -> dict:
    kw.setdefault("boundary", "pt-lab-containment")
    out = user(name, path=LAB, tags={"pathtrace:planted": label} if label else None, **kw)
    return out


def _lab_role(name: str, label: str | None = None, **kw: Any) -> dict:
    kw.setdefault("boundary", "pt-lab-containment")
    return role(name, path=LAB, tags={"pathtrace:planted": label} if label else None, **kw)


def _trust(*principals: Any, **extra: Any) -> dict:
    return doc(*(stmt("Allow", "sts:AssumeRole", principal=p, **extra) for p in principals))


def _attach_admin(record: dict) -> dict:
    record["AttachedManagedPolicies"] = [
        *record["AttachedManagedPolicies"],
        {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN},
    ]
    return record


def lab(planted: frozenset[str] | set[str], decoys: frozenset[str] | set[str]) -> dict[str, Any]:
    planted, decoys = set(planted), set(decoys)
    p = planted.__contains__
    d = decoys.__contains__

    data_arn, prefix = f"arn:aws:s3:::{DATA}", f"arn:aws:s3:::{DATA}/app/*"
    reads_data = [allow("s3:GetObject", f"{data_arn}/*")]

    # ---------- principals ----------
    users, roles, policies = [], [], [_lab_boundary()]

    # P1 + P2: the web server's role. P1 gives it s3:*; P2 lets it read DynamoDB; clean scopes it to a prefix.
    web_statements = [allow("s3:*", "*") if p("P1") else allow("s3:GetObject", prefix)]
    if p("P2"):
        web_statements.append(allow(["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"], TABLE))
    web = _lab_role("web-role", "P1" if p("P1") else None, inline={"app": doc(*web_statements)})
    web["InstanceProfileList"] = [{"Arn": PROFILE}]
    roles.append(web)

    # P3: the orders function. P4: the function behind the open URL.
    roles.append(
        _lab_role(
            "orders-fn-role",
            "P3" if p("P3") else None,
            trust=_trust({"Service": "lambda.amazonaws.com"}),
            inline={"app": doc(allow("dynamodb:*" if p("P3") else "dynamodb:GetItem", TABLE))},
        )
    )
    roles.append(
        _lab_role(
            "url-fn-role",
            "P4" if p("P4") else None,
            trust=_trust({"Service": "lambda.amazonaws.com"}),
            inline={"app": doc(allow("secretsmanager:GetSecretValue", "*" if p("P4") else SECRET))},
        )
    )

    # P6: PassRole + Lambda to an admin role. Clean limits PassRole to one powerless role.
    roles.append(
        _attach_admin(
            _lab_role(
                "dev-fn-role", "P6" if p("P6") else None, trust=_trust({"Service": "lambda.amazonaws.com"})
            )
        )
    )
    roles.append(_lab_role("pt-low-role", trust=_trust({"Service": "lambda.amazonaws.com"})))
    passrole = allow("iam:PassRole", "*" if p("P6") else lab_arn("role", "pt-low-role"))
    users.append(
        _lab_user(
            "dev-priya",
            "P6" if p("P6") else None,
            inline={"dev": doc(passrole, allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"))},
        )
    )

    # P7: CreatePolicyVersion on its own managed policy.
    # The policy lives under /pathtrace/, like every lab principal, or the boundary would deny IAM on it.
    ci_policy_arn = lab_arn("policy", "ci-policy")
    ci_doc = (
        doc(allow(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], ci_policy_arn))
        if p("P7")
        else doc(allow("s3:ListAllMyBuckets"))
    )
    ci_policy = managed("ci-policy", ci_doc)
    ci_policy["Arn"], ci_policy["Path"] = ci_policy_arn, LAB
    policies.append(ci_policy)
    ci_bot = _lab_user("ci-bot", "P7" if p("P7") else None)
    ci_bot["AttachedManagedPolicies"] = [{"PolicyName": "ci-policy", "PolicyArn": ci_policy_arn}]
    users.append(ci_bot)

    # P8: UpdateAssumeRolePolicy on the admin role.
    roles.append(
        _attach_admin(_lab_role("admin-role", "P8" if p("P8") else None, trust=_trust({"AWS": ROOT_ARN})))
    )
    users.append(
        _lab_user(
            "contractor",
            "P8" if p("P8") else None,
            inline={
                "c": doc(
                    allow(
                        "iam:UpdateAssumeRolePolicy" if p("P8") else "iam:GetRole",
                        lab_arn("role", "admin-role"),
                    )
                )
            },
        )
    )

    # P9: intern-role -> analyst-role -> data-role. Clean removes the middle trust.
    roles.append(_lab_role("intern-role", "P9" if p("P9") else None))
    roles.append(_lab_role("analyst-role", trust=_trust({"AWS": lab_arn("role", "intern-role")})))
    roles.append(
        _lab_role(
            "data-role",
            "P9" if p("P9") else None,
            trust=_trust(
                {"AWS": lab_arn("role", "analyst-role") if p("P9") else lab_arn("role", "someone-else")}
            ),
            inline={"data": doc(*reads_data)},
        )
    )

    # P11: SSM SendCommand to the web server, which has a powerful role.
    users.append(
        _lab_user(
            "support-user",
            "P11" if p("P11") else None,
            inline={
                "s": doc(allow("ssm:SendCommand" if p("P11") else "ssm:DescribeInstanceInformation", "*"))
            },
        )
    )

    # P12: a role that anyone can assume. Clean pins the trust to one account with an ExternalId.
    open_trust = (
        _trust({"AWS": "*"})
        if p("P12")
        else _trust(
            {"AWS": f"arn:aws:iam::{OTHER}:root"},
            condition={"StringEquals": {"sts:ExternalId": "partner-secret"}},
        )
    )
    roles.append(
        _lab_role(
            "partner-role", "P12" if p("P12") else None, trust=open_trust, inline={"data": doc(*reads_data)}
        )
    )

    # ---------- decoys ----------
    if d("D2"):  # s3:* on *, but the boundary only allows GetObject on a different bucket
        policies.append(managed("d2-boundary", doc(allow("s3:GetObject", f"arn:aws:s3:::{OTHER_BUCKET}/*"))))
        roles.append(
            role(
                "d2-role",
                path=LAB,
                boundary="d2-boundary",
                tags={"pathtrace:planted": "D2"},
                inline={"p": doc(allow("s3:*", "*"))},
            )
        )
    if d("D4"):  # GetObject allowed, but the key policy never grants kms:Decrypt
        roles.append(
            _lab_role("d4-role", "D4", inline={"p": doc(allow(["s3:GetObject", "kms:Decrypt"], "*"))})
        )
        roles.append(_lab_role("key-admin"))
    if d("D5"):  # s3:* with an explicit Deny on GetObject: writes only
        roles.append(
            _lab_role(
                "d5-role", "D5", inline={"p": doc(allow("s3:*", "*"), deny("s3:GetObject", f"{data_arn}/*"))}
            )
        )
    if d("D6"):  # PassRole to a role only EC2 can assume, plus Lambda permissions
        roles.append(
            _lab_role(
                "ec2-only-role",
                "D6",
                trust=_trust({"Service": "ec2.amazonaws.com"}),
                inline={"data": doc(*reads_data)},
            )
        )
        users.append(
            _lab_user(
                "d6-user",
                "D6",
                inline={
                    "p": doc(
                        allow("iam:PassRole", lab_arn("role", "ec2-only-role")),
                        allow(["lambda:CreateFunction", "lambda:InvokeFunction"], "*"),
                    )
                },
            )
        )
    if d("D3"):  # a role on a private instance that looks reachable
        batch = _lab_role("batch-role", "D3", inline={"data": doc(*reads_data)})
        batch["InstanceProfileList"] = [{"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile{LAB}batch-profile"}]
        roles.append(batch)

    # ---------- data ----------
    bucket_policy = None
    encryption = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
    if d("D1"):  # public Allow, closed by a Deny outside the VPC endpoint
        bucket_policy = doc(
            stmt("Allow", "s3:GetObject", f"{data_arn}/*", principal="*"),
            stmt(
                "Deny",
                "s3:GetObject",
                f"{data_arn}/*",
                principal="*",
                condition={"StringNotEquals": {"aws:SourceVpce": "vpce-lab"}},
            ),
        )
    block = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    customer = bucket(
        DATA, policy=bucket_policy, block=None if d("D1") else block, tags={"data-classification": "pii"}
    )
    keys = []
    if d("D4"):
        encryption = {
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": KEY_D4}}
            ]
        }
        keys.append(
            kms_key(KEY_D4, doc(allow("kms:*", "*", principal={"AWS": lab_arn("role", "key-admin")})))
        )
    customer["ServerSideEncryptionConfiguration"] = encryption
    public_policy = (
        doc(stmt("Allow", "s3:GetObject", f"arn:aws:s3:::{PUBLIC}/*", principal="*")) if p("P5") else None
    )
    public = bucket(
        PUBLIC, policy=public_policy, block=None if p("P5") else block, tags={"data-classification": "public"}
    )
    if p("P5"):
        public["TagSet"].append({"Key": "pathtrace:planted", "Value": "P5"})
    buckets = [customer, public, bucket(OTHER_BUCKET)]

    # ---------- network and compute ----------
    ec2 = _network(p, d)
    functions = [
        {
            "FunctionName": "orders-fn",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:orders-fn",
            "Role": lab_arn("role", "orders-fn-role"),
            "Tags": tags("P3" if p("P3") else None),
        },
        {
            "FunctionName": "url-fn",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:url-fn",
            "Role": lab_arn("role", "url-fn-role"),
            "UrlConfigs": [
                {
                    "FunctionUrl": "https://abc.lambda-url.ap-southeast-2.on.aws/",
                    "AuthType": "NONE" if p("P4") else "AWS_IAM",
                }
            ],
            "Tags": tags("P4" if p("P4") else None),
        },
    ]
    fn_arn = functions[0]["FunctionArn"]
    orders_uri = f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    apigw = {
        "apis": [
            {
                "ApiId": "a1",
                "Name": "orders",
                "ProtocolType": "HTTP",
                "Routes": [
                    {
                        "RouteId": "r1",
                        "RouteKey": "GET /orders",
                        "AuthorizationType": "NONE" if p("P3") else "JWT",
                        "Target": "integrations/i1",
                    }
                ],
                "Integrations": [{"IntegrationId": "i1", "IntegrationUri": orders_uri}],
            }
        ]
    }

    services = account(
        users=users, roles=roles, policies=policies, buckets=buckets, keys=keys, functions=functions
    )
    services["ec2_vpc"] = ec2
    services["dynamodb"] = {
        "tables": [
            {
                "TableName": "customers",
                "TableArn": TABLE,
                "Tags": [{"Key": "data-classification", "Value": "pii"}],
            }
        ]
    }
    services["secrets_ssm"] = {"secrets": [{"ARN": SECRET, "Name": "db-creds", "Tags": []}]}
    services["apigw"] = apigw
    services["ebs"] = {
        "volumes": [],
        "snapshots": [
            {
                "SnapshotId": "snap-0p10",
                "Tags": tags("P10" if p("P10") else None, Name="web-server-backup"),
                "CreateVolumePermissions": [{"Group": "all"}] if p("P10") else [],
            }
        ],
        "images": [],
    }
    services["s3"]["account_public_access_block"] = {
        k: not p("P5")
        for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    }
    return services


def _network(p, d) -> dict[str, Any]:
    vpc, pub, priv, igw = "vpc-lab", "subnet-pub", "subnet-priv", "igw-lab"
    world_allow = {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}
    world_deny = {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0"}

    def acl(acl_id, subnet, *entries):
        rows = [{**e, "Egress": egress} for egress in (False, True) for e in entries]
        return {
            "NetworkAclId": acl_id,
            "VpcId": vpc,
            "IsDefault": subnet == pub,
            "Associations": [{"SubnetId": subnet}],
            "Entries": rows,
        }

    def sg(group_id, name, *permissions, label=None):
        return {
            "GroupId": group_id,
            "GroupName": name,
            "VpcId": vpc,
            "OwnerId": ACCOUNT,
            "IpPermissions": list(permissions),
            "Tags": tags(label),
        }

    def rule(port, cidr="0.0.0.0/0"):
        return {
            "IpProtocol": "tcp",
            "FromPort": port,
            "ToPort": port,
            "IpRanges": [{"CidrIp": cidr}],
            "Ipv6Ranges": [],
        }

    web_perms = [rule(80)]  # the static nginx page is open in every lab
    if p("P1"):
        web_perms.append(rule(22))
    web_sg = sg("sg-web", "pt-web", *web_perms, label="P1" if p("P1") else None)

    def instance(iid, name, subnet, group, *, public_ip, profile, tokens="required", label=None):
        return {
            "InstanceId": iid,
            "arn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{iid}",
            "State": {"Name": "running"},
            "SubnetId": subnet,
            "VpcId": vpc,
            "SecurityGroups": [{"GroupId": group}],
            "PublicIpAddress": public_ip,
            "NetworkInterfaces": [{"Association": {"PublicIp": public_ip}} if public_ip else {}],
            "IamInstanceProfile": {"Arn": profile},
            "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": tokens},
            "Tags": tags(label, Name=name),
        }

    web = instance(
        "i-web",
        "web-server",
        pub,
        "sg-web",
        public_ip="203.0.113.25",
        profile=PROFILE,
        tokens="optional" if p("P2") else "required",
        label="P2" if p("P2") else None,
    )
    instances = [web]
    groups = [web_sg]
    acls = [acl("acl-pub", pub, world_allow, world_deny)]
    if d("D3"):  # port 443 open to the world on an instance with no route to the internet
        groups.append(sg("sg-batch", "pt-batch", rule(443), label="D3"))
        instances.append(
            instance(
                "i-batch",
                "batch",
                priv,
                "sg-batch",
                public_ip=None,
                profile=f"arn:aws:iam::{ACCOUNT}:instance-profile{LAB}batch-profile",
                label="D3",
            )
        )
        acls.append(
            acl(
                "acl-priv",
                priv,
                {
                    "RuleNumber": 90,
                    "Protocol": "6",
                    "RuleAction": "deny",
                    "CidrBlock": "0.0.0.0/0",
                    "PortRange": {"From": 443, "To": 443},
                },
                world_deny,
            )
        )
    return {
        "vpcs": [{"VpcId": vpc, "OwnerId": ACCOUNT}],
        "subnets": [{"SubnetId": pub, "VpcId": vpc}, {"SubnetId": priv, "VpcId": vpc}],
        "internet_gateways": [{"InternetGatewayId": igw}],
        "route_tables": [
            {
                "RouteTableId": "rtb-pub",
                "VpcId": vpc,
                "Associations": [{"SubnetId": pub}],
                "Routes": [
                    {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"},
                    {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": igw, "State": "active"},
                ],
            },
            {
                "RouteTableId": "rtb-priv",
                "VpcId": vpc,
                "Associations": [{"SubnetId": priv}],
                "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}],
            },
        ],
        "network_acls": acls,
        "security_groups": groups,
        "instances": instances,
        "vpc_endpoints": [{"VpcEndpointId": "vpce-lab", "VpcId": vpc}],
    }


# What the answer key says each planted path looks like: its entry, its target and edges it must contain.
# Edges are (type, src, dst). Nodes use the builder's names, which follow plan section 9.1.
EXPECTED: dict[str, dict[str, Any]] = {
    "P1": {
        "entry": "internet",
        "target": f"s3:{DATA}",
        "edges": [
            ("reaches", "internet", "sg:pt-web"),
            ("uses", "ec2:web-server", "role:web-role"),
            ("can-access", "role:web-role", f"s3:{DATA}"),
        ],
    },
    "P2": {
        "entry": "internet",
        "target": "ddb:customers",
        "edges": [
            ("reaches", "internet", "sg:pt-web"),
            ("attached-to", "sg:pt-web", "ec2:web-server"),
            ("can-access", "role:web-role", "ddb:customers"),
        ],
    },
    "P3": {
        "entry": "internet",
        "target": "ddb:customers",
        "edges": [
            ("exposes", "internet", "api:orders:GET_/orders"),
            ("reaches", "api:orders:GET_/orders", "lambda:orders-fn"),
            ("uses", "lambda:orders-fn", "role:orders-fn-role"),
        ],
    },
    "P4": {
        "entry": "internet",
        "target": "secret:db-creds",
        "edges": [
            ("exposes", "internet", "lambda:url-fn"),
            ("uses", "lambda:url-fn", "role:url-fn-role"),
            ("can-access", "role:url-fn-role", "secret:db-creds"),
        ],
    },
    "P5": {"entry": "internet", "target": f"s3:{PUBLIC}", "edges": [("exposes", "internet", f"s3:{PUBLIC}")]},
    "P6": {
        "entry": "user:dev-priya",
        "target": f"s3:{DATA}",
        "edges": [("can-become", "user:dev-priya", "role:dev-fn-role")],
    },
    "P7": {
        "entry": "user:ci-bot",
        "target": f"s3:{DATA}",
        "edges": [
            ("can-become", "user:ci-bot", "admin:user:ci-bot"),
            ("can-access", "admin:user:ci-bot", f"s3:{DATA}"),
        ],
    },
    "P8": {
        "entry": "user:contractor",
        "target": f"s3:{DATA}",
        "edges": [("can-become", "user:contractor", "role:admin-role")],
    },
    "P9": {
        "entry": "role:intern-role",
        "target": f"s3:{DATA}",
        "edges": [
            ("can-assume", "role:intern-role", "role:analyst-role"),
            ("can-assume", "role:analyst-role", "role:data-role"),
        ],
    },
    "P10": {
        "entry": "internet",
        "target": "snapshot:snap-0p10",
        "edges": [("exposes", "internet", "snapshot:snap-0p10")],
    },
    "P11": {
        "entry": "user:support-user",
        "target": f"s3:{DATA}",
        "edges": [("can-become", "user:support-user", "role:web-role")],
    },
    "P12": {
        "entry": "external-principal",
        "target": f"s3:{DATA}",
        "edges": [("can-assume", "external-principal", "role:partner-role")],
    },
}
