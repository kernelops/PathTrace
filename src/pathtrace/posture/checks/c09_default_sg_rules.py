"""C09: the default security group of a VPC has rules."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import as_list, fallback_arn


@check("C09")
def default_sg_has_rules(ctx: ScanContext) -> Iterator[Hit]:
    for sg in ctx.require("ec2_vpc", "security_groups"):
        if sg.get("GroupName") != "default":
            continue
        ingress, egress = as_list(sg.get("IpPermissions")), as_list(sg.get("IpPermissionsEgress"))
        if ingress or egress:
            arn = sg.get("arn") or fallback_arn(
                ctx.region, "ec2", f"security-group/{sg['GroupId']}", sg.get("OwnerId")
            )
            yield Hit(
                arn,
                {
                    "GroupId": sg["GroupId"],
                    "VpcId": sg.get("VpcId"),
                    "ingress_rules": len(ingress),
                    "egress_rules": len(egress),
                },
            )
