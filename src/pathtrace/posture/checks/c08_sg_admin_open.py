"""C08: a security group allows 22 or 3389 from 0.0.0.0/0 or ::/0."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import as_list, fallback_arn, port_covered, world_cidrs

ADMIN_PORTS = (22, 3389)


@check("C08")
def sg_admin_port_open(ctx: ScanContext) -> Iterator[Hit]:
    for sg in ctx.require("ec2_vpc", "security_groups"):
        exposed = []
        for perm in as_list(sg.get("IpPermissions")):
            cidrs = world_cidrs(perm)
            ports = [p for p in ADMIN_PORTS if port_covered(perm, p)]
            if cidrs and ports:
                exposed.append({"ports": ports, "cidrs": sorted(cidrs), "permission": perm})
        if exposed:
            arn = sg.get("arn") or fallback_arn(
                ctx.region, "ec2", f"security-group/{sg['GroupId']}", sg.get("OwnerId")
            )
            yield Hit(arn, {"GroupId": sg["GroupId"], "GroupName": sg.get("GroupName"), "rules": exposed})
