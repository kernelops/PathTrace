"""C11: VPC Flow Logs are not enabled for a VPC."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import fallback_arn


@check("C11")
def vpc_without_flow_logs(ctx: ScanContext) -> Iterator[Hit]:
    vpcs = ctx.require("ec2_vpc", "vpcs")
    logged = {
        flow["ResourceId"]
        for flow in ctx.require("ec2_vpc", "flow_logs")
        if flow.get("FlowLogStatus", "ACTIVE") == "ACTIVE"
    }
    for vpc in vpcs:
        if vpc["VpcId"] not in logged:
            arn = vpc.get("arn") or fallback_arn(ctx.region, "ec2", f"vpc/{vpc['VpcId']}", vpc.get("OwnerId"))
            yield Hit(arn, {"VpcId": vpc["VpcId"]})
