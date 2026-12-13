"""C16: IMDSv2 is not required on an instance (the metadata service accepts IMDSv1 requests)."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import fallback_arn


@check("C16")
def imdsv2_not_required(ctx: ScanContext) -> Iterator[Hit]:
    for instance in ctx.require("ec2_vpc", "instances"):
        if (instance.get("State") or {}).get("Name") == "terminated":
            continue
        options = instance.get("MetadataOptions") or {}
        if options.get("HttpEndpoint") != "disabled" and options.get("HttpTokens") != "required":
            arn = instance.get("arn") or fallback_arn(ctx.region, "ec2", f"instance/{instance['InstanceId']}")
            yield Hit(
                arn,
                {
                    "InstanceId": instance["InstanceId"],
                    "HttpTokens": options.get("HttpTokens"),
                    "HttpPutResponseHopLimit": options.get("HttpPutResponseHopLimit"),
                },
            )
