"""C10: an EBS volume is not encrypted, or default encryption is off.

The account-level part reads `ebs.ebs_encryption_by_default`; when the collector did not supply it,
only volumes are checked.
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import fallback_arn


@check("C10")
def ebs_not_encrypted(ctx: ScanContext) -> Iterator[Hit]:
    for volume in ctx.require("ebs", "volumes"):
        if volume.get("Encrypted") is False:
            arn = volume.get("arn") or fallback_arn(ctx.region, "ec2", f"volume/{volume['VolumeId']}")
            yield Hit(arn, {"scope": "volume", "VolumeId": volume["VolumeId"], "Encrypted": False})
    if ctx.optional("ebs", "ebs_encryption_by_default") is False:
        yield Hit(ctx.account_scope, {"scope": "account", "ebs_encryption_by_default": False})
