"""C17: an EBS snapshot or AMI is shared publicly.

Reads `ebs.snapshots` (each with `CreateVolumePermissions` from `describe_snapshot_attribute`) and
`ebs.images` (each with `Public`, or `LaunchPermissions`). Sharing with a named account is not
reported here.
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import as_list, fallback_arn


def _public(permissions: object) -> bool:
    return any(isinstance(p, dict) and p.get("Group") == "all" for p in as_list(permissions))


@check("C17")
def snapshot_or_image_public(ctx: ScanContext) -> Iterator[Hit]:
    for snap in ctx.require("ebs", "snapshots"):
        if _public(snap.get("CreateVolumePermissions")):
            arn = snap.get("arn") or fallback_arn(ctx.region, "ec2", f"snapshot/{snap['SnapshotId']}")
            yield Hit(arn, {"kind": "snapshot", "SnapshotId": snap["SnapshotId"]})
    for image in ctx.optional("ebs", "images", []):
        if image.get("Public") is True or _public(image.get("LaunchPermissions")):
            arn = image.get("arn") or fallback_arn(ctx.region, "ec2", f"image/{image['ImageId']}")
            yield Hit(arn, {"kind": "image", "ImageId": image["ImageId"]})
