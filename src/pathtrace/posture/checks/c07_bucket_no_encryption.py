"""C07: S3 default encryption is missing."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check


@check("C07")
def bucket_without_default_encryption(ctx: ScanContext) -> Iterator[Hit]:
    for bucket in ctx.require("s3", "buckets"):
        config = bucket.get("ServerSideEncryptionConfiguration")
        if not (config and config.get("Rules")):
            yield Hit(bucket.get("Arn") or f"arn:aws:s3:::{bucket['Name']}", {"bucket": bucket["Name"]})
