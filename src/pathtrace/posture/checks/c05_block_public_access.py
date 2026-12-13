"""C05: S3 Block Public Access is disabled, at bucket level and at account level.

A bucket is reported when its own block is not fully on and the account-level block does not cover it
either. The account is reported when its block is missing or not fully on. The account-level setting
is read from `s3.account_public_access_block`; when the collector did not supply that key, only
buckets are checked and an unknown account setting is not relied on.
"""

from collections.abc import Iterator, Mapping
from typing import Any

from pathtrace.posture.engine import Hit, ScanContext, check

FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_MISSING = object()


def fully_on(config: Mapping[str, Any] | None) -> bool:
    return bool(config) and all(config.get(flag) is True for flag in FLAGS)  # type: ignore[union-attr]


@check("C05")
def block_public_access_off(ctx: ScanContext) -> Iterator[Hit]:
    buckets = ctx.require("s3", "buckets")
    account = ctx.optional("s3", "account_public_access_block", _MISSING)
    account_covers = account is not _MISSING and fully_on(account)  # type: ignore[arg-type]

    if account is not _MISSING and not account_covers:
        yield Hit(ctx.account_scope, {"scope": "account", "account_public_access_block": account})
    for bucket in buckets:
        config = bucket.get("PublicAccessBlockConfiguration")
        if not fully_on(config) and not account_covers:
            yield Hit(
                bucket.get("Arn") or f"arn:aws:s3:::{bucket['Name']}",
                {"scope": "bucket", "bucket": bucket["Name"], "PublicAccessBlockConfiguration": config},
            )
