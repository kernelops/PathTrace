"""C25: an RDS instance is publicly accessible or unencrypted."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check


@check("C25")
def rds_public_or_unencrypted(ctx: ScanContext) -> Iterator[Hit]:
    for db in ctx.require("rds", "instances"):
        problems = []
        if db.get("PubliclyAccessible") is True:
            problems.append("instance is publicly accessible")
        if db.get("StorageEncrypted") is False:
            problems.append("storage is not encrypted")
        if problems:
            yield Hit(
                db["DBInstanceArn"],
                {"DBInstanceIdentifier": db["DBInstanceIdentifier"], "problems": problems},
            )
