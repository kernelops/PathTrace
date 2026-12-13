"""C24: DynamoDB point-in-time recovery is off on a sensitive table.

A table is sensitive when its `data-classification` tag is one of SENSITIVE. Each table entry carries
`TableArn`, `Tags`, and `ContinuousBackups` (the `describe_continuous_backups` response).
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import tags_dict

SENSITIVE = frozenset({"pii", "sensitive", "confidential", "restricted"})


@check("C24")
def sensitive_table_without_pitr(ctx: ScanContext) -> Iterator[Hit]:
    for table in ctx.require("dynamodb", "tables"):
        label = tags_dict(table.get("Tags")).get("data-classification", "").lower()
        if label not in SENSITIVE:
            continue
        backups = (table.get("ContinuousBackups") or {}).get("PointInTimeRecoveryDescription") or {}
        status = backups.get("PointInTimeRecoveryStatus", "DISABLED")
        if status != "ENABLED":
            yield Hit(
                table["TableArn"],
                {
                    "TableName": table["TableName"],
                    "classification": label,
                    "PointInTimeRecoveryStatus": status,
                },
            )
