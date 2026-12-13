"""C02: an IAM user has a console password but no MFA."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import credential_report


@check("C02")
def user_without_mfa(ctx: ScanContext) -> Iterator[Hit]:
    for row in credential_report(ctx.require("iam", "credential_report")):
        if row.get("user") == "<root_account>":
            continue
        if row.get("password_enabled") == "true" and row.get("mfa_active") != "true":
            yield Hit(row["arn"], {"user": row["user"], "password_last_used": row.get("password_last_used")})
