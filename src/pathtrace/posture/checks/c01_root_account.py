"""C01: the root account has access keys, or no MFA."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, NotCollected, ScanContext, check
from pathtrace.posture.helpers import credential_report


@check("C01")
def root_account(ctx: ScanContext) -> Iterator[Hit]:
    rows = credential_report(ctx.require("iam", "credential_report"))
    root = next((r for r in rows if r.get("user") == "<root_account>"), None)
    if root is None:
        raise NotCollected("the credential report has no root row (a project account has no root user)")
    problems = []
    if "true" in (root.get("access_key_1_active"), root.get("access_key_2_active")):
        problems.append("root has an active access key")
    if root.get("mfa_active") != "true":
        problems.append("root has no MFA")
    if problems:
        yield Hit(root["arn"], {"problems": problems, "mfa_active": root.get("mfa_active")})
