"""C22: a role trust policy allows Principal * or an external account without an ExternalId.

For `Principal: *`, any condition that narrows the caller (organisation, ExternalId, a principal ARN)
makes it acceptable. For another account, the trust needs `sts:ExternalId` or `aws:PrincipalOrgID`.
Service, federated and same-account principals are not reported.
"""

import re
from collections.abc import Iterator
from typing import Any

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import (
    arn_account,
    has_action,
    has_restricting_condition,
    principal_values,
    statements,
)

EXTERNAL_GUARDS = ("sts:ExternalId", "aws:PrincipalOrgID")
_ACCOUNT_ID = re.compile(r"^\d{12}$")


def _account_of(principal: str) -> str | None:
    return principal if _ACCOUNT_ID.match(principal) else arn_account(principal)


def risky_statements(role_arn: str, trust_doc: Any) -> list[dict[str, Any]]:
    own = arn_account(role_arn)
    risky = []
    for st in statements(trust_doc):
        if st.get("Effect") != "Allow" or not has_action(st, "sts:AssumeRole"):
            continue
        principals = principal_values(st)
        if "*" in principals and not has_restricting_condition(st):
            risky.append({"why": "any principal can assume the role", "statement": st})
        elif any(
            (acct := _account_of(p)) and acct != own and not has_restricting_condition(st, EXTERNAL_GUARDS)
            for p in principals
            if p != "*"
        ):
            risky.append(
                {"why": "an external account can assume the role without an ExternalId", "statement": st}
            )
    return risky


@check("C22")
def role_trust_too_open(ctx: ScanContext) -> Iterator[Hit]:
    details = ctx.require("iam", "authorization_details")
    for role in details.get("RoleDetailList") or []:
        risky = risky_statements(role["Arn"], role.get("AssumeRolePolicyDocument"))
        if risky:
            yield Hit(role["Arn"], {"RoleName": role["RoleName"], "findings": risky})
