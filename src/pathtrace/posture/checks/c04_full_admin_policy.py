"""C04: a policy grants Action * on Resource * (full administrator).

Looks at every policy a user, group or role holds: inline policies, and managed policies (including
the AWS-managed AdministratorAccess). The finding is on the principal that holds the permission.
"""

from collections.abc import Iterator
from typing import Any

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import as_list, statements

ADMIN_ACCESS_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_PRINCIPAL_LISTS = (
    ("UserDetailList", "UserPolicyList"),
    ("GroupDetailList", "GroupPolicyList"),
    ("RoleDetailList", "RolePolicyList"),
)


def is_full_admin(doc: Any) -> bool:
    for st in statements(doc):
        if st.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in as_list(st.get("Action"))]
        resources = [str(r) for r in as_list(st.get("Resource"))]
        if ("*" in actions or "*:*" in actions) and "*" in resources:
            return True
    return False


def _default_document(policy: dict[str, Any]) -> Any:
    for version in as_list(policy.get("PolicyVersionList")):
        if version.get("IsDefaultVersion"):
            return version.get("Document")
    return None


@check("C04")
def full_admin_policy(ctx: ScanContext) -> Iterator[Hit]:
    details = ctx.require("iam", "authorization_details")
    managed = {p["Arn"]: _default_document(p) for p in as_list(details.get("Policies"))}
    for list_key, inline_key in _PRINCIPAL_LISTS:
        for principal in as_list(details.get(list_key)):
            granting: list[dict[str, str]] = []
            for inline in as_list(principal.get(inline_key)):
                if is_full_admin(inline.get("PolicyDocument")):
                    granting.append({"policy": inline["PolicyName"], "kind": "inline"})
            for attached in as_list(principal.get("AttachedManagedPolicies")):
                arn = attached["PolicyArn"]
                if is_full_admin(managed.get(arn)) or (arn == ADMIN_ACCESS_ARN and arn not in managed):
                    granting.append({"policy": attached["PolicyName"], "kind": "managed", "arn": arn})
            if granting:
                yield Hit(principal["Arn"], {"policies": granting})
