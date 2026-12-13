"""C18: a KMS key policy grants kms:* to a wildcard principal."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import has_action, has_restricting_condition, is_public_principal, statements


@check("C18")
def key_policy_grants_everything_to_anyone(ctx: ScanContext) -> Iterator[Hit]:
    for key in ctx.require("kms", "keys"):
        bad = [
            st
            for st in statements(key.get("Policy"))
            if st.get("Effect") == "Allow"
            and is_public_principal(st)
            and has_action(st, "kms:*")
            and not has_restricting_condition(st)
        ]
        if bad:
            yield Hit(key["Arn"], {"KeyId": key["KeyId"], "statements": bad})
