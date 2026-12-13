"""C06: a bucket policy or ACL allows public access.

A policy statement counts when it allows a public principal (`*`) with no condition that narrows who
can use it. A decoy such as D1 (public Allow, plus a Deny outside one VPC endpoint) is still reported
here: judging whether it is reachable is the job of the IAM evaluator and the path engine.
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import (
    ALL_USERS_GROUPS,
    as_list,
    has_restricting_condition,
    is_public_principal,
    statements,
)


@check("C06")
def bucket_allows_public_access(ctx: ScanContext) -> Iterator[Hit]:
    for bucket in ctx.require("s3", "buckets"):
        public_statements = [
            st
            for st in statements(bucket.get("Policy"))
            if st.get("Effect") == "Allow" and is_public_principal(st) and not has_restricting_condition(st)
        ]
        public_grants = [
            grant
            for grant in as_list((bucket.get("Acl") or {}).get("Grants"))
            if (grant.get("Grantee") or {}).get("URI") in ALL_USERS_GROUPS
        ]
        if public_statements or public_grants:
            yield Hit(
                bucket.get("Arn") or f"arn:aws:s3:::{bucket['Name']}",
                {
                    "bucket": bucket["Name"],
                    "policy_statements": public_statements,
                    "acl_grants": public_grants,
                },
            )
