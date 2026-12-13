"""C03: an access key is older than 90 days, or unused for 45 days."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import credential_report, parse_time

MAX_AGE_DAYS = 90
MAX_IDLE_DAYS = 45


@check("C03")
def old_or_unused_access_key(ctx: ScanContext) -> Iterator[Hit]:
    for row in credential_report(ctx.require("iam", "credential_report")):
        if row.get("user") == "<root_account>":
            continue
        problems = []
        for n in (1, 2):
            if row.get(f"access_key_{n}_active") != "true":
                continue
            rotated = parse_time(row.get(f"access_key_{n}_last_rotated"))
            last_used = parse_time(row.get(f"access_key_{n}_last_used_date"))
            if rotated and (ctx.collected_at - rotated).days > MAX_AGE_DAYS:
                problems.append(f"key {n} is {(ctx.collected_at - rotated).days} days old")
            idle_since = last_used or rotated  # a key that was never used is idle since it was made
            if idle_since and (ctx.collected_at - idle_since).days > MAX_IDLE_DAYS:
                problems.append(f"key {n} unused for {(ctx.collected_at - idle_since).days} days")
        if problems:
            yield Hit(row["arn"], {"user": row["user"], "problems": problems})
