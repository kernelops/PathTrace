"""C12: CloudTrail is missing, single-region, not logging, or has log file validation off."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check


@check("C12")
def cloudtrail_not_sound(ctx: ScanContext) -> Iterator[Hit]:
    trails = ctx.require("logging", "trails")
    if not trails:
        yield Hit(ctx.account_scope, {"problems": ["no CloudTrail trail exists"]})
        return
    for trail in trails:
        problems = []
        if not trail.get("IsMultiRegionTrail"):
            problems.append("trail covers one region only")
        if not trail.get("LogFileValidationEnabled"):
            problems.append("log file validation is off")
        if trail.get("IsLogging") is False:  # absent means the collector did not read the status
            problems.append("trail is not logging")
        if problems:
            yield Hit(
                trail.get("TrailARN") or f"trail:{trail['Name']}",
                {"trail": trail["Name"], "problems": problems},
            )
