"""The kill switch (phase N6; docs/build.md Phase 6, step 4, item 1).

Lambda-safe: standard library and boto3.

One SSM parameter, `/pathtrace/response/enabled`. Only the exact text `true` (any case) switches the plane on.
A missing parameter, a different value, or an error reading it all mean *off*: a remediation system that
tell whether it is allowed to act must not act. Alerts are still recorded and sent while it is off.

    aws ssm put-parameter --name /pathtrace/response/enabled --type String --value false --overwrite
"""

from botocore.exceptions import ClientError

from pathtrace.respond.clients import Aws


def kill_switch(aws: Aws) -> tuple[bool, str]:
    """(enabled, why). `why` is the text for the run's detail when the plane is off."""
    name = aws.settings.kill_switch_param
    try:
        value = aws.client("ssm").get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "error")
        return False, f"kill switch {name} could not be read ({code}), so the response is off"
    if value.strip().lower() == "true":
        return True, "on"
    return False, f"kill switch {name} is {value.strip()[:20]!r}, so the response is off"
