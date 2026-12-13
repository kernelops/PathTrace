"""C21: Lambda environment variables contain secret-like strings.

A variable is flagged when its name suggests a secret and it holds a literal value, or when its value
looks like a credential whatever the name. Values that point at Secrets Manager or Parameter Store
are fine. The evidence never contains the value itself: findings are stored and may be shared.
"""

import re
from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check

NAME = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)", re.I
)
VALUE = (
    ("an AWS access key id", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")),
)
REFERENCE = re.compile(r"^(arn:aws:(secretsmanager|ssm):|/|\{\{resolve:)")


def _why(name: str, value: str) -> str | None:
    if not value or REFERENCE.match(value):
        return None
    for label, pattern in VALUE:
        if pattern.search(value):
            return f"value looks like {label}"
    if NAME.search(name):
        return "name suggests a secret and the value is a literal"
    return None


@check("C21")
def lambda_environment_secrets(ctx: ScanContext) -> Iterator[Hit]:
    for fn in ctx.require("lambda", "functions"):
        variables = (fn.get("Environment") or {}).get("Variables") or {}
        flagged = [
            {"name": name, "reason": reason, "value": f"[redacted, {len(str(value))} characters]"}
            for name, value in variables.items()
            if (reason := _why(name, str(value)))
        ]
        if flagged:
            yield Hit(fn["FunctionArn"], {"FunctionName": fn["FunctionName"], "variables": flagged})
