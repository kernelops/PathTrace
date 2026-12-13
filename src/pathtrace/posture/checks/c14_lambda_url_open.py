"""C14: a Lambda function URL has AuthType NONE (anyone on the internet can call it)."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check
from pathtrace.posture.helpers import as_list


@check("C14")
def lambda_url_without_auth(ctx: ScanContext) -> Iterator[Hit]:
    for fn in ctx.require("lambda", "functions"):
        open_urls = [u for u in as_list(fn.get("UrlConfigs")) if u.get("AuthType") == "NONE"]
        if open_urls:
            yield Hit(
                fn["FunctionArn"],
                {"FunctionName": fn["FunctionName"], "urls": [u.get("FunctionUrl") for u in open_urls]},
            )
