"""C15: an API Gateway route has no authorizer.

Reads HTTP/WebSocket APIs (`apigw.apis`, each with `Routes`) and REST APIs (`apigw.rest_apis`, each
with `resources`). CORS preflight `OPTIONS` routes are ignored.
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, NotCollected, ScanContext, check
from pathtrace.posture.helpers import as_list

_MISSING = object()


@check("C15")
def route_without_authorizer(ctx: ScanContext) -> Iterator[Hit]:
    apis = ctx.optional("apigw", "apis", _MISSING)
    rest_apis = ctx.optional("apigw", "rest_apis", _MISSING)
    if apis is _MISSING and rest_apis is _MISSING:
        raise NotCollected("'apigw.apis' and 'apigw.rest_apis' are not in the snapshot")

    for api in as_list(None if apis is _MISSING else apis):
        for route in as_list(api.get("Routes")):
            if route["RouteKey"].upper().startswith("OPTIONS "):
                continue
            if route.get("AuthorizationType", "NONE") == "NONE":
                arn = f"arn:aws:apigateway:{ctx.region}::/apis/{api['ApiId']}/routes/{route['RouteId']}"
                yield Hit(
                    arn,
                    {"api": api.get("Name"), "route": route["RouteKey"], "protocol": api.get("ProtocolType")},
                )
    for api in as_list(None if rest_apis is _MISSING else rest_apis):
        for resource in as_list(api.get("resources")):
            for verb, method in (resource.get("resourceMethods") or {}).items():
                if verb.upper() != "OPTIONS" and method.get("authorizationType", "NONE") == "NONE":
                    path = f"/restapis/{api['id']}/resources/{resource['id']}/methods/{verb}"
                    arn = f"arn:aws:apigateway:{ctx.region}::{path}"
                    yield Hit(
                        arn,
                        {"api": api.get("name"), "route": f"{verb} {resource['path']}", "protocol": "REST"},
                    )
