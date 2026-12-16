"""OTX in AWS: the DynamoDB cache and the key from Secrets Manager (phase N6, task N6.5).

Lambda-safe: standard library, boto3 and `pathtrace.enrich.otx`.

`pathtrace.enrich.otx.OtxClient` does the lookup and the cleaning of third-party text. It takes its cache and
its key from outside; here they come from DynamoDB (`OTX#<ip>`) and from a Secrets Manager secret whose name
is `OTX_SECRET_ID`. The key is never logged and never put in the workflow state.

The secret holds either the bare key or JSON `{"api_key": "..."}`. An empty, missing or unreadable secret
means OTX is off: alerts then carry `otx=None`, which is different from `pulses=0`.
"""

import json
from typing import Any

from botocore.exceptions import ClientError

from pathtrace.enrich.otx import OtxClient
from pathtrace.respond.clients import Aws
from pathtrace.respond.store import Store


class DynamoOtxCache:
    """`pathtrace.interfaces.OtxCache` over the response table. DynamoDB's TTL does the expiry."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def get(self, ip: str) -> dict[str, Any] | None:
        doc = self.store.get(f"OTX#{ip}", "CACHE")
        return doc if isinstance(doc, dict) and doc else None

    def put(self, ip: str, value: dict[str, Any], ttl_hours: float) -> None:
        self.store.put(f"OTX#{ip}", "CACHE", value, ttl=int(ttl_hours * 3600))


def api_key(aws: Aws) -> str | None:
    """The OTX key, or None when no secret is configured, it is empty, or it cannot be read."""
    secret_id = aws.settings.otx_secret_id
    if not secret_id:
        return None
    try:
        text = aws.client("secretsmanager").get_secret_value(SecretId=secret_id).get("SecretString", "")
    except ClientError:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = text
    key = parsed.get("api_key") if isinstance(parsed, dict) else parsed
    return key.strip() or None if isinstance(key, str) else None


def build_client(aws: Aws, store: Store) -> OtxClient | None:
    """An OTX client, or None when there is no key to use."""
    key = api_key(aws)
    return OtxClient(DynamoOtxCache(store), api_key=key) if key else None
