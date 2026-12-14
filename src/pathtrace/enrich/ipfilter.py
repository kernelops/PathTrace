"""Which addresses are worth asking OTX about (phase S6, task S6.1).

Lambda-safe: standard library plus `pathtrace.detect.predicates`.

Skipped: values that are not addresses (CloudTrail writes `ec2.amazonaws.com` or `AWS Internal` when an AWS
service made the call), private, loopback, link-local and multicast ranges, and addresses inside AWS's own
published ranges (`ip-ranges.json`). A lookup for any of those would spend an API call on an answer that
cannot help, and sending an account's private addresses to a third party is a leak.

The documentation ranges (203.0.113.0/24 and 198.51.100.0/24) count as public. The sanitiser substitutes them
for real addresses, so committed data and the OTX fixtures use them.
"""

import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from pathtrace.detect.predicates import is_public_ip

AWS_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
MAX_RANGES_BYTES = 20_000_000  # the real file is about 4 MB
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class AwsRanges:
    """AWS's published address ranges. Build one from `ip-ranges.json`, or leave it empty."""

    def __init__(self, networks: Iterable[IPNetwork] = ()) -> None:
        self._v4 = [n for n in networks if n.version == 4]
        self._v6 = [n for n in networks if n.version == 6]

    @classmethod
    def parse(cls, data: Mapping[str, Any]) -> "AwsRanges":
        networks: list[IPNetwork] = []
        for entry in data.get("prefixes") or []:
            networks.append(ipaddress.ip_network(entry["ip_prefix"]))
        for entry in data.get("ipv6_prefixes") or []:
            networks.append(ipaddress.ip_network(entry["ipv6_prefix"]))
        return cls(networks)

    @classmethod
    def load(cls, path: str | Path) -> "AwsRanges":
        return cls.parse(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def fetch(cls, url: str = AWS_RANGES_URL, timeout: float = 10.0) -> "AwsRanges":
        """Download the ranges. Calls the internet, so tests and the Lambda use `load` instead."""
        if not url.startswith("https://"):
            raise ValueError("the AWS ranges must come over https")
        request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310 - https only, checked above
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                body = response.read(MAX_RANGES_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OSError(f"could not fetch the AWS ranges: {exc}") from exc
        if len(body) > MAX_RANGES_BYTES:
            raise ValueError("the AWS ranges file is larger than expected")
        return cls.parse(json.loads(body))

    def __len__(self) -> int:
        return len(self._v4) + len(self._v6)

    def __contains__(self, value: object) -> bool:
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            return False
        networks = self._v4 if address.version == 4 else self._v6
        return any(address in network for network in networks)


def skip_reason(value: str | None, aws: AwsRanges | None = None) -> str | None:
    """Why this value should not be looked up, or None when it should."""
    try:
        ipaddress.ip_address(value or "")
    except ValueError:
        return "not an IP address"
    if not is_public_ip(value):
        return "private or reserved address"
    if aws is not None and value in aws:
        return "AWS address"
    return None


def should_lookup(value: str | None, aws: AwsRanges | None = None) -> bool:
    return skip_reason(value, aws) is None
