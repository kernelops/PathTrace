"""AlienVault OTX lookups for the public addresses in alerts (phase S6, task S6.1; plan section 11.3).

Lambda-safe: standard library plus `pathtrace.schemas`. HTTP uses `urllib`, so the Lambda layer needs no extra
package. The cache is passed in (`pathtrace.interfaces.OtxCache`): SQLite locally, DynamoDB in AWS.

One call per address to the OTX `general` endpoint, with the key in the `X-OTX-API-KEY` header. The answer is
cut down to a pulse count, up to five pulse names and ten tags, and cached for 24 hours.

What OTX can and cannot do:

* **It can raise a score.** The pulse count feeds the threat factor T (`correlate.rescore`).
* **It cannot lower one, and it cannot create or remove a path.** No pulses gives `pulses=0`, which is not
  "safe": OTX is crowd-sourced and most addresses are simply unknown to it.
* **Pulse text is third-party text.** Names and tags are typed `Untrusted`, stripped of control characters and
  cut to 200 characters. They reach the agent only as quoted data (injection case I8).

When the lookup cannot be made (no key, a timeout, an HTTP error, a reply that is not JSON), `lookup` returns
None and the alert keeps `otx=None`. That is different from `pulses=0`, and failures are never cached.

Fixture mode reads recorded responses from a directory (`data/fixtures/otx/<address>.json`) and never touches
the network. An address with no file there is answered as "no pulses". Lab traffic is synthetic, so the demo
needs a listed address that fixture mode supplies.
"""

import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pathtrace.enrich.ipfilter import AwsRanges, skip_reason
from pathtrace.schemas import Alert, Event, OtxContext, Untrusted

if TYPE_CHECKING:
    from pathtrace.interfaces import OtxCache

OTX_URL = "https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general"
KEY_HEADER = "X-OTX-API-KEY"
TTL_HOURS = 24.0
MAX_NAMES, MAX_TAGS, MAX_TEXT = 5, 10, 200
MAX_BODY_BYTES = 5_000_000

Fetcher = Callable[[str, Mapping[str, str], float], bytes]


class OtxError(Exception):
    """A lookup that could not be completed. The message never contains the API key."""


def urllib_fetch(url: str, headers: Mapping[str, str], timeout: float) -> bytes:
    """GET `url` and return the body. Only https, and never more than `MAX_BODY_BYTES`."""
    if not url.startswith("https://"):
        raise OtxError("OTX must be called over https")
    request = urllib.request.Request(url, headers=dict(headers))  # noqa: S310 - https only, checked above
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body: bytes = response.read(MAX_BODY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise OtxError(f"OTX answered HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OtxError(f"OTX could not be reached: {type(exc).__name__}") from None
    if len(body) > MAX_BODY_BYTES:
        raise OtxError("OTX reply is larger than expected")
    return body


def _clean(value: Any) -> str | None:
    """Third-party text, made safe to print and short enough to quote."""
    if not isinstance(value, str):
        return None
    text = "".join(c if c.isprintable() else " " for c in value).strip()
    return text[:MAX_TEXT] or None


def summarise(raw: Any) -> dict[str, Any]:
    """The part of an OTX `general` response that PathTrace keeps."""
    if not isinstance(raw, Mapping):
        raise OtxError("OTX reply is not a JSON object")
    info = raw.get("pulse_info")
    info = info if isinstance(info, Mapping) else {}
    pulses = info.get("pulses")
    pulses = [p for p in pulses if isinstance(p, Mapping)] if isinstance(pulses, list) else []
    count = info.get("count")
    count = count if isinstance(count, int) and not isinstance(count, bool) else len(pulses)
    names = [n for p in pulses if (n := _clean(p.get("name")))][:MAX_NAMES]
    tags: set[str] = set()
    for pulse in pulses:
        found = pulse.get("tags")
        tags.update(t for item in (found if isinstance(found, list) else []) if (t := _clean(item)))
    return {"pulses": max(0, count), "names": names, "tags": sorted(tags)[:MAX_TAGS]}


def context_from(ip: str, value: Mapping[str, Any]) -> OtxContext:
    """An `OtxContext` from a cached or summarised value. Every field is re-checked: a cache can be edited."""
    pulses = value.get("pulses")
    names, tags = value.get("names"), value.get("tags")
    return OtxContext(
        ip=ip,
        pulses=max(0, pulses) if isinstance(pulses, int) and not isinstance(pulses, bool) else 0,
        names=[Untrusted(t) for n in (names if isinstance(names, list) else []) if (t := _clean(n))][
            :MAX_NAMES
        ],
        tags=[Untrusted(t) for n in (tags if isinstance(tags, list) else []) if (t := _clean(n))][:MAX_TAGS],
    )


def _kind(ip: str) -> str:
    return "IPv4" if ipaddress.ip_address(ip).version == 4 else "IPv6"


class OtxClient:
    """Look up addresses. Exactly one of `api_key` or `fixtures` is needed to get answers."""

    def __init__(
        self,
        cache: "OtxCache",
        *,
        api_key: str | None = None,
        fixtures: str | Path | None = None,
        fetch: Fetcher = urllib_fetch,
        aws: AwsRanges | None = None,
        ttl_hours: float = TTL_HOURS,
        timeout: float = 10.0,
    ) -> None:
        self.cache = cache
        self._api_key = api_key
        self.fixtures = Path(fixtures) if fixtures is not None else None
        self._fetch = fetch
        self.aws = aws
        self.ttl_hours = ttl_hours
        self.timeout = timeout
        self.errors: list[str] = []

    @property
    def mode(self) -> str:
        return "fixture" if self.fixtures is not None else "live" if self._api_key else "off"

    def lookup(self, ip: str | None) -> OtxContext | None:
        """What OTX knows about an address. None when it was not asked or could not answer."""
        if ip is None or skip_reason(str(ip), self.aws) is not None:
            return None
        address = str(ipaddress.ip_address(str(ip)))
        if self.fixtures is not None:
            return self._from_fixture(address)
        if (hit := self.cache.get(address)) is not None:
            return context_from(address, hit)
        if not self._api_key:
            self.errors.append("no OTX API key: set one, or use fixture mode")
            return None
        try:
            body = self._fetch(
                OTX_URL.format(kind=_kind(address), ip=address),
                {KEY_HEADER: self._api_key, "Accept": "application/json"},
                self.timeout,
            )
            value = summarise(json.loads(body))
        except (OtxError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
            self.errors.append(f"{address}: {exc}")
            return None
        self.cache.put(address, value, self.ttl_hours)
        return context_from(address, value)

    def _from_fixture(self, address: str) -> OtxContext | None:
        assert self.fixtures is not None
        path = self.fixtures / f"{address.replace(':', '_')}.json"
        if not path.is_file():
            return OtxContext(ip=address, pulses=0)
        try:
            return context_from(address, summarise(json.loads(path.read_text(encoding="utf-8"))))
        except (OtxError, ValueError, OSError) as exc:
            self.errors.append(f"{path.name}: {exc}")
            return None

    def enrich(self, alert: Alert, events: Sequence[Event] = ()) -> Alert:
        """A copy of the alert with `otx` set from the first public address among its events."""
        if alert.otx is not None:
            return alert
        wanted = set(alert.event_ids)
        for event in events:
            if event.event_id in wanted and (context := self.lookup(event.src_ip)) is not None:
                return alert.model_copy(update={"otx": context})
        return alert
