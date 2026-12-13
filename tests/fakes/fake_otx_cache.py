"""Fake OtxCache: in memory, with expiry. The clock can be replaced so tests do not sleep."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any


def _utcnow() -> datetime:
    return datetime.now(UTC)


class FakeOtxCache:
    def __init__(self, now: Callable[[], datetime] = _utcnow) -> None:
        self._now = now
        self._items: dict[str, tuple[dict[str, Any], datetime]] = {}

    def get(self, ip: str) -> dict[str, Any] | None:
        item = self._items.get(ip)
        if item is None:
            return None
        value, expires_at = item
        if self._now() >= expires_at:
            del self._items[ip]
            return None
        return value

    def put(self, ip: str, value: dict[str, Any], ttl_hours: float) -> None:
        self._items[ip] = (value, self._now() + timedelta(hours=ttl_hours))
