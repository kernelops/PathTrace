"""AWS clients for the response plane, created on first use and shared by everything in one Lambda (phase N6).

Lambda-safe: standard library and boto3, which the Lambda runtime provides.

A remediation never builds a client itself. It asks `Aws.client("ec2")`, so a test can hand it clients that
Moto serves, and so the region and the retry settings are decided in one place.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pathtrace.respond.config import Settings

# Throttling is the only transient failure worth waiting for here; the state machine retries the rest.
_RETRY = {"max_attempts": 5, "mode": "standard"}


def utcnow() -> datetime:
    return datetime.now(UTC)


class Aws:
    """The settings, the clock and the boto3 clients a Lambda needs."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], datetime] = utcnow,
        factory: Callable[[str, str], Any] | None = None,
    ) -> None:
        self.settings = settings
        self.now = clock
        self._factory = factory or self._boto3
        self._clients: dict[tuple[str, str], Any] = {}

    @staticmethod
    def _boto3(service: str, region: str) -> Any:
        import boto3
        from botocore.config import Config

        return boto3.client(service, region_name=region, config=Config(retries=_RETRY))  # type: ignore[call-overload]

    def client(self, service: str, region: str | None = None) -> Any:
        where = region or self.settings.region
        if (service, where) not in self._clients:
            self._clients[(service, where)] = self._factory(service, where)
        return self._clients[(service, where)]

    @property
    def scopes(self) -> tuple[str, ...]:
        return self.settings.scopes
