"""Fake CollectorPlugin: returns canned service data and records the regions it was asked for."""

from copy import deepcopy
from typing import Any


class FakeCollector:
    def __init__(self, name: str = "fake", data: dict[str, Any] | None = None) -> None:
        self.name = name
        self.data = data if data is not None else {}
        self.regions: list[str] = []

    def collect(self, session: Any, region: str) -> dict[str, Any]:
        self.regions.append(region)
        return deepcopy(self.data)
