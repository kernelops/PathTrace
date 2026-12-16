"""What every handler needs, built once per Lambda container (phase N6).

Lambda-safe: standard library, boto3 and the response plane's own modules.

A handler calls `get()` and uses the `Runtime` it returns: settings from the environment, the clients, the
table, the compiled detection rules, the account context and the path index. The last two come from the table
and are kept for `CACHE_SECONDS`, so a warm container does not read them for every alert and a newly
uploaded scan still shows up within a few minutes.

Tests build their own with `set_runtime(Runtime(...))` and clear it with `set_runtime(None)`.
"""

import dataclasses
import logging
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from pathtrace.correlate.index import PathIndex
from pathtrace.detect.context import Context
from pathtrace.detect.runtime import load_compiled
from pathtrace.enrich.otx import OtxClient
from pathtrace.respond.clients import Aws
from pathtrace.respond.config import Settings
from pathtrace.respond.otx import build_client
from pathtrace.respond.store import Store
from pathtrace.schemas import Event

log = logging.getLogger(__name__)
CACHE_SECONDS = 300
MAX_UNCACHED_LOOKUPS = 25  # OTX has a rate limit; one poll never asks about more addresses than this


class Runtime:
    def __init__(
        self, aws: Aws, store: Store | None = None, compiled: Mapping[str, Any] | None = None
    ) -> None:
        self.aws = aws
        self.store = store or Store(aws, aws.settings.table)
        self._compiled = compiled
        self._context: tuple[datetime, Context] | None = None
        self._index: tuple[datetime, PathIndex | None] | None = None
        self._otx: tuple[bool, OtxClient | None] = (False, None)

    @property
    def settings(self) -> Settings:
        return self.aws.settings

    @property
    def compiled(self) -> Mapping[str, Any]:
        if self._compiled is None:
            self._compiled = load_compiled(self.settings.detections_path)
        return self._compiled

    def _fresh(self, stamp: datetime) -> bool:
        return (self.aws.now() - stamp).total_seconds() < CACHE_SECONDS

    def context(self) -> Context:
        """The account facts the rules need, as uploaded by the scanner. Empty when none were uploaded."""
        if self._context is None or not self._fresh(self._context[0]):
            doc = self.store.get_context()
            self._context = (self.aws.now(), Context.from_dict(doc) if doc else Context())
        return self._context[1]

    def path_index(self) -> PathIndex | None:
        """The uploaded attack paths, or None when no scan has been uploaded."""
        if self._index is None or not self._fresh(self._index[0]):
            doc = self.store.get_paths()
            self._index = (self.aws.now(), PathIndex.from_dict(doc) if doc else None)
        return self._index[1]

    def otx(self) -> OtxClient | None:
        """The OTX client, or None when there is no key. Looked up once per container."""
        if not self._otx[0]:
            self._otx = (True, build_client(self.aws, self.store))
        return self._otx[1]

    def context_for(self, events: list[Event]) -> Context:
        """The context, with the OTX pulse counts of the events' public addresses added when OTX is on.

        Rule D10 needs `otx_pulses`; without a key it stays unset and the rule is reported as skipped.
        """
        base = self.context()
        client = self.otx()
        if client is None:
            return base
        pulses = dict(base.otx_pulses or {})
        asked = 0
        for event in events:
            ip = str(event.src_ip) if event.src_ip else None
            if ip is None or ip in pulses or asked >= MAX_UNCACHED_LOOKUPS:
                continue
            asked += 1
            try:
                found = client.lookup(ip)
            except Exception:  # OTX is context, not a dependency: a failure must not stop detection
                log.warning("the OTX lookup for %s failed", ip, exc_info=True)
                continue
            if found is not None and found.ip is not None:
                pulses[found.ip] = found.pulses
        # With OTX on, "no listed address" is a known fact (an empty mapping), not a gap in coverage.
        return dataclasses.replace(base, otx_pulses=pulses)


_current: Runtime | None = None


def get() -> Runtime:
    """The runtime of this container, built from the environment on first use."""
    global _current  # noqa: PLW0603 - one per Lambda container, by design
    if _current is None:
        _current = Runtime(Aws(Settings.from_env()))
    return _current


def set_runtime(runtime: Runtime | None) -> None:
    global _current  # noqa: PLW0603
    _current = runtime
