"""A SQLite cache for OTX lookups (phase S6). The local counterpart of N6's DynamoDB table.

This is the one S6 module that does not run in the Lambdas. It satisfies `pathtrace.interfaces.OtxCache`.
Each address is looked up once and kept for `ttl_hours` (24 by default in the client), which keeps the
account inside OTX's rate limits and means a re-run of the same events makes no calls.
"""

import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self


def _utcnow() -> datetime:
    return datetime.now(UTC)


class SqliteOtxCache:
    def __init__(self, path: str | Path = ":memory:", now: Callable[[], datetime] = _utcnow) -> None:
        self._now = now
        self._db = sqlite3.connect(str(path))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS otx (ip TEXT PRIMARY KEY, value TEXT NOT NULL, expires REAL NOT NULL)"
        )
        self._db.commit()

    def get(self, ip: str) -> dict[str, Any] | None:
        row = self._db.execute("SELECT value, expires FROM otx WHERE ip = ?", (ip,)).fetchone()
        if row is None:
            return None
        value, expires = row
        if self._now().timestamp() >= expires:
            self._db.execute("DELETE FROM otx WHERE ip = ?", (ip,))
            self._db.commit()
            return None
        try:
            loaded = json.loads(value)
        except ValueError:
            return None
        return loaded if isinstance(loaded, dict) else None

    def put(self, ip: str, value: dict[str, Any], ttl_hours: float) -> None:
        expires = self._now().timestamp() + ttl_hours * 3600
        self._db.execute(
            "INSERT OR REPLACE INTO otx (ip, value, expires) VALUES (?, ?, ?)",
            (ip, json.dumps(value), expires),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
