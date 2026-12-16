"""Write and read snapshot files, and hash the account id so a raw 12-digit id never lands on disk."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pathtrace.schemas import Snapshot

# A fixed local salt keeps the same account hashing to the same value across runs (so snapshots of the
# same account are comparable) while keeping the raw id off disk. Override with PT_SNAPSHOT_SALT.
_SALT = os.environ.get("PT_SNAPSHOT_SALT", "pathtrace-local-salt")


def account_hash(account_id: str) -> str:
    return hashlib.sha256(f"{account_id}{_SALT}".encode()).hexdigest()


def build_snapshot(account_id: str, region: str, services: dict[str, Any]) -> Snapshot:
    # Round-trip through JSON so boto3 datetimes and other objects become plain, loadable primitives.
    clean = json.loads(json.dumps(services, default=str))
    return Snapshot(
        collected_at=datetime.now(UTC),
        region=region,
        account_hash=account_hash(account_id),
        services=clean,
    )


def write_snapshot(snapshot: Snapshot, out_dir: str | os.PathLike[str], env: str | None = None) -> Path:
    stamp = snapshot.collected_at.strftime("%Y%m%dT%H%M%SZ")
    name = f"{env}-{stamp}.json" if env else f"{stamp}.json"
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(snapshot.model_dump_json(indent=2), encoding="utf-8")
    return path
