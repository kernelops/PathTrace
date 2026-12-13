"""Read a saved snapshot from disk, so every phase can run offline (phase S2)."""

import os

from pathtrace.schemas import Snapshot


def load_snapshot(path: str | os.PathLike[str]) -> Snapshot:
    """Load and validate a snapshot file. Raises `pydantic.ValidationError` if it does not fit the schema."""
    with open(path, encoding="utf-8") as handle:
        return Snapshot.model_validate_json(handle.read())
