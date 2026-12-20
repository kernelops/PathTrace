"""JSON for the API: strict (no NaN or Infinity), and able to write what the payload builders hold."""

import dataclasses
import json
import math
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any

from pydantic import BaseModel
from starlette.responses import Response


def _default(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, set | frozenset):
        return sorted(value, key=str)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    return str(value)


def _scrub(value: Any) -> Any:
    """The value with every NaN or infinite number replaced by None."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {str(k): _scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_scrub(v) for v in value]
    return value


def dumps(data: Any) -> bytes:
    try:
        text = json.dumps(data, allow_nan=False, default=_default, separators=(",", ":"))
    except ValueError:  # a NaN or an infinity somewhere: say null rather than send invalid JSON
        text = json.dumps(_scrub(data), allow_nan=False, default=_default, separators=(",", ":"))
    return text.encode("utf-8")


def json_response(data: Any, status_code: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    """Account data is not cached by the browser or a proxy."""
    return Response(
        dumps(data),
        status_code=status_code,
        media_type="application/json",
        headers={"Cache-Control": "no-store", **(headers or {})},
    )
