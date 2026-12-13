"""CloudTrail and EventBridge records to Event objects, and snapshot reading.

Phase S2 (Suneesh). Lambda-safe: standard library plus `pathtrace.schemas` only.
"""

from pathtrace.normalise.events import NormaliseError, to_event, to_events
from pathtrace.normalise.snapshot import load_snapshot

__all__ = ["NormaliseError", "load_snapshot", "to_event", "to_events"]
