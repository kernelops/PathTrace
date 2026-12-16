"""Provenance engine: which change created each path edge, and the path-completing change.

Phase N5 (Nishant). See docs/build.md Phase 5.

The pure core (edge_events, resolve) has no AWS dependency and is tested offline. The evidence
sources (sources.py) read the telemetry from N3: Athena over the S3 trail, CloudTrail LookupEvents
and AWS Config history. The integrity gate (integrity.py) confirms the logs are untampered before
any edge is labelled `confirmed`.
"""

from pathtrace.provenance.edge_events import classify_origin, match_event_to_edge, plan_for, resource_of
from pathtrace.provenance.integrity import validate_window
from pathtrace.provenance.resolve import ProvenanceResolver
from pathtrace.provenance.sources import (
    AthenaEvidenceSource,
    CompositeEvidenceSource,
    ConfigEvidenceSource,
    InMemoryEvidenceSource,
    LookupEventsSource,
)

__all__ = [
    "AthenaEvidenceSource",
    "CompositeEvidenceSource",
    "ConfigEvidenceSource",
    "InMemoryEvidenceSource",
    "LookupEventsSource",
    "ProvenanceResolver",
    "classify_origin",
    "match_event_to_edge",
    "plan_for",
    "resource_of",
    "validate_window",
]
