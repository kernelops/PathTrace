"""Snapshot to attack graph: network reachability, sensitivity, identities, and escalation rules E1 to E8.

Phase S4 (Suneesh). `build.py` assembles the graph; the other modules supply one part each.
"""

from pathtrace.graph.build import GraphBuilder, build_graph

__all__ = ["GraphBuilder", "build_graph"]
