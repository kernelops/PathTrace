"""A lookup structure over attack paths, for fast joins with alerts (phase S6, build.md Phase 7).

Lambda-safe: standard library plus `pathtrace.schemas`.

An alert names ARNs (the actor, the resources). A path names graph node ids (`role:web-role`). The index holds
both, so an ARN can be turned into the node it stands for, and then into the paths and edges that use it.

The index is also what the local scanner publishes for the response plane (the `PATH#` items). It holds path
ids, edges, scores and the few node attributes needed to resolve ARNs. It does **not** hold evidence JSON or
the planted-path labels, so it carries neither raw account data nor the answer key:

    index = PathIndex.from_graph(paths, graph)
    document = index.to_dict()                 # JSON-ready; upload this
    index = PathIndex.from_dict(document)      # in the Lambda
"""

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pathtrace.schemas import Actor, Edge, EdgeRef, Graph, Path

VERSION = 1
_SESSION_INSTANCE = re.compile(r":assumed-role/[^/]+/(i-[0-9a-f]{8,17})$")
_ROLE_NAME = re.compile(r":role/(?:.*/)?([^/]+)$")
_ASSUMED_ROLE = re.compile(r":assumed-role/([^/]+)/")
_S3_ARN = "arn:aws:s3:::"


@dataclass(frozen=True)
class NodeInfo:
    id: str
    type: str
    arn: str | None = None
    instance_id: str | None = None
    group_id: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "type": self.type,
            "arn": self.arn,
            "instance_id": self.instance_id,
            "group_id": self.group_id,
        }


def _strip(path: Path) -> Path:
    """A copy with no evidence, no free-form attributes and no planted tag on its edges."""
    edges = [
        Edge(
            src=e.src,
            dst=e.dst,
            type=e.type,
            key=e.key,
            conditional=e.conditional,
            provenance=e.provenance,
        )
        for e in path.edges
    ]
    return path.model_copy(update={"edges": edges})


class PathIndex:
    def __init__(self, paths: Sequence[Path], nodes: Mapping[str, NodeInfo]) -> None:
        self.paths: dict[str, Path] = {p.path_id: p for p in paths}
        self.nodes: dict[str, NodeInfo] = dict(nodes)
        self.edge_paths: dict[EdgeRef, list[str]] = {}
        self.node_paths: dict[str, list[str]] = {}
        for path in paths:
            for edge in path.edges:
                self.edge_paths.setdefault(edge.ref(), []).append(path.path_id)
                for node_id in (edge.src, edge.dst):
                    owners = self.node_paths.setdefault(node_id, [])
                    if path.path_id not in owners:
                        owners.append(path.path_id)
        self._by_arn = {n.arn: n.id for n in self.nodes.values() if n.arn}
        self._by_instance = {n.instance_id: n.id for n in self.nodes.values() if n.instance_id}
        self._by_group = {n.group_id: n.id for n in self.nodes.values() if n.group_id}
        self._by_role_name: dict[str, str] = {}
        for node in self.nodes.values():
            if node.arn and (match := _ROLE_NAME.search(node.arn)):
                self._by_role_name.setdefault(match.group(1), node.id)

    # ---------- building and publishing ----------

    @classmethod
    def from_graph(cls, paths: Sequence[Path], graph: Graph) -> "PathIndex":
        on_paths = {n for p in paths for e in p.edges for n in (e.src, e.dst)}
        nodes: dict[str, NodeInfo] = {}
        for node in graph.nodes:
            if node.id in on_paths:
                nodes[node.id] = NodeInfo(
                    id=node.id,
                    type=node.type,
                    arn=_text(node.attrs.get("arn")),
                    instance_id=_text(node.attrs.get("instance_id")),
                    group_id=_text(node.attrs.get("group_id")),
                )
        return cls([_strip(p) for p in paths], nodes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "paths": [p.model_dump(mode="json", exclude_none=True) for p in self.paths.values()],
            "nodes": {n.id: n.to_dict() for n in self.nodes.values()},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PathIndex":
        if data.get("version") != VERSION:
            raise ValueError(f"unsupported path index version: {data.get('version')!r}")
        paths = [Path.model_validate(p) for p in data.get("paths", [])]
        nodes = {
            node_id: NodeInfo(
                id=node_id,
                type=str(info.get("type", "")),
                arn=_text(info.get("arn")),
                instance_id=_text(info.get("instance_id")),
                group_id=_text(info.get("group_id")),
            )
            for node_id, info in (data.get("nodes") or {}).items()
        }
        return cls(paths, nodes)

    # ---------- turning what an alert names into nodes on paths ----------

    def node_for_arn(self, arn: str | None) -> str | None:
        """The node an ARN stands for, if it is on a path. An S3 object is its bucket."""
        if not arn:
            return None
        if arn in self._by_arn:
            return self._by_arn[arn]
        if arn.startswith(_S3_ARN) and "/" in arn:
            return self._by_arn.get(arn.split("/", 1)[0])
        return None

    def actor_nodes(self, actor: Actor) -> set[str]:
        """The identity behind an actor, and the instance when the session is named after one."""
        found: set[str] = set()
        arn = actor.arn or ""
        for candidate in (actor.session_issuer, actor.arn):
            if (node := self.node_for_arn(candidate)) is not None:
                found.add(node)
                break
        else:
            if (match := _ASSUMED_ROLE.search(arn)) and match.group(1) in self._by_role_name:
                found.add(self._by_role_name[match.group(1)])
        if (match := _SESSION_INSTANCE.search(arn)) and match.group(1) in self._by_instance:
            found.add(self._by_instance[match.group(1)])
        return found

    def resource_nodes(self, resources: Iterable[str], request: Mapping[str, Any] | None = None) -> set[str]:
        """Nodes named by resource ARNs, and by the ids a request carries (bucket, group, instance, role)."""
        found = {n for arn in resources if (n := self.node_for_arn(arn)) is not None}
        lookups: dict[str, Callable[[str], str | None]] = {
            "bucketName": self._bucket,
            "groupId": self._by_group.get,
            "instanceId": self._by_instance.get,
            "roleName": self._by_role_name.get,
        }
        for key, lookup in lookups.items():
            value = _lookup(request, key)
            if isinstance(value, str) and (node := lookup(value)) is not None:
                found.add(node)
        return found

    def _bucket(self, name: str) -> str | None:
        return self._by_arn.get(f"{_S3_ARN}{name}")

    # ---------- edges ----------

    def used_edges(self, touched: Iterable[str]) -> list[tuple[str, Edge]]:
        """(path id, edge) for every edge whose two ends are both among the touched nodes."""
        nodes = set(touched)
        return [
            (path.path_id, edge)
            for path in self.paths.values()
            for edge in path.edges
            if edge.src in nodes and edge.dst in nodes
        ]

    def paths_through(self, touched: Iterable[str]) -> list[str]:
        """Ids of the paths that pass through any of these nodes, in path order."""
        nodes = set(touched)
        return [pid for pid in self.paths if any(pid in self.node_paths.get(n, ()) for n in nodes)]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _lookup(mapping: Mapping[str, Any] | None, key: str) -> Any:
    if not isinstance(mapping, Mapping):
        return None
    wanted = key.lower()
    return next((v for k, v in mapping.items() if str(k).lower() == wanted), None)
