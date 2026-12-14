"""The agent's tools: read-only views of a saved snapshot and graph (phase S8, task S8.1; build.md Phase 8
step 6).

These are the only things the agent can do besides think. Every tool takes a name or an id and returns a
JSON-able dict read from data already in memory. None writes anywhere, none calls AWS, and this module imports
neither boto3 nor botocore (a test checks that).

Everything a tool returns can contain text that an attacker controls: tag values, descriptions, object keys,
user agents, pulse names. The prompt builder therefore puts tool results inside the quoted untrusted-data
block and nowhere else (`agent/prompt.py`). Tools also do two things for safety:

* **They keep the answer key out.** Snapshots from the lab carry a `pathtrace:planted` tag that names the path
  a resource was planted for. It exists to score the tool, and an agent that could read it would be reading
  the answer. Any tag with that key is dropped from everything a tool returns.
* **They bound what the model sees.** Strings are cut to 500 characters and stripped of control characters,
  lists to 25 items and documents to 6000 characters, so a huge or hostile field cannot flood the context.
"""

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from pathtrace.graph.labels import is_answer_key
from pathtrace.patch.apply_snapshot import PatchError, _details, _list, _principal
from pathtrace.schemas import Alert, Edge, Event, Graph, Node, Path, Snapshot

MAX_STRING = 500
MAX_ITEMS = 25
MAX_JSON = 6000

TOOL_HELP: dict[str, str] = {
    "get_path": "args: {path_id?}. The attack path (default: the one being fixed) with every edge.",
    "get_node": "args: {node_id}. A graph node with its attributes and the raw JSON it was built from.",
    "get_policy": "args: {principal}. A user's or role's policies, trust policy and permissions boundary.",
    "neighbours": "args: {node_id}. Edges into and out of a node.",
    "events_for": "args: {resource, limit?}. Recorded API calls that touched a resource (name or ARN).",
    "alerts_for_path": "args: {path_id?}. Detection alerts joined to the path, with threat-intel context.",
}


def clean(value: Any, *, depth: int = 0) -> Any:
    """`value` with the answer key removed and every string and list bounded."""
    if depth > 12:
        return "..."
    if isinstance(value, str):
        text = "".join(c if c.isprintable() else " " for c in value)
        return text if len(text) <= MAX_STRING else text[:MAX_STRING] + "..."
    if isinstance(value, Mapping):
        if is_answer_key(value.get("Key")):
            return None
        return {
            clean(str(k), depth=depth + 1): clean(v, depth=depth + 1)
            for k, v in list(value.items())[: MAX_ITEMS * 2]
            if not is_answer_key(str(k)) and k != "planted"
        }
    if isinstance(value, (list, tuple)):
        kept = [clean(v, depth=depth + 1) for v in value]
        return [v for v in kept if v is not None][:MAX_ITEMS]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return clean(str(value), depth=depth + 1)


def bounded(value: Any) -> Any:
    """`clean`, and if the result is still long, say so instead of returning it."""
    cleaned = clean(value)
    text = json.dumps(cleaned, default=str)
    if len(text) <= MAX_JSON:
        return cleaned
    return {"truncated": True, "length": len(text), "start": text[:MAX_JSON]}


def _edge(edge: Edge) -> dict[str, Any]:
    keep = (
        "fix",
        "fix_cost",
        "ports",
        "port",
        "protocol",
        "cidrs",
        "actions",
        "privilege",
        "scope",
        "technique",
        "access",
    )
    return {
        "src": edge.src,
        "dst": edge.dst,
        "type": edge.type,
        "key": edge.key,
        "conditional": edge.conditional,
        "attrs": clean({k: v for k, v in edge.attrs.items() if k in keep}),
    }


class Tools:
    """Read-only access to one snapshot's graph. Built once per run; holds no credentials and no client."""

    def __init__(
        self,
        snapshot: Snapshot,
        graph: Graph,
        paths: Sequence[Path],
        *,
        default_path: str,
        events: Iterable[Event] = (),
        alerts: Iterable[Alert] = (),
    ) -> None:
        self.snapshot = snapshot
        self.nodes: dict[str, Node] = {n.id: n for n in graph.nodes}
        self.edges: list[Edge] = list(graph.edges)
        self.paths = {p.path_id: p for p in paths}
        self.default_path = default_path
        self.events = list(events)
        self.alerts = list(alerts)
        self._tools: dict[str, Callable[..., dict[str, Any]]] = {
            "get_path": self.get_path,
            "get_node": self.get_node,
            "get_policy": self.get_policy,
            "neighbours": self.neighbours,
            "events_for": self.events_for,
            "alerts_for_path": self.alerts_for_path,
        }

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._tools)

    def call(self, name: Any, args: Any) -> dict[str, Any]:
        """Run a tool. A model's mistake (unknown tool, bad arguments) is an error result, not a crash."""
        tool = self._tools.get(str(name))
        if tool is None:
            return {"error": f"no tool named {clean(str(name))!r}", "tools": list(self._tools)}
        if not isinstance(args, Mapping):
            return {"error": "args must be an object"}
        try:
            return tool(**{str(k): v for k, v in args.items()})
        except TypeError as exc:
            return {"error": f"bad arguments for {name}: {clean(str(exc))}"}

    # ---------- the tools ----------

    def get_path(self, path_id: str | None = None) -> dict[str, Any]:
        path = self.paths.get(path_id or self.default_path)
        if path is None:
            return {"error": f"no path {clean(str(path_id))!r}", "paths": sorted(self.paths)[:MAX_ITEMS]}
        return {
            "path_id": path.path_id,
            "entry": path.entry,
            "target": path.target,
            "score": path.score,
            "factors": path.factors.model_dump(),
            "conditional": path.conditional,
            "edges": [_edge(e) for e in path.edges],
            "cheapest_cut": [c.model_dump() for c in path.best_cut],
        }

    def get_node(self, node_id: str) -> dict[str, Any]:
        node = self.nodes.get(str(node_id))
        if node is None:
            return {"error": f"no node {clean(str(node_id))!r}"}
        return {
            "id": node.id,
            "type": node.type,
            "attrs": clean(node.attrs),
            "evidence": bounded(node.evidence),
        }

    def neighbours(self, node_id: str) -> dict[str, Any]:
        if str(node_id) not in self.nodes:
            return {"error": f"no node {clean(str(node_id))!r}"}
        return {
            "node": node_id,
            "out": [_edge(e) for e in self.edges if e.src == node_id][:MAX_ITEMS],
            "in": [_edge(e) for e in self.edges if e.dst == node_id][:MAX_ITEMS],
        }

    def get_policy(self, principal: str) -> dict[str, Any]:
        try:
            details = _details(self.snapshot.services, "get_policy")
            kind, record = _principal(details, str(principal), "get_policy")
        except PatchError as exc:
            return {"error": clean(exc.reason)}
        customer = {p.get("Arn"): p for p in _list(details, "Policies")}
        attached = []
        for item in _list(record, "AttachedManagedPolicies"):
            managed = customer.get(item.get("PolicyArn"))
            version = next(
                (v for v in _list(managed or {}, "PolicyVersionList") if v.get("IsDefaultVersion")), None
            )
            attached.append(
                {"name": item.get("PolicyName"), "arn": item.get("PolicyArn")}
                | (
                    {"document": bounded(version.get("Document"))}
                    if version
                    else {"note": "AWS-managed or not collected"}
                )
            )
        inline_key = {"user": "UserPolicyList", "role": "RolePolicyList", "group": "GroupPolicyList"}[kind]
        out: dict[str, Any] = {
            "name": record.get("UserName") or record.get("RoleName") or record.get("GroupName"),
            "kind": kind,
            "arn": record.get("Arn"),
            "inline_policies": [
                {"name": p.get("PolicyName"), "document": bounded(p.get("PolicyDocument"))}
                for p in _list(record, inline_key)
            ],
            "attached_policies": attached,
            "permissions_boundary": clean(
                (record.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
            ),
            "groups": clean(record.get("GroupList") or []),
        }
        if kind == "role":
            out["trust_policy"] = bounded(record.get("AssumeRolePolicyDocument"))
        return out

    def events_for(self, resource: str, limit: int = 10) -> dict[str, Any]:
        needle = str(resource).lower()
        limit = max(1, min(int(limit), MAX_ITEMS)) if isinstance(limit, int) else 10
        found = [e for e in self.events if needle and needle in _event_text(e)]
        return {
            "resource": clean(str(resource)),
            "matched": len(found),
            "events": [_event(e) for e in found[-limit:]],
        }

    def alerts_for_path(self, path_id: str | None = None) -> dict[str, Any]:
        wanted = path_id or self.default_path
        related = [a for a in self.alerts if any(link.path_id == wanted for link in a.path_links)]
        return {"path_id": wanted, "alerts": [_alert(a) for a in related[:MAX_ITEMS]]}


def _event_text(event: Event) -> str:
    return " ".join([*event.resources, json.dumps(event.request or {}, default=str)]).lower()


def _event(event: Event) -> dict[str, Any]:
    return clean(
        {
            "time": event.time.isoformat(),
            "actor": event.actor.session_issuer or event.actor.arn or event.actor.type,
            "service": event.api.service,
            "operation": event.api.operation,
            "source_ip": event.src_ip,
            "user_agent": event.user_agent,
            "error": event.error.code if event.error else None,
            "resources": event.resources,
        }
    )  # type: ignore[no-any-return]


def _alert(alert: Alert) -> dict[str, Any]:
    return clean(
        {
            "rule": alert.rule_id,
            "technique": alert.attack_technique,
            "severity": alert.severity.value,
            "time": alert.time.isoformat(),
            "actor": alert.actor.session_issuer or alert.actor.arn or alert.actor.type,
            "relations": [link.relation for link in alert.path_links],
            "otx": (
                {
                    "ip": alert.otx.ip,
                    "pulses": alert.otx.pulses,
                    "names": list(alert.otx.names),
                    "tags": list(alert.otx.tags),
                }
                if alert.otx
                else None
            ),
        }
    )  # type: ignore[no-any-return]
