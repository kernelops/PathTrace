"""The account as the graph builder and the escalation rules see it: principals, compute and policies."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from pathtrace.graph.judge import Judge

_SAFE = re.compile(r"^[A-Za-z0-9._:/@+=,\-]{1,64}$")


def safe_name(text: Any, fallback: str) -> str:
    """Use a name from the account in a node id only when it is short and plain.

    Names and tags come from AWS and can hold hostile text (injection case I4). Anything else falls back to
    the resource id.
    """
    return text if isinstance(text, str) and _SAFE.match(text) else fallback


@dataclass(frozen=True)
class Principal:
    arn: str
    node: str  # graph node id, for example "role:web-role"
    kind: Literal["user", "role"]
    name: str
    record: Mapping[str, Any] = field(compare=False, hash=False)


@dataclass(frozen=True)
class Function:
    name: str
    arn: str
    node: str
    role_arn: str | None
    record: Mapping[str, Any] = field(compare=False, hash=False)


@dataclass(frozen=True)
class Instance:
    instance_id: str
    arn: str
    node: str
    role_arn: str | None
    record: Mapping[str, Any] = field(compare=False, hash=False)


@dataclass
class World:
    judge: Judge
    account: str
    region: str
    principals: list[Principal] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    instances: list[Instance] = field(default_factory=list)
    policies: dict[str, Mapping[str, Any]] = field(default_factory=dict)  # customer-managed policies by ARN
    assume: dict[str, set[str]] = field(default_factory=dict)  # principal ARN -> role ARNs it may assume

    def __post_init__(self) -> None:
        self.by_arn = {p.arn: p for p in self.principals}

    def index(self) -> None:
        self.by_arn = {p.arn: p for p in self.principals}

    @property
    def users(self) -> list[Principal]:
        return [p for p in self.principals if p.kind == "user"]

    @property
    def roles(self) -> list[Principal]:
        return [p for p in self.principals if p.kind == "role"]
