"""The answer key: what the labs are known to contain (build.md Phase 1 step 8, used by E1).

    paths:
      - id: P1
        entry: internet
        target: s3:pt-customer-data-SUFFIX
        must_include_edges:
          - {type: reaches, src: internet, dst: sg:pt-web, port: 22}     # `key: tcp/22` also works
        expected_cut: [{type: reaches, src: internet, dst: sg:pt-web, key: tcp/22}]   # optional
        min_severity: medium                                                          # optional
    decoys: [D1, D2, D3, D4, D5, D6]          # must produce no path
    assumed_breach: [dev-priya, ...]          # optional: the identities to start from, else the lab's file
    findings:
      vuln: [C08, "C16:i-web"]                # a check id, or `id:text` that the resource must contain
      clean: [C04]                            # findings tolerated on the clean lab (documented exceptions)
    not_applicable_checks: [C01, C02]         # checks that cannot apply to this account type (no root user,
                                              # no console users on a Free-plan project account)

A path counts as found when some reported path has the same entry and target and contains every edge in
`must_include_edges` (the type, source and destination, and the key when the key file gives one).
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from pathtrace.schemas import EdgeRef
from pathtrace.schemas import Path as AttackPath

SEVERITY_ORDER = ("low", "medium", "high", "critical")


class AnswerKeyError(ValueError):
    """The key file is missing something it needs, or has something it cannot read."""


@dataclass(frozen=True)
class EdgeSpec:
    type: str
    src: str
    dst: str
    key: str | None = None

    def matches(self, edge: Any) -> bool:
        same = (edge.type, edge.src, edge.dst) == (self.type, self.src, self.dst)
        return same and (self.key is None or edge.key == self.key)

    def ref(self) -> EdgeRef:
        return EdgeRef(src=self.src, dst=self.dst, type=self.type, key=self.key)  # type: ignore[arg-type]


@dataclass(frozen=True)
class PathSpec:
    id: str
    entry: str
    target: str
    edges: tuple[EdgeSpec, ...]
    cut: tuple[EdgeSpec, ...] = ()
    min_severity: str | None = None

    def matches(self, path: AttackPath) -> bool:
        if path.entry != self.entry or path.target != self.target:
            return False
        return all(any(spec.matches(e) for e in path.edges) for spec in self.edges)


@dataclass(frozen=True)
class FindingSpec:
    check_id: str
    resource: str | None = None

    def label(self) -> str:
        return f"{self.check_id}:{self.resource}" if self.resource else self.check_id


@dataclass
class AnswerKey:
    paths: list[PathSpec] = field(default_factory=list)
    decoys: list[str] = field(default_factory=list)
    assumed_breach: list[str] = field(default_factory=list)
    vuln_findings: list[FindingSpec] = field(default_factory=list)
    clean_findings: list[FindingSpec] = field(default_factory=list)
    not_applicable_checks: list[str] = field(default_factory=list)


def _edge(raw: Any, where: str) -> EdgeSpec:
    if not isinstance(raw, dict):
        raise AnswerKeyError(f"{where}: an edge is a mapping with type, src and dst")
    missing = [k for k in ("type", "src", "dst") if not raw.get(k)]
    if missing:
        raise AnswerKeyError(f"{where}: an edge needs {', '.join(missing)}")
    key = raw.get("key")
    if key is None and raw.get("port") is not None:
        key = f"tcp/{raw['port']}"
    return EdgeSpec(str(raw["type"]), str(raw["src"]), str(raw["dst"]), None if key is None else str(key))


def _finding(raw: Any, where: str) -> FindingSpec:
    text = str(raw).strip()
    check, _, resource = text.partition(":")
    if not (check.startswith("C") and check[1:].isdigit()):
        raise AnswerKeyError(f"{where}: {text!r} is not a check id such as C08 or C08:sg-web")
    return FindingSpec(check, resource or None)


def parse(raw: Any) -> AnswerKey:
    if not isinstance(raw, dict):
        raise AnswerKeyError("the answer key must be a mapping")
    key = AnswerKey()
    for i, item in enumerate(raw.get("paths") or []):
        where = f"paths[{i}]"
        if not isinstance(item, dict) or not all(item.get(k) for k in ("id", "entry", "target")):
            raise AnswerKeyError(f"{where}: needs id, entry and target")
        severity = item.get("min_severity")
        if severity is not None and str(severity) not in SEVERITY_ORDER:
            raise AnswerKeyError(f"{where}: min_severity must be one of {', '.join(SEVERITY_ORDER)}")
        key.paths.append(
            PathSpec(
                id=str(item["id"]),
                entry=str(item["entry"]),
                target=str(item["target"]),
                edges=tuple(_edge(e, where) for e in item.get("must_include_edges") or []),
                cut=tuple(_edge(e, where) for e in item.get("expected_cut") or []),
                min_severity=None if severity is None else str(severity),
            )
        )
    if len({p.id for p in key.paths}) != len(key.paths):
        raise AnswerKeyError("two paths have the same id")
    key.decoys = [str(d) for d in raw.get("decoys") or []]
    key.assumed_breach = [str(n) for n in raw.get("assumed_breach") or []]
    findings = raw.get("findings") or {}
    key.vuln_findings = [_finding(f, "findings.vuln") for f in findings.get("vuln") or []]
    key.clean_findings = [_finding(f, "findings.clean") for f in findings.get("clean") or []]
    key.not_applicable_checks = [
        _finding(c, "not_applicable_checks").check_id for c in raw.get("not_applicable_checks") or []
    ]
    return key


def load(path: str | Path) -> AnswerKey:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise AnswerKeyError(f"{path}: not valid YAML: {exc}") from exc
    return parse(raw)
