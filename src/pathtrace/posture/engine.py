"""The posture check engine (phase S2, task S2.2).

A check is a function `(ctx: ScanContext) -> Iterable[Hit]` registered with `@check("C08")`. Its
metadata (title, severity, CIS reference, fix hint) lives in `rules/posture/C08.yml`, so there is
one place to read what a check means.

A check never passes by accident. When the data it needs is missing from the snapshot (a service that
could not be read, or a key the collector did not fill), the check raises `NotCollected` through
`ScanContext` and the engine records it as *skipped* with the reason, instead of reporting zero findings.
"""

import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from pkgutil import iter_modules
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from pathtrace.schemas import Finding, Severity, Snapshot

_MISSING: Any = object()


class NotCollected(Exception):  # noqa: N818 - reads better at the raise site than "NotCollectedError"
    """The snapshot lacks data a check needs. The engine reports the check as skipped."""


@dataclass(frozen=True)
class Hit:
    """One thing a check found. The engine turns it into a `Finding` using the check's metadata."""

    resource_arn: str
    evidence: dict[str, Any]
    fix_hint: str | None = None  # overrides the metadata hint when the fix depends on the resource


@dataclass(frozen=True)
class ScanContext:
    """What a check can see: the snapshot's services plus the facts needed to judge age and scope."""

    services: Mapping[str, Any]
    collected_at: datetime  # "now" for age checks, so a saved snapshot always gives the same answer
    region: str
    account_hash: str

    @classmethod
    def from_snapshot(cls, snapshot: Snapshot) -> "ScanContext":
        return cls(snapshot.services, snapshot.collected_at, snapshot.region, snapshot.account_hash)

    @property
    def account_scope(self) -> str:
        """Stand-in resource id for account-wide findings. The real account id is never stored."""
        return f"account:{self.account_hash[:12]}"

    def service(self, name: str) -> Mapping[str, Any]:
        data = self.services.get(name)
        if data is None:
            raise NotCollected(f"service '{name}' is not in the snapshot")
        if "not_collected" in data:
            raise NotCollected(f"service '{name}' was not collected: {data['not_collected']}")
        return data

    def require(self, service: str, key: str) -> Any:
        """The data under `service.key`, or `NotCollected` when it is absent or marked not collected."""
        value = self.service(service).get(key, _MISSING)
        if value is _MISSING:
            raise NotCollected(f"'{service}.{key}' is not in the snapshot")
        if isinstance(value, Mapping) and set(value) == {"not_collected"}:
            raise NotCollected(f"'{service}.{key}' was not collected: {value['not_collected']}")
        return value

    def optional(self, service: str, key: str, default: Any = None) -> Any:
        """Like `require`, but an absent key gives `default`. The service itself must still be collected."""
        return self.service(service).get(key, default)


CheckFn = Callable[[ScanContext], Iterable[Hit]]
_REGISTRY: dict[str, CheckFn] = {}


def check(check_id: str) -> Callable[[CheckFn], CheckFn]:
    """Register a check function under its id, for example `@check("C08")`."""

    def register(fn: CheckFn) -> CheckFn:
        if check_id in _REGISTRY:
            raise ValueError(f"check {check_id} is registered twice")
        _REGISTRY[check_id] = fn
        return fn

    return register


class CheckMeta(BaseModel):
    """The contents of one `rules/posture/Cxx.yml` file."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^C\d{2}$")
    title: str
    service: str  # display name, for example "EC2 / VPC"
    severity: Severity
    cis_area: str
    level: Literal["core", "extended"]
    cis_ref: str | None = None  # CIS AWS Foundations Benchmark v3.0.0 control id(s); null when none fits
    fix_hint: str
    note: str | None = None


def default_rules_dir() -> Path:
    override = os.environ.get("PATHTRACE_RULES_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[3] / "rules" / "posture"


@lru_cache(maxsize=4)
def _load_metadata(rules_dir: Path) -> dict[str, CheckMeta]:
    if not rules_dir.is_dir():
        raise FileNotFoundError(f"posture rules directory not found: {rules_dir} (set PATHTRACE_RULES_DIR)")
    meta: dict[str, CheckMeta] = {}
    for path in sorted(rules_dir.glob("C*.yml")):
        item = CheckMeta.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        if path.stem != item.id:
            raise ValueError(f"{path.name} declares id {item.id}")
        meta[item.id] = item
    return meta


def load_metadata(rules_dir: Path | None = None) -> dict[str, CheckMeta]:
    return dict(_load_metadata(rules_dir or default_rules_dir()))


def load_checks() -> dict[str, CheckFn]:
    """Import every module in `pathtrace.posture.checks` so each registers its check."""
    package = import_module("pathtrace.posture.checks")
    for module in iter_modules(package.__path__):
        import_module(f"{package.__name__}.{module.name}")
    return dict(_REGISTRY)


@dataclass(frozen=True)
class Skipped:
    check_id: str
    reason: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)  # ran to the end, with or without findings


def run_checks(
    snapshot: Snapshot,
    only: Iterable[str] | None = None,
    rules_dir: Path | None = None,
) -> ScanResult:
    """Run every registered check (or those in `only`) against a snapshot."""
    checks = load_checks()
    meta = load_metadata(rules_dir)
    if set(checks) != set(meta):
        raise ValueError(
            f"checks without metadata: {sorted(set(checks) - set(meta))}; "
            f"metadata without a check: {sorted(set(meta) - set(checks))}"
        )
    wanted = set(only) if only is not None else set(checks)
    unknown = wanted - set(checks)
    if unknown:
        raise KeyError(f"unknown checks: {sorted(unknown)}")

    ctx = ScanContext.from_snapshot(snapshot)
    result = ScanResult()
    for check_id in sorted(wanted):
        info = meta[check_id]
        try:
            hits = _merge(list(checks[check_id](ctx)))
        except NotCollected as exc:
            result.skipped.append(Skipped(check_id, str(exc)))
            continue
        except (KeyError, TypeError, AttributeError, ValueError, IndexError) as exc:
            result.skipped.append(
                Skipped(check_id, f"unexpected snapshot shape: {type(exc).__name__}: {exc}")
            )
            continue
        result.checks_run.append(check_id)
        for hit in hits:
            result.findings.append(
                Finding(
                    check_id=check_id,
                    severity=info.severity,
                    resource_arn=hit.resource_arn,
                    title=info.title,
                    evidence=hit.evidence,
                    cis_ref=info.cis_ref,
                    fix_hint=hit.fix_hint or info.fix_hint,
                    created_at=snapshot.collected_at,
                    updated_at=snapshot.collected_at,
                )
            )
    return result


def _merge(hits: list[Hit]) -> list[Hit]:
    """One finding per resource: a second hit on the same resource is added to the first one's evidence."""
    merged: dict[str, Hit] = {}
    for hit in hits:
        first = merged.get(hit.resource_arn)
        if first is None:
            merged[hit.resource_arn] = hit
            continue
        items = first.evidence.get("occurrences") or [first.evidence]
        merged[hit.resource_arn] = Hit(
            first.resource_arn, {"occurrences": [*items, hit.evidence]}, first.fix_hint
        )
    return list(merged.values())
