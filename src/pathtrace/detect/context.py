"""What a detection predicate may need to know about the account besides the event itself.

Lambda-safe (phase S5): standard library only.

Some rules cannot be decided from one event. Whether a role is privileged, which addresses belong to an
instance, who normally reads a secret, and whether OTX lists an address are facts about the account. They go
in a `Context`. A field left as `None` means *unknown*, which is different from an empty set (known to be
empty): a rule that needs an unknown field is not evaluated (see `MissingContext`), because treating
"unknown" as "no" would let every such event pass in silence.
"""

from collections.abc import Mapping
from dataclasses import dataclass, fields


class MissingContext(Exception):  # noqa: N818 - reads better at the raise site than "MissingContextError"
    """A rule needs account facts that were not supplied."""

    def __init__(self, rule: str, missing: tuple[str, ...]) -> None:
        super().__init__(f"{rule} needs {', '.join(missing)}")
        self.rule = rule
        self.missing = missing


@dataclass(frozen=True)
class Context:
    account_id: str | None = None  # the account being watched; for "outside the account" tests
    privileged_roles: frozenset[str] | None = None  # role ARNs with administrator-level permissions
    privileged_functions: frozenset[str] | None = None  # names or ARNs of functions whose role is privileged
    instance_ips: Mapping[str, frozenset[str]] | None = None  # instance id -> addresses it may call from
    sensitive_buckets: frozenset[str] | None = None  # names of classified buckets
    baseline_principals: frozenset[str] | None = None  # who normally reads the sensitive buckets
    secret_readers: frozenset[str] | None = None  # who normally reads secrets and parameters
    broad_readers: frozenset[str] | None = (
        None  # who is expected to make many read calls (scanners, Terraform)
    )
    otx_pulses: Mapping[str, int] | None = None  # public address -> number of OTX pulses that list it

    def missing(self, needs: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(name for name in needs if getattr(self, name) is None)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "Context":
        """Build from JSON: lists become frozensets, `instance_ips` maps to frozensets."""
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown context fields: {sorted(unknown)}")
        out: dict[str, object] = {}
        for name, value in data.items():
            if value is None or name in ("account_id",):
                out[name] = value
            elif name == "instance_ips":
                out[name] = {str(k): frozenset(v) for k, v in value.items()}  # type: ignore[attr-defined]
            elif name == "otx_pulses":
                out[name] = {str(k): int(v) for k, v in value.items()}  # type: ignore[attr-defined]
            else:
                out[name] = frozenset(value)  # type: ignore[call-overload]
        return cls(**out)  # type: ignore[arg-type]

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if value is None or isinstance(value, str):
                out[f.name] = value
            elif f.name == "instance_ips":
                out[f.name] = {k: sorted(v) for k, v in sorted(value.items())}
            elif f.name == "otx_pulses":
                out[f.name] = dict(sorted(value.items()))
            else:
                out[f.name] = sorted(value)
        return out
