"""IAM policy condition evaluation (plan section 9.2, build.md Phase 4, step 1).

Every match is three-valued: YES, NO, or MAYBE. MAYBE means the engine cannot tell, because the
request context lacks a key the policy depends on or the policy uses something unsupported. A MAYBE
anywhere that matters makes the final decision CONDITIONAL, never ALLOW.

Supported operators (each optionally with the `IfExists` suffix, except `Null`):
StringEquals, StringNotEquals, StringEqualsIgnoreCase, StringNotEqualsIgnoreCase, StringLike,
StringNotLike, ArnEquals, ArnLike, ArnNotEquals, ArnNotLike, IpAddress, NotIpAddress, Bool, Null.

Anything else (numeric and date operators, `ForAnyValue:` and `ForAllValues:`, unknown operators) gives MAYBE.
Policy variables: `${aws:username}`, `${aws:PrincipalTag/...}` and the literal escapes `${*}`, `${?}`, `${$}`.
Any other variable gives MAYBE.

Missing keys follow AWS: a positive operator on an absent key is false, a negated operator is true, and
`IfExists` is true. A key the caller never mentioned and the engine cannot derive is *unknown*, not absent.
"""

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal


class Tri(IntEnum):
    NO = 0
    MAYBE = 1
    YES = 2

    def __invert__(self) -> "Tri":  # type: ignore[override]
        return Tri(2 - self.value)

    def __and__(self, other: "Tri") -> "Tri":  # type: ignore[override]
        return Tri(min(self.value, other.value))

    def __or__(self, other: "Tri") -> "Tri":  # type: ignore[override]
        return Tri(max(self.value, other.value))


def tri_all(items: Iterable[Tri]) -> Tri:
    result = Tri.YES
    for item in items:
        result &= item
    return result


def tri_any(items: Iterable[Tri]) -> Tri:
    result = Tri.NO
    for item in items:
        result |= item
    return result


# ---------- the request context ----------


@dataclass(frozen=True)
class Lookup:
    state: Literal["present", "absent", "unknown"]
    values: tuple[str, ...] = ()


def _as_strings(value: Any) -> tuple[str, ...]:
    items = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
    return tuple(("true" if v is True else "false" if v is False else str(v)) for v in items)


@dataclass
class RequestContext:
    """Condition keys for one request.

    `values` maps a key (any case) to its value, a list of values, or None for "known to be absent".
    A key that is not in `values` is unknown, unless it starts with one of `absent_prefixes`
    (for example `aws:PrincipalTag/`), where a missing tag is known to be absent.
    """

    values: Mapping[str, Any]
    absent_prefixes: tuple[str, ...] = ()
    _lowered: dict[str, Any] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._lowered = {str(k).lower(): v for k, v in self.values.items()}

    def lookup(self, key: str) -> Lookup:
        low = key.lower()
        if low in self._lowered:
            value = self._lowered[low]
            return Lookup("absent") if value is None else Lookup("present", _as_strings(value))
        if any(low.startswith(prefix) for prefix in self.absent_prefixes):
            return Lookup("absent")
        return Lookup("unknown")


# ---------- text matching ----------


def glob_regex(pattern: str) -> re.Pattern[str]:
    """`*` matches any run of characters and `?` one character. Everything else is literal."""
    parts = (".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile("^" + "".join(parts) + "$", re.DOTALL)


def glob_match(pattern: str, text: str, *, ignore_case: bool = False) -> bool:
    if ignore_case:
        pattern, text = pattern.lower(), text.lower()
    return glob_regex(pattern).match(text) is not None


def arn_match(pattern: str, text: str) -> bool:
    """ArnLike and ArnEquals: the six colon-separated parts are matched one by one, with wildcards."""
    want, have = pattern.split(":", 5), text.split(":", 5)
    return len(want) == 6 == len(have) and all(glob_match(w, h) for w, h in zip(want, have, strict=True))


_VARIABLE = re.compile(r"\$\{([^}]*)\}")
_ESCAPES = {"*": "*", "?": "?", "$": "$"}


def substitute(text: str, ctx: RequestContext) -> tuple[str | None, Tri]:
    """Expand policy variables: (text, YES), (None, NO) if a value is absent, (None, MAYBE) if unresolved."""
    outcome = Tri.YES

    def expand(match: re.Match[str]) -> str:
        nonlocal outcome
        name = match.group(1)
        if name in _ESCAPES:
            return _ESCAPES[name]
        low = name.lower()
        if low == "aws:username" or low.startswith("aws:principaltag/"):
            found = ctx.lookup(name)
            if found.state == "present" and len(found.values) == 1:
                return found.values[0]
            outcome = Tri(min(outcome, Tri.NO if found.state == "absent" else Tri.MAYBE))
            return ""
        outcome = Tri(min(outcome, Tri.MAYBE))
        return ""

    result = _VARIABLE.sub(expand, text)
    return (result, Tri.YES) if outcome is Tri.YES else (None, outcome)


# ---------- operators ----------

_STRING = {
    "stringequals": (lambda p, v: p == v, False),
    "stringnotequals": (lambda p, v: p == v, True),
    "stringequalsignorecase": (lambda p, v: p.lower() == v.lower(), False),
    "stringnotequalsignorecase": (lambda p, v: p.lower() == v.lower(), True),
    "stringlike": (lambda p, v: glob_match(p, v), False),
    "stringnotlike": (lambda p, v: glob_match(p, v), True),
    "arnequals": (arn_match, False),
    "arnlike": (arn_match, False),
    "arnnotequals": (arn_match, True),
    "arnnotlike": (arn_match, True),
}
_SUPPORTED = {*_STRING, "ipaddress", "notipaddress", "bool", "null"}


def _ip_match(policy_value: str, request_value: str) -> Tri:
    """YES when every address in the request range is inside the policy range, NO when none is, else MAYBE."""
    try:
        want = ipaddress.ip_network(policy_value.strip(), strict=False)
        have = ipaddress.ip_network(request_value.strip(), strict=False)
    except ValueError:
        return Tri.MAYBE
    if want.version != have.version:
        return Tri.NO
    if have.subnet_of(want):  # type: ignore[arg-type]
        return Tri.YES
    return Tri.MAYBE if want.overlaps(have) else Tri.NO


def _match_one(operator: str, policy_value: str, request_value: str) -> Tri:
    if operator in ("ipaddress", "notipaddress"):
        return _ip_match(policy_value, request_value)
    if operator == "bool":
        return Tri.YES if policy_value.lower() == request_value.lower() else Tri.NO
    test, _negated = _STRING[operator]
    return Tri.YES if test(policy_value, request_value) else Tri.NO


def _evaluate_key(
    operator: str, if_exists: bool, key: str, raw_values: Any, ctx: RequestContext, unresolved: list[str]
) -> Tri:
    negated = operator == "notipaddress" or (operator in _STRING and _STRING[operator][1])
    found = ctx.lookup(key)
    if operator == "null":
        want_absent = str(raw_values[0] if isinstance(raw_values, list) else raw_values).lower() == "true"
        if found.state == "unknown":
            unresolved.append(key)
            return Tri.MAYBE
        return Tri.YES if (found.state == "absent") == want_absent else Tri.NO
    if found.state == "unknown":
        unresolved.append(key)
        return Tri.MAYBE
    if found.state == "absent":
        return Tri.YES if (negated or if_exists) else Tri.NO
    if len(found.values) != 1:  # multi-valued keys need ForAnyValue or ForAllValues, which are not supported
        unresolved.append(key)
        return Tri.MAYBE

    policy_values = raw_values if isinstance(raw_values, list) else [raw_values]
    matches = []
    for item in policy_values:
        text, state = substitute(str(item), ctx)
        if text is None:
            matches.append(state)  # NO: an absent variable matches nothing; MAYBE: unresolved variable
            if state is Tri.MAYBE:
                unresolved.append(key)
        else:
            matches.append(_match_one(operator, text, found.values[0]))
    positive = tri_any(matches)
    return ~positive if negated else positive


def evaluate_condition(block: Mapping[str, Any] | None, ctx: RequestContext) -> tuple[Tri, list[str]]:
    """Evaluate a statement's `Condition` block. Gives the result and the unresolved keys."""
    if not block:
        return Tri.YES, []
    unresolved: list[str] = []
    results: list[Tri] = []
    for raw_operator, keys in block.items():
        name = str(raw_operator)
        if ":" in name:  # ForAnyValue: and ForAllValues: set operators
            unresolved.append(f"operator {name}")
            results.append(Tri.MAYBE)
            continue
        if_exists = name.lower().endswith("ifexists")
        base = name.lower().removesuffix("ifexists")
        if base not in _SUPPORTED or not isinstance(keys, Mapping):
            unresolved.append(f"operator {name}")
            results.append(Tri.MAYBE)
            continue
        for key, raw_values in keys.items():
            results.append(_evaluate_key(base, if_exists, str(key), raw_values, ctx, unresolved))
    return tri_all(results), sorted(set(unresolved))
