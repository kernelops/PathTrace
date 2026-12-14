"""A local matcher for EventBridge event patterns (phase S5, task S5.1).

It lets rules be tested without AWS, and it is the reference that Nishant's `scripts/check_patterns.sh`
(`aws events test-event-pattern`) must agree with. It implements the matching described in the EventBridge
User Guide, "Comparison operators for use in event patterns":

* a key with a nested object descends into the event; a key with a list of conditions is a leaf, and the event
  value matches when any listed condition matches (an event value that is a list matches when any element
  does);
* conditions: an exact value (string, number, boolean, null), `prefix`, `suffix`, `equals-ignore-case`
  (alone, or inside `prefix` and `suffix`), `anything-but` (a value, a list, or `prefix`, `suffix`,
  `wildcard`, `equals-ignore-case`), `numeric`, `cidr`, `wildcard` and `exists`;
* `$or` takes a list of alternative sub-patterns at any level.

Not implemented, because the rules do not use them: `$or` combination counts above 1000 are rejected up front
(AWS rejects them too), and matching an array of objects is done per element, which agrees with AWS whenever a
pattern puts a single key under an array. Keep patterns that way.

`validate_pattern` raises `ValueError` for anything outside this list, so a typo cannot compile into a rule
that silently matches nothing.
"""

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

MAX_OR_COMBINATIONS = 1000
_MISSING = object()
_SCALARS = (str, int, float, bool, type(None))


# ---------- matching ----------


def matches(pattern: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    """True when the event matches the pattern."""
    return _object(pattern, event)


def _object(pattern: Mapping[str, Any], value: Any) -> bool:
    if isinstance(value, list):  # an array of objects: any element may match
        return any(_object(pattern, item) for item in value)
    if not isinstance(value, Mapping):
        return False
    for key, sub in pattern.items():
        if key == "$or":
            if not any(_object(branch, value) for branch in sub):
                return False
        elif isinstance(sub, Mapping):
            if key not in value or not _object(sub, value[key]):
                return False
        elif not _leaf(sub, value.get(key, _MISSING)):
            return False
    return True


def _leaf(conditions: list[Any], actual: Any) -> bool:
    for condition in conditions:
        if isinstance(condition, Mapping) and set(condition) == {"exists"}:
            if bool(condition["exists"]) == (actual is not _MISSING):
                return True
    if actual is _MISSING:
        return False
    values = actual if isinstance(actual, list) else [actual]
    return any(_condition(c, v) for c in conditions for v in values)


def _same(expected: Any, value: Any) -> bool:
    """JSON equality: `true` is not 1, and 1 equals 1.0."""
    if isinstance(expected, bool) or isinstance(value, bool):
        return isinstance(expected, bool) and isinstance(value, bool) and expected == value
    if isinstance(expected, (int, float)) and isinstance(value, (int, float)):
        return float(expected) == float(value)
    return expected == value


def _condition(condition: Any, value: Any) -> bool:
    if not isinstance(condition, Mapping):
        return _same(condition, value)
    (operator, operand), *_ = condition.items()
    if operator == "exists":
        return False  # handled in _leaf
    if operator == "prefix":
        return isinstance(value, str) and _affix(operand, value, str.startswith)
    if operator == "suffix":
        return isinstance(value, str) and _affix(operand, value, str.endswith)
    if operator == "equals-ignore-case":
        return isinstance(value, str) and value.lower() == operand.lower()
    if operator == "wildcard":
        return isinstance(value, str) and _wildcard(operand).match(value) is not None
    if operator == "numeric":
        return _numeric(operand, value)
    if operator == "cidr":
        return _cidr(operand, value)
    if operator == "anything-but":
        return _anything_but(operand, value)
    raise ValueError(f"unknown operator {operator!r}")  # pragma: no cover - validate_pattern rejects it first


def _affix(operand: Any, value: str, test: Any) -> bool:
    if isinstance(operand, Mapping):  # {"equals-ignore-case": "abc"}
        return bool(test(value.lower(), operand["equals-ignore-case"].lower()))
    return bool(test(value, operand))


def _wildcard(pattern: str) -> re.Pattern[str]:
    """`*` matches any run of characters; `\\*` and `\\\\` are a literal star and backslash."""
    out, i = [], 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if char == "*" else re.escape(char))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.DOTALL)


_NUMERIC_OPS = {
    "=": lambda a, b: a == b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
}


def _numeric(operand: list[Any], value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return all(
        _NUMERIC_OPS[operand[i]](float(value), float(operand[i + 1])) for i in range(0, len(operand), 2)
    )


def _cidr(network: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False  # a service name such as "ec2.amazonaws.com" is not an address
    net = ipaddress.ip_network(network, strict=False)
    return address.version == net.version and address in net


def _anything_but(operand: Any, value: Any) -> bool:
    if isinstance(operand, Mapping):
        (kind, inner), *_ = operand.items()
        if not isinstance(value, str):
            return False
        options = inner if isinstance(inner, list) else [inner]
        if kind == "prefix":
            return not any(value.startswith(o) for o in options)
        if kind == "suffix":
            return not any(value.endswith(o) for o in options)
        if kind == "wildcard":
            return not any(_wildcard(o).match(value) for o in options)
        if kind == "equals-ignore-case":
            return not any(value.lower() == o.lower() for o in options)
        raise ValueError(f"unknown anything-but operator {kind!r}")  # pragma: no cover
    excluded = operand if isinstance(operand, list) else [operand]
    return not any(_same(e, value) for e in excluded)


# ---------- validation ----------

_STRING_OPS = {
    "prefix",
    "suffix",
    "equals-ignore-case",
    "wildcard",
    "cidr",
    "numeric",
    "anything-but",
    "exists",
}


def validate_pattern(pattern: Any, path: str = "pattern") -> int:
    """Check a pattern. Returns its number of `$or` combinations. Raises `ValueError` when it is malformed."""
    if not isinstance(pattern, Mapping) or not pattern:
        raise ValueError(f"{path}: must be a non-empty object")
    combinations = 1
    for key, sub in pattern.items():
        where = f"{path}.{key}"
        if key == "$or":
            if not isinstance(sub, list) or not sub:
                raise ValueError(f"{where}: must be a non-empty list of patterns")
            combinations *= sum(validate_pattern(branch, f"{where}[{n}]") for n, branch in enumerate(sub))
        elif isinstance(sub, Mapping):
            combinations *= validate_pattern(sub, where)
        elif isinstance(sub, list) and sub:
            for condition in sub:
                _validate_condition(condition, where)
        else:
            raise ValueError(f"{where}: must be an object or a non-empty list of conditions")
    if combinations > MAX_OR_COMBINATIONS:
        raise ValueError(f"{path}: {combinations} $or combinations; EventBridge allows {MAX_OR_COMBINATIONS}")
    return combinations


def _validate_condition(condition: Any, where: str) -> None:
    if isinstance(condition, _SCALARS):
        return
    if not isinstance(condition, Mapping) or len(condition) != 1:
        raise ValueError(f"{where}: a condition is a value or an object with one operator, got {condition!r}")
    (operator, operand), *_ = condition.items()
    if operator not in _STRING_OPS:
        raise ValueError(f"{where}: unknown operator {operator!r}")
    if operator == "exists":
        if not isinstance(operand, bool):
            raise ValueError(f"{where}: exists takes true or false")
    elif operator in ("prefix", "suffix"):
        ok = isinstance(operand, str) or (
            isinstance(operand, Mapping)
            and set(operand) == {"equals-ignore-case"}
            and isinstance(operand["equals-ignore-case"], str)
        )
        if not ok:
            raise ValueError(f"{where}: {operator} takes a string or {{'equals-ignore-case': string}}")
    elif operator in ("equals-ignore-case", "wildcard", "cidr"):
        if not isinstance(operand, str):
            raise ValueError(f"{where}: {operator} takes a string")
        if operator == "cidr":
            ipaddress.ip_network(operand, strict=False)  # ValueError on a bad network
        if operator == "wildcard" and "**" in operand:
            raise ValueError(f"{where}: consecutive wildcard characters are not supported")
    elif operator == "numeric":
        _validate_numeric(operand, where)
    elif operator == "anything-but":
        _validate_anything_but(operand, where)


def _validate_numeric(operand: Any, where: str) -> None:
    ok = isinstance(operand, list) and len(operand) in (2, 4) and len(operand) % 2 == 0
    if ok:
        for i in range(0, len(operand), 2):
            ok = (
                ok
                and operand[i] in _NUMERIC_OPS
                and isinstance(operand[i + 1], (int, float))
                and not isinstance(operand[i + 1], bool)
            )
    if not ok:
        raise ValueError(f"{where}: numeric takes [op, number] or [op, number, op, number]")


def _validate_anything_but(operand: Any, where: str) -> None:
    if isinstance(operand, Mapping):
        if len(operand) != 1 or next(iter(operand)) not in (
            "prefix",
            "suffix",
            "wildcard",
            "equals-ignore-case",
        ):
            raise ValueError(
                f"{where}: anything-but takes a value, a list, "
                "or one of prefix, suffix, wildcard, equals-ignore-case"
            )
        (inner,) = operand.values()
        items = inner if isinstance(inner, list) else [inner]
        if not items or not all(isinstance(i, str) for i in items):
            raise ValueError(f"{where}: anything-but operand must be strings")
        return
    items = operand if isinstance(operand, list) else [operand]
    if not items or not all(isinstance(i, (str, int, float)) and not isinstance(i, bool) for i in items):
        raise ValueError(f"{where}: anything-but takes strings or numbers")
