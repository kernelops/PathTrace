"""Fake Evaluator: a small table decides, so S4 and S7 can be tested before the real evaluator (S3) exists."""

from collections.abc import Iterable, Mapping
from fnmatch import fnmatchcase
from typing import Any

from pathtrace.schemas import Decision

Triple = tuple[str, str, str]  # (principal, action, resource); each part may use * wildcards


def _hit(table: Iterable[Triple], principal: str, action: str, resource: str) -> bool:
    return any(
        fnmatchcase(principal, p) and fnmatchcase(action.lower(), a.lower()) and fnmatchcase(resource, r)
        for p, a, r in table
    )


class FakeEvaluator:
    """Allows exactly the triples in `allowed`. Anything not listed is an implicit deny.

    `denied` wins over everything (explicit deny); `conditional` wins over `allowed`.
    """

    def __init__(
        self,
        allowed: Iterable[Triple] = (),
        denied: Iterable[Triple] = (),
        conditional: Iterable[Triple] = (),
    ) -> None:
        self.allowed = list(allowed)
        self.denied = list(denied)
        self.conditional = list(conditional)

    def decide(
        self,
        principal: str,
        action: str,
        resource: str,
        ctx: Mapping[str, Any] | None = None,
    ) -> Decision:
        if _hit(self.denied, principal, action, resource):
            return Decision.EXPLICIT_DENY
        if _hit(self.conditional, principal, action, resource):
            return Decision.CONDITIONAL
        if _hit(self.allowed, principal, action, resource):
            return Decision.ALLOW
        return Decision.IMPLICIT_DENY
