"""A thin wrapper around the IAM evaluator for the graph builder.

The builder asks hundreds of small questions ("may this role read that bucket?"). `Judge` caches the answers,
works with the real `IamEvaluator` or any object that satisfies the `Evaluator` interface, and keeps the
reasons so every edge can say why it exists.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pathtrace.schemas import Decision

EXTERNAL_ARN = "arn:aws:iam::999999999999:user/pathtrace-external-attacker"
# A request from the internet does not come through a VPC endpoint.
ANONYMOUS_CONTEXT: Mapping[str, Any] = {"aws:SourceVpce": None, "aws:SourceVpc": None}


@dataclass(frozen=True)
class Answer:
    decision: Decision
    reasons: tuple[str, ...] = field(default=(), compare=False)

    @property
    def yes(self) -> bool:
        return self.decision is Decision.ALLOW

    @property
    def maybe(self) -> bool:
        return self.decision is Decision.CONDITIONAL

    @property
    def possible(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.CONDITIONAL)


NO = Answer(Decision.IMPLICIT_DENY)


def combine(*answers: Answer) -> Answer:
    """All of these must hold. Any NO is a NO, otherwise any CONDITIONAL makes it CONDITIONAL."""
    if any(not a.possible for a in answers):
        return next(a for a in answers if not a.possible)
    reasons = tuple(r for a in answers for r in a.reasons)
    if any(a.maybe for a in answers):
        return Answer(Decision.CONDITIONAL, reasons)
    return Answer(Decision.ALLOW, reasons)


def best(*answers: Answer) -> Answer:
    """Any one of these is enough. ALLOW beats CONDITIONAL beats NO."""
    for wanted in (Decision.ALLOW, Decision.CONDITIONAL):
        for answer in answers:
            if answer.decision is wanted:
                return answer
    return answers[0] if answers else NO


class Judge:
    def __init__(self, evaluator: Any) -> None:
        self.evaluator = evaluator
        self._cache: dict[tuple[Any, ...], Answer] = {}

    @property
    def model(self) -> Any:
        """The evaluator's account model, when it has one (the real evaluator does, fakes do not)."""
        return getattr(self.evaluator, "model", None)

    def ask(
        self,
        principal: str,
        action: str,
        resource: str,
        ctx: Mapping[str, Any] | None = None,
        *,
        grant_identity: bool = False,
        identity_only: bool = False,
    ) -> Answer:
        """`identity_only=True` ignores resource policies: use it for a resource that does not exist yet."""
        key = (
            principal,
            action,
            resource,
            tuple(sorted((ctx or {}).items(), key=lambda kv: kv[0])),
            grant_identity,
            identity_only,
        )
        if key in self._cache:
            return self._cache[key]
        explain = getattr(self.evaluator, "explain", None)
        if explain is not None:
            verdict = explain(
                principal,
                action,
                resource,
                ctx,
                grant_identity=grant_identity,
                use_resource_policy=not identity_only,
            )
            answer = Answer(verdict.decision, tuple(verdict.reasons[:4]))
        elif grant_identity:
            answer = NO  # a plain Evaluator cannot answer "what if this principal were an admin"
        else:
            answer = Answer(self.evaluator.decide(principal, action, resource, ctx))
        self._cache[key] = answer
        return answer

    def is_full_admin(self, principal: str) -> bool:
        """The principal's own identity policies allow every action on every resource."""
        model = self.model
        caller = model.caller(principal) if model is not None else None
        if caller is None:
            return False
        return any(
            st.effect == "Allow" and ({"*", "*:*"} & set(st.actions)) and "*" in st.resources
            for st in caller.identity
        )
