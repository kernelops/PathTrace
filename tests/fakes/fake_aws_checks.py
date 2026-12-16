"""Fake AwsChecks: configurable answers for the verifier's V5 and V6, so S7 can run before N7 exists."""

from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.schemas import Decision, PolicyIssue, PolicyKind


class FakeAwsChecks:
    def __init__(
        self,
        issues: Sequence[PolicyIssue] = (),
        simulate_result: Decision = Decision.IMPLICIT_DENY,
        no_new_access: bool = True,
        access_not_granted: bool = True,
    ) -> None:
        self.issues = list(issues)
        self.simulate_result = simulate_result
        self.no_new_access = no_new_access
        self.access_not_granted = access_not_granted
        self.calls: list[str] = []
        self.asked: list[
            tuple[tuple[str, ...], tuple[str, ...]]
        ] = []  # (actions, resources) per access check

    def validate_policy(self, doc: Mapping[str, Any], kind: PolicyKind) -> list[PolicyIssue]:
        self.calls.append("validate_policy")
        return list(self.issues)

    def simulate(self, policies: Sequence[Mapping[str, Any]], action: str, resource: str) -> Decision:
        self.calls.append("simulate")
        return self.simulate_result

    def check_no_new_access(self, old: Mapping[str, Any], new: Mapping[str, Any], kind: PolicyKind) -> bool:
        self.calls.append("check_no_new_access")
        return self.no_new_access

    def check_access_not_granted(
        self, doc: Mapping[str, Any], actions: Sequence[str], kind: PolicyKind, resources: Sequence[str] = ()
    ) -> bool:
        self.calls.append("check_access_not_granted")
        self.asked.append((tuple(actions), tuple(resources)))
        return self.access_not_granted
