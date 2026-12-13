"""Fake AwsChecks: configurable answers for the verifier's V5 and V6, so S7 can run before N7 exists."""

from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.schemas import Decision, PolicyIssue, PolicyKind


class FakeAwsChecks:
    def __init__(
        self,
        issues: Sequence[PolicyIssue] = (),
        simulate_result: Decision = Decision.IMPLICIT_DENY,
        path_found: bool = False,
    ) -> None:
        self.issues = list(issues)
        self.simulate_result = simulate_result
        self.path_found = path_found
        self.calls: list[str] = []

    def validate_policy(self, doc: Mapping[str, Any], kind: PolicyKind) -> list[PolicyIssue]:
        self.calls.append("validate_policy")
        return list(self.issues)

    def simulate(self, policies: Sequence[Mapping[str, Any]], action: str, resource: str) -> Decision:
        self.calls.append("simulate")
        return self.simulate_result

    def reachability(self, source: str, destination: str, port: int) -> bool:
        self.calls.append("reachability")
        return self.path_found
