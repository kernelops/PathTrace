"""AWS's own engines as the verifier's second opinion (phase N7; verifier checks V5 and V6).

The deterministic verifier (S7) decides whether a patch is safe using the graph. These checks add an
independent opinion from AWS itself:

* **V5** - IAM Access Analyzer policy validation: is any policy document the patch wrote well-formed
  and free of risky patterns (no ERROR or SECURITY_WARNING)?
* **V6** - does AWS agree the fix removed access? IAM Access Analyzer `CheckNoNewAccess` and
  `CheckAccessNotGranted`, and the IAM policy simulator (`SimulateCustomPolicy`).

Only this module and `patch/executor.py` talk to AWS for remediation. All four calls are read-only
and are on the Free plan's allow-list (unlike the rest of Access Analyzer). Reachability Analyzer is
not on the Free plan, so network-only fixes get no AWS second opinion and the verifier records that.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.schemas import Decision, PolicyIssue, PolicyKind

_POLICY_TYPE = {"identity": "IDENTITY_POLICY", "resource": "RESOURCE_POLICY"}
_DECISION = {
    "allowed": Decision.ALLOW,
    "explicitDeny": Decision.EXPLICIT_DENY,
    "implicitDeny": Decision.IMPLICIT_DENY,
}


class AwsChecks:
    """Implements the AwsChecks interface with live boto3 clients. Build it from a session that can
    reach Access Analyzer and IAM (the `pt-reader` role has exactly these read-only permissions)."""

    def __init__(self, session: Any, region: str) -> None:
        self._aa = session.client("accessanalyzer", region_name=region)
        self._iam = session.client("iam", region_name=region)

    # -- V5 ---------------------------------------------------------------------
    def validate_policy(self, doc: Mapping[str, Any], kind: PolicyKind) -> list[PolicyIssue]:
        issues: list[PolicyIssue] = []
        paginator = self._aa.get_paginator("validate_policy")
        pages = paginator.paginate(policyDocument=json.dumps(doc), policyType=_POLICY_TYPE[kind])
        for page in pages:
            for finding in page.get("findings", []):
                issues.append(
                    PolicyIssue(
                        finding_type=finding.get("findingType", "WARNING"),
                        code=finding.get("issueCode", "UNKNOWN"),
                        message=(finding.get("findingDetails") or finding.get("issueCode") or "")[:500],
                    )
                )
        return issues

    # -- V6 ---------------------------------------------------------------------
    def simulate(self, policies: Sequence[Mapping[str, Any]], action: str, resource: str) -> Decision:
        result = self._iam.simulate_custom_policy(
            PolicyInputList=[json.dumps(p) for p in policies],
            ActionNames=[action],
            ResourceArns=[resource] if resource and resource != "*" else ["*"],
        )
        evaluations = result.get("EvaluationResults", [])
        if not evaluations:
            return Decision.IMPLICIT_DENY
        return _DECISION.get(evaluations[0].get("EvalDecision", "implicitDeny"), Decision.IMPLICIT_DENY)

    def check_no_new_access(self, old: Mapping[str, Any], new: Mapping[str, Any], kind: PolicyKind) -> bool:
        result = self._aa.check_no_new_access(
            newPolicyDocument=json.dumps(new),
            existingPolicyDocument=json.dumps(old),
            policyType=_POLICY_TYPE[kind],
        )
        return result.get("result") == "PASS"

    def check_access_not_granted(
        self,
        doc: Mapping[str, Any],
        actions: Sequence[str],
        kind: PolicyKind,
        resources: Sequence[str] = (),
    ) -> bool:
        access: dict[str, Any] = {"actions": list(actions)}
        if resources:
            access["resources"] = list(resources)
        result = self._aa.check_access_not_granted(
            policyDocument=json.dumps(doc),
            access=[access],
            policyType=_POLICY_TYPE[kind],
        )
        return result.get("result") == "PASS"
