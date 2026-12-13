"""Run probes through `iam:SimulatePrincipalPolicy` (task N4.5, Nishant only: it calls AWS).

The runner takes a boto3 IAM client, so tests use a stand-in and this file needs no AWS at import time.
Probes carry the placeholder account id from the sanitised snapshot; `run_probes` swaps in the real one
for the call and never writes it back, so the results file holds only probe ids and decisions.

Simulator limits worth knowing (they explain some disagreements; see `crosscheck.classify`):

* it cannot represent "this key is known to be absent", so context keys set to None are left out;
* it applies a resource policy only when one is passed, and for a role principal that needs a user caller,
  so probes for roles leave the resource policy out;
* it does not apply KMS key policies or role trust policies the way the real services do.
"""

import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from pathtrace.iam_eval.crosscheck import SimulatorResult
from pathtrace.iam_eval.probes import Probe

PLACEHOLDER_ACCOUNT = "111122223333"


class SimulatorClient(Protocol):
    def simulate_principal_policy(self, **kwargs: Any) -> dict[str, Any]: ...


def context_entries(context: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Request context as `ContextEntries`. Keys that are None (known absent) are left out."""
    entries = []
    for key, value in context.items():
        if value is None:
            continue
        if isinstance(value, bool):
            entry = {"ContextKeyType": "boolean", "ContextKeyValues": ["true" if value else "false"]}
        elif key.lower().endswith("sourceip"):
            entry = {"ContextKeyType": "ip", "ContextKeyValues": [str(value)]}
        elif isinstance(value, (list, tuple)):
            entry = {"ContextKeyType": "stringList", "ContextKeyValues": [str(v) for v in value]}
        else:
            entry = {"ContextKeyType": "string", "ContextKeyValues": [str(value)]}
        entries.append({"ContextKeyName": key, **entry})
    return entries


def _swap(text: str, real_account: str) -> str:
    return text.replace(PLACEHOLDER_ACCOUNT, real_account)


def simulate_probe(
    client: SimulatorClient, probe: Probe, context: Mapping[str, Any], real_account: str
) -> SimulatorResult:
    request: dict[str, Any] = {
        "PolicySourceArn": _swap(probe.principal, real_account),
        "ActionNames": [probe.action],
        "ResourceArns": [_swap(probe.resource, real_account)],
        "ContextEntries": context_entries(context),
    }
    if probe.resource_policy is not None:
        request["ResourcePolicy"] = _swap(json.dumps(probe.resource_policy), real_account)
    try:
        response = client.simulate_principal_policy(**request)
        result = response["EvaluationResults"][0]
    except Exception as exc:  # noqa: BLE001 - any failure is recorded against the probe, not raised
        # Error text can contain the real account id; keep only the error type.
        return SimulatorResult(probe.id, "", error=type(exc).__name__)
    return SimulatorResult(
        probe.id,
        result["EvalDecision"],
        missing_context=tuple(result.get("MissingContextValues") or ()),
    )


def run_probes(
    client: SimulatorClient,
    probes: Iterable[Probe],
    context: Mapping[str, Any],
    real_account: str,
) -> list[SimulatorResult]:
    return [simulate_probe(client, p, context, real_account) for p in probes]
