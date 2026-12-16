"""The Decide step: act now, ask a person, or only record (phase N6; docs/build.md Phase 6, step 4).

Lambda-safe: standard library only.

A pure function. The Lambda that calls it looks up the facts (is the target valid, is the resource in its
cooldown) and passes them in, so every branch can be tested without AWS.

Order of the questions, first "no" wins:

1. the rule's mode is `notify`, or its action has no remediation: record;
2. the event names no safe target for the action: record, with the reason;
3. the resource was changed within the cooldown: record;
4. mode `human`: ask a person;
5. mode `auto`: act when the alert's severity (after correlation) reaches the configured minimum, else record.
"""

from dataclasses import dataclass
from typing import Literal

from pathtrace.respond.actions import ACTIONS, MANUAL
from pathtrace.respond.config import SEVERITIES

Route = Literal["remediate", "approve", "record"]


@dataclass(frozen=True)
class Decision:
    route: Route
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"route": self.route, "reason": self.reason}


def decide(
    *,
    mode: str,
    action: str,
    severity: str,
    auto_min: str,
    target_error: str | None,
    in_cooldown: bool,
) -> Decision:
    if mode == "notify":
        return Decision("record", "the rule only raises an alert")
    if action not in ACTIONS:
        why = MANUAL.get(action, "no remediation exists for this action")
        return Decision("record", f"{action}: {why}")
    if target_error is not None:
        return Decision("record", target_error)
    if in_cooldown:
        return Decision("record", "cooldown: this resource was changed a moment ago")
    if mode == "human":
        return Decision("approve", "the rule asks for a person's approval")
    if mode == "auto":
        if SEVERITIES.index(severity) >= SEVERITIES.index(auto_min):
            return Decision("remediate", f"automatic, severity {severity}")
        return Decision("record", f"severity {severity} is below the automatic minimum {auto_min}")
    return Decision("record", f"unknown mode {mode!r}")
