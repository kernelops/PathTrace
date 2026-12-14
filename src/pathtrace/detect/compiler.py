"""Compile the rule files into what the AWS side needs (phase S5, task S5.1; handoff H7).

The output, `infra/response/detections.json`, is the one file Nishant's response plane reads:

    {"version": 1,
     "rules": {"PT-D03": {"title": ..., "severity": "high", "attack": {...}, "state": "ENABLED",
                          "pattern": {...EventBridge pattern...}, "predicate": "sg_world_admin_port",
                          "needs": [], "runs_in": ["aws", "offline"],
                          "response": {"action": ..., "mode": ...}}}}

* the SAM template builds one `AWS::Events::Rule` per rule with `runs_in` containing `aws`, using `pattern`
  and `state` (a rule in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` receives read-only events);
* the ingest Lambda reads `predicate`, `needs`, `severity`, `attack` and `response` through `runtime.py`;
* `scripts/check_patterns.sh` runs `aws events test-event-pattern` with each `pattern` against the sample
  events in `data/fixtures/detections/`.

The file is generated, never edited by hand. `pathtrace rules compile --check` fails when it is out of date,
and a test runs that check.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pathtrace.detect.rules import Rule

VERSION = 1


def compile_rule(rule: Rule) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "title": rule.title,
        "severity": rule.severity.value,
        "attack": {
            "tactic": rule.attack.tactic,
            "technique": rule.attack.technique,
            "also": rule.attack.also,
        },
        "runs_in": list(rule.runs_in),
        "predicate": rule.predicate,
        "needs": list(rule.needs),
        "response": {"action": rule.response.action, "mode": rule.response.mode},
    }
    if rule.eventbridge is not None:
        entry["state"] = rule.state
        entry["pattern"] = rule.eventbridge
    if rule.window is not None:
        entry["window"] = rule.window.model_dump(exclude_none=True)
    return entry


def compile_rules(rules: Sequence[Rule]) -> dict[str, Any]:
    return {"version": VERSION, "rules": {r.id: compile_rule(r) for r in sorted(rules, key=lambda r: r.id)}}


def render(rules: Sequence[Rule]) -> str:
    """The compiled file as text, in a form that is stable from run to run."""
    return json.dumps(compile_rules(rules), indent=2, sort_keys=False) + "\n"


def write(rules: Sequence[Rule], path: str | Path) -> None:
    Path(path).write_text(render(rules), encoding="utf-8", newline="\n")


def is_current(rules: Sequence[Rule], path: str | Path) -> bool:
    target = Path(path)
    return target.is_file() and target.read_text(encoding="utf-8") == render(rules)
