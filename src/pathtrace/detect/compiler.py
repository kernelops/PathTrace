"""Compile the rule files into what the AWS side needs (phase S5, task S5.1; handoff H7).

The output, `infra/response/detections.json`, is the one file Nishant's response plane reads:

    {"version": 2, "global_region": "us-east-1",
     "rules": {"PT-D03": {"title": ..., "severity": "high", "attack": {...}, "delivery": "regional",
                          "state": "ENABLED", "pattern": {...EventBridge pattern...},
                          "predicate": "sg_world_admin_port", "needs": [], "runs_in": ["aws", "offline"],
                          "response": {"action": ..., "mode": ...}},
               "PT-D05": {..., "delivery": "global",
                          "poll": {"lookups": [{"AttributeKey": "EventName", "AttributeValue": "..."}]},
                          ...}}}

* the SAM template builds one `AWS::Events::Rule` per rule that has a `pattern`, using `pattern` and `state`
  (a rule in state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` receives read-only events);
* a rule with `delivery` `global` has **no** `pattern` and no `state`: its events are IAM, global STS and
  console sign-in calls, which AWS records in `global_region` where this account cannot run EventBridge. Those
  reach the ingest Lambda from a poller that reads CloudTrail `LookupEvents` (`detect/poll.py`). `both` keeps
  the pattern and adds `poll`, for a rule that watches calls of every service;
* `poll.lookups` says which `LookupEvents` queries cover the rule, as `EventName` or `EventSource` values
  taken from its pattern. An empty list means the rule needs every event, so the poller reads without a
  filter;
* the ingest Lambda reads `predicate`, `needs`, `severity`, `attack` and `response` through `runtime.py`;
* `scripts/check_patterns.sh` runs `aws events test-event-pattern` with each `pattern` against the sample
  events in `data/fixtures/detections/`. Polled rules have no pattern to check there.

The file is generated, never edited by hand. `pathtrace rules compile --check` fails when it is out of date,
and a test runs that check.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pathtrace.detect.rules import Rule
from pathtrace.schemas.event import GLOBAL_EVENT_REGION

VERSION = 2


def lookups_for(pattern: dict[str, Any] | None) -> list[dict[str, str]]:
    """The `LookupEvents` queries that cover a pattern: its event names, else its event sources, else none.

    LookupEvents takes one attribute per call, so a rule with three event names gives three queries. A pattern
    that cannot be reduced to plain names or sources (an `$or`, a prefix, a rule about every call) gives an
    empty list, which the poller reads as "no filter".
    """
    detail = (pattern or {}).get("detail")
    if not isinstance(detail, dict) or "$or" in (pattern or {}):
        return []
    for key, attribute in (("eventName", "EventName"), ("eventSource", "EventSource")):
        values = detail.get(key)
        if isinstance(values, list) and values and all(isinstance(v, str) for v in values):
            return [{"AttributeKey": attribute, "AttributeValue": v} for v in values]
    return []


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
        "delivery": rule.delivery,
        "predicate": rule.predicate,
        "needs": list(rule.needs),
        "response": {"action": rule.response.action, "mode": rule.response.mode},
    }
    if rule.event_bridge_rule:
        entry["state"] = rule.state
        entry["pattern"] = rule.eventbridge
    if rule.polled:
        entry["poll"] = {"lookups": lookups_for(rule.eventbridge)}
    if rule.window is not None:
        entry["window"] = rule.window.model_dump(exclude_none=True)
    return entry


def compile_rules(rules: Sequence[Rule]) -> dict[str, Any]:
    return {
        "version": VERSION,
        "global_region": GLOBAL_EVENT_REGION,
        "rules": {r.id: compile_rule(r) for r in sorted(rules, key=lambda r: r.id)},
    }


def render(rules: Sequence[Rule]) -> str:
    """The compiled file as text, in a form that is stable from run to run."""
    return json.dumps(compile_rules(rules), indent=2, sort_keys=False) + "\n"


def write(rules: Sequence[Rule], path: str | Path) -> None:
    Path(path).write_text(render(rules), encoding="utf-8", newline="\n")


def is_current(rules: Sequence[Rule], path: str | Path) -> bool:
    target = Path(path)
    return target.is_file() and target.read_text(encoding="utf-8") == render(rules)
