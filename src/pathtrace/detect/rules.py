"""Detection rule files: the model and the loader (phase S5, task S5.1).

A rule is one YAML file in `rules/detections/`, written once and run in two places:

* in AWS, as an EventBridge pattern (a coarse pre-filter) followed by a Lambda that runs the predicate;
* offline, as the same predicate over saved events and Athena results.

```yaml
id: PT-D03
title: Security group opened to the world on an admin port
attack: {tactic: defense-impairment, technique: T1686.001}
severity: high
runs_in: [aws, offline]
eventbridge:                      # the pre-filter compiled into the AWS rule
  detail-type: [AWS API Call via CloudTrail]
  detail: {eventSource: [ec2.amazonaws.com], eventName: [AuthorizeSecurityGroupIngress]}
predicate: pathtrace.detect.predicates.sg_world_admin_port   # the exact logic
response: {action: revoke_sg_rule, mode: auto}
```

A rule also says how its events reach it, with `delivery: regional | global | both` (default `regional`). IAM,
global STS and console sign-in calls are recorded in us-east-1, where this account cannot run EventBridge, so
those rules are fed by polling CloudTrail LookupEvents instead (`detect/poll.py`). The `eventbridge` pattern
stays in the file for every rule: the offline engine and the local matcher use it as the pre-filter either
way.

The loader refuses a file that could fail quietly: a malformed pattern, an unknown predicate, an ATT&CK id
in the wrong form, or an AWS rule with no pattern. The predicate is resolved by *name inside the predicates
module only*, never by importing a path from a data file.
"""

import re
from pathlib import Path
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pathtrace.detect import predicates
from pathtrace.detect.patterns import validate_pattern
from pathtrace.schemas import Severity

PREDICATE_PREFIX = "pathtrace.detect.predicates."
ID_PATTERN = r"^PT-D\d{2}$"
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
# ATT&CK tactic names. `defense-impairment` is the tactic that replaced the cloud parts of defense-evasion.
TACTICS = frozenset(
    {
        "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
        "privilege-escalation", "stealth", "defense-impairment", "defense-evasion", "credential-access",
        "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
    }
)  # fmt: skip
STATE_ALL = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
# How the events a rule needs reach it (docs/aws-account-notes.md). IAM, global STS and console sign-in
# calls are recorded in us-east-1, where this account may not run EventBridge:
#   regional  EventBridge in the account's own region
#   global    only by polling CloudTrail LookupEvents in us-east-1 (`detect/poll.py`)
#   both      either of the two, because the rule watches calls of every service
Delivery = Literal["regional", "global", "both"]


class Attack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tactic: str
    technique: str
    also: list[str] = Field(
        default_factory=list
    )  # other techniques the rule covers; `technique` goes on the alert
    note: str | None = None

    @field_validator("tactic")
    @classmethod
    def _tactic(cls, value: str) -> str:
        if value not in TACTICS:
            raise ValueError(f"unknown ATT&CK tactic {value!r}")
        return value

    @field_validator("technique")
    @classmethod
    def _technique(cls, value: str) -> str:
        if not TECHNIQUE.match(value):
            raise ValueError(f"{value!r} is not an ATT&CK technique id such as T1562.008")
        return value

    @field_validator("also")
    @classmethod
    def _also(cls, values: list[str]) -> list[str]:
        for value in values:
            if not TECHNIQUE.match(value):
                raise ValueError(f"{value!r} is not an ATT&CK technique id")
        return values


class Response(BaseModel):
    """What the response plane does. `auto` acts at once, `human` waits for approval, `notify` only tells."""

    model_config = ConfigDict(extra="forbid")

    action: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    mode: Literal["auto", "human", "notify"]


class Window(BaseModel):
    """Count matching events per principal in a sliding window. Used by rules that are about volume."""

    model_config = ConfigDict(extra="forbid")

    seconds: int = Field(gt=0)
    threshold: int = Field(gt=1)
    # Do not count principals in this context set, for example the principals that normally read the data.
    unless_in: Literal["baseline_principals", "broad_readers"] | None = None


def _both_places() -> list[Literal["aws", "offline"]]:
    return ["aws", "offline"]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=ID_PATTERN)
    title: str
    description: str | None = None
    attack: Attack
    severity: Severity
    runs_in: list[Literal["aws", "offline"]] = Field(default_factory=_both_places, min_length=1)
    eventbridge: dict[str, Any] | None = None
    delivery: Delivery = "regional"
    # Read-only API calls and console sign-ins reach EventBridge only on a rule in this state. N6 sets it.
    read_only_events: bool = False
    predicate: str
    window: Window | None = None
    response: Response

    @field_validator("predicate")
    @classmethod
    def _predicate(cls, value: str) -> str:
        name = value.removeprefix(PREDICATE_PREFIX)
        if "." in name or name not in predicates.REGISTRY:
            raise ValueError(f"{value!r} is not a predicate in {PREDICATE_PREFIX[:-1]}")
        return name

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if "aws" in self.runs_in:
            if self.eventbridge is None:
                raise ValueError("a rule that runs in AWS needs an eventbridge pattern")
            if self.window is not None:
                raise ValueError("a windowed rule counts events over time, so it runs offline only")
        if self.delivery != "regional" and "aws" not in self.runs_in:
            raise ValueError("a rule that is not delivered by EventBridge must still run in AWS")
        if self.eventbridge is not None:
            validate_pattern(self.eventbridge, "eventbridge")
        return self

    @property
    def impl(self) -> predicates.Predicate:
        return predicates.REGISTRY[self.predicate]

    @property
    def needs(self) -> tuple[str, ...]:
        """The context fields this rule needs, from its predicate and its window."""
        extra = (self.window.unless_in,) if self.window and self.window.unless_in else ()
        return (*self.impl.needs, *extra)

    @property
    def event_bridge_rule(self) -> bool:
        """True when AWS needs an EventBridge rule in the home region for this rule."""
        return self.eventbridge is not None and self.delivery in ("regional", "both")

    @property
    def polled(self) -> bool:
        """True when the events come from polling LookupEvents in the global-events region."""
        return "aws" in self.runs_in and self.delivery in ("global", "both")

    @property
    def state(self) -> str:
        return STATE_ALL if self.read_only_events else "ENABLED"


def default_rules_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "rules" / "detections"


def load_rule(path: Path) -> Rule:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: a rule file must hold one YAML mapping")
    try:
        rule = Rule.model_validate(data)
    except ValueError as exc:
        raise ValueError(f"{path.name}: {exc}") from exc
    if path.stem != rule.id:
        raise ValueError(f"{path.name}: the file is named {path.stem} but declares id {rule.id}")
    return rule


def load_rules(directory: Path | None = None) -> list[Rule]:
    """Every rule in a directory, in id order. Duplicate ids and an empty directory are errors."""
    folder = directory or default_rules_dir()
    if not folder.is_dir():
        raise FileNotFoundError(f"detection rules directory not found: {folder}")
    rules = [load_rule(p) for p in sorted(folder.glob("PT-D*.yml"))]
    if not rules:
        raise ValueError(f"no detection rules in {folder}")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules
