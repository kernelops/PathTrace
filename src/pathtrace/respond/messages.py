"""The text of the emails the response plane sends (phase N6).

Lambda-safe: standard library plus the response plane's own `runs` and `actions`.

Plain text only. A name or an ARN in an email comes from the account, so everything that is not written here
goes through `runs.clean` first: control characters and line breaks are replaced and the length is cut. A
resource named with a newline and a fake "Approve here: https://..." line cannot add a line to the message.

The approval email carries an `approval_id` and two links. It never carries the Step Functions task token
(docs/build.md Phase 6, step 5); the token stays in DynamoDB.
"""

from collections.abc import Mapping
from typing import Any

from pathtrace.respond.actions import ACTIONS, MANUAL
from pathtrace.respond.runs import clean, durations

OUTCOMES = {
    "done": "done",
    "recorded": "recorded only",
    "denied": "not done: not approved",
    "failed": "FAILED",
}


def _subject(run: Mapping[str, Any], headline: str) -> str:
    return clean(f"[PathTrace] {run['rule_id']} {run['severity']}: {headline}", 100)


def _times(run: Mapping[str, Any]) -> list[str]:
    found = durations(run)
    lines = []
    if "mttd" in found:
        lines.append(f"Detection time (MTTD): {found['mttd']:.1f} s ({run['delivery']} delivery)")
    if "mttr" in found:
        lines.append(f"Response time (MTTR): {found['mttr']:.1f} s")
    return lines


def _head(run: Mapping[str, Any]) -> list[str]:
    return [
        f"Rule:      {run['rule_id']} ({run['severity']})",
        f"Resource:  {clean(run['resource'])}",
        f"Action:    {run['action']} ({run['mode']})",
        f"Run:       {run['run_id']}",
    ]


def approval_message(
    run: Mapping[str, Any], *, approve_url: str, deny_url: str, minutes: int
) -> tuple[str, str]:
    spec = ACTIONS.get(run["action"])
    what = spec.summary if spec else run["action"]
    lines = [
        "PathTrace wants to change something and is waiting for a person to say yes.",
        "",
        *_head(run),
        f"Would do:  {what}",
        "",
        f"Approve: {approve_url}",
        f"Deny:    {deny_url}",
        "",
        f"You have {minutes} minutes. No answer counts as a denial and nothing is changed.",
        "The links need a signed-in team member (Cognito); see scripts/approve.sh.",
    ]
    return _subject(run, f"approval needed to {run['action']}"), "\n".join(lines)


def outcome_message(
    run: Mapping[str, Any], outcome: str, *, remedy: Mapping[str, Any] | None = None, error: str = ""
) -> tuple[str, str]:
    remedy = remedy or {}
    lines = [f"Result: {OUTCOMES.get(outcome, outcome)}", "", *_head(run)]
    if remedy.get("skipped"):
        lines.append(f"Nothing was changed: {clean(remedy['skipped'], 300)}")
    if run.get("detail"):
        lines.append(f"Detail:    {clean(run['detail'], 400)}")
    if error:
        lines.append(f"Error:     {clean(error, 300)}")
    if run["action"] in MANUAL and outcome == "recorded":
        lines.append(f"Manual:    {MANUAL[run['action']]}")
    times = _times(run)
    if times:
        lines += ["", *times]
    if remedy.get("changed"):
        lines += ["", f"A change was made and can be reversed: pathtrace respond undo {run['run_id']}"]
    headline = f"{run['action']} {OUTCOMES.get(outcome, outcome)}"
    return _subject(run, headline), "\n".join(lines)
