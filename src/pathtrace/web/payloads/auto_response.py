"""The Auto-response page: the Lambda and Step Functions pipeline, its rules, safeguards and every run.

Everything here is read from files in the repository (`infra/response/`, `rules/detections/`,
`pathtrace.respond`) and from `responses.json`. Nothing calls AWS.

What `responses.json` does not hold is derived where the data allows it and says so:
* the state path of a run is *inferred from its status* and timestamps (the file keeps no per-state trace);
* the plane's own times are only t0 to t4, so the states between t2 and t3 are not timed one by one: they
  carry `timed: false` and the statistics of the interval they sit in.
"""

import json
import re
from functools import cache
from typing import Any

from pathtrace.dashboard.approvals import Approvals
from pathtrace.dashboard.inputs import ResponseRun
from pathtrace.dashboard.workspace import REPO, Workspace
from pathtrace.detect.rules import load_rules
from pathtrace.mitre.mapping import techniques_for_rule
from pathtrace.respond.actions import ACTIONS, MANUAL
from pathtrace.respond.config import SEVERITIES, Settings
from pathtrace.respond.decision import decide
from pathtrace.respond.remediations import SCOPE_TAG
from pathtrace.web.payloads import iso, stats
from pathtrace.web.payloads.response import effective_status, run_row

INFRA = REPO / "infra" / "response"

# The four measured intervals (plan section 12.2), in order. MTTD = t2 - t0 and MTTR = t4 - t0.
INTERVALS = (
    ("received", "t0", "t1", "event time to received by the plane (EventBridge and SQS, or the poll)"),
    ("alerted", "t1", "t2", "received to alert recorded (MTTD is t0 to t2)"),
    ("acted", "t2", "t3", "alert recorded to action returned (includes any wait for a person's approval)"),
    ("verified", "t3", "t4", "action returned to the check passing (MTTR is t0 to t4)"),
)
INTERVAL_TEXT = {name: text for name, _a, _b, text in INTERVALS}
# States that run between t2 and t3: the plane keeps no time of its own for each of them.
ACTED_STATES = (
    "CheckKillSwitch",
    "KillSwitchChoice",
    "Enrich",
    "Correlate",
    "Decide",
    "RouteChoice",
    "RequestApproval",
    "ChooseAction",
)


# ---------- the repository's own description of the plane ----------


@cache
def _asl() -> dict[str, Any]:
    return json.loads((INFRA / "statemachine.asl.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


@cache
def _detections() -> dict[str, Any]:
    return json.loads((INFRA / "detections.json").read_text(encoding="utf-8"))["rules"]  # type: ignore[no-any-return]


@cache
def _functions() -> dict[str, dict[str, Any]]:
    """Logical id to description, handler, timeout and memory of each Lambda in the SAM template.

    The template has CloudFormation tags (!Ref), so it is read line by line, not as YAML.
    """
    text = (INFRA / "template.yaml").read_text(encoding="utf-8")
    default = {"timeout_s": 30, "memory_mb": 256}
    found: dict[str, dict[str, Any]] = {}
    block: str | None = None
    for line in text.splitlines():
        if match := re.match(r"^  ([A-Za-z0-9]+):\s*$", line):
            block = match.group(1)
        elif block and line.strip() == "Type: AWS::Serverless::Function":
            found[block] = {"description": None, "handler": None, **default}
        elif block in found and (
            m := re.match(r"^      (Description|Handler|Timeout|MemorySize): (.+?)\s*$", line)
        ):
            key, value = m.group(1), m.group(2).strip("'\"")
            if key == "Timeout":
                found[block]["timeout_s"] = int(value)
            elif key == "MemorySize":
                found[block]["memory_mb"] = int(value)
            else:
                found[block][key.lower()] = value
    return found


def _function_of(state: dict[str, Any]) -> str | None:
    """The Lambda a state calls, from its `${NameFnArn}` placeholder."""
    resource = state.get("Resource", "")
    placeholder = (
        state.get("Parameters", {}).get("FunctionName", "") if "waitForTaskToken" in resource else resource
    )
    match = re.fullmatch(r"\$\{(\w+)Arn\}", placeholder)
    return match.group(1) if match else None


# ---------- what a rule does ----------


def rule_behaviour(action: str, mode: str, severity: str, auto_min: str | None = None) -> dict[str, str]:
    """What the plane does for a rule, by the Decide step's own logic.

    `effective_mode` is `auto` (acts when the alert reaches `auto_min`), `human` (asks a person) or `record`
    (only records and tells). A rule whose action is in `respond.actions.MANUAL` only records, whatever mode
    its file declares.
    """
    decision = decide(
        mode=mode,
        action=action,
        severity=severity,
        auto_min=auto_min or Settings().auto_min_severity,
        target_error=None,
        in_cooldown=False,
    )
    effective = {"remediate": "auto", "approve": "human", "record": "record"}[decision.route]
    return {"effective_mode": effective, "route": decision.route, "reason": decision.reason}


# ---------- one run ----------


def _route(run: ResponseRun, status: str, settings: Settings) -> tuple[str, str]:
    configured = decide(
        mode=run.mode,
        action=run.action,
        severity=run.severity,
        auto_min=settings.auto_min_severity,
        target_error=None,
        in_cooldown=False,
    )
    if status in ("awaiting_approval", "denied"):
        return "approve", f"a person was asked (status {status})"
    if run.t3 is not None:
        return ("approve" if run.mode == "human" else "remediate"), "the action returned (t3 is recorded)"
    if status == "done":
        return "record", f"no action was taken (no t3). By the rule: {configured.reason}"
    return configured.route, f"from the rule and severity, as the Decide step decides. {configured.reason}"


def state_path(run: ResponseRun, route: str, status: str) -> list[str]:
    """The states the run went through, worked out from its route, status and timestamps."""
    head = ["CheckKillSwitch", "KillSwitchChoice", "Enrich", "Correlate", "Decide", "RouteChoice"]
    if route == "record":
        return [*head, "NotifyFailure", "Failed"] if status == "failed" else [*head, "RecordOnly", "Done"]
    path = list(head)
    if route == "approve":
        path.append("RequestApproval")
        if status == "awaiting_approval":
            return path
        if status == "denied":
            return [*path, "RecordDenied", "Done"]
    path.append("ChooseAction")
    action_state = f"Remediate_{run.action}"
    path.append(action_state if run.action in ACTIONS else "UnknownAction")
    if status == "failed":
        if run.t3 is not None:
            path.append("VerifyAction")
        return [*path, "NotifyFailure", "Failed"]
    if run.t3 is not None:
        path.append("VerifyAction")
    if run.t4 is not None:
        path += ["Notify", "Done"]
    return path


def _intervals(run: ResponseRun) -> list[dict[str, Any]]:
    out = []
    for name, a, b, text in INTERVALS:
        start, end = getattr(run, a), getattr(run, b)
        out.append(
            {
                "name": name,
                "from": a,
                "to": b,
                "text": text,
                "start": iso(start),
                "end": iso(end),
                "offset_s": (start - run.t0).total_seconds() if start else None,
                "seconds": (end - start).total_seconds() if start and end else None,
            }
        )
    return out


def _safeguards(run: ResponseRun, route: str, status: str, settings: Settings) -> list[dict[str, Any]]:
    """For each safeguard: what it is set to, and what this run's own data shows about it."""
    acted = run.t3 is not None
    went_on = acted or route == "approve"
    not_recorded = "not recorded in responses.json"
    if run.mode == "auto" and run.action in ACTIONS:
        meets = SEVERITIES.index(run.severity) >= SEVERITIES.index(settings.auto_min_severity)
        minimum = f"{run.severity} is {'at or above' if meets else 'below'} the minimum"
    else:
        minimum = "not applied: a person decides or the rule only records"
    if route == "approve":
        deadline = run.t2.timestamp() + settings.approval_timeout if run.t2 else None
        approval = {
            "awaiting_approval": "waiting for a person"
            + (f", answer due by t2 + {settings.approval_timeout} s" if deadline else ""),
            "denied": "denied, by a person or by silence (which one is not recorded)",
        }.get(status, "approved by a person")
    else:
        approval = "not applicable: the route did not ask a person"
    if run.undo is not None:
        undo = "an undo record is stored"
    elif acted:
        undo = "no undo record in the file"
    else:
        undo = "not applicable: nothing was changed"
    if run.t4 is not None:
        verify = "passed (t4 is recorded)"
    elif acted:
        verify = "did not pass, or was not reached (no t4)"
    else:
        verify = "not applicable: nothing was changed"
    return [
        {
            "id": "kill_switch",
            "name": "Kill switch",
            "configured": settings.kill_switch_param,
            "outcome": "passed (the run went on to a decision)" if went_on else not_recorded,
        },
        {
            "id": "scope",
            "name": "Scope tag",
            "configured": f"{SCOPE_TAG} in {list(settings.scopes)}; IAM under {settings.lab_iam_path}",
            "outcome": "passed (the action ran)" if acted else not_recorded,
        },
        {
            "id": "cooldown",
            "name": "Cooldown",
            "configured": f"{settings.cooldown_seconds} s per resource and action",
            "outcome": "passed (the action ran)" if acted else not_recorded,
        },
        {
            "id": "action_cap",
            "name": "Action cap",
            "configured": f"{settings.action_cap} automatic changes per hour",
            "outcome": "passed (the action ran)" if acted else not_recorded,
        },
        {
            "id": "min_severity",
            "name": "Minimum severity for auto",
            "configured": settings.auto_min_severity,
            "outcome": minimum,
        },
        {
            "id": "approval",
            "name": "Approval timeout",
            "configured": f"{settings.approval_timeout} s, silence counts as a denial",
            "outcome": approval,
        },
        {"id": "undo", "name": "Undo record before the change", "configured": "always", "outcome": undo},
        {"id": "verify", "name": "Verify after the change", "configured": "always", "outcome": verify},
    ]


def derive(run: ResponseRun, gate: Approvals, settings: Settings | None = None) -> dict[str, Any]:
    """What the page shows about a run beyond the file's own fields."""
    settings = settings or Settings()
    status = effective_status(run, gate)
    route, route_basis = _route(run, status, settings)
    spec = ACTIONS.get(run.action)
    rule = _detections().get(run.rule_id, {})
    undo = gate.undo_records.get(run.run_id)
    undo_doc = undo.model_dump(mode="json") if undo else run.undo
    steps = (undo_doc or {}).get("steps") or []
    path = state_path(run, route, status)
    return {
        "rule": {
            "title": rule.get("title"),
            "predicate": rule.get("predicate"),
            "pattern": rule.get("pattern"),
            "attack": rule.get("attack"),
            "delivery": rule.get("delivery"),
        },
        "technique": techniques_for_rule(run.rule_id),
        "declared_mode": run.mode,
        "effective_route": route,
        "route_basis": route_basis,
        "why_manual": MANUAL.get(run.action) if run.action not in ACTIONS else None,
        "lambda": spec.function if spec else None,
        "operation": spec.op if spec else None,
        "state_path": path,
        "state_path_basis": "inferred from status",
        "intervals": _intervals(run),
        "safeguards": _safeguards(run, route, status, settings),
        "before_state": [
            {"op": s.get("op") or s.get("action"), "target": s.get("target"), "before": s.get("before")}
            for s in steps
        ],
        "intended_after": spec.summary if spec else MANUAL.get(run.action),
        "verification": {
            "checked": run.t4 is not None,
            "evidence": "t4 is recorded: the check passed"
            if run.t4
            else "no t4: not verified, or not reached",
        },
    }


def run_detail(ws: Workspace, gate: Approvals, run_id: str) -> dict[str, Any] | None:
    file = ws.responses()
    run = next((r for r in (file.runs if file else []) if r.run_id == run_id), None)
    if run is None:
        return None
    return {**run_row(run, gate), **derive(run, gate)}


# ---------- the pipeline ----------


def _condition(choice: dict[str, Any]) -> str:
    operator = next(k for k in choice if k not in ("Variable", "Next"))
    shown = json.dumps(choice[operator])
    return f"{choice['Variable']} {'=' if operator.endswith('Equals') else operator} {shown}"


def _states() -> list[dict[str, Any]]:
    asl = _asl()
    functions = _functions()
    out = []
    for name, state in asl["States"].items():
        fn = _function_of(state)
        out.append(
            {
                "id": name,
                "label": name.replace("_", " "),
                "group": "state",
                "type": state["Type"],
                "comment": state.get("Comment"),
                "function": fn,
                "handler": functions.get(fn or "", {}).get("handler"),
                "timeout_s": functions.get(fn or "", {}).get("timeout_s"),
                "memory_mb": functions.get(fn or "", {}).get("memory_mb"),
                "wait_timeout_s": state.get("TimeoutSeconds"),
                "wait_for_callback": "waitForTaskToken" in state.get("Resource", ""),
                "start": name == asl["StartAt"],
                "end": state["Type"] in ("Succeed", "Fail"),
                "next": state.get("Next"),
                "default": state.get("Default"),
                "choices": [
                    {"condition": _condition(c), "next": c["Next"]} for c in state.get("Choices", [])
                ],
                "retry": [
                    {
                        "errors": r["ErrorEquals"],
                        "interval_s": r.get("IntervalSeconds"),
                        "max_attempts": r.get("MaxAttempts"),
                        "backoff_rate": r.get("BackoffRate"),
                    }
                    for r in state.get("Retry", [])
                ],
                "catch": [
                    {"errors": c["ErrorEquals"], "next": c["Next"], "result_path": c.get("ResultPath")}
                    for c in state.get("Catch", [])
                ],
            }
        )
    return out


def _front(rule_counts: dict[str, int]) -> list[dict[str, Any]]:
    functions = _functions()
    base = {"group": "front", "type": "Service", "start": False, "end": False, "next": None, "default": None}
    return [
        {
            **base,
            "id": "EventBridge",
            "label": "EventBridge",
            "comment": (
                f"{rule_counts['eventbridge']} rules match CloudTrail events in the home region and send "
                "them to the ingest queue (delivery regional or both)."
            ),
        },
        {
            **base,
            "id": "IngestQueue",
            "label": "SQS ingest queue",
            "comment": "Visibility timeout 180 s, three receives, then the dead-letter queue (kept 14 days).",
        },
        {
            **base,
            "id": "IngestFn",
            "label": "Ingest Lambda",
            "function": "IngestFn",
            "handler": functions.get("IngestFn", {}).get("handler"),
            "comment": "Runs the rule's predicate, records the alert and the run, starts the state machine. "
            "Batch of 5, at most 2 at once.",
        },
        {
            **base,
            "id": "PollFn",
            "label": "Poll Lambda",
            "function": "PollFn",
            "handler": functions.get("PollFn", {}).get("handler"),
            "comment": (
                f"Every minute, reads CloudTrail LookupEvents in us-east-1 for the {rule_counts['polled']} "
                "rules whose events do not reach EventBridge (delivery global or both), then starts "
                "the state machine."
            ),
        },
    ]


def _edges(states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = [
        {"src": "EventBridge", "dst": "IngestQueue", "kind": "front", "label": "matched event"},
        {"src": "IngestQueue", "dst": "IngestFn", "kind": "front", "label": "batch of 5"},
        {"src": "IngestFn", "dst": _asl()["StartAt"], "kind": "front", "label": "StartExecution"},
        {"src": "PollFn", "dst": _asl()["StartAt"], "kind": "front", "label": "StartExecution (global)"},
    ]
    for s in states:
        if s["next"]:
            edges.append({"src": s["id"], "dst": s["next"], "kind": "next", "label": ""})
        for choice in s["choices"]:
            edges.append(
                {"src": s["id"], "dst": choice["next"], "kind": "choice", "label": choice["condition"]}
            )
        if s["default"]:
            edges.append({"src": s["id"], "dst": s["default"], "kind": "default", "label": "default"})
        for catch in s["catch"]:
            edges.append(
                {"src": s["id"], "dst": catch["next"], "kind": "catch", "label": ", ".join(catch["errors"])}
            )
    for i, edge in enumerate(edges):
        edge["id"] = f"e{i}"
    return edges


def _interval_values(runs: list[ResponseRun]) -> dict[str, dict[str, list[float]]]:
    """Seconds per interval, per delivery (and under 'all')."""
    out: dict[str, dict[str, list[float]]] = {name: {"all": []} for name, *_ in INTERVALS}
    for run in runs:
        for name, seconds in run.steps().items():
            out[name]["all"].append(seconds)
            out[name].setdefault(run.delivery, []).append(seconds)
    return out


def pipeline(runs: list[ResponseRun], paths: dict[str, list[str]]) -> dict[str, Any]:
    """The diagram: front nodes, every state, their edges, and the statistics of each one's interval."""
    rules = load_rules()
    counts = {
        "eventbridge": sum(r.event_bridge_rule for r in rules),
        "polled": sum(r.polled for r in rules),
    }
    values = _interval_values(runs)

    def interval_stats(name: str, delivery: str | None) -> dict[str, Any] | None:
        return stats(values[name].get(delivery or "all", []))

    def timing(name: str, delivery: str | None = None) -> dict[str, Any]:
        return {
            "interval": name,
            "delivery": delivery,
            "text": INTERVAL_TEXT[name],
            "stats": interval_stats(name, delivery),
        }

    def within(name: str, delivery: str | None = None) -> dict[str, Any]:
        return {"interval": name, "text": INTERVAL_TEXT[name], "stats": interval_stats(name, delivery)}

    nodes = [*_front(counts), *_states()]
    seen = {name: sum(name in p for p in paths.values()) for name in _asl()["States"]}
    by_delivery = {d: sum(r.delivery == d for r in runs) for d in ("regional", "global")}
    for node in nodes:
        node.update(timing=[], within=None, runs=seen.get(node["id"], 0))
        if node["group"] == "state":
            if node["id"] in ACTED_STATES or node["id"].startswith("Remediate_"):
                node["within"] = within("acted")
            if node["id"] == "VerifyAction":
                node["timing"] = [timing("verified")]
    by_id = {n["id"]: n for n in nodes}
    by_id["EventBridge"].update(timing=[timing("received", "regional")], runs=by_delivery["regional"])
    by_id["IngestQueue"].update(within=within("alerted", "regional"), runs=by_delivery["regional"])
    by_id["IngestFn"].update(timing=[timing("alerted", "regional")], runs=by_delivery["regional"])
    by_id["PollFn"].update(
        timing=[timing("received", "global"), timing("alerted", "global")], runs=by_delivery["global"]
    )
    for node in nodes:
        node["timed"] = bool(node["timing"])
    states = [n for n in nodes if n["group"] == "state"]
    return {
        "start_at": _asl()["StartAt"],
        "comment": _asl().get("Comment"),
        "nodes": nodes,
        "edges": _edges(states),
        "state_count": len(states),
        "front_count": len(nodes) - len(states),
        "intervals": [{"name": n, "from": a, "to": b, "text": t} for n, a, b, t in INTERVALS],
        "untimed_note": (
            "The plane records five times per run (t0 to t4). The states between t2 and t3 are not "
            "timed one by one: they show the statistics of that whole interval."
        ),
    }


# ---------- rules, Lambdas, safeguards ----------


def rules_table(runs: list[ResponseRun]) -> list[dict[str, Any]]:
    settings = Settings()
    compiled = _detections()
    seen = {r.rule_id: sum(x.rule_id == r.rule_id for x in runs) for r in runs}
    out = []
    for rule in sorted(load_rules(), key=lambda r: r.id):
        entry = compiled[rule.id]
        behaviour = rule_behaviour(
            rule.response.action, rule.response.mode, rule.severity.value, settings.auto_min_severity
        )
        out.append(
            {
                "id": rule.id,
                "title": rule.title,
                "description": rule.description,
                "severity": rule.severity.value,
                "tactic": rule.attack.tactic,
                "technique": rule.attack.technique,
                "also": list(rule.attack.also),
                "techniques": techniques_for_rule(rule.id),
                "action": rule.response.action,
                "declared_mode": rule.response.mode,
                "effective_mode": behaviour["effective_mode"],
                "effective_reason": behaviour["reason"],
                "has_lambda": rule.response.action in ACTIONS,
                "lambda": ACTIONS[rule.response.action].function if rule.response.action in ACTIONS else None,
                "delivery": rule.delivery,
                "runs_in": list(rule.runs_in),
                "predicate": rule.predicate,
                "needs": list(rule.needs),
                "window": rule.window.model_dump() if rule.window else None,
                "state": entry.get("state"),
                "pattern": entry.get("pattern"),
                "runs_seen": seen.get(rule.id, 0),
                "file": f"rules/detections/{rule.id}.yml",
            }
        )
    return out


def lambdas_table(rules: list[dict[str, Any]], runs: list[ResponseRun]) -> list[dict[str, Any]]:
    functions = _functions()
    out = []
    for spec in ACTIONS.values():
        info = functions.get(spec.function, {})
        out.append(
            {
                "action": spec.name,
                "function": spec.function,
                "state": f"Remediate_{spec.name}",
                "operation": spec.op,
                "summary": spec.summary,
                "handler": info.get("handler"),
                "timeout_s": info.get("timeout_s"),
                "memory_mb": info.get("memory_mb"),
                "rules": [r["id"] for r in rules if r["action"] == spec.name],
                "runs": sum(r.action == spec.name for r in runs),
                "runs_done": sum(r.action == spec.name and r.status in ("done", "approved") for r in runs),
            }
        )
    return out


def safeguards_table() -> dict[str, Any]:
    s = Settings()
    items = [
        {
            "id": "kill_switch",
            "name": "Kill switch",
            "value": s.kill_switch_param,
            "text": "An SSM parameter. Anything but 'true' means the plane only records. "
            "The template deploys it off.",
        },
        {
            "id": "scope",
            "name": "Scope tag",
            "value": f"{SCOPE_TAG} = {', '.join(s.scopes)}",
            "text": "Only a resource with this tag value (or an IAM user or role under the lab path) "
            "may be changed. The Lambdas' own IAM policies say the same.",
        },
        {
            "id": "iam_path",
            "name": "Lab IAM path",
            "value": s.lab_iam_path,
            "text": "IAM users and roles under this path count as lab resources.",
        },
        {
            "id": "name_prefix",
            "name": "Name prefix",
            "value": s.name_prefix,
            "text": "For resources that cannot be tagged (the Config recorder).",
        },
        {
            "id": "cooldown",
            "name": "Cooldown",
            "value": f"{s.cooldown_seconds} s",
            "text": "One action per resource per this long, so a person and the plane do not fight.",
        },
        {
            "id": "action_cap",
            "name": "Action cap",
            "value": f"{s.action_cap} per hour",
            "text": "At most this many automatic changes per hour in the whole account.",
        },
        {
            "id": "min_severity",
            "name": "Minimum severity for auto",
            "value": s.auto_min_severity,
            "text": "An auto rule acts only at this severity or above, after correlation.",
        },
        {
            "id": "approval",
            "name": "Approval timeout",
            "value": f"{s.approval_timeout} s",
            "text": "The time a person has to answer. Silence counts as a denial.",
        },
        {
            "id": "allowlist",
            "name": "Allowlisted actions",
            "value": f"{len(ACTIONS)} remediations, {len(MANUAL)} record-only",
            "text": "Only the ten remediation Lambdas can change anything. Each validates the target's id "
            "against the exact shape AWS uses and refuses an event from another region.",
        },
        {
            "id": "undo",
            "name": "Undo before change",
            "value": "always",
            "text": "The undo record is written before the change. Undo is a person's action, "
            "never automatic.",
        },
        {
            "id": "verify",
            "name": "Verify after change",
            "value": "always",
            "text": "VerifyAction reads the resource again and fails the run if the change is not there.",
        },
    ]
    return {
        "items": items,
        "settings": {
            "table": s.table,
            "region": s.region,
            "kill_switch_param": s.kill_switch_param,
            "scopes": list(s.scopes),
            "lab_iam_path": s.lab_iam_path,
            "name_prefix": s.name_prefix,
            "cooldown_seconds": s.cooldown_seconds,
            "action_cap": s.action_cap,
            "auto_min_severity": s.auto_min_severity,
            "approval_timeout": s.approval_timeout,
            "metrics_namespace": s.metrics_namespace,
        },
        "source": "respond.config.Settings defaults; the deployed values are the template's parameters",
    }


# ---------- the page ----------


def timing_section(rows: list[dict[str, Any]], runs: list[ResponseRun]) -> dict[str, Any]:
    values = _interval_values(runs)
    intervals = {name: stats(v["all"]) for name, v in values.items()}
    by_delivery = {name: {d: stats(vs) for d, vs in v.items() if d != "all"} for name, v in values.items()}
    median = {name: (s["median"] if s else 0.0) for name, s in intervals.items()}
    offset = 0.0
    waterfall = []
    for name, _a, _b, text in INTERVALS:
        waterfall.append({"name": name, "text": text, "offset_s": round(offset, 3), "seconds": median[name]})
        offset += median[name]
    measured = {n: s for n, s in intervals.items() if s}
    slowest = max(measured.items(), key=lambda kv: kv[1]["median"], default=None)
    groups: dict[str, dict[str, Any]] = {}
    for key in ("delivery", "mode"):
        groups[key] = {}
        for value in sorted({r[key] for r in rows}):
            members = [r for r in rows if r[key] == value]
            groups[key][value] = {
                "runs": len(members),
                "mttd": stats([r["mttd_s"] for r in members if r["mttd_s"] is not None]),
                "mttr": stats([r["mttr_s"] for r in members if r["mttr_s"] is not None]),
            }
    return {
        "intervals": intervals,
        "intervals_by_delivery": by_delivery,
        "waterfall_median": waterfall,
        "slowest_interval": {"name": slowest[0], "median_s": slowest[1]["median"]} if slowest else None,
        "mttd": stats([r["mttd_s"] for r in rows if r["mttd_s"] is not None]),
        "mttr": stats([r["mttr_s"] for r in rows if r["mttr_s"] is not None]),
        "by_delivery": groups["delivery"],
        "by_mode": groups["mode"],
        "over_time": sorted(
            (
                {
                    "run_id": r["run_id"],
                    "time": r["t0"],
                    "mttd_s": r["mttd_s"],
                    "mttr_s": r["mttr_s"],
                    "status": r["status"],
                    "delivery": r["delivery"],
                    "mode": r["mode"],
                }
                for r in rows
            ),
            key=lambda x: x["time"] or "",
        ),
        "aim_s": 120.0,
    }


def build(ws: Workspace, gate: Approvals) -> dict[str, Any]:
    file = ws.responses()
    runs = list(file.runs) if file else []
    runs.sort(key=lambda r: r.t0, reverse=True)
    settings = Settings()
    derived = {r.run_id: derive(r, gate, settings) for r in runs}
    rows = [{**run_row(r, gate), **derived[r.run_id]} for r in runs]
    paths = {r.run_id: derived[r.run_id]["state_path"] for r in runs}
    rules = rules_table(runs)
    return {
        "available": file is not None,
        "reason": None if file else "no responses.json in the workspace",
        "pipeline": pipeline(runs, paths),
        "runs": rows,
        "rules": rules,
        "lambdas": lambdas_table(rules, runs),
        "safeguards": safeguards_table(),
        "timing": timing_section(rows, runs),
        "queue": [r for r in rows if r["can_approve"] or r["can_deny"]],
        "undoable": [r for r in rows if r["undo_available"]],
        "counts": {
            "runs": len(rows),
            "rules": len(rules),
            "lambdas": len(ACTIONS),
            "manual_actions": len(MANUAL),
            "rules_record_only": sum(r["effective_mode"] == "record" for r in rules),
        },
        "executor_note": "Approve, Deny and Undo are on the Response page",
    }
