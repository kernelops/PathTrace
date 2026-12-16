"""The workflow steps as plain functions of (state, runtime) (phase N6; docs/build.md Phase 6, step 4).

Lambda-safe: standard library, boto3 and the response plane's own modules.

The state machine passes one JSON document from step to step:

    {"run": {...}, "event": {...}, "alert": {...},                  # from ingest
     "switch": {...}, "enrich": {...}, "correlation": {...},        # added by the steps below
     "decision": {"route": ..., "reason": ...}, "target": {...},
     "approval": {...}, "remedy": {...}, "error": {...}}

Each function takes the document and returns it with its own part added. The Lambda handlers in
`respond/handlers/` are one-line wrappers, so everything here runs under test with Moto and no state machine.

Two rules every step follows:

* It never trusts the event. Ids are re-checked in `actions.extract_target`, and text that goes into a message
  is cut and cleaned (`runs.clean`).
* Enrichment and correlation never stop a response. If OTX is down or the path index is missing, the run goes
  on with what it has and says so in `enrich` and `correlation`.
"""

import json
import logging
import re
import secrets
from collections.abc import Mapping
from typing import Any

from botocore.exceptions import ClientError

from pathtrace.correlate.join import correlate
from pathtrace.correlate.rescore import rescore
from pathtrace.respond import messages, metrics
from pathtrace.respond.actions import ACTIONS, TargetError, extract_target
from pathtrace.respond.decision import decide
from pathtrace.respond.remediations import REMEDIATIONS, run_remediation, verify_remediation
from pathtrace.respond.runs import clean, finish, iso
from pathtrace.respond.runtime import Runtime
from pathtrace.respond.safeguards import kill_switch
from pathtrace.schemas import Alert, Event

log = logging.getLogger(__name__)
APPROVAL_ID = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
_TASK_GONE = ("TaskTimedOut", "TaskDoesNotExist", "InvalidToken")


def _append(run: dict[str, Any], text: str) -> None:
    run["detail"] = f"{run['detail']}; {clean(text, 300)}" if run.get("detail") else clean(text, 300)


# ---------- guard, enrich, correlate, decide ----------


def check_kill_switch(state: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    enabled, why = kill_switch(rt.aws)
    state["switch"] = {"enabled": enabled, "reason": why}
    if not enabled:
        _append(state["run"], why)
    return state


def enrich(state: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    """Add OTX context for the first public address among the alert's events."""
    client = rt.otx()
    if client is None:
        state["enrich"] = {"otx": "off"}
        return state
    client.errors.clear()
    alert = Alert.model_validate(state["alert"])
    updated = client.enrich(alert, [Event.model_validate(state["event"])])
    state["alert"] = updated.model_dump(mode="json")
    state["enrich"] = {
        "otx": "listed" if updated.otx else "none",
        "errors": [clean(e) for e in client.errors[:3]],
    }
    return state


def correlate_alert(state: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    """Join the alert to the uploaded attack paths, raise its severity if it earns it, re-score the paths."""
    index = rt.path_index()
    if index is None:
        state["correlation"] = {"status": "no path index has been uploaded"}
        return state
    try:
        alert = Alert.model_validate(state["alert"])
        joined = correlate(alert, [Event.model_validate(state["event"])], index)
        before = {pid: p.score for pid, p in index.paths.items()}
        after = rescore(list(index.paths.values()), [joined.alert], now=rt.aws.now())
    except Exception as exc:  # a correlation bug must not stop a containment
        log.exception("correlation failed")
        state["correlation"] = {"status": f"failed: {type(exc).__name__}"}
        return state
    state["alert"] = joined.alert.model_dump(mode="json")
    state["run"]["severity"] = joined.alert.severity.value
    state["correlation"] = {
        "status": "ok",
        "links": [{"path_id": link.path_id, "relation": link.relation} for link in joined.links],
        "raised": joined.raised,
        "rescored": [
            {
                "path_id": p.path_id,
                "before": before[p.path_id],
                "after": p.score,
                "T": p.factors.T,
                "O": p.factors.O,
            }
            for p in after
            if p.score > before[p.path_id]
        ],
    }
    return state


def decide_route(state: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    run = state["run"]
    error: str | None = None
    target: dict[str, Any] | None = None
    if run["action"] in ACTIONS:
        try:
            target = extract_target(run["action"], Event.model_validate(state["event"]), rt.settings.region)
        except TargetError as exc:
            error = str(exc)
    cooling = bool(target) and rt.store.in_cooldown(run["action"], target["label"])  # type: ignore[index]
    decision = decide(
        mode=run["mode"],
        action=run["action"],
        severity=state["alert"]["severity"],
        auto_min=rt.settings.auto_min_severity,
        target_error=error,
        in_cooldown=cooling,
    )
    if target is not None:
        state["target"] = target
    state["decision"] = decision.to_dict()
    if decision.route == "record":
        _append(run, decision.reason)
    return state


# ---------- approval ----------


def request_approval(payload: Mapping[str, Any], rt: Runtime) -> None:
    """Store the task token, email a link that holds only a random id, and leave the workflow waiting."""
    state, token = payload["state"], payload["token"]
    run = state["run"]
    if not rt.settings.api_url:
        raise ValueError("API_URL is not set, so an approval link cannot be built")
    approval_id = secrets.token_urlsafe(24)
    rt.store.put_approval(
        approval_id,
        {"token": token, "run_key": run["key"], "run_id": run["run_id"]},
        ttl=rt.settings.approval_timeout,
    )
    stored = rt.store.get_run(run["key"]) or run
    rt.store.save_run(finish(stored, "awaiting_approval"))
    base = rt.settings.api_url
    subject, body = messages.approval_message(
        run,
        approve_url=f"{base}/approve?id={approval_id}",
        deny_url=f"{base}/deny?id={approval_id}",
        minutes=rt.settings.approval_timeout // 60,
    )
    try:
        rt.aws.client("sns").publish(TopicArn=rt.settings.topic_arn, Subject=subject, Message=body)
    except Exception:
        rt.store.pop_approval(approval_id)  # nobody can use a link that was never sent
        raise


def _page(code: int, text: str) -> dict[str, Any]:
    safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {
        "statusCode": code,
        "headers": {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"},
        "body": f"<!doctype html><meta charset=utf-8><title>PathTrace</title><p>{safe}</p>",
    }


def approve_callback(event: Mapping[str, Any], rt: Runtime) -> dict[str, Any]:
    """`GET /approve?id=...` and `GET /deny?id=...`, behind a Cognito JWT authorizer.

    The approval is single use: it is deleted before the workflow is told, so a second click, or a replayed
    link, finds nothing. The task token never leaves DynamoDB.
    """
    claims = event.get("requestContext", {}).get("authorizer", {}).get("jwt", {}).get("claims", {})
    who = clean(claims.get("email") or "", 100)
    if not who:
        return _page(403, "Sign in first: no identity came with this request.")
    route = str(event.get("routeKey", "")).split(" ")[-1]
    if route not in ("/approve", "/deny"):
        return _page(404, "Not found.")
    approval_id = (event.get("queryStringParameters") or {}).get("id", "")
    if not APPROVAL_ID.fullmatch(approval_id):
        return _page(400, "That is not an approval link.")
    approval = rt.store.pop_approval(approval_id)
    if approval is None:
        return _page(410, "This request was already answered, or it expired. Nothing was changed.")
    approved = route == "/approve"
    stored = rt.store.get_run(approval["run_key"])
    if stored is not None:
        rt.store.save_run(
            finish(
                stored,
                "approved" if approved else "denied",
                f"{'approved' if approved else 'denied'} by {who}",
            )
        )
    sfn = rt.aws.client("stepfunctions")
    try:
        if approved:
            output = json.dumps({"approved": True, "by": who, "at": iso(rt.aws.now())})
            sfn.send_task_success(taskToken=approval["token"], output=output)
        else:
            sfn.send_task_failure(taskToken=approval["token"], error="Denied", cause=f"denied by {who}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in _TASK_GONE:
            return _page(
                410, "The workflow stopped waiting, so this answer came too late. Nothing was changed."
            )
        raise
    return _page(
        200, "Approved. The change is being made." if approved else "Denied. Nothing will be changed."
    )


# ---------- remediate, verify, notify ----------


def remediate(state: dict[str, Any], rt: Runtime, action: str) -> dict[str, Any]:
    """Run one action. Each remediation Lambda calls this with its own action, and no other."""
    if state["run"]["action"] != action or action not in REMEDIATIONS:
        raise ValueError(f"this function only does {action}, not {state['run']['action']}")
    if state.get("decision", {}).get("route") not in ("remediate", "approve"):
        raise ValueError("Decide did not send this run to remediation")
    if state["decision"]["route"] == "approve" and not (state.get("approval") or {}).get("approved"):
        raise ValueError("this run needs a person's approval and has none")
    # Asked again here, not only at the start: a person may take 15 minutes to approve, and the switch may
    # have been thrown in the meantime.
    enabled, why = kill_switch(rt.aws)
    if not enabled:
        state["remedy"] = {"changed": False, "skipped": why}
        return state
    return run_remediation(state, rt.aws, rt.store)


def verify_action(state: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    return verify_remediation(state, rt.aws)


def _final(outcome: str, state: Mapping[str, Any]) -> tuple[str, str]:
    """(status, detail) of a finished run."""
    error = state.get("error") or {}
    if outcome == "denied":
        if error.get("Error") == "States.Timeout":
            return "denied", "no answer in time, treated as denied"
        return "denied", clean(error.get("Cause") or "denied")
    if outcome == "failed":
        return "failed", clean(f"{error.get('Error', 'error')}: {error.get('Cause', '')}", 300)
    remedy = state.get("remedy") or {}
    return "done", clean(remedy["skipped"], 300) if remedy.get("skipped") else ""


def notify(payload: Mapping[str, Any], rt: Runtime) -> dict[str, Any]:
    """Close the run: save it, publish MTTD and MTTR, and send the email."""
    state = dict(payload["state"])
    outcome: str = payload["outcome"]
    run = dict(state["run"])
    status, detail = _final(outcome, state)
    remedy = state.get("remedy") or {}
    stored = rt.store.get_run(run["key"]) or {}
    final = {**stored, **run}
    if stored.get("detail") and stored["detail"] not in run.get(
        "detail", ""
    ):  # for example "approved by ..."
        final["detail"] = f"{stored['detail']}; {run['detail']}" if run.get("detail") else stored["detail"]
    final = finish(final, status, detail)
    if remedy.get("changed"):
        final["undo"] = rt.store.get_undo(run["run_id"])
    if state.get("correlation", {}).get("links"):
        final["paths"] = sorted(
            {link["path_id"] for link in state["correlation"]["links"] if link["path_id"]}
        )
    rt.store.save_run(final)
    try:
        metrics.publish(rt.aws, final)
    except Exception:
        log.exception("could not publish the metrics")
    label = "recorded" if outcome == "done" and not remedy.get("changed") else outcome
    subject, body = messages.outcome_message(
        final, label, remedy=remedy, error=(state.get("error") or {}).get("Cause", "")
    )
    if rt.settings.topic_arn:
        rt.aws.client("sns").publish(TopicArn=rt.settings.topic_arn, Subject=subject, Message=body)
    state["run"] = final
    return state
