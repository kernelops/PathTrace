"""The deployed shape of the response plane, rebuilt in-process for the tests.

`template()` reads `infra/response/template.yaml` (CloudFormation tags and all), `machine(plane)` wires the
real `statemachine.asl.json` to the real handler of each function the template declares, and `deliver`
hands an event to `ingest` the way SQS would. Nothing here knows more than the files in `infra/response/`
say, so a function that the template forgets, or a state that names a function the template lacks, fails a
test.
"""

import importlib
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from pathtrace.respond import runtime
from tests.fakes.fake_response_plane import Plane
from tests.fakes.fake_state_machine import Answer, Execution, FakeStateMachine
from tests.unit.detect_cases import envelope, perm, record, user

ROOT = Path(__file__).resolve().parents[2]
RESPONSE = ROOT / "infra" / "response"


class _Loader(yaml.SafeLoader):
    """Reads CloudFormation's `!Ref`, `!GetAtt` and `!Sub` as {"Ref": ...}, {"Fn::GetAtt": ...}, {...}."""


def _tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)  # type: ignore[arg-type]
    return {suffix if suffix == "Ref" else f"Fn::{suffix}": value}


_Loader.add_multi_constructor("!", _tag)


def template() -> dict[str, Any]:
    text = (RESPONSE / "template.yaml").read_text(encoding="utf-8")
    loaded: dict[str, Any] = yaml.load(text, Loader=_Loader)  # noqa: S506 - a SafeLoader with three more tags
    return loaded


def definition() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((RESPONSE / "statemachine.asl.json").read_text(encoding="utf-8"))
    return loaded


def functions() -> dict[str, dict[str, Any]]:
    """Logical id -> properties, for every function in the template."""
    return {
        k: v["Properties"]
        for k, v in template()["Resources"].items()
        if v["Type"] == "AWS::Serverless::Function"
    }


def handlers() -> dict[str, Callable[[Any, Any], Any]]:
    """`<Logical id>Arn` -> the handler that function runs, imported from its `Handler` string."""
    found: dict[str, Callable[[Any, Any], Any]] = {}
    for logical, props in functions().items():
        module, _, name = props["Handler"].rpartition(".")
        found[f"{logical}Arn"] = getattr(importlib.import_module(module), name)
    return found


def machine(plane: Plane) -> FakeStateMachine:
    """The workflow with the plane's runtime behind every handler."""
    runtime.set_runtime(plane.rt)
    return FakeStateMachine(definition(), handlers())


def sqs_record(
    body: dict[str, Any], *, sent: datetime | None = None, message_id: str = "m-1"
) -> dict[str, Any]:
    stamp = {"SentTimestamp": str(int(sent.timestamp() * 1000))} if sent else {}
    return {"messageId": message_id, "body": json.dumps(body), "attributes": stamp}


def deliver(plane: Plane, body: dict[str, Any], *, sent: datetime | None = None) -> dict[str, Any]:
    """The SQS batch result of ingest for one event."""
    runtime.set_runtime(plane.rt)
    handler = importlib.import_module("pathtrace.respond.handlers.ingest").handler
    result: dict[str, Any] = handler({"Records": [sqs_record(body, sent=sent)]}, None)
    return result


def start(plane: Plane, body: dict[str, Any], *, sent: datetime | None = None) -> dict[str, Any]:
    """Ingest one event and return the state the workflow was started with."""
    before = len(plane.sfn.started)
    result = deliver(plane, body, sent=sent)
    assert result == {"batchItemFailures": []}, result
    assert len(plane.sfn.started) == before + 1, "the event did not start a workflow"
    state: dict[str, Any] = plane.sfn.started[-1]["input"]
    return state


def run_workflow(
    plane: Plane, state: dict[str, Any], waiter: Callable[[str], Answer] | None = None
) -> Execution:
    return machine(plane).run(state, waiter)


def open_ssh_envelope(
    group_id: str, *, name: str, at: datetime, rule_id: str | None = None
) -> dict[str, Any]:
    """The EventBridge event for AuthorizeSecurityGroupIngress that opens SSH to the world."""
    response = {"securityGroupRuleSet": {"items": [{"securityGroupRuleId": rule_id}]}} if rule_id else None
    return envelope(
        record(
            name,
            "ec2.amazonaws.com",
            "AuthorizeSecurityGroupIngress",
            identity=user("dev-priya"),
            request={"groupId": group_id, "ipPermissions": perm(22)},
            response=response,
            resources=[f"arn:aws:ec2:ap-southeast-2:111122223333:security-group/{group_id}"],
            at=at,
        )
    )


def latest_approval_id(plane: Plane) -> str:
    """The approval id the plane stored last, found the way the emailed link would carry it."""
    db = plane.aws.client("dynamodb")
    items = db.scan(TableName=plane.settings.table)["Items"]
    ids = [i["pk"]["S"].removeprefix("APPROVAL#") for i in items if i["pk"]["S"].startswith("APPROVAL#")]
    assert ids, "no approval was stored"
    return ids[-1]


def http_event(route: str, approval_id: str, email: str | None = "a@example.com") -> dict[str, Any]:
    """What API Gateway (HTTP API, payload 2.0) hands the approval function."""
    claims = {"email": email} if email else {}
    return {
        "routeKey": f"GET {route}",
        "queryStringParameters": {"id": approval_id},
        "requestContext": {"authorizer": {"jwt": {"claims": claims}}},
    }


def answer(plane: Plane, route: str, email: str | None = "a@example.com") -> Callable[[str], Answer]:
    """A waiter: a person clicks the emailed link, then the workflow sees what the click did."""
    approve = importlib.import_module("pathtrace.respond.handlers.approve_callback").handler

    def waiter(token: str) -> Answer:
        reply = approve(http_event(route, latest_approval_id(plane), email), None)
        plane.last_http = reply  # type: ignore[attr-defined]
        return plane.sfn.answers.get(token, ("timeout",))

    return waiter
