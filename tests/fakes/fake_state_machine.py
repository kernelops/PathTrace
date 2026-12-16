"""Fake Step Functions: runs the real `statemachine.asl.json` in-process against real handler functions.

Moto does not execute state machines. This does, for the part of the language the response workflow uses:
Task (a Lambda ARN, or `lambda:invoke.waitForTaskToken`), Choice, Succeed and Fail; `Parameters` with `.$`
paths and `$$.Task.Token`; `ResultPath`; `Catch`. It does not run `Retry` (the infra test checks that every
Task has one) and it does not model time: a wait ends with whatever the test's `waiter` says.

    machine = FakeStateMachine(definition, {"NotifyFnArn": handler, ...})
    result = machine.run(state, waiter=lambda token: ("success", {"approved": True}))
    result.status, result.path, result.output

`FakeStepFunctions` is the boto3 client stand-in the handlers talk to: `start_execution` records the call,
and `send_task_success` and `send_task_failure` hand the answer to the waiting execution.
"""

import copy
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from botocore.exceptions import ClientError

Answer = tuple[Any, ...]  # ("success", output) | ("failure", error, cause) | ("timeout",)


class TaskFailure(Exception):
    def __init__(self, error: str, cause: str = "") -> None:
        super().__init__(f"{error}: {cause}")
        self.error, self.cause = error, cause


@dataclass
class Execution:
    status: str  # SUCCEEDED or FAILED
    path: list[str] = field(default_factory=list)
    output: dict[str, Any] = field(default_factory=dict)
    error: str = ""


def _get(data: Any, path: str, context: Mapping[str, Any]) -> Any:
    if path.startswith("$$."):
        node: Any = context
        parts = path[3:].split(".")
    elif path == "$":
        return copy.deepcopy(data)
    else:
        node, parts = data, path[2:].split(".")
    for part in parts:
        node = node[part]
    return copy.deepcopy(node)


def _resolve(template: Any, data: Any, context: Mapping[str, Any]) -> Any:
    if isinstance(template, Mapping):
        out: dict[str, Any] = {}
        for key, value in template.items():
            if key.endswith(".$"):
                out[key[:-2]] = _get(data, value, context)
            else:
                out[key] = _resolve(value, data, context)
        return out
    return template


def _put(data: Any, path: str, value: Any) -> Any:
    if path == "$":
        return value
    node = data
    parts = path[2:].split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value
    return data


class FakeStateMachine:
    def __init__(
        self, definition: Mapping[str, Any], functions: Mapping[str, Callable[[Any, Any], Any]]
    ) -> None:
        self.states: Mapping[str, Any] = definition["States"]
        self.start: str = definition["StartAt"]
        self.functions = functions

    def _function(self, arn: str) -> Callable[[Any, Any], Any]:
        name = re.fullmatch(r"\$\{(\w+)\}", arn)
        if not name or name.group(1) not in self.functions:
            raise KeyError(f"no function is wired to {arn}")
        return self.functions[name.group(1)]

    def _call(self, fn: Callable[[Any, Any], Any], payload: Any) -> Any:
        try:
            return fn(copy.deepcopy(payload), None)
        except TaskFailure:
            raise
        except Exception as exc:  # the way Lambda reports a raised exception
            raise TaskFailure(type(exc).__name__, str(exc)) from exc

    def _task(self, spec: Mapping[str, Any], data: Any, waiter: Callable[[str], Answer] | None) -> Any:
        token = f"token-{id(spec)}"
        context = {"Task": {"Token": token}}
        params = _resolve(spec["Parameters"], data, context) if "Parameters" in spec else data
        if spec["Resource"].endswith("lambda:invoke.waitForTaskToken"):
            self._call(self._function(params["FunctionName"]), params["Payload"])
            if waiter is None:
                raise AssertionError("the workflow waited for an answer and the test gave none")
            answer = waiter(token)
            if answer[0] == "success":
                return answer[1]
            if answer[0] == "failure":
                raise TaskFailure(answer[1], answer[2])
            raise TaskFailure("States.Timeout", "")
        return self._call(self._function(spec["Resource"]), params)

    @staticmethod
    def _choose(spec: Mapping[str, Any], data: Any) -> str:
        for rule in spec["Choices"]:
            try:
                value = _get(data, rule["Variable"], {})
            except KeyError:
                continue
            if "BooleanEquals" in rule and value is rule["BooleanEquals"]:
                return str(rule["Next"])
            if "StringEquals" in rule and value == rule["StringEquals"]:
                return str(rule["Next"])
        return str(spec["Default"])

    def run(self, state: dict[str, Any], waiter: Callable[[str], Answer] | None = None) -> Execution:
        data: Any = copy.deepcopy(state)
        name, path = self.start, []
        for _ in range(100):  # a loop in the definition would otherwise hang the test
            spec = self.states[name]
            path.append(name)
            kind = spec["Type"]
            if kind == "Succeed":
                return Execution("SUCCEEDED", path, data)
            if kind == "Fail":
                return Execution("FAILED", path, data, spec["Error"])
            if kind == "Choice":
                name = self._choose(spec, data)
                continue
            try:
                result = self._task(spec, data, waiter)
            except TaskFailure as failure:
                catch = next(
                    (
                        c
                        for c in spec.get("Catch", [])
                        if {failure.error, "States.ALL"} & set(c["ErrorEquals"])
                    ),
                    None,
                )
                if catch is None:
                    return Execution("FAILED", path, data, failure.error)
                data = _put(data, catch["ResultPath"], {"Error": failure.error, "Cause": failure.cause})
                name = catch["Next"]
                continue
            data = _put(data, spec.get("ResultPath", "$"), result)
            name = spec["Next"]
        raise AssertionError(f"the state machine did not finish: {path[-5:]}")


class FakeStepFunctions:
    """What `boto3.client("stepfunctions")` does for the handlers, without a service behind it."""

    def __init__(self) -> None:
        self.started: list[dict[str, Any]] = []
        self.answers: dict[str, Answer] = {}
        self.expired: set[str] = set()

    def start_execution(self, *, stateMachineArn: str, name: str, input: str) -> dict[str, str]:  # noqa: A002, N803
        if any(e["name"] == name for e in self.started):
            raise ClientError(
                {"Error": {"Code": "ExecutionAlreadyExists", "Message": name}}, "StartExecution"
            )
        self.started.append({"arn": stateMachineArn, "name": name, "input": json.loads(input)})
        return {"executionArn": f"arn:aws:states:::execution:{name}"}

    def _answer(self, token: str, answer: Answer) -> dict[str, Any]:
        if token in self.expired:
            raise ClientError({"Error": {"Code": "TaskTimedOut", "Message": token}}, "SendTask")
        self.answers[token] = answer
        return {}

    def send_task_success(self, *, taskToken: str, output: str) -> dict[str, Any]:  # noqa: N803
        return self._answer(taskToken, ("success", json.loads(output)))

    def send_task_failure(self, *, taskToken: str, error: str = "", cause: str = "") -> dict[str, Any]:  # noqa: N803
        return self._answer(taskToken, ("failure", error, cause))
