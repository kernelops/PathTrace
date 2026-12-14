"""The agent: investigate with read-only tools, propose a patch, let the verifier decide (phase S8, task
S8.1).

    investigate ──► propose ──► verify ──► done   (the verifier passed the patch, or three attempts are used)
                      ▲           │
                      └───────────┘  the verifier's reasons go back to the model

Three rules hold everywhere in this file:

* **The model never decides.** It proposes. `verify` calls `Verifier.run_detailed`, which is plain code, and
  a patch is accepted only if that passes. The model's rationale is stored for people and never read by any
  check.
* **The model does not choose its own identity.** The agent writes `patch_id`, `target_path` and `generator`;
  the model supplies only `ops` and `rationale`. A model that names another path or calls itself `baseline`
  changes nothing.
* **No credentials.** `run` hides every AWS credential source before it starts and refuses to start if boto3
  can still authenticate (`agent/sandbox.py`). The tools hold a snapshot and a graph, not a client.

The three step functions (`investigate`, `propose`, `verify`) and the router are the whole graph.
`run(engine="plain")` walks them in a loop with no dependencies, which is what the tests and CI use.
`run(engine="langgraph")` wires the same functions into a LangGraph `StateGraph` (`agent/graph.py`, needs
`pip install pathtrace[agent]`).
"""

import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict

from pathtrace.agent import prompt
from pathtrace.agent.providers.base import ProviderError, Usage
from pathtrace.agent.sandbox import without_aws_credentials
from pathtrace.agent.tools import Tools, clean
from pathtrace.patch.dsl import TypedPatch
from pathtrace.schemas import Alert, Event
from pathtrace.verify.checks import Run, Verifier
from pathtrace.verify.result import Verdict

MAX_ATTEMPTS = 3


@dataclass
class Attempt:
    patch: dict[str, Any] | None  # what was proposed (None when the model gave no usable answer)
    verdict: Verdict | None
    note: str = ""


class AgentState(TypedDict, total=False):
    path_id: str
    path: dict[str, Any]  # the path summary the model starts with
    results: list[dict[str, Any]]  # what each tool returned
    calls: int
    attempts: list[dict[str, Any]]  # rejected attempts and why, for the model's next try
    log: list[Attempt]  # every attempt with its verdict, for the result
    made: int  # how many patches have been proposed
    data: dict[str, Any] | None  # the last patch, as the model proposed it
    run: Run | None
    done: bool
    transcript: list[dict[str, Any]]


@dataclass
class AgentResult:
    path_id: str
    verified: bool
    run: Run | None
    attempts: list[Attempt] = field(default_factory=list)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    tool_calls: int = 0
    usage: Usage = field(default_factory=Usage)

    @property
    def patch(self) -> TypedPatch | None:
        """The patch the verifier accepted, or None."""
        return self.run.patch if self.verified and self.run is not None else None

    @property
    def first_try(self) -> bool:
        return self.verified and len(self.attempts) == 1


class Agent:
    def __init__(
        self,
        verifier: Verifier,
        provider: Any,
        *,
        events: Iterable[Event] = (),
        alerts: Iterable[Alert] = (),
        max_attempts: int = MAX_ATTEMPTS,
        max_tool_calls: int = prompt.MAX_TOOL_CALLS,
    ) -> None:
        self.verifier = verifier
        self.provider = provider
        self.events = list(events)
        self.alerts = list(alerts)
        self.max_attempts = max_attempts
        self.max_tool_calls = max_tool_calls
        self.tools: Tools | None = None
        self._usage = Usage()

    # ---------- the graph ----------

    def start(self, path_id: str) -> AgentState:
        self.tools = Tools(
            self.verifier.snapshot,
            self.verifier.before_graph,
            self.verifier.before_paths,
            default_path=path_id,
            events=self.events,
            alerts=self.alerts,
        )
        self._usage = Usage()
        return {
            "path_id": path_id,
            "path": self.tools.get_path(path_id),
            "results": [],
            "calls": 0,
            "attempts": [],
            "log": [],
            "made": 0,
            "data": None,
            "run": None,
            "done": False,
            "transcript": [],
        }

    def investigate(self, state: AgentState) -> AgentState:
        """Let the model call tools, up to the limit, then finish."""
        assert self.tools is not None
        while state["calls"] < self.max_tool_calls:
            messages = prompt.investigate_messages(
                state["path"], state["results"], self.max_tool_calls - state["calls"]
            )
            try:
                reply = self._ask(
                    state, f"investigate#{state['calls'] + 1}", messages, prompt.INVESTIGATE_SCHEMA
                )
            except ProviderError as exc:
                state["results"].append({"error": f"the model gave no answer: {exc}"})
                break
            if reply.get("action") != "tool":
                break
            args = reply.get("args") if isinstance(reply.get("args"), Mapping) else {}
            state["results"].append(
                {
                    "tool": clean(str(reply.get("tool"))),
                    "args": clean(args),
                    "result": self.tools.call(reply.get("tool"), args),
                }
            )
            state["calls"] += 1
        return state

    def propose(self, state: AgentState) -> AgentState:
        number = state["made"] + 1
        messages = prompt.propose_messages(
            state["path"], state["results"], state["attempts"], number, self.max_attempts
        )
        state["made"] = number
        try:
            reply = self._ask(state, f"propose#{number}", messages, prompt.PROPOSAL_SCHEMA)
        except ProviderError as exc:
            note = f"you gave no usable answer: {exc}"
            state["data"] = None
            state["attempts"].append({"ops": None, "verifier_feedback": note})
            state["log"].append(Attempt(None, None, note))
            return state
        rationale = reply.get("rationale")
        state["data"] = {
            "patch_id": f"pt-{state['path_id'].removeprefix('path-')}-agent-{number}",
            "target_path": state["path_id"],
            "generator": "agent",
            "rationale": rationale if isinstance(rationale, str) else "",
            "ops": reply.get("ops"),
        }
        return state

    def verify(self, state: AgentState) -> AgentState:
        data = state["data"]
        if data is None:  # the model gave no answer; propose already recorded why
            state["run"] = None
        else:
            run = self.verifier.run_detailed(data)
            state["run"] = run
            state["log"].append(Attempt(data, run.verdict, str(run.verdict.feedback)))
            if not run.verdict.passed:
                state["attempts"].append(
                    {"ops": clean(data.get("ops")), "verifier_feedback": str(run.verdict.feedback)}
                )
        state["done"] = (
            bool(state["run"] and state["run"].verdict.passed) or state["made"] >= self.max_attempts
        )
        return state

    def route(self, state: AgentState) -> Literal["propose", "end"]:
        return "end" if state["done"] else "propose"

    # ---------- running it ----------

    def run(self, path_id: str, engine: Literal["plain", "langgraph"] = "plain") -> AgentResult:
        if path_id not in {p.path_id for p in self.verifier.before_paths}:
            raise KeyError(f"no path {path_id} in this snapshot")
        with without_aws_credentials():
            state = self.start(path_id)
            if engine == "langgraph":
                from pathtrace.agent.graph import run_graph

                state = run_graph(self, state)
            else:
                state = self.investigate(state)
                while True:
                    state = self.verify(self.propose(state))
                    if self.route(state) == "end":
                        break
        return self._result(state)

    def _result(self, state: AgentState) -> AgentResult:
        run = state["run"]
        return AgentResult(
            path_id=state["path_id"],
            verified=bool(run and run.verdict.passed),
            run=run,
            attempts=state["log"],
            transcript=state["transcript"],
            tool_calls=state["calls"],
            usage=self._usage,
        )

    # ---------- talking to the model ----------

    def _ask(
        self, state: AgentState, step: str, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {"step": step, "messages": [dict(m) for m in messages]}
        state["transcript"].append(entry)
        started = time.perf_counter()
        try:
            reply = self.provider.complete(messages, schema)
        except ProviderError as exc:
            entry["error"] = str(exc)
            self._count(entry, started)
            raise
        entry["response"] = reply
        self._count(entry, started)
        if not isinstance(reply, dict):
            raise ProviderError("the model's answer is not a JSON object")
        return reply

    def _count(self, entry: dict[str, Any], started: float) -> None:
        seconds = time.perf_counter() - started
        last = getattr(self.provider, "last_usage", None)
        prompt_tokens = last.prompt_tokens if last is not None else 0
        completion_tokens = last.completion_tokens if last is not None else 0
        entry["seconds"], entry["prompt_tokens"], entry["completion_tokens"] = (
            round(seconds, 4),
            prompt_tokens,
            completion_tokens,
        )
        self._usage = Usage(
            self._usage.prompt_tokens + prompt_tokens,
            self._usage.completion_tokens + completion_tokens,
            self._usage.seconds + seconds,
        )
