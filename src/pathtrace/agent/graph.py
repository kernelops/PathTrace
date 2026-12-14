"""The agent as a LangGraph `StateGraph` (phase S8, task S8.1; build.md Phase 8 step 6).

The nodes are the agent's own step functions, so this file adds a way of running them and no behaviour:

    START ──► investigate ──► propose ──► verify ──┬──► END
                                ▲                  │
                                └──────────────────┘   `Agent.route`

LangGraph is an optional dependency (`pip install pathtrace[agent]`). Importing this module without it
raises an `ImportError` that says so; the agent's plain loop needs nothing and gives the same result.
"""

from typing import TYPE_CHECKING

from pathtrace.agent.core import AgentState

if TYPE_CHECKING:
    from pathtrace.agent.core import Agent


def build_graph(agent: "Agent"):  # type: ignore[no-untyped-def]
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:
        raise ImportError("the LangGraph engine needs langgraph: pip install 'pathtrace[agent]'") from exc

    graph = StateGraph(AgentState)
    graph.add_node("investigate", agent.investigate)
    graph.add_node("propose", agent.propose)
    graph.add_node("verify", agent.verify)
    graph.add_edge(START, "investigate")
    graph.add_edge("investigate", "propose")
    graph.add_edge("propose", "verify")
    graph.add_conditional_edges("verify", agent.route, {"propose": "propose", "end": END})
    return graph.compile()


def run_graph(agent: "Agent", state: AgentState) -> AgentState:
    final: AgentState = build_graph(agent).invoke(state)
    return final
