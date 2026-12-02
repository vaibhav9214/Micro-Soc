
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

from response_agent.state import AgentState
from response_agent.decision import decision_node
from response_agent.approval import approval_node
from response_agent.actions import execute_action_node


def route_after_decision(state: AgentState) -> str:
    if state["recommendation"].needs_approval:
        return "approval"
    return "execute_action"


def route_after_approval(state: AgentState) -> str:
    if state["approval_status"] == "approved":
        return "execute_action"
    return "end"


def build_graph():
    builder = StateGraph(AgentState)

    builder.add_node("decision", decision_node)
    builder.add_node("approval", approval_node)
    builder.add_node("execute_action", execute_action_node)

    builder.add_edge(START, "decision")

    builder.add_conditional_edges(
        "decision",
        route_after_decision,
        {
            "approval": "approval",
            "execute_action": "execute_action",
        },
    )

    # Only an approved action can reach the execution node.
    builder.add_conditional_edges(
        "approval",
        route_after_approval,
        {
            "execute_action": "execute_action",
            "end": END,
        },
    )

    builder.add_edge("execute_action", END)

    checkpointer = MemorySaver()
    return builder.compile(checkpointer=checkpointer)


response_graph = build_graph()
