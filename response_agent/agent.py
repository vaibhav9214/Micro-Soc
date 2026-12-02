
from langgraph.types import Command

from response_agent.schemas import Detection
from response_agent.graph import response_graph


def process_detection(
    detection_data: dict,
    investigation_report: dict | None = None,
) -> dict:
    detection = Detection(**detection_data)
    incident_id = f"inc_{detection.event_id}"

    initial_state = {
        "detection": detection,
        "investigation_report": investigation_report,
        "recommendation": None,
        "approval_status": "pending",
        "action_result": None,
        "error": None,
    }

    config = {
        "configurable": {
            "thread_id": incident_id
        }
    }

    result = response_graph.invoke(initial_state, config=config)

    recommendation = result["recommendation"]

    return {
        "incident_id": incident_id,
        "recommendation": recommendation.model_dump(),
        "approval_status": result["approval_status"],
        "action_result": result.get("action_result"),
        "paused_for_approval": result["approval_status"] == "pending",
        "investigation_report": investigation_report,
    }


def submit_approval(
    incident_id: str,
    decision: str,
) -> dict:
    """Resume an interrupted response-agent graph after human approval."""

    if decision not in ("approved", "rejected"):
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    config = {
        "configurable": {
            "thread_id": incident_id
        }
    }

    # Resume the same graph execution that paused for human approval.
    result = response_graph.invoke(
        Command(resume={"decision": decision}),
        config=config,
    )

    recommendation = result.get("recommendation")

    return {
        "incident_id": incident_id,
        "recommendation": (
            recommendation.model_dump()
            if recommendation is not None
            else None
        ),
        "approval_status": result.get("approval_status"),
        "action_result": result.get("action_result"),
        "paused_for_approval": result.get("approval_status") == "pending",
        "investigation_report": result.get("investigation_report"),
    }
