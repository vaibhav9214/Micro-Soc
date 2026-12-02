
from typing import Optional, TypedDict, Literal
from response_agent.schemas import Detection, Recommendation

class AgentState(TypedDict):
    detection: Detection
    investigation_report: Optional[dict]
    recommendation: Optional[Recommendation]

    # Human-in-the-loop and MCP tool execution
    approval_status: Literal["pending", "approved", "rejected", "not_required"]
    action_result: Optional[dict]
    error: Optional[str]