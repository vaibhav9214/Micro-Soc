
import json

from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

from response_agent.config import LLM_MODEL, LLM_TEMPERATURE, HIGH_IMPACT_ACTIONS
from response_agent.schemas import Recommendation
from response_agent.state import AgentState
from response_agent.prompts import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE

def _get_llm():
    llm = ChatGoogleGenerativeAI(
        model=LLM_MODEL,
        temperature=LLM_TEMPERATURE,
    )
    return llm.with_structured_output(Recommendation)

def decision_node(state: AgentState) -> dict:
    detection = state["detection"]

    investigation_report = state.get("investigation_report")

    if investigation_report is None:
        investigation_text = "Investigation report unavailable."
    else:
        investigation_text = json.dumps(
            investigation_report,
            indent=2,
            default=str,
        )

    structured_llm = _get_llm()

    user_message = USER_PROMPT_TEMPLATE.format(
        event_id=detection.event_id,
        ip=detection.ip,
        attack_type=detection.attack_type,
        severity=detection.severity,
        score=detection.score,
        reason=detection.reason,
        investigation_report=investigation_text,
    )

    recommendation: Recommendation = structured_llm.invoke([
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=user_message),
    ])

    # High-impact actions must always require approval.
    if recommendation.action in HIGH_IMPACT_ACTIONS:
        recommendation.needs_approval = True

    approval_status = (
        "pending"
        if recommendation.needs_approval
        else "not_required"
    )

    return {
        "recommendation": recommendation,
        "approval_status": approval_status,
    }