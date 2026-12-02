
from typing import Any, Optional
from pydantic import BaseModel, Field


class DetectionIn(BaseModel):
    event_id: str
    ip: str
    attack_type: str
    severity: str = "medium"
    score: float = 0.0
    reason: str = ""


class InvestigationEvidence(BaseModel):
    description: str
    source: str = "log"
    timestamp: Optional[str] = None
    matched: bool = False


class InvestigationOut(BaseModel):
    incident_id: str
    attack_type: str
    source_ip: str
    severity: str
    confidence: float
    risk_level: str
    summary: str
    evidence: list[InvestigationEvidence] = Field(default_factory=list)
    related_log_count: int = 0
    recommendations: list[str] = Field(default_factory=list)
    status: str = "completed"
    metadata: dict[str, Any] = Field(default_factory=dict)
