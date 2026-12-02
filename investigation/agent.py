
from typing import Any

from investigation.schemas import (
    DetectionIn,
    InvestigationEvidence,
    InvestigationOut,
)


def normalize_detection(
    detection: DetectionIn | dict[str, Any],
) -> DetectionIn:
    if isinstance(detection, DetectionIn):
        return detection

    return DetectionIn.model_validate(detection)


def investigate(
    detection: DetectionIn | dict[str, Any],
    related_logs: list[dict[str, Any]] | None = None,
) -> InvestigationOut:

    detection = normalize_detection(detection)
    related_logs = related_logs or []

    attack_type = detection.attack_type.lower()
    source_ip = detection.ip

    # Keep logs associated with the detected source IP.
    relevant_logs = [
        log for log in related_logs
        if str(log.get("ip", log.get("source_ip", ""))) == source_ip
    ]

    evidence = []

    # Collect evidence from relevant logs.
    for log in relevant_logs:
        evidence.append(
            InvestigationEvidence(
                description=" | ".join(
                str(log.get(field, ""))
                for field in ("method", "url", "payload", "status")
                if log.get(field) is not None
            ) or str(log.get("message", "Related security event observed")),
                source="security_log",
                timestamp=str(log.get("timestamp", "")) or None,
                matched=False,
            )
        )

    messages = [
    " ".join(
        str(log.get(field, ""))
        for field in ("message", "payload", "url", "method", "label")
    ).lower()
    for log in relevant_logs
]

    # Attack-specific investigation.
    if "sql" in attack_type:
        indicators = [
            "union select",
            "drop table",
            "or 1=1",
            "information_schema",
        ]

        matched = [
            indicator
            for indicator in indicators
            if any(indicator in message for message in messages)
        ]

        attack_summary = (
            "SQL injection indicators found in related logs."
            if matched
            else "SQL injection detection received; matching payload evidence was not found."
        )

    elif "xss" in attack_type:
        indicators = [
            "<script",
            "javascript:",
            "onerror=",
            "onload=",
        ]

        matched = [
            indicator
            for indicator in indicators
            if any(indicator in message for message in messages)
        ]

        attack_summary = (
            "Cross-site scripting indicators found in related logs."
            if matched
            else "XSS detection received; matching payload evidence was not found."
        )

    elif "brute" in attack_type:
        failed_attempts = [
            log for log in relevant_logs
            if any(
                term in str(log).lower()
                for term in ["failed", "invalid password", "login failure"]
            )
        ]

        matched = [f"{len(failed_attempts)} failed login events observed"]

        attack_summary = (
            "Repeated failed login activity observed."
            if len(failed_attempts) >= 5
            else "Brute-force detection received; limited failed-login evidence found."
        )

    elif "traffic" in attack_type or "spike" in attack_type:
        matched = [f"{len(relevant_logs)} related requests observed"]

        attack_summary = (
            "High request activity observed in related logs."
            if len(relevant_logs) >= 10
            else "Traffic anomaly detected; additional request evidence may be needed."
        )

    else:
        matched = []
        attack_summary = (
            f"Detection received for attack type: {detection.attack_type}."
        )

    # Add attack-specific findings to the evidence.
    for item in matched:
        evidence.append(
            InvestigationEvidence(
                description=item,
                source="investigation_rule",
                matched=True,
            )
        )

    # Calculate confidence and risk.
    
    base_confidence = max(0.0, min(float(detection.score), 1.0))

    evidence_bonus = min(len(relevant_logs) * 0.01, 0.10)
    confidence = min(base_confidence + evidence_bonus, 1.0)

    severity = detection.severity.lower()

    if severity == "critical":
        risk_level = "critical"
    elif severity == "high":
        risk_level = "high"
    elif severity == "medium":
        risk_level = "medium"
    elif confidence >= 0.9:
        risk_level = "critical"
    elif confidence >= 0.7:
        risk_level = "high"
    elif confidence >= 0.4:
        risk_level = "medium"
    else:
        risk_level = "low"


    recommendations = [
        "Review the supporting security logs.",
        "Correlate the source IP with other security events.",
        "Escalate the investigation if additional suspicious activity is found.",
    ]

    if not relevant_logs:
        recommendations.insert(
            0,
            "Collect additional logs before making a high-confidence conclusion."
        )

    summary = (
        f"{attack_summary} "
        f"Found {len(relevant_logs)} related log entries "
        f"for source IP {source_ip}."
    )

    return InvestigationOut(
        incident_id=f"inc_{detection.event_id}",
        attack_type=detection.attack_type,
        source_ip=source_ip,
        severity=detection.severity,
        confidence=round(confidence, 2),
        risk_level=risk_level,
        summary=summary,
        evidence=evidence,
        related_log_count=len(relevant_logs),
        recommendations=recommendations,
        status="completed",
        metadata={
            "matched_indicators": matched,
            "analysis_type": "rule_based",
        },
    )
