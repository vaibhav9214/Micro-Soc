
"""Retrieve MicroSOC logs and run the Investigation Agent."""

from app.database.db import SessionLocal
from app.database.models import LogEvent


def run_investigation(detection_data: dict) -> dict:
    """
    Fetch related logs from SQLite and investigate the detection.

    Returns a structured investigation report.
    """

    # Import after the repository root has been added to sys.path.
    from investigation.agent import investigate

    source_ip = detection_data["ip"]

    with SessionLocal() as db:
        # Retrieve the 100 newest logs from the detected IP.
        log_records = (
            db.query(LogEvent)
            .filter(LogEvent.ip == source_ip)
            .order_by(LogEvent.time.desc())
            .limit(100)
            .all()
        )

        related_logs = [
            {
                "ip": log.ip,
                "method": log.method,
                "url": log.url,
                "status": log.status,
                "payload": log.payload,
                "label": log.label,
                "timestamp": log.time.isoformat() if log.time else None,
            }
            for log in log_records
        ]

    # Run the Investigation Agent after retrieving the logs.
    report = investigate(
        detection=detection_data,
        related_logs=related_logs,
    )

    return report.model_dump()
