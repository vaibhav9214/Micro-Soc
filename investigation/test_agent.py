
from investigation.agent import investigate


def test_sql_injection_investigation():
    detection = {
        "event_id": "101",
        "ip": "192.168.1.10",
        "attack_type": "sql_injection",
        "severity": "high",
        "score": 0.85,
        "reason": "SQL injection detected",
    }

    logs = [
        {
            "ip": "192.168.1.10",
            "message": "UNION SELECT username FROM users",
            "timestamp": "2026-12-02T10:00:00",
        }
    ]

    result = investigate(detection, logs)

    assert result.attack_type == "sql_injection"
    assert result.source_ip == "192.168.1.10"
    assert result.risk_level == "high"
    assert result.related_log_count == 1
    assert result.status == "completed"


def test_brute_force_investigation():
    detection = {
        "event_id": "102",
        "ip": "192.168.1.20",
        "attack_type": "brute_force",
        "severity": "high",
        "score": 0.8,
        "reason": "Repeated login failures",
    }

    logs = [
        {
            "ip": "192.168.1.20",
            "message": "Failed login attempt",
        }
        for _ in range(8)
    ]

    result = investigate(detection, logs)

    assert result.related_log_count == 8
    assert result.risk_level == "high"


def test_xss_investigation():
    detection = {
        "event_id": "103",
        "ip": "192.168.1.30",
        "attack_type": "xss",
        "severity": "medium",
        "score": 0.7,
        "reason": "XSS detected",
    }

    logs = [
        {
            "ip": "192.168.1.30",
            "message": "<script>alert('test')</script>",
        }
    ]

    result = investigate(detection, logs)

    assert result.attack_type == "xss"
    assert result.related_log_count == 1


def test_no_related_logs():
    detection = {
        "event_id": "104",
        "ip": "192.168.1.40",
        "attack_type": "sql_injection",
        "severity": "medium",
        "score": 0.5,
        "reason": "Suspicious request",
    }

    result = investigate(detection, [])

    assert result.related_log_count == 0
    assert result.status == "completed"
    assert len(result.recommendations) > 0


def test_unrelated_ip_logs_are_ignored():
    detection = {
        "event_id": "105",
        "ip": "192.168.1.50",
        "attack_type": "sql_injection",
        "severity": "medium",
        "score": 0.5,
    }

    logs = [
        {
            "ip": "192.168.1.99",
            "message": "UNION SELECT username FROM users",
        }
    ]

    result = investigate(detection, logs)

    assert result.related_log_count == 0
