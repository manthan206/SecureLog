from backend.detection.detector import detect_threats


def test_repeated_login_failures():

    events = []

    for i in range(3):
        events.append({
            "source_ip": "10.0.0.50",
            "timestamp": f"2026-12-01T10:00:0{i}+00:00",
            "method": "POST",
            "endpoint": "/login",
            "protocol": "HTTP/1.1",
            "status_code": 401,
            "response_size": 256
        })

    alerts = detect_threats(events)

    assert len(alerts) >= 1

    login_alerts = [
        alert
        for alert in alerts
        if alert["threat_type"] == "Repeated Login Failures"
    ]

    assert len(login_alerts) == 1
    assert login_alerts[0]["severity"] == "High"


def test_sql_injection_indicator():

    events = [
        {
            "source_ip": "10.0.0.60",
            "timestamp": "2026-12-01T10:00:00+00:00",
            "method": "GET",
            "endpoint": "/search?q=union%20select",
            "protocol": "HTTP/1.1",
            "status_code": 200,
            "response_size": 500
        }
    ]

    alerts = detect_threats(events)

    sql_alerts = [
        alert
        for alert in alerts
        if alert["threat_type"] == "SQL Injection Indicator"
    ]

    assert len(sql_alerts) == 1
    assert sql_alerts[0]["severity"] == "Critical"