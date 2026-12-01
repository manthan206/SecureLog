from backend.ml.anomaly_detector import detect_anomalies

def test_ml_anomaly_detection():
    events = []

    for i in range(10):
        events.append({
            "source_ip": "10.0.0.1",
            "timestamp": f"2026-12-01T10:00:{i:02d}+00:00",
            "method": "GET",
            "endpoint": "/home",
            "protocol": "HTTP/1.1",
            "status_code": 200,
            "response_size": 1000
        })

    for i in range(20):
        events.append({
            "source_ip": "10.0.0.99",
            "timestamp": f"2026-12-01T10:01:{i:02d}+00:00",
            "method": "GET",
            "endpoint": f"/page{i}",
            "protocol": "HTTP/1.1",
            "status_code": 404,
            "response_size": 100
        })

    anomalies = detect_anomalies(events)

    assert isinstance(anomalies, list)