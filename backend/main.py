
import json
from datetime import datetime

from backend.ml.anomaly_detector import detect_anomalies

from backend.database import (
    initialize_ml_table,
    clear_ml_alerts,
    save_ml_alerts,
    get_ml_alerts
)
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from backend.services.report_service import generate_security_report
from backend.database import (
    initialize_database,
    save_events,
    get_all_events
)

from backend.parser.apache_parser import parse_log_file
from backend.database import (
    initialize_alert_table,
    clear_alerts,
    save_alerts,
    get_all_alerts
)

from backend.detection.detector import detect_threats

app = FastAPI(
    title="SecureLog",
    description="Security Log Analyzer & Threat Detection Dashboard",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5500"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"]
)


@app.on_event("startup")
def startup():
    initialize_database()
    initialize_alert_table()
    initialize_ml_table()


@app.get("/")
def root():
    return {
        "application": "SecureLog",
        "status": "running"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/api/upload-logs")
async def upload_logs(file: UploadFile = File(...)):

    if not file.filename.lower().endswith(".log"):
        raise HTTPException(
            status_code=400,
            detail="Only .log files are accepted"
        )

    content = await file.read(5 * 1024 * 1024 + 1)

    if len(content) > 5 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="Maximum file size is 5 MB"
        )

    try:
        text_content = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Log file must use UTF-8 encoding"
        )

    events, invalid_lines = parse_log_file(text_content)

    if not events:
        raise HTTPException(
            status_code=400,
            detail="No valid Apache log entries found"
        )

    save_events(events)

    return {
        "message": "Log file analyzed successfully",
        "filename": file.filename,
        "total_events": len(events),
        "invalid_lines": invalid_lines
    }


@app.get("/api/logs")
def get_logs():
    return get_all_events()
@app.post("/api/detect-threats")
def run_threat_detection():

    events = get_all_events(limit=5000)

    clear_alerts()

    alerts = detect_threats(events)

    if alerts:
        save_alerts(alerts)

    return {
        "message": "Threat detection completed",
        "total_events_analyzed": len(events),
        "total_alerts": len(alerts),
        "alerts": alerts
    }


@app.get("/api/alerts")
def get_alerts():
    return get_all_alerts()

@app.post("/api/run-ml-analysis")
def run_ml_analysis():

    events = get_all_events(limit=5000)

    anomalies = detect_anomalies(events)

    clear_ml_alerts()

    timestamp = datetime.now().astimezone().isoformat()

    ml_alerts = []

    for anomaly in anomalies:
        ml_alerts.append({
            "source_ip": anomaly["source_ip"],
            "anomaly_score": anomaly["anomaly_score"],
            "features": json.dumps(anomaly["features"]),
            "description": anomaly["description"],
            "detected_at": timestamp
        })

    if ml_alerts:
        save_ml_alerts(ml_alerts)

    return {
        "message": "ML anomaly analysis completed",
        "total_events_analyzed": len(events),
        "total_ips_analyzed": len({
            event["source_ip"] for event in events
        }),
        "total_anomalies": len(ml_alerts),
        "anomalies": anomalies
    }


@app.get("/api/ml-alerts")
def get_ml_analysis_alerts():
    return get_ml_alerts()

@app.get("/api/generate-report")
def generate_report():

    logs = get_all_events(limit=5000)
    alerts = get_all_alerts()
    ml_alerts = get_ml_alerts()

    report_path = generate_security_report(
        logs,
        alerts,
        ml_alerts
    )

    return FileResponse(
        path=report_path,
        media_type="application/pdf",
        filename="SecureLog_Security_Report.pdf"
    )