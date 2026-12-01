
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from pathlib import Path
from datetime import datetime


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)


def generate_security_report(logs, alerts, ml_alerts):

    filename = REPORT_DIR / "securelog_security_report.pdf"

    document = SimpleDocTemplate(
        str(filename),
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    content = []

    content.append(
        Paragraph("SecureLog Security Analysis Report", styles["Title"])
    )

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            f"Generated: {datetime.now().astimezone().strftime('%d-%m-%Y %H:%M:%S %Z')}",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 20))

    content.append(
        Paragraph("1. Executive Summary", styles["Heading2"])
    )

    summary = [
        ["Metric", "Count"],
        ["Total Log Events", str(len(logs))],
        ["Rule-Based Security Alerts", str(len(alerts))],
        ["ML Anomalies", str(len(ml_alerts))],
        [
            "Unique Source IPs",
            str(len(set(log["source_ip"] for log in logs)))
        ]
    ]

    summary_table = Table(summary, colWidths=[280, 150])

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16324F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    content.append(summary_table)
    content.append(Spacer(1, 20))

    content.append(
        Paragraph("2. Rule-Based Security Alerts", styles["Heading2"])
    )

    alert_data = [
        ["Source IP", "Threat Type", "Severity"]
    ]

    for alert in alerts:
        alert_data.append([
            alert["source_ip"],
            alert["threat_type"],
            alert["severity"]
        ])

    if len(alert_data) == 1:
        alert_data.append(["None", "No alerts found", "-"])

    alert_table = Table(
        alert_data,
        colWidths=[120, 220, 90],
        repeatRows=1
    )

    alert_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16324F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    content.append(alert_table)
    content.append(Spacer(1, 20))

    content.append(
        Paragraph("3. Machine Learning Anomalies", styles["Heading2"])
    )

    ml_data = [
        ["Source IP", "Anomaly Score"]
    ]

    for item in ml_alerts:
        ml_data.append([
            item["source_ip"],
            str(item["anomaly_score"])
        ])

    if len(ml_data) == 1:
        ml_data.append(["None", "No anomalies found"])

    ml_table = Table(ml_data, colWidths=[180, 180])

    ml_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16324F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    content.append(ml_table)
    content.append(Spacer(1, 20))

    content.append(
        Paragraph("4. Recommendations", styles["Heading2"])
    )

    recommendations = [
        "Review repeated authentication failures and verify legitimate user activity.",
        "Investigate unusual request patterns and source IP activity.",
        "Use rate limiting and account protection controls where appropriate.",
        "Validate and safely handle user-supplied input.",
        "Monitor application logs and periodically review security alerts."
    ]

    for recommendation in recommendations:
        content.append(
            Paragraph("• " + recommendation, styles["Normal"])
        )
        content.append(Spacer(1, 6))

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            "Note: Rule-based alerts indicate suspicious patterns. "
            "Isolation Forest identifies statistical anomalies. "
            "Neither result alone confirms a successful attack.",
            styles["Italic"]
        )
    )

    document.build(content)

    return filename
