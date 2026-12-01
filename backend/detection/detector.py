
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote
import json
import re


# Suspicious input patterns.
# These are used for defensive log analysis only.

SQL_PATTERNS = [
    r"union\s+select",
    r"or\s+1\s*=\s*1",
    r"drop\s+table",
    r"information_schema"
]

XSS_PATTERNS = [
    r"<\s*script",
    r"javascript\s*:",
    r"onerror\s*="
]

TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e"
]

SENSITIVE_ENDPOINTS = {
    "/admin",
    "/.env",
    "/phpmyadmin",
    "/backup",
    "/robots.txt"
}


def create_alert(ip, threat_type, severity, description, evidence):
    return {
        "source_ip": ip,
        "threat_type": threat_type,
        "severity": severity,
        "description": description,
        "evidence": json.dumps(evidence),
        "detected_at": datetime.now().astimezone().isoformat()
    }


def detect_threats(events):
    alerts = []

    failed_logins = defaultdict(list)
    not_found_events = defaultdict(list)
    scanned_endpoints = defaultdict(set)

    # Analyze each event.
    for event in events:
        ip = event["source_ip"]
        endpoint = unquote(event["endpoint"]).lower()
        status = event["status_code"]
        method = event["method"]

        normalized_endpoint = endpoint.lower()

        # 1. Collect failed login attempts.
        if (
            normalized_endpoint.startswith("/login")
            and method == "POST"
            and status in (401, 403)
        ):
            failed_logins[ip].append(event)

        # 2. Collect 404 errors.
        if status == 404:
            not_found_events[ip].append(event)

        # 3. Identify sensitive endpoint access.
        if normalized_endpoint.split("?")[0] in SENSITIVE_ENDPOINTS:
            scanned_endpoints[ip].add(endpoint)

        # 4. Check suspicious SQL input.
        if any(re.search(p, endpoint, re.IGNORECASE)
               for p in SQL_PATTERNS):
            alerts.append(create_alert(
                ip,
                "SQL Injection Indicator",
                "Critical",
                "Suspicious SQL-related input detected in request URL.",
                {"endpoint": endpoint}
            ))

        # 5. Check suspicious XSS input.
        if any(re.search(p, endpoint, re.IGNORECASE)
               for p in XSS_PATTERNS):
            alerts.append(create_alert(
                ip,
                "XSS Indicator",
                "High",
                "Suspicious script-related input detected in request URL.",
                {"endpoint": endpoint}
            ))

        # 6. Check directory traversal indicators.
        if any(re.search(p, endpoint, re.IGNORECASE)
               for p in TRAVERSAL_PATTERNS):
            alerts.append(create_alert(
                ip,
                "Directory Traversal Indicator",
                "High",
                "Suspicious path traversal pattern detected.",
                {"endpoint": endpoint}
            ))

    # 7. Repeated login failures.
    for ip, records in failed_logins.items():
        if len(records) >= 3:
            alerts.append(create_alert(
                ip,
                "Repeated Login Failures",
                "High",
                "Three or more failed login requests were recorded.",
                {
                    "failed_attempts": len(records),
                    "endpoints": [
                        record["endpoint"] for record in records
                    ]
                }
            ))

    # 8. Excessive 404 responses.
    for ip, records in not_found_events.items():
        if len(records) >= 5:
            alerts.append(create_alert(
                ip,
                "Possible Endpoint Enumeration",
                "Medium",
                "Multiple unavailable-resource requests were recorded.",
                {"404_count": len(records)}
            ))

    # 9. Sensitive endpoint scanning.
    for ip, endpoints in scanned_endpoints.items():
        if len(endpoints) >= 3:
            alerts.append(create_alert(
                ip,
                "Sensitive Endpoint Scanning",
                "Medium",
                "Requests to multiple sensitive endpoints were recorded.",
                {"endpoints": sorted(endpoints)}
            ))

    return alerts
