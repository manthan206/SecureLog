
import re
from datetime import datetime


APACHE_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


def parse_log_line(line: str):
    match = APACHE_LOG_PATTERN.match(line.strip())

    if not match:
        return None

    data = match.groupdict()

    try:
        timestamp = datetime.strptime(
            data["timestamp"],
            "%d/%b/%Y:%H:%M:%S %z"
        )
    except ValueError:
        return None

    return {
        "source_ip": data["ip"],
        "timestamp": timestamp.isoformat(),
        "method": data["method"],
        "endpoint": data["url"],
        "protocol": data["protocol"],
        "status_code": int(data["status"]),
        "response_size": (
            int(data["size"])
            if data["size"].isdigit()
            else 0
        )
    }


def parse_log_file(content: str):
    events = []
    invalid_lines = 0

    for line in content.splitlines():
        if not line.strip():
            continue

        event = parse_log_line(line)

        if event:
            events.append(event)
        else:
            invalid_lines += 1

    return events, invalid_lines
