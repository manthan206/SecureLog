from backend.parser.apache_parser import parse_log_line


def test_valid_apache_log_line():

    line = (
        '192.168.1.10 - - '
        '[01/Dec/2026:10:00:01 +0000] '
        '"GET /home HTTP/1.1" 200 1024'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["source_ip"] == "192.168.1.10"
    assert result["method"] == "GET"
    assert result["endpoint"] == "/home"
    assert result["status_code"] == 200
    assert result["response_size"] == 1024


def test_invalid_log_line():

    line = "This is not a valid Apache log entry"

    result = parse_log_line(line)

    assert result is None