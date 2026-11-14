"""Unit tests for Apache web log extraction."""

from datetime import UTC, datetime
from pathlib import Path

from argus.ingestion.web_parser import (
    extract_apache_fields,
    parse_web_file,
    parse_web_line,
)
from argus.models.schema import Outcome

VALID_200 = (
    '127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "GET / HTTP/1.1" 200 10926 "-" "curl/7.81.0"'
)

VALID_404 = (
    "127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "
    '"GET /nonexistent-page HTTP/1.1" 404 432 '
    '"-" "curl/7.81.0"'
)


def test_successful_http_request():
    fields = extract_apache_fields(VALID_200)

    assert fields is not None
    assert fields["source_ip"] == "127.0.0.1"
    assert fields["http_method"] == "GET"
    assert fields["http_status_code"] == 200


def test_http_404():
    fields = extract_apache_fields(VALID_404)

    assert fields is not None
    assert fields["url_original"] == "/nonexistent-page"
    assert fields["http_status_code"] == 404


def test_timezone_conversion():
    fields = extract_apache_fields(VALID_200)

    assert fields is not None
    assert fields["timestamp"] == datetime(2026, 11, 13, 21, 35, 44, tzinfo=UTC)


def test_invalid_log():
    assert extract_apache_fields("invalid log line") is None


def test_empty_line():
    assert extract_apache_fields("") is None


def test_unsupported_request():
    line = '127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "BADREQUEST" 400 0 "-" "-"'

    assert extract_apache_fields(line) is None


def test_parse_web_line_success():
    line = '127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "GET / HTTP/1.1" 200 10926 "-" "curl/7.81.0"'

    event = parse_web_line(line)

    assert event is not None
    assert event.dataset == "apache.access"
    assert event.action == "http_request"
    assert event.category == ["web"]
    assert event.type == ["access"]
    assert event.outcome == Outcome.SUCCESS
    assert event.http_method == "GET"
    assert event.http_status_code == 200


def test_parse_web_line_failure():
    line = (
        '127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "GET /admin HTTP/1.1" 404 432 "-" "curl/7.81.0"'
    )

    event = parse_web_line(line)

    assert event is not None
    assert event.outcome == Outcome.FAILURE
    assert event.url_original == "/admin"
    assert event.source_ip == "127.0.0.1"


def test_parse_web_line_invalid():
    assert parse_web_line("invalid Apache record") is None


def test_parse_web_file(tmp_path: Path):
    log_file = tmp_path / "access.log"

    log_file.write_text(
        "127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "
        '"GET / HTTP/1.1" 200 100 "-" "curl/7.81.0"\n'
        "127.0.0.1 - - [13/Nov/2026:22:36:44 +0100] "
        '"GET /admin HTTP/1.1" 404 200 "-" "curl/7.81.0"\n',
        encoding="utf-8",
    )

    events = parse_web_file(log_file)

    assert len(events) == 2
    assert events[0].http_status_code == 200
    assert events[1].http_status_code == 404


def test_parse_web_file_skips_invalid(tmp_path: Path):
    log_file = tmp_path / "access.log"

    log_file.write_text(
        "invalid record\n"
        "127.0.0.1 - - [13/Nov/2026:22:35:44 +0100] "
        '"GET / HTTP/1.1" 200 100 "-" "curl/7.81.0"\n',
        encoding="utf-8",
    )

    events = parse_web_file(log_file)

    assert len(events) == 1
    assert events[0].http_status_code == 200
