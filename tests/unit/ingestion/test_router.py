"""Unit tests for ARGUS log file routing."""

import json
from pathlib import Path

import pytest

from argus.ingestion.router import (
    ingest_directory,
    parse_directory,
    route_file,
)

AUTH_LINE = (
    "2026-11-14T10:15:30+00:00 ubuntu sshd[1234]: "
    "Failed password for invalid user admin "
    "from 192.0.2.10 port 54321 ssh2"
)

WEB_LINE = (
    "192.0.2.20 - - [14/Nov/2026:10:15:30 +0000] "
    '"GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
)

SYSLOG_LINE = "2026-11-14T10:15:30+00:00 ubuntu systemd[1]: Started service"


@pytest.mark.parametrize(
    ("filename", "content", "dataset"),
    [
        ("auth.log", AUTH_LINE, "system.auth"),
        ("auth_sample.log", AUTH_LINE, "system.auth"),
        ("access.log", WEB_LINE, "apache.access"),
        ("apache_sample.log", WEB_LINE, "apache.access"),
        ("syslog", SYSLOG_LINE, "syslog"),
        ("syslog_sample.log", SYSLOG_LINE, "syslog"),
    ],
)
def test_route_file(
    tmp_path: Path,
    filename: str,
    content: str,
    dataset: str,
) -> None:
    """Verify that filenames are routed to the correct parser."""
    path = tmp_path / filename
    path.write_text(content + "\n", encoding="utf-8")

    events = route_file(path)

    assert len(events) == 1
    assert events[0].dataset == dataset


def test_unsupported_filename(tmp_path: Path) -> None:
    """Verify that unsupported filenames are skipped."""
    path = tmp_path / "unknown.log"
    path.write_text("Unknown content\n", encoding="utf-8")

    assert route_file(path) == []


def test_mixed_directory(tmp_path: Path) -> None:
    """Verify that a mixed directory produces all three datasets."""
    files = {
        "auth.log": AUTH_LINE,
        "access.log": WEB_LINE,
        "syslog": SYSLOG_LINE,
    }

    for filename, content in files.items():
        (tmp_path / filename).write_text(
            content + "\n",
            encoding="utf-8",
        )

    events = parse_directory(tmp_path)

    assert len(events) == 3
    assert {event.dataset for event in events} == {
        "system.auth",
        "apache.access",
        "syslog",
    }


def test_mixed_directory_rejected_lines(
    tmp_path: Path,
) -> None:
    """Verify that rejected lines are journalled with exact line numbers."""
    files = {
        "auth.log": AUTH_LINE,
        "access.log": WEB_LINE,
        "syslog": SYSLOG_LINE,
    }

    for filename, content in files.items():
        (tmp_path / filename).write_text(
            f"{content}\ninvalid log line\n{content}\n",
            encoding="utf-8",
        )

    rejected_path = tmp_path / "rejected.jsonl"

    events = parse_directory(
        tmp_path,
        rejected_path=rejected_path,
    )

    records = [json.loads(line) for line in rejected_path.read_text(encoding="utf-8").splitlines()]

    assert len(events) == 6
    assert len(records) == 3

    assert {Path(record["file"]).name for record in records} == {"auth.log", "access.log", "syslog"}

    for record in records:
        assert record["line_number"] == 2
        assert record["original"] == "invalid log line"
        assert record["error"]


def test_invalid_directory(tmp_path: Path) -> None:
    """Verify that a missing directory raises an error."""
    with pytest.raises(NotADirectoryError):
        parse_directory(tmp_path / "missing")


def test_ingest_directory_uses_config(tmp_path: Path) -> None:
    """Verify that ingestion uses the configured journal path."""
    logs = tmp_path / "logs"
    logs.mkdir()

    (logs / "auth.log").write_text(
        f"{AUTH_LINE}\ninvalid record\n",
        encoding="utf-8",
    )

    rejected_path = tmp_path / "output" / "rejected.jsonl"
    config_path = tmp_path / "argus.toml"

    config_path.write_text(
        f'[ingestion]\nsource_timezone = "UTC"\nrejected_path = "{rejected_path.as_posix()}"\n',
        encoding="utf-8",
    )

    events = ingest_directory(
        logs,
        config_path=config_path,
    )

    assert len(events) == 1
    assert rejected_path.is_file()

    record = json.loads(rejected_path.read_text(encoding="utf-8"))

    assert record["line_number"] == 2
    assert record["original"] == "invalid record"
