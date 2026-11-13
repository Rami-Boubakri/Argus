"""Tests for the SSH authentication parser."""

from datetime import UTC, datetime
from pathlib import Path

from argus.ingestion.auth_parser import (
    parse_auth_file,
    parse_auth_line,
)
from argus.models.schema import Outcome

REFERENCE = datetime(2026, 11, 13, 12, 0, tzinfo=UTC)


def test_failed_password() -> None:
    line = (
        "Nov 13 10:15:20 ubuntu sshd[1234]: "
        "Failed password for admin "
        "from 192.0.2.10 port 54321 ssh2"
    )

    event = parse_auth_line(line, reference=REFERENCE)

    assert event is not None
    assert event.dataset == "system.auth"
    assert event.action == "ssh_login"
    assert event.outcome == Outcome.FAILURE
    assert event.user_name == "admin"
    assert event.source_ip == "192.0.2.10"
    assert event.source_port == 54321
    assert event.host_hostname == "ubuntu"
    assert event.process_pid == 1234
    assert event.timestamp == datetime(2026, 11, 13, 10, 15, 20, tzinfo=UTC)


def test_successful_password() -> None:
    line = (
        "Nov 13 10:16:00 ubuntu sshd[1235]: "
        "Accepted password for admin "
        "from 192.0.2.10 port 54322 ssh2"
    )

    event = parse_auth_line(line, reference=REFERENCE)

    assert event is not None
    assert event.outcome == Outcome.SUCCESS


def test_invalid_username() -> None:
    line = (
        "Nov 13 10:17:00 ubuntu sshd[1236]: "
        "Failed password for invalid user hacker "
        "from 192.0.2.10 port 54323 ssh2"
    )

    event = parse_auth_line(line, reference=REFERENCE)

    assert event is not None
    assert event.user_name == "hacker"
    assert event.outcome == Outcome.FAILURE
    assert "invalid user" in event.original


def test_successful_publickey() -> None:
    line = (
        "Nov 13 10:18:00 ubuntu sshd[1237]: "
        "Accepted publickey for admin "
        "from 192.0.2.10 port 54324 ssh2"
    )

    event = parse_auth_line(line, reference=REFERENCE)

    assert event is not None
    assert event.outcome == Outcome.SUCCESS


def test_unsupported_message() -> None:
    line = "Nov 13 10:19:00 ubuntu sshd[1238]: Connection closed by 192.0.2.10"

    assert parse_auth_line(line, reference=REFERENCE) is None


def test_iso_timestamp() -> None:
    line = (
        "2026-11-13T10:20:00+00:00 ubuntu sshd[1239]: "
        "Failed password for admin "
        "from 192.0.2.10 port 54325 ssh2"
    )

    event = parse_auth_line(line)

    assert event is not None
    assert event.timestamp == datetime(2026, 11, 13, 10, 20, tzinfo=UTC)


def test_timezone_conversion() -> None:
    line = (
        "Nov 13 11:15:20 ubuntu sshd[1240]: "
        "Failed password for admin "
        "from 192.0.2.10 port 54326 ssh2"
    )

    event = parse_auth_line(
        line,
        reference=REFERENCE,
        source_timezone="Africa/Tunis",
    )

    assert event is not None
    assert event.timestamp == datetime(2026, 11, 13, 10, 15, 20, tzinfo=UTC)


def test_file_parser(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"

    path.write_text(
        "2026-11-13T10:20:00+00:00 ubuntu sshd[1239]: "
        "Failed password for admin "
        "from 192.0.2.10 port 54325 ssh2\n"
        "unsupported log entry\n",
        encoding="utf-8",
    )

    events = parse_auth_file(path)

    assert len(events) == 1
    assert events[0].user_name == "admin"


def test_json_serialization() -> None:
    line = (
        "Nov 13 10:15:20 ubuntu sshd[1234]: "
        "Failed password for admin "
        "from 192.0.2.10 port 54321 ssh2"
    )

    event = parse_auth_line(line, reference=REFERENCE)

    assert event is not None
    assert '"system"' in event.to_json() or '"event"' in event.to_json()
