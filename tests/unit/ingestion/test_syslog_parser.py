"""Unit tests for the ARGUS Linux syslog parser."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from argus.ingestion.syslog_parser import (
    parse_syslog_file,
    parse_syslog_line,
)
from argus.models.schema import Outcome

REFERENCE = datetime(2026, 11, 14, 12, 0, tzinfo=UTC)


def test_classic_syslog() -> None:
    line = "Nov 14 10:15:30 ubuntu systemd[1]: Started service."

    event = parse_syslog_line(line, reference=REFERENCE)

    assert event is not None
    assert event.dataset == "syslog"
    assert event.action == "syslog_message"
    assert event.host_hostname == "ubuntu"
    assert event.process_name == "systemd"
    assert event.process_pid == 1
    assert event.message == "Started service."
    assert event.outcome == Outcome.UNKNOWN
    assert event.category == ["host"]
    assert event.type == ["info"]
    assert event.original == line


def test_syslog_without_pid() -> None:
    line = "Nov 14 10:15:30 ubuntu kernel: USB connected"

    event = parse_syslog_line(line, reference=REFERENCE)

    assert event is not None
    assert event.process_name == "kernel"
    assert event.process_pid is None


def test_iso_syslog() -> None:
    line = (
        "2026-11-14T10:15:30+01:00 "
        "ubuntu systemd[1]: Started service."
    )

    event = parse_syslog_line(line)

    assert event is not None
    assert event.timestamp == datetime(
        2026, 11, 14, 9, 15, 30, tzinfo=UTC
    )


def test_iso_utc_z_suffix() -> None:
    line = "2026-11-14T10:15:30Z ubuntu cron[42]: Job started"

    event = parse_syslog_line(line)

    assert event is not None
    assert event.timestamp == datetime(
        2026, 11, 14, 10, 15, 30, tzinfo=UTC
    )


def test_iso_without_timezone() -> None:
    line = "2026-11-14T10:15:30 ubuntu cron[42]: Job started"

    event = parse_syslog_line(
        line,
        source_timezone="Africa/Tunis",
    )

    assert event is not None
    assert event.timestamp == datetime(
        2026, 11, 14, 9, 15, 30, tzinfo=UTC
    )


def test_classic_timezone_conversion() -> None:
    line = "Nov 14 10:15:30 ubuntu cron[42]: Job started"

    event = parse_syslog_line(
        line,
        reference=REFERENCE,
        source_timezone="Africa/Tunis",
    )

    assert event is not None
    assert event.timestamp == datetime(
        2026, 11, 14, 9, 15, 30, tzinfo=UTC
    )


def test_year_rollover() -> None:
    line = "Dec 31 23:59:30 ubuntu systemd[1]: Stopped"

    event = parse_syslog_line(
        line,
        reference=datetime(2026, 1, 1, 0, 1, tzinfo=UTC),
    )

    assert event is not None
    assert event.timestamp == datetime(
        2025, 12, 31, 23, 59, 30, tzinfo=UTC
    )


def test_future_timestamp_rolls_back() -> None:
    line = "Nov 15 10:15:30 ubuntu cron[42]: Job started"

    event = parse_syslog_line(
        line,
        reference=REFERENCE,
    )

    assert event is not None
    assert event.timestamp.year == 2025


def test_invalid_line() -> None:
    assert parse_syslog_line("not a syslog record") is None


def test_empty_line() -> None:
    assert parse_syslog_line("") is None


def test_invalid_date() -> None:
    line = "Feb 30 10:15:30 ubuntu systemd[1]: Invalid"

    event = parse_syslog_line(line, reference=REFERENCE)

    assert event is None


def test_invalid_iso_date() -> None:
    line = "2026-02-30T10:15:30Z ubuntu cron[42]: Invalid"

    assert parse_syslog_line(line) is None


def test_invalid_timezone() -> None:
    line = "Nov 14 10:15:30 ubuntu systemd[1]: Started"

    with pytest.raises(ValueError, match="Invalid source timezone"):
        parse_syslog_line(
            line,
            source_timezone="Invalid/Timezone",
        )


def test_file_parsing(tmp_path: Path) -> None:
    path = tmp_path / "syslog.log"
    path.write_text(
        "2026-11-14T10:15:30Z ubuntu systemd[1]: Started\n"
        "invalid record\n"
        "2026-11-14T10:16:30Z ubuntu kernel: Connected\n",
        encoding="utf-8",
    )

    events = parse_syslog_file(path)

    assert len(events) == 2
    assert events[0].process_name == "systemd"
    assert events[1].process_name == "kernel"


def test_file_uses_modification_time(tmp_path: Path) -> None:
    path = tmp_path / "syslog.log"
    path.write_text(
        "Dec 31 23:59:30 ubuntu systemd[1]: Stopped\n",
        encoding="utf-8",
    )

    reference = datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
    timestamp = reference.timestamp()
    os.utime(path, (timestamp, timestamp))

    events = parse_syslog_file(path)

    assert len(events) == 1
    assert events[0].timestamp.year == 2025


def test_rejected_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "syslog.log"
    rejected_path = tmp_path / "rejected.jsonl"

    path.write_text(
        "2026-11-14T10:15:30Z ubuntu systemd[1]: Started\n"
        "invalid record\n"
        "Feb 30 10:15:30 ubuntu cron[42]: Invalid date\n",
        encoding="utf-8",
    )

    events = parse_syslog_file(
        path,
        rejected_path=rejected_path,
    )

    assert len(events) == 1
    assert rejected_path.exists()

    rejected = [
        json.loads(line)
        for line in rejected_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(rejected) == 2
    assert rejected[0]["file"] == str(path)
    assert rejected[0]["line_number"] == 2
    assert rejected[0]["error"]
    assert rejected[1]["line_number"] == 3


def test_rejected_jsonl_appends(tmp_path: Path) -> None:
    path = tmp_path / "syslog.log"
    rejected_path = tmp_path / "rejected.jsonl"

    path.write_text(
        "invalid record\n",
        encoding="utf-8",
    )

    parse_syslog_file(path, rejected_path=rejected_path)
    parse_syslog_file(path, rejected_path=rejected_path)

    lines = rejected_path.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(lines) == 2


def test_file_invalid_timezone(tmp_path: Path) -> None:
    path = tmp_path / "syslog.log"
    path.write_text(
        "Nov 14 10:15:30 ubuntu cron[42]: Job started\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid source timezone"):
        parse_syslog_file(
            path,
            source_timezone="Invalid/Timezone",
        )


def test_ecs_serialization() -> None:
    line = "2026-11-14T10:15:30Z ubuntu systemd[1]: Started"

    event = parse_syslog_line(line)

    assert event is not None

    ecs = event.to_ecs()

    assert ecs["event"]["dataset"] == "syslog"
    assert ecs["process"]["name"] == "systemd"
    assert ecs["host"]["hostname"] == "ubuntu"
