"""Unit tests for recorded SSH evidence inspection (ARG-60)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus.lab.hydra import inspect_auth_capture


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    logs = tmp_path / "logs"
    logs.mkdir()

    metadata = {
        "capture_id": "hydra-test",
        "scenario": "hydra",
        "status": "complete",
        "start_utc": "2026-12-11T15:00:00Z",
        "end_utc": "2026-12-11T15:05:00Z",
        "timezone": "UTC",
        "allowed_sources": ["192.168.33.130"],
        "allowed_users": ["test_user"],
    }

    (tmp_path / "capture.json").write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    (logs / "auth.log").write_text(
        "Dec 11 15:01:00 lab sshd[1234]: "
        "Failed password for test_user from "
        "192.168.33.130 port 51000 ssh2\n",
        encoding="utf-8",
    )

    (logs / "access.log").write_text(
        "",
        encoding="utf-8",
    )

    return tmp_path


def test_auth_inspection(capture: Path) -> None:
    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert report.lines == 1
    assert report.events == 1
    assert report.failures == 1
    assert report.successes == 0
    assert report.windows == 1
    assert report.web_events == 0
    assert report.source_ips == ("192.168.33.130",)
    assert len(report.sha256) == 64
    assert len(report.web_sha256) == 64
    assert report.passed


def test_empty_auth_log(capture: Path) -> None:
    (capture / "logs/auth.log").write_text(
        "",
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert report.events == 0
    assert "No parsed SSH authentication events" in report.problems


def test_unexpected_source(capture: Path) -> None:
    path = capture / "logs/auth.log"

    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("192.168.33.130", "192.168.33.150"),
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert "Unexpected source address: 192.168.33.150" in report.problems


def test_unexpected_user(capture: Path) -> None:
    path = capture / "logs/auth.log"

    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("test_user", "other_user"),
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert "Unexpected authentication user" in report.problems


def test_event_outside_period(capture: Path) -> None:
    path = capture / "logs/auth.log"

    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("15:01:00", "16:01:00"),
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert "Event outside capture period" in report.problems


def test_wrong_scenario(capture: Path) -> None:
    path = capture / "capture.json"

    metadata = json.loads(path.read_text(encoding="utf-8"))
    metadata["scenario"] = "baseline"

    path.write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert "Unexpected capture scenario" in report.problems


def test_malformed_auth_log(capture: Path) -> None:
    (capture / "logs/auth.log").write_text(
        "This is not a valid SSH log\n",
        encoding="utf-8",
    )

    report = inspect_auth_capture(
        capture,
        detector=lambda events: [],
    )

    assert not report.passed
    assert report.lines == 1
    assert report.events == 0
