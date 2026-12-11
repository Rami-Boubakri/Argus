"""Unit tests for ARG-60 capture metadata."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus.lab.capture import CaptureError
from argus.lab.hydra_metadata import (
    load_hydra_meta,
    validate_lab_address,
)


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    metadata = {
        "capture_id": "hydra-test",
        "scenario": "hydra",
        "status": "complete",
        "start_utc": "2026-12-11T15:00:00Z",
        "end_utc": "2026-12-11T15:05:00Z",
        "timezone": "UTC",
        "hostname": "lab",
        "source_ip": "192.168.33.130",
        "target": "192.168.33.131",
        "tool": "hydra",
        "tool_version": "synthetic-test",
        "allowed_sources": [
            "192.168.33.130",
            "192.168.33.131",
            "127.0.0.1",
        ],
        "allowed_users": ["test_user"],
    }

    (tmp_path / "capture.json").write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    return tmp_path


def test_valid_metadata(capture: Path) -> None:
    meta = load_hydra_meta(capture)

    assert meta.capture.capture_id == "hydra-test"
    assert meta.capture.scenario == "hydra"
    assert meta.source_ip == "192.168.33.130"
    assert meta.target == "192.168.33.131"
    assert meta.tool == "hydra"
    assert meta.tool_version == "synthetic-test"


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        (
            "scenario",
            "baseline",
            "Unexpected capture scenario",
        ),
        (
            "tool",
            "nikto",
            "Unexpected capture tool",
        ),
        (
            "status",
            "interrupted",
            "Capture is not complete",
        ),
        (
            "timezone",
            "Africa/Tunis",
            "Capture timezone must be UTC",
        ),
        (
            "source_ip",
            "192.168.33.131",
            "Source and target addresses must differ",
        ),
        (
            "allowed_sources",
            [],
            "Source address is not in allowed_sources",
        ),
        (
            "tool_version",
            "",
            "Missing tool version",
        ),
        (
            "source_ip",
            "203.0.113.10",
            "address outside the lab network",
        ),
        (
            "target",
            "invalid-ip",
            "invalid IP address",
        ),
    ],
)
def test_invalid_metadata(
    capture: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    path = capture / "capture.json"

    metadata = json.loads(path.read_text(encoding="utf-8"))

    metadata[field] = value

    path.write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    with pytest.raises(CaptureError, match=message):
        load_hydra_meta(capture)


@pytest.mark.parametrize(
    "address",
    [
        None,
        "",
        "invalid",
        "203.0.113.10",
        "192.168.33.0",
        "192.168.33.255",
        "::1",
    ],
)
def test_invalid_lab_address(address: object) -> None:
    with pytest.raises(CaptureError):
        validate_lab_address(address, "source_ip")


def test_valid_lab_address() -> None:
    assert (
        validate_lab_address(
            "192.168.33.130",
            "source_ip",
        )
        == "192.168.33.130"
    )


def test_missing_metadata(tmp_path: Path) -> None:
    with pytest.raises(CaptureError):
        load_hydra_meta(tmp_path)


def test_malformed_metadata(capture: Path) -> None:
    (capture / "capture.json").write_text(
        "{invalid json",
        encoding="utf-8",
    )

    with pytest.raises(CaptureError):
        load_hydra_meta(capture)
