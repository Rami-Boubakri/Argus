"""Tests for integrated recorded SSH evidence validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus.lab.capture import CaptureError, make_rule_detector
from argus.lab.hydra import validate_capture

RULES_DIR = Path(__file__).resolve().parents[3] / "rules"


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
        "hostname": "lab",
        "source_ip": "192.168.33.130",
        "target": "192.168.33.131",
        "tool": "hydra",
        "tool_version": "synthetic-test",
        "allowed_sources": [
            "192.168.33.130",
            "192.168.33.131",
        ],
        "allowed_users": ["test_user"],
    }

    (tmp_path / "capture.json").write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    lines = [
        f"Dec 11 15:01:{second:02d} lab sshd[1234]: "
        "Failed password for test_user from "
        "192.168.33.130 port 51000 ssh2"
        for second in range(6)
    ]

    (logs / "auth.log").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    (logs / "access.log").write_text(
        "",
        encoding="utf-8",
    )

    return tmp_path


def test_valid_capture(capture: Path) -> None:
    report = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    assert report.passed
    assert report.inspection.failures == 6
    assert "SL-AUTH-001" in report.inspection.rule_alerts


def test_no_detection_alert(capture: Path) -> None:
    report = validate_capture(
        capture,
        detector=lambda events: [],
    )
    assert report.passed
    assert not report.inspection.rule_alerts


def test_wrong_source_evidence(capture: Path) -> None:
    path = capture / "logs/auth.log"

    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("192.168.33.130", "192.168.33.131"),
        encoding="utf-8",
    )

    report = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    assert not report.passed
    assert "No SSH failure evidence from declared source" in report.inspection.problems


def test_incomplete_capture(capture: Path) -> None:
    path = capture / "capture.json"

    metadata = json.loads(path.read_text(encoding="utf-8"))

    metadata["status"] = "interrupted"

    path.write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    with pytest.raises(
        CaptureError,
        match="Capture is not complete",
    ):
        validate_capture(
            capture,
            detector=make_rule_detector(RULES_DIR),
        )


def test_mixed_web_scenario(capture: Path) -> None:
    path = capture / "logs/access.log"

    path.write_text(
        "192.168.33.130 - - "
        "[11/Dec/2026:15:01:00 +0000] "
        '"GET /baseline-site/ HTTP/1.1" '
        '200 100 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )

    report = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    assert not report.passed
    assert "Mixed scenario: baseline web activity" in report.inspection.problems


def test_manifest_export(capture: Path) -> None:
    from argus.lab.capture import verify_manifest
    from argus.lab.hydra_manifest import (
        build_validated_manifest,
        write_manifest,
    )

    result = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    manifest = build_validated_manifest(result, 5)
    path = capture / "manifest.json"

    write_manifest(manifest, path)

    assert manifest["result"] == "PASS"
    assert manifest["tool"] == "hydra"
    assert manifest["sources"]["auth"]["events"] == 6
    assert manifest["sources"]["auth"]["feature_rows"] > 0
    assert manifest["label"]["attack_type"] == "brute_force"
    assert not verify_manifest(capture, path)


def test_label_export(capture: Path) -> None:
    from argus.lab.nikto import append_label

    result = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    path = capture / "labels.csv"

    assert result.passed
    assert append_label(path, result.label)
    assert not append_label(path, result.label)

    rows = path.read_text(encoding="utf-8").splitlines()

    assert len(rows) == 2
    assert rows[0] == "source_ip,start_utc,end_utc,attack_type,tool"
    assert rows[1].endswith(",brute_force,hydra")


def test_modified_capture(capture: Path) -> None:
    from argus.lab.capture import verify_manifest
    from argus.lab.hydra_manifest import (
        build_validated_manifest,
        write_manifest,
    )

    result = validate_capture(
        capture,
        detector=make_rule_detector(RULES_DIR),
    )

    path = capture / "manifest.json"
    write_manifest(build_validated_manifest(result, 5), path)

    with (capture / "logs/auth.log").open("a", encoding="utf-8") as handle:
        handle.write("Modified evidence\n")

    assert verify_manifest(capture, path)


def test_failed_manifest_export(capture: Path) -> None:
    from argus.lab.hydra_manifest import (
        build_validated_manifest,
        write_manifest,
    )

    (capture / "logs/auth.log").write_text("", encoding="utf-8")

    result = validate_capture(
        capture,
        detector=lambda events: [],
    )

    path = capture / "manifest.json"

    with pytest.raises(CaptureError):
        write_manifest(build_validated_manifest(result, 5), path)

    assert not path.exists()
