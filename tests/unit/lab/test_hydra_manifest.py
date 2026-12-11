"""Unit tests for ARG-60 manifest generation."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from argus.lab.capture import (
    CaptureError,
    CaptureMeta,
    SourceStats,
    sha256_file,
    verify_manifest,
)
from argus.lab.hydra_manifest import (
    build_manifest,
    write_manifest,
)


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
        "allowed_sources": ["192.168.33.130"],
        "allowed_users": ["test_user"],
    }

    (tmp_path / "capture.json").write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    (logs / "auth.log").write_text(
        "Synthetic authentication evidence\n",
        encoding="utf-8",
    )

    (logs / "access.log").write_text(
        "",
        encoding="utf-8",
    )

    return tmp_path


def make_stats(
    capture: Path,
    name: str,
    filename: str,
) -> SourceStats:
    path = capture / "logs" / filename

    return SourceStats(
        name=name,
        file=f"logs/{filename}",
        sha256=sha256_file(path),
        size_bytes=path.stat().st_size,
        lines=0,
        events=0,
        windows=0,
        feature_rows=0,
        first_event_utc=None,
        last_event_utc=None,
        source_ips=(),
        details={},
    )


def make_manifest(
    capture: Path,
    problems: tuple[str, ...] = (),
) -> dict:
    meta = CaptureMeta(
        capture_id="hydra-test",
        scenario="hydra",
        start_utc=datetime(2026, 12, 11, 15, 0, tzinfo=UTC),
        end_utc=datetime(2026, 12, 11, 15, 5, tzinfo=UTC),
        timezone="UTC",
        hostname="lab",
        allowed_sources=("192.168.33.130",),
        allowed_users=("test_user",),
    )

    return build_manifest(
        meta=meta,
        auth=make_stats(capture, "auth", "auth.log"),
        web=make_stats(capture, "web", "access.log"),
        rule_alerts={},
        problems=problems,
        window_minutes=5,
    )


def test_manifest_structure(capture: Path) -> None:
    manifest = make_manifest(capture)

    assert manifest["capture_id"] == "hydra-test"
    assert manifest["scenario"] == "hydra"
    assert manifest["timezone"] == "UTC"
    assert manifest["window_minutes"] == 5
    assert manifest["result"] == "PASS"
    assert set(manifest["sources"]) == {"auth", "web"}


def test_manifest_hashes(capture: Path) -> None:
    manifest = make_manifest(capture)

    assert manifest["sources"]["auth"]["sha256"] == (sha256_file(capture / "logs/auth.log"))

    assert manifest["sources"]["web"]["sha256"] == (sha256_file(capture / "logs/access.log"))


def test_write_manifest(capture: Path) -> None:
    manifest = make_manifest(capture)
    path = capture / "manifest.json"

    write_manifest(manifest, path)

    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8")) == manifest


def test_failed_manifest_not_written(capture: Path) -> None:
    manifest = make_manifest(
        capture,
        problems=("Invalid evidence",),
    )

    path = capture / "manifest.json"

    assert manifest["result"] == "FAIL"

    with pytest.raises(CaptureError):
        write_manifest(manifest, path)

    assert not path.exists()


def test_shared_manifest_verification(capture: Path) -> None:
    path = capture / "manifest.json"

    write_manifest(make_manifest(capture), path)

    assert verify_manifest(capture, path) == []


def test_modified_log_detected(capture: Path) -> None:
    path = capture / "manifest.json"

    write_manifest(make_manifest(capture), path)

    (capture / "logs/auth.log").write_text(
        "Modified evidence\n",
        encoding="utf-8",
    )

    problems = verify_manifest(capture, path)

    assert problems
    assert any("changed" in problem for problem in problems)


def test_missing_log_detected(capture: Path) -> None:
    path = capture / "manifest.json"

    write_manifest(make_manifest(capture), path)

    (capture / "logs/access.log").unlink()

    problems = verify_manifest(capture, path)

    assert problems
    assert any("missing" in problem for problem in problems)
