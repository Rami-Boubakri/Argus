"""Unit tests for the shared rejected-log journal."""

import json
from pathlib import Path

from argus.ingestion.rejected import write_rejected


def test_write_rejected_record(tmp_path: Path) -> None:
    """Verify that a rejected record contains the required fields."""
    rejected_path = tmp_path / "rejected.jsonl"
    source_path = tmp_path / "auth.log"

    write_rejected(
        rejected_path,
        source_path=source_path,
        line_number=3,
        error="Malformed authentication record",
        original="invalid log line\n",
    )

    records = rejected_path.read_text(encoding="utf-8").splitlines()

    assert len(records) == 1

    record = json.loads(records[0])

    assert record["file"] == str(source_path)
    assert record["line_number"] == 3
    assert record["error"] == "Malformed authentication record"
    assert record["original"] == "invalid log line"


def test_write_rejected_appends_records(tmp_path: Path) -> None:
    """Verify that new rejected records preserve existing records."""
    rejected_path = tmp_path / "rejected.jsonl"
    source_path = tmp_path / "access.log"

    for line_number in (2, 5):
        write_rejected(
            rejected_path,
            source_path=source_path,
            line_number=line_number,
            error="Malformed Apache record",
            original="invalid record",
        )

    records = [json.loads(line) for line in rejected_path.read_text(encoding="utf-8").splitlines()]

    assert len(records) == 2
    assert records[0]["line_number"] == 2
    assert records[1]["line_number"] == 5


def test_write_rejected_creates_parent_directory(
    tmp_path: Path,
) -> None:
    """Verify that missing output directories are created."""
    rejected_path = tmp_path / "data" / "logs" / "rejected.jsonl"

    write_rejected(
        rejected_path,
        source_path=tmp_path / "syslog",
        line_number=1,
        error="Malformed syslog record",
        original="invalid syslog",
    )

    assert rejected_path.is_file()


def test_write_rejected_preserves_special_characters(
    tmp_path: Path,
) -> None:
    """Verify that special characters are safely serialized."""
    rejected_path = tmp_path / "rejected.jsonl"
    original = 'Invalid message: "échec" \\ test'

    write_rejected(
        rejected_path,
        source_path=tmp_path / "auth.log",
        line_number=1,
        error="Malformed record",
        original=original,
    )

    record = json.loads(rejected_path.read_text(encoding="utf-8"))

    assert record["original"] == original
