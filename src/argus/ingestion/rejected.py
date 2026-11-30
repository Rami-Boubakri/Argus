"""Shared JSONL journal for rejected log records."""

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def write_rejected(
    rejected_path: Path,
    *,
    source_path: Path,
    line_number: int,
    error: str,
    original: str,
) -> None:
    """Append a rejected log record to the JSONL journal."""
    rejected_path.parent.mkdir(parents=True, exist_ok=True)

    record = {
        "file": str(source_path),
        "line_number": line_number,
        "error": error,
        "original": original.rstrip("\r\n"),
    }

    with rejected_path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record, ensure_ascii=False) + "\n")

    logger.warning(
        "Rejected record %s:%d: %s",
        source_path,
        line_number,
        error,
    )
