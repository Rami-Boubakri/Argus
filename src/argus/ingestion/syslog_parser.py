"""Parse general Linux syslog records into ARGUS Event objects.

Supports classic syslog and ISO 8601 timestamps.
Uses the existing centralized Event schema without modifications.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from argus.models.schema import Event, Outcome, SchemaError

logger = logging.getLogger(__name__)

# Example: Nov 14 10:15:30 ubuntu systemd[1]: Started service
CLASSIC_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# Example: 2026-11-14T10:15:30+01:00 ubuntu systemd[1]: Started
ISO_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)


def _get_timezone(source_timezone: str) -> ZoneInfo:
    """Validate and return the configured source timezone."""
    try:
        return ZoneInfo(source_timezone)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise ValueError(
            f"Invalid source timezone: {source_timezone!r}"
        ) from exc


def _parse_timestamp(
    match: re.Match[str],
    *,
    reference: datetime,
    timezone: ZoneInfo,
    is_iso: bool,
) -> datetime:
    """Convert a syslog timestamp to a timezone-aware UTC datetime."""
    if is_iso:
        value = match["timestamp"]

        if value.endswith("Z"):
            value = value[:-1] + "+00:00"

        timestamp = datetime.fromisoformat(value)

        # ISO timestamp without an offset uses the source timezone.
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone)

        return timestamp.astimezone(UTC)

    # Classic syslog does not contain a year or timezone.
    # Infer the year from the source file's modification time.
    local_reference = reference.astimezone(timezone)

    naive = datetime.strptime(
        f"{local_reference.year} "
        f"{match['month']} {match['day']} {match['clock']}",
        "%Y %b %d %H:%M:%S",
    )

    timestamp = naive.replace(tzinfo=timezone)

    # ARGUS V4: roll back one year if the inferred date is in the future.
    if timestamp > local_reference:
        timestamp = timestamp.replace(year=timestamp.year - 1)

    return timestamp.astimezone(UTC)


def parse_syslog_line(
    line: str,
    *,
    reference: datetime | None = None,
    source_timezone: str = "UTC",
) -> Event | None:
    """Parse one classic or ISO syslog line.

    Return None for malformed or unsupported records.
    Raise ValueError for an invalid source timezone.
    """
    raw = line.rstrip("\r\n")

    iso_match = ISO_RE.fullmatch(raw)
    classic_match = CLASSIC_RE.fullmatch(raw)
    match = iso_match or classic_match

    if match is None:
        return None

    timezone = _get_timezone(source_timezone)

    if reference is None:
        reference = datetime.now(UTC)

    try:
        timestamp = _parse_timestamp(
            match,
            reference=reference,
            timezone=timezone,
            is_iso=iso_match is not None,
        )

        pid = match["pid"]

        return Event(
            timestamp=timestamp,
            dataset="syslog",
            action="syslog_message",
            original=raw,
            category=["host"],
            type=["info"],
            outcome=Outcome.UNKNOWN,
            message=match["message"],
            host_hostname=match["host"],
            process_name=match["process"],
            process_pid=int(pid) if pid is not None else None,
        )

    except (ValueError, OverflowError, SchemaError) as exc:
        logger.warning("Invalid syslog record: %s", exc)
        return None


def parse_syslog_file(
    path: Path,
    *,
    source_timezone: str = "UTC",
    rejected_path: Path | None = None,
) -> list[Event]:
    """Parse a complete syslog file into ARGUS events.

    The file modification time provides the reference year.
    Invalid records are skipped and logged as warnings.

    When rejected_path is supplied, rejected records are appended
    as JSONL with filename, line number, and error information.
    """
    # Validate the configuration before processing the file.
    _get_timezone(source_timezone)

    reference = datetime.fromtimestamp(
        path.stat().st_mtime,
        tz=UTC,
    )

    events: list[Event] = []

    with path.open(encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            event = parse_syslog_line(
                line,
                reference=reference,
                source_timezone=source_timezone,
            )

            if event is not None:
                events.append(event)
                continue

            error = "Malformed or unsupported syslog record"

            logger.warning(
                "Rejected syslog record %s:%d: %s",
                path,
                line_number,
                error,
            )

            if rejected_path is not None:
                rejected = {
                    "file": str(path),
                    "line_number": line_number,
                    "error": error,
                    "original": line.rstrip("\r\n"),
                }

                with rejected_path.open(
                    "a",
                    encoding="utf-8",
                ) as rejected_file:
                    rejected_file.write(
                        json.dumps(rejected, ensure_ascii=False) + "\n"
                    )

    return events
