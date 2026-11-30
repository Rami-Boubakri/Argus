"""Parse Linux SSH authentication logs into Argus ECS events."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from argus.ingestion.rejected import write_rejected
from argus.models.schema import Event, Outcome, SchemaError

logger = logging.getLogger(__name__)

SSH_SERVICE = r"(?P<service>sshd(?:-session)?)"

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+" + SSH_SERVICE + r"\[(?P<pid>\d+)\]:\s+"
    r"(?P<message>.*)$"
)

ISO_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+" + SSH_SERVICE + r"\[(?P<pid>\d+)\]:\s+"
    r"(?P<message>.*)$"
)

SSH_LOGIN_RE = re.compile(
    r"^(?P<result>Failed|Accepted) "
    r"(?P<method>password|publickey|keyboard-interactive/pam|none) "
    r"for (?:(?P<invalid>invalid user) )?"
    r"(?P<username>\S+) "
    r"from (?P<ip>\S+) "
    r"port (?P<port>\d+)"
    r"(?: ssh2)?(?:\s.*)?$"
)


def _parse_timestamp(
    *,
    month: str,
    day: str,
    clock: str,
    reference: datetime,
    source_timezone: str,
) -> datetime:
    """Resolve a classic syslog timestamp to UTC."""
    tz = ZoneInfo(source_timezone)
    local_reference = reference.astimezone(tz)

    naive = datetime.strptime(
        f"{local_reference.year} {month} {day} {clock}",
        "%Y %b %d %H:%M:%S",
    )

    timestamp = naive.replace(tzinfo=tz)

    if timestamp > local_reference:
        timestamp = timestamp.replace(year=timestamp.year - 1)

    return timestamp.astimezone(UTC)


def parse_auth_line(
    line: str,
    *,
    reference: datetime | None = None,
    source_timezone: str = "UTC",
) -> Event | None:
    """Parse a supported SSH login line.

    Return None for unsupported or malformed records.
    """
    raw = line.rstrip("\r\n")

    iso_match = ISO_RE.match(raw)
    syslog_match = SYSLOG_RE.match(raw)

    if iso_match is None and syslog_match is None:
        return None

    match = iso_match or syslog_match
    assert match is not None

    login = SSH_LOGIN_RE.match(match["message"])

    if login is None:
        return None

    try:
        if iso_match is not None:
            value = iso_match["timestamp"].replace("Z", "+00:00")
            timestamp = datetime.fromisoformat(value)

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=ZoneInfo(source_timezone))

            timestamp = timestamp.astimezone(UTC)
        else:
            if reference is None:
                reference = datetime.now(UTC)

            timestamp = _parse_timestamp(
                month=match["month"],
                day=match["day"],
                clock=match["clock"],
                reference=reference,
                source_timezone=source_timezone,
            )

        return Event(
            timestamp=timestamp,
            dataset="system.auth",
            action="ssh_login",
            original=raw,
            category=["authentication"],
            type=["start"],
            outcome=(Outcome.FAILURE if login["result"] == "Failed" else Outcome.SUCCESS),
            message=match["message"],
            source_ip=login["ip"],
            source_port=int(login["port"]),
            user_name=login["username"],
            host_hostname=match["host"],
            process_name=match["service"],
            process_pid=int(match["pid"]),
        )

    except (ValueError, SchemaError) as exc:
        logger.warning("Invalid SSH authentication line: %s", exc)
        return None


def parse_auth_file(
    path: Path,
    *,
    source_timezone: str = "UTC",
    rejected_path: Path | None = None,
) -> list[Event]:
    """Parse SSH login events and journal rejected records.

    The file modification time provides the reference year.
    When rejected_path is supplied, malformed or unsupported
    records are appended to the shared JSONL journal.
    """
    reference = datetime.fromtimestamp(
        path.stat().st_mtime,
        tz=UTC,
    )

    events: list[Event] = []

    with path.open(encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            event = parse_auth_line(
                line,
                reference=reference,
                source_timezone=source_timezone,
            )

            if event is not None:
                events.append(event)
                continue

            error = "Malformed or unsupported authentication record"

            if rejected_path is not None:
                write_rejected(
                    rejected_path,
                    source_path=path,
                    line_number=line_number,
                    error=error,
                    original=line,
                )
            else:
                logger.debug(
                    "Skipped unsupported auth record %s:%d",
                    path,
                    line_number,
                )

    return events
