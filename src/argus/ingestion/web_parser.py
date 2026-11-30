"""Parse Apache Combined Log Format records into ARGUS events."""

import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from argus.ingestion.rejected import write_rejected
from argus.models.schema import Event, Outcome, SchemaError

logger = logging.getLogger(__name__)

APACHE_RE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ "
    r"\[(?P<timestamp>[^\]]+)\] "
    r'"(?P<request>[^"]*)" '
    r"(?P<status>\d{3}) "
    r"(?P<size>\d+|-) "
    r'"(?P<referer>[^"]*)" '
    r'"(?P<user_agent>[^"]*)"$'
)


class ApacheFields(TypedDict):
    """Typed fields extracted from an Apache access log."""

    timestamp: datetime
    source_ip: str
    http_method: str
    url_original: str
    http_status_code: int
    user_agent: str
    original: str


def extract_apache_fields(line: str) -> ApacheFields | None:
    """Extract fields from one Apache Combined Log record."""
    match = APACHE_RE.fullmatch(line.strip())

    if match is None:
        return None

    fields = match.groupdict()

    try:
        timestamp = datetime.strptime(
            fields["timestamp"],
            "%d/%b/%Y:%H:%M:%S %z",
        ).astimezone(UTC)

        request_parts = fields["request"].split()

        if len(request_parts) != 3:
            return None

        method, url, protocol = request_parts

        if not protocol.startswith("HTTP/"):
            return None

        status = int(fields["status"])

        if not 100 <= status <= 599:
            return None

        return {
            "timestamp": timestamp,
            "source_ip": fields["ip"],
            "http_method": method,
            "url_original": url,
            "http_status_code": status,
            "user_agent": fields["user_agent"],
            "original": line.rstrip("\r\n"),
        }

    except ValueError as exc:
        logger.warning("Invalid Apache fields: %s", exc)
        return None


def parse_web_line(line: str) -> Event | None:
    """Convert one Apache access log record into an ARGUS Event."""
    fields = extract_apache_fields(line)

    if fields is None:
        return None

    try:
        status = fields["http_status_code"]

        return Event(
            timestamp=fields["timestamp"],
            dataset="apache.access",
            action="http_request",
            original=fields["original"],
            category=["web"],
            type=["access"],
            outcome=(Outcome.SUCCESS if status < 400 else Outcome.FAILURE),
            message=(f"{fields['http_method']} {fields['url_original']} {status}"),
            source_ip=fields["source_ip"],
            http_method=fields["http_method"],
            url_original=fields["url_original"],
            http_status_code=status,
            user_agent=fields["user_agent"],
        )

    except (ValueError, SchemaError) as exc:
        logger.warning("Invalid Apache event: %s", exc)
        return None


def parse_web_file(
    path: Path,
    *,
    rejected_path: Path | None = None,
) -> list[Event]:
    """Parse Apache access records and journal rejected lines.

    When rejected_path is supplied, malformed or unsupported
    records are appended to the shared JSONL journal.
    """
    events: list[Event] = []

    with path.open(encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            event = parse_web_line(line)

            if event is not None:
                events.append(event)
                continue

            error = "Malformed or unsupported Apache record"

            if rejected_path is not None:
                write_rejected(
                    rejected_path,
                    source_path=path,
                    line_number=line_number,
                    error=error,
                    original=line,
                )
            else:
                logger.warning(
                    "Skipped invalid Apache record %s:%d",
                    path,
                    line_number,
                )

    return events
