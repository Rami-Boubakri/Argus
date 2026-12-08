"""Render the self-contained HTML report (ARG-52, FR-RPT-01, FR-RPT-02).

``argus report`` is the third, independent step of the pipeline (FR-CLI-07). It only
reads files and only writes one file:

    events.jsonl            (written by argus detect)
    alerts.enriched.jsonl   (written by argus analyze)
        -> alerts re-attached to their evidence events
        -> one ReportData snapshot (counts, time span, alert rows)
        -> Jinja2 template reporting/templates/report.html.j2
        -> report.html      (by default reports/report.html, gitignored)

Self-contained (FR-RPT-01, IF-UI-03): the template inlines its CSS and has no script,
no image, no font and no link to any other file or server. A Content-Security-Policy
meta tag (``default-src 'none'``) also tells the browser to refuse anything external,
so the report opens offline and cannot call home.

Escaping (NFR-SEC-05, threat T-03): the Jinja2 environment is created with
``autoescape=True`` for every template, so text taken from logs (rule names, IPs and,
later, raw log lines) is always HTML-escaped. The template never uses the ``safe``
filter. ``StrictUndefined`` turns a typo in a template variable into an error instead
of an empty cell.

Bad input never stops the run (NFR-REL-01): corrupt events or alert lines are logged
and skipped, like in ``argus analyze``. Only the file name of each input (not its full
path) is printed in the report, so a shared report does not reveal local folders.
"""

from __future__ import annotations

import contextlib
import logging
import os
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from argus.export.jsonl import alert_from_ecs, iter_jsonl, read_events
from argus.models.schema import Alert, Event

__all__ = [
    "DEFAULT_REPORT_PATH",
    "REPORT_TITLE",
    "TEMPLATE_NAME",
    "AlertRow",
    "ReportAlert",
    "ReportData",
    "build_report_data",
    "create_environment",
    "format_timestamp",
    "read_report_alerts",
    "render_report",
    "write_report",
]

logger = logging.getLogger(__name__)

PathLike = str | os.PathLike[str]

DEFAULT_REPORT_PATH = Path("reports") / "report.html"
TEMPLATE_NAME = "report.html.j2"
REPORT_TITLE = "Argus security report"
ENCODING = "utf-8"


# ---------------------------------------------------------------------------
# DATA PASSED TO THE TEMPLATE
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ReportAlert:
    """One line of alerts.enriched.jsonl: the alert and how many repeats were merged into it.

    ``duplicate_count`` follows argus analyze (FR-DED-03): 0 means the alert was alone,
    2 means two later repeats were merged into it, so it stands for 3 occurrences.
    """

    alert: Alert
    duplicate_count: int = 0


@dataclass(frozen=True, slots=True)
class AlertRow:
    """One row of the alert table, already formatted as text for the template."""

    alert_id: str
    rule_id: str
    rule_name: str
    detection_type: str
    score: int
    severity: str
    source_ip: str
    start: str
    end: str
    event_count: int
    duplicate_count: int


@dataclass(frozen=True, slots=True)
class ReportData:
    """Everything the template shows. Built once, rendered as many times as needed."""

    title: str
    generated_at: str
    events_file: str
    alerts_file: str
    event_count: int
    first_event: str | None
    last_event: str | None
    alert_count: int
    occurrence_count: int
    alerts: tuple[AlertRow, ...]


# ---------------------------------------------------------------------------
# BUILDING THE DATA
# ---------------------------------------------------------------------------
def format_timestamp(ts: datetime) -> str:
    """Show an aware datetime in UTC, to the second: ``2026-11-01 08:00:00 UTC``."""
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError(f"timestamp must be timezone-aware (got {ts!r})")
    return ts.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _row(item: ReportAlert) -> AlertRow:
    alert = item.alert
    return AlertRow(
        alert_id=alert.id,
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        detection_type=alert.detection_type.value,
        score=alert.score,
        severity=alert.severity.value,
        source_ip=alert.source_ip or "-",
        start=format_timestamp(alert.start),
        end=format_timestamp(alert.end),
        event_count=alert.event_count,
        duplicate_count=item.duplicate_count,
    )


def _sort_key(item: ReportAlert) -> tuple[int, datetime, str, str]:
    """Highest score first, then the earliest, then by rule and id (stable output)."""
    alert = item.alert
    return (-alert.score, alert.start, alert.rule_id, alert.id)


def build_report_data(
    events: Iterable[Event],
    alerts: Iterable[ReportAlert],
    *,
    generated_at: datetime,
    events_file: str = "events.jsonl",
    alerts_file: str = "alerts.enriched.jsonl",
    title: str = REPORT_TITLE,
) -> ReportData:
    """Count the events, find their time span and turn every alert into a table row.

    ``events`` is consumed once, so a generator works. Alerts are sorted by score
    (highest first), then by start time, rule id and alert id, so the same input
    always gives the same report.
    """
    event_count = 0
    first: datetime | None = None
    last: datetime | None = None
    for event in events:
        event_count += 1
        if first is None or event.timestamp < first:
            first = event.timestamp
        if last is None or event.timestamp > last:
            last = event.timestamp

    ordered = sorted(alerts, key=_sort_key)
    return ReportData(
        title=title,
        generated_at=format_timestamp(generated_at),
        events_file=events_file,
        alerts_file=alerts_file,
        event_count=event_count,
        first_event=None if first is None else format_timestamp(first),
        last_event=None if last is None else format_timestamp(last),
        alert_count=len(ordered),
        occurrence_count=sum(1 + item.duplicate_count for item in ordered),
        alerts=tuple(_row(item) for item in ordered),
    )


# ---------------------------------------------------------------------------
# READING THE INPUT FILES
# ---------------------------------------------------------------------------
def _duplicate_count(record: Mapping[str, Any]) -> int:
    """``argus.duplicate_count`` written by argus analyze; 0 when missing or invalid."""
    section = record.get("argus")
    value = section.get("duplicate_count") if isinstance(section, dict) else None
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return 0


def read_report_alerts(
    alerts_path: PathLike, events_by_id: Mapping[str, Event]
) -> list[ReportAlert]:
    """Read alerts.enriched.jsonl and re-attach every alert to its evidence events.

    A line that is not valid JSON is skipped by ``iter_jsonl``; an alert that cannot
    be rebuilt (for example an evidence event missing from events.jsonl) is logged
    and skipped. Raises ``OSError`` when the file cannot be read.
    """
    alerts: list[ReportAlert] = []
    for number, record in enumerate(iter_jsonl(alerts_path, strict=False), start=1):
        try:
            alert = alert_from_ecs(record, events_by_id)
        except (ValueError, TypeError) as exc:
            logger.warning("Skipping alert record %d of %s: %s", number, alerts_path, exc)
            continue
        alerts.append(ReportAlert(alert, _duplicate_count(record)))
    return alerts


# ---------------------------------------------------------------------------
# RENDERING AND WRITING
# ---------------------------------------------------------------------------
def create_environment() -> Environment:
    """The Jinja2 environment of the report: package templates, escaping always on."""
    return Environment(
        loader=PackageLoader("argus.reporting", "templates"),
        autoescape=True,  # every template, whatever its file extension (NFR-SEC-05)
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def render_report(data: ReportData, *, environment: Environment | None = None) -> str:
    """Render ``report.html.j2`` with ``data`` and return the HTML text."""
    env = environment if environment is not None else create_environment()
    return env.get_template(TEMPLATE_NAME).render(report=data)


def _write_text_atomic(path: Path, text: str) -> None:
    """Write UTF-8 text with LF line ends through a temporary file and a rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("xb") as f:  # binary: no "\r\n" on Windows
            f.write(text.encode(ENCODING))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise


def write_report(
    events_path: PathLike,
    alerts_path: PathLike,
    output_path: PathLike = DEFAULT_REPORT_PATH,
    *,
    generated_at: datetime | None = None,
    title: str = REPORT_TITLE,
) -> ReportData:
    """Read events.jsonl and alerts.enriched.jsonl, render the report and write it.

    ``generated_at`` defaults to now (UTC); pass a fixed time for a reproducible file.
    The output folder is created when missing and the file is replaced atomically.
    Returns the data that was rendered. Raises ``OSError`` when a file cannot be read
    or written.
    """
    events = read_events(events_path, strict=False)
    alerts = read_report_alerts(alerts_path, {event.id: event for event in events})
    data = build_report_data(
        events,
        alerts,
        generated_at=generated_at if generated_at is not None else datetime.now(UTC),
        events_file=Path(events_path).name,
        alerts_file=Path(alerts_path).name,
        title=title,
    )
    _write_text_atomic(Path(output_path), render_report(data))
    return data
