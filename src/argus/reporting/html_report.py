"""Render the self-contained HTML report (ARG-52, FR-RPT-01, FR-RPT-02).

``argus report`` is the third, independent step of the pipeline (FR-CLI-07). It only
reads files and only writes one file:

    events.jsonl            (written by argus detect)
    alerts.enriched.jsonl   (written by argus analyze)
        -> alerts re-attached to their evidence events
        -> one ReportData snapshot (counts, time span, summary, alert rows, evidence)
        -> Jinja2 template reporting/templates/report.html.j2
        -> report.html      (by default reports/report.html, gitignored)

Summary (ARG-54, FR-RPT-04): between the overview and the alert table the report counts
the alerts by severity and by detection type (every severity and both types always show,
even with 0), by rule or model id, and lists the busiest source IPs. Each count comes
twice: alerts (lines of alerts.enriched.jsonl) and occurrences (those alerts plus the
repeats merged into them). The same IP can appear in several alerts on purpose: different
detectors flag the same attack, and deduplication keys on the rule, so those alerts are
kept apart.

Evidence (ARG-53, FR-RPT-03): after the alert table, every alert gets a card with what an
analyst needs to check it: rule or model id and name, detection type, score and severity,
MITRE tactic and technique (``-`` when the alert has none), the source IP with its country
and ASN organisation or the word "internal", the start and end times, and the contributing
events with their raw ``event.original`` line in an expandable ``<details>`` element (no
script needed). The first alert is open, the others are closed.

Untrusted content (AS-06, NFR-SEC-05): everything taken from a log is text, never markup.
Besides Jinja2 autoescaping, the evidence text is made harmless to read: control and
invisible formatting characters (an ESC byte, a line break, a right-to-left override, a lone
surrogate) are replaced by visible escapes such as ``\\x1b``, a raw line longer than
``MAX_ORIGINAL_CHARS`` is cut and says how many characters are not shown, and an alert shows
at most ``MAX_EVIDENCE_EVENTS`` events and says how many more exist.

Self-contained (FR-RPT-01, IF-UI-03): the template inlines its CSS and has no script,
no image, no font and no link to any other file or server. A Content-Security-Policy
meta tag (``default-src 'none'``) also tells the browser to refuse anything external,
so the report opens offline and cannot call home.

Escaping (NFR-SEC-05, threat T-03): the Jinja2 environment is created with
``autoescape=True`` for every template, so text taken from logs (rule names, IPs and
raw log lines) is always HTML-escaped. The template never uses the ``safe``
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
import unicodedata
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from argus.analytics.geoip import is_internal
from argus.export.jsonl import alert_from_ecs, iter_jsonl, read_events
from argus.models.schema import (
    Alert,
    DetectionType,
    Event,
    FeatureContribution,
    SchemaError,
    Severity,
    explanation_from_ecs,
)

__all__ = [
    "DEFAULT_REPORT_PATH",
    "DETECTION_TYPE_ORDER",
    "MAX_DESCRIPTION_CHARS",
    "MAX_EVIDENCE_EVENTS",
    "MAX_FIELD_CHARS",
    "MAX_ORIGINAL_CHARS",
    "NOT_AVAILABLE",
    "REPORT_TITLE",
    "SEVERITY_ORDER",
    "TEMPLATE_NAME",
    "TOP_SOURCES_LIMIT",
    "UNKNOWN_SOURCE",
    "AlertEvidence",
    "AlertRow",
    "EvidenceEvent",
    "ExplanationLine",
    "ReportAlert",
    "ReportData",
    "SourceSummary",
    "SummaryCount",
    "build_report_data",
    "create_environment",
    "explanation_lines",
    "format_number",
    "format_timestamp",
    "read_report_alerts",
    "render_report",
    "visible_text",
    "write_report",
]

logger = logging.getLogger(__name__)

PathLike = str | os.PathLike[str]

DEFAULT_REPORT_PATH = Path("reports") / "report.html"
TEMPLATE_NAME = "report.html.j2"
REPORT_TITLE = "Argus security report"
ENCODING = "utf-8"

# Characters shown as escapes by visible_text(): control, invisible format, surrogate,
# line separator and paragraph separator (Unicode general categories).
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

# Fixed display order of the summary (most serious first). Every entry always shows.
SEVERITY_ORDER: tuple[str, ...] = (
    Severity.CRITICAL.value,
    Severity.HIGH.value,
    Severity.MEDIUM.value,
    Severity.LOW.value,
)
DETECTION_TYPE_ORDER: tuple[str, ...] = (DetectionType.RULE.value, DetectionType.ANOMALY.value)
TOP_SOURCES_LIMIT = 10
UNKNOWN_SOURCE = "-"  # alerts without a source IP are grouped under this label

# Evidence (ARG-53). Limits keep one hostile or huge log line from making the report unusable.
NOT_AVAILABLE = "-"  # shown for a value an alert does not have (no MITRE, no country, no ASN)
MAX_EVIDENCE_EVENTS = 50  # evidence events listed per alert; the rest is counted, not shown
MAX_ORIGINAL_CHARS = 2000  # characters of one raw event.original line
MAX_DESCRIPTION_CHARS = 1000  # characters of the rule or model description
MAX_FIELD_CHARS = 200  # characters of any other text taken from an event
NETWORK_INTERNAL = "internal"  # source IP that is not a public internet address
NETWORK_PUBLIC = "public"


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
class EvidenceEvent:
    """One event that contributed to an alert. All text is already safe to read.

    ``original`` is the raw log line (``event.original``) with invisible characters shown
    as escapes and cut at ``MAX_ORIGINAL_CHARS``; ``original_omitted`` is how many
    characters of the line are not shown (0 = the whole line is there).
    """

    event_id: str
    time: str
    dataset: str
    action: str
    source_ip: str
    user_name: str
    original: str
    original_omitted: int


@dataclass(frozen=True, slots=True)
class ExplanationLine:
    """One feature that drove an anomaly alert (ARG-72), already formatted as text.

    ``deviation`` is the signed z-score ("+12.3"), ``ratio`` the "x times normal" value
    ("35.0x") or "-" when the baseline is 0, ``weight`` the Random Forest importance or "-".
    """

    feature: str
    value: str
    baseline: str
    deviation: str
    ratio: str
    weight: str
    summary: str


@dataclass(frozen=True, slots=True)
class AlertEvidence:
    """Everything the evidence card of one alert shows (ARG-53, FR-RPT-03).

    ``row`` repeats the fields of the alert table (rule, type, score, severity, source IP,
    start, end, repeats). ``network`` is "internal", "public" or "-" (no source IP).
    ``events`` holds at most ``MAX_EVIDENCE_EVENTS`` events, oldest first;
    ``hidden_events`` is how many more the alert has.
    """

    row: AlertRow
    ruleset: str
    description: str
    description_omitted: int
    mitre_tactic: str
    mitre_technique: str
    network: str
    country: str
    asn: str
    occurrences: int
    events: tuple[EvidenceEvent, ...]
    hidden_events: int
    expanded: bool
    explanation: tuple[ExplanationLine, ...] = ()


@dataclass(frozen=True, slots=True)
class SummaryCount:
    """One line of a summary table: a label with its alert and occurrence counts."""

    label: str
    alerts: int
    occurrences: int


@dataclass(frozen=True, slots=True)
class SourceSummary:
    """One line of the "Top sources" table: everything the alerts of one source IP say."""

    source_ip: str
    alerts: int
    occurrences: int
    max_severity: str
    max_score: int
    rule_ids: tuple[str, ...]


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
    by_severity: tuple[SummaryCount, ...]
    by_type: tuple[SummaryCount, ...]
    by_rule: tuple[SummaryCount, ...]
    top_sources: tuple[SourceSummary, ...]
    source_count: int
    evidence: tuple[AlertEvidence, ...]


# ---------------------------------------------------------------------------
# BUILDING THE DATA
# ---------------------------------------------------------------------------
def format_timestamp(ts: datetime) -> str:
    """Show an aware datetime in UTC, to the second: ``2026-11-01 08:00:00 UTC``."""
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError(f"timestamp must be timezone-aware (got {ts!r})")
    return ts.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def format_number(value: float) -> str:
    """Compact number for the report: 42, 1.2, 0.3333 (no 42.0 or long fractions)."""
    if value.is_integer():
        return str(int(value))
    return f"{value:.4g}"


def explanation_lines(contributions: Iterable[FeatureContribution]) -> tuple[ExplanationLine, ...]:
    """The explanation of an alert as text rows for the report and the dashboard."""
    lines: list[ExplanationLine] = []
    for item in contributions:
        ratio = item.ratio
        lines.append(
            ExplanationLine(
                feature=_clip(item.feature, MAX_FIELD_CHARS)[0],
                value=format_number(item.value),
                baseline=format_number(item.baseline),
                deviation=f"{item.deviation:+.1f}",
                ratio=NOT_AVAILABLE if ratio is None else f"{ratio:.1f}x",
                weight=NOT_AVAILABLE if item.weight is None else f"{item.weight:.3f}",
                summary=_clip(item.summary, MAX_DESCRIPTION_CHARS)[0],
            )
        )
    return tuple(lines)


def _row(item: ReportAlert) -> AlertRow:
    alert = item.alert
    return AlertRow(
        alert_id=alert.id,
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        detection_type=alert.detection_type.value,
        score=alert.score,
        severity=alert.severity.value,
        source_ip=alert.source_ip or UNKNOWN_SOURCE,
        start=format_timestamp(alert.start),
        end=format_timestamp(alert.end),
        event_count=alert.event_count,
        duplicate_count=item.duplicate_count,
    )


def visible_text(text: str) -> str:
    """Make untrusted text readable and harmless: show invisible characters as escapes.

    Control characters (line breaks, ESC, NUL...), invisible formatting characters
    (zero-width and right-to-left overrides), line and paragraph separators and lone
    surrogates become ``\\n``, ``\\x1b``, ``\\u202e``... Everything else, accents and
    emoji included, is kept. A backslash that was already in the text is kept as it is.
    """
    named = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
    parts: list[str] = []
    for char in text:
        if unicodedata.category(char) not in _INVISIBLE_CATEGORIES:
            parts.append(char)
        elif char in named:
            parts.append(named[char])
        else:
            code = ord(char)
            if code <= 0xFF:
                parts.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                parts.append(f"\\u{code:04x}")
            else:
                parts.append(f"\\U{code:08x}")
    return "".join(parts)


def _clip(text: str, limit: int) -> tuple[str, int]:
    """The safe text cut at ``limit`` characters, and how many characters were left out."""
    return visible_text(text[:limit]), max(0, len(text) - limit)


def _evidence_event(event: Event) -> EvidenceEvent:
    original, omitted = _clip(event.original, MAX_ORIGINAL_CHARS)
    return EvidenceEvent(
        event_id=_clip(event.id, MAX_FIELD_CHARS)[0],
        time=format_timestamp(event.timestamp),
        dataset=_clip(event.dataset, MAX_FIELD_CHARS)[0],
        action=_clip(event.action, MAX_FIELD_CHARS)[0],
        source_ip=_clip(event.source_ip or NOT_AVAILABLE, MAX_FIELD_CHARS)[0],
        user_name=_clip(event.user_name or NOT_AVAILABLE, MAX_FIELD_CHARS)[0],
        original=original,
        original_omitted=omitted,
    )


def _network(source_ip: str | None) -> str:
    if source_ip is None:
        return NOT_AVAILABLE
    return NETWORK_INTERNAL if is_internal(source_ip) else NETWORK_PUBLIC


def _evidence(item: ReportAlert, *, expanded: bool) -> AlertEvidence:
    alert = item.alert
    description, description_omitted = _clip(alert.rule_description, MAX_DESCRIPTION_CHARS)
    mitre = alert.mitre
    ordered = sorted(alert.events, key=lambda event: (event.timestamp, event.id))
    return AlertEvidence(
        row=_row(item),
        ruleset=_clip(alert.ruleset, MAX_FIELD_CHARS)[0],
        description=description,
        description_omitted=description_omitted,
        mitre_tactic=NOT_AVAILABLE
        if mitre is None
        else _clip(f"{mitre.tactic_id} {mitre.tactic_name}", MAX_FIELD_CHARS)[0],
        mitre_technique=NOT_AVAILABLE
        if mitre is None
        else _clip(f"{mitre.technique_id} {mitre.technique_name}", MAX_FIELD_CHARS)[0],
        network=_network(alert.source_ip),
        country=alert.geo_country_iso or NOT_AVAILABLE,
        asn=_clip(alert.as_org_name or NOT_AVAILABLE, MAX_FIELD_CHARS)[0],
        occurrences=_occurrences(item),
        events=tuple(_evidence_event(event) for event in ordered[:MAX_EVIDENCE_EVENTS]),
        hidden_events=max(0, len(ordered) - MAX_EVIDENCE_EVENTS),
        expanded=expanded,
        explanation=explanation_lines(alert.explanation),
    )


def _sort_key(item: ReportAlert) -> tuple[int, datetime, str, str]:
    """Highest score first, then the earliest, then by rule and id (stable output)."""
    alert = item.alert
    return (-alert.score, alert.start, alert.rule_id, alert.id)


def _occurrences(item: ReportAlert) -> int:
    """The alert itself plus the repeats merged into it."""
    return 1 + item.duplicate_count


def _count_by(
    items: Iterable[ReportAlert], label_of: Callable[[Alert], str]
) -> dict[str, tuple[int, int]]:
    """Map a label to (alert count, occurrence count)."""
    totals: dict[str, tuple[int, int]] = {}
    for item in items:
        label = label_of(item.alert)
        alerts, occurrences = totals.get(label, (0, 0))
        totals[label] = (alerts + 1, occurrences + _occurrences(item))
    return totals


def _fixed_order(
    totals: Mapping[str, tuple[int, int]], order: Iterable[str]
) -> tuple[SummaryCount, ...]:
    """One line per label of `order`, with 0 for a label that has no alert."""
    return tuple(SummaryCount(label, *totals.get(label, (0, 0))) for label in order)


def _by_rule(items: Iterable[ReportAlert]) -> tuple[SummaryCount, ...]:
    """Counts per rule or model id: most alerts first, then most occurrences, then id."""
    totals = _count_by(items, lambda alert: alert.rule_id)
    lines = (SummaryCount(label, *counts) for label, counts in totals.items())
    return tuple(sorted(lines, key=lambda line: (-line.alerts, -line.occurrences, line.label)))


def _source_summary(source_ip: str, items: list[ReportAlert]) -> SourceSummary:
    max_score = max(item.alert.score for item in items)
    return SourceSummary(
        source_ip=source_ip,
        alerts=len(items),
        occurrences=sum(_occurrences(item) for item in items),
        max_severity=Severity.from_score(max_score).value,
        max_score=max_score,
        rule_ids=tuple(sorted({item.alert.rule_id for item in items})),
    )


def _top_sources(items: Iterable[ReportAlert]) -> tuple[tuple[SourceSummary, ...], int]:
    """The busiest sources and the number of distinct sources.

    Sorted by highest score, then most alerts, then IP text (so the order never
    depends on the input order). Only ``TOP_SOURCES_LIMIT`` lines are kept.
    """
    groups: dict[str, list[ReportAlert]] = {}
    for item in items:
        groups.setdefault(item.alert.source_ip or UNKNOWN_SOURCE, []).append(item)
    lines = sorted(
        (_source_summary(ip, group) for ip, group in groups.items()),
        key=lambda line: (-line.max_score, -line.alerts, line.source_ip),
    )
    return tuple(lines[:TOP_SOURCES_LIMIT]), len(groups)


def build_report_data(
    events: Iterable[Event],
    alerts: Iterable[ReportAlert],
    *,
    generated_at: datetime,
    events_file: str = "events.jsonl",
    alerts_file: str = "alerts.enriched.jsonl",
    title: str = REPORT_TITLE,
) -> ReportData:
    """Count the events, find their time span, summarise the alerts and build the table rows.

    ``events`` is consumed once, so a generator works. Alerts are sorted by score
    (highest first), then by start time, rule id and alert id, so the same input
    always gives the same report. The summary (ARG-54) counts alerts and occurrences
    by severity, by detection type and by rule or model id, and keeps the
    ``TOP_SOURCES_LIMIT`` busiest source IPs. ``evidence`` (ARG-53) has one entry per alert,
    in the same order as ``alerts``.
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
    top_sources, source_count = _top_sources(ordered)
    return ReportData(
        title=title,
        generated_at=format_timestamp(generated_at),
        events_file=events_file,
        alerts_file=alerts_file,
        event_count=event_count,
        first_event=None if first is None else format_timestamp(first),
        last_event=None if last is None else format_timestamp(last),
        alert_count=len(ordered),
        occurrence_count=sum(_occurrences(item) for item in ordered),
        alerts=tuple(_row(item) for item in ordered),
        by_severity=_fixed_order(
            _count_by(ordered, lambda alert: alert.severity.value), SEVERITY_ORDER
        ),
        by_type=_fixed_order(
            _count_by(ordered, lambda alert: alert.detection_type.value), DETECTION_TYPE_ORDER
        ),
        by_rule=_by_rule(ordered),
        top_sources=top_sources,
        source_count=source_count,
        evidence=tuple(_evidence(item, expanded=index == 0) for index, item in enumerate(ordered)),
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
    and skipped. Raises ``OSError`` when the file cannot be read. The anomaly explanation
    (``argus.explanation``, ARG-72) is restored on the alert; files written before it
    simply give alerts without an explanation.
    """
    alerts: list[ReportAlert] = []
    for number, record in enumerate(iter_jsonl(alerts_path, strict=False), start=1):
        try:
            alert = alert_from_ecs(record, events_by_id)
        except (ValueError, TypeError) as exc:
            logger.warning("Skipping alert record %d of %s: %s", number, alerts_path, exc)
            continue
        alert.explanation = _explanation(record, number, alerts_path)
        alerts.append(ReportAlert(alert, _duplicate_count(record)))
    return alerts


def _explanation(
    record: dict[str, Any], number: int, alerts_path: PathLike
) -> list[FeatureContribution]:
    """argus.explanation of one record (ARG-72); empty when missing or malformed.

    A malformed explanation is logged and dropped: the alert itself is still valid.
    """
    try:
        return explanation_from_ecs(record)
    except SchemaError as exc:
        logger.warning(
            "Ignoring the explanation of alert record %d of %s: %s", number, alerts_path, exc
        )
        return []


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
    """Write UTF-8 text with LF line ends through a temporary file and a rename.

    A lone surrogate (it cannot be encoded) is written as ``\\udXXX`` text instead of
    stopping the run (NFR-REL-01).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("xb") as f:  # binary: no "\r\n" on Windows
            f.write(text.encode(ENCODING, errors="backslashreplace"))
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
