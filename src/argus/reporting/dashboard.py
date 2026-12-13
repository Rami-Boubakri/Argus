"""Interactive alerts dashboard (ARG-68, FR-RPT-05, AT-22).

An optional, read-only web page to explore ``alerts.enriched.jsonl`` after the static HTML
report (ARG-52..54) is no longer enough: filter, sort, search, open one alert and read its
evidence. It is a local tool for one analyst, not a service:

    uv run python dashboard/app.py --alerts data/alerts.enriched.jsonl

    http://127.0.0.1:8050/                 alerts, filters and summary
    http://127.0.0.1:8050/alerts/<id>      one alert with its evidence events
    http://127.0.0.1:8050/api/alerts       the same query as JSON
    http://127.0.0.1:8050/api/alerts/<id>  one alert with its evidence as JSON

Flask is an optional extra (``uv sync --extra dashboard``). Nothing else in Argus imports
this module, so the pipeline (detect, analyze, report) works without Flask.

What is reused (ARG-52..54): ``read_report_alerts`` rebuilds the alerts from the two files,
``build_report_data`` makes the summary and the evidence, ``visible_text`` and
``format_timestamp`` make every text safe and readable. The dashboard only adds the query
(filter, sort, page) and the web layer.

Query string (GET, so every view has a link you can bookmark or send to a colleague):

    severity=high  type=rule|anomaly  rule=SL-AUTH-001  source=8.8.8.8 (or ``-``)
    q=text         sort=score|time|rule|source|events|occurrences  order=asc|desc
    page=2         limit=1..500

A known parameter with a bad value is refused with HTTP 400 and a message (page or JSON);
an empty value means "not set" and a parameter the dashboard does not know is ignored.
A value that matches nothing is not an error: the page just shows no alert.

Fresh data: the two files are read again as soon as their modification time or size
changes, so a new ``argus detect`` and ``argus analyze`` run shows up on the next click.

Safety (AS-06, NFR-SEC-05): every template is rendered with the report's Jinja2 environment
(autoescape on, no ``safe`` filter), raw log text goes through ``visible_text``, and each
response carries a Content-Security-Policy that forbids scripts and any external resource.
The server listens on 127.0.0.1 by default and has no login, so it refuses nothing a local
user can already read; the launcher warns when another address is chosen.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import math
import os
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from flask import Flask, Response, jsonify, request, url_for
from jinja2 import Environment
from werkzeug.exceptions import NotFound

from argus.export.jsonl import iter_jsonl, read_events
from argus.models.schema import Alert, DetectionType, Severity
from argus.reporting.html_report import (
    DETECTION_TYPE_ORDER,
    SEVERITY_ORDER,
    UNKNOWN_SOURCE,
    AlertEvidence,
    AlertRow,
    ReportAlert,
    ReportData,
    build_report_data,
    create_environment,
    format_timestamp,
    read_report_alerts,
)

__all__ = [
    "DEFAULT_ALERTS_PATH",
    "DEFAULT_HOST",
    "DEFAULT_LIMIT",
    "DEFAULT_PORT",
    "MAX_LIMIT",
    "MAX_TEXT_CHARS",
    "ORDERS",
    "SORT_KEYS",
    "MITRE_TACTICS",
    "AlertStore",
    "ChartBar",
    "ConsoleView",
    "DashboardQuery",
    "QueryError",
    "Snapshot",
    "build_console_view",
    "build_parser",
    "create_app",
    "filter_alerts",
    "main",
    "parse_query",
    "sort_rows",
]

logger = logging.getLogger(__name__)

PathLike = str | os.PathLike[str]

DEFAULT_ALERTS_PATH = Path("data") / "alerts.enriched.jsonl"
DEFAULT_EVENTS_NAME = "events.jsonl"  # looked for next to the alerts file when not given
DEFAULT_HOST = "127.0.0.1"  # loopback only: the dashboard has no login
DEFAULT_PORT = 8050
DEFAULT_LIMIT = 100  # alerts per page
MAX_LIMIT = 500
MAX_TEXT_CHARS = 200  # longest accepted filter or search text
DEFAULT_SORT = "score"
DEFAULT_ORDER = "desc"
ORDERS: tuple[str, ...] = ("asc", "desc")

STATUS_OK = "ok"
STATUS_NO_ALERTS_FILE = "no_alerts_file"
STATUS_NO_EVENTS_FILE = "no_events_file"
STATUS_EMPTY = "empty"
STATUS_UNREADABLE = "unreadable"

TIMELINE_BUCKETS = 24  # bars in the alerts-over-time chart

# The 14 enterprise ATT&CK tactics in kill-chain order, so the coverage row always has the
# same shape and an empty cell shows a tactic no alert touched.
MITRE_TACTICS: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

# Sent with every response: no script, no external file; forms may only post to this server.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


# ---------------------------------------------------------------------------
# THE QUERY
# ---------------------------------------------------------------------------
class QueryError(ValueError):
    """A known query parameter has a value the dashboard cannot use (HTTP 400)."""


@dataclass(frozen=True, slots=True)
class DashboardQuery:
    """What the analyst asked for: the filters, the order and the page.

    ``None`` means "no filter". ``text`` is the free-text search, ``source`` is an exact
    source IP (``-`` for the alerts that have none).
    """

    severity: str | None = None
    detection_type: str | None = None
    rule: str | None = None
    source: str | None = None
    text: str | None = None
    sort: str = DEFAULT_SORT
    order: str = DEFAULT_ORDER
    page: int = 1
    limit: int = DEFAULT_LIMIT

    def as_params(self) -> dict[str, str]:
        """The query string parameters that differ from the defaults (used to build links)."""
        params = {
            "severity": self.severity,
            "type": self.detection_type,
            "rule": self.rule,
            "source": self.source,
            "q": self.text,
        }
        found = {name: value for name, value in params.items() if value is not None}
        if self.sort != DEFAULT_SORT:
            found["sort"] = self.sort
        if self.order != DEFAULT_ORDER:
            found["order"] = self.order
        if self.page != 1:
            found["page"] = str(self.page)
        if self.limit != DEFAULT_LIMIT:
            found["limit"] = str(self.limit)
        return found


def _choice(args: Mapping[str, str], name: str, allowed: Sequence[str]) -> str | None:
    value = args.get(name, "").strip().lower()
    if not value:
        return None
    if value not in allowed:
        raise QueryError(f"{name} must be one of: {', '.join(allowed)}")
    return value


def _text(args: Mapping[str, str], name: str) -> str | None:
    value = args.get(name, "").strip()
    if not value:
        return None
    if len(value) > MAX_TEXT_CHARS:
        raise QueryError(f"{name} is longer than {MAX_TEXT_CHARS} characters")
    return value


def _number(args: Mapping[str, str], name: str, default: int, low: int, high: int | None) -> int:
    raw = args.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise QueryError(f"{name} must be a whole number") from None
    if value < low or (high is not None and value > high):
        bound = f"at least {low}" if high is None else f"between {low} and {high}"
        raise QueryError(f"{name} must be {bound}")
    return value


# Sorting. The rows already come in the report order (highest score, then earliest, then
# rule and id); Python's sort is stable, so equal values keep that order.
def _ip_key(source_ip: str) -> tuple[int | str, ...]:
    """Numeric order for IP addresses (10.0.0.2 before 10.0.0.10), text after them."""
    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        return (1, 0, source_ip)
    return (0, address.version, int(address))


SORT_KEYS: dict[str, Callable[[AlertRow], tuple[int | str, ...]]] = {
    "score": lambda row: (row.score,),
    "time": lambda row: (row.start,),  # "2026-11-01 08:00:00 UTC": text order is time order
    "rule": lambda row: (row.rule_id,),
    "source": lambda row: _ip_key(row.source_ip),
    "events": lambda row: (row.event_count,),
    "occurrences": lambda row: (1 + row.duplicate_count,),
}


def parse_query(args: Mapping[str, str]) -> DashboardQuery:
    """Read and check the query string. Raises ``QueryError`` for a bad value."""
    return DashboardQuery(
        severity=_choice(args, "severity", SEVERITY_ORDER),
        detection_type=_choice(args, "type", DETECTION_TYPE_ORDER),
        rule=_text(args, "rule"),
        source=_text(args, "source"),
        text=_text(args, "q"),
        sort=_choice(args, "sort", tuple(SORT_KEYS)) or DEFAULT_SORT,
        order=_choice(args, "order", ORDERS) or DEFAULT_ORDER,
        page=_number(args, "page", 1, 1, None),
        limit=_number(args, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT),
    )


def _haystack(alert: Alert) -> str:
    """All the text the free-text search looks into: the alert, its context and its events.

    The explanation sentences of an anomaly alert (ARG-72) are searched too, so a search
    for "failed_count" finds the alerts that this feature drove.
    """
    mitre = alert.mitre
    parts = [
        alert.rule_id,
        alert.rule_name,
        alert.rule_description,
        alert.ruleset,
        alert.severity.value,
        alert.source_ip or "",
        alert.geo_country_iso or "",
        alert.as_org_name or "",
        alert.user_name or "",
        alert.host_hostname or "",
    ]
    if mitre is not None:
        parts += [mitre.tactic_id, mitre.tactic_name, mitre.technique_id, mitre.technique_name]
    parts += [item.summary for item in alert.explanation]
    for event in alert.events:
        parts += [event.original, event.user_name or "", event.dataset, event.action]
    return "\n".join(parts).casefold()


def _matches(item: ReportAlert, query: DashboardQuery, needle: str | None) -> bool:
    alert = item.alert
    return (
        (query.severity is None or alert.severity.value == query.severity)
        and (query.detection_type is None or alert.detection_type.value == query.detection_type)
        and (query.rule is None or alert.rule_id == query.rule)
        and (query.source is None or (alert.source_ip or UNKNOWN_SOURCE) == query.source)
        and (needle is None or needle in _haystack(alert))
    )


def filter_alerts(alerts: Sequence[ReportAlert], query: DashboardQuery) -> list[ReportAlert]:
    """The alerts that match every filter of ``query`` (the order is kept).

    Severity, type, rule and source must be equal; ``text`` is searched, ignoring case, in
    the rule id, name and description, MITRE names, source IP, country, organisation, user,
    host and in the raw log lines of the evidence events.
    """
    needle = None if query.text is None else query.text.casefold()
    return [item for item in alerts if _matches(item, query, needle)]


def sort_rows(rows: Sequence[AlertRow], sort: str, order: str) -> tuple[AlertRow, ...]:
    """The table rows ordered by one of ``SORT_KEYS``; ``order`` is ``asc`` or ``desc``."""
    if sort not in SORT_KEYS:
        raise QueryError(f"sort must be one of: {', '.join(SORT_KEYS)}")
    if order not in ORDERS:
        raise QueryError(f"order must be one of: {', '.join(ORDERS)}")
    return tuple(sorted(rows, key=SORT_KEYS[sort], reverse=order == "desc"))


# ---------------------------------------------------------------------------
# THE DATA: THE TWO FILES, READ AGAIN WHEN THEY CHANGE
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Snapshot:
    """The alerts of one reading of the files, or the reason there are none.

    ``status`` is ``ok``, ``no_alerts_file``, ``no_events_file``, ``empty`` or
    ``unreadable``; ``message`` explains it to the analyst. ``skipped`` counts the alert
    lines that could not be rebuilt (for example an evidence event missing from the events
    file). Only file names are kept, never the folders (like the static report).
    """

    status: str
    message: str
    alerts: tuple[ReportAlert, ...]
    skipped: int
    alerts_file: str
    events_file: str


def _stamp(path: Path) -> tuple[int, int] | None:
    """Modification time and size of a file; None when it cannot be read."""
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size


class AlertStore:
    """Reads ``alerts.enriched.jsonl`` and ``events.jsonl`` and keeps the result in memory.

    ``snapshot()`` returns the last result while both files keep the same modification
    time and size, and reads them again when one changes, appears or disappears.
    It never raises for a missing, empty or unreadable file: the reason is in the snapshot.
    """

    def __init__(self, alerts_path: PathLike, events_path: PathLike | None = None) -> None:
        self.alerts_path = Path(alerts_path)
        self.events_path = (
            Path(events_path)
            if events_path is not None
            else self.alerts_path.with_name(DEFAULT_EVENTS_NAME)
        )
        self._lock = threading.Lock()
        self._key: tuple[tuple[int, int] | None, tuple[int, int] | None] | None = None
        self._snapshot: Snapshot | None = None

    def snapshot(self) -> Snapshot:
        key = (_stamp(self.alerts_path), _stamp(self.events_path))
        with self._lock:
            if self._snapshot is None or key != self._key:
                self._snapshot = self._read(key)
                self._key = key
            return self._snapshot

    def _problem(self, status: str, message: str) -> Snapshot:
        return Snapshot(
            status=status,
            message=message,
            alerts=(),
            skipped=0,
            alerts_file=self.alerts_path.name,
            events_file=self.events_path.name,
        )

    def _read(self, key: tuple[tuple[int, int] | None, tuple[int, int] | None]) -> Snapshot:
        alerts_name, events_name = self.alerts_path.name, self.events_path.name
        if key[0] is None:
            return self._problem(
                STATUS_NO_ALERTS_FILE,
                f"{alerts_name} was not found. Run argus detect and argus analyze first, "
                "or start the dashboard with --alerts <file>.",
            )
        if key[1] is None:
            return self._problem(
                STATUS_NO_EVENTS_FILE,
                f"{events_name} was not found. The alerts need it to show their evidence: "
                "start the dashboard with --events <file>.",
            )
        try:
            events = read_events(self.events_path, strict=False)
            alerts = read_report_alerts(self.alerts_path, {event.id: event for event in events})
            lines = sum(1 for _ in iter_jsonl(self.alerts_path, strict=False))
        except OSError as exc:
            logger.warning("Cannot read the dashboard files: %s", exc)
            return self._problem(
                STATUS_UNREADABLE, f"{alerts_name} or {events_name} could not be read."
            )
        skipped = lines - len(alerts)
        if not alerts and skipped == 0:
            return self._problem(STATUS_EMPTY, f"{alerts_name} has no alert yet.")
        return Snapshot(
            status=STATUS_OK,
            message="",
            alerts=tuple(alerts),
            skipped=skipped,
            alerts_file=alerts_name,
            events_file=events_name,
        )


# ---------------------------------------------------------------------------
# THE CONSOLE VIEW (charts and headline numbers, drawn with CSS only)
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ChartBar:
    """One bar, slice or cell of a chart.

    ``percent`` is the size in the chart (0..100, relative to the largest value, or to the
    total for the severity slices) so the template only writes it into a CSS width or
    height. ``level`` is a severity name or ``""``: it picks the colour, the label stays
    in the text so the colour is never the only signal.
    """

    label: str
    count: int
    percent: int
    level: str = ""


@dataclass(frozen=True, slots=True)
class ConsoleView:
    """Everything the console draws above the alert table, for the matching alerts.

    The page has no script, so the charts are made in Python as plain numbers and the
    template turns them into CSS (bar sizes, a conic-gradient donut).
    """

    total: int
    critical: int
    high: int
    sources: int
    rule_alerts: int
    anomaly_alerts: int
    max_score: int
    max_severity: str
    severity: tuple[ChartBar, ...]
    donut: str
    timeline: tuple[ChartBar, ...]
    timeline_start: str
    timeline_end: str
    tactics: tuple[ChartBar, ...]
    tactic_coverage: int
    top_sources: tuple[ChartBar, ...]


def _percent(count: int, largest: int) -> int:
    return round(count * 100 / largest) if largest else 0


def _donut(slices: Sequence[ChartBar], total: int) -> str:
    """The stops of a CSS conic-gradient: one coloured arc per severity, by alert count."""
    if not total:
        return "var(--line) 0% 100%"
    stops: list[str] = []
    done = 0
    for line in slices:
        if not line.count:
            continue
        end = done + line.count
        stops.append(f"var(--sev-{line.label}) {_percent(done, total)}% {_percent(end, total)}%")
        done = end
    return ", ".join(stops)


def _timeline(items: Sequence[ReportAlert], buckets: int) -> tuple[ChartBar, ...]:
    """Alerts per time slice between the first and the last alert (equal slices)."""
    times = sorted(item.alert.timestamp for item in items)
    if not times:
        return ()
    first, span = times[0], (times[-1] - times[0]).total_seconds()
    counts = [0] * buckets
    for ts in times:
        offset = (ts - first).total_seconds()
        counts[min(int(offset * buckets / span), buckets - 1) if span else 0] += 1
    width = span / buckets
    largest = max(counts)
    return tuple(
        ChartBar(
            label=format_timestamp(first + timedelta(seconds=width * index)),
            count=count,
            percent=_percent(count, largest),
        )
        for index, count in enumerate(counts)
    )


def build_console_view(
    items: Sequence[ReportAlert], data: ReportData, *, buckets: int = TIMELINE_BUCKETS
) -> ConsoleView:
    """The headline numbers and the charts of the console for the matching alerts.

    ``data`` is the summary the report code already made for the same ``items`` (counts by
    severity and the top sources), so both views always agree.
    """
    if buckets < 1:
        raise ValueError("buckets must be at least 1")
    total = len(items)
    by_severity = {line.label: line.alerts for line in data.by_severity}
    severity = tuple(
        ChartBar(name, by_severity.get(name, 0), _percent(by_severity.get(name, 0), total), name)
        for name in SEVERITY_ORDER
    )
    tactic_counts: dict[str, int] = dict.fromkeys(MITRE_TACTICS, 0)
    for item in items:
        mitre = item.alert.mitre
        if mitre is not None and mitre.tactic_name in tactic_counts:
            tactic_counts[mitre.tactic_name] += 1
    most = max(tactic_counts.values())
    tactics = tuple(
        ChartBar(name, count, _percent(count, most)) for name, count in tactic_counts.items()
    )
    top = data.top_sources
    largest_source = max((line.alerts for line in top), default=0)
    best = max(items, key=lambda item: item.alert.score, default=None)
    times = [item.alert.timestamp for item in items]
    return ConsoleView(
        total=total,
        critical=by_severity.get(Severity.CRITICAL.value, 0),
        high=by_severity.get(Severity.HIGH.value, 0),
        sources=data.source_count,
        rule_alerts=sum(1 for i in items if i.alert.detection_type is DetectionType.RULE),
        anomaly_alerts=sum(1 for i in items if i.alert.detection_type is DetectionType.ANOMALY),
        max_score=best.alert.score if best else 0,
        max_severity=best.alert.severity.value if best else "",
        severity=severity,
        donut=_donut(severity, total),
        timeline=_timeline(items, buckets),
        timeline_start=format_timestamp(min(times)) if times else "-",
        timeline_end=format_timestamp(max(times)) if times else "-",
        tactics=tactics,
        tactic_coverage=sum(1 for count in tactic_counts.values() if count),
        top_sources=tuple(
            ChartBar(
                line.source_ip,
                line.alerts,
                _percent(line.alerts, largest_source),
                line.max_severity,
            )
            for line in top
        ),
    )


# ---------------------------------------------------------------------------
# THE WEB APPLICATION
# ---------------------------------------------------------------------------
def _summary(items: Sequence[ReportAlert]) -> ReportData:
    """Counts, top sources and rows of the given alerts, with the report's own code."""
    return build_report_data((), items, generated_at=datetime.now(UTC))


def _pages(total: int, limit: int) -> int:
    return max(1, math.ceil(total / limit))


def _wants_json() -> bool:
    return request.path.startswith("/api/")


def _error(status: int, message: str) -> tuple[Response | str, int]:
    """An error as JSON for /api/ paths and as a small HTML page for the others."""
    if _wants_json():
        return jsonify({"error": message}), status
    return _render("dashboard_error.html.j2", status=status, message=message), status


@lru_cache(maxsize=1)
def _environment() -> Environment:
    """The report's Jinja2 environment (package templates, autoescape on), made once."""
    return create_environment()


def _render(name: str, **context: Any) -> str:
    """Render a dashboard template with autoescaping always on (NFR-SEC-05)."""
    return _environment().get_template(name).render(url_for=url_for, **context)


def _find(snapshot: Snapshot, alert_id: str) -> ReportAlert:
    for item in snapshot.alerts:
        if item.alert.id == alert_id:
            return item
    raise NotFound(f"No alert has the id {alert_id!r}.")


def _evidence_of(item: ReportAlert) -> AlertEvidence:
    return _summary([item]).evidence[0]


def create_app(alerts_path: PathLike, events_path: PathLike | None = None) -> Flask:
    """Build the dashboard for one ``alerts.enriched.jsonl``.

    ``events_path`` is the ``events.jsonl`` the alerts point to; when omitted, the file
    called ``events.jsonl`` next to the alerts file is used. Nothing is read until the
    first request, so the files may not exist yet. The application is read-only.
    """
    app = Flask(__name__)
    store = AlertStore(alerts_path, events_path)
    app.extensions["argus_store"] = store

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        for name, value in _SECURITY_HEADERS.items():
            response.headers[name] = value
        return response

    @app.errorhandler(QueryError)
    def bad_query(error: QueryError) -> tuple[Response | str, int]:
        return _error(400, str(error))

    @app.errorhandler(NotFound)
    def not_found(error: NotFound) -> tuple[Response | str, int]:
        return _error(404, error.description or "Page not found.")

    def listing() -> tuple[
        Snapshot, DashboardQuery, ReportData, tuple[AlertRow, ...], int, list[ReportAlert]
    ]:
        """Snapshot, query, summary of the matches, the rows of the page, the page count and
        the matching alerts themselves (for the charts)."""
        snapshot = store.snapshot()
        query = parse_query(request.args)
        matches = filter_alerts(snapshot.alerts, query)
        data = _summary(matches)
        rows = sort_rows(data.alerts, query.sort, query.order)
        pages = _pages(len(rows), query.limit)
        if query.page > pages:
            raise QueryError(f"page must be between 1 and {pages}")
        start = (query.page - 1) * query.limit
        return snapshot, query, data, rows[start : start + query.limit], pages, matches

    @app.get("/")
    def index() -> str:
        snapshot, query, data, rows, pages, matches = listing()

        def link(**changes: str | None) -> str:
            params = {**query.as_params(), **changes}
            if params.get("page") == "1":  # the first page is the default
                del params["page"]
            query_string = urlencode({k: v for k, v in params.items() if v is not None})
            return url_for("index") + (f"?{query_string}" if query_string else "")

        def sort_link(key: str) -> str:
            flip = "asc" if query.order == "desc" else "desc"
            order = flip if query.sort == key else ("desc" if key == "score" else "asc")
            return link(sort=key, order=order, page=None)

        return _render(
            "dashboard.html.j2",
            snapshot=snapshot,
            query=query,
            data=data,
            view=build_console_view(matches, data),
            loaded_at=format_timestamp(datetime.now(UTC)),
            rows=rows,
            total=len(data.alerts),
            pages=pages,
            all_count=len(snapshot.alerts),
            severities=SEVERITY_ORDER,
            types=DETECTION_TYPE_ORDER,
            rule_ids=sorted({item.alert.rule_id for item in snapshot.alerts}),
            sorts=tuple(SORT_KEYS),
            orders=ORDERS,
            link=link,
            sort_link=sort_link,
            reset_url=url_for("index"),
            alert_url=lambda alert_id: url_for("alert_page", alert_id=alert_id),
        )

    @app.get("/alerts/<alert_id>")
    def alert_page(alert_id: str) -> str:
        evidence = _evidence_of(_find(store.snapshot(), alert_id))
        return _render("dashboard_alert.html.j2", evidence=evidence, index_url=url_for("index"))

    @app.get("/api/alerts")
    def api_alerts() -> Response:
        snapshot, query, data, rows, pages, _ = listing()
        return jsonify(
            status=snapshot.status,
            message=snapshot.message,
            skipped=snapshot.skipped,
            total=len(data.alerts),
            occurrences=data.occurrence_count,
            page=query.page,
            pages=pages,
            limit=query.limit,
            alerts=[asdict(row) for row in rows],
            summary={
                "by_severity": [asdict(line) for line in data.by_severity],
                "by_type": [asdict(line) for line in data.by_type],
                "by_rule": [asdict(line) for line in data.by_rule],
                "top_sources": [asdict(line) for line in data.top_sources],
                "source_count": data.source_count,
            },
        )

    @app.get("/api/alerts/<alert_id>")
    def api_alert(alert_id: str) -> Response:
        return jsonify(asdict(_evidence_of(_find(store.snapshot(), alert_id))))

    return app


# ---------------------------------------------------------------------------
# COMMAND LINE (started through dashboard/app.py)
# ---------------------------------------------------------------------------
def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number") from None
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("the port must be between 1 and 65535")
    return value


def build_parser() -> argparse.ArgumentParser:
    """The command line of ``dashboard/app.py``."""
    parser = argparse.ArgumentParser(
        prog="dashboard/app.py",
        description="Explore the enriched alerts of Argus in a local web page.",
    )
    parser.add_argument(
        "--alerts",
        type=Path,
        default=DEFAULT_ALERTS_PATH,
        help="alerts.enriched.jsonl written by argus analyze (default: %(default)s)",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=None,
        help="events.jsonl written by argus detect (default: next to the alerts file)",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="address to listen on")
    parser.add_argument("--port", type=_port, default=DEFAULT_PORT, help="port to listen on")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Start the dashboard. Returns the process exit code (Ctrl+C stops the server)."""
    args = build_parser().parse_args(argv)
    app = create_app(args.alerts, args.events)
    if args.host not in _LOOPBACK_HOSTS:
        print(
            f"Warning: the dashboard has no login; anyone who can reach {args.host} "
            "can read the alerts.",
            file=sys.stderr,
        )
    print(f"Argus dashboard: http://{args.host}:{args.port}/  (Ctrl+C to stop)")
    app.run(host=args.host, port=args.port, debug=False)
    return 0
