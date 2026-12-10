"""Check a lab capture before anything is trained or evaluated on it (ARG-59).

A *capture* is one folder written on the lab VM and copied to the repository:

    <capture_id>/
        capture.json     markers: scenario, start and end (UTC), time zone, allowed sources
        generator.log    what the traffic generator did (local use, not read here)
        logs/auth.log    the sshd lines of the capture period
        logs/access.log  the Apache access lines of the capture period

The baseline (FR-LAB-02, AT-13) must be normal-only and long enough for the anomaly models:
at least 30 five-minute windows per data source. This module parses the two logs with the
real Argus parsers, counts the windows, runs the real rule engine, looks for attack markers
and, when everything is clean, produces a small manifest (counts, time range, SHA-256) that
can be committed instead of the raw logs. The same functions serve the Hydra and Nikto
captures (ARG-60, ARG-61), which only differ in what they expect to find.

Exit codes of ``main``: 0 = PASS, 1 = the capture is not valid, 2 = usage or file error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from argus.analytics.features import (
    SENSITIVE_PATHS,
    auth_features,
    events_to_frame,
    web_features,
)
from argus.detection.rule_engine import evaluate_rules
from argus.detection.rule_loader import load_rules
from argus.ingestion.auth_parser import parse_auth_line
from argus.ingestion.web_parser import parse_web_line
from argus.models.schema import Alert, Event

__all__ = [
    "ACCESS_LOG",
    "ATTACK_USER_AGENTS",
    "AUTH_LOG",
    "CAPTURE_FILE",
    "CaptureError",
    "CaptureMeta",
    "Detector",
    "SourceStats",
    "ValidationReport",
    "build_manifest",
    "count_windows",
    "find_attack_markers",
    "format_report",
    "load_meta",
    "main",
    "make_rule_detector",
    "parse_auth_lines",
    "parse_web_lines",
    "sha256_file",
    "validate_capture",
    "verify_manifest",
    "write_manifest",
]

CAPTURE_FILE = "capture.json"
LOGS_DIR = "logs"
AUTH_LOG = "auth.log"
ACCESS_LOG = "access.log"

# Acceptance criterion of ARG-59 and the default of analytics.*.min_*_windows in argus.toml.
MIN_WINDOWS = 30
WINDOW_MINUTES = 5

# Lines a little before the start marker or after the end marker are tolerated (clock jitter
# between the generator and the logging daemons). Anything further away is a collection error.
PERIOD_TOLERANCE = timedelta(minutes=2)

# Tools whose user agent never belongs in a normal-only capture (matched in lower case).
ATTACK_USER_AGENTS = (
    "hydra",
    "nikto",
    "sqlmap",
    "nmap",
    "masscan",
    "dirb",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "ffuf",
    "zgrab",
    "nessus",
    "openvas",
    "acunetix",
    "w3af",
    "burpsuite",
    "metasploit",
)

Detector = Callable[[Sequence[Event]], Sequence[Alert]]


class CaptureError(ValueError):
    """The capture folder is missing something or holds something unreadable."""


# ---------------------------------------------------------------------------
# MARKERS (capture.json)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CaptureMeta:
    """What ``capture.json`` says about one capture."""

    capture_id: str
    scenario: str
    start_utc: datetime
    end_utc: datetime
    timezone: str
    hostname: str
    allowed_sources: tuple[str, ...]
    allowed_users: tuple[str, ...]


def _timestamp(data: dict[str, Any], key: str) -> datetime:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise CaptureError(
            f"{CAPTURE_FILE}: '{key}' is missing. The generator did not finish; "
            "run it again or fix the file by hand"
        )
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' is not an ISO 8601 time: {value!r}") from exc
    if parsed.tzinfo is None:
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' has no time zone: {value!r}")
    return parsed.astimezone(UTC)


def _text(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' must be a non-empty string")
    return value


def _text_list(data: dict[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' must be a list of strings")
    return tuple(value)


def load_meta(directory: Path) -> CaptureMeta:
    """Read and check the markers of the capture in ``directory``."""
    path = directory / CAPTURE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CaptureError(f"{path} not found: this is not a capture folder") from exc
    except json.JSONDecodeError as exc:
        raise CaptureError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise CaptureError(f"{path} must hold a JSON object")

    start = _timestamp(data, "start_utc")
    end = _timestamp(data, "end_utc")
    if end <= start:
        raise CaptureError(f"{CAPTURE_FILE}: end_utc must be after start_utc")
    timezone = _text(data, "timezone")
    try:
        ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise CaptureError(f"{CAPTURE_FILE}: unknown time zone {timezone!r}") from exc

    return CaptureMeta(
        capture_id=_text(data, "capture_id"),
        scenario=_text(data, "scenario"),
        start_utc=start,
        end_utc=end,
        timezone=timezone,
        hostname=str(data.get("hostname", "")),
        allowed_sources=_text_list(data, "allowed_sources"),
        allowed_users=_text_list(data, "allowed_users"),
    )


# ---------------------------------------------------------------------------
# PARSING
# ---------------------------------------------------------------------------
def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError as exc:
        raise CaptureError(f"{path} not found: run the collect step first") from exc


def parse_auth_lines(lines: Sequence[str], meta: CaptureMeta) -> list[Event]:
    """Parse sshd login lines. The year of a syslog line comes from the end marker."""
    events: list[Event] = []
    for line in lines:
        event = parse_auth_line(line, reference=meta.end_utc, source_timezone=meta.timezone)
        if event is not None:
            events.append(event)
    return events


def parse_web_lines(lines: Sequence[str]) -> list[Event]:
    """Parse Apache combined-format access lines."""
    events: list[Event] = []
    for line in lines:
        event = parse_web_line(line)
        if event is not None:
            events.append(event)
    return events


def count_windows(events: Sequence[Event], window_minutes: int = WINDOW_MINUTES) -> int:
    """Number of different time windows that hold at least one event.

    Windows are aligned on the clock (08:00-08:05, 08:05-08:10, ...), like the feature table.
    """
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")
    size = window_minutes * 60
    return len({int(event.timestamp.timestamp()) // size for event in events})


def sha256_file(path: Path) -> str:
    """Hex SHA-256 of a file, read in blocks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# CHECKS
# ---------------------------------------------------------------------------
def find_attack_markers(events: Sequence[Event], attacker_ips: Collection[str] = ()) -> list[str]:
    """Describe everything in ``events`` that must not exist in a normal-only capture.

    Looks for attack tools in the user agent, requests to paths only scanners ask for, and
    addresses the caller knows to be hostile. The result is sorted and has no duplicates.
    """
    found: set[str] = set()
    hostile = set(attacker_ips)
    for event in events:
        if event.source_ip is not None and event.source_ip in hostile:
            found.add(f"known attacker address {event.source_ip}")
        agent = (event.user_agent or "").lower()
        for tool in ATTACK_USER_AGENTS:
            if tool in agent:
                found.add(f"attack tool '{tool}' in the user agent of {event.source_ip}")
        url = (event.url_original or "").lower()
        for path in SENSITIVE_PATHS:
            if path in url:
                found.add(f"sensitive path {event.url_original}")
    return sorted(found)


def _source_problems(name: str, events: Sequence[Event], meta: CaptureMeta) -> list[str]:
    """Events that the scripted traffic cannot have produced."""
    problems: list[str] = []
    if meta.allowed_sources:
        strangers = sorted(
            {e.source_ip for e in events if e.source_ip and e.source_ip not in meta.allowed_sources}
        )
        problems.extend(f"{name}: unexpected source address {ip}" for ip in strangers)
    if meta.allowed_users:
        users = sorted(
            {e.user_name for e in events if e.user_name and e.user_name not in meta.allowed_users}
        )
        problems.extend(f"{name}: unexpected user name {user!r}" for user in users)
    early = meta.start_utc - PERIOD_TOLERANCE
    late = meta.end_utc + PERIOD_TOLERANCE
    outside = sum(1 for e in events if not early <= e.timestamp <= late)
    if outside:
        problems.append(f"{name}: {outside} event(s) outside the capture period")
    return problems


def make_rule_detector(rules_dir: Path) -> Detector:
    """A detector that runs the real YAML rules of ``rules_dir`` (loaded once).

    A missing folder or a folder without rules is an error: "no alert" would mean nothing.
    """
    if not rules_dir.is_dir():
        raise CaptureError(f"rules folder not found: {rules_dir}")
    rules = load_rules(rules_dir)
    if not rules:
        raise CaptureError(f"no detection rule found in {rules_dir}")

    def detect(events: Sequence[Event]) -> Sequence[Alert]:
        return evaluate_rules(list(events), rules)

    return detect


# ---------------------------------------------------------------------------
# REPORT
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SourceStats:
    """Numbers about one data source (auth or web) of a capture."""

    name: str
    file: str
    sha256: str
    size_bytes: int
    lines: int
    events: int
    windows: int
    feature_rows: int
    first_event_utc: str | None
    last_event_utc: str | None
    source_ips: tuple[str, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "lines": self.lines,
            "events": self.events,
            "windows": self.windows,
            "feature_rows": self.feature_rows,
            "first_event_utc": self.first_event_utc,
            "last_event_utc": self.last_event_utc,
            "source_ips": list(self.source_ips),
            **self.details,
        }


@dataclass(frozen=True)
class ValidationReport:
    """The verdict on one capture."""

    meta: CaptureMeta
    auth: SourceStats
    web: SourceStats
    rule_alerts: dict[str, int]
    markers: tuple[str, ...]
    problems: tuple[str, ...]
    min_windows: int
    window_minutes: int

    @property
    def passed(self) -> bool:
        return not self.problems


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stats(
    name: str,
    path: Path,
    lines: Sequence[str],
    events: Sequence[Event],
    features: int,
    window_minutes: int,
    details: dict[str, Any],
) -> SourceStats:
    stamps = [e.timestamp for e in events]
    return SourceStats(
        name=name,
        file=f"{LOGS_DIR}/{path.name}",
        sha256=sha256_file(path),
        size_bytes=path.stat().st_size,
        lines=len(lines),
        events=len(events),
        windows=count_windows(events, window_minutes),
        feature_rows=features,
        first_event_utc=_iso(min(stamps)) if stamps else None,
        last_event_utc=_iso(max(stamps)) if stamps else None,
        source_ips=tuple(sorted({e.source_ip for e in events if e.source_ip})),
        details=details,
    )


def validate_capture(
    directory: Path,
    *,
    detector: Detector,
    min_windows: int = MIN_WINDOWS,
    window_minutes: int = WINDOW_MINUTES,
    attacker_ips: Collection[str] = (),
) -> ValidationReport:
    """Check a normal-only capture. Raises ``CaptureError`` when files are missing."""
    meta = load_meta(directory)
    auth_path = directory / LOGS_DIR / AUTH_LOG
    web_path = directory / LOGS_DIR / ACCESS_LOG
    auth_lines = _read_lines(auth_path)
    web_lines = _read_lines(web_path)
    auth_events = parse_auth_lines(auth_lines, meta)
    web_events = parse_web_lines(web_lines)
    window = f"{window_minutes}min"

    auth_rows = len(auth_features(events_to_frame([e.to_ecs() for e in auth_events]), window))
    web_rows = len(web_features(events_to_frame([e.to_ecs() for e in web_events]), window))
    outcomes = Counter(e.outcome.value for e in auth_events)
    statuses = Counter(str(e.http_status_code) for e in web_events)

    auth = _stats(
        "auth",
        auth_path,
        auth_lines,
        auth_events,
        auth_rows,
        window_minutes,
        {
            "users": sorted({e.user_name for e in auth_events if e.user_name}),
            "outcomes": dict(sorted(outcomes.items())),
        },
    )
    web = _stats(
        "web",
        web_path,
        web_lines,
        web_events,
        web_rows,
        window_minutes,
        {
            "user_agents": sorted({e.user_agent for e in web_events if e.user_agent}),
            "status_codes": dict(sorted(statuses.items())),
        },
    )

    alerts = Counter(alert.rule_id for alert in detector([*auth_events, *web_events]))
    markers = find_attack_markers([*auth_events, *web_events], attacker_ips)

    problems: list[str] = []
    for stats in (auth, web):
        if stats.windows < min_windows:
            problems.append(
                f"{stats.name}: {stats.windows} windows of {window_minutes} minutes, "
                f"at least {min_windows} are needed"
            )
    problems.extend(
        f"rule {rule_id} fired {count} time(s): a normal-only capture must raise no alert"
        for rule_id, count in sorted(alerts.items())
    )
    problems.extend(f"attack marker: {marker}" for marker in markers)
    problems.extend(_source_problems("auth", auth_events, meta))
    problems.extend(_source_problems("web", web_events, meta))

    return ValidationReport(
        meta=meta,
        auth=auth,
        web=web,
        rule_alerts=dict(sorted(alerts.items())),
        markers=tuple(markers),
        problems=tuple(problems),
        min_windows=min_windows,
        window_minutes=window_minutes,
    )


def build_manifest(report: ValidationReport) -> dict[str, Any]:
    """The small, committable record of a capture. It holds no raw log line."""
    meta = report.meta
    return {
        "capture_id": meta.capture_id,
        "scenario": meta.scenario,
        "start_utc": _iso(meta.start_utc),
        "end_utc": _iso(meta.end_utc),
        "timezone": meta.timezone,
        "window_minutes": report.window_minutes,
        "min_windows": report.min_windows,
        "sources": {"auth": report.auth.to_dict(), "web": report.web.to_dict()},
        "rule_alerts": dict(report.rule_alerts),
        "attack_markers": list(report.markers),
        "result": "PASS" if report.passed else "FAIL",
    }


def write_manifest(report: ValidationReport, path: Path) -> None:
    """Write the manifest of a capture that passed. Refuses to describe a failing one."""
    if not report.passed:
        raise CaptureError("refusing to write a manifest for a capture that failed")
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(build_manifest(report), indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def verify_manifest(directory: Path, manifest_path: Path) -> list[str]:
    """Compare the log files in ``directory`` with a committed manifest. [] means they match."""
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CaptureError(f"{manifest_path} not found") from exc
    except json.JSONDecodeError as exc:
        raise CaptureError(f"{manifest_path} is not valid JSON: {exc}") from exc

    problems: list[str] = []
    meta = load_meta(directory)
    if manifest.get("capture_id") != meta.capture_id:
        problems.append(
            f"capture id differs: manifest {manifest.get('capture_id')!r}, "
            f"folder {meta.capture_id!r}"
        )
    for name, source in manifest.get("sources", {}).items():
        path = directory / str(source.get("file", ""))
        if not path.is_file():
            problems.append(f"{name}: {path} is missing")
        elif sha256_file(path) != source.get("sha256"):
            problems.append(f"{name}: {path.name} changed since the manifest was written")
    return problems


def format_report(report: ValidationReport) -> str:
    """Plain-text summary for the terminal."""
    meta = report.meta
    lines = [
        f"Capture:   {meta.capture_id} ({meta.scenario})",
        f"Period:    {_iso(meta.start_utc)} to {_iso(meta.end_utc)} (logs in {meta.timezone})",
    ]
    for stats in (report.auth, report.web):
        lines.append(
            f"{stats.name:<10} {stats.events} events from {stats.lines} lines, "
            f"{stats.windows} windows of {report.window_minutes} min "
            f"({stats.feature_rows} feature rows), sources: {', '.join(stats.source_ips) or '-'}"
        )
    total = sum(report.rule_alerts.values())
    lines.append(f"Rule alerts: {total}" + (f" {report.rule_alerts}" if total else ""))
    lines.append(f"Attack markers: {len(report.markers)}")
    lines.extend(f"  - {problem}" for problem in report.problems)
    lines.append(f"RESULT: {'PASS' if report.passed else 'FAIL'}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# COMMAND LINE
# ---------------------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_baseline",
        description="Check that a lab capture is normal-only and long enough (ARG-59).",
    )
    parser.add_argument("directory", type=Path, help="capture folder (holds capture.json)")
    parser.add_argument("--rules", type=Path, default=Path("rules"), help="YAML rules folder")
    parser.add_argument("--min-windows", type=int, default=MIN_WINDOWS)
    parser.add_argument("--window-minutes", type=int, default=WINDOW_MINUTES)
    parser.add_argument(
        "--attacker-ip",
        action="append",
        default=[],
        metavar="IP",
        help="address that must not appear in the capture (repeatable)",
    )
    parser.add_argument(
        "--write-manifest",
        type=Path,
        metavar="PATH",
        help="write the manifest here when the capture passes",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        metavar="MANIFEST",
        help="only check the log files against this manifest",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the check. Returns 0 (PASS), 1 (invalid capture) or 2 (usage or file error)."""
    args = _parser().parse_args(argv)
    try:
        if args.verify is not None:
            mismatches = verify_manifest(args.directory, args.verify)
            for mismatch in mismatches:
                print(f"MISMATCH: {mismatch}")
            print("VERIFY: " + ("FAIL" if mismatches else "OK"))
            return 1 if mismatches else 0

        report = validate_capture(
            args.directory,
            detector=make_rule_detector(args.rules),
            min_windows=args.min_windows,
            window_minutes=args.window_minutes,
            attacker_ips=args.attacker_ip,
        )
        print(format_report(report))
        if report.passed and args.write_manifest is not None:
            write_manifest(report, args.write_manifest)
            print(f"Manifest written: {args.write_manifest}")
        return 0 if report.passed else 1
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
