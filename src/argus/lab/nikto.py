"""Check a Nikto web-scan capture and write its ground truth (ARG-61).

The capture folder has the layout of ``argus.lab.capture`` (ARG-59):

    nikto-<start UTC>/
        capture.json      markers written by run_nikto.sh on Kali (scenario, period, attacker)
        nikto_report.txt  Nikto's own report (local use, not read here)
        logs/auth.log     sshd lines of the period, cut on Ubuntu by collect_logs.sh
        logs/access.log   Apache access lines of the period, cut on Ubuntu by collect_logs.sh

A baseline must be clean; an attack capture must show the attack and nothing else. The check
parses both logs with the real Argus parsers and passes when:

* the attacker sent web requests, at least one 404 answer among them, and the scan is
  recognised: either a request carries Nikto's user agent, or the traffic itself looks like a
  scan (many distinct URLs, mostly answered 404). Nikto 2.6 sends a random browser user agent,
  so the user agent alone cannot be required;
* every event lies inside the period (2 minutes of tolerance) and comes from an allowed source;
* the attacker made no SSH attempt and no baseline page was requested (no mixed scenarios);
* the real rules raise at least one alert on the web events (the counts are only reported).

On PASS it can append the ground-truth row to ``lab/ground_truth/labels.csv`` (FR-LAB-05) and
write a manifest with counts and SHA-256 values, like the baseline.

Exit codes of ``main``: 0 = PASS, 1 = the capture is not valid, 2 = usage or file error.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from argus.analytics.features import SENSITIVE_PATHS, auth_features, events_to_frame, web_features
from argus.analytics.labeling import LABEL_COLUMNS
from argus.lab.capture import (
    ACCESS_LOG,
    AUTH_LOG,
    CAPTURE_FILE,
    LOGS_DIR,
    WINDOW_MINUTES,
    CaptureError,
    CaptureMeta,
    Detector,
    SourceStats,
    load_meta,
    make_rule_detector,
    parse_auth_lines,
    parse_web_lines,
    verify_manifest,
)
from argus.lab.capture import _iso as iso_utc
from argus.lab.capture import _read_lines as read_lines
from argus.lab.capture import _source_problems as source_problems
from argus.lab.capture import _stats as source_stats
from argus.models.schema import Event

__all__ = [
    "ATTACK_TYPE",
    "DEFAULT_LABELS",
    "LAB_NETWORK",
    "MIN_NOT_FOUND_RATIO",
    "MIN_SCAN_NOT_FOUND",
    "MIN_SCAN_URLS",
    "NIKTO_AGENT",
    "SCENARIO",
    "TOOL",
    "AttackMeta",
    "AttackReport",
    "LabelRow",
    "append_label",
    "build_attack_manifest",
    "build_label",
    "format_attack_report",
    "load_attack_meta",
    "looks_like_scan",
    "main",
    "validate_attack",
    "write_attack_manifest",
]

SCENARIO = "nikto"
TOOL = "nikto"
ATTACK_TYPE = "web_scan"
NIKTO_AGENT = "nikto"  # Nikto 2.5 sends "(Nikto/2.x.y)"; Nikto 2.6 picks a random browser agent
# Scanner behaviour, used when the user agent does not name the tool (Nikto 2.6):
MIN_SCAN_URLS = 50  # distinct URLs requested by the attacker
MIN_SCAN_NOT_FOUND = 50  # requests answered 404
MIN_NOT_FOUND_RATIO = 0.5  # share of the attacker requests answered 404
LAB_NETWORK = ipaddress.ip_network("192.168.33.0/24")  # VMnet1, host-only (lab/README.md)
BASELINE_PATH = "/baseline-site/"  # pages of the ARG-59 generator: must not mix with a scan
DEFAULT_LABELS = Path("lab/ground_truth/labels.csv")


# ---------------------------------------------------------------------------
# MARKERS (capture.json of an attack)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AttackMeta:
    """The markers of ``argus.lab.capture`` plus who attacked what, with which tool."""

    capture: CaptureMeta
    source_ip: str
    target: str
    tool: str
    tool_version: str
    command: str


def _lab_address(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' is missing")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise CaptureError(f"{CAPTURE_FILE}: '{key}' is not an IP address: {value!r}") from exc
    if address not in LAB_NETWORK:
        raise CaptureError(
            f"{CAPTURE_FILE}: '{key}' {value} is outside the lab network {LAB_NETWORK}"
        )
    return str(address)


def load_attack_meta(directory: Path) -> AttackMeta:
    """Read the markers of a Nikto capture. Raises ``CaptureError`` when one is wrong."""
    meta = load_meta(directory)
    data = json.loads((directory / CAPTURE_FILE).read_text(encoding="utf-8"))
    if meta.scenario != SCENARIO:
        raise CaptureError(f"{CAPTURE_FILE}: scenario is {meta.scenario!r}, expected {SCENARIO!r}")
    tool = str(data.get("tool", ""))
    if tool != TOOL:
        raise CaptureError(f"{CAPTURE_FILE}: tool is {tool!r}, expected {TOOL!r}")
    source_ip = _lab_address(data, "source_ip")
    target = _lab_address(data, "target")
    if source_ip == target:
        raise CaptureError(f"{CAPTURE_FILE}: source_ip and target are the same address")
    if source_ip not in meta.allowed_sources:
        raise CaptureError(f"{CAPTURE_FILE}: the attacker {source_ip} is not in allowed_sources")
    return AttackMeta(
        capture=meta,
        source_ip=source_ip,
        target=target,
        tool=tool,
        tool_version=str(data.get("tool_version", "")),
        command=str(data.get("command", "")),
    )


# ---------------------------------------------------------------------------
# GROUND TRUTH (one row of labels.csv)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class LabelRow:
    """One attack of ``labels.csv``: the columns of ``argus.analytics.labeling``."""

    source_ip: str
    start_utc: datetime
    end_utc: datetime
    attack_type: str = ATTACK_TYPE
    tool: str = TOOL

    def as_csv(self) -> list[str]:
        return [
            self.source_ip,
            iso_utc(self.start_utc),
            iso_utc(self.end_utc),
            self.attack_type,
            self.tool,
        ]


def build_label(meta: AttackMeta, attacker_events: Sequence[Event]) -> LabelRow:
    """The ground truth of the scan: the marker period, widened to every attacker event.

    A request logged a second before the start marker (clock jitter) still belongs to the
    attack, so the label covers it. Times are cut to whole seconds (start down, end up).
    """
    start = meta.capture.start_utc
    end = meta.capture.end_utc
    if attacker_events:
        start = min(start, *(e.timestamp for e in attacker_events))
        end = max(end, *(e.timestamp for e in attacker_events))
    start = start.astimezone(UTC).replace(microsecond=0)
    if end.microsecond:
        end = end.replace(microsecond=0) + timedelta(seconds=1)
    return LabelRow(source_ip=meta.source_ip, start_utc=start, end_utc=end.astimezone(UTC))


def _row_period(row: Sequence[str], path: Path) -> tuple[datetime, datetime]:
    try:
        start = datetime.fromisoformat(row[1])
        end = datetime.fromisoformat(row[2])
    except (IndexError, ValueError) as exc:
        raise CaptureError(f"{path}: unreadable label row {list(row)}") from exc
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return start, end


def append_label(path: Path, label: LabelRow) -> bool:
    """Append ``label`` to ``labels.csv``. Returns False when the same row is already there.

    A missing file is created with the header of ``LABEL_COLUMNS``. An existing file must
    have that header. A different row for the same address whose period overlaps this one
    is refused: two answers for one attack would make the ground truth contradict itself.
    """
    row = label.as_csv()
    header = list(LABEL_COLUMNS)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(header)
        writer.writerow(row)
        path.write_text(buffer.getvalue(), encoding="utf-8", newline="\n")
        return True

    text = path.read_text(encoding="utf-8")
    rows = [r for r in csv.reader(io.StringIO(text)) if r]
    if not rows or rows[0] != header:
        found = rows[0] if rows else []
        raise CaptureError(f"{path}: header is {found}, expected {header}")
    for existing in rows[1:]:
        if existing == row:
            return False
        if existing and existing[0] == label.source_ip:
            begin, finish = _row_period(existing, path)
            if begin <= label.end_utc and label.start_utc <= finish:
                raise CaptureError(
                    f"{path}: the label {row} overlaps the existing label {existing}; "
                    "remove the wrong row by hand"
                )

    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerow(row)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        if text and not text.endswith("\n"):
            handle.write("\n")
        handle.write(buffer.getvalue())
    return True


# ---------------------------------------------------------------------------
# CHECK
# ---------------------------------------------------------------------------
def looks_like_scan(requests: int, not_found: int, distinct_urls: int) -> bool:
    """True when the traffic of one source behaves like a web scanner, whatever its user agent.

    A scanner asks for many different URLs and most of them do not exist. A person browsing the
    lab site does not reach MIN_SCAN_URLS distinct URLs with MIN_SCAN_NOT_FOUND answers 404 that
    make up at least MIN_NOT_FOUND_RATIO of the requests.
    """
    return (
        requests > 0
        and distinct_urls >= MIN_SCAN_URLS
        and not_found >= MIN_SCAN_NOT_FOUND
        and not_found / requests >= MIN_NOT_FOUND_RATIO
    )


@dataclass(frozen=True)
class AttackReport:
    """The verdict on one Nikto capture."""

    meta: AttackMeta
    auth: SourceStats
    web: SourceStats
    attacker_requests: int
    nikto_requests: int
    not_found: int
    sensitive_hits: int
    distinct_urls: int
    user_agents: int
    scanner_behaviour: bool
    web_alerts: dict[str, int]
    rule_alerts: dict[str, int]
    label: LabelRow
    problems: tuple[str, ...]
    window_minutes: int

    @property
    def passed(self) -> bool:
        return not self.problems


def _is_sensitive(url: str | None) -> bool:
    lowered = (url or "").lower()
    return any(path in lowered for path in SENSITIVE_PATHS)


def validate_attack(
    directory: Path,
    *,
    detector: Detector,
    window_minutes: int = WINDOW_MINUTES,
) -> AttackReport:
    """Check a Nikto capture. Raises ``CaptureError`` when files or markers are wrong."""
    meta = load_attack_meta(directory)
    capture = meta.capture
    auth_path = directory / LOGS_DIR / AUTH_LOG
    web_path = directory / LOGS_DIR / ACCESS_LOG
    auth_lines = read_lines(auth_path)
    web_lines = read_lines(web_path)
    auth_events = parse_auth_lines(auth_lines, capture)
    web_events = parse_web_lines(web_lines)
    window = f"{window_minutes}min"

    attacker_web = [e for e in web_events if e.source_ip == meta.source_ip]
    attacker_auth = [e for e in auth_events if e.source_ip == meta.source_ip]
    nikto = sum(1 for e in attacker_web if NIKTO_AGENT in (e.user_agent or "").lower())
    not_found = sum(1 for e in attacker_web if e.http_status_code == 404)
    sensitive = sum(1 for e in attacker_web if _is_sensitive(e.url_original))
    distinct_urls = len({e.url_original for e in attacker_web})
    scanner_behaviour = looks_like_scan(len(attacker_web), not_found, distinct_urls)
    baseline_hits = sum(1 for e in web_events if BASELINE_PATH in (e.url_original or ""))
    web_alerts = Counter(alert.rule_id for alert in detector(web_events))
    all_alerts = Counter(alert.rule_id for alert in detector([*auth_events, *web_events]))

    auth_rows = len(auth_features(events_to_frame([e.to_ecs() for e in auth_events]), window))
    web_rows = len(web_features(events_to_frame([e.to_ecs() for e in web_events]), window))
    auth = source_stats(
        "auth",
        auth_path,
        auth_lines,
        auth_events,
        auth_rows,
        window_minutes,
        {"attacker_events": len(attacker_auth)},
    )
    statuses = Counter(str(e.http_status_code) for e in attacker_web)
    web = source_stats(
        "web",
        web_path,
        web_lines,
        web_events,
        web_rows,
        window_minutes,
        {
            "attacker_requests": len(attacker_web),
            "attacker_status_codes": dict(sorted(statuses.items())),
            "attacker_user_agents": sorted({e.user_agent for e in attacker_web if e.user_agent}),
        },
    )

    problems: list[str] = []
    if not attacker_web:
        problems.append(
            f"web: no request from the attacker {meta.source_ip}: the scan did not reach "
            "the target, or the wrong period was collected"
        )
    else:
        if not nikto and not scanner_behaviour:
            problems.append(
                f"web: the traffic of {meta.source_ip} is not recognised as a scan: no request "
                f"carries the Nikto user agent and it lacks scanner behaviour (at least "
                f"{MIN_SCAN_URLS} distinct URLs and {MIN_SCAN_NOT_FOUND} answers 404, "
                f"{MIN_NOT_FOUND_RATIO:.0%} of the requests)"
            )
        if not not_found:
            problems.append(f"web: no 404 answer to {meta.source_ip}: this is not a scan")
    if attacker_auth:
        problems.append(
            f"auth: {len(attacker_auth)} SSH event(s) from the attacker: another scenario "
            "ran during the scan"
        )
    if baseline_hits:
        problems.append(
            f"web: {baseline_hits} request(s) to {BASELINE_PATH}: the baseline generator ran "
            "during the scan"
        )
    if not web_alerts:
        problems.append("rules: no web rule alert on the scan")
    problems.extend(source_problems("auth", auth_events, capture))
    problems.extend(source_problems("web", web_events, capture))

    return AttackReport(
        meta=meta,
        auth=auth,
        web=web,
        attacker_requests=len(attacker_web),
        nikto_requests=nikto,
        not_found=not_found,
        sensitive_hits=sensitive,
        distinct_urls=distinct_urls,
        user_agents=len({e.user_agent for e in attacker_web if e.user_agent}),
        scanner_behaviour=scanner_behaviour,
        web_alerts=dict(sorted(web_alerts.items())),
        rule_alerts=dict(sorted(all_alerts.items())),
        label=build_label(meta, [*attacker_web, *attacker_auth]),
        problems=tuple(problems),
        window_minutes=window_minutes,
    )


# ---------------------------------------------------------------------------
# REPORT AND MANIFEST
# ---------------------------------------------------------------------------
def build_attack_manifest(report: AttackReport) -> dict[str, Any]:
    """The committable record of a Nikto capture. It holds no raw log line."""
    meta = report.meta
    capture = meta.capture
    return {
        "capture_id": capture.capture_id,
        "scenario": capture.scenario,
        "start_utc": iso_utc(capture.start_utc),
        "end_utc": iso_utc(capture.end_utc),
        "timezone": capture.timezone,
        "source_ip": meta.source_ip,
        "target": meta.target,
        "tool": meta.tool,
        "tool_version": meta.tool_version,
        "command": meta.command,
        "window_minutes": report.window_minutes,
        "sources": {"auth": report.auth.to_dict(), "web": report.web.to_dict()},
        "scan": {
            "attacker_requests": report.attacker_requests,
            "nikto_requests": report.nikto_requests,
            "not_found": report.not_found,
            "sensitive_hits": report.sensitive_hits,
            "distinct_urls": report.distinct_urls,
            "user_agents": report.user_agents,
            "scanner_behaviour": report.scanner_behaviour,
        },
        "web_alerts": dict(report.web_alerts),
        "rule_alerts": dict(report.rule_alerts),
        "label": dict(zip(LABEL_COLUMNS, report.label.as_csv(), strict=True)),
        "result": "PASS" if report.passed else "FAIL",
    }


def write_attack_manifest(report: AttackReport, path: Path) -> None:
    """Write the manifest of a capture that passed. Refuses to describe a failing one."""
    if not report.passed:
        raise CaptureError("refusing to write a manifest for a capture that failed")
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(build_attack_manifest(report), indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def format_attack_report(report: AttackReport) -> str:
    """Plain-text summary for the terminal."""
    meta = report.meta
    capture = meta.capture
    lines = [
        f"Capture:   {capture.capture_id} ({capture.scenario})",
        f"Period:    {iso_utc(capture.start_utc)} to {iso_utc(capture.end_utc)}",
        f"Attack:    {meta.source_ip} -> {meta.target} with {meta.tool} {meta.tool_version}",
    ]
    for stats in (report.auth, report.web):
        lines.append(
            f"{stats.name:<10} {stats.events} events from {stats.lines} lines, "
            f"{stats.windows} windows of {report.window_minutes} min, "
            f"sources: {', '.join(stats.source_ips) or '-'}"
        )
    lines.append(
        f"Scan:      {report.attacker_requests} requests, {report.nikto_requests} with the "
        f"Nikto user agent, {report.not_found} answered 404, {report.sensitive_hits} to "
        f"sensitive paths, {report.distinct_urls} distinct URLs, {report.user_agents} user agents"
    )
    recognised = [
        name
        for name, found in (
            ("Nikto user agent", report.nikto_requests > 0),
            ("scanner behaviour", report.scanner_behaviour),
        )
        if found
    ]
    lines.append("Recognised by: " + (", ".join(recognised) or "nothing"))
    lines.append(f"Web rule alerts: {sum(report.web_alerts.values())} {report.web_alerts}")
    lines.append(f"All rule alerts: {sum(report.rule_alerts.values())} {report.rule_alerts}")
    lines.append("Label:     " + ",".join(report.label.as_csv()))
    lines.extend(f"  - {problem}" for problem in report.problems)
    lines.append(f"RESULT: {'PASS' if report.passed else 'FAIL'}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# COMMAND LINE
# ---------------------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_nikto",
        description="Check a Nikto web-scan capture and write its ground truth (ARG-61).",
    )
    parser.add_argument("directory", type=Path, help="capture folder (holds capture.json)")
    parser.add_argument("--rules", type=Path, default=Path("rules"), help="YAML rules folder")
    parser.add_argument("--window-minutes", type=int, default=WINDOW_MINUTES)
    parser.add_argument(
        "--append-labels",
        type=Path,
        nargs="?",
        const=DEFAULT_LABELS,
        metavar="CSV",
        help=f"append the ground-truth row on PASS (default file: {DEFAULT_LABELS})",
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

        report = validate_attack(
            args.directory,
            detector=make_rule_detector(args.rules),
            window_minutes=args.window_minutes,
        )
        print(format_attack_report(report))
        if not report.passed:
            return 1
        if args.write_manifest is not None:
            write_attack_manifest(report, args.write_manifest)
            print(f"Manifest written: {args.write_manifest}")
        if args.append_labels is not None:
            added = append_label(args.append_labels, report.label)
            state = "appended to" if added else "already in"
            print(f"Label {state}: {args.append_labels}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
