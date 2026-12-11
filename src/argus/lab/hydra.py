"""Inspect and validate recorded SSH authentication evidence (ARG-60)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, timedelta
from pathlib import Path

from argus.analytics.features import auth_features, events_to_frame, web_features
from argus.lab.capture import (
    ACCESS_LOG,
    AUTH_LOG,
    LOGS_DIR,
    PERIOD_TOLERANCE,
    WINDOW_MINUTES,
    CaptureMeta,
    Detector,
    SourceStats,
    _stats,
    count_windows,
    load_meta,
    parse_auth_lines,
    parse_web_lines,
)
from argus.lab.hydra_metadata import (
    SCENARIO,
    HydraMeta,
    load_hydra_meta,
)
from argus.lab.nikto import LabelRow
from argus.models.schema import Alert, Event, Outcome

ATTACK_TYPE = "brute_force"
DEFAULT_LABELS = Path("lab/ground_truth/labels.csv")


@dataclass(frozen=True)
class AuthInspection:
    """Statistics calculated from recorded authentication logs."""

    lines: int
    events: int
    failures: int
    successes: int
    windows: int
    source_ips: tuple[str, ...]
    rule_alerts: dict[str, int]
    sha256: str
    web_events: int
    web_sha256: str
    problems: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.problems


@dataclass(frozen=True)
class ValidationResult:
    """Metadata and inspection results for recorded evidence."""

    meta: HydraMeta
    inspection: AuthInspection
    auth: SourceStats
    web: SourceStats
    label: LabelRow

    @property
    def passed(self) -> bool:
        return self.inspection.passed


def _inspect(
    directory: Path,
    meta: CaptureMeta,
    detector: Detector,
    window_minutes: int,
) -> tuple[
    AuthInspection,
    list[Event],
    list[Event],
    list[Alert],
    SourceStats,
    SourceStats,
]:
    """Read and inspect each recorded log once."""

    auth_path = directory / LOGS_DIR / AUTH_LOG
    web_path = directory / LOGS_DIR / ACCESS_LOG

    auth_lines = auth_path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines()

    web_lines = web_path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines()

    events = parse_auth_lines(auth_lines, meta)
    web_events = parse_web_lines(web_lines)
    alerts = list(detector(events))

    failures = sum(event.outcome == Outcome.FAILURE for event in events)

    successes = sum(event.outcome == Outcome.SUCCESS for event in events)

    problems: list[str] = []

    if meta.scenario != SCENARIO:
        problems.append("Unexpected capture scenario")

    if not events:
        problems.append("No parsed SSH authentication events")

    if not failures:
        problems.append("No recorded authentication failures")

    if not meta.allowed_sources:
        problems.append("Capture has no allowed source addresses")

    earliest = meta.start_utc - PERIOD_TOLERANCE
    latest = meta.end_utc + PERIOD_TOLERANCE

    for event in [*events, *web_events]:
        if event.source_ip not in meta.allowed_sources:
            problems.append(f"Unexpected source address: {event.source_ip}")

        if not earliest <= event.timestamp <= latest:
            problems.append("Event outside capture period")

    for event in events:
        if meta.allowed_users and event.user_name not in meta.allowed_users:
            problems.append("Unexpected authentication user")

    for event in web_events:
        agent = (event.user_agent or "").lower()
        url = event.url_original or ""

        if "nikto" in agent:
            problems.append("Mixed scenario: Nikto web activity")

        if "/baseline-site/" in url:
            problems.append("Mixed scenario: baseline web activity")

    window = f"{window_minutes}min"
    auth_rows = len(
        auth_features(
            events_to_frame([e.to_ecs() for e in events]),
            window,
        )
    )
    web_rows = len(
        web_features(
            events_to_frame([e.to_ecs() for e in web_events]),
            window,
        )
    )

    auth_stats = _stats(
        "auth",
        auth_path,
        auth_lines,
        events,
        auth_rows,
        window_minutes,
        {"failures": failures, "successes": successes},
    )

    web_stats = _stats(
        "web",
        web_path,
        web_lines,
        web_events,
        web_rows,
        window_minutes,
        {},
    )

    inspection = AuthInspection(
        lines=len(auth_lines),
        events=len(events),
        failures=failures,
        successes=successes,
        windows=count_windows(events, window_minutes),
        source_ips=tuple(sorted({event.source_ip for event in events if event.source_ip})),
        rule_alerts=dict(sorted(Counter(alert.rule_id for alert in alerts).items())),
        sha256=auth_stats.sha256,
        web_events=len(web_events),
        web_sha256=web_stats.sha256,
        problems=tuple(sorted(set(problems))),
    )

    return inspection, events, web_events, alerts, auth_stats, web_stats


def inspect_auth_capture(
    directory: Path,
    *,
    detector: Detector,
    window_minutes: int = WINDOW_MINUTES,
) -> AuthInspection:
    """Inspect recorded evidence using shared components."""

    inspection, _, _, _, _, _ = _inspect(
        directory,
        load_meta(directory),
        detector,
        window_minutes,
    )

    return inspection


def validate_capture(
    directory: Path,
    *,
    detector: Detector,
    window_minutes: int = WINDOW_MINUTES,
) -> ValidationResult:
    """Combine metadata and recorded evidence validation."""

    meta = load_hydra_meta(directory)

    inspection, events, web_events, _, auth_stats, web_stats = _inspect(
        directory,
        meta.capture,
        detector,
        window_minutes,
    )

    problems = list(inspection.problems)

    if meta.source_ip not in inspection.source_ips:
        problems.append("Declared source absent from authentication evidence")

    source_events = [event for event in events if event.source_ip == meta.source_ip]

    if not any(
        event.dataset == "system.auth"
        and event.action == "ssh_login"
        and event.outcome == Outcome.FAILURE
        for event in source_events
    ):
        problems.append("No SSH failure evidence from declared source")

    if any(event.source_ip == meta.source_ip for event in web_events):
        problems.append("Mixed scenario: web activity from declared source")

    inspection = replace(
        inspection,
        problems=tuple(sorted(set(problems))),
    )

    start = meta.capture.start_utc
    end = meta.capture.end_utc

    if source_events:
        start = min(start, *(e.timestamp for e in source_events))
        end = max(end, *(e.timestamp for e in source_events))

    start = start.astimezone(UTC).replace(microsecond=0)

    if end.microsecond:
        end = end.replace(microsecond=0) + timedelta(seconds=1)

    label = LabelRow(
        source_ip=meta.source_ip,
        start_utc=start,
        end_utc=end.astimezone(UTC),
        attack_type=ATTACK_TYPE,
        tool=meta.tool,
    )

    return ValidationResult(
        meta=meta,
        inspection=inspection,
        auth=auth_stats,
        web=web_stats,
        label=label,
    )
