"""Unit tests for argus.analytics.features."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd

from argus.analytics.features import (
    AUTH_FEATURES,
    WEB_FEATURES,
    auth_features,
    events_to_frame,
    load_events,
    web_features,
)
from argus.models.schema import Event, Outcome

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)


def ssh(minute: float, ip: str, user: str, ok: bool) -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minute),
        dataset="system.auth",
        action="ssh_login",
        original="raw",
        category=["authentication"],
        type=["start" if ok else "denied"],
        outcome=Outcome.SUCCESS if ok else Outcome.FAILURE,
        source_ip=ip,
        user_name=user,
    )


def web(minute: float, ip: str, url: str, status: int, ua: str = "Mozilla") -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minute),
        dataset="apache.access",
        action="http_request",
        original="raw",
        category=["web"],
        type=["access"],
        source_ip=ip,
        url_original=url,
        http_status_code=status,
        user_agent=ua,
    )


def frame(events: list[Event]) -> pd.DataFrame:
    return events_to_frame([e.to_ecs() for e in events])


# --- auth ------------------------------------------------------------------
def test_auth_counts_failures_and_users_per_window() -> None:
    events = [
        ssh(0, "10.0.0.1", "root", False),
        ssh(1, "10.0.0.1", "admin", False),
        ssh(2, "10.0.0.1", "admin", True),
        ssh(6, "10.0.0.1", "root", False),  # next 5-minute window
    ]
    out = auth_features(frame(events))

    assert list(out.columns) == ["source_ip", "window_start", *AUTH_FEATURES]
    first = out.iloc[0]
    assert first["failed_count"] == 2
    assert first["success_count"] == 1
    assert first["distinct_users"] == 2
    assert first["failure_ratio"] == 2 / 3
    assert out.iloc[1]["window_start"] == pd.Timestamp(T0 + timedelta(minutes=5))


def test_auth_separates_ips() -> None:
    out = auth_features(frame([ssh(0, "10.0.0.1", "a", False), ssh(0, "10.0.0.2", "b", True)]))
    assert set(out["source_ip"]) == {"10.0.0.1", "10.0.0.2"}


def test_auth_empty_when_no_auth_events() -> None:
    out = auth_features(frame([web(0, "10.0.0.1", "/", 200)]))
    assert out.empty
    assert list(out.columns) == ["source_ip", "window_start", *AUTH_FEATURES]


# --- web -------------------------------------------------------------------
def test_web_features_catch_scanner_behaviour() -> None:
    events = [
        web(0, "10.0.0.9", "/.env", 404, "Nikto"),
        web(0.1, "10.0.0.9", "/admin", 403, "Nikto"),
        web(0.2, "10.0.0.9", "/", 200, "Nikto"),
        web(0.3, "10.0.0.9", "/", 200, "curl"),
    ]
    row = web_features(frame(events)).iloc[0]

    assert row["request_count"] == 4
    assert row["distinct_urls"] == 3
    assert row["ratio_4xx"] == 0.5
    assert row["count_404"] == 1
    assert row["distinct_user_agents"] == 2
    assert row["sensitive_path_hits"] == 2
    assert row["mean_url_length"] == (5 + 6 + 1 + 1) / 4  # "/.env", "/admin", "/", "/"


def test_web_empty_when_no_web_events() -> None:
    out = web_features(frame([ssh(0, "10.0.0.1", "a", True)]))
    assert out.empty
    assert list(out.columns) == ["source_ip", "window_start", *WEB_FEATURES]


# --- loading ---------------------------------------------------------------
def test_load_events_skips_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    good = ssh(0, "10.0.0.1", "root", False).to_json()
    path.write_text(f"{good}\nnot json\n\n{good}\n", encoding="utf-8")

    df = load_events(path)

    assert len(df) == 2
    assert str(df["timestamp"].dt.tz) == "UTC"


def test_empty_input_gives_empty_frame() -> None:
    assert events_to_frame([]).empty
