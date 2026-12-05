"""Tests for the ARGUS web detection rules (ARG-41)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from argus.detection.rule_engine import evaluate_rule, evaluate_rules
from argus.detection.rule_loader import load_rules
from argus.ingestion.web_parser import parse_web_file
from argus.models.schema import DetectionType, Event, Severity

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = PROJECT_ROOT / "rules" / "web"
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures" / "web"


@pytest.fixture
def web_rules() -> dict[str, dict[str, Any]]:
    """Load the actual web detection rules."""
    return {rule["id"]: rule for rule in load_rules(RULES_DIR)}


@pytest.fixture
def normal_events() -> list[Event]:
    """Parse normal Apache traffic."""
    return parse_web_file(FIXTURES_DIR / "normal.log")


def load_events(filename: str) -> list[Event]:
    """Parse a synthetic Apache log fixture."""
    return parse_web_file(FIXTURES_DIR / filename)


# ---------------------------------------------------------
# RULE AND FIXTURE VALIDATION
# ---------------------------------------------------------


def test_all_web_rules_loaded(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    assert set(web_rules) == {
        "SL-WEB-001",
        "SL-WEB-002",
        "SL-WEB-003",
        "SL-WEB-004",
    }


@pytest.mark.parametrize(
    ("filename", "expected_count"),
    [
        ("dir_scanning.log", 20),
        ("suspicious_requests.log", 4),
        ("repeated_404.log", 10),
        ("sensitive_paths.log", 5),
        ("normal.log", 10),
    ],
)
def test_fixture_parsing(
    filename: str,
    expected_count: int,
) -> None:
    events = load_events(filename)

    assert len(events) == expected_count
    assert len({event.id for event in events}) == expected_count

    for event in events:
        assert isinstance(event, Event)
        assert event.dataset == "apache.access"
        assert event.action == "http_request"
        assert event.source_ip == "192.0.2.10"
        assert event.timestamp.utcoffset() == timedelta(0)


# ---------------------------------------------------------
# SL-WEB-001: DIRECTORY SCANNING
# ---------------------------------------------------------


def test_directory_scanning_detected(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("dir_scanning.log")

    alerts = evaluate_rule(events, web_rules["SL-WEB-001"])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-WEB-001"
    assert alert.score == 65
    assert alert.severity == Severity.MEDIUM
    assert alert.detection_type == DetectionType.RULE
    assert alert.source_ip == "192.0.2.10"
    assert alert.event_count == 20
    assert alert.mitre.tactic_id == "TA0043"
    assert alert.mitre.technique_id == "T1595.003"


def test_directory_scanning_below_threshold(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("dir_scanning.log")[:19]

    assert evaluate_rule(events, web_rules["SL-WEB-001"]) == []


def test_directory_scanning_repeated_url(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("dir_scanning.log")

    for event in events:
        event.url_original = "/index.html"

    assert evaluate_rule(events, web_rules["SL-WEB-001"]) == []


def test_directory_scanning_separate_sources(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("dir_scanning.log")

    for event in events[10:]:
        event.source_ip = "192.0.2.20"

    assert evaluate_rule(events, web_rules["SL-WEB-001"]) == []


@pytest.mark.parametrize(
    ("seconds", "expected_alerts"),
    [(60, 1), (61, 0)],
)
def test_directory_scanning_window_boundary(
    web_rules: dict[str, dict[str, Any]],
    seconds: int,
    expected_alerts: int,
) -> None:
    events = load_events("dir_scanning.log")
    events[-1].timestamp = events[0].timestamp + timedelta(seconds=seconds)

    alerts = evaluate_rule(events, web_rules["SL-WEB-001"])

    assert len(alerts) == expected_alerts


# ---------------------------------------------------------
# SL-WEB-002: SUSPICIOUS HTTP REQUESTS
# ---------------------------------------------------------


def test_suspicious_requests_detected(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("suspicious_requests.log")

    alerts = evaluate_rule(events, web_rules["SL-WEB-002"])

    assert len(alerts) == 4

    for alert in alerts:
        assert alert.rule_id == "SL-WEB-002"
        assert alert.score == 75
        assert alert.severity == Severity.HIGH
        assert alert.detection_type == DetectionType.RULE
        assert alert.source_ip == "192.0.2.10"
        assert alert.event_count == 1
        assert alert.mitre.tactic_id == "TA0043"
        assert alert.mitre.technique_id == "T1595.002"


@pytest.mark.parametrize("index", [0, 2])
def test_suspicious_scanner_user_agent(
    web_rules: dict[str, dict[str, Any]],
    index: int,
) -> None:
    event = load_events("suspicious_requests.log")[index]

    alerts = evaluate_rule([event], web_rules["SL-WEB-002"])

    assert len(alerts) == 1


@pytest.mark.parametrize("index", [1, 3])
def test_suspicious_injection_pattern(
    web_rules: dict[str, dict[str, Any]],
    index: int,
) -> None:
    event = load_events("suspicious_requests.log")[index]

    alerts = evaluate_rule([event], web_rules["SL-WEB-002"])

    assert len(alerts) == 1


def test_suspicious_both_conditions_match_once(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    event = load_events("suspicious_requests.log")[0]
    event.url_original = "/search?q=union%20select"

    alerts = evaluate_rule([event], web_rules["SL-WEB-002"])

    assert len(alerts) == 1
    assert alerts[0].event_count == 1


def test_suspicious_wrong_dataset(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    event = load_events("suspicious_requests.log")[0]
    event.dataset = "system.auth"

    assert evaluate_rule([event], web_rules["SL-WEB-002"]) == []


def test_suspicious_missing_optional_fields(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    event = load_events("suspicious_requests.log")[0]
    event.user_agent = None
    event.url_original = None

    assert evaluate_rule([event], web_rules["SL-WEB-002"]) == []


# ---------------------------------------------------------
# SL-WEB-003: REPEATED HTTP 404
# ---------------------------------------------------------


def test_repeated_404_detected(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("repeated_404.log")

    alerts = evaluate_rule(events, web_rules["SL-WEB-003"])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-WEB-003"
    assert alert.score == 55
    assert alert.severity == Severity.MEDIUM
    assert alert.detection_type == DetectionType.RULE
    assert alert.source_ip == "192.0.2.10"
    assert alert.event_count == 10
    assert alert.mitre.tactic_id == "TA0043"
    assert alert.mitre.technique_id == "T1595.003"


def test_repeated_404_below_threshold(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("repeated_404.log")[:9]

    assert evaluate_rule(events, web_rules["SL-WEB-003"]) == []


def test_repeated_404_separate_sources(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("repeated_404.log")

    for event in events[5:]:
        event.source_ip = "192.0.2.20"

    assert evaluate_rule(events, web_rules["SL-WEB-003"]) == []


def test_repeated_404_other_status_excluded(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("repeated_404.log")
    events[-1].http_status_code = 200

    assert evaluate_rule(events, web_rules["SL-WEB-003"]) == []


@pytest.mark.parametrize(
    ("seconds", "expected_alerts"),
    [(60, 1), (61, 0)],
)
def test_repeated_404_window_boundary(
    web_rules: dict[str, dict[str, Any]],
    seconds: int,
    expected_alerts: int,
) -> None:
    events = load_events("repeated_404.log")
    events[-1].timestamp = events[0].timestamp + timedelta(seconds=seconds)

    alerts = evaluate_rule(events, web_rules["SL-WEB-003"])

    assert len(alerts) == expected_alerts


# ---------------------------------------------------------
# SL-WEB-004: SENSITIVE PATHS
# ---------------------------------------------------------


def test_sensitive_paths_detected(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    events = load_events("sensitive_paths.log")

    alerts = evaluate_rule(events, web_rules["SL-WEB-004"])

    assert len(alerts) == 5

    for alert in alerts:
        assert alert.rule_id == "SL-WEB-004"
        assert alert.score == 70
        assert alert.severity == Severity.HIGH
        assert alert.detection_type == DetectionType.RULE
        assert alert.source_ip == "192.0.2.10"
        assert alert.event_count == 1
        assert alert.mitre.tactic_id == "TA0043"
        assert alert.mitre.technique_id == "T1595.003"


@pytest.mark.parametrize(
    "url",
    [
        "/.env",
        "/.git/config",
        "/admin",
        "/wp-login.php",
        "/wp-admin",
        "/phpmyadmin",
        "/xmlrpc.php",
        "/config/settings",
        "/backup/archive.zip",
        "/server-status",
        "/cgi-bin/test",
        "/etc/passwd",
        "/.htaccess",
    ],
)
def test_sensitive_path_indicators(
    web_rules: dict[str, dict[str, Any]],
    url: str,
) -> None:
    event = load_events("normal.log")[0]
    event.url_original = url

    alerts = evaluate_rule([event], web_rules["SL-WEB-004"])

    assert len(alerts) == 1


def test_sensitive_path_case_insensitive(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    event = load_events("sensitive_paths.log")[-1]

    assert event.url_original == "/PHPMyAdmin"

    alerts = evaluate_rule([event], web_rules["SL-WEB-004"])

    assert len(alerts) == 1


@pytest.mark.parametrize("status", [200, 403, 404])
def test_sensitive_path_independent_of_status(
    web_rules: dict[str, dict[str, Any]],
    status: int,
) -> None:
    event = load_events("sensitive_paths.log")[0]
    event.http_status_code = status

    alerts = evaluate_rule([event], web_rules["SL-WEB-004"])

    assert len(alerts) == 1


def test_sensitive_path_missing_url(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    event = load_events("sensitive_paths.log")[0]
    event.url_original = None

    assert evaluate_rule([event], web_rules["SL-WEB-004"]) == []


# ---------------------------------------------------------
# NORMAL TRAFFIC AND RULESET INTEGRATION
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "rule_id",
    [
        "SL-WEB-001",
        "SL-WEB-002",
        "SL-WEB-003",
        "SL-WEB-004",
    ],
)
def test_normal_traffic_does_not_trigger_rule(
    web_rules: dict[str, dict[str, Any]],
    normal_events: list[Event],
    rule_id: str,
) -> None:
    assert evaluate_rule(normal_events, web_rules[rule_id]) == []


@pytest.mark.parametrize(
    ("filename", "rule_id", "expected_count"),
    [
        ("dir_scanning.log", "SL-WEB-001", 1),
        ("suspicious_requests.log", "SL-WEB-002", 4),
        ("repeated_404.log", "SL-WEB-003", 1),
        ("sensitive_paths.log", "SL-WEB-004", 5),
    ],
)
def test_fixture_against_all_web_rules(
    web_rules: dict[str, dict[str, Any]],
    filename: str,
    rule_id: str,
    expected_count: int,
) -> None:
    events = load_events(filename)

    alerts = evaluate_rules(events, list(web_rules.values()))

    assert len(alerts) == expected_count
    assert all(alert.rule_id == rule_id for alert in alerts)


def test_normal_traffic_against_all_web_rules(
    web_rules: dict[str, dict[str, Any]],
    normal_events: list[Event],
) -> None:
    assert (
        evaluate_rules(
            normal_events,
            list(web_rules.values()),
        )
        == []
    )


def test_empty_events_against_all_web_rules(
    web_rules: dict[str, dict[str, Any]],
) -> None:
    assert evaluate_rules([], list(web_rules.values())) == []
