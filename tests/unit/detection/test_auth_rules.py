"""Unit tests for the actual ARGUS authentication detection rules."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from argus.detection.rule_engine import evaluate_rule
from argus.detection.rule_loader import load_rule
from argus.models.schema import DetectionType, Event, Outcome, Severity

RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "auth"
BASE_TIME = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


@pytest.fixture
def brute_force_rule() -> dict[str, Any]:
    return load_rule(RULES_DIR / "ssh_bruteforce.yml")


@pytest.fixture
def invalid_user_rule() -> dict[str, Any]:
    return load_rule(RULES_DIR / "invalid_user.yml")


@pytest.fixture
def success_after_failures_rule() -> dict[str, Any]:
    return load_rule(RULES_DIR / "success_after_failures.yml")


def make_auth_event(
    seconds: int = 0,
    *,
    username: str = "root",
    source_ip: str = "192.0.2.10",
    outcome: Outcome = Outcome.FAILURE,
    invalid_user: bool = False,
) -> Event:
    """Create synthetic normalized SSH authentication evidence."""
    result = "Accepted" if outcome == Outcome.SUCCESS else "Failed"
    marker = "invalid user " if invalid_user else ""

    message = f"{result} password for {marker}{username} from {source_ip} port 45000 ssh2"

    return Event(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        dataset="system.auth",
        action="ssh_login",
        original=message,
        message=message,
        category=["authentication"],
        type=["start"],
        outcome=outcome,
        source_ip=source_ip,
        source_port=45000,
        user_name=username,
        host_hostname="ubuntu-lab",
    )


@pytest.fixture
def normal_auth_traffic() -> list[Event]:
    """Normal traffic with successful logins and isolated failures."""
    return [
        make_auth_event(0, outcome=Outcome.SUCCESS),
        make_auth_event(10),
        make_auth_event(20, outcome=Outcome.SUCCESS),
        make_auth_event(90),
        make_auth_event(100, outcome=Outcome.SUCCESS),
    ]


# ---------------------------------------------------------
# SL-AUTH-001: SSH BRUTE FORCE
# ---------------------------------------------------------


def test_ssh_bruteforce_attack(
    brute_force_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(t) for t in [0, 10, 20, 30, 40]]

    alerts = evaluate_rule(events, brute_force_rule)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-AUTH-001"
    assert alert.ruleset == "argus-auth"
    assert alert.score == 73
    assert alert.severity == Severity.HIGH
    assert alert.detection_type == DetectionType.RULE
    assert alert.event_count == 5
    assert alert.events == events
    assert alert.source_ip == "192.0.2.10"
    assert alert.mitre is not None
    assert alert.mitre.tactic_id == "TA0006"
    assert alert.mitre.technique_id == "T1110"


def test_ssh_bruteforce_normal_traffic(
    brute_force_rule: dict[str, Any],
    normal_auth_traffic: list[Event],
) -> None:
    assert evaluate_rule(normal_auth_traffic, brute_force_rule) == []


# ---------------------------------------------------------
# SL-AUTH-002: SSH INVALID USER
# ---------------------------------------------------------


def test_invalid_user_attack(
    invalid_user_rule: dict[str, Any],
) -> None:
    event = make_auth_event(
        username="nonexistent",
        invalid_user=True,
    )

    alerts = evaluate_rule([event], invalid_user_rule)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-AUTH-002"
    assert alert.ruleset == "argus-auth"
    assert alert.score == 45
    assert alert.severity == Severity.MEDIUM
    assert alert.event_count == 1
    assert alert.events == [event]
    assert alert.user_name == "nonexistent"
    assert alert.mitre is not None
    assert alert.mitre.tactic_id == "TA0006"
    assert alert.mitre.technique_id == "T1110"


def test_invalid_user_normal_traffic(
    invalid_user_rule: dict[str, Any],
    normal_auth_traffic: list[Event],
) -> None:
    assert evaluate_rule(normal_auth_traffic, invalid_user_rule) == []


def test_invalid_user_multiple_attempts(
    invalid_user_rule: dict[str, Any],
) -> None:
    events = [
        make_auth_event(0, username="ghost1", invalid_user=True),
        make_auth_event(10, username="ghost2", invalid_user=True),
    ]

    alerts = evaluate_rule(events, invalid_user_rule)

    assert len(alerts) == 2
    assert all(alert.event_count == 1 for alert in alerts)


# ---------------------------------------------------------
# SL-AUTH-003: SSH SUCCESS AFTER FAILURES
# ---------------------------------------------------------


def test_success_after_failures_attack(
    success_after_failures_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(t) for t in [0, 10, 20, 30, 40]]
    events.append(make_auth_event(50, outcome=Outcome.SUCCESS))

    alerts = evaluate_rule(events, success_after_failures_rule)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-AUTH-003"
    assert alert.ruleset == "argus-auth"
    assert alert.score == 85
    assert alert.severity == Severity.HIGH
    assert alert.event_count == 6
    assert alert.events == events
    assert alert.timestamp == events[-1].timestamp
    assert alert.events[-1].outcome == Outcome.SUCCESS
    assert alert.mitre is not None
    assert alert.mitre.tactic_id == "TA0006"
    assert alert.mitre.technique_id == "T1110"


def test_success_after_failures_normal_traffic(
    success_after_failures_rule: dict[str, Any],
    normal_auth_traffic: list[Event],
) -> None:
    assert (
        evaluate_rule(
            normal_auth_traffic,
            success_after_failures_rule,
        )
        == []
    )


def test_success_after_failures_without_success(
    success_after_failures_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(t) for t in [0, 10, 20, 30, 40]]

    assert evaluate_rule(events, success_after_failures_rule) == []


# ---------------------------------------------------------
# SL-AUTH-004: SSH PASSWORD SPRAYING
# ---------------------------------------------------------


@pytest.fixture
def password_spraying_rule() -> dict[str, Any]:
    return load_rule(RULES_DIR / "password_spraying.yml")


def test_password_spraying_attack(
    password_spraying_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(i * 10, username=f"user{i}") for i in range(5)]

    alerts = evaluate_rule(events, password_spraying_rule)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert.rule_id == "SL-AUTH-004"
    assert alert.ruleset == "argus-auth"
    assert alert.score == 75
    assert alert.severity == Severity.HIGH
    assert alert.detection_type == DetectionType.RULE
    assert alert.event_count == 5
    assert alert.events == events
    assert alert.source_ip == "192.0.2.10"
    assert alert.user_name is None
    assert alert.mitre is not None
    assert alert.mitre.tactic_id == "TA0006"
    assert alert.mitre.technique_id == "T1110.003"


def test_password_spraying_normal_traffic(
    password_spraying_rule: dict[str, Any],
    normal_auth_traffic: list[Event],
) -> None:
    assert (
        evaluate_rule(
            normal_auth_traffic,
            password_spraying_rule,
        )
        == []
    )


def test_password_spraying_repeated_username(
    password_spraying_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(i * 10, username="root") for i in range(5)]

    assert evaluate_rule(events, password_spraying_rule) == []


def test_password_spraying_insufficient_users(
    password_spraying_rule: dict[str, Any],
) -> None:
    events = [make_auth_event(i * 10, username=f"user{i}") for i in range(4)]

    assert evaluate_rule(events, password_spraying_rule) == []


def test_password_spraying_different_sources(
    password_spraying_rule: dict[str, Any],
) -> None:
    events = [
        make_auth_event(
            i * 10,
            username=f"user{i}",
            source_ip=f"192.0.2.{i + 10}",
        )
        for i in range(5)
    ]

    assert evaluate_rule(events, password_spraying_rule) == []


@pytest.mark.parametrize(
    ("last_time", "expected"),
    [(60, 1), (61, 0)],
)
def test_password_spraying_window_boundary(
    password_spraying_rule: dict[str, Any],
    last_time: int,
    expected: int,
) -> None:
    events = [
        make_auth_event(t, username=f"user{i}") for i, t in enumerate([0, 10, 20, 30, last_time])
    ]

    assert len(evaluate_rule(events, password_spraying_rule)) == expected
