"""Unit tests for the ARGUS rule evaluation engine."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from argus.detection.rule_engine import (
    evaluate_rule,
    evaluate_rules,
    get_group_key,
    matches_event,
)
from argus.models.schema import (
    DetectionType,
    Event,
    Outcome,
    Severity,
)

BASE_TIME = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


@pytest.fixture
def auth_rule() -> dict[str, Any]:
    """Return an SSH brute-force detection rule."""
    return {
        "id": "SL-AUTH-001",
        "name": "SSH Brute Force",
        "description": "Repeated failed SSH login attempts",
        "ruleset": "argus-auth",
        "score": 73,
        "mitre": {
            "tactic_id": "TA0006",
            "tactic_name": "Credential Access",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
        },
        "match": {
            "dataset": "system.auth",
            "action": "ssh_login",
            "outcome": "failure",
        },
        "threshold": {
            "count": 5,
            "window_seconds": 60,
            "group_by": ["source_ip"],
        },
    }


def make_event(
    seconds: int = 0,
    *,
    source_ip: str | None = "192.0.2.10",
    user_name: str = "root",
    outcome: Outcome = Outcome.FAILURE,
    dataset: str = "system.auth",
    action: str = "ssh_login",
    host_hostname: str = "ubuntu-lab",
) -> Event:
    """Create a synthetic normalized event."""
    return Event(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        dataset=dataset,
        action=action,
        original="Synthetic authentication event",
        category=["authentication"],
        type=["start"],
        outcome=outcome,
        source_ip=source_ip,
        user_name=user_name,
        host_hostname=host_hostname,
    )


def make_events(offsets: list[int]) -> list[Event]:
    """Create events at the supplied time offsets."""
    return [make_event(seconds) for seconds in offsets]


# ---------------------------------------------------------
# MATCH CONDITIONS
# ---------------------------------------------------------


def test_matching_event(auth_rule: dict[str, Any]) -> None:
    assert matches_event(make_event(), auth_rule["match"])


def test_successful_login_does_not_match(
    auth_rule: dict[str, Any],
) -> None:
    event = make_event(outcome=Outcome.SUCCESS)
    assert not matches_event(event, auth_rule["match"])


def test_different_dataset_does_not_match(
    auth_rule: dict[str, Any],
) -> None:
    event = make_event(dataset="syslog")
    assert not matches_event(event, auth_rule["match"])


def test_different_action_does_not_match(
    auth_rule: dict[str, Any],
) -> None:
    event = make_event(action="sudo")
    assert not matches_event(event, auth_rule["match"])


def test_missing_match_field() -> None:
    event = make_event(source_ip=None)
    assert not matches_event(event, {"source_ip": "192.0.2.10"})


def test_unknown_match_field() -> None:
    assert not matches_event(make_event(), {"unknown_field": "value"})


def test_list_field_match() -> None:
    assert matches_event(make_event(), {"category": ["authentication"]})


# ---------------------------------------------------------
# EVENT GROUPING
# ---------------------------------------------------------


def test_single_group_field() -> None:
    assert get_group_key(make_event(), ["source_ip"]) == ("192.0.2.10",)


def test_multiple_group_fields() -> None:
    assert get_group_key(make_event(), ["source_ip", "user_name"]) == ("192.0.2.10", "root")


def test_missing_group_field() -> None:
    event = make_event(source_ip=None)
    assert get_group_key(event, ["source_ip"]) is None


def test_empty_group_field() -> None:
    event = make_event(user_name="")
    assert get_group_key(event, ["user_name"]) is None


# ---------------------------------------------------------
# THRESHOLDS AND SLIDING WINDOWS
# ---------------------------------------------------------


@pytest.mark.parametrize(
    ("offsets", "expected_count"),
    [
        ([0, 10, 20, 30, 50], 1),
        ([0, 10, 20, 30], 0),
        ([0, 10, 20, 30, 61], 0),
        ([0, 10, 20, 30, 60], 1),
        ([0, 0, 0, 0, 0], 1),
    ],
)
def test_threshold_and_window(
    auth_rule: dict[str, Any],
    offsets: list[int],
    expected_count: int,
) -> None:
    alerts = evaluate_rule(make_events(offsets), auth_rule)
    assert len(alerts) == expected_count


def test_sliding_window_crosses_minute_boundary(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([50, 55, 60, 65, 70])
    assert len(evaluate_rule(events, auth_rule)) == 1


def test_unordered_events(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([40, 0, 30, 10, 20])
    alerts = evaluate_rule(events, auth_rule)

    assert len(alerts) == 1
    assert alerts[0].start == BASE_TIME
    assert alerts[0].end == BASE_TIME + timedelta(seconds=40)


def test_independent_source_groups(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30])
    events.append(make_event(40, source_ip="192.0.2.20"))

    assert evaluate_rule(events, auth_rule) == []


def test_two_sources_trigger_independent_alerts(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30, 40])
    events.extend(make_event(seconds, source_ip="192.0.2.20") for seconds in [0, 10, 20, 30, 40])

    alerts = evaluate_rule(events, auth_rule)

    assert len(alerts) == 2
    assert {alert.source_ip for alert in alerts} == {
        "192.0.2.10",
        "192.0.2.20",
    }


def test_multiple_grouping_fields(
    auth_rule: dict[str, Any],
) -> None:
    auth_rule["threshold"]["group_by"] = [
        "source_ip",
        "user_name",
    ]

    events = make_events([0, 10, 20, 30])
    events.append(make_event(40, user_name="admin"))

    assert evaluate_rule(events, auth_rule) == []


def test_missing_source_is_skipped(
    auth_rule: dict[str, Any],
) -> None:
    events = [make_event(seconds, source_ip=None) for seconds in range(5)]

    assert evaluate_rule(events, auth_rule) == []


def test_success_does_not_count_toward_threshold(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30])
    events.append(make_event(40, outcome=Outcome.SUCCESS))

    assert evaluate_rule(events, auth_rule) == []


def test_continuous_failures_trigger_once(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events(list(range(10)))

    assert len(evaluate_rule(events, auth_rule)) == 1


def test_new_burst_after_window_expiration(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30, 40, 120, 130, 140, 150, 160])

    assert len(evaluate_rule(events, auth_rule)) == 2


# ---------------------------------------------------------
# ALERT SCHEMA AND EVIDENCE
# ---------------------------------------------------------


def test_alert_metadata(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30, 40])
    alert = evaluate_rule(events, auth_rule)[0]

    assert alert.rule_id == "SL-AUTH-001"
    assert alert.rule_name == auth_rule["name"]
    assert alert.rule_description == auth_rule["description"]
    assert alert.ruleset == "argus-auth"
    assert alert.detection_type == DetectionType.RULE
    assert alert.score == 73
    assert alert.severity == Severity.HIGH
    assert alert.source_ip == "192.0.2.10"
    assert alert.user_name == "root"
    assert alert.host_hostname == "ubuntu-lab"
    assert alert.event_count == 5
    assert alert.events == events
    assert alert.timestamp == events[-1].timestamp

    assert alert.mitre is not None
    assert alert.mitre.tactic_id == "TA0006"
    assert alert.mitre.technique_id == "T1110"


def test_multiple_users_not_misattributed(
    auth_rule: dict[str, Any],
) -> None:
    events = [make_event(seconds, user_name=f"user{seconds}") for seconds in range(5)]

    alert = evaluate_rule(events, auth_rule)[0]

    assert alert.source_ip == "192.0.2.10"
    assert alert.user_name is None


def test_missing_common_entity(
    auth_rule: dict[str, Any],
) -> None:
    events = [make_event(seconds, user_name="") for seconds in range(5)]

    alert = evaluate_rule(events, auth_rule)[0]

    assert alert.user_name is None


def test_alert_json_contains_required_fields(
    auth_rule: dict[str, Any],
) -> None:
    events = make_events([0, 10, 20, 30, 40])
    alert = evaluate_rule(events, auth_rule)[0]

    data = json.loads(alert.to_json())

    assert data["rule"]["id"] == "SL-AUTH-001"
    assert data["threat"]["technique"]["id"] == ["T1110"]
    assert data["argus"]["event_ids"] == [event.id for event in events]
    assert data["argus"]["detection_type"] == "rule"
    assert data["argus"]["severity"] == "high"
    assert data["event"]["risk_score"] == 73.0


# ---------------------------------------------------------
# MULTIPLE RULES AND EMPTY INPUTS
# ---------------------------------------------------------


def test_multiple_rules(
    auth_rule: dict[str, Any],
) -> None:
    second_rule = {
        **auth_rule,
        "id": "SL-AUTH-TEST",
        "threshold": {
            **auth_rule["threshold"],
            "count": 3,
        },
    }

    events = make_events([0, 10, 20, 30, 40])
    alerts = evaluate_rules(events, [auth_rule, second_rule])

    assert len(alerts) == 2
    assert alerts[0].rule_id == "SL-AUTH-TEST"
    assert alerts[1].rule_id == "SL-AUTH-001"
    assert alerts[0].timestamp < alerts[1].timestamp


def test_empty_events(
    auth_rule: dict[str, Any],
) -> None:
    assert evaluate_rule([], auth_rule) == []
    assert evaluate_rules([], [auth_rule]) == []


def test_empty_rules() -> None:
    assert evaluate_rules([make_event()], []) == []


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Failed password for invalid user admin", True),
        ("Failed password for root", False),
        ("Failed password for INVALID USER admin", False),
        ("", False),
        (None, False),
    ],
)
def test_contains_matching(message: str | None, expected: bool) -> None:
    event = make_event()
    event.message = message

    conditions = {"message": {"contains": "for invalid user "}}

    assert matches_event(event, conditions) is expected


@pytest.mark.parametrize("operand", ["", "   ", 123, None])
def test_contains_rejects_invalid_operand(operand: Any) -> None:
    event = make_event()
    event.message = "Failed password for invalid user admin"

    assert not matches_event(event, {"message": {"contains": operand}})


def test_contains_rejects_non_string_field() -> None:
    event = make_event()

    assert not matches_event(event, {"category": {"contains": "authentication"}})


@pytest.fixture
def sequential_rule(auth_rule: dict[str, Any]) -> dict[str, Any]:
    auth_rule["followed_by"] = {
        "dataset": "system.auth",
        "action": "ssh_login",
        "outcome": "success",
    }

    return auth_rule


@pytest.mark.parametrize(
    ("failure_times", "success_time", "expected"),
    [
        ([0, 10, 20, 30, 40], 50, 1),
        ([0, 10, 20, 30, 40], 60, 1),
        ([0, 10, 20, 30, 40], 61, 0),
        ([0, 10, 20, 30], 40, 0),
        ([], 50, 0),
        ([10, 20, 30, 40, 50], 0, 0),
    ],
)
def test_followed_by_threshold(
    sequential_rule: dict[str, Any],
    failure_times: list[int],
    success_time: int,
    expected: int,
) -> None:
    events = [make_event(t) for t in failure_times]
    events.append(make_event(success_time, outcome=Outcome.SUCCESS))

    alerts = evaluate_rule(events, sequential_rule)

    assert len(alerts) == expected


def test_followed_by_requires_success(
    sequential_rule: dict[str, Any],
) -> None:
    events = [make_event(t) for t in [0, 10, 20, 30, 40]]

    assert evaluate_rule(events, sequential_rule) == []


def test_followed_by_different_source(
    sequential_rule: dict[str, Any],
) -> None:
    events = [make_event(t) for t in [0, 10, 20, 30, 40]]
    events.append(
        make_event(
            50,
            source_ip="192.0.2.20",
            outcome=Outcome.SUCCESS,
        )
    )

    assert evaluate_rule(events, sequential_rule) == []


def test_followed_by_alert_evidence(
    sequential_rule: dict[str, Any],
) -> None:
    events = [make_event(t) for t in [0, 10, 20, 30, 40]]
    events.append(make_event(50, outcome=Outcome.SUCCESS))

    alerts = evaluate_rule(events, sequential_rule)

    assert len(alerts) == 1
    assert alerts[0].event_count == 6
    assert alerts[0].events == events
    assert alerts[0].timestamp == events[-1].timestamp
    assert alerts[0].events[-1].outcome == Outcome.SUCCESS


def test_followed_by_consumes_sequence(
    sequential_rule: dict[str, Any],
) -> None:
    events = [make_event(t) for t in [0, 10, 20, 30, 40]]
    events.append(make_event(50, outcome=Outcome.SUCCESS))
    events.append(make_event(55, outcome=Outcome.SUCCESS))

    alerts = evaluate_rule(events, sequential_rule)

    assert len(alerts) == 1
    assert alerts[0].event_count == 6


def test_followed_by_second_sequence(
    sequential_rule: dict[str, Any],
) -> None:
    events = [make_event(t) for t in [0, 10, 20, 30, 40]]
    events.append(make_event(50, outcome=Outcome.SUCCESS))

    events.extend(make_event(t) for t in [70, 80, 90, 100, 110])
    events.append(make_event(120, outcome=Outcome.SUCCESS))

    alerts = evaluate_rule(events, sequential_rule)

    assert len(alerts) == 2
    assert all(alert.event_count == 6 for alert in alerts)


@pytest.fixture
def distinct_rule(auth_rule: dict[str, Any]) -> dict[str, Any]:
    auth_rule["threshold"]["distinct_by"] = "user_name"

    return auth_rule


@pytest.mark.parametrize(
    ("usernames", "expected"),
    [
        (["user1", "user2", "user3", "user4", "user5"], 1),
        (["root", "root", "root", "root", "root"], 0),
        (["user1", "user2", "user3", "user4"], 0),
        (["user1", "user2", "user3", "user4", "user4"], 0),
        (["user1", "user1", "user2", "user3", "user4", "user5"], 1),
        (["user1", "user2", "user3", "user4", ""], 0),
    ],
)
def test_distinct_by_threshold(
    distinct_rule: dict[str, Any],
    usernames: list[str],
    expected: int,
) -> None:
    events = [make_event(i * 5, user_name=username) for i, username in enumerate(usernames)]

    assert len(evaluate_rule(events, distinct_rule)) == expected


def test_distinct_by_missing_value(
    distinct_rule: dict[str, Any],
) -> None:
    events = [make_event(i * 5, user_name=f"user{i}") for i in range(4)]

    missing_user = make_event(25)
    missing_user.user_name = None
    events.append(missing_user)

    assert evaluate_rule(events, distinct_rule) == []


def test_distinct_by_different_sources(
    distinct_rule: dict[str, Any],
) -> None:
    events = [make_event(i * 5, user_name=f"user{i}") for i in range(4)]
    events.append(
        make_event(
            25,
            user_name="user5",
            source_ip="192.0.2.20",
        )
    )

    assert evaluate_rule(events, distinct_rule) == []


@pytest.mark.parametrize(
    ("last_time", "expected"),
    [(60, 1), (61, 0)],
)
def test_distinct_by_window_boundary(
    distinct_rule: dict[str, Any],
    last_time: int,
    expected: int,
) -> None:
    events = [make_event(t, user_name=f"user{i}") for i, t in enumerate([0, 10, 20, 30, last_time])]

    assert len(evaluate_rule(events, distinct_rule)) == expected


def test_distinct_by_ignores_success(
    distinct_rule: dict[str, Any],
) -> None:
    events = [make_event(i * 5, user_name=f"user{i}") for i in range(4)]
    events.append(
        make_event(
            25,
            user_name="user5",
            outcome=Outcome.SUCCESS,
        )
    )

    assert evaluate_rule(events, distinct_rule) == []


def test_distinct_by_alert_evidence(
    distinct_rule: dict[str, Any],
) -> None:
    usernames = ["user1", "user1", "user2", "user3", "user4", "user5"]
    events = [make_event(i * 5, user_name=username) for i, username in enumerate(usernames)]

    alerts = evaluate_rule(events, distinct_rule)

    assert len(alerts) == 1
    assert alerts[0].event_count == 6
    assert alerts[0].events == events
    assert alerts[0].user_name is None
    assert alerts[0].source_ip == events[0].source_ip


def test_distinct_by_no_repeated_alert(
    distinct_rule: dict[str, Any],
) -> None:
    events = [make_event(i * 5, user_name=f"user{i}") for i in range(7)]

    assert len(evaluate_rule(events, distinct_rule)) == 1


def test_distinct_by_second_burst(
    distinct_rule: dict[str, Any],
) -> None:
    events = [make_event(i * 5, user_name=f"user{i}") for i in range(5)]
    events.extend(make_event(100 + i * 5, user_name=f"user{i}") for i in range(5))

    assert len(evaluate_rule(events, distinct_rule)) == 2


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        ("Nikto/2.5.0", True),
        ("SQLMAP", True),
        ("Mozilla/5.0", False),
        ("", False),
        (None, False),
    ],
)
def test_contains_any_matching(
    agent: str | None,
    expected: bool,
) -> None:
    event = make_event()
    event.user_agent = agent

    conditions = {
        "user_agent": {
            "contains_any": ["nikto", "sqlmap"],
        },
    }

    assert matches_event(event, conditions) is expected


@pytest.mark.parametrize(
    "operand",
    [[], "", None, [" "], [123], ["nikto", None]],
)
def test_contains_any_invalid_operand(operand: Any) -> None:
    event = make_event()
    event.user_agent = "Nikto"

    assert not matches_event(
        event,
        {"user_agent": {"contains_any": operand}},
    )


@pytest.mark.parametrize(
    ("agent", "url", "dataset", "expected"),
    [
        ("Nikto", "/", "apache.access", 1),
        ("Mozilla", "/suspicious-test", "apache.access", 1),
        ("Nikto", "/suspicious-test", "apache.access", 1),
        ("Mozilla", "/", "apache.access", 0),
        ("Nikto", "/", "system.auth", 0),
    ],
)
def test_match_any_rule(
    auth_rule: dict[str, Any],
    agent: str,
    url: str,
    dataset: str,
    expected: int,
) -> None:
    auth_rule["match"] = {
        "dataset": "apache.access",
        "action": "http_request",
    }
    auth_rule["match_any"] = [
        {"user_agent": {"contains_any": ["nikto"]}},
        {"url_original": {"contains_any": ["suspicious-test"]}},
    ]
    auth_rule["threshold"]["count"] = 1

    event = make_event(
        dataset=dataset,
        action="http_request",
    )
    event.user_agent = agent
    event.url_original = url

    assert len(evaluate_rule([event], auth_rule)) == expected
