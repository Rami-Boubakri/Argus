"""Integration tests for the ARGUS rule detection pipeline."""

import json
from pathlib import Path

import pytest
import yaml

from argus.detection.rule_engine import evaluate_rules
from argus.detection.rule_loader import load_rules
from argus.ingestion.router import parse_directory
from argus.models.schema import DetectionType, Severity


@pytest.fixture
def rules_directory(tmp_path: Path) -> Path:
    """Create a temporary validated SSH detection rule."""
    directory = tmp_path / "rules"
    auth_directory = directory / "auth"
    auth_directory.mkdir(parents=True)

    rule = {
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

    rule_path = auth_directory / "ssh_bruteforce.yml"

    rule_path.write_text(
        yaml.safe_dump(rule),
        encoding="utf-8",
    )

    return directory


def write_auth_logs(
    directory: Path,
    offsets: list[int],
) -> None:
    """Generate synthetic SSH authentication log records."""
    directory.mkdir(parents=True, exist_ok=True)

    lines = []

    for index, seconds in enumerate(offsets):
        minute, second = divmod(seconds, 60)

        lines.append(
            f"2026-12-01T10:{minute:02d}:{second:02d}+00:00 "
            f"ubuntu sshd[{1000 + index}]: "
            "Failed password for root from "
            "192.0.2.10 port 54321 ssh2"
        )

    (directory / "auth.log").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    ("offsets", "expected_alerts"),
    [
        ([0, 10, 20, 30, 50], 1),
        ([0, 10, 20, 30], 0),
        ([0, 10, 20, 30, 61], 0),
        ([0, 10, 20, 30, 60], 1),
    ],
)
def test_detection_pipeline(
    tmp_path: Path,
    rules_directory: Path,
    offsets: list[int],
    expected_alerts: int,
) -> None:
    """Validate ingestion, YAML loading and rule evaluation."""
    logs_directory = tmp_path / "logs"

    write_auth_logs(logs_directory, offsets)

    events = parse_directory(
        logs_directory,
        source_timezone="UTC",
    )

    rules = load_rules(rules_directory)
    alerts = evaluate_rules(events, rules)

    assert len(events) == len(offsets)
    assert len(rules) == 1
    assert len(alerts) == expected_alerts

    if expected_alerts:
        alert = alerts[0]

        assert alert.rule_id == "SL-AUTH-001"
        assert alert.detection_type == DetectionType.RULE
        assert alert.score == 73
        assert alert.severity == Severity.HIGH
        assert alert.source_ip == "192.0.2.10"
        assert alert.event_count == 5

        data = json.loads(alert.to_json())

        assert data["rule"]["id"] == "SL-AUTH-001"
        assert data["threat"]["technique"]["id"] == ["T1110"]
        assert data["argus"]["event_ids"] == [event.id for event in events]


def test_invalid_rule_does_not_stop_detection(
    tmp_path: Path,
    rules_directory: Path,
) -> None:
    """Ensure a rejected rule does not prevent valid detections."""
    invalid_rule = rules_directory / "auth" / "invalid.yml"

    invalid_rule.write_text(
        "id: INVALID\nscore: 999\n",
        encoding="utf-8",
    )

    logs_directory = tmp_path / "logs"

    write_auth_logs(
        logs_directory,
        [0, 10, 20, 30, 40],
    )

    events = parse_directory(
        logs_directory,
        source_timezone="UTC",
    )

    rules = load_rules(rules_directory)
    alerts = evaluate_rules(events, rules)

    assert len(events) == 5
    assert len(rules) == 1
    assert len(alerts) == 1
    assert alerts[0].rule_id == "SL-AUTH-001"


def test_malformed_log_does_not_stop_detection(
    tmp_path: Path,
    rules_directory: Path,
) -> None:
    """Ensure malformed log records do not stop detection."""
    logs_directory = tmp_path / "logs"
    rejected_path = tmp_path / "rejected.jsonl"

    write_auth_logs(
        logs_directory,
        [0, 10, 20, 30, 40],
    )

    with (logs_directory / "auth.log").open(
        "a",
        encoding="utf-8",
    ) as file:
        file.write("Malformed SSH log record\n")

    events = parse_directory(
        logs_directory,
        source_timezone="UTC",
        rejected_path=rejected_path,
    )

    rules = load_rules(rules_directory)
    alerts = evaluate_rules(events, rules)

    assert len(events) == 5
    assert len(alerts) == 1
    assert rejected_path.is_file()

    records = rejected_path.read_text(
        encoding="utf-8",
    ).splitlines()

    assert len(records) == 1

    rejected = json.loads(records[0])

    assert rejected["original"] == "Malformed SSH log record"


# ---------------------------------------------------------
# ACTUAL AUTHENTICATION RULE PIPELINE (ARG-32)
# ---------------------------------------------------------


AUTH_RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "auth"


def write_auth_messages(
    directory: Path,
    messages: list[str],
) -> None:
    """Write synthetic raw SSH logs for integration testing."""
    directory.mkdir(parents=True, exist_ok=True)

    lines = []

    for index, message in enumerate(messages):
        minute, second = divmod(index * 10, 60)

        lines.append(
            f"2026-12-01T10:{minute:02d}:{second:02d}+00:00 ubuntu sshd[{2000 + index}]: {message}"
        )

    (directory / "auth.log").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


def failed_login(username: str = "root") -> str:
    return f"Failed password for {username} from 192.0.2.10 port 54321 ssh2"


def successful_login(username: str = "root") -> str:
    return f"Accepted password for {username} from 192.0.2.10 port 54321 ssh2"


@pytest.mark.parametrize(
    ("messages", "expected_rule_ids"),
    [
        (
            [failed_login()] * 5,
            ["SL-AUTH-001"],
        ),
        (
            [failed_login("invalid user ghost")],
            ["SL-AUTH-002"],
        ),
        (
            [failed_login()] * 5 + [successful_login()],
            ["SL-AUTH-001", "SL-AUTH-003"],
        ),
        (
            [failed_login(f"user{i}") for i in range(5)],
            ["SL-AUTH-001", "SL-AUTH-004"],
        ),
        (
            [
                successful_login(),
                failed_login(),
                successful_login(),
            ],
            [],
        ),
        (
            [failed_login(f"invalid user ghost{i}") for i in range(5)] + [successful_login()],
            [
                "SL-AUTH-001",
                "SL-AUTH-002",
                "SL-AUTH-002",
                "SL-AUTH-002",
                "SL-AUTH-002",
                "SL-AUTH-002",
                "SL-AUTH-003",
                "SL-AUTH-004",
            ],
        ),
    ],
    ids=[
        "brute-force",
        "invalid-user",
        "success-after-failures",
        "password-spraying",
        "normal-traffic",
        "combined-detections",
    ],
)
def test_actual_auth_rule_pipeline(
    tmp_path: Path,
    messages: list[str],
    expected_rule_ids: list[str],
) -> None:
    logs_directory = tmp_path / "logs"

    write_auth_messages(logs_directory, messages)

    events = parse_directory(
        logs_directory,
        source_timezone="UTC",
    )

    rules = load_rules(AUTH_RULES_DIR)
    alerts = evaluate_rules(events, rules)

    assert len(events) == len(messages)
    assert len(rules) == 4

    assert sorted(alert.rule_id for alert in alerts) == sorted(expected_rule_ids)

    event_ids = {event.id for event in events}

    for alert in alerts:
        assert alert.detection_type == DetectionType.RULE
        assert alert.ruleset == "argus-auth"
        assert alert.mitre is not None
        assert alert.event_count >= 1

        assert all(event.id in event_ids for event in alert.events)

        data = json.loads(alert.to_json())

        assert data["rule"]["id"] == alert.rule_id
        assert data["threat"]["technique"]["id"] == [alert.mitre.technique_id]
        assert data["argus"]["event_ids"] == [event.id for event in alert.events]


def test_actual_auth_pipeline_with_malformed_log(
    tmp_path: Path,
) -> None:
    logs_directory = tmp_path / "logs"
    rejected_path = tmp_path / "rejected.jsonl"

    write_auth_messages(
        logs_directory,
        [failed_login()] * 5,
    )

    with (logs_directory / "auth.log").open(
        "a",
        encoding="utf-8",
    ) as file:
        file.write("Malformed SSH log record\n")

    events = parse_directory(
        logs_directory,
        source_timezone="UTC",
        rejected_path=rejected_path,
    )

    rules = load_rules(AUTH_RULES_DIR)
    alerts = evaluate_rules(events, rules)

    assert len(events) == 5
    assert len(rules) == 4
    assert len(alerts) == 1
    assert alerts[0].rule_id == "SL-AUTH-001"

    records = rejected_path.read_text(
        encoding="utf-8",
    ).splitlines()

    assert len(records) == 1
    assert json.loads(records[0])["original"] == ("Malformed SSH log record")
