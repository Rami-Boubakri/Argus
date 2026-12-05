"""Integration tests for the actual ARGUS web detection pipeline (ARG-41)."""

from datetime import UTC, datetime
from pathlib import Path
from shutil import copyfile

import pytest
from typer.testing import CliRunner

from argus.cli.main import app
from argus.detection.rule_engine import matches_event
from argus.export.jsonl import iter_jsonl, load_alerts, read_events
from argus.models.schema import DetectionType, Event

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = PROJECT_ROOT / "rules"
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures" / "web"

runner = CliRunner()


def test_unsupported_matching_operator_is_rejected() -> None:
    """Reject unsupported operators when called directly."""
    event = Event(
        timestamp=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
        dataset="apache.access",
        action="http_request",
        original="Synthetic HTTP request",
        message="GET /admin 404",
    )

    assert not matches_event(
        event,
        {"message": {"unsupported_operator": "admin"}},
    )


@pytest.mark.parametrize(
    (
        "scenario",
        "expected_events",
        "expected_rule_id",
        "expected_alerts",
        "expected_final_alerts",
        "expected_evidence",
        "expected_score",
    ),
    [
        ("dir_scanning", 20, "SL-WEB-001", 1, 1, 20, 65),
        ("suspicious_requests", 4, "SL-WEB-002", 4, 1, 4, 75),
        ("repeated_404", 10, "SL-WEB-003", 1, 1, 10, 55),
        ("sensitive_paths", 5, "SL-WEB-004", 5, 1, 5, 70),
        ("normal", 10, None, 0, 0, 0, 0),
    ],
)
def test_actual_web_cli_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    expected_events: int,
    expected_rule_id: str | None,
    expected_alerts: int,
    expected_final_alerts: int,
    expected_evidence: int,
    expected_score: int,
) -> None:
    """Run actual YAML detection and downstream analytics."""
    monkeypatch.chdir(tmp_path)

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()

    copyfile(
        FIXTURES_DIR / f"{scenario}.log",
        logs_dir / "apache_access.log",
    )

    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.jsonl"
    enriched_path = tmp_path / "alerts.enriched.jsonl"

    detection = runner.invoke(
        app,
        [
            "detect",
            str(logs_dir),
            "--rules",
            str(RULES_DIR),
            "--events-output",
            str(events_path),
            "--alerts-output",
            str(alerts_path),
        ],
    )

    assert detection.exit_code == 0, detection.output
    assert "Rules loaded: 8" in detection.output

    events = read_events(events_path)
    alerts = load_alerts(alerts_path, events_path)

    assert len(events) == expected_events
    assert len(alerts) == expected_alerts
    assert all(event.dataset == "apache.access" for event in events)

    event_ids = {event.id for event in events}
    assert len(event_ids) == expected_events

    for alert in alerts:
        assert alert.rule_id == expected_rule_id
        assert alert.ruleset == "argus-web"
        assert alert.detection_type == DetectionType.RULE
        assert alert.score == expected_score
        assert alert.mitre is not None
        assert {event.id for event in alert.events} <= event_ids

    baseline_dir = tmp_path / "baseline"
    baseline_dir.mkdir()

    copyfile(
        FIXTURES_DIR / "normal.log",
        baseline_dir / "apache_access.log",
    )

    baseline_path = tmp_path / "baseline.jsonl"
    baseline_alerts = tmp_path / "baseline-alerts.jsonl"

    baseline = runner.invoke(
        app,
        [
            "detect",
            str(baseline_dir),
            "--rules",
            str(RULES_DIR),
            "--events-output",
            str(baseline_path),
            "--alerts-output",
            str(baseline_alerts),
        ],
    )

    assert baseline.exit_code == 0, baseline.output
    assert len(read_events(baseline_path)) == 10
    assert not load_alerts(baseline_alerts, baseline_path)

    analysis = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "--baseline",
            str(baseline_path),
            "--output",
            str(enriched_path),
        ],
    )

    assert analysis.exit_code == 0, analysis.output

    records = list(iter_jsonl(enriched_path))
    enriched_alerts = load_alerts(enriched_path, events_path)

    assert len(records) == expected_final_alerts
    assert len(enriched_alerts) == expected_final_alerts

    for record, alert in zip(records, enriched_alerts, strict=True):
        assert alert.rule_id == expected_rule_id
        assert alert.detection_type == DetectionType.RULE
        assert alert.score == expected_score
        assert alert.event_count == expected_evidence

        assert record["argus"]["duplicate_count"] == expected_alerts - 1
        assert record["argus"]["event_count"] == expected_evidence
        assert record["argus"]["detection_type"] == "rule"

        evidence_ids = set(record["argus"]["event_ids"])

        assert len(evidence_ids) == expected_evidence
        assert evidence_ids == {event.id for event in alert.events}
        assert evidence_ids <= event_ids

        original_evidence = {
            event.id for original_alert in alerts for event in original_alert.events
        }

        assert evidence_ids == original_evidence


def test_malformed_apache_log_does_not_stop_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject malformed records while preserving valid web detections."""
    monkeypatch.chdir(tmp_path)

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()

    log_path = logs_dir / "apache_access.log"

    copyfile(
        FIXTURES_DIR / "sensitive_paths.log",
        log_path,
    )

    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("Malformed Apache log record\n")

    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.jsonl"

    result = runner.invoke(
        app,
        [
            "detect",
            str(logs_dir),
            "--rules",
            str(RULES_DIR),
            "--events-output",
            str(events_path),
            "--alerts-output",
            str(alerts_path),
        ],
    )

    assert result.exit_code == 0, result.output

    events = read_events(events_path)
    alerts = load_alerts(alerts_path, events_path)

    assert len(events) == 5
    assert len(alerts) == 5
    assert all(alert.rule_id == "SL-WEB-004" for alert in alerts)

    rejected_path = tmp_path / "data" / "rejected.jsonl"
    assert rejected_path.is_file()

    rejected = list(iter_jsonl(rejected_path))

    assert len(rejected) == 1
    assert rejected[0]["original"] == "Malformed Apache log record"
