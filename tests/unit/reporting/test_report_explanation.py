"""Explanations in the HTML report, the dashboard and the OCSF export (ARG-72)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from argus.export.jsonl import write_events
from argus.export.ocsf import alert_to_ocsf, validate_ocsf
from argus.models.schema import Alert, DetectionType, Event, FeatureContribution, MitreTechnique
from argus.reporting.dashboard import create_app
from argus.reporting.html_report import (
    NOT_AVAILABLE,
    ExplanationLine,
    ReportAlert,
    build_report_data,
    explanation_lines,
    format_number,
    read_report_alerts,
    render_report,
    write_report,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
EXPLANATION = [
    FeatureContribution("failed_count", 42, 1.2, 40.8),
    FeatureContribution("distinct_users", 8, 0, 7.0, weight=0.25),
]


def make_event(event_id: str = "e-1") -> Event:
    return Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original="Failed password for root",
        source_ip=ATTACKER,
        id=event_id,
    )


def anomaly(explanation: list[FeatureContribution] | None = None, **changes: Any) -> Alert:
    values: dict[str, Any] = {
        "rule_id": "AN-ZSCORE",
        "rule_name": "Z-score anomaly",
        "rule_description": "Z-score anomaly for 203.0.113.66",
        "ruleset": "argus-anomaly",
        "mitre": None,
        "score": 80,
        "events": [make_event()],
        "detection_type": DetectionType.ANOMALY,
        "timestamp": T0,
        "id": "a-1",
        "source_ip": ATTACKER,
        "explanation": EXPLANATION if explanation is None else explanation,
    }
    values.update(changes)
    return Alert(**values)


def rule_alert() -> Alert:
    return Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH Brute Force",
        rule_description="many failures",
        ruleset="auth",
        mitre=BRUTE_FORCE,
        score=70,
        events=[make_event()],
        timestamp=T0,
        id="r-1",
        source_ip=ATTACKER,
    )


def write_inputs(tmp_path: Path, records: list[dict[str, Any]]) -> tuple[Path, Path]:
    events = tmp_path / "events.jsonl"
    alerts = tmp_path / "alerts.enriched.jsonl"
    write_events(events, [make_event()])
    alerts.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return events, alerts


# --- formatting ----------------------------------------------------------------------
@pytest.mark.parametrize(("value", "text"), [(42.0, "42"), (1.2, "1.2"), (1 / 3, "0.3333")])
def test_format_number(value: float, text: str) -> None:
    assert format_number(value) == text


def test_explanation_lines() -> None:
    lines = explanation_lines(EXPLANATION)
    assert lines == (
        ExplanationLine(
            feature="failed_count",
            value="42",
            baseline="1.2",
            deviation="+40.8",
            ratio="35.0x",
            weight=NOT_AVAILABLE,
            summary="failed_count 42 vs baseline 1.2 (35.0x normal)",
        ),
        ExplanationLine(
            feature="distinct_users",
            value="8",
            baseline="0",
            deviation="+7.0",
            ratio=NOT_AVAILABLE,
            weight="0.250",
            summary="distinct_users 8 vs baseline 0 (z = 7.0)",
        ),
    )
    assert explanation_lines([]) == ()


def test_explanation_lines_make_hostile_names_visible() -> None:
    [line] = explanation_lines([FeatureContribution("bad\x1bname", 2, 1, 1.0)])
    assert line.feature == "bad\\x1bname"


# --- HTML report ---------------------------------------------------------------------
def test_report_shows_the_explanation_of_anomaly_alerts_only() -> None:
    data = build_report_data(
        [make_event()],
        [ReportAlert(anomaly()), ReportAlert(rule_alert())],
        generated_at=T0,
    )
    by_id = {item.row.alert_id: item for item in data.evidence}
    assert len(by_id["a-1"].explanation) == 2
    assert by_id["r-1"].explanation == ()

    html = render_report(data)
    assert html.count("Why this alert fired") == 1
    assert html.count('class="contribution"') == 2
    assert "failed_count 42 vs baseline 1.2 (35.0x normal)" in html
    assert "35.0x" in html and "+40.8" in html and "0.250" in html


def test_report_escapes_the_explanation() -> None:
    hostile = [FeatureContribution("x<script>", 2, 1, 1.0)]
    html = render_report(
        build_report_data([make_event()], [ReportAlert(anomaly(hostile))], generated_at=T0)
    )
    assert "x<script>" not in html
    assert "x&lt;script&gt;" in html


def test_read_report_alerts_restores_the_explanation(tmp_path: Path) -> None:
    events, alerts = write_inputs(tmp_path, [anomaly().to_ecs(), rule_alert().to_ecs()])
    loaded = read_report_alerts(alerts, {"e-1": make_event()})
    assert [item.alert.explanation for item in loaded] == [EXPLANATION, []]
    data = write_report(events, alerts, tmp_path / "report.html", generated_at=T0)
    assert len(data.evidence[0].explanation) == 2
    assert "Why this alert fired" in (tmp_path / "report.html").read_text(encoding="utf-8")


def test_old_files_without_explanation_still_load(tmp_path: Path) -> None:
    record = anomaly([]).to_ecs()
    assert "explanation" not in record["argus"]
    _, alerts = write_inputs(tmp_path, [record])
    [item] = read_report_alerts(alerts, {"e-1": make_event()})
    assert item.alert.explanation == []


def test_a_malformed_explanation_is_dropped_with_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    record = anomaly().to_ecs()
    record["argus"]["explanation"] = [{"feature": "failed_count"}]
    _, alerts = write_inputs(tmp_path, [record])
    with caplog.at_level(logging.WARNING):
        [item] = read_report_alerts(alerts, {"e-1": make_event()})
    assert item.alert.explanation == []
    assert "Ignoring the explanation of alert record 1" in caplog.text


# --- dashboard -----------------------------------------------------------------------
def test_dashboard_alert_page_and_api_show_the_explanation(tmp_path: Path) -> None:
    events, alerts = write_inputs(tmp_path, [anomaly().to_ecs(), rule_alert().to_ecs()])
    client = create_app(alerts, events).test_client()

    page = client.get("/alerts/a-1").get_data(as_text=True)
    assert 'id="why"' in page
    assert "failed_count 42 vs baseline 1.2 (35.0x normal)" in page
    assert page.count('class="contribution"') == 2

    rule_page = client.get("/alerts/r-1").get_data(as_text=True)
    assert 'id="why"' not in rule_page

    data = client.get("/api/alerts/a-1").get_json()
    assert [line["feature"] for line in data["explanation"]] == ["failed_count", "distinct_users"]
    assert data["explanation"][0]["ratio"] == "35.0x"


def test_dashboard_search_finds_alerts_by_explained_feature(tmp_path: Path) -> None:
    events, alerts = write_inputs(tmp_path, [anomaly().to_ecs(), rule_alert().to_ecs()])
    client = create_app(alerts, events).test_client()
    found = client.get("/api/alerts?q=distinct_users").get_json()
    assert [row["alert_id"] for row in found["alerts"]] == ["a-1"]


# --- OCSF ----------------------------------------------------------------------------
def test_ocsf_puts_the_explanation_in_anomaly_analyses() -> None:
    record = alert_to_ocsf(anomaly())
    assert validate_ocsf(record) == []
    [analysis] = record["anomaly_analyses"]
    assert analysis["analysis_targets"] == [{"name": ATTACKER, "type": "Source IP"}]
    assert analysis["anomalies"][0] == {
        "observation_parameter": "failed_count",
        "observation_type": "Observed value",
        "observations": [{"value": "42"}],
        "observed_pattern": "failed_count 42 vs baseline 1.2 (35.0x normal)",
    }
    assert analysis["baselines"][0] == {
        "observation_parameter": "failed_count",
        "observation_type": "Baseline value",
        "observations": [{"value": "1.2"}],
    }
    exact = record["unmapped"]["argus"]["explanation"]
    assert exact == [item.to_dict() for item in EXPLANATION]


def test_ocsf_target_is_the_detector_without_a_source_ip() -> None:
    record = alert_to_ocsf(anomaly(source_ip=None))
    target = record["anomaly_analyses"][0]["analysis_targets"][0]
    assert target == {"name": "AN-ZSCORE", "type": "Detector"}
    assert validate_ocsf(record) == []


def test_ocsf_rule_alerts_have_no_anomaly_analyses() -> None:
    record = alert_to_ocsf(rule_alert())
    assert "anomaly_analyses" not in record
    assert "explanation" not in record["unmapped"]["argus"]


def _broken(change: Any) -> list[str]:
    record = alert_to_ocsf(anomaly())
    change(record)
    return validate_ocsf(record)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda r: r.update(anomaly_analyses={}), "anomaly_analyses: must be a list"),
        (lambda r: r.update(anomaly_analyses=["x"]), "anomaly_analyses[0]"),
        (
            lambda r: r["anomaly_analyses"][0].update(analysis_targets="x"),
            "analysis_targets: required",
        ),
        (
            lambda r: r["anomaly_analyses"][0].update(analysis_targets=[{"type": "IP"}]),
            "analysis_targets[0].name",
        ),
        (lambda r: r["anomaly_analyses"][0].pop("anomalies"), "anomalies: required"),
        (lambda r: r["anomaly_analyses"][0].update(anomalies={}), "anomalies: must be a list"),
        (lambda r: r["anomaly_analyses"][0].update(anomalies=[3]), "anomalies[0]"),
        (
            lambda r: r["anomaly_analyses"][0]["anomalies"][0].pop("observation_parameter"),
            "anomalies[0].observation_parameter",
        ),
        (
            lambda r: r["anomaly_analyses"][0]["anomalies"][0].update(observations="1"),
            "anomalies[0].observations: required",
        ),
        (
            lambda r: r["anomaly_analyses"][0]["baselines"][0].update(observations=[{"value": 1}]),
            "baselines[0].observations[0].value",
        ),
        (
            lambda r: r["anomaly_analyses"][0]["baselines"][0].update(observations=[7]),
            "baselines[0].observations[0]",
        ),
    ],
)
def test_ocsf_validation_of_anomaly_analyses(change: Any, message: str) -> None:
    problems = _broken(change)
    assert any(message in problem for problem in problems), problems


def test_ocsf_baselines_are_optional() -> None:
    record = alert_to_ocsf(anomaly())
    del record["anomaly_analyses"][0]["baselines"]
    assert validate_ocsf(record) == []


def test_ocsf_number_text_of_long_fractions() -> None:
    record = alert_to_ocsf(anomaly([FeatureContribution("ratio_4xx", 1 / 3, 0.02, 3.0)]))
    observation = record["anomaly_analyses"][0]["anomalies"][0]["observations"][0]
    assert observation == {"value": "0.333333"}
