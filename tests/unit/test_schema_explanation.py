"""Unit tests for the anomaly explanation model of argus.models.schema (ARG-72)."""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from typing import Any

import pytest

from argus.models.schema import (
    Alert,
    DetectionType,
    Event,
    FeatureContribution,
    MitreTechnique,
    SchemaError,
    explanation_from_ecs,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


def event() -> Event:
    return Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original="raw",
        source_ip="203.0.113.66",
        id="e-1",
    )


def contribution(**changes: Any) -> FeatureContribution:
    values: dict[str, Any] = {
        "feature": "failed_count",
        "value": 42,
        "baseline": 1.2,
        "deviation": 40.8,
    }
    values.update(changes)
    return FeatureContribution(**values)


def anomaly(explanation: list[FeatureContribution] | None = None) -> Alert:
    return Alert(
        rule_id="AN-ZSCORE",
        rule_name="Z-score anomaly",
        rule_description="z",
        ruleset="argus-anomaly",
        mitre=None,
        score=80,
        events=[event()],
        detection_type=DetectionType.ANOMALY,
        timestamp=T0,
        id="a-1",
        source_ip="203.0.113.66",
        explanation=explanation if explanation is not None else [],
    )


# --- FeatureContribution -------------------------------------------------------------
def test_numbers_are_stored_as_floats() -> None:
    item = contribution(value=42, weight=1)
    assert item.value == 42.0 and isinstance(item.value, float)
    assert isinstance(item.weight, float)


def test_ratio_and_summary_with_a_positive_baseline() -> None:
    item = contribution()
    assert item.ratio == pytest.approx(35.0)
    assert item.summary == "failed_count 42 vs baseline 1.2 (35.0x normal)"


@pytest.mark.parametrize("baseline", [0, -1.0])
def test_summary_uses_the_z_score_when_the_baseline_is_not_positive(baseline: float) -> None:
    item = contribution(feature="sensitive_path_hits", value=12, baseline=baseline, deviation=12)
    assert item.ratio is None
    assert item.summary.endswith("(z = 12.0)")


def test_summary_of_fractional_values() -> None:
    item = contribution(feature="ratio_4xx", value=0.3333333, baseline=0.05, deviation=2.8)
    assert item.summary == "ratio_4xx 0.3333 vs baseline 0.05 (6.7x normal)"


@pytest.mark.parametrize(
    ("changes", "field_name"),
    [
        ({"feature": ""}, "feature"),
        ({"feature": 3}, "feature"),
        ({"value": "42"}, "value"),
        ({"value": True}, "value"),
        ({"baseline": math.nan}, "baseline"),
        ({"deviation": math.inf}, "deviation"),
        ({"weight": -0.1}, "weight"),
        ({"weight": "high"}, "weight"),
    ],
)
def test_invalid_contributions_are_refused(changes: dict[str, Any], field_name: str) -> None:
    with pytest.raises(SchemaError) as info:
        contribution(**changes)
    assert info.value.field_name == field_name


def test_to_dict_with_ratio_and_weight() -> None:
    data = contribution(weight=0.5).to_dict()
    assert data == {
        "feature": "failed_count",
        "value": 42.0,
        "baseline": 1.2,
        "deviation": 40.8,
        "ratio": pytest.approx(35.0),
        "weight": 0.5,
        "summary": "failed_count 42 vs baseline 1.2 (35.0x normal)",
    }


def test_to_dict_leaves_out_missing_ratio_and_weight() -> None:
    data = contribution(baseline=0).to_dict()
    assert "ratio" not in data and "weight" not in data


def test_from_dict_round_trip() -> None:
    item = contribution(weight=0.25)
    assert FeatureContribution.from_dict(item.to_dict()) == item


@pytest.mark.parametrize(
    "data", ["text", {"feature": "x", "value": 1, "baseline": 0}, {"value": 1}]
)
def test_from_dict_refuses_bad_items(data: Any) -> None:
    with pytest.raises(SchemaError):
        FeatureContribution.from_dict(data)


# --- Alert.explanation ---------------------------------------------------------------
def test_alert_explanation_defaults_to_empty() -> None:
    alert = Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH Brute Force",
        rule_description="",
        ruleset="auth",
        mitre=BRUTE_FORCE,
        score=70,
        events=[event()],
    )
    assert alert.explanation == []
    assert "explanation" not in alert.to_ecs()["argus"]


@pytest.mark.parametrize("bad", [("x",), ["x"], [{"feature": "failed_count"}]])
def test_alert_refuses_a_bad_explanation(bad: Any) -> None:
    with pytest.raises(SchemaError, match="explanation"):
        anomaly(bad)


def test_alert_writes_the_explanation_to_ecs_and_json() -> None:
    alert = anomaly([contribution(), contribution(feature="distinct_users", value=8, baseline=1)])
    written = alert.to_ecs()["argus"]["explanation"]
    assert [item["feature"] for item in written] == ["failed_count", "distinct_users"]
    assert json.loads(alert.to_json())["argus"]["explanation"] == written


def test_explanation_does_not_change_the_dedup_key() -> None:
    assert anomaly([contribution()]).dedup_key == anomaly().dedup_key


# --- explanation_from_ecs ------------------------------------------------------------
def test_explanation_from_ecs_round_trip() -> None:
    items = [contribution(), contribution(feature="distinct_users", value=8, baseline=1)]
    assert explanation_from_ecs(anomaly(items).to_ecs()) == items


def test_explanation_from_ecs_without_the_field_is_empty() -> None:
    assert explanation_from_ecs(anomaly().to_ecs()) == []
    assert explanation_from_ecs({}) == []


@pytest.mark.parametrize(
    "record",
    [
        {"argus": {"explanation": "failed_count"}},
        {"argus": {"explanation": [1]}},
    ],
)
def test_explanation_from_ecs_refuses_bad_fields(record: dict[str, Any]) -> None:
    with pytest.raises(SchemaError):
        explanation_from_ecs(record)


def test_explanation_from_ecs_needs_an_object() -> None:
    with pytest.raises(SchemaError, match="JSON object"):
        explanation_from_ecs([])  # type: ignore[arg-type]
