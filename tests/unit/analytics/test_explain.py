"""Unit tests for the anomaly explanations of the three detectors (ARG-72)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from argus.analytics import iforest, random_forest, zscore
from argus.analytics.alert_builder import build_anomaly_alerts, explanation_of
from argus.analytics.dedup import dedup_alerts
from argus.analytics.explain import (
    DEFAULT_TOP_N,
    EXPLANATION_COLUMN,
    check_top_n,
    explain_rows,
    explanation_text,
    top_contributions,
)
from argus.analytics.features import AUTH_FEATURES
from argus.analytics.pipeline import enriched_record
from argus.models.schema import Event, FeatureContribution, explanation_from_ecs

T0 = pd.Timestamp("2026-11-01T08:00Z")
ATTACKER = "203.0.113.66"


# --- helpers -----------------------------------------------------------------------
def normal_windows(count: int = 40) -> pd.DataFrame:
    """Quiet auth windows: a few successes, at most two failures, one user."""
    rows = [
        {
            "source_ip": f"192.0.2.{i % 5 + 1}",
            "window_start": T0 + pd.Timedelta(minutes=5 * i),
            "failed_count": i % 3,
            "success_count": 2 + i % 2,
            "distinct_users": 1,
            "failure_ratio": (i % 3) / (i % 3 + 2 + i % 2),
        }
        for i in range(count)
    ]
    return pd.DataFrame(rows)


def attack_window(**changes: Any) -> pd.DataFrame:
    row: dict[str, Any] = {
        "source_ip": ATTACKER,
        "window_start": T0 + pd.Timedelta(hours=10),
        "failed_count": 150,
        "success_count": 0,
        "distinct_users": 8,
        "failure_ratio": 1.0,
    }
    row.update(changes)
    return pd.DataFrame([row])


def events_for(start: pd.Timestamp, count: int = 3) -> list[Event]:
    return [
        Event(
            timestamp=(start + pd.Timedelta(seconds=10 * i)).to_pydatetime(),
            dataset="system.auth",
            action="ssh_login",
            original=f"line {i}",
            source_ip=ATTACKER,
        )
        for i in range(count)
    ]


def rf_model() -> random_forest.RandomForestModel:
    normal = normal_windows(40)
    attacks = pd.concat(
        [attack_window(failed_count=100 + 10 * i, distinct_users=5 + i) for i in range(10)],
        ignore_index=True,
    )
    table = pd.concat([normal, attacks], ignore_index=True)
    labels = np.array([0] * len(normal) + [1] * len(attacks))
    classifier = RandomForestClassifier(n_estimators=20, random_state=42, n_jobs=1)
    classifier.fit(random_forest.feature_matrix(table, AUTH_FEATURES), labels)
    return random_forest.RandomForestModel(
        source="auth",
        classifier=classifier,
        features=tuple(AUTH_FEATURES),
        settings=random_forest.RandomForestSettings(),
        split={},
        trained_at=datetime(2026, 11, 1, tzinfo=UTC),
        versions={},
    )


# --- explain.py ----------------------------------------------------------------------
def test_defaults() -> None:
    assert DEFAULT_TOP_N == 3
    assert EXPLANATION_COLUMN == "explanation"


@pytest.mark.parametrize("bad", [0, -1, True, 2.0, "3"])
def test_check_top_n_refuses_bad_values(bad: Any) -> None:
    with pytest.raises(ValueError, match="top_n"):
        check_top_n(bad)


def test_check_top_n_returns_the_value() -> None:
    assert check_top_n(5) == 5


def test_top_contributions_ranks_by_absolute_deviation() -> None:
    result = top_contributions(
        {"a": 10, "b": 0, "c": 5, "d": 1},
        {"a": 1, "b": 4, "c": 1, "d": 1},
        {"a": 9.0, "b": -12.0, "c": 4.0, "d": 0.0},
    )
    assert [item.feature for item in result] == ["b", "a", "c"]
    assert result[0].deviation == -12.0 and result[0].weight is None


def test_top_contributions_one_sided_keeps_only_values_above_normal() -> None:
    result = top_contributions(
        {"a": 10, "b": 0}, {"a": 1, "b": 4}, {"a": 9.0, "b": -12.0}, two_sided=False
    )
    assert [item.feature for item in result] == ["a"]


def test_top_contributions_respects_top_n_and_ties_keep_the_feature_order() -> None:
    result = top_contributions(
        {"a": 2, "b": 2, "c": 2}, {"a": 1, "b": 1, "c": 1}, {"a": 1.0, "b": 1.0, "c": 1.0}, top_n=2
    )
    assert [item.feature for item in result] == ["a", "b"]


def test_top_contributions_weights_change_the_ranking() -> None:
    result = top_contributions(
        {"a": 10, "b": 5, "c": 3},
        {"a": 0, "b": 0, "c": 0},
        {"a": 10.0, "b": 5.0, "c": 3.0},
        weights={"a": 0.1, "b": 0.9, "c": 0.0},
    )
    assert [(item.feature, item.weight) for item in result] == [("b", 0.9), ("a", 0.1)]


def test_top_contributions_skips_missing_and_broken_numbers() -> None:
    result = top_contributions(
        {"a": "text", "b": float("nan"), "c": 3, "d": True, "e": 4, "g": 2},
        {"a": 0, "b": 0, "c": 0, "d": 0, "e": 0, "g": 0},
        {"a": 1.0, "b": 1.0, "c": None, "d": 2.0, "e": 9.0, "f": 5.0, "g": 3.0},
        weights={"d": 1.0, "e": -1.0},
    )
    assert [(item.feature, item.value) for item in result] == [("d", 1.0)]


def test_explain_rows_one_tuple_per_row() -> None:
    values = pd.DataFrame({"a": [5, 1], "b": [1, 9]})
    deviations = pd.DataFrame({"a": [4.0, 0.0], "b": [0.0, 8.0]})
    result = explain_rows(values, {"a": 1.0, "b": 1.0}, deviations)
    assert [[item.feature for item in row] for row in result] == [["a"], ["b"]]


def test_explain_rows_checks_the_shapes_and_top_n() -> None:
    with pytest.raises(ValueError, match="same number of rows"):
        explain_rows(pd.DataFrame({"a": [1]}), {"a": 0.0}, pd.DataFrame({"a": [1.0, 2.0]}))
    with pytest.raises(ValueError, match="top_n"):
        explain_rows(pd.DataFrame({"a": [1]}), {"a": 0.0}, pd.DataFrame({"a": [1.0]}), top_n=0)


def test_explanation_text_joins_the_summaries() -> None:
    items = [
        FeatureContribution("failed_count", 42, 1.2, 40.8),
        FeatureContribution("distinct_users", 8, 0, 7.0),
    ]
    assert explanation_text(items) == (
        "failed_count 42 vs baseline 1.2 (35.0x normal); distinct_users 8 vs baseline 0 (z = 7.0)"
    )
    assert explanation_text([]) == ""


# --- Z-score -------------------------------------------------------------------------
def test_zscore_detect_adds_the_explanation() -> None:
    baseline = zscore.fit_baseline(normal_windows(), AUTH_FEATURES)
    assert baseline is not None
    hits = zscore.detect(attack_window(), baseline)

    assert list(hits.columns)[-1] == EXPLANATION_COLUMN
    explanation = hits.loc[0, EXPLANATION_COLUMN]
    assert len(explanation) == 3
    assert explanation[0].feature == hits.loc[0, "top_feature"]
    first = explanation[0]
    assert first.baseline == pytest.approx(baseline.mean[first.feature])
    expected_z = (first.value - baseline.mean[first.feature]) / baseline.std[first.feature]
    assert first.deviation == pytest.approx(expected_z)
    assert first.deviation == pytest.approx(hits.loc[0, "z_max"])
    assert all(item.deviation > 0 for item in explanation)


def test_zscore_explain_honours_top_n_and_the_ratio_gate() -> None:
    baseline = zscore.fit_baseline(normal_windows(), AUTH_FEATURES)
    assert baseline is not None
    # 3 attempts only: the failure ratio of 1.0 is gated to z = 0 and is never listed
    small = attack_window(failed_count=3, success_count=0, distinct_users=6)
    scored = zscore.score_windows(small, baseline)
    [explanation] = zscore.explain(scored, baseline, top_n=5)
    assert "failure_ratio" not in [item.feature for item in explanation]
    hits = zscore.detect(attack_window(), baseline, top_n=1)
    assert len(hits.loc[0, EXPLANATION_COLUMN]) == 1


def test_zscore_detect_without_hits_has_no_explanation_column() -> None:
    baseline = zscore.fit_baseline(normal_windows(), AUTH_FEATURES)
    hits = zscore.detect(normal_windows(3), baseline)
    assert hits.empty and EXPLANATION_COLUMN not in hits.columns


# --- Isolation Forest ----------------------------------------------------------------
def test_iforest_detect_adds_the_explanation() -> None:
    model = iforest.fit_model(normal_windows(), AUTH_FEATURES, n_estimators=50)
    assert model is not None
    hits = iforest.detect(attack_window(), model, threshold=0.0)

    explanation = hits.loc[0, EXPLANATION_COLUMN]
    assert 1 <= len(explanation) <= 3
    first = explanation[0]
    assert first.feature == hits.loc[0, "top_feature"]
    assert first.baseline == pytest.approx(model.median[first.feature])
    expected = (first.value - model.median[first.feature]) / model.scale[first.feature]
    assert first.deviation == pytest.approx(expected)
    strengths = [abs(item.deviation) for item in explanation]
    assert strengths == sorted(strengths, reverse=True)


def test_iforest_explain_is_two_sided() -> None:
    model = iforest.fit_model(normal_windows(), AUTH_FEATURES, n_estimators=50)
    assert model is not None
    low = attack_window(failed_count=0, success_count=40, distinct_users=1, failure_ratio=0.0)
    [explanation] = iforest.explain(low, model, top_n=1)
    assert explanation[0].feature == "success_count"
    assert explanation[0].deviation > 0
    [negative] = iforest.explain(attack_window(success_count=0, failed_count=0), model, top_n=4)
    assert any(item.deviation < 0 for item in negative)


def test_iforest_detect_without_hits_has_no_explanation_column() -> None:
    model = iforest.fit_model(normal_windows(), AUTH_FEATURES, n_estimators=50)
    hits = iforest.detect(normal_windows(2), model, threshold=1.0)
    assert hits.empty and EXPLANATION_COLUMN not in hits.columns


# --- Random Forest -------------------------------------------------------------------
def test_reference_profile_floors_the_spread() -> None:
    matrix = pd.DataFrame({"failed_count": [1.0, 1.0], "failure_ratio": [0.5, 0.5]})
    mean, spread = random_forest.reference_profile(matrix)
    assert mean == {"failed_count": 1.0, "failure_ratio": 0.5}
    assert spread == {"failed_count": 1.0, "failure_ratio": 0.1}


def test_reference_profile_of_one_or_no_row() -> None:
    mean, spread = random_forest.reference_profile(pd.DataFrame({"other": [7.0]}))
    assert mean == {"other": 7.0} and spread == {"other": 1.0}
    mean, spread = random_forest.reference_profile(pd.DataFrame({"x": pd.Series([], dtype=float)}))
    assert mean == {"x": 0.0} and spread == {"x": 1.0}


def test_reference_profile_uses_the_real_spread_when_larger() -> None:
    _, spread = random_forest.reference_profile(pd.DataFrame({"failed_count": [0.0, 10.0]}))
    assert spread["failed_count"] == pytest.approx(np.std([0.0, 10.0], ddof=1))


def test_rf_detect_adds_a_weighted_explanation() -> None:
    model = rf_model()
    windows = pd.concat([normal_windows(20), attack_window()], ignore_index=True)
    hits = random_forest.detect(windows, model)

    assert len(hits) == 1
    explanation = hits.loc[0, EXPLANATION_COLUMN]
    assert 1 <= len(explanation) <= 3
    importances = dict(zip(AUTH_FEATURES, model.classifier.feature_importances_, strict=True))
    for item in explanation:
        assert item.weight == pytest.approx(importances[item.feature])
    strengths = [abs(item.deviation) * (item.weight or 0.0) for item in explanation]
    assert strengths == sorted(strengths, reverse=True)
    reference = random_forest.feature_matrix(normal_windows(20), AUTH_FEATURES)
    column = AUTH_FEATURES.index(explanation[0].feature)
    assert explanation[0].baseline == pytest.approx(reference[:, column].mean())


def test_rf_explain_uses_every_window_when_all_are_flagged() -> None:
    model = rf_model()
    windows = pd.concat([attack_window(), attack_window(failed_count=90)], ignore_index=True)
    explanations = random_forest.explain(model, windows, [True, True])
    assert len(explanations) == 2
    first = explanations[0][0]
    column = windows[first.feature].astype(float)
    assert first.baseline == pytest.approx(column.mean())


def test_rf_explain_checks_the_mask() -> None:
    with pytest.raises(ValueError, match="one boolean per window"):
        random_forest.explain(rf_model(), attack_window(), [True, False])


def test_rf_detect_without_hits_keeps_the_old_columns() -> None:
    hits = random_forest.detect(normal_windows(5), rf_model(), threshold=1.0)
    assert hits.empty and EXPLANATION_COLUMN not in hits.columns


# --- alert builder, dedup and output -------------------------------------------------
def test_explanation_of_reads_the_cell() -> None:
    item = FeatureContribution("failed_count", 42, 1.2, 40.8)
    assert explanation_of(pd.Series({EXPLANATION_COLUMN: (item,)})) == [item]
    assert explanation_of(pd.Series({EXPLANATION_COLUMN: [item]})) == [item]
    assert explanation_of(pd.Series({"other": 1})) == []
    assert explanation_of(pd.Series({EXPLANATION_COLUMN: float("nan")})) == []


def test_explanation_of_ignores_malformed_cells(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert explanation_of(pd.Series({EXPLANATION_COLUMN: ("text",)})) == []
    assert "malformed explanation" in caplog.text


def test_alerts_carry_the_explanation_through_dedup_and_output() -> None:
    baseline = zscore.fit_baseline(normal_windows(), AUTH_FEATURES)
    window = attack_window()
    start = pd.Timestamp(window.loc[0, "window_start"])
    hits = zscore.detect(window, baseline)
    [alert] = build_anomaly_alerts(hits, events_for(start), zscore.RULE_ID)

    assert alert.explanation == list(hits.loc[0, EXPLANATION_COLUMN])
    assert "explanation" not in alert.rule_description  # not mistaken for a feature column

    repeat_hits = zscore.detect(
        attack_window(window_start=start + pd.Timedelta(minutes=5)), baseline
    )
    [repeat] = build_anomaly_alerts(
        repeat_hits, events_for(start + pd.Timedelta(minutes=5)), zscore.RULE_ID
    )
    [result] = dedup_alerts([alert, repeat], timedelta(minutes=15))
    assert result.duplicate_count == 1
    assert result.alert.explanation == alert.explanation

    record = enriched_record(result)
    assert explanation_from_ecs(record) == alert.explanation
    assert record["argus"]["explanation"][0]["summary"] == alert.explanation[0].summary


def test_hand_made_tables_without_explanation_still_build_alerts() -> None:
    window = attack_window()
    start = pd.Timestamp(window.loc[0, "window_start"])
    hits = window.assign(z_max=8.0, top_feature="failed_count", risk_score=90)
    [alert] = build_anomaly_alerts(hits, events_for(start), zscore.RULE_ID)
    assert alert.explanation == []
