"""Unit tests for argus.analytics.iforest."""

from __future__ import annotations

import logging

import numpy as np
import pandas as pd
import pytest

from argus.analytics import iforest
from argus.analytics.features import AUTH_FEATURES

T0 = pd.Timestamp("2026-11-01T08:00Z")


def windows(rows: list[dict[str, float | None]], ip: str = "10.0.0.1") -> pd.DataFrame:
    """Build an auth feature table: one row per 5-minute window."""
    base = {"failed_count": 0, "success_count": 1, "distinct_users": 1, "failure_ratio": 0.0}
    return pd.DataFrame(
        [
            {"source_ip": ip, "window_start": T0 + pd.Timedelta(minutes=5 * i), **base, **row}
            for i, row in enumerate(rows)
        ]
    )


def normal_traffic(n: int = 200, seed: int = 7) -> pd.DataFrame:
    """Realistic quiet traffic: ~1 login per window, rare typos, 1-2 users.

    Random but seeded, so the test data is the same on every run.
    """
    rng = np.random.default_rng(seed)
    rows: list[dict[str, float | None]] = []
    for _ in range(n):
        failed = int(rng.poisson(0.2))
        success = int(rng.poisson(1.2))
        users = max(1, min(failed + success, 1 + int(rng.poisson(0.3))))
        total = failed + success
        rows.append(
            {
                "failed_count": failed,
                "success_count": success,
                "distinct_users": users,
                "failure_ratio": failed / total if total else 0.0,
            }
        )
    return windows(rows)


# One Hydra-style window: 150 failed logins on 8 usernames, no success
BRUTE_FORCE: dict[str, float | None] = {
    "failed_count": 150,
    "success_count": 0,
    "distinct_users": 8,
    "failure_ratio": 1.0,
}


# --- fit_model ---------------------------------------------------------------------
def test_fit_needs_minimum_windows(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert iforest.fit_model(normal_traffic(10), AUTH_FEATURES) is None
    assert "only 10 training windows" in caplog.text


def test_fit_without_usable_features_returns_none(caplog: pytest.LogCaptureFixture) -> None:
    empty = normal_traffic().assign(failed_count=None)
    with caplog.at_level(logging.WARNING):
        assert iforest.fit_model(empty, ["failed_count", "not_a_column"]) is None
    assert "'not_a_column' not in training data" in caplog.text
    assert "no usable features" in caplog.text


def test_fit_learns_model_and_threshold() -> None:
    m = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    assert m is not None
    assert m.n_windows == 200
    assert m.features == AUTH_FEATURES
    assert m.median["success_count"] == 1.0
    assert m.scale["failed_count"] == 1.0  # real std ~0.4, floored like Z-score
    assert 0.0 < m.threshold < 1.0


def test_constant_feature_is_kept_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    flat = normal_traffic().assign(distinct_users=1)
    with caplog.at_level(logging.WARNING):
        m = iforest.fit_model(flat, AUTH_FEATURES)
    assert m is not None
    assert "distinct_users" in m.features
    assert "'distinct_users' is constant" in caplog.text


# --- detect ------------------------------------------------------------------------
def test_brute_force_is_flagged_with_explanation() -> None:
    m = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    attack = windows([BRUTE_FORCE], ip="203.0.113.66")

    hits = iforest.detect(attack, m)

    assert len(hits) == 1
    assert hits.loc[0, "source_ip"] == "203.0.113.66"
    assert hits.loc[0, "top_feature"] == "failed_count"
    assert 50 <= hits["risk_score"].tolist()[0] <= 100
    assert hits.loc[0, "failed_count"] == 150  # evidence is kept


def test_normal_window_is_not_flagged() -> None:
    m = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    assert iforest.detect(windows([{"success_count": 2}]), m).empty


def test_attack_scores_higher_than_normal_and_sorted_first() -> None:
    m = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    assert m is not None
    mixed = windows([{"success_count": 2}, BRUTE_FORCE])
    scored = iforest.score_windows(mixed, m)
    normal_score, attack_score = scored["anomaly_score"].tolist()
    assert attack_score > normal_score

    hits = iforest.detect(mixed, m, threshold=0.0)  # threshold 0 -> everything flagged
    assert list(hits["failed_count"]) == [150, 0]  # worst first


def test_detect_without_model_returns_empty() -> None:
    out = iforest.detect(windows([BRUTE_FORCE]), None)
    assert out.empty
    assert {"anomaly_score", "top_feature", "risk_score"} <= set(out.columns)


def test_same_seed_gives_same_scores() -> None:
    a = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    b = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    assert a is not None
    assert b is not None
    test = windows([BRUTE_FORCE, {"success_count": 3}])
    np.testing.assert_array_equal(
        iforest.score_windows(test, a)["anomaly_score"],
        iforest.score_windows(test, b)["anomaly_score"],
    )
    assert a.threshold == b.threshold


def test_nan_and_text_values_do_not_crash(caplog: pytest.LogCaptureFixture) -> None:
    dirty = normal_traffic().astype({"success_count": object})
    dirty.loc[3, "failed_count"] = None
    dirty.loc[5, "success_count"] = "oops"
    m = iforest.fit_model(dirty, AUTH_FEATURES)
    assert m is not None

    test = windows([{**BRUTE_FORCE, "distinct_users": None}]).drop(columns="failure_ratio")
    with caplog.at_level(logging.WARNING):
        scored = iforest.score_windows(test, m)
    assert "'failure_ratio' missing" in caplog.text
    assert np.isfinite(scored["anomaly_score"].tolist()[0])  # NaN filled, no crash
    assert scored.loc[0, "top_feature"] == "failed_count"


def test_small_ratio_is_gated() -> None:
    m = iforest.fit_model(normal_traffic(), AUTH_FEATURES)
    typo = windows([{"failed_count": 1, "success_count": 0, "failure_ratio": 1.0}])
    assert iforest.detect(typo, m).empty  # 1 failure out of 1 is not an attack
    # Without the gate the 100% ratio would be 10 spreads away and become top_feature
    assert m is not None
    assert iforest.score_windows(typo, m).loc[0, "top_feature"] != "failure_ratio"


# --- risk score mapping ------------------------------------------------------------
@pytest.mark.parametrize(
    ("score", "expected"),
    [(0.70, 50), (0.76, 80), (0.80, 100), (0.99, 100), (0.50, 0), (0.66, 30)],
)
def test_score_to_risk(score: float, expected: int) -> None:
    assert iforest.score_to_risk(score, threshold=0.70) == expected
