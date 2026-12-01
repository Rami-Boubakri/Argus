"""Unit tests for argus.analytics.zscore."""

from __future__ import annotations

import logging

import pandas as pd
import pytest

from argus.analytics import zscore
from argus.analytics.features import AUTH_FEATURES

T0 = pd.Timestamp("2026-11-01T08:00Z")


def windows(rows: list[dict[str, float]], ip: str = "10.0.0.1") -> pd.DataFrame:
    """Build an auth feature table: one row per 5-minute window."""
    base = {"failed_count": 0, "success_count": 1, "distinct_users": 1, "failure_ratio": 0.0}
    return pd.DataFrame(
        [
            {"source_ip": ip, "window_start": T0 + pd.Timedelta(minutes=5 * i), **base, **row}
            for i, row in enumerate(rows)
        ]
    )


def normal_baseline(n: int = 40) -> pd.DataFrame:
    """Quiet normal traffic: 1-2 logins, a failed one now and then."""
    rows = [{"success_count": 1 + i % 2, "failed_count": 1 if i % 10 == 0 else 0} for i in range(n)]
    return windows(rows)


# --- fit_baseline ------------------------------------------------------------
def test_fit_needs_minimum_windows(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert zscore.fit_baseline(normal_baseline(10), AUTH_FEATURES) is None
    assert "only 10 baseline windows" in caplog.text


def test_fit_learns_mean_and_floors_std() -> None:
    b = zscore.fit_baseline(normal_baseline(), AUTH_FEATURES)
    assert b is not None
    assert b.n_windows == 40
    assert b.mean["success_count"] == pytest.approx(1.5)
    assert b.std["failed_count"] == 1.0  # real std ~0.3, floored to 1 event


def test_std_zero_uses_floor_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        b = zscore.fit_baseline(normal_baseline(), AUTH_FEATURES)
    assert b is not None
    assert b.std["distinct_users"] == 1.0  # always 1 user -> std 0 -> floor
    assert "'distinct_users' has std = 0" in caplog.text


# --- detect --------------------------------------------------------------------
def test_brute_force_is_flagged_with_explanation() -> None:
    b = zscore.fit_baseline(normal_baseline(), AUTH_FEATURES)
    attack = windows(
        [{"failed_count": 150, "success_count": 0, "distinct_users": 8, "failure_ratio": 1.0}],
        ip="203.0.113.66",
    )

    hits = zscore.detect(attack, b)

    assert len(hits) == 1
    assert hits.loc[0, "source_ip"] == "203.0.113.66"
    assert hits.loc[0, "top_feature"] == "failed_count"
    assert hits.loc[0, "risk_score"] == 100


def test_single_typo_is_not_an_anomaly() -> None:
    b = zscore.fit_baseline(normal_baseline(), AUTH_FEATURES)
    typo = windows([{"failed_count": 1, "success_count": 0, "failure_ratio": 1.0}])
    assert zscore.detect(typo, b).empty  # thanks to the std floor + ratio volume gate


def test_quieter_than_normal_is_ignored() -> None:
    b = zscore.fit_baseline(normal_baseline(), AUTH_FEATURES)
    quiet = windows([{"success_count": 0}])
    assert zscore.score_windows(quiet, b).loc[0, "z_max"] == 0.0


def test_detect_without_baseline_returns_empty() -> None:
    out = zscore.detect(windows([{"failed_count": 999}]), None)
    assert out.empty
    assert "risk_score" in out.columns


# --- risk score mapping ---------------------------------------------------------
@pytest.mark.parametrize(("z", "expected"), [(3.0, 50), (5.0, 80), (4.0, 65), (50.0, 100)])
def test_z_to_risk_score(z: float, expected: int) -> None:
    assert zscore.z_to_risk_score(z) == expected


def test_baseline_without_usable_values_is_skipped(caplog: pytest.LogCaptureFixture) -> None:
    empty = normal_baseline().assign(failed_count=None)
    with caplog.at_level(logging.WARNING):
        assert zscore.fit_baseline(empty, ["failed_count"]) is None
    assert "no usable features" in caplog.text
