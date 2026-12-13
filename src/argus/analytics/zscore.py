"""Z-score anomaly detection on per-IP, per-window features.

The idea in one sentence:
    Learn what "normal" looks like (the average and spread of each feature),
    then flag any window that sits too many standard deviations above it.

    z = (value - mean) / std

    z = 0   -> perfectly average
    z = 1   -> a bit busier than usual (very common)
    z >= 3  -> rarer than ~0.1% of normal windows -> anomaly (agreed threshold)

We only care about values ABOVE normal: an IP doing *less* than usual is not
an attack, so negative z-scores are ignored.

Agreed rules (see plan):
    * train on a normal-only capture with at least 30 windows
    * threshold z >= 3; risk score 50 at z = 3, 80 at z = 5, capped at 100
    * not enough data -> log a warning and skip, never crash
    * std = 0 -> log a warning and use a minimum std (floor) instead of dividing by 0
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd

from argus.analytics.explain import DEFAULT_TOP_N, EXPLANATION_COLUMN, explain_rows
from argus.analytics.features import KEY_COLUMNS
from argus.models.schema import FeatureContribution

logger = logging.getLogger(__name__)

RULE_ID = "AN-ZSCORE"  # agreed rule id for Z-score alerts
DEFAULT_THRESHOLD = 3.0  # z >= 3 = anomaly
MIN_BASELINE_WINDOWS = 30  # below this the mean/std are not trustworthy

# Minimum std per feature ("std floor").
# Problem: normal traffic is mostly zeros (no 404s, no failed logins), so the
# real std is tiny (~0.2) and ONE typo or ONE broken link would give z > 3.
# Flooring the std means "one extra event is never an anomaly by itself".
# Count features: floor 1.0 event. Ratios (0-1): floor 0.1. Lengths: 5 chars.
STD_FLOOR = {
    "failed_count": 1.0,
    "success_count": 1.0,
    "distinct_users": 1.0,
    "request_count": 1.0,
    "distinct_urls": 1.0,
    "count_404": 1.0,
    "distinct_user_agents": 1.0,
    "sensitive_path_hits": 1.0,
    "failure_ratio": 0.1,
    "ratio_4xx": 0.1,
    "mean_url_length": 5.0,
}
DEFAULT_STD_FLOOR = 1.0

# Ratios are meaningless on tiny volumes: 1 failed login out of 1 = 100% failure.
# A ratio only counts when the window has at least MIN_RATIO_VOLUME events.
RATIO_VOLUME = {
    "failure_ratio": ("failed_count", "success_count"),  # volume = attempts
    "ratio_4xx": ("request_count",),  # volume = requests
}
MIN_RATIO_VOLUME = 5


# ---------------------------------------------------------------------------
# BASELINE: what "normal" looks like
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class ZScoreBaseline:
    """Mean and (floored) standard deviation of each feature, learned from normal traffic."""

    mean: dict[str, float]
    std: dict[str, float]
    n_windows: int  # how many windows the baseline was learned from

    @property
    def features(self) -> list[str]:
        return list(self.mean)


def fit_baseline(
    normal: pd.DataFrame,
    feature_cols: list[str],
    min_windows: int = MIN_BASELINE_WINDOWS,
) -> ZScoreBaseline | None:
    """Learn mean/std per feature from NORMAL-only windows.

    Returns None (with a warning) when the baseline would be meaningless,
    so the caller can skip Z-score detection instead of crashing.
    """
    if len(normal) < min_windows:
        logger.warning(
            "Z-score skipped: only %d baseline windows (need %d)", len(normal), min_windows
        )
        return None

    mean: dict[str, float] = {}
    std: dict[str, float] = {}
    for col in feature_cols:
        values = pd.to_numeric(normal[col], errors="coerce").dropna()
        if values.empty:
            logger.warning("Z-score: feature %r has no values in baseline, ignoring it", col)
            continue
        sd = float(values.std())  # sample standard deviation
        if not np.isfinite(sd):
            sd = 0.0
        if sd == 0:
            # Every normal window had the same value (e.g. never a sensitive path).
            # The floor below avoids dividing by zero, so we keep the feature.
            logger.warning("Z-score: feature %r has std = 0 in baseline, using floor", col)
        mean[col] = float(values.mean())
        std[col] = max(sd, STD_FLOOR.get(col, DEFAULT_STD_FLOOR))

    if not mean:
        logger.warning("Z-score skipped: no usable features in baseline")
        return None
    return ZScoreBaseline(mean=mean, std=std, n_windows=len(normal))


# ---------------------------------------------------------------------------
# SCORING: how far is each window from normal?
# ---------------------------------------------------------------------------
def score_windows(windows: pd.DataFrame, baseline: ZScoreBaseline) -> pd.DataFrame:
    """Add one z_<feature> column per feature, plus z_max and top_feature.

    z_max is the highest z of the row; top_feature says which feature caused
    it (great for explaining the alert: "failed_count was 60x normal").
    """
    out = windows.copy()
    z_cols = []
    for col in baseline.features:
        z_col = f"z_{col}"
        values = pd.to_numeric(out[col], errors="coerce").fillna(0.0)
        out[z_col] = (values - baseline.mean[col]) / baseline.std[col]
        if col in RATIO_VOLUME and all(v in out.columns for v in RATIO_VOLUME[col]):
            volume = out[list(RATIO_VOLUME[col])].sum(axis=1)
            out.loc[volume < MIN_RATIO_VOLUME, z_col] = 0.0  # too few events to judge
        z_cols.append(z_col)

    # Only "more than normal" matters, so clip negatives to 0
    z = out[z_cols].clip(lower=0.0)
    out["z_max"] = z.max(axis=1)
    out["top_feature"] = z.idxmax(axis=1).astype(str).str.removeprefix("z_")
    return out


def z_to_risk_score(z: float) -> int:
    """Map a z-score to the 0-100 risk score: z=3 -> 50, z=5 -> 80, capped at 100."""
    return int(min(100, max(0, round(50 + (z - 3.0) * 15))))


def explain(
    scored: pd.DataFrame, baseline: ZScoreBaseline, top_n: int = DEFAULT_TOP_N
) -> list[tuple[FeatureContribution, ...]]:
    """The top features of each row of a score_windows() table (ARG-72).

    Uses the same z_<feature> values as the detector (ratio volume gate included) and,
    like the detector, only the side above normal. The baseline value is the baseline mean.
    The first feature of a row is its top_feature.
    """
    features = [c for c in baseline.features if f"z_{c}" in scored.columns]
    values = pd.DataFrame(
        {c: pd.to_numeric(scored[c], errors="coerce").fillna(0.0) for c in features},
        index=scored.index,
    )
    deviations = pd.DataFrame({c: scored[f"z_{c}"] for c in features}, index=scored.index)
    return explain_rows(values, baseline.mean, deviations, top_n=top_n, two_sided=False)


def detect(
    windows: pd.DataFrame,
    baseline: ZScoreBaseline | None,
    threshold: float = DEFAULT_THRESHOLD,
    top_n: int = DEFAULT_TOP_N,
) -> pd.DataFrame:
    """Return only the anomalous windows, highest z first, with a risk score.

    Output columns: source_ip, window_start, z_max, top_feature, risk_score,
    plus every feature value (so the report can show the evidence) and, when there is
    at least one hit, the explanation column (the top_n features, see explain()).
    """
    columns = [*KEY_COLUMNS, "z_max", "top_feature", "risk_score"]
    if baseline is None or windows.empty:
        return pd.DataFrame(columns=columns)

    scored = score_windows(windows, baseline)
    hits = scored[scored["z_max"] >= threshold].copy()
    hits["risk_score"] = hits["z_max"].map(z_to_risk_score)
    if hits.empty:
        extra = [c for c in baseline.features if c in hits.columns]
        return hits[columns + extra].reset_index(drop=True)
    hits[EXPLANATION_COLUMN] = explain(hits, baseline, top_n)

    extra = [c for c in baseline.features if c in hits.columns]
    return (
        hits[[*columns, *extra, EXPLANATION_COLUMN]]
        .sort_values("z_max", ascending=False)
        .reset_index(drop=True)
    )
