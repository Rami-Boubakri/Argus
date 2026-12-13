"""Isolation Forest anomaly detection on per-IP, per-window features (AN-IFOREST).

The idea in one sentence:
    Anomalies are "few and different", so they are EASY TO ISOLATE: if you keep
    cutting the data at random places, a weird window ends up alone after only a
    few cuts, while a normal window hides in the crowd and needs many cuts.

How it works (no maths needed):
    1. Build 200 random "trees". Each tree takes a random sample of normal
       windows, picks a random feature (e.g. failed_count) and a random cut value
       between that feature's min and max, splits the windows in two, and repeats
       until every window is alone.
    2. To score a new window, drop it into every tree and count how many cuts it
       took to isolate it (its "path length"). Short path = easy to isolate = odd.
    3. Average over all trees and turn it into an anomaly score between 0 and 1:
       ~0.5 or below -> normal, close to 1 -> very anomalous.

Why we need it next to Z-score:
    Z-score looks at ONE feature at a time. Isolation Forest looks at all features
    TOGETHER, so it can catch odd COMBINATIONS (e.g. a bit more logins + a bit more
    users + a bit more failures, none of them high enough alone to reach z = 3).
    This is our first real machine-learning module (unsupervised: it never sees
    labels, only normal traffic).

Agreed rules (see plan):
    * train on a normal-only capture with at least 30 windows, else warn + skip
    * contamination = 0.005 -> we accept that ~0.5% of normal windows look odd (~1 in 200)
    * fixed random_state = 42 so results are reproducible (same input = same alerts)
    * bad input never crashes the pipeline (NaN / missing columns are handled)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from argus.analytics.explain import DEFAULT_TOP_N, EXPLANATION_COLUMN, explain_rows
from argus.analytics.features import KEY_COLUMNS
from argus.analytics.zscore import (
    DEFAULT_STD_FLOOR,
    MIN_RATIO_VOLUME,
    RATIO_VOLUME,
    STD_FLOOR,
)
from argus.models.schema import FeatureContribution

logger = logging.getLogger(__name__)

RULE_ID = "AN-IFOREST"  # agreed rule id for Isolation Forest alerts
DEFAULT_CONTAMINATION = 0.005  # agreed: expected share of odd-looking windows (0.5%)
MIN_TRAIN_WINDOWS = 30  # same minimum as the Z-score baseline
RANDOM_STATE = 42  # fixed seed -> same trees every run (reproducible)
N_ESTIMATORS = 200  # number of trees; more trees = more stable scores

# Risk score: a window exactly on the threshold gets 50 (like z = 3 in Z-score),
# and every +0.01 of anomaly score above the threshold adds 5 points.
# So +0.06 above the threshold -> 80 (high), +0.10 or more -> 100.
RISK_AT_THRESHOLD = 50
RISK_PER_SCORE_UNIT = 500.0


# ---------------------------------------------------------------------------
# MODEL: what the forest learned from normal traffic
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class IForestModel:
    """A trained Isolation Forest plus what we need to score and explain windows.

    We do NOT use a StandardScaler for the forest itself: each tree cuts one
    feature at a time at a random value between that feature's own min and max,
    so the units of a feature never matter (500 requests vs 0.5 ratio is fine).
    Scaling would change nothing and add one more thing to save and keep in sync.

    median/scale are only used to EXPLAIN alerts (which feature is furthest from
    normal) and to fill missing values. They work like a hand-made scaler.
    """

    model: IsolationForest  # the trained scikit-learn forest
    features: list[str]  # feature columns the forest was trained on (in order)
    median: dict[str, float]  # typical (middle) value of each feature in normal traffic
    scale: dict[str, float]  # normal spread of each feature (std, with the Z-score floor)
    threshold: float  # anomaly_score >= threshold -> anomaly (learned, see fit_model)
    n_windows: int  # how many windows the model was trained on


# ---------------------------------------------------------------------------
# PREPARING THE DATA
# ---------------------------------------------------------------------------
def _clean_matrix(
    windows: pd.DataFrame,
    features: list[str],
    fill: dict[str, float],
) -> pd.DataFrame:
    """Turn the feature columns into a clean, all-numbers table the forest can read.

    * text / broken values -> NaN -> replaced by the normal median (`fill`)
    * a missing column      -> filled with the normal median (warning)
    * ratio volume gate     -> a ratio on fewer than 5 events is set to 0, exactly
      like Z-score does (1 failed login out of 1 is not "100% failure")
    """
    clean = pd.DataFrame(index=windows.index)
    for col in features:
        if col not in windows.columns:
            logger.warning("Isolation Forest: column %r missing, using its normal value", col)
            clean[col] = fill[col]
            continue
        values = pd.to_numeric(windows[col], errors="coerce")
        clean[col] = values.fillna(fill[col]).astype(float)

    for ratio, volume_cols in RATIO_VOLUME.items():
        if ratio in clean.columns and all(v in windows.columns for v in volume_cols):
            volume = windows[list(volume_cols)].apply(pd.to_numeric, errors="coerce")
            too_small = volume.fillna(0).sum(axis=1) < MIN_RATIO_VOLUME
            clean.loc[too_small, ratio] = 0.0  # too few events to trust the ratio
    return clean


# ---------------------------------------------------------------------------
# TRAINING: learn what "normal" looks like
# ---------------------------------------------------------------------------
def fit_model(
    normal: pd.DataFrame,
    feature_cols: list[str],
    contamination: float = DEFAULT_CONTAMINATION,
    min_windows: int = MIN_TRAIN_WINDOWS,
    n_estimators: int = N_ESTIMATORS,
    random_state: int = RANDOM_STATE,
) -> IForestModel | None:
    """Train an Isolation Forest on NORMAL-only windows (unsupervised, no labels).

    Returns None (with a warning) when there is not enough data or no usable
    feature, so the caller can skip Isolation Forest instead of crashing.
    """
    if len(normal) < min_windows:
        logger.warning(
            "Isolation Forest skipped: only %d training windows (need %d)", len(normal), min_windows
        )
        return None

    # 1. Keep only features that have at least one real number in normal traffic
    features: list[str] = []
    fill: dict[str, float] = {}  # value used to replace NaN (the normal median)
    for col in feature_cols:
        if col not in normal.columns:
            logger.warning("Isolation Forest: feature %r not in training data, ignoring it", col)
            continue
        values = pd.to_numeric(normal[col], errors="coerce").dropna()
        if values.empty:
            logger.warning("Isolation Forest: feature %r has no values, ignoring it", col)
            continue
        features.append(col)
        fill[col] = float(values.median())

    if not features:
        logger.warning("Isolation Forest skipped: no usable features in training data")
        return None

    # 2. Clean the table (NaN -> median, ratio gate) and learn median/spread on it
    matrix = _clean_matrix(normal, features, fill)
    median: dict[str, float] = {}
    scale: dict[str, float] = {}
    for col in features:
        sd = float(matrix[col].std())  # sample standard deviation
        if not np.isfinite(sd) or sd == 0:
            # A feature that never changes (e.g. sensitive_path_hits is always 0)
            # can't be cut by the trees, so the forest learns nothing from it.
            # We keep it for explanations; Z-score covers it with its std floor.
            logger.warning("Isolation Forest: feature %r is constant in training data", col)
            sd = 0.0
        median[col] = float(matrix[col].median())
        # Same floor as Z-score so "1 extra event" never looks like a big deviation
        scale[col] = max(sd, STD_FLOOR.get(col, DEFAULT_STD_FLOOR))

    # 3. Train the forest
    forest = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,  # sets the threshold so ~0.5% of normal is "odd"
        random_state=random_state,  # reproducible trees
    )
    forest.fit(matrix.to_numpy())

    # 4. The threshold. scikit-learn's score_samples() gives "-anomaly score", and
    # offset_ is the cut it learned from `contamination`: the score that exactly
    # 1% of the normal training windows are above. We flip both signs so that,
    # everywhere in Argus, HIGHER score = MORE anomalous.
    threshold = -float(forest.offset_)
    return IForestModel(
        model=forest,
        features=features,
        median=median,
        scale=scale,
        threshold=threshold,
        n_windows=len(normal),
    )


# ---------------------------------------------------------------------------
# SCORING: how odd is each window?
# ---------------------------------------------------------------------------
def score_windows(windows: pd.DataFrame, model: IForestModel) -> pd.DataFrame:
    """Add anomaly_score (0-1, higher = more anomalous) and top_feature.

    The forest says HOW odd a window is but not WHY. To explain it, we measure
    how far each feature is from its normal median, in units of its normal
    spread: |value - median| / scale. The feature with the biggest distance
    is the top_feature ("failed_count was 190 spreads away from normal").
    Unlike Z-score this is two-sided: the forest can also flag "too low"
    combinations (e.g. a 1-character URL), so we use the absolute distance.
    """
    out = windows.copy()  # never modify the caller's table
    matrix = _clean_matrix(out, model.features, model.median)

    # score_samples() returns NEGATIVE scores (lower = odder), so flip the sign
    raw = np.asarray(model.model.score_samples(matrix.to_numpy()), dtype=float)
    out["anomaly_score"] = -raw

    median = pd.Series(model.median)[model.features]
    scale = pd.Series(model.scale)[model.features]
    distance = (matrix - median).abs() / scale  # pandas lines columns up by name
    out["top_feature"] = distance.idxmax(axis=1).astype(str)
    return out


def score_to_risk(score: float, threshold: float) -> int:
    """Map an anomaly score to the 0-100 risk score.

    On the threshold -> 50 (medium), +0.06 above -> 80 (high), +0.10 or more -> 100.
    Below the threshold the risk drops under 50 (those windows are not alerted).
    """
    risk = RISK_AT_THRESHOLD + (score - threshold) * RISK_PER_SCORE_UNIT
    return int(min(100, max(0, round(risk))))


def explain(
    windows: pd.DataFrame, model: IForestModel, top_n: int = DEFAULT_TOP_N
) -> list[tuple[FeatureContribution, ...]]:
    """The top features of each window, by distance from normal (ARG-72).

    The same measure as top_feature in score_windows(): (value - median) / scale on the
    cleaned matrix the forest scored, ranked by its absolute value (two-sided). The
    baseline value is the normal median, so the first feature of a row is its top_feature.
    """
    matrix = _clean_matrix(windows, model.features, model.median)
    median = pd.Series(model.median)[model.features]
    scale = pd.Series(model.scale)[model.features]
    deviations = (matrix - median) / scale
    return explain_rows(matrix, model.median, deviations, top_n=top_n, two_sided=True)


def detect(
    windows: pd.DataFrame,
    model: IForestModel | None,
    threshold: float | None = None,
    top_n: int = DEFAULT_TOP_N,
) -> pd.DataFrame:
    """Return only the anomalous windows, most anomalous first, with a risk score.

    threshold=None uses the threshold learned from `contamination` during
    training. Pass a number (e.g. 0.75) to make the detector stricter or looser.

    Output columns: source_ip, window_start, anomaly_score, top_feature,
    risk_score, plus every feature value (so the report can show the evidence) and,
    when there is at least one hit, the explanation column (see explain()).
    Same shape as zscore.detect(), so `argus analyze` can call both the same way.
    """
    columns = [*KEY_COLUMNS, "anomaly_score", "top_feature", "risk_score"]
    if model is None or windows.empty:
        return pd.DataFrame(columns=columns)

    cut = model.threshold if threshold is None else threshold
    scored = score_windows(windows, model)
    hits = scored[scored["anomaly_score"] >= cut].copy()
    hits["risk_score"] = hits["anomaly_score"].map(lambda s: score_to_risk(s, cut))
    extra = [c for c in model.features if c in hits.columns]
    if hits.empty:
        return hits[columns + extra].reset_index(drop=True)
    hits[EXPLANATION_COLUMN] = explain(hits, model, top_n)
    return (
        hits[[*columns, *extra, EXPLANATION_COLUMN]]
        .sort_values("anomaly_score", ascending=False)
        .reset_index(drop=True)
    )
