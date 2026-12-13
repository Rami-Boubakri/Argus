"""Turn anomalous windows into ``Alert`` objects (the anomaly alert builder).

The three detectors (Z-score, Isolation Forest and Random Forest) all
return the same kind of table: one row per anomalous (source IP, time window)
with a risk score, the top feature and every feature value. This module is the
one place that converts those rows into the shared ``Alert`` schema, so that
anomaly alerts can be deduplicated, enriched with GeoIP and reported exactly
like rule alerts.

    detect() rows + the parsed events  ->  build_anomaly_alerts()  ->  list[Alert]

What one alert contains:
    * detection_type = anomaly, rule_id = AN-ZSCORE / AN-IFOREST / AN-RF
    * score = risk_score from the detector (severity is derived by Alert itself)
    * events = the events of that IP inside that window (the evidence)
    * rule_description = which model raised it, the score, the top feature and
      every feature value, so a human can read the finding without the model
    * id = deterministic (same window -> same id), timestamp = last event time
    * explanation = the top features of the window from the detector's explanation
      column (ARG-72), kept through deduplication and written as argus.explanation

A flagged window with no matching event cannot become an Alert (an Alert needs
at least one event), so it is skipped with a warning. Bad rows never stop the
pipeline (agreed rule).

The Random Forest classifier (ARG-46) is registered here like the two others: its
score column is the attack probability and its alerts keep detection_type = anomaly
(open item OI-11). Adding another model needs no change in this file's logic: call
``register_model(AnomalyModel(...))``.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import uuid
from bisect import bisect_left
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pandas as pd

from argus.analytics.explain import EXPLANATION_COLUMN
from argus.analytics.features import AUTH_FEATURES, DEFAULT_WINDOW, KEY_COLUMNS, WEB_FEATURES
from argus.analytics.iforest import RULE_ID as IFOREST_RULE_ID
from argus.analytics.random_forest import PROBABILITY_COLUMN as RF_SCORE_COLUMN
from argus.analytics.random_forest import RULE_ID as RF_RULE_ID
from argus.analytics.zscore import RULE_ID as ZSCORE_RULE_ID
from argus.models.schema import Alert, DetectionType, Event, FeatureContribution, MitreTechnique

logger = logging.getLogger(__name__)

RULESET = "argus-anomaly"  # ruleset name shared by all anomaly alerts

# Fixed namespace: the same window always gets the same alert id, on every machine.
_ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "argus.anomaly-alerts")

# Which events belong to a feature table (see features.py): auth features are
# counted on system.auth events only, web features on apache.access events only.
_DATASET_BY_FEATURES = (
    ("system.auth", AUTH_FEATURES),
    ("apache.access", WEB_FEATURES),
)


# ---------------------------------------------------------------------------
# MODEL REGISTRY: what differs between the detectors
# ---------------------------------------------------------------------------
@dataclass(slots=True, frozen=True)
class AnomalyModel:
    """Describes one detector for the builder: its alert identity and score column."""

    rule_id: str  # AN-ZSCORE, AN-IFOREST, AN-RF
    rule_name: str  # short human name shown in the report
    score_column: str  # raw model score in detect(): z_max, anomaly_score, ...
    score_label: str  # how the raw score is named in the description

    def __post_init__(self) -> None:
        for name in ("rule_id", "rule_name", "score_column", "score_label"):
            if not getattr(self, name).strip():
                raise ValueError(f"AnomalyModel.{name} must not be blank")


_MODELS: dict[str, AnomalyModel] = {}


def register_model(model: AnomalyModel) -> None:
    """Make a detector known to the builder. A rule_id can only be registered once."""
    if model.rule_id in _MODELS:
        raise ValueError(f"model {model.rule_id!r} is already registered")
    _MODELS[model.rule_id] = model


register_model(AnomalyModel(ZSCORE_RULE_ID, "Z-score anomaly", "z_max", "z_max"))
register_model(
    AnomalyModel(IFOREST_RULE_ID, "Isolation Forest anomaly", "anomaly_score", "anomaly_score")
)
register_model(
    AnomalyModel(RF_RULE_ID, "Random Forest classification", RF_SCORE_COLUMN, "attack probability")
)


# ---------------------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------------------
def infer_dataset(columns: Iterable[str]) -> str | None:
    """Guess the events' dataset from the feature columns of a detect() table.

    Returns "system.auth" for auth features, "apache.access" for web features and
    None when the columns match neither (or both), so no dataset filter is applied.
    """
    names = set(columns)
    found = [ds for ds, feats in _DATASET_BY_FEATURES if names & set(feats)]
    return found[0] if len(found) == 1 else None


def alert_id(rule_id: str, source_ip: str, window_start: datetime, dataset: str | None) -> str:
    """Deterministic alert id (UUID v5) for one model, IP, window and dataset."""
    key = f"{rule_id}|{source_ip}|{window_start.isoformat()}|{dataset or ''}"
    return str(uuid.uuid5(_ID_NAMESPACE, key))


def _format_value(value: Any) -> str:
    """Compact number for the description: 150, 0.5, 8.4 (no 150.0 or 0.30000000000000004)."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)  # a non-numeric feature is shown as it is
    if number.is_integer():
        return str(int(number))
    return f"{number:.4g}"


def _utc(value: Any) -> datetime:
    """A window start as an aware UTC datetime (naive values are taken as UTC)."""
    stamp = pd.Timestamp(value)
    stamp = stamp.tz_localize("UTC") if stamp.tzinfo is None else stamp.tz_convert("UTC")
    result: datetime = stamp.to_pydatetime()
    return result


def _describe(
    model: AnomalyModel,
    row: pd.Series[Any],
    start: datetime,
    end: datetime,
    dataset: str | None,
    features: list[str],
) -> str:
    """One readable sentence: model, window, score, top feature, then the evidence values."""
    where = f" ({dataset})" if dataset else ""
    text = (
        f"{model.rule_name} for {row['source_ip']}{where} between "
        f"{start.isoformat()} and {end.isoformat()}: {model.score_label} = "
        f"{_format_value(row[model.score_column])}, top feature = {row['top_feature']}, "
        f"risk score = {_format_value(row['risk_score'])}."
    )
    values = [f"{f}={_format_value(row[f])}" for f in features if pd.notna(row[f])]
    return f"{text} Features: {', '.join(values)}." if values else text


def _mitre_for(
    mitre: MitreTechnique | Mapping[str, MitreTechnique] | None, top_feature: str
) -> MitreTechnique | None:
    """A fixed mapping, or one looked up by top_feature (None when it is not listed)."""
    if isinstance(mitre, Mapping):
        return mitre.get(top_feature)
    return mitre


def _index_events(events: Iterable[Event], dataset: str | None) -> dict[str, list[Event]]:
    """Group events by source IP, oldest first, so a window is found with a binary search."""
    by_ip: dict[str, list[Event]] = {}
    for event in events:
        if event.source_ip is None or (dataset and event.dataset != dataset):
            continue
        by_ip.setdefault(event.source_ip, []).append(event)
    for items in by_ip.values():
        items.sort(key=lambda e: e.timestamp)
    return by_ip


def _window_events(items: list[Event], start: datetime, end: datetime) -> list[Event]:
    """Events with start <= timestamp < end (windows are left-closed, like the features)."""
    lo = bisect_left(items, start, key=lambda e: e.timestamp)
    hi = bisect_left(items, end, key=lambda e: e.timestamp)
    return items[lo:hi]


def explanation_of(row: pd.Series[Any]) -> list[FeatureContribution]:
    """The explanation a detector stored in a detect() row (ARG-72).

    Empty when the table has no explanation column (an older or hand-made table) or the
    cell holds anything other than a list or tuple of FeatureContribution.
    """
    value = row.get(EXPLANATION_COLUMN)
    if not isinstance(value, list | tuple):
        return []
    if not all(isinstance(item, FeatureContribution) for item in value):
        logger.warning("Ignoring a malformed explanation: %r", value)
        return []
    return list(value)


def _single(values: Iterable[str | None]) -> str | None:
    """The one value all events agree on, or None. A guess would split the dedup key."""
    unique = {v for v in values if v}
    return next(iter(unique)) if len(unique) == 1 else None


# ---------------------------------------------------------------------------
# THE BUILDER
# ---------------------------------------------------------------------------
def build_anomaly_alerts(
    hits: pd.DataFrame,
    events: Iterable[Event],
    rule_id: str,
    *,
    window: str | pd.Timedelta = DEFAULT_WINDOW,
    dataset: str | None = None,
    mitre: MitreTechnique | Mapping[str, MitreTechnique] | None = None,
) -> list[Alert]:
    """Build one anomaly Alert for every flagged window in a detect() table.

    hits     the DataFrame returned by zscore.detect(), iforest.detect() or
             random_forest.detect() (or any table with source_ip, window_start,
             top_feature, risk_score and the model's score column, plus feature
             columns as evidence).
    events   the parsed events of the same run; the ones of the flagged IP inside
             the flagged window are attached to the alert as evidence.
    rule_id  AN-ZSCORE, AN-IFOREST or AN-RF (or a model added with register_model()).
    window   window length used by the features (default 5 minutes).
    dataset  only attach events of this dataset. None = guess it from the feature
             columns (auth features -> system.auth, web features -> apache.access).
    mitre    optional MITRE ATT&CK mapping: one MitreTechnique for every alert, or
             a dict {top_feature: MitreTechnique}. None leaves anomalies unmapped.

    Returns the alerts in the same order as the rows (the detectors sort most
    anomalous first). Empty input gives an empty list. Rows that cannot become an
    alert (bad IP or score, no matching event) are skipped with a warning.

    Raises ValueError for an unknown rule_id or a table missing required columns:
    those are programming errors, not bad data.
    """
    model = _MODELS.get(rule_id)
    if model is None:
        raise ValueError(f"unknown anomaly model {rule_id!r}; known: {sorted(_MODELS)}")
    required = [*KEY_COLUMNS, "top_feature", "risk_score", model.score_column]
    if hits.empty:
        return []
    missing = [c for c in required if c not in hits.columns]
    if missing:
        raise ValueError(f"detect() table is missing columns {missing}")

    length = pd.Timedelta(window)
    if length <= pd.Timedelta(0):
        raise ValueError(f"window must be positive, got {window!r}")

    non_features = {*required, "z_max", "anomaly_score", EXPLANATION_COLUMN}
    features = [c for c in hits.columns if c not in non_features]
    dataset = dataset or infer_dataset(features)
    by_ip = _index_events(events, dataset)

    alerts: list[Alert] = []
    seen: set[str] = set()
    for _, row in hits.iterrows():
        alert = _build_one(model, row, by_ip, length, dataset, features, mitre)
        if alert is not None and alert.id not in seen:  # the same window twice = one alert
            seen.add(alert.id)
            alerts.append(alert)
    return alerts


def _build_one(
    model: AnomalyModel,
    row: pd.Series[Any],
    by_ip: dict[str, list[Event]],
    length: pd.Timedelta,
    dataset: str | None,
    features: list[str],
    mitre: MitreTechnique | Mapping[str, MitreTechnique] | None,
) -> Alert | None:
    """Convert one flagged window, or return None (with a warning) when it cannot be done."""
    try:
        source_ip = str(ipaddress.ip_address(str(row["source_ip"]).strip()))
        start = _utc(row["window_start"])
        risk = float(row["risk_score"])
    except (ValueError, TypeError):
        logger.warning(
            "%s: skipping a row with an invalid IP, window or score: %s",
            model.rule_id,
            row.to_dict(),
        )
        return None
    if not math.isfinite(risk):
        logger.warning(
            "%s: skipping %s %s, the risk score is not a number",
            model.rule_id,
            source_ip,
            start.isoformat(),
        )
        return None

    end = start + length.to_pytimedelta()
    matched = _window_events(by_ip.get(source_ip, []), start, end)
    if not matched:
        logger.warning(
            "%s: skipping %s %s, no event found in the window",
            model.rule_id,
            source_ip,
            start.isoformat(),
        )
        return None

    return Alert(
        rule_id=model.rule_id,
        rule_name=model.rule_name,
        rule_description=_describe(model, row, start, end, dataset, features),
        ruleset=RULESET,
        mitre=_mitre_for(mitre, str(row["top_feature"])),
        score=int(min(100, max(0, round(risk)))),
        events=matched,
        detection_type=DetectionType.ANOMALY,
        timestamp=max(e.timestamp for e in matched),
        id=alert_id(model.rule_id, source_ip, start, dataset),
        source_ip=source_ip,
        host_hostname=_single(e.host_hostname for e in matched),
        explanation=explanation_of(row),
    )
