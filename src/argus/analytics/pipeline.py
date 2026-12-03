"""The ``argus analyze`` pipeline: anomaly detection, merge, dedup and GeoIP (ARG-43, ARG-46).

``argus detect`` writes the parsed events and the rule alerts. This module is the
second, independent step (FR-CLI-07). It only reads files and only writes one file:

    events.jsonl  (+ optional normal-only baseline events)
        -> per-IP, per-window features (auth and web separately)
        -> Z-score and Isolation Forest, TRAINED on baseline windows,
           APPLIED to the windows of events.jsonl (FR-ANA-05)
        -> Random Forest, TRAINED by ``argus train``, LOADED from ``model_dir`` only
           after its SHA-256 and feature list are verified, APPLIED to the same windows
        -> anomaly alerts (AN-ZSCORE, AN-IFOREST, AN-RF)
    alerts.jsonl  (rule alerts, re-attached to their events)
        -> rule alerts + anomaly alerts                        (FR-ANA-15)
        -> deduplication ([detection] dedup_minutes)            (FR-DED-04)
        -> GeoIP enrichment ([geoip] country_db / asn_db)       (FR-GEO-04)
        -> alerts.enriched.jsonl

Where the models learn "normal" (FR-ANA-05, open item OI-4):
    * ``baseline`` given: both models are fitted on the windows of the normal-only
      baseline capture (``lab/baseline/``) and score the mixed windows of the events
      file. The training data then holds no attack window at all.
    * ``baseline`` omitted: the events file is its own baseline. This keeps the
      frozen ``--events --alerts -o`` contract working, but attack windows may end up
      in the training data, so a warning is logged and ``AnalysisReport.baseline_is_events``
      is True. Use a baseline for real runs and for the evaluation.

Every parameter comes from ``ArgusConfig`` (FR-ANA-13, FR-CLI-06): the window size
(``[detection] window_minutes``), the dedup window (``dedup_minutes``), the Z-score
threshold and minimum windows (``[analytics.zscore]``), the Isolation Forest
contamination, minimum windows, number of trees and seed (``[analytics.iforest]``),
the anomaly MITRE map (``[analytics.mitre]``) and the GeoIP database paths.

The Random Forest (ARG-46, FR-ANA-20..22) is not trained here: ``argus train`` writes
``rf_auth.joblib`` / ``rf_web.joblib`` and their metadata into ``model_dir``.
``[analytics.random_forest]`` (ARG-42, OI-12) gives ``model_dir`` and the probability
threshold; the keyword arguments of ``analyze()`` / ``run_analysis()`` override them
(``None`` = use the configuration). A missing, modified or incompatible model only skips
that source's classifier with a warning (FR-ANA-19); the output file is still written.

Output format: one ``Alert.to_ecs()`` object per line, plus
``argus.duplicate_count`` (FR-DED-03), the number of alerts merged into that one.
The file can be read back with ``argus.export.jsonl.load_alerts()`` and the same
events.jsonl, because the extra key is ignored by the loader.

Bad input never stops the run (NFR-REL-01): corrupt JSONL lines are logged and
skipped, too little baseline data skips that model with a warning (FR-ANA-12), and a
missing GeoIP database only disables enrichment.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

import pandas as pd

from argus.analytics import iforest, random_forest, zscore
from argus.analytics.alert_builder import build_anomaly_alerts
from argus.analytics.dedup import DedupResult, dedup_alerts
from argus.analytics.features import (
    AUTH_FEATURES,
    WEB_FEATURES,
    auth_features,
    events_to_frame,
    web_features,
)
from argus.analytics.geoip import GeoIPEnricher, enrich_results
from argus.config import ArgusConfig
from argus.export.jsonl import read_alerts, read_events, write_jsonl
from argus.models.schema import Alert, Event

logger = logging.getLogger(__name__)

__all__ = [
    "SOURCES",
    "AnalysisReport",
    "DataSource",
    "ModelRun",
    "analyze",
    "build_windows",
    "classify_random_forest",
    "dedup_window",
    "deduplicate",
    "detect_anomalies",
    "enriched_record",
    "events_frame",
    "merge_alerts",
    "run_analysis",
    "window_length",
    "write_enriched",
]


# ---------------------------------------------------------------------------
# DATA SOURCES: auth and web are modelled separately (FR-ANA-02)
# ---------------------------------------------------------------------------
@dataclass(slots=True, frozen=True)
class DataSource:
    """One log source: its event dataset, its feature columns and its feature builder."""

    name: str
    dataset: str
    features: tuple[str, ...]
    build: Callable[[pd.DataFrame, str], pd.DataFrame]


SOURCES: tuple[DataSource, ...] = (
    DataSource("auth", "system.auth", tuple(AUTH_FEATURES), auth_features),
    DataSource("web", "apache.access", tuple(WEB_FEATURES), web_features),
)


@dataclass(slots=True, frozen=True)
class ModelRun:
    """What one model did on one data source (for the CLI summary and the tests)."""

    rule_id: str  # AN-ZSCORE, AN-IFOREST or AN-RF
    source: str  # auth or web
    training_windows: int  # baseline windows (AN-RF: training windows of the metadata)
    scored_windows: int  # windows of the events file that were scored
    trained: bool  # False = skipped (too few windows, no usable feature or no valid model)
    alerts: int  # anomaly alerts built from the flagged windows


@dataclass(slots=True, frozen=True)
class AnalysisReport:
    """Everything one analysis produced. ``results`` is what goes into the output file."""

    events: int
    baseline_events: int
    baseline_is_events: bool  # True = no separate baseline was given
    rule_alerts: int
    anomaly_alerts: int
    model_runs: tuple[ModelRun, ...]
    results: tuple[DedupResult, ...] = field(default=())

    def alerts_by_rule(self) -> dict[str, int]:
        """Number of anomaly alerts per model rule id (before deduplication)."""
        counts: dict[str, int] = {}
        for run in self.model_runs:
            counts[run.rule_id] = counts.get(run.rule_id, 0) + run.alerts
        return counts


# ---------------------------------------------------------------------------
# CONFIGURATION HELPERS
# ---------------------------------------------------------------------------
def window_length(config: ArgusConfig) -> str:
    """The feature window as a pandas frequency, from ``[detection] window_minutes``."""
    return f"{config.detection.window_minutes}min"


def dedup_window(config: ArgusConfig) -> timedelta:
    """The deduplication window, from ``[detection] dedup_minutes``."""
    return timedelta(minutes=config.detection.dedup_minutes)


# ---------------------------------------------------------------------------
# FEATURES
# ---------------------------------------------------------------------------
def _feature_record(event: Event) -> dict[str, Any]:
    """``Event.to_ecs()`` with ``@timestamp`` always written with microseconds.

    ``to_ecs()`` drops a zero fraction ("...:00Z" next to "...:00.200000Z"), and
    ``events_to_frame()`` parses all timestamps with one inferred format, so a mix of
    both spellings would be rejected. One fixed spelling avoids that.
    """
    record = event.to_ecs()
    record["@timestamp"] = event.timestamp.astimezone(UTC).isoformat(timespec="microseconds")
    return record


def events_frame(events: Iterable[Event]) -> pd.DataFrame:
    """The flat feature-extraction table of ``features.py`` built from Event objects."""
    return events_to_frame([_feature_record(event) for event in events])


def build_windows(events: Iterable[Event], window: str) -> dict[str, pd.DataFrame]:
    """One feature table per data source: ``{"auth": ..., "web": ...}``."""
    frame = events_frame(events)
    return {source.name: source.build(frame, window) for source in SOURCES}


# ---------------------------------------------------------------------------
# ANOMALY DETECTION: fit on baseline windows, score the events' windows
# ---------------------------------------------------------------------------
def _zscore_hits(
    baseline: pd.DataFrame, target: pd.DataFrame, features: list[str], config: ArgusConfig
) -> tuple[pd.DataFrame, bool]:
    settings = config.analytics.zscore
    model = zscore.fit_baseline(baseline, features, min_windows=settings.min_baseline_windows)
    return zscore.detect(target, model, threshold=settings.threshold), model is not None


def _iforest_hits(
    baseline: pd.DataFrame, target: pd.DataFrame, features: list[str], config: ArgusConfig
) -> tuple[pd.DataFrame, bool]:
    settings = config.analytics.iforest
    model = iforest.fit_model(
        baseline,
        features,
        contamination=settings.contamination,
        min_windows=settings.min_train_windows,
        n_estimators=settings.n_estimators,
        random_state=settings.random_state,
    )
    return iforest.detect(target, model), model is not None


_DETECTORS: tuple[
    tuple[
        str,
        Callable[[pd.DataFrame, pd.DataFrame, list[str], ArgusConfig], tuple[pd.DataFrame, bool]],
    ],
    ...,
] = (
    (zscore.RULE_ID, _zscore_hits),
    (iforest.RULE_ID, _iforest_hits),
)


def detect_anomalies(
    baseline_events: Sequence[Event],
    events: Sequence[Event],
    config: ArgusConfig,
) -> tuple[list[Alert], list[ModelRun]]:
    """Train both unsupervised models on ``baseline_events`` and apply them to ``events``.

    Only the baseline windows are ever passed to ``fit_baseline()`` / ``fit_model()``;
    the windows of ``events`` are only scored (FR-ANA-05). A model with too few
    baseline windows is skipped with a warning and yields no alert (FR-ANA-12).
    Returns the anomaly alerts (Z-score first, then Isolation Forest, auth before
    web) and one ``ModelRun`` per model and data source. The supervised Random Forest
    is a separate step, ``classify_random_forest``, because it is never trained here.
    """
    window = window_length(config)
    baseline_windows = build_windows(baseline_events, window)
    target_windows = build_windows(events, window)

    alerts: list[Alert] = []
    runs: list[ModelRun] = []
    for rule_id, detector in _DETECTORS:
        for source in SOURCES:
            train = baseline_windows[source.name]
            target = target_windows[source.name]
            hits, trained = detector(train, target, list(source.features), config)
            built = build_anomaly_alerts(
                hits,
                events,
                rule_id,
                window=window,
                dataset=source.dataset,
                mitre=config.analytics.mitre,
            )
            alerts.extend(built)
            runs.append(
                ModelRun(
                    rule_id=rule_id,
                    source=source.name,
                    training_windows=len(train),
                    scored_windows=len(target),
                    trained=trained,
                    alerts=len(built),
                )
            )
    return alerts, runs


# ---------------------------------------------------------------------------
# RANDOM FOREST: load the verified model, classify the events' windows (ARG-46)
# ---------------------------------------------------------------------------
def _training_windows(model: random_forest.RandomForestModel) -> int:
    """Number of training windows recorded in the model metadata (0 when absent)."""
    count = model.split.get("train_windows")
    return count if type(count) is int else 0


def _check_window(model: random_forest.RandomForestModel, config: ArgusConfig) -> None:
    """Warn when the model was trained on another window length than analyze uses.

    The feature counts of a 10-minute window are not comparable with those of a
    5-minute window, so the probabilities of such a model are unreliable. This is a
    warning, not a rejection: FR-ANA-20 only rejects a changed feature list.
    """
    trained = model.split.get("window_seconds")
    current = config.detection.window_minutes * 60
    if trained != current:
        logger.warning(
            "Random Forest (%s) was trained on %s-second windows, analyze uses %d-second "
            "windows ([detection] window_minutes): its probabilities may be unreliable",
            model.source,
            trained,
            current,
        )


def classify_random_forest(
    events: Sequence[Event],
    config: ArgusConfig,
    *,
    model_dir: str | Path | None = None,
    threshold: float | None = None,
) -> tuple[list[Alert], list[ModelRun]]:
    """Classify the windows of ``events`` with the Random Forest of each source (FR-ANA-21/22).

    For each source the model is opened with ``random_forest.load_model(model_dir, source,
    features)``, which unpickles nothing before the feature list and the SHA-256 match
    (NFR-SEC-12). No valid model -> that source is skipped with a warning and its
    ``ModelRun.trained`` is False (FR-ANA-19). Windows with an attack probability
    >= ``threshold`` become AN-RF alerts through ``build_anomaly_alerts``
    (detection_type = anomaly, OI-11), with the same window length, dataset filter and
    MITRE map as the other anomaly alerts. A bad threshold raises ``ValueError`` before
    any file is read. ``model_dir`` / ``threshold`` default to ``[analytics.random_forest]``
    ``model_dir`` / ``threshold`` (ARG-42); a value passed here overrides the configuration.
    Returns the AN-RF alerts (auth before web) and one ``ModelRun`` per source.
    """
    forest = config.analytics.random_forest
    model_dir = forest.model_dir if model_dir is None else model_dir
    threshold = forest.threshold if threshold is None else threshold
    random_forest.check_threshold(threshold)
    window = window_length(config)
    windows = build_windows(events, window)
    alerts: list[Alert] = []
    runs: list[ModelRun] = []
    for source in SOURCES:
        target = windows[source.name]
        model = random_forest.load_model(model_dir, source.name, source.features)
        if model is not None:
            _check_window(model, config)
        hits = random_forest.detect(target, model, threshold)
        built = build_anomaly_alerts(
            hits,
            events,
            random_forest.RULE_ID,
            window=window,
            dataset=source.dataset,
            mitre=config.analytics.mitre,
        )
        alerts.extend(built)
        runs.append(
            ModelRun(
                rule_id=random_forest.RULE_ID,
                source=source.name,
                training_windows=0 if model is None else _training_windows(model),
                scored_windows=len(target),
                trained=model is not None,
                alerts=len(built),
            )
        )
    return alerts, runs


# ---------------------------------------------------------------------------
# MERGE, DEDUP, OUTPUT
# ---------------------------------------------------------------------------
def merge_alerts(rule_alerts: Iterable[Alert], anomaly_alerts: Iterable[Alert]) -> list[Alert]:
    """Append the anomaly alerts to the rule alerts (FR-ANA-15).

    An alert id that appears twice (for example an enriched file fed back in as
    ``--alerts``) is kept once, the first time it is seen.
    """
    merged: list[Alert] = []
    seen: set[str] = set()
    for alert in [*rule_alerts, *anomaly_alerts]:
        if alert.id in seen:
            logger.warning("Skipping alert %s: the same alert id appears twice", alert.id)
            continue
        seen.add(alert.id)
        merged.append(alert)
    return merged


def deduplicate(alerts: Iterable[Alert], config: ArgusConfig) -> list[DedupResult]:
    """Rule and anomaly alerts through one deduplication, with the configured window."""
    return dedup_alerts(alerts, dedup_window(config))


def enriched_record(result: DedupResult) -> dict[str, Any]:
    """One output line: ``Alert.to_ecs()`` plus ``argus.duplicate_count`` (FR-DED-03)."""
    record = result.alert.to_ecs()
    record["argus"]["duplicate_count"] = result.duplicate_count
    return record


def write_enriched(path: str | Path, results: Iterable[DedupResult]) -> int:
    """Write alerts.enriched.jsonl atomically. Returns the number of lines written."""
    return write_jsonl(path, (enriched_record(result) for result in results))


# ---------------------------------------------------------------------------
# THE WHOLE PIPELINE
# ---------------------------------------------------------------------------
def analyze(
    events: Sequence[Event],
    rule_alerts: Sequence[Alert],
    config: ArgusConfig,
    enricher: GeoIPEnricher,
    *,
    baseline_events: Sequence[Event] | None = None,
    model_dir: str | Path | None = None,
    rf_threshold: float | None = None,
) -> AnalysisReport:
    """Run the pipeline in memory: anomalies, AN-RF, merge, dedup, then GeoIP (in that order).

    ``baseline_events=None`` uses ``events`` as the baseline (see the module docstring).
    ``model_dir`` / ``rf_threshold`` are where the Random Forest models are loaded from and
    the attack probability that flags a window (FR-ANA-21); ``None`` reads
    ``[analytics.random_forest]`` ``model_dir`` / ``threshold`` of ``config`` (ARG-42).
    """
    forest = config.analytics.random_forest
    model_dir = forest.model_dir if model_dir is None else model_dir
    rf_threshold = forest.threshold if rf_threshold is None else rf_threshold
    random_forest.check_threshold(rf_threshold)  # a bad threshold fails before any work
    baseline_is_events = baseline_events is None
    if baseline_events is None:
        logger.warning(
            "No baseline events given: the anomaly models are trained on the analysed "
            "events themselves, which may contain attacks (FR-ANA-05 needs a baseline)"
        )
        baseline_events = events

    anomaly_alerts, runs = detect_anomalies(baseline_events, events, config)
    rf_alerts, rf_runs = classify_random_forest(
        events, config, model_dir=model_dir, threshold=rf_threshold
    )
    anomaly_alerts += rf_alerts
    runs += rf_runs
    merged = merge_alerts(rule_alerts, anomaly_alerts)
    results = enrich_results(deduplicate(merged, config), enricher)
    return AnalysisReport(
        events=len(events),
        baseline_events=len(baseline_events),
        baseline_is_events=baseline_is_events,
        rule_alerts=len(rule_alerts),
        anomaly_alerts=len(anomaly_alerts),
        model_runs=tuple(runs),
        results=tuple(results),
    )


def run_analysis(
    events_path: Path,
    alerts_path: Path,
    output_path: Path,
    config: ArgusConfig,
    *,
    baseline_path: Path | None = None,
    enricher: GeoIPEnricher | None = None,
    model_dir: str | Path | None = None,
    rf_threshold: float | None = None,
) -> AnalysisReport:
    """Read the named files, run ``analyze()`` and write ``output_path``.

    ``model_dir`` / ``rf_threshold`` default to ``[analytics.random_forest]`` (ARG-42).
    ``enricher=None`` opens the GeoIP databases named in ``config.geoip`` (and closes
    them afterwards). Raises ``OSError`` when an input file cannot be read.
    """
    events = read_events(events_path, strict=False)
    rule_alerts = read_alerts(alerts_path, {event.id: event for event in events}, strict=False)
    baseline = None if baseline_path is None else read_events(baseline_path, strict=False)

    if enricher is None:
        with GeoIPEnricher.from_config(config.geoip) as opened:
            report = analyze(
                events,
                rule_alerts,
                config,
                opened,
                baseline_events=baseline,
                model_dir=model_dir,
                rf_threshold=rf_threshold,
            )
    else:
        report = analyze(
            events,
            rule_alerts,
            config,
            enricher,
            baseline_events=baseline,
            model_dir=model_dir,
            rf_threshold=rf_threshold,
        )

    write_enriched(output_path, report.results)
    return report
