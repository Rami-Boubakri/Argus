"""Score the four detectors on the held-out test period of the lab data (ARG-62).

The question this module answers: on labelled lab traffic the detectors did not learn from,
how many attack windows does each detector find (recall), and how many of its flags are real
attacks (precision)? The four detectors are the YAML rules, Z-score, Isolation Forest and the
Random Forest classifier, one row each (FR-EVAL-01, FR-EVAL-02).

The unit that is scored is one feature window: one source IP, one log source (auth or web),
one ``[detection] window_minutes`` slot, exactly the windows of ``features.py``.

    events.jsonl  -> windows per source (pipeline.build_windows)
    labels.csv    -> truth of every window: labeling.label_windows, the training labels
    rf_<source>.json (argus train) -> the held-out test period of that source (FR-EVAL-06)
    keep only the windows inside the test period, then for each detector:
        YAML rules        a window is flagged when a rule alert of that IP overlaps it
        Z-score           fitted on normal windows outside the test period, then detect()
        Isolation Forest  same training windows as Z-score, then detect()
        Random Forest     the verified model of load_model(), then detect()
    precision, recall, F1 = precision_recall_fscore_support(average="binary")

Agreed rules (spec FR-EVAL-01..06, AT-14):
    * a window or an alert is a true positive when its source IP equals a label's source_ip
      and its time span overlaps [start_utc, end_utc] (``matches_label``, FR-EVAL-04)
    * only windows of the test period recorded in the model metadata are scored, so the
      Random Forest never sees its own training windows and all four rows use the same data
    * a detector that cannot run (no model, too few training windows) is reported, never fatal
    * the output states the test period of every source

Exit codes of ``main``: 0 = evaluated, 1 = nothing to evaluate (no test period recorded or no
window in it), 2 = usage or file error.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_fscore_support

from argus.analytics import iforest, random_forest, zscore
from argus.analytics.labeling import (
    ATTACK,
    LABEL_COLUMN,
    NORMAL,
    clean_labels,
    is_attack,
    label_windows,
    load_labels,
)
from argus.analytics.pipeline import SOURCES, DataSource, build_windows, window_length
from argus.config import ArgusConfig, load_config
from argus.detection.rule_loader import load_rules
from argus.export.jsonl import read_alerts, read_events
from argus.models.schema import Alert, DetectionType, Event

__all__ = [
    "DEFAULT_LABELS",
    "DETECTORS",
    "IFOREST",
    "RANDOM_FOREST",
    "RULES",
    "ZSCORE",
    "DetectorScore",
    "EvaluationError",
    "EvaluationReport",
    "LabelHits",
    "HeldOutPeriod",
    "evaluate",
    "flag_rule_windows",
    "format_report",
    "main",
    "matches_label",
    "matching_labels",
    "read_test_period",
    "report_to_dict",
    "score_detector",
    "held_out_windows",
    "write_report",
]

RULES = "YAML rules"
ZSCORE = "Z-score"
IFOREST = "Isolation Forest"
RANDOM_FOREST = "Random Forest"
DETECTORS = (RULES, ZSCORE, IFOREST, RANDOM_FOREST)  # the order of the output rows

DEFAULT_LABELS = Path("lab/ground_truth/labels.csv")
DEFAULT_RULES = Path("rules")
_KEY = ["source_ip", "window_start"]
_CSV_COLUMNS = (
    "detector",
    "available",
    "precision",
    "recall",
    "f1",
    "tp",
    "fp",
    "fn",
    "tn",
    "support",
    "windows",
    "note",
)


class EvaluationError(Exception):
    """The evaluation cannot run: no test period is recorded or it holds no window."""


# ---------------------------------------------------------------------------
# MATCHING: the true-positive rule of FR-EVAL-04
# ---------------------------------------------------------------------------
def _utc(moment: datetime | pd.Timestamp | str) -> pd.Timestamp:
    """A timestamp in UTC; a time without zone is read as UTC (labels.csv is UTC)."""
    stamp = pd.Timestamp(moment)
    return stamp.tz_localize("UTC") if stamp.tzinfo is None else stamp.tz_convert("UTC")


def matching_labels(
    source_ip: str | None,
    start: datetime | pd.Timestamp,
    end: datetime | pd.Timestamp,
    labels: pd.DataFrame,
    *,
    end_exclusive: bool = False,
) -> list[int]:
    """The positions of the labels that a span from ``source_ip`` matches (FR-EVAL-04).

    A span matches a label when BOTH hold:
        * ``source_ip`` equals the label's ``source_ip``;
        * the span overlaps the label's ``[start_utc, end_utc]`` (both ends included):
          it starts no later than the attack ends and ends no earlier than it starts.

    An alert spans ``[first event, last event]``, both included. A feature window spans
    ``[window_start, window_start + window)``: its end is the start of the next window, so
    pass ``end_exclusive=True`` and a window that ends exactly when the attack starts does
    not match. This is the rule of ``labeling.is_attack``, so the training labels and the
    evaluation can never disagree. ``labels`` must come from ``load_labels`` /
    ``clean_labels``. An IP of ``None`` matches nothing; ``end`` before ``start`` is a
    ``ValueError``.
    """
    begin, finish = _utc(start), _utc(end)
    if finish < begin:
        raise ValueError(f"the span ends before it starts: {begin} > {finish}")
    if source_ip is None:
        return []
    hits: list[int] = []
    for position, (ip, label_start, label_end) in enumerate(
        zip(labels["source_ip"], labels["start_utc"], labels["end_utc"], strict=True)
    ):
        ends_after = finish > label_start if end_exclusive else finish >= label_start
        if ip == source_ip and begin <= label_end and ends_after:
            hits.append(position)
    return hits


def matches_label(
    source_ip: str | None,
    start: datetime | pd.Timestamp,
    end: datetime | pd.Timestamp,
    labels: pd.DataFrame,
    *,
    end_exclusive: bool = False,
) -> bool:
    """True when the span matches at least one label (see ``matching_labels``)."""
    return bool(matching_labels(source_ip, start, end, labels, end_exclusive=end_exclusive))


# ---------------------------------------------------------------------------
# TEST PERIOD: read from the Random Forest metadata (FR-EVAL-06)
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class HeldOutPeriod:
    """The held-out period of one log source: ``start`` included, ``end`` excluded (UTC).

    ``start`` and ``end`` are None when no usable metadata exists; ``origin`` then says why.
    ``model`` is the verified Random Forest of that source, or None.
    """

    source: str
    start: pd.Timestamp | None
    end: pd.Timestamp | None
    origin: str
    window_seconds: int | None = None
    model: random_forest.RandomForestModel | None = field(default=None, repr=False)

    @property
    def known(self) -> bool:
        return self.bounds() is not None

    def bounds(self) -> tuple[pd.Timestamp, pd.Timestamp] | None:
        """(start, end) when the period is known, else None."""
        if self.start is None or self.end is None:
            return None
        return self.start, self.end


def _period_from_split(split: Mapping[str, Any]) -> tuple[pd.Timestamp, pd.Timestamp] | None:
    period = split.get("test_period")
    if not isinstance(period, Mapping):
        return None
    try:
        start, end = _utc(str(period["start"])), _utc(str(period["end"]))
    except (KeyError, TypeError, ValueError):
        return None
    return (start, end) if start < end else None


def read_test_period(model_dir: str | Path, source: str) -> HeldOutPeriod:
    """The test period that ``argus train`` recorded in ``rf_<source>.json`` (FR-ANA-18).

    The model is opened with ``random_forest.load_model`` (SHA-256 and feature list checked).
    When the model is rejected but the metadata file is readable, the period still comes
    from the metadata and only the Random Forest row loses this source. No metadata, or a
    metadata file without a valid ``split.test_period``, gives a period that is not known.
    """
    paths = random_forest.model_paths(model_dir, source)
    model = random_forest.load_model(model_dir, source)
    if model is not None:
        split: Mapping[str, Any] = model.split
    else:
        try:
            split = random_forest.read_metadata(paths.metadata).get("split") or {}
        except ValueError:
            return HeldOutPeriod(source, None, None, f"no usable {paths.metadata.name}")
        if not isinstance(split, Mapping):
            split = {}
    period = _period_from_split(split)
    if period is None:
        return HeldOutPeriod(source, None, None, f"{paths.metadata.name} has no test period")
    seconds = split.get("window_seconds")
    return HeldOutPeriod(
        source=source,
        start=period[0],
        end=period[1],
        origin=paths.metadata.name,
        window_seconds=seconds if type(seconds) is int else None,
        model=model,
    )


def held_out_windows(windows: pd.DataFrame, period: HeldOutPeriod) -> pd.DataFrame:
    """The windows that start inside the test period (``start <= window_start < end``).

    Windows of the training period are never returned, so no detector is scored on them.
    An unknown period returns no window.
    """
    bounds = period.bounds()
    if bounds is None or windows.empty:
        return windows.iloc[0:0]
    starts = pd.to_datetime(windows["window_start"], utc=True)
    inside = (starts >= bounds[0]) & (starts < bounds[1])
    return windows[inside.to_numpy()]


# ---------------------------------------------------------------------------
# PREDICTIONS: which test windows each detector flags
# ---------------------------------------------------------------------------
def _keys(frame: pd.DataFrame) -> pd.MultiIndex:
    """(source_ip, window_start in UTC) of each row, to compare windows across tables."""
    return pd.MultiIndex.from_arrays(
        [frame["source_ip"].astype(object), pd.to_datetime(frame["window_start"], utc=True)]
    )


def _flagged(windows: pd.DataFrame, hits: pd.DataFrame) -> np.ndarray:
    """1 for each window that appears in a detector's output table, else 0."""
    if hits.empty:
        return np.zeros(len(windows), dtype=int)
    return np.asarray(_keys(windows).isin(_keys(hits)), dtype=int)


def flag_rule_windows(
    windows: pd.DataFrame,
    alerts: Iterable[Alert],
    dataset: str,
    window: str | pd.Timedelta,
) -> np.ndarray:
    """1 for each window that a rule alert from the same IP overlaps, else 0.

    Only the alert's events of ``dataset`` (``system.auth`` for the auth windows,
    ``apache.access`` for the web windows) count: their first and last timestamps are the
    span that must overlap ``[window_start, window_start + window)``. Anomaly alerts (for
    example from an ``alerts.enriched.jsonl``) and alerts without a source IP are ignored.
    """
    width = pd.Timedelta(window)
    flags = np.zeros(len(windows), dtype=bool)
    if windows.empty:
        return flags.astype(int)
    ips = windows["source_ip"].to_numpy()
    starts = pd.to_datetime(windows["window_start"], utc=True)
    for alert in alerts:
        if alert.detection_type is not DetectionType.RULE or alert.source_ip is None:
            continue
        times = [event.timestamp for event in alert.events if event.dataset == dataset]
        if not times:
            continue
        first, last = _utc(min(times)), _utc(max(times))
        flags |= (
            (ips == alert.source_ip)
            & (starts <= last).to_numpy()
            & (starts + width > first).to_numpy()
        )
    return flags.astype(int)


def _training_windows(
    labelled: pd.DataFrame,
    baseline: pd.DataFrame | None,
    bounds: tuple[pd.Timestamp, pd.Timestamp],
) -> pd.DataFrame:
    """The windows Z-score and Isolation Forest learn "normal" from, never test windows.

    With a baseline capture: its windows, minus any window that starts inside the test
    period ``bounds``. Without one: the windows of the events file that start before the
    test period and are labelled normal, i.e. the normal part of the Random Forest's
    training period.
    """
    if baseline is not None:
        starts = pd.to_datetime(baseline["window_start"], utc=True)
        outside = (starts < bounds[0]) | (starts >= bounds[1])
        return baseline[outside.to_numpy()]
    before = pd.to_datetime(labelled["window_start"], utc=True) < bounds[0]
    normal = labelled[LABEL_COLUMN] == NORMAL
    return labelled[(before & normal).to_numpy()]


def _model_flags(
    detector: str,
    train: pd.DataFrame,
    target: pd.DataFrame,
    source: DataSource,
    period: HeldOutPeriod,
    config: ArgusConfig,
) -> tuple[np.ndarray, bool]:
    """Run one model on the test windows of one source: (flags, whether the model ran)."""
    features = list(source.features)
    if detector == ZSCORE:
        settings = config.analytics.zscore
        baseline = zscore.fit_baseline(train, features, settings.min_baseline_windows)
        return _flagged(target, zscore.detect(target, baseline, settings.threshold)), (
            baseline is not None
        )
    if detector == IFOREST:
        forest = config.analytics.iforest
        model = iforest.fit_model(
            train,
            features,
            contamination=forest.contamination,
            min_windows=forest.min_train_windows,
            n_estimators=forest.n_estimators,
            random_state=forest.random_state,
        )
        return _flagged(target, iforest.detect(target, model)), model is not None
    threshold = config.analytics.random_forest.threshold
    hits = random_forest.detect(target, period.model, threshold)
    return _flagged(target, hits), period.model is not None


# ---------------------------------------------------------------------------
# SCORES
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class DetectorScore:
    """One row of the comparison table: the metrics of one detector on the test windows.

    ``available`` is False when the detector ran on no source at all; its metrics are then
    None. ``support`` is the number of attack windows, ``windows`` the number scored.
    """

    detector: str
    available: bool
    precision: float | None
    recall: float | None
    f1: float | None
    tp: int
    fp: int
    fn: int
    tn: int
    support: int
    windows: int
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in _CSV_COLUMNS}


def score_detector(
    detector: str,
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    *,
    available: bool = True,
    note: str = "",
) -> DetectorScore:
    """Precision, recall and F1 of one detector, with scikit-learn (FR-EVAL-01).

    ``precision_recall_fscore_support(average="binary", pos_label=1, zero_division=0)``:
    attack (1) is the positive class; a metric whose denominator is 0 (no flag at all, no
    attack window) is reported as 0.0. The confusion counts are given as well. Both arrays
    must have the same length (``ValueError`` otherwise).
    """
    truth = np.asarray(y_true, dtype=int)
    predicted = np.asarray(y_pred, dtype=int)
    if truth.shape != predicted.shape:
        raise ValueError(f"y_true has {truth.size} values, y_pred has {predicted.size}")
    counts = {
        "tp": int(((truth == ATTACK) & (predicted == ATTACK)).sum()),
        "fp": int(((truth == NORMAL) & (predicted == ATTACK)).sum()),
        "fn": int(((truth == ATTACK) & (predicted == NORMAL)).sum()),
        "tn": int(((truth == NORMAL) & (predicted == NORMAL)).sum()),
    }
    support = int((truth == ATTACK).sum())
    if not available:
        return DetectorScore(
            detector,
            False,
            None,
            None,
            None,
            **counts,
            support=support,
            windows=truth.size,
            note=note,
        )
    precision, recall, f1, _ = precision_recall_fscore_support(
        truth, predicted, average="binary", pos_label=ATTACK, zero_division=0
    )
    return DetectorScore(
        detector=detector,
        available=True,
        precision=float(precision),
        recall=float(recall),
        f1=float(f1),
        **counts,
        support=support,
        windows=int(truth.size),
        note=note,
    )


@dataclass(frozen=True, slots=True)
class LabelHits:
    """One labelled attack: how many of its test windows each detector flagged (FR-EVAL-05)."""

    source_ip: str
    start_utc: pd.Timestamp
    end_utc: pd.Timestamp
    attack_type: str
    tool: str
    test_windows: int
    flagged: dict[str, int]

    @property
    def found_by(self) -> tuple[str, ...]:
        """The detectors that flagged at least one window of this attack."""
        return tuple(name for name in DETECTORS if self.flagged.get(name, 0) > 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_ip": self.source_ip,
            "start_utc": _iso(self.start_utc),
            "end_utc": _iso(self.end_utc),
            "attack_type": self.attack_type,
            "tool": self.tool,
            "test_windows": self.test_windows,
            "flagged": dict(self.flagged),
        }


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    """Everything the evaluation produced: periods, one score per detector, label hits."""

    window: pd.Timedelta
    periods: tuple[HeldOutPeriod, ...]
    scores: tuple[DetectorScore, ...]
    labels: tuple[LabelHits, ...]
    baseline: str
    notes: tuple[str, ...] = ()
    rule_scores: tuple[DetectorScore, ...] = ()

    def score(self, detector: str) -> DetectorScore:
        """The row of one detector (``KeyError`` for an unknown name)."""
        for row in self.scores:
            if row.detector == detector:
                return row
        raise KeyError(detector)


def _iso(moment: pd.Timestamp) -> str:
    return str(_utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ"))


# ---------------------------------------------------------------------------
# THE EVALUATION
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class _Source:
    """Working data of one log source: its test windows, truth and detector flags."""

    period: HeldOutPeriod
    test: pd.DataFrame
    flags: dict[str, np.ndarray]
    ran: dict[str, bool]


def _evaluate_source(
    source: DataSource,
    windows: pd.DataFrame,
    baseline: pd.DataFrame | None,
    labels: pd.DataFrame,
    alerts: Sequence[Alert],
    period: HeldOutPeriod,
    bounds: tuple[pd.Timestamp, pd.Timestamp],
    config: ArgusConfig,
    window: str,
) -> _Source:
    labelled = label_windows(windows, labels, window)
    test = held_out_windows(labelled, period)
    flags = {RULES: flag_rule_windows(test, alerts, source.dataset, window)}
    ran = {RULES: True}
    train = _training_windows(labelled, baseline, bounds)
    for detector in (ZSCORE, IFOREST, RANDOM_FOREST):
        if test.empty:
            flags[detector], ran[detector] = np.zeros(0, dtype=int), False
            continue
        flags[detector], ran[detector] = _model_flags(detector, train, test, source, period, config)
    return _Source(period=period, test=test, flags=flags, ran=ran)


def _label_hits(parts: Sequence[_Source], labels: pd.DataFrame, window: str) -> list[LabelHits]:
    hits: list[LabelHits] = []
    for position in range(len(labels)):
        row = labels.iloc[[position]]
        test_count = 0
        flagged = dict.fromkeys(DETECTORS, 0)
        for part in parts:
            if part.test.empty:
                continue
            mine = is_attack(part.test, row, window).to_numpy()
            test_count += int(mine.sum())
            for name in DETECTORS:
                flagged[name] += int((part.flags[name][mine] == ATTACK).sum())
        hits.append(
            LabelHits(
                source_ip=str(row["source_ip"].iloc[0]),
                start_utc=row["start_utc"].iloc[0],
                end_utc=row["end_utc"].iloc[0],
                attack_type=str(row["attack_type"].iloc[0]),
                tool=str(row["tool"].iloc[0]),
                test_windows=test_count,
                flagged=flagged,
            )
        )
    return hits


def _score_individual_rules(
    parts: Sequence[_Source],
    alerts: Sequence[Alert],
    y_true: np.ndarray,
    window: str,
    rules_dir: Path,
) -> tuple[DetectorScore, ...]:
    """Score every configured rule on the shared held-out windows (FR-EVAL-03)."""
    rules = load_rules(rules_dir)
    if not rules:
        raise ValueError(f"No valid detection rules in {rules_dir}")

    datasets = {source.name: source.dataset for source in SOURCES}
    rows: list[DetectorScore] = []

    for rule in sorted(rules, key=lambda item: item["id"]):
        rule_id = str(rule["id"])
        selected = [
            alert
            for alert in alerts
            if alert.rule_id == rule_id and alert.detection_type is DetectionType.RULE
        ]
        y_pred = np.concatenate(
            [
                flag_rule_windows(
                    part.test,
                    selected,
                    datasets[part.period.source],
                    window,
                )
                for part in parts
            ]
        )
        rows.append(
            score_detector(
                rule_id,
                y_true,
                y_pred,
                note=str(rule["name"]),
            )
        )
    return tuple(rows)


def evaluate(
    events: Sequence[Event],
    rule_alerts: Sequence[Alert],
    labels: pd.DataFrame,
    config: ArgusConfig,
    *,
    model_dir: str | Path | None = None,
    baseline_events: Sequence[Event] | None = None,
    rules_dir: Path = DEFAULT_RULES,
) -> EvaluationReport:
    """Score the four detectors on the held-out test windows of ``events`` (FR-EVAL-01..06).

    ``events`` and ``rule_alerts`` are what ``argus detect`` wrote for the labelled lab
    capture, ``labels`` is the table of ``load_labels``. The test period of each source
    comes from ``model_dir`` (default ``[analytics.random_forest] model_dir``). A source
    without a recorded test period is left out with a note; when no source has one, or the
    periods hold no window, ``EvaluationError`` is raised. Z-score and Isolation Forest are
    fitted on ``baseline_events`` when given, otherwise on the normal windows of the training
    period; never on a test window. All four rows are computed on the same windows.
    """
    window = window_length(config)
    width = pd.Timedelta(window)
    target_dir = config.analytics.random_forest.model_dir if model_dir is None else model_dir
    valid_labels = clean_labels(labels)
    windows = build_windows(events, window)
    base_windows = None if baseline_events is None else build_windows(baseline_events, window)

    notes: list[str] = []
    periods = [read_test_period(target_dir, source.name) for source in SOURCES]
    if not any(period.known for period in periods):
        raise EvaluationError(
            f"no test period is recorded in {target_dir}: run argus train on the labelled data"
        )
    parts: list[_Source] = []
    for source, period in zip(SOURCES, periods, strict=True):
        bounds = period.bounds()
        if bounds is None:
            notes.append(f"{source.name} windows are not scored: {period.origin}")
            continue
        if period.window_seconds is not None and period.window_seconds != width.total_seconds():
            notes.append(
                f"{source.name}: the model was trained on {period.window_seconds}-second "
                f"windows, the evaluation uses {int(width.total_seconds())}-second windows"
            )
        baseline = None if base_windows is None else base_windows[source.name]
        parts.append(
            _evaluate_source(
                source,
                windows[source.name],
                baseline,
                valid_labels,
                rule_alerts,
                period,
                bounds,
                config,
                window,
            )
        )
    if sum(len(part.test) for part in parts) == 0:
        raise EvaluationError("the test period holds no window of the events file")

    y_true = np.concatenate([part.test[LABEL_COLUMN].to_numpy(dtype=int) for part in parts])
    scores: list[DetectorScore] = []
    for name in DETECTORS:
        y_pred = np.concatenate([part.flags[name] for part in parts])
        missing = [
            part.period.source for part in parts if not part.test.empty and not part.ran[name]
        ]
        ran_somewhere = any(part.ran[name] and not part.test.empty for part in parts)
        note = ""
        if missing and ran_somewhere:
            note = f"did not run on {', '.join(missing)}: those windows count as not flagged"
        elif missing:
            note = "not available: " + (
                "no valid model in the model folder"
                if name == RANDOM_FOREST
                else "too few training windows"
            )
        scores.append(score_detector(name, y_true, y_pred, available=ran_somewhere, note=note))
    if int(y_true.sum()) == 0:
        notes.append("the test period holds no attack window: recall cannot be measured")

    return EvaluationReport(
        window=width,
        periods=tuple(periods),
        scores=tuple(scores),
        labels=tuple(_label_hits(parts, valid_labels, window)),
        baseline=(
            "baseline events (windows outside the test period)"
            if baseline_events is not None
            else "normal windows of the training period"
        ),
        notes=tuple(notes),
        rule_scores=_score_individual_rules(parts, rule_alerts, y_true, window, rules_dir),
    )


# ---------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------
def _metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def format_report(report: EvaluationReport) -> str:
    """Plain-text summary for the terminal: test period, one row per detector, label hits."""
    minutes = int(report.window.total_seconds() // 60)
    lines = ["Held-out test period (from the Random Forest metadata, UTC):"]
    for period in report.periods:
        if period.known and period.start is not None and period.end is not None:
            lines.append(
                f"  {period.source:<5} {_iso(period.start)} to {_iso(period.end)} ({period.origin})"
            )
        else:
            lines.append(f"  {period.source:<5} not scored ({period.origin})")
    lines.append(
        f"Window: {minutes} min. Z-score and Isolation Forest fitted on: {report.baseline}"
    )
    lines.append("")
    header = (
        f"{'Detector':<18} {'Precision':>9} {'Recall':>7} {'F1':>7} "
        f"{'TP':>5} {'FP':>5} {'FN':>5} {'TN':>6} {'Attack':>7} {'Windows':>8}"
    )
    lines.extend([header, "-" * len(header)])
    for row in report.scores:
        lines.append(
            f"{row.detector:<18} {_metric(row.precision):>9} {_metric(row.recall):>7} "
            f"{_metric(row.f1):>7} {row.tp:>5} {row.fp:>5} {row.fn:>5} {row.tn:>6} "
            f"{row.support:>7} {row.windows:>8}"
        )
    for row in report.scores:
        if row.note:
            lines.append(f"  {row.detector}: {row.note}")
    lines.append("")
    lines.append("Per-rule evaluation (FR-EVAL-03):")
    lines.append("All rules use the same held-out attack and normal windows.")
    lines.extend([header, "-" * len(header)])
    for row in report.rule_scores:
        lines.append(
            f"{row.detector:<18} {_metric(row.precision):>9} {_metric(row.recall):>7} "
            f"{_metric(row.f1):>7} {row.tp:>5} {row.fp:>5} {row.fn:>5} {row.tn:>6} "
            f"{row.support:>7} {row.windows:>8}"
        )
        lines.append(f"  {row.detector}: {row.note}")
    lines.append("")
    lines.append("Labelled attacks (flagged test windows per detector):")
    if not report.labels:
        lines.append("  no usable label")
    for hit in report.labels:
        per = ", ".join(f"{name} {hit.flagged[name]}/{hit.test_windows}" for name in DETECTORS)
        lines.append(
            f"  {hit.source_ip} {hit.attack_type or '-'}/{hit.tool or '-'} "
            f"{_iso(hit.start_utc)} to {_iso(hit.end_utc)}: "
            + (per if hit.test_windows else "no window in the test period")
        )
    lines.extend(f"Note: {note}" for note in report.notes)
    return "\n".join(lines)


def report_to_dict(report: EvaluationReport) -> dict[str, Any]:
    """The report as plain JSON values (same content as ``format_report``)."""
    return {
        "window_seconds": int(report.window.total_seconds()),
        "test_period": {
            period.source: {
                "start": None if period.start is None else _iso(period.start),
                "end": None if period.end is None else _iso(period.end),
                "origin": period.origin,
            }
            for period in report.periods
        },
        "unsupervised_training": report.baseline,
        "detectors": [row.to_dict() for row in report.scores],
        "rules": [row.to_dict() for row in report.rule_scores],
        "labels": [hit.to_dict() for hit in report.labels],
        "notes": list(report.notes),
    }


def write_report(report: EvaluationReport, path: Path) -> None:
    """Write the report: a ``.csv`` path gets the detector table, anything else JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == ".csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=_CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in report.scores:
            writer.writerow(row.to_dict())
        text = buffer.getvalue()
    else:
        text = json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------------------
# COMMAND LINE
# ---------------------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eval",
        description="Score the YAML rules, Z-score, Isolation Forest and the Random Forest "
        "on the held-out test period (ARG-62).",
    )
    parser.add_argument("--events", type=Path, default=Path("data/events.jsonl"))
    parser.add_argument(
        "--alerts", type=Path, default=Path("data/alerts.jsonl"), help="rule alerts of detect"
    )
    parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS)
    parser.add_argument(
        "--rules",
        type=Path,
        default=DEFAULT_RULES,
        help="YAML rules directory for per-rule evaluation",
    )
    parser.add_argument(
        "--baseline", type=Path, help="normal-only events to fit Z-score and Isolation Forest"
    )
    parser.add_argument(
        "--model-dir", type=Path, help="folder of rf_<source>.json (default: argus.toml)"
    )
    parser.add_argument("--config", type=Path, default=Path("argus.toml"))
    parser.add_argument(
        "-o", "--output", type=Path, help="also write the result (.json, or .csv for the table)"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the evaluation. Returns 0 (done), 1 (nothing to evaluate) or 2 (usage/file error)."""
    args = _parser().parse_args(argv)
    try:
        config = load_config(args.config)
        events = read_events(args.events, strict=False)
        alerts = read_alerts(args.alerts, {event.id: event for event in events}, strict=False)
        labels = load_labels(args.labels)
        baseline = None if args.baseline is None else read_events(args.baseline, strict=False)
        report = evaluate(
            events,
            alerts,
            labels,
            config,
            model_dir=args.model_dir,
            baseline_events=baseline,
            rules_dir=args.rules,
        )
        print(format_report(report))
        if args.output is not None:
            write_report(report, args.output)
            print(f"Result written: {args.output}")
        return 0
    except EvaluationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
