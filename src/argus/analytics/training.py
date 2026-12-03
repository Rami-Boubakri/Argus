"""Train the supervised Random Forest from a labelled capture: the work of ``argus train``.

Why this module exists (ARG-42, FR-CLI-08, OI-12):
    ``random_forest.py`` knows how to fit and store ONE model from ONE split, and
    ``labeling.py`` knows how to label and split ONE table of windows. ``argus train`` has to
    run both for every log source, with the parameters of ``[analytics.random_forest]`` and
    ``[detection] window_minutes``. This module is that glue; ``cli/main.py`` only handles
    the files, the exit codes and the printed summary.

What it does, in order:
    1. ``settings_from_config``: ``[analytics.random_forest]`` -> ``RandomForestSettings``
       (``class_weight = "none"`` of the TOML file becomes ``None``).
    2. ``train_from_events``: build the auth and web windows with the configured window length,
       then for each source ``labeling.build_training_set`` (labels + chronological split) and
       ``random_forest.train_and_save`` (fit on the training period only, write
       ``rf_<source>.joblib`` and ``rf_<source>.json`` with the SHA-256).
    3. Return one ``SourceTraining`` per source: counts, the split periods and either the
       ``SavedModel`` or ``None`` (skipped: fewer than ``min_windows`` training windows or a
       single class, FR-ANA-19). A skipped source never stops the other one.

Nothing here reads or writes ``events.jsonl`` or ``labels.csv``; the caller loads them.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pandas as pd

from argus.analytics import labeling, random_forest
from argus.analytics.pipeline import SOURCES, build_windows, window_length
from argus.config import ArgusConfig, RandomForestConfig
from argus.models.schema import Event

logger = logging.getLogger(__name__)

__all__ = [
    "SourceTraining",
    "TrainingReport",
    "resolve_model_dir",
    "settings_from_config",
    "train_from_events",
]


@dataclass(slots=True, frozen=True)
class SourceTraining:
    """What ``argus train`` did for one log source (for the CLI summary and the tests)."""

    source: str  # auth or web
    windows: int  # all labelled windows of the source
    train_windows: int
    test_windows: int
    train_balance: labeling.ClassBalance
    test_balance: labeling.ClassBalance
    saved: random_forest.SavedModel | None  # None = skipped, nothing was written

    @property
    def trained(self) -> bool:
        return self.saved is not None


@dataclass(slots=True, frozen=True)
class TrainingReport:
    """The outcome of one training run: where the models went and one entry per source."""

    model_dir: Path
    window: str
    sources: tuple[SourceTraining, ...]

    @property
    def models_written(self) -> int:
        return sum(1 for item in self.sources if item.trained)


def settings_from_config(config: RandomForestConfig) -> random_forest.RandomForestSettings:
    """The training parameters of ``[analytics.random_forest]`` (``"none"`` -> no weighting)."""
    class_weight: random_forest.ClassWeight
    if config.class_weight == "balanced":
        class_weight = "balanced"
    elif config.class_weight == "balanced_subsample":
        class_weight = "balanced_subsample"
    else:
        class_weight = None
    return random_forest.RandomForestSettings(
        n_estimators=config.n_estimators,
        random_state=config.random_state,
        class_weight=class_weight,
        min_windows=config.min_windows,
    )


def resolve_model_dir(config: ArgusConfig, model_dir: str | Path | None = None) -> Path:
    """The model directory: the explicit one, else ``[analytics.random_forest] model_dir``."""
    return Path(config.analytics.random_forest.model_dir if model_dir is None else model_dir)


def train_from_events(
    events: Sequence[Event],
    labels: pd.DataFrame,
    config: ArgusConfig,
    model_dir: str | Path | None = None,
    *,
    trained_at: datetime | None = None,
) -> TrainingReport:
    """Train and store the Random Forest of every log source from labelled ``events``.

    ``labels`` is the table of ``labeling.load_labels``. The window length is
    ``[detection] window_minutes`` and the split, the trees and the minimum number of
    windows come from ``[analytics.random_forest]``. ``model_dir=None`` uses the configured
    directory. A source with too little data or a single class is skipped with a warning and
    leaves its ``SourceTraining.saved`` empty; it is not an error (FR-ANA-19).
    """
    forest = config.analytics.random_forest
    settings = settings_from_config(forest)
    target = resolve_model_dir(config, model_dir)
    window = window_length(config)
    windows = build_windows(events, window)

    results: list[SourceTraining] = []
    for source in SOURCES:
        split = labeling.build_training_set(
            windows[source.name], labels, forest.train_fraction, window
        )
        saved = random_forest.train_and_save(
            split, source.name, target, settings, trained_at=trained_at
        )
        results.append(
            SourceTraining(
                source=source.name,
                windows=len(split.train) + len(split.test),
                train_windows=len(split.train),
                test_windows=len(split.test),
                train_balance=split.train_balance,
                test_balance=split.test_balance,
                saved=saved,
            )
        )
    return TrainingReport(model_dir=target, window=window, sources=tuple(results))
