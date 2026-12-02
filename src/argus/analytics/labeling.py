"""Label feature windows from ``labels.csv`` and split them in time for supervised training.

Why this module exists:
    The Random Forest (ARG-45) is a *supervised* model: to learn "attack versus normal" it
    needs one answer per window. The answers come from the lab ground truth, ``labels.csv``,
    which lists when and from where each attack ran. This module turns that file and the
    feature windows of ``features.py`` into a labelled, time-ordered training set.

What it does, in order:
    1. ``load_labels`` / ``clean_labels``: read the ground truth, check its columns, parse the
       timestamps as UTC and skip rows that cannot be used (logged, never fatal).
    2. ``label_windows``: add a ``label`` column to the windows: 1 (attack) when the window
       comes from a labelled IP and overlaps its attack time, otherwise 0 (normal).
    3. ``chronological_split``: sort the windows by time (no shuffling) and cut them once:
       the earliest 70 % (``train_fraction``) train the model, the latest 30 % are the
       held-out test period. The cut is recorded so it can go into the model metadata.
    4. ``build_training_set``: steps 2 and 3 in one call, the entry point for ARG-45 and
       ``argus train`` (ARG-42).

Agreed rules (spec FR-ANA-17, FR-ANA-18, FR-EVAL-04; plan AT-23):
    * attack (1) = same source IP AND the window's time span overlaps [start_utc, end_utc]
    * split by time, never shuffled; no training window starts after the first test window
    * the split boundary and both periods are recorded for the metadata file
    * bad input never crashes the pipeline: unusable rows are logged and skipped
"""

from __future__ import annotations

import csv
import logging
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from argus.analytics.features import DEFAULT_WINDOW

logger = logging.getLogger(__name__)

# Columns of lab/ground_truth/labels.csv (same as gen_synthetic_events.py writes).
# Only the first three are needed to label windows; the last two are informational.
REQUIRED_LABEL_COLUMNS = ("source_ip", "start_utc", "end_utc")
LABEL_COLUMNS = (*REQUIRED_LABEL_COLUMNS, "attack_type", "tool")

LABEL_COLUMN = "label"  # column added to the windows: 1 = attack, 0 = normal
ATTACK = 1
NORMAL = 0

DEFAULT_TRAIN_FRACTION = 0.7  # agreed: earliest 70 % train, latest 30 % test (FR-ANA-18)

# Guards against float noise such as 100 * 0.29 = 28.999999999999996
_COUNT_EPSILON = 1e-9


# ---------------------------------------------------------------------------
# RESULT TYPES: what the split hands to the Random Forest and to the metadata file
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ClassBalance:
    """How many normal and attack windows a part of the data holds."""

    normal: int
    attack: int

    @property
    def total(self) -> int:
        return self.normal + self.attack

    @property
    def has_both_classes(self) -> bool:
        """True when a classifier can learn from this data (it has seen both answers)."""
        return self.normal > 0 and self.attack > 0

    def to_dict(self) -> dict[str, int]:
        return {"normal": self.normal, "attack": self.attack}


@dataclass(frozen=True, slots=True)
class TimePeriod:
    """A stretch of time covered by windows: ``start`` included, ``end`` excluded (UTC)."""

    start: pd.Timestamp  # window_start of the first window
    end: pd.Timestamp  # window_start of the last window + the window width

    def to_dict(self) -> dict[str, str]:
        return {"start": self.start.isoformat(), "end": self.end.isoformat()}


@dataclass(frozen=True, slots=True, eq=False)
class ChronologicalSplit:
    """Windows cut in time: ``train`` strictly before ``boundary``, ``test`` from it on.

    ``boundary`` is the ``window_start`` of the first test window. It is ``None`` when there
    were no windows to split. Both frames keep the ``label`` column and are sorted by time.
    """

    train: pd.DataFrame
    test: pd.DataFrame
    boundary: pd.Timestamp | None
    train_fraction: float
    window: pd.Timedelta
    train_period: TimePeriod | None
    test_period: TimePeriod | None
    train_balance: ClassBalance
    test_balance: ClassBalance

    def to_metadata(self) -> dict[str, Any]:
        """The split as plain JSON values, ready for the model metadata file (FR-ANA-18)."""
        return {
            "train_fraction": self.train_fraction,
            "window_seconds": int(self.window.total_seconds()),
            "boundary": None if self.boundary is None else self.boundary.isoformat(),
            "train_period": None if self.train_period is None else self.train_period.to_dict(),
            "test_period": None if self.test_period is None else self.test_period.to_dict(),
            "train_windows": len(self.train),
            "test_windows": len(self.test),
            "train_class_counts": self.train_balance.to_dict(),
            "test_class_counts": self.test_balance.to_dict(),
        }


# ---------------------------------------------------------------------------
# GROUND TRUTH: read and check labels.csv
# ---------------------------------------------------------------------------
def load_labels(path: Path) -> pd.DataFrame:
    """Read ``labels.csv`` into a clean table (see ``clean_labels`` for the rules).

    A missing file raises ``FileNotFoundError`` (the CLI reports it and exits with 1).
    A file without the required columns raises ``ValueError``. Single bad rows are skipped.
    """
    rows: list[dict[str, str | None]] = []
    index: list[int] = []
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for record in reader:
            if None in record:  # more values than header columns: the line is malformed
                logger.warning(
                    "Skipping label line %d: more fields than the header", reader.line_num
                )
                continue
            rows.append(record)
            index.append(reader.line_num)  # the real line number, for useful warnings
        columns = list(reader.fieldnames or [])
    frame = pd.DataFrame(rows, index=index, columns=columns or None)
    return clean_labels(frame)


def clean_labels(labels: pd.DataFrame) -> pd.DataFrame:
    """Return the labels with a normalised source IP and UTC timestamps, bad rows removed.

    * ``source_ip``, ``start_utc`` and ``end_utc`` are required (``ValueError`` if absent);
      ``attack_type`` and ``tool`` are kept when present, otherwise they are empty strings.
    * timestamps are parsed as ISO 8601; a time without zone is read as UTC (labels.csv is
      UTC by definition, FR-LAB-05).
    * a row is skipped, with a warning, when its IP is empty, a timestamp cannot be read or
      the end is before the start. A label with start == end (a single moment) is valid.
    """
    missing = [col for col in REQUIRED_LABEL_COLUMNS if col not in labels.columns]
    if missing:
        raise ValueError(f"labels are missing required column(s): {', '.join(missing)}")

    ip = labels["source_ip"].astype("string").str.strip()
    start = pd.to_datetime(labels["start_utc"], errors="coerce", utc=True, format="ISO8601")
    end = pd.to_datetime(labels["end_utc"], errors="coerce", utc=True, format="ISO8601")

    reason = pd.Series("", index=labels.index, dtype="object")
    reason[end < start] = "end_utc is before start_utc"
    reason[end.isna()] = "end_utc is not a valid timestamp"
    reason[start.isna()] = "start_utc is not a valid timestamp"
    reason[ip.isna() | (ip == "")] = "source_ip is empty"

    for row, why in reason[reason != ""].items():
        logger.warning("Skipping label row %s: %s", row, why)

    cleaned = pd.DataFrame(
        {
            "source_ip": ip.astype(object),
            "start_utc": start,
            "end_utc": end,
            "attack_type": _text_column(labels, "attack_type"),
            "tool": _text_column(labels, "tool"),
        }
    )
    return cleaned[reason == ""].reset_index(drop=True)


def _text_column(frame: pd.DataFrame, name: str) -> pd.Series:
    """An optional text column: the stripped text, or empty strings when it is missing."""
    if name not in frame.columns:
        return pd.Series("", index=frame.index, dtype="object")
    return frame[name].astype("string").fillna("").str.strip().astype(object)


# ---------------------------------------------------------------------------
# LABELLING: attack (1) or normal (0) for every window
# ---------------------------------------------------------------------------
def _window_width(window: str | pd.Timedelta) -> pd.Timedelta:
    """The window length as a Timedelta (``"5min"`` -> 5 minutes); it must be positive."""
    try:
        width = pd.Timedelta(window)
    except ValueError as exc:
        raise ValueError(f"invalid window size: {window!r}") from exc
    if pd.isna(width) or width <= pd.Timedelta(0):
        raise ValueError(f"window size must be positive, got {window!r}")
    return width


def _prepare_windows(windows: pd.DataFrame, required: tuple[str, ...]) -> pd.DataFrame:
    """Check the columns, make ``window_start`` UTC and drop windows that cannot be placed.

    A window without a readable start time (or, when required, without a source IP) can be
    neither matched nor ordered, so it is removed with a warning instead of stopping the run.
    The input frame is never modified.
    """
    missing = [col for col in required if col not in windows.columns]
    if missing:
        raise ValueError(f"windows are missing required column(s): {', '.join(missing)}")

    prepared = windows.copy()
    prepared["window_start"] = pd.to_datetime(prepared["window_start"], errors="coerce", utc=True)
    bad = prepared["window_start"].isna()
    if "source_ip" in required:
        bad |= prepared["source_ip"].isna()
    if bad.any():
        logger.warning(
            "Skipping %d window(s) without a usable window_start or source_ip", int(bad.sum())
        )
    return prepared[~bad]


def is_attack(
    windows: pd.DataFrame,
    labels: pd.DataFrame,
    window: str | pd.Timedelta = DEFAULT_WINDOW,
) -> pd.Series:
    """True for each window that matches a label (the matching rule of FR-ANA-17 / FR-EVAL-04).

    A window matches a label when BOTH hold:
        * its ``source_ip`` equals the label's ``source_ip``
        * its time span ``[window_start, window_start + window)`` overlaps the label's
          ``[start_utc, end_utc]``, i.e. the window starts no later than the attack ends
          and ends after the attack starts.

    ``labels`` must come from ``load_labels`` / ``clean_labels``. The result is a boolean
    Series with the index of ``windows``. The evaluation should call this same function so
    that training labels and evaluation labels can never disagree.
    """
    width = _window_width(window)
    starts = pd.to_datetime(windows["window_start"], utc=True)
    ips = windows["source_ip"].to_numpy()
    hit = np.zeros(len(windows), dtype=bool)
    for ip, begin, finish in zip(
        labels["source_ip"], labels["start_utc"], labels["end_utc"], strict=True
    ):
        hit |= (ips == ip) & (starts <= finish).to_numpy() & (starts + width > begin).to_numpy()
    return pd.Series(hit, index=windows.index)


def label_windows(
    windows: pd.DataFrame,
    labels: pd.DataFrame,
    window: str | pd.Timedelta = DEFAULT_WINDOW,
) -> pd.DataFrame:
    """Return a copy of ``windows`` with a ``label`` column: 1 = attack, 0 = normal.

    ``windows`` is a table from ``auth_features`` / ``web_features`` (it needs ``source_ip``
    and ``window_start``); ``window`` must be the size used to build it. A window that
    matches no label is normal. With no labels at all every window is normal (with a
    warning). Windows without a usable start time or IP are skipped with a warning.
    The inputs are never modified; the row order is kept.
    """
    width = _window_width(window)
    valid_labels = clean_labels(labels)
    if valid_labels.empty:
        logger.warning("No usable labels: every window is labelled normal")

    prepared = _prepare_windows(windows, ("source_ip", "window_start"))
    attack = is_attack(prepared, valid_labels, width)
    return prepared.assign(**{LABEL_COLUMN: np.where(attack, ATTACK, NORMAL).astype(int)})


# ---------------------------------------------------------------------------
# SPLIT: earliest windows train, latest windows test, no shuffling
# ---------------------------------------------------------------------------
def class_balance(windows: pd.DataFrame) -> ClassBalance:
    """Count the normal and attack windows of a labelled table."""
    if LABEL_COLUMN not in windows.columns:
        raise ValueError(f"windows have no {LABEL_COLUMN!r} column; call label_windows first")
    attack = int((windows[LABEL_COLUMN] == ATTACK).sum())
    return ClassBalance(normal=len(windows) - attack, attack=attack)


def _period(windows: pd.DataFrame, width: pd.Timedelta) -> TimePeriod | None:
    """The time covered by already sorted windows, or None when there are none."""
    if windows.empty:
        return None
    return TimePeriod(
        start=windows["window_start"].iloc[0], end=windows["window_start"].iloc[-1] + width
    )


def chronological_split(
    windows: pd.DataFrame,
    train_fraction: float = DEFAULT_TRAIN_FRACTION,
    window: str | pd.Timedelta = DEFAULT_WINDOW,
) -> ChronologicalSplit:
    """Cut labelled windows in time: the earliest ``train_fraction`` train, the rest test.

    How the cut is made (no shuffling, so the future never leaks into training):
        1. sort all windows by ``window_start`` (ties broken by ``source_ip``);
        2. the first test window is the one at position ``floor(n * train_fraction)``;
        3. its ``window_start`` is the boundary: every window starting BEFORE it is train,
           every window starting AT or AFTER it is test.

    Windows that share the boundary time all go to the test side, so one moment is never
    split between train and test. The training share can therefore be slightly below
    ``train_fraction`` when many IPs have a window at the boundary. A window in the train
    set never starts after the first test window; it always starts strictly before it.

    ``windows`` must carry the ``label`` column (see ``label_windows``). Degenerate results
    (nothing to split, an empty training set, a training set with a single class, a test set
    without any attack window) are logged as warnings and returned, never raised, so the
    caller can decide to skip training (ARG-45).
    Raises ``ValueError`` for a ``train_fraction`` outside the open interval (0, 1).
    """
    if not isinstance(train_fraction, int | float) or not 0.0 < train_fraction < 1.0:
        raise ValueError(f"train_fraction must be strictly between 0 and 1, got {train_fraction!r}")
    width = _window_width(window)
    if LABEL_COLUMN not in windows.columns:
        raise ValueError(f"windows have no {LABEL_COLUMN!r} column; call label_windows first")

    prepared = _prepare_windows(windows, ("window_start",))
    keys = [col for col in ("window_start", "source_ip") if col in prepared.columns]
    ordered = prepared.sort_values(keys, kind="stable").reset_index(drop=True)
    if ordered.empty:
        logger.warning("No windows to split: training and test sets are empty")
        boundary = None
        train, test = ordered, ordered
    else:
        first_test = min(
            math.floor(len(ordered) * train_fraction + _COUNT_EPSILON), len(ordered) - 1
        )
        boundary = ordered["window_start"].iloc[first_test]
        before = ordered["window_start"] < boundary
        train, test = ordered[before], ordered[~before]

    result = ChronologicalSplit(
        train=train,
        test=test,
        boundary=boundary,
        train_fraction=float(train_fraction),
        window=width,
        train_period=_period(train, width),
        test_period=_period(test, width),
        train_balance=class_balance(train),
        test_balance=class_balance(test),
    )
    _warn_if_degenerate(result)
    logger.info(
        "Chronological split at %s: %d train window(s) (%d attack), %d test window(s) (%d attack)",
        boundary,
        len(train),
        result.train_balance.attack,
        len(test),
        result.test_balance.attack,
    )
    return result


def _warn_if_degenerate(split: ChronologicalSplit) -> None:
    """Warn about splits a supervised model cannot learn from or be scored on."""
    if split.boundary is None:
        return
    if split.train.empty:
        logger.warning("The training period contains no window: there is nothing to train on")
    elif not split.train_balance.has_both_classes:
        logger.warning(
            "The training period has a single class (%d normal, %d attack window(s))",
            split.train_balance.normal,
            split.train_balance.attack,
        )
    if split.test_balance.attack == 0:
        logger.warning(
            "The test period has no attack window (%d normal): recall cannot be measured",
            split.test_balance.normal,
        )


def build_training_set(
    windows: pd.DataFrame,
    labels: pd.DataFrame,
    train_fraction: float = DEFAULT_TRAIN_FRACTION,
    window: str | pd.Timedelta = DEFAULT_WINDOW,
) -> ChronologicalSplit:
    """Label the windows and split them in time: the one call ARG-45 / ``argus train`` needs.

    Call it once per log source (the auth windows and the web windows have their own
    boundary), with the ``labels`` table from ``load_labels``.
    """
    return chronological_split(label_windows(windows, labels, window), train_fraction, window)
