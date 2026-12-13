"""Train, store and safely reload one supervised Random Forest per log source (AN-RF).

Why this module exists:
    Z-score and Isolation Forest only learn what *normal* looks like. The Random Forest is
    the supervised view (spec revision 1.1): it learns "attack versus normal" from the
    labelled lab windows of ``labeling.py`` (ARG-44). ``argus train`` (ARG-42) fits it once
    per labelled dataset and stores it in ``model_dir``; ``argus analyze`` (ARG-46) loads it
    and classifies the windows of a new capture.

What it does, in order:
    1. ``train_model``: fit one ``RandomForestClassifier`` on the TRAINING part of a
       ``ChronologicalSplit`` (never on the held-out test period), with the agreed
       ``n_estimators = 200``, ``random_state = 42`` and ``class_weight = "balanced"``.
       Too few training windows (``min_windows``) or a single class -> no model, a warning.
    2. ``save_model``: write ``rf_<source>.joblib`` with joblib, then the JSON metadata file
       ``rf_<source>.json`` (feature list, training and test periods, versions, SHA-256 of
       the model file). Both files are written atomically (temporary file + rename).
    3. ``load_model``: the ONLY way analyze should open a model. It reads the metadata,
       checks that the feature list equals the current features, reads the model bytes once,
       checks their SHA-256 against the metadata and only then unpickles them. Any problem
       -> a warning and ``None``, so analyze skips the classifier and keeps running.
    4. ``attack_probability``: the probability p of the attack class for each window.
    5. ``detect`` (ARG-46): keep the windows with p >= ``threshold`` (default 0.5), add
       ``risk_score = min(100, round(50 + 100 x (p - 0.5)))`` and the model's ``top_feature``
       (highest ``feature_importances_``). The table has the shape of ``zscore.detect()`` /
       ``iforest.detect()``, so ``alert_builder.build_anomaly_alerts`` turns it into AN-RF
       alerts (``detection_type = anomaly``, OI-11) and ``pipeline.analyze`` sends them
       through deduplication and GeoIP enrichment with the other alerts.

Why the checksum matters (NFR-SEC-12, threat T-14):
    joblib files are pickles: loading one can run arbitrary code. A model is therefore only
    unpickled after its bytes match the SHA-256 that ``argus train`` wrote next to it, and
    the bytes that were checked are the bytes that are loaded (no second read of the file).
    Models are produced locally by ``argus train`` only; ``models/`` is never downloaded.
    The checksum detects a changed or corrupted model; it is not a signature, so whoever can
    rewrite both files of ``model_dir`` can still replace the model. Keep ``models/`` local.

Agreed rules (spec FR-ANA-16, FR-ANA-19..22, NFR-SEC-12, NFR-REL-03; plan AT-09, AT-23):
    * one model per log source (auth, web), trained only on the training period
    * same data + same settings -> identical predictions (fixed seed, single-threaded)
    * fewer than ``min_windows`` training windows or one class only -> no model, a warning
    * load only when the SHA-256 and the feature list match; otherwise warn and skip
    * flag p >= threshold (default 0.5); risk 50 at p = 0.5, 75 at p = 0.75, 100 at p = 1.0
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.metadata
import io
import json
import logging
import math
import os
import platform
import re
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TypeAlias

import joblib  # type: ignore[import-untyped, unused-ignore]
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

from argus.analytics.explain import DEFAULT_TOP_N, EXPLANATION_COLUMN, explain_rows
from argus.analytics.features import AUTH_FEATURES, KEY_COLUMNS, WEB_FEATURES
from argus.analytics.labeling import ATTACK, LABEL_COLUMN, NORMAL, ChronologicalSplit
from argus.analytics.zscore import DEFAULT_STD_FLOOR, STD_FLOOR
from argus.models.schema import FeatureContribution

logger = logging.getLogger(__name__)

__all__ = [
    "CLASS_WEIGHT",
    "DEFAULT_MODEL_DIR",
    "DEFAULT_THRESHOLD",
    "PROBABILITY_COLUMN",
    "ClassWeight",
    "METADATA_VERSION",
    "MIN_TRAIN_WINDOWS",
    "N_ESTIMATORS",
    "RANDOM_STATE",
    "RULE_ID",
    "SOURCE_FEATURES",
    "ModelPaths",
    "RandomForestModel",
    "RandomForestSettings",
    "SavedModel",
    "attack_probability",
    "build_metadata",
    "check_threshold",
    "detect",
    "explain",
    "feature_matrix",
    "reference_profile",
    "load_model",
    "model_paths",
    "read_metadata",
    "risk_score",
    "save_model",
    "sha256_bytes",
    "sha256_file",
    "train_and_save",
    "top_feature",
    "train_model",
]

ClassWeight: TypeAlias = Literal["balanced", "balanced_subsample"] | None

RULE_ID = "AN-RF"  # agreed rule id of the Random Forest alerts (ARG-46, OI-11)
N_ESTIMATORS = 200  # agreed number of trees (FR-ANA-16)
RANDOM_STATE = 42  # agreed seed: same data -> same trees -> same predictions (NFR-REL-03)
CLASS_WEIGHT: ClassWeight = "balanced"  # attack windows are rare: weigh both classes equally
MIN_TRAIN_WINDOWS = 30  # same minimum as Z-score and Isolation Forest (FR-ANA-19)
METADATA_VERSION = 1  # bump when the metadata layout changes; older files are rejected
DEFAULT_THRESHOLD = 0.5  # flag a window when p >= this probability (FR-ANA-21)
DEFAULT_MODEL_DIR = "models"  # agreed default model directory (spec 4.4, FR-ANA-20)
PROBABILITY_COLUMN = "attack_probability"  # the raw model score column of detect()

_CLASS_WEIGHTS: tuple[ClassWeight, ...] = ("balanced", "balanced_subsample", None)

# Feature columns of each log source, in the order the model sees them (features.py).
SOURCE_FEATURES: Mapping[str, tuple[str, ...]] = {
    "auth": tuple(AUTH_FEATURES),
    "web": tuple(WEB_FEATURES),
}

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_CLASSES = [NORMAL, ATTACK]  # the classifier must know exactly these two answers
_HASH_CHUNK = 1 << 20  # read files in 1 MiB pieces when hashing


class _ModelRejectedError(Exception):
    """A model that must not be used; the message says why (logged by ``load_model``)."""


# ---------------------------------------------------------------------------
# SETTINGS AND RESULT TYPES
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RandomForestSettings:
    """Training parameters; defaults are the agreed values of ``[analytics.random_forest]``.

    ``argus train`` (ARG-42, OI-12) builds this from ``argus.toml``. The other keys of that
    section belong elsewhere: ``train_fraction`` goes to ``labeling.build_training_set``,
    ``model_dir`` to ``save_model`` / ``load_model`` and ``threshold`` to the classifier of
    ARG-46. Invalid values raise ``ValueError`` at construction time.
    """

    n_estimators: int = N_ESTIMATORS
    random_state: int = RANDOM_STATE
    class_weight: ClassWeight = CLASS_WEIGHT
    min_windows: int = MIN_TRAIN_WINDOWS

    def __post_init__(self) -> None:
        for name in ("n_estimators", "min_windows"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")
        if type(self.random_state) is not int or self.random_state < 0:
            raise ValueError(
                f"random_state must be a non-negative integer, got {self.random_state!r}"
            )
        if self.class_weight not in _CLASS_WEIGHTS:
            raise ValueError(
                "class_weight must be 'balanced', 'balanced_subsample' or None, "
                f"got {self.class_weight!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "class_weight": self.class_weight,
            "min_windows": self.min_windows,
        }


@dataclass(frozen=True, slots=True)
class ModelPaths:
    """Where the model of one log source lives: ``rf_<source>.joblib`` + ``rf_<source>.json``."""

    model: Path
    metadata: Path


@dataclass(frozen=True, slots=True, eq=False)
class RandomForestModel:
    """A trained (or verified and reloaded) classifier plus what describes it.

    ``split`` is ``ChronologicalSplit.to_metadata()``: the training and test periods, the
    boundary and the class counts. The evaluation must score only ``split["test_period"]``
    (FR-EVAL-06). ``sha256`` is set on a model returned by ``load_model``, otherwise None.
    """

    source: str
    classifier: RandomForestClassifier
    features: tuple[str, ...]
    settings: RandomForestSettings
    split: dict[str, Any]
    trained_at: datetime
    versions: dict[str, str]
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class SavedModel:
    """What ``save_model`` wrote: both paths, the model's SHA-256 and the metadata."""

    source: str
    paths: ModelPaths
    sha256: str
    metadata: dict[str, Any] = field(repr=False)


# ---------------------------------------------------------------------------
# FILES AND CHECKSUMS
# ---------------------------------------------------------------------------
def _check_source(source: str) -> tuple[str, ...]:
    """The feature list of a known log source; anything else is a ``ValueError``.

    Only ``auth`` and ``web`` exist, which also keeps file names free of path separators.
    """
    if source not in SOURCE_FEATURES:
        known = ", ".join(sorted(SOURCE_FEATURES))
        raise ValueError(f"unknown log source {source!r} (expected one of: {known})")
    return SOURCE_FEATURES[source]


def model_paths(model_dir: str | Path, source: str) -> ModelPaths:
    """``model_dir/rf_<source>.joblib`` and ``model_dir/rf_<source>.json`` (FR-CLI-08)."""
    _check_source(source)
    base = Path(model_dir)
    return ModelPaths(model=base / f"rf_{source}.joblib", metadata=base / f"rf_{source}.json")


def sha256_bytes(data: bytes) -> str:
    """The SHA-256 of ``data`` as 64 lowercase hexadecimal characters."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """The SHA-256 of a file, read in chunks (same value as ``sha256sum``)."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(_HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` through a temporary file in the same folder + rename.

    A crash never leaves a half-written model or metadata file behind: the old file stays
    complete until ``os.replace`` swaps in the new one in a single step.
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


# ---------------------------------------------------------------------------
# FEATURES: the same numeric matrix for training and for classification
# ---------------------------------------------------------------------------
def feature_matrix(windows: pd.DataFrame, features: Sequence[str]) -> np.ndarray:
    """The feature columns of ``windows`` as a float matrix, in the order of ``features``.

    Text or broken values, NaN and +/-infinity become 0.0 (the value of an empty window), so
    the forest never sees a value it cannot split on. A missing column is a ``ValueError``:
    the model only works with exactly the features it was trained on. The input is never
    modified. Training and ``attack_probability`` both use this function, so the two can
    never prepare the data differently.
    """
    missing = [col for col in features if col not in windows.columns]
    if missing:
        raise ValueError(f"windows are missing feature column(s): {', '.join(missing)}")
    numeric = pd.DataFrame(
        {col: pd.to_numeric(windows[col], errors="coerce") for col in features},
        index=windows.index,
    )
    matrix: np.ndarray = np.array(numeric.to_numpy(dtype=float), dtype=float)  # a copy
    matrix[~np.isfinite(matrix)] = 0.0
    return matrix.reshape(len(windows), len(features))


# ---------------------------------------------------------------------------
# TRAINING
# ---------------------------------------------------------------------------
def _versions() -> dict[str, str]:
    """Library versions recorded in the metadata (a model is tied to its scikit-learn)."""
    try:
        argus_version = importlib.metadata.version("argus")
    except importlib.metadata.PackageNotFoundError:
        argus_version = "unknown"
    return {
        "argus": argus_version,
        "python": platform.python_version(),
        "scikit-learn": sklearn.__version__,
        "joblib": joblib.__version__,
        "numpy": np.__version__,
        "pandas": pd.__version__,
    }


def _utc(moment: datetime | None) -> datetime:
    if moment is None:
        return datetime.now(UTC)
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("trained_at must be timezone-aware")
    return moment.astimezone(UTC)


def train_model(
    split: ChronologicalSplit,
    source: str,
    settings: RandomForestSettings | None = None,
    *,
    trained_at: datetime | None = None,
) -> RandomForestModel | None:
    """Fit the Random Forest of one log source on ``split.train`` only (FR-ANA-16).

    ``split`` comes from ``labeling.build_training_set`` for this source. The held-out
    ``split.test`` is never used here; its period is only recorded for the evaluation.
    Returns None, with a warning, when the training period has fewer than
    ``settings.min_windows`` windows (an empty one included) or a single class (FR-ANA-19);
    the caller then writes no model. ``trained_at`` (timezone-aware, default now) is stored
    in UTC. Unknown sources and windows without the source's feature columns raise
    ``ValueError``.
    """
    settings = settings or RandomForestSettings()
    features = _check_source(source)
    moment = _utc(trained_at)
    train = split.train
    if len(train) < settings.min_windows:
        logger.warning(
            "Random Forest (%s) skipped: only %d training window(s) (need %d); no model written",
            source,
            len(train),
            settings.min_windows,
        )
        return None
    if LABEL_COLUMN not in train.columns:
        raise ValueError(f"training windows have no {LABEL_COLUMN!r} column")
    labels = train[LABEL_COLUMN].to_numpy(dtype=int)
    present = set(labels.tolist())
    if not present <= set(_CLASSES):
        raise ValueError(f"labels must be {NORMAL} or {ATTACK}, got {sorted(present)}")
    if len(present) < len(_CLASSES):
        balance = split.train_balance
        logger.warning(
            "Random Forest (%s) skipped: the training period has a single class "
            "(%d normal, %d attack window(s)); no model written",
            source,
            balance.normal,
            balance.attack,
        )
        return None

    classifier = RandomForestClassifier(
        n_estimators=settings.n_estimators,
        random_state=settings.random_state,
        class_weight=settings.class_weight,
        n_jobs=1,  # single-threaded: the same input always gives the same forest
    )
    classifier.fit(feature_matrix(train, features), labels)
    logger.info(
        "Random Forest (%s) trained on %d window(s) (%d attack)",
        source,
        len(train),
        int((labels == ATTACK).sum()),
    )
    return RandomForestModel(
        source=source,
        classifier=classifier,
        features=features,
        settings=settings,
        split=split.to_metadata(),
        trained_at=moment,
        versions=_versions(),
    )


def attack_probability(model: RandomForestModel, windows: pd.DataFrame) -> np.ndarray:
    """The probability p of the attack class (label 1) for each window, between 0 and 1.

    ``windows`` is a feature table of the model's log source. ``detect`` flags a window when
    p reaches the configured threshold and maps p to the risk score. No window -> empty array.
    """
    if windows.empty:
        return np.zeros(0, dtype=float)
    proba = model.classifier.predict_proba(feature_matrix(windows, model.features))
    attack_column = list(model.classifier.classes_).index(ATTACK)
    return np.asarray(proba[:, attack_column], dtype=float)


# ---------------------------------------------------------------------------
# CLASSIFICATION: flags, risk score and top feature (ARG-46, FR-ANA-21)
# ---------------------------------------------------------------------------
def check_threshold(threshold: float) -> float:
    """Return ``threshold`` as a float if it is a probability in (0, 1], else ``ValueError``.

    0 is refused because it would flag every window, even those with p = 0.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int | float):
        raise ValueError(f"threshold must be a number, got {threshold!r}")
    if not math.isfinite(threshold):
        raise ValueError(f"threshold must be a finite number, got {threshold!r}")
    if not 0 < threshold <= 1:
        raise ValueError(f"threshold must be in (0, 1], got {threshold!r}")
    return float(threshold)


def risk_score(probability: float) -> int:
    """Map the attack probability p to the 0-100 risk score (FR-ANA-21).

    ``min(100, round(50 + 100 x (p - 0.5)))``: 50 at p = 0.5 (the default threshold,
    "medium"), 75 at p = 0.75 and 100 at p = 1.0. ``round`` is Python's rounding (half to
    even), so the result is stable on every machine. A value outside [0, 1] or NaN is a
    ``ValueError``: ``predict_proba`` never returns one.
    """
    p = float(probability)
    if not 0.0 <= p <= 1.0:  # also False for NaN
        raise ValueError(f"probability must be between 0 and 1, got {probability!r}")
    return int(min(100, round(50 + 100 * (p - 0.5))))


def top_feature(model: RandomForestModel) -> str:
    """The feature with the highest ``feature_importances_`` value (FR-ANA-21).

    The importances belong to the trained forest, not to one window, so every AN-RF alert
    of a model names the same top feature. On a tie the first feature in the model's
    feature order wins (``numpy.argmax``), so the answer never changes between runs.
    """
    importances = np.asarray(model.classifier.feature_importances_, dtype=float)
    return model.features[int(np.argmax(importances))]


def reference_profile(matrix: pd.DataFrame) -> tuple[dict[str, float], dict[str, float]]:
    """Mean and floored standard deviation of each column: what "normal" looks like.

    The floor is the Z-score ``STD_FLOOR``, so one extra event is never a large deviation.
    One row (or none) gives a standard deviation of 0, which the floor replaces.
    """
    mean: dict[str, float] = {}
    spread: dict[str, float] = {}
    for col in matrix.columns:
        name = str(col)
        values = matrix[col].astype(float)
        sd = float(values.std()) if len(values) > 1 else 0.0
        mean[name] = float(values.mean()) if len(values) else 0.0
        floor = STD_FLOOR.get(name, DEFAULT_STD_FLOOR)
        spread[name] = max(sd if math.isfinite(sd) else 0.0, floor)
    return mean, spread


def explain(
    model: RandomForestModel,
    windows: pd.DataFrame,
    flagged: Sequence[bool] | np.ndarray,
    top_n: int = DEFAULT_TOP_N,
) -> list[tuple[FeatureContribution, ...]]:
    """The top features of each flagged window (ARG-72), in the order of ``windows``.

    The forest gives no per-window reason, so each flagged window is compared with the
    windows of the same run that the forest judged normal (p below the threshold):
    deviation = (value - mean) / floored std, and the ranking strength is that absolute
    deviation weighted by ``feature_importances_``. When every window is flagged, all the
    windows are the reference. The model metadata is not changed, so models trained
    before ARG-72 are explained too. Returns one tuple per flagged window.
    """
    mask = np.asarray(flagged, dtype=bool)
    if mask.shape != (len(windows),):
        raise ValueError("flagged must hold one boolean per window")
    matrix = pd.DataFrame(
        feature_matrix(windows, model.features), columns=list(model.features), index=windows.index
    )
    reference = matrix[~mask] if (~mask).any() else matrix
    mean, spread = reference_profile(reference)
    hits = matrix[mask]
    deviations = (hits - pd.Series(mean)) / pd.Series(spread)
    importances = np.asarray(model.classifier.feature_importances_, dtype=float)
    weights = {name: float(w) for name, w in zip(model.features, importances, strict=True)}
    return explain_rows(hits, mean, deviations, weights=weights, top_n=top_n, two_sided=True)


def detect(
    windows: pd.DataFrame,
    model: RandomForestModel | None,
    threshold: float = DEFAULT_THRESHOLD,
    top_n: int = DEFAULT_TOP_N,
) -> pd.DataFrame:
    """Return the windows classified as attack, most probable first, with a risk score.

    A window is flagged when its attack probability p is at least ``threshold`` (default
    0.5, FR-ANA-21). Output columns: ``source_ip``, ``window_start``,
    ``attack_probability``, ``top_feature``, ``risk_score``, then every feature value of
    the model (the evidence) and, when there is at least one hit, the explanation column
    (the top_n features of the window, see ``explain``). Same shape as
    ``zscore.detect()`` and ``iforest.detect()``, so
    ``alert_builder.build_anomaly_alerts(hits, events, RULE_ID)`` builds the AN-RF
    alerts. ``model=None`` (no valid model, see ``load_model``) or no window gives an
    empty table. A bad ``threshold`` raises ``ValueError`` (``check_threshold``), and a
    missing feature column too (``feature_matrix``). The input table is never modified.
    """
    cut = check_threshold(threshold)
    columns = [*KEY_COLUMNS, PROBABILITY_COLUMN, "top_feature", "risk_score"]
    if model is None:
        return pd.DataFrame(columns=columns)
    if windows.empty:
        return pd.DataFrame(columns=[*columns, *model.features])

    scored = windows.copy()
    scored[PROBABILITY_COLUMN] = attack_probability(model, windows)
    flagged = scored[PROBABILITY_COLUMN] >= cut
    hits = scored[flagged].copy()
    hits["top_feature"] = top_feature(model)
    hits["risk_score"] = [risk_score(p) for p in hits[PROBABILITY_COLUMN]]
    if hits.empty:
        return hits[[*columns, *model.features]].reset_index(drop=True)
    hits[EXPLANATION_COLUMN] = explain(model, windows, flagged.to_numpy(), top_n)
    return (
        hits[[*columns, *model.features, EXPLANATION_COLUMN]]
        .sort_values(PROBABILITY_COLUMN, ascending=False, kind="stable")
        .reset_index(drop=True)
    )


# ---------------------------------------------------------------------------
# PERSISTENCE: joblib model + JSON metadata with the SHA-256 (FR-ANA-20)
# ---------------------------------------------------------------------------
def build_metadata(model: RandomForestModel, sha256: str, model_file: str) -> dict[str, Any]:
    """The JSON metadata of a model whose file ``model_file`` has the given SHA-256."""
    return {
        "metadata_version": METADATA_VERSION,
        "rule_id": RULE_ID,
        "source": model.source,
        "model_file": model_file,
        "sha256": sha256,
        "features": list(model.features),
        "classes": list(_CLASSES),
        "trained_at": model.trained_at.isoformat(),
        "hyperparameters": model.settings.to_dict(),
        "split": model.split,
        "versions": dict(model.versions),
    }


def save_model(model: RandomForestModel, model_dir: str | Path) -> SavedModel:
    """Store the model with joblib and its metadata as JSON in ``model_dir`` (created).

    Order matters: the model file is written first, the metadata last. If the run stops in
    between, the old metadata no longer matches the new model file, so ``load_model``
    rejects the pair instead of loading something unchecked. Existing files are replaced.
    """
    paths = model_paths(model_dir, model.source)
    paths.model.parent.mkdir(parents=True, exist_ok=True)

    buffer = io.BytesIO()
    joblib.dump(model.classifier, buffer)
    data = buffer.getvalue()
    checksum = sha256_bytes(data)
    _atomic_write(paths.model, data)

    metadata = build_metadata(model, checksum, paths.model.name)
    text = json.dumps(metadata, indent=2, sort_keys=True, allow_nan=False) + "\n"
    _atomic_write(paths.metadata, text.encode("utf-8"))
    logger.info("Random Forest (%s) saved to %s (sha256 %s)", model.source, paths.model, checksum)
    return SavedModel(source=model.source, paths=paths, sha256=checksum, metadata=metadata)


def train_and_save(
    split: ChronologicalSplit,
    source: str,
    model_dir: str | Path,
    settings: RandomForestSettings | None = None,
    *,
    trained_at: datetime | None = None,
) -> SavedModel | None:
    """Train one source and store it: the call ``argus train`` (ARG-42) makes per source.

    Returns None when ``train_model`` skips the source (nothing is written). Files left by
    an earlier run are never deleted; a warning says that analyze would still load them.
    """
    model = train_model(split, source, settings, trained_at=trained_at)
    if model is None:
        paths = model_paths(model_dir, source)
        if paths.model.exists() or paths.metadata.exists():
            logger.warning(
                "Random Forest (%s): an older model is still in %s and analyze will keep "
                "using it; delete %s and %s to disable the classifier",
                source,
                paths.model.parent,
                paths.model.name,
                paths.metadata.name,
            )
        return None
    return save_model(model, model_dir)


def read_metadata(path: str | Path) -> dict[str, Any]:
    """Read and check a metadata file; any problem raises ``ValueError`` with the reason.

    Checked: valid JSON object, known ``metadata_version``, a 64-hex ``sha256``, a
    non-empty list of feature names, a known ``source`` and the expected model file name.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"metadata {path} cannot be read: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"metadata {path} is not a JSON object")
    if data.get("metadata_version") != METADATA_VERSION:
        raise ValueError(
            f"metadata {path} has version {data.get('metadata_version')!r} "
            f"(expected {METADATA_VERSION})"
        )
    sha = data.get("sha256")
    if not isinstance(sha, str) or _SHA256_HEX.fullmatch(sha) is None:
        raise ValueError(f"metadata {path} has no valid sha256")
    features = data.get("features")
    if (
        not isinstance(features, list)
        or not features
        or not all(isinstance(name, str) for name in features)
    ):
        raise ValueError(f"metadata {path} has no valid feature list")
    source = data.get("source")
    if not isinstance(source, str) or source not in SOURCE_FEATURES:
        raise ValueError(f"metadata {path} names an unknown source {source!r}")
    if data.get("model_file") != f"rf_{source}.joblib":
        raise ValueError(f"metadata {path} names an unexpected model file")
    return data


def _verified_classifier(data: bytes, features: Sequence[str]) -> RandomForestClassifier:
    """Unpickle checksum-verified bytes and check that they really are our classifier."""
    try:
        obj = joblib.load(io.BytesIO(data))
    except Exception as exc:  # a corrupt pickle can raise almost anything
        raise _ModelRejectedError(f"the model file cannot be loaded ({exc})") from exc
    if not isinstance(obj, RandomForestClassifier):
        kind = type(obj).__name__
        raise _ModelRejectedError(f"the model file holds a {kind}, not a Random Forest")
    if getattr(obj, "n_features_in_", None) != len(features):
        raise _ModelRejectedError("the model was fitted on a different number of features")
    if list(getattr(obj, "classes_", [])) != _CLASSES:
        raise _ModelRejectedError("the model does not predict normal (0) and attack (1)")
    return obj


def _model_from_metadata(
    source: str, classifier: RandomForestClassifier, metadata: dict[str, Any]
) -> RandomForestModel:
    hyper = metadata.get("hyperparameters")
    split = metadata.get("split")
    versions = metadata.get("versions")
    try:
        settings = RandomForestSettings(**hyper) if isinstance(hyper, dict) else None
        trained_at = datetime.fromisoformat(str(metadata.get("trained_at")))
    except (TypeError, ValueError) as exc:
        raise _ModelRejectedError(f"the metadata is inconsistent ({exc})") from exc
    if settings is None or not isinstance(split, dict) or not isinstance(versions, dict):
        raise _ModelRejectedError("the metadata lacks hyperparameters, split or versions")
    if trained_at.tzinfo is None:
        raise _ModelRejectedError("the metadata training time has no time zone")
    return RandomForestModel(
        source=source,
        classifier=classifier,
        features=tuple(metadata["features"]),
        settings=settings,
        split=split,
        trained_at=trained_at.astimezone(UTC),
        versions={str(k): str(v) for k, v in versions.items()},
        sha256=str(metadata["sha256"]),
    )


def load_model(
    model_dir: str | Path,
    source: str,
    features: Sequence[str] | None = None,
) -> RandomForestModel | None:
    """Load the model of ``source`` only if it is intact and compatible (FR-ANA-20).

    ``features`` is the feature list analyze computes now (default: the list of
    ``features.py`` for this source). The checks, in this order, before anything is
    unpickled:
        1. the metadata file exists and is valid (``read_metadata``) for this source;
        2. its feature list equals ``features`` (same names, same order);
        3. the SHA-256 of the model file's bytes equals the metadata's ``sha256``.
    Only then are those same bytes unpickled and checked to be a two-class Random Forest
    with the right number of features. Any failure logs a warning and returns None, so
    analyze skips the classifier and continues (FR-ANA-19). A different scikit-learn
    version only logs a warning; ``uv.lock`` keeps the version fixed.
    """
    expected = tuple(_check_source(source) if features is None else features)
    paths = model_paths(model_dir, source)
    try:
        if not paths.metadata.is_file() and not paths.model.is_file():
            raise _ModelRejectedError(f"no model found in {paths.model.parent}")
        try:
            metadata = read_metadata(paths.metadata)
        except ValueError as exc:
            raise _ModelRejectedError(str(exc)) from exc
        if metadata["source"] != source:
            raise _ModelRejectedError(f"the metadata belongs to the {metadata['source']!r} source")
        if tuple(metadata["features"]) != expected:
            raise _ModelRejectedError(
                f"feature list changed: model has {metadata['features']}, "
                f"analyze has {list(expected)}"
            )
        try:
            data = paths.model.read_bytes()
        except OSError as exc:
            raise _ModelRejectedError(f"the model file cannot be read ({exc})") from exc
        actual = sha256_bytes(data)
        if actual != metadata["sha256"]:
            raise _ModelRejectedError(
                f"SHA-256 mismatch: the model file has {actual}, "
                f"the metadata expects {metadata['sha256']} (modified or corrupted file)"
            )
        classifier = _verified_classifier(data, expected)
        model = _model_from_metadata(source, classifier, metadata)
    except _ModelRejectedError as exc:
        logger.warning("Random Forest (%s) skipped: %s", source, exc)
        return None

    trained_with = model.versions.get("scikit-learn")
    if trained_with != sklearn.__version__:
        logger.warning(
            "Random Forest (%s) was trained with scikit-learn %s, running %s",
            source,
            trained_with,
            sklearn.__version__,
        )
    logger.info("Random Forest (%s) loaded from %s (sha256 verified)", source, paths.model)
    return model
