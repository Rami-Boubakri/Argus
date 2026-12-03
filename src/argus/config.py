"""Load and validate centralized ARGUS configuration."""

from __future__ import annotations

import math
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from argus.analytics.features import AUTH_FEATURES, WEB_FEATURES
from argus.models.schema import MitreTechnique


@dataclass(frozen=True)
class IngestionConfig:
    source_timezone: str = "UTC"
    rejected_path: str = "data/rejected.jsonl"


@dataclass(frozen=True)
class DetectionConfig:
    window_minutes: int = 5
    dedup_minutes: int = 15


@dataclass(frozen=True)
class ZScoreConfig:
    threshold: float = 3.0
    min_baseline_windows: int = 30
    min_ratio_volume: int = 5


@dataclass(frozen=True)
class IForestConfig:
    contamination: float = 0.005
    min_train_windows: int = 30
    n_estimators: int = 200
    random_state: int = 42


@dataclass(frozen=True)
class RandomForestConfig:
    """``[analytics.random_forest]``: the supervised classifier (FR-ANA-16..21, OI-12).

    ``class_weight`` is a string because TOML has no null: ``"none"`` means no weighting.
    """

    model_dir: str = "models"
    threshold: float = 0.5
    n_estimators: int = 200
    random_state: int = 42
    class_weight: str = "balanced"
    train_fraction: float = 0.7
    min_windows: int = 30


CLASS_WEIGHTS = ("balanced", "balanced_subsample", "none")

_BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
_PASSWORD_SPRAYING = MitreTechnique("TA0006", "Credential Access", "T1110.003", "Password Spraying")
_ACTIVE_SCANNING = MitreTechnique("TA0043", "Reconnaissance", "T1595", "Active Scanning")

# Default MITRE technique of an anomaly alert, chosen by its top feature. A feature that
# is not listed leaves the alert untagged. Read-only on purpose (a frozen config must not
# hold a dict that anyone can change).
DEFAULT_ANOMALY_MITRE: Mapping[str, MitreTechnique] = MappingProxyType(
    {
        "failed_count": _BRUTE_FORCE,
        "distinct_users": _PASSWORD_SPRAYING,
        "ratio_4xx": _ACTIVE_SCANNING,
        "count_404": _ACTIVE_SCANNING,
        "distinct_urls": _ACTIVE_SCANNING,
        "sensitive_path_hits": _ACTIVE_SCANNING,
    }
)

_MITRE_FEATURES = frozenset(AUTH_FEATURES) | frozenset(WEB_FEATURES)
_MITRE_KEYS = ("tactic_id", "tactic_name", "technique_id", "technique_name")


@dataclass(frozen=True)
class AnalyticsConfig:
    zscore: ZScoreConfig = field(default_factory=ZScoreConfig)
    iforest: IForestConfig = field(default_factory=IForestConfig)
    random_forest: RandomForestConfig = field(default_factory=RandomForestConfig)
    mitre: Mapping[str, MitreTechnique] = field(default_factory=lambda: DEFAULT_ANOMALY_MITRE)


@dataclass(frozen=True)
class GeoIPConfig:
    country_db: str = "data/GeoLite2-Country.mmdb"
    asn_db: str = "data/GeoLite2-ASN.mmdb"


@dataclass(frozen=True)
class ArgusConfig:
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    analytics: AnalyticsConfig = field(default_factory=AnalyticsConfig)
    geoip: GeoIPConfig = field(default_factory=GeoIPConfig)


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    """Return a TOML table or an empty table when missing."""
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"Configuration section {name!r} must be a table")
    return value


def _mitre_map(analytics: dict[str, Any]) -> Mapping[str, MitreTechnique]:
    """The {top_feature: MitreTechnique} map from [analytics.mitre.<feature>] tables."""
    if "mitre" not in analytics:
        return DEFAULT_ANOMALY_MITRE
    result: dict[str, MitreTechnique] = {}
    for feature, entry in _section(analytics, "mitre").items():
        name = f"analytics.mitre.{feature}"
        if feature not in _MITRE_FEATURES:
            raise ValueError(
                f"{name} is not a known feature (one of {', '.join(sorted(_MITRE_FEATURES))})"
            )
        if not isinstance(entry, dict):
            raise ValueError(f"{name} must be a table with {', '.join(_MITRE_KEYS)}")
        unknown = sorted(set(entry) - set(_MITRE_KEYS))
        if unknown:
            raise ValueError(f"{name} has unknown keys: {', '.join(unknown)}")
        missing = [key for key in _MITRE_KEYS if key not in entry]
        if missing:
            raise ValueError(f"{name} is missing: {', '.join(missing)}")
        try:
            result[feature] = MitreTechnique(*(entry[key] for key in _MITRE_KEYS))
        except ValueError as exc:  # SchemaError is a ValueError
            raise ValueError(f"{name}: {exc}") from None
    return MappingProxyType(result)


def _validate(config: ArgusConfig) -> None:
    """Validate configuration values and reject invalid types."""

    def positive_int(value: object, name: str) -> None:
        if type(value) is not int or value <= 0:
            raise ValueError(f"{name} must be a positive integer")

    def nonempty_string(value: object, name: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    # Ingestion configuration
    nonempty_string(config.ingestion.source_timezone, "source_timezone")

    try:
        ZoneInfo(config.ingestion.source_timezone)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise ValueError("Invalid source_timezone") from exc

    nonempty_string(config.ingestion.rejected_path, "rejected_path")

    # Detection configuration
    positive_int(config.detection.window_minutes, "window_minutes")
    positive_int(config.detection.dedup_minutes, "dedup_minutes")

    # Z-score configuration
    positive_int(
        config.analytics.zscore.min_baseline_windows,
        "min_baseline_windows",
    )
    positive_int(
        config.analytics.zscore.min_ratio_volume,
        "min_ratio_volume",
    )

    threshold = config.analytics.zscore.threshold
    if type(threshold) not in (int, float) or not math.isfinite(threshold) or threshold <= 0:
        raise ValueError("Z-score threshold must be a finite positive number")

    # Isolation Forest configuration
    positive_int(
        config.analytics.iforest.min_train_windows,
        "min_train_windows",
    )
    positive_int(
        config.analytics.iforest.n_estimators,
        "n_estimators",
    )

    contamination = config.analytics.iforest.contamination
    if (
        type(contamination) not in (int, float)
        or not math.isfinite(contamination)
        or not (0 < contamination <= 0.5)
    ):
        raise ValueError("Isolation Forest contamination must be in (0, 0.5]")

    if type(config.analytics.iforest.random_state) is not int:
        raise ValueError("random_state must be an integer")

    if config.analytics.iforest.random_state < 0:
        raise ValueError("random_state must be non-negative")

    # Random Forest configuration
    forest = config.analytics.random_forest
    nonempty_string(forest.model_dir, "model_dir")
    positive_int(forest.n_estimators, "Random Forest n_estimators")
    positive_int(forest.min_windows, "Random Forest min_windows")

    if type(forest.random_state) is not int or forest.random_state < 0:
        raise ValueError("Random Forest random_state must be a non-negative integer")

    if forest.class_weight not in CLASS_WEIGHTS:
        raise ValueError(f"class_weight must be one of: {', '.join(CLASS_WEIGHTS)}")

    rf_threshold = forest.threshold
    if (
        type(rf_threshold) not in (int, float)
        or not math.isfinite(rf_threshold)
        or not (0 < rf_threshold <= 1)
    ):
        raise ValueError("Random Forest threshold must be in (0, 1]")

    train_fraction = forest.train_fraction
    if (
        type(train_fraction) not in (int, float)
        or not math.isfinite(train_fraction)
        or not (0 < train_fraction < 1)
    ):
        raise ValueError("train_fraction must be strictly between 0 and 1")

    # GeoIP configuration
    nonempty_string(config.geoip.country_db, "country_db")
    nonempty_string(config.geoip.asn_db, "asn_db")


def load_config(path: str | Path = "argus.toml") -> ArgusConfig:
    """Load TOML configuration, apply defaults, and validate values."""
    config_path = Path(path)

    if not config_path.exists():
        config = ArgusConfig()
        _validate(config)
        return config

    with config_path.open("rb") as file:
        data = tomllib.load(file)

    # TOML is dynamically typed; runtime validation follows construction.
    ingestion = _section(data, "ingestion")
    detection = _section(data, "detection")
    analytics = _section(data, "analytics")
    geoip = _section(data, "geoip")

    config = ArgusConfig(
        ingestion=IngestionConfig(**ingestion),
        detection=DetectionConfig(**detection),
        analytics=AnalyticsConfig(
            zscore=ZScoreConfig(**_section(analytics, "zscore")),
            iforest=IForestConfig(**_section(analytics, "iforest")),
            random_forest=RandomForestConfig(**_section(analytics, "random_forest")),
            mitre=_mitre_map(analytics),
        ),
        geoip=GeoIPConfig(**geoip),
    )

    _validate(config)
    return config
