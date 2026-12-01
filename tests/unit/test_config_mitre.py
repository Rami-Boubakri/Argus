"""Unit tests for the [analytics.mitre] part of argus.config (ARG-37)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from argus.analytics.alert_builder import build_anomaly_alerts
from argus.analytics.features import AUTH_FEATURES, WEB_FEATURES
from argus.config import DEFAULT_ANOMALY_MITRE, ArgusConfig, load_config
from argus.models.schema import Event, MitreTechnique

SHIPPED = Path(__file__).resolve().parents[2] / "argus.toml"

VALID = """
[analytics.mitre.failed_count]
tactic_id = "TA0006"
tactic_name = "Credential Access"
technique_id = "T1110.001"
technique_name = "Password Guessing"
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "argus.toml"
    path.write_text(text, encoding="utf-8")
    return path


# --- defaults ----------------------------------------------------------------------
def test_default_map_follows_the_agreed_table() -> None:
    m = DEFAULT_ANOMALY_MITRE
    assert (m["failed_count"].technique_id, m["failed_count"].tactic_id) == ("T1110", "TA0006")
    assert m["distinct_users"].technique_id == "T1110.003"
    for feature in ("ratio_4xx", "count_404", "distinct_urls", "sensitive_path_hits"):
        assert (m[feature].technique_id, m[feature].tactic_id) == ("T1595", "TA0043")


def test_default_map_only_uses_real_feature_names() -> None:
    assert set(DEFAULT_ANOMALY_MITRE) <= set(AUTH_FEATURES) | set(WEB_FEATURES)


def test_untagged_features_are_not_in_the_default_map() -> None:
    for feature in ("success_count", "failure_ratio", "request_count", "mean_url_length"):
        assert feature not in DEFAULT_ANOMALY_MITRE


def test_config_default_is_the_default_map() -> None:
    assert ArgusConfig().analytics.mitre == DEFAULT_ANOMALY_MITRE


def test_default_map_is_read_only() -> None:
    with pytest.raises(TypeError):
        DEFAULT_ANOMALY_MITRE["failed_count"] = None  # type: ignore[index]


def test_missing_file_still_equals_the_default_config() -> None:
    assert load_config("does-not-exist.toml") == ArgusConfig()


def test_shipped_file_equals_the_default_config() -> None:
    config = load_config(SHIPPED)
    assert config == ArgusConfig()
    assert dict(config.analytics.mitre) == dict(DEFAULT_ANOMALY_MITRE)


# --- loading -----------------------------------------------------------------------
def test_file_without_mitre_keeps_the_defaults(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, "[analytics.zscore]\nthreshold = 4.0\n"))
    assert config.analytics.mitre == DEFAULT_ANOMALY_MITRE
    assert config.analytics.zscore.threshold == 4.0


def test_mitre_section_replaces_the_defaults(tmp_path: Path) -> None:
    mitre = load_config(write(tmp_path, VALID)).analytics.mitre
    assert list(mitre) == ["failed_count"]
    assert mitre["failed_count"].technique_id == "T1110.001"


def test_mitre_does_not_disturb_the_other_sections(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, VALID + "\n[analytics.iforest]\nrandom_state = 7\n"))
    assert config.analytics.iforest.random_state == 7
    assert config.analytics.zscore == ArgusConfig().analytics.zscore


def test_loaded_map_is_read_only(tmp_path: Path) -> None:
    mitre = load_config(write(tmp_path, VALID)).analytics.mitre
    with pytest.raises(TypeError):
        mitre["failed_count"] = None  # type: ignore[index]


# --- errors name the key -----------------------------------------------------------
def test_unknown_feature(tmp_path: Path) -> None:
    text = VALID.replace("failed_count", "failed_cuont")
    with pytest.raises(ValueError, match=r"analytics\.mitre\.failed_cuont is not a known"):
        load_config(write(tmp_path, text))


def test_entry_must_be_a_table(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"analytics\.mitre\.failed_count must be a table"):
        load_config(write(tmp_path, "[analytics.mitre]\nfailed_count = 'T1110'\n"))


def test_unknown_key(tmp_path: Path) -> None:
    text = VALID + 'technique_nam = "typo"\n'
    with pytest.raises(ValueError, match="unknown keys: technique_nam"):
        load_config(write(tmp_path, text))


def test_missing_key(tmp_path: Path) -> None:
    text = VALID.replace('technique_name = "Password Guessing"\n', "")
    with pytest.raises(ValueError, match="is missing: technique_name"):
        load_config(write(tmp_path, text))


@pytest.mark.parametrize(
    ("old", "new"),
    [('"TA0006"', '"credential"'), ('"T1110.001"', '"brute"'), ('"Password Guessing"', "5")],
)
def test_invalid_value(tmp_path: Path, old: str, new: str) -> None:
    with pytest.raises(ValueError, match=r"analytics\.mitre\.failed_count:"):
        load_config(write(tmp_path, VALID.replace(old, new)))


def test_mitre_must_be_a_table(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="'mitre' must be a table"):
        load_config(write(tmp_path, "[analytics]\nmitre = 1\n"))


def test_empty_mitre_section_tags_nothing(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, "[analytics.mitre]\n")).analytics.mitre == {}


# --- wiring into the alert builder -------------------------------------------------
def test_config_map_tags_anomaly_alerts() -> None:
    start = pd.Timestamp("2026-11-01T08:00Z")
    ip = "203.0.113.66"
    events = [
        Event(
            timestamp=(start + pd.Timedelta(minutes=m)).to_pydatetime(),
            dataset="system.auth",
            action="ssh_login",
            original=f"raw +{m}",
            source_ip=ip,
        )
        for m in (1, 6)
    ]
    base = {
        "source_ip": ip,
        "z_max": 8.0,
        "risk_score": 90,
        "failed_count": 150,
        "success_count": 0,
        "distinct_users": 8,
        "failure_ratio": 1.0,
    }
    hits = pd.DataFrame(
        [
            {**base, "window_start": start, "top_feature": "failed_count"},
            {
                **base,
                "window_start": start + pd.Timedelta(minutes=5),
                "top_feature": "failure_ratio",
            },
        ]
    )
    mitre = load_config(SHIPPED).analytics.mitre
    first, second = sorted(
        build_anomaly_alerts(hits, events, "AN-ZSCORE", mitre=mitre), key=lambda a: a.start
    )
    assert first.mitre == MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
    assert second.mitre is None  # failure_ratio is not in the map
