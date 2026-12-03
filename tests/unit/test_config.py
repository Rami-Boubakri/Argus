"""Tests for centralized ARGUS configuration."""

from pathlib import Path

import pytest

from argus.config import ArgusConfig, load_config


def write_config(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "argus.toml"
    path.write_text(content, encoding="utf-8")
    return path


def test_default_config_when_file_missing(tmp_path: Path) -> None:
    config = load_config(tmp_path / "missing.toml")
    assert config == ArgusConfig()


def test_load_valid_config(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        '[ingestion]\nsource_timezone = "UTC"\n'
        "[detection]\nwindow_minutes = 10\n"
        "[analytics.zscore]\nthreshold = 4.0\n"
        "[analytics.iforest]\ncontamination = 0.01\n"
        '[analytics.random_forest]\nmodel_dir = "rf"\nthreshold = 0.8\n'
        'class_weight = "none"\n',
    )
    config = load_config(path)

    assert config.detection.window_minutes == 10
    assert config.analytics.zscore.threshold == 4.0
    assert config.analytics.iforest.contamination == 0.01
    assert config.detection.dedup_minutes == 15
    assert config.analytics.random_forest.model_dir == "rf"
    assert config.analytics.random_forest.threshold == 0.8
    assert config.analytics.random_forest.class_weight == "none"
    assert config.analytics.random_forest.n_estimators == 200


def test_reject_invalid_timezone(tmp_path: Path) -> None:
    path = write_config(tmp_path, '[ingestion]\nsource_timezone = "Invalid/Zone"\n')
    with pytest.raises(ValueError, match="source_timezone"):
        load_config(path)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[detection]\nwindow_minutes = 0\n", "window_minutes"),
        ("[detection]\ndedup_minutes = -1\n", "dedup_minutes"),
        ("[detection]\nwindow_minutes = true\n", "window_minutes"),
        ('[detection]\nwindow_minutes = "five"\n', "window_minutes"),
        ("[analytics.zscore]\nthreshold = -3.0\n", "threshold"),
        ("[analytics.zscore]\nthreshold = true\n", "threshold"),
        ("[analytics.iforest]\ncontamination = 0.8\n", "contamination"),
        ("[analytics.iforest]\ncontamination = 0.0\n", "contamination"),
        ('[ingestion]\nrejected_path = ""\n', "rejected_path"),
        ('[geoip]\ncountry_db = ""\n', "country_db"),
        ("[analytics.iforest]\nrandom_state = true\n", "random_state"),
        ("[analytics.iforest]\nrandom_state = -1\n", "random_state"),
        ('[analytics.random_forest]\nmodel_dir = ""\n', "model_dir"),
        ("[analytics.random_forest]\nthreshold = 0\n", "threshold"),
        ("[analytics.random_forest]\nthreshold = 1.5\n", "threshold"),
        ("[analytics.random_forest]\nthreshold = true\n", "threshold"),
        ("[analytics.random_forest]\nthreshold = nan\n", "threshold"),
        ("[analytics.random_forest]\nn_estimators = 0\n", "n_estimators"),
        ("[analytics.random_forest]\nmin_windows = -1\n", "min_windows"),
        ("[analytics.random_forest]\nrandom_state = -1\n", "random_state"),
        ("[analytics.random_forest]\nrandom_state = 4.2\n", "random_state"),
        ('[analytics.random_forest]\nclass_weight = "heavy"\n', "class_weight"),
        ("[analytics.random_forest]\nclass_weight = 1\n", "class_weight"),
        ("[analytics.random_forest]\ntrain_fraction = 1.0\n", "train_fraction"),
        ("[analytics.random_forest]\ntrain_fraction = 0\n", "train_fraction"),
        ("[analytics.random_forest]\ntrain_fraction = inf\n", "train_fraction"),
        ('[analytics.random_forest]\ntrain_fraction = "0.7"\n', "train_fraction"),
    ],
)
def test_reject_invalid_values(tmp_path: Path, content: str, message: str) -> None:
    path = write_config(tmp_path, content)
    with pytest.raises(ValueError, match=message):
        load_config(path)


def test_reject_invalid_section(tmp_path: Path) -> None:
    path = write_config(tmp_path, 'detection = "invalid"\n')
    with pytest.raises(ValueError, match="detection"):
        load_config(path)


def test_reject_malformed_toml(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[detection\nwindow_minutes = 5")
    with pytest.raises(ValueError):
        load_config(path)


def test_reject_unknown_random_forest_key(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[analytics.random_forest]\ntrees = 5\n")
    with pytest.raises(TypeError, match="trees"):
        load_config(path)


def test_reject_random_forest_section_that_is_not_a_table(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[analytics]\nrandom_forest = 1\n")
    with pytest.raises(ValueError, match="random_forest"):
        load_config(path)
