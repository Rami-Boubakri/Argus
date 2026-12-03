"""Tests for the [analytics.random_forest] section: file and code defaults agree (ARG-42, OI-12)."""

from __future__ import annotations

import tomllib
from dataclasses import asdict
from pathlib import Path

import pytest

from argus.analytics import labeling, random_forest
from argus.config import CLASS_WEIGHTS, ArgusConfig, RandomForestConfig, load_config

SHIPPED = Path(__file__).resolve().parents[2] / "argus.toml"


def shipped_section() -> dict[str, object]:
    with SHIPPED.open("rb") as file:
        data = tomllib.load(file)
    section: dict[str, object] = data["analytics"]["random_forest"]
    return section


def test_argus_toml_and_the_code_defaults_agree() -> None:
    """FR-CFG-03: the shipped file holds exactly the defaults of RandomForestConfig."""
    assert shipped_section() == asdict(RandomForestConfig())
    assert load_config(SHIPPED) == ArgusConfig()


def test_defaults_are_the_values_of_the_random_forest_module() -> None:
    """FR-ANA-16..21: one agreed value, written once in the code and once in the file."""
    defaults = RandomForestConfig()

    assert defaults.model_dir == random_forest.DEFAULT_MODEL_DIR == "models"
    assert defaults.threshold == random_forest.DEFAULT_THRESHOLD == 0.5
    assert defaults.n_estimators == random_forest.N_ESTIMATORS == 200
    assert defaults.random_state == random_forest.RANDOM_STATE == 42
    assert defaults.class_weight == random_forest.CLASS_WEIGHT == "balanced"
    assert defaults.train_fraction == labeling.DEFAULT_TRAIN_FRACTION == 0.7
    assert defaults.min_windows == random_forest.MIN_TRAIN_WINDOWS == 30


def test_class_weights_cover_the_values_of_the_model() -> None:
    assert set(CLASS_WEIGHTS) == {"balanced", "balanced_subsample", "none"}


def test_a_missing_section_keeps_the_defaults(tmp_path: Path) -> None:
    path = tmp_path / "argus.toml"
    path.write_text("[detection]\nwindow_minutes = 10\n", encoding="utf-8")

    assert load_config(path).analytics.random_forest == RandomForestConfig()


@pytest.mark.parametrize("class_weight", CLASS_WEIGHTS)
def test_every_class_weight_is_accepted(tmp_path: Path, class_weight: str) -> None:
    path = tmp_path / "argus.toml"
    path.write_text(
        f'[analytics.random_forest]\nclass_weight = "{class_weight}"\n', encoding="utf-8"
    )

    assert load_config(path).analytics.random_forest.class_weight == class_weight


def test_integer_thresholds_and_fractions_are_numbers(tmp_path: Path) -> None:
    path = tmp_path / "argus.toml"
    path.write_text("[analytics.random_forest]\nthreshold = 1\n", encoding="utf-8")

    assert load_config(path).analytics.random_forest.threshold == 1
