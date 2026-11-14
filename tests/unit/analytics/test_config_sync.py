"""Guard: analytics constants, config.py defaults and argus.toml must agree.

The detectors keep module constants as safe defaults (tests, demo), while the
CLI passes values from argus.toml. If someone changes one place but not the
others, this test fails so the drift is caught in CI, not in a lab run.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from argus.analytics import iforest, zscore
from argus.config import ArgusConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[3]  # tests/unit/analytics -> repo root


@pytest.fixture(params=["defaults", "argus.toml"])
def config(request: pytest.FixtureRequest) -> ArgusConfig:
    """Check both the dataclass defaults and the real argus.toml file."""
    if request.param == "defaults":
        return ArgusConfig()
    return load_config(REPO_ROOT / "argus.toml")


def test_zscore_constants_match_config(config: ArgusConfig) -> None:
    z = config.analytics.zscore
    assert z.threshold == zscore.DEFAULT_THRESHOLD
    assert z.min_baseline_windows == zscore.MIN_BASELINE_WINDOWS
    assert z.min_ratio_volume == zscore.MIN_RATIO_VOLUME


def test_iforest_constants_match_config(config: ArgusConfig) -> None:
    f = config.analytics.iforest
    assert f.contamination == iforest.DEFAULT_CONTAMINATION
    assert f.min_train_windows == iforest.MIN_TRAIN_WINDOWS
    assert f.n_estimators == iforest.N_ESTIMATORS
    assert f.random_state == iforest.RANDOM_STATE
