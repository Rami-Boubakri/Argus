"""Unit tests for argus.analytics.random_forest (ARG-45 training, ARG-46 classification)."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.metadata
import io
import json
import logging
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import joblib  # type: ignore[import-untyped, unused-ignore]
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from argus.analytics import random_forest as rf
from argus.analytics.features import AUTH_FEATURES, WEB_FEATURES
from argus.analytics.labeling import (
    ChronologicalSplit,
    ClassBalance,
    build_training_set,
    chronological_split,
)
from argus.analytics.random_forest import (
    ModelPaths,
    RandomForestModel,
    RandomForestSettings,
    attack_probability,
    feature_matrix,
    load_model,
    model_paths,
    read_metadata,
    save_model,
    sha256_bytes,
    sha256_file,
    train_and_save,
    train_model,
)

T0 = pd.Timestamp("2026-11-01T08:00:00Z")
NORMAL_IP = "192.168.56.20"
BRUTE_IP = "203.0.113.66"
SCAN_IP = "198.51.100.23"
TRAINED_AT = datetime(2026, 11, 2, 9, 30, tzinfo=UTC)
FAST = RandomForestSettings(n_estimators=10)  # small forests keep the tests quick


# ---------------------------------------------------------------------------
# HELPERS: hand-made, labelled auth and web windows
# ---------------------------------------------------------------------------
def at(i: int) -> pd.Timestamp:
    return T0 + pd.Timedelta(minutes=5 * i)


def auth_windows(n: int = 100, attacks: frozenset[int] = frozenset()) -> pd.DataFrame:
    """One auth window per 5 minutes; the indexes in ``attacks`` are brute-force windows."""
    rows = []
    for i in range(n):
        if i in attacks:
            values = {"failed_count": 60 + i % 7, "success_count": 0, "distinct_users": 8}
            rows.append({"source_ip": BRUTE_IP, "window_start": at(i), **values})
        else:
            values = {"failed_count": i % 2, "success_count": 1 + i % 3, "distinct_users": 1}
            rows.append({"source_ip": NORMAL_IP, "window_start": at(i), **values})
    frame = pd.DataFrame(rows, columns=["source_ip", "window_start", *AUTH_FEATURES[:3]])
    total = frame["failed_count"] + frame["success_count"]
    frame["failure_ratio"] = frame["failed_count"] / total
    return frame


def web_windows(n: int = 100, attacks: frozenset[int] = frozenset()) -> pd.DataFrame:
    rows = []
    for i in range(n):
        scan = i in attacks
        rows.append(
            {
                "source_ip": SCAN_IP if scan else NORMAL_IP,
                "window_start": at(i),
                "request_count": 400 if scan else 5 + i % 4,
                "distinct_urls": 350 if scan else 3,
                "ratio_4xx": 0.9 if scan else 0.0,
                "count_404": 300 if scan else 0,
                "distinct_user_agents": 1,
                "mean_url_length": 40.0 if scan else 12.0,
                "sensitive_path_hits": 50 if scan else 0,
            }
        )
    return pd.DataFrame(rows)


def labels_for(ip: str, spans: list[tuple[int, int]]) -> pd.DataFrame:
    """Ground truth rows covering the windows ``first..last`` (inclusive) of ``ip``."""
    return pd.DataFrame(
        {
            "source_ip": [ip] * len(spans),
            "start_utc": [at(first).isoformat() for first, _ in spans],
            "end_utc": [(at(last) + pd.Timedelta(minutes=4)).isoformat() for _, last in spans],
        }
    )


ATTACKS = frozenset([*range(40, 46), *range(85, 90)])  # attacks in both train and test
SPANS = [(40, 45), (85, 89)]


def auth_split(n: int = 100, attacks: frozenset[int] = ATTACKS) -> ChronologicalSplit:
    spans = SPANS if attacks == ATTACKS else []
    return build_training_set(auth_windows(n, attacks), labels_for(BRUTE_IP, spans))


def web_split() -> ChronologicalSplit:
    return build_training_set(web_windows(100, ATTACKS), labels_for(SCAN_IP, SPANS))


@pytest.fixture(scope="module")
def auth_model() -> RandomForestModel:
    model = train_model(auth_split(), "auth", trained_at=TRAINED_AT)
    assert model is not None
    return model


@pytest.fixture
def saved(tmp_path: Path, auth_model: RandomForestModel) -> rf.SavedModel:
    return save_model(auth_model, tmp_path / "models")


def rewrite_metadata(paths: ModelPaths, **changes: Any) -> None:
    data = json.loads(paths.metadata.read_text(encoding="utf-8"))
    data.update(changes)
    paths.metadata.write_text(json.dumps(data), encoding="utf-8")


def replace_model(paths: ModelPaths, obj: object) -> None:
    """Swap in another pickled object and give it a MATCHING checksum (a "valid" pair)."""
    buffer = io.BytesIO()
    joblib.dump(obj, buffer)
    paths.model.write_bytes(buffer.getvalue())
    rewrite_metadata(paths, sha256=sha256_file(paths.model))


def warnings_of(caplog: pytest.LogCaptureFixture) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)


# ---------------------------------------------------------------------------
# SETTINGS
# ---------------------------------------------------------------------------
def test_settings_defaults_are_the_agreed_values() -> None:
    settings = RandomForestSettings()

    assert settings.to_dict() == {
        "n_estimators": 200,
        "random_state": 42,
        "class_weight": "balanced",
        "min_windows": 30,
    }
    assert (rf.N_ESTIMATORS, rf.RANDOM_STATE, rf.CLASS_WEIGHT) == (200, 42, "balanced")
    assert rf.MIN_TRAIN_WINDOWS == 30
    assert rf.RULE_ID == "AN-RF"


@pytest.mark.parametrize("weight", ["balanced", "balanced_subsample", None])
def test_settings_accept_every_supported_class_weight(weight: rf.ClassWeight) -> None:
    assert RandomForestSettings(class_weight=weight).class_weight == weight


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"n_estimators": 0}, "n_estimators"),
        ({"n_estimators": 2.5}, "n_estimators"),
        ({"n_estimators": True}, "n_estimators"),
        ({"min_windows": 0}, "min_windows"),
        ({"random_state": -1}, "random_state"),
        ({"random_state": "42"}, "random_state"),
        ({"class_weight": "even"}, "class_weight"),
    ],
)
def test_settings_reject_invalid_values(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        RandomForestSettings(**changes)


# ---------------------------------------------------------------------------
# PATHS AND CHECKSUMS
# ---------------------------------------------------------------------------
def test_model_paths_name_one_model_and_one_metadata_file_per_source(tmp_path: Path) -> None:
    assert model_paths(tmp_path, "auth") == ModelPaths(
        tmp_path / "rf_auth.joblib", tmp_path / "rf_auth.json"
    )
    assert model_paths(str(tmp_path), "web").model == tmp_path / "rf_web.joblib"


@pytest.mark.parametrize("source", ["syslog", "../auth", "", "AUTH"])
def test_unknown_sources_are_rejected(tmp_path: Path, source: str) -> None:
    with pytest.raises(ValueError, match="unknown log source"):
        model_paths(tmp_path, source)


def test_sha256_helpers_match_hashlib(tmp_path: Path) -> None:
    data = b"argus" * 300_000  # bigger than one hashing chunk
    path = tmp_path / "blob.bin"
    path.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()

    assert sha256_bytes(data) == expected
    assert sha256_file(path) == expected
    assert sha256_file(str(path)) == expected
    assert sha256_bytes(b"abc").startswith("ba7816bf")


def test_atomic_write_keeps_the_old_file_when_the_rename_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "rf_auth.joblib"
    target.write_bytes(b"old")

    def broken_replace(src: object, dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        rf._atomic_write(target, b"new")

    assert target.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["rf_auth.joblib"]  # no temp file


# ---------------------------------------------------------------------------
# FEATURE MATRIX
# ---------------------------------------------------------------------------
def test_feature_matrix_follows_the_feature_order_and_cleans_bad_values() -> None:
    windows = pd.DataFrame(
        {
            "b": [1, "oops", np.inf],
            "a": [0.5, None, -np.inf],
            "ignored": [9, 9, 9],
        }
    )
    before = windows.copy()

    matrix = feature_matrix(windows, ["a", "b"])

    assert matrix.dtype == float
    assert matrix.tolist() == [[0.5, 1.0], [0.0, 0.0], [0.0, 0.0]]
    pd.testing.assert_frame_equal(windows, before)  # the input is untouched


def test_feature_matrix_of_no_window_has_the_right_shape() -> None:
    empty = pd.DataFrame(columns=AUTH_FEATURES)

    assert feature_matrix(empty, AUTH_FEATURES).shape == (0, len(AUTH_FEATURES))


def test_feature_matrix_requires_every_feature_column() -> None:
    with pytest.raises(ValueError, match="failure_ratio"):
        feature_matrix(auth_windows(3).drop(columns="failure_ratio"), AUTH_FEATURES)


# ---------------------------------------------------------------------------
# TRAINING
# ---------------------------------------------------------------------------
def test_train_model_uses_the_agreed_hyperparameters(auth_model: RandomForestModel) -> None:
    forest = auth_model.classifier

    assert isinstance(forest, RandomForestClassifier)
    assert forest.n_estimators == 200
    assert forest.random_state == 42
    assert forest.class_weight == "balanced"
    assert forest.n_jobs == 1
    assert list(forest.classes_) == [0, 1]
    assert auth_model.source == "auth"
    assert auth_model.features == tuple(AUTH_FEATURES)
    assert auth_model.settings == RandomForestSettings()
    assert auth_model.trained_at == TRAINED_AT
    assert auth_model.sha256 is None


def test_train_model_learns_only_from_the_training_period(auth_model: RandomForestModel) -> None:
    split = auth_split()
    flipped = dataclasses.replace(split, test=split.test.assign(label=1 - split.test["label"]))
    model = train_model(flipped, "auth", trained_at=TRAINED_AT)
    assert model is not None
    matrix = feature_matrix(auth_windows(100, ATTACKS), AUTH_FEATURES)

    assert auth_model.split == split.to_metadata()
    assert len(split.train) == 70 and len(split.test) == 30
    # the test labels were inverted, yet the forest is the same: it never saw them
    np.testing.assert_array_equal(
        model.classifier.predict_proba(matrix), auth_model.classifier.predict_proba(matrix)
    )


def test_train_model_records_versions(auth_model: RandomForestModel) -> None:
    import sklearn

    assert auth_model.versions["scikit-learn"] == sklearn.__version__
    assert auth_model.versions["joblib"] == joblib.__version__
    assert set(auth_model.versions) == {
        "argus",
        "python",
        "scikit-learn",
        "joblib",
        "numpy",
        "pandas",
    }


def test_versions_without_an_installed_argus_package(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)

    assert rf._versions()["argus"] == "unknown"


def test_repeated_training_gives_identical_predictions() -> None:
    windows = auth_windows(100, ATTACKS)
    first = train_model(auth_split(), "auth", trained_at=TRAINED_AT)
    second = train_model(auth_split(), "auth", trained_at=TRAINED_AT)
    assert first is not None and second is not None

    np.testing.assert_array_equal(
        first.classifier.predict_proba(feature_matrix(windows, AUTH_FEATURES)),
        second.classifier.predict_proba(feature_matrix(windows, AUTH_FEATURES)),
    )
    np.testing.assert_array_equal(
        attack_probability(first, windows), attack_probability(second, windows)
    )


def test_a_different_seed_is_passed_to_the_forest() -> None:
    model = train_model(auth_split(), "auth", RandomForestSettings(n_estimators=5, random_state=7))
    assert model is not None

    assert model.classifier.random_state == 7
    assert len(model.classifier.estimators_) == 5


def test_trained_at_defaults_to_now_in_utc() -> None:
    before = datetime.now(UTC)
    model = train_model(auth_split(), "auth", FAST)
    assert model is not None

    assert model.trained_at.tzinfo == UTC
    assert before <= model.trained_at <= datetime.now(UTC)


def test_trained_at_is_converted_to_utc() -> None:
    tunis = timezone(timedelta(hours=1))
    model = train_model(
        auth_split(), "auth", FAST, trained_at=datetime(2026, 11, 2, 10, 30, tzinfo=tunis)
    )
    assert model is not None

    assert model.trained_at == TRAINED_AT
    assert model.trained_at.utcoffset() == timedelta(0)


def test_trained_at_must_be_timezone_aware() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        train_model(auth_split(), "auth", FAST, trained_at=datetime(2026, 11, 2, 9, 30))


def test_fewer_than_min_windows_writes_no_model(caplog: pytest.LogCaptureFixture) -> None:
    split = build_training_set(
        auth_windows(42, frozenset(range(10, 14))), labels_for(BRUTE_IP, [(10, 13)])
    )
    assert len(split.train) == 29

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert train_model(split, "auth", FAST) is None

    assert "only 29 training window(s) (need 30)" in warnings_of(caplog)


def test_min_windows_is_configurable() -> None:
    split = build_training_set(
        auth_windows(42, frozenset(range(10, 14))), labels_for(BRUTE_IP, [(10, 13)])
    )

    assert train_model(split, "auth", RandomForestSettings(n_estimators=5, min_windows=29))


def test_an_empty_training_set_writes_no_model(caplog: pytest.LogCaptureFixture) -> None:
    split = chronological_split(auth_windows(0).assign(label=pd.Series(dtype=int)))

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert train_model(split, "auth") is None

    assert "only 0 training window(s)" in warnings_of(caplog)


@pytest.mark.parametrize("attack_windows", [frozenset(), frozenset(range(0, 100))])
def test_a_single_class_writes_no_model(
    caplog: pytest.LogCaptureFixture, attack_windows: frozenset[int]
) -> None:
    windows = auth_windows(100, attack_windows)
    labels = labels_for(BRUTE_IP, [(0, 99)] if attack_windows else [])

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert train_model(build_training_set(windows, labels), "auth") is None

    assert "single class" in warnings_of(caplog)


def test_attacks_only_in_the_test_period_write_no_model(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The OI-13 case: all attack windows fall after the boundary, train is normal only."""
    split = build_training_set(
        auth_windows(100, frozenset(range(85, 90))), labels_for(BRUTE_IP, [(85, 89)])
    )
    assert split.test_balance.attack == 5

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert train_model(split, "auth") is None

    assert "(70 normal, 0 attack window(s))" in warnings_of(caplog)


def _split_from(train: pd.DataFrame) -> ChronologicalSplit:
    return ChronologicalSplit(
        train=train,
        test=train.iloc[0:0],
        boundary=None,
        train_fraction=0.7,
        window=pd.Timedelta(minutes=5),
        train_period=None,
        test_period=None,
        train_balance=ClassBalance(normal=len(train), attack=0),
        test_balance=ClassBalance(normal=0, attack=0),
    )


def test_training_windows_need_the_label_column() -> None:
    with pytest.raises(ValueError, match="'label' column"):
        train_model(_split_from(auth_windows(40)), "auth")


def test_labels_must_be_zero_or_one() -> None:
    train = auth_windows(40).assign(label=[0, 1, 2, 3] * 10)

    with pytest.raises(ValueError, match=r"labels must be 0 or 1, got \[0, 1, 2, 3\]"):
        train_model(_split_from(train), "auth")


def test_train_model_rejects_unknown_sources_and_missing_features() -> None:
    with pytest.raises(ValueError, match="unknown log source"):
        train_model(auth_split(), "syslog")
    with pytest.raises(ValueError, match="request_count"):
        train_model(auth_split(), "web")  # auth windows have no web feature


def test_web_windows_train_their_own_model() -> None:
    model = train_model(web_split(), "web", FAST)
    assert model is not None

    assert model.features == tuple(WEB_FEATURES)
    probabilities = attack_probability(model, web_windows(100, ATTACKS))
    assert probabilities[85] > 0.5 > probabilities[84]


# ---------------------------------------------------------------------------
# ATTACK PROBABILITY
# ---------------------------------------------------------------------------
def test_attack_probability_separates_attack_and_normal_windows(
    auth_model: RandomForestModel,
) -> None:
    windows = auth_windows(100, ATTACKS)
    p = attack_probability(auth_model, windows)

    assert p.shape == (100,)
    assert ((p >= 0.0) & (p <= 1.0)).all()
    assert (p[sorted(ATTACKS)] >= 0.5).all()  # held-out attack windows 85-89 included
    assert (np.delete(p, sorted(ATTACKS)) < 0.5).all()


def test_attack_probability_of_no_window_is_empty(auth_model: RandomForestModel) -> None:
    result = attack_probability(auth_model, auth_windows(0))

    assert result.shape == (0,)
    assert result.dtype == float


# ---------------------------------------------------------------------------
# SAVING
# ---------------------------------------------------------------------------
def test_save_model_writes_the_model_and_its_metadata(
    saved: rf.SavedModel, tmp_path: Path, auth_model: RandomForestModel
) -> None:
    folder = tmp_path / "models"
    metadata = json.loads(saved.paths.metadata.read_text(encoding="utf-8"))

    assert sorted(p.name for p in folder.iterdir()) == ["rf_auth.joblib", "rf_auth.json"]
    assert saved.source == "auth"
    assert saved.sha256 == sha256_file(saved.paths.model) == metadata["sha256"]
    assert saved.metadata == metadata
    assert metadata == {
        "metadata_version": 1,
        "rule_id": "AN-RF",
        "source": "auth",
        "model_file": "rf_auth.joblib",
        "sha256": saved.sha256,
        "features": AUTH_FEATURES,
        "classes": [0, 1],
        "trained_at": "2026-11-02T09:30:00+00:00",
        "hyperparameters": {
            "n_estimators": 200,
            "random_state": 42,
            "class_weight": "balanced",
            "min_windows": 30,
        },
        "split": auth_model.split,
        "versions": auth_model.versions,
    }


def test_metadata_records_the_training_and_test_periods(saved: rf.SavedModel) -> None:
    split = saved.metadata["split"]

    assert split["train_period"] == {
        "start": "2026-11-01T08:00:00+00:00",
        "end": "2026-11-01T13:50:00+00:00",
    }
    assert split["test_period"]["start"] == split["boundary"] == "2026-11-01T13:50:00+00:00"
    assert split["train_class_counts"] == {"normal": 64, "attack": 6}
    assert split["test_class_counts"] == {"normal": 25, "attack": 5}


def test_save_model_replaces_an_existing_model(saved: rf.SavedModel, tmp_path: Path) -> None:
    other = train_model(auth_split(), "auth", FAST, trained_at=TRAINED_AT)
    assert other is not None

    again = save_model(other, tmp_path / "models")

    assert again.sha256 != saved.sha256
    assert again.metadata["hyperparameters"]["n_estimators"] == 10
    assert sorted(p.name for p in (tmp_path / "models").iterdir()) == [
        "rf_auth.joblib",
        "rf_auth.json",
    ]


def test_save_model_creates_nested_folders(tmp_path: Path, auth_model: RandomForestModel) -> None:
    result = save_model(auth_model, str(tmp_path / "a" / "b"))

    assert result.paths.model.is_file()
    assert result.paths.metadata.is_file()


# ---------------------------------------------------------------------------
# TRAIN AND SAVE (the call argus train makes per source)
# ---------------------------------------------------------------------------
def test_train_and_save_stores_one_model_per_source(tmp_path: Path) -> None:
    auth = train_and_save(auth_split(), "auth", tmp_path, FAST, trained_at=TRAINED_AT)
    web = train_and_save(web_split(), "web", tmp_path, FAST, trained_at=TRAINED_AT)
    assert auth is not None and web is not None

    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "rf_auth.joblib",
        "rf_auth.json",
        "rf_web.joblib",
        "rf_web.json",
    ]
    assert load_model(tmp_path, "auth") is not None
    assert load_model(tmp_path, "web") is not None


def test_train_and_save_writes_nothing_when_training_is_skipped(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        result = train_and_save(auth_split(20), "auth", tmp_path / "models")

    assert result is None
    assert not (tmp_path / "models").exists()
    assert "older model" not in warnings_of(caplog)


@pytest.mark.parametrize("leftover", ["rf_auth.joblib", "rf_auth.json"])
def test_train_and_save_warns_about_an_older_model_it_keeps(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, leftover: str
) -> None:
    (tmp_path / leftover).write_bytes(b"from an earlier run")

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert train_and_save(auth_split(20), "auth", tmp_path) is None

    assert (tmp_path / leftover).read_bytes() == b"from an earlier run"  # never deleted
    assert "an older model is still in" in warnings_of(caplog)


# ---------------------------------------------------------------------------
# READING METADATA
# ---------------------------------------------------------------------------
def test_read_metadata_returns_the_checked_file(saved: rf.SavedModel) -> None:
    assert read_metadata(saved.paths.metadata) == saved.metadata
    assert read_metadata(str(saved.paths.metadata)) == saved.metadata


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "cannot be read"),
        ("{not json", "cannot be read"),
        ("[1, 2]", "not a JSON object"),
        ({"metadata_version": 2}, "has version 2"),
        ({"metadata_version": None}, "has version None"),
        ({"sha256": "ABC"}, "no valid sha256"),
        ({"sha256": 12}, "no valid sha256"),
        ({"sha256": "0" * 63}, "no valid sha256"),
        ({"features": "failed_count"}, "no valid feature list"),
        ({"features": []}, "no valid feature list"),
        ({"features": ["failed_count", 3]}, "no valid feature list"),
        ({"source": "syslog"}, "unknown source"),
        ({"source": None}, "unknown source"),
        ({"model_file": "../../evil.joblib"}, "unexpected model file"),
    ],
)
def test_read_metadata_rejects_invalid_files(
    saved: rf.SavedModel, content: str | dict[str, Any] | None, message: str
) -> None:
    path = saved.paths.metadata
    if content is None:
        path.unlink()
    elif isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        rewrite_metadata(saved.paths, **content)

    with pytest.raises(ValueError, match=message):
        read_metadata(path)


def test_read_metadata_rejects_a_binary_file(tmp_path: Path) -> None:
    path = tmp_path / "rf_auth.json"
    path.write_bytes(b"\xff\xfe\x00garbage")

    with pytest.raises(ValueError, match="cannot be read"):
        read_metadata(path)


# ---------------------------------------------------------------------------
# LOADING: only an intact, compatible model (FR-ANA-20, NFR-SEC-12)
# ---------------------------------------------------------------------------
def test_load_model_returns_a_verified_model(
    saved: rf.SavedModel, auth_model: RandomForestModel, caplog: pytest.LogCaptureFixture
) -> None:
    windows = auth_windows(100, ATTACKS)

    with caplog.at_level(logging.INFO, logger="argus.analytics.random_forest"):
        loaded = load_model(saved.paths.model.parent, "auth")

    assert loaded is not None
    assert loaded.sha256 == saved.sha256
    assert loaded.source == "auth"
    assert loaded.features == tuple(AUTH_FEATURES)
    assert loaded.settings == auth_model.settings
    assert loaded.split == auth_model.split
    assert loaded.trained_at == TRAINED_AT
    assert loaded.versions == auth_model.versions
    np.testing.assert_array_equal(
        attack_probability(loaded, windows), attack_probability(auth_model, windows)
    )
    assert "sha256 verified" in caplog.text
    assert warnings_of(caplog) == ""


def test_load_model_accepts_the_same_features_passed_explicitly(saved: rf.SavedModel) -> None:
    assert load_model(saved.paths.model.parent, "auth", list(AUTH_FEATURES)) is not None


def test_load_model_without_any_model(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(tmp_path / "missing", "web") is None

    assert "Random Forest (web) skipped: no model found" in warnings_of(caplog)


def test_load_model_without_metadata(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    saved.paths.metadata.unlink()

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "cannot be read" in warnings_of(caplog)


def test_load_model_without_the_model_file(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    saved.paths.model.unlink()

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "the model file cannot be read" in warnings_of(caplog)


def test_a_modified_model_file_is_rejected_before_unpickling(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    with saved.paths.model.open("ab") as f:
        f.write(b"\x00")  # one extra byte is enough

    def never(*args: object, **kwargs: object) -> object:
        raise AssertionError("a model with a wrong checksum must never be unpickled")

    monkeypatch.setattr(joblib, "load", never)
    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "SHA-256 mismatch" in warnings_of(caplog)
    assert saved.sha256 in warnings_of(caplog)


def test_a_replaced_model_with_the_old_metadata_is_rejected(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    other = train_model(auth_split(), "auth", FAST)
    assert other is not None
    buffer = io.BytesIO()
    joblib.dump(other.classifier, buffer)
    saved.paths.model.write_bytes(buffer.getvalue())

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "SHA-256 mismatch" in warnings_of(caplog)


def test_a_changed_feature_list_is_rejected(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    current = [*AUTH_FEATURES, "new_feature"]

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth", current) is None
        assert load_model(saved.paths.model.parent, "auth", AUTH_FEATURES[::-1]) is None

    assert warnings_of(caplog).count("feature list changed") == 2


def test_an_edited_feature_list_in_the_metadata_is_rejected(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    rewrite_metadata(saved.paths, features=AUTH_FEATURES[:3])

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "feature list changed" in warnings_of(caplog)


def test_metadata_of_another_source_is_rejected(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    folder = saved.paths.model.parent
    (folder / "rf_web.json").write_bytes(saved.paths.metadata.read_bytes())

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(folder, "web") is None

    assert "belongs to the 'auth' source" in warnings_of(caplog)


def test_a_corrupt_pickle_with_a_matching_checksum_is_rejected(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    saved.paths.model.write_bytes(b"not a pickle at all")
    rewrite_metadata(saved.paths, sha256=sha256_file(saved.paths.model))

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert "the model file cannot be loaded" in warnings_of(caplog)


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (lambda: {"not": "a forest"}, "holds a dict, not a Random Forest"),
        (lambda: RandomForestClassifier(), "different number of features"),
        (
            lambda: RandomForestClassifier(n_estimators=2, random_state=0).fit(
                np.arange(12, dtype=float).reshape(4, 3), [0, 1, 0, 1]
            ),
            "different number of features",
        ),
        (
            lambda: RandomForestClassifier(n_estimators=2, random_state=0).fit(
                np.arange(16, dtype=float).reshape(4, 4), [0, 1, 2, 1]
            ),
            "does not predict normal (0) and attack (1)",
        ),
    ],
)
def test_a_wrong_object_with_a_matching_checksum_is_rejected(
    saved: rf.SavedModel,
    caplog: pytest.LogCaptureFixture,
    make: Any,
    message: str,
) -> None:
    replace_model(saved.paths, make())

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert message in warnings_of(caplog)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"hyperparameters": None}, "lacks hyperparameters"),
        ({"hyperparameters": {"n_estimators": 0}}, "inconsistent"),
        ({"hyperparameters": {"trees": 200}}, "inconsistent"),
        ({"trained_at": "yesterday"}, "inconsistent"),
        ({"trained_at": None}, "inconsistent"),
        ({"trained_at": "2026-11-02T09:30:00"}, "has no time zone"),
        ({"split": None}, "lacks hyperparameters, split or versions"),
        ({"versions": ["1.9"]}, "lacks hyperparameters, split or versions"),
    ],
)
def test_inconsistent_metadata_is_rejected(
    saved: rf.SavedModel,
    caplog: pytest.LogCaptureFixture,
    changes: dict[str, Any],
    message: str,
) -> None:
    rewrite_metadata(saved.paths, **changes)

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        assert load_model(saved.paths.model.parent, "auth") is None

    assert message in warnings_of(caplog)


def test_a_model_from_another_scikit_learn_version_loads_with_a_warning(
    saved: rf.SavedModel, caplog: pytest.LogCaptureFixture
) -> None:
    versions = dict(saved.metadata["versions"], **{"scikit-learn": "0.0.1"})
    rewrite_metadata(saved.paths, versions=versions)

    with caplog.at_level(logging.WARNING, logger="argus.analytics.random_forest"):
        loaded = load_model(saved.paths.model.parent, "auth")

    assert loaded is not None
    assert "trained with scikit-learn 0.0.1" in warnings_of(caplog)


def test_load_model_rejects_unknown_sources(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown log source"):
        load_model(tmp_path, "syslog")


# ---------------------------------------------------------------------------
# END TO END: labels.csv -> split -> train -> save -> load (ARG-44 + ARG-45)
# ---------------------------------------------------------------------------
def test_end_to_end_from_labels_csv(tmp_path: Path) -> None:
    from argus.analytics.labeling import load_labels

    labels_csv = tmp_path / "labels.csv"
    rows = labels_for(BRUTE_IP, SPANS).assign(attack_type="ssh_bruteforce", tool="hydra")
    rows.to_csv(labels_csv, index=False)
    split = build_training_set(auth_windows(100, ATTACKS), load_labels(labels_csv))

    saved = train_and_save(split, "auth", tmp_path / "models", FAST, trained_at=TRAINED_AT)
    loaded = load_model(tmp_path / "models", "auth")

    assert saved is not None and loaded is not None
    assert loaded.sha256 == saved.sha256
    flagged = np.flatnonzero(attack_probability(loaded, split.test) >= 0.5)
    assert split.test.iloc[flagged]["source_ip"].unique().tolist() == [BRUTE_IP]


# ---------------------------------------------------------------------------
# CLASSIFICATION: threshold, risk score, top feature, detect() (ARG-46, FR-ANA-21)
# ---------------------------------------------------------------------------
DETECT_KEYS = ["source_ip", "window_start", "attack_probability", "top_feature", "risk_score"]


def fixed_probabilities(monkeypatch: pytest.MonkeyPatch, values: list[float]) -> None:
    """Make attack_probability() return ``values``, to test the threshold edges exactly."""
    monkeypatch.setattr(rf, "attack_probability", lambda _model, _windows: np.array(values))


def test_classification_defaults_are_the_agreed_values() -> None:
    assert rf.DEFAULT_THRESHOLD == 0.5
    assert rf.DEFAULT_MODEL_DIR == "models"
    assert rf.PROBABILITY_COLUMN == "attack_probability"


@pytest.mark.parametrize(
    ("probability", "expected"),
    [(0.5, 50), (0.75, 75), (1.0, 100), (0.0, 0), (0.6, 60), (0.99, 99), (0.904, 90)],
)
def test_risk_score_follows_the_agreed_formula(probability: float, expected: int) -> None:
    """min(100, round(50 + 100 x (p - 0.5))): 50 at 0.5, 75 at 0.75, 100 at 1.0."""
    assert rf.risk_score(probability) == expected


def test_risk_score_accepts_numpy_values_and_returns_an_int() -> None:
    score = rf.risk_score(np.float64(0.75))

    assert score == 75
    assert type(score) is int


@pytest.mark.parametrize("probability", [-0.01, 1.01, float("nan"), float("inf")])
def test_risk_score_rejects_values_that_are_not_probabilities(probability: float) -> None:
    with pytest.raises(ValueError, match="between 0 and 1"):
        rf.risk_score(probability)


@pytest.mark.parametrize("threshold", [0.5, 0.01, 1, 0.9])
def test_check_threshold_accepts_probabilities(threshold: float) -> None:
    result = rf.check_threshold(threshold)

    assert result == threshold
    assert type(result) is float


@pytest.mark.parametrize(
    ("threshold", "message"),
    [
        (0, r"in \(0, 1\]"),
        (-0.1, r"in \(0, 1\]"),
        (1.5, r"in \(0, 1\]"),
        (float("nan"), "finite"),
        (float("inf"), "finite"),
        (True, "must be a number"),
        ("0.5", "must be a number"),
        (None, "must be a number"),
    ],
)
def test_check_threshold_rejects_everything_else(threshold: Any, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        rf.check_threshold(threshold)


def test_top_feature_is_the_highest_feature_importance(auth_model: RandomForestModel) -> None:
    importances = auth_model.classifier.feature_importances_

    assert rf.top_feature(auth_model) == AUTH_FEATURES[int(np.argmax(importances))]
    assert importances[AUTH_FEATURES.index(rf.top_feature(auth_model))] == max(importances)


def test_top_feature_tie_takes_the_first_feature(auth_model: RandomForestModel) -> None:
    class Tied:
        feature_importances_ = np.array([0.1, 0.4, 0.4, 0.1])

    tied = dataclasses.replace(auth_model, classifier=Tied())

    assert rf.top_feature(tied) == "success_count"


def test_detect_flags_only_the_attack_windows(auth_model: RandomForestModel) -> None:
    test = auth_split().test
    before = test.copy()

    hits = rf.detect(test, auth_model)

    assert list(hits.columns) == [*DETECT_KEYS, *AUTH_FEATURES, "explanation"]
    assert set(hits["source_ip"]) == {BRUTE_IP}
    attack_starts = set(test.loc[test["label"] == 1, "window_start"])
    assert set(hits["window_start"]) == attack_starts
    assert (hits["attack_probability"] >= 0.5).all()
    assert hits["attack_probability"].is_monotonic_decreasing
    assert list(hits["risk_score"]) == [rf.risk_score(p) for p in hits["attack_probability"]]
    assert set(hits["top_feature"]) == {rf.top_feature(auth_model)}
    pd.testing.assert_frame_equal(test, before)  # the caller's table is never modified


def test_detect_threshold_edges(
    auth_model: RandomForestModel, monkeypatch: pytest.MonkeyPatch
) -> None:
    windows = auth_windows(5)
    fixed_probabilities(monkeypatch, [0.2, 0.5, 0.75, 1.0, 0.4999])

    hits = rf.detect(windows, auth_model)

    assert list(hits["attack_probability"]) == [1.0, 0.75, 0.5]  # p = 0.5 is flagged
    assert list(hits["risk_score"]) == [100, 75, 50]
    assert list(hits["window_start"]) == [at(3), at(2), at(1)]
    assert list(rf.detect(windows, auth_model, 0.8)["attack_probability"]) == [1.0]
    assert list(rf.detect(windows, auth_model, 1)["attack_probability"]) == [1.0]
    assert rf.detect(windows, auth_model, 0.1)["risk_score"].tolist() == [100, 75, 50, 50, 20]


def test_detect_equal_probabilities_keep_the_time_order(
    auth_model: RandomForestModel, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_probabilities(monkeypatch, [0.9, 0.9, 0.9])

    hits = rf.detect(auth_windows(3), auth_model)

    assert list(hits["window_start"]) == [at(0), at(1), at(2)]


def test_detect_without_a_model_is_empty() -> None:
    hits = rf.detect(auth_windows(5), None)

    assert hits.empty
    assert list(hits.columns) == DETECT_KEYS


def test_detect_of_no_window_is_empty(auth_model: RandomForestModel) -> None:
    hits = rf.detect(auth_windows(0), auth_model)

    assert hits.empty
    assert list(hits.columns) == [*DETECT_KEYS, *AUTH_FEATURES]


def test_detect_rejects_a_bad_threshold_even_without_a_model() -> None:
    with pytest.raises(ValueError, match="threshold"):
        rf.detect(auth_windows(5), None, 0)


def test_detect_needs_the_model_features(auth_model: RandomForestModel) -> None:
    with pytest.raises(ValueError, match="missing feature column"):
        rf.detect(auth_windows(5).drop(columns="distinct_users"), auth_model)


def test_detect_on_a_reloaded_model_matches_the_trained_one(
    saved: rf.SavedModel, auth_model: RandomForestModel
) -> None:
    loaded = load_model(saved.paths.model.parent, "auth")
    test = auth_split().test

    assert loaded is not None
    pd.testing.assert_frame_equal(rf.detect(test, loaded), rf.detect(test, auth_model))
