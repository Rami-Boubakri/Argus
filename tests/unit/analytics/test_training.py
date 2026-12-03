"""Unit tests for argus.analytics.training (the work of ``argus train``, ARG-42)."""

from __future__ import annotations

import logging
import random
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

from argus.analytics import random_forest
from argus.analytics.training import (
    SourceTraining,
    TrainingReport,
    resolve_model_dir,
    settings_from_config,
    train_from_events,
)
from argus.config import AnalyticsConfig, ArgusConfig, DetectionConfig, RandomForestConfig
from argus.models.schema import Event, Outcome

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "10.0.0.5")
BRUTE_IP = "203.0.113.66"
SCAN_IP = "198.51.100.23"
WINDOWS = 40
ATTACK_WINDOWS = (5, 12, 20, 33)
FAST = RandomForestConfig(n_estimators=20)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def auth(minutes: float, ip: str, outcome: Outcome = Outcome.SUCCESS, user: str = "alice") -> Event:
    return Event(
        timestamp=at(minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"sshd {outcome.value} {user} from {ip} at +{minutes}",
        outcome=outcome,
        source_ip=ip,
        user_name=user,
        host_hostname="argus-target",
    )


def web(minutes: float, ip: str, url: str = "/", status: int = 200) -> Event:
    return Event(
        timestamp=at(minutes),
        dataset="apache.access",
        action="http_request",
        original=f'{ip} "GET {url}" {status} at +{minutes}',
        source_ip=ip,
        url_original=url,
        http_status_code=status,
        http_method="GET",
        user_agent="Mozilla/5.0",
        host_hostname="argus-target",
    )


def normal_traffic(windows: int = WINDOWS) -> list[Event]:
    rng = random.Random(7)  # noqa: S311 - seeded test data, not security
    pages = ("/", "/about", "/blog", "/static/app.css")
    events: list[Event] = []
    for w in range(windows):
        for ip in NORMAL_IPS:
            for k in range(rng.randint(1, 6)):
                events.append(auth(w * 5 + 0.5 + k * 0.5, ip, user=rng.choice(("alice", "bob"))))
            for k in range(rng.randint(2, 8)):
                events.append(web(w * 5 + 0.2 + k * 0.5, ip, rng.choice(pages)))
    return events


def attacks(windows: tuple[int, ...] = ATTACK_WINDOWS) -> list[Event]:
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")
    events: list[Event] = []
    for w in windows:
        events += [
            auth(w * 5 + i * 0.07, BRUTE_IP, Outcome.FAILURE, users[i % 6]) for i in range(60)
        ]
        events += [web(w * 5 + i * 0.05, SCAN_IP, f"/.env?{i}", 404) for i in range(80)]
    return events


def labels(windows: tuple[int, ...] = ATTACK_WINDOWS) -> pd.DataFrame:
    rows = [
        {
            "source_ip": ip,
            "start_utc": at(w * 5).isoformat(),
            "end_utc": at(w * 5 + 4.99).isoformat(),
            "attack_type": "test",
            "tool": "test",
        }
        for w in windows
        for ip in (BRUTE_IP, SCAN_IP)
    ]
    return pd.DataFrame(rows, columns=["source_ip", "start_utc", "end_utc", "attack_type", "tool"])


def config(forest: RandomForestConfig = FAST, window_minutes: int = 5) -> ArgusConfig:
    return ArgusConfig(
        detection=DetectionConfig(window_minutes=window_minutes),
        analytics=AnalyticsConfig(random_forest=forest),
    )


# --- settings_from_config ------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "expected"),
    [("balanced", "balanced"), ("balanced_subsample", "balanced_subsample"), ("none", None)],
)
def test_settings_follow_the_configuration(text: str, expected: random_forest.ClassWeight) -> None:
    forest = RandomForestConfig(n_estimators=11, random_state=3, class_weight=text, min_windows=12)

    settings = settings_from_config(forest)

    assert settings == random_forest.RandomForestSettings(
        n_estimators=11,
        random_state=3,
        class_weight=expected,
        min_windows=12,
    )


def test_default_settings_are_the_agreed_ones() -> None:
    assert settings_from_config(RandomForestConfig()) == random_forest.RandomForestSettings()


# --- resolve_model_dir ---------------------------------------------------------------
def test_model_dir_defaults_to_the_configured_one() -> None:
    configured = config(RandomForestConfig(model_dir="rf-models"))

    assert resolve_model_dir(configured) == Path("rf-models")
    assert resolve_model_dir(config()) == Path("models")


def test_an_explicit_model_dir_wins() -> None:
    configured = config(RandomForestConfig(model_dir="rf-models"))

    assert resolve_model_dir(configured, "other") == Path("other")
    assert resolve_model_dir(configured, Path("other")) == Path("other")


# --- train_from_events ---------------------------------------------------------------
def test_both_sources_are_trained_and_stored(tmp_path: Path) -> None:
    """FR-CLI-08, FR-ANA-16/18/20: one model per source with metadata and SHA-256."""
    report = train_from_events(normal_traffic() + attacks(), labels(), config(), tmp_path / "m")

    assert isinstance(report, TrainingReport)
    assert report.model_dir == tmp_path / "m"
    assert report.window == "5min"
    assert report.models_written == 2
    assert [(item.source, item.trained) for item in report.sources] == [
        ("auth", True),
        ("web", True),
    ]
    for item in report.sources:
        assert item.saved is not None
        assert item.saved.paths.model == tmp_path / "m" / f"rf_{item.source}.joblib"
        assert item.saved.paths.metadata.is_file()
        assert item.saved.sha256 == random_forest.sha256_file(item.saved.paths.model)
        assert item.windows == item.train_windows + item.test_windows
        assert item.train_balance.has_both_classes
        assert item.test_balance.attack >= 1
        metadata = random_forest.read_metadata(item.saved.paths.metadata)
        assert metadata["split"]["train_windows"] == item.train_windows
        assert metadata["split"]["window_seconds"] == 300
        assert metadata["hyperparameters"]["n_estimators"] == 20


def test_the_configured_model_dir_is_used_when_none_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    report = train_from_events(
        normal_traffic() + attacks(), labels(), config(RandomForestConfig(n_estimators=5))
    )

    assert report.model_dir == Path("models")
    assert (tmp_path / "models" / "rf_auth.joblib").is_file()
    assert (tmp_path / "models" / "rf_web.joblib").is_file()


def test_the_configuration_drives_the_split_and_the_forest(tmp_path: Path) -> None:
    forest = RandomForestConfig(
        n_estimators=7, random_state=5, class_weight="none", train_fraction=0.8
    )

    report = train_from_events(normal_traffic() + attacks(), labels(), config(forest), tmp_path)

    auth_run = report.sources[0]
    assert auth_run.saved is not None
    assert auth_run.saved.metadata["split"]["train_fraction"] == 0.8
    assert auth_run.saved.metadata["hyperparameters"] == {
        "n_estimators": 7,
        "random_state": 5,
        "class_weight": None,
        "min_windows": 30,
    }
    assert auth_run.train_windows > auth_run.test_windows * 3


def test_the_window_length_comes_from_the_detection_section(tmp_path: Path) -> None:
    report = train_from_events(
        normal_traffic() + attacks(), labels(), config(window_minutes=10), tmp_path
    )

    assert report.window == "10min"
    for item in report.sources:
        assert item.saved is not None
        assert item.saved.metadata["split"]["window_seconds"] == 600


def test_the_same_data_gives_the_same_models(tmp_path: Path) -> None:
    """NFR-REL-03: fixed seed, same files, same SHA-256 (trained_at is fixed here)."""
    moment = datetime(2026, 11, 2, 9, 30, tzinfo=UTC)
    events = normal_traffic() + attacks()

    first = train_from_events(events, labels(), config(), tmp_path / "a", trained_at=moment)
    second = train_from_events(events, labels(), config(), tmp_path / "b", trained_at=moment)

    assert [i.saved.sha256 for i in first.sources if i.saved] == [
        i.saved.sha256 for i in second.sources if i.saved
    ]


def test_too_few_windows_write_no_model(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """FR-ANA-19: fewer than min_windows training windows -> no model, a warning."""
    caplog.set_level(logging.WARNING)
    events = normal_traffic(5) + attacks((2,))

    report = train_from_events(events, labels((2,)), config(), tmp_path / "m")

    assert report.models_written == 0
    assert [item.saved for item in report.sources] == [None, None]
    assert not (tmp_path / "m").exists()
    assert "Random Forest (auth) skipped: only" in caplog.text


def test_normal_only_labels_write_no_model(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """FR-ANA-19: one class only -> no model, a warning."""
    caplog.set_level(logging.WARNING)

    report = train_from_events(normal_traffic(), labels(()), config(), tmp_path)

    assert report.models_written == 0
    assert "single class" in caplog.text
    assert list(tmp_path.iterdir()) == []


def test_no_events_write_no_model(tmp_path: Path) -> None:
    report = train_from_events([], labels(), config(), tmp_path)

    assert [(i.windows, i.train_windows, i.test_windows, i.saved) for i in report.sources] == [
        (0, 0, 0, None)
    ] * 2


def test_one_skipped_source_does_not_stop_the_other(tmp_path: Path) -> None:
    """Only auth attacks are labelled: web has a single class, auth still trains."""
    everything = labels()
    only_auth = everything[everything["source_ip"] == BRUTE_IP]

    report = train_from_events(normal_traffic() + attacks(), only_auth, config(), tmp_path)

    assert [(i.source, i.trained) for i in report.sources] == [("auth", True), ("web", False)]
    assert report.models_written == 1
    assert (tmp_path / "rf_auth.joblib").is_file()
    assert not (tmp_path / "rf_web.joblib").exists()


def test_a_skipped_source_warns_about_an_older_model(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    train_from_events(normal_traffic() + attacks(), labels(), config(), tmp_path)
    caplog.set_level(logging.WARNING)

    train_from_events(normal_traffic(), labels(()), config(), tmp_path)

    assert "an older model is still in" in caplog.text


def test_results_are_immutable(tmp_path: Path) -> None:
    report = train_from_events([], labels(), config(), tmp_path)

    assert isinstance(report.sources[0], SourceTraining)
    with pytest.raises(FrozenInstanceError):
        report.window = "1min"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        report.sources[0].windows = 1  # type: ignore[misc]
