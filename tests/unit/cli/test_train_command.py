"""Unit tests for the argus train command helpers (ARG-42)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from argus.analytics import training
from argus.cli import main
from argus.cli.main import app, validate_train_paths

runner = CliRunner()


def test_validate_train_paths_accepts_existing_files_and_a_new_model_dir(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    labels = tmp_path / "labels.csv"
    events.write_text("", encoding="utf-8")
    labels.write_text("", encoding="utf-8")

    validate_train_paths(events, labels, tmp_path / "models")  # does not exist yet: fine
    validate_train_paths(events, labels, tmp_path)  # an existing directory: fine


def test_validate_train_paths_rejects_a_missing_events_file(tmp_path: Path) -> None:
    labels = tmp_path / "labels.csv"
    labels.write_text("", encoding="utf-8")

    with pytest.raises(typer.Exit) as raised:
        validate_train_paths(tmp_path / "missing.jsonl", labels, tmp_path / "models")

    assert raised.value.exit_code == 1


def test_validate_train_paths_rejects_a_missing_labels_file(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    events.write_text("", encoding="utf-8")

    with pytest.raises(typer.Exit) as raised:
        validate_train_paths(events, tmp_path / "missing.csv", tmp_path / "models")

    assert raised.value.exit_code == 1


def test_validate_train_paths_rejects_a_model_dir_that_is_a_file(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    labels = tmp_path / "labels.csv"
    blocker = tmp_path / "blocker"
    for path in (events, labels, blocker):
        path.write_text("", encoding="utf-8")

    with pytest.raises(typer.BadParameter, match="not a directory"):
        validate_train_paths(events, labels, blocker)


def test_train_passes_the_configured_values_to_the_training(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command only wires files and configuration; the training is tested elsewhere."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "argus.toml").write_text(
        '[analytics.random_forest]\nmodel_dir = "rf"\ntrain_fraction = 0.6\n', encoding="utf-8"
    )
    (tmp_path / "events.jsonl").write_text("", encoding="utf-8")
    (tmp_path / "labels.csv").write_text("source_ip,start_utc,end_utc\n", encoding="utf-8")
    seen: dict[str, Any] = {}
    real = training.train_from_events

    def spy(events: Any, labels: Any, config: Any, model_dir: Any = None, **kwargs: Any) -> Any:
        seen["train_fraction"] = config.analytics.random_forest.train_fraction
        seen["model_dir"] = model_dir
        return real(events, labels, config, model_dir, **kwargs)

    monkeypatch.setattr(main, "train_from_events", spy)

    result = runner.invoke(app, ["train", "--events", "events.jsonl", "--labels", "labels.csv"])

    assert result.exit_code == 0, result.output
    assert seen == {"train_fraction": 0.6, "model_dir": Path("rf")}
    assert "Models written: 0" in result.output
