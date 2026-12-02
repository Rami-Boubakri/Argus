"""Unit tests for the ARGUS command-line interface."""

import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import typer
from typer.testing import CliRunner

from argus.cli import main

runner = CliRunner()


@pytest.fixture
def paths(tmp_path: Path) -> dict[str, Path]:
    """Create isolated input directories and output paths."""
    logs = tmp_path / "logs"
    rules = tmp_path / "rules"

    logs.mkdir()
    rules.mkdir()

    return {
        "log_directory": logs,
        "rules": rules,
        "events_output": tmp_path / "output" / "events.jsonl",
        "alerts_output": tmp_path / "output" / "alerts.jsonl",
        "rejected_path": tmp_path / "output" / "rejected.jsonl",
    }


def detect_args(paths: dict[str, Path]) -> list[str]:
    """Build valid detect command arguments."""
    return [
        "detect",
        str(paths["log_directory"]),
        "--rules",
        str(paths["rules"]),
        "--events-output",
        str(paths["events_output"]),
        "--alerts-output",
        str(paths["alerts_output"]),
    ]


def test_main_help() -> None:
    result = runner.invoke(main.app, ["--help"])

    assert result.exit_code == 0

    for command in ("detect", "train", "analyze", "report"):
        assert command in result.output


def test_detect_help() -> None:
    result = runner.invoke(main.app, ["detect", "--help"])

    assert result.exit_code == 0

    plain_output = re.sub(
        r"\x1b\[[0-?]*[ -/]*[@-~]",
        "",
        result.output,
    )

    for parameter in (
        "log_directory",
        "--rules",
        "--events-output",
        "--alerts-output",
    ):
        assert parameter in plain_output


def test_detect_requires_log_directory() -> None:
    result = runner.invoke(main.app, ["detect"])

    assert result.exit_code == 2


@pytest.mark.parametrize(
    "command",
    ["train", "analyze", "report"],
)
def test_future_command_placeholder(command: str) -> None:
    result = runner.invoke(main.app, [command])

    assert result.exit_code == 1
    assert "not implemented yet" in result.output


def test_validate_paths_accepts_valid_paths(
    paths: dict[str, Path],
) -> None:
    main.validate_paths(**paths)


@pytest.mark.parametrize(
    "field",
    ["log_directory", "rules"],
)
def test_validate_paths_rejects_missing_directory(
    paths: dict[str, Path],
    tmp_path: Path,
    field: str,
) -> None:
    paths[field] = tmp_path / "missing"

    with pytest.raises(typer.Exit) as exc:
        main.validate_paths(**paths)

    assert exc.value.exit_code == 1


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("events_output", "alerts_output"),
        ("events_output", "rejected_path"),
        ("alerts_output", "rejected_path"),
    ],
)
def test_validate_paths_rejects_conflicting_outputs(
    paths: dict[str, Path],
    first: str,
    second: str,
) -> None:
    paths[first] = paths[second]

    with pytest.raises(
        typer.BadParameter,
        match="must be different",
    ):
        main.validate_paths(**paths)


def test_validate_paths_rejects_output_directory(
    paths: dict[str, Path],
    tmp_path: Path,
) -> None:
    directory = tmp_path / "existing-directory"
    directory.mkdir()

    paths["events_output"] = directory

    with pytest.raises(
        typer.BadParameter,
        match="not a file",
    ):
        main.validate_paths(**paths)


@pytest.mark.parametrize(
    "input_directory",
    ["log_directory", "rules"],
)
def test_validate_paths_rejects_output_inside_input(
    paths: dict[str, Path],
    input_directory: str,
) -> None:
    paths["events_output"] = paths[input_directory] / "events.jsonl"

    with pytest.raises(
        typer.BadParameter,
        match="must not be inside an input directory",
    ):
        main.validate_paths(**paths)


def test_validate_paths_protects_configuration(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    config_path = tmp_path / "argus.toml"
    config_path.write_text(
        "# Test configuration\n",
        encoding="utf-8",
    )

    paths["events_output"] = config_path

    with pytest.raises(
        typer.BadParameter,
        match="must not overwrite the configuration",
    ):
        main.validate_paths(**paths)


def test_detect_orchestrates_existing_components(
    paths: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = SimpleNamespace(
        ingestion=SimpleNamespace(
            source_timezone="Africa/Tunis",
            rejected_path=str(paths["rejected_path"]),
        )
    )

    events = [Mock(name="event")]
    rules = [Mock(name="rule")]
    alerts = [Mock(name="alert")]

    mock_config = Mock(return_value=config)
    mock_load_rules = Mock(return_value=rules)
    mock_parse = Mock(return_value=events)
    mock_evaluate = Mock(return_value=alerts)
    mock_write_events = Mock(return_value=1)
    mock_write_alerts = Mock(return_value=1)

    monkeypatch.setattr(main, "load_cli_config", mock_config)
    monkeypatch.setattr(main, "load_rules", mock_load_rules)
    monkeypatch.setattr(main, "parse_directory", mock_parse)
    monkeypatch.setattr(main, "evaluate_rules", mock_evaluate)
    monkeypatch.setattr(main, "write_events", mock_write_events)
    monkeypatch.setattr(main, "write_alerts", mock_write_alerts)

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 0, result.output

    mock_config.assert_called_once_with()

    mock_load_rules.assert_called_once_with(paths["rules"])

    mock_parse.assert_called_once_with(
        paths["log_directory"],
        source_timezone="Africa/Tunis",
        rejected_path=paths["rejected_path"],
    )

    mock_evaluate.assert_called_once_with(events, rules)

    mock_write_events.assert_called_once_with(
        paths["events_output"],
        events,
    )

    mock_write_alerts.assert_called_once_with(
        paths["alerts_output"],
        alerts,
    )

    assert "Detection completed." in result.output
    assert "Rules loaded: 1" in result.output
    assert "Events exported: 1" in result.output
    assert "Alerts exported: 1" in result.output


@pytest.mark.parametrize(
    ("field", "message"),
    [
        ("log_directory", "Log directory does not exist"),
        ("rules", "Rules directory does not exist"),
    ],
)
def test_detect_missing_input_exit_code(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    message: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    paths[field] = tmp_path / "missing"

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 1
    assert message in result.stderr
    assert not paths["events_output"].exists()
    assert not paths["alerts_output"].exists()


def test_detect_unknown_option(
    paths: dict[str, Path],
) -> None:
    result = runner.invoke(
        main.app,
        [*detect_args(paths), "--unknown"],
    )

    assert result.exit_code == 2


def test_detect_conflicting_output_exit_code(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    paths["alerts_output"] = paths["events_output"]

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 2
    assert "must be different" in result.output
    assert not paths["events_output"].exists()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (
            "[detection]\nwindow_minutes = -5\n",
            "window_minutes",
        ),
        (
            "[detection\nwindow_minutes = 5",
            "Invalid configuration",
        ),
    ],
)
def test_detect_invalid_configuration(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str,
    message: str,
) -> None:
    monkeypatch.chdir(tmp_path)

    (tmp_path / "argus.toml").write_text(
        content,
        encoding="utf-8",
    )

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 1
    assert "Invalid configuration" in result.stderr
    assert message in result.stderr
    assert not paths["events_output"].exists()
    assert not paths["alerts_output"].exists()


def test_detect_export_permission_error(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    monkeypatch.setattr(main, "load_rules", Mock(return_value=[]))
    monkeypatch.setattr(main, "parse_directory", Mock(return_value=[]))
    monkeypatch.setattr(main, "evaluate_rules", Mock(return_value=[]))
    monkeypatch.setattr(
        main,
        "write_events",
        Mock(side_effect=PermissionError("Permission denied")),
    )

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 1
    assert "Detection failed" in result.stderr
    assert "Permission denied" in result.stderr
    assert "Detection completed." not in result.output


def test_detect_pipeline_value_error(
    paths: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    monkeypatch.setattr(
        main,
        "load_rules",
        Mock(side_effect=ValueError("Invalid rule data")),
    )

    result = runner.invoke(
        main.app,
        detect_args(paths),
    )

    assert result.exit_code == 1
    assert "Detection failed" in result.stderr
    assert "Invalid rule data" in result.stderr
    assert not paths["events_output"].exists()
    assert not paths["alerts_output"].exists()
