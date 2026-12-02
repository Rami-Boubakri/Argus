"""Unit tests for shared ARGUS CLI conventions (ARG-35)."""

from pathlib import Path

import pytest
import typer

from argus.cli import common
from argus.config import ArgusConfig


def test_runtime_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(typer.Exit) as exc:
        common.runtime_error("Input file is missing")

    assert exc.value.exit_code == 1

    captured = capsys.readouterr()

    assert captured.out == ""
    assert captured.err == "Error: Input file is missing\n"


def test_load_cli_config_valid(tmp_path: Path) -> None:
    path = tmp_path / "argus.toml"

    path.write_text(
        "[detection]\nwindow_minutes = 10\n",
        encoding="utf-8",
    )

    config = common.load_cli_config(path)

    assert isinstance(config, ArgusConfig)
    assert config.detection.window_minutes == 10


def test_load_cli_config_missing(tmp_path: Path) -> None:
    config = common.load_cli_config(tmp_path / "missing.toml")

    assert config == ArgusConfig()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (
            '[ingestion]\nsource_timezone = "Invalid/Zone"\n',
            "source_timezone",
        ),
        (
            "[detection]\nwindow_minutes = -5\n",
            "window_minutes",
        ),
        (
            "[detection\nwindow_minutes = 5",
            "Invalid configuration",
        ),
        (
            "[detection]\nunknown_key = 5\n",
            "unknown_key",
        ),
    ],
)
def test_load_cli_config_invalid(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: str,
    message: str,
) -> None:
    path = tmp_path / "argus.toml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        common.load_cli_config(path)

    assert exc.value.exit_code == 1

    captured = capsys.readouterr()

    assert captured.out == ""
    assert "Invalid configuration" in captured.err
    assert "argus.toml" in captured.err
    assert message in captured.err


def test_load_cli_config_unreadable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "argus.toml"
    path.touch()

    def deny_access(
        config_path: str | Path,
    ) -> ArgusConfig:
        raise PermissionError("Permission denied")

    monkeypatch.setattr(
        common,
        "load_config",
        deny_access,
    )

    with pytest.raises(typer.Exit) as exc:
        common.load_cli_config(path)

    assert exc.value.exit_code == 1
    assert "Permission denied" in capsys.readouterr().err


def test_require_directory_valid(tmp_path: Path) -> None:
    common.require_directory(tmp_path, "Input")


@pytest.mark.parametrize("is_file", [False, True])
def test_require_directory_invalid(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    is_file: bool,
) -> None:
    path = tmp_path / "input"

    if is_file:
        path.touch()

    with pytest.raises(typer.Exit) as exc:
        common.require_directory(path, "Input")

    assert exc.value.exit_code == 1

    captured = capsys.readouterr()

    assert "Input directory does not exist" in captured.err
    assert str(path) in captured.err
