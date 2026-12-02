"""Reusable CLI conventions for ARGUS commands."""

from pathlib import Path
from typing import NoReturn

import typer

from argus.config import ArgusConfig, load_config


def runtime_error(message: str) -> NoReturn:
    """Report a runtime error and terminate with exit code 1."""
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(code=1)


def load_cli_config(
    path: str | Path = "argus.toml",
) -> ArgusConfig:
    """Load centralized configuration with CLI-friendly errors."""
    try:
        return load_config(path)
    except (OSError, ValueError, TypeError) as exc:
        runtime_error(f"Invalid configuration in {path}: {exc}")


def require_directory(
    path: Path,
    label: str,
) -> None:
    """Require an existing directory for command execution."""
    if not path.is_dir():
        runtime_error(f"{label} directory does not exist: {path}")
