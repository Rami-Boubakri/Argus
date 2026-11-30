"""Route log files to their corresponding ARGUS parsers."""

import logging
from pathlib import Path

from argus.config import load_config
from argus.ingestion.auth_parser import parse_auth_file
from argus.ingestion.syslog_parser import parse_syslog_file
from argus.ingestion.web_parser import parse_web_file
from argus.models.schema import Event

logger = logging.getLogger(__name__)


def route_file(
    path: Path,
    *,
    source_timezone: str = "UTC",
    rejected_path: Path | None = None,
) -> list[Event]:
    """Select the appropriate parser based on the filename."""
    name = path.name.lower()

    if name.startswith("auth"):
        return parse_auth_file(
            path,
            source_timezone=source_timezone,
            rejected_path=rejected_path,
        )

    if name.startswith(("access", "apache", "web")):
        return parse_web_file(
            path,
            rejected_path=rejected_path,
        )

    if name.startswith(("syslog", "messages")):
        return parse_syslog_file(
            path,
            source_timezone=source_timezone,
            rejected_path=rejected_path,
        )

    logger.warning("Unsupported log filename: %s", path)
    return []


def parse_directory(
    directory: Path,
    *,
    source_timezone: str = "UTC",
    rejected_path: Path | None = None,
) -> list[Event]:
    """Process supported log files in a directory."""
    if not directory.is_dir():
        raise NotADirectoryError(directory)

    events: list[Event] = []

    for path in sorted(directory.iterdir()):
        if not path.is_file():
            continue

        if rejected_path is not None and path.resolve() == rejected_path.resolve():
            continue

        events.extend(
            route_file(
                path,
                source_timezone=source_timezone,
                rejected_path=rejected_path,
            )
        )

    return events


def ingest_directory(
    directory: Path,
    *,
    config_path: str | Path = "argus.toml",
) -> list[Event]:
    """Process a log directory using centralized ARGUS settings."""
    config = load_config(config_path)

    return parse_directory(
        directory,
        source_timezone=config.ingestion.source_timezone,
        rejected_path=Path(config.ingestion.rejected_path),
    )
