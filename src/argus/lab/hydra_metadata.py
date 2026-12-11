"""Validate metadata for recorded SSH evidence (ARG-60)."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from argus.lab.capture import (
    CAPTURE_FILE,
    CaptureError,
    CaptureMeta,
    load_meta,
)

LAB_NETWORK = ipaddress.ip_network("192.168.33.0/24")
SCENARIO = "hydra"
TOOL = "hydra"


@dataclass(frozen=True)
class HydraMeta:
    """Shared capture metadata and scenario-specific fields."""

    capture: CaptureMeta
    source_ip: str
    target: str
    tool: str
    tool_version: str


def validate_lab_address(value: object, field: str) -> str:
    """Validate a recorded lab address."""

    if not isinstance(value, str):
        raise CaptureError(f"{field}: missing IP address")

    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise CaptureError(f"{field}: invalid IP address") from exc

    if address not in LAB_NETWORK:
        raise CaptureError(f"{field}: address outside the lab network")

    if address in (
        LAB_NETWORK.network_address,
        LAB_NETWORK.broadcast_address,
    ):
        raise CaptureError(f"{field}: invalid host address")

    return str(address)


def load_hydra_meta(directory: Path) -> HydraMeta:
    """Read and validate recorded capture metadata."""

    meta = load_meta(directory)

    data = json.loads((directory / CAPTURE_FILE).read_text(encoding="utf-8"))

    if meta.scenario != SCENARIO:
        raise CaptureError("Unexpected capture scenario")

    if data.get("tool") != TOOL:
        raise CaptureError("Unexpected capture tool")

    if data.get("status") != "complete":
        raise CaptureError("Capture is not complete")

    if meta.timezone not in ("UTC", "Etc/UTC"):
        raise CaptureError("Capture timezone must be UTC")

    source_ip = validate_lab_address(
        data.get("source_ip"),
        "source_ip",
    )

    target = validate_lab_address(
        data.get("target"),
        "target",
    )

    if source_ip == target:
        raise CaptureError("Source and target addresses must differ")

    if source_ip not in meta.allowed_sources:
        raise CaptureError("Source address is not in allowed_sources")

    version = data.get("tool_version")

    if not isinstance(version, str) or not version.strip():
        raise CaptureError("Missing tool version")

    return HydraMeta(
        capture=meta,
        source_ip=source_ip,
        target=target,
        tool=TOOL,
        tool_version=version,
    )
