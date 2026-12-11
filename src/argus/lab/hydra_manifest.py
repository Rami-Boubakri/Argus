"""Build a shareable manifest for recorded SSH evidence (ARG-60)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from argus.analytics.labeling import LABEL_COLUMNS
from argus.lab.capture import (
    CaptureError,
    CaptureMeta,
    SourceStats,
)
from argus.lab.hydra import ValidationResult


def build_manifest(
    meta: CaptureMeta,
    auth: SourceStats,
    web: SourceStats,
    rule_alerts: dict[str, int],
    problems: tuple[str, ...],
    window_minutes: int,
) -> dict[str, Any]:
    """Build a manifest without including raw logs or credentials."""

    return {
        "capture_id": meta.capture_id,
        "scenario": meta.scenario,
        "start_utc": meta.start_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end_utc": meta.end_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "timezone": meta.timezone,
        "window_minutes": window_minutes,
        "sources": {
            "auth": auth.to_dict(),
            "web": web.to_dict(),
        },
        "rule_alerts": dict(rule_alerts),
        "result": "FAIL" if problems else "PASS",
    }


def write_manifest(
    manifest: dict[str, Any],
    path: Path,
) -> None:
    """Write only manifests that have passed validation."""

    if manifest.get("result") != "PASS":
        raise CaptureError("Refusing to write a manifest for a failed capture")

    path.parent.mkdir(parents=True, exist_ok=True)

    text = (
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    path.write_text(
        text,
        encoding="utf-8",
        newline="\n",
    )


def build_validated_manifest(
    result: ValidationResult,
    window_minutes: int,
) -> dict[str, Any]:
    """Build a manifest from the integrated validation result."""

    manifest = build_manifest(
        meta=result.meta.capture,
        auth=result.auth,
        web=result.web,
        rule_alerts=result.inspection.rule_alerts,
        problems=result.inspection.problems,
        window_minutes=window_minutes,
    )

    manifest.update(
        {
            "source_ip": result.meta.source_ip,
            "target": result.meta.target,
            "tool": result.meta.tool,
            "tool_version": result.meta.tool_version,
            "label": dict(
                zip(
                    LABEL_COLUMNS,
                    result.label.as_csv(),
                    strict=True,
                )
            ),
        }
    )

    return manifest
