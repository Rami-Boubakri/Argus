"""Replay recorded SSH evidence through ARGUS (ARG-60, AT-13)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from argus.analytics.labeling import LABEL_COLUMN, label_windows, load_labels
from argus.analytics.pipeline import build_windows
from argus.cli.main import app
from argus.export.jsonl import read_events

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = PROJECT_ROOT / "rules"
VALIDATOR = PROJECT_ROOT / "lab/hydra/validate_hydra.py"

SOURCE = "192.168.33.130"
TARGET = "192.168.33.131"

runner = CliRunner()


def test_capture_labels_and_cli_replay(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    shutil.copyfile(
        PROJECT_ROOT / "argus.toml",
        tmp_path / "argus.toml",
    )

    folder = tmp_path / "capture"
    logs = folder / "logs"
    logs.mkdir(parents=True)

    metadata = {
        "capture_id": "hydra-replay-test",
        "scenario": "hydra",
        "status": "complete",
        "start_utc": "2026-12-11T15:00:00Z",
        "end_utc": "2026-12-11T15:05:00Z",
        "timezone": "UTC",
        "hostname": "lab",
        "source_ip": SOURCE,
        "target": TARGET,
        "tool": "hydra",
        "tool_version": "synthetic-test",
        "allowed_sources": [SOURCE, TARGET],
        "allowed_users": ["test_user"],
    }

    (folder / "capture.json").write_text(
        json.dumps(metadata),
        encoding="utf-8",
    )

    auth = [
        f"Dec 11 15:01:{second:02d} lab sshd[1234]: "
        f"Failed password for test_user from {SOURCE} "
        "port 51000 ssh2"
        for second in range(6)
    ]

    (logs / "auth.log").write_text(
        "\n".join(auth) + "\n",
        encoding="utf-8",
    )

    (logs / "access.log").write_text(
        "",
        encoding="utf-8",
    )

    reference = datetime(2026, 12, 11, 16, 0, tzinfo=UTC).timestamp()

    for path in logs.iterdir():
        os.utime(path, (reference, reference))

    labels = tmp_path / "labels.csv"
    manifest = tmp_path / "manifest.json"

    validated = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(VALIDATOR),
            str(folder),
            "--rules",
            str(RULES_DIR),
            "--append-labels",
            str(labels),
            "--write-manifest",
            str(manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert validated.returncode == 0, validated.stderr
    assert "RESULT: PASS" in validated.stdout
    assert manifest.exists()

    assert labels.read_text(encoding="utf-8").splitlines() == [
        "source_ip,start_utc,end_utc,attack_type,tool",
        f"{SOURCE},2026-12-11T15:00:00Z,2026-12-11T15:05:00Z,brute_force,hydra",
    ]

    detected = runner.invoke(
        app,
        [
            "detect",
            str(logs),
            "--rules",
            str(RULES_DIR),
            "--events-output",
            "data/events.jsonl",
            "--alerts-output",
            "data/alerts.jsonl",
        ],
    )

    assert detected.exit_code == 0, detected.output

    alerts = (tmp_path / "data/alerts.jsonl").read_text(encoding="utf-8")

    assert "SL-AUTH-001" in alerts

    analyzed = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            "data/events.jsonl",
            "--alerts",
            "data/alerts.jsonl",
            "--output",
            "data/alerts.enriched.jsonl",
        ],
    )

    assert analyzed.exit_code == 0, analyzed.output
    assert "Analysis completed." in analyzed.output

    events = read_events(
        tmp_path / "data/events.jsonl",
        strict=False,
    )

    assert len(events) == 6

    windows = build_windows(events, "5min")["auth"]

    labelled = label_windows(
        windows,
        load_labels(labels),
        "5min",
    )

    attack = labelled[labelled[LABEL_COLUMN] == 1]

    assert not attack.empty
    assert set(attack["source_ip"]) == {SOURCE}
