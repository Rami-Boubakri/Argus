"""Replay of a Nikto capture through the real command line (ARG-61, acceptance criterion 3).

A small synthetic capture (normal requests from the target itself, then a Nikto 2.5 burst
from 192.168.33.130 against 192.168.33.131) is validated, its label is appended to a
labels.csv, the logs go through ``argus detect`` and ``argus analyze``, and the labelling
code of the training step marks exactly the scan windows as attack.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from argus.analytics.labeling import LABEL_COLUMN, label_windows, load_labels
from argus.analytics.pipeline import build_windows
from argus.cli.main import app
from argus.export.jsonl import read_events
from argus.lab.nikto import main as validate_main

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = PROJECT_ROOT / "rules"
START = datetime(2026, 12, 1, 15, 0, 0, tzinfo=UTC)
END = START + timedelta(minutes=30)
SCAN_START = START + timedelta(minutes=20)
KALI = "192.168.33.130"
UBUNTU = "192.168.33.131"
NIKTO_UA = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:004127)"
BROWSER = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
PATHS = ("/admin/", "/.env", "/.git/config", "/phpmyadmin/", "/cgi-bin/printenv", "/backup.zip")

runner = CliRunner()


def web_line(moment: datetime, ip: str, path: str, status: int, agent: str) -> str:
    stamp = moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 274 "-" "{agent}"'


def build_capture(root: Path) -> Path:
    folder = root / "lab" / "nikto" / "captures" / "nikto-20261201T150000Z"
    logs = folder / "logs"
    logs.mkdir(parents=True)
    marker = {
        "capture_id": "nikto-20261201T150000Z",
        "scenario": "nikto",
        "status": "complete",
        "start_utc": "2026-12-01T15:00:00Z",
        "end_utc": "2026-12-01T15:30:00Z",
        "timezone": "UTC",
        "source_ip": KALI,
        "target": UBUNTU,
        "tool": "nikto",
        "tool_version": "2.5.0",
        "command": f"nikto -h http://{UBUNTU}/",
        "allowed_sources": [KALI, "127.0.0.1", "::1", UBUNTU],
        "allowed_users": [],
    }
    (folder / "capture.json").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    normal = [
        web_line(START + timedelta(minutes=minute, seconds=7), UBUNTU, "/", 200, BROWSER)
        for minute in range(30)
    ]
    scan = [
        web_line(
            SCAN_START + timedelta(seconds=index),
            KALI,
            f"{PATHS[index % len(PATHS)]}{index}",
            404,
            NIKTO_UA,
        )
        for index in range(240)  # 4 minutes of scanning, one request per second
    ]
    auth = [
        "Dec  1 15:02:11 lab-target sshd[4242]: Accepted publickey for rayen from 127.0.0.1 "
        "port 51000 ssh2: ED25519 SHA256:abcdef"
    ]
    (logs / "access.log").write_text("\n".join(sorted([*normal, *scan])) + "\n", encoding="utf-8")
    (logs / "auth.log").write_text("\n".join(auth) + "\n", encoding="utf-8")
    reference = (END + timedelta(hours=1)).timestamp()
    for path in logs.iterdir():
        os.utime(path, (reference, reference))  # syslog lines take their year from the file
    return folder


@pytest.fixture
def workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    shutil.copyfile(PROJECT_ROOT / "argus.toml", tmp_path / "argus.toml")
    return tmp_path


def test_capture_labels_and_cli_replay(workdir: Path) -> None:
    folder = build_capture(workdir)
    labels = workdir / "lab" / "ground_truth" / "labels.csv"

    # 1. validate the capture and append its ground truth
    assert validate_main([str(folder), "--rules", str(RULES_DIR), "--append-labels"]) == 0
    assert labels.read_text(encoding="utf-8").splitlines() == [
        "source_ip,start_utc,end_utc,attack_type,tool",
        f"{KALI},2026-12-01T15:00:00Z,2026-12-01T15:30:00Z,web_scan,nikto",
    ]

    # 2. argus detect on the collected logs
    detected = runner.invoke(
        app,
        [
            "detect",
            str(folder / "logs"),
            "--rules",
            str(RULES_DIR),
            "--events-output",
            "data/nikto-events.jsonl",
            "--alerts-output",
            "data/nikto-alerts.jsonl",
        ],
    )
    assert detected.exit_code == 0, detected.output
    assert "Events exported: 271" in detected.output
    alerts = [
        json.loads(line)
        for line in (workdir / "data" / "nikto-alerts.jsonl").read_text("utf-8").splitlines()
    ]
    assert alerts
    assert all(KALI in json.dumps(alert) for alert in alerts)

    # 3. argus analyze on what detect wrote
    analyzed = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            "data/nikto-events.jsonl",
            "--alerts",
            "data/nikto-alerts.jsonl",
            "--output",
            "data/nikto-alerts.enriched.jsonl",
        ],
    )
    assert analyzed.exit_code == 0, analyzed.output
    assert "Analysis completed." in analyzed.output
    enriched = (workdir / "data" / "nikto-alerts.enriched.jsonl").read_text("utf-8")
    assert KALI in enriched

    # 4. the training code reads labels.csv and marks exactly the scan windows as attack
    events = read_events(workdir / "data" / "nikto-events.jsonl", strict=False)
    web = build_windows(events, "5min")["web"]
    labelled = label_windows(web, load_labels(labels), "5min")
    attack = labelled[labelled[LABEL_COLUMN] == 1]
    assert set(attack["source_ip"]) == {KALI}
    assert list(attack["window_start"]) == [SCAN_START]  # the 4-minute burst fills one window
    assert (labelled.loc[labelled["source_ip"] == UBUNTU, LABEL_COLUMN] == 0).all()
