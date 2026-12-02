"""End-to-end integration tests for the ARGUS detect command (ARG-34)."""

import shutil
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from argus.cli.main import app
from argus.export.jsonl import iter_jsonl, load_alerts, read_events

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_LOGS = PROJECT_ROOT / "tests" / "fixtures" / "logs"
AUTH_RULES = PROJECT_ROOT / "rules" / "auth"

runner = CliRunner()


@pytest.fixture
def workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Isolate configuration, input logs and generated output files."""
    monkeypatch.chdir(tmp_path)

    shutil.copyfile(
        PROJECT_ROOT / "argus.toml",
        tmp_path / "argus.toml",
    )

    return tmp_path


def run_detect(
    logs: Path,
    workspace: Path,
) -> tuple[Path, Path]:
    """Execute the real CLI and return the generated output paths."""
    events_path = workspace / "output" / "events.jsonl"
    alerts_path = workspace / "output" / "alerts.jsonl"

    result = runner.invoke(
        app,
        [
            "detect",
            str(logs),
            "--rules",
            str(AUTH_RULES),
            "--events-output",
            str(events_path),
            "--alerts-output",
            str(alerts_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert events_path.is_file()
    assert alerts_path.is_file()

    return events_path, alerts_path


def test_detect_fixture_logs(workspace: Path) -> None:
    events_path, alerts_path = run_detect(
        FIXTURE_LOGS,
        workspace,
    )

    events = read_events(events_path)
    alerts = load_alerts(alerts_path, events_path)

    accepted_lines = (FIXTURE_LOGS / "auth.log").read_text(encoding="utf-8").splitlines()

    assert len(events) == len(accepted_lines) == 6
    assert len(alerts) == 2

    assert {alert.rule_id for alert in alerts} == {
        "SL-AUTH-001",
        "SL-AUTH-003",
    }


def test_detect_jsonl_round_trip(workspace: Path) -> None:
    events_path, alerts_path = run_detect(
        FIXTURE_LOGS,
        workspace,
    )

    events = read_events(events_path)
    alerts = load_alerts(alerts_path, events_path)

    events_by_id = {event.id: event for event in events}

    assert len(events_by_id) == 6
    assert len(alerts) == 2

    expected = {
        "SL-AUTH-001": (73, 5),
        "SL-AUTH-003": (85, 6),
    }

    for alert in alerts:
        score, event_count = expected[alert.rule_id]

        assert alert.score == score
        assert alert.event_count == event_count
        assert alert.mitre is not None
        assert alert.mitre.technique_id == "T1110"

        for event in alert.events:
            assert event.id in events_by_id
            assert event == events_by_id[event.id]

    event_records = list(iter_jsonl(events_path))
    alert_records = list(iter_jsonl(alerts_path))

    assert event_records == [event.to_ecs() for event in events]

    assert alert_records == [alert.to_ecs() for alert in alerts]


def test_detect_normal_logs(workspace: Path) -> None:
    logs = workspace / "logs"
    logs.mkdir()

    (logs / "auth.log").write_text(
        "2026-12-02T10:00:00+00:00 ubuntu-lab "
        "sshd[1001]: Accepted password for alice "
        "from 192.0.2.10 port 50001 ssh2\n",
        encoding="utf-8",
    )

    events_path, alerts_path = run_detect(
        logs,
        workspace,
    )

    assert len(read_events(events_path)) == 1
    assert load_alerts(alerts_path, events_path) == []
    assert alerts_path.read_bytes() == b""


def test_detect_malformed_log(workspace: Path) -> None:
    logs = workspace / "logs"
    logs.mkdir()

    valid_logs = (FIXTURE_LOGS / "auth.log").read_text(encoding="utf-8")

    (logs / "auth.log").write_text(
        valid_logs + "\nmalformed authentication log\n",
        encoding="utf-8",
    )

    events_path, alerts_path = run_detect(
        logs,
        workspace,
    )

    assert len(read_events(events_path)) == 6
    assert len(load_alerts(alerts_path, events_path)) == 2

    rejected_path = workspace / "data" / "rejected.jsonl"

    assert rejected_path.is_file()

    rejected = list(iter_jsonl(rejected_path))

    assert len(rejected) == 1
    assert rejected[0]["original"] == ("malformed authentication log")


def test_detect_empty_directory(workspace: Path) -> None:
    logs = workspace / "logs"
    logs.mkdir()

    events_path, alerts_path = run_detect(
        logs,
        workspace,
    )

    assert events_path.read_bytes() == b""
    assert alerts_path.read_bytes() == b""


def test_detect_default_options(workspace: Path) -> None:
    shutil.copytree(
        AUTH_RULES,
        workspace / "rules" / "auth",
    )

    result = runner.invoke(
        app,
        ["detect", str(FIXTURE_LOGS)],
    )

    assert result.exit_code == 0, result.output

    events_path = workspace / "data" / "events.jsonl"
    alerts_path = workspace / "data" / "alerts.jsonl"

    assert events_path.is_file()
    assert alerts_path.is_file()

    assert len(read_events(events_path)) == 6
    assert len(load_alerts(alerts_path, events_path)) == 2


def test_detect_configuration_timezone(
    workspace: Path,
) -> None:
    """Changing the configured timezone changes normalized timestamps."""
    logs = workspace / "logs"
    logs.mkdir()

    (logs / "auth.log").write_text(
        "2026-12-02T10:00:00 ubuntu-lab "
        "sshd[1001]: Accepted password for alice "
        "from 192.0.2.10 port 50001 ssh2\n",
        encoding="utf-8",
    )

    config_path = workspace / "argus.toml"

    config_path.write_text(
        '[ingestion]\nsource_timezone = "UTC"\n',
        encoding="utf-8",
    )

    events_path, _ = run_detect(logs, workspace)
    utc_events = read_events(events_path)

    config_path.write_text(
        '[ingestion]\nsource_timezone = "Africa/Tunis"\n',
        encoding="utf-8",
    )

    events_path, _ = run_detect(logs, workspace)
    tunis_events = read_events(events_path)

    assert len(utc_events) == 1
    assert len(tunis_events) == 1

    assert utc_events[0].timestamp - tunis_events[0].timestamp == timedelta(hours=1)

    assert utc_events[0].timestamp.hour == 10
    assert tunis_events[0].timestamp.hour == 9


def test_detect_configuration_rejected_path(
    workspace: Path,
) -> None:
    """Rejected records follow the configured output path."""
    logs = workspace / "logs"
    logs.mkdir()

    (logs / "auth.log").write_text(
        "malformed authentication log\n",
        encoding="utf-8",
    )

    config_path = workspace / "argus.toml"

    config_path.write_text(
        '[ingestion]\nrejected_path = "custom/rejected.jsonl"\n',
        encoding="utf-8",
    )

    events_path, alerts_path = run_detect(
        logs,
        workspace,
    )

    rejected_path = workspace / "custom" / "rejected.jsonl"

    assert rejected_path.is_file()
    assert not (workspace / "data" / "rejected.jsonl").exists()

    rejected = list(iter_jsonl(rejected_path))

    assert len(rejected) == 1
    assert rejected[0]["original"] == ("malformed authentication log")

    assert read_events(events_path) == []
    assert load_alerts(alerts_path, events_path) == []


def test_detect_independent_processes(
    workspace: Path,
) -> None:
    """Detection output can be consumed by a separate Python process."""
    events_path = workspace / "output" / "events.jsonl"
    alerts_path = workspace / "output" / "alerts.jsonl"

    detection = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "argus.cli.main",
            "detect",
            str(FIXTURE_LOGS),
            "--rules",
            str(AUTH_RULES),
            "--events-output",
            str(events_path),
            "--alerts-output",
            str(alerts_path),
        ],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert detection.returncode == 0, detection.stderr
    assert events_path.is_file()
    assert alerts_path.is_file()

    consumer_code = """
import sys
from pathlib import Path

from argus.export.jsonl import load_alerts, read_events

events_path = Path(sys.argv[1])
alerts_path = Path(sys.argv[2])

events = read_events(events_path)
alerts = load_alerts(alerts_path, events_path)

assert len(events) == 6
assert len(alerts) == 2

events_by_id = {event.id: event for event in events}

assert {alert.rule_id for alert in alerts} == {
    "SL-AUTH-001",
    "SL-AUTH-003",
}

expected = {
    "SL-AUTH-001": (73, 5),
    "SL-AUTH-003": (85, 6),
}

for alert in alerts:
    score, event_count = expected[alert.rule_id]
    assert alert.score == score
    assert alert.event_count == event_count

    for event in alert.events:
        assert event.id in events_by_id
        assert event == events_by_id[event.id]

print("Independent file consumption successful")
"""

    consumer = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            consumer_code,
            str(events_path),
            str(alerts_path),
        ],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert consumer.returncode == 0, consumer.stderr
    assert "Independent file consumption successful" in consumer.stdout
