"""Unit tests for the argus export command (ARG-69: FR-RPT-06, AT-22)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from argus.cli import main
from argus.cli.main import ExportFormat, app, export_outputs, validate_export_paths
from argus.export.jsonl import write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

runner = CliRunner()

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


def make_inputs(directory: Path) -> tuple[Path, Path]:
    """events.jsonl with a login, a web request and a syslog line, and two enriched alerts."""
    login = Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original="Failed password for root from 203.0.113.66",
        category=["authentication"],
        outcome=Outcome.FAILURE,
        source_ip="203.0.113.66",
        user_name="root",
        id="e1",
    )
    web = Event(
        timestamp=T0 + timedelta(minutes=1),
        dataset="apache.access",
        action="http_request",
        original='10.0.0.2 "GET /admin 404"',
        category=["web"],
        source_ip="10.0.0.2",
        http_method="GET",
        url_original="/admin",
        http_status_code=404,
        id="e2",
    )
    plain = Event(
        timestamp=T0 + timedelta(minutes=2),
        dataset="system.syslog",
        action="cron_job",
        original="CRON[1]: job",
        id="e3",
    )
    rule = Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="Many failed logins",
        ruleset="argus-auth",
        mitre=BRUTE_FORCE,
        score=73,
        events=[login],
        timestamp=T0,
        source_ip="203.0.113.66",
        id="a1",
    )
    anomaly = Alert(
        rule_id="AN-ZSCORE",
        rule_name="Z-score anomaly",
        rule_description="",
        ruleset="argus-anomaly",
        mitre=None,
        score=95,
        events=[web],
        detection_type=DetectionType.ANOMALY,
        timestamp=T0,
        id="a2",
    )
    events = directory / "events.jsonl"
    alerts = directory / "alerts.enriched.jsonl"
    write_events(events, [login, web, plain])
    lines = []
    for alert, duplicates in ((rule, 2), (anomaly, 0)):
        record = alert.to_ecs()
        record["argus"]["duplicate_count"] = duplicates
        lines.append(json.dumps(record))
    alerts.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return events, alerts


def read_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_export_outputs_are_two_files_in_the_output_directory() -> None:
    assert export_outputs(Path("out")) == (
        Path("out") / "alerts.ocsf.jsonl",
        Path("out") / "events.ocsf.jsonl",
    )


def test_export_format_has_only_ocsf() -> None:
    assert [item.value for item in ExportFormat] == ["ocsf"]


def test_validate_export_paths_accepts_existing_inputs_and_a_new_output(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    validate_export_paths(events, alerts, tmp_path / "exports" / "ocsf")  # folder is new


def test_validate_export_paths_accepts_the_input_folder_as_output(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    validate_export_paths(events, alerts, tmp_path)  # different file names: nothing is replaced


@pytest.mark.parametrize("missing", ["events", "alerts"])
def test_validate_export_paths_rejects_a_missing_input(
    tmp_path: Path, missing: str, capsys: pytest.CaptureFixture[str]
) -> None:
    events, alerts = make_inputs(tmp_path)
    gone = tmp_path / "gone.jsonl"

    with pytest.raises(typer.Exit) as raised:
        validate_export_paths(
            gone if missing == "events" else events,
            gone if missing == "alerts" else alerts,
            tmp_path / "out",
        )

    assert raised.value.exit_code == 1
    label = "Events" if missing == "events" else "Alerts"
    assert f"Error: {label} file does not exist: {gone}" in capsys.readouterr().err


def test_validate_export_paths_rejects_a_file_as_output_directory(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    with pytest.raises(typer.BadParameter, match="not a directory"):
        validate_export_paths(events, alerts, events)


def test_validate_export_paths_rejects_a_directory_in_place_of_an_output_file(
    tmp_path: Path,
) -> None:
    events, alerts = make_inputs(tmp_path)
    (tmp_path / "out" / "alerts.ocsf.jsonl").mkdir(parents=True)

    with pytest.raises(typer.BadParameter, match="not a file"):
        validate_export_paths(events, alerts, tmp_path / "out")


@pytest.mark.parametrize("target", ["events", "alerts"])
def test_validate_export_paths_rejects_an_input_that_would_be_overwritten(
    tmp_path: Path, target: str
) -> None:
    events, alerts = make_inputs(tmp_path)
    folder = tmp_path / "out"
    folder.mkdir()
    named = folder / ("events.ocsf.jsonl" if target == "events" else "alerts.ocsf.jsonl")
    named.write_text("", encoding="utf-8")

    with pytest.raises(typer.BadParameter, match="overwrite an input"):
        validate_export_paths(
            named if target == "events" else events, named if target == "alerts" else alerts, folder
        )


def test_export_writes_both_files_and_prints_a_summary(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)
    out = tmp_path / "exports"

    result = runner.invoke(
        app,
        [
            "export",
            "--format",
            "ocsf",
            "--events",
            str(events),
            "--alerts",
            str(alerts),
            "-o",
            str(out),
        ],
    )

    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [
        "Export completed.",
        "Format: ocsf (OCSF 1.10.0)",
        "Events exported: 3",
        "Alerts exported: 2",
        f"Events output: {out / 'events.ocsf.jsonl'}",
        f"Alerts output: {out / 'alerts.ocsf.jsonl'}",
    ]
    findings = read_lines(out / "alerts.ocsf.jsonl")
    assert [f["class_uid"] for f in findings] == [2004, 2004]
    assert [f["finding_info"]["uid"] for f in findings] == ["a1", "a2"]
    assert findings[0]["count"] == 3  # argus.duplicate_count 2 -> three occurrences
    assert "count" not in findings[1]
    records = read_lines(out / "events.ocsf.jsonl")
    assert [r["class_uid"] for r in records] == [3002, 4002, 0]
    assert [r["metadata"]["uid"] for r in records] == ["e1", "e2", "e3"]


def test_export_is_repeatable(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)
    out = tmp_path / "exports"
    args = ["export", "--events", str(events), "--alerts", str(alerts), "-o", str(out)]

    assert runner.invoke(app, args).exit_code == 0
    first = (out / "alerts.ocsf.jsonl").read_bytes(), (out / "events.ocsf.jsonl").read_bytes()
    assert runner.invoke(app, args).exit_code == 0

    assert first == (
        (out / "alerts.ocsf.jsonl").read_bytes(),
        (out / "events.ocsf.jsonl").read_bytes(),
    )


def test_export_uses_the_default_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    make_inputs(data)

    result = runner.invoke(app, ["export"])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "exports" / "ocsf" / "alerts.ocsf.jsonl").is_file()
    assert (tmp_path / "exports" / "ocsf" / "events.ocsf.jsonl").is_file()


def test_export_skips_an_alert_whose_events_are_missing(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)
    write_events(events, [])  # no evidence for any alert
    out = tmp_path / "exports"

    result = runner.invoke(
        app, ["export", "--events", str(events), "--alerts", str(alerts), "-o", str(out)]
    )

    assert result.exit_code == 0, result.output
    assert "Alerts exported: 0" in result.output


def test_export_rejects_an_unknown_format_with_exit_code_2(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    result = runner.invoke(
        app, ["export", "--format", "stix", "--events", str(events), "--alerts", str(alerts)]
    )

    assert result.exit_code == 2
    assert not (tmp_path / "exports").exists()


def test_export_reports_a_missing_input_with_exit_code_1(tmp_path: Path) -> None:
    events, _ = make_inputs(tmp_path)

    result = runner.invoke(
        app, ["export", "--events", str(events), "--alerts", str(tmp_path / "nope.jsonl")]
    )

    assert result.exit_code == 1
    assert "Alerts file does not exist" in result.output


def test_export_rejects_a_bad_output_path_with_exit_code_2(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    result = runner.invoke(
        app, ["export", "--events", str(events), "--alerts", str(alerts), "-o", str(events)]
    )

    assert result.exit_code == 2


@pytest.mark.parametrize("error", [OSError("disk full"), ValueError("bad value")])
def test_export_turns_runtime_errors_into_exit_code_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    events, alerts = make_inputs(tmp_path)

    def fail(*args: Any, **kwargs: Any) -> int:
        raise error

    monkeypatch.setattr(main, "write_ocsf_events", fail)

    result = runner.invoke(
        app, ["export", "--events", str(events), "--alerts", str(alerts), "-o", str(tmp_path / "o")]
    )

    assert result.exit_code == 1
    assert f"Error: Export failed: {error}" in result.output


def test_export_fails_when_the_written_records_are_not_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events, alerts = make_inputs(tmp_path)
    monkeypatch.setattr(main, "validate_ocsf_file", lambda path: ["record 1: time: wrong"])

    result = runner.invoke(
        app, ["export", "--events", str(events), "--alerts", str(alerts), "-o", str(tmp_path / "o")]
    )

    assert result.exit_code == 1
    assert "Export wrote invalid OCSF records (2 problems): record 1: time: wrong" in result.output
