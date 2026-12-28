"""Unit tests for the argus report command helpers and wiring (ARG-50)."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from argus.cli import main
from argus.cli.main import app, validate_report_paths
from argus.reporting import pdf_report
from argus.reporting.html_report import SummaryCount

runner = CliRunner()


def make_inputs(directory: Path) -> tuple[Path, Path]:
    events = directory / "events.jsonl"
    alerts = directory / "alerts.enriched.jsonl"
    events.write_text("", encoding="utf-8")
    alerts.write_text("", encoding="utf-8")
    return events, alerts


def test_validate_report_paths_accepts_existing_inputs_and_a_new_output(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    validate_report_paths(events, alerts, tmp_path / "reports" / "report.html")  # folder is new


def test_validate_report_paths_accepts_an_existing_output_file(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)
    output = tmp_path / "report.html"
    output.write_text("old", encoding="utf-8")

    validate_report_paths(events, alerts, output)  # an earlier report is replaced


def test_validate_report_paths_rejects_a_missing_events_file(tmp_path: Path) -> None:
    _, alerts = make_inputs(tmp_path)

    with pytest.raises(typer.Exit) as raised:
        validate_report_paths(tmp_path / "missing.jsonl", alerts, tmp_path / "report.html")

    assert raised.value.exit_code == 1


def test_validate_report_paths_rejects_a_missing_alerts_file(tmp_path: Path) -> None:
    events, _ = make_inputs(tmp_path)

    with pytest.raises(typer.Exit) as raised:
        validate_report_paths(events, tmp_path / "missing.jsonl", tmp_path / "report.html")

    assert raised.value.exit_code == 1


def test_validate_report_paths_names_the_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    events, _ = make_inputs(tmp_path)
    missing = tmp_path / "gone.jsonl"

    with pytest.raises(typer.Exit):
        validate_report_paths(events, missing, tmp_path / "report.html")

    assert f"Error: Alerts file does not exist: {missing}" in capsys.readouterr().err


def test_validate_report_paths_rejects_a_directory_as_output(tmp_path: Path) -> None:
    events, alerts = make_inputs(tmp_path)

    with pytest.raises(typer.BadParameter, match="not a file"):
        validate_report_paths(events, alerts, tmp_path)


@pytest.mark.parametrize("target", ["events", "alerts"])
def test_validate_report_paths_rejects_an_input_as_output(tmp_path: Path, target: str) -> None:
    events, alerts = make_inputs(tmp_path)

    with pytest.raises(typer.BadParameter, match="overwrite an input"):
        validate_report_paths(events, alerts, {"events": events, "alerts": alerts}[target])


def test_validate_report_paths_rejects_the_configuration_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    events, alerts = make_inputs(tmp_path)

    with pytest.raises(typer.BadParameter, match="configuration"):
        validate_report_paths(events, alerts, Path("argus.toml"))


def test_report_passes_the_options_to_write_report_and_prints_its_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command only wires files and prints; rendering is tested in tests/unit/reporting."""
    monkeypatch.chdir(tmp_path)
    events, alerts = make_inputs(tmp_path)
    seen: dict[str, Any] = {}
    real = pdf_report.write_pdf_report

    def spy(events_path: Any, alerts_path: Any, output_path: Any, **kwargs: Any) -> Any:
        seen["paths"] = (events_path, alerts_path, output_path)
        seen["kwargs"] = kwargs
        data = real(events_path, alerts_path, output_path, **kwargs)
        return dataclasses.replace(
            data,
            event_count=7,
            alert_count=3,
            occurrence_count=5,
            by_severity=(SummaryCount("high", 2, 3), SummaryCount("low", 1, 2)),
            by_type=(SummaryCount("rule", 3, 5),),
        )

    monkeypatch.setattr(main, "write_pdf_report", spy)

    result = runner.invoke(
        app, ["report", "--events", str(events), "--alerts", str(alerts), "-o", "out.pdf"]
    )

    assert result.exit_code == 0, result.output
    assert seen["paths"] == (events, alerts, Path("out.pdf"))
    assert seen["kwargs"] == {}
    assert result.output.splitlines() == [
        "Report completed.",
        "Events analysed: 7",
        "Alerts reported: 3",
        "Occurrences: 5",
        "By severity: high: 2, low: 1",
        "By detection type: rule: 3",
        "Report output: out.pdf",
    ]


@pytest.mark.parametrize("error", [OSError("disk full"), ValueError("bad value")])
def test_report_turns_a_write_failure_into_a_run_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    monkeypatch.chdir(tmp_path)
    events, alerts = make_inputs(tmp_path)

    def failing(*args: Any, **kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(main, "write_pdf_report", failing)

    result = runner.invoke(app, ["report", "--events", str(events), "--alerts", str(alerts)])

    assert result.exit_code == 1
    assert f"Error: Report generation failed: {error}" in result.output
    assert "Traceback" not in result.output
