"""End-to-end integration tests for the ARGUS report command (ARG-50, FR-CLI-04)."""

import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from argus.cli.main import app
from argus.export.jsonl import write_alerts, write_events
from argus.models.schema import Alert, Event, MitreTechnique, Outcome

PROJECT_ROOT = Path(__file__).resolve().parents[2]

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
HELP_ENV = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120"}

runner = CliRunner()


# --- input builders ----------------------------------------------------------------
def auth_event(minutes: float, original: str | None = None) -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=original or f"sshd Failed password for root from {ATTACKER} at +{minutes}",
        outcome=Outcome.FAILURE,
        source_ip=ATTACKER,
        user_name="root",
        host_hostname="argus-target",
    )


def rule_alert(events: list[Event]) -> Alert:
    return Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="Many failed SSH logins from one IP",
        ruleset="auth",
        mitre=BRUTE_FORCE,
        score=73,
        events=events,
        timestamp=max(event.timestamp for event in events),
        id="rule-alert-1",
        source_ip=ATTACKER,
    )


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate configuration, input files and generated output files."""
    monkeypatch.chdir(tmp_path)
    shutil.copyfile(PROJECT_ROOT / "argus.toml", tmp_path / "argus.toml")
    return tmp_path


def write_inputs(directory: Path, events_name: str = "events.jsonl") -> tuple[Path, Path]:
    """Write events, rule alerts and the enriched alerts that `argus analyze` would write."""
    directory.mkdir(parents=True, exist_ok=True)
    events = [auth_event(minute) for minute in range(5)]
    events_path = directory / events_name
    alerts_path = directory / "alerts.jsonl"
    enriched_path = directory / "alerts.enriched.jsonl"

    write_events(events_path, events)
    write_alerts(alerts_path, [rule_alert(events)])

    analysis = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(enriched_path),
        ],
    )
    assert analysis.exit_code == 0, analysis.output

    return events_path, enriched_path


def run_report(workspace: Path, *extra: str) -> tuple[Path, str]:
    events_path, alerts_path = write_inputs(workspace / "input")
    output_path = workspace / "output" / "report.pdf"

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(output_path),
            *extra,
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.is_file()

    return output_path, result.output


# --- successful runs ---------------------------------------------------------------
def pdf_text(path: Path) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(path).pages)


def test_report_writes_a_pdf_file_and_prints_a_summary(workspace: Path) -> None:
    """FR-CLI-04 / FR-RPT-01: the three options create one PDF file."""
    output_path, output = run_report(workspace)
    assert output_path.read_bytes().startswith(b"%PDF-")
    text = pdf_text(output_path)

    assert "Argus Security Incident Report" in text
    assert "SL-AUTH-001" in text
    assert "SSH brute force" in text

    lines = output.splitlines()

    assert lines[0] == "Report completed."
    assert "Events analysed: 5" in lines
    assert "Alerts reported: 1" in lines
    assert "Occurrences: 1" in lines
    assert any(line.startswith("By severity: ") and "high: 1" in line for line in lines)
    assert any(line.startswith("By detection type: ") and "rule: 1" in line for line in lines)
    assert lines[-1] == f"Report output: {output_path}"


def test_report_default_options(workspace: Path) -> None:
    """With no option, `argus report` continues where `argus analyze` stops."""
    write_inputs(workspace / "data")

    result = runner.invoke(app, ["report"])

    assert result.exit_code == 0, result.output

    output_path = workspace / "reports" / "report.pdf"

    assert output_path.is_file()
    assert output_path.read_bytes().startswith(b"%PDF-")
    assert "SL-AUTH-001" in pdf_text(output_path)
    assert "Report output: " + str(Path("reports") / "report.pdf") in result.output


def test_report_long_output_option(workspace: Path) -> None:
    events_path, alerts_path = write_inputs(workspace / "input")
    output_path = workspace / "custom.pdf"

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.is_file()


def test_report_replaces_an_earlier_report(workspace: Path) -> None:
    output_path, _ = run_report(workspace)
    output_path.write_text("old report", encoding="utf-8")

    events_path, alerts_path = write_inputs(workspace / "input")
    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.read_bytes().startswith(b"%PDF-")


def test_report_with_no_alerts_is_still_a_report(workspace: Path) -> None:
    events_path, _ = write_inputs(workspace / "input")
    empty_alerts = workspace / "empty.jsonl"
    empty_alerts.write_text("", encoding="utf-8")
    output_path = workspace / "report.pdf"

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(empty_alerts),
            "-o",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Alerts reported: 0" in result.output
    assert "No alerts were found" in pdf_text(output_path)


def test_report_shows_an_injected_script_as_text(workspace: Path) -> None:
    """AT-12: a hostile log line reaches the report as text, never as markup."""
    payload = '<script>alert("pwned")</script>'
    events = [auth_event(0, original=payload)]
    events_path = workspace / "events.jsonl"
    alerts_path = workspace / "alerts.jsonl"
    enriched_path = workspace / "alerts.enriched.jsonl"
    write_events(events_path, events)
    write_alerts(alerts_path, [rule_alert(events)])
    analysis = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(enriched_path),
        ],
    )
    assert analysis.exit_code == 0, analysis.output

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(enriched_path),
            "-o",
            str(workspace / "report.pdf"),
        ],
    )
    report = workspace / "report.pdf"

    assert result.exit_code == 0, result.output
    assert report.read_bytes().startswith(b"%PDF-")
    # PDF text is drawn, never executed; the payload is kept as plain text.
    assert "<script>" in pdf_text(report)


# --- errors ------------------------------------------------------------------------
@pytest.mark.parametrize("missing", ["--events", "--alerts"])
def test_report_missing_input_file(workspace: Path, missing: str) -> None:
    """FR-CLI-05: a missing input file is a run error (exit code 1), and nothing is written."""
    events_path, alerts_path = write_inputs(workspace / "input")
    paths = {"--events": events_path, "--alerts": alerts_path}
    paths[missing] = workspace / "missing.jsonl"
    output_path = workspace / "output" / "report.pdf"

    arguments = ["report", "-o", str(output_path)]
    for option, path in paths.items():
        arguments += [option, str(path)]

    result = runner.invoke(app, arguments)

    assert result.exit_code == 1
    assert "file does not exist" in result.output
    assert str(workspace / "missing.jsonl") in result.output
    assert "Traceback" not in result.output
    assert not output_path.exists()
    assert not output_path.parent.exists()


def test_report_missing_default_inputs(workspace: Path) -> None:
    result = runner.invoke(app, ["report"])

    assert result.exit_code == 1
    assert "Events file does not exist" in result.output
    assert not (workspace / "reports").exists()


def test_report_unknown_option(workspace: Path) -> None:
    """FR-CLI-05: a bad argument is a usage error (exit code 2)."""
    result = runner.invoke(app, ["report", "--unknown"])

    assert result.exit_code == 2


@pytest.mark.parametrize("target", ["events", "alerts", "argus.toml", "directory"])
def test_report_protects_inputs_and_configuration(workspace: Path, target: str) -> None:
    events_path, alerts_path = write_inputs(workspace / "input")
    (workspace / "folder").mkdir()
    outputs = {
        "events": events_path,
        "alerts": alerts_path,
        "argus.toml": workspace / "argus.toml",
        "directory": workspace / "folder",
    }
    before = {
        path: path.read_bytes() for path in (events_path, alerts_path, workspace / "argus.toml")
    }

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(outputs[target]),
        ],
    )

    assert result.exit_code == 2
    assert {path: path.read_bytes() for path in before} == before


def test_report_invalid_configuration(workspace: Path) -> None:
    (workspace / "argus.toml").write_text(
        "[analytics.iforest]\ncontamination = 0.9\n", encoding="utf-8"
    )

    result = runner.invoke(app, ["report"])

    assert result.exit_code == 1
    assert "Invalid configuration" in result.output


def test_report_unwritable_output(workspace: Path) -> None:
    """An output that cannot be written is a run error (exit code 1), not a traceback."""
    events_path, alerts_path = write_inputs(workspace / "input")
    (workspace / "blocker").write_text("not a directory", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "report",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(workspace / "blocker" / "report.pdf"),
        ],
    )

    assert result.exit_code == 1
    assert "Report generation failed" in result.output
    assert "Traceback" not in result.output


def test_report_help_lists_the_options() -> None:
    result = runner.invoke(app, ["report", "--help"], env=HELP_ENV)
    plain_output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)

    assert result.exit_code == 0
    for option in ("--events", "--alerts", "--output", "-o"):
        assert option in plain_output
    assert "not implemented" not in plain_output


def test_report_is_listed_by_the_main_help() -> None:
    result = runner.invoke(app, ["--help"], env=HELP_ENV)

    assert result.exit_code == 0
    assert "report" in result.output


# --- independence (FR-CLI-07) ------------------------------------------------------
def test_report_independent_process(workspace: Path) -> None:
    """FR-CLI-07: files from an earlier session are enough; two runs give the same report."""
    events_path, alerts_path = write_inputs(workspace / "input")
    outputs = [workspace / "first.pdf", workspace / "second.pdf"]

    for output_path in outputs:
        run = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "argus.cli.main",
                "report",
                "--events",
                str(events_path),
                "--alerts",
                str(alerts_path),
                "-o",
                str(output_path),
            ],
            cwd=workspace,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

        assert run.returncode == 0, run.stderr
        assert "Report completed." in run.stdout

    first, second = (pdf_text(path) for path in outputs)

    assert "SL-AUTH-001" in first
    # Only the generation time differs between two runs.
    stamp = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
    assert stamp.sub("", first) == stamp.sub("", second)
