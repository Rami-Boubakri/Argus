"""Tests of the web commands: argus report --open and argus dashboard (ARG-70).

argus report --open opens the PDF file itself; no HTTP server is started for it.

No test opens a browser or keeps a port: the browser, the blocking serve loop and the
dashboard launcher are replaced, and the real report server is bound on port 0.
"""

from __future__ import annotations

import http.client
import sys
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import argus.cli.main as cli
from argus.reporting.serve import make_report_server, report_url, serve_until_interrupted

runner = CliRunner()


def _report_file(tmp_path: Path) -> Path:
    report = tmp_path / "report.html"
    report.write_text("<h1>Argus</h1>", encoding="utf-8")
    return report


# ---------------------------------------------------------------------------
# argus.reporting.serve
# ---------------------------------------------------------------------------
def test_report_server_serves_the_report(tmp_path: Path) -> None:
    report = _report_file(tmp_path)
    server = make_report_server(report, 0)
    url = report_url(server, report)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        connection.request("GET", "/report.html")
        response = connection.getresponse()
        status, body = response.status, response.read()
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert url.startswith("http://127.0.0.1:")
    assert url.endswith("/report.html")
    assert status == 200
    assert body == b"<h1>Argus</h1>"


def test_report_url_quotes_the_file_name(tmp_path: Path) -> None:
    report = tmp_path / "my report.html"
    report.write_text("x", encoding="utf-8")
    server = make_report_server(report, 0)
    try:
        assert report_url(server, report).endswith("/my%20report.html")
    finally:
        server.server_close()


def test_serve_until_interrupted_releases_the_port_on_ctrl_c(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = make_report_server(_report_file(tmp_path), 0)

    def interrupt() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(server, "serve_forever", interrupt)
    serve_until_interrupted(server)

    assert server.socket.fileno() == -1


# ---------------------------------------------------------------------------
# argus report --open
# ---------------------------------------------------------------------------
@pytest.fixture
def report_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    events = tmp_path / "events.jsonl"
    alerts = tmp_path / "alerts.enriched.jsonl"
    output = tmp_path / "report.pdf"
    events.write_text("", encoding="utf-8")
    alerts.write_text("", encoding="utf-8")

    def fake_write_report(
        events_path: Path, alerts_path: Path, output_path: Path
    ) -> SimpleNamespace:
        output_path.write_bytes(b"%PDF-1.7\n")
        return SimpleNamespace(
            event_count=len(events_path.name),
            alert_count=len(alerts_path.name),
            occurrence_count=1,
            by_severity=[],
            by_type=[],
        )

    monkeypatch.setattr(cli, "write_pdf_report", fake_write_report)
    return events, alerts, output


def _report_args(paths: tuple[Path, Path, Path], *extra: str) -> list[str]:
    events, alerts, output = paths
    return ["report", "--events", str(events), "--alerts", str(alerts), "-o", str(output), *extra]


def test_report_open_opens_the_pdf_with_the_default_viewer(
    report_inputs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []

    def fake_open(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr("argus.cli.main.webbrowser.open", fake_open)

    result = runner.invoke(cli.app, _report_args(report_inputs, "--open"))

    assert result.exit_code == 0, result.output
    assert "Report completed." in result.output
    assert opened == [report_inputs[2].resolve().as_uri()]
    assert opened[0].startswith("file:")
    assert opened[0].endswith("/report.pdf")
    assert f"Report opened: {opened[0]}" in result.output


def test_report_without_open_does_not_open_a_viewer(
    report_inputs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> None:
        raise AssertionError("the report must not be opened without --open")

    monkeypatch.setattr("argus.cli.main.webbrowser.open", fail)

    result = runner.invoke(cli.app, _report_args(report_inputs))

    assert result.exit_code == 0, result.output
    assert "Report opened" not in result.output


def test_report_open_says_when_no_viewer_could_be_started(
    report_inputs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("argus.cli.main.webbrowser.open", lambda url: False)

    result = runner.invoke(cli.app, _report_args(report_inputs, "--open"))

    assert result.exit_code == 0, result.output
    assert "Could not open a PDF viewer." in result.output


def test_report_open_turns_a_viewer_error_into_a_run_error(
    report_inputs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(url: str) -> bool:
        raise OSError("no viewer")

    monkeypatch.setattr("argus.cli.main.webbrowser.open", broken)

    result = runner.invoke(cli.app, _report_args(report_inputs, "--open"))

    assert result.exit_code == 1
    assert "Cannot open the report: no viewer" in result.output


def test_report_port_option_is_gone(report_inputs: tuple[Path, Path, Path]) -> None:
    result = runner.invoke(cli.app, _report_args(report_inputs, "--open", "--port", "0"))

    assert result.exit_code == 2


# ---------------------------------------------------------------------------
# argus dashboard
# ---------------------------------------------------------------------------
class FakeTimer:
    """Stands in for threading.Timer and records what would open the browser."""

    created: list[tuple[float, tuple[object, ...]]] = []

    def __init__(
        self, interval: float, function: Callable[..., object], args: tuple[object, ...]
    ) -> None:
        assert callable(function)
        FakeTimer.created.append((interval, args))

    def start(self) -> None:
        return None


@pytest.fixture
def dashboard_calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_main(argv: Sequence[str] | None = None) -> int:
        calls.append(list(argv or []))
        return 0

    FakeTimer.created = []
    monkeypatch.setattr("argus.reporting.dashboard.main", fake_main)
    monkeypatch.setattr("argus.cli.main.threading.Timer", FakeTimer)
    return calls


def _alerts_file(tmp_path: Path) -> Path:
    alerts = tmp_path / "alerts.enriched.jsonl"
    alerts.write_text("", encoding="utf-8")
    return alerts


def test_dashboard_starts_the_web_app_and_opens_the_browser(
    tmp_path: Path, dashboard_calls: list[list[str]]
) -> None:
    alerts = _alerts_file(tmp_path)
    events = tmp_path / "events.jsonl"

    result = runner.invoke(
        cli.app, ["dashboard", "--alerts", str(alerts), "--events", str(events), "--port", "8051"]
    )

    assert result.exit_code == 0, result.output
    assert dashboard_calls == [
        ["--alerts", str(alerts), "--host", "127.0.0.1", "--port", "8051", "--events", str(events)]
    ]
    assert FakeTimer.created == [(1.0, ("http://127.0.0.1:8051/",))]


def test_dashboard_no_open_keeps_the_browser_closed(
    tmp_path: Path, dashboard_calls: list[list[str]]
) -> None:
    alerts = _alerts_file(tmp_path)

    result = runner.invoke(cli.app, ["dashboard", "--alerts", str(alerts), "--no-open"])

    assert result.exit_code == 0, result.output
    assert dashboard_calls == [["--alerts", str(alerts), "--host", "127.0.0.1", "--port", "8050"]]
    assert FakeTimer.created == []


def test_dashboard_requires_the_alerts_file(
    tmp_path: Path, dashboard_calls: list[list[str]]
) -> None:
    result = runner.invoke(cli.app, ["dashboard", "--alerts", str(tmp_path / "missing.jsonl")])

    assert result.exit_code != 0
    assert "Alerts file does not exist" in result.output
    assert dashboard_calls == []


def test_dashboard_explains_how_to_install_flask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "argus.reporting.dashboard", None)

    result = runner.invoke(cli.app, ["dashboard", "--alerts", str(_alerts_file(tmp_path))])

    assert result.exit_code != 0
    assert "The dashboard needs Flask" in result.output
