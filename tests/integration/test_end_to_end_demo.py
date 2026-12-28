"""End-to-end demonstration on sample logs (ARG-55, AT-01, FR-CLI-07, NFR-PERF-02).

The demo script runs the real commands, each in its own process, on the seeded sample logs:

    argus detect  ->  argus analyze  ->  argus report

These tests run it once in a temporary folder and check what each step left behind: the
parsed events, the rule alerts (SL-AUTH-001 and a web rule), the anomaly alerts (Z-score and
Isolation Forest), the PDF report, the recorded run times, the rejected lines, and that
analyze gives the same result in a later session from the files alone.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from pypdf import PdfReader

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCRIPT = PROJECT_ROOT / "scripts" / "demo_pipeline.py"
GENERATOR = PROJECT_ROOT / "lab" / "sample" / "gen_sample_logs.py"
TIMEOUT_SECONDS = 300


def load_generator() -> ModuleType:
    """Import lab/sample/gen_sample_logs.py (lab/ is not a package)."""
    spec = importlib.util.spec_from_file_location("gen_sample_logs", GENERATOR)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = load_generator()


def run_script(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [sys.executable, str(DEMO_SCRIPT), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=TIMEOUT_SECONDS,
    )


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def rule_ids(alerts: list[dict[str, Any]], source_ip: str) -> set[str]:
    return {item["rule"]["id"] for item in alerts if item["source"]["ip"] == source_ip}


class Demo:
    """The folder and the output of one run of the demo script."""

    def __init__(self, folder: Path, run: subprocess.CompletedProcess[str]) -> None:
        self.folder = folder
        self.run = run

    def path(self, name: str) -> Path:
        return self.folder / name

    def jsonl(self, name: str) -> list[dict[str, Any]]:
        return read_jsonl(self.path(name))


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Demo]:
    folder = tmp_path_factory.mktemp("demo-e2e")
    yield Demo(folder, run_script("--out", str(folder)))


# --- the demo run ------------------------------------------------------------------
def test_demo_runs_all_steps_and_exits_zero(demo: Demo) -> None:
    """AT-01: the three commands run in sequence and every one exits with 0."""
    assert demo.run.returncode == 0, demo.run.stdout + demo.run.stderr

    output = demo.run.stdout
    assert "Detection completed." in output
    assert "Analysis completed." in output
    assert "Report completed." in output
    assert output.count("[exit code 0,") == 4  # detect, analyze, report, analyze again
    assert "[exit code 1" not in output


def test_demo_writes_the_files_that_connect_the_commands(demo: Demo) -> None:
    """FR-CLI-07: the commands communicate only through files."""
    for name in (
        "events.jsonl",
        "alerts.jsonl",
        "alerts.enriched.jsonl",
        "report.pdf",
        "rejected.jsonl",
        "run-times.json",
    ):
        assert demo.path(name).is_file(), name


# --- argus detect ------------------------------------------------------------------
def test_detect_parses_every_valid_line(demo: Demo, tmp_path: Path) -> None:
    """FR-ING-01, FR-ING-04, FR-DET-16: one event per valid line of both log files."""
    summary = gen.generate(tmp_path, seed=42)
    events = demo.jsonl("events.jsonl")
    datasets = [item["event"]["dataset"] for item in events]

    assert len(events) == summary.auth_lines + summary.web_lines
    assert datasets.count("system.auth") == summary.auth_lines
    assert datasets.count("apache.access") == summary.web_lines
    assert f"Events exported: {len(events)}" in demo.run.stdout


def test_detect_survives_malformed_lines_and_records_them(demo: Demo) -> None:
    """FR-ING-06, FR-ING-07, NFR-REL-01: bad lines never stop the run and are journalled."""
    rejected = [
        line
        for line in demo.path("rejected.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert len(rejected) == len(gen.BAD_AUTH_LINES) + len(gen.BAD_WEB_LINES)
    assert sum("auth.log" in line for line in rejected) == len(gen.BAD_AUTH_LINES)
    assert sum("access.log" in line for line in rejected) == len(gen.BAD_WEB_LINES)


def test_detect_raises_the_brute_force_and_web_scan_rule_alerts(demo: Demo) -> None:
    """FR-DET-07: SL-AUTH-001 fires on the brute force; a web rule fires on the scan."""
    alerts = demo.jsonl("alerts.jsonl")
    event_ids = {item["event"]["id"] for item in demo.jsonl("events.jsonl")}

    assert "SL-AUTH-001" in rule_ids(alerts, gen.BRUTE_IP)
    assert any(name.startswith("SL-WEB-") for name in rule_ids(alerts, gen.SCAN_IP))
    # Normal traffic from the lab addresses raises no rule alert.
    assert not {item["source"]["ip"] for item in alerts} & set(gen.NORMAL_IPS)
    # Every alert points to events that exist in events.jsonl (FR-DET-16).
    for item in alerts:
        assert item["argus"]["event_ids"]
        assert set(item["argus"]["event_ids"]) <= event_ids


# --- argus analyze -----------------------------------------------------------------
def test_analyze_adds_zscore_and_isolation_forest_alerts_for_both_attackers(demo: Demo) -> None:
    """FR-ANA-07: both unsupervised models flag the windows of the two attackers."""
    enriched = demo.jsonl("alerts.enriched.jsonl")
    kinds = {item["argus"]["detection_type"] for item in enriched}

    assert kinds == {"rule", "anomaly"}
    for attacker in (gen.BRUTE_IP, gen.SCAN_IP):
        assert {"AN-ZSCORE", "AN-IFOREST"} <= rule_ids(enriched, attacker)
    assert "SL-AUTH-001" in rule_ids(enriched, gen.BRUTE_IP)


def test_analyze_merges_the_two_brute_force_bursts(demo: Demo) -> None:
    """FR-DED: the two bursts, 8 minutes apart, become one SL-AUTH-001 alert."""
    enriched = demo.jsonl("alerts.enriched.jsonl")
    brute = [
        item
        for item in enriched
        if item["rule"]["id"] == "SL-AUTH-001" and item["source"]["ip"] == gen.BRUTE_IP
    ]

    assert len(brute) == 1
    assert brute[0]["argus"]["duplicate_count"] >= 1


def test_analyze_in_a_later_session_gives_the_same_result(demo: Demo, tmp_path: Path) -> None:
    """FR-CLI-07: analyze on files from an earlier session equals the chained run."""
    shutil.copy(demo.path("events.jsonl"), tmp_path / "events.jsonl")
    shutil.copy(demo.path("alerts.jsonl"), tmp_path / "alerts.jsonl")
    (tmp_path / "argus.toml").write_text(
        demo.path("argus.toml").read_text(encoding="utf-8"), encoding="utf-8"
    )

    later = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [
            sys.executable,
            "-m",
            "argus.cli.main",
            "analyze",
            "--events",
            "events.jsonl",
            "--alerts",
            "alerts.jsonl",
            "-o",
            "later.jsonl",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=TIMEOUT_SECONDS,
    )

    assert later.returncode == 0, later.stderr
    assert (tmp_path / "later.jsonl").read_bytes() == demo.path(
        "alerts.enriched.jsonl"
    ).read_bytes()
    assert "Same result from the files alone (FR-CLI-07): yes" in demo.run.stdout


# --- argus report ------------------------------------------------------------------
def test_report_shows_rule_and_anomaly_alerts_for_both_attackers(demo: Demo) -> None:
    """AT-01, FR-RPT-01: the PDF report contains the alerts of the whole pipeline."""
    report = demo.path("report.pdf")

    assert report.read_bytes().startswith(b"%PDF-")
    text = "\n".join(page.extract_text() for page in PdfReader(report).pages)
    assert "Argus Security Incident Report" in text
    for expected in ("SL-AUTH-001", "AN-ZSCORE", "AN-IFOREST", gen.BRUTE_IP, gen.SCAN_IP):
        assert expected in text, expected
    assert "Failed password" in text  # the raw log line is shown as evidence


def test_report_counts_match_the_enriched_alerts(demo: Demo) -> None:
    """The numbers printed by argus report are the lines of alerts.enriched.jsonl."""
    enriched = demo.jsonl("alerts.enriched.jsonl")
    events = demo.jsonl("events.jsonl")
    occurrences = sum(1 + item["argus"]["duplicate_count"] for item in enriched)
    by_type = {"rule": 0, "anomaly": 0}
    for item in enriched:
        by_type[item["argus"]["detection_type"]] += 1

    output = demo.run.stdout
    assert f"Events analysed: {len(events)}" in output
    assert f"Alerts reported: {len(enriched)}" in output
    assert f"Occurrences: {occurrences}" in output
    assert f"By detection type: rule: {by_type['rule']}, anomaly: {by_type['anomaly']}" in output


# --- run time ----------------------------------------------------------------------
def test_run_times_are_recorded(demo: Demo) -> None:
    """NFR-PERF-02: the time of every step is printed and saved."""
    saved = json.loads(demo.path("run-times.json").read_text(encoding="utf-8"))
    names = [step["name"] for step in saved["steps"]]

    assert names == ["detect", "analyze", "report", "analyze (repeat)"]
    assert all(step["seconds"] > 0 and step["exit_code"] == 0 for step in saved["steps"])
    assert saved["pipeline_seconds"] > 0
    assert "Run times (NFR-PERF-02)" in demo.run.stdout
    assert "pipeline total" in demo.run.stdout


# --- the sample logs and the script itself -----------------------------------------
def test_sample_logs_are_reproducible(tmp_path: Path) -> None:
    """Same seed, same bytes; another seed, other bytes; LF endings and a final newline."""
    first = gen.generate(tmp_path / "a", seed=42)
    second = gen.generate(tmp_path / "b", seed=42)
    other = gen.generate(tmp_path / "c", seed=7)

    for name in ("auth.log", "access.log"):
        text = (tmp_path / "a" / name).read_bytes()
        assert text == (tmp_path / "b" / name).read_bytes()
        assert text != (tmp_path / "c" / name).read_bytes()
        assert b"\r" not in text
        assert text.endswith(b"\n")
        assert not text.endswith(b"\n\n")
    assert first.auth_lines == second.auth_lines
    assert first.web_lines == second.web_lines
    assert other.brute_force_failures == 90
    assert other.scan_requests == 300


def test_sample_logs_have_enough_windows_and_documentation_addresses(tmp_path: Path) -> None:
    """60 five-minute windows (the models need 30) and no real address (FR-LAB-07)."""
    gen.generate(tmp_path, seed=42)
    text = (tmp_path / "auth.log").read_text(encoding="utf-8") + (
        tmp_path / "access.log"
    ).read_text(encoding="utf-8")

    assert gen.HOURS * 12 >= 60
    for address in (gen.BRUTE_IP, gen.SCAN_IP, *gen.NORMAL_IPS):
        assert address.startswith(("203.0.113.", "198.51.100.", "192.168.56."))
        assert address in text


def test_demo_script_stops_when_the_rules_folder_is_missing(tmp_path: Path) -> None:
    """A missing input is a clear error and exit 1, before anything is written."""
    run = run_script("--out", str(tmp_path / "out"), "--rules", str(tmp_path / "no-rules"))

    assert run.returncode == 1
    assert "rules directory does not exist" in run.stderr
    assert not (tmp_path / "out").exists()
