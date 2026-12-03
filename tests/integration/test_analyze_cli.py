"""End-to-end integration tests for the ARGUS analyze command (ARG-43, ARG-46)."""

import json
import random
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from argus.analytics import random_forest
from argus.analytics.labeling import build_training_set, load_labels
from argus.analytics.pipeline import build_windows
from argus.cli.main import app
from argus.export.jsonl import iter_jsonl, load_alerts, write_alerts, write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

PROJECT_ROOT = Path(__file__).resolve().parents[2]

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "10.0.0.5")
ATTACKER = "203.0.113.66"
BASELINE_WINDOWS = 40
ATTACK_WINDOW = BASELINE_WINDOWS + 3
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")

runner = CliRunner()


# --- input builders ----------------------------------------------------------------
def auth_event(
    minutes: float,
    ip: str,
    outcome: Outcome = Outcome.SUCCESS,
    user: str = "alice",
) -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"sshd {outcome.value} {user} from {ip} at +{minutes}",
        outcome=outcome,
        source_ip=ip,
        user_name=user,
        host_hostname="argus-target",
    )


def normal_auth(start_window: int, windows: int) -> list[Event]:
    """Seeded, varied normal SSH logins with an occasional mistyped password."""
    rng = random.Random(start_window)  # noqa: S311 - seeded test data, not security
    events: list[Event] = []

    for window in range(start_window, start_window + windows):
        base = window * 5
        for ip in NORMAL_IPS:
            for k in range(rng.randint(1, 6)):
                user = rng.choice(("alice", "bob", "carol", "deploy"))
                events.append(auth_event(base + 0.5 + k * 0.5, ip, user=user))
            if rng.random() < 0.15:
                events.append(auth_event(base + 4.0, ip, Outcome.FAILURE))

    return events


def brute_force() -> list[Event]:
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")

    return [
        auth_event(ATTACK_WINDOW * 5 + i * 0.07, ATTACKER, Outcome.FAILURE, users[i % 6])
        for i in range(60)
    ]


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
def workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Isolate configuration, input files and generated output files."""
    monkeypatch.chdir(tmp_path)

    shutil.copyfile(
        PROJECT_ROOT / "argus.toml",
        tmp_path / "argus.toml",
    )

    return tmp_path


def write_inputs(
    directory: Path,
) -> tuple[Path, Path, Path]:
    """Write events (normal + attack), rule alerts and a normal-only baseline."""
    directory.mkdir(parents=True, exist_ok=True)

    attack = brute_force()
    events = normal_auth(BASELINE_WINDOWS, 6) + attack

    events_path = directory / "events.jsonl"
    alerts_path = directory / "alerts.jsonl"
    baseline_path = directory / "baseline.jsonl"

    write_events(events_path, events)
    write_alerts(alerts_path, [rule_alert(attack[:30])])
    write_events(baseline_path, normal_auth(0, BASELINE_WINDOWS))

    return events_path, alerts_path, baseline_path


def run_analyze(
    workspace: Path,
    *extra: str,
    baseline: bool = True,
) -> tuple[Path, str]:
    """Execute the real CLI and return the output path and the CLI output."""
    events_path, alerts_path, baseline_path = write_inputs(workspace / "input")
    output_path = workspace / "output" / "alerts.enriched.jsonl"

    arguments = [
        "analyze",
        "--events",
        str(events_path),
        "--alerts",
        str(alerts_path),
        "-o",
        str(output_path),
        *extra,
    ]

    if baseline:
        arguments += ["--baseline", str(baseline_path)]

    result = runner.invoke(app, arguments)

    assert result.exit_code == 0, result.output
    assert output_path.is_file()

    return output_path, result.output


def rule_ids(output_path: Path) -> list[str]:
    return [record["rule"]["id"] for record in iter_jsonl(output_path)]


# --- successful runs ---------------------------------------------------------------
def test_analyze_writes_rule_and_anomaly_alerts(workspace: Path) -> None:
    """FR-CLI-03 / FR-ANA-15: one file with both detection types."""
    output_path, output = run_analyze(workspace)

    records = list(iter_jsonl(output_path))
    types = {record["argus"]["detection_type"] for record in records}

    assert types == {"rule", "anomaly"}
    assert {"SL-AUTH-001", "AN-ZSCORE"} <= set(rule_ids(output_path))
    assert all("duplicate_count" in record["argus"] for record in records)

    assert "Analysis completed." in output
    assert "Rule alerts loaded: 1" in output
    assert f"Alerts exported: {len(records)}" in output
    assert f"Alerts output: {output_path}" in output


def test_analyze_output_round_trips_with_the_events(workspace: Path) -> None:
    output_path, _ = run_analyze(workspace)

    alerts = load_alerts(output_path, workspace / "input" / "events.jsonl")

    assert [alert.id for alert in alerts] == [
        record["event"]["id"] for record in iter_jsonl(output_path)
    ]

    attacker_anomalies = [
        alert
        for alert in alerts
        if alert.detection_type is DetectionType.ANOMALY and alert.source_ip == ATTACKER
    ]

    assert attacker_anomalies
    assert all(alert.event_count == 60 for alert in attacker_anomalies)


def test_analyze_default_options(workspace: Path) -> None:
    write_inputs(workspace / "data")

    result = runner.invoke(app, ["analyze"])

    assert result.exit_code == 0, result.output

    output_path = workspace / "data" / "alerts.enriched.jsonl"

    assert output_path.is_file()
    assert "SL-AUTH-001" in rule_ids(output_path)
    assert "Baseline: none (trained on the events)" in result.output


def test_analyze_long_output_option(workspace: Path) -> None:
    events_path, alerts_path, _ = write_inputs(workspace / "input")
    output_path = workspace / "custom.jsonl"

    result = runner.invoke(
        app,
        [
            "analyze",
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


def test_analyze_trains_on_the_normal_only_baseline(workspace: Path) -> None:
    """FR-ANA-05: the models learn from the baseline, not from the mixed events.

    The mixed events alone hold too few windows to train on (FR-ANA-12), so without
    the baseline only the rule alert is written; with it, the attack is flagged.
    """
    with_baseline, output = run_analyze(workspace)

    assert f"Baseline: {workspace / 'input' / 'baseline.jsonl'}" in output
    assert "AN-ZSCORE" in rule_ids(with_baseline)

    without_baseline, output = run_analyze(workspace, baseline=False)

    assert "Baseline: none (trained on the events)" in output
    assert "Anomaly alerts: 0 (AN-ZSCORE: 0, AN-IFOREST: 0, AN-RF: 0)" in output
    assert rule_ids(without_baseline) == ["SL-AUTH-001"]


def test_analyze_configuration_thresholds(workspace: Path) -> None:
    """FR-ANA-13 / AT-15: changing [analytics.zscore] and [analytics.iforest] changes results."""
    config_path = workspace / "argus.toml"

    default_output, _ = run_analyze(workspace)
    default_ids = rule_ids(default_output)

    config_path.write_text(
        "[analytics.zscore]\nthreshold = 1000.0\n\n[analytics.iforest]\ncontamination = 0.005\n",
        encoding="utf-8",
    )
    strict_output, _ = run_analyze(workspace)
    strict_ids = rule_ids(strict_output)

    config_path.write_text(
        "[analytics.iforest]\ncontamination = 0.3\n",
        encoding="utf-8",
    )
    loose_output, _ = run_analyze(workspace)
    loose_ids = rule_ids(loose_output)

    assert "AN-ZSCORE" in default_ids
    assert "AN-ZSCORE" not in strict_ids
    assert loose_ids.count("AN-IFOREST") > default_ids.count("AN-IFOREST")


def test_analyze_configuration_minimum_windows(workspace: Path) -> None:
    """Raising the minimum number of baseline windows skips both models."""
    (workspace / "argus.toml").write_text(
        "[analytics.zscore]\nmin_baseline_windows = 1000\n\n"
        "[analytics.iforest]\nmin_train_windows = 1000\n",
        encoding="utf-8",
    )

    output_path, output = run_analyze(workspace)

    assert "Anomaly alerts: 0" in output
    assert rule_ids(output_path) == ["SL-AUTH-001"]


def test_analyze_configuration_dedup_window(workspace: Path) -> None:
    """A longer dedup window merges the per-window anomaly alerts of the attacker."""
    config_path = workspace / "argus.toml"

    config_path.write_text("[detection]\ndedup_minutes = 1\n", encoding="utf-8")
    short_output, _ = run_analyze(workspace)

    config_path.write_text("[detection]\ndedup_minutes = 15\n", encoding="utf-8")
    long_output, _ = run_analyze(workspace)

    short_ids = rule_ids(short_output)
    long_records = list(iter_jsonl(long_output))

    assert len(long_records) <= len(short_ids)
    assert short_ids.count("SL-AUTH-001") == 1


def test_analyze_empty_inputs(workspace: Path) -> None:
    """FR-ANA-12: no data still writes an (empty) output file."""
    events_path = workspace / "events.jsonl"
    alerts_path = workspace / "alerts.jsonl"
    output_path = workspace / "alerts.enriched.jsonl"

    events_path.write_bytes(b"")
    alerts_path.write_bytes(b"")

    result = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_path.read_bytes() == b""
    assert "Alerts exported: 0" in result.output


# --- errors and exit codes ---------------------------------------------------------
@pytest.mark.parametrize("missing", ["--events", "--alerts", "--baseline"])
def test_analyze_missing_input_file(workspace: Path, missing: str) -> None:
    """FR-CLI-05: a missing input file is a run error (exit code 1)."""
    events_path, alerts_path, baseline_path = write_inputs(workspace / "input")
    paths = {"--events": events_path, "--alerts": alerts_path, "--baseline": baseline_path}
    paths[missing] = workspace / "missing.jsonl"

    arguments = ["analyze", "-o", str(workspace / "out.jsonl")]
    for option, path in paths.items():
        arguments += [option, str(path)]

    result = runner.invoke(app, arguments)

    assert result.exit_code == 1
    assert "file does not exist" in result.output
    assert not (workspace / "out.jsonl").exists()


def test_analyze_unknown_option(workspace: Path) -> None:
    """FR-CLI-05: a bad argument is a usage error (exit code 2)."""
    result = runner.invoke(app, ["analyze", "--unknown"])

    assert result.exit_code == 2


@pytest.mark.parametrize("target", ["events", "alerts", "baseline", "argus.toml", "directory"])
def test_analyze_protects_inputs_and_configuration(workspace: Path, target: str) -> None:
    events_path, alerts_path, baseline_path = write_inputs(workspace / "input")
    (workspace / "folder").mkdir()
    outputs = {
        "events": events_path,
        "alerts": alerts_path,
        "baseline": baseline_path,
        "argus.toml": workspace / "argus.toml",
        "directory": workspace / "folder",
    }
    before = events_path.read_bytes()

    result = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "--baseline",
            str(baseline_path),
            "-o",
            str(outputs[target]),
        ],
    )

    assert result.exit_code == 2
    assert events_path.read_bytes() == before


def test_analyze_invalid_configuration(workspace: Path) -> None:
    (workspace / "argus.toml").write_text(
        "[analytics.iforest]\ncontamination = 0.9\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["analyze"])

    assert result.exit_code == 1
    assert "Invalid configuration" in result.output


def test_analyze_unwritable_output(workspace: Path) -> None:
    """An output that cannot be written is a run error (exit code 1)."""
    events_path, alerts_path, _ = write_inputs(workspace / "input")
    (workspace / "blocker").write_text("not a directory", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(events_path),
            "--alerts",
            str(alerts_path),
            "-o",
            str(workspace / "blocker" / "out.jsonl"),
        ],
    )

    assert result.exit_code == 1
    assert "Analysis failed" in result.output


def test_analyze_help_lists_the_options() -> None:
    result = runner.invoke(
        app,
        ["analyze", "--help"],
        env={"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120"},
    )
    plain_output = re.sub(r"\x1b\[[0-9;]*m", "", result.output)

    assert result.exit_code == 0
    for option in ("--events", "--alerts", "--output", "--baseline"):
        assert option in plain_output


# --- ARG-46: Random Forest models in ./models -> AN-RF alerts ----------------------
RF_ATTACK_WINDOWS = (5, 12, 20, 33)  # labelled attacks of the training capture


def train_models(workspace: Path) -> Path:
    """Train rf_auth from a labelled capture, like ``argus train`` (ARG-42), into ./models."""
    events = normal_auth(0, BASELINE_WINDOWS)
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")
    labels = ["source_ip,start_utc,end_utc,attack_type,tool"]
    for window in RF_ATTACK_WINDOWS:
        start = T0 + timedelta(minutes=window * 5)
        events += [
            auth_event(window * 5 + i * 0.07, ATTACKER, Outcome.FAILURE, users[i % 6])
            for i in range(60)
        ]
        end = start + timedelta(minutes=4, seconds=59)
        labels.append(f"{ATTACKER},{start.isoformat()},{end.isoformat()},ssh_bruteforce,hydra")
    labels_path = workspace / "labels.csv"
    labels_path.write_text("\n".join(labels) + "\n", encoding="utf-8")

    model_dir = workspace / "models"
    split = build_training_set(build_windows(events, "5min")["auth"], load_labels(labels_path))
    settings = random_forest.RandomForestSettings(n_estimators=20)
    assert random_forest.train_and_save(split, "auth", model_dir, settings) is not None
    return model_dir


def test_analyze_with_a_valid_model_writes_an_rf_alerts(workspace: Path) -> None:
    """FR-ANA-22 / AT-23: alerts.enriched.jsonl contains AN-RF after a run with a valid model."""
    train_models(workspace)

    output_path, output = run_analyze(workspace)

    records = [r for r in iter_jsonl(output_path) if r["rule"]["id"] == "AN-RF"]
    assert records
    assert {r["source"]["ip"] for r in records} == {ATTACKER}
    assert {r["argus"]["detection_type"] for r in records} == {"anomaly"}
    assert re.search(r"Anomaly alerts: \d+ \(AN-ZSCORE: \d+, AN-IFOREST: \d+, AN-RF: [1-9]", output)

    alerts = load_alerts(output_path, workspace / "input" / "events.jsonl")
    rf_alerts = [alert for alert in alerts if alert.rule_id == "AN-RF"]
    assert all(alert.event_count == 60 for alert in rf_alerts)


def test_analyze_with_a_modified_model_skips_the_classifier(workspace: Path) -> None:
    """FR-ANA-20 / NFR-SEC-12: a tampered model gives no AN-RF alert; analyze still succeeds."""
    model_dir = train_models(workspace)
    with (model_dir / "rf_auth.joblib").open("ab") as f:
        f.write(b"\x00")

    output_path, output = run_analyze(workspace)

    assert "AN-RF" not in rule_ids(output_path)
    assert {"SL-AUTH-001", "AN-ZSCORE"} <= set(rule_ids(output_path))
    assert "AN-RF: 0)" in output


def test_analyze_reads_model_dir_and_threshold_from_argus_toml(workspace: Path) -> None:
    """ARG-42 / OI-12: [analytics.random_forest] decides where the models are and what flags."""
    model_dir = train_models(workspace)
    model_dir.rename(workspace / "custom-models")
    config = (workspace / "argus.toml").read_text(encoding="utf-8")

    _, default_output = run_analyze(workspace)  # ./models no longer exists: no AN-RF
    assert "AN-RF: 0)" in default_output

    section = '[analytics.random_forest]\nmodel_dir = "custom-models"\nthreshold = 0.9\n'
    config = config.replace(
        '[analytics.random_forest]\nmodel_dir = "models"\nthreshold = 0.5\n', section
    )
    assert section in config
    (workspace / "argus.toml").write_text(config, encoding="utf-8")

    output_path, output = run_analyze(workspace)

    assert re.search(r"AN-RF: [1-9]", output)
    assert "AN-RF" in rule_ids(output_path)


def test_analyze_rejects_an_invalid_random_forest_threshold(workspace: Path) -> None:
    (workspace / "argus.toml").write_text(
        "[analytics.random_forest]\nthreshold = 0\n", encoding="utf-8"
    )

    result = runner.invoke(app, ["analyze"])

    assert result.exit_code == 1
    assert "Invalid configuration" in result.output


# --- FR-CLI-07: files only, separate processes -------------------------------------
def test_analyze_independent_processes(workspace: Path) -> None:
    """Analysis in a separate process, run twice, gives the same file each time."""
    events_path, alerts_path, baseline_path = write_inputs(workspace / "input")
    outputs = [workspace / "first.jsonl", workspace / "second.jsonl"]

    for output_path in outputs:
        analysis = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "argus.cli.main",
                "analyze",
                "--events",
                str(events_path),
                "--alerts",
                str(alerts_path),
                "--baseline",
                str(baseline_path),
                "-o",
                str(output_path),
            ],
            cwd=workspace,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )

        assert analysis.returncode == 0, analysis.stderr
        assert "Analysis completed." in analysis.stdout

    assert outputs[0].read_bytes() == outputs[1].read_bytes()

    consumer_code = """
import json
import sys

from argus.export.jsonl import iter_jsonl, load_alerts

alerts = load_alerts(sys.argv[1], sys.argv[2])
records = list(iter_jsonl(sys.argv[1]))

assert len(alerts) == len(records) > 1
assert {alert.detection_type.value for alert in alerts} == {"rule", "anomaly"}
print(json.dumps(sorted({alert.rule_id for alert in alerts if alert.rule_id != "AN-IFOREST"})))
"""

    consumer = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            consumer_code,
            str(outputs[0]),
            str(events_path),
        ],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert consumer.returncode == 0, consumer.stderr
    assert json.loads(consumer.stdout) == ["AN-ZSCORE", "SL-AUTH-001"]
