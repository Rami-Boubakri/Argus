"""End-to-end integration tests for the ARGUS train command (ARG-42, FR-CLI-08, AT-23)."""

import csv
import random
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from argus.analytics import random_forest
from argus.cli.main import app
from argus.export.jsonl import iter_jsonl, write_alerts, write_events
from argus.models.schema import Alert, Event, MitreTechnique, Outcome

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "10.0.0.5")
BRUTE_IP = "203.0.113.66"
SCAN_IP = "198.51.100.23"
WINDOWS = 40
ATTACK_WINDOWS = (5, 12, 20, 33)
HELP_ENV = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "120"}
CONFIG = '[analytics.random_forest]\nn_estimators = 20\nmodel_dir = "configured-models"\n'

runner = CliRunner()


# --- input builders ----------------------------------------------------------------
def auth_event(
    minutes: float, ip: str, outcome: Outcome = Outcome.SUCCESS, user: str = "alice"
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


def web_event(minutes: float, ip: str, url: str = "/", status: int = 200) -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="apache.access",
        action="http_request",
        original=f'{ip} "GET {url}" {status} at +{minutes}',
        source_ip=ip,
        url_original=url,
        http_status_code=status,
        http_method="GET",
        user_agent="Mozilla/5.0",
        host_hostname="argus-target",
    )


def normal_traffic(windows: int = WINDOWS) -> list[Event]:
    rng = random.Random(7)  # noqa: S311 - seeded test data, not security
    pages = ("/", "/about", "/blog", "/static/app.css")
    events: list[Event] = []
    for w in range(windows):
        for ip in NORMAL_IPS:
            for k in range(rng.randint(1, 6)):
                events.append(
                    auth_event(w * 5 + 0.5 + k * 0.5, ip, user=rng.choice(("alice", "bob")))
                )
            for k in range(rng.randint(2, 8)):
                events.append(web_event(w * 5 + 0.2 + k * 0.5, ip, rng.choice(pages)))
    return events


def attack_traffic(windows: tuple[int, ...] = ATTACK_WINDOWS) -> list[Event]:
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")
    events: list[Event] = []
    for w in windows:
        events += [
            auth_event(w * 5 + i * 0.07, BRUTE_IP, Outcome.FAILURE, users[i % 6]) for i in range(60)
        ]
        events += [web_event(w * 5 + i * 0.05, SCAN_IP, f"/.env?{i}", 404) for i in range(80)]
    return events


def write_labels(path: Path, windows: tuple[int, ...] = ATTACK_WINDOWS) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["source_ip", "start_utc", "end_utc", "attack_type", "tool"])
        for w in windows:
            start = T0 + timedelta(minutes=w * 5)
            end = start + timedelta(minutes=4, seconds=59)
            for ip, kind in ((BRUTE_IP, "ssh_bruteforce"), (SCAN_IP, "web_scan")):
                writer.writerow([ip, start.isoformat(), end.isoformat(), kind, "test"])


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An isolated folder with a small argus.toml and a labelled capture in the default paths."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "argus.toml").write_text(CONFIG, encoding="utf-8")
    write_events(tmp_path / "data" / "events.jsonl", normal_traffic() + attack_traffic())
    write_labels(tmp_path / "lab" / "ground_truth" / "labels.csv")
    return tmp_path


def run_train(*arguments: str) -> tuple[int, str]:
    result = runner.invoke(app, ["train", *arguments])
    return result.exit_code, result.output


# --- successful runs ---------------------------------------------------------------
def test_train_with_the_default_paths_writes_both_models(workspace: Path) -> None:
    """FR-CLI-08 / AT-23: rf_auth and rf_web with their metadata, in the configured folder."""
    code, output = run_train()

    assert code == 0, output
    model_dir = workspace / "configured-models"
    assert sorted(p.name for p in model_dir.iterdir()) == [
        "rf_auth.joblib",
        "rf_auth.json",
        "rf_web.joblib",
        "rf_web.json",
    ]
    assert "Training completed." in output
    assert "Models written: 2" in output
    assert "Model directory: configured-models" in output
    assert re.search(r"Window: 5min", output)
    assert re.search(
        r"auth: \d+ windows, \d+ train \(\d+ attack\), \d+ test \([1-9]\d* attack\)", output
    )


def test_train_prints_the_sha256_of_every_model(workspace: Path) -> None:
    code, output = run_train()

    assert code == 0, output
    for source in ("auth", "web"):
        model = workspace / "configured-models" / f"rf_{source}.joblib"
        checksum = random_forest.sha256_file(model)
        assert f"{source}: sha256 {checksum}" in output
        assert f"{source}: model {Path('configured-models') / model.name}" in output
        metadata = random_forest.read_metadata(model.with_suffix(".json"))
        assert metadata["sha256"] == checksum
        assert metadata["hyperparameters"]["n_estimators"] == 20


def test_train_model_dir_option_overrides_the_configuration(workspace: Path) -> None:
    code, output = run_train("--model-dir", str(workspace / "elsewhere"))

    assert code == 0, output
    assert (workspace / "elsewhere" / "rf_auth.joblib").is_file()
    assert not (workspace / "configured-models").exists()


def test_train_with_explicit_input_files(workspace: Path) -> None:
    events = workspace / "other" / "events.jsonl"
    labels = workspace / "other" / "labels.csv"
    write_events(events, normal_traffic() + attack_traffic())
    write_labels(labels)

    code, output = run_train("--events", str(events), "--labels", str(labels))

    assert code == 0, output
    assert "Models written: 2" in output


def test_train_uses_the_window_of_the_configuration(workspace: Path) -> None:
    (workspace / "argus.toml").write_text("[detection]\nwindow_minutes = 10\n" + CONFIG, "utf-8")

    code, output = run_train()

    assert code == 0, output
    assert "Window: 10min" in output
    metadata = random_forest.read_metadata(workspace / "configured-models" / "rf_auth.json")
    assert metadata["split"]["window_seconds"] == 600


def test_train_is_reproducible(workspace: Path) -> None:
    """NFR-REL-03: same files, same seed, same trees (the SHA-256 of the model file)."""
    run_train("--model-dir", "first")
    run_train("--model-dir", "second")

    for name in ("rf_auth.joblib", "rf_web.joblib"):
        assert (workspace / "first" / name).read_bytes() == (
            workspace / "second" / name
        ).read_bytes()


def test_train_separate_process(workspace: Path) -> None:
    """FR-CLI-07: train needs only its files; it runs as its own process."""
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "argus.cli.main", "train"],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert "Models written: 2" in completed.stdout
    assert (workspace / "configured-models" / "rf_web.joblib").is_file()


# --- insufficient data: a warning, no model, exit code 0 (FR-ANA-19) ---------------
def test_train_with_too_few_windows_writes_no_model(workspace: Path) -> None:
    short = workspace / "short.jsonl"
    labels = workspace / "short.csv"
    write_events(short, normal_traffic(5) + attack_traffic((2,)))
    write_labels(labels, (2,))

    code, output = run_train("--events", str(short), "--labels", str(labels))

    assert code == 0, output
    assert "auth: skipped, no model written" in output
    assert "web: skipped, no model written" in output
    assert "Models written: 0" in output
    assert not (workspace / "configured-models").exists()


def test_train_with_normal_only_labels_writes_no_model(workspace: Path) -> None:
    labels = workspace / "none.csv"
    write_labels(labels, ())

    code, output = run_train("--labels", str(labels))

    assert code == 0, output
    assert "Models written: 0" in output
    assert not (workspace / "configured-models").exists()


# --- exit codes (FR-CLI-05) --------------------------------------------------------
def test_train_missing_events_file_is_a_run_error(workspace: Path) -> None:
    code, output = run_train("--events", str(workspace / "missing.jsonl"))

    assert code == 1
    assert "Events file does not exist" in output


def test_train_missing_labels_file_is_a_run_error(workspace: Path) -> None:
    code, output = run_train("--labels", str(workspace / "missing.csv"))

    assert code == 1
    assert "Labels file does not exist" in output


def test_train_labels_without_the_required_columns_is_a_run_error(workspace: Path) -> None:
    bad = workspace / "bad.csv"
    bad.write_text("ip,when\n1.2.3.4,now\n", encoding="utf-8")

    code, output = run_train("--labels", str(bad))

    assert code == 1
    assert "Training failed" in output
    assert "missing required column" in output


def test_train_unknown_option_is_a_usage_error(workspace: Path) -> None:
    code, _ = run_train("--no-such-option")

    assert code == 2


def test_train_model_dir_that_is_a_file_is_a_usage_error(workspace: Path) -> None:
    blocker = workspace / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")

    code, output = run_train("--model-dir", str(blocker))

    assert code == 2
    assert "not a directory" in output


def test_train_unwritable_model_dir_is_a_run_error(workspace: Path) -> None:
    blocker = workspace / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")

    code, output = run_train("--model-dir", str(blocker / "models"))

    assert code == 1
    assert "Training failed" in output


def test_train_invalid_configuration_is_a_run_error(workspace: Path) -> None:
    (workspace / "argus.toml").write_text("[analytics.random_forest]\nthreshold = 2\n", "utf-8")

    code, output = run_train()

    assert code == 1
    assert "Invalid configuration" in output


def test_train_help_lists_the_options() -> None:
    result = runner.invoke(app, ["train", "--help"], env=HELP_ENV)
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)

    assert result.exit_code == 0
    for option in ("--events", "--labels", "--model-dir"):
        assert option in plain


# --- train -> analyze --------------------------------------------------------------
def rule_alert(events: list[Event]) -> Alert:
    return Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="Many failed SSH logins from one IP",
        ruleset="auth",
        mitre=MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force"),
        score=73,
        events=events,
        timestamp=max(event.timestamp for event in events),
        id="rule-alert-1",
        source_ip=BRUTE_IP,
    )


def run_analyze(workspace: Path) -> list[dict[str, object]]:
    """A new capture (one more brute force and web scan) analysed with the trained models."""
    new_events = normal_traffic(WINDOWS + 4)[-200:] + attack_traffic((WINDOWS + 3,))
    events_path = workspace / "new" / "events.jsonl"
    alerts_path = workspace / "new" / "alerts.jsonl"
    output = workspace / "new" / "alerts.enriched.jsonl"
    write_events(events_path, new_events)
    brute = [e for e in new_events if e.source_ip == BRUTE_IP]
    write_alerts(alerts_path, [rule_alert(brute[:30])])

    result = runner.invoke(
        app,
        ["analyze", "--events", str(events_path), "--alerts", str(alerts_path), "-o", str(output)],
    )

    assert result.exit_code == 0, result.output
    return list(iter_jsonl(output))


def test_analyze_uses_the_models_trained_into_the_configured_folder(workspace: Path) -> None:
    """FR-ANA-22 / AT-23: argus train, then argus analyze with no model option -> AN-RF."""
    assert run_train()[0] == 0

    records = run_analyze(workspace)

    rf = [r for r in records if r["rule"]["id"] == "AN-RF"]  # type: ignore[index]
    assert {r["source"]["ip"] for r in rf} >= {BRUTE_IP}  # type: ignore[index]
    assert {r["argus"]["detection_type"] for r in rf} == {"anomaly"}  # type: ignore[index]


def test_analyze_reads_only_the_configured_model_dir(workspace: Path) -> None:
    """Models stored with --model-dir elsewhere are not used by analyze: no AN-RF, exit 0."""
    assert run_train("--model-dir", str(workspace / "elsewhere"))[0] == 0

    records = run_analyze(workspace)

    assert "AN-RF" not in {r["rule"]["id"] for r in records}  # type: ignore[index]
