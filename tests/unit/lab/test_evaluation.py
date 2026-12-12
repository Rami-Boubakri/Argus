"""Tests for the four-detector evaluation (ARG-62, FR-EVAL-01..06, AT-14).

The lab data is synthetic: six normal clients log in over SSH and browse the target for
three hours, and the Kali VM (192.168.33.130) runs a Hydra-like SSH brute force and a
Nikto-like web scan twice, once in the training period and once in the test period. The
Random Forest is trained with the real ``argus train`` code, so its metadata records the
real held-out test period. No real capture is used.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from argus.analytics import random_forest
from argus.analytics.labeling import LABEL_COLUMNS, is_attack
from argus.analytics.training import train_from_events
from argus.config import ArgusConfig, RandomForestConfig
from argus.detection.rule_loader import load_rules
from argus.export.jsonl import write_alerts, write_events
from argus.lab.capture import make_rule_detector
from argus.lab.evaluation import (
    DETECTORS,
    IFOREST,
    RANDOM_FOREST,
    RULES,
    ZSCORE,
    EvaluationError,
    EvaluationReport,
    HeldOutPeriod,
    evaluate,
    flag_rule_windows,
    format_report,
    held_out_windows,
    main,
    matches_label,
    matching_labels,
    read_test_period,
    report_to_dict,
    score_detector,
    write_report,
)
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

RULES_DIR = Path(__file__).resolve().parents[3] / "rules"
START = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
KALI = "192.168.33.130"
CLIENTS = tuple(f"192.168.33.{n}" for n in range(10, 16))
HYDRA = ((30, 45), (150, 160))  # minutes after START: training period, then test period
NIKTO = ((60, 70), (165, 175))
BRUTE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


# ---------------------------------------------------------------------------
# SYNTHETIC LAB DATA
# ---------------------------------------------------------------------------
def at(minutes: float) -> datetime:
    return START + timedelta(minutes=minutes)


def ssh(moment: datetime, ip: str, user: str, ok: bool) -> Event:
    return Event(
        timestamp=moment,
        dataset="system.auth",
        action="ssh_login",
        original=f"sshd login {user} from {ip}",
        category=["authentication"],
        outcome=Outcome.SUCCESS if ok else Outcome.FAILURE,
        source_ip=ip,
        user_name=user,
    )


def http(moment: datetime, ip: str, url: str, status: int, agent: str) -> Event:
    return Event(
        timestamp=moment,
        dataset="apache.access",
        action="http_request",
        original=f'{ip} "GET {url}" {status}',
        category=["web"],
        source_ip=ip,
        http_method="GET",
        url_original=url,
        http_status_code=status,
        user_agent=agent,
    )


def lab_events(minutes: int = 180) -> list[Event]:
    """Normal traffic from six clients plus two Hydra and two Nikto bursts from Kali."""
    events: list[Event] = []
    for slot in range(0, minutes, 5):
        for n, ip in enumerate(CLIENTS):
            step = slot // 5 * 7 + n * 3
            failures = step % 3  # mistyped passwords, always followed by a success
            for k in range(failures):
                events.append(ssh(at(slot + 0.5 + k * 0.1), ip, f"user{n}", False))
            for k in range(1 + failures + step % 2):
                events.append(ssh(at(slot + 1 + k * 0.2 + n * 0.01), ip, f"user{n}", True))
            for k in range(3 + step % 4):
                status = 404 if k == 0 and step % 11 == 0 else 200  # a broken link
                url = "/docs/" + "a" * ((step + k) % 5) + f"/{k}"
                events.append(http(at(slot + 2 + k * 0.3), ip, url, status, "Firefox"))
    for begin, end in HYDRA:
        moment = at(begin)
        while moment < at(end):
            events.append(ssh(moment, KALI, "root", False))
            moment += timedelta(seconds=6)
    for begin, end in NIKTO:
        moment, index = at(begin), 0
        while moment < at(end):
            events.append(http(moment, KALI, f"/admin/{index}", 404, "Nikto/2.5.0"))
            moment += timedelta(seconds=3)
            index += 1
    return sorted(events, key=lambda event: event.timestamp)


def label_table(rows: Sequence[tuple[str, datetime, datetime, str, str]]) -> pd.DataFrame:
    frame = pd.DataFrame(
        [(ip, a.isoformat(), b.isoformat(), kind, tool) for ip, a, b, kind, tool in rows],
        columns=list(LABEL_COLUMNS),
    )
    return frame


def lab_labels() -> pd.DataFrame:
    rows = [(KALI, at(a), at(b), "brute_force", "hydra") for a, b in HYDRA]
    rows += [(KALI, at(a), at(b), "web_scan", "nikto") for a, b in NIKTO]
    return label_table(rows)


def small_config(model_dir: Path) -> ArgusConfig:
    """The agreed settings, with fewer trees so the suite stays fast."""
    config = ArgusConfig()
    analytics = replace(
        config.analytics,
        iforest=replace(config.analytics.iforest, n_estimators=50),
        random_forest=RandomForestConfig(model_dir=str(model_dir), n_estimators=50),
    )
    return replace(config, analytics=analytics)


@pytest.fixture(scope="module")
def lab(tmp_path_factory: pytest.TempPathFactory) -> tuple[list[Event], list[Alert], Path]:
    """Events, real rule alerts and a model folder trained by the real training code."""
    model_dir = tmp_path_factory.mktemp("models")
    events = lab_events()
    report = train_from_events(events, lab_labels(), small_config(model_dir), model_dir)
    assert report.models_written == 2
    alerts = list(make_rule_detector(RULES_DIR)(events))
    return events, alerts, model_dir


def rule_alert(events: list[Event], ip: str | None = KALI) -> Alert:
    return Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="test",
        ruleset="argus-auth",
        mitre=BRUTE,
        score=73,
        events=events,
        source_ip=ip,
    )


# ---------------------------------------------------------------------------
# MATCHING (FR-EVAL-04)
# ---------------------------------------------------------------------------
LABELS = label_table(
    [
        (KALI, at(30), at(45), "brute_force", "hydra"),
        ("10.0.0.9", at(60), at(70), "web_scan", "nikto"),
    ]
)


@pytest.mark.parametrize(
    ("ip", "start", "end", "expected"),
    [
        (KALI, at(35), at(36), [0]),  # inside the label
        (KALI, at(20), at(50), [0]),  # covers the whole label
        (KALI, at(25), at(30), [0]),  # ends exactly when the attack starts (inclusive)
        (KALI, at(45), at(46), [0]),  # starts exactly when the attack ends (inclusive)
        (KALI, at(20), at(29), []),  # before the attack
        (KALI, at(46), at(50), []),  # after the attack
        ("10.0.0.9", at(35), at(36), []),  # right time, wrong IP
        ("10.0.0.9", at(65), at(65), [1]),  # a single moment inside the second label
        (None, at(35), at(36), []),  # no IP matches nothing
    ],
)
def test_matching_labels(
    ip: str | None, start: datetime, end: datetime, expected: list[int]
) -> None:
    assert matching_labels(ip, start, end, load_clean(LABELS)) == expected
    assert matches_label(ip, start, end, load_clean(LABELS)) is bool(expected)


def load_clean(labels: pd.DataFrame) -> pd.DataFrame:
    from argus.analytics.labeling import clean_labels

    return clean_labels(labels)


def test_windows_use_an_open_end_like_the_training_labels() -> None:
    labels = load_clean(LABELS)
    starts = [at(m) for m in (20, 25, 30, 45, 50)]
    windows = pd.DataFrame({"source_ip": [KALI] * 5, "window_start": pd.to_datetime(starts)})
    expected = is_attack(windows, labels, "5min").tolist()
    got = [
        matches_label(KALI, s, s + timedelta(minutes=5), labels, end_exclusive=True) for s in starts
    ]
    assert got == expected == [False, False, True, True, False]
    # with a closed end, the window 08:25-08:30 would touch the attack start
    assert matches_label(KALI, at(25), at(30), labels)


def test_matching_accepts_naive_times_as_utc() -> None:
    naive = datetime(2026, 12, 1, 8, 35)
    assert matches_label(KALI, naive, naive, load_clean(LABELS))


def test_matching_rejects_a_reversed_span() -> None:
    with pytest.raises(ValueError, match="ends before it starts"):
        matches_label(KALI, at(40), at(35), load_clean(LABELS))


# ---------------------------------------------------------------------------
# RULE ALERTS -> WINDOWS
# ---------------------------------------------------------------------------
def test_rule_alert_flags_the_windows_it_overlaps() -> None:
    windows = pd.DataFrame(
        {
            "source_ip": [KALI, KALI, KALI, "10.0.0.9"],
            "window_start": pd.to_datetime([at(25), at(30), at(35), at(30)]),
        }
    )
    burst = [ssh(at(30) + timedelta(seconds=s), KALI, "root", False) for s in (10, 20, 330)]
    flags = flag_rule_windows(windows, [rule_alert(burst)], "system.auth", "5min")
    assert flags.tolist() == [0, 1, 1, 0]


def test_rule_flags_ignore_other_datasets_anomalies_and_missing_ips() -> None:
    windows = pd.DataFrame({"source_ip": [KALI], "window_start": pd.to_datetime([at(30)])})
    burst = [ssh(at(31), KALI, "root", False)]
    anomaly = replace(rule_alert(burst), detection_type=DetectionType.ANOMALY, mitre=None)
    no_ip = rule_alert(burst, ip=None)
    assert flag_rule_windows(windows, [rule_alert(burst)], "apache.access", "5min").tolist() == [0]
    assert flag_rule_windows(windows, [anomaly, no_ip], "system.auth", "5min").tolist() == [0]
    empty = windows.iloc[0:0]
    assert flag_rule_windows(empty, [rule_alert(burst)], "system.auth", "5min").size == 0


# ---------------------------------------------------------------------------
# METRICS (FR-EVAL-01)
# ---------------------------------------------------------------------------
def test_score_matches_a_hand_computed_example() -> None:
    #           TP TP FN FP TN TN TN TN
    y_true = [1, 1, 1, 0, 0, 0, 0, 0]
    y_pred = [1, 1, 0, 1, 0, 0, 0, 0]
    row = score_detector(RULES, y_true, y_pred)
    assert (row.tp, row.fp, row.fn, row.tn) == (2, 1, 1, 4)
    assert row.precision == pytest.approx(2 / 3)
    assert row.recall == pytest.approx(2 / 3)
    assert row.f1 == pytest.approx(2 / 3)
    assert (row.support, row.windows, row.available) == (3, 8, True)


def test_score_without_flags_or_attacks_is_zero_not_an_error() -> None:
    row = score_detector(ZSCORE, [1, 0, 0], [0, 0, 0])
    assert (row.precision, row.recall, row.f1) == (0.0, 0.0, 0.0)
    row = score_detector(ZSCORE, [0, 0], [1, 0])
    assert (row.precision, row.recall, row.fp) == (0.0, 0.0, 1)


def test_unavailable_detector_has_no_metrics() -> None:
    row = score_detector(RANDOM_FOREST, [1, 0], [0, 0], available=False, note="no model")
    assert (row.precision, row.recall, row.f1, row.available) == (None, None, None, False)
    assert row.to_dict()["note"] == "no model"


def test_score_needs_arrays_of_the_same_length() -> None:
    with pytest.raises(ValueError, match="y_true has 2 values"):
        score_detector(RULES, [1, 0], [1])


# ---------------------------------------------------------------------------
# TEST PERIOD (FR-EVAL-06)
# ---------------------------------------------------------------------------
def test_test_period_comes_from_the_model_metadata(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    _, _, model_dir = lab
    for source in ("auth", "web"):
        period = read_test_period(model_dir, source)
        metadata = random_forest.read_metadata(model_dir / f"rf_{source}.json")
        recorded = metadata["split"]["test_period"]
        assert period.start == pd.Timestamp(recorded["start"])
        assert period.end == pd.Timestamp(recorded["end"])
        assert period.model is not None and period.window_seconds == 300
        assert period.origin == f"rf_{source}.json"


def test_test_period_without_or_with_a_broken_model(
    lab: tuple[list[Event], list[Alert], Path], tmp_path: Path
) -> None:
    _, _, model_dir = lab
    missing = read_test_period(tmp_path, "auth")
    assert not missing.known and missing.origin == "no usable rf_auth.json"
    assert missing.bounds() is None

    # a modified model file: the model is refused, the recorded period is still used
    for name in ("rf_auth.json", "rf_auth.joblib"):
        (tmp_path / name).write_bytes((model_dir / name).read_bytes())
    (tmp_path / "rf_auth.joblib").write_bytes(b"changed")
    broken = read_test_period(tmp_path, "auth")
    assert broken.known and broken.model is None

    metadata = json.loads((tmp_path / "rf_auth.json").read_text(encoding="utf-8"))
    metadata["split"]["test_period"] = None
    (tmp_path / "rf_auth.json").write_text(json.dumps(metadata), encoding="utf-8")
    assert read_test_period(tmp_path, "auth").origin == "rf_auth.json has no test period"
    metadata["split"] = "nonsense"
    (tmp_path / "rf_auth.json").write_text(json.dumps(metadata), encoding="utf-8")
    assert not read_test_period(tmp_path, "auth").known
    metadata["split"] = {"test_period": {"start": "2026-12-01T10:00:00Z", "end": "bad"}}
    (tmp_path / "rf_auth.json").write_text(json.dumps(metadata), encoding="utf-8")
    assert not read_test_period(tmp_path, "auth").known


def test_only_windows_inside_the_test_period_are_kept() -> None:
    windows = pd.DataFrame(
        {"source_ip": [KALI] * 4, "window_start": pd.to_datetime([at(0), at(5), at(10), at(15)])}
    )
    period = HeldOutPeriod("auth", pd.Timestamp(at(5)), pd.Timestamp(at(15)), "rf_auth.json")
    kept = held_out_windows(windows, period)
    assert kept["window_start"].tolist() == [pd.Timestamp(at(5)), pd.Timestamp(at(10))]
    unknown = HeldOutPeriod("auth", None, None, "none")
    assert held_out_windows(windows, unknown).empty


# ---------------------------------------------------------------------------
# THE WHOLE EVALUATION (FR-EVAL-02, FR-EVAL-05)
# ---------------------------------------------------------------------------
def run(lab: tuple[list[Event], list[Alert], Path], **kwargs: object) -> EvaluationReport:
    events, alerts, model_dir = lab
    return evaluate(events, alerts, lab_labels(), small_config(model_dir), **kwargs)  # type: ignore[arg-type]


def test_four_rows_scored_on_the_same_test_windows(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab)
    assert [row.detector for row in report.scores] == list(DETECTORS)
    assert len({row.windows for row in report.scores}) == 1
    assert len({row.support for row in report.scores}) == 1
    assert report.scores[0].support == 4  # 2 Hydra + 2 Nikto windows in the test period
    assert all(row.available for row in report.scores)
    # one SL-AUTH-001 alert per burst, holding the events up to its threshold, so it
    # covers the first Hydra test window only: 3 of the 4 attack windows
    assert report.score(RULES).recall == pytest.approx(0.75)
    assert report.score(RULES).precision == 1.0
    with pytest.raises(KeyError):
        report.score("unknown")


def test_no_training_window_is_scored(lab: tuple[list[Event], list[Alert], Path]) -> None:
    report = run(lab)
    windows = report.scores[0].windows
    events, _, model_dir = lab
    test_counts = sum(
        random_forest.read_metadata(model_dir / f"rf_{s}.json")["split"]["test_windows"]
        for s in ("auth", "web")
    )
    assert windows == test_counts
    # the Hydra and Nikto bursts of the training period are not in the label hits
    by_period = {(hit.tool, hit.start_utc.hour): hit.test_windows for hit in report.labels}
    assert by_period == {("hydra", 8): 0, ("nikto", 9): 0, ("hydra", 10): 2, ("nikto", 10): 2}


def test_every_detector_finds_hydra_and_nikto(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab)
    in_test = [hit for hit in report.labels if hit.test_windows]
    assert {hit.tool for hit in in_test} == {"hydra", "nikto"}
    for hit in in_test:
        assert hit.found_by == DETECTORS, hit


def test_a_baseline_capture_trains_the_unsupervised_models(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    normal = [e for e in lab_events(minutes=240) if e.source_ip != KALI]
    report = run(lab, baseline_events=normal)
    assert report.baseline.startswith("baseline events")
    assert report.score(ZSCORE).available and report.score(IFOREST).available


def test_missing_random_forest_is_a_row_not_a_crash(
    lab: tuple[list[Event], list[Alert], Path], tmp_path: Path
) -> None:
    _, _, model_dir = lab
    for name in ("rf_auth.json", "rf_web.json"):
        (tmp_path / name).write_bytes((model_dir / name).read_bytes())
    report = run(lab, model_dir=tmp_path)  # metadata without the joblib files
    forest = report.score(RANDOM_FOREST)
    assert not forest.available and forest.precision is None
    assert "no valid model" in forest.note
    assert report.score(RULES).available
    assert "n/a" in format_report(report)


def test_a_model_for_one_source_only_is_partial(
    lab: tuple[list[Event], list[Alert], Path], tmp_path: Path
) -> None:
    _, _, model_dir = lab
    for name in ("rf_auth.json", "rf_auth.joblib", "rf_web.json"):
        (tmp_path / name).write_bytes((model_dir / name).read_bytes())
    report = run(lab, model_dir=tmp_path)
    forest = report.score(RANDOM_FOREST)
    assert forest.available
    assert forest.note == "did not run on web: those windows count as not flagged"


def test_too_few_training_windows_make_the_models_unavailable(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, alerts, model_dir = lab
    config = small_config(model_dir)
    strict = replace(
        config.analytics,
        zscore=replace(config.analytics.zscore, min_baseline_windows=10_000),
        iforest=replace(config.analytics.iforest, min_train_windows=10_000),
    )
    report = evaluate(events, alerts, lab_labels(), replace(config, analytics=strict))
    assert report.score(ZSCORE).note == "not available: too few training windows"
    assert not report.score(IFOREST).available


def test_a_source_without_test_period_is_left_out(
    lab: tuple[list[Event], list[Alert], Path], tmp_path: Path
) -> None:
    _, _, model_dir = lab
    for name in ("rf_auth.json", "rf_auth.joblib"):
        (tmp_path / name).write_bytes((model_dir / name).read_bytes())
    report = run(lab, model_dir=tmp_path)
    assert "web windows are not scored: no usable rf_web.json" in report.notes
    assert report.scores[0].support == 2  # the two Hydra test windows only
    assert "not scored (no usable rf_web.json)" in format_report(report)


def test_window_length_change_is_noted(lab: tuple[list[Event], list[Alert], Path]) -> None:
    events, alerts, model_dir = lab
    config = small_config(model_dir)
    longer = replace(config, detection=replace(config.detection, window_minutes=10))
    report = evaluate(events, alerts, lab_labels(), longer)
    assert any("300-second windows" in note for note in report.notes)


def test_no_attack_in_the_test_period_is_noted(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, alerts, model_dir = lab
    early = label_table([(KALI, at(30), at(45), "brute_force", "hydra")])
    report = evaluate(events, alerts, early, small_config(model_dir))
    assert any("no attack window" in note for note in report.notes)
    assert "no window in the test period" in format_report(report)


def test_nothing_to_evaluate(lab: tuple[list[Event], list[Alert], Path], tmp_path: Path) -> None:
    events, alerts, model_dir = lab
    with pytest.raises(EvaluationError, match="no test period is recorded"):
        evaluate(events, alerts, lab_labels(), small_config(tmp_path))
    before = [e for e in events if e.timestamp < at(60)]
    with pytest.raises(EvaluationError, match="holds no window"):
        evaluate(before, alerts, lab_labels(), small_config(model_dir))


def test_empty_test_side_of_one_source(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, alerts, model_dir = lab
    no_web_late = [
        e for e in events if not (e.dataset == "apache.access" and e.timestamp >= at(100))
    ]
    report = evaluate(no_web_late, alerts, lab_labels(), small_config(model_dir))
    assert report.scores[0].support == 2
    assert all(row.available for row in report.scores)


def test_auth_only_events_and_an_auth_only_baseline(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, alerts, model_dir = lab
    auth = [e for e in events if e.dataset == "system.auth"]
    report = evaluate(
        auth,
        alerts,
        lab_labels(),
        small_config(model_dir),
        baseline_events=[e for e in auth if e.source_ip != KALI],
    )
    assert report.scores[0].support == 2  # the Hydra test windows; no web window exists
    assert report.score(ZSCORE).available


# ---------------------------------------------------------------------------
# OUTPUT AND COMMAND LINE (FR-EVAL-01, AT-14)
# ---------------------------------------------------------------------------
def test_report_text_and_json_state_the_test_period(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab)
    text = format_report(report)
    assert text.startswith("Held-out test period (from the Random Forest metadata, UTC):")
    for row in DETECTORS:
        assert row in text
    data = report_to_dict(report)
    assert set(data["test_period"]) == {"auth", "web"}
    assert data["test_period"]["auth"]["start"].endswith("Z")
    assert [row["detector"] for row in data["detectors"]] == list(DETECTORS)
    assert data["window_seconds"] == 300


def test_no_label_is_reported(lab: tuple[list[Event], list[Alert], Path]) -> None:
    events, alerts, model_dir = lab
    empty = pd.DataFrame(columns=list(LABEL_COLUMNS))
    report = evaluate(events, alerts, empty, small_config(model_dir))
    assert report.labels == ()
    assert "no usable label" in format_report(report)


def test_write_report_json_and_csv(
    lab: tuple[list[Event], list[Alert], Path], tmp_path: Path
) -> None:
    report = run(lab)
    write_report(report, tmp_path / "out" / "evaluation.json")
    data = json.loads((tmp_path / "out" / "evaluation.json").read_text(encoding="utf-8"))
    assert data == json.loads(json.dumps(report_to_dict(report)))
    write_report(report, tmp_path / "evaluation.csv")
    with (tmp_path / "evaluation.csv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert [row["detector"] for row in rows] == list(DETECTORS)
    assert rows[0]["precision"] == "1.0"


@pytest.fixture
def cli_files(lab: tuple[list[Event], list[Alert], Path], tmp_path: Path) -> list[str]:
    events, alerts, model_dir = lab
    write_events(tmp_path / "events.jsonl", events)
    write_alerts(tmp_path / "alerts.jsonl", alerts)
    labels = tmp_path / "labels.csv"
    lab_labels().to_csv(labels, index=False)
    config = tmp_path / "argus.toml"
    config.write_text(
        "[analytics.iforest]\nn_estimators = 50\n"
        f"[analytics.random_forest]\nmodel_dir = '{model_dir.as_posix()}'\n",
        encoding="utf-8",
    )
    return [
        "--events",
        str(tmp_path / "events.jsonl"),
        "--alerts",
        str(tmp_path / "alerts.jsonl"),
        "--labels",
        str(labels),
        "--config",
        str(config),
    ]


def test_main_prints_the_table_and_writes_the_result(
    cli_files: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "reports" / "evaluation.json"
    assert main([*cli_files, "--output", str(output)]) == 0
    printed = capsys.readouterr().out
    assert "Held-out test period" in printed and "Random Forest" in printed
    assert f"Result written: {output}" in printed
    assert json.loads(output.read_text(encoding="utf-8"))["detectors"][3]["recall"] == 1.0


def test_main_with_a_baseline_file(
    cli_files: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_events(tmp_path / "baseline.jsonl", [e for e in lab_events() if e.source_ip != KALI])
    assert main([*cli_files, "--baseline", str(tmp_path / "baseline.jsonl")]) == 0
    assert "baseline events" in capsys.readouterr().out


def test_main_without_a_model_returns_1(
    cli_files: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli_files, "--model-dir", str(tmp_path / "none")]) == 1
    assert "no test period is recorded" in capsys.readouterr().err


def test_main_with_a_missing_file_returns_2(
    cli_files: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli_files, "--labels", str(tmp_path / "missing.csv")]) == 2
    assert capsys.readouterr().err.startswith("ERROR:")


def test_flags_are_integers_for_scikit_learn() -> None:
    row = score_detector(IFOREST, np.array([1, 0]), np.array([True, False]))
    assert row.tp == 1 and row.tn == 1


# ---------------------------------------------------------------------------
# PER-RULE EVALUATION (ARG-63, FR-EVAL-03, AT-14)
# ---------------------------------------------------------------------------
def test_per_rule_all_configured_rules(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab, rules_dir=RULES_DIR)
    expected = sorted(rule["id"] for rule in load_rules(RULES_DIR))

    assert len(expected) == 8
    assert [row.detector for row in report.rule_scores] == expected
    assert all(row.available for row in report.rule_scores)


def test_per_rule_silent_rules(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, _, model_dir = lab
    report = evaluate(
        events,
        [],
        lab_labels(),
        small_config(model_dir),
        rules_dir=RULES_DIR,
    )

    assert len(report.rule_scores) == 8
    for row in report.rule_scores:
        assert row.precision == 0.0
        assert row.recall == 0.0
        assert row.f1 == 0.0
        assert row.tp == row.fp == 0
        assert row.fn == row.support == 4
        assert row.tn == row.windows - row.support


def test_per_rule_shared_test_windows(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab, rules_dir=RULES_DIR)
    overall = report.score(RULES)

    for row in report.rule_scores:
        assert row.windows == overall.windows
        assert row.support == overall.support
        assert row.tp + row.fn == row.support
        assert row.tp + row.fp + row.fn + row.tn == row.windows


def test_per_rule_individual_metrics(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab, rules_dir=RULES_DIR)
    rows = {row.detector: row for row in report.rule_scores}
    brute = rows["SL-AUTH-001"]

    assert brute.tp == 1
    assert brute.fp == 0
    assert brute.fn == 3
    assert brute.precision == 1.0
    assert brute.recall == pytest.approx(0.25)
    assert brute.f1 == pytest.approx(0.4)


def test_per_rule_alert_isolation(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    events, alerts, model_dir = lab
    selected = [alert for alert in alerts if alert.rule_id == "SL-AUTH-001"]
    report = evaluate(
        events,
        selected,
        lab_labels(),
        small_config(model_dir),
        rules_dir=RULES_DIR,
    )

    for row in report.rule_scores:
        if row.detector == "SL-AUTH-001":
            assert row.tp == 1
        else:
            assert row.tp == row.fp == 0


def test_per_rule_custom_directory(
    lab: tuple[list[Event], list[Alert], Path],
    tmp_path: Path,
) -> None:
    rule = RULES_DIR / "auth" / "ssh_bruteforce.yml"
    (tmp_path / rule.name).write_bytes(rule.read_bytes())

    report = run(lab, rules_dir=tmp_path)

    assert len(report.rule_scores) == 1
    assert report.rule_scores[0].detector == "SL-AUTH-001"


def test_per_rule_empty_directory(
    lab: tuple[list[Event], list[Alert], Path],
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match="No valid detection rules"):
        run(lab, rules_dir=tmp_path)


def test_per_rule_missing_directory(
    lab: tuple[list[Event], list[Alert], Path],
    tmp_path: Path,
) -> None:
    with pytest.raises(NotADirectoryError):
        run(lab, rules_dir=tmp_path / "missing")


def test_per_rule_report_outputs(
    lab: tuple[list[Event], list[Alert], Path],
) -> None:
    report = run(lab, rules_dir=RULES_DIR)
    text = format_report(report)
    data = report_to_dict(report)

    assert "Per-rule evaluation (FR-EVAL-03)" in text
    assert len(data["rules"]) == 8
    assert len(data["detectors"]) == 4

    for row in report.rule_scores:
        assert row.detector in text
        assert row.to_dict() in data["rules"]


def test_per_rule_cli_output(
    cli_files: list[str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "evaluation.json"

    assert (
        main(
            [
                *cli_files,
                "--rules",
                str(RULES_DIR),
                "--output",
                str(output),
            ]
        )
        == 0
    )

    assert "Per-rule evaluation" in capsys.readouterr().out
    data = json.loads(output.read_text(encoding="utf-8"))
    assert len(data["rules"]) == 8
    assert len(data["detectors"]) == 4
