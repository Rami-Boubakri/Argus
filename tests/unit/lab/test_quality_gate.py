"""Tests for the detection quality gate (ARG-73).

The inputs are small files written in a temporary folder: an ``evaluation.json`` with the
same layout as the one of ``argus.lab.evaluation``, an ``alerts.enriched.jsonl`` with only
the rule ids, and threshold files. The real ``lab/quality_thresholds.toml`` is only read to
check that it is valid and covers the four detectors.
"""

from __future__ import annotations

import json
import runpy
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from argus.lab import quality_gate
from argus.lab.evaluation import DETECTORS
from argus.lab.quality_gate import (
    Check,
    GateResult,
    QualityGateError,
    Thresholds,
    count_alerts,
    format_markdown,
    format_table,
    load_detector_scores,
    load_thresholds,
    main,
    parse_thresholds,
    run_checks,
)

ROOT = Path(__file__).resolve().parents[3]
LAUNCHER = ROOT / "lab" / "quality_gate.py"
REAL_THRESHOLDS = ROOT / "lab" / "quality_thresholds.toml"

THRESHOLDS_TOML = """
[detectors."Z-score"]
min_precision = 0.25
min_recall = 0.5
min_f1 = 0.35

[detectors."Random Forest"]
min_recall = 0.7

[alerts]
min_total = 5
max_total = 20

[alerts.min_by_rule]
"AN-RF" = 3
"SL-AUTH-001" = 1
"""


def _row(
    detector: str, precision: float | None, recall: float | None, f1: float | None
) -> dict[str, Any]:
    return {
        "detector": detector,
        "available": True,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


SCORES = [_row("Z-score", 0.375, 0.6, 0.462), _row("Random Forest", 0.333, 0.8, 0.471)]
RULE_IDS = ["AN-RF"] * 4 + ["AN-ZSCORE"] * 2 + ["SL-AUTH-001"]


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def inputs(tmp_path: Path) -> dict[str, Path]:
    """Threshold, evaluation and alert files that pass the gate."""
    alerts = "\n".join(json.dumps({"rule": {"id": rule}}) for rule in RULE_IDS) + "\n"
    return {
        "thresholds": _write(tmp_path / "thresholds.toml", THRESHOLDS_TOML),
        "evaluation": _write(tmp_path / "evaluation.json", json.dumps({"detectors": SCORES})),
        "alerts": _write(tmp_path / "alerts.jsonl", alerts),
    }


def _argv(inputs: dict[str, Path], *extra: str) -> list[str]:
    return [
        "--thresholds",
        str(inputs["thresholds"]),
        "--evaluation",
        str(inputs["evaluation"]),
        "--alerts",
        str(inputs["alerts"]),
        *extra,
    ]


# ---------------------------------------------------------------------------
# THRESHOLD FILE
# ---------------------------------------------------------------------------
def test_load_thresholds_reads_every_section(inputs: dict[str, Path]) -> None:
    thresholds = load_thresholds(inputs["thresholds"])

    assert thresholds.detectors == {
        "Z-score": {"precision": 0.25, "recall": 0.5, "f1": 0.35},
        "Random Forest": {"recall": 0.7},
    }
    assert (thresholds.min_total, thresholds.max_total) == (5, 20)
    assert thresholds.min_by_rule == {"AN-RF": 3, "SL-AUTH-001": 1}
    assert thresholds.check_count == 4 + 2 + 2


def test_parse_thresholds_accepts_whole_numbers_as_ratios() -> None:
    thresholds = parse_thresholds({"detectors": {"Z-score": {"min_recall": 1, "min_f1": 0}}})

    assert thresholds.detectors == {"Z-score": {"recall": 1.0, "f1": 0.0}}
    assert thresholds.min_total is None
    assert thresholds.min_by_rule is None
    assert thresholds.check_count == 2


def test_load_thresholds_missing_file(tmp_path: Path) -> None:
    with pytest.raises(QualityGateError, match="cannot read .*nothing.toml"):
        load_thresholds(tmp_path / "nothing.toml")


def test_load_thresholds_invalid_toml(tmp_path: Path) -> None:
    path = _write(tmp_path / "bad.toml", "[detectors\n")

    with pytest.raises(QualityGateError, match="bad.toml is not valid TOML"):
        load_thresholds(path)


def test_load_thresholds_names_the_file_of_an_invalid_value(tmp_path: Path) -> None:
    path = _write(tmp_path / "t.toml", "[alerts]\nmin_total = -1\n")

    with pytest.raises(QualityGateError, match="t.toml: alerts.min_total: -1 is negative"):
        load_thresholds(path)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, "defines no check"),
        ({"detectors": {}, "alerts": {}}, "defines no check"),
        ({"extra": {}}, "unknown section 'extra'"),
        ({"detectors": []}, "detectors: expected a table"),
        ({"detectors": {"Z-score": 3}}, "detectors.Z-score: expected a table"),
        ({"detectors": {"Z-score": {}}}, "detectors.Z-score: no limit defined"),
        ({"detectors": {"Z-score": {"min_accuracy": 0.5}}}, "unknown key 'min_accuracy'"),
        ({"detectors": {"Z-score": {"max_recall": 0.5}}}, "unknown key 'max_recall'"),
        ({"detectors": {"Z-score": {"min_recall": "high"}}}, "expected a number from 0 to 1"),
        ({"detectors": {"Z-score": {"min_recall": True}}}, "expected a number from 0 to 1"),
        ({"detectors": {"Z-score": {"min_recall": 1.5}}}, "1.5 is not between 0 and 1"),
        ({"detectors": {"Z-score": {"min_recall": -0.1}}}, "-0.1 is not between 0 and 1"),
        ({"alerts": {"min_totl": 3}}, "alerts: unknown key 'min_totl'"),
        ({"alerts": {"min_total": 2.5}}, "expected a whole number"),
        ({"alerts": {"min_total": True}}, "expected a whole number"),
        ({"alerts": {"max_total": "many"}}, "expected a whole number"),
        ({"alerts": {"min_total": 9, "max_total": 3}}, "min_total 9 is above max_total 3"),
        ({"alerts": {"min_by_rule": []}}, "alerts.min_by_rule: expected a table"),
        ({"alerts": {"min_by_rule": {"AN-RF": -2}}}, "alerts.min_by_rule.AN-RF: -2 is negative"),
        ({"alerts": []}, "alerts: expected a table"),
    ],
)
def test_parse_thresholds_rejects_a_wrong_file(data: dict[str, Any], message: str) -> None:
    with pytest.raises(QualityGateError, match=message):
        parse_thresholds(data)


def test_real_thresholds_file_is_valid_and_covers_the_four_detectors() -> None:
    thresholds = load_thresholds(REAL_THRESHOLDS)

    assert set(thresholds.detectors) == set(DETECTORS)
    for limits in thresholds.detectors.values():
        assert set(limits) == {"precision", "recall", "f1"}
    assert thresholds.min_total is not None
    assert thresholds.max_total is not None
    assert thresholds.min_by_rule is not None
    assert {"AN-ZSCORE", "AN-IFOREST", "AN-RF"} <= set(thresholds.min_by_rule)


# ---------------------------------------------------------------------------
# MEASURED VALUES
# ---------------------------------------------------------------------------
def test_load_detector_scores_by_name(inputs: dict[str, Path]) -> None:
    scores = load_detector_scores(inputs["evaluation"])

    assert list(scores) == ["Z-score", "Random Forest"]
    assert scores["Random Forest"]["recall"] == 0.8


def test_load_detector_scores_missing_file(tmp_path: Path) -> None:
    with pytest.raises(QualityGateError, match="cannot read .*evaluation.json"):
        load_detector_scores(tmp_path / "evaluation.json")


def test_load_detector_scores_invalid_json(tmp_path: Path) -> None:
    path = _write(tmp_path / "evaluation.json", "{not json")

    with pytest.raises(QualityGateError, match="is not valid JSON"):
        load_detector_scores(path)


@pytest.mark.parametrize(
    "content",
    [
        [],
        {},
        {"detectors": "Z-score"},
        {"detectors": [3]},
        {"detectors": [{"precision": 1.0}]},
        {"detectors": [{"detector": 7}]},
    ],
)
def test_load_detector_scores_rejects_another_layout(tmp_path: Path, content: object) -> None:
    path = _write(tmp_path / "evaluation.json", json.dumps(content))

    with pytest.raises(QualityGateError, match="has no 'detectors' list of scores"):
        load_detector_scores(path)


def test_count_alerts_totals_and_by_rule(inputs: dict[str, Path]) -> None:
    total, by_rule = count_alerts(inputs["alerts"])

    assert total == 7
    assert by_rule == Counter({"AN-RF": 4, "AN-ZSCORE": 2, "SL-AUTH-001": 1})


def test_count_alerts_skips_blank_lines(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "alerts.jsonl", '\n{"rule": {"id": "A"}}\n   \n{"rule": {"id": "A"}}\n'
    )

    assert count_alerts(path) == (2, Counter({"A": 2}))


def test_count_alerts_empty_file(tmp_path: Path) -> None:
    assert count_alerts(_write(tmp_path / "alerts.jsonl", "")) == (0, Counter())


def test_count_alerts_missing_file(tmp_path: Path) -> None:
    with pytest.raises(QualityGateError, match="cannot read .*alerts.jsonl"):
        count_alerts(tmp_path / "alerts.jsonl")


@pytest.mark.parametrize("line", ["{broken", "[]", "{}", '{"rule": {}}', '{"rule": 3}', "3"])
def test_count_alerts_rejects_a_line_without_a_rule_id(tmp_path: Path, line: str) -> None:
    path = _write(tmp_path / "alerts.jsonl", '{"rule": {"id": "A"}}\n' + line + "\n")

    with pytest.raises(QualityGateError, match="alerts.jsonl, line 2: not an alert with a rule id"):
        count_alerts(path)


# ---------------------------------------------------------------------------
# CHECKS
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("kind", "actual", "limit", "passed"),
    [
        ("min", 0.6, 0.5, True),
        ("min", 0.5, 0.5, True),
        ("min", 0.4999, 0.5, False),
        ("min", None, 0.0, False),
        ("max", 3.0, 5.0, True),
        ("max", 5.0, 5.0, True),
        ("max", 6.0, 5.0, False),
        ("max", None, 5.0, False),
    ],
)
def test_check_compares_with_its_limit(
    kind: str, actual: float | None, limit: float, passed: bool
) -> None:
    check = Check("Group", "name", actual, limit, kind)

    assert check.passed is passed
    assert check.status == ("PASS" if passed else "FAIL")


def test_check_ignores_float_rounding_at_the_limit() -> None:
    assert Check("Group", "name", 0.1 + 0.2, 0.3, "min").passed
    assert Check("Group", "name", 0.3, 0.1 + 0.2, "max").passed


def test_check_text_of_ratios_counts_and_missing_values() -> None:
    ratio = Check("Group", "recall", 0.6, 0.5, "min")
    count = Check("Alerts", "total", 58, 87, "max", is_ratio=False)
    missing = Check("Group", "recall", None, 0.5, "min")

    assert (ratio.actual_text, ratio.limit_text) == ("0.600", ">= 0.500")
    assert (count.actual_text, count.limit_text) == ("58", "<= 87")
    assert missing.actual_text == "n/a"


def test_run_checks_builds_every_check_in_order() -> None:
    thresholds = parse_thresholds(
        {
            "detectors": {"Z-score": {"min_precision": 0.25, "min_f1": 0.35}},
            "alerts": {"min_total": 5, "max_total": 20, "min_by_rule": {"AN-RF": 3}},
        }
    )
    scores = {row["detector"]: row for row in SCORES}

    result = run_checks(thresholds, scores, 7, {"AN-RF": 4})

    assert [(c.group, c.name, c.kind) for c in result.checks] == [
        ("Detector: Z-score", "precision", "min"),
        ("Detector: Z-score", "f1", "min"),
        ("Alerts", "total", "min"),
        ("Alerts", "total", "max"),
        ("Alerts", "AN-RF", "min"),
    ]
    assert result.passed
    assert result.failures == ()


def test_run_checks_fails_below_a_limit_and_for_missing_data() -> None:
    thresholds = Thresholds(
        detectors={
            "Z-score": {"recall": 0.9},
            "Isolation Forest": {"f1": 0.1},
            "Random Forest": {"precision": 0.1},
        },
        min_total=10,
        max_total=12,
        min_by_rule={"AN-RF": 1, "AN-IFOREST": 1},
    )
    scores: dict[str, Any] = {
        "Z-score": _row("Z-score", 0.4, 0.6, 0.5),
        "Random Forest": _row("Random Forest", None, None, None),
    }

    result = run_checks(thresholds, scores, 13, {"AN-RF": 2})

    failed = [(c.group, c.name, c.actual_text) for c in result.failures]
    assert failed == [
        ("Detector: Z-score", "recall", "0.600"),
        ("Detector: Isolation Forest", "f1", "n/a"),
        ("Detector: Random Forest", "precision", "n/a"),
        ("Alerts", "total", "13"),
        ("Alerts", "AN-IFOREST", "0"),
    ]
    assert not result.passed


def test_run_checks_treats_a_non_numeric_score_as_missing() -> None:
    thresholds = Thresholds(detectors={"Z-score": {"recall": 0.1}})

    for bad in ("0.9", True, None):
        result = run_checks(thresholds, {"Z-score": {"recall": bad}}, 0, {})
        assert [c.actual for c in result.checks] == [None]


# ---------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------
def _result() -> GateResult:
    return GateResult(
        (
            Check("Detector: Z-score", "recall", 0.6, 0.5, "min"),
            Check("Alerts", "AN-RF", 0, 3, "min", is_ratio=False),
        )
    )


def test_format_table_lines_and_verdict() -> None:
    lines = format_table(_result()).splitlines()

    assert lines[0].split() == ["Group", "Check", "Actual", "Required", "Result"]
    assert set(lines[1]) == {"-"}
    assert lines[2].split() == ["Detector:", "Z-score", "recall", "0.600", ">=", "0.500", "PASS"]
    assert lines[3].split() == ["Alerts", "AN-RF", "0", ">=", "3", "FAIL"]
    assert lines[4] == ""
    assert lines[5] == "Quality gate: FAIL (1 of 2 checks passed)"
    assert len({len(line) for line in lines[:4]}) == 1


def test_format_table_all_passed() -> None:
    result = GateResult((Check("Alerts", "total", 8, 5, "min", is_ratio=False),))

    assert format_table(result).endswith("Quality gate: PASS (1 of 1 checks passed)")


def test_format_markdown_table() -> None:
    lines = format_markdown(_result()).splitlines()

    assert lines[0] == "### Detection quality gate: FAIL"
    assert lines[2] == "| Group | Check | Actual | Required | Result |"
    assert lines[4] == "| Detector: Z-score | recall | 0.600 | >= 0.500 | PASS |"
    assert lines[5] == "| Alerts | AN-RF | 0 | >= 3 | FAIL |"
    assert lines[-1] == "1 of 2 checks passed."
    assert format_markdown(_result()).endswith("passed.\n")


# ---------------------------------------------------------------------------
# COMMAND LINE
# ---------------------------------------------------------------------------
def test_main_passes_and_prints_the_table(
    inputs: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(_argv(inputs)) == 0

    out = capsys.readouterr().out
    assert "Quality gate: PASS (8 of 8 checks passed)" in out
    assert "Random Forest" in out


def test_main_fails_when_a_detector_drops(
    inputs: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    worse = [_row("Z-score", 0.375, 0.2, 0.462), SCORES[1]]
    inputs["evaluation"].write_text(json.dumps({"detectors": worse}), encoding="utf-8")

    assert main(_argv(inputs)) == 1

    out = capsys.readouterr().out
    assert "Quality gate: FAIL (7 of 8 checks passed)" in out
    assert "FAIL" in out.splitlines()[3]


def test_main_fails_when_the_alerts_disappear(inputs: dict[str, Path]) -> None:
    inputs["alerts"].write_text("", encoding="utf-8")

    assert main(_argv(inputs)) == 1


def test_main_appends_the_markdown_summary(inputs: dict[str, Path], tmp_path: Path) -> None:
    summary = _write(tmp_path / "summary.md", "Earlier step\n")

    assert main(_argv(inputs, "--summary", str(summary))) == 0
    assert main(_argv(inputs, "--summary", str(summary))) == 0

    text = summary.read_text(encoding="utf-8")
    assert text.startswith("Earlier step\n### Detection quality gate: PASS")
    assert text.count("### Detection quality gate") == 2


@pytest.mark.parametrize("missing", ["thresholds", "evaluation", "alerts"])
def test_main_returns_2_for_a_missing_input(
    inputs: dict[str, Path], capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    inputs[missing].unlink()

    assert main(_argv(inputs)) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Quality gate error: ")


def test_main_returns_2_when_the_summary_cannot_be_written(
    inputs: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(_argv(inputs, "--summary", str(tmp_path / "no-folder" / "summary.md"))) == 2

    assert "Quality gate error: " in capsys.readouterr().err


def test_main_defaults_point_at_the_demo_and_the_threshold_file() -> None:
    args = quality_gate._parser().parse_args([])

    assert args.thresholds == Path("lab/quality_thresholds.toml")
    assert args.evaluation == Path("data/final-demo/evaluation.json")
    assert args.alerts == Path("data/final-demo/alerts.enriched.jsonl")
    assert args.summary is None


def test_module_runs_as_a_script(inputs: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["quality_gate", *_argv(inputs)])
    monkeypatch.delitem(sys.modules, "argus.lab.quality_gate")

    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("argus.lab.quality_gate", run_name="__main__")

    assert stopped.value.code == 0


def test_launcher_runs_the_gate(inputs: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["quality_gate.py", *_argv(inputs)])

    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(LAUNCHER), run_name="__main__")

    assert stopped.value.code == 0
