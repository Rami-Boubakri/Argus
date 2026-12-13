"""Detection quality gate (ARG-73): fail CI when the detectors get worse.

The synthetic demo (``bash scripts/final_demo.sh --synthetic``) is deterministic: it writes
``evaluation.json`` (precision, recall and F1 of the four detectors on the held-out test
windows, see ``argus.lab.evaluation``) and ``alerts.enriched.jsonl`` (the final alerts). This
module compares both with the limits in ``lab/quality_thresholds.toml`` and reports one
PASS or FAIL line per check:

    uv run python -m argus.lab.quality_gate

Exit status: 0 when every check passes, 1 when at least one fails, 2 when an input file
is missing or invalid (a gate that cannot read its inputs must not pass).

Threshold file layout (every key is optional, but at least one check must be defined):

    [detectors."Z-score"]          one table per detector name used in evaluation.json
    min_precision = 0.25           lower bounds on precision, recall and F1 (0 to 1)
    min_recall = 0.50
    min_f1 = 0.35

    [alerts]
    min_total = 46                 bounds on the number of alerts in alerts.enriched.jsonl
    max_total = 87

    [alerts.min_by_rule]           lower bound on the number of alerts of each rule id
    "AN-RF" = 27
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_THRESHOLDS = Path("lab/quality_thresholds.toml")
DEFAULT_EVALUATION = Path("data/final-demo/evaluation.json")
DEFAULT_ALERTS = Path("data/final-demo/alerts.enriched.jsonl")

METRICS = ("precision", "recall", "f1")
_EPSILON = 1e-9  # so that a value equal to its limit passes despite float rounding
_ALERT_KEYS = frozenset({"min_total", "max_total", "min_by_rule"})
_TOP_KEYS = frozenset({"detectors", "alerts"})

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2


class QualityGateError(Exception):
    """An input file is missing or invalid, or the threshold file is wrong."""


# ---------------------------------------------------------------------------
# THRESHOLDS
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Thresholds:
    """The limits read from the threshold file.

    ``detectors`` maps a detector name to its lower bounds (``precision``, ``recall``,
    ``f1``); ``min_by_rule`` maps a rule id to the minimum number of alerts.
    """

    detectors: Mapping[str, Mapping[str, float]]
    min_total: int | None = None
    max_total: int | None = None
    min_by_rule: Mapping[str, int] | None = None

    @property
    def check_count(self) -> int:
        """How many checks these limits define."""
        count = sum(len(limits) for limits in self.detectors.values())
        count += (self.min_total is not None) + (self.max_total is not None)
        return count + len(self.min_by_rule or {})


def _table(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise QualityGateError(f"{where}: expected a table, got {value!r}")
    return value


def _ratio(value: object, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise QualityGateError(f"{where}: expected a number from 0 to 1, got {value!r}")
    if not 0.0 <= value <= 1.0:
        raise QualityGateError(f"{where}: {value} is not between 0 and 1")
    return float(value)


def _count(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise QualityGateError(f"{where}: expected a whole number, got {value!r}")
    if value < 0:
        raise QualityGateError(f"{where}: {value} is negative")
    return value


def _detector_limits(name: str, raw: object) -> dict[str, float]:
    table = _table(raw, f"detectors.{name}")
    allowed = {f"min_{metric}" for metric in METRICS}
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise QualityGateError(
            f"detectors.{name}: unknown key {unknown[0]!r} (allowed: {', '.join(sorted(allowed))})"
        )
    if not table:
        raise QualityGateError(f"detectors.{name}: no limit defined")
    return {
        key.removeprefix("min_"): _ratio(table[key], f"detectors.{name}.{key}") for key in table
    }


def parse_thresholds(data: Mapping[str, Any]) -> Thresholds:
    """Validate the content of the threshold file; ``QualityGateError`` when it is wrong."""
    unknown = sorted(set(data) - _TOP_KEYS)
    if unknown:
        raise QualityGateError(f"unknown section {unknown[0]!r} (allowed: alerts, detectors)")
    detectors = {
        str(name): _detector_limits(str(name), raw)
        for name, raw in _table(data.get("detectors", {}), "detectors").items()
    }
    alerts = _table(data.get("alerts", {}), "alerts")
    unknown = sorted(set(alerts) - _ALERT_KEYS)
    if unknown:
        raise QualityGateError(
            f"alerts: unknown key {unknown[0]!r} (allowed: {', '.join(sorted(_ALERT_KEYS))})"
        )
    min_total = _count(alerts["min_total"], "alerts.min_total") if "min_total" in alerts else None
    max_total = _count(alerts["max_total"], "alerts.max_total") if "max_total" in alerts else None
    if min_total is not None and max_total is not None and min_total > max_total:
        raise QualityGateError(f"alerts: min_total {min_total} is above max_total {max_total}")
    by_rule = None
    if "min_by_rule" in alerts:
        by_rule = {
            str(rule): _count(value, f"alerts.min_by_rule.{rule}")
            for rule, value in _table(alerts["min_by_rule"], "alerts.min_by_rule").items()
        }
    result = Thresholds(detectors, min_total, max_total, by_rule)
    if result.check_count == 0:
        raise QualityGateError("the threshold file defines no check")
    return result


def load_thresholds(path: Path) -> Thresholds:
    """Read and validate the TOML threshold file."""
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except OSError as error:
        raise QualityGateError(f"cannot read {path}: {error.strerror or error}") from error
    except tomllib.TOMLDecodeError as error:
        raise QualityGateError(f"{path} is not valid TOML: {error}") from error
    try:
        return parse_thresholds(data)
    except QualityGateError as error:
        raise QualityGateError(f"{path}: {error}") from error


# ---------------------------------------------------------------------------
# MEASURED VALUES
# ---------------------------------------------------------------------------
def load_detector_scores(path: Path) -> dict[str, Mapping[str, Any]]:
    """The rows of ``evaluation.json``, by detector name."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise QualityGateError(f"cannot read {path}: {error.strerror or error}") from error
    except ValueError as error:
        raise QualityGateError(f"{path} is not valid JSON: {error}") from error
    rows = data.get("detectors") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("detector"), str) for row in rows
    ):
        raise QualityGateError(f"{path} has no 'detectors' list of scores")
    return {row["detector"]: row for row in rows}


def count_alerts(path: Path) -> tuple[int, Counter[str]]:
    """The number of alerts in a JSON Lines file, in total and by ``rule.id``."""
    counts: Counter[str] = Counter()
    try:
        with path.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    rule = json.loads(line)["rule"]["id"]
                except (ValueError, KeyError, TypeError) as error:
                    raise QualityGateError(
                        f"{path}, line {number}: not an alert with a rule id"
                    ) from error
                counts[str(rule)] += 1
    except OSError as error:
        raise QualityGateError(f"cannot read {path}: {error.strerror or error}") from error
    return sum(counts.values()), counts


# ---------------------------------------------------------------------------
# CHECKS
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Check:
    """One comparison: a measured value against a lower (``>=``) or upper (``<=``) limit."""

    group: str
    name: str
    actual: float | None
    limit: float
    kind: str  # "min" or "max"
    is_ratio: bool = True

    @property
    def passed(self) -> bool:
        """True when the value respects the limit; a missing value always fails."""
        if self.actual is None:
            return False
        if self.kind == "min":
            return self.actual + _EPSILON >= self.limit
        return self.actual - _EPSILON <= self.limit

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"

    def _show(self, value: float) -> str:
        return f"{value:.3f}" if self.is_ratio else str(int(value))

    @property
    def actual_text(self) -> str:
        return "n/a" if self.actual is None else self._show(self.actual)

    @property
    def limit_text(self) -> str:
        return f"{'>=' if self.kind == 'min' else '<='} {self._show(self.limit)}"


@dataclass(frozen=True, slots=True)
class GateResult:
    """All the checks of one run."""

    checks: tuple[Check, ...]

    @property
    def failures(self) -> tuple[Check, ...]:
        return tuple(check for check in self.checks if not check.passed)

    @property
    def passed(self) -> bool:
        return not self.failures


def _metric(row: Mapping[str, Any] | None, metric: str) -> float | None:
    value = None if row is None else row.get(metric)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def run_checks(
    thresholds: Thresholds,
    scores: Mapping[str, Mapping[str, Any]],
    total: int,
    by_rule: Mapping[str, int],
) -> GateResult:
    """Compare the measured scores and alert counts with the limits."""
    checks: list[Check] = []
    for detector, limits in thresholds.detectors.items():
        for metric, limit in limits.items():
            actual = _metric(scores.get(detector), metric)
            checks.append(Check(f"Detector: {detector}", metric, actual, limit, "min"))
    if thresholds.min_total is not None:
        checks.append(Check("Alerts", "total", total, thresholds.min_total, "min", False))
    if thresholds.max_total is not None:
        checks.append(Check("Alerts", "total", total, thresholds.max_total, "max", False))
    for rule, limit in (thresholds.min_by_rule or {}).items():
        checks.append(Check("Alerts", rule, by_rule.get(rule, 0), limit, "min", False))
    return GateResult(tuple(checks))


def format_table(result: GateResult) -> str:
    """A plain-text table, one line per check, then the verdict."""
    rows = [("Group", "Check", "Actual", "Required", "Result")]
    rows += [(c.group, c.name, c.actual_text, c.limit_text, c.status) for c in result.checks]
    widths = [max(len(row[i]) for row in rows) for i in range(5)]
    lines = []
    for index, row in enumerate(rows):
        cells = [
            cell.ljust(widths[i]) if i < 2 else cell.rjust(widths[i]) for i, cell in enumerate(row)
        ]
        lines.append("  ".join(cells))
        if index == 0:
            lines.append("-" * len(lines[0]))
    failed = len(result.failures)
    total = len(result.checks)
    verdict = "PASS" if result.passed else "FAIL"
    lines.append("")
    lines.append(f"Quality gate: {verdict} ({total - failed} of {total} checks passed)")
    return "\n".join(lines)


def format_markdown(result: GateResult) -> str:
    """The same table in Markdown, for the GitHub job summary."""
    verdict = "PASS" if result.passed else "FAIL"
    lines = [
        f"### Detection quality gate: {verdict}",
        "",
        "| Group | Check | Actual | Required | Result |",
        "|---|---|---:|---:|---|",
    ]
    lines += [
        f"| {c.group} | {c.name} | {c.actual_text} | {c.limit_text} | {c.status} |"
        for c in result.checks
    ]
    failed = len(result.failures)
    lines += ["", f"{len(result.checks) - failed} of {len(result.checks)} checks passed.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# COMMAND LINE
# ---------------------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m argus.lab.quality_gate",
        description="Fail when a detector or the alert counts fall below the quality thresholds.",
    )
    parser.add_argument("--thresholds", type=Path, default=DEFAULT_THRESHOLDS)
    parser.add_argument("--evaluation", type=Path, default=DEFAULT_EVALUATION)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--summary", type=Path, help="append the result as Markdown to this file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the gate. Returns 0 (pass), 1 (fail) or 2 (an input cannot be used)."""
    args = _parser().parse_args(argv)
    try:
        thresholds = load_thresholds(args.thresholds)
        scores = load_detector_scores(args.evaluation)
        total, by_rule = count_alerts(args.alerts)
        result = run_checks(thresholds, scores, total, by_rule)
        print(format_table(result))
        if args.summary is not None:
            with args.summary.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(format_markdown(result))
    except (QualityGateError, OSError) as error:
        print(f"Quality gate error: {error}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_PASS if result.passed else EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
