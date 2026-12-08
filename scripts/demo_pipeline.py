"""Run the whole Argus pipeline on sample logs: detect, analyze, report (ARG-55, AT-01).

What it does, step by step, in one output folder (default ``scratch/demo-e2e``):

    0. writes seeded raw sample logs  (lab/sample/gen_sample_logs.py)  -> logs/
    1. argus detect   logs/  ->  events.jsonl, alerts.jsonl, rejected.jsonl
    2. argus analyze  events.jsonl + alerts.jsonl  ->  alerts.enriched.jsonl
    3. argus report   events.jsonl + alerts.enriched.jsonl  ->  report.html
    4. argus analyze again, in a new process, on the files from step 1 only, and compares
       the result byte for byte with step 2 (FR-CLI-07: files alone are enough)

Every command runs as a separate process, exactly like on the command line, and talks to the
others only through the files named in its options. The time of each step is printed and
saved in ``run-times.json`` (NFR-PERF-02). The commands run inside the output folder, so
the demo never touches ``data/`` or ``reports/`` and the folder can be deleted afterwards.

Usage (same on Windows and Linux):
    uv run python scripts/demo_pipeline.py
    uv run python scripts/demo_pipeline.py --out scratch/demo-e2e --open
"""

from __future__ import annotations

import argparse
import filecmp
import importlib.util
import json
import os
import subprocess
import sys
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "lab" / "sample" / "gen_sample_logs.py"
STEP_TIMEOUT_SECONDS = 600

# Written by the commands (or by this script); removed first so every run starts clean.
MANAGED_FILES = (
    "events.jsonl",
    "alerts.jsonl",
    "alerts.enriched.jsonl",
    "alerts.enriched.again.jsonl",
    "rejected.jsonl",
    "report.html",
    "run-times.json",
)

# The commands read argus.toml from their working directory. Everything else uses the
# defaults; only the rejected-lines file stays inside the demo folder.
CONFIG = """\
[ingestion]
source_timezone = "UTC"
rejected_path = "rejected.jsonl"
"""


@dataclass
class StepResult:
    """One command of the pipeline."""

    name: str
    seconds: float
    exit_code: int
    summary: list[str]


def load_generator() -> ModuleType:
    """Import lab/sample/gen_sample_logs.py (lab/ is a folder of scripts, not a package)."""
    spec = importlib.util.spec_from_file_location("gen_sample_logs", GENERATOR)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load the sample log generator: {GENERATOR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_argus(workdir: Path, arguments: list[str]) -> StepResult:
    """Run one ``argus`` command in its own process, like a user would."""
    environment = {**os.environ, "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1", "COLUMNS": "100"}
    started = time.perf_counter()
    completed = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [sys.executable, "-m", "argus.cli.main", *arguments],
        cwd=workdir,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=STEP_TIMEOUT_SECONDS,
    )
    seconds = time.perf_counter() - started
    lines = completed.stdout.splitlines()
    if completed.returncode != 0:
        lines += completed.stderr.splitlines()
    return StepResult(
        name=arguments[0],
        seconds=seconds,
        exit_code=completed.returncode,
        summary=lines,
    )


def show(step: StepResult, command: str) -> None:
    """Print the command, what it said, its exit code and its time."""
    print(f"\n$ {command}")
    for line in step.summary:
        print(f"  {line}")
    print(f"  [exit code {step.exit_code}, {step.seconds:.2f} s]")


def prepare(out: Path) -> None:
    """Create the output folder, a clean state and the configuration file."""
    out.mkdir(parents=True, exist_ok=True)
    for name in MANAGED_FILES:
        (out / name).unlink(missing_ok=True)
    (out / "argus.toml").write_text(CONFIG, encoding="utf-8", newline="\n")


def run_demo(out: Path, rules: Path, seed: int) -> tuple[list[StepResult], bool]:
    """Run the four steps. Returns the steps and whether the repeated analyze matched."""
    prepare(out)
    steps: list[StepResult] = []

    generator = load_generator()
    sample = generator.generate(out / "logs", seed)
    print("0. Sample logs (synthetic, seeded, documentation IP ranges only)")
    print(f"  {sample.auth_path.relative_to(out).as_posix()}: {sample.auth_lines} sshd login lines")
    print(f"  {sample.web_path.relative_to(out).as_posix()}: {sample.web_lines} Apache lines")
    print(f"  malformed lines added on purpose: {sample.bad_lines}")

    commands = [
        (
            "argus detect logs --rules <rules> --events-output events.jsonl "
            "--alerts-output alerts.jsonl",
            [
                "detect",
                "logs",
                "--rules",
                str(rules),
                "--events-output",
                "events.jsonl",
                "--alerts-output",
                "alerts.jsonl",
            ],
        ),
        (
            "argus analyze --events events.jsonl --alerts alerts.jsonl -o alerts.enriched.jsonl",
            [
                "analyze",
                "--events",
                "events.jsonl",
                "--alerts",
                "alerts.jsonl",
                "-o",
                "alerts.enriched.jsonl",
            ],
        ),
        (
            "argus report --events events.jsonl --alerts alerts.enriched.jsonl -o report.html",
            [
                "report",
                "--events",
                "events.jsonl",
                "--alerts",
                "alerts.enriched.jsonl",
                "-o",
                "report.html",
            ],
        ),
    ]
    for number, (label, arguments) in enumerate(commands, start=1):
        print(f"\n{number}. {arguments[0]}", end="")
        step = run_argus(out, arguments)
        show(step, label)
        steps.append(step)
        if step.exit_code != 0:
            return steps, False

    # FR-CLI-07: a later session, only the files from step 1, the same result.
    print("\n4. analyze again, in a new process, from the files only", end="")
    again = run_argus(
        out,
        [
            "analyze",
            "--events",
            "events.jsonl",
            "--alerts",
            "alerts.jsonl",
            "-o",
            "alerts.enriched.again.jsonl",
        ],
    )
    show(
        again,
        "argus analyze --events events.jsonl --alerts alerts.jsonl -o alerts.enriched.again.jsonl",
    )
    if again.exit_code != 0:
        steps.append(again)
        return steps, False
    same = filecmp.cmp(
        out / "alerts.enriched.jsonl", out / "alerts.enriched.again.jsonl", shallow=False
    )
    again.name = "analyze (repeat)"
    steps.append(again)
    return steps, same


def save_times(out: Path, steps: list[StepResult]) -> float:
    """Write run-times.json (without the output lines) and return the total in seconds."""
    total = sum(step.seconds for step in steps[:3])  # the pipeline itself: detect, analyze, report
    document = {
        "pipeline_seconds": round(total, 2),
        "steps": [
            {"name": step.name, "seconds": round(step.seconds, 2), "exit_code": step.exit_code}
            for step in steps
        ],
    }
    (out / "run-times.json").write_text(
        json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description="Run detect, analyze and report on sample logs.")
    parser.add_argument("--out", type=Path, default=Path("scratch/demo-e2e"))
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--seed", type=int, default=42)  # same seed = same sample logs
    parser.add_argument("--open", action="store_true", help="open the report in a browser")
    args = parser.parse_args()

    out = args.out.resolve()
    rules = args.rules.resolve()
    if not rules.is_dir():
        print(f"Error: rules directory does not exist: {rules}", file=sys.stderr)
        return 1

    steps, same = run_demo(out, rules, args.seed)
    if any(step.exit_code != 0 for step in steps):
        print("\nDemo failed: see the output of the failing step above.", file=sys.stderr)
        return 1

    total = save_times(out, steps)
    print("\nRun times (NFR-PERF-02)")
    for step in steps:
        print(f"  {step.name:<18} {step.seconds:6.2f} s")
    print(f"  {'pipeline total':<18} {total:6.2f} s  (detect + analyze + report)")
    print(f"\nSame result from the files alone (FR-CLI-07): {'yes' if same else 'NO'}")

    report = args.out / "report.html"
    print(f"Report: {report}")
    if args.open:
        webbrowser.open((out / "report.html").as_uri())
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
