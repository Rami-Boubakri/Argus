"""Command-line interface for ARGUS."""

from pathlib import Path
from typing import Annotated

import typer

from argus.analytics.pipeline import run_analysis
from argus.cli.common import (
    load_cli_config,
    require_directory,
    runtime_error,
)
from argus.detection.rule_engine import evaluate_rules
from argus.detection.rule_loader import load_rules
from argus.export.jsonl import write_alerts, write_events
from argus.ingestion.router import parse_directory

app = typer.Typer(
    name="argus",
    help="ARGUS - Lightweight SIEM and intrusion detection system.",
    no_args_is_help=True,
    add_completion=False,
)


def validate_paths(
    log_directory: Path,
    rules: Path,
    events_output: Path,
    alerts_output: Path,
    rejected_path: Path,
) -> None:
    """Validate input directories and protect input files from overwriting."""
    require_directory(log_directory, "Log")
    require_directory(rules, "Rules")

    output_paths = (
        events_output.resolve(),
        alerts_output.resolve(),
        rejected_path.resolve(),
    )

    if len(set(output_paths)) != len(output_paths):
        raise typer.BadParameter("Events, alerts and rejected output paths must be different.")

    for output in output_paths:
        if output.exists() and not output.is_file():
            raise typer.BadParameter(f"Output path is not a file: {output}")

        if output.is_relative_to(log_directory.resolve()) or output.is_relative_to(rules.resolve()):
            raise typer.BadParameter(f"Output must not be inside an input directory: {output}")

        if output == Path("argus.toml").resolve():
            raise typer.BadParameter("Output must not overwrite the configuration file.")


def validate_analyze_paths(
    events: Path,
    alerts: Path,
    output: Path,
    baseline: Path | None,
) -> None:
    """Require existing input files and protect them and the configuration from overwriting."""
    inputs = [("Events", events), ("Alerts", alerts)]
    if baseline is not None:
        inputs.append(("Baseline", baseline))

    for label, path in inputs:
        if not path.is_file():
            runtime_error(f"{label} file does not exist: {path}")

    target = output.resolve()

    if target.exists() and not target.is_file():
        raise typer.BadParameter(f"Output path is not a file: {output}")

    if any(target == path.resolve() for _, path in inputs):
        raise typer.BadParameter(f"Output must not overwrite an input file: {output}")

    if target == Path("argus.toml").resolve():
        raise typer.BadParameter("Output must not overwrite the configuration file.")


@app.command()
def detect(
    log_directory: Annotated[
        Path,
        typer.Argument(help="Directory containing raw log files."),
    ],
    rules: Annotated[
        Path,
        typer.Option(
            "--rules",
            help="Directory containing YAML detection rules.",
        ),
    ] = Path("rules"),
    events_output: Annotated[
        Path,
        typer.Option(
            "--events-output",
            help="Output path for normalized events.",
        ),
    ] = Path("data/events.jsonl"),
    alerts_output: Annotated[
        Path,
        typer.Option(
            "--alerts-output",
            help="Output path for rule alerts.",
        ),
    ] = Path("data/alerts.jsonl"),
) -> None:
    """Parse raw logs, evaluate detection rules and export JSONL results."""
    config = load_cli_config()
    rejected_path = Path(config.ingestion.rejected_path)

    try:
        validate_paths(
            log_directory,
            rules,
            events_output,
            alerts_output,
            rejected_path,
        )

        loaded_rules = load_rules(rules)

        events = parse_directory(
            log_directory,
            source_timezone=config.ingestion.source_timezone,
            rejected_path=rejected_path,
        )

        alerts = evaluate_rules(events, loaded_rules)

        event_count = write_events(events_output, events)
        alert_count = write_alerts(alerts_output, alerts)

    except (OSError, ValueError) as exc:
        runtime_error(f"Detection failed: {exc}")

    typer.echo("Detection completed.")
    typer.echo(f"Rules loaded: {len(loaded_rules)}")
    typer.echo(f"Events exported: {event_count}")
    typer.echo(f"Alerts exported: {alert_count}")
    typer.echo(f"Events output: {events_output}")
    typer.echo(f"Alerts output: {alerts_output}")


@app.command()
def train() -> None:
    """Train anomaly detection models."""
    typer.echo("The train command is not implemented yet.", err=True)
    raise typer.Exit(code=1)


@app.command()
def analyze(
    events: Annotated[
        Path,
        typer.Option(
            "--events",
            help="Normalized events written by argus detect.",
        ),
    ] = Path("data/events.jsonl"),
    alerts: Annotated[
        Path,
        typer.Option(
            "--alerts",
            help="Rule alerts written by argus detect.",
        ),
    ] = Path("data/alerts.jsonl"),
    output: Annotated[
        Path,
        typer.Option(
            "-o",
            "--output",
            help="Output path for the merged, deduplicated and enriched alerts.",
        ),
    ] = Path("data/alerts.enriched.jsonl"),
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help=(
                "Normal-only baseline events used to train the anomaly models. "
                "Without it, the models are trained on the analysed events."
            ),
        ),
    ] = None,
) -> None:
    """Analyze normalized events and enrich detection alerts."""
    config = load_cli_config()

    try:
        validate_analyze_paths(events, alerts, output, baseline)

        result = run_analysis(
            events,
            alerts,
            output,
            config,
            baseline_path=baseline,
        )

    except (OSError, ValueError) as exc:
        runtime_error(f"Analysis failed: {exc}")

    by_rule = ", ".join(f"{rule}: {count}" for rule, count in result.alerts_by_rule().items())
    merged = sum(item.duplicate_count for item in result.results)
    baseline_name = str(baseline) if baseline is not None else "none (trained on the events)"

    typer.echo("Analysis completed.")
    typer.echo(f"Events loaded: {result.events}")
    typer.echo(f"Baseline: {baseline_name}")
    typer.echo(f"Rule alerts loaded: {result.rule_alerts}")
    typer.echo(f"Anomaly alerts: {result.anomaly_alerts} ({by_rule})")
    typer.echo(f"Duplicates merged: {merged}")
    typer.echo(f"Alerts exported: {len(result.results)}")
    typer.echo(f"Alerts output: {output}")


@app.command()
def report() -> None:
    """Generate security reports from detection results."""
    typer.echo("The report command is not implemented yet.", err=True)
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
