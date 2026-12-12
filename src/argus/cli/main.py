"""Command-line interface for ARGUS."""

import importlib
import threading
import webbrowser
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from argus.analytics.labeling import load_labels
from argus.analytics.pipeline import run_analysis
from argus.analytics.training import resolve_model_dir, train_from_events
from argus.cli.common import (
    load_cli_config,
    require_directory,
    runtime_error,
)
from argus.detection.rule_engine import evaluate_rules
from argus.detection.rule_loader import load_rules
from argus.export.jsonl import read_events, write_alerts, write_events
from argus.export.ocsf import (
    OCSF_VERSION,
    validate_ocsf_file,
    write_ocsf_alerts,
    write_ocsf_events,
)
from argus.ingestion.router import parse_directory
from argus.reporting.html_report import read_report_alerts, write_report
from argus.reporting.serve import (
    LOCAL_HOST,
    REPORT_PORT,
    make_report_server,
    report_url,
    serve_until_interrupted,
)

DASHBOARD_PORT = 8050
DASHBOARD_INSTALL_HINT = (
    "The dashboard needs Flask. Install Argus with the dashboard extra: "
    'uv tool install --editable ".[dashboard]" (or pip install ".[dashboard]").'
)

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


def validate_report_paths(events: Path, alerts: Path, output: Path) -> None:
    """Require existing input files and protect them and the configuration from overwriting."""
    inputs = [("Events", events), ("Alerts", alerts)]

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


class ExportFormat(StrEnum):
    """Export formats of ``argus export``."""

    OCSF = "ocsf"


def export_outputs(output: Path) -> tuple[Path, Path]:
    """The two files ``argus export`` writes into the output directory: alerts, then events."""
    return output / "alerts.ocsf.jsonl", output / "events.ocsf.jsonl"


def validate_export_paths(events: Path, alerts: Path, output: Path) -> None:
    """Require existing input files and an output directory that cannot overwrite them."""
    inputs = [("Events", events), ("Alerts", alerts)]

    for label, path in inputs:
        if not path.is_file():
            runtime_error(f"{label} file does not exist: {path}")

    if output.exists() and not output.is_dir():
        raise typer.BadParameter(f"Output path is not a directory: {output}")

    targets = [target.resolve() for target in export_outputs(output)]

    for target in targets:
        if target.exists() and not target.is_file():
            raise typer.BadParameter(f"Output path is not a file: {target}")

    if any(path.resolve() in targets for _, path in inputs):
        raise typer.BadParameter(f"Output must not overwrite an input file: {output}")


def validate_train_paths(events: Path, labels: Path, model_dir: Path) -> None:
    """Require existing input files and a usable model directory."""
    for label, path in (("Events", events), ("Labels", labels)):
        if not path.is_file():
            runtime_error(f"{label} file does not exist: {path}")

    if model_dir.exists() and not model_dir.is_dir():
        raise typer.BadParameter(f"Model directory is not a directory: {model_dir}")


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
def train(
    events: Annotated[
        Path,
        typer.Option(
            "--events",
            help="Normalized events written by argus detect (lab capture with attacks).",
        ),
    ] = Path("data/events.jsonl"),
    labels: Annotated[
        Path,
        typer.Option(
            "--labels",
            help="Ground-truth labels.csv: source_ip, start_utc, end_utc of every attack.",
        ),
    ] = Path("lab/ground_truth/labels.csv"),
    model_dir: Annotated[
        Path | None,
        typer.Option(
            "--model-dir",
            help=(
                "Directory for the rf_auth and rf_web models. "
                "Default: model_dir of [analytics.random_forest]."
            ),
        ),
    ] = None,
) -> None:
    """Train the supervised Random Forest per log source and store it with its SHA-256."""
    config = load_cli_config()
    target = resolve_model_dir(config, model_dir)

    try:
        validate_train_paths(events, labels, target)

        loaded_events = read_events(events, strict=False)
        loaded_labels = load_labels(labels)
        report = train_from_events(loaded_events, loaded_labels, config, target)

    except (OSError, ValueError) as exc:
        runtime_error(f"Training failed: {exc}")

    typer.echo("Training completed.")
    typer.echo(f"Events loaded: {len(loaded_events)}")
    typer.echo(f"Labels loaded: {len(loaded_labels)}")
    typer.echo(f"Window: {report.window}")
    for item in report.sources:
        typer.echo(
            f"{item.source}: {item.windows} windows, {item.train_windows} train "
            f"({item.train_balance.attack} attack), {item.test_windows} test "
            f"({item.test_balance.attack} attack)"
        )
        if item.saved is None:
            typer.echo(f"{item.source}: skipped, no model written (too few windows or one class)")
        else:
            typer.echo(f"{item.source}: model {item.saved.paths.model}")
            typer.echo(f"{item.source}: metadata {item.saved.paths.metadata}")
            typer.echo(f"{item.source}: sha256 {item.saved.sha256}")
    typer.echo(f"Models written: {report.models_written}")
    typer.echo(f"Model directory: {report.model_dir}")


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
def report(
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
            help="Enriched alerts written by argus analyze.",
        ),
    ] = Path("data/alerts.enriched.jsonl"),
    output: Annotated[
        Path,
        typer.Option(
            "-o",
            "--output",
            help="Output path for the self-contained HTML report.",
        ),
    ] = Path("reports/report.html"),
    open_report: Annotated[
        bool,
        typer.Option(
            "--open",
            help=(
                "Serve the report on http://127.0.0.1 and open it in the default browser "
                "until Ctrl+C."
            ),
        ),
    ] = False,
    port: Annotated[
        int,
        typer.Option(
            "--port",
            min=0,
            max=65535,
            help="Port used by --open (0 picks a free port).",
        ),
    ] = REPORT_PORT,
) -> None:
    """Render the events and the enriched alerts into a self-contained HTML report."""
    load_cli_config()

    try:
        validate_report_paths(events, alerts, output)

        data = write_report(events, alerts, output)

    except (OSError, ValueError) as exc:
        runtime_error(f"Report generation failed: {exc}")

    by_severity = ", ".join(f"{item.label}: {item.alerts}" for item in data.by_severity)
    by_type = ", ".join(f"{item.label}: {item.alerts}" for item in data.by_type)

    typer.echo("Report completed.")
    typer.echo(f"Events analysed: {data.event_count}")
    typer.echo(f"Alerts reported: {data.alert_count}")
    typer.echo(f"Occurrences: {data.occurrence_count}")
    typer.echo(f"By severity: {by_severity}")
    typer.echo(f"By detection type: {by_type}")
    typer.echo(f"Report output: {output}")

    if not open_report:
        return

    try:
        server = make_report_server(output, port)
    except OSError as exc:
        runtime_error(f"Cannot serve the report on port {port}: {exc}")

    url = report_url(server, output)
    typer.echo(f"Report served at {url} (Ctrl+C to stop)")
    webbrowser.open(url)
    serve_until_interrupted(server)


@app.command()
def export(
    export_format: Annotated[
        ExportFormat,
        typer.Option(
            "--format",
            help="Export format. Only ocsf is available (OCSF 1.10.0).",
        ),
    ] = ExportFormat.OCSF,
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
            help="Enriched alerts written by argus analyze.",
        ),
    ] = Path("data/alerts.enriched.jsonl"),
    output: Annotated[
        Path,
        typer.Option(
            "-o",
            "--output",
            help="Output directory for alerts.ocsf.jsonl and events.ocsf.jsonl.",
        ),
    ] = Path("exports/ocsf"),
) -> None:
    """Export the events and the enriched alerts as OCSF records (JSON Lines)."""
    alerts_output, events_output = export_outputs(output)

    try:
        validate_export_paths(events, alerts, output)

        loaded_events = read_events(events, strict=False)
        loaded_alerts = read_report_alerts(alerts, {event.id: event for event in loaded_events})
        alert_count = write_ocsf_alerts(
            alerts_output,
            (item.alert for item in loaded_alerts),
            duplicate_counts={item.alert.id: item.duplicate_count for item in loaded_alerts},
        )
        event_count = write_ocsf_events(events_output, loaded_events)
        problems = validate_ocsf_file(alerts_output) + validate_ocsf_file(events_output)

    except (OSError, ValueError) as exc:
        runtime_error(f"Export failed: {exc}")

    if problems:
        runtime_error(
            f"Export wrote invalid OCSF records ({len(problems)} problems): {problems[0]}"
        )

    typer.echo("Export completed.")
    typer.echo(f"Format: {export_format.value} (OCSF {OCSF_VERSION})")
    typer.echo(f"Events exported: {event_count}")
    typer.echo(f"Alerts exported: {alert_count}")
    typer.echo(f"Events output: {events_output}")
    typer.echo(f"Alerts output: {alerts_output}")


@app.command()
def dashboard(
    alerts: Annotated[
        Path,
        typer.Option(
            "--alerts",
            help="Enriched alerts written by argus analyze.",
        ),
    ] = Path("data/alerts.enriched.jsonl"),
    events: Annotated[
        Path | None,
        typer.Option(
            "--events",
            help="Normalized events written by argus detect. Default: next to the alerts file.",
        ),
    ] = None,
    host: Annotated[
        str,
        typer.Option(
            "--host",
            help="Address to listen on. The dashboard has no login: keep 127.0.0.1.",
        ),
    ] = LOCAL_HOST,
    port: Annotated[
        int,
        typer.Option(
            "--port",
            min=1,
            max=65535,
            help="Port to listen on.",
        ),
    ] = DASHBOARD_PORT,
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open/--no-open",
            help="Open the dashboard in the default browser.",
        ),
    ] = True,
) -> None:
    """Explore the enriched alerts in the local web dashboard until Ctrl+C."""
    if not alerts.is_file():
        runtime_error(f"Alerts file does not exist: {alerts}")

    try:
        web = importlib.import_module("argus.reporting.dashboard")
    except ImportError:
        runtime_error(DASHBOARD_INSTALL_HINT)

    argv = ["--alerts", str(alerts), "--host", host, "--port", str(port)]
    if events is not None:
        argv += ["--events", str(events)]

    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=(f"http://{host}:{port}/",)).start()

    raise typer.Exit(web.main(argv))


if __name__ == "__main__":
    app()
