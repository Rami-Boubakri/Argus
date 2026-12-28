<div align="center">

# Argus

**Lightweight log-based SIEM and intrusion detection engine, written in Python.**

Rule-based detection mapped to MITRE ATT&CK · Statistical and machine-learning anomaly detection · ECS-normalized events · Structured PDF incident reports · Local alerts dashboard · OCSF export

[CI](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml)
Python
Schema
MITRE ATT&#38;CK
Coverage
Security&#58; Bandit
[License&#58; MIT](LICENSE)

</div>

---

> **Project status:** feature-complete academic engineering project (TEK-UP, 2026).
> The full pipeline (`detect` → `train` → `analyze` → `report` / `export`) is implemented,
> runs end to end and has been evaluated against controlled Hydra and Nikto lab captures.

## Table of contents

- [Overview](#overview)
- [Key capabilities](#key-capabilities)
- [Architecture](#architecture)
- [Getting started](#getting-started)
- [Quick demo](#quick-demo)
- [CLI reference](#cli-reference)
- [Detection content](#detection-content)
- [Anomaly detection](#anomaly-detection)
- [Enrichment and deduplication](#enrichment-and-deduplication)
- [Incident reporting](#incident-reporting)
- [Configuration](#configuration)
- [Data contracts](#data-contracts)
- [Validation](#validation)
- [Limitations](#limitations)
- [Security and responsible use](#security-and-responsible-use)
- [Roadmap](#roadmap)
- [Development](#development)
- [Project structure](#project-structure)
- [Authors](#authors)
- [License](#license)
- [References](#references)

## Overview

Argus ingests Linux authentication, Apache access and syslog records, normalizes them
to the [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html),
and analyses them in two complementary layers:

1. **Signature layer:** declarative YAML detection rules, each mapped to a MITRE ATT&CK
   technique and assigned a 0–100 risk score.
2. **Behavioural layer:** per-source feature windows scored by a Z-score model, an
   Isolation Forest and a supervised Random Forest.

Alerts from both layers are deduplicated, enriched with GeoIP context and presented in a
structured PDF incident report that an analyst can open offline, in a local web
dashboard, or as OCSF records for another security tool.

Argus is designed for small environments, security labs and teaching: it installs as a
single `argus` command, needs no server or database, and every stage can be inspected,
replayed and tested in isolation.

## Key capabilities

| Area | Capability |
|---|---|
| **Ingestion** | SSH authentication, Apache access (combined format) and syslog parsers; timestamps normalized to UTC; malformed records journalled without stopping the run |
| **Normalization** | Centralized ECS-based Event and Alert schema shared by every stage |
| **Rule detection** | YAML rule engine with sliding windows, thresholds, distinct counting, sequences and substring indicators; 8 rules covering credential access and reconnaissance |
| **Anomaly detection** | Per-IP 5-minute feature windows; Z-score, Isolation Forest and a supervised Random Forest trained on labelled captures |
| **Enrichment** | Alert deduplication with preserved evidence; GeoIP country and ASN |
| **Reporting** | Structured multi-page PDF incident report (`fpdf2` with bundled DejaVu Unicode fonts), opened with `argus report --open`; read-only alerts dashboard with filtering, sorting and per-alert evidence |
| **Interoperability** | OCSF 1.10.0 export of events and alerts (JSON Lines), validated before it is written |
| **Engineering** | File-based contracts between commands, deterministic outputs, standardized exit codes, 2,099 automated tests, ~99% line coverage; CI gates for linting, strict typing, Bandit, pip-audit and detection quality regression on every pull request |

## Architecture

The detailed architecture documentation is available in the following resources:

- [Architecture design and diagram explanations](docs/architecture.md)
- [C4 Level 1 - System Context](docs/diagrams/01_architecture_c4_level1_system_context.png)
- [C4 Level 2 - Containers](docs/diagrams/02_architecture_c4_level2_containers.png)
- [C4 Level 3 - Detection Components](docs/diagrams/03_architecture_c4_level3_detect_components.png)
- [C4 Level 3 - Analytics Components](docs/diagrams/04_architecture_c4_level3_analyze_components.png)
- [Sequence - Detect](docs/diagrams/05_sequence_argus_detect.png)
- [Sequence - Train and Analyze](docs/diagrams/06_sequence_argus_analyze.png)
- [Sequence - Report and Evaluation](docs/diagrams/07_sequence_argus_report_and_evaluation.png)
- [UML Use Case Diagram](docs/diagrams/08_use_case_argus.png)
- [Software Requirements Specification](docs/specifications/Argus_Specifications.pdf)

The issued diagrams describe the complete target architecture, including
the supervised Random Forest model. Their implementation status markers
represent the historical baseline `9b22c88`.

```mermaid
flowchart LR
    subgraph Ingestion
        A[Raw logs<br/>auth · apache · syslog] --> B[Parsers<br/>ECS normalization]
    end
    subgraph Detection
        B --> C[YAML rule engine<br/>MITRE ATT&CK]
    end
    B --> D[(events.jsonl)]
    C --> E[(alerts.jsonl)]
    subgraph Analytics
        D --> F[Feature windows]
        F --> G[Z-score · Isolation Forest · Random Forest]
        E --> H[Deduplication · GeoIP]
        G --> H
    end
    H --> I[(alerts.enriched.jsonl)]
    subgraph Reporting
        I --> J[PDF report]
        D --> J
        I --> L[Alerts dashboard]
        I --> M[OCSF export]
        D --> M
    end
    J --> K[report.pdf]
```

**Design principles**

- **Explicit file contracts.** Commands run as independent processes and exchange data
  only through the JSONL files named in their options. Any stage can be re-run later from
  saved files and produces byte-identical output.
- **One schema.** Every stage reads and writes the same ECS-based Event and Alert models,
  so evidence references survive the whole pipeline.
- **Fail soft on data, fail loud on configuration.** Malformed log lines are rejected and
  journalled; invalid arguments or configuration stop the command with a clear error and a
  documented exit code.
- **Reproducibility.** Seeded sample data, deterministic models and LF-normalized outputs
  give the same results on Windows and Linux.

## Getting started

For installation, configuration, CLI usage and alert interpretation, see the [ARGUS User Manual](docs/user-manual.md).

### Requirements

- Python 3.11
- [uv](https://docs.astral.sh/uv/) (recommended) or pip
- Windows (Git Bash or PowerShell) or Linux

### Install the `argus` command

Argus installs as a command-line tool named `argus`. The `dashboard` extra adds Flask for
the alerts dashboard; every other command works without it.

With uv:

```bash
git clone https://github.com/Rami-Boubakri/Argus.git
cd Argus
uv tool install --editable ".[dashboard]"
uv tool update-shell
```

Open a new terminal after `uv tool update-shell`, then verify the installation:

```bash
argus --help
```

With pip, inside a virtual environment:

```bash
pip install ".[dashboard]"
argus --help
```

### Project environment (development)

To run the tests and quality gates, use the locked project environment instead. In this
environment the command is run as `uv run argus`:

```bash
uv sync --locked --all-groups
uv run argus --help
```

## Quick demo

### Synthetic sample logs

Run the complete pipeline on seeded, synthetic sample logs with one command:

```bash
uv run python scripts/demo_pipeline.py --open
```

The script generates sample logs (an SSH brute force, a Nikto-like web scan, normal
traffic and deliberately malformed lines), runs `argus detect`, `argus analyze` and
`argus report` as separate processes, records the run time of each step, and re-runs the
analysis from the saved files to confirm the output is identical.

Reference run (Windows laptop, Python 3.11):

| Stage | Result |
|---|---|
| Input | 2,200 valid log lines, 4 malformed lines (rejected and journalled) |
| `detect` | 8 rules loaded, 2,200 events, 671 rule alerts |
| `analyze` | 8 anomaly alerts, 661 duplicates merged, 18 final alerts |
| `report` | 18 alerts, 679 occurrences, critical 3 · high 5 · medium 10 |
| Re-run from files | Identical output |
| Total pipeline time | ~9 s |

All output is written to `scratch/demo-e2e/`, which is git-ignored. On Windows, if the
console cannot display the output characters, prefix the command with
`PYTHONIOENCODING=utf-8`.

Full walkthrough, expected output and what to look for: [docs/demo.md](docs/demo.md).

### Final demonstration on the lab captures

The final demonstration runs the whole pipeline (detect, train, analyze, report, OCSF
export and evaluation) on the controlled baseline, Hydra and Nikto captures, and falls
back to synthetic data when the captures are not available:

```bash
bash scripts/final_demo.sh
```

Everything is written to `data/final-demo/`, which is git-ignored; no tracked file is
changed. Open the results with:

```bash
argus report --events data/final-demo/events.jsonl --alerts data/final-demo/alerts.enriched.jsonl -o data/final-demo/report.pdf --open
argus dashboard --alerts data/final-demo/alerts.enriched.jsonl
```

Guide, expected results and presentation checklist: [docs/final_demo.md](docs/final_demo.md).

## CLI reference

```text
argus detect   "log_directory"   Parse raw logs, apply detection rules
argus train                      Train the supervised Random Forest per log source
argus analyze                    Run anomaly detection, deduplication and enrichment
argus report                     Generate the PDF incident report (optionally open it)
argus export                     Export events and alerts as OCSF records
argus dashboard                  Explore the enriched alerts in a local web dashboard
```

Run `argus "command" --help` for the complete list of options. Commands are run from the
repository root, where `argus.toml` and the `rules` folder are. A complete run:

```bash
argus detect path/to/logs --events-output data/events.jsonl --alerts-output data/alerts.jsonl
argus analyze --events data/events.jsonl --alerts data/alerts.jsonl -o data/alerts.enriched.jsonl
argus report --events data/events.jsonl --alerts data/alerts.enriched.jsonl -o reports/report.pdf --open
argus dashboard --alerts data/alerts.enriched.jsonl
```

### `argus detect`

Loads the configuration and rules, parses every supported file in the input directory,
evaluates the events against the rules, and exports events and rule alerts.

```bash
argus detect logs/ --rules rules --events-output data/events.jsonl --alerts-output data/alerts.jsonl
```

| Argument or option | Description | Default |
|---|---|---|
| `log_directory` | Directory containing raw log files | required |
| `--rules` | Directory containing YAML detection rules | `rules/` |
| `--events-output` | Normalized events (JSONL) | `data/events.jsonl` |
| `--alerts-output` | Rule alerts (JSONL) | `data/alerts.jsonl` |

The ingestion router selects a parser by filename: Apache files must begin with
`access`, `apache` or `web`. Unsupported files are skipped with a warning. Output paths
must be distinct and may not overwrite the configuration file or sit inside the input
directory.

### `argus train`

Trains one supervised Random Forest per log source (`rf_auth`, `rf_web`) on labelled
events and stores each model with its metadata and SHA-256 digest. `argus analyze` loads
and verifies these models; without a trained model, it skips the Random Forest and
reports it.

```bash
argus train --events data/events.jsonl --labels lab/ground_truth/labels.csv
```

| Option | Description | Default |
|---|---|---|
| `--events` | Normalized events of a capture that contains attacks | `data/events.jsonl` |
| `--labels` | Ground truth: `source_ip`, `start_utc`, `end_utc` of every attack | `lab/ground_truth/labels.csv` |
| `--model-dir` | Directory for the models | `model_dir` of `[analytics.random_forest]` |

### `argus analyze`

Builds per-IP feature windows from the events, runs the anomaly models, merges the
anomaly alerts with the rule alerts, deduplicates them and adds GeoIP context.

```bash
argus analyze --events data/events.jsonl --alerts data/alerts.jsonl -o data/alerts.enriched.jsonl
```

| Option | Description | Default |
|---|---|---|
| `--events` | Normalized events from `argus detect` | `data/events.jsonl` |
| `--alerts` | Rule alerts from `argus detect` | `data/alerts.jsonl` |
| `-o`, `--output` | Enriched alerts (JSONL) | `data/alerts.enriched.jsonl` |
| `--baseline` | Optional events file of normal activity used to fit the unsupervised models | none |

### `argus report`

Generates the structured multi-page PDF incident report. With `--open`, it opens the
generated PDF directly in the system's default PDF viewer.

```bash
argus report --events data/events.jsonl --alerts data/alerts.enriched.jsonl -o reports/report.pdf --open
```

| Option | Description | Default |
|---|---|---|
| `--events` | Normalized events (JSONL) | `data/events.jsonl` |
| `--alerts` | Enriched alerts from `argus analyze` | `data/alerts.enriched.jsonl` |
| `-o`, `--output` | PDF incident report | `reports/report.pdf` |
| `--open` | Open the generated PDF in the default viewer | off |

### `argus export`

Exports the events and the enriched alerts as OCSF 1.10.0 records and validates every
record before the command succeeds.

```bash
argus export --format ocsf --events data/events.jsonl --alerts data/alerts.enriched.jsonl -o exports/ocsf
```

| Option | Description | Default |
|---|---|---|
| `--format` | Export format (only `ocsf`) | `ocsf` |
| `--events` | Normalized events (JSONL) | `data/events.jsonl` |
| `--alerts` | Enriched alerts from `argus analyze` | `data/alerts.enriched.jsonl` |
| `-o`, `--output` | Directory for `alerts.ocsf.jsonl` and `events.ocsf.jsonl` | `exports/ocsf` |

### `argus dashboard`

Starts the read-only alerts dashboard and opens it in the default browser. It runs until
Ctrl+C and requires the `dashboard` extra (Flask).

```bash
argus dashboard --alerts data/alerts.enriched.jsonl
```

| Option | Description | Default |
|---|---|---|
| `--alerts` | Enriched alerts from `argus analyze` | `data/alerts.enriched.jsonl` |
| `--events` | Normalized events, for the evidence pages | next to the alerts file |
| `--host` | Address to listen on; the dashboard has no login, so keep the loopback address | `127.0.0.1` |
| `--port` | Port to listen on | `8050` |
| `--open` / `--no-open` | Open the dashboard in the browser | `--open` |

### Exit codes

All commands follow the same convention:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Runtime or configuration error (missing input, unreadable configuration, processing failure, busy port) |
| `2` | Invalid or missing command-line arguments |

## Detection content

Detection rules live in `rules/` as YAML files, grouped by ruleset.

### MITRE ATT&CK coverage

| Tactic | Technique | Rules |
|---|---|---|
| Credential Access (TA0006) | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | SL-AUTH-001, SL-AUTH-002, SL-AUTH-003 |
| Credential Access (TA0006) | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | SL-AUTH-004 |
| Reconnaissance (TA0043) | [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) | SL-WEB-002 |
| Reconnaissance (TA0043) | [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) | SL-WEB-001, SL-WEB-003, SL-WEB-004 |

### Authentication rules (`rules/auth/`, ruleset `argus-auth`)

| Rule ID | Detection logic | Score | Severity | Technique |
|---|---|---:|---|---|
| SL-AUTH-001 | 5 failed SSH logins from one IP within 60 s | 73 | High | T1110 |
| SL-AUTH-002 | Failed SSH login for an invalid username | 45 | Medium | T1110 |
| SL-AUTH-003 | 5 failed SSH logins followed by a success from one IP within 60 s | 85 | High | T1110 |
| SL-AUTH-004 | Failed SSH logins across 5 distinct usernames from one IP within 60 s | 75 | High | T1110.003 |

### Web rules (`rules/web/`, ruleset `argus-web`)

| Rule ID | File | Detection logic | Score | Severity | Technique |
|---|---|---|---:|---|---|
| SL-WEB-001 | `dir_scanning.yml` | ≥ 20 distinct URLs from one IP within 60 s | 65 | Medium | T1595.003 |
| SL-WEB-002 | `suspicious_requests.yml` | Known scanner user agent or injection pattern | 75 | High | T1595.002 |
| SL-WEB-003 | `repeated_404.yml` | ≥ 10 HTTP 404 responses for one IP within 60 s | 55 | Medium | T1595.003 |
| SL-WEB-004 | `sensitive_paths.yml` | Request for a sensitive resource, regardless of status | 70 | High | T1595.003 |

Web rules apply to events with dataset `apache.access` and action `http_request`.
Sensitive-path indicators are aligned with the sensitive-path feature of the analytics
module: `/.env`, `/.git`, `/admin`, `/wp-login`, `/wp-admin`, `/phpmyadmin`, `/xmlrpc`,
`/config`, `/backup`, `/server-status`, `/cgi-bin`, `/etc/passwd`, `/.htaccess`.

### Rule language

| Operator | Behaviour |
|---|---|
| exact match | Equality on normalized Event fields |
| `contains` | Case-sensitive substring match on a string field |
| `contains_any` | Case-insensitive match against a non-empty list of indicators |
| `match_any` | OR between alternative match blocks, in addition to the mandatory `match` block |
| `followed_by` | Sequence: a secondary event after the primary threshold, within the same window |
| `threshold.distinct_by` | Count distinct non-empty values of a field instead of events |

Semantics:

- Conditions inside one match block are combined with AND.
- `contains` and `contains_any` are mutually exclusive within a condition.
- `followed_by` and `distinct_by` cannot be combined in one rule.
- Time windows include their boundary; a sequence is consumed once it raises an alert.
- Rules produce standard Alert objects; no rule requires a schema change.

## Anomaly detection

Events are aggregated into per-source-IP feature windows of 5 minutes. Three models score
the windows; each produces alerts with its own identifier:

| Model | Alert ID | Type | Purpose |
|---|---|---|---|
| Z-score | `AN-ZSCORE` | Statistical | Flags windows that deviate strongly from the baseline mean |
| Isolation Forest | `AN-IFOREST` | Unsupervised ML | Flags windows that are easy to isolate from normal behaviour |
| Random Forest | `AN-RF` | Supervised ML | Classifies windows using a model trained on labelled captures (`argus train`) |

The unsupervised models need a minimum number of windows
(`analytics.zscore.min_baseline_windows` and `analytics.iforest.min_train_windows` in
`argus.toml`, 30 by default). When no separate baseline is supplied, they are fitted on
the analysed events themselves.

## Enrichment and deduplication

- **Deduplication** merges alerts for the same rule and source into one alert, keeps every
  contributing event reference and records the number of merged duplicates.
- **GeoIP** adds country and ASN information when local GeoIP databases are available;
  without them, analysis continues and reports that enrichment was skipped.

## Incident reporting

### PDF report

`argus report` produces a structured, multi-page A4 PDF incident report intended for analysts and reviewers:

- overview of analysed events and reported alerts;
- summary by severity and by detection type (rule or anomaly);
- alert table with rule, source, score, severity and occurrence count;
- one evidence card per alert with the contributing raw log lines, shown as escaped text.

The report is rendered offline in pure Python (`fpdf2` with bundled DejaVu fonts) with no
external resources or native OS library dependencies, so it can be archived, attached to a
ticket or opened on an offline workstation. `argus report --open` opens it in the default PDF viewer.

### Alerts dashboard

`argus dashboard` is an optional, read-only web console over `alerts.enriched.jsonl`:
severity and detection-type counts, alerts over time, top sources, MITRE ATT&CK coverage,
an alert table with filters, search and sortable columns, and one page per alert with its
evidence. A JSON API (`/api/alerts`) exposes the same data. The pages contain no scripts
and are served with a strict Content-Security-Policy; the server listens on `127.0.0.1`
by default and warns when another address is chosen, as it has no login.

### OCSF export

`argus export` converts events and alerts to the
[Open Cybersecurity Schema Framework](https://schema.ocsf.io/) 1.10.0, one record per
line, so the results can be loaded into another SIEM or data lake. Every written record is
validated; the command fails if any record is invalid.

## Configuration

Global settings are centralized in `argus.toml`, read from the working directory.
Detection thresholds stay in the YAML rules.

| Key | Purpose |
|---|---|
| `ingestion.source_timezone` | Timezone for log timestamps that carry none (e.g. `UTC`, `Africa/Tunis`) |
| `ingestion.rejected_path` | Journal of rejected log records (JSONL) |
| `analytics.zscore.min_baseline_windows`, `analytics.iforest.min_train_windows` | Minimum feature windows required by the anomaly models (default 30) |
| `analytics.random_forest.model_dir` | Directory of the trained Random Forest models |
| `analytics.random_forest.train_fraction` | Share of the labelled windows used for training; the rest is held out for testing |

A missing configuration file falls back to the defaults; an invalid or unreadable file is
reported as a configuration error (exit code 1).

## Data contracts

| File | Producer | Consumers | Content |
|---|---|---|---|
| `events.jsonl` | `detect` | `train`, `analyze`, `report`, `export`, `dashboard` | One ECS-normalized event per line |
| `alerts.jsonl` | `detect` | `analyze` | Rule alerts with contributing event IDs |
| `rejected.jsonl` | `detect` | analyst | Rejected lines with file, line number and reason |
| `rf_auth`, `rf_web` models and metadata | `train` | `analyze` | Random Forest per log source, with SHA-256 digest |
| `alerts.enriched.jsonl` | `analyze` | `report`, `export`, `dashboard` | Rule and anomaly alerts, deduplicated and enriched |
| `report.pdf` | `report` | analyst | Structured PDF incident report |
| `alerts.ocsf.jsonl`, `events.ocsf.jsonl` | `export` | other security tools | OCSF 1.10.0 records |

Output files are replaced on success. The two outputs of `detect` are written separately,
not as one atomic transaction.

## Validation

Argus is validated at five levels.

| Level | Scope | Location |
|---|---|---|
| Unit tests | Parsers, schema, rule engine and loader, models, deduplication, GeoIP, report, dashboard, OCSF export, CLI | `tests/unit/` |
| Integration tests | Rule pipeline, web pipeline, mixed inputs, each CLI command as a real process | `tests/integration/` |
| End-to-end test | Full `detect` → `analyze` → `report` chain on seeded sample logs, replay from files | `tests/integration/test_end_to_end_demo.py` |
| Controlled lab captures | Normal-only baseline, Hydra SSH brute force and Nikto web scan with ground truth | `lab/`, captures not committed |
| Detection quality evaluation | Precision, recall and F1 per detector on the lab captures | `lab/eval.py` |

Current suite: **2,099 tests**, **98.98% coverage** (CI gate: 70%).

### Synthetic web scenarios

Processed through `argus detect` and `argus analyze` with the full eight-rule ruleset
(fixtures in `tests/fixtures/web/`):

| Scenario | Events | Rule alerts | Duplicates merged | Final alerts |
|---|---:|---:|---:|---:|
| Directory scanning | 20 | 1 | 0 | 1 |
| Suspicious requests | 4 | 4 | 3 | 1 |
| Repeated 404 | 10 | 1 | 0 | 1 |
| Sensitive paths | 5 | 5 | 4 | 1 |
| Normal traffic | 10 | 0 | 0 | 0 |
| **Total** | **49** | **11** | **7** | **4** |

Normal traffic raised no alert, and every merged alert kept its contributing event
references.

### Controlled lab evaluation

Three captures were recorded in an isolated lab, with the attacker at `192.168.33.130`
and the attack periods recorded in `lab/ground_truth/labels.csv`:

| Capture | Content | Log lines |
|---|---|---|
| Baseline | Normal activity only | 369 auth, 956 access |
| Hydra | SSH brute force | 37 auth |
| Nikto | Web vulnerability scan | 4,360 access |

With the eight rules, `detect` raised 466 rule alerts on the combined captures and none
on the baseline alone. `analyze` added 10 anomaly alerts and merged 463 duplicates into
13 final alerts (critical 2, high 5, medium 6). Window-level results against the ground
truth:

| Detector | Precision | Recall | F1 |
|---|---:|---:|---:|
| YAML rules | 1.000 | 1.000 | 1.000 |
| Z-score | 0.750 | 1.000 | 0.857 |
| Isolation Forest | 1.000 | 0.667 | 0.800 |
| Random Forest | 1.000 | 0.667 | 0.800 |

The Random Forest is trained on synthetic attacks and part of the real baseline, and
evaluated on real data only. The lab contains few attack windows, so these figures show
that the detectors work on real traffic; they are not a general accuracy claim. The
complete method and results are described in the project report and in
[docs/final_demo.md](docs/final_demo.md).

### Running the tests

```bash
uv run pytest                                   # full suite with coverage
uv run pytest tests/unit/detection --no-cov     # detection rules and engine
uv run pytest tests/integration --no-cov        # pipelines and CLI processes
```

## Limitations

- Invalid-user detection requires a failed-authentication message carrying the
  invalid-user marker; standalone invalid-user messages are not yet normalized.
- Password spraying is inferred from distinct usernames, as SSH logs do not expose
  attempted passwords.
- Several rules may alert on the same activity; deduplication merges per rule and source,
  not across rules.
- Directory scanning counts distinct original URLs, including query variations.
- Scanner user agents can be changed or omitted by an attacker.
- URL indicators use substring matching, without URL decoding or path-boundary matching.
- Sensitive-path requests may be legitimate administration or authorized testing.
- Without a separate baseline, the unsupervised models may flag a few normal windows.
- The lab evaluation covers two attack tools and a small number of attack windows.
- Risk scores and thresholds are initial engineering defaults, not tuned values.
- The dashboard has no authentication and is meant for local use only.
- Alerts indicate suspicious behaviour, not proof of a successful compromise.

## Security and responsible use

- Argus is a defensive tool. Generate attack traffic only against systems you own or are
  explicitly authorized to test.
- All committed fixtures and sample logs are synthetic and use IP ranges reserved for
  documentation (RFC 5737) or private lab networks. Real captures and generated outputs
  are never committed.
- Every pull request is scanned with Bandit and pip-audit before it can be merged.
- Report and dashboard rendering escape all log content, so hostile input in log lines is
  displayed as text and never executed.
- `argus dashboard` listens on `127.0.0.1` by default (no external network exposure).
- To report a vulnerability in Argus, contact the maintainers privately through GitHub
  rather than opening a public issue.

## Roadmap

- [x] ECS normalization for SSH, Apache and syslog
- [x] YAML rule engine and authentication and web rulesets
- [x] Z-score, Isolation Forest and Random Forest models
- [x] Deduplication and GeoIP enrichment
- [x] PDF incident report and `argus report`
- [x] End-to-end demonstration and replay from files
- [x] CI static analysis, security scanning and dependency advisory gates
- [x] Controlled Hydra and Nikto lab captures with ground truth
- [x] Random Forest training and evaluation on labelled captures
- [x] Detection quality metrics (precision, recall, F1)
- [x] Interactive alerts dashboard
- [x] OCSF export
- [x] Installable `argus` command with `report --open` and `dashboard`
- [ ] Agreed performance target on the full lab dataset

## Development

Install the locked project and development dependencies:

```bash
uv sync --locked --all-groups
```

### Quality gates

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on every push and pull
request targeting `main`, on Ubuntu with Python 3.11, locked dependencies and a 10-minute
timeout. Every gate is blocking: a single failure fails the CI job.

| Gate | Command | Purpose |
|---|---|---|
| Dependency lock | `uv lock --check` | Lock file is consistent with `pyproject.toml` |
| Linting | `uv run --locked ruff check .` | Code quality rules, 100-character line length |
| Formatting | `uv run --locked ruff format --check .` | Consistent Python formatting |
| Type checking | `uv run --locked mypy --strict` | Strict static typing of the application source |
| Static security analysis | `uv run --locked bandit -r src/` | Common Python security weaknesses in `src/` |
| Dependency advisories | `uv run --locked pip-audit` | Known vulnerabilities in runtime and development dependencies |
| Tests and coverage | `uv run --locked pytest` | Unit and integration tests, minimum 70% global coverage |
| Detection quality gate | `bash scripts/final_demo.sh --synthetic && uv run --locked python -m argus.lab.quality_gate` | Regression check on synthetic detection precision, recall and F1 |

Run the same gates locally before opening a pull request:

```bash
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy --strict
uv run --locked bandit -r src/
uv run --locked pip-audit
uv run --locked pytest
```

Scope and limits: Bandit scans application code only; pip-audit needs network access and
skips the private Argus package, which is not published on PyPI. A clean scan reduces
risk but does not prove the absence of vulnerabilities.

### Security review baseline (ARG-51)

The first run of the security gates reported one Bandit finding and 30 dependency
advisories. Both were remediated, with no suppressions or advisory exclusions:

| Finding | Remediation |
|---|---|
| Bandit B101 (`assert_used`) in `parse_auth_line()` | Assertion replaced with explicit `None` validation; parsing behaviour and interfaces unchanged |
| 30 advisories in the transitive dependency `filelock` 4.2.10 | Upgraded to 4.3.3 |

After remediation: Bandit scanned 4,930 lines with zero findings, pip-audit reported no
known vulnerabilities, and strict Mypy passed on 31 source files.

Specification references: NFR-MNT-01, NFR-MNT-02, NFR-SEC-08, NFR-SEC-09, AT-16.

### Contribution workflow

**Branching:** GitHub Flow. Branch from `main` with a typed prefix (`feat/`, `fix/`,
`rule/`, `docs/`, `ci/`, `chore/`), write
[Conventional Commits](https://www.conventionalcommits.org/), and open a pull request that
passes every quality gate and has one approving review. Pull requests are merged with a
merge commit and the branch is deleted afterwards.

**Adding a detection rule:** create the YAML file in the matching `rules/` folder, map it
to a MITRE ATT&CK technique, add positive and negative tests and a synthetic fixture, and
document it in the rule tables above.

**CLI conventions:** commands reuse the shared helpers in `argus.cli.common`
(`load_cli_config()`, `runtime_error()`, `require_directory()`) instead of duplicating
configuration loading and error handling.

## Project structure

```text
src/argus/
  models/        ECS Event and Alert schema
  ingestion/     log parsers and router
  detection/     YAML rule loader and engine
  analytics/     features, Z-score, Isolation Forest, Random Forest, dedup, GeoIP
  export/        JSONL and OCSF exporters and loaders
  reporting/     PDF incident report, shared report data layer, alerts dashboard
  lab/           capture, Nikto, evaluation and CI quality gate helpers
  cli/           argus command line
rules/
  auth/          authentication rules
  web/           web rules
lab/             attack lab scripts, evaluation and ground truth
  sample/        seeded sample log generator
scripts/         end-to-end and final demonstrations
docs/            project documentation
tests/
  fixtures/      synthetic log fixtures
  unit/          unit tests
  integration/   integration and end-to-end tests
```

## Authors

| | Responsibilities |
|---|---|
| **Rami Boubakri** ([@Rami-Boubakri](https://github.com/Rami-Boubakri)) | Analytics, anomaly detection, enrichment, reporting, evaluation |
| **Rayen Haouas** ([@RayenHaouas](https://github.com/RayenHaouas)) | Ingestion, detection rules and engine |

Developed as an engineering project in Security of Computer Systems and Networks at
TEK-UP University of Digital Sciences, Tunisia.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Pl4gueZ.

## References

- [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Open Cybersecurity Schema Framework](https://schema.ocsf.io/)
- [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737)