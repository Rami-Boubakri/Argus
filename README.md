<div align="center">

# Argus

**Lightweight log-based SIEM and intrusion detection engine, written in Python.**

Rule-based detection mapped to MITRE ATT&CK · Statistical and machine-learning anomaly detection · ECS-normalized events · Self-contained HTML incident reports

[![CI](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml/badge.svg)](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
![Schema](https://img.shields.io/badge/schema-ECS-005571)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)
![Security: Bandit](https://img.shields.io/badge/security-bandit-yellow.svg)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

</div>

---

> **Project status:** active development, academic engineering project (TEK-UP, 2026).
> The full pipeline (`detect` → `analyze` → `report`) is implemented and runs end to end.
> Evaluation against real attack captures is in progress.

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
standalone HTML incident report that an analyst can open offline.

Argus is designed for small environments, security labs and teaching: it runs from a
single command line, needs no server or database, and every stage can be inspected,
replayed and tested in isolation.

## Key capabilities

| Area | Capability |
|---|---|
| **Ingestion** | SSH authentication, Apache access (combined format) and syslog parsers; timestamps normalized to UTC; malformed records journalled without stopping the run |
| **Normalization** | Centralized ECS-based Event and Alert schema shared by every stage |
| **Rule detection** | YAML rule engine with sliding windows, thresholds, distinct counting, sequences and substring indicators; 8 rules covering credential access and reconnaissance |
| **Anomaly detection** | Per-IP 5-minute feature windows; Z-score, Isolation Forest and Random Forest models |
| **Enrichment** | Alert deduplication with preserved evidence; GeoIP country and ASN |
| **Reporting** | Single-file HTML incident report: summary by severity and detection type, alert table, per-alert evidence with raw log lines; no scripts, no external resources |
| **Engineering** | File-based contracts between commands, deterministic outputs, standardized exit codes, 1,385 automated tests, ~99% line coverage; CI gates for linting, strict typing, Bandit and pip-audit on every pull request |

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
        I --> J[HTML report]
        D --> J
    end
    J --> K[report.html]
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
- [uv](https://docs.astral.sh/uv/) for environment and dependency management
- Windows (Git Bash or PowerShell) or Linux

### Installation

```bash
git clone https://github.com/Rami-Boubakri/Argus.git
cd Argus
uv sync --locked
```

Verify the installation:

```bash
uv run argus --help
```

## Quick demo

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

## CLI reference

```text
argus detect   <log_directory>   Parse raw logs, apply detection rules
argus train                      Train the supervised Random Forest model
argus analyze                    Run anomaly detection, deduplication and enrichment
argus report                     Generate the HTML incident report
```

Run `uv run argus <command> --help` for the complete list of options.

### `argus detect`

Loads the configuration and rules, parses every supported file in the input directory,
evaluates the events against the rules, and exports events and rule alerts.

```bash
uv run argus detect logs/ --rules rules --events-output data/events.jsonl --alerts-output data/alerts.jsonl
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

Trains the supervised Random Forest on labelled events and saves the model used by
`argus analyze`. Without a trained model, `analyze` skips the Random Forest and reports it.

### `argus analyze`

Builds per-IP feature windows from the events, runs the anomaly models, merges the
anomaly alerts with the rule alerts, deduplicates them and adds GeoIP context.

```bash
uv run argus analyze --events data/events.jsonl --alerts data/alerts.jsonl -o data/alerts.enriched.jsonl
```

| Option | Description |
|---|---|
| `--events` | Normalized events from `argus detect` |
| `--alerts` | Rule alerts from `argus detect` |
| `-o`, `--output` | Enriched alerts (JSONL) |
| `--baseline` | Optional events file of normal activity used to fit the unsupervised models |

### `argus report`

Generates the standalone HTML incident report.

```bash
uv run argus report --events data/events.jsonl --alerts data/alerts.enriched.jsonl -o reports/report.html
```

| Option | Description | Default |
|---|---|---|
| `--events` | Normalized events (JSONL) | `data/events.jsonl` |
| `--alerts` | Enriched alerts from `argus analyze` | `data/alerts.enriched.jsonl` |
| `-o`, `--output` | HTML report | `reports/report.html` |

### Exit codes

All commands follow the same convention:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Runtime or configuration error (missing input, unreadable configuration, processing failure) |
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
(`analytics.zscore.min_baseline_windows` and `analytics.iforest.min_train_windows` in `argus.toml`, 30 by default). When no separate baseline
is supplied, they are fitted on the analysed events themselves.

## Enrichment and deduplication

- **Deduplication** merges alerts for the same rule and source into one alert, keeps every
  contributing event reference and records the number of merged duplicates.
- **GeoIP** adds country and ASN information when local GeoIP databases are available;
  without them, analysis continues and reports that enrichment was skipped.

## Incident reporting

`argus report` produces a single HTML file intended for analysts and reviewers:

- overview of analysed events and reported alerts;
- summary by severity and by detection type (rule or anomaly);
- alert table with rule, source, score, severity and occurrence count;
- one evidence card per alert with the contributing raw log lines, shown as escaped text.

The report contains no JavaScript and loads no external resources, so it can be archived,
attached to a ticket or opened on an offline workstation.

## Configuration

Global settings are centralized in `argus.toml`, read from the working directory.
Detection thresholds stay in the YAML rules.

| Key | Purpose |
|---|---|
| `ingestion.source_timezone` | Timezone for log timestamps that carry none (e.g. `UTC`, `Africa/Tunis`) |
| `ingestion.rejected_path` | Journal of rejected log records (JSONL) |
| `analytics.zscore.min_baseline_windows`, `analytics.iforest.min_train_windows` | Minimum feature windows required by the anomaly models (default 30) |

A missing configuration file falls back to the defaults; an invalid or unreadable file is
reported as a configuration error (exit code 1).

## Data contracts

| File | Producer | Consumers | Content |
|---|---|---|---|
| `events.jsonl` | `detect` | `analyze`, `report` | One ECS-normalized event per line |
| `alerts.jsonl` | `detect` | `analyze` | Rule alerts with contributing event IDs |
| `rejected.jsonl` | `detect` | analyst | Rejected lines with file, line number and reason |
| `alerts.enriched.jsonl` | `analyze` | `report` | Rule and anomaly alerts, deduplicated and enriched |
| `report.html` | `report` | analyst | Standalone incident report |

Output files are replaced on success. The two outputs of `detect` are written separately,
not as one atomic transaction.

## Validation

Argus is validated at four levels.

| Level | Scope | Location |
|---|---|---|
| Unit tests | Parsers, schema, rule engine and loader, models, deduplication, GeoIP, report rendering, CLI | `tests/unit/` |
| Integration tests | Rule pipeline, web pipeline, mixed inputs, each CLI command as a real process | `tests/integration/` |
| End-to-end test | Full `detect` → `analyze` → `report` chain on seeded sample logs, replay from files | `tests/integration/test_end_to_end_demo.py` |
| Lab captures | Existing Ubuntu lab logs (SSH, Apache, syslog) | not committed |

Current suite: **1,385 tests**, **98.76% coverage** (CI gate: 70%).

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

### Ubuntu lab captures

Existing lab captures (timezone `Africa/Tunis`) produced 237 normalized events
(3 `system.auth`, 28 `apache.access`, 206 `syslog`). Two SL-WEB-004 alerts were raised
for requests to `/admin` and `/backup` (both HTTP 404) and were merged by `analyze` into
one alert (score 70, two evidence events). This confirms real-log compatibility; it does
not establish that an attack took place.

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
- Risk scores and thresholds are initial engineering defaults, not tuned values.
- Alerts indicate suspicious behaviour, not proof of a successful compromise.

## Security and responsible use

- Argus is a defensive tool. Generate attack traffic only against systems you own or are
  explicitly authorized to test.
- All committed fixtures and sample logs are synthetic and use IP ranges reserved for
  documentation (RFC 5737) or private lab networks. Real captures and generated outputs
  are never committed.
- Every pull request is scanned with Bandit and pip-audit before it can be merged.
- Report rendering escapes all log content, so hostile input in log lines is displayed as
  text and never executed.
- To report a vulnerability in Argus, contact the maintainers privately through GitHub
  rather than opening a public issue.

## Roadmap

- [x] ECS normalization for SSH, Apache and syslog
- [x] YAML rule engine and authentication and web rulesets
- [x] Z-score, Isolation Forest and Random Forest models
- [x] Deduplication and GeoIP enrichment
- [x] HTML incident report and `argus report`
- [x] End-to-end demonstration and replay from files
- [x] CI static analysis, security scanning and dependency advisory gates
- [ ] Controlled Hydra and Nikto lab captures with ground truth
- [ ] Random Forest training and evaluation on labelled captures
- [ ] Detection quality metrics (precision, recall, false-positive rate)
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
  export/        JSONL exporters and loaders
  reporting/     HTML incident report
  cli/           argus command line
rules/
  auth/          authentication rules
  web/           web rules
lab/             attack lab scripts and ground truth
  sample/        seeded sample log generator
scripts/         end-to-end demonstration
docs/            project documentation
tests/
  fixtures/      synthetic log fixtures
  unit/          unit tests
  integration/   integration and end-to-end tests
```

## Authors

| | Responsibilities |
|---|---|
| **Rami Boubakri** ([@Rami-Boubakri](https://github.com/Rami-Boubakri)) | Analytics, anomaly detection, enrichment, reporting |
| **Rayen Haouas** ([@RayenHaouas](https://github.com/RayenHaouas)) | Ingestion, detection rules |

Developed as an engineering project in Security of Computer Systems and Networks at
TEK-UP University of Digital Sciences, Tunisia.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Pl4gueZ.

## References

- [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737)
