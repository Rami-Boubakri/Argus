# Argus

[![CI](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml/badge.svg)](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
![Schema](https://img.shields.io/badge/schema-ECS-005571)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)

**Lightweight Python SIEM and intrusion detection system with MITRE ATT&CK-mapped rules and ML anomaly detection.**

Argus parses Linux authentication and web server logs, normalizes them to the
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html),
detects attacks with YAML rules mapped to MITRE ATT&CK, flags anomalies with
Z-score and Isolation Forest, enriches alerts with GeoIP, and produces an HTML incident report.

> 🚧 Work in progress, university project (2026).

## Features
- **Ingestion:** `auth.log` (SSH) and Apache access logs, normalized to ECS, timestamps in UTC
- **Rule-based detection:** YAML rules with MITRE ATT&CK technique IDs and 0–100 risk scores
- **Anomaly detection:** per-IP 5-minute baselines, Z-score and Isolation Forest
- **Enrichment:** GeoIP country and ASN, alert deduplication
- **Reporting:** standalone HTML incident report
- **Validation:** tested against a real attack lab (Hydra brute force, Nikto scan) with ground-truth labels

## Authentication detection rules

The authentication ruleset (`rules/auth/`) evaluates normalized SSH events
using the sliding-window rule engine.

All four rules use the `argus-auth` ruleset and the MITRE ATT&CK
Credential Access tactic (TA0006).

| Rule ID | Detection condition | Score | Severity | MITRE technique |
|---|---|---:|---|---|
| SL-AUTH-001 | Five failed SSH logins from one IP within 60 seconds | 73 | High | T1110 |
| SL-AUTH-002 | Failed SSH login targeting an invalid username | 45 | Medium | T1110 |
| SL-AUTH-003 | Five failed SSH logins followed by a success from one IP within 60 seconds | 85 | High | T1110 |
| SL-AUTH-004 | Failed SSH logins across five distinct usernames from one IP within 60 seconds | 75 | High | T1110.003 |

### Rule operators

The YAML rule schema supports:

- Exact matching against normalized Event fields.
- `contains`: case-sensitive substring matching on string fields.
- `followed_by`: sequential detection requiring a secondary matching
  event after the primary threshold is reached within the same window.
- `threshold.distinct_by`: counting distinct nonempty scalar field
  values instead of the total number of matching events.

The `followed_by` and `distinct_by` operators cannot be combined in
the same rule.

Time windows include their configured boundary. Sequential rules consume
the matched sequence after generating an alert.

Rules produce Alert objects using the existing centralized ECS schema.
No changes to the shared Event and Alert interfaces are required.

### Validation

Run the detection unit and integration tests:

    uv run pytest tests/unit/detection tests/integration/test_rule_pipeline.py

All four authentication rules have positive and negative synthetic tests.
Integration tests validate raw SSH log ingestion, YAML loading, detection,
alert evidence and ECS serialization.

Existing Ubuntu lab logs have also been processed successfully to
validate normal traffic handling.

### Detection limitations

- Invalid-user detection requires an explicit failed authentication
  message containing the invalid-user marker. Standalone invalid-user
  messages are not currently normalized by the SSH parser.
- Password spraying is inferred from distinct usernames because SSH
  authentication logs do not expose attempted passwords.
- Multiple rules may generate alerts for the same activity.
- Risk scores and thresholds are initial engineering defaults.
- Positive detection against real attack captures remains to be validated.

MITRE ATT&CK references:

- [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [T1110.003 - Password Spraying](https://attack.mitre.org/techniques/T1110/003/)

## Pipeline
```mermaid
flowchart LR
    A[Raw logs] --> B[argus detect]
    B --> C[events.jsonl]
    B --> D[alerts.jsonl]
    C --> E[argus analyze]
    D --> E
    E --> F[alerts.enriched.jsonl]
    F --> G[argus report]
    C --> G
    G --> H[report.html]
```

## Quick start

Install the project:

```bash
git clone https://github.com/Rami-Boubakri/Argus.git
cd Argus
uv sync
```

Display the available commands:

```bash
uv run argus --help
uv run argus detect --help
```

### Detect command

The detect command runs the complete rule-based detection pipeline:

1. Load the centralized configuration from `argus.toml`.
2. Load and validate YAML detection rules.
3. Parse raw logs into normalized ECS events.
4. Evaluate events against the loaded rules.
5. Export events and rule alerts as JSONL files.

Run detection against the included synthetic authentication fixture:

```bash
uv run argus detect tests/fixtures/logs --rules rules/auth --events-output data/events.jsonl --alerts-output data/alerts.jsonl
```

Expected results:

- 4 authentication rules loaded.
- 6 normalized events exported.
- 2 rule alerts generated: SL-AUTH-001 and SL-AUTH-003.

The fixture contains synthetic logs and documentation-range IP addresses.
An unsupported filename warning for `.gitkeep` may appear; this placeholder
is skipped by the ingestion router.

### Detect arguments and options

| Argument or option | Description | Default |
|---|---|---|
| `log_directory` | Directory containing raw log files | Required |
| `--rules` | Directory containing YAML detection rules | `rules/` |
| `--events-output` | Normalized events JSONL file | `data/events.jsonl` |
| `--alerts-output` | Rule alerts JSONL file | `data/alerts.jsonl` |

Input directories must exist. Output paths must be distinct and must not
overwrite the configuration file or be located inside the input directories.

### Configuration and output

The command uses the centralized `argus.toml` configuration, including:

- `ingestion.source_timezone`: timezone for log timestamps without an
  explicit timezone.
- `ingestion.rejected_path`: destination for rejected log records.

Set the source timezone to match the environment that generated the logs.
Normalized event timestamps are represented in UTC.

Both output files use the existing centralized ECS schema and JSONL exporter.
Alerts reference their contributing events through event IDs, allowing the
existing JSONL loader to reconstruct alerts for downstream analytics.

Malformed log records are rejected without stopping the processing of
valid records. Empty input directories produce empty JSONL output files.

Existing output files are replaced on successful individual writes.
The two output files are not written as a single atomic transaction.

### CLI implementation status

| Command | Status |
|---|---|
| `detect` | Implemented |
| `train` | Placeholder |
| `analyze` | Placeholder |
| `report` | Placeholder |

The remaining commands will be implemented in their respective Jira stories.
The pipeline diagram above represents the intended complete architecture.

### CLI validation

Run the CLI unit and integration tests:

```bash
uv run pytest tests/unit/cli tests/integration/test_detect_cli.py --no-cov
```

The tests cover command registration, arguments, path validation,
pipeline orchestration, malformed records, empty inputs, default options,
JSONL serialization and alert event references.

The detect command has also been validated against existing Ubuntu lab
captures containing SSH authentication, Apache access and syslog records.
Positive rule detection is covered by synthetic fixtures.

Standardized runtime error handling and exit codes are tracked in ARG-35.

## Development
```bash
uv sync --all-groups   # install with dev tools
uv run pytest          # tests + coverage (min 70%)
```
Workflow: GitHub Flow. Branch from `main` (`feat/`, `fix/`, `rule/`, `docs/`),
use [Conventional Commits](https://www.conventionalcommits.org/), and open a PR that
passes CI and has one review.

## Project structure
```
src/argus/
  models/      ECS Event and Alert schema
  ingestion/   log parsers
  detection/   YAML rule engine
  analytics/   Z-score, Isolation Forest, dedup, GeoIP
  reporting/   HTML report
  cli/         argus command line
rules/         detection rules (auth, web)
lab/           attack lab scripts and ground truth
tests/         unit and integration tests
```

## Authors
- **Rami Boubakri** ([@Rami-Boubakri](https://github.com/Rami-Boubakri)): analytics, anomaly detection, reporting
- **Rayen Haouas** ([@RayenHaouas](https://github.com/RayenHaouas)): ingestion, detection rules

## CLI conventions (ARG-35)

All ARGUS commands follow these exit-code conventions:

| Exit code | Meaning |
| --- | --- |
| 0 | Successful execution |
| 1 | Runtime or configuration error |
| 2 | Invalid or missing CLI arguments |

Shared CLI helpers are provided in `argus.cli.common`:

- `load_cli_config()`: loads the centralized configuration and
  reports configuration errors with exit code 1.
- `runtime_error(message)`: writes an error to stderr and exits
  with code 1.
- `require_directory(path, label)`: validates required directories.

Commands should reuse these helpers rather than duplicate
configuration loading and runtime error handling.

Missing configuration files retain the existing default behavior.
Invalid or unreadable configuration files produce a clear error.

Detection rules retain their YAML-defined thresholds. Global
configuration parameters remain centralized in argus.toml.

Commands exchange data through explicitly named files using the
centralized ECS schema and JSONL exporters/loaders.

The detect command implements these conventions. Future train,
analyze and report implementations must reuse the shared helpers.

Independent-process tests verify that detection outputs can be
consumed without sharing in-memory Python objects.
