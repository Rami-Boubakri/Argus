# Argus

[CI](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml)
Python
Schema
MITRE ATT&#38;CK

**Lightweight Python SIEM and intrusion detection system with MITRE ATT&CK-mapped rules and ML anomaly detection.**

Argus parses Linux authentication, Apache access and syslog records,
normalizes them to the
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html),
detects suspicious activity with YAML rules mapped to MITRE ATT&CK,
flags anomalies with Z-score, Isolation Forest and Random Forest,
and enriches alerts with deduplication and GeoIP.

The results are presented in a standalone HTML incident report.

> 🚧 Work in progress, university project (2026).

## Features

- **Ingestion:** SSH authentication, Apache access and syslog records,
  normalized to ECS with timestamps in UTC.
- **Rule-based detection:** YAML rules with MITRE ATT&CK technique IDs
  and 0–100 risk scores.
- **Anomaly detection:** per-IP feature windows, Z-score, Isolation Forest
  and supervised Random Forest.
- **Enrichment:** GeoIP country and ASN, alert deduplication.
- **Reporting:** standalone, self-contained HTML incident report
  (one file, no scripts, works offline).
- **Validation:** synthetic detection fixtures, unit and integration tests,
  an end-to-end demonstration on seeded sample logs, and existing Ubuntu
  lab captures. Full attack-capture evaluation remains to be completed.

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

## Web detection rules

The web ruleset (`rules/web/`) evaluates normalized Apache access events
with the `apache.access` dataset and `http_request` action.

All four rules use the `argus-web` ruleset and the MITRE ATT&CK
Reconnaissance tactic (TA0043).

| Rule ID | Detection condition | Score | Severity | MITRE technique |
|---|---|---:|---|---|
| SL-WEB-001 | At least 20 distinct URLs requested by one IP within 60 seconds | 65 | Medium | T1595.003 |
| SL-WEB-002 | A request containing a known scanner user agent or suspicious injection pattern | 75 | High | T1595.002 |
| SL-WEB-003 | At least 10 HTTP 404 responses associated with one IP within 60 seconds | 55 | Medium | T1595.003 |
| SL-WEB-004 | A request targeting a potentially sensitive web resource | 70 | High | T1595.003 |

### Web rule files

| File | Rule |
|---|---|
| `rules/web/dir_scanning.yml` | Directory scanning |
| `rules/web/suspicious_requests.yml` | Suspicious HTTP requests |
| `rules/web/repeated_404.yml` | Repeated HTTP 404 responses |
| `rules/web/sensitive_paths.yml` | Sensitive web path access |

Directory scanning counts distinct `url_original` values rather than
the total number of requests.

Suspicious request detection uses case-insensitive substring matching
against scanner user agents or URL injection indicators.

Repeated HTTP 404 detection groups matching responses by source IP.

Sensitive-path detection uses indicators aligned with the sensitive-path
feature in the analytics module:

- `/.env`
- `/.git`
- `/admin`
- `/wp-login`
- `/wp-admin`
- `/phpmyadmin`
- `/xmlrpc`
- `/config`
- `/backup`
- `/server-status`
- `/cgi-bin`
- `/etc/passwd`
- `/.htaccess`

Suspicious-request and sensitive-path rules evaluate individual events
using their event IDs. Repeated alerts can subsequently be consolidated
by the analytics deduplication pipeline.

Sensitive-path detection is independent of the HTTP response status.
An unsuccessful request can still indicate reconnaissance.

## Rule operators

The YAML rule schema supports:

- Exact matching against normalized Event fields.
- `contains`: case-sensitive substring matching on string fields.
- `contains_any`: case-insensitive matching against a nonempty list
  of substring indicators.
- `match_any`: alternative match conditions, where at least one
  alternative must match in addition to the mandatory `match` conditions.
- `followed_by`: sequential detection requiring a secondary matching
  event after the primary threshold is reached within the same window.
- `threshold.distinct_by`: counting distinct nonempty scalar field
  values instead of the total number of matching events.

Conditions within an individual match block use AND semantics.
The `match_any` operator provides OR semantics between alternative
match blocks.

The `contains` and `contains_any` operators are mutually exclusive
within a single string condition.

The `followed_by` and `distinct_by` operators cannot be combined in
the same rule.

Time windows include their configured boundary. Sequential rules consume
the matched sequence after generating an alert.

Rules produce Alert objects using the existing centralized ECS schema.
No changes to the shared Event and Alert interfaces are required.

## Detection validation

Run the detection unit and integration tests:

```bash
uv run pytest tests/unit/detection tests/integration/test_rule_pipeline.py --no-cov
```

All four authentication rules have positive and negative synthetic tests.
Integration tests validate raw SSH log ingestion, YAML loading, detection,
alert evidence and ECS serialization.

### Web rule fixtures

Synthetic Apache fixtures are available in `tests/fixtures/web/`.

| Fixture | Events | Expected rule alerts |
|---|---:|---:|
| `dir_scanning.log` | 20 | 1 |
| `suspicious_requests.log` | 4 | 4 |
| `repeated_404.log` | 10 | 1 |
| `sensitive_paths.log` | 5 | 5 |
| `normal.log` | 10 | 0 |
| Total | 49 | 11 |

Each scenario is evaluated independently because the fixtures share
a source IP and overlapping timestamps.

Run the dedicated web rule tests:

```bash
uv run pytest tests/unit/detection/test_web_rules.py --no-cov
```

The web tests cover positive and negative detection, threshold boundaries,
source isolation, distinct URL counting, case-insensitive matching,
alternative conditions, missing fields and alert metadata.

### CLI and analytics integration

All five synthetic web scenarios were processed through `argus detect`
with the complete eight-rule ruleset.

The CLI exported 49 normalized events and 11 rule alerts.
The normal traffic fixture generated no alerts.

The exported events and alerts were then processed independently through
`argus analyze`.

| Scenario | Rule alerts | Duplicates merged | Final alerts |
|---|---:|---:|---:|
| Directory scanning | 1 | 0 | 1 |
| Suspicious requests | 4 | 3 | 1 |
| Repeated 404 | 1 | 0 | 1 |
| Sensitive paths | 5 | 4 | 1 |
| Normal traffic | 0 | 0 | 0 |
| Total | 11 | 7 | 4 |

The analytics pipeline preserved the contributing event references
when consolidating duplicate alerts.

These tests validate rule-to-analytics compatibility and deduplication.
They do not evaluate anomaly model accuracy or GeoIP enrichment:
the synthetic baseline was too small for anomaly model training,
and trained Random Forest models and GeoIP databases were unavailable.

The complete web detection and analytics pipeline is also covered by
automated regression tests in `tests/integration/test_web_pipeline.py`.

Run these tests with:

    uv run pytest tests/integration/test_web_pipeline.py --no-cov

The tests exercise the actual YAML rules through the detect and analyze
commands, validate exported ECS records and contributing event references,
verify deduplication, and confirm that malformed Apache records do not
prevent valid detections.

### Real Ubuntu lab validation

Existing Ubuntu lab captures were processed using the complete
authentication and web rulesets.

The validation used an isolated configuration with the
`Africa/Tunis` source timezone.

| Dataset | Normalized events |
|---|---:|
| `system.auth` | 3 |
| `apache.access` | 28 |
| `syslog` | 206 |
| Total | 237 |

Two SL-WEB-004 alerts were generated for requests targeting `/admin`
and `/backup`. Both requests returned HTTP 404.

Inspection of the contributing events confirmed that the requests
matched the intended sensitive-path indicators.

These results validate sensitive-path detection against existing real
Apache logs. They do not establish that a malicious attack occurred.

The real lab events and rule alerts were also processed through
`argus analyze`. Both SL-WEB-004 alerts were consolidated into one
final alert with a risk score of 70, two contributing event references
and a duplicate count of one.

This validates real-log compatibility between rule-based detection
and the analytics deduplication pipeline.

Real lab captures and generated validation outputs are not committed
to the repository.

## Detection limitations

- Invalid-user detection requires an explicit failed authentication
  message containing the invalid-user marker. Standalone invalid-user
  messages are not currently normalized by the SSH parser.
- Password spraying is inferred from distinct usernames because SSH
  authentication logs do not expose attempted passwords.
- Multiple rules may generate alerts for the same activity.
- Directory scanning counts distinct original URLs, including query
  variations, which can also occur during legitimate activity.
- Scanner user agents can be modified or omitted.
- URL indicators use substring matching rather than full URL
  normalization, decoding or path-boundary matching.
- Sensitive-path requests can represent legitimate administrative
  activity or authorized security testing.
- Detection alerts indicate suspicious behavior, not proof of a
  successful attack.
- Risk scores and thresholds are initial engineering defaults.
- Full positive detection and evaluation against real Hydra and Nikto
  attack captures remain to be completed.

### MITRE ATT&CK references

- [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [T1110.003 - Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [T1595.002 - Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [T1595.003 - Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)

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

The three commands run as separate processes and exchange data only
through the files named in their options. The complete chain is
demonstrated end to end in [Quick demo](#quick-demo).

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
uv run argus train --help
uv run argus analyze --help
uv run argus report --help
```

## Quick demo

Run the whole pipeline (detect, analyze, report) on synthetic sample logs,
from the repository root:

```bash
uv sync --locked
uv run python scripts/demo_pipeline.py
```

The script writes seeded sample logs (an SSH brute force, a Nikto-like
web scan, normal traffic and a few malformed lines), runs `argus detect`,
`argus analyze` and `argus report` in separate processes, prints each step
and its run time, and then runs `argus analyze` again from the saved files
to confirm the result is identical.

Everything is written to `scratch/demo-e2e/`, which git ignores. Open
`scratch/demo-e2e/report.html` in a browser, or add `--open` to the command.
The run times are saved in `scratch/demo-e2e/run-times.json`.

On Windows, prefix the command with `PYTHONIOENCODING=utf-8` in Git Bash
if the console cannot display the output characters.

Steps, expected output and what to look for: [docs/demo.md](docs/demo.md).

### Detect command

The detect command runs the complete rule-based detection pipeline:

1. Load the centralized configuration from `argus.toml`.
2. Load and validate YAML detection rules.
3. Parse raw logs into normalized ECS events.
4. Evaluate events against the loaded rules.
5. Export events and rule alerts as JSONL files.

### Authentication detection example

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

### Web detection example

The ingestion router recognizes Apache filenames beginning with
`access`, `apache` or `web`.

Copy the directory scanning fixture into an isolated input directory
using a supported filename:

```bash
mkdir -p data/web-demo/input
cp tests/fixtures/web/dir_scanning.log data/web-demo/input/apache_access.log
```

Run detection using all eight rules:

```bash
uv run argus detect data/web-demo/input \
    --rules rules \
    --events-output data/web-demo/events.jsonl \
    --alerts-output data/web-demo/alerts.jsonl
```

Expected results:

- 8 detection rules loaded.
- 20 normalized events exported.
- 1 SL-WEB-001 rule alert generated.
- Risk score: 65.
- Severity: medium.
- Contributing events: 20.

Inspect the exported alert:

```bash
head -n 1 data/web-demo/alerts.jsonl | uv run python -m json.tool
```

The commands above use Bash or Git Bash.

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

### Report command

The report command turns the events and the enriched alerts into a
standalone HTML incident report:

```bash
uv run argus report --events data/events.jsonl --alerts data/alerts.enriched.jsonl -o reports/report.html
```

| Option | Description | Default |
|---|---|---|
| `--events` | Normalized events JSONL file | `data/events.jsonl` |
| `--alerts` | Enriched alerts JSONL file from `argus analyze` | `data/alerts.enriched.jsonl` |
| `-o`, `--output` | HTML report file | `reports/report.html` |

The report contains a summary by severity and by detection type, an alert
table, and one card per alert with its contributing raw log lines. It is a
single file with no scripts or external resources and works offline.

A missing input file is a runtime error (exit code 1). An output path that
is a directory, one of the inputs or the configuration file is rejected as
an invalid argument (exit code 2).

### CLI implementation status

| Command | Status |
|---|---|
| `detect` | Implemented |
| `train` | Implemented |
| `analyze` | Implemented |
| `report` | Implemented |

### CLI validation

Run the CLI unit and integration tests:

```bash
uv run pytest tests/unit/cli tests/integration/test_detect_cli.py tests/integration/test_report_cli.py --no-cov
```

The tests cover command registration, arguments, path validation,
pipeline orchestration, malformed records, empty inputs, default options,
JSONL serialization and alert event references.

The end-to-end demonstration is covered by its own integration test:

```bash
uv run pytest tests/integration/test_end_to_end_demo.py --no-cov
```

The detect command has also been validated against existing Ubuntu lab
captures containing SSH authentication, Apache access and syslog records.

Runtime error handling and exit codes are described in
[CLI conventions](#cli-conventions-arg-35).

## Development

Install the locked project and development dependencies:

```bash
uv sync --locked --all-groups
```

### CI quality gates (ARG-51)

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on
pushes and pull requests targeting `main`.

The CI job uses Ubuntu, Python 3.11 and locked dependencies,
with a 10-minute timeout.

Run the same quality gates locally before opening a pull request:

```bash
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy --strict
uv run --locked bandit -r src/
uv run --locked pip-audit
uv run --locked pytest
```

| Quality gate | Purpose |
|---|---|
| Dependency lock | Verify dependency consistency |
| Ruff linting | Enforce code quality and a 100-character line length |
| Ruff formatting | Enforce consistent Python formatting |
| Mypy strict | Validate static types in application source code |
| Bandit | Detect common Python security weaknesses in `src/` |
| pip-audit | Check installed dependencies for known vulnerabilities |
| Pytest | Run unit and integration tests |
| Coverage | Enforce a minimum global coverage of 70% |

A failed quality gate fails the CI job.

Bandit scans application source code. pip-audit checks installed
runtime and development dependencies against vulnerability advisories.
The private Argus package is not published on PyPI and is skipped
by the dependency advisory check.

Dependency auditing requires network access. A successful security
scan does not guarantee the absence of all vulnerabilities.

### ARG-51 validation

The initial security review identified one Bandit B101 finding
in the authentication parser and 30 reported vulnerabilities
in the transitive development dependency `filelock`.

The assertion was replaced with explicit validation, preserving
the parser behavior and centralized ECS interfaces.
The affected dependency was upgraded from 4.2.10 to 4.3.3.

Local validation on Python 3.11.9 (Windows):

- Ruff linting: passed.
- Ruff formatting: 80 files formatted.
- Mypy strict: 31 source files checked successfully.
- Bandit: 4,930 lines scanned, zero findings.
- pip-audit: no known vulnerabilities reported.
- Pytest: 1,371 tests passed in 170.97 seconds.
- Global coverage: 98.76%.

No security check suppressions were introduced by ARG-51.

Specification references: NFR-MNT-01, NFR-MNT-02,
NFR-SEC-08, NFR-SEC-09 and AT-16.

### Contribution workflow

Workflow: GitHub Flow. Branch from `main`
(`feat/`, `fix/`, `rule/`, `docs/`, `ci/`, `chore/`),
use [Conventional Commits](https://www.conventionalcommits.org/),
and open a PR that passes CI and has one review.

## Project structure

```
src/argus/
  models/      ECS Event and Alert schema
  ingestion/   log parsers
  detection/   YAML rule engine
  analytics/   Z-score, Isolation Forest, Random Forest, dedup, GeoIP
  reporting/   HTML report
  cli/         argus command line
rules/
  auth/        authentication detection rules
  web/         web detection rules
lab/           attack lab scripts and ground truth
  sample/      seeded sample log generator for the demo
scripts/       end-to-end demo script
docs/          project documentation
tests/
  fixtures/    synthetic log fixtures
  unit/        unit tests
  integration/ integration tests
```

## Authors

- **Rami Boubakri** ([@Rami-Boubakri](https://github.com/Rami-Boubakri)): analytics, anomaly detection, reporting
- **Rayen Haouas** ([@RayenHaouas](https://github.com/RayenHaouas)): ingestion, detection rules

## CLI conventions (ARG-35)

All ARGUS commands follow these exit-code conventions:

| Exit code | Meaning |
|---|---|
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

Independent-process tests verify that detection outputs can be
consumed without sharing in-memory Python objects.