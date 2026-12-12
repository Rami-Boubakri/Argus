
# ARGUS — User Manual

## 1. Introduction

ARGUS is a lightweight, Python-based Security Information and Event
Management (SIEM) and intrusion detection system designed for security
laboratories, small environments and educational use.

It provides:

- Linux SSH authentication, Apache access and syslog ingestion.
- Event normalization using the Elastic Common Schema (ECS).
- Signature-based detection using YAML rules mapped to MITRE ATT&CK.
- Statistical anomaly detection using Z-score.
- Unsupervised anomaly detection using Isolation Forest.
- Supervised classification using Random Forest.
- Alert deduplication and GeoIP enrichment.
- Standalone HTML incident reports.

This manual describes the installation, configuration and operation
of the implemented ARGUS command-line interface.

For architecture details, see [Architecture](architecture.md).
For formal requirements, see the
[Software Requirements Specification](specifications/Argus_Specifications.pdf).

## 2. System requirements and installation

### 2.1. Prerequisites

- Python 3.11.
- Git.
- uv package and environment manager.
- Windows with Git Bash or PowerShell, or Linux.
- Access to the ARGUS GitHub repository.

No external database or SIEM server is required.

### 2.2. Installation

Clone the repository:

```bash
git clone https://github.com/Rami-Boubakri/Argus.git
cd Argus
```

Install Python 3.11 and the locked dependencies:

```bash
uv python install 3.11
uv sync --locked
```

Verify the installation:

```bash
uv run --locked python --version
uv run --locked argus --help
```

The CLI provides four commands:

| Command | Purpose |
|---|---|
| `detect` | Parse raw logs and evaluate YAML detection rules |
| `train` | Train supervised Random Forest models |
| `analyze` | Detect anomalies, deduplicate and enrich alerts |
| `report` | Generate a standalone HTML incident report |

Run all commands from the repository root unless otherwise stated.

## 3. Operational workflow

The standard workflow is:

```mermaid
flowchart TD
    A[Raw logs] --> B[argus detect]
    B --> C[events.jsonl]
    B --> D[alerts.jsonl]
    C --> E[argus analyze]
    D --> E
    F[Normal baseline events] --> E
    C --> G[argus train]
    H[Ground-truth labels] --> G
    G --> I[Random Forest models]
    I --> E
    E --> J[alerts.enriched.jsonl]
    C --> K[argus report]
    J --> K
    K --> L[report.html]
```

The `train` command is optional for basic operation.

Without trained Random Forest models, ARGUS can still perform
rule-based detection and unsupervised anomaly detection.

Each command exchanges data through files. The centralized ECS-based
Event and Alert models preserve compatibility between all stages.

## 4. Configuration

ARGUS reads its centralized configuration from `argus.toml`
in the current working directory.

A missing configuration file falls back to built-in defaults.
Invalid or unreadable configuration causes a runtime error.

### 4.1. Ingestion

```toml
[ingestion]
source_timezone = "UTC"
rejected_path = "data/rejected.jsonl"
```

| Parameter | Purpose |
|---|---|
| `source_timezone` | Timezone applied to timestamps that contain no timezone |
| `rejected_path` | Output file for rejected log records |

Use the timezone of the machine that produced the logs.

For example, use `Africa/Tunis` for older captures generated in that
timezone and `UTC` for the current UTC-configured laboratory.

Normalized event timestamps are expressed in UTC.

### 4.2. Detection and aggregation

```toml
[detection]
window_minutes = 5
dedup_minutes = 15
```

| Parameter | Purpose |
|---|---|
| `window_minutes` | Feature aggregation window in minutes |
| `dedup_minutes` | Alert deduplication interval in minutes |

The individual signature detection thresholds and rule windows are
defined in the YAML files under `rules/`.

Changing the feature window does not automatically change the
individual YAML rule thresholds.

### 4.3. Z-score

```toml
[analytics.zscore]
threshold = 3.0
min_baseline_windows = 30
min_ratio_volume = 5
```

| Parameter | Purpose |
|---|---|
| `threshold` | Statistical anomaly threshold |
| `min_baseline_windows` | Minimum number of baseline feature windows |
| `min_ratio_volume` | Minimum activity volume for ratio-based features |

Z-score identifies feature values that deviate significantly from
the learned baseline.

### 4.4. Isolation Forest

```toml
[analytics.iforest]
contamination = 0.005
min_train_windows = 30
n_estimators = 200
random_state = 42
```

| Parameter | Purpose |
|---|---|
| `contamination` | Expected anomaly proportion used by the model |
| `min_train_windows` | Minimum number of training windows |
| `n_estimators` | Number of trees |
| `random_state` | Seed for reproducible training |

The default contamination value is 0.005, corresponding to 0.5%.

This is a model parameter, not a guarantee of the actual
false-positive rate.

### 4.5. Random Forest

```toml
[analytics.random_forest]
model_dir = "models"
threshold = 0.5
n_estimators = 200
random_state = 42
class_weight = "balanced"
train_fraction = 0.7
min_windows = 30
```

| Parameter | Purpose |
|---|---|
| `model_dir` | Directory containing trained models |
| `threshold` | Attack classification probability threshold |
| `n_estimators` | Number of trees |
| `random_state` | Seed for reproducible training |
| `class_weight` | Class weighting strategy |
| `train_fraction` | Chronological fraction reserved for training |
| `min_windows` | Minimum number of feature windows |

The supported class-weight settings are `balanced`,
`balanced_subsample` and `none`.

The default chronological split reserves the earliest 70% of
windows for training and the remaining 30% for testing.

### 4.6. GeoIP

```toml
[geoip]
country_db = "data/GeoLite2-Country.mmdb"
asn_db = "data/GeoLite2-ASN.mmdb"
```

These settings identify the local country and Autonomous System
Number databases.

GeoIP enrichment is optional. ARGUS continues processing when
the databases are unavailable.

Private laboratory IP addresses may not have public geographical
or ASN information.

Database files must not be committed to Git.

### 4.7. MITRE ATT&CK mappings

The `[analytics.mitre.*]` tables associate anomaly features
with MITRE ATT&CK techniques.

For example:

```toml
[analytics.mitre.failed_count]
tactic_id = "TA0006"
tactic_name = "Credential Access"
technique_id = "T1110"
technique_name = "Brute Force"
```

These mappings provide context for anomaly alerts according
to their leading feature.

An unmapped feature may produce an anomaly alert without
a MITRE ATT&CK tag.

If any `[analytics.mitre.*]` table is configured, the configured
mappings replace the built-in mappings completely.

## 5. Log ingestion and signature detection

### 5.1. Prepare input logs

Place supported raw logs in a dedicated input directory.

Example:

```text
data/input/
    auth.log
    access.log
    syslog
```

| Log source | Example filename | Content |
|---|---|---|
| SSH authentication | `auth.log` | Successful and failed SSH logins |
| Apache access | `access.log` | HTTP requests in combined log format |
| System logs | `syslog` | System and service messages |

The ingestion router selects parsers using case-insensitive filename prefixes:

- SSH authentication: `auth`.
- Apache access: `access`, `apache` or `web`.
- System logs: `syslog` or `messages`.

Only files directly inside the input directory are processed.
Subdirectories are not scanned recursively.

Unsupported files are skipped with a warning.

Keep generated output files outside the input directory.

### 5.2. Run detection

```bash
uv run --locked argus detect data/input \
    --rules rules \
    --events-output data/events.jsonl \
    --alerts-output data/alerts.jsonl
```

### 5.3. Command reference

| Argument or option | Default | Purpose |
|---|---|---|
| `log_directory` | Required | Directory containing raw logs |
| `--rules` | `rules` | YAML rule directory |
| `--events-output` | `data/events.jsonl` | Normalized events |
| `--alerts-output` | `data/alerts.jsonl` | Signature alerts |

View command help:

```bash
uv run --locked argus detect --help
```

### 5.4. Outputs

| File | Content |
|---|---|
| `data/events.jsonl` | ECS-normalized events |
| `data/alerts.jsonl` | Alerts produced by the YAML rules |
| `data/rejected.jsonl` | Rejected records and their rejection reasons |

Malformed or unsupported log records may be rejected without
stopping the complete ingestion process.

Inspect the command summary for the number of loaded rules,
exported events and exported alerts.

### 5.5. Available detection rules

ARGUS currently provides eight signature rules.

| Rule ID | Detection | Risk score | Severity |
|---|---|---:|---|
| SL-AUTH-001 | SSH brute force | 73 | High |
| SL-AUTH-002 | Invalid SSH username | 45 | Medium |
| SL-AUTH-003 | Successful login after repeated failures | 85 | High |
| SL-AUTH-004 | SSH password spraying indicator | 75 | High |
| SL-WEB-001 | Directory scanning | 65 | Medium |
| SL-WEB-002 | Suspicious web requests | 75 | High |
| SL-WEB-003 | Repeated HTTP 404 responses | 55 | Medium |
| SL-WEB-004 | Sensitive resource requests | 70 | High |

The authentication rules are stored under `rules/auth/`.
The web rules are stored under `rules/web/`.

For example, SL-AUTH-001 detects at least five failed SSH logins
from the same source IP within 60 seconds.

A triggered rule indicates suspicious activity, not necessarily
a successful attack or compromise.

## 6. Preparing a normal-only baseline

The unsupervised models benefit from a separate dataset containing
legitimate activity.

The laboratory baseline procedure is documented in
[Normal-only baseline](../lab/baseline/README.md).

The baseline must be captured and validated, and its manifest
must be committed before generating attack traffic in the
shared laboratory.

After obtaining a validated baseline capture, normalize its logs:

```bash
uv run --locked argus detect data/baseline/logs \
    --rules rules \
    --events-output data/baseline/events.jsonl \
    --alerts-output data/baseline/alerts.jsonl
```

Here, `data/baseline/logs` represents a local directory containing
the validated baseline logs.

The resulting `data/baseline/events.jsonl` can be supplied to
`argus analyze` using the `--baseline` option.

The baseline manifest is validation evidence containing metadata
and hashes. It is not the normalized events file consumed by
the anomaly models.

Do not substitute `manifest.json` for `events.jsonl`.

## 7. Training Random Forest

### 7.1. Training inputs

Random Forest requires normalized events and ground-truth labels.

The events should contain representative normal and attack
activity, with sufficient feature windows for each source.

The ground-truth CSV uses the following shared format:

```csv
source_ip,start_utc,end_utc,attack_type,tool
203.0.113.66,2026-01-01T10:00:00Z,2026-01-01T10:05:00Z,brute_force,hydra
198.51.100.23,2026-01-01T11:00:00Z,2026-01-01T11:05:00Z,web_scan,nikto
```

These rows are illustrative examples using documentation IP
addresses. They are not measured laboratory ground truth.

Use the actual labels corresponding to the recorded events
when training a model.

### 7.2. Run training

```bash
uv run --locked argus train \
    --events data/events.jsonl \
    --labels lab/ground_truth/labels.csv \
    --model-dir models
```

### 7.3. Command reference

| Option | Default | Purpose |
|---|---|---|
| `--events` | `data/events.jsonl` | Normalized training dataset |
| `--labels` | `lab/ground_truth/labels.csv` | Ground-truth labels |
| `--model-dir` | Configured model directory | Model output directory |

View command help:

```bash
uv run --locked argus train --help
```

### 7.4. Training behavior

ARGUS trains separate models for authentication and web features.

Training uses a chronological split rather than randomly mixing
future and past windows.

The command reports:

- Number of loaded events and labels.
- Feature window duration.
- Training and test window counts for each source.
- Number of attack windows in each partition.
- Saved model and metadata paths.
- SHA-256 hashes of saved models.
- Total number of models written.

A source may be skipped if it has insufficient windows or
insufficient class diversity for training.

A successful command exit does not guarantee that both models
were trained. Always inspect the `Models written` summary.

Use only trusted, locally generated model files.

If a custom model directory is used during training, configure
the same directory in `argus.toml` before running `analyze`.

## 8. Anomaly detection and alert enrichment

### 8.1. Analyze with a separate baseline

```bash
uv run --locked argus analyze \
    --events data/events.jsonl \
    --alerts data/alerts.jsonl \
    --baseline data/baseline/events.jsonl \
    --output data/alerts.enriched.jsonl
```

This is the recommended workflow for laboratory analysis
with a validated normal-only baseline.

### 8.2. Analyze without a separate baseline

```bash
uv run --locked argus analyze \
    --events data/events.jsonl \
    --alerts data/alerts.jsonl \
    --output data/alerts.enriched.jsonl
```

Without `--baseline`, the unsupervised models are fitted on
the events being analyzed.

This is useful for demonstrations, but the dataset may already
contain abnormal activity. It is not equivalent to evaluation
using a clean, independent baseline.

### 8.3. Command reference

| Option | Default | Purpose |
|---|---|---|
| `--events` | `data/events.jsonl` | Normalized target events |
| `--alerts` | `data/alerts.jsonl` | Signature alerts |
| `--baseline` | None | Normal-only normalized events |
| `--output`, `-o` | `data/alerts.enriched.jsonl` | Final enriched alerts |

View command help:

```bash
uv run --locked argus analyze --help
```

### 8.4. Detection models

| Detector | Alert identifier | Learning method |
|---|---|---|
| YAML rules | `SL-AUTH-*`, `SL-WEB-*` | Signature-based |
| Z-score | `AN-ZSCORE` | Statistical |
| Isolation Forest | `AN-IFOREST` | Unsupervised machine learning |
| Random Forest | `AN-RF` | Supervised machine learning |

The analytics pipeline aggregates events into per-source-IP
feature windows.

Authentication features describe login activity, including
failed logins and distinct usernames.

Web features describe HTTP activity, including error responses,
distinct URLs and sensitive resource requests.

Random Forest uses previously trained models when available.

The `--baseline` option supplies training data to the
unsupervised detectors. It does not replace Random Forest
training or ground-truth labels.

### 8.5. Deduplication and enrichment

After anomaly detection, ARGUS combines signature and anomaly
alerts, deduplicates compatible alerts and enriches them with
available GeoIP information.

The final output is:

```text
data/alerts.enriched.jsonl
```

The analysis summary reports the number of loaded events,
signature alerts, anomaly alerts, merged duplicates and
exported alerts.

## 9. Generating an incident report

Run:

```bash
uv run --locked argus report \
    --events data/events.jsonl \
    --alerts data/alerts.enriched.jsonl \
    --output reports/report.html
```

### 9.1. Command reference

| Option | Default | Purpose |
|---|---|---|
| `--events` | `data/events.jsonl` | Normalized events |
| `--alerts` | `data/alerts.enriched.jsonl` | Enriched alerts |
| `--output`, `-o` | `reports/report.html` | HTML report |

View command help:

```bash
uv run --locked argus report --help
```

### 9.2. Open the report

Open `reports/report.html` in a web browser.

On Windows, the file can be opened from File Explorer.

The report is self-contained and requires no external resources
or running web server.

It includes:

- Number of analyzed events.
- Number of reported alerts and occurrences.
- Alert distribution by severity.
- Alert distribution by detection type.
- Alert table with risk scores and source information.
- Supporting evidence and original log records.

Raw log content is escaped during rendering.

Reports may contain sensitive evidence and must be handled
as security investigation data.

## 10. Understanding alerts

### 10.1. Risk score and severity

ARGUS uses a risk score between 0 and 100.

| Risk score | Severity | Suggested analyst priority |
|---|---|---|
| 0–39 | Low | Review when appropriate |
| 40–69 | Medium | Investigate suspicious activity |
| 70–89 | High | Prioritize investigation |
| 90–100 | Critical | Investigate urgently |

Risk scores are detection priorities, not probabilities of
successful compromise.

### 10.2. Alert fields

| Information | Meaning |
|---|---|
| Rule identifier | Signature or anomaly detector that raised the alert |
| Source IP | Address associated with the detected activity |
| Timestamp | Time associated with the alert |
| Risk score | Numerical detection priority |
| Severity | Classification derived from the risk score |
| MITRE ATT&CK | Associated tactic and technique, when available |
| Event references | Identifiers linking the alert to supporting events |
| GeoIP country | Country information, when available |
| ASN | Autonomous system information, when available |
| `duplicate_count` | Number of additional alerts merged into the alert |

ARGUS uses the shared ECS-based Event and Alert schema.
JSONL records should be consumed according to that schema
rather than by assuming every field is a flat JSON property.

### 10.3. Understanding duplicate counts

Suppose the same rule produces three compatible alerts
for one source within the configured deduplication interval.

The deduplication stage may produce:

```text
Final alerts: 1
duplicate_count: 2
Occurrences: 3
```

The original alert and the two merged duplicates represent
three alert occurrences.

Supporting event references are preserved.

The number of alert occurrences is not necessarily the number
of distinct raw events or successful attacks.

### 10.4. Example analyst investigation

Suppose an alert contains:

```text
Rule: SL-AUTH-001
Source IP: 203.0.113.66
Risk score: 73
Severity: High
Technique: T1110
```

The analyst should:

1. Review the source IP and detection time.
2. Inspect the supporting SSH authentication events.
3. Determine whether the failures target one or several users.
4. Check for related successful logins.
5. Review other alerts associated with the same activity.
6. Establish whether the activity is authorized or suspicious.

The alert alone does not prove that authentication succeeded.

## 11. End-to-end demonstration

ARGUS includes a reproducible demonstration based on seeded
synthetic logs.

Run:

```bash
uv run --locked python scripts/demo_pipeline.py --open
```

The script generates sample logs and executes:

```text
detect -> analyze -> report
```

The default output directory is:

```text
scratch/demo-e2e/
```

The demonstration also repeats analysis using saved files
to check reproducibility.

See [End-to-end demonstration](demo.md) for the reference
results, detailed procedure and expected outputs.

The demonstration does not train Random Forest models and does
not use a separate normal-only baseline.

The demonstration is a functional validation of the pipeline.
It is not a substitute for held-out evaluation on labelled
laboratory captures.

## 12. Detection quality evaluation

### 12.1. Evaluation purpose

Detection quality must be assessed against known ground truth,
not only by checking whether the pipeline generates alerts.

The four detectors to compare are:

- YAML signature rules.
- Z-score.
- Isolation Forest.
- Random Forest.

### 12.2. Required inputs

- Validated normal-only baseline.
- Labelled Hydra authentication capture.
- Labelled Nikto web capture.
- Normalized events.
- Ground-truth labels using UTC timestamps.
- Trained Random Forest models and their metadata.

### 12.3. Evaluation metrics

| Metric | Meaning |
|---|---|
| True positive (TP) | Correctly detected attack activity |
| False positive (FP) | Normal activity incorrectly classified as attack activity |
| False negative (FN) | Attack activity that was not detected |
| True negative (TN) | Correctly classified normal activity |

Precision measures the proportion of positive predictions
that are correct:

```text
Precision = TP / (TP + FP)
```

Recall measures the proportion of actual positive cases
that are detected:

```text
Recall = TP / (TP + FN)
```

F1 combines precision and recall:

```text
F1 = 2 * Precision * Recall / (Precision + Recall)
```

The false-positive rate measures the proportion of negative
cases incorrectly classified as positive:

```text
FPR = FP / (FP + TN)
```

These metrics require a consistently defined evaluation unit,
matching policy and treatment of undefined denominators.

### 12.4. Evaluation methodology

The evaluation must use the held-out test period recorded
in the Random Forest model metadata.

The same evaluation period must be applied to all four
detectors.

An alert or window matches an attack label when the source IP
matches and its time span overlaps the labelled attack interval.

Random Forest must not be evaluated on its own training windows.

Per-rule evaluation must use the agreed matching logic and
held-out test period.

### 12.5. Running the evaluation

The evaluation entry point is `lab/eval.py`.
The implementation is in `src/argus/lab/evaluation.py`.

Run `argus detect` and `argus train` on the same labelled
dataset before evaluation. Use the original rule alerts
from detect, not the enriched alerts from analyze.

The input events, labels and original rule alerts must exist.
At least one usable held-out test period must be recorded
in the Random Forest metadata. A missing or rejected model
is reported as unavailable when no valid model can run.

Example:

```bash
uv run --locked python lab/eval.py --events data/events.jsonl --alerts data/alerts.jsonl --labels lab/ground_truth/labels.csv --model-dir models --rules rules --config argus.toml --output reports/evaluation.json
```

| Option | Purpose | Default |
|---|---|---|
| `--events` | Normalized ECS events | `data/events.jsonl` |
| `--alerts` | Original rule alerts | `data/alerts.jsonl` |
| `--labels` | Ground-truth labels | `lab/ground_truth/labels.csv` |
| `--rules` | YAML rules directory used during detection | `rules` |
| `--baseline` | Normal-only events | Optional |
| `--model-dir` | Random Forest model directory | From configuration |
| `--config` | Configuration file | `argus.toml` |
| `--output`, `-o` | Save JSON or CSV results | Terminal only |
| `--help`, `-h` | Display help | Not applicable |

### 12.6. Evaluation unit and matching

Each window represents one source IP, one log source
(auth or web), and one configured time slot (default 5 minutes).

The held-out period comes from `split.test_period` in
`rf_auth.json` and `rf_web.json`.

Only windows starting inside that period are scored.
The start is inclusive and the end exclusive.

Matching requires the same source IP and overlapping
timestamps. Feature-window ends are exclusive.

Without `--baseline`, Z-score and Isolation Forest learn
from normal-labelled windows before the test period.

With `--baseline`, baseline windows starting inside
the test period are excluded from training.

Keep the window configuration consistent with training.

### 12.7. Understanding evaluation results

The terminal displays the held-out periods, training
baseline, detector metrics, individual rule metrics
and labelled attack hits.

Each detector row includes precision, recall, F1,
TP, FP, FN, TN, attack support and scored windows.

Attack is the positive class. Undefined metric
denominators are handled using `zero_division=0`.

Unavailable detectors display `n/a` for their metrics.

If a detector runs on only one evaluated source,
windows of the other source count as not flagged.

Sources without recorded test periods are excluded
with an explanatory note.

The false-positive rate can be derived from FP and TN.
It is not a separate field in the detector table.

#### Per-rule evaluation (ARG-63)

Specification references: FR-EVAL-03, FR-EVAL-04,
FR-EVAL-06 and AT-14.

The evaluation includes one row for every valid YAML rule
loaded from the rules directory, including rules that
generated no alerts.

Each rule is identified by its rule ID and name.
Its precision, recall, F1, TP, FP, FN, TN, attack support
and scored windows are reported separately.

The evaluation reuses the same held-out windows, ground
truth and source-IP/time-overlap matching as the overall
detector comparison.

Only rule alerts with the corresponding rule ID contribute
to that rule's predictions. Anomaly alerts are excluded.

Individual recall uses all labelled attack windows in the
held-out period, not only attacks of the rule's specialty.
Consequently, a specialized rule can have low overall
recall without being ineffective against its intended attack.

A silent rule receives zero precision and recall under
the existing zero-division convention. This does not
necessarily indicate a defective rule: its intended attack
may not be represented in the test dataset.

Use the same rules directory and rule versions as the
original detect command. A missing directory or a directory
without valid rules produces an evaluation error.

Synthetic evaluation validates implementation behavior,
not real-world detection performance.

### 12.8. Exporting evaluation results

Use `--output reports/evaluation.json` to save the full
evaluation report, including detector metrics, individual
rule metrics, test periods, training information,
labelled attack hits and notes.

The JSON `detectors` array retains the four overall
detector rows. The `rules` array contains individual
rule scores, with the rule ID in `detector` and its
name in `note`.

Use `--output reports/evaluation.csv` to save only the
detector comparison table.

The terminal summary is printed in both cases.

To use a separate normal-only baseline, add
`--baseline data/baseline/events.jsonl` to the command,
provided that the baseline file exists.

### 12.9. Evaluation troubleshooting

| Exit code | Meaning |
|---|---|
| 0 | Evaluation completed |
| 1 | No usable test period or test windows |
| 2 | Usage, input file or data error |

If no test period is recorded, train Random Forest
on the labelled dataset first.

If no attack windows exist in the test period,
recall cannot meaningfully assess attack detection.

Use trusted locally generated models and retain
their associated metadata files.

Per-rule metrics are handled separately by ARG-63.

Synthetic evaluation validates functionality but does
not establish real laboratory detection performance.

## 13. Troubleshooting

| Problem | Possible cause | Recommended action |
|---|---|---|
| `uv` command not found | uv is missing or unavailable in PATH | Install uv and reopen the terminal |
| Python version mismatch | Incorrect Python interpreter | Install Python 3.11 using uv |
| Input directory not found | Incorrect log directory | Verify the path and working directory |
| No normalized events | Unsupported filenames or malformed logs | Inspect input files and rejected records |
| No signature alerts | No matching activity or incorrect rules | Check events, rule conditions and thresholds |
| Output path rejected | Output overlaps an input directory or protected file | Use separate output paths |
| Too few anomaly windows | Insufficient baseline activity | Collect a longer representative baseline |
| Random Forest skipped | Missing models or insufficient training data | Inspect training results and model configuration |
| GeoIP information missing | Missing databases or private IP addresses | Check database paths and address type |
| Report generation fails | Missing or inconsistent input files | Verify the events and enriched alerts files |
| Incorrect event timestamps | Incorrect source timezone | Check `ingestion.source_timezone` |

Use command help to verify supported arguments:

```bash
uv run --locked argus detect --help
uv run --locked argus train --help
uv run --locked argus analyze --help
uv run --locked argus report --help
```

### 13.1. Exit codes

| Code | Meaning |
|---|---|
| 0 | Successful command execution |
| 1 | Runtime or configuration error |
| 2 | Invalid or missing command-line arguments |

In Git Bash, inspect the previous command's exit code with:

```bash
echo $?
```

A successful exit does not guarantee that every optional
model ran or that every input record was accepted.

Always inspect the command summary and generated files.

## 14. Data management and security

ARGUS is intended for defensive security analysis and
authorized laboratory testing.

- Generate attack traffic only against authorized systems.
- Keep attack simulations inside the isolated laboratory.
- Validate the normal-only baseline before attack captures.
- Never commit raw laboratory logs containing personal data.
- Never commit credentials, private keys or secrets.
- Keep generated models and GeoIP databases out of Git.
- Treat incident reports and rejected logs as sensitive data.
- Use only trusted model files.
- Preserve the original capture files for reproducibility.

The standard output files are replaced when commands succeed.
Use separate output directories when preserving multiple runs.

The two outputs of `detect` are written separately rather
than as a single atomic transaction.

See [Laboratory setup and safety](../lab/README.md) for the
laboratory configuration and operational restrictions.

## 15. Known limitations

- Signature rules detect defined patterns, not every possible attack.
- Standalone invalid-user messages are not normalized as failed logins.
- SSH password spraying is inferred from distinct usernames.
- Sensitive resource requests may be legitimate.
- URL indicators use substring matching without URL decoding.
- Unsupervised models require sufficient representative activity.
- Random Forest requires sufficient labelled training data.
- GeoIP enrichment depends on local database availability.
- Alerts from different rules may describe the same activity.
- Risk scores and detection thresholds are initial engineering defaults.
- An alert does not establish that a compromise occurred.

## 16. Additional documentation

- [Project README](../README.md)
- [Architecture documentation](architecture.md)
- [Software Requirements Specification](specifications/Argus_Specifications.pdf)
- [End-to-end demonstration](demo.md)
- [Laboratory setup and safety](../lab/README.md)
- [Normal-only baseline procedure](../lab/baseline/README.md)

ARGUS — Engineering project, TEK-UP University, 2026.
