# Argus diagrams: target design (plan v4, revised after the supervisor review), with build status on main @ 9b22c88

> **Architecture publication — ARG-56 (Sprint 5)**
>
> This document preserves the issued architecture diagrams revised following the supervisor review. Implementation status markers refer to the historical baseline `9b22c88`, not the current state of the repository.
>
> Since that baseline, the project has implemented the detection pipeline, supervised Random Forest training and inference, anomaly alert generation, deduplication, GeoIP enrichment, HTML reporting and CI quality gates.
>
> Refer to the [project README](../README.md) for current capabilities and implementation status, and to the [Software Requirements Specification](specifications/Argus_Specifications.pdf) for the requirements baseline.
>
> The original target design and diagram conventions are preserved.

This folder documents the **finished** Argus design, as described in `Argus_Final_Plan.pdf` (plan v4). It shows the whole project from raw log to final report and evaluation, not only what exists today. What is already built shows up only as a small status mark on each element:

| Mark | Meaning (main @ 9b22c88) |
|---|---|
| ● | implemented and tested on main |
| ◐ | skeleton: the folder or package exists, the logic is not there yet. On a logical server (§5-§7): partly implemented |
| ○ | planned: not in the repo yet |
| ◇ | root/CI file; its status comes from the plan text, not from `git ls-files src rules lab tests` |

Colours show who owns each element, and they are the same in every diagram:

| Colour | Owner |
|---|---|
| orange | Person A - Rayen (parsers, YAML rules, rule engine, `argus detect`, Hydra lab) |
| blue | Person B - Rami (analytics incl. the supervised model, anomaly alerts, dedup, GeoIP, report, Nikto lab, evaluation) |
| purple | Shared (schema, CLI, config, JSONL export, baseline lab, ground truth, CI) |
| white | data artifact (a file on disk) |
| grey | external system |
| dark blue-grey | human user |

## Standards followed

The diagrams follow the conventions security and architecture teams commonly use:

| Question | Standard used | Where |
|---|---|---|
| What is the system, who uses it, and what does it talk to? | **C4 model, level 1 (System Context)** - Simon Brown, <https://c4model.com> | §1 |
| What runs, which files move between the parts, and where is the untrusted input? | **C4 level 2 (Container)**, plus the **threat-model data-flow conventions** from the OWASP Threat Modeling Cheat Sheet (numbered flows, trust boundary). The stages follow the usual SIEM pipeline (collect → normalize → detect → enrich → alert → present) used by products such as Microsoft Sentinel and the Elastic stack. | §2 |
| What is inside one command? | **C4 level 3 (Component)**, one diagram per container that has real logic | §3, §4 |
| In what order do the calls happen, and what happens on errors? | **UML 2.5 sequence diagrams** (OMG): logical servers as lifelines, activation bars, `alt` / `opt` / `loop` fragments, numbered messages | §5-§7 |
| What can each user do with the system? | **UML 2.5 use case diagram**: one system boundary, all human actors on the left, all supporting systems on the right, `<<include>>` / `<<extend>>` | §8 |

The rules applied to every diagram (taken from the C4 notation guidance and common UML practice):

- **One diagram, one question.** Instead of one huge picture there are 4 architecture views, 3 sequences and 1 use case diagram.
- **Small diagrams.** About 15 boxes at most.
- **Each diagram stands on its own:** a title that says the diagram type and scope, and a legend (key) for colours, shapes and status marks.
- **Every box says** what it is (element type), its name, its technology or real file, and a one-line responsibility.
- **Every arrow** points one way and carries a label (what is passed), plus the technology or format in `[brackets]`.
- **Numbered flows** in the architecture views, so each arrow can be explained in a table. This is the convention used in threat-model data-flow diagrams.
- **One direction of reading:** top to bottom for the architecture, left to right for the sequences and use cases.
- **Two levels of naming.** The C4 diagrams (§1-§4) name the real files, because a C4 component maps to code. The sequence and use case diagrams (§5-§8) contain **no file names**: sequence lifelines are logical servers and messages describe operations; use cases have plain functional names. The mapping from each server to its code is given once, in §5.
- **Real names only.** Planned modules that the plan does not name yet (the anomaly alert builder, the alert loader) use the plan's own wording.

## Changes in this revision (supervisor review)

| # | Review point | Change |
|---|---|---|
| 1 | Sequence diagrams must not contain Python files | §5-§7 redrawn with logical servers as lifelines (Interface, Collection & Normalization, Detection, Analytics, Alerting, Enrichment, Reporting, Evaluation, Storage). Messages describe operations. The server-to-code mapping is in §5. |
| 2 | Use case diagram must not mention Python files; actors and systems in clean columns | §8 redrawn: plain functional names only; all four human actors in the left column (the Developer no longer sits below the boundary); all systems in the right column. |
| 3 | Add one supervised machine-learning model | Random Forest classifier added to `argus analyze`, with a separate training command `argus train`, a model store, AN-RF alerts and a four-way evaluation. Shown in §1, §2, §4, §6, §7, §8 and explained in §9. Marked ○ planned everywhere. |

## Files

| File | What it is |
|---|---|
| `01_architecture_c4_level1_system_context.png` | Architecture, C4 Level 1: Argus as one system, its users and the external systems it talks to |
| `02_architecture_c4_level2_containers.png` | Architecture, C4 Level 2: the full SIEM pipeline (`argus detect`, `argus train`, `argus analyze`, `argus report`, evaluation), numbered data flows 1-20 and the lab trust boundary |
| `03_architecture_c4_level3_detect_components.png` | Architecture, C4 Level 3: the components inside `argus detect` (parsers, rule loader, rule engine, JSONL export) |
| `04_architecture_c4_level3_analyze_components.png` | Architecture, C4 Level 3: the components inside `argus analyze` (features, Z-score, Isolation Forest, Random Forest, anomaly alerts, dedup, GeoIP) |
| `05_sequence_argus_detect.png` | UML sequence 1 of 3: `argus detect` between logical servers, including error paths |
| `06_sequence_argus_analyze.png` | UML sequence 2 of 3: `argus train` (supervised training) and `argus analyze` between logical servers |
| `07_sequence_argus_report_and_evaluation.png` | UML sequence 3 of 3: `argus report` and the evaluation step (precision, recall, F1 per detector) |
| `08_use_case_argus.png` | UML use case diagram: who uses Argus and for what |
| `architecture.md` | This document: the standards used and an explanation of every element in every diagram |

---

## 1. C4 Level 1 - System Context

![C4 L1 System Context](diagrams/01_architecture_c4_level1_system_context.png)

**Standard and why.** The C4 System Context diagram is the "big picture" view. Argus is one box in the middle, with the people who use it and the systems it depends on around it. It contains no internals, no files and no code. This is the first diagram architecture and security reviews ask for, because it shows the system's scope and every external dependency (the attack surface) at a glance.

### Elements

| Element | C4 type | What it is in Argus |
|---|---|---|
| **SOC analyst** | Person | Whoever runs `argus detect`, `argus analyze` and `argus report`, then reads `report.html` and the evaluation metrics. In the project this is either team member, or the jury during the demo. |
| **Detection engineer / developer** | Person | Rayen (Person A) and Rami (Person B) in their builder role: they write the YAML rules, set the thresholds in `argus.toml`, run the lab, write `labels.csv`, train the supervised model, and push code. |
| **Attacker (lab only)** | External person (dark red) | The Kali Linux VM running Hydra (SSH brute force) and Nikto (web scan). It is not a real attacker; it is the team's own lab traffic. It only appears in this diagram, because Argus never talks to it directly: Argus only sees the logs the attack leaves behind. |
| **Ubuntu 24.04 target VM** | External system (grey) | The victim machine running OpenSSH and Apache on a host-only network. It writes `auth.log`, `access.log` and `syslog`. These logs are Argus's only input. |
| **Argus** | Software system (blue) | The product: a Python 3.11 command-line SIEM/IDS. It parses logs, detects attacks with YAML rules plus three ML models (unsupervised Z-score and Isolation Forest, supervised Random Forest ○), deduplicates, enriches with GeoIP, and reports. |
| **MaxMind GeoLite2** | External system | Two local database files, `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb`. They are downloaded once, gitignored and read through the `geoip2` library. There is no network call at run time. |
| **GitHub + Actions** | External system | The private repository: pull request review, CODEOWNERS, and the CI workflow `ci.yml` (uv + pytest, coverage at least 70%). |

### Relationships (numbered)

| # | From → To | Label [technology] | Meaning |
|---|---|---|---|
| 1 | Attacker → Target VM | attacks [SSH, HTTP] | Hydra tries passwords over SSH; Nikto sends web requests. |
| 2 | Target VM → Argus | raw logs [auth.log, access.log, syslog] | The log files are copied from the VM into Argus's `logs/` input folder. |
| 3 | SOC analyst → Argus | runs commands, reads report [CLI] | The three CLI commands, and reading the HTML output. |
| 4 | Detection engineer → Argus | rules, argus.toml, labels.csv [files] | Everything humans configure: the detection logic, the thresholds and the ground truth. |
| 5 | Argus → MaxMind | IP lookups [geoip2] | Country and ASN for each public source IP. |
| 6 | Detection engineer → GitHub | pushes, opens PRs [git / HTTPS] | Normal team workflow, with review by the other person. |
| 7 | GitHub Actions → Argus | tests every PR [uv + pytest] | CI checks out the code and runs the test suite on each push and PR. |

**Legend (floating box).** It explains the shapes (person, external person, system, external system) and the owner colours. Status marks are not needed at this level, because the whole of Argus is one box.

---

## 2. C4 Level 2 - Container view: the SIEM pipeline with numbered data flows

![C4 L2 Container](diagrams/02_architecture_c4_level2_containers.png)

**Standard and why.** In C4, a *container* is something that runs separately or stores data. Each Argus CLI command runs as its own process and hands its results to the next one only through files, so each command is a container and each file is a data store. Three practices from security architecture are added on top:

- the **pipeline stages** that SIEM products use (collect → normalize → detect → analytics/enrich → present → measure) are written into the container descriptions in CAPITALS;
- **numbered data flows**, labelled with the actual artifact, as in a threat-model data-flow diagram (OWASP Threat Modeling Cheat Sheet);
- a **trust boundary** around the place where untrusted data enters.

The supervised model adds one container (`argus train`) and one data store (the model store). Training and inference are kept in separate containers, which is the usual separation in machine-learning pipelines: the model is trained once on labelled data and then only loaded at analysis time.

### Boundaries

| Boundary | What it means |
|---|---|
| **LAB ZONE - untrusted input** (red, dashed) | Everything inside it is data Argus does not control. Log lines can be malformed, truncated, or crafted by an attacker (for example a username full of control characters). Security reviews mark this as a trust boundary: every flow that crosses it (flow 1) must be validated. In Argus that is the job of the parsers and of `models/schema.py` (`SchemaError`), and anything bad goes to `rejected.jsonl` (flow 5). |
| **Argus** (system boundary) | The Python package `src/argus`, exposed through one Typer CLI (`cli/main.py` ○), with settings from `argus.toml` read by `config.py` ●. |

### Elements

| Element | C4 type | Owner | Status | Description |
|---|---|---|---|---|
| Ubuntu target VM | External system | - | - | Produces the logs of the three lab captures: normal baseline, Hydra and Nikto. |
| `rules/*.yml` | Data store (YAML) | A | ◐ | 8+ detection rules (`rules/auth/`, `rules/web/`). Each rule has a score from 0 to 100 and a full MITRE ATT&CK ID, and is validated against `rule_schema.json`. |
| **argus detect** | Container (CLI command) | A | ● parsers, ○ rule engine and CLI | Stages COLLECT + NORMALIZE + DETECT. It turns raw lines into ECS `Event`s, then runs the YAML rules to produce rule `Alert`s. Details in §3 and §5. |
| `events.jsonl` | Data store | - | - | One `Event.to_json()` per line, using ECS field names. This is the shared contract between Person A and Person B. |
| `alerts.jsonl` | Data store | - | - | Rule alerts (`detection_type=rule`). |
| `rejected.jsonl` | Data store | - | - | Every line that could not be parsed: file, line number and error. The path comes from `[ingestion] rejected_path`. |
| **argus train** | Container (CLI + scikit-learn) | B | ○ | Stage SUPERVISED TRAINING. Builds the same 5-minute feature windows as `argus analyze`, labels each window from `labels.csv`, splits the windows by time (earliest 70 % for training, latest 30 % held out for testing) and fits one Random Forest per log source. Details in §6 and §9. |
| `models/rf_*.joblib` | Data store (joblib + JSON metadata) | - | ○ | The trained models (`rf_auth.joblib`, `rf_web.joblib`) with a metadata file: feature list, training and test periods, scikit-learn version and the SHA-256 checksum of the model file. |
| **argus analyze** | Container (CLI command) | B | ● Z-score and Isolation Forest, ○ the rest | Stages ANALYTICS + ENRICHMENT: Z-score and Isolation Forest (unsupervised) and Random Forest (supervised) produce anomaly alerts; rule and anomaly alerts are deduplicated, then enriched with GeoIP. Details in §4 and §6. |
| `alerts.enriched.jsonl` | Data store | - | - | The final alert list: rule and anomaly alerts (AN-ZSCORE, AN-IFOREST, AN-RF), deduplicated, with country and ASN. |
| **lab/eval.py** | Container (Python + scikit-learn) | B (+ A per rule) | ○ | Stage EVALUATION. Compares the alerts with the ground truth on the held-out test period and prints precision, recall and F1 per detector: rules, Z-score, Isolation Forest and Random Forest. |
| **argus report** | Container (CLI + Jinja2) | B | ○ | Stage PRESENTATION. `reporting/html_report.py` fills `templates/report.html.j2`. |
| `report.html` | Data store | - | - | Written to `reports/` (gitignored) and opened in a browser. |
| `labels.csv` | Data store | Shared | ◐ | Ground truth written by the lab operator in `lab/ground_truth/`, with columns `source_ip, start_utc, end_utc, attack_type, tool`. It sits outside the Argus boundary because Argus never writes it; humans do. It is now used twice: as training labels (flow 7) and as the reference for evaluation (flow 18). |
| MaxMind GeoLite2 | External system | - | - | Country and ASN `.mmdb` files. |
| SOC analyst | Person | - | - | Reads the report and the metrics. |

### Data flows

| # | From → To | Label [format] | Artifact and meaning | Status |
|---|---|---|---|---|
| 1 | Target VM → argus detect | raw logs [auth.log, access.log, syslog] | The untrusted input. **Crosses the trust boundary.** | parsers ● |
| 2 | rules → argus detect | rule definitions [YAML] | Rules are read and schema-validated at start-up. | ○ |
| 3 | argus detect → events.jsonl | `Event.to_json()` [JSONL] | Every valid line becomes one ECS event. | `to_json` ●, writer ○ |
| 4 | argus detect → alerts.jsonl | `Alert.to_json()` [JSONL] | Rule hits. | ○ |
| 5 | argus detect → rejected.jsonl | bad lines [JSONL] | Malformed or hostile lines, kept for audit instead of crashing the run (open item 5). | syslog ●, auth/web to re-check |
| 6 | events.jsonl → argus train | training events [JSONL] | The events of the labelled lab captures. | ○ |
| 7 | labels.csv → argus train | ground truth [CSV] | Each window is labelled attack or normal from these intervals. | ○ |
| 8 | argus train → model store | trained model + checksum [joblib] | One model per log source, with its metadata and SHA-256. | ○ |
| 9 | events.jsonl → argus analyze | events [`load_events()`] | `analytics/features.py` reads the events. | ● |
| 10 | alerts.jsonl → argus analyze | rule alerts [alert loader] | Rule alerts are read back so they go through dedup and GeoIP too (open item 1). | ○ |
| 11 | model store → argus analyze | Random Forest model [joblib] | Loaded only after the checksum matches the metadata. | ○ |
| 12 | MaxMind → argus analyze | Country + ASN [geoip2] | Local file lookups. | ○ |
| 13 | argus analyze → alerts.enriched.jsonl | enriched alerts [JSONL] | Final alerts. | ○ |
| 14 | alerts.enriched.jsonl → argus report | alerts [JSONL] | What the report shows. | ○ |
| 15 | events.jsonl → argus report | evidence events [JSONL] | The raw events behind each alert, shown as evidence. | ○ |
| 16 | argus report → report.html | renders [HTML] | Jinja2 output. | ○ |
| 17 | report.html → SOC analyst | reads [browser] | | ○ |
| 18 | labels.csv → lab/eval.py | ground truth (test period) [CSV] | What really happened in the lab, restricted to the held-out test period. | ◐ |
| 19 | alerts.enriched.jsonl → lab/eval.py | alerts to score [JSONL] | What Argus said happened. | ○ |
| 20 | lab/eval.py → SOC analyst | P / R / F1 per detector [stdout / table] | The headline numbers for the final report: rules vs. Z-score vs. Isolation Forest vs. Random Forest. | ○ |

**Legend (bottom).** Shows the container and database shapes, the owner colours (A, B, shared, data artifact) and the dashed red trust boundary. The status marks ● ◐ ○ are written at the end of each description.

**Why flows go only one way.** No container calls another directly; each reads files the previous one wrote. That is the "file-based hand-off" of the plan. It also means the two team members can work in parallel against fixed file formats (the `Event` / `Alert` schema).

---

## 3. C4 Level 3 - Components of `argus detect` (Person A + shared)

![C4 L3 detect](diagrams/03_architecture_c4_level3_detect_components.png)

**Standard and why.** C4 level 3 zooms into one container and shows its main code modules ("components") and how they depend on each other. It is drawn only for containers with real internal logic: `detect` and `analyze`. `report` is only two modules, so the sequence diagram is enough for it.

### Elements

| Element | Real file / function | Owner | Status | Responsibility |
|---|---|---|---|---|
| `logs/` (inside the trust boundary) | input folder | - | - | Raw lines from the target VM; may be malformed or hostile. |
| `rules/auth/*.yml`, `rules/web/*.yml` | YAML | A | ◐ | The 8 plan rules: `ssh_bruteforce.yml` (SL-AUTH-001: 5 failures in 60 s, grouped by `source_ip`), `invalid_user.yml`, `success_after_failures.yml`, Password spraying, `dir_scanning.yml`, Suspicious HTTP requests, `repeated_404.yml`, `sensitive_paths.yml`. |
| **detect command** | `cli/main.py` (Typer) | Shared | ○ | Reads the CLI options and returns exit codes 0 (ok), 1 (run error) and 2 (bad arguments). |
| **load_config()** | `config.py` | Shared | ● | Reads `argus.toml` into a frozen `ArgusConfig` (`source_timezone`, `rejected_path`, windows, thresholds). |
| **Log parsers** | `ingestion/auth_parser.py` `parse_auth_line(line, *, reference, source_timezone)`, `ingestion/web_parser.py` `parse_web_line(line)`, `ingestion/syslog_parser.py` | A | ● | Turn one line into an `Event`, or into `None` when the line doesn't match. All timestamps are converted to UTC. |
| **Event / Alert model** | `models/schema.py` | Shared | ● | Validates every field (raises `SchemaError`), serialises with `to_ecs()` / `to_json()`, reads back with `Event.from_ecs()` / `from_json()`. |
| **Rule loader** | `detection/rule_loader.py` + `rule_schema.json` | A | ○ | Loads the YAML, validates it with `jsonschema`, and rejects bad rule files. |
| **Rule engine** | `detection/rule_engine.py` | A | ○ | Matches fields, counts per `group_by` within `window_seconds`, and builds `Alert(detection_type=rule)`. |
| **JSONL writer** | `export/jsonl.py` | Shared | ○ | One JSON object per line, UTF-8, LF line endings. |
| `events.jsonl`, `alerts.jsonl`, `rejected.jsonl` | output files | - | - | See §2. |

### Relationships

| # | Meaning |
|---|---|
| 1 | The CLI calls `load_config('argus.toml')`. |
| 2 | The parsers read raw lines from `logs/` (crossing the trust boundary). |
| 3 | The CLI feeds each line to a parser, along with `source_timezone` from the config (auth.log has no year and no zone). |
| 4 | The parser builds an `Event(...)`; the schema validates it. |
| 5 | A bad line goes to `rejected.jsonl`. |
| 6 | The rule loader reads the YAML files. |
| 7 | It hands the validated rules to the engine. |
| 8 | The engine receives the `Event`s. |
| 9 | The engine builds `Alert(...)` objects; their severity comes from `Severity.from_score`: 0-39 low, 40-69 medium, 70-89 high, 90-100 critical. |
| 10 | The model objects are serialised with `to_json()`. |
| 11 | The writer appends to `events.jsonl`. |
| 12 | The writer appends to `alerts.jsonl`. |

---

## 4. C4 Level 3 - Components of `argus analyze` (Person B + shared)

![C4 L3 analyze](diagrams/04_architecture_c4_level3_analyze_components.png)

**Standard and why.** Same notation as §3. The diagram shows the three detectors side by side on the same feature windows: two unsupervised (Z-score, Isolation Forest) and one supervised (Random Forest, planned). All three feed the same anomaly alert builder, so their alerts go through the same deduplication and GeoIP enrichment as the rule alerts.

### Elements

| Element | Real file / function | Owner | Status | Responsibility |
|---|---|---|---|---|
| `events.jsonl`, `alerts.jsonl` | inputs | - | - | Written by `argus detect`. |
| `models/rf_*.joblib` | input, written by `argus train` | - | ○ | One trained Random Forest per log source, with a metadata file (feature list, training and test periods, SHA-256). |
| **analyze command** | `cli/main.py` + `config.py` | Shared | ○ CLI, ● config | Options `--events`, `--alerts` and `-o`. `load_config()` supplies the window (`[detection] window_minutes = 5`), Z-score settings from `[analytics.zscore]` (threshold 3.0, at least 30 baseline windows, `MIN_RATIO_VOLUME` 5), Isolation Forest settings (`contamination 0.005`, `min_windows 30`, `n_estimators 200`, `random_state 42`), the Random Forest settings (planned `[analytics.random_forest]`: model path, threshold 0.5), `dedup_minutes 15`, and the GeoIP paths. |
| **Feature builder** | `analytics/features.py`: `load_events()`, `auth_features()`, `web_features()` | B | ● | One row per `source_ip` per 5-minute window, with the features `failed_count, success_count, distinct_users, failure_ratio` (auth) and `request_count, distinct_urls, ratio_4xx, count_404, ...` (web). The same function is used by `argus train`, so training and analysis always see identical features. |
| **Z-score detector** | `analytics/zscore.py`, `RULE_ID = "AN-ZSCORE"` | B | ● | Unsupervised. `fit_baseline()` learns the mean and standard deviation from normal windows. `detect()` keeps windows where z ≥ 3, with risk score `z_to_risk_score`: 50 at z = 3, 80 at z = 5, capped at 100. |
| **Isolation Forest detector** | `analytics/iforest.py`, `RULE_ID = "AN-IFOREST"` | B | ● | Unsupervised. `fit_model()` (scikit-learn, contamination 0.005, 200 trees, seed 42, threshold = `-offset_`). `detect()` returns `anomaly_score`, `top_feature` and `risk_score`. |
| **Random Forest classifier** | planned `analytics/random_forest.py`, `RULE_ID = "AN-RF"` (scikit-learn `RandomForestClassifier`) | B | ○ | Supervised. `load_model()` checks the SHA-256 of the model file against its metadata before loading it. `detect()` calls `predict_proba()` and keeps windows with attack probability p ≥ 0.5; risk score = 50 + 100 × (p − 0.5), so 50 at p = 0.5 and 100 at p = 1.0. `top_feature` is the most important feature of the model (`feature_importances_`). See §9. |
| **Anomaly alert builder** | plan wording "anomaly alerts"; no module name yet | B | ○ | Turns `detect()` rows plus the window's events into `Alert(detection_type=anomaly, rule_id=AN-ZSCORE / AN-IFOREST / AN-RF, score=risk_score)`. |
| **Alert loader** | plan 04-B; no module name yet | Shared | ○ | Reads `alerts.jsonl` back into `Alert` objects (open item 1). |
| **Deduplicator** | `analytics/dedup.py` | B | ○ | Alerts with the same `Alert.dedup_key` within 15 minutes become one alert, with an `argus.duplicate_count` counter (open item 2). |
| **GeoIP enricher** | `analytics/geoip.py` (geoip2) | B | ○ | Adds country (`geo_country_iso`) and ASN organisation (`as_org_name`). Private or reserved IPs are marked internal and not looked up (open item 3). |
| MaxMind GeoLite2 | `.mmdb` files | - | - | Local databases. |
| `alerts.enriched.jsonl` | output | - | - | Input of `argus report` and `lab/eval.py`. |

### Relationships

| # | Meaning |
|---|---|
| 1 | `load_events()` reads `events.jsonl` into a pandas DataFrame. |
| 2 | The CLI passes the window size (5 min) from the config. |
| 3, 4, 5 | The same feature windows (DataFrame) go to all three detectors. |
| 6 | The trained Random Forest is loaded from the model store (joblib), after the checksum check. |
| 7 | Z-score returns anomalous windows with `z_max` and `risk_score`. |
| 8 | Isolation Forest returns anomalous windows with `anomaly_score` and `risk_score`. |
| 9 | Random Forest returns attack windows with the attack probability and `risk_score`. |
| 10 | The alert loader reads the rule alerts. |
| 11 | Anomaly `Alert`s (all three models) go to dedup. |
| 12 | Rule `Alert`s go to dedup. |
| 13 | The deduplicated alerts go to GeoIP. |
| 14 | Country and ASN come from the `.mmdb` files. |
| 15 | The enriched alerts are written with `Alert.to_json()` to `alerts.enriched.jsonl`. |

---

## 5. Sequence 1 of 3 - `argus detect` (Person A)

![Sequence detect](diagrams/05_sequence_argus_detect.png)

**Standard and why.** UML 2.5 sequence diagrams show one scenario over time, top to bottom:

- **Lifelines.** Each participant is a box at the top and bottom, joined by a dashed vertical line.
- **Activation bars.** A thin rectangle on a lifeline shows when that participant is busy.
- **Messages.** A solid arrow is a request; a dashed arrow is a response.
- **Combined fragments.** `alt` is if / else, `opt` is an optional step, `loop` is repetition.
- **Numbering.** Every message is numbered (`autonumber`), so it can be referred to.
- **Grouping.** Participants are grouped in coloured boxes by owner (Person A, Person B, shared, storage), using the same colours as the C4 diagrams.

There are three phase diagrams instead of one giant diagram, one per command group, to keep each scenario readable.

**Participants are logical servers, not source files.** Following the review, every lifeline is a logical server (a service with one responsibility), as in the sequence diagrams of service-oriented and SIEM architectures. Messages describe operations, not function names. The servers are logical: in the current implementation all of them run inside one Python process per CLI command. The table below keeps the design traceable to the code; it is the only place where file names appear for §5-§8.

| Logical server | Responsibility | Implemented by (traceability only) | Owner | Status |
|---|---|---|---|---|
| **Interface Server** | Receives the command, checks the arguments, loads the configuration, orchestrates the other servers, returns exit codes 0 / 1 / 2 | `cli/main.py` (Typer) ○, `config.py` + `argus.toml` ● | Shared | ◐ |
| **Collection & Normalization Server** | Reads raw log lines, parses them, converts timestamps to UTC, validates them against the common event schema (ECS) | `ingestion/auth_parser.py`, `web_parser.py`, `syslog_parser.py`, `models/schema.py` (`Event`) | A | ● |
| **Detection Server** | Loads and validates the YAML rules, evaluates them on the events, builds rule alerts | `detection/rule_loader.py`, `rule_engine.py`, `rule_schema.json`, `models/schema.py` (`Alert`) | A | ○ |
| **Analytics Server (machine learning)** | Builds feature windows; runs Z-score and Isolation Forest (unsupervised) and Random Forest (supervised); trains the Random Forest | `analytics/features.py` ●, `zscore.py` ●, `iforest.py` ●, planned `random_forest.py` ○ | B | ◐ |
| **Alerting Server** | Turns anomalous windows into anomaly alerts, reads the rule alerts back, deduplicates | anomaly alert builder ○, alert loader ○, `analytics/dedup.py` ○ | B (loader shared) | ○ |
| **Enrichment Server** | Adds GeoIP country and ASN; marks private IPs as internal | `analytics/geoip.py` ○ | B | ○ |
| **Reporting Server** | Groups the alerts and renders the HTML report | `reporting/html_report.py` + `templates/report.html.j2` ○ (optional `dashboard/app.py`) | B | ○ |
| **Evaluation Server** | Scores every detector against the ground truth | `lab/eval.py` ○ | B (+ A per rule) | ○ |
| **Storage Server** | Holds configuration, rules, events, alerts, rejected lines, models and reports | `export/jsonl.py` ○ and the data files under `data/`, `models/`, `reports/`, `rules/` | Shared | ◐ |
| **Ground-truth store** | Holds the labelled attack intervals of the lab captures | `lab/ground_truth/labels.csv` | Shared | ◐ |
| **MaxMind GeoLite2** | External GeoIP database (local files) | `GeoLite2-Country.mmdb`, `GeoLite2-ASN.mmdb` | - | - |

Status marks on a server summarise its parts: ● all implemented, ◐ partly implemented, ○ planned.

**Participants (left to right).** SOC analyst (actor); Interface Server ◐ (shared); Collection & Normalization Server ● and Detection Server ○ (Person A); Storage Server ◐ (database symbol: configuration, rules, events, alerts, rejected lines).

### Steps

| # | Message | Explanation |
|---|---|---|
| 1 | argus detect (log folder, rule folder, output locations) | The analyst starts the command. |
| 2 | *alt invalid or missing arguments:* usage error, exit code 2 | Bad options are rejected before any work is done. |
| 3-4 | read run configuration → settings (source time zone, reject location, windows) | The configuration is read once at start-up. |
| 5 | load detection rules | The Interface Server asks the Detection Server to prepare the rules. |
| 6-7 | read rule definitions (YAML) → rule files | From the Storage Server. |
| 8 | validate each rule against the rule schema | Self-call. |
| 9 | *opt rule does not match the schema:* reject the rule, log the reason | A broken rule never reaches the evaluation. |
| 10 | validated rules (8+, MITRE-mapped) | Returned to the Interface Server. |
| 11 | collect log files (auth, web, syslog) with source time zone | auth.log has no year and no time zone, so the zone comes from the configuration. |
| 12 | *loop every line of every log file:* parse the line, convert the timestamp to UTC, validate it against the common event schema (ECS) | The trust-boundary control: every untrusted line is validated. |
| 13 | *alt line parsed and valid:* store normalized event (event store) | |
| 14 | *else no match or validation error:* store rejected line (file, line number, error) | Bad input is recorded for audit, not fatal (open item 5). |
| 15 | log a warning, continue the run | |
| 16 | normalized events | Returned to the Interface Server. |
| 17 | evaluate rules on the normalized events | |
| 18 | match fields and count per group key within the rule window (e.g. SL-AUTH-001: ≥ 5 failed logins from one IP in 60 s) | |
| 19 | build rule alert (rule ID, MITRE technique, score, severity, evidence) | Severity comes from the score: 0-39 low, 40-69 medium, 70-89 high, 90-100 critical. |
| 20 | store rule alerts (alert store) | |
| 21 | rule alert summary | |
| 22 | *alt unexpected run error (I/O, invalid configuration):* error message, exit code 1 | |
| 23 | *else success:* summary (events, rejects, alerts), exit code 0 | |

**Footer legend.** Status marks, plus "solid arrow = request, dashed arrow = response".

---

## 6. Sequence 2 of 3 - `argus train` and `argus analyze` (Person B)

![Sequence analyze](diagrams/06_sequence_argus_analyze.png)

**Participants (left to right).**
- **Detection engineer** (actor, phase 1) and **SOC analyst** (actor, phase 2).
- **Interface (shared):** Interface Server ◐.
- **Person B:** Analytics Server (machine learning) ◐, Alerting Server ○, Enrichment Server ○.
- **Storage / external:** Storage Server ◐ (events, labels, models, alerts) and MaxMind GeoLite2.

The two **dividers** split the diagram into two phases. Phase 1 (`argus train`, planned) runs once per labelled dataset. Phase 2 (`argus analyze`) runs on every new set of events and uses the model produced by phase 1.

**Note (yellow).** Lists the configuration values used by phase 2: window 5 min; Z-score threshold 3.0, minimum 30 baseline windows, `MIN_RATIO_VOLUME` 5; Isolation Forest contamination 0.005, minimum 30 windows, 200 trees, seed 42; Random Forest probability threshold 0.5; dedup 15 min.

### Steps

| # | Message | Explanation |
|---|---|---|
| 1 | argus train (events, ground-truth labels, model location) | Phase 1, started by the detection engineer after a labelled lab capture. |
| 2 | train the Random Forest classifier | |
| 3-4 | read events and ground-truth labels → events, labelled attack intervals | Labels come from `labels.csv` (baseline, Hydra and Nikto captures). |
| 5 | build 5-minute feature windows per source IP; label = attack if the window overlaps a labelled interval, else normal | Same feature builder as phase 2, so the features are identical at training and analysis time. |
| 6 | split by time: earliest 70 % = training, latest 30 % = held-out test | A chronological split, not a random one, so that no window from the future is used to train (no leakage). |
| 7 | *alt fewer than 30 training windows or a single class:* no model (warning) | Safe failure: without enough labelled data no model is written. |
| 8 | *else:* fit Random Forest (200 trees, seed 42, class weight balanced), one model per log source | `class_weight="balanced"` compensates for attack windows being much rarer than normal ones. |
| 9 | store model + metadata (features, periods, checksum) | joblib file plus metadata, including the SHA-256 of the model file. |
| 10 | model summary (feature importances, test period) | |
| 11 | training summary, exit code 0 (1 on error) | |
| 12 | argus analyze (events, rule alerts, output location) | Phase 2, started by the SOC analyst. |
| 13 | score the events | |
| 14-15 | read normalized events → events | Lines with bad JSON are skipped. |
| 16 | build feature windows (one row per source IP per 5 min) | |
| 17 | *loop for each log source (auth, web); alt fewer than 30 normal baseline windows:* skip Z-score and Isolation Forest (warning) | Safe failure: no baseline means no unsupervised alerts, not a crash. Baseline windows come from the normal-only capture (open item 4). |
| 18 | *else:* Z-score (unsupervised) ●: learn mean and standard deviation, flag windows with z ≥ 3.0 | AN-ZSCORE. |
| 19 | Isolation Forest (unsupervised) ●: fit 200 trees (contamination 0.005), flag isolated windows | AN-IFOREST. |
| 20 | load trained Random Forest model | From the model store. |
| 21 | *alt model missing or checksum mismatch:* skip Random Forest (warning) | A joblib file can execute code when loaded, so a file whose checksum does not match its metadata is never loaded. |
| 22 | *else:* Random Forest (supervised) ○: predict attack probability p per window, flag p ≥ 0.5 | AN-RF. |
| 23 | anomalous windows (AN-ZSCORE, AN-IFOREST, AN-RF) with risk score and top feature | Returned to the Interface Server. |
| 24 | build anomaly alerts and merge with rule alerts | |
| 25-26 | read rule alerts → rule alerts | Alert loader (open item 1). |
| 27 | turn anomalous windows into anomaly alerts (evidence events attached) | `detection_type=anomaly` for all three models (open item 11). |
| 28 | deduplicate: same rule + same source IP within 15 min → one alert with first / last time and duplicate count | Reduces alert fatigue (open item 2). |
| 29 | deduplicated alerts | |
| 30 | enrich alerts with GeoIP | |
| 31 | *loop each alert, alt source IP is private or reserved:* mark as internal, no lookup | Lab IPs such as 192.168.56.x are private. |
| 32-33 | *else public IP:* country + ASN lookup (local database) → ISO country, ASN, organization | No network call at run time. |
| 34 | enriched alerts | |
| 35 | store enriched alerts (rule + AN-ZSCORE + AN-IFOREST + AN-RF) | Written to the enriched alert store. |
| 36 | *alt run error (missing input, unreadable GeoIP database):* error message, exit code 1 | |
| 37 | *else success:* summary, exit code 0 | |

Exit code 2 (bad arguments) works exactly as in Sequence 1 for both commands and is left out here to keep the diagram small.

---

## 7. Sequence 3 of 3 - `argus report` and detection evaluation (Person B)

![Sequence report and eval](diagrams/07_sequence_argus_report_and_evaluation.png)

**Participants (left to right).**
- **SOC analyst** (actor).
- **Interface (shared):** Interface Server ◐.
- **Person B (per-rule evaluation: Person A):** Reporting Server ○ and Evaluation Server ○.
- **Storage:** Storage Server ◐ (events, alerts, reports) and Ground-truth store ◐ (labelled attack intervals).

The two **dividers** (`argus report`, `Detection evaluation`) split the diagram into its two independent phases.

### Steps

| # | Message | Explanation |
|---|---|---|
| 1 | argus report (events, enriched alerts, output location) | |
| 2 | build the HTML report | |
| 3-4 | read normalized events and enriched alerts → events, alerts | |
| 5 | group alerts by severity, detection type (rule or model), MITRE tactic, country / ASN; attach the evidence events | The sections of the report. Model alerts are identified by their rule ID (AN-ZSCORE, AN-IFOREST, AN-RF). |
| 6 | render the HTML template | Jinja2. |
| 7-8 | store the HTML report → report location | |
| 9 | *alt input missing or unreadable:* error message, exit code 1 | |
| 10 | *else success:* report written, exit code 0 | |
| 11 | open the HTML report in a browser | |
| 12 | *opt optional stretch goal (first on the cut list):* interactive dashboard on the enriched alerts | Drawn as `opt` because it may be cut. |
| 13 | run the evaluation on the lab dataset | |
| 14-15 | read labelled attack intervals (source IP, start, end, attack type, tool) → ground truth | |
| 16-17 | read rule alerts and enriched alerts (rule + three models) → alerts | |
| 18 | restrict every detector to the held-out test period (the latest 30 %, never seen by the Random Forest in training) | All four detectors are scored on the same period, so the comparison is fair and the supervised model is not scored on its own training data. |
| 19 | mark each alert / window as true or false positive by source IP and time overlap with a label | |
| 20 | compute precision, recall and F1 per detector | scikit-learn `precision_recall_fscore_support`. |
| 21 | comparison table: precision, recall, F1 for YAML rules (per rule), Z-score, Isolation Forest and Random Forest | Per-rule figures are Person A's part; the model comparison is Person B's. |

---

## 8. UML use case diagram

![Use case](diagrams/08_use_case_argus.png)

**Standard and why.** UML 2.5 use case diagram, laid out the usual way:

- one rectangle, the **system boundary** "Argus";
- all **human actors** (people who start a use case to get value) in one column on the **left** of the boundary;
- all **supporting systems** (systems Argus uses) in one column on the **right**, marked `<<system>>`;
- nothing above or below the boundary;
- use case names in **verb + noun** form (UC1-UC16), with plain functional names only: no file names, paths or code identifiers;
- **plain lines** for associations;
- **dashed arrows** for `<<include>>` (always part of the base use case; the arrow points to the included one) and `<<extend>>` (an optional or exceptional variant; the arrow points to the base use case).

The colour of each oval shows the owner, and the mark shows the status.

**Why the attacker is not an actor here.** In UML, an actor is someone or something that interacts *with the system*. The attacker never touches Argus; the lab operator runs Hydra and Nikto, and Argus only reads the resulting logs. The attacker therefore appears only in the C4 context diagram (§1). For the same reason the target VM is linked only to the use case that reads its logs (UC2); generating the lab traffic happens outside Argus.

### Actors

| Actor | Side | Who |
|---|---|---|
| SOC analyst | left, primary | Runs detection, analysis, reporting and evaluation; reads the results. |
| Detection engineer | left, primary | Writes rules, sets thresholds and trains the supervised model (both team members). |
| Lab operator | left, primary | Runs the VMs and the baseline, Hydra and Nikto captures, and writes the ground-truth labels. |
| Developer | left, primary | Changes code through reviewed pull requests. |
| Ubuntu target VM `<<system>>` | right, secondary | Source of the logs. |
| MaxMind GeoLite2 `<<system>>` | right, secondary | GeoIP data. |
| GitHub Actions `<<system>>` | right, secondary | Runs CI. |

### Use cases

| ID | Name | Owner | Status | What it covers |
|---|---|---|---|---|
| UC1 | Detect threats in logs | A | ○ | Sequence 1 as a whole. |
| UC2 | Normalize log lines to common events | A | ● | Parsing, UTC timestamps, ECS validation. |
| UC3 | Apply detection rules | A | ○ | YAML rules → rule alerts. |
| UC4 | Record malformed line | A | ◐ | Syslog done; auth and web to re-check (open item 5). |
| UC5 | Analyze anomalies | B | ○ | Sequence 2, phase 2, as a whole. |
| UC6 | Score windows with unsupervised models (Z-score, Isolation Forest) | B | ● | AN-ZSCORE, AN-IFOREST. |
| UC7 | Classify windows with supervised model (Random Forest) | B | ○ | AN-RF. **New.** |
| UC8 | Deduplicate alerts | B | ○ | 15-minute merge. |
| UC9 | Enrich alerts with GeoIP | B | ○ | Country + ASN. |
| UC10 | Mark private IP as internal | B | ○ | Variant of UC9 for private addresses. |
| UC11 | Generate HTML report | B | ○ | Sequence 3, first half. |
| UC12 | Evaluate detection accuracy | B | ○ | Sequence 3, second half. |
| UC13 | Train supervised model | B | ○ | Sequence 2, phase 1. **New.** |
| UC14 | Configure rules and thresholds | Shared | ◐ | Writing YAML rules (A) and tuning the configuration (both). |
| UC15 | Capture labelled lab dataset | Shared | ◐ | Baseline shared, Hydra A, Nikto B; ground-truth labels. |
| UC16 | Validate code change (review + CI) | Shared | ● | CI workflow, CODEOWNERS, review. |

### Relationships

| Relationship | Type | Meaning |
|---|---|---|
| SOC analyst — UC1, UC5, UC11, UC12 | association | The analyst starts these. |
| Detection engineer — UC13, UC14 | association | Training the model and configuring the detection. |
| Lab operator — UC15 | association | |
| Developer — UC16 | association | |
| UC2 — Ubuntu target VM ("reads logs") | association | The raw log lines come from the VM. |
| UC9 — MaxMind ("lookups") | association | |
| UC16 — GitHub Actions ("runs CI") | association | |
| UC1 → UC2 | `<<include>>` | Detecting always normalizes first. |
| UC1 → UC3 | `<<include>>` | Detecting always applies the rules. |
| UC4 → UC2 | `<<extend>>` | Only when a line is malformed. |
| UC5 → UC6, UC7, UC8, UC9 | `<<include>>` | Analysis always scores with the unsupervised models, classifies with the supervised model, deduplicates and enriches. When no trained model exists, UC7 ends with a warning and no AN-RF alerts. |
| UC10 → UC9 | `<<extend>>` | Only when the source IP is private. |
| UC12 → UC15 | `<<include>>` | Evaluation needs a labelled lab dataset. |
| UC13 → UC15 | `<<include>>` | Training needs a labelled lab dataset. |

**Legend (bottom right).** Owner colours, status marks, and the line meanings.

**Layout.** Invisible layout links keep the four human actors in the left column and the three systems in the right column, so no element sits above or below the boundary.

---

## 9. Supervised model: Random Forest classifier (planned)

Argus has two **unsupervised** models (Z-score, Isolation Forest). They learn what normal traffic looks like and flag anything that deviates, without needing labels. The review asked for one **supervised** model as well. A supervised model learns from examples that are labelled "attack" or "normal", so it recognises the attack patterns of the lab directly.

### Where it sits and why there

| Option | Decision |
|---|---|
| In `argus detect`, next to the YAML rules | Rejected. `detect` is Person A's deterministic, rule-based stage. Mixing a trained model into it would blur the rule / model comparison that the evaluation is meant to show. |
| In the evaluation step | Rejected. The evaluation measures detectors; it should not be one. |
| **In `argus analyze`, next to Z-score and Isolation Forest** | **Chosen.** The model uses the same 5-minute feature windows as the two unsupervised models, so no new feature code is needed. Its alerts (AN-RF) go through the same anomaly alert builder, deduplication and GeoIP enrichment, and the evaluation can compare all three models on equal terms. Training is a separate command (`argus train`), so analysis only loads a finished model. |

### Design

| Aspect | Design |
|---|---|
| Model | scikit-learn `RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced")`, one model per log source (auth, web), like the unsupervised models. |
| Input features | The existing window features from `analytics/features.py` (auth: `failed_count, success_count, distinct_users, failure_ratio`; web: `request_count, distinct_urls, ratio_4xx, count_404, ...`). |
| Labels | A window is **attack** (1) when its `source_ip` and time range overlap an interval in `labels.csv`, otherwise **normal** (0). The baseline capture provides normal windows; the Hydra and Nikto captures provide attack windows. |
| Train / test split | Chronological: the earliest 70 % of the windows train the model, the latest 30 % are held out for testing. A random split would put neighbouring windows of the same attack in both sets and inflate the scores (data leakage). |
| Minimum data | At least 30 training windows and both classes present; otherwise no model is written and a warning is logged (same safe-failure pattern as the other models). |
| Training step | `argus train` (planned): reads events and labels, builds and labels the windows, splits, fits and stores the model. |
| Persistence | `models/rf_auth.joblib`, `models/rf_web.joblib` (joblib) plus a JSON metadata file: feature list, training and test periods, scikit-learn version, SHA-256 of the model file. `models/` is gitignored like the other generated data. |
| Loading | `argus analyze` recomputes the SHA-256 and loads the model only if it matches the metadata. joblib files are pickles and can execute code when loaded, so only models produced locally by `argus train` are trusted. |
| Output | Windows with attack probability p ≥ 0.5 (configurable) become anomaly alerts with `rule_id = AN-RF`, risk score 50 + 100 × (p − 0.5) (50 to 100), and `top_feature` taken from `feature_importances_`. |
| Configuration | Planned section `[analytics.random_forest]` in `argus.toml`: `n_estimators = 200`, `random_state = 42`, `class_weight = "balanced"`, `threshold = 0.5`, `train_fraction = 0.7`, `min_windows = 30`, `model_dir = "models"`. |
| Evaluation | `lab/eval.py` scores rules, Z-score, Isolation Forest and Random Forest on the same held-out test period, with precision, recall and F1 per detector. |
| Owner | Person B (analytics). |

### Why Random Forest

| Reason | Explanation |
|---|---|
| Fits the data | The features are a small table of numbers per window. Tree ensembles are among the strongest and most reliable methods for this kind of tabular data. |
| Works with little data | Lab datasets are small. A Random Forest needs almost no tuning and averages many trees, which limits overfitting. |
| Handles imbalance | Attack windows are rare compared with normal windows; `class_weight="balanced"` corrects for this. |
| Explainable | `feature_importances_` shows which features drive the decision (for example `failed_count` for SSH brute force), which an analyst can check in the alert. |
| No scaling needed | Unlike logistic regression or SVM, trees do not need normalised features. |
| Reproducible and already available | Fixed seed (42), and scikit-learn is already a project dependency (Isolation Forest). |
| Complements the unsupervised models | The unsupervised models can flag new, unseen behaviour; the supervised model recognises known attack patterns with fewer false positives. Showing both kinds side by side is the comparison the evaluation reports. |

Alternatives considered: logistic regression (linear only, needs scaling), support vector machine (needs scaling, harder to explain), gradient boosting (more hyperparameters, higher overfitting risk on small data), neural networks (need far more labelled data).

---

## Module status on main @ 9b22c88

| Path | Owner | Status | Role in the final design |
|---|---|---|---|
| `src/argus/models/schema.py` | Shared | ● impl | `Event` (`to_ecs`, `to_json`, `from_ecs`, `from_json`, merged in PR #13), `Alert`, `MitreTechnique`, `Severity.from_score`, `DetectionType`, `Outcome`, `SchemaError` |
| alert loader (plan 04-B) | Shared | ○ planned | Reads `alerts.jsonl` back into `Alert` objects. The plan doesn't give a module name |
| `src/argus/config.py` + `argus.toml` | Shared | ● impl | `load_config()` returns `ArgusConfig`. Sections: `[ingestion]`, `[detection]`, `[analytics.zscore]`, `[analytics.iforest]`, `[geoip]` |
| `src/argus/cli/` -> `cli/main.py` | Shared | ◐ skeleton -> ○ planned | Typer commands `detect`, `analyze`, `report`. Exit codes 0 / 1 / 2 |
| `src/argus/export/` -> `jsonl.py`, `ocsf.py` | Shared | ◐ skeleton -> ○ planned | JSONL read and write. OCSF export is on the cut list |
| `src/argus/ingestion/auth_parser.py` | A | ● impl | `parse_auth_line()`, dataset `system.auth` |
| `src/argus/ingestion/web_parser.py` | A | ● impl | `parse_web_line()`, dataset `apache.access` |
| `src/argus/ingestion/syslog_parser.py` | A | ● impl | dataset `syslog`, writes `[ingestion] rejected_path` |
| `src/argus/detection/` -> `rule_loader.py`, `rule_engine.py`, `rule_schema.json` | A | ◐ skeleton -> ○ planned | Loads YAML, validates it with jsonschema, evaluates threshold, window and group_by, and produces rule `Alert`s |
| `rules/auth/`, `rules/web/` -> 8+ YAML rules | A | ◐ skeleton -> ○ planned | `ssh_bruteforce.yml` (SL-AUTH-001), `invalid_user.yml`, `success_after_failures.yml`, password spraying, `dir_scanning.yml`, suspicious HTTP requests, `repeated_404.yml`, `sensitive_paths.yml` |
| `src/argus/analytics/features.py` | B | ● impl | `load_events`, `auth_features`, `web_features` (per IP, 5-minute windows) |
| `src/argus/analytics/zscore.py` | B | ● impl | `fit_baseline`, `detect`, AN-ZSCORE |
| `src/argus/analytics/iforest.py` | B | ● impl | `fit_model`, `detect`, AN-IFOREST, contamination 0.005 |
| `src/argus/analytics/random_forest.py` (name proposed) | B | ○ planned | Supervised Random Forest: `train_model`, `save_model`, `load_model` (SHA-256 check), `detect`, AN-RF (§9) |
| `argus train` command + `[analytics.random_forest]` in `argus.toml` | B (CLI shared) | ○ planned | Trains and stores the Random Forest per log source; time-based 70 / 30 split |
| `models/` (gitignored) | B | ○ planned | `rf_auth.joblib`, `rf_web.joblib` + JSON metadata |
| anomaly alert builder | B | ○ planned | Turns `detect()` rows into `Alert(detection_type=anomaly)`. The plan doesn't give a module name |
| `src/argus/analytics/dedup.py` | B | ○ planned | Merges alerts with the same `dedup_key` within 15 minutes |
| `src/argus/analytics/geoip.py` | B | ○ planned | Country and ASN lookups via geoip2; private IPs are marked internal |
| `src/argus/reporting/` + `templates/` -> `html_report.py`, `report.html.j2` | B | ◐ skeleton -> ○ planned | Writes `report.html` with Jinja2 |
| `dashboard/app.py` | B | ○ planned | Optional stretch goal, first on the cut list |
| `lab/synthetic/gen_synthetic_events.py`, `demo_anomaly.py` | B | ● impl | Synthetic `events.jsonl` + `labels.csv`, and the visual demo |
| `lab/baseline/` | Shared | ○ planned | Normal-only capture |
| `lab/hydra/` | A | ◐ skeleton | SSH brute-force lab |
| `lab/nikto/` | B | ◐ skeleton | Web-scan lab |
| `lab/ground_truth/` -> `labels.csv` | Shared | ◐ skeleton | Columns: source_ip, start_utc, end_utc, attack_type, tool |
| `lab/eval.py` | B (+ A per-rule) | ○ planned | Precision, recall and F1 on the held-out test period: rules vs. Z-score vs. Isolation Forest vs. Random Forest |
| `tests/unit/{models,ingestion,analytics}`, `tests/unit/test_config.py` | Both | ● impl | Unit tests, including `test_config_sync.py` |
| `tests/unit/{detection,reporting}`, `tests/fixtures/logs/`, `tests/integration/` | Both | ◐ skeleton | `tests/integration/test_pipeline.py` is planned |
| `.github/workflows/ci.yml`, `CODEOWNERS`, PR template, README | Shared | ◇ live (per plan v4) | pytest + uv on every push and PR, coverage at least 70% |
| `security.yml` (bandit, pip-audit), ruff + mypy in CI, `dependabot.yml`, docs (`user_manual.md`, `architecture.md`, `report/`) | Shared | ◇ planned (week 5-6) | CodeQL is on the cut list |

---

## Open items: where the code and the plan still differ

`Event.from_ecs` / `from_json` are merged (PR #13), and the skeleton packages are confirmed, so those items are closed. These are still open:

1. **No alert loader.** Plan 04-B promised an alert loader next to `Event.from_ecs`. `Alert` still has only `to_ecs` / `to_json`, and `Alert.to_ecs()` stores only `argus.event_ids`, not the events. So the loader has to join each alert back to `events.jsonl` (or the schema has to change by agreement).
2. **No dedup counter field.** Dedup is supposed to add `argus.duplicate_count`, and to keep the first and last timestamps. `Alert` has no such field: `start` / `end` are computed from the events, and `event_count` is the length of the events list. This needs a schema change by agreement.
3. **No "internal" GeoIP marker.** GeoIP must mark private IPs as internal and look up the ASN. `Alert` has only `geo_country_iso` (which must be 2 letters) and `as_org_name`. There's no field for "internal" and none for the ASN number.
4. **No baseline input to `analyze`.** Both unsupervised models train on normal-only windows. The plan's `argus analyze --events --alerts -o` has no input for a baseline. (The supervised model is loaded from the model store, see §9.) Today the demo splits normal windows out using `labels.csv`.
5. **Rejected lines.** The plan says every parser writes bad lines to `rejected.jsonl`. `syslog_parser` writes to `rejected_path`. In the copy reviewed here, `auth_parser` and `web_parser` log a warning and return `None`; this should be re-checked on main after Rayen's parser fixes.
6. **File name.** The plan says `analytics/isolation_forest.py`. The real module is `analytics/iforest.py`. The plan should be updated.
7. **Window units.** `features.DEFAULT_WINDOW = "5min"` is a string, while `argus.toml [detection] window_minutes = 5` is a number. The CLI has to convert one into the other.
8. **Contamination in the plan text.** The plan's anomaly section still says "for example contamination 0.01". The agreed value on main is 0.005.
9. **Features don't use the typed loader.** `features.load_events()` reads plain JSON dicts and doesn't call `Event.from_json()`, so nothing is validated on the analytics side.
10. **Two rules have no file name.** The plan names only some rule files. "Password spraying" and "Suspicious HTTP requests" have no file name yet, so the diagrams use the plan's wording for them.
11. **Detection type of the supervised model.** `DetectionType` has `rule` and `anomaly`. AN-RF alerts use `detection_type=anomaly` for now and are told apart by their rule ID. A separate value (for example `ml`) would be a schema change and needs agreement with Rayen.
12. **New command and configuration section.** `argus train` and `[analytics.random_forest]` are not in plan v4. The plan, `argus.toml` and `test_config_sync.py` have to be updated together, by agreement.
13. **Size of the labelled dataset.** The Random Forest needs enough attack windows in both the training and the test period. With small lab captures the scores are indicative only; a time-series cross-validation (`TimeSeriesSplit`) can be added if the test period is too small.
14. **Labels used twice.** `labels.csv` is used both to train and to evaluate. The evaluation must use only the held-out test period for every detector, otherwise the Random Forest would be scored on its own training data.
