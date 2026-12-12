# Argus: A Lightweight Log-Based SIEM and Intrusion Detection System

**Project report (ARG-65)**

| | |
|---|---|
| **Authors** | Rami Boubakri, Rayen Haouas |
| **Institution** | TEK-UP University of Digital Sciences, Ariana, Tunisia |
| **Programme** | Engineer's Degree in Security of Computer Systems and Networks |
| **Project** | Argus: lightweight SIEM and intrusion detection system in Python 3.11 |
| **Repository** | Rami-Boubakri/Argus (private GitHub repository) |
| **Project management** | Jira Scrum project ARG, six sprints, closing on 2026-12-12 |
| **Date** | December 2026 |

---

## Abstract

Security monitoring in small organisations and teaching laboratories is often either absent or delegated to heavyweight Security Information and Event Management (SIEM) platforms whose operational cost exceeds the value they deliver at that scale. This report presents Argus, a lightweight, offline, command-line SIEM and intrusion detection system written in Python 3.11. Argus ingests Linux authentication logs, Apache access logs and syslog, normalises every record to an Elastic Common Schema (ECS) compatible event model, and applies four complementary detection layers: eight declarative YAML rules mapped to MITRE ATT&CK, an unsupervised Z-score detector, an unsupervised Isolation Forest and a supervised Random Forest classifier. Alerts from all layers are unified, deduplicated, enriched with local GeoIP data and presented in a self-contained HTML report, an optional local dashboard and an optional OCSF 1.10.0 export. The system was developed by a two-person team over six Scrum sprints with strict quality gates (strict static typing, security linting, dependency auditing and approximately 1,900 automated tests at about 99% coverage). An isolated virtual laboratory was built to produce normal and attack traffic. Three captures were recorded, validated and labelled: a normal baseline, an SSH brute-force burst produced with Hydra and a web vulnerability scan produced with Nikto. On the held-out test windows of these real captures (32 windows, 3 of them attack windows), the combined rules flagged all three attack windows without a false positive, the Z-score detector flagged all three with one false positive, and the Isolation Forest and the Random Forest each flagged two of the three without a false positive. Because only three attack windows exist, these results illustrate the behaviour of the detectors on real traffic and are not estimates of general detection performance.

---

## Table of contents

1. Introduction and problem statement
2. Objectives and scope
3. Related work and positioning
4. System architecture
5. Detection layers
6. Enrichment, reporting and export
7. Laboratory and captures
8. Evaluation method and results
9. Implementation, quality assurance and project management
10. Limitations and future work
11. Conclusion
12. References
13. Appendix A: CLI command summary
14. Appendix B: Ground-truth label schema

---

## 1. Introduction and problem statement

Logs are the primary evidence of what happens on a server. An SSH daemon records every failed and successful login in its authentication log; a web server records every request, its status code and its user agent in its access log. Attacks such as password brute forcing and automated web vulnerability scanning leave characteristic traces in these files: bursts of failures from one source, enumeration of many user names, sequences of requests to non-existent or sensitive paths, and abnormal proportions of client errors.

Commercial and open-source SIEM platforms collect, normalise and correlate such logs at scale. They are, however, designed for enterprise deployments with dedicated infrastructure, a storage backend, a search engine and a team to operate them. For a small server, a teaching laboratory or a security student who wants to understand how detection works end to end, these platforms are opaque and expensive to run. At the other extreme, ad hoc scripts based on regular expressions are cheap but brittle: they lack a common data model, they cannot be tested systematically, and they rarely quantify how well they detect attacks.

The problem addressed by this project is therefore the following: **how can a small team build a transparent, reproducible and measurable log-based detection pipeline that follows the architecture and conventions of professional SIEM products, yet runs as a single offline command-line tool?** The answer proposed is Argus, whose name refers to the many-eyed watchman of Greek mythology.

Three requirements shape the design. First, the pipeline must be explainable: every alert must be traceable to a rule or a model, a feature, a time window and the original log lines. Second, it must be measurable: detection quality must be expressed in precision, recall and F1 against a labelled ground truth, rather than asserted. Third, it must be safe and reproducible: no network access at analysis time, no execution of untrusted content, deterministic models, and integrity checks on persisted artifacts.

## 2. Objectives and scope

### 2.1 Objectives

The project set out to:

- normalise heterogeneous Linux and web server logs into one validated event schema aligned with ECS;
- detect SSH brute force, password spraying, user enumeration, directory scanning and suspicious web requests with declarative, versioned rules mapped to MITRE ATT&CK techniques;
- complement the rules with statistical and machine-learning detectors able to flag behaviour that no rule anticipates, including one supervised model trained on labelled laboratory data;
- unify, deduplicate and enrich all alerts, and present them in a readable, self-contained report;
- build an isolated laboratory that generates normal and attack traffic with a documented ground truth;
- evaluate every detection layer, and every individual rule, with standard metrics on held-out data;
- apply the engineering practices of a professional security team: code review, continuous integration, static typing, security linting, dependency auditing and documented definitions of ready and done.

### 2.2 Scope

Argus is a batch tool. It processes log files that have already been copied from the monitored host; it does not ship logs in real time, does not act as an agent on the monitored host and does not block traffic. It supports three log sources (OpenSSH via auth.log, Apache combined access logs and syslog) and is evaluated on two attack families: SSH password brute force (Hydra) and web vulnerability scanning (Nikto). The project specification, including functional requirements (FR-*) and acceptance tests (AT-*), is maintained in docs/specifications/Argus_Specifications.pdf.

Two features were placed on a "cut list" of optional deliverables, to be built only if the core was complete: an interactive alerts dashboard (ARG-68) and an OCSF export (ARG-69). Both were delivered in the final sprint and are described in Section 6.

### 2.3 Team and ownership

The work was split along the data flow so that both members could work in parallel against a fixed file contract:

| Role | Member | Responsibilities |
|---|---|---|
| Person A | Rayen Haouas | Log parsers, YAML rule format and rules, rule engine, the argus detect command, Hydra laboratory scenario, per-rule evaluation |
| Person B | Rami Boubakri | Feature windows, Z-score, Isolation Forest, Random Forest, anomaly alerts, deduplication, GeoIP enrichment, HTML report, dashboard, Nikto laboratory scenario, detector evaluation, OCSF export |
| Shared | Both | ECS event and alert schema, CLI conventions, configuration, JSONL export, baseline laboratory, ground truth, continuous integration |

## 3. Related work and positioning

Classic network intrusion detection systems such as Snort, Suricata and Zeek inspect packets on the wire. Host-based systems such as OSSEC and Wazuh run agents that parse logs on each host and forward them to a manager. Full SIEM platforms such as the Elastic Stack, Splunk and Microsoft Sentinel centralise logs from many sources, normalise them and run correlation rules and analytics over a searchable store. All of these follow a common pipeline: collect, normalise, detect, enrich, alert and present.

Argus deliberately reproduces this pipeline at a small scale rather than competing with these products. Its originality lies in three choices. It is **offline and file-based**: each stage is a command that reads files and writes files, so every intermediate result can be inspected, versioned and replayed. It **combines rules and models in one alert stream**, so that signature-based and anomaly-based detection are compared on equal terms. And it **builds evaluation into the product**, with a ground-truth format and metrics per detector and per rule.

Three industry standards were adopted to keep the outputs interoperable. The **Elastic Common Schema** provides the field names of events and alerts (for example source.ip, user.name, url.path, http.response.status_code), with project-specific fields under the argus.* prefix. **MITRE ATT&CK** provides the technique identifiers attached to every rule and anomaly alert, such as T1110 (Brute Force), T1110.003 (Password Spraying) and T1595 (Active Scanning). The **Open Cybersecurity Schema Framework (OCSF)** is offered as an optional interchange format so that Argus findings can be consumed by tools that speak OCSF. Architecture documentation follows the **C4 model** and UML 2.5, and the data-flow view applies the trust-boundary conventions of the OWASP threat modelling guidance.

## 4. System architecture

### 4.1 System context

![C4 Level 1: system context](diagrams/01_architecture_c4_level1_system_context.png)

*Figure 1. C4 Level 1 system context: Argus, its users (SOC analyst, detection engineer), the laboratory attacker and target, MaxMind GeoLite2 and GitHub Actions.*

At the highest level, Argus is a single software system used by two kinds of people. The **SOC analyst** runs the commands and reads the report and metrics. The **detection engineer** writes rules, tunes thresholds, operates the laboratory, writes the ground truth and trains the supervised model. Argus never communicates with the attacker: it only sees the logs that the attack leaves on the target virtual machine. The only other external dependencies are the local MaxMind GeoLite2 database files, read without any network call, and GitHub, which hosts the code, enforces review through CODEOWNERS and runs continuous integration.

### 4.2 Containers and data flows

![C4 Level 2: containers](diagrams/02_architecture_c4_level2_containers.png)

*Figure 2. C4 Level 2 container view: the Argus pipeline with numbered data flows 1 to 20 and the laboratory trust boundary.*

Each CLI command is a container in the C4 sense: it runs as its own process and hands its results to the next stage only through files. The pipeline is:

1. **argus detect** (collect, normalise, detect) reads raw logs and the YAML rules, and writes events.jsonl, alerts.jsonl and rejected.jsonl.
2. **argus train** (supervised training) reads the events and labels.csv, builds labelled feature windows, splits them chronologically and stores one Random Forest model per log source with its metadata and SHA-256 checksum.
3. **argus analyze** (analytics and enrichment) reads the events, the rule alerts and the stored models, runs the three anomaly detectors, deduplicates all alerts, enriches them with GeoIP and writes alerts.enriched.jsonl.
4. **argus report** (presentation) renders events and enriched alerts into report.html.
5. **argus export** (interchange) converts events and enriched alerts into OCSF JSON Lines.
6. The **evaluation** stage scores every detector and every rule against the ground truth on the held-out period.

The file-based hand-off has two benefits. It decouples the two team members, who only needed to agree on the Event and Alert formats; and it makes every flow auditable, since each arrow in Figure 2 corresponds to a concrete artifact on disk.

The diagram also draws a **trust boundary** around the laboratory zone. Raw log lines are untrusted input: they may be truncated, malformed or deliberately crafted by an attacker, for example a user name containing control characters. Flow 1, the only flow crossing this boundary, is therefore subject to strict parsing and schema validation. A line that cannot be parsed or validated is never silently dropped and never crashes the run; it is written to rejected.jsonl with its file, line number and error, so that it remains available for audit.

### 4.3 Components of argus detect

![C4 Level 3: detect components](diagrams/03_architecture_c4_level3_detect_components.png)

*Figure 3. C4 Level 3 components of argus detect: configuration loader, log parsers, Event/Alert model, rule loader, rule engine and JSONL writer.*

The detect command loads argus.toml into a frozen configuration object, routes each input file to the matching parser and passes each line through it. The authentication parser receives the configured source time zone because classic auth.log lines carry neither a year nor a time zone; all timestamps are converted to UTC. Every parsed record is instantiated as an Event, whose constructor validates every field and raises a schema error on violation. The rule loader reads the YAML files, validates them against a JSON Schema and refuses malformed rules; the rule engine then evaluates them over the event stream and builds Alert objects. Finally the JSONL writer serialises events and alerts as one UTF-8 JSON object per line.

The **Event and Alert schema** (src/argus/models/schema.py) is the central contract of the project. Both types serialise to ECS-named JSON and can be read back losslessly, which allows every later stage, including tests, to reload exactly what an earlier stage produced. Alert severity is derived from the 0 to 100 score: 0 to 39 low, 40 to 69 medium, 70 to 89 high and 90 to 100 critical.

### 4.4 Components of argus analyze

![C4 Level 3: analyze components](diagrams/04_architecture_c4_level3_analyze_components.png)

*Figure 4. C4 Level 3 components of argus analyze: feature builder, Z-score, Isolation Forest and Random Forest detectors, anomaly alert builder, alert loader, deduplicator and GeoIP enricher.*

The analyze command loads the events into a tabular structure and builds feature windows once. The same windows are given to the three detectors, so that their outputs are directly comparable. Each detector returns the anomalous windows with a risk score and the most influential feature; the anomaly alert builder converts these into Alert objects of detection type "anomaly" with rule identifiers AN-ZSCORE, AN-IFOREST and AN-RF. In parallel, the alert loader reads the rule alerts written by detect. Both streams then pass through the same deduplication and GeoIP enrichment.

### 4.5 Dynamic view and use cases

The repository also contains three UML 2.5 sequence diagrams and one use case diagram. Following the supervisor review, their lifelines are logical servers (Interface, Collection and Normalization, Detection, Analytics, Alerting, Enrichment, Reporting, Evaluation, Storage) rather than source files; a single traceability table in docs/architecture.md maps each logical server to its implementation.

![UML sequence: argus detect](diagrams/05_sequence_argus_detect.png)

*Figure 5. UML sequence 1 of 3: argus detect, including the error paths for invalid arguments, invalid rules and rejected lines.*

![UML sequence: argus train and argus analyze](diagrams/06_sequence_argus_analyze.png)

*Figure 6. UML sequence 2 of 3: supervised training with argus train and analysis with argus analyze.*

![UML sequence: report and evaluation](diagrams/07_sequence_argus_report_and_evaluation.png)

*Figure 7. UML sequence 3 of 3: argus report and the evaluation of every detector against the ground truth.*

![UML use case diagram](diagrams/08_use_case_argus.png)

*Figure 8. UML use case diagram: human actors on the left, supporting systems on the right, and the functional use cases of Argus.*

### 4.6 Command-line interface conventions

All commands share the conventions defined in src/argus/cli/common.py. They load the same configuration file, validate their arguments before doing any work and return a uniform exit code: **0** on success, **1** on a runtime or configuration error and **2** on invalid arguments. This makes Argus scriptable and allows the pipeline to be chained in shell scripts or CI jobs that stop at the first failure.

## 5. Detection layers

Argus applies four detection layers. Rules encode known attacker behaviour precisely; the two unsupervised models detect deviation from a learned normal baseline without labels; the supervised model learns the boundary between normal and attack windows from labelled laboratory data. All four produce the same Alert type.

### 5.1 Declarative YAML rules

Eight rules are shipped, four for authentication logs under rules/auth and four for web logs under rules/web:

| Source | Identifier | Rule | Behaviour detected |
|---|---|---|---|
| auth | SL-AUTH-001 | SSH Brute Force | At least 5 failed logins within 60 seconds, grouped by source_ip |
| auth | SL-AUTH-002 | SSH Invalid User | Login attempts for non-existent accounts (user enumeration) |
| auth | SL-AUTH-003 | SSH Success After Repeated Failures | A successful login from a source shortly after repeated failures |
| auth | SL-AUTH-004 | SSH Password Spraying | Failures against many distinct users from one source |
| web | SL-WEB-001 | Web Directory Scanning | Many distinct URLs requested by one source in a short window |
| web | SL-WEB-002 | Suspicious HTTP Requests | Requests carrying known attack patterns or scanner signatures |
| web | SL-WEB-003 | Repeated HTTP 404 Responses | A burst of "not found" responses from one source |
| web | SL-WEB-004 | Sensitive Web Path Access | Requests to administrative, configuration or credential paths |

Each rule is a YAML document with an identifier, a description, a score between 0 and 100, a full MITRE ATT&CK technique identifier, field match conditions, a group_by key and a time window. Rules are validated against rule_schema.json when loaded; an invalid rule stops the run with exit code 1 instead of being partially applied. Loading uses a safe YAML parser, so rule files cannot instantiate arbitrary objects.

The rule engine uses sliding windows: for each group key (typically the source IP), it maintains the matching events in time order and raises an alert when the count within window_seconds reaches the threshold. The alert records the rule identifier, the score, the technique, the window boundaries and references to the evidence events.

### 5.2 Feature windows

The statistical and machine-learning detectors operate on feature windows rather than on individual events. A window aggregates all events of one source_ip over a fixed 5-minute interval. Authentication windows carry, among others, failed_count, success_count, distinct_users and failure_ratio. Web windows carry request_count, distinct_urls, ratio_4xx and count_404, together with further indicators such as the number of hits on sensitive paths. The same feature function is used by argus train and argus analyze, which guarantees that a model is always applied to exactly the features on which it was trained.

### 5.3 Z-score detector (AN-ZSCORE)

The Z-score detector is the simplest anomaly model and serves as a transparent reference. During fitting it learns, for each feature, the mean and standard deviation over normal baseline windows; it refuses to fit with fewer than 30 baseline windows, because statistics estimated on fewer samples are unstable. At detection time it computes the standardised deviation of each feature and flags windows where the maximum z reaches the threshold of 3.0. Ratio features are only considered when the window has a minimum volume, to avoid flagging a single failed request as a 100% failure ratio. The risk score grows with z: 50 at z = 3, 80 at z = 5, capped at 100. The feature with the largest z is reported as the explanation.

### 5.4 Isolation Forest (AN-IFOREST)

The Isolation Forest (Liu, Ting and Zhou, 2008) isolates observations through random axis-parallel splits; anomalies are isolated in fewer splits and therefore have shorter average path lengths. Argus uses the scikit-learn implementation with 200 trees, a contamination of 0.005 and a fixed random seed of 42 for reproducibility, and again requires at least 30 training windows. Unlike the Z-score detector, it captures combinations of features that are individually normal but jointly unusual. Each alert carries the anomaly score, a 0 to 100 risk score and the feature that contributes most to the decision.

### 5.5 Random Forest (AN-RF)

Following the supervisor review, a supervised model was added to measure what labelled data contributes beyond unsupervised detection. The argus train command builds feature windows, labels each window as attack when it overlaps a ground-truth interval for the same source IP, and splits the windows **chronologically**: the earliest 70% are used for training and the latest 30% are held out. A random split would leak information, because adjacent windows of the same attack burst would appear in both sets; the time-based split is the leakage-free choice and mirrors how a model is used in practice, trained on the past and applied to the future.

One Random Forest is trained per log source. The model is persisted with joblib together with a metadata file listing the feature names, the training and test periods, the library version and the SHA-256 checksum of the model file. Because joblib deserialisation can execute code, argus analyze verifies the checksum against the metadata before loading and refuses a model that does not match. At detection time a window is flagged when the predicted attack probability p is at least 0.5, and the risk score is 50 + 100 × (p − 0.5), from 50 at the threshold to 100 at certainty. The most important feature of the model is reported as the explanation.

### 5.6 Unified alert model

All four layers emit the same Alert type, distinguished by detection_type (rule or anomaly) and rule_id. Anomaly alerts are mapped to ATT&CK techniques through a configurable map keyed on the explaining feature (for example failed_count to T1110, distinct_users to T1110.003, and web scanning features to T1595). This uniformity is what allows deduplication, enrichment, reporting, export and evaluation to treat all detectors identically.

## 6. Enrichment, reporting and export

### 6.1 Deduplication

An attack typically triggers several alerts: a rule fires on consecutive windows, and the same burst may also be flagged by an anomaly model. Argus groups alerts sharing the same Alert.dedup_key that fall within a 15-minute window (the dedup_minutes setting) into one alert, and records the duplicate count and the first and last times seen beside it. The shared Alert schema was deliberately left unchanged; the deduplication result wraps the alert instead of altering the contract between the two halves of the pipeline.

### 6.2 GeoIP enrichment

Each deduplicated alert is enriched with the country and the autonomous system organisation of its source address, using the local MaxMind GeoLite2 Country and ASN databases. Private, loopback and reserved addresses, which include every address of the laboratory, are marked as internal and are not looked up. No network request is made at analysis time, and the database files are excluded from the repository for licensing reasons.

### 6.3 HTML report

The argus report command renders events and enriched alerts through a Jinja2 template into a single self-contained HTML file with no external resources, so that it can be archived or attached to a ticket and opened offline. The report summarises alerts by severity, detector and source, and lists each alert with its score, technique, window, enrichment and the underlying evidence events. Template autoescaping is enabled, so attacker-controlled strings from the logs, such as user agents or URLs, are rendered as text and cannot inject markup or scripts.

### 6.4 Alerts dashboard (ARG-68)

An optional Flask dashboard presents the same data as an interactive security operations console. It is designed defensively: it binds only to 127.0.0.1, exposes GET routes only and sends a strict Content Security Policy. It is an optional extra and the core pipeline does not depend on it.

### 6.5 OCSF export (ARG-69)

The argus export command converts the pipeline outputs into OCSF 1.10.0 records written as JSON Lines. Enriched alerts become Detection Finding records (class 2004). Events become Authentication (class 3002), HTTP Activity (class 4002) or, for records without a more specific class, Base Event (class 0). The export validates against a pinned subset of the OCSF 1.10.0 schema in the test suite. Like the dashboard, the export was on the cut list: it is a leaf module that no other part of Argus imports, so it adds interoperability without adding coupling.

## 7. Laboratory and captures

### 7.1 Network and machines

All traffic was generated in an isolated virtual laboratory under VMware Workstation, on the host-only network VMnet1 (192.168.33.0/24), which has no route to the Internet or to any third-party system:

| Machine | Address | Role |
|---|---|---|
| Windows host | 192.168.33.1 | Hypervisor host and analyst workstation |
| Ubuntu 22.04.5 LTS | 192.168.33.131 | Target running Apache and OpenSSH |
| Kali Rolling | 192.168.33.130 | Traffic source running Hydra and Nikto |

Both virtual machines are configured on Etc/UTC, which removes any ambiguity between log timestamps and ground-truth intervals. All attack activity was directed exclusively at machines owned and operated by the team, on a network without external connectivity; this is authorised testing in a controlled environment. Snapshots of both virtual machines are taken before each scenario.

### 7.2 Capture protocol

The laboratory defines three scenarios that must remain separated in time: a normal-only baseline, an SSH brute-force scenario with Hydra and a web scanning scenario with Nikto. Each capture is stored under lab/"scenario"/captures/"capture_id"/ with a capture.json metadata file and the collected logs. Raw captures are excluded from Git; instead, each scenario has a validator that checks the metadata, UTC timestamps, permitted source addresses, presence of the expected evidence and scenario separation, records SHA-256 fingerprints of the log files and writes a manifest that is committed as proof of the capture. The validators reuse the production parsers, schema, feature extraction and rule engine. Detection alerts are reported by the validators but are deliberately not a condition of acceptance, so that captures are not selected on the basis of whether Argus detects them, which would bias the evaluation.

### 7.3 Normal baseline

The baseline capture was performed on 11 December 2026 and passed validation:

| Item | Value |
|---|---|
| Capture identifier | baseline-20261211T145607Z |
| Start (UTC) | 2026-12-11T14:56:07Z |
| End (UTC) | 2026-12-11T17:56:33Z |
| Validation status | PASS |
| Auth events | 75 (72 successful, 3 failed logins) |
| Auth feature rows / windows | 53 rows, 36 windows |
| Auth users | argus_normal |
| Auth source IPs | 127.0.0.1, 192.168.33.131 |
| Web events | 956, all HTTP 200 |
| Web feature rows / windows | 58 rows, 37 windows |
| Web user agents | 3 browser user agents |

The baseline contains at least 30 windows per source, which satisfies the minimum required to fit the Z-score and Isolation Forest models. Its three failed logins are realistic user typing errors and remain far below the brute-force threshold, which provides a first check that the rules do not fire on ordinary activity. This was confirmed by replaying the baseline alone through argus detect: its 1,031 events (75 authentication events and 956 web events) produced no rule alert.

### 7.4 Attack scenarios

The **Hydra** scenario (ARG-60) runs an SSH password-guessing attack from the Kali machine against a dedicated test account on the target, using a small wordlist. The **Nikto** scenario (ARG-61) runs a web vulnerability scan against the Apache server. The tooling for both scenarios is in the repository, including the Hydra validator with manifest export, label export and fingerprint verification, and the Nikto runner and validator. Their code paths were first validated end to end on synthetic evidence (the Hydra validator alone is covered by 44 dedicated tests).

The real Hydra capture was then performed on 12 December 2026 and passed validation:

| Item | Value |
|---|---|
| Capture identifier | hydra-20261212T164138Z |
| Tool | Hydra 9.7 |
| Source / target | 192.168.33.130 / 192.168.33.131 |
| Start (UTC) | 2026-12-12T16:41:38Z |
| End (UTC) | 2026-12-12T16:41:47Z (9 seconds) |
| Raw authentication records | 37 |
| Normalised auth events | 16 (15 failed, 1 successful login) |
| Auth feature rows / windows | 1 row, 1 window |
| Web events | 0 |
| Validation / integrity verification | PASS / OK |
| Rule alerts | SL-AUTH-001: 1, SL-AUTH-003: 1 |

The 21 raw records that were not normalised are PAM, session and connection messages that the authentication parser intentionally does not map to events. Both expected rules fired: SL-AUTH-001 on the burst of failed passwords, and SL-AUTH-003 on the successful login that followed them. The capture was also replayed through the standard command line: argus detect loaded the eight rules and exported 16 events and 2 alerts, and argus analyze retained the 2 rule alerts. No anomaly alerts were produced in this standalone replay, because the replay did not include the baseline, so the Z-score and Isolation Forest detectors had too few windows to fit and no Random Forest model was available. The manifest (lab/hydra/manifest.json) is committed with the SHA-256 fingerprints of the log files; the raw capture is kept outside Git.

The real Nikto capture was performed later the same day, on 12 December 2026, and also passed validation:

| Item | Value |
|---|---|
| Capture identifier | nikto-20261212T174807Z |
| Tool | Nikto 2.6.0, tuning 123b, no TLS |
| Source / target | 192.168.33.130 / 192.168.33.131 |
| Start (UTC) | 2026-12-12T17:48:07Z |
| End (UTC) | 2026-12-12T17:53:56Z (349 seconds, 5 min 49 s, under the 600 s limit) |
| Raw web log lines | 4,360 |
| Normalised web events | 4,344 |
| Lines rejected by the web parser | 16 |
| Attacker requests | 4,344 |
| Requests with the Nikto user agent | 0 (22 distinct user agents) |
| Answers 404 | 4,106 |
| Distinct URLs | 3,882 |
| Requests to sensitive paths | 364 |
| Authentication events | 0 |
| Web feature windows | 2 |
| Scan recognised by | Scanner behaviour |
| Validation / integrity verification | PASS / OK |

The status codes of the attacker requests were 404 for 4,106, 200 for 139, 400 for 85, 501 for 7, 403 for 4 and 405 for 3. Of the 16 rejected lines, 14 carry escaped quotation marks in the URL and 2 are malformed request lines without protocol (TRACE and TRACK); they are not part of the normalised events.

Nikto 2.6.0 differs from the version for which the scenario was first written in two ways, and the tooling was adapted before the capture could be accepted. First, it rejects the option that sets the port when the target is already given as a full URL, so the launcher no longer passes that option. Second, it sends a randomised browser user agent on almost every request, so that no request carries the name Nikto and the original check, which required at least one request with the Nikto user agent, could never pass. The validator now accepts a scan either through the Nikto user agent or through scanner behaviour: at least 50 distinct URLs, at least 50 answers 404, and answers 404 for at least half of the attacker requests. The recorded scan meets the behavioural criterion by a wide margin (3,882 distinct URLs and 4,106 answers 404 among 4,344 requests). The thresholds were chosen for the scan sizes of this laboratory: a very short scan with a randomised user agent would not be recognised and would be rejected, which is the safe direction. All other checks are unchanged: the period, the permitted sources, the absence of any SSH attempt by the attacker, the absence of requests to the baseline site, and at least one rule alert on the web events.

Replayed alone through the standard command line, the capture gave 4,344 events and 464 rule alerts, which argus analyze merged into 4 alerts. No anomaly alert was produced in this standalone replay, for the same reason as for Hydra: without the baseline, only two web windows existed, and the Z-score and Isolation Forest detectors need 30. The manifest (lab/nikto/manifest.json) is committed with the SHA-256 fingerprints of the log files; the raw capture is kept outside Git.

**Combined replay.** For the evaluation, the logs of the three captures were concatenated per file, giving 406 authentication lines and 5,316 web lines, and processed by a single argus detect run. It loaded the eight rules and exported 5,391 events and 466 alerts. The two Hydra alerts are SL-AUTH-001 (1) and SL-AUTH-003 (1); the 464 Nikto alerts are SL-WEB-001 (2), SL-WEB-002 (96), SL-WEB-003 (2) and SL-WEB-004 (364). The baseline alone gave 1,031 events and no alert, so the difference of 4,360 events corresponds exactly to the 16 Hydra events and the 4,344 Nikto events. No rule therefore fired on the normal traffic of the baseline.

### 7.5 Ground truth

Ground truth is recorded in lab/ground_truth/labels.csv with one row per attack burst and the columns source_ip, start_utc, end_utc, attack_type and tool, all times in UTC. Hydra rows use attack_type brute_force and tool hydra; Nikto rows use web_scan and nikto. The label exporters ignore exact duplicates and reject overlapping intervals for the same source. The format is described in Appendix B. The file contains the two validated labels, both from the attacker address and not overlapping in time:

| source_ip | start_utc | end_utc | attack_type | tool |
|---|---|---|---|---|
| 192.168.33.130 | 2026-12-12T16:41:38Z | 2026-12-12T16:41:47Z | brute_force | hydra |
| 192.168.33.130 | 2026-12-12T17:48:07Z | 2026-12-12T17:53:56Z | web_scan | nikto |

The Hydra burst lasts 9 seconds and the Nikto scan 5 min 49 s. A separate pair of labels, produced by the synthetic generator for the attack addresses 203.0.113.66 and 198.51.100.23 and dated 1 November 2026, is used only to train the Random Forest (Section 8.1) and is not part of this file.

## 8. Evaluation method and results

### 8.1 Method

Evaluation is performed at the level of feature windows, which is the unit common to all four detectors. Each window (one source IP, one log source, 5-minute interval) is labelled positive when it overlaps a ground-truth interval for the same source IP, and negative otherwise. Only windows in the held-out test period are scored, so that the Random Forest is never evaluated on data it was trained on, and all four detectors are evaluated on exactly the same windows.

A detector is considered to have flagged a window when at least one of its alerts for that source overlaps the window. For each detector the evaluation counts true positives (TP), false positives (FP), false negatives (FN) and true negatives (TN), and derives:

- **precision** = TP / (TP + FP), the fraction of flagged windows that were attacks;
- **recall** = TP / (TP + FN), the fraction of attack windows that were flagged;
- **F1**, the harmonic mean of precision and recall.

When a denominator is zero, the metric is reported as zero rather than undefined, so that no detector appears favourable merely because it never fired.

ARG-62 implemented the comparison of the four detectors (all rules combined, Z-score, Isolation Forest and Random Forest). ARG-63 extended it with **per-rule metrics** for all eight YAML rules, computed on the same held-out windows with the same matching logic. Rules that produce no alert on the test period ("silent" rules) are still listed, with zero metrics, so that their absence is visible rather than hidden. The results are printed to the terminal and written as JSON, in which the per-rule results appear as a rules array, and as CSV for the four detectors.

**Test period and training of the models.** The test period is the tail of the chronologically ordered windows of each log source, as recorded by the training command in the metadata of its Random Forest model. Because the three laboratory captures were recorded on different days and both attacks follow the baseline, the Random Forest could not learn from real attack windows without also removing them from the test set: a single attack window cannot belong to both sets. It was therefore trained on the synthetic laboratory data set (attack windows from other source addresses, dated 1 November 2026, with their own two labels) together with the earliest part of the real baseline, with a train fraction of 0.975 instead of the default 0.7, and it was tested on the latest part of the real baseline and on the real Hydra and Nikto windows. The train fraction was raised because the synthetic windows would otherwise have moved the 70% boundary into the synthetic period. Z-score and Isolation Forest were fitted on real baseline windows outside the test period, and the YAML rules need no training. The synthetic data were used only for training: the evaluation itself received only the real events, the real rule alerts, the two real labels and the real baseline. All four detectors are scored on the same 32 windows, 3 of which are attack windows. Because only three attack windows exist, the figures illustrate behaviour on real traffic and are not estimates of general detection performance.

**Procedure.** The run consisted of the following steps. (1) argus detect on the concatenated logs of the three captures and, separately, on the baseline logs alone. (2) Generation of the synthetic events and labels. (3) argus train on the synthetic and real events with the four labels (two synthetic, two real), with the temporary train fraction and a dedicated model directory. (4) argus analyze on the real events, the real rule alerts and the baseline events. (5) The evaluation script lab/eval.py on the real events, the real rule alerts, the two real labels, the baseline events and the model directory, which writes the JSON and CSV results. The configuration file was restored to its committed values afterwards, and no output of the run is committed: the raw captures and the intermediate files are excluded from Git.

**Reading per-rule recall.** In the official per-rule table (ARG-63), each rule is scored against all attack windows of the test period, not only against the attack type it targets. A web rule therefore necessarily misses the SSH brute-force window and an authentication rule necessarily misses the two Nikto windows, so individual rule recall is expected to be low and does not measure the rule on its own log source. For this reason we also report, as an independent cross-check, each rule scored only on the test windows of its own log source.

### 8.2 Status of the evaluation code

The evaluation code itself was first validated on synthetic data. At the end of the project, the repository contains 1,915 passing tests with 99.21% total coverage and 100% coverage of the evaluation module. These figures demonstrate that the metrics are computed correctly; they do **not** measure the detection performance of Argus, which is the subject of Section 8.3.

### 8.3 Evaluation results

The held-out test period recorded by the training command is 2026-12-11T17:20:00Z to 2026-12-12T16:45:00Z for authentication and 2026-12-11T16:55:00Z to 2026-12-12T17:55:00Z for web. It contains 32 windows of 5 minutes (10 authentication and 22 web windows), of which 3 are attack windows: the Hydra window and the two Nikto windows.

**Table 8.1. Detector comparison on the held-out test period (real laboratory captures, 32 windows, 3 attack windows).**

| Detector | Precision | Recall | F1 | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|
| Rules (all 8 combined) | 1.000 | 1.000 | 1.000 | 3 | 0 | 0 | 29 |
| Z-score (AN-ZSCORE) | 0.750 | 1.000 | 0.857 | 3 | 1 | 0 | 28 |
| Isolation Forest (AN-IFOREST) | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 | 29 |
| Random Forest (AN-RF) | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 | 29 |

**Table 8.1b. Attack windows flagged per labelled attack.**

| Labelled attack | Attack windows | Rules | Z-score | Isolation Forest | Random Forest |
|---|---|---|---|---|---|
| Hydra, brute_force, 9 s | 1 | 1 / 1 | 1 / 1 | 0 / 1 | 0 / 1 |
| Nikto, web_scan, 5 min 49 s | 2 | 2 / 2 | 2 / 2 | 2 / 2 | 2 / 2 |

**Table 8.2. Per-rule results on the held-out test period (real laboratory captures). Each rule is scored on all 32 windows, including the attack windows of the other log source.**

| Rule | Source | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|---|
| SL-AUTH-001 SSH Brute Force | auth | 1.000 | 0.333 | 0.500 | 1 | 0 | 2 |
| SL-AUTH-002 SSH Invalid User | auth | 0.000 | 0.000 | 0.000 | 0 | 0 | 3 |
| SL-AUTH-003 SSH Success After Repeated Failures | auth | 1.000 | 0.333 | 0.500 | 1 | 0 | 2 |
| SL-AUTH-004 SSH Password Spraying | auth | 0.000 | 0.000 | 0.000 | 0 | 0 | 3 |
| SL-WEB-001 Web Directory Scanning | web | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 |
| SL-WEB-002 Suspicious HTTP Requests | web | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 |
| SL-WEB-003 Repeated HTTP 404 Responses | web | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 |
| SL-WEB-004 Sensitive Web Path Access | web | 1.000 | 0.667 | 0.800 | 2 | 0 | 1 |

In Table 8.2 the denominator of recall is 3 for every rule, so an authentication rule that catches the only authentication attack window obtains 1/3 and a web rule that catches both Nikto windows obtains 2/3. This is a property of the scoring and not a weakness of the rules. Table 8.2b scores each rule only on the test windows of its own log source (10 authentication windows with 1 attack window, 22 web windows with 2 attack windows), together with the number of alerts that the rule raised in the combined replay.

**Table 8.2b. Per-source cross-check: each rule scored on the test windows of its own log source.**

| Rule | Alerts in the combined replay | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|---|
| SL-AUTH-001 | 1 | 1.000 | 1.000 | 1.000 | 1 | 0 | 0 |
| SL-AUTH-002 | 0 | 0.000 | 0.000 | 0.000 | 0 | 0 | 1 |
| SL-AUTH-003 | 1 | 1.000 | 1.000 | 1.000 | 1 | 0 | 0 |
| SL-AUTH-004 | 0 | 0.000 | 0.000 | 0.000 | 0 | 0 | 1 |
| SL-WEB-001 | 2 | 1.000 | 1.000 | 1.000 | 2 | 0 | 0 |
| SL-WEB-002 | 96 | 1.000 | 1.000 | 1.000 | 2 | 0 | 0 |
| SL-WEB-003 | 2 | 1.000 | 1.000 | 1.000 | 2 | 0 | 0 |
| SL-WEB-004 | 364 | 1.000 | 1.000 | 1.000 | 2 | 0 | 0 |

The two tables agree: every rule that fired detected every attack window of its own log source without any false positive, and the two authentication rules SL-AUTH-002 and SL-AUTH-004 raised no alert.

**Table 8.3. Evaluation data set.**

| Item | Value |
|---|---|
| Captures used | baseline-20261211T145607Z, hydra-20261212T164138Z, nikto-20261212T174807Z |
| Labelled attack bursts | 2 (Hydra, 9 s; Nikto, 5 min 49 s), both from 192.168.33.130 |
| Window | 5 minutes, per source IP and per log source |
| Windows in the training run (real and synthetic) | 377 authentication, 859 web |
| Random Forest training windows | 367 authentication (3 attack), 837 web (2 attack); mostly synthetic, the attack windows being synthetic |
| Z-score and Isolation Forest fitting windows (real baseline, outside the test period) | 44 authentication, 38 web |
| Test windows | 10 authentication + 22 web = 32 |
| Positive windows in the test period | 3 (1 authentication, 2 web) |
| Random Forest training input | 9,853 events (synthetic and real) and 4 labels (2 synthetic, 2 real); train fraction 0.975 |

The same real data were also processed by argus analyze with the baseline. It loaded the 466 rule alerts, produced 10 anomaly alerts (AN-ZSCORE 3, AN-IFOREST 5, AN-RF 2), merged 463 duplicates and exported 13 alerts. These alert counts describe the enriched output used by the report and the dashboard; they are not the window-level scores of Table 8.1, which are computed by the evaluation script.

### 8.4 Discussion

**Rules.** The combined rules flagged all three attack windows and none of the 29 normal windows, and the baseline alone raised no rule alert over its 1,031 events. This is the expected outcome for rules that were written for precisely these behaviours (brute force, success after failures, directory scanning, repeated 404 responses, sensitive paths). It shows that the rules do not disturb normal traffic in this laboratory; it does not show that they would detect attacks they were not written for.

**Z-score.** The Z-score detector flagged all three attack windows, at the cost of one false positive among the 29 normal windows (precision 0.750). It is the only one of the three models that flagged the Hydra window, and it did so without having seen any attack, which illustrates the value of an unsupervised detector as a complement to the rules; its false positive illustrates the cost.

**Isolation Forest and Random Forest.** Both flagged the two Nikto windows and missed the Hydra window, with no false positive. The Hydra burst is a single window of 9 seconds and 16 events, whereas the Nikto scan produced 4,344 events in two windows. We have not examined the models further, but this difference in size is consistent with the miss: a very small burst may resemble the larger synthetic attack windows used to train the Random Forest, and the normal windows used to fit the Isolation Forest, less than a large scan does. For the Random Forest, the result measures how far a model trained on synthetic attacks transfers to real ones; it caught the real scan and not the real brute force. On these three windows the supervised model gave the same result as the Isolation Forest, so no advantage of labelled data can be claimed.

**Silent rules.** SL-AUTH-002 (invalid user) and SL-AUTH-004 (password spraying) produced no alert. These rules target login attempts for non-existent accounts and failures spread over many distinct users, whereas the Hydra scenario targets a single dedicated account from one source in one burst. We therefore read the silence of these two rules as a scenario that the laboratory did not exercise rather than as a defect, while noting that the captures alone cannot prove that the rules would fire on such an attack. Exercising them would require additional scenarios (user enumeration, password spraying).

**Detection layers compared.** Taken together, the results support the design choice of keeping several layers. The rules gave the most precise result on the attacks they target, the Z-score detector found every attack without rules at the price of one false positive, and the two models that rely on learned shapes missed the shortest attack. With three attack windows, however, a difference between two detectors is a difference of one window and has no statistical significance.

### 8.5 Limitations of the evaluation

- **Three positive windows.** Only 3 attack windows exist in the test period (1 authentication, 2 web). Every metric therefore moves in large steps (overall recall can only be 0, 1/3, 2/3 or 1) and has no statistical weight. The evaluation is a demonstration on real data, not a performance estimate.
- **Negatives and attacks come from different sessions.** The normal windows of the test period are the final part of the baseline session of 11 December (from 17:20 UTC for authentication and from 16:55 UTC for web, until the end of the capture at 17:56 UTC), whereas the attacks were recorded a day later from another source address. The feature windows do not contain the address itself, but baseline and attacks were not recorded in the same session.
- **Transfer from synthetic to real attacks.** The Random Forest row measures the transfer of a model trained on synthetic attacks to real attacks. It is not a 70/30 split of one real data set, the train fraction is 0.975 instead of 0.7, and the test period (10 authentication and 22 web windows) is not the latest 30% of the real windows. A low recall of this model reflects the difference between the synthetic and the real attacks, not necessarily a weakness of the method.
- **One burst per tool.** The Hydra capture is one burst of 9 seconds (16 events) and the Nikto capture is one scan of 5 min 49 s. No other attack type, tool, intensity or source address is covered.
- **No alternative without synthetic attacks.** With the existing code, the three real captures alone cannot produce a four-detector result, because the Random Forest cannot be trained on a single class and the attack windows cannot belong both to the training and to the test set.

## 9. Implementation, quality assurance and project management

### 9.1 Technology and tooling

Argus is a Python 3.11 package managed with **uv**, which provides a locked, reproducible environment. The main libraries are Typer for the command-line interface, pandas and scikit-learn for analytics, joblib for model persistence, PyYAML and jsonschema for rules, geoip2 and maxminddb for enrichment, Jinja2 for reporting and, optionally, Flask for the dashboard. Configuration is centralised in argus.toml and loaded into an immutable configuration object.

### 9.2 Quality gates

Every pull request must pass the same gates locally and in GitHub Actions:

- **ruff** for linting and formatting;
- **mypy --strict** across the whole source tree;
- **pytest** with coverage, with at least 70% total coverage and at least 90% on each new module required by the Definition of Done;
- **bandit** for security-focused static analysis;
- **pip-audit** for known vulnerabilities in dependencies.

At the end of the project the full suite contained 1,915 tests with 99.21% total coverage, and all gates were green. Tests include unit tests for every module, malformed and hostile input for the parsers, schema validation of rules and OCSF records, checksum tampering for stored models, and end-to-end replays of synthetic captures through the full pipeline.

### 9.3 Review workflow and conventions

The repository is private and protected. Changes reach main only through pull requests approved by the other team member, enforced through CODEOWNERS. The Definition of Ready and Definition of Done, agreed in ARG-39 and stored in docs/process/definition_of_ready_and_done.md, require one ticket per pull request, branches named type/ARG-id-short-name, Conventional Commits carrying the ticket key, merge commits, green quality gates and the absence of secrets or GeoIP database files in the repository.

### 9.4 Scrum process

The project was run as a Jira Scrum project (key ARG) over six sprints ending on 12 December 2026. At high level:

| Sprint | Main outcome |
|---|---|
| 1 | Specification, requirements and acceptance tests; repository, tooling and CI set-up |
| 2 | ECS event and alert schema, configuration, log parsers, feature windows, Z-score and Isolation Forest; architecture diagrams revised after the supervisor review |
| 3 | Rule format and loader, rule engine, authentication rules, argus detect, shared CLI conventions, anomaly alert builder, deduplication, JSONL export, GeoIP enrichment, Definition of Ready and Done |
| 4 | Web rules, window labelling and time-based split, argus analyze, argus train and the Random Forest |
| 5 | HTML report, end-to-end demonstration pipeline, architecture publication, quality and security hardening |
| 6 | Laboratory baseline, Hydra and Nikto tooling, detector and per-rule evaluation, alerts dashboard, OCSF export, report, demonstration and close-out |

Each sprint closed with a review and retrospective, recorded in docs/process for Sprints 3 and 5. The compressed schedule from Sprint 3 onwards was managed by pulling independent tickets forward when dependencies allowed, for example GeoIP enrichment, and by keeping optional features on an explicit cut list.

## 10. Limitations and future work

**Scope of the real evaluation.** The real evaluation rests on three captures: a normal baseline, one Hydra burst and one Nikto scan, which yield only three attack windows in the held-out test period. Section 8.3 reports real metrics for all four detectors and all eight rules, but, as explained in Section 8.5, they illustrate behaviour and are not statistical estimates. Larger measurements, with repeated runs, several intensities and baseline and attacks recorded in the same session, are the immediate next step. Figures produced on synthetic or demonstration data must not be interpreted as real detection performance.

**Small, controlled laboratory.** The evaluation rests on one host-only laboratory, two attack tools and one normal user profile. The baseline contains a single legitimate user and only internal addresses, so GeoIP enrichment is exercised by tests rather than by the laboratory. Results will not generalise to production traffic without a larger and more diverse data set.

**Per-rule recall.** Because each rule is scored against all attack windows in the official per-rule table, per-rule recall understates rules that target only one attack family. Table 8.2b gives a per-source cross-check, but a per-attack-type breakdown built into the evaluation would make individual rule metrics more informative. Two rules, SL-AUTH-002 and SL-AUTH-004, were not exercised by any scenario.

**Limited supervised data.** The Random Forest was trained on a small number of labelled bursts, mostly synthetic, and has not seen a real attack during training. Its results should be read as a demonstration of the supervised workflow rather than as a production-grade classifier.

**Batch processing only.** Argus processes copied log files; it has no agent, no live log shipping and no streaming correlation. A natural extension is a collector that tails logs or receives syslog, with incremental windows.

**Log sources and attack coverage.** Only OpenSSH, Apache and syslog are supported. Additional parsers (for example nginx, sudo or firewall logs) and further scenarios (credential stuffing, web exploitation, lateral movement) would broaden coverage. The OCSF export and dashboard, delivered from the cut list, provide a basis for integration with external platforms that has not yet been exercised against a real OCSF consumer.

## 11. Conclusion

Argus demonstrates that the essential architecture of a SIEM (collection, normalisation, detection, enrichment, alerting, presentation and measurement) can be implemented as a small, transparent and rigorously tested offline tool. Four detection layers, from declarative rules mapped to MITRE ATT&CK to a supervised Random Forest, share one validated event and alert model and are deduplicated, enriched and reported identically, which allows them to be compared on equal terms. The project also applied the practices expected of a professional security engineering team: a written specification, documented architecture following C4 and UML, code review, strict typing, security scanning, dependency auditing and an explicit Definition of Done.

The isolated laboratory and the evaluation framework are in place, and three real captures (a normal baseline, an SSH brute-force burst and a web scan) were recorded, validated and labelled. On the 32 held-out test windows built from them, 3 of which are attack windows, the combined rules flagged every attack window without a false positive, the Z-score detector flagged every attack window with one false positive, and the Isolation Forest and the Random Forest each flagged the two web scan windows and missed the short brute-force window. These results answer the question that motivated the project in a first, measurable way: a lightweight, explainable pipeline detects real attacks in a controlled environment, and the rules and the models fail in different and complementary ways. The small number of attack windows prevents any statistical claim, and larger and repeated captures remain the natural continuation of the work.

## 12. References

1. R. Boubakri and R. Haouas, *Argus Software Requirements Specification*, docs/specifications/Argus_Specifications.pdf, TEK-UP University of Digital Sciences, 2026.
2. R. Boubakri and R. Haouas, *Argus architecture diagrams*, docs/architecture.md, 2026.
3. Elastic, *Elastic Common Schema (ECS) Reference*. https://www.elastic.co/guide/en/ecs/current/index.html
4. MITRE, *ATT&CK for Enterprise*. https://attack.mitre.org/ (T1110 Brute Force: https://attack.mitre.org/techniques/T1110/; T1595 Active Scanning: https://attack.mitre.org/techniques/T1595/)
5. OCSF Project, *Open Cybersecurity Schema Framework, version 1.10.0*. https://schema.ocsf.io/
6. S. Brown, *The C4 model for visualising software architecture*. https://c4model.com/
7. Object Management Group, *Unified Modeling Language, version 2.5.1*. https://www.omg.org/spec/UML/2.5.1
8. OWASP, *Threat Modeling Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
9. F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation Forest", *Proceedings of the 8th IEEE International Conference on Data Mining*, 2008, pp. 413–422.
10. L. Breiman, "Random Forests", *Machine Learning*, vol. 45, no. 1, pp. 5–32, 2001.
11. F. Pedregosa et al., "Scikit-learn: Machine Learning in Python", *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830, 2011. https://scikit-learn.org/
12. MaxMind, *GeoLite2 Free Geolocation Data*. https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
13. Astral, *uv documentation*. https://docs.astral.sh/uv/

## Appendix A: CLI command summary

| Command | Stage | Main inputs | Main outputs |
|---|---|---|---|
| argus detect | Collect, normalise, detect | Raw auth.log, access.log, syslog; rules/*.yml; argus.toml | events.jsonl, alerts.jsonl, rejected.jsonl |
| argus train | Supervised training | events.jsonl, labels.csv | One Random Forest per log source with metadata and SHA-256 |
| argus analyze | Analytics, dedup, enrichment | events.jsonl, alerts.jsonl, stored models, GeoLite2 files | alerts.enriched.jsonl |
| argus report | Presentation | events.jsonl, alerts.enriched.jsonl | Self-contained report.html |
| argus export | Interchange | events.jsonl, alerts.enriched.jsonl | OCSF 1.10.0 JSON Lines |

All commands return exit code 0 on success, 1 on a runtime or configuration error and 2 on invalid arguments. The full options of each command are documented in docs/user-manual.md and shown by argus "command" --help. A typical end-to-end run is:

    uv run argus detect --help
    uv run argus train --help
    uv run argus analyze --help
    uv run argus report --help
    uv run argus export --help

## Appendix B: Ground-truth label schema

File: lab/ground_truth/labels.csv, UTF-8, one header row, one row per attack burst.

| Column | Type | Description | Example |
|---|---|---|---|
| source_ip | IPv4 address | Source of the attack traffic | 192.168.33.130 |
| start_utc | ISO 8601 UTC timestamp | First event of the burst | 2026-12-12T10:00:00Z |
| end_utc | ISO 8601 UTC timestamp | Last event of the burst | 2026-12-12T10:05:00Z |
| attack_type | string | brute_force or web_scan | brute_force |
| tool | string | hydra or nikto | hydra |

The example values illustrate the format only and do not describe a recorded capture. Exact duplicate rows are ignored; overlapping intervals for the same source_ip are rejected.
