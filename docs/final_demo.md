# Final demonstration of Argus

Ticket ARG-66, specification reference NFR-DOC-01.

## 1. Purpose and audience

This guide prepares and runs the final demonstration of Argus, the lightweight log-based SIEM and intrusion detection system built by Rami Boubakri and Rayen Haouas. The audience is the supervising professor. The demonstration shows the finished pipeline on a live run, as a complement to the written report (docs/project_report.md).

The demonstration covers the four steps of the product on the laboratory data set, followed by the evaluation:

1. `argus detect`: parse the raw logs and apply the YAML detection rules.
2. `argus analyze`: anomaly detection, deduplication, MITRE ATT&CK mapping and enrichment.
3. `argus report`: a self-contained HTML report (and, optionally, an OCSF export and the local dashboard).
4. `lab/eval.py`: the four-detector evaluation (YAML rules, Z-score, Isolation Forest, Random Forest) on the held-out test period.

A single script, `scripts/final_demo.sh`, runs all of it. If a laboratory capture is missing or the laboratory run fails, the script falls back to a synthetic data set, so the demonstration never depends on a live capture.

## 2. Prerequisites

- Git Bash on Windows (or any Linux shell), started at the repository root.
- uv and Python 3.11. Install the locked environment once: `uv sync --locked`.
- The three laboratory captures in the git-ignored folders below (copied by hand, they are not in the repository):

| Folder | Content |
|---|---|
| lab/baseline/captures/baseline-20261211T145607Z/ | capture.json, logs/auth.log (369 lines), logs/access.log (956 lines) |
| lab/hydra/captures/hydra-20261212T164138Z/ | capture.json, logs/auth.log (37 lines), logs/access.log (0 lines) |
| lab/nikto/captures/nikto-20261212T174807Z/ | capture.json, logs/auth.log (0 lines), logs/access.log (4360 lines) |

- The ground truth lab/ground_truth/labels.csv (tracked) with the Hydra and the Nikto rows.
- Optional, for the dashboard only: `uv sync --extra dashboard`.

Check everything in one go:

```bash
uv --version
uv run --locked python --version
wc -l lab/baseline/captures/baseline-20261211T145607Z/logs/*.log lab/hydra/captures/hydra-20261212T164138Z/logs/*.log lab/nikto/captures/nikto-20261212T174807Z/logs/*.log
cat lab/ground_truth/labels.csv
```

## 3. Quick run

From the repository root:

```bash
bash scripts/final_demo.sh
```

The script takes well under two minutes. It writes everything to `data/final-demo/` (git ignores `data/`), writes nothing outside that folder, and never changes or commits a tracked file. It exits with a non-zero code on a real failure.

| Command | Effect |
|---|---|
| bash scripts/final_demo.sh | Laboratory captures. Falls back to the synthetic data set if a capture is missing or different, or if the laboratory run fails. |
| bash scripts/final_demo.sh --synthetic | Forces the synthetic data set. |
| ARGUS_RUN="uv run" bash scripts/final_demo.sh | Replaces the command prefix (default: uv run --locked). |

Why the script runs the commands in `data/final-demo/`: the commands `detect`, `train` and `analyze` read their settings from the file `argus.toml` in the working directory and have no `--config` option. The Random Forest needs a training split of 0.975 for the laboratory data (see section 4, step 3), which differs from the default 0.7. The script therefore copies the repository `argus.toml` to `data/final-demo/argus.toml` with two values changed (`train_fraction` and `rejected_path`) and runs every command from that folder. The repository `argus.toml` is never edited.

## 4. Step-by-step walkthrough

Each step shows the command run by the script (the script prints it), the expected output on the laboratory data, and what to say. The times and the absolute paths on your machine differ. Lines that start with "Z-score:" or "Isolation Forest:" (constant features in the baseline) and the GeoIP warnings are normal.

### Step 0. Checks and mode

The script checks that the three captures exist with the recorded line counts and that the labels file has the two attack rows. Expected:

```text
Step 0 of 7 - Checking the laboratory captures and the labels
All three captures and the labels are present: running on the laboratory data.
Step 0 of 7 - Mode: LABORATORY captures (baseline, Hydra, Nikto)
```

Say: the data is real. A baseline of three hours of normal traffic, then one Hydra SSH brute force (9 seconds) and one Nikto web scan (5 min 49 s), all recorded in our own virtual laboratory from the attacker address 192.168.33.130.

### Step 1. Log folders

The baseline alone goes to `logs-baseline/`, the baseline plus both attacks to `logs-all/`. Expected:

```text
    956 data/final-demo/logs-baseline/access.log
    369 data/final-demo/logs-baseline/auth.log
   5316 data/final-demo/logs-all/access.log
    406 data/final-demo/logs-all/auth.log
```

Say: the baseline is normal-only. It is what the anomaly detectors learn from, so the attacks are never part of what "normal" means.

### Step 2. Detect (`argus detect`)

```bash
uv run --locked argus detect logs-all --rules ../../rules --events-output events.jsonl --alerts-output alerts.jsonl
uv run --locked argus detect logs-baseline --rules ../../rules --events-output baseline-events.jsonl --alerts-output baseline-alerts.jsonl
```

Expected:

```text
Detection completed.
Rules loaded: 8
Events exported: 5391
Alerts exported: 466

Detection completed.
Rules loaded: 8
Events exported: 1031
Alerts exported: 0
```

Say:
- Layer 1, the YAML rules: 8 rules, 4 for SSH (SL-AUTH-001 brute force, 002 invalid user, 003 success after repeated failures, 004 password spraying) and 4 for the web server (SL-WEB-001 directory scanning, 002 suspicious requests, 003 repeated 404, 004 sensitive paths). Each rule carries its MITRE ATT&CK technique.
- The parsers normalise sshd and Apache lines into one ECS-style event. Malformed lines are rejected and counted, not fatal (they are listed in `data/final-demo/rejected.jsonl`).
- 5391 events minus 1031 baseline events is 4360: the 16 Hydra events and the 4344 Nikto events. The baseline raises 0 alerts, so there is no false positive on three hours of normal traffic.
- The 466 rule alerts are 2 for Hydra and 464 for Nikto. A scan repeats the same finding many times, which the next step merges.

### Step 3. Train the Random Forest (`argus train`)

The synthetic attack generator (lab/synthetic/gen_synthetic_events.py, dated 2026-11-01, other addresses) provides the attack examples. Its events are merged with the real events only for this step. Expected:

```text
Training labels (synthetic attacks first, then the attacks of the evaluated data set):
source_ip,start_utc,end_utc,attack_type,tool
203.0.113.66,2026-11-01T12:10:02.095400+00:00,2026-11-01T12:20:00.203875+00:00,ssh_bruteforce,hydra
198.51.100.23,2026-11-01T13:20:00.060688+00:00,2026-11-01T13:25:00.014772+00:00,web_scan,nikto
192.168.33.130,2026-12-12T16:41:38Z,2026-12-12T16:41:47Z,brute_force,hydra
192.168.33.130,2026-12-12T17:48:07Z,2026-12-12T17:53:56Z,web_scan,nikto

Training completed.
Events loaded: 9853
Labels loaded: 4
Window: 5min
auth: 377 windows, 367 train (3 attack), 10 test (1 attack)
web: 859 windows, 837 train (2 attack), 22 test (2 attack)
Models written: 2
```

Say:
- Layer 4, the supervised Random Forest, is trained per log source on 5-minute feature windows (one source address, one log source).
- The split is chronological. The real attacks were recorded after the whole baseline, so a real attack cannot be both in training and in the test set. That is why the training attacks are synthetic and the test attacks are real: the Random Forest is tested on attacks it has never seen.
- The split of 0.975 puts the test period in the last part of the real baseline plus the real attacks (10 auth windows and 22 web windows).

### Step 4. Analyze (`argus analyze`)

```bash
uv run --locked argus analyze --events events.jsonl --alerts alerts.jsonl --baseline baseline-events.jsonl -o alerts.enriched.jsonl
```

Expected:

```text
Analysis completed.
Events loaded: 5391
Baseline: baseline-events.jsonl
Rule alerts loaded: 466
Anomaly alerts: 10 (AN-ZSCORE: 3, AN-IFOREST: 5, AN-RF: 2)
Duplicates merged: 463
Alerts exported: 13
Alerts output: alerts.enriched.jsonl
```

Say:
- Layers 2 and 3: the Z-score (statistical, fitted on the baseline) and the Isolation Forest (unsupervised, fitted on the baseline) add 8 anomaly alerts; the Random Forest adds 2.
- Deduplication: alerts of the same kind for the same source within 15 minutes are merged. 476 findings (466 rule alerts and 10 anomaly alerts) become 13 alerts, each keeping its number of occurrences and its evidence events.
- MITRE ATT&CK mapping: rule alerts carry the technique of the rule (for example T1110 Brute Force, tactic Credential Access, for SSH; T1595 Active Scanning, tactic Reconnaissance, for the web scan). Anomaly alerts receive a technique from their top feature, set in `argus.toml`.
- Enrichment: severity, risk score and GeoIP (the GeoIP databases are optional; the warning that they are missing is expected).

### Step 5. Report and OCSF export (`argus report`, `argus export`)

```bash
uv run --locked argus report --events events.jsonl --alerts alerts.enriched.jsonl -o report.html
uv run --locked argus export --events events.jsonl --alerts alerts.enriched.jsonl -o ocsf
```

Expected:

```text
Report completed.
Events analysed: 5391
Alerts reported: 13
Report output: report.html

Export completed.
Format: ocsf (OCSF 1.10.0)
Events exported: 5391
Alerts exported: 13
```

Open `data/final-demo/report.html` in a browser (the script prints its full path). It is one self-contained file. Show: the summary by severity and by detection type, the table of alerts, and one alert card with its raw log lines as evidence. Say: the report needs no server and can be sent as a single file. The OCSF files (`data/final-demo/ocsf/`) make the alerts usable by other tools.

Optional, if time allows: the local dashboard (it needs `uv sync --extra dashboard` once, and listens on the local machine only):

```bash
uv run python dashboard/app.py --alerts data/final-demo/alerts.enriched.jsonl --events data/final-demo/events.jsonl
```

Then open http://127.0.0.1:8050/ to filter the alerts and open one alert with its evidence. Stop it with Ctrl+C.

### Step 6. Evaluation (`lab/eval.py`)

The script runs the evaluation twice, once writing `evaluation.json` and once `evaluation.csv`. Expected:

```text
Held-out test period (from the Random Forest metadata, UTC):
  auth  2026-12-11T17:20:00Z to 2026-12-12T16:45:00Z (rf_auth.json)
  web   2026-12-11T16:55:00Z to 2026-12-12T17:55:00Z (rf_web.json)

Detector           Precision  Recall      F1    TP    FP    FN     TN  Attack  Windows
--------------------------------------------------------------------------------------
YAML rules             1.000   1.000   1.000     3     0     0     29       3       32
Z-score                0.750   1.000   0.857     3     1     0     28       3       32
Isolation Forest       1.000   0.667   0.800     2     0     1     29       3       32
Random Forest          1.000   0.667   0.800     2     0     1     29       3       32

Per-rule evaluation (FR-EVAL-03):
SL-AUTH-001            1.000   0.333   0.500     1     0     2     29       3       32
SL-AUTH-002            0.000   0.000   0.000     0     0     3     29       3       32
SL-AUTH-003            1.000   0.333   0.500     1     0     2     29       3       32
SL-AUTH-004            0.000   0.000   0.000     0     0     3     29       3       32
SL-WEB-001             1.000   0.667   0.800     2     0     1     29       3       32
SL-WEB-002             1.000   0.667   0.800     2     0     1     29       3       32
SL-WEB-003             1.000   0.667   0.800     2     0     1     29       3       32
SL-WEB-004             1.000   0.667   0.800     2     0     1     29       3       32

Labelled attacks (flagged test windows per detector):
  192.168.33.130 brute_force/hydra ...: YAML rules 1/1, Z-score 1/1, Isolation Forest 0/1, Random Forest 0/1
  192.168.33.130 web_scan/nikto ...: YAML rules 2/2, Z-score 2/2, Isolation Forest 2/2, Random Forest 2/2
```

Say:
- All four detectors are scored on the same 32 held-out windows of 5 minutes, of which 3 are attack windows (1 Hydra, 2 Nikto).
- The rules find all 3 attacks with no false positive. The Z-score finds all 3 with one false positive. The Isolation Forest and the Random Forest find both Nikto windows and miss the 9-second Hydra burst.
- In the per-rule table every rule is scored against all 3 attack windows, so a rule that covers only one log source cannot exceed 0.333 (SSH) or 0.667 (web) recall. SL-AUTH-002 and SL-AUTH-004 never fired, which is consistent with a single-user burst: no invalid user names and no spraying across many users.
- Limitations, stated openly: only 3 attack windows, so every figure moves in large steps and is a demonstration, not a performance estimate; the attacks were recorded one day after the baseline, from another address; the Random Forest was trained on synthetic attacks and measures the transfer to real ones; one burst per tool. See section 8 of the report.

### Step 7. Summary

The script lists the output files and compares the key numbers with the recorded laboratory run. Expected at the end:

```text
Check against the recorded laboratory run (a difference is a warning, not an error):
  OK    combined run: 8 rules loaded
  OK    combined run: 5391 events
  OK    combined run: 466 alerts
  OK    baseline run: 1031 events
  OK    baseline run: 0 alerts
  OK    train: 2 models written
  OK    train: auth 377 windows
  OK    train: web 859 windows
  OK    analyze: 10 anomaly alerts
  OK    eval: YAML rules 1.000 1.000 1.000
  OK    eval: Z-score 0.750 1.000 0.857
  OK    eval: Isolation Forest 1.000 0.667 0.800
  OK    eval: Random Forest 1.000 0.667 0.800

Done. Everything was written under data/final-demo; no tracked file was changed.
```

## 5. Synthetic fallback

If a capture is missing or different, or if the laboratory run fails, the script switches to the synthetic data set on its own and says so in the step 0 banner. To rehearse it, or to use it on purpose:

```bash
bash scripts/final_demo.sh --synthetic
```

The synthetic data set is generated by lab/synthetic/gen_synthetic_events.py (documentation address ranges only, fixed seeds). The script uses two sets: set A (seed 42, 2026-11-01) only provides training attacks to the Random Forest, and set B (seed 43, shifted by 30 days to 2026-12-01) plays the role of the laboratory capture. From set B the script writes raw `auth.log` and `access.log` files, so `argus detect` runs on real log lines exactly as in the laboratory mode, and a baseline without the two attacker addresses. The attacks are an SSH brute force of 10 minutes from 203.0.113.66 and a web scan of 5 minutes from 198.51.100.23. The training split is 0.80.

Expected output:

```text
   2215 data/final-demo/logs-baseline/access.log
    413 data/final-demo/logs-baseline/auth.log
   3548 data/final-demo/logs-all/access.log
    806 data/final-demo/logs-all/auth.log

Events exported: 4354        (combined run)
Events exported: 2628        (baseline run)

auth: 657 windows, 525 train (3 attack), 132 test (3 attack)
web: 1598 windows, 1277 train (2 attack), 321 test (2 attack)
Models written: 2

Anomaly alerts: 55 (AN-ZSCORE: 11, AN-IFOREST: 8, AN-RF: 36)

Detector           Precision  Recall      F1    TP    FP    FN     TN  Attack  Windows
YAML rules             1.000   0.600   0.750     3     0     2    448       5      453
Z-score                0.375   0.600   0.462     3     5     2    443       5      453
Isolation Forest       0.200   0.200   0.200     1     4     4    444       5      453
Random Forest          0.333   0.800   0.471     4     8     1    440       5      453
```

With the 8 rules, detect raises 2465 rule alerts on the combined run and 0 on the baseline, and analyze merges 2462 duplicates into 58 alerts. Say: the synthetic traffic has a much larger test period (453 windows, 5 of them attacks) and a simple, regular normal behaviour, so the anomaly detectors raise more false positives than on the laboratory data. These figures show that the pipeline runs end to end; they are not a measure of detection quality.

## 6. Timing plan and roles

Target: 14 minutes, then questions. Start the script at minute 3:30 and talk while it runs (it needs well under two minutes); do not wait for it in silence.

| Time | Who | Content |
|---|---|---|
| 0:00 - 1:30 | Rami | Problem, objectives, architecture (docs/diagrams), the four detection layers |
| 1:30 - 3:30 | Rayen | The laboratory: virtual machines, capture protocol, Hydra and Nikto, ingestion and parsers, one YAML rule (rules/auth/ssh_bruteforce.yml) |
| 3:30 - 4:00 | Rayen | Start the script (steps 0 and 1) |
| 4:00 - 6:00 | Rayen | Step 2: detect, the 8 rules, rejected lines, 0 alerts on the baseline |
| 6:00 - 9:00 | Rami | Steps 3 and 4: Random Forest training, analyze, deduplication, MITRE mapping; open report.html (step 5) |
| 9:00 - 11:30 | Rami | Step 6: the evaluation tables and the limitations |
| 11:30 - 12:30 | Rayen | Optional: dashboard and OCSF export |
| 12:30 - 14:00 | Both | Conclusion: what is delivered, what is next (section 10 of the report); questions |

Roles: Rami presents analytics (Z-score, Isolation Forest, Random Forest, deduplication, MITRE mapping), the evaluation and the report. Rayen presents ingestion and parsers, the YAML rules and engine, the detect command and the Hydra laboratory. Both can answer on the Nikto laboratory and the quality gates.

Run the script once, in full, a few minutes before the session (so that `uv` and Python are warm and the report file exists), and keep the terminal and the browser ready. If anything fails during the session, run `bash scripts/final_demo.sh --synthetic`.

## 7. Rehearsal checklist

The acceptance criteria ask for at least one practice run before the formal session. Do it together, with a timer, on the machine used for the session.

- [ ] `git checkout main && git pull` and `git status` show a clean tree.
- [ ] `uv sync --locked` done; the three captures are in place (section 2).
- [ ] `bash scripts/final_demo.sh` ends with "Done" and every line of the check list says OK.
- [ ] `bash scripts/final_demo.sh --synthetic` ends with "Done".
- [ ] `data/final-demo/report.html` opens in the browser; the alert cards show evidence.
- [ ] The dashboard starts (optional) and shows the alerts.
- [ ] Both presenters rehearsed their parts against the timing plan in section 6.
- [ ] Questions rehearsed: why synthetic attacks for the Random Forest; why only 3 attack windows; why SL-AUTH-002 and SL-AUTH-004 are silent; what a false positive costs.

Record of the practice runs (fill in after each run):

| Date | Who | Mode (lab or synthetic) | Duration | Issues and decisions |
|---|---|---|---|---|
| | | | | |
| | | | | |

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "uv: command not found" | Install uv, open a new Git Bash and check `uv --version`. |
| `$'\r': command not found` at the first line | The script was saved with Windows line endings. Run `sed -i 's/\r$//' scripts/final_demo.sh` and start it again. |
| "A capture or the labels are missing or different" | The captures are not at the paths of section 2, or a log file has another line count. The script continues in synthetic mode. Check `wc -l` of the six log files. |
| "The laboratory run failed. Falling back" | Read the line "FAILED: name" above it and the file `data/final-demo/logs/name.txt`. The synthetic run that follows proves that the rest of the pipeline works. |
| "WARNING: data/final-demo is not ignored by git" | Never run `git add` on that folder. Check that `.gitignore` contains `data/`. |
| Warnings about GeoIP databases or constant features | Expected. The GeoIP files are optional; the constant features come from a small baseline. |
| The dashboard says Flask is not installed | Run `uv sync --extra dashboard` once. |
| The dashboard port is busy | Add `--port 8051` to the dashboard command. |
| The numbers differ from this guide | Compare the rows of the check list at the end of the script. Different event counts mean different captures; different model rows mean a different dependency version (run `uv sync --locked`). |

## 9. Hand-in checklist

Required by the course: the README, the user manual, the architecture documentation, the written report and access to the private repository.

Check the files in one go, from the repository root on the main branch:

```bash
for f in README.md docs/user-manual.md docs/architecture.md docs/project_report.md docs/final_demo.md docs/demo.md scripts/final_demo.sh LICENSE; do
  if [ -f "$f" ]; then echo "OK       $f"; else echo "MISSING  $f"; fi
done
ls docs/diagrams
```

| Item | Where | Done |
|---|---|---|
| README | README.md | [ ] |
| User manual | docs/user-manual.md | [ ] |
| Architecture documentation, with the diagrams | docs/architecture.md and docs/diagrams/ (8 PNG files) | [ ] |
| Written report | docs/project_report.md | [ ] |
| Final demonstration guide and script | docs/final_demo.md, scripts/final_demo.sh | [ ] |
| Licence | LICENSE | [ ] |
| Access to the private repository for the supervising professor | GitHub: Settings, Collaborators, add the professor with read access (or as the course requires); confirm that the invitation was accepted | [ ] |
| Quality gates green | CI green on main; `uv run --locked pytest` (1915 tests, coverage 99.21% at the time of the report); `ruff` and `mypy --strict` clean | [ ] |
| Hand-in commit identified | The commit on main that is handed in, noted in the submission | [ ] |

Recommended (not required): tag the hand-in commit so that the version assessed cannot move.

```bash
git checkout main
git pull
git tag -a v1.0.0 -m "Argus 1.0.0: hand-in version (Sprint 6)"
git push origin v1.0.0
```

Before the hand-in, run the quality gates once more on the tagged commit:

```bash
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy --strict
uv run --locked pytest
git status
```

The raw captures and everything under `data/` stay out of the repository by design (they are git-ignored). If the course requires them, hand them in separately, with the capture identifiers listed in section 2 of this guide.