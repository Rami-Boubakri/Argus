# Nikto web-scan scenario (ARG-61)

A labelled Nikto capture lets the web detectors be evaluated on recorded attack traffic
(FR-LAB-04, FR-LAB-05, AT-13). Nikto runs on the Kali VM against the Ubuntu VM only; the
Apache and sshd lines of the scan period are cut out of the Ubuntu logs, checked with the real
Argus parsers and rules, and the attack is written to `lab/ground_truth/labels.csv`.

    Kali:     run_nikto.sh  ->  capture folder with capture.json
    Ubuntu:   collect_logs.sh (from lab/baseline, unchanged)  ->  logs/auth.log, logs/access.log
    Windows:  scp the folder  ->  validate_nikto.py  ->  manifest.json + labels.csv (committed)

## Order of the lab scenarios

The ARG-59 baseline must be finished (its manifest validated) **before** the scan, or at least
never run at the same time: the baseline must stay normal-only and the scan must not contain
baseline traffic. The validator fails a Nikto capture that holds a request to `/baseline-site/`
or an SSH event from the attacker (Hydra, ARG-60, must not run during the scan either).

## Lab

| Role | VM | Address |
|---|---|---|
| Source (attacker) | Kali Linux Rolling | `192.168.33.130` |
| Target | Ubuntu 22.04.5, Apache (combined log format), OpenSSH, rsyslog | `192.168.33.131` |
| Windows host | VMware host-only VMnet1 | `192.168.33.1` |

Both VMs run on UTC, so every time in the logs, `capture.json` and `labels.csv` is UTC.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `run_nikto.sh` | Kali | Safety checks, then the Nikto scan with a fixed tuning and a time limit; writes `capture.json`, `nikto_report.txt`, `nikto.out` |
| `../baseline/collect_logs.sh` | Ubuntu | Cuts the sshd and Apache lines of the period out of `/var/log` (rotation included) |
| `validate_nikto.py` | Windows (repo) | Checks the capture, writes the manifest, appends the label |
| `manifest.json` | repo (committed) | Counts, period, attacker, tool version, SHA-256 of both logs, the label. No raw log line |
| `captures/<capture_id>/` | repo (**gitignored** by `lab/*/captures/`) | The raw capture |
| `../ground_truth/labels.csv` | repo (committed) | The ground truth of every lab attack |

The check lives in `src/argus/lab/nikto.py` (typed, unit-tested); it reuses the parsing,
hashing and source checks of `src/argus/lab/capture.py`.

## Safety rules

`run_nikto.sh` refuses to run when:

* the target is not inside `192.168.33.0/24`, or is the Kali VM itself;
* the machine does not have the address `192.168.33.130` (it is not the Kali VM);
* the VM has an IPv4 or IPv6 default route (it is not isolated), or the target is reached
  through a gateway;
* `nikto` or `curl` is missing, or the target does not answer HTTP.

Nikto keeps its own behaviour (no user agent option is passed). Nikto 2.5 sends
`Mozilla/5.00 (Nikto/2.5.0) ...`; Nikto 2.6 sends a random browser user agent for every request
(see "Nikto 2.6" below). The tuning is fixed to `123b` (interesting files, misconfiguration, information
disclosure, software identification): no injection, no denial of service, the same tests on
every run. `-maxtime` stops the scan after 600 seconds by default (`--maxtime 60..3600`).
`--dry-run` runs the local checks and prints the plan without sending anything.

## Markers (`capture.json`)

Same fields as the baseline (`capture_id`, `scenario`, `status`, `start_utc`, `end_utc`,
`timezone`, `allowed_sources`, `allowed_users`), plus:

| Field | Value |
|---|---|
| `capture_id` | `nikto-<start UTC>`, for example `nikto-20261211T150000Z` |
| `scenario`, `tool` | `nikto` |
| `start_utc`, `end_utc` | ISO 8601 with `Z`, taken right before and right after the scan |
| `timezone` | `UTC` |
| `source_ip`, `target` | `192.168.33.130`, `192.168.33.131` |
| `tool_version`, `tuning`, `maxtime_seconds`, `command`, `exit_code` | how Nikto ran |
| `allowed_sources` | the attacker plus the target's own addresses (`127.0.0.1`, `::1`, `192.168.33.131`) |

The preflight HTTP request is sent 3 seconds before `start_utc`, so it is not collected.

## A capture is valid when

1. the attacker sent web requests, at least one answered 404, and the scan is recognised: at
   least one request carries the Nikto user agent, **or** the traffic behaves like a scanner
   (at least 50 distinct URLs, at least 50 answers 404, and 404 is at least half of the
   attacker requests);
2. every event lies inside the period (2 minutes of tolerance) and comes from an address of
   `allowed_sources`;
3. the attacker made no SSH attempt and nobody requested `/baseline-site/` (no mixed scenario);
4. the real rules of `rules/` raise **at least one alert on the web events** (the counts per
   rule are printed and stored, never compared with a fixed number).

Exit codes: 0 PASS, 1 the capture is not valid, 2 usage or file error (missing file, wrong
`labels.csv` header, overlapping label). Nothing is written unless the result is PASS.

## Nikto 2.6

The first real capture was made with Nikto 2.6.0, which differs from 2.5 in two ways:

* **No -port with a full URL.** Nikto 2.6 rejects `-port 80` when `-h` is already a URL such as
  `http://192.168.33.131/`. `run_nikto.sh` now passes only `-h URL -nossl` (the port comes from
  the URL), in the dry-run plan and in the real command.
* **Randomized user agent.** Nikto 2.6 sends a different browser user agent on almost every
  request, so no request carries "Nikto" and the old check "at least one request with the Nikto
  user agent" could never pass. The validator now accepts a scan in either of two ways: the
  Nikto user agent is present (Nikto 2.5, short scans), or the attacker traffic behaves like a
  scanner: at least 50 distinct URLs, at least 50 answers 404, and 404 at least half of the
  attacker requests (constants `MIN_SCAN_URLS`, `MIN_SCAN_NOT_FOUND`, `MIN_NOT_FOUND_RATIO`
  and function `looks_like_scan` in `src/argus/lab/nikto.py`). The report prints which of the two
  recognised the scan, and the manifest stores `user_agents` and `scanner_behaviour`.

All other checks are unchanged: the period, the allowed sources, no SSH event from the
attacker, no request to `/baseline-site/`, and at least one rule alert on the web events.

## Label format

`lab/ground_truth/labels.csv`, the columns of `argus.analytics.labeling.LABEL_COLUMNS` (the same
as the synthetic generator and the Hydra labels of ARG-60):

    source_ip,start_utc,end_utc,attack_type,tool
    192.168.33.130,2026-12-11T15:00:00Z,2026-12-11T15:10:00Z,web_scan,nikto

* The period is the marker period, widened to the first and last attacker event if one was
  logged slightly outside it, in whole seconds, UTC with `Z`.
* `--append-labels` creates the file with its header when it does not exist and checks the
  header when it does. The same row is never added twice (running the check again is safe).
  A different row for the same address whose period overlaps is refused.
* A 5-minute window is an attack window when its source address is `source_ip` and its time
  span overlaps `[start_utc, end_utc]` (`argus.analytics.labeling.is_attack`).

## Step by step

The exact commands, with the copy steps between the machines, are in the ticket notes; in
short:

    # Kali
    bash run_nikto.sh --dry-run
    bash run_nikto.sh
    scp -r ~/argus-lab/nikto-<start> rayen@192.168.33.131:argus-lab/

    # Ubuntu
    bash collect_logs.sh ~/argus-lab/nikto-<start>

    # Windows (repository root)
    mkdir -p lab/nikto/captures
    scp -r rayen@192.168.33.131:argus-lab/nikto-<start> lab/nikto/captures/
    uv run python lab/nikto/validate_nikto.py lab/nikto/captures/nikto-<start> \
        --write-manifest lab/nikto/manifest.json --append-labels

The copy from Kali to Ubuntu logs an SSH login from `192.168.33.130` on Ubuntu, but it happens
after `end_utc`, so `collect_logs.sh` leaves it out. Do not open new SSH sessions to Ubuntu
during the scan: they would be unexpected sources.

## Real laboratory validation

Capture ID: nikto-20261212T174807Z.

| Parameter | Value |
|---|---|
| Date | 2026-12-12 |
| Tool | Nikto 2.6.0, tuning 123b, -nossl |
| Source | 192.168.33.130 |
| Target | 192.168.33.131 |
| Start UTC | 17:48:07 |
| End UTC | 17:53:56 |
| Duration | 349 seconds (5 min 49 s, under the 600 s limit) |
| Raw web log lines | 4360 |
| Parsed web events | 4344 |
| Unparsed lines | 16 |
| Attacker requests | 4344 |
| Requests with the Nikto user agent | 0 |
| Distinct user agents | 22 |
| Answers 404 | 4106 |
| Distinct URLs | 3882 |
| Requests to sensitive paths | 364 |
| Authentication events | 0 |
| Web feature windows | 2 |
| Unexpected sources | none |
| Recognised by | scanner behaviour |
| Validation | PASS |
| Integrity verification | OK |

Status codes of the attacker requests: 404 for 4106, 200 for 139, 400 for 85, 501 for 7,
403 for 4, 405 for 3.

### Ground truth

    192.168.33.130,2026-12-12T17:48:07Z,2026-12-12T17:53:56Z,web_scan,nikto

### Rule detection results

The alerts per rule ID are stored in the manifest (`rule_alerts` for all rules, `web_alerts`
for the web events). The scan raises web alerts only: no authentication event exists in the
period.

### CLI replay

The recorded capture was replayed through the standard ARGUS CLI.

* detect: 4344 events exported; 464 rule alerts before merging.
* analyze: 4344 events loaded; the 464 rule alerts were merged to 4.
* The 16 unparsed lines are scan requests the web parser rejects: 14 carry escaped quote
  characters in the URL, and 2 are malformed request lines without protocol (TRACE and TRACK).
* No anomaly alert was generated: the replay did not use the normal-only baseline, and only two
  web windows existed, so Z-score and Isolation Forest were skipped (30 windows needed).
  Random Forest models were not available.
* GeoIP enrichment was skipped because the optional databases were unavailable.

### Evidence deliverables

* lab/nikto/manifest.json
* lab/ground_truth/labels.csv

Raw capture files remain excluded from Git and are transferred privately for the final detector
evaluation.

## Limitations

The real capture holds one scan of two 5-minute web windows and cannot establish detector
precision, recall or F1-score alone; the combined evaluation with the baseline and the Hydra
capture is a separate task.

The scanner-behaviour thresholds (50 URLs, 50 answers 404, half of the requests) are chosen for
the lab scan sizes: a very short scan with a randomized user agent is not recognised and fails
the check, which is the safe direction.

The anomaly detectors were not exercised by this replay (no baseline, too few windows).

Capture periods must remain separate from the baseline and Hydra activity.

## Replay (argus detect, argus analyze)

`source_timezone` in `argus.toml` must be `UTC` (both VMs are on UTC).

    uv run argus detect lab/nikto/captures/nikto-<start>/logs \
        --events-output data/nikto-events.jsonl --alerts-output data/nikto-alerts.jsonl
    uv run argus analyze --events data/nikto-events.jsonl --alerts data/nikto-alerts.jsonl \
        --output data/nikto-alerts.enriched.jsonl --baseline data/baseline-events.jsonl

`--baseline` takes the events of the ARG-59 baseline (`argus detect` on its capture); without
it the anomaly models are trained on the scan itself. The labels are used by the supervised
training and the evaluation (ARG-62):

    uv run argus train --events data/<events with baseline and attacks>.jsonl \
        --labels lab/ground_truth/labels.csv

`tests/unit/lab/test_nikto_replay.py` runs this chain on a small synthetic capture.

Later, to prove that a local copy is the validated one:

    uv run python lab/nikto/validate_nikto.py lab/nikto/captures/nikto-<start> \
        --verify lab/nikto/manifest.json