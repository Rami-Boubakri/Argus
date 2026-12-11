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

Nikto keeps its default user agent (`Mozilla/5.00 (Nikto/2.5.0) ...`) so the scan is visible
in the logs. The tuning is fixed to `123b` (interesting files, misconfiguration, information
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

1. the attacker sent web requests, at least one with the Nikto user agent and at least one
   answered 404;
2. every event lies inside the period (2 minutes of tolerance) and comes from an address of
   `allowed_sources`;
3. the attacker made no SSH attempt and nobody requested `/baseline-site/` (no mixed scenario);
4. the real rules of `rules/` raise **at least one alert on the web events** (the counts per
   rule are printed and stored, never compared with a fixed number).

Exit codes: 0 PASS, 1 the capture is not valid, 2 usage or file error (missing file, wrong
`labels.csv` header, overlapping label). Nothing is written unless the result is PASS.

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
