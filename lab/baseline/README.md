# Normal-only baseline (ARG-59)

The unsupervised models (Z-score, Isolation Forest) learn what *normal* looks like. This folder
holds the scripts that produce that normal traffic on the lab VM, cut the matching log lines
out of the VM logs, and prove that the result is clean and long enough
(FR-LAB-02, AT-13, spec refs of ARG-59).

    VM:       setup_vm.sh  ->  generate_normal_traffic.sh  ->  collect_logs.sh
    Windows:  scp the capture folder  ->  validate_baseline.py  ->  manifest.json (committed)

The baseline is captured **before any attack traffic**. Do not run Hydra, Nikto or any scan on
the VM until the manifest of the baseline is committed.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `setup_vm.sh` | VM, once | Creates the user `argus_normal` (no password, no sudo), an SSH key for it, and a small website under `/baseline-site/`; makes one test login and one test request |
| `generate_normal_traffic.sh` | VM | Produces the scripted SSH logins and web browsing for N minutes and writes the markers `capture.json` |
| `collect_logs.sh` | VM | Cuts the sshd lines and the Apache lines of the capture period out of `/var/log` (rotation included) |
| `validate_baseline.py` | Windows (repo) | Parses the capture with the real Argus parsers, counts the windows, runs the real rules, looks for attack markers, writes the manifest |
| `manifest.json` | repo (committed) | Counts, time range and SHA-256 of the validated capture. It contains no raw log line |
| `captures/<capture_id>/` | repo (**gitignored**) | The raw capture, copied from the VM |

The check itself lives in `src/argus/lab/capture.py` (typed, unit-tested). `validate_baseline.py`
only starts it, so it can be called by its path.

## Conventions (the lab notes of ARG-58 can refer to this section)

**Capture id.** `<scenario>-<start in UTC>`, for example `baseline-20261210T180000Z`.
Scenarios: `baseline` (ARG-59), `hydra` (ARG-60), `nikto` (ARG-61).

**Folder on the VM.** `~/argus-lab/<capture_id>/`

    capture.json     markers (below)
    generator.log    one line per action of the generator (local use, never committed)
    known_hosts      host keys used by the generator
    logs/auth.log    sshd lines of the period      (written by collect_logs.sh)
    logs/access.log  Apache lines of the period    (written by collect_logs.sh)

**Folder in the repository.**

    lab/<scenario>/captures/<capture_id>/    raw capture, gitignored (copy of the VM folder)
    lab/<scenario>/manifest.json             committed, written by the validator when it passes

**Why the raw logs are not committed.** The README already says that real captures are not
committed (size, privacy: the logs hold the VM host name and its addresses). The manifest is
the committed proof: window counts, time range, user names, user agents, status codes and the
SHA-256 of both log files. `validate_baseline.py --verify` checks a local copy against it, so
anyone who holds the files can show they are the ones that were validated.

**`capture.json`** (written by the generator, read by `collect_logs.sh` and the validator):

| Field | Meaning |
|---|---|
| `capture_id`, `scenario` | see above |
| `status` | `complete`, `interrupted` (Ctrl+C or kill) or `failed` |
| `start_utc`, `end_utc` | the capture period, ISO 8601 UTC. Only lines inside it are collected |
| `timezone` | time zone of the VM logs (syslog lines have no year and no zone; this fixes both) |
| `allowed_sources` | the addresses the traffic may come from (this VM only) |
| `allowed_users` | the SSH user names the traffic may use |

**A capture is valid** (`validate_baseline.py` prints PASS and exits 0) when all of these hold:

1. at least **30 five-minute windows** hold an event, in `auth.log` and in `access.log`
   (clock-aligned windows, like the feature table; `--min-windows` and `--window-minutes`
   change the numbers);
2. the real rules of `rules/` raise **no alert**;
3. no **attack marker**: no hydra, nikto, sqlmap, nmap, gobuster, ... user agent, no request to
   a path of `SENSITIVE_PATHS` (`/.env`, `/admin`, ...), no address given with `--attacker-ip`;
4. every event comes from an `allowed_sources` address and an `allowed_users` user name, and
   lies inside the capture period (2 minutes of tolerance).

Exit codes: 0 PASS, 1 the capture is not valid, 2 usage or file error.

**ARG-60 and ARG-61 reuse this.** An attack scenario writes the same `capture.json` (with
`"scenario": "hydra"` or `"nikto"`), calls `collect_logs.sh` unchanged and copies the folder to
`lab/<scenario>/captures/`. The functions of `argus.lab.capture` (`load_meta`,
`parse_auth_lines`, `parse_web_lines`, `count_windows`, `find_attack_markers`,
`write_manifest`, `verify_manifest`) do the counting and hashing for them; only the verdict
differs (an attack capture must raise alerts, so it needs its own check on top).

## Step by step

All commands are for Git Bash on Windows (repository root) and for the VM
(Ubuntu 22.04, user `rayen`, `192.168.100.100`).

### 1. Copy the three scripts to the VM (Windows)

    scp lab/baseline/setup_vm.sh lab/baseline/generate_normal_traffic.sh \
        lab/baseline/collect_logs.sh rayen@192.168.100.100:~/

### 2. One-time setup (VM)

    ssh rayen@192.168.100.100
    sed -i 's/\r$//' ~/*.sh        # only needed if Windows changed the line endings
    bash setup_vm.sh

It ends with `SSH key login as argus_normal: OK` and `GET /baseline-site/index.html: 200 OK`.

### 3. Look at the plan, then start the capture (VM)

    bash generate_normal_traffic.sh --dry-run --minutes 30      # prints a plan, sends nothing
    nohup bash generate_normal_traffic.sh --minutes 240 > baseline.out 2>&1 &

Use 240 minutes (4 hours): 48 windows, a comfortable margin over 30. The default is 180
(36 windows). The generator keeps going if you close the terminal (`nohup`). Follow it with
`tail -f baseline.out` or `tail -f ~/argus-lab/baseline-*/generator.log`.

While it runs, **do nothing else on the VM** that talks to SSH or Apache, and run no attack
tool. When `baseline.out` says `finished (complete)`, the capture is over.

### 4. Cut the logs (VM)

    bash collect_logs.sh ~/argus-lab/baseline-<start>

It prints the number of lines written to `logs/auth.log` and `logs/access.log`. If the files
cannot be read by `rayen`, it asks for sudo.

### 5. Copy the capture to the repository (Windows)

    mkdir -p lab/baseline/captures
    scp -r rayen@192.168.100.100:argus-lab/baseline-<start> lab/baseline/captures/

### 6. Validate and write the manifest (Windows)

    uv run python lab/baseline/validate_baseline.py lab/baseline/captures/baseline-<start> \
        --write-manifest lab/baseline/manifest.json

Expected: `RESULT: PASS` and `Manifest written: lab/baseline/manifest.json`. On FAIL nothing is
written; the lines starting with `-` say what is wrong (not enough windows, rule alert, attack
marker, unexpected address or user, events outside the period). Fix the cause and capture
again; never edit the logs by hand.

Later, to prove that a local copy is the validated one:

    uv run python lab/baseline/validate_baseline.py lab/baseline/captures/baseline-<start> \
        --verify lab/baseline/manifest.json

### 7. Commit (Windows)

    git add lab/baseline src/argus/lab tests/unit/lab .gitignore .gitattributes
    git status          # captures/ must NOT be listed

### 8. Use the baseline (ARG-62 and later)

The logs are in local time, so tell Argus the zone of the capture (`timezone` in
`capture.json`, for example `Africa/Tunis`) in `argus.toml` (`[ingestion] source_timezone`)
before reading them:

    uv run argus detect lab/baseline/captures/baseline-<start>/logs \
        --events-output data/baseline-events.jsonl --alerts-output data/baseline-alerts.jsonl
    uv run argus analyze --events data/events.jsonl --alerts data/alerts.jsonl \
        --baseline data/baseline-events.jsonl

## What the generator does

* **SSH.** A key-based session as `argus_normal` every 1 to 4 minutes, to `127.0.0.1` or to
  `192.168.100.100` (so the source address is either of the two). Each session stays 1 to 6
  seconds and runs one harmless command (`uptime`, `df -h /`, ...). With a 5 % chance
  (`--typo-percent`) one wrong password comes first, then the correct key login a few seconds
  later: one failed login in a window is what real users produce, and it stays far below the
  brute force rule (5 failures in 60 seconds).
* **Web.** Visits of 2 to 5 pages of `/baseline-site/` with the page's style sheet, script and
  logo, 5 to 25 seconds of reading between pages, 30 to 180 seconds between visits. The user
  agent is an ordinary Firefox, Chrome or Safari string. Every request is answered 200: there
  is no 404, no sensitive path and no tool user agent.
* **Coverage.** No pause is longer than 4 minutes, so no 5-minute window stays empty.
* **Seed.** `--seed N` makes the plan repeatable (the log lines still carry the real time).

## Safety

* The generator sends traffic only to this VM: it refuses any target that is not `127.x.x.x`
  or an address of the VM (`hostname -I`).
* It never scans, never guesses user names, never requests a missing page.
* `argus_normal` has no password and no sudo. Its key is only valid for that user.
* `setup_vm.sh` does not touch the SSH or Apache configuration, the firewall or any port.
* Remove everything afterwards if you wish: `sudo deluser --remove-home argus_normal`,
  `sudo rm -r /var/www/html/baseline-site`, `rm ~/.ssh/argus_baseline_ed25519*`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `bash: $'\r': command not found` | Windows line endings: `sed -i 's/\r$//' ~/*.sh` (the repo's `.gitattributes` keeps `*.sh` in LF) |
| `/var/log/auth.log not found` | `sudo apt install rsyslog` (Ubuntu 22.04 normally has it) |
| key login fails in `setup_vm.sh` | `sudo journalctl -u ssh -n 20`; check `PubkeyAuthentication` in `/etc/ssh/sshd_config` |
| validator: `... windows of 5 minutes, at least 30 are needed` | capture longer (240 min), and check the generator was not interrupted (`status` in `capture.json`) |
| validator: `unexpected source address` | something else used SSH or Apache during the capture; capture again on a quiet VM |
| no `Failed password` line in the log | `PasswordAuthentication no` in sshd: harmless, the typos are just not logged |
