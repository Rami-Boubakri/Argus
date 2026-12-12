# End-to-end demonstration on sample logs

This page shows the whole Argus pipeline on raw log files, from `argus detect` to the HTML
report. It is the demonstration of acceptance test AT-01 (the walking skeleton) and it
repeats the same run on Windows and Linux (AT-18). Everything happens in one folder that git
ignores, so you can run it as often as you like.

    raw logs  ->  argus detect   ->  events.jsonl, alerts.jsonl
              ->  argus analyze  ->  alerts.enriched.jsonl
              ->  argus report   ->  report.html

The three commands share nothing but the files named in their options (FR-CLI-07).

## Before you start

    uv sync --locked

Run every command from the repository root. On Windows use Git Bash (or PowerShell, with the
same commands).

## Run it in one command

    uv run python scripts/demo_pipeline.py

The script writes the sample logs, runs the three commands one after the other, each in its
own process, prints what each one said and how long it took, and then runs `argus analyze`
a second time on the files from step 1 to prove that the result is the same. Add `--open`
to open the report in your browser. Add `--out <folder>` to use another output folder
(the default is `scratch/demo-e2e`, which git ignores).

Expected result (the times differ on your machine):

    0. Sample logs (synthetic, seeded, documentation IP ranges only)
      logs/auth.log: 562 sshd login lines
      logs/access.log: 1638 Apache lines
      malformed lines added on purpose: 4

    1. detect
    $ argus detect logs --rules <rules> --events-output events.jsonl --alerts-output alerts.jsonl
      Detection completed.
      Rules loaded: 8
      Events exported: 2200
      Alerts exported: 671
      Events output: events.jsonl
      Alerts output: alerts.jsonl
      [exit code 0, 2.94 s]

    2. analyze
    $ argus analyze --events events.jsonl --alerts alerts.jsonl -o alerts.enriched.jsonl
      Analysis completed.
      Events loaded: 2200
      Baseline: none (trained on the events)
      Rule alerts loaded: 671
      Anomaly alerts: 8 (AN-ZSCORE: 4, AN-IFOREST: 4, AN-RF: 0)
      Duplicates merged: 661
      Alerts exported: 18
      Alerts output: alerts.enriched.jsonl
      [exit code 0, 3.24 s]

    3. report
    $ argus report --events events.jsonl --alerts alerts.enriched.jsonl -o report.html
      Report completed.
      Events analysed: 2200
      Alerts reported: 18
      Occurrences: 679
      By severity: critical: 3, high: 5, medium: 10, low: 0
      By detection type: rule: 12, anomaly: 6
      Report output: report.html
      [exit code 0, 2.71 s]

    Same result from the files alone (FR-CLI-07): yes
    Report: scratch/demo-e2e/report.html   (scratch\demo-e2e\report.html on Windows)

The events (2200), the 4 rejected lines and the anomaly alerts come from the sample logs and
the models only. The numbers that depend on the rule files in `rules/` (rules loaded, rule
alerts, duplicates merged, and the totals after them) change when rules are added.

## What the sample logs contain

The logs are written by `lab/sample/gen_sample_logs.py` with a fixed seed (42), so every run
produces the same files. They are synthetic: the addresses come from the documentation range
`203.0.113.0/24` and `198.51.100.0/24` and from the lab network `192.168.56.0/24`, so there is
no real address or personal data (FR-LAB-07).

| File | Content |
|---|---|
| `auth.log` | 5 hours of normal SSH logins from four lab addresses, an SSH brute force from `203.0.113.66` (two fast bursts of 60 and 30 failures, 8 minutes apart), 2 malformed lines |
| `access.log` | 5 hours of normal browsing from the same four addresses, a web scan from `198.51.100.23` (300 requests in about a minute, mostly 404 on sensitive paths, Nikto user agent), 2 malformed lines |

Five hours are 60 windows of 5 minutes, more than the 30 windows the anomaly models need
(`min_baseline_windows` and `min_train_windows` in `argus.toml`).

## What to look for

- `rejected.jsonl` holds the 4 malformed lines with their file and line number. The run
  does not stop (FR-ING-06, FR-ING-07).
- `alerts.jsonl` holds the rule alerts of `argus detect`: the authentication rules (SL-AUTH-001
  and others) for `203.0.113.66` and the SL-WEB rules for `198.51.100.23`.
- `alerts.enriched.jsonl` adds the anomaly alerts of the Z-score (AN-ZSCORE) and of the
  Isolation Forest (AN-IFOREST) for both attackers, and merges the two brute-force bursts
  into one SL-AUTH-001 alert.
- `report.html` is a single file. Open it in a browser: the summary by severity and by
  detection type, the alert table, and one card per alert with its raw log lines.
- `run-times.json` has the time of every step (NFR-PERF-02).

The anomaly models also flag a normal window or two (false positives). They are
trained on the same events they score, because this demo has no separate normal-only
baseline. `argus analyze --baseline <events.jsonl>` and `argus train` are the next steps
for the real lab captures.

## Run the steps yourself

The script only calls the public commands. This is the same run, one command at a time:

    uv run python lab/sample/gen_sample_logs.py --out scratch/demo-e2e/logs
    uv run argus detect scratch/demo-e2e/logs --events-output scratch/demo-e2e/events.jsonl --alerts-output scratch/demo-e2e/alerts.jsonl
    uv run argus analyze --events scratch/demo-e2e/events.jsonl --alerts scratch/demo-e2e/alerts.jsonl -o scratch/demo-e2e/alerts.enriched.jsonl
    uv run argus report --events scratch/demo-e2e/events.jsonl --alerts scratch/demo-e2e/alerts.enriched.jsonl -o scratch/demo-e2e/report.html

Run this way, the commands read the settings of `argus.toml` in the repository root, so the
rejected lines go to `data/rejected.jsonl`. The script uses its own small `argus.toml` inside
the output folder instead.

Because each command only reads files, you can stop after any step, come back in another
session and run the next one. `argus analyze` on the saved `events.jsonl` and `alerts.jsonl`
gives the same `alerts.enriched.jsonl` as the chained run.

## Run times

`scripts/demo_pipeline.py` prints the time of each step and saves it in
`scratch/demo-e2e/run-times.json`. On the sample logs (2200 events) the whole pipeline takes
about 9 seconds on a Windows laptop with Python 3.11 (detect 2.94 s, analyze 3.24 s,
report 2.71 s). NFR-PERF-02 asks for a time on the full lab dataset, which is still to be
agreed; these numbers are the first data point for it.

## Test

`tests/integration/test_end_to_end_demo.py` runs the script in a temporary folder and checks
each step: the exit codes, the number of events, the rejected lines, SL-AUTH-001 and the web
rule alert, the Z-score and Isolation Forest alerts of both attackers, the content of the
report, the recorded times, and the same result in a later session.

## Final demonstration

The demonstration for the supervising professor, on the laboratory captures with the
evaluation, a rehearsal plan and the hand-in checklist, is in `docs/final_demo.md`. Its script
is `scripts/final_demo.sh`.
