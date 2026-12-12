#!/usr/bin/env bash
# Argus final demonstration (ARG-66, NFR-DOC-01).
#
# Runs the whole pipeline on the laboratory captures: detect, train, analyze, report,
# OCSF export and the four-detector evaluation. If a capture is missing or does not match
# the recorded one, or if the laboratory run fails, it runs the same steps on a synthetic
# data set instead (documentation address ranges only).
#
# Usage, from the repository root (Git Bash on Windows, or Linux):
#     bash scripts/final_demo.sh               laboratory captures, synthetic fallback
#     bash scripts/final_demo.sh --synthetic   force the synthetic data set
#
# Everything is written to data/final-demo/ (git ignores data/). No tracked file is
# modified or committed. The commands read "argus.toml" from their working directory, so
# the demo runs them inside data/final-demo/ with a modified copy of the repository
# argus.toml (see below). The repository argus.toml is never touched.
#
# Command prefix: "uv run --locked" by default. Override it with the ARGUS_RUN variable,
# for example ARGUS_RUN="uv run" or ARGUS_RUN="env" (to use the argus already on PATH).

set -euo pipefail

MODE="auto"
case "${1:-}" in
    "") ;;
    --synthetic) MODE="synthetic" ;;
    --lab) MODE="lab" ;;
    -h | --help)
        sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "Unknown option: $1 (use --synthetic, or no option)" >&2
        exit 2
        ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# ----- the three recorded captures (git-ignored) and the labels ---------------------------
BASELINE_DIR="lab/baseline/captures/baseline-20261211T145607Z"
HYDRA_DIR="lab/hydra/captures/hydra-20261212T164138Z"
NIKTO_DIR="lab/nikto/captures/nikto-20261212T174807Z"
LABELS="lab/ground_truth/labels.csv"

DEMO="data/final-demo"
UP="../.."  # from data/final-demo/ back to the repository root

banner() {
    printf '\n==============================================================================\n'
    printf '%s\n' "$1"
    printf '==============================================================================\n'
}

lines_of() { wc -l < "$1" | tr -d ' \r'; }

expect_lines() { # file expected_line_count
    [ -f "$1" ] && [ "$(lines_of "$1")" = "$2" ]
}

captures_ok() {
    local d
    for d in "$BASELINE_DIR" "$HYDRA_DIR" "$NIKTO_DIR"; do
        if [ ! -f "$d/capture.json" ]; then
            echo "  missing: $d/capture.json"
            return 1
        fi
    done
    expect_lines "$BASELINE_DIR/logs/auth.log" 369 || { echo "  baseline auth.log: not 369 lines"; return 1; }
    expect_lines "$BASELINE_DIR/logs/access.log" 956 || { echo "  baseline access.log: not 956 lines"; return 1; }
    expect_lines "$HYDRA_DIR/logs/auth.log" 37 || { echo "  hydra auth.log: not 37 lines"; return 1; }
    expect_lines "$HYDRA_DIR/logs/access.log" 0 || { echo "  hydra access.log: not 0 lines"; return 1; }
    expect_lines "$NIKTO_DIR/logs/auth.log" 0 || { echo "  nikto auth.log: not 0 lines"; return 1; }
    expect_lines "$NIKTO_DIR/logs/access.log" 4360 || { echo "  nikto access.log: not 4360 lines"; return 1; }
    [ -f "$LABELS" ] || { echo "  missing: $LABELS"; return 1; }
    [ "$(grep -c '192.168.33.130' "$LABELS")" = "2" ] || { echo "  $LABELS: expected the Hydra and Nikto rows"; return 1; }
    return 0
}

# ----- automatic mode: choose the data set, fall back if the laboratory run fails --------
if [ "$MODE" = "auto" ]; then
    banner "Step 0 of 7 - Checking the laboratory captures and the labels"
    if captures_ok; then
        echo "All three captures and the labels are present: running on the laboratory data."
        if bash "$0" --lab; then
            exit 0
        fi
        echo
        echo "The laboratory run failed. Falling back to the synthetic data set."
        exec bash "$0" --synthetic
    fi
    echo "A capture or the labels are missing or different: using the synthetic data set."
    exec bash "$0" --synthetic
fi

if [ "$MODE" = "lab" ]; then
    banner "Step 0 of 7 - Mode: LABORATORY captures (baseline, Hydra, Nikto)"
    captures_ok || { echo "The laboratory captures are not complete."; exit 1; }
    TRAIN_FRACTION="0.975"
else
    banner "Step 0 of 7 - Mode: SYNTHETIC data set (fallback, no live capture needed)"
    TRAIN_FRACTION="0.80"
fi

# ----- command prefix --------------------------------------------------------------------
if [ -n "${ARGUS_RUN:-}" ]; then
    read -r -a RUN <<< "$ARGUS_RUN"
else
    RUN=(uv run --locked)
fi
echo "Command prefix: ${RUN[*]}"

# ----- clean demo folder and the demo configuration --------------------------------------
rm -rf "$DEMO"
mkdir -p "$DEMO/logs-all" "$DEMO/logs-baseline" "$DEMO/logs"

if command -v git > /dev/null 2>&1 && git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    if ! git check-ignore -q "$DEMO/events.jsonl"; then
        echo "WARNING: $DEMO is not ignored by git. Never run git add on it."
    fi
fi

# The commands have no --config option: they read argus.toml from the working directory.
# So the demo copies the repository file into the demo folder with its training split and
# its rejected-lines path changed, and runs every command from there.
sed -e 's|^rejected_path = .*|rejected_path = "rejected.jsonl"|' \
    -e "s|^train_fraction = .*|train_fraction = $TRAIN_FRACTION|" \
    -e 's|"data/GeoLite2|"../GeoLite2|' \
    argus.toml > "$DEMO/argus.toml"
grep -q "^train_fraction = $TRAIN_FRACTION\$" "$DEMO/argus.toml" || { echo "Cannot set train_fraction: argus.toml has changed?"; exit 1; }
grep -q '^rejected_path = "rejected.jsonl"$' "$DEMO/argus.toml" || { echo "Cannot set rejected_path: argus.toml has changed?"; exit 1; }
echo "Demo configuration: $DEMO/argus.toml (train_fraction = $TRAIN_FRACTION, rejected lines kept in the demo folder)"

# Run one command from inside the demo folder, show it, and keep its output in logs/NAME.txt.
# The "Rejected record" lines of detect (malformed log lines, expected) are counted, not shown.
step() { # name command...
    local name="$1"
    shift
    printf '\n$ %s\n' "$*"
    (cd "$DEMO" && "$@") > "$DEMO/logs/$name.txt" 2>&1 || {
        grep -v '^Rejected record' "$DEMO/logs/$name.txt" || true
        echo "FAILED: $name (full output: $DEMO/logs/$name.txt)" >&2
        return 1
    }
    grep -v '^Rejected record' "$DEMO/logs/$name.txt" || true
    local rejected
    rejected="$(grep -c '^Rejected record' "$DEMO/logs/$name.txt" || true)"
    if [ "$rejected" != "0" ]; then
        echo "(plus $rejected rejected-record lines: malformed log lines, listed in $DEMO/rejected.jsonl)"
    fi
}

# ----- step 1: log folders and ground truth ----------------------------------------------
banner "Step 1 of 7 - Building the combined log folder and the baseline-only log folder"
if [ "$MODE" = "lab" ]; then
    cat "$BASELINE_DIR/logs/auth.log" > "$DEMO/logs-baseline/auth.log"
    cat "$BASELINE_DIR/logs/access.log" > "$DEMO/logs-baseline/access.log"
    cat "$BASELINE_DIR/logs/auth.log" "$HYDRA_DIR/logs/auth.log" "$NIKTO_DIR/logs/auth.log" > "$DEMO/logs-all/auth.log"
    cat "$BASELINE_DIR/logs/access.log" "$HYDRA_DIR/logs/access.log" "$NIKTO_DIR/logs/access.log" > "$DEMO/logs-all/access.log"
    tr -d '\r' < "$LABELS" > "$DEMO/eval-labels.csv"
else
    # Synthetic data set B: 6 hours of normal traffic, an SSH brute force and a web scan,
    # moved 30 days after the training set A (step 3) so that the two do not overlap in time.
    "${RUN[@]}" python lab/synthetic/gen_synthetic_events.py --seed 43 \
        --out "$DEMO/logs/synthetic-b-events.jsonl" --labels "$DEMO/logs/synthetic-b-labels.csv"
    "${RUN[@]}" python - "$DEMO" <<'PY'
"""Write raw log files and shifted labels from the synthetic events (data set B)."""
import csv
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

demo = Path(sys.argv[1])
shift = timedelta(days=30)
attackers = {"203.0.113.66", "198.51.100.23"}
files = {}
for folder in ("logs-all", "logs-baseline"):
    for name in ("auth.log", "access.log"):
        files[(folder, name)] = (demo / folder / name).open("w", encoding="utf-8", newline="\n")
counts = {"auth.log": 0, "access.log": 0}
with (demo / "logs" / "synthetic-b-events.jsonl").open(encoding="utf-8") as source:
    for line in source:
        event = json.loads(line)
        when = datetime.fromisoformat(event["@timestamp"]) + shift
        original = event["event"]["original"]
        if event["event"]["dataset"] == "system.auth":
            # "Nov  1 08:00:55 host ..." has no year, so write the ISO form of the sample logs.
            text = when.isoformat(timespec="microseconds") + " " + original[16:]
            name = "auth.log"
        else:
            stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
            text = re.sub(r"\[[^\]]+\]", "[" + stamp + "]", original, count=1)
            name = "access.log"
        files[("logs-all", name)].write(text + "\n")
        if event["source"]["ip"] not in attackers:
            files[("logs-baseline", name)].write(text + "\n")
        counts[name] += 1
for handle in files.values():
    handle.close()
with (demo / "logs" / "synthetic-b-labels.csv").open(encoding="utf-8", newline="") as source:
    rows = list(csv.reader(source))
with (demo / "eval-labels.csv").open("w", encoding="utf-8", newline="") as target:
    writer = csv.writer(target, lineterminator="\n")
    writer.writerow(rows[0])
    for ip, start, end, kind, tool in rows[1:]:
        shifted = [(datetime.fromisoformat(value) + shift).isoformat() for value in (start, end)]
        writer.writerow([ip, *shifted, kind, tool])
print("Raw logs written (data set B, shifted by 30 days):", counts)
PY
fi
wc -l "$DEMO"/logs-baseline/*.log "$DEMO"/logs-all/*.log
echo "Ground truth used for the evaluation ($DEMO/eval-labels.csv):"
cat "$DEMO/eval-labels.csv"

# ----- step 2: detect --------------------------------------------------------------------
banner "Step 2 of 7 - argus detect: parse the logs and apply the YAML rules"
step detect-all "${RUN[@]}" argus detect logs-all --rules "$UP/rules" --events-output events.jsonl --alerts-output alerts.jsonl
step detect-baseline "${RUN[@]}" argus detect logs-baseline --rules "$UP/rules" --events-output baseline-events.jsonl --alerts-output baseline-alerts.jsonl

# ----- step 3: training set and Random Forest -----------------------------------------------
banner "Step 3 of 7 - argus train: Random Forest on synthetic attacks plus the early baseline"
"${RUN[@]}" python lab/synthetic/gen_synthetic_events.py \
    --out "$DEMO/synthetic-events.jsonl" --labels "$DEMO/synthetic-labels.csv"
cat "$DEMO/synthetic-events.jsonl" "$DEMO/events.jsonl" > "$DEMO/train-events.jsonl"
{ tr -d '\r' < "$DEMO/synthetic-labels.csv"; tail -n +2 "$DEMO/eval-labels.csv"; } > "$DEMO/train-labels.csv"
echo "Training labels (synthetic attacks first, then the attacks of the evaluated data set):"
cat "$DEMO/train-labels.csv"
step train "${RUN[@]}" argus train --events train-events.jsonl --labels train-labels.csv

# ----- step 4: analyze ----------------------------------------------------------------------
banner "Step 4 of 7 - argus analyze: anomaly detection, deduplication, MITRE mapping, enrichment"
step analyze "${RUN[@]}" argus analyze --events events.jsonl --alerts alerts.jsonl --baseline baseline-events.jsonl -o alerts.enriched.jsonl

# ----- step 5: report and OCSF export ------------------------------------------------------
banner "Step 5 of 7 - argus report (HTML) and argus export (OCSF)"
step report "${RUN[@]}" argus report --events events.jsonl --alerts alerts.enriched.jsonl -o report.html
step export "${RUN[@]}" argus export --events events.jsonl --alerts alerts.enriched.jsonl -o ocsf
echo "HTML report: $ROOT/$DEMO/report.html  (open it in a browser)"

# ----- step 6: evaluation ------------------------------------------------------------------
banner "Step 6 of 7 - lab/eval.py: YAML rules, Z-score, Isolation Forest and Random Forest"
EVAL=(python "$UP/lab/eval.py" --config argus.toml --events events.jsonl --alerts alerts.jsonl
    --labels eval-labels.csv --baseline baseline-events.jsonl --model-dir models)
# The per-rule table needs --rules in the newer lab/eval.py; older copies do not have it.
if (cd "$DEMO" && "${RUN[@]}" python "$UP/lab/eval.py" --help) 2> /dev/null | grep -q -- '--rules'; then
    EVAL+=(--rules "$UP/rules")
fi
step evaluation "${RUN[@]}" "${EVAL[@]}" -o evaluation.json
(cd "$DEMO" && "${RUN[@]}" "${EVAL[@]}" -o evaluation.csv) > "$DEMO/logs/evaluation-csv.txt" 2>&1
echo
echo "evaluation.csv:"
cat "$DEMO/evaluation.csv"

# ----- step 7: summary -------------------------------------------------------------------
banner "Step 7 of 7 - Summary"
echo "Mode: $MODE"
echo "Output folder: $ROOT/$DEMO"
for f in events.jsonl alerts.jsonl baseline-events.jsonl alerts.enriched.jsonl report.html evaluation.json evaluation.csv; do
    printf '  %-26s %s bytes\n' "$f" "$(wc -c < "$DEMO/$f" | tr -d ' \r')"
done
ls "$DEMO/ocsf" 2> /dev/null | sed 's|^|  ocsf/|'
echo "  models/rf_auth.json, models/rf_web.json (Random Forest metadata)"
echo "  logs/*.txt (the output of every command)"

if [ "$MODE" = "lab" ]; then
    echo
    echo "Check against the recorded laboratory run (a difference is a warning, not an error):"
    check() { # label logfile pattern
        if grep -q -- "$3" "$DEMO/logs/$2.txt"; then echo "  OK    $1"; else echo "  DIFF  $1 (expected: $3)"; fi
    }
    check "combined run: 8 rules loaded" detect-all "Rules loaded: 8"
    check "combined run: 5391 events" detect-all "Events exported: 5391"
    check "combined run: 466 alerts" detect-all "Alerts exported: 466"
    check "baseline run: 1031 events" detect-baseline "Events exported: 1031"
    check "baseline run: 0 alerts" detect-baseline "Alerts exported: 0"
    check "train: 2 models written" train "Models written: 2"
    check "train: auth 377 windows" train "auth: 377 windows, 367 train (3 attack), 10 test (1 attack)"
    check "train: web 859 windows" train "web: 859 windows, 837 train (2 attack), 22 test (2 attack)"
    check "analyze: 10 anomaly alerts" analyze "Anomaly alerts: 10 (AN-ZSCORE: 3, AN-IFOREST: 5, AN-RF: 2)"
    check "eval: YAML rules 1.000 1.000 1.000" evaluation "YAML rules             1.000   1.000   1.000"
    check "eval: Z-score 0.750 1.000 0.857" evaluation "Z-score                0.750   1.000   0.857"
    check "eval: Isolation Forest 1.000 0.667 0.800" evaluation "Isolation Forest       1.000   0.667   0.800"
    check "eval: Random Forest 1.000 0.667 0.800" evaluation "Random Forest          1.000   0.667   0.800"
fi

echo
echo "Done. Everything was written under $DEMO; no tracked file was changed."