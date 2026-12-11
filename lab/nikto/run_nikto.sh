#!/usr/bin/env bash
# Run the Nikto web scan of ARG-61 (FR-LAB-04) and write the capture markers.
# Run it ON THE KALI VM (192.168.33.130). It only ever scans the Ubuntu VM (192.168.33.131):
#
#     bash run_nikto.sh --dry-run      # checks and prints the plan, sends nothing
#     bash run_nikto.sh                # runs the scan (at most MAXTIME seconds)
#
# It writes ~/argus-lab/nikto-<start UTC>/ with
#
#     capture.json      markers: scenario, start_utc, end_utc, attacker, target, tool, command
#     nikto_report.txt  Nikto's own report
#     nikto.out         Nikto's terminal output
#
# Copy that folder to the Ubuntu VM and run lab/baseline/collect_logs.sh on it there.
#
# Options: --dry-run, --target IP (inside 192.168.33.0/24, default 192.168.33.131),
# --maxtime SECONDS (default 600). Environment: OUT_DIR (default ~/argus-lab).

set -euo pipefail

SOURCE_IP="192.168.33.130"
DEFAULT_TARGET="192.168.33.131"
LAB_PREFIX="192.168.33."
# Fixed tuning: 1 interesting files, 2 misconfiguration, 3 information disclosure,
# b software identification. Same tests on every run, no injection, no denial of service.
TUNING="123b"

TARGET="$DEFAULT_TARGET"
MAXTIME=600
DRY_RUN=0
OUT_DIR="${OUT_DIR:-$HOME/argus-lab}"

fail() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --target) [ $# -ge 2 ] || fail "--target needs an address"; TARGET="$2"; shift ;;
        --maxtime) [ $# -ge 2 ] || fail "--maxtime needs seconds"; MAXTIME="$2"; shift ;;
        -h | --help) sed -n '2,18p' "$0"; exit 0 ;;
        *) fail "unknown option $1" ;;
    esac
    shift
done

# --- safety checks ---------------------------------------------------------------------
case "$MAXTIME" in
    '' | *[!0-9]*) fail "--maxtime must be a number of seconds" ;;
esac
[ "$MAXTIME" -ge 60 ] && [ "$MAXTIME" -le 3600 ] || fail "--maxtime must be 60 to 3600 seconds"

last_octet="${TARGET#"$LAB_PREFIX"}"
if [ "$last_octet" = "$TARGET" ] || ! [[ "$last_octet" =~ ^[0-9]{1,3}$ ]] \
    || [ "$last_octet" -lt 1 ] || [ "$last_octet" -gt 254 ]; then
    fail "target $TARGET is outside the lab network ${LAB_PREFIX}0/24"
fi
[ "$TARGET" != "$SOURCE_IP" ] || fail "the target is this Kali VM"

ip -4 -o addr show | grep -qw "$SOURCE_IP" \
    || fail "this machine does not have the lab address $SOURCE_IP: run it on the Kali VM"
if [ -n "$(ip -4 route show default)" ] || [ -n "$(ip -6 route show default 2>/dev/null)" ]; then
    fail "this VM has a default route (not isolated): $(ip route show default | head -n 1)"
fi
route="$(ip -4 route get "$TARGET" 2>/dev/null)" || fail "no route to $TARGET"
case "$route" in
    *" via "*) fail "$TARGET is reached through a gateway, not the host-only network: $route" ;;
esac
command -v nikto >/dev/null || fail "nikto is not installed (sudo apt install nikto)"
command -v curl >/dev/null || fail "curl is not installed"

NIKTO_VERSION="$(nikto -Version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
NIKTO_VERSION="${NIKTO_VERSION:-unknown}"

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

plan() {
    echo "Source:  $SOURCE_IP ($(hostname))"
    echo "Target:  http://$TARGET/"
    echo "Nikto:   $NIKTO_VERSION, tuning $TUNING, at most ${MAXTIME}s, default user agent"
}

if [ "$DRY_RUN" -eq 1 ]; then
    plan
    echo "Command: nikto -h http://$TARGET/ -port 80 -nossl -Tuning $TUNING -maxtime ${MAXTIME}s" \
        "-nointeractive -ask no -Format txt -output nikto_report.txt"
    echo "Dry run: isolation checks passed, nothing was sent to $TARGET."
    exit 0
fi

# The target must answer HTTP before the capture starts (this request is outside the period).
code="$(curl -s -o /dev/null -m 5 -A "argus-lab-preflight" -w '%{http_code}' "http://$TARGET/" || true)"
case "$code" in
    [1-5][0-9][0-9]) echo "Preflight: http://$TARGET/ answered $code" ;;
    *) fail "http://$TARGET/ does not answer (curl code '$code'): start Apache on Ubuntu" ;;
esac
sleep 3  # keep the preflight request out of the capture period

START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CAPTURE_ID="nikto-$(date -u -d "$START_UTC" +%Y%m%dT%H%M%SZ)"
CAPTURE_DIR="$OUT_DIR/$CAPTURE_ID"
mkdir -p "$CAPTURE_DIR"
# Nikto runs inside the capture folder, so the recorded command holds no home path.
CMD=(nikto -h "http://$TARGET/" -port 80 -nossl -Tuning "$TUNING" -maxtime "${MAXTIME}s"
    -nointeractive -ask no -Format txt -output nikto_report.txt)
COMMAND="${CMD[*]}"

write_markers() { # STATUS END_UTC EXIT_CODE
    cat >"$CAPTURE_DIR/capture.json" <<JSON
{
  "capture_id": "$CAPTURE_ID",
  "scenario": "nikto",
  "status": "$1",
  "start_utc": "$START_UTC",
  "end_utc": "$2",
  "timezone": "UTC",
  "hostname": "$(json_escape "$(hostname)")",
  "source_ip": "$SOURCE_IP",
  "target": "$TARGET",
  "tool": "nikto",
  "tool_version": "$(json_escape "$NIKTO_VERSION")",
  "tuning": "$TUNING",
  "maxtime_seconds": $MAXTIME,
  "command": "$(json_escape "$COMMAND")",
  "exit_code": $3,
  "allowed_sources": ["$SOURCE_IP", "127.0.0.1", "::1", "$TARGET"],
  "allowed_users": []
}
JSON
}

plan
echo "Capture: $CAPTURE_DIR (start $START_UTC)"
write_markers running "" -1
set +e
(cd "$CAPTURE_DIR" && "${CMD[@]}") >"$CAPTURE_DIR/nikto.out" 2>&1
EXIT_CODE=$?
set -e
sleep 1  # the end marker is the next whole second after the last request
END_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
write_markers complete "$END_UTC" "$EXIT_CODE"

echo "Nikto exit code $EXIT_CODE (Nikto also exits non-zero when it reports findings)"
echo "finished (complete): $START_UTC to $END_UTC"
echo "Next: copy $CAPTURE_DIR to the Ubuntu VM and run collect_logs.sh on it."