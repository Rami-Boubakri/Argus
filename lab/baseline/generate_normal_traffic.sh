#!/usr/bin/env bash
# Produce normal, scripted SSH and web activity on the lab VM and mark the capture period
# (ARG-59, FR-LAB-02). Run it ON THE VM after setup_vm.sh, before any attack traffic:
#
#     bash generate_normal_traffic.sh                   # 180 minutes, the default
#     bash generate_normal_traffic.sh --minutes 240     # a longer, safer capture
#     bash generate_normal_traffic.sh --dry-run         # print a plan, change nothing
#
# What it does, in parallel for the whole duration:
#   * SSH: a short key-based session as the user argus_normal every 1 to 4 minutes, to
#     127.0.0.1 or to the VM's own address. Now and then (--typo-percent) the session is
#     preceded by one wrong password, as a person who mistypes does.
#   * Web: a person browsing /baseline-site/ with an ordinary browser user agent: a page, its
#     style sheet, script and logo, a pause to read, then another page by following a link.
#   * The pauses are short enough (4 minutes at most) that no 5-minute window stays empty.
#
# What it never does: it talks only to this VM (it refuses any other address), runs no scan,
# requests only pages that exist, and uses no tool or user agent that a rule would flag.
#
# It writes the capture folder  $HOME/argus-lab/<capture_id>/  with
#   capture.json   the markers (scenario, start, end, time zone, allowed sources and users)
#   generator.log  one line per action
# Then run collect_logs.sh on that folder.

set -euo pipefail

SCENARIO="${SCENARIO:-baseline}"
OUT_ROOT="${OUT_ROOT:-$HOME/argus-lab}"
MINUTES="${MINUTES:-180}"
SSH_USER="${SSH_USER:-argus_normal}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/argus_baseline_ed25519}"
TARGETS="${TARGETS:-127.0.0.1 192.168.100.100}"
SSH_GAP_MIN="${SSH_GAP_MIN:-60}"
SSH_GAP_MAX="${SSH_GAP_MAX:-240}"
WEB_GAP_MIN="${WEB_GAP_MIN:-30}"
WEB_GAP_MAX="${WEB_GAP_MAX:-180}"
TYPO_PERCENT="${TYPO_PERCENT:-5}"
SITE="${SITE:-/baseline-site}"
SEED="${SEED:-}"
DRY_RUN=0

usage() {
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
    echo
    echo "Options: --minutes N  --out DIR  --seed N  --typo-percent P  --dry-run  --help"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --minutes) MINUTES="$2"; shift 2 ;;
        --out) OUT_ROOT="$2"; shift 2 ;;
        --seed) SEED="$2"; shift 2 ;;
        --typo-percent) TYPO_PERCENT="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

case "$MINUTES" in ''|*[!0-9]*) fail "--minutes must be a whole number" ;; esac
case "$TYPO_PERCENT" in ''|*[!0-9]*) fail "--typo-percent must be a whole number" ;; esac
[ "$MINUTES" -ge 1 ] || fail "--minutes must be at least 1"
[ "$TYPO_PERCENT" -le 100 ] || fail "--typo-percent must be between 0 and 100"
[ "$SSH_GAP_MIN" -le "$SSH_GAP_MAX" ] || fail "SSH_GAP_MIN is larger than SSH_GAP_MAX"
[ "$WEB_GAP_MIN" -le "$WEB_GAP_MAX" ] || fail "WEB_GAP_MIN is larger than WEB_GAP_MAX"
[ "$SSH_GAP_MAX" -lt 300 ] && [ "$WEB_GAP_MAX" -lt 300 ] \
    || echo "WARNING: a gap of 300 s or more can leave a 5-minute window empty" >&2
if [ -n "$SEED" ]; then
    case "$SEED" in *[!0-9]*) fail "--seed must be a whole number" ;; esac
    RANDOM="$SEED"
fi

read -r -a TARGET_LIST <<<"$TARGETS"

# ------------------------------------------------------------------ safety: only this VM
is_local_address() {
    local address="$1" own
    case "$address" in
        127.*) return 0 ;;
    esac
    for own in $(hostname -I 2>/dev/null); do
        [ "$own" = "$address" ] && return 0
    done
    return 1
}

if [ "$DRY_RUN" -eq 0 ]; then
    for target in "${TARGET_LIST[@]}"; do
        is_local_address "$target" || fail "$target is not an address of this machine; refusing to send traffic to it"
    done
    command -v ssh >/dev/null || fail "ssh client not found"
    command -v curl >/dev/null || fail "curl not found (sudo apt install curl)"
    [ -r "$SSH_KEY" ] || fail "SSH key $SSH_KEY not found. Run setup_vm.sh first"
fi

# ------------------------------------------------------------------ clock
# In a dry run the clock is virtual: sleeping only moves SIM_NOW forward.
SIM_NOW=0
now() {
    if [ "$DRY_RUN" -eq 1 ]; then echo "$SIM_NOW"; else date +%s; fi
}
pause() {
    if [ "$DRY_RUN" -eq 1 ]; then SIM_NOW=$((SIM_NOW + $1)); else sleep "$1"; fi
}
# between LOW HIGH: sets R to a random whole number from LOW to HIGH. No subshell is used,
# so a --seed gives the same plan every time.
R=0
between() { R=$(($1 + RANDOM % ($2 - $1 + 1))); }
# pick ARRAY_NAME: sets PICKED to a random element of the array.
PICKED=""
pick() {
    local -n list="$1"
    PICKED="${list[RANDOM % ${#list[@]}]}"
}
utc_stamp() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }

# ------------------------------------------------------------------ capture folder
if [ "$DRY_RUN" -eq 1 ]; then
    START_EPOCH=0
    CAPTURE_ID="$SCENARIO-dry-run"
    CAPTURE_DIR="(not created)"
else
    START_EPOCH="$(date +%s)"
    CAPTURE_ID="$SCENARIO-$(date -u -d "@$START_EPOCH" +%Y%m%dT%H%M%SZ)"
    CAPTURE_DIR="$OUT_ROOT/$CAPTURE_ID"
    mkdir -p "$CAPTURE_DIR"
fi
END_EPOCH=$((START_EPOCH + MINUTES * 60))
GEN_LOG="$CAPTURE_DIR/generator.log"
SIM_NOW="$START_EPOCH"

log_action() {
    local kind="$1" detail="$2" stamp
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'plan  +%02d:%02d:%02d  %-5s %s\n' $(($(now) / 3600)) $(($(now) % 3600 / 60)) $(($(now) % 60)) "$kind" "$detail"
    else
        stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '%s %s %s\n' "$stamp" "$kind" "$detail" >>"$GEN_LOG"
    fi
}

json_list() {
    local item out="" sep=""
    for item in "$@"; do
        out="$out$sep\"$item\""
        sep=", "
    done
    printf '[%s]' "$out"
}

timezone_name() {
    local zone=""
    zone="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
    [ -n "$zone" ] || zone="$(cat /etc/timezone 2>/dev/null || true)"
    echo "${zone:-UTC}"
}

# write_markers STATUS END_EPOCH_OR_EMPTY
write_markers() {
    local status="$1" end_value="$2" end_json="null" sources=()
    [ "$DRY_RUN" -eq 0 ] || return 0
    [ -z "$end_value" ] || end_json="\"$(utc_stamp "$end_value")\""
    # Every address of this VM: the traffic can only come from them.
    mapfile -t sources < <({ printf '%s\n' "${TARGET_LIST[@]}"; hostname -I 2>/dev/null | tr ' ' '\n'; } | sed '/^$/d' | sort -u)
    cat >"$CAPTURE_DIR/capture.json" <<JSON
{
  "capture_id": "$CAPTURE_ID",
  "scenario": "$SCENARIO",
  "status": "$status",
  "start_utc": "$(utc_stamp "$START_EPOCH")",
  "end_utc": $end_json,
  "timezone": "$(timezone_name)",
  "hostname": "$(hostname)",
  "allowed_sources": $(json_list "${sources[@]}"),
  "allowed_users": $(json_list "$SSH_USER"),
  "minutes_planned": $MINUTES
}
JSON
}

# ------------------------------------------------------------------ SSH part
# shellcheck disable=SC2034 # read through the pick() name reference
SESSION_COMMANDS=("uptime" "date" "df -h /" "free -m" "ls -l" "who -q" "hostname")
ASKPASS=""

SSH_OPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new
    -o "UserKnownHostsFile=$CAPTURE_DIR/known_hosts" -o ConnectTimeout=5 -o LogLevel=ERROR)

# A short session: stay a few seconds, run one harmless command, leave.
ssh_key_session() {
    local target="$1" command="$2" stay
    between 1 6
    stay="$R"
    ssh -i "$SSH_KEY" -o BatchMode=yes "${SSH_OPTS[@]}" "$SSH_USER@$target" \
        "sleep $stay; $command" >/dev/null 2>&1
}

# One wrong password, offered through SSH_ASKPASS so that no terminal is needed.
ssh_typo() {
    DISPLAY="" SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force \
        ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password \
        -o NumberOfPasswordPrompts=1 "${SSH_OPTS[@]}" "$SSH_USER@$1" true >/dev/null 2>&1 || true
}

ssh_loop() {
    local target command
    while [ "$(now)" -lt "$END_EPOCH" ]; do
        pick TARGET_LIST
        target="$PICKED"
        pick SESSION_COMMANDS
        command="$PICKED"
        if [ "$((RANDOM % 100))" -lt "$TYPO_PERCENT" ]; then
            log_action ssh "typo $SSH_USER@$target (one wrong password)"
            [ "$DRY_RUN" -eq 1 ] || ssh_typo "$target"
            between 3 10
            pause "$R"
        fi
        log_action ssh "login $SSH_USER@$target key, then: $command"
        if [ "$DRY_RUN" -eq 0 ] && ! ssh_key_session "$target" "$command"; then
            log_action error "ssh login to $target failed"
        fi
        between "$SSH_GAP_MIN" "$SSH_GAP_MAX"
        pause "$R"
    done
}

# ------------------------------------------------------------------ web part
# shellcheck disable=SC2034 # read through the pick() name reference
USER_AGENTS=(
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15"
)
# shellcheck disable=SC2034 # read through the pick() name reference
PAGES=(
    "index.html" "about.html" "services.html" "pricing.html" "contact.html"
    "blog/index.html" "blog/welcome.html" "blog/release-notes.html" "blog/faq.html"
)
ASSETS=("css/site.css" "js/app.js" "img/logo.svg")

# fetch AGENT REFERER URL: one browser-like GET; prints the HTTP status ("000" on failure).
fetch() {
    local agent="$1" referer="$2" url="$3" extra=()
    [ -z "$referer" ] || extra=(-e "$referer")
    curl -s -o /dev/null -w '%{http_code}' --max-time 10 --compressed \
        -A "$agent" "${extra[@]}" -H 'Accept-Language: en-US,en;q=0.9' "$url" || true
}

web_visit() {
    local base agent page asset referer="" code steps step
    pick TARGET_LIST
    base="http://$PICKED"
    pick USER_AGENTS
    agent="$PICKED"
    between 2 5
    steps="$R"
    page="${PAGES[0]}"
    if [ "$((RANDOM % 10))" -ge 6 ]; then
        pick PAGES
        page="$PICKED"
    fi
    for ((step = 0; step < steps; step++)); do
        [ "$(now)" -lt "$END_EPOCH" ] || break
        log_action web "page $base$SITE/$page"
        if [ "$DRY_RUN" -eq 0 ]; then
            code="$(fetch "$agent" "$referer" "$base$SITE/$page")"
            [ "$code" = "200" ] || log_action error "GET $page answered $code"
            for asset in "${ASSETS[@]}"; do
                code="$(fetch "$agent" "$base$SITE/$page" "$base$SITE/$asset")"
                [ "$code" = "200" ] || log_action error "GET $asset answered $code"
            done
        fi
        referer="$base$SITE/$page"
        between 5 25 # reading time
        pause "$R"
        pick PAGES
        page="$PICKED"
    done
}

web_loop() {
    while [ "$(now)" -lt "$END_EPOCH" ]; do
        web_visit
        between "$WEB_GAP_MIN" "$WEB_GAP_MAX"
        pause "$R"
    done
}

# ------------------------------------------------------------------ main
if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY RUN: nothing is sent and nothing is written."
    echo "capture id : $CAPTURE_ID"
    echo "duration   : $MINUTES minutes"
    echo "targets    : ${TARGET_LIST[*]}"
    echo "ssh user   : $SSH_USER (typo chance $TYPO_PERCENT %)"
    echo "--- SSH plan"
    ssh_loop
    SIM_NOW="$START_EPOCH"
    echo "--- web plan"
    web_loop
    exit 0
fi

TMP_DIR="$(mktemp -d)"
ASKPASS="$TMP_DIR/askpass.sh"
printf '#!/bin/sh\necho "wrong-password-typed-by-mistake"\n' >"$ASKPASS"
chmod 700 "$ASKPASS"

SSH_PID=""
WEB_PID=""
STATUS="failed"

finish() {
    local end_epoch
    trap - INT TERM EXIT
    [ -z "$SSH_PID" ] || kill "$SSH_PID" 2>/dev/null || true
    [ -z "$WEB_PID" ] || kill "$WEB_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    sleep 3 # let the log daemons write the last lines before the end marker
    end_epoch="$(date +%s)"
    write_markers "$STATUS" "$end_epoch"
    rm -rf "$TMP_DIR"
    echo "Capture $CAPTURE_ID finished ($STATUS)."
    echo "Next: bash collect_logs.sh $CAPTURE_DIR"
}
interrupted() { STATUS="interrupted"; exit 130; }
trap interrupted INT TERM
trap finish EXIT

write_markers "running" ""
echo "Capture $CAPTURE_ID started: $MINUTES minutes, markers in $CAPTURE_DIR/capture.json"
echo "Leave this terminal open (or run it with nohup / tmux). Do not run any attack tool on this VM meanwhile."
ssh_loop &
SSH_PID=$!
web_loop &
WEB_PID=$!
wait "$SSH_PID" "$WEB_PID" || true
SSH_PID=""
WEB_PID=""
STATUS="complete"