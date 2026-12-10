#!/usr/bin/env bash
# Cut the lines of one capture period out of the VM logs (ARG-59, FR-LAB-02).
# Run it ON THE VM, in the same time zone as the logs, after the generator has finished:
#
#     bash collect_logs.sh ~/argus-lab/baseline-20261210T180000Z
#
# It reads start_utc and end_utc from <capture folder>/capture.json and writes
#
#     <capture folder>/logs/auth.log     only the sshd lines of the period
#     <capture folder>/logs/access.log   the Apache access lines of the period
#
# Rotated logs are read too (auth.log.1, auth.log.2.gz, ...). The same script serves every
# lab scenario (baseline now, Hydra and Nikto later): only capture.json differs.
#
# Options (environment): AUTH_LOG, ACCESS_LOG (default /var/log/auth.log and
# /var/log/apache2/access.log). The logs are read with sudo when the user may not read them.

set -euo pipefail

AUTH_LOG="${AUTH_LOG:-/var/log/auth.log}"
ACCESS_LOG="${ACCESS_LOG:-/var/log/apache2/access.log}"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

[ $# -eq 1 ] || fail "usage: bash collect_logs.sh CAPTURE_FOLDER"
CAPTURE_DIR="${1%/}"
MARKERS="$CAPTURE_DIR/capture.json"
[ -f "$MARKERS" ] || fail "$MARKERS not found. Run generate_normal_traffic.sh first"

marker_value() {
    sed -n "s/^ *\"$1\": *\"\\([^\"]*\\)\".*/\\1/p" "$MARKERS" | head -n 1
}

START_UTC="$(marker_value start_utc)"
END_UTC="$(marker_value end_utc)"
[ -n "$START_UTC" ] || fail "start_utc missing in $MARKERS"
[ -n "$END_UTC" ] || fail "end_utc missing in $MARKERS: the generator did not finish"

START_EPOCH="$(date -u -d "$START_UTC" +%s)"
END_EPOCH="$(date -u -d "$END_UTC" +%s)"
# Keys in local time (the logs are written in local time): MMDDHHMMSS
START_KEY="$(date -d "@$START_EPOCH" +%m%d%H%M%S)"
END_KEY="$(date -d "@$END_EPOCH" +%m%d%H%M%S)"
[ "$START_KEY" \< "$END_KEY" ] || fail "the capture crosses New Year; collect it in two parts"

# files_of BASE: BASE and its rotated copies, oldest first, skipping files that were last
# written before the capture started.
files_of() {
    local file
    while IFS= read -r file; do
        if [ "$(stat -c %Y "$file")" -ge "$START_EPOCH" ]; then
            echo "$file"
        fi
    done < <(find "$(dirname "$1")" -maxdepth 1 -type f -name "$(basename "$1")*" | sort -V -r)
}

read_log() {
    if [ -r "$1" ]; then zcat -f "$1"; else sudo zcat -f "$1"; fi
}

# The awk program reads classic syslog stamps (Dec 10 18:00:01), ISO 8601 stamps
# (2026-12-10T18:00:01+01:00) and Apache stamps ([10/Dec/2026:18:00:01 +0100]).
# shellcheck disable=SC2016 # awk program: the dollar signs are awk fields
KEEP='
BEGIN {
    n = split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ")
    for (i = 1; i <= n; i++) month[names[i]] = sprintf("%02d", i)
}
function syslog_key() {
    if ($1 ~ /^[0-9][0-9][0-9][0-9]-/)
        return substr($1, 6, 2) substr($1, 9, 2) substr($1, 12, 2) substr($1, 15, 2) substr($1, 18, 2)
    return month[$1] sprintf("%02d", $2) substr($3, 1, 2) substr($3, 4, 2) substr($3, 7, 2)
}
function apache_key(   s) {
    if (!match($0, /\[[0-9][0-9]\/[A-Za-z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/))
        return ""
    s = substr($0, RSTART, RLENGTH)
    return month[substr(s, 5, 3)] substr(s, 2, 2) substr(s, 14, 2) substr(s, 17, 2) substr(s, 20, 2)
}
{
    key = (kind == "auth") ? syslog_key() : apache_key()
    if (kind == "auth" && index($0, "sshd[") == 0) next
    if (key != "" && (key "") >= (first "") && (key "") <= (last "")) print
}'

collect() {
    local kind="$1" base="$2" out="$3" file found=0 files
    files="$(files_of "$base")"
    [ -n "$files" ] || fail "no file of $base was written during the capture"
    : >"$out.tmp"
    for file in $files; do
        found=1
        read_log "$file" | awk -v kind="$kind" -v first="$START_KEY" -v last="$END_KEY" "$KEEP" >>"$out.tmp"
    done
    [ "$found" -eq 1 ] || fail "nothing read for $kind"
    mv "$out.tmp" "$out"
    printf '%-11s %6d lines -> %s\n' "$kind" "$(wc -l <"$out")" "$out"
}

mkdir -p "$CAPTURE_DIR/logs"
echo "Capture $(marker_value capture_id): $START_UTC to $END_UTC"
collect auth "$AUTH_LOG" "$CAPTURE_DIR/logs/auth.log"
collect web "$ACCESS_LOG" "$CAPTURE_DIR/logs/access.log"
echo "Next: copy $CAPTURE_DIR to the repository (lab/baseline/captures/) and validate it."