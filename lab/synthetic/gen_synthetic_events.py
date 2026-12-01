"""Generate a synthetic events.jsonl for developing Argus analytics.

Why this exists:
    The anomaly detectors (Z-score, Isolation Forest) need data to train and
    test on, but the real parsers and the attack lab are not ready yet. This
    script fakes realistic, already-normalized ECS events so Person B can build
    and test analytics in parallel with Person A.

What it produces:
    * 6 hours of normal SSH + web traffic (the "baseline")
    * SSH brute force (MITRE T1110.001) from 203.0.113.66, Hydra-like
    * Web vulnerability scan (MITRE T1595.002) from 198.51.100.23, Nikto-like
    * labels.csv with the true start/end of each attack (ground truth)

All IPs come from ranges reserved for documentation (RFC 5737) or the
VirtualBox host-only network, so no real IPs end up in the repo.

Usage:
    uv run python scripts/gen_synthetic_events.py --out data/synthetic/events.jsonl
"""

from __future__ import annotations

import argparse
import csv
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Build every line with our shared schema, so the output is guaranteed valid ECS.
# If the schema rejects a value, the script crashes here instead of producing bad data.
from argus.models.schema import Event, Outcome

# ---------------------------------------------------------------------------
# LAB SETUP: the machine being "attacked" (matches the Ubuntu target VM plan)
# ---------------------------------------------------------------------------
TARGET_HOST = "argus-target"
TARGET_IP = "192.168.56.10"  # VirtualBox host-only network

# ---------------------------------------------------------------------------
# NORMAL BEHAVIOUR: who uses the server and what they usually do
# ---------------------------------------------------------------------------
# 10 internal lab IPs + 2 "external" users (documentation ranges, RFC 5737)
NORMAL_IPS = [f"192.168.56.{i}" for i in range(20, 30)] + ["198.51.100.7", "203.0.113.15"]
NORMAL_USERS = ["alice", "bob", "carol", "deploy"]
NORMAL_PAGES = [
    "/",
    "/index.html",
    "/about",
    "/contact",
    "/blog",
    "/blog/post-1",
    "/static/app.css",
    "/static/app.js",
    "/images/logo.png",
]
NORMAL_AGENTS = [  # real-looking browser user agents
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile",
]

# ---------------------------------------------------------------------------
# ATTACKERS: what the malicious traffic looks like
# ---------------------------------------------------------------------------
BRUTE_IP = "203.0.113.66"  # SSH brute forcer
SCAN_IP = "198.51.100.23"  # web scanner
# Typical usernames from brute-force wordlists (none of them are real users here)
WORDLIST_USERS = ["root", "admin", "test", "oracle", "ubuntu", "guest", "user", "pi"]
# Sensitive paths a scanner like Nikto probes for (feeds the "sensitive-path hits" feature)
SCAN_PATHS = [
    "/admin",
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/phpmyadmin/",
    "/backup.zip",
    "/config.php",
    "/server-status",
    "/cgi-bin/test.cgi",
    "/etc/passwd",
    "/login.php",
    "/robots.txt",
    "/xmlrpc.php",
]
NIKTO_UA = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"  # Nikto's default UA


def _syslog_time(t: datetime) -> str:
    """Format a time like auth.log does: 'Nov  1 08:00:08' (day padded with a space)."""
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"


# ---------------------------------------------------------------------------
# EVENT BUILDERS: turn one action into one ECS Event (plus a fake raw log line)
# ---------------------------------------------------------------------------
def ssh_event(t: datetime, ip: str, user: str, ok: bool, rng: random.Random) -> Event:
    """One SSH login attempt, successful (ok=True) or failed."""
    port = rng.randint(40000, 65000)  # client's random source port
    pid = rng.randint(1000, 9999)  # sshd process id
    verb = "Accepted password" if ok else "Failed password"
    # 'original' keeps a realistic raw line as evidence, like the real parser will
    raw = (
        f"{_syslog_time(t)} {TARGET_HOST} sshd[{pid}]: {verb} for {user} from {ip} port {port} ssh2"
    )
    return Event(
        timestamp=t,
        dataset="system.auth",
        action="ssh_login",
        original=raw,
        category=["authentication"],
        type=["start"] if ok else ["denied"],  # ECS: login started vs access denied
        outcome=Outcome.SUCCESS if ok else Outcome.FAILURE,
        source_ip=ip,
        source_port=port,
        destination_ip=TARGET_IP,
        destination_port=22,
        user_name=user,
        host_hostname=TARGET_HOST,
        process_name="sshd",
        process_pid=pid,
    )


def web_event(t: datetime, ip: str, path: str, status: int, ua: str, method: str = "GET") -> Event:
    """One HTTP request in Apache 'combined' log style."""
    stamp = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
    raw = f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'
    return Event(
        timestamp=t,
        dataset="apache.access",
        action="http_request",
        original=raw,
        category=["web"],
        type=["access"],
        outcome=Outcome.SUCCESS if status < 400 else Outcome.FAILURE,  # 4xx/5xx = failure
        source_ip=ip,
        destination_ip=TARGET_IP,
        destination_port=80,
        host_hostname=TARGET_HOST,
        http_method=method,
        url_original=path,
        http_status_code=status,
        user_agent=ua,
    )


# ---------------------------------------------------------------------------
# TRAFFIC GENERATORS: produce lists of events over a time range
# ---------------------------------------------------------------------------
def normal_traffic(start: datetime, hours: int, rng: random.Random) -> list[Event]:
    """Background traffic: the 'normal' the anomaly detectors learn from."""
    events: list[Event] = []
    end = start + timedelta(hours=hours)
    t = start
    while t < end:
        # Exponential gaps = random, human-like arrival times (~1 event every 8 s on average)
        t += timedelta(seconds=rng.expovariate(1 / 8))
        ip = rng.choice(NORMAL_IPS)
        if rng.random() < 0.15:  # 15% of events are SSH logins, the rest are web hits
            ok = rng.random() > 0.1  # 10% of logins fail (people mistype passwords)
            events.append(ssh_event(t, ip, rng.choice(NORMAL_USERS), ok, rng))
        else:
            status = 404 if rng.random() < 0.03 else 200  # a few broken links are normal
            events.append(
                web_event(t, ip, rng.choice(NORMAL_PAGES), status, rng.choice(NORMAL_AGENTS))
            )
    return events


def brute_force(start: datetime, minutes: int, rng: random.Random) -> list[Event]:
    """Hydra-like SSH brute force: many fast failures, many different usernames."""
    events: list[Event] = []
    t = start
    while t < start + timedelta(minutes=minutes):
        t += timedelta(seconds=rng.uniform(0.5, 2.5))  # much faster than any human
        events.append(ssh_event(t, BRUTE_IP, rng.choice(WORDLIST_USERS), False, rng))
    return events


def web_scan(start: datetime, minutes: int, rng: random.Random) -> list[Event]:
    """Nikto-like scan: very fast requests to sensitive paths, mostly 404s."""
    events: list[Event] = []
    t = start
    while t < start + timedelta(minutes=minutes):
        t += timedelta(seconds=rng.uniform(0.05, 0.4))  # several requests per second
        # Add random suffixes so URLs vary (feeds the "distinct URLs" feature)
        path = rng.choice(SCAN_PATHS) + rng.choice(["", "?id=1", f"/{rng.randint(1, 999)}"])
        status = rng.choice([404, 404, 404, 403, 200])  # ~60% not found
        events.append(web_event(t, SCAN_IP, path, status, NIKTO_UA))
    return events


# ---------------------------------------------------------------------------
# MAIN: build the dataset and write events.jsonl + labels.csv
# ---------------------------------------------------------------------------
def main() -> None:
    p = argparse.ArgumentParser(description="Generate synthetic Argus events.")
    p.add_argument("--out", type=Path, default=Path("data/synthetic/events.jsonl"))
    p.add_argument("--labels", type=Path, default=Path("data/synthetic/labels.csv"))
    p.add_argument("--hours", type=int, default=6)  # 6 h = 72 five-minute windows (need >= 30)
    p.add_argument("--seed", type=int, default=42)  # same seed = same data for both of us
    args = p.parse_args()

    # Seeded RNG makes runs reproducible. Not for crypto, so bandit's S311 is safe to ignore.
    rng = random.Random(args.seed)  # noqa: S311
    start = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)  # always UTC, as agreed
    # Put both attacks near the end, so the first hours are a clean baseline
    bf_start = start + timedelta(hours=args.hours - 2, minutes=10)
    scan_start = start + timedelta(hours=args.hours - 1, minutes=20)

    events = normal_traffic(start, args.hours, rng)

    # (attacker IP, start, duration in minutes, attack_type, tool, generator function)
    attacks = [
        (BRUTE_IP, bf_start, 10, "ssh_bruteforce", "hydra", brute_force),
        (SCAN_IP, scan_start, 5, "web_scan", "nikto", web_scan),
    ]
    labels = []
    for ip, a_start, mins, kind, tool, fn in attacks:
        evs = fn(a_start, mins, rng)
        events += evs
        # Ground truth = real first and last event time of the attack
        labels.append([ip, evs[0].timestamp.isoformat(), evs[-1].timestamp.isoformat(), kind, tool])

    events.sort(key=lambda e: e.timestamp)  # logs are in time order, so ours are too

    # JSON Lines: one event per line. Force LF endings and UTF-8 so Windows and Linux match.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(e.to_json() + "\n")

    # Same columns as lab/ground_truth/labels.csv, so the evaluation code works on both
    args.labels.parent.mkdir(parents=True, exist_ok=True)
    with args.labels.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source_ip", "start_utc", "end_utc", "attack_type", "tool"])
        w.writerows(labels)

    print(f"Wrote {len(events)} events to {args.out}")
    print(f"Wrote {len(labels)} attack labels to {args.labels}")


if __name__ == "__main__":
    main()
