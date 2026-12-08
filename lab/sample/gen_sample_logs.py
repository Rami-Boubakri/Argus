"""Generate small raw sample logs (auth.log and access.log) for the end-to-end demo.

Why this exists:
    ``argus detect`` reads raw log files. The real Hydra and Nikto captures come later
    (FR-LAB-03, FR-LAB-04), so this script writes a small, seeded stand-in with the same
    line formats: OpenSSH lines with ISO 8601 timestamps (Ubuntu 24.04) and Apache
    combined-format lines. Same seed, same files, on Windows and Linux.

What it produces (in the output folder):
    * auth.log    5 hours of normal SSH logins, an SSH brute force (Hydra-like) in two
                  bursts, and 2 malformed lines
    * access.log  5 hours of normal browsing, a web scan (Nikto-like), and 2 malformed lines

The 5 hours give 60 five-minute windows, more than the 30 the anomaly models need.
All IP addresses come from ranges reserved for documentation (RFC 5737) or from the
VirtualBox host-only network, so no real address or personal data is ever written (FR-LAB-07).

Usage:
    uv run python lab/sample/gen_sample_logs.py --out scratch/sample-logs
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

START = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
HOURS = 5
HOST = "argus-target"

NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "192.168.56.23")
NORMAL_USERS = ("alice", "bob", "carol", "deploy")
NORMAL_PAGES = ("/", "/index.html", "/about", "/contact", "/blog", "/static/app.css")
NORMAL_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"

BRUTE_IP = "203.0.113.66"  # SSH brute forcer
SCAN_IP = "198.51.100.23"  # web scanner
WORDLIST_USERS = ("root", "admin", "test", "oracle", "ubuntu", "guest", "user", "pi")
SCAN_PATHS = (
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
    "/xmlrpc.php",
)
NIKTO_AGENT = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"

# Bad lines the parsers must reject without stopping the run (FR-ING-06, NFR-REL-01).
BAD_AUTH_LINES = (
    "this is not an sshd line at all",
    "2026-11-01T09:15:00.000000+00:00 argus-target sshd[4242",
)
BAD_WEB_LINES = (
    "198.51.100.77 garbage that is not apache",
    '203.0.113.9 - - [01/Nov/2026:09:30:00 +0000] "GET /index.html HTTP/1.1',
)


@dataclass(frozen=True)
class SampleSummary:
    """What was written, so a demo or a test can check the numbers."""

    auth_path: Path
    web_path: Path
    auth_lines: int  # valid sshd login lines
    web_lines: int  # valid Apache lines
    bad_lines: int  # malformed lines, both files together
    brute_force_failures: int  # failed SSH logins from BRUTE_IP
    scan_requests: int  # requests from SCAN_IP


def _auth_line(when: datetime, ip: str, user: str, ok: bool, rng: random.Random) -> str:
    stamp = when.isoformat(timespec="microseconds")
    pid = rng.randint(1000, 9999)
    port = rng.randint(40000, 65000)
    if ok:
        return (
            f"{stamp} {HOST} sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2"
        )
    return f"{stamp} {HOST} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2"


def _invalid_user_line(when: datetime, ip: str, user: str, rng: random.Random) -> str:
    stamp = when.isoformat(timespec="microseconds")
    pid = rng.randint(1000, 9999)
    port = rng.randint(40000, 65000)
    return (
        f"{stamp} {HOST} sshd[{pid}]: Failed password for invalid user {user} from {ip} "
        f"port {port} ssh2"
    )


def _web_line(when: datetime, ip: str, path: str, status: int, agent: str) -> str:
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "{agent}"'


def _normal_auth(rng: random.Random) -> list[tuple[datetime, str]]:
    """A few logins per lab address in every five-minute window, a failure now and then."""
    lines: list[tuple[datetime, str]] = []
    for window in range(HOURS * 12):
        base = START + timedelta(minutes=5 * window)
        for ip in NORMAL_IPS:
            for _ in range(rng.randint(1, 3)):
                when = base + timedelta(seconds=rng.uniform(0, 299))
                ok = rng.random() > 0.08  # people mistype a password sometimes
                lines.append((when, _auth_line(when, ip, rng.choice(NORMAL_USERS), ok, rng)))
    return lines


def _brute_force(rng: random.Random) -> list[tuple[datetime, str]]:
    """Hydra-like: two fast bursts of failures with many user names, 8 minutes apart."""
    lines: list[tuple[datetime, str]] = []
    for burst_start, count in (
        (START + timedelta(hours=3, minutes=20), 60),
        (START + timedelta(hours=3, minutes=28), 30),
    ):
        when = burst_start
        for _ in range(count):
            when += timedelta(seconds=rng.uniform(0.5, 2.5))
            user = rng.choice(WORDLIST_USERS)
            if user in ("root", "ubuntu"):
                lines.append((when, _auth_line(when, BRUTE_IP, user, False, rng)))
            else:
                lines.append((when, _invalid_user_line(when, BRUTE_IP, user, rng)))
    return lines


def _normal_web(rng: random.Random) -> list[tuple[datetime, str]]:
    lines: list[tuple[datetime, str]] = []
    for window in range(HOURS * 12):
        base = START + timedelta(minutes=5 * window)
        for ip in NORMAL_IPS:
            for _ in range(rng.randint(3, 8)):
                when = base + timedelta(seconds=rng.uniform(0, 299))
                status = 404 if rng.random() < 0.03 else 200  # a broken link now and then
                path = rng.choice(NORMAL_PAGES)
                lines.append((when, _web_line(when, ip, path, status, NORMAL_AGENT)))
    return lines


def _web_scan(rng: random.Random) -> list[tuple[datetime, str]]:
    """Nikto-like: several requests per second to sensitive paths, mostly 404."""
    lines: list[tuple[datetime, str]] = []
    when = START + timedelta(hours=4, minutes=5)
    for _ in range(300):
        when += timedelta(seconds=rng.uniform(0.05, 0.4))
        path = rng.choice(SCAN_PATHS) + rng.choice(("", "?id=1", f"/{rng.randint(1, 999)}"))
        status = rng.choice((404, 404, 404, 403, 200))
        lines.append((when, _web_line(when, SCAN_IP, path, status, NIKTO_AGENT)))
    return lines


def _write(path: Path, timed: list[tuple[datetime, str]], bad: tuple[str, ...]) -> None:
    """Write the lines in time order; the bad lines go to fixed places (3rd, and last-but-5)."""
    ordered = [line for _, line in sorted(timed, key=lambda item: item[0])]
    ordered.insert(2, bad[0])
    ordered.insert(len(ordered) - 5, bad[1])
    # UTF-8 and LF endings on every system, so Windows and Linux write the same bytes.
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for line in ordered:
            handle.write(line + "\n")


def generate(out: Path, seed: int = 42) -> SampleSummary:
    """Write auth.log and access.log in ``out`` (created if needed) and describe them."""
    # Seeded RNG makes the files reproducible. Not for crypto, so S311 is safe to ignore.
    rng = random.Random(seed)  # noqa: S311
    out.mkdir(parents=True, exist_ok=True)

    brute = _brute_force(rng)
    auth = _normal_auth(rng) + brute
    scan = _web_scan(rng)
    web = _normal_web(rng) + scan

    auth_path = out / "auth.log"
    web_path = out / "access.log"
    _write(auth_path, auth, BAD_AUTH_LINES)
    _write(web_path, web, BAD_WEB_LINES)

    return SampleSummary(
        auth_path=auth_path,
        web_path=web_path,
        auth_lines=len(auth),
        web_lines=len(web),
        bad_lines=len(BAD_AUTH_LINES) + len(BAD_WEB_LINES),
        brute_force_failures=len(brute),
        scan_requests=len(scan),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate raw sample logs for the demo.")
    parser.add_argument("--out", type=Path, default=Path("scratch/sample-logs"))
    parser.add_argument("--seed", type=int, default=42)  # same seed = same files
    args = parser.parse_args()

    summary = generate(args.out, args.seed)
    print(f"Wrote {summary.auth_lines + 2} lines to {summary.auth_path}")
    print(f"Wrote {summary.web_lines + 2} lines to {summary.web_path}")


if __name__ == "__main__":
    main()
