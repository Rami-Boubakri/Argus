"""Tests for the Nikto capture check and its ground truth (ARG-61, FR-LAB-04, FR-LAB-05).

Every capture is built in a temporary folder from synthetic lines that look like a Nikto 2.5
scan from the Kali VM (192.168.33.130) against the Ubuntu VM (192.168.33.131). Both VMs are
on UTC, like the lab. No real log is used.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from argus.analytics.labeling import LABEL_COLUMNS, load_labels
from argus.lab.capture import CaptureError, make_rule_detector
from argus.lab.nikto import (
    AttackReport,
    LabelRow,
    append_label,
    build_attack_manifest,
    build_label,
    format_attack_report,
    load_attack_meta,
    looks_like_scan,
    main,
    validate_attack,
    write_attack_manifest,
)
from argus.models.schema import Alert, Event

REPO = Path(__file__).resolve().parents[3]
RULES_DIR = REPO / "rules"
START = datetime(2026, 12, 11, 15, 0, 0, tzinfo=UTC)
END = START + timedelta(minutes=10)
KALI = "192.168.33.130"
UBUNTU = "192.168.33.131"
HOST = "lab-target"
NIKTO_UA = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
BROWSER = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
RANDOM_AGENTS = (  # Nikto 2.6 picks a browser user agent at random for every request
    BROWSER,
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/141.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/142.0 Safari/537.36",
)
SCAN_PATHS = ("/admin/", "/.env", "/.git/HEAD", "/phpmyadmin/", "/cgi-bin/test.cgi", "/backup/")
HEADER = ",".join(LABEL_COLUMNS)


def web_line(
    moment: datetime,
    ip: str = KALI,
    path: str = "/admin/",
    *,
    status: int = 404,
    agent: str = NIKTO_UA,
) -> str:
    stamp = moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 274 "-" "{agent}"'


def random_agent_scan(*, start: datetime = START, requests: int = 80) -> list[str]:
    """A Nikto 2.6 style scan: the same burst, but every request has some browser user agent."""
    lines = [web_line(start + timedelta(seconds=5), path="/", status=200, agent=BROWSER)]
    for index in range(requests):
        moment = start + timedelta(seconds=6 + index)
        path = SCAN_PATHS[index % len(SCAN_PATHS)] + str(index)
        lines.append(web_line(moment, path=path, agent=RANDOM_AGENTS[index % len(RANDOM_AGENTS)]))
    return lines


def auth_line(moment: datetime, ip: str = "127.0.0.1", user: str = "rayen") -> str:
    stamp = f"{moment:%b} {moment.day:2d} {moment:%H:%M:%S}"
    return f"{stamp} {HOST} sshd[1234]: Accepted password for {user} from {ip} port 40000 ssh2"


def scan_lines(*, start: datetime = START, requests: int = 60) -> list[str]:
    """A scan burst: one request every 2 seconds, 404 except the home page."""
    lines = [web_line(start + timedelta(seconds=5), path="/", status=200)]
    for index in range(requests):
        moment = start + timedelta(seconds=6 + 2 * index)
        lines.append(web_line(moment, path=SCAN_PATHS[index % len(SCAN_PATHS)] + str(index)))
    return lines


def write_capture(
    root: Path,
    *,
    web: Sequence[str] | None = None,
    auth: Sequence[str] | None = None,
    meta: dict[str, Any] | None = None,
) -> Path:
    folder = root / "nikto-20261211T150000Z"
    (folder / "logs").mkdir(parents=True)
    marker: dict[str, Any] = {
        "capture_id": "nikto-20261211T150000Z",
        "scenario": "nikto",
        "status": "complete",
        "start_utc": "2026-12-11T15:00:00Z",
        "end_utc": "2026-12-11T15:10:00Z",
        "timezone": "UTC",
        "hostname": "kali",
        "source_ip": KALI,
        "target": UBUNTU,
        "tool": "nikto",
        "tool_version": "2.5.0",
        "command": f"nikto -h http://{UBUNTU}/ -Tuning 123b",
        "allowed_sources": [KALI, "127.0.0.1", "::1", UBUNTU],
        "allowed_users": [],
    }
    marker.update(meta or {})
    (folder / "capture.json").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    web_lines = scan_lines() if web is None else web
    auth_lines = [auth_line(START + timedelta(minutes=3))] if auth is None else auth
    (folder / "logs" / "access.log").write_text("\n".join(web_lines) + "\n", encoding="utf-8")
    (folder / "logs" / "auth.log").write_text("\n".join(auth_lines) + "\n", encoding="utf-8")
    return folder


def no_alert(events: Sequence[Event]) -> Sequence[Alert]:
    return []


def check(folder: Path) -> AttackReport:
    return validate_attack(folder, detector=make_rule_detector(RULES_DIR))


# --- markers ------------------------------------------------------------------------------
def test_load_attack_meta_reads_the_attacker_markers(tmp_path: Path) -> None:
    meta = load_attack_meta(write_capture(tmp_path))
    assert (meta.source_ip, meta.target, meta.tool) == (KALI, UBUNTU, "nikto")
    assert meta.tool_version == "2.5.0"
    assert meta.command.startswith("nikto -h")
    assert meta.capture.start_utc == START
    assert meta.capture.timezone == "UTC"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"scenario": "baseline"}, "scenario"),
        ({"tool": "hydra"}, "tool"),
        ({"source_ip": None}, "'source_ip' is missing"),
        ({"source_ip": "kali"}, "not an IP address"),
        ({"target": "10.0.0.5"}, "outside the lab network"),
        ({"source_ip": "8.8.8.8"}, "outside the lab network"),
        ({"target": KALI}, "same address"),
        ({"allowed_sources": ["127.0.0.1"]}, "not in allowed_sources"),
    ],
)
def test_load_attack_meta_refuses_wrong_markers(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    with pytest.raises(CaptureError, match=message):
        load_attack_meta(write_capture(tmp_path, meta=change))


# --- labels -------------------------------------------------------------------------------
def test_build_label_uses_the_markers_when_events_are_inside(tmp_path: Path) -> None:
    meta = load_attack_meta(write_capture(tmp_path))
    label = build_label(meta, [])
    assert label.as_csv() == [
        KALI,
        "2026-12-11T15:00:00Z",
        "2026-12-11T15:10:00Z",
        "web_scan",
        "nikto",
    ]


def test_build_label_widens_to_attacker_events_and_rounds_to_seconds(tmp_path: Path) -> None:
    meta = load_attack_meta(write_capture(tmp_path))
    early = START - timedelta(seconds=1, microseconds=500_000)
    late = END + timedelta(seconds=3, microseconds=200_000)
    events = [
        Event(
            timestamp=moment,
            dataset="apache.access",
            action="http_request",
            original="x",
            source_ip=KALI,
        )
        for moment in (early, late)
    ]
    label = build_label(meta, events)
    assert label.start_utc == datetime(2026, 12, 11, 14, 59, 58, tzinfo=UTC)
    assert label.end_utc == datetime(2026, 12, 11, 15, 10, 4, tzinfo=UTC)


def row(start: str = "2026-12-11T15:00:00Z", end: str = "2026-12-11T15:10:00Z") -> LabelRow:
    return LabelRow(KALI, datetime.fromisoformat(start), datetime.fromisoformat(end))


def test_append_label_creates_the_file_with_the_header(tmp_path: Path) -> None:
    path = tmp_path / "ground_truth" / "labels.csv"
    assert append_label(path, row()) is True
    assert path.read_text(encoding="utf-8") == (
        f"{HEADER}\n{KALI},2026-12-11T15:00:00Z,2026-12-11T15:10:00Z,web_scan,nikto\n"
    )


def test_append_label_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    append_label(path, row())
    before = path.read_text(encoding="utf-8")
    assert append_label(path, row()) is False
    assert path.read_text(encoding="utf-8") == before


def test_append_label_keeps_existing_rows_and_adds_a_missing_newline(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    hydra = "192.168.33.130,2026-12-11T10:00:00Z,2026-12-11T10:05:00Z,ssh_bruteforce,hydra"
    path.write_text(f"{HEADER}\n{hydra}", encoding="utf-8")
    assert append_label(path, row()) is True
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines == [HEADER, hydra, ",".join(row().as_csv())]
    assert path.read_text(encoding="utf-8").endswith("\n")


def test_append_label_accepts_rows_without_zone_and_other_addresses(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    other = "192.168.33.140,2026-12-11T15:00:00,2026-12-11T15:10:00,web_scan,nikto"
    earlier = f"{KALI},2026-12-11T09:00:00,2026-12-11T09:30:00,web_scan,nikto"
    path.write_text(f"{HEADER}\n{other}\n{earlier}\n\n", encoding="utf-8")
    assert append_label(path, row()) is True


def test_append_label_refuses_an_overlapping_row(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    append_label(path, row())
    with pytest.raises(CaptureError, match="overlaps"):
        append_label(path, row("2026-12-11T15:05:00Z", "2026-12-11T15:20:00Z"))


@pytest.mark.parametrize(
    "content",
    ["", "ip,start,end\n", "source_ip,start_utc,end_utc\n"],
)
def test_append_label_refuses_a_wrong_header(tmp_path: Path, content: str) -> None:
    path = tmp_path / "labels.csv"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(CaptureError, match="header"):
        append_label(path, row())


def test_append_label_refuses_an_unreadable_row(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    path.write_text(f"{HEADER}\n{KALI},yesterday,today,web_scan,nikto\n", encoding="utf-8")
    with pytest.raises(CaptureError, match="unreadable"):
        append_label(path, row())


def test_written_labels_are_read_by_the_training_code(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    append_label(path, row())
    labels = load_labels(path)
    assert list(labels.columns) == list(LABEL_COLUMNS)
    assert labels.loc[0, "start_utc"] == START
    assert labels.loc[0, "end_utc"] == END
    assert (labels.loc[0, "attack_type"], labels.loc[0, "tool"]) == ("web_scan", "nikto")


# --- check --------------------------------------------------------------------------------
def test_a_clean_scan_passes_with_web_alerts(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path))
    assert report.passed, report.problems
    assert report.attacker_requests == 61
    assert report.nikto_requests == 61
    assert report.not_found == 60
    assert report.sensitive_hits == 60
    assert report.distinct_urls == 61
    assert report.user_agents == 1
    assert report.scanner_behaviour
    assert report.web_alerts  # at least one web rule fired; exact counts depend on the rules
    assert set(report.web_alerts) <= set(report.rule_alerts)
    assert report.auth.events == 1
    assert report.web.source_ips == (KALI,)
    assert report.label.as_csv()[0] == KALI


def test_no_attacker_request_fails(tmp_path: Path) -> None:
    web = [web_line(START + timedelta(minutes=1), ip=UBUNTU, path="/", status=200)]
    report = validate_attack(write_capture(tmp_path, web=web), detector=no_alert)
    assert not report.passed
    assert any("no request from the attacker" in p for p in report.problems)
    assert any("no web rule alert" in p for p in report.problems)


def test_scan_without_nikto_agent_or_404_fails(tmp_path: Path) -> None:
    web = [web_line(START + timedelta(seconds=10), path="/", status=200, agent=BROWSER)]
    report = validate_attack(write_capture(tmp_path, web=web), detector=no_alert)
    assert any("not recognised as a scan" in p for p in report.problems)
    assert any("no 404 answer" in p for p in report.problems)


def test_randomized_user_agents_pass_on_scanner_behaviour(tmp_path: Path) -> None:
    """Nikto 2.6: no request names Nikto, the scan is recognised by what it does."""
    report = check(write_capture(tmp_path, web=random_agent_scan()))
    assert report.passed, report.problems
    assert report.nikto_requests == 0
    assert report.scanner_behaviour
    assert report.attacker_requests == 81
    assert report.not_found == 80
    assert report.distinct_urls == 81
    assert report.user_agents == len(RANDOM_AGENTS)
    text = format_attack_report(report)
    assert "0 with the Nikto user agent" in text
    assert "Recognised by: scanner behaviour" in text
    assert build_attack_manifest(report)["scan"]["scanner_behaviour"] is True


def test_nikto_agent_alone_is_still_enough(tmp_path: Path) -> None:
    """A short Nikto 2.5 run (few URLs) is recognised by its user agent."""
    web = scan_lines(requests=6)
    report = check(write_capture(tmp_path, web=web))
    assert not report.scanner_behaviour
    assert report.nikto_requests == 7
    assert not [p for p in report.problems if "recognised" in p]
    assert "Recognised by: Nikto user agent" in format_attack_report(report)


def test_few_404_with_browser_agents_is_not_a_scan(tmp_path: Path) -> None:
    web = [
        web_line(START + timedelta(seconds=10 + i), path=f"/missing{i}", agent=BROWSER)
        for i in range(10)
    ]
    report = validate_attack(write_capture(tmp_path, web=web), detector=no_alert)
    assert not report.passed
    assert not report.scanner_behaviour
    assert any("not recognised as a scan" in p for p in report.problems)
    assert "Recognised by: nothing" in format_attack_report(report)


def test_many_pages_mostly_found_is_not_a_scan(tmp_path: Path) -> None:
    pages = [
        web_line(START + timedelta(seconds=10 + i), path=f"/page{i}", status=200, agent=BROWSER)
        for i in range(200)
    ]
    missing = [
        web_line(START + timedelta(seconds=300 + i), path=f"/gone{i}", agent=BROWSER)
        for i in range(60)
    ]
    report = validate_attack(write_capture(tmp_path, web=[*pages, *missing]), detector=no_alert)
    assert report.not_found == 60
    assert report.distinct_urls == 260
    assert not report.scanner_behaviour  # 60 of 260 requests: under the 50 % ratio
    assert any("not recognised as a scan" in p for p in report.problems)


@pytest.mark.parametrize(
    ("requests", "not_found", "distinct_urls", "expected"),
    [
        (0, 0, 0, False),
        (80, 80, 80, True),
        (50, 50, 50, True),
        (49, 49, 49, False),  # too few URLs and 404
        (100, 100, 20, False),  # the same few URLs again and again
        (200, 60, 200, False),  # 404 under half of the requests
        (100, 50, 100, True),  # exactly half
        (100, 49, 100, False),
    ],
)
def test_looks_like_scan(requests: int, not_found: int, distinct_urls: int, expected: bool) -> None:
    assert looks_like_scan(requests, not_found, distinct_urls) is expected


def test_mixed_scenarios_fail(tmp_path: Path) -> None:
    web = [
        *scan_lines(),
        web_line(START + timedelta(minutes=4), "127.0.0.1", "/baseline-site/", status=200),
    ]
    auth = [auth_line(START + timedelta(minutes=2), ip=KALI)]
    report = check(write_capture(tmp_path, web=web, auth=auth))
    assert any("SSH event(s) from the attacker" in p for p in report.problems)
    assert any("baseline generator" in p for p in report.problems)


def test_safety_checks_still_apply_without_the_nikto_agent(tmp_path: Path) -> None:
    web = [
        *random_agent_scan(),
        web_line(START + timedelta(minutes=4), "127.0.0.1", "/baseline-site/", status=200),
    ]
    auth = [auth_line(START + timedelta(minutes=2), ip=KALI)]
    report = check(write_capture(tmp_path, web=web, auth=auth))
    assert not report.passed
    assert any("SSH event(s) from the attacker" in p for p in report.problems)
    assert any("baseline generator" in p for p in report.problems)
    outside = [*random_agent_scan(), web_line(END + timedelta(minutes=5), path="/late")]
    report = check(write_capture(tmp_path / "b", web=outside))
    assert "web: 1 event(s) outside the capture period" in report.problems
    report = validate_attack(
        write_capture(tmp_path / "c", web=random_agent_scan()), detector=no_alert
    )
    assert any("no web rule alert" in p for p in report.problems)


def test_unexpected_source_and_traffic_outside_the_period_fail(tmp_path: Path) -> None:
    web = [
        *scan_lines(),
        web_line(START + timedelta(minutes=2), "192.168.33.1", "/", status=200, agent=BROWSER),
        web_line(END + timedelta(minutes=5), path="/late"),
    ]
    report = check(write_capture(tmp_path, web=web))
    assert "web: unexpected source address 192.168.33.1" in report.problems
    assert "web: 1 event(s) outside the capture period" in report.problems
    assert report.label.end_utc == END + timedelta(minutes=5)


def test_manifest_holds_counts_hashes_and_label(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    report = check(folder)
    manifest = build_attack_manifest(report)
    assert manifest["result"] == "PASS"
    assert manifest["source_ip"] == KALI
    assert manifest["target"] == UBUNTU
    assert manifest["scan"]["not_found"] == 60
    assert manifest["label"] == dict(zip(LABEL_COLUMNS, report.label.as_csv(), strict=True))
    assert len(manifest["sources"]["web"]["sha256"]) == 64
    assert manifest["sources"]["web"]["attacker_status_codes"] == {"200": 1, "404": 60}
    assert "original" not in json.dumps(manifest)

    path = tmp_path / "out" / "manifest.json"
    write_attack_manifest(report, path)
    assert json.loads(path.read_text(encoding="utf-8")) == manifest


def test_manifest_is_refused_for_a_failing_capture(tmp_path: Path) -> None:
    report = validate_attack(write_capture(tmp_path, web=[]), detector=no_alert)
    assert build_attack_manifest(report)["result"] == "FAIL"
    with pytest.raises(CaptureError, match="refusing"):
        write_attack_manifest(report, tmp_path / "manifest.json")


def test_format_attack_report(tmp_path: Path) -> None:
    text = format_attack_report(check(write_capture(tmp_path)))
    assert "Capture:   nikto-20261211T150000Z (nikto)" in text
    assert f"Attack:    {KALI} -> {UBUNTU} with nikto 2.5.0" in text
    assert "61 requests, 61 with the Nikto user agent, 60 answered 404" in text
    assert "1 user agents" in text
    assert "Recognised by: Nikto user agent, scanner behaviour" in text
    assert text.endswith("RESULT: PASS")
    failing = format_attack_report(
        validate_attack(write_capture(tmp_path / "b", web=[]), detector=no_alert)
    )
    assert "  - web: no request from the attacker" in failing
    assert failing.endswith("RESULT: FAIL")


# --- command line -------------------------------------------------------------------------
def test_main_pass_writes_manifest_and_label_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = write_capture(tmp_path)
    labels = tmp_path / "labels.csv"
    manifest = tmp_path / "manifest.json"
    args = [str(folder), "--rules", str(RULES_DIR), "--append-labels", str(labels)]
    assert main([*args, "--write-manifest", str(manifest)]) == 0
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "RESULT: PASS" in out
    assert f"Manifest written: {manifest}" in out
    assert f"Label appended to: {labels}" in out
    assert f"Label already in: {labels}" in out
    assert len(labels.read_text(encoding="utf-8").splitlines()) == 2

    assert main([str(folder), "--verify", str(manifest)]) == 0
    assert "VERIFY: OK" in capsys.readouterr().out
    (folder / "logs" / "access.log").write_text("changed\n", encoding="utf-8")
    assert main([str(folder), "--verify", str(manifest)]) == 1
    assert "MISMATCH: web: access.log changed" in capsys.readouterr().out


def test_main_default_labels_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = write_capture(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert main([str(folder), "--rules", str(RULES_DIR), "--append-labels"]) == 0
    assert (tmp_path / "lab" / "ground_truth" / "labels.csv").is_file()


def test_main_fail_writes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = write_capture(tmp_path, web=[])
    labels = tmp_path / "labels.csv"
    manifest = tmp_path / "manifest.json"
    args = ["--append-labels", str(labels), "--write-manifest", str(manifest)]
    assert main([str(folder), "--rules", str(RULES_DIR), *args]) == 1
    assert "RESULT: FAIL" in capsys.readouterr().out
    assert not labels.exists()
    assert not manifest.exists()


def test_main_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "missing"), "--rules", str(RULES_DIR)]) == 2
    assert "ERROR:" in capsys.readouterr().err
    folder = write_capture(tmp_path)
    assert main([str(folder), "--rules", str(tmp_path / "no-rules")]) == 2
    labels = tmp_path / "labels.csv"
    labels.write_text("wrong,header\n", encoding="utf-8")
    assert main([str(folder), "--rules", str(RULES_DIR), "--append-labels", str(labels)]) == 2
    assert "header" in capsys.readouterr().err


# --- launcher script ------------------------------------------------------------------------
def test_run_nikto_script_has_no_port_option() -> None:
    """Nikto 2.6 refuses -port together with a full URL in -h."""
    script = (REPO / "lab" / "nikto" / "run_nikto.sh").read_text(encoding="utf-8")
    code = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if "-port" in line]
    assert sum('-h "http://$TARGET/"' in line or "-h http://$TARGET/" in line for line in code) == 2
    assert sum("-nossl" in line for line in code) == 2


def test_main_manifest_only_writes_no_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = write_capture(tmp_path)
    manifest = tmp_path / "manifest.json"
    monkeypatch.chdir(tmp_path)
    assert main([str(folder), "--rules", str(RULES_DIR), "--write-manifest", str(manifest)]) == 0
    assert manifest.is_file()
    assert not (tmp_path / "lab").exists()
