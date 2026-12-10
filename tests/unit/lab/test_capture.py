"""Tests for the lab capture check (ARG-59, FR-LAB-02, AT-13).

Every capture here is built in a temporary folder from a few synthetic lines. Addresses are
loopback, private (RFC 1918) or documentation addresses (RFC 5737): no real data anywhere.
The syslog lines carry local time of Africa/Tunis (UTC+1 in winter), so the tests also prove
that the time zone of the capture marker reaches the parser.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from argus.lab import capture
from argus.lab.capture import (
    CaptureError,
    CaptureMeta,
    ValidationReport,
    build_manifest,
    count_windows,
    find_attack_markers,
    format_report,
    load_meta,
    main,
    make_rule_detector,
    parse_auth_lines,
    parse_web_lines,
    sha256_file,
    validate_capture,
    verify_manifest,
    write_manifest,
)
from argus.models.schema import Alert, Event, MitreTechnique

RULES_DIR = Path(__file__).resolve().parents[3] / "rules"
START = datetime(2026, 12, 10, 17, 0, 0, tzinfo=UTC)  # 18:00 in Tunis
END = START + timedelta(hours=3)
LOCAL = timedelta(hours=1)  # Africa/Tunis in December
HOST = "lab-target"
USER = "argus_normal"
CLIENTS = ("127.0.0.1", "192.168.100.100")
BROWSER = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
ATTACKER = "203.0.113.66"


def syslog_stamp(moment: datetime) -> str:
    local = moment + LOCAL
    return f"{local:%b} {local.day:2d} {local:%H:%M:%S}"


def auth_line(moment: datetime, ip: str, *, ok: bool = True, user: str = USER) -> str:
    verb = "Accepted publickey" if ok else "Failed password"
    tail = "ssh2: ED25519 SHA256:abcdef" if ok else "ssh2"
    stamp = syslog_stamp(moment)
    return f"{stamp} {HOST} sshd[1234]: {verb} for {user} from {ip} port 40000 {tail}"


def web_line(
    moment: datetime,
    ip: str,
    path: str = "/baseline-site/index.html",
    *,
    status: int = 200,
) -> str:
    stamp = (moment + LOCAL).strftime("%d/%b/%Y:%H:%M:%S +0100")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "{BROWSER}"'


def normal_auth(*, minutes: int = 180) -> list[str]:
    """One login every 150 seconds, a password typo every 20th, from both clients."""
    lines = []
    for index in range(minutes * 60 // 150):
        moment = START + timedelta(seconds=30 + 150 * index)
        lines.append(auth_line(moment, CLIENTS[index % 2], ok=index % 20 != 7))
    return lines


def normal_web(*, minutes: int = 180) -> list[str]:
    """One request every 90 seconds, from both clients."""
    pages = (
        "/baseline-site/index.html",
        "/baseline-site/about.html",
        "/baseline-site/css/s.css",
    )
    return [
        web_line(START + timedelta(seconds=10 + 90 * i), CLIENTS[i % 2], pages[i % 3])
        for i in range(minutes * 60 // 90)
    ]


def write_capture(
    root: Path,
    *,
    auth: Sequence[str] | None = None,
    web: Sequence[str] | None = None,
    meta: dict[str, Any] | None = None,
) -> Path:
    folder = root / "baseline-20261210T170000Z"
    (folder / "logs").mkdir(parents=True)
    marker: dict[str, Any] = {
        "capture_id": "baseline-20261210T170000Z",
        "scenario": "baseline",
        "start_utc": "2026-12-10T17:00:00Z",
        "end_utc": "2026-12-10T20:00:05Z",
        "timezone": "Africa/Tunis",
        "hostname": HOST,
        "allowed_sources": list(CLIENTS),
        "allowed_users": [USER],
    }
    marker.update(meta or {})
    (folder / "capture.json").write_text(json.dumps(marker), encoding="utf-8")
    auth_lines = normal_auth() if auth is None else auth
    web_lines = normal_web() if web is None else web
    (folder / "logs" / "auth.log").write_text("\n".join(auth_lines) + "\n", encoding="utf-8")
    (folder / "logs" / "access.log").write_text("\n".join(web_lines) + "\n", encoding="utf-8")
    return folder


def no_alerts(events: Sequence[Event]) -> Sequence[Alert]:
    return []


def make_alert(rule_id: str, event: Event) -> Alert:
    return Alert(
        rule_id=rule_id,
        rule_name="x",
        rule_description="x",
        ruleset="x",
        mitre=MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force"),
        score=50,
        events=[event],
    )


def make_meta(**changes: Any) -> CaptureMeta:
    values: dict[str, Any] = {
        "capture_id": "c1",
        "scenario": "baseline",
        "start_utc": START,
        "end_utc": END,
        "timezone": "Africa/Tunis",
        "hostname": HOST,
        "allowed_sources": CLIENTS,
        "allowed_users": (USER,),
    }
    values.update(changes)
    return CaptureMeta(**values)


# ---------------------------------------------------------------------------
# MARKERS
# ---------------------------------------------------------------------------
def test_load_meta_reads_every_field(tmp_path: Path) -> None:
    meta = load_meta(write_capture(tmp_path))

    assert meta.capture_id == "baseline-20261210T170000Z"
    assert meta.scenario == "baseline"
    assert meta.start_utc == START
    assert meta.end_utc == END + timedelta(seconds=5)
    assert meta.timezone == "Africa/Tunis"
    assert meta.hostname == HOST
    assert meta.allowed_sources == CLIENTS
    assert meta.allowed_users == (USER,)


def test_load_meta_accepts_offsets_and_missing_optional_lists(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, meta={"start_utc": "2026-12-10T18:00:00+01:00"})
    data = json.loads((folder / "capture.json").read_text(encoding="utf-8"))
    del data["allowed_sources"], data["allowed_users"], data["hostname"]
    (folder / "capture.json").write_text(json.dumps(data), encoding="utf-8")

    meta = load_meta(folder)

    assert meta.start_utc == START
    assert meta.allowed_sources == ()
    assert meta.allowed_users == ()
    assert meta.hostname == ""


def test_load_meta_without_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="not a capture folder"):
        load_meta(tmp_path)


def test_load_meta_invalid_json(tmp_path: Path) -> None:
    (tmp_path / "capture.json").write_text("{nope", encoding="utf-8")

    with pytest.raises(CaptureError, match="not valid JSON"):
        load_meta(tmp_path)


def test_load_meta_needs_an_object(tmp_path: Path) -> None:
    (tmp_path / "capture.json").write_text("[1, 2]", encoding="utf-8")

    with pytest.raises(CaptureError, match="JSON object"):
        load_meta(tmp_path)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"end_utc": None}, "'end_utc' is missing"),
        ({"start_utc": "yesterday"}, "not an ISO 8601 time"),
        ({"start_utc": "2026-12-10T17:00:00"}, "has no time zone"),
        ({"end_utc": "2026-12-10T16:00:00Z"}, "end_utc must be after start_utc"),
        ({"timezone": "Mars/Base"}, "unknown time zone"),
        ({"capture_id": ""}, "'capture_id' must be a non-empty string"),
        (
            {"allowed_sources": "127.0.0.1"},
            "'allowed_sources' must be a list of strings",
        ),
        ({"allowed_users": [1]}, "'allowed_users' must be a list of strings"),
    ],
)
def test_load_meta_rejects_bad_markers(
    tmp_path: Path, changes: dict[str, Any], message: str
) -> None:
    folder = write_capture(tmp_path, meta=changes)

    with pytest.raises(CaptureError, match=message):
        load_meta(folder)


# ---------------------------------------------------------------------------
# PARSING AND WINDOWS
# ---------------------------------------------------------------------------
def test_auth_lines_use_the_marker_time_zone_and_skip_other_lines() -> None:
    lines = [
        auth_line(START + timedelta(minutes=1), "127.0.0.1"),
        f"{syslog_stamp(START)} {HOST} sshd[9]: Connection closed by 127.0.0.1 port 5 [preauth]",
        "not a syslog line",
    ]

    events = parse_auth_lines(lines, make_meta())

    assert len(events) == 1
    assert events[0].timestamp == START + timedelta(minutes=1)
    assert events[0].user_name == USER
    assert events[0].source_ip == "127.0.0.1"


def test_web_lines_skip_bad_records() -> None:
    lines = [web_line(START, "127.0.0.1"), "garbage", ""]

    events = parse_web_lines(lines)

    assert [e.url_original for e in events] == ["/baseline-site/index.html"]


def test_count_windows_counts_distinct_clock_aligned_windows() -> None:
    events = parse_web_lines(
        [
            web_line(START + timedelta(seconds=1), "127.0.0.1"),
            web_line(START + timedelta(seconds=299), "127.0.0.1"),
            web_line(START + timedelta(seconds=300), "127.0.0.1"),
            web_line(START + timedelta(minutes=30), "127.0.0.1"),
        ]
    )

    assert count_windows(events) == 3
    assert count_windows(events, window_minutes=60) == 1
    assert count_windows([]) == 0


def test_count_windows_needs_a_positive_size() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        count_windows([], window_minutes=0)


def test_sha256_file(tmp_path: Path) -> None:
    path = tmp_path / "x.log"
    path.write_bytes(b"abc")

    assert sha256_file(path) == ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


# ---------------------------------------------------------------------------
# ATTACK MARKERS
# ---------------------------------------------------------------------------
def test_clean_events_have_no_markers() -> None:
    events = parse_web_lines(normal_web(minutes=10))

    assert find_attack_markers(events) == []


def test_attack_tools_are_found_in_any_case() -> None:
    line = (
        f'{ATTACKER} - - [10/Dec/2026:18:00:00 +0100] "GET / HTTP/1.1" 200 5 "-" '
        '"Mozilla/5.00 (Nikto/2.5.0)"'
    )
    other = line.replace("Nikto/2.5.0", "THC-HYDRA")

    markers = find_attack_markers(parse_web_lines([line, other, line]))

    assert markers == [
        f"attack tool 'hydra' in the user agent of {ATTACKER}",
        f"attack tool 'nikto' in the user agent of {ATTACKER}",
    ]


def test_sensitive_paths_are_markers() -> None:
    events = parse_web_lines([web_line(START, "127.0.0.1", "/.env"), web_line(START, "::1", "/x")])

    assert find_attack_markers(events) == ["sensitive path /.env"]


def test_known_attacker_addresses_are_markers() -> None:
    events = parse_auth_lines([auth_line(START, ATTACKER, ok=False)], make_meta())

    assert find_attack_markers(events, [ATTACKER]) == [f"known attacker address {ATTACKER}"]
    assert find_attack_markers(events) == []


# ---------------------------------------------------------------------------
# VALIDATION
# ---------------------------------------------------------------------------
def check(folder: Path, **options: Any) -> ValidationReport:
    return validate_capture(folder, detector=options.pop("detector", no_alerts), **options)


def test_a_three_hour_normal_capture_passes(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path))

    assert report.passed
    assert report.problems == ()
    assert report.auth.events == 72
    assert report.web.events == 120
    assert report.auth.windows == 36
    assert report.web.windows == 36
    assert report.auth.feature_rows == 72  # two clients: one row per client and window
    assert report.web.feature_rows == 72
    assert report.auth.source_ips == CLIENTS
    assert report.auth.details["users"] == [USER]
    assert report.auth.details["outcomes"] == {"failure": 4, "success": 68}
    assert report.web.details["status_codes"] == {"200": 120}
    assert report.web.details["user_agents"] == [BROWSER]
    assert report.rule_alerts == {}
    assert report.markers == ()


def test_a_short_capture_fails_on_windows(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, auth=normal_auth(minutes=60), web=normal_web(minutes=60))

    report = check(folder)

    assert not report.passed
    assert report.auth.windows == 12
    assert report.problems == (
        "auth: 12 windows of 5 minutes, at least 30 are needed",
        "web: 12 windows of 5 minutes, at least 30 are needed",
    )


def test_the_minimum_is_a_parameter(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, auth=normal_auth(minutes=60), web=normal_web(minutes=60))

    assert check(folder, min_windows=12).passed


def test_a_rule_alert_fails_the_capture(tmp_path: Path) -> None:
    def detector(events: Sequence[Event]) -> Sequence[Alert]:
        assert len(events) == 192
        return [
            make_alert("SL-AUTH-001", events[0]),
            make_alert("SL-AUTH-001", events[1]),
        ]

    report = check(write_capture(tmp_path), detector=detector)

    assert report.rule_alerts == {"SL-AUTH-001": 2}
    assert "rule SL-AUTH-001 fired 2 time(s): a normal-only capture must raise no alert" in (
        report.problems
    )


def test_attack_markers_fail_the_capture(tmp_path: Path) -> None:
    nikto = web_line(START + timedelta(minutes=5), "127.0.0.1").replace(BROWSER, "Nikto/2.5.0")

    report = check(write_capture(tmp_path, web=[*normal_web(), nikto]))

    assert not report.passed
    assert report.markers == ("attack tool 'nikto' in the user agent of 127.0.0.1",)
    assert "attack marker: attack tool 'nikto' in the user agent of 127.0.0.1" in report.problems


def test_a_listed_attacker_address_fails_the_capture(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, meta={"allowed_sources": []})
    extra = auth_line(START + timedelta(minutes=1), ATTACKER, ok=False)
    with (folder / "logs" / "auth.log").open("a", encoding="utf-8") as handle:
        handle.write(extra + "\n")

    report = check(folder, attacker_ips=[ATTACKER])

    assert report.problems == (f"attack marker: known attacker address {ATTACKER}",)


def test_strangers_and_other_users_fail_the_capture(tmp_path: Path) -> None:
    stray = [
        auth_line(START + timedelta(minutes=1), ATTACKER, ok=False, user="root"),
        auth_line(START + timedelta(minutes=2), "127.0.0.1", ok=False, user="admin"),
    ]

    report = check(write_capture(tmp_path, auth=[*normal_auth(), *stray]))

    assert report.problems == (
        f"auth: unexpected source address {ATTACKER}",
        "auth: unexpected user name 'admin'",
        "auth: unexpected user name 'root'",
    )


def test_events_outside_the_period_fail_the_capture(tmp_path: Path) -> None:
    late = web_line(END + timedelta(minutes=30), "127.0.0.1")
    early = web_line(START - timedelta(minutes=30), "127.0.0.1")

    report = check(write_capture(tmp_path, web=[*normal_web(), late, early]))

    assert report.problems == ("web: 2 event(s) outside the capture period",)


def test_without_allowed_lists_any_source_is_accepted(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, meta={"allowed_sources": [], "allowed_users": []})
    extra = auth_line(START + timedelta(minutes=1), "10.0.0.9", user="alice")
    with (folder / "logs" / "auth.log").open("a", encoding="utf-8") as handle:
        handle.write(extra + "\n")

    assert check(folder).passed


def test_missing_log_file(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    (folder / "logs" / "access.log").unlink()

    with pytest.raises(CaptureError, match="run the collect step first"):
        check(folder)


def test_empty_logs_fail_on_windows(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path, auth=[], web=[]))

    assert report.auth.events == 0
    assert report.auth.first_event_utc is None
    assert report.auth.windows == 0
    assert not report.passed


# ---------------------------------------------------------------------------
# REAL RULES
# ---------------------------------------------------------------------------
def test_the_real_rules_stay_silent_on_normal_traffic(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path), detector=make_rule_detector(RULES_DIR))

    assert report.passed
    assert report.rule_alerts == {}


def test_the_real_rules_catch_a_brute_force_inside_the_capture(tmp_path: Path) -> None:
    burst = [
        auth_line(START + timedelta(minutes=10, seconds=s), "127.0.0.1", ok=False)
        for s in range(0, 12, 2)
    ]

    report = check(
        write_capture(tmp_path, auth=[*normal_auth(), *burst]),
        detector=make_rule_detector(RULES_DIR),
    )

    assert not report.passed
    assert report.rule_alerts.get("SL-AUTH-001") == 1


# ---------------------------------------------------------------------------
# MANIFEST
# ---------------------------------------------------------------------------
def test_manifest_content(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    manifest = build_manifest(check(folder))

    assert manifest["capture_id"] == "baseline-20261210T170000Z"
    assert manifest["start_utc"] == "2026-12-10T17:00:00Z"
    assert manifest["end_utc"] == "2026-12-10T20:00:05Z"
    assert manifest["result"] == "PASS"
    assert manifest["window_minutes"] == 5
    assert manifest["min_windows"] == 30
    assert manifest["rule_alerts"] == {}
    assert manifest["attack_markers"] == []
    auth = manifest["sources"]["auth"]
    assert auth["file"] == "logs/auth.log"
    assert auth["sha256"] == sha256_file(folder / "logs" / "auth.log")
    assert auth["events"] == 72
    assert auth["windows"] == 36
    assert auth["first_event_utc"] == "2026-12-10T17:00:30Z"
    assert auth["last_event_utc"] == "2026-12-10T19:58:00Z"
    assert manifest["sources"]["web"]["events"] == 120
    assert "original" not in json.dumps(manifest)


def test_manifest_of_a_failing_capture_says_fail(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, auth=[], web=[])

    assert build_manifest(check(folder))["result"] == "FAIL"


def test_write_manifest_is_deterministic(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path))
    first = tmp_path / "out" / "a.json"
    second = tmp_path / "b.json"

    write_manifest(report, first)
    write_manifest(report, second)

    assert first.read_bytes() == second.read_bytes()
    assert first.read_bytes().endswith(b"}\n")
    assert b"\r" not in first.read_bytes()
    assert json.loads(first.read_text(encoding="utf-8"))["result"] == "PASS"


def test_write_manifest_refuses_a_failing_capture(tmp_path: Path) -> None:
    report = check(write_capture(tmp_path, auth=[], web=[]))

    with pytest.raises(CaptureError, match="refusing"):
        write_manifest(report, tmp_path / "m.json")
    assert not (tmp_path / "m.json").exists()


def test_verify_manifest_accepts_untouched_files(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    write_manifest(check(folder), tmp_path / "m.json")

    assert verify_manifest(folder, tmp_path / "m.json") == []


def test_verify_manifest_detects_changes_and_missing_files(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    write_manifest(check(folder), tmp_path / "m.json")
    with (folder / "logs" / "auth.log").open("a", encoding="utf-8") as handle:
        handle.write("tampered\n")
    (folder / "logs" / "access.log").unlink()

    assert verify_manifest(folder, tmp_path / "m.json") == [
        "auth: auth.log changed since the manifest was written",
        f"web: {folder / 'logs' / 'access.log'} is missing",
    ]


def test_verify_manifest_detects_another_capture(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)
    write_manifest(check(folder), tmp_path / "m.json")
    data = json.loads((folder / "capture.json").read_text(encoding="utf-8"))
    data["capture_id"] = "baseline-other"
    (folder / "capture.json").write_text(json.dumps(data), encoding="utf-8")

    assert verify_manifest(folder, tmp_path / "m.json") == [
        "capture id differs: manifest 'baseline-20261210T170000Z', folder 'baseline-other'"
    ]


def test_verify_manifest_reads_only_good_manifests(tmp_path: Path) -> None:
    folder = write_capture(tmp_path)

    with pytest.raises(CaptureError, match="not found"):
        verify_manifest(folder, tmp_path / "none.json")
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    with pytest.raises(CaptureError, match="not valid JSON"):
        verify_manifest(folder, tmp_path / "bad.json")


# ---------------------------------------------------------------------------
# TEXT REPORT AND COMMAND LINE
# ---------------------------------------------------------------------------
def test_format_report_for_a_pass(tmp_path: Path) -> None:
    text = format_report(check(write_capture(tmp_path)))

    assert text.splitlines()[0] == "Capture:   baseline-20261210T170000Z (baseline)"
    assert "Period:    2026-12-10T17:00:00Z to 2026-12-10T20:00:05Z (logs in Africa/Tunis)" in text
    assert "auth       72 events from 72 lines, 36 windows of 5 min (72 feature rows)" in text
    assert "Rule alerts: 0" in text
    assert "Attack markers: 0" in text
    assert text.endswith("RESULT: PASS")


def test_format_report_for_a_failure(tmp_path: Path) -> None:
    text = format_report(check(write_capture(tmp_path, auth=[], web=[])))

    assert "  - auth: 0 windows of 5 minutes, at least 30 are needed" in text
    assert "sources: -" in text
    assert text.endswith("RESULT: FAIL")


def run_main(folder: Path, *extra: str) -> int:
    return main([str(folder), "--rules", str(RULES_DIR), *extra])


def test_main_passes_and_writes_the_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = write_capture(tmp_path)
    manifest = tmp_path / "lab" / "manifest.json"

    code = run_main(folder, "--write-manifest", str(manifest))

    assert code == 0
    assert "RESULT: PASS" in capsys.readouterr().out
    assert json.loads(manifest.read_text(encoding="utf-8"))["result"] == "PASS"


def test_main_fails_without_writing_a_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = write_capture(tmp_path, auth=normal_auth(minutes=30))
    manifest = tmp_path / "manifest.json"

    code = run_main(folder, "--write-manifest", str(manifest))

    assert code == 1
    assert "RESULT: FAIL" in capsys.readouterr().out
    assert not manifest.exists()


def test_main_honours_min_windows_and_attacker_ip(tmp_path: Path) -> None:
    folder = write_capture(tmp_path, auth=normal_auth(minutes=60), web=normal_web(minutes=60))

    assert run_main(folder, "--min-windows", "12") == 0
    assert run_main(folder, "--min-windows", "12", "--attacker-ip", "127.0.0.1") == 1


def test_main_reports_a_missing_capture(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = run_main(tmp_path / "nothing")

    assert code == 2
    assert "not a capture folder" in capsys.readouterr().err


def test_main_reports_a_missing_rules_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = write_capture(tmp_path)

    code = main([str(folder), "--rules", str(tmp_path / "no-rules")])

    assert code == 2
    assert capsys.readouterr().err.startswith("ERROR:")


def test_a_rules_folder_without_rules_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()

    with pytest.raises(CaptureError, match="no detection rule found"):
        make_rule_detector(tmp_path / "empty")
    with pytest.raises(CaptureError, match="rules folder not found"):
        make_rule_detector(tmp_path / "missing")


def test_main_verify_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = write_capture(tmp_path)
    manifest = tmp_path / "manifest.json"
    assert run_main(folder, "--write-manifest", str(manifest)) == 0
    capsys.readouterr()

    assert main([str(folder), "--verify", str(manifest)]) == 0
    assert capsys.readouterr().out == "VERIFY: OK\n"

    (folder / "logs" / "auth.log").write_text("changed\n", encoding="utf-8")
    assert main([str(folder), "--verify", str(manifest)]) == 1
    assert "VERIFY: FAIL" in capsys.readouterr().out


def test_the_public_names_are_exported() -> None:
    for name in capture.__all__:
        assert hasattr(capture, name)
