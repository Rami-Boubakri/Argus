"""Mixed-input integration tests for the analyze pipeline (ARG-47).

FR-ANA-15, FR-ANA-22, AT-09: rule alerts and anomaly alerts (AN-ZSCORE,
AN-IFOREST and, when a valid model is present, AN-RF) are written together
after analyze, go through deduplication and GeoIP enrichment, and the
enriched file contains both argus.detection_type values (rule and anomaly).

The raw-log step uses the real auth and web parsers (the detect ingestion
path) and records unparsed lines in rejected.jsonl (FR-ING-06, FR-ING-07).
Rule alerts are built in the SL-AUTH-001 / SL-WEB-001 shape that detect
emits. argus train and argus analyze then run as real CLI commands
(FR-CLI-07). The snapshot's rule engine and directory router are stand-ins,
so this suite stays self-contained and does not depend on rules/*.yml.
"""

from __future__ import annotations

import random
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import geoip2.errors
import geoip2.models
import pytest
from typer.testing import CliRunner

from argus.analytics.geoip import GeoIPEnricher, is_internal
from argus.analytics.pipeline import analyze, merge_alerts, run_analysis
from argus.cli.main import app
from argus.config import load_config
from argus.export.jsonl import (
    iter_jsonl,
    load_alerts,
    read_events,
    write_alerts,
    write_events,
    write_jsonl,
)
from argus.ingestion.auth_parser import parse_auth_line
from argus.ingestion.web_parser import parse_web_line
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

PROJECT_ROOT = Path(__file__).resolve().parents[2]
T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "10.0.0.5")
BRUTE_IP = "8.8.8.8"  # public, so GeoIP enrichment applies
SCAN_IP = "1.1.1.1"  # public, different country from BRUTE_IP
WINDOWS = 40
# Four labelled attacks in the first 40 windows, plus a fifth burst (window 34)
# so two neighbouring rule alerts fall inside the 15-minute dedup window.
ATTACK_WINDOWS = (5, 12, 20, 33)
DEDUP_WINDOW = 34
LABELED_WINDOWS = ATTACK_WINDOWS + (DEDUP_WINDOW,)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
WEB_SCAN = MitreTechnique("TA0043", "Reconnaissance", "T1595", "Active Scanning")
GEO = {
    BRUTE_IP: ("US", 15169, "GOOGLE"),
    SCAN_IP: ("AU", 13335, "CLOUDFLARENET"),
}
REQUIRED_ECS = ("@timestamp", "event", "rule", "source", "argus")
REQUIRED_EVENT = ("kind", "id", "category", "severity", "risk_score", "start", "end")
REQUIRED_RULE = ("id", "name", "description", "ruleset")
REQUIRED_ARGUS = (
    "severity",
    "detection_type",
    "event_count",
    "dedup_key",
    "event_ids",
    "duplicate_count",
)
MALFORMED = (
    "this is not a log line at all",
    '203.0.113.1 - - [01/Nov/2026:08:00:00 +0000] "GET / truncated',
    "Nov  1 08:00:00 argus-target kernel: harmless syslog noise",
)

runner = CliRunner()


# --- builders ----------------------------------------------------------------------
def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def iso(stamp: datetime) -> str:
    return stamp.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def raw_auth(
    minutes: float,
    ip: str,
    *,
    outcome: str = "Accepted",
    user: str = "alice",
    pid: int,
    invalid: bool = False,
) -> str:
    who = f"invalid user {user}" if invalid else user
    return (
        f"{iso(at(minutes))} argus-target sshd[{pid}]: "
        f"{outcome} password for {who} from {ip} port 22 ssh2"
    )


def raw_web(
    minutes: float,
    ip: str,
    url: str = "/",
    status: int = 200,
    ua: str = "Mozilla/5.0",
) -> str:
    stamp = at(minutes).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {url} HTTP/1.1" {status} 123 "-" "{ua}"'


def normal_raw_lines(start: int, windows: int, pid0: int) -> tuple[list[str], list[str]]:
    """Seeded normal SSH and Apache traffic on the lab (RFC1918) addresses."""
    rng = random.Random(start + 17)  # noqa: S311 - seeded test data, not security
    pages = ("/", "/about", "/blog", "/static/app.css")
    auth_lines: list[str] = []
    web_lines: list[str] = []
    pid = pid0
    for window in range(start, start + windows):
        base = window * 5
        for ip in NORMAL_IPS:
            for k in range(rng.randint(1, 4)):
                auth_lines.append(
                    raw_auth(
                        base + 0.5 + k * 0.6,
                        ip,
                        user=rng.choice(("alice", "bob", "carol", "deploy")),
                        pid=pid,
                    )
                )
                pid += 1
            if rng.random() < 0.12:
                auth_lines.append(raw_auth(base + 4.2, ip, outcome="Failed", user="alice", pid=pid))
                pid += 1
            for k in range(rng.randint(2, 5)):
                status = 404 if rng.random() < 0.08 else 200
                ua = rng.choice(("Mozilla/5.0", "curl/8.0", "Wget/1.21"))
                web_lines.append(raw_web(base + 0.3 + k * 0.5, ip, rng.choice(pages), status, ua))
    return auth_lines, web_lines


def attack_raw_lines(windows: tuple[int, ...], pid0: int) -> tuple[list[str], list[str]]:
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")
    auth_lines: list[str] = []
    web_lines: list[str] = []
    pid = pid0
    for window in windows:
        base = window * 5
        for i in range(60):
            auth_lines.append(
                raw_auth(
                    base + i * 0.07,
                    BRUTE_IP,
                    outcome="Failed",
                    user=users[i % 6],
                    pid=pid,
                    invalid=i % 7 == 0,
                )
            )
            pid += 1
        for i in range(80):
            web_lines.append(raw_web(base + i * 0.05, SCAN_IP, f"/.env?{i}", 404, "Nikto/2.5"))
    return auth_lines, web_lines


def write_raw_logs(directory: Path, auth_lines: list[str], web_lines: list[str]) -> None:
    """Write mixed raw logs, with known malformed lines that must not stop parsing."""
    directory.mkdir(parents=True, exist_ok=True)
    auth_body = auth_lines[:2] + [MALFORMED[0], MALFORMED[2]] + auth_lines[2:]
    web_body = web_lines[:2] + [MALFORMED[1]] + web_lines[2:]
    (directory / "auth.log").write_text("\n".join(auth_body) + "\n", encoding="utf-8")
    (directory / "access.log").write_text("\n".join(web_body) + "\n", encoding="utf-8")


def ingest_raw_logs(log_dir: Path, rejected_path: Path) -> list[Event]:
    """Parse a log directory with the real auth and web parsers (FR-ING-01, FR-ING-04).

    Unparsed, non-empty lines are written to rejected.jsonl as
    {file, line_number, error} (FR-ING-07, OI-5). Blank lines are skipped.
    """
    events: list[Event] = []
    rejected: list[dict[str, Any]] = []
    for path in sorted(p for p in log_dir.iterdir() if p.is_file()):
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, raw in enumerate(text.splitlines(), start=1):
            if raw == "":
                continue
            parsed: Event | None
            if "access" in path.name or "web" in path.name or "apache" in path.name:
                parsed = parse_web_line(raw)
            else:
                parsed = parse_auth_line(raw, reference=T0, source_timezone="UTC")
                if parsed is None and "auth" not in path.name:
                    parsed = parse_web_line(raw)
            if parsed is None:
                rejected.append({"file": path.name, "line_number": number, "error": "unparsed"})
            else:
                events.append(parsed)
    rejected_path.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(rejected_path, rejected)
    return events


def window_start(event: Event) -> datetime:
    seconds = int(event.timestamp.timestamp())
    return datetime.fromtimestamp(seconds - seconds % 300, tz=UTC)


def build_rule_alerts(events: list[Event]) -> list[Alert]:
    """One SL-AUTH-001 / SL-WEB-001 alert per attack window, as detect would emit."""
    alerts: list[Alert] = []
    auth_by_window: dict[datetime, list[Event]] = {}
    web_by_window: dict[datetime, list[Event]] = {}
    for event in events:
        if event.source_ip == BRUTE_IP and event.outcome is Outcome.FAILURE:
            auth_by_window.setdefault(window_start(event), []).append(event)
        elif event.source_ip == SCAN_IP and event.http_status_code == 404:
            web_by_window.setdefault(window_start(event), []).append(event)

    for index, (_start, group) in enumerate(sorted(auth_by_window.items()), start=1):
        if len(group) < 5:
            continue
        alerts.append(
            Alert(
                rule_id="SL-AUTH-001",
                rule_name="SSH brute force",
                rule_description="Five or more failed SSH logins from one IP within 60 seconds",
                ruleset="argus-auth",
                mitre=BRUTE_FORCE,
                score=73,
                events=group,
                timestamp=max(event.timestamp for event in group),
                id=f"rule-auth-{index}",
                source_ip=BRUTE_IP,
                host_hostname="argus-target",
            )
        )
    for index, (_start, group) in enumerate(sorted(web_by_window.items()), start=1):
        if len(group) < 5:
            continue
        alerts.append(
            Alert(
                rule_id="SL-WEB-001",
                rule_name="Web sensitive-path scan",
                rule_description="Many 4xx hits on sensitive paths from one IP",
                ruleset="argus-web",
                mitre=WEB_SCAN,
                score=70,
                events=group,
                timestamp=max(event.timestamp for event in group),
                id=f"rule-web-{index}",
                source_ip=SCAN_IP,
                host_hostname="argus-target",
            )
        )
    return alerts


def write_labels(path: Path, windows: tuple[int, ...] = LABELED_WINDOWS) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = ["source_ip,start_utc,end_utc,attack_type,tool"]
    for window in windows:
        start = at(window * 5)
        end = start + timedelta(minutes=4, seconds=59)
        rows.append(f"{BRUTE_IP},{start.isoformat()},{end.isoformat()},ssh_bruteforce,hydra")
        rows.append(f"{SCAN_IP},{start.isoformat()},{end.isoformat()},web_scan,nikto")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def write_test_config(workspace: Path) -> Path:
    """Shipped argus.toml with fewer trees so the suite stays fast and deterministic."""
    text = (PROJECT_ROOT / "argus.toml").read_text(encoding="utf-8")
    text = text.replace("n_estimators = 200", "n_estimators = 20")
    text = text.replace("contamination = 0.005", "contamination = 0.1")
    path = workspace / "argus.toml"
    path.write_text(text, encoding="utf-8")
    return path


def geo_enricher() -> GeoIPEnricher:
    """Mocked readers: BRUTE_IP and SCAN_IP are known; CI never needs a .mmdb file."""

    def country(ip_address: str) -> geoip2.models.Country:
        if ip_address not in GEO:
            raise geoip2.errors.AddressNotFoundError("not found", ip_address, 0)
        return geoip2.models.Country(
            ["en"], country={"iso_code": GEO[ip_address][0]}, ip_address=ip_address
        )

    def asn(ip_address: str) -> geoip2.models.ASN:
        if ip_address not in GEO:
            raise geoip2.errors.AddressNotFoundError("not found", ip_address, 0)
        _, number, org = GEO[ip_address]
        return geoip2.models.ASN(
            ip_address, autonomous_system_number=number, autonomous_system_organization=org
        )

    country_reader, asn_reader = MagicMock(), MagicMock()
    country_reader.country.side_effect = country
    asn_reader.asn.side_effect = asn
    return GeoIPEnricher(country_reader, asn_reader)


def prepare_capture(workspace: Path) -> dict[str, Path]:
    """Build a labelled mixed capture from raw logs and a normal-only baseline."""
    write_test_config(workspace)
    logs = workspace / "logs"
    auth_n, web_n = normal_raw_lines(0, WINDOWS, pid0=1000)
    auth_a, web_a = attack_raw_lines(LABELED_WINDOWS, pid0=8000)
    write_raw_logs(logs, auth_n + auth_a, web_n + web_a)

    rejected = workspace / "data" / "rejected.jsonl"
    events = ingest_raw_logs(logs, rejected)
    events_path = workspace / "data" / "events.jsonl"
    alerts_path = workspace / "data" / "alerts.jsonl"
    write_events(events_path, events)
    write_alerts(alerts_path, build_rule_alerts(events))

    baseline_logs = workspace / "baseline-logs"
    b_auth, b_web = normal_raw_lines(0, WINDOWS, pid0=1000)
    write_raw_logs(baseline_logs, b_auth, b_web)
    baseline_events = ingest_raw_logs(baseline_logs, workspace / "data" / "baseline-rejected.jsonl")
    baseline_path = workspace / "data" / "baseline.jsonl"
    write_events(baseline_path, baseline_events)

    labels = workspace / "lab" / "ground_truth" / "labels.csv"
    write_labels(labels)
    return {
        "logs": logs,
        "events": events_path,
        "alerts": alerts_path,
        "rejected": rejected,
        "baseline": baseline_path,
        "labels": labels,
        "models": workspace / "models",
        "enriched": workspace / "data" / "alerts.enriched.jsonl",
    }


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An isolated folder: configuration, raw logs, events, alerts and labels."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


# --- helpers on the enriched file --------------------------------------------------
def rule_id_of(record: dict[str, Any]) -> str:
    rule = record["rule"]
    assert isinstance(rule, dict)
    value = rule["id"]
    assert isinstance(value, str)
    return value


def detection_type_of(record: dict[str, Any]) -> str:
    argus = record["argus"]
    assert isinstance(argus, dict)
    value = argus["detection_type"]
    assert isinstance(value, str)
    return value


def duplicate_count_of(record: dict[str, Any]) -> int:
    argus = record["argus"]
    assert isinstance(argus, dict)
    value = argus["duplicate_count"]
    assert isinstance(value, int)
    return value


def dedup_key_of(record: dict[str, Any]) -> str:
    argus = record["argus"]
    assert isinstance(argus, dict)
    value = argus["dedup_key"]
    assert isinstance(value, str)
    return value


def source_ip_of(record: dict[str, Any]) -> str | None:
    source = record.get("source")
    if not isinstance(source, dict):
        return None
    value = source.get("ip")
    return value if isinstance(value, str) else None


def records_by_rule(path: Path) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in iter_jsonl(path):
        grouped.setdefault(rule_id_of(record), []).append(record)
    return grouped


def assert_ecs(record: dict[str, Any]) -> None:
    """Every enriched line is a valid ECS alert document (FR-NRM-12, FR-DED-03)."""
    for key in REQUIRED_ECS:
        assert key in record, f"missing {key}"
    event = record["event"]
    rule = record["rule"]
    argus = record["argus"]
    assert isinstance(event, dict) and isinstance(rule, dict) and isinstance(argus, dict)
    for key in REQUIRED_EVENT:
        assert key in event, f"missing event.{key}"
    for key in REQUIRED_RULE:
        assert key in rule, f"missing rule.{key}"
    for key in REQUIRED_ARGUS:
        assert key in argus, f"missing argus.{key}"

    timestamp = record["@timestamp"]
    assert isinstance(timestamp, str) and timestamp.endswith("Z")
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timedelta(0)
    for name in ("start", "end"):
        value = event[name]
        assert isinstance(value, str) and value.endswith("Z")

    assert event["kind"] == "alert"
    assert event["category"] == ["intrusion_detection"]
    assert isinstance(event["severity"], int) and 0 <= event["severity"] <= 99
    assert isinstance(event["risk_score"], int | float)
    assert 0 <= float(event["risk_score"]) <= 100
    assert argus["detection_type"] in {"rule", "anomaly"}
    assert isinstance(argus["duplicate_count"], int) and argus["duplicate_count"] >= 0
    assert isinstance(argus["event_count"], int) and argus["event_count"] >= 1
    assert isinstance(argus["event_ids"], list) and argus["event_ids"]
    assert isinstance(argus["dedup_key"], str) and len(argus["dedup_key"]) == 24

    if argus["detection_type"] == "rule":
        threat = record["threat"]
        assert isinstance(threat, dict)
        assert threat["framework"] == "MITRE ATT&CK"
        assert threat["tactic"]["id"] and threat["technique"]["id"]


def run_train(paths: dict[str, Path]) -> str:
    result = runner.invoke(
        app,
        [
            "train",
            "--events",
            str(paths["events"]),
            "--labels",
            str(paths["labels"]),
            "--model-dir",
            str(paths["models"]),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (paths["models"] / "rf_auth.joblib").is_file()
    assert (paths["models"] / "rf_web.joblib").is_file()
    return result.output


def run_analyze_cli(paths: dict[str, Path], output: Path | None = None) -> tuple[Path, str]:
    target = paths["enriched"] if output is None else output
    result = runner.invoke(
        app,
        [
            "analyze",
            "--events",
            str(paths["events"]),
            "--alerts",
            str(paths["alerts"]),
            "--baseline",
            str(paths["baseline"]),
            "-o",
            str(target),
        ],
    )
    assert result.exit_code == 0, result.output
    assert target.is_file()
    return target, result.output


# --- ingest ------------------------------------------------------------------------
def test_raw_mixed_logs_are_parsed_and_malformed_lines_are_rejected(workspace: Path) -> None:
    """FR-ING-06 / FR-ING-07 / AT-02: bad lines go to rejected.jsonl; the rest parse."""
    paths = prepare_capture(workspace)
    events = read_events(paths["events"])
    rejected = list(iter_jsonl(paths["rejected"]))

    assert {row["error"] for row in rejected} == {"unparsed"}
    assert {row["file"] for row in rejected} == {"auth.log", "access.log"}
    assert len(rejected) == 3
    numbers_by_file = {(row["file"], row["line_number"]) for row in rejected}
    assert ("auth.log", 3) in numbers_by_file
    assert ("auth.log", 4) in numbers_by_file
    assert ("access.log", 3) in numbers_by_file

    datasets = {event.dataset for event in events}
    assert datasets == {"system.auth", "apache.access"}
    assert {event.source_ip for event in events} >= {BRUTE_IP, SCAN_IP, *NORMAL_IPS}
    assert all(event.original for event in events)
    assert any(event.outcome is Outcome.FAILURE and event.source_ip == BRUTE_IP for event in events)
    assert any(event.url_original and event.url_original.startswith("/.env") for event in events)


# --- CLI: train then analyze (the ARG-47 acceptance path) --------------------------
def test_train_then_analyze_writes_rule_and_all_three_anomaly_models(workspace: Path) -> None:
    """FR-ANA-15 / FR-ANA-22 / AT-09: one enriched file with rule and anomaly alerts."""
    paths = prepare_capture(workspace)
    train_output = run_train(paths)
    assert "Models written: 2" in train_output

    output_path, output = run_analyze_cli(paths)
    grouped = records_by_rule(output_path)
    types = {detection_type_of(record) for record in iter_jsonl(output_path)}

    assert types == {"rule", "anomaly"}
    assert {"SL-AUTH-001", "SL-WEB-001", "AN-ZSCORE", "AN-IFOREST", "AN-RF"} <= set(grouped)
    assert {source_ip_of(record) for record in grouped["SL-AUTH-001"]} == {BRUTE_IP}
    assert {source_ip_of(record) for record in grouped["SL-WEB-001"]} == {SCAN_IP}
    assert {source_ip_of(record) for record in grouped["AN-RF"]} >= {BRUTE_IP, SCAN_IP}
    assert {source_ip_of(record) for record in grouped["AN-ZSCORE"]} >= {BRUTE_IP, SCAN_IP}
    assert {source_ip_of(record) for record in grouped["AN-IFOREST"]} >= {BRUTE_IP, SCAN_IP}

    for record in iter_jsonl(output_path):
        assert_ecs(record)
        if detection_type_of(record) == "anomaly":
            assert rule_id_of(record) in {"AN-ZSCORE", "AN-IFOREST", "AN-RF"}

    assert "Analysis completed." in output
    assert "AN-RF:" in output
    assert "Training completed." not in output  # analyze does not retrain the RF


def test_every_enriched_alert_round_trips_through_the_loader(workspace: Path) -> None:
    """FR-NRM-13: the enriched file reloads with the same ids, types and rule ids."""
    paths = prepare_capture(workspace)
    run_train(paths)
    output_path, _ = run_analyze_cli(paths)

    records = list(iter_jsonl(output_path))
    alerts = load_alerts(output_path, paths["events"])
    assert [alert.id for alert in alerts] == [record["event"]["id"] for record in records]
    assert {alert.detection_type.value for alert in alerts} == {"rule", "anomaly"}
    assert {alert.rule_id for alert in alerts} >= {
        "SL-AUTH-001",
        "SL-WEB-001",
        "AN-ZSCORE",
        "AN-IFOREST",
        "AN-RF",
    }
    assert all(alert.event_count >= 1 for alert in alerts)


def test_dedup_merges_the_same_rule_and_ip_inside_the_window(workspace: Path) -> None:
    """FR-DED-01..04: repeats of the same key merge; different rules or IPs do not."""
    paths = prepare_capture(workspace)
    run_train(paths)
    output_path, _ = run_analyze_cli(paths)
    grouped = records_by_rule(output_path)

    # Five attack windows, 33 and 34 are 5 minutes apart (inside 15 minutes).
    auth_rules = grouped["SL-AUTH-001"]
    web_rules = grouped["SL-WEB-001"]
    assert len(auth_rules) < 5
    assert len(web_rules) < 5
    assert any(duplicate_count_of(record) >= 1 for record in auth_rules)
    assert any(duplicate_count_of(record) >= 1 for record in web_rules)

    auth_keys = {dedup_key_of(record) for record in auth_rules}
    web_keys = {dedup_key_of(record) for record in web_rules}
    rf_keys = {dedup_key_of(record) for record in grouped["AN-RF"]}
    assert auth_keys.isdisjoint(web_keys)
    assert auth_keys.isdisjoint(rf_keys)
    assert {source_ip_of(r) for r in auth_rules}.isdisjoint({source_ip_of(r) for r in web_rules})


def test_missing_geoip_databases_leave_fields_empty_and_the_run_succeeds(
    workspace: Path,
) -> None:
    """FR-GEO-05 / AT-17: no .mmdb file, CLI analyze still writes the mixed file."""
    paths = prepare_capture(workspace)
    run_train(paths)
    output_path, output = run_analyze_cli(paths)

    assert "Analysis completed." in output
    for record in iter_jsonl(output_path):
        source = record["source"]
        assert isinstance(source, dict)
        geo = source.get("geo")
        asn = source.get("as")
        if isinstance(geo, dict):
            assert geo.get("country_iso_code") in (None, "")
        if isinstance(asn, dict):
            org = asn.get("organization")
            if isinstance(org, dict):
                assert org.get("name") in (None, "")


# --- library path: merge order, GeoIP, private IPs ---------------------------------
def test_analyze_merges_dedups_and_enriches_public_and_private_ips(workspace: Path) -> None:
    """FR-ANA-15 / FR-GEO-02 / FR-GEO-04: mock GeoIP after merge and dedup."""
    paths = prepare_capture(workspace)
    run_train(paths)
    events = read_events(paths["events"])
    rules = load_alerts(paths["alerts"], paths["events"])
    baseline = read_events(paths["baseline"])
    enricher = geo_enricher()
    country_reader = enricher._country_reader  # noqa: SLF001 - check private IPs are skipped
    asn_reader = enricher._asn_reader  # noqa: SLF001

    report = analyze(
        events,
        rules,
        load_config(workspace / "argus.toml"),
        enricher,
        baseline_events=baseline,
        model_dir=paths["models"],
    )

    alerts = [result.alert for result in report.results]
    types = {alert.detection_type for alert in alerts}
    ids = {alert.rule_id for alert in alerts}
    assert types == {DetectionType.RULE, DetectionType.ANOMALY}
    assert {"SL-AUTH-001", "SL-WEB-001", "AN-ZSCORE", "AN-IFOREST", "AN-RF"} <= ids

    # merge_alerts appends anomalies after rules (FR-ANA-15). Dedup may then
    # interleave groups by time, so the output file is not "all rules first".
    merged = merge_alerts(rules, [a for a in alerts if a.detection_type is DetectionType.ANOMALY])
    first_anomaly = next(
        i for i, alert in enumerate(merged) if alert.detection_type is DetectionType.ANOMALY
    )
    assert all(alert.detection_type is DetectionType.RULE for alert in merged[:first_anomaly])
    assert all(alert.detection_type is DetectionType.ANOMALY for alert in merged[first_anomaly:])

    for alert in alerts:
        if alert.source_ip in GEO:
            iso_code, _asn, org = GEO[alert.source_ip]
            assert alert.geo_country_iso == iso_code
            assert alert.as_org_name == org
        elif alert.source_ip in NORMAL_IPS:
            assert is_internal(alert.source_ip)
            assert alert.geo_country_iso is None
            assert alert.as_org_name is None

    looked_up = {call.args[0] for call in country_reader.country.call_args_list}  # type: ignore[union-attr]
    assert looked_up <= set(GEO)
    assert looked_up.isdisjoint(set(NORMAL_IPS))
    asn_looked_up = {call.args[0] for call in asn_reader.asn.call_args_list}  # type: ignore[union-attr]
    assert asn_looked_up <= set(GEO)

    auth_rule = [r for r in report.results if r.alert.rule_id == "SL-AUTH-001"]
    assert any(result.duplicate_count >= 1 for result in auth_rule)


def test_private_rule_alert_is_not_looked_up(workspace: Path) -> None:
    """FR-GEO-02: a 192.168.x alert is marked internal; the readers are never called."""
    write_test_config(workspace)
    internal_ip = "192.168.56.20"
    event = Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original=f"sshd failure from {internal_ip}",
        outcome=Outcome.FAILURE,
        source_ip=internal_ip,
        host_hostname="argus-target",
    )
    alert = Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="test",
        ruleset="argus-auth",
        mitre=BRUTE_FORCE,
        score=73,
        events=[event],
        timestamp=T0,
        source_ip=internal_ip,
    )
    enricher = geo_enricher()
    country_reader = enricher._country_reader  # noqa: SLF001
    report = analyze([event], [alert], load_config(), enricher, baseline_events=[event])

    assert len(report.results) == 1
    assert report.results[0].alert.geo_country_iso is None
    assert report.results[0].alert.as_org_name is None
    assert country_reader.country.call_count == 0  # type: ignore[union-attr]


# --- graceful degradation ----------------------------------------------------------
def test_tampered_model_skips_an_rf_but_keeps_rules_and_unsupervised(
    workspace: Path,
) -> None:
    """FR-ANA-19 / FR-ANA-20 / NFR-SEC-12: a modified model never aborts analyze."""
    paths = prepare_capture(workspace)
    run_train(paths)
    with (paths["models"] / "rf_auth.joblib").open("ab") as handle:
        handle.write(b"\x00")
    with (paths["models"] / "rf_web.joblib").open("ab") as handle:
        handle.write(b"\x00")

    output_path, output = run_analyze_cli(paths)
    ids = {rule_id_of(record) for record in iter_jsonl(output_path)}

    assert "AN-RF" not in ids
    assert {"SL-AUTH-001", "SL-WEB-001", "AN-ZSCORE", "AN-IFOREST"} <= ids
    assert "AN-RF: 0)" in output
    assert "Analysis completed." in output


def test_missing_model_dir_skips_an_rf_but_keeps_rules_and_unsupervised(
    workspace: Path,
) -> None:
    """FR-ANA-19: no model folder, analyze still writes rule + Z-score + IForest alerts."""
    paths = prepare_capture(workspace)
    output_path, output = run_analyze_cli(paths)
    ids = {rule_id_of(record) for record in iter_jsonl(output_path)}

    assert "AN-RF" not in ids
    assert {"SL-AUTH-001", "SL-WEB-001", "AN-ZSCORE", "AN-IFOREST"} <= ids
    assert "AN-RF: 0)" in output


def test_corrupt_events_line_does_not_stop_analyze(workspace: Path) -> None:
    """FR-ANA-01 / NFR-REL-01: one bad JSONL line is skipped; the run still finishes."""
    paths = prepare_capture(workspace)
    run_train(paths)
    with paths["events"].open("a", encoding="utf-8") as handle:
        handle.write("{this is not json\n")

    output_path, output = run_analyze_cli(paths)
    ids = {rule_id_of(record) for record in iter_jsonl(output_path)}
    assert {"SL-AUTH-001", "AN-ZSCORE", "AN-RF"} <= ids
    assert "Analysis completed." in output


# --- reproducibility (FR-CLI-07, NFR-REL-03) ---------------------------------------
def test_analyze_in_two_separate_processes_writes_the_same_file(workspace: Path) -> None:
    """The same inputs, in two processes, produce byte-identical enriched files."""
    paths = prepare_capture(workspace)
    run_train(paths)
    outputs = [workspace / "first.jsonl", workspace / "second.jsonl"]

    for output_path in outputs:
        completed = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "argus.cli.main",
                "analyze",
                "--events",
                str(paths["events"]),
                "--alerts",
                str(paths["alerts"]),
                "--baseline",
                str(paths["baseline"]),
                "-o",
                str(output_path),
            ],
            cwd=workspace,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stderr
        assert "Analysis completed." in completed.stdout

    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    ids = {rule_id_of(record) for record in iter_jsonl(outputs[0])}
    assert {"SL-AUTH-001", "SL-WEB-001", "AN-ZSCORE", "AN-IFOREST", "AN-RF"} <= ids


def test_library_run_analysis_matches_the_cli_file(workspace: Path) -> None:
    """run_analysis() writes the same alerts as the CLI (ids and detection types)."""
    paths = prepare_capture(workspace)
    run_train(paths)
    cli_path, _ = run_analyze_cli(paths, workspace / "from-cli.jsonl")

    library_path = workspace / "from-library.jsonl"
    run_analysis(
        paths["events"],
        paths["alerts"],
        library_path,
        load_config(workspace / "argus.toml"),
        baseline_path=paths["baseline"],
        model_dir=paths["models"],
    )

    cli_ids = sorted(record["event"]["id"] for record in iter_jsonl(cli_path))
    lib_ids = sorted(record["event"]["id"] for record in iter_jsonl(library_path))
    assert cli_ids == lib_ids
    assert {rule_id_of(r) for r in iter_jsonl(cli_path)} == {
        rule_id_of(r) for r in iter_jsonl(library_path)
    }
