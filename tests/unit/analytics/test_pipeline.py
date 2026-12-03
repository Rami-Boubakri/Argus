"""Unit tests for argus.analytics.pipeline (the argus analyze pipeline, ARG-43, ARG-46, ARG-42)."""

from __future__ import annotations

import json
import logging
import random
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import geoip2.errors
import geoip2.models
import pandas as pd
import pytest

from argus.analytics import iforest, pipeline, random_forest, zscore
from argus.analytics.dedup import DedupResult
from argus.analytics.geoip import GeoIPEnricher
from argus.analytics.labeling import build_training_set
from argus.analytics.pipeline import (
    SOURCES,
    AnalysisReport,
    ModelRun,
    analyze,
    build_windows,
    classify_random_forest,
    dedup_window,
    deduplicate,
    detect_anomalies,
    enriched_record,
    events_frame,
    merge_alerts,
    run_analysis,
    window_length,
    write_enriched,
)
from argus.config import (
    AnalyticsConfig,
    ArgusConfig,
    DetectionConfig,
    GeoIPConfig,
    IForestConfig,
    RandomForestConfig,
    ZScoreConfig,
)
from argus.export.jsonl import iter_jsonl, load_alerts, write_alerts, write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
BASELINE_WINDOWS = 40  # per normal IP, above the default minimum of 30
NORMAL_IPS = ("192.168.56.20", "192.168.56.21", "192.168.56.22", "10.0.0.5")
ATTACKER = "45.33.32.156"  # public IP, so GeoIP enrichment applies
SCANNER = "8.8.4.4"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


# --- event builders ----------------------------------------------------------------
def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def auth(minutes: float, ip: str, outcome: Outcome = Outcome.SUCCESS, user: str = "alice") -> Event:
    return Event(
        timestamp=at(minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"sshd {outcome.value} {user} from {ip} at +{minutes}",
        outcome=outcome,
        source_ip=ip,
        user_name=user,
        host_hostname="argus-target",
    )


def web(minutes: float, ip: str, url: str = "/", status: int = 200) -> Event:
    return Event(
        timestamp=at(minutes),
        dataset="apache.access",
        action="http_request",
        original=f'{ip} "GET {url}" {status}',
        source_ip=ip,
        url_original=url,
        http_status_code=status,
        http_method="GET",
        user_agent="Mozilla/5.0",
        host_hostname="argus-target",
    )


def normal_traffic(start_window: int, windows: int) -> list[Event]:
    """Varied but harmless SSH and web traffic (seeded, so every run is the same)."""
    rng = random.Random(start_window)  # noqa: S311 - seeded test data, not security
    pages = ("/", "/about", "/blog", "/blog/post-1", "/static/app.css", "/images/logo.png")
    agents = ("Mozilla/5.0 Firefox", "Mozilla/5.0 Chrome")
    events: list[Event] = []
    for w in range(start_window, start_window + windows):
        base = w * 5
        for ip in NORMAL_IPS:
            for k in range(rng.randint(1, 6)):
                user = rng.choice(("alice", "bob", "carol", "deploy"))
                events.append(auth(base + 0.5 + k * 0.5, ip, user=user))
            if rng.random() < 0.15:  # a mistyped password now and then
                events.append(auth(base + 4.0, ip, Outcome.FAILURE, user="alice"))
            for k in range(rng.randint(2, 8)):
                status = 404 if rng.random() < 0.05 else 200
                url = rng.choice(pages)
                event = web(base + 0.2 + k * 0.5, ip, url, status)
                event.user_agent = rng.choice(agents)
                events.append(event)
    return events


def brute_force(window: int) -> list[Event]:
    """60 failed logins against 6 user names inside one 5-minute window."""
    users = ("root", "admin", "test", "oracle", "ubuntu", "pi")
    return [auth(window * 5 + i * 0.07, ATTACKER, Outcome.FAILURE, users[i % 6]) for i in range(60)]


def web_scan(window: int) -> list[Event]:
    """80 requests for sensitive paths that mostly return 404."""
    paths = ("/.env", "/.git/config", "/admin", "/wp-login.php", "/phpmyadmin")
    return [
        web(window * 5 + i * 0.05, SCANNER, f"{paths[i % 5]}?{i}", 404 if i % 4 else 403)
        for i in range(80)
    ]


BASELINE = normal_traffic(0, BASELINE_WINDOWS)
ATTACK_WINDOW = BASELINE_WINDOWS + 3
TARGET = (
    normal_traffic(BASELINE_WINDOWS, 6) + brute_force(ATTACK_WINDOW) + web_scan(ATTACK_WINDOW + 1)
)


def config(
    *,
    window_minutes: int = 5,
    dedup_minutes: int = 15,
    threshold: float = 3.0,
    min_baseline_windows: int = 30,
    contamination: float = 0.005,
    min_train_windows: int = 30,
    n_estimators: int = 50,
    random_state: int = 42,
    mitre: dict[str, MitreTechnique] | None = None,
    random_forest: RandomForestConfig | None = None,
) -> ArgusConfig:
    analytics = AnalyticsConfig(
        zscore=ZScoreConfig(threshold=threshold, min_baseline_windows=min_baseline_windows),
        iforest=IForestConfig(
            contamination=contamination,
            min_train_windows=min_train_windows,
            n_estimators=n_estimators,
            random_state=random_state,
        ),
    )
    if mitre is not None:
        analytics = replace(analytics, mitre=mitre)
    if random_forest is not None:
        analytics = replace(analytics, random_forest=random_forest)
    return ArgusConfig(
        detection=DetectionConfig(window_minutes=window_minutes, dedup_minutes=dedup_minutes),
        analytics=analytics,
        geoip=GeoIPConfig(country_db="missing/country.mmdb", asn_db="missing/asn.mmdb"),
    )


def rule_alert(events: list[Event], minutes: float = 0, alert_id: str = "rule-1") -> Alert:
    """A brute-force rule alert as argus detect writes it."""
    return Alert(
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        rule_description="Many failed SSH logins from one IP",
        ruleset="auth",
        mitre=BRUTE_FORCE,
        score=73,
        events=events,
        timestamp=max(e.timestamp for e in events) + timedelta(minutes=minutes),
        id=alert_id,
        source_ip=events[0].source_ip,
    )


def geo_enricher() -> GeoIPEnricher:
    """An enricher with mocked readers: ATTACKER and SCANNER are known, nothing else."""
    known = {ATTACKER: ("US", 63949, "Akamai Connected Cloud"), SCANNER: ("US", 15169, "GOOGLE")}

    def country(ip_address: str) -> geoip2.models.Country:
        if ip_address not in known:
            raise geoip2.errors.AddressNotFoundError("not found", ip_address, 0)
        return geoip2.models.Country(
            ["en"], country={"iso_code": known[ip_address][0]}, ip_address=ip_address
        )

    def asn(ip_address: str) -> geoip2.models.ASN:
        if ip_address not in known:
            raise geoip2.errors.AddressNotFoundError("not found", ip_address, 0)
        _, number, org = known[ip_address]
        return geoip2.models.ASN(
            ip_address, autonomous_system_number=number, autonomous_system_organization=org
        )

    country_reader, asn_reader = MagicMock(), MagicMock()
    country_reader.country.side_effect = country
    asn_reader.asn.side_effect = asn
    return GeoIPEnricher(country_reader, asn_reader)


def flagged(alerts: list[Alert], rule_id: str) -> set[str]:
    return {a.source_ip for a in alerts if a.rule_id == rule_id and a.source_ip}


def runs_of(runs: list[ModelRun], rule_id: str) -> list[ModelRun]:
    return [run for run in runs if run.rule_id == rule_id]


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run every test in its own folder, so a local ``models/`` never reaches analyze."""
    monkeypatch.chdir(tmp_path)


# --- configuration helpers -----------------------------------------------------------
def test_window_and_dedup_window_come_from_the_configuration() -> None:
    assert window_length(config()) == "5min"
    assert window_length(config(window_minutes=10)) == "10min"
    assert dedup_window(config()) == timedelta(minutes=15)
    assert dedup_window(config(dedup_minutes=30)) == timedelta(minutes=30)


def test_sources_cover_auth_and_web_separately() -> None:
    assert [(s.name, s.dataset) for s in SOURCES] == [
        ("auth", "system.auth"),
        ("web", "apache.access"),
    ]


# --- features ----------------------------------------------------------------------
def test_events_frame_flattens_events_for_feature_extraction() -> None:
    frame = events_frame([auth(0, ATTACKER, Outcome.FAILURE, "root"), web(1, SCANNER, "/x", 404)])

    assert list(frame["source_ip"]) == [ATTACKER, SCANNER]
    assert list(frame["dataset"]) == ["system.auth", "apache.access"]
    assert str(frame["timestamp"].dt.tz) == "UTC"


def test_events_frame_accepts_whole_and_fractional_seconds_together() -> None:
    """to_ecs() writes 08:00:00Z and 08:00:00.600000Z differently; both must parse."""
    frame = events_frame([auth(0, ATTACKER), auth(0.01, ATTACKER)])

    assert list(frame["timestamp"]) == [pd.Timestamp(at(0)), pd.Timestamp(at(0.01))]


def test_events_frame_of_no_events_is_empty() -> None:
    assert events_frame([]).empty


def test_build_windows_gives_one_table_per_source() -> None:
    windows = build_windows(BASELINE, "5min")

    assert set(windows) == {"auth", "web"}
    assert len(windows["auth"]) == BASELINE_WINDOWS * len(NORMAL_IPS)
    assert len(windows["web"]) == BASELINE_WINDOWS * len(NORMAL_IPS)


def test_build_windows_follows_the_window_size() -> None:
    assert len(build_windows(BASELINE, "10min")["auth"]) == BASELINE_WINDOWS * len(NORMAL_IPS) // 2


def test_build_windows_of_no_events_is_empty_for_every_source() -> None:
    windows = build_windows([], "5min")

    assert windows["auth"].empty
    assert windows["web"].empty


# --- anomaly detection: FR-ANA-05 --------------------------------------------------
def test_both_models_flag_the_attacks_in_the_mixed_windows() -> None:
    alerts, runs = detect_anomalies(BASELINE, TARGET, config())

    assert {ATTACKER, SCANNER} <= flagged(alerts, zscore.RULE_ID)
    # The forest's threshold sits at the oddest baseline window (contamination 0.5 %),
    # and it cannot extrapolate beyond the training range, so only the web scan (odd on
    # many features at once) is asserted for it here.
    assert SCANNER in flagged(alerts, iforest.RULE_ID)
    assert all(a.detection_type is DetectionType.ANOMALY for a in alerts)
    assert len(runs) == 4
    assert all(run.trained for run in runs)


def test_anomaly_alerts_attach_the_window_events_of_their_source() -> None:
    alerts, _ = detect_anomalies(BASELINE, TARGET, config())

    brute = next(a for a in alerts if a.rule_id == zscore.RULE_ID and a.source_ip == ATTACKER)
    scan = next(a for a in alerts if a.rule_id == zscore.RULE_ID and a.source_ip == SCANNER)

    assert brute.event_count == 60
    assert {e.dataset for e in brute.events} == {"system.auth"}
    assert scan.event_count == 80
    assert {e.dataset for e in scan.events} == {"apache.access"}


def test_models_are_fitted_only_on_baseline_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """FR-ANA-05: training data holds no attack window, scoring sees the mixed windows."""
    fitted: list[pd.DataFrame] = []
    scored: list[pd.DataFrame] = []
    real_fit_baseline, real_fit_model = zscore.fit_baseline, iforest.fit_model
    real_z_detect, real_if_detect = zscore.detect, iforest.detect

    def fit_baseline(normal: pd.DataFrame, *args: Any, **kwargs: Any) -> Any:
        fitted.append(normal)
        return real_fit_baseline(normal, *args, **kwargs)

    def fit_model(normal: pd.DataFrame, *args: Any, **kwargs: Any) -> Any:
        fitted.append(normal)
        return real_fit_model(normal, *args, **kwargs)

    def z_detect(windows: pd.DataFrame, *args: Any, **kwargs: Any) -> pd.DataFrame:
        scored.append(windows)
        return real_z_detect(windows, *args, **kwargs)

    def if_detect(windows: pd.DataFrame, *args: Any, **kwargs: Any) -> pd.DataFrame:
        scored.append(windows)
        return real_if_detect(windows, *args, **kwargs)

    monkeypatch.setattr(zscore, "fit_baseline", fit_baseline)
    monkeypatch.setattr(iforest, "fit_model", fit_model)
    monkeypatch.setattr(zscore, "detect", z_detect)
    monkeypatch.setattr(iforest, "detect", if_detect)

    _, runs = detect_anomalies(BASELINE, TARGET, config())

    assert len(fitted) == len(scored) == 4
    for frame in fitted:
        assert set(frame["source_ip"]) == set(NORMAL_IPS)
        assert frame["window_start"].max() < pd.Timestamp(at(BASELINE_WINDOWS * 5))
        assert len(frame) == BASELINE_WINDOWS * len(NORMAL_IPS)
    assert any(ATTACKER in set(frame["source_ip"]) for frame in scored)
    assert any(SCANNER in set(frame["source_ip"]) for frame in scored)
    assert {run.training_windows for run in runs} == {BASELINE_WINDOWS * len(NORMAL_IPS)}
    assert {run.scored_windows for run in runs} == {6 * len(NORMAL_IPS) + 1}


def test_a_short_baseline_skips_both_models_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)

    alerts, runs = detect_anomalies(normal_traffic(0, 5), TARGET, config())

    assert alerts == []
    assert not any(run.trained for run in runs)
    assert {run.training_windows for run in runs} == {20}
    assert "Z-score skipped" in caplog.text
    assert "Isolation Forest skipped" in caplog.text


def test_no_events_to_analyse_gives_no_alert() -> None:
    alerts, runs = detect_anomalies(BASELINE, [], config())

    assert alerts == []
    assert all(run.trained and run.scored_windows == 0 for run in runs)


# --- anomaly detection: FR-ANA-13 --------------------------------------------------
def test_zscore_threshold_changes_the_results() -> None:
    strict, _ = detect_anomalies(BASELINE, TARGET, config(threshold=1000.0))
    loose, _ = detect_anomalies(BASELINE, TARGET, config(threshold=3.0))

    assert flagged(strict, zscore.RULE_ID) == set()
    assert {ATTACKER, SCANNER} <= flagged(loose, zscore.RULE_ID)


def test_zscore_minimum_baseline_windows_changes_the_results() -> None:
    alerts, runs = detect_anomalies(BASELINE, TARGET, config(min_baseline_windows=500))

    assert flagged(alerts, zscore.RULE_ID) == set()
    assert not any(run.trained for run in runs_of(runs, zscore.RULE_ID))
    assert all(run.trained for run in runs_of(runs, iforest.RULE_ID))


def test_iforest_contamination_changes_the_results() -> None:
    low, _ = detect_anomalies(BASELINE, TARGET, config(contamination=0.005))
    high, _ = detect_anomalies(BASELINE, TARGET, config(contamination=0.5))

    low_count = sum(a.rule_id == iforest.RULE_ID for a in low)
    high_count = sum(a.rule_id == iforest.RULE_ID for a in high)
    assert high_count > low_count


def test_iforest_minimum_training_windows_changes_the_results() -> None:
    alerts, runs = detect_anomalies(BASELINE, TARGET, config(min_train_windows=500))

    assert flagged(alerts, iforest.RULE_ID) == set()
    assert not any(run.trained for run in runs_of(runs, iforest.RULE_ID))


def test_iforest_receives_every_configured_parameter(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fit_model(normal: pd.DataFrame, features: list[str], **kwargs: Any) -> None:
        calls.append(kwargs)

    monkeypatch.setattr(iforest, "fit_model", fit_model)
    detect_anomalies(
        BASELINE,
        TARGET,
        config(contamination=0.1, min_train_windows=31, n_estimators=7, random_state=3),
    )

    assert (
        calls
        == [
            {"contamination": 0.1, "min_windows": 31, "n_estimators": 7, "random_state": 3},
        ]
        * 2
    )


def test_zscore_receives_the_configured_threshold_and_minimum(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fit_calls: list[dict[str, Any]] = []
    detect_calls: list[dict[str, Any]] = []
    real_detect = zscore.detect

    def fit_baseline(normal: pd.DataFrame, features: list[str], **kwargs: Any) -> None:
        fit_calls.append(kwargs)

    def detect(windows: pd.DataFrame, model: Any, **kwargs: Any) -> pd.DataFrame:
        detect_calls.append(kwargs)
        return real_detect(windows, model, **kwargs)

    monkeypatch.setattr(zscore, "fit_baseline", fit_baseline)
    monkeypatch.setattr(zscore, "detect", detect)
    detect_anomalies(BASELINE, TARGET, config(threshold=4.5, min_baseline_windows=33))

    assert fit_calls == [{"min_windows": 33}] * 2
    assert detect_calls == [{"threshold": 4.5}] * 2


def test_iforest_seed_makes_runs_reproducible() -> None:
    first, _ = detect_anomalies(BASELINE, TARGET, config(contamination=0.1))
    second, _ = detect_anomalies(BASELINE, TARGET, config(contamination=0.1))

    assert [(a.id, a.score) for a in first] == [(a.id, a.score) for a in second]


def test_window_size_changes_the_windows_and_the_alert_ids() -> None:
    five, runs_five = detect_anomalies(BASELINE, TARGET, config())
    ten, runs_ten = detect_anomalies(BASELINE, TARGET, config(window_minutes=10))

    assert runs_five[0].training_windows == 2 * runs_ten[0].training_windows
    assert runs_five[0].scored_windows > runs_ten[0].scored_windows
    assert {a.id for a in five} != {a.id for a in ten}


def test_mitre_map_comes_from_the_configuration() -> None:
    default, _ = detect_anomalies(BASELINE, TARGET, config())
    unmapped, _ = detect_anomalies(BASELINE, TARGET, config(mitre={}))

    brute = next(a for a in default if a.rule_id == zscore.RULE_ID and a.source_ip == ATTACKER)
    assert brute.mitre is not None
    assert brute.mitre.technique_id.startswith("T1110")
    assert all(a.mitre is None for a in unmapped)


# --- merge and dedup ---------------------------------------------------------------
def test_merge_appends_anomaly_alerts_after_rule_alerts() -> None:
    rule = rule_alert(brute_force(0))
    anomalies, _ = detect_anomalies(BASELINE, TARGET, config())

    merged = merge_alerts([rule], anomalies)

    assert merged == [rule, *anomalies]


def test_merge_keeps_an_alert_id_only_once(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    first = rule_alert(brute_force(0))
    again = rule_alert(brute_force(1))

    merged = merge_alerts([first], [again])

    assert merged == [first]
    assert "appears twice" in caplog.text


def test_merge_of_nothing_is_empty() -> None:
    assert merge_alerts([], []) == []


@pytest.mark.parametrize(("dedup_minutes", "expected"), [(15, 1), (5, 2)])
def test_dedup_window_comes_from_the_configuration(dedup_minutes: int, expected: int) -> None:
    first = rule_alert(brute_force(0), alert_id="a")
    second = rule_alert(brute_force(2), alert_id="b")  # starts 10 minutes later

    results = deduplicate([first, second], config(dedup_minutes=dedup_minutes))

    assert len(results) == expected
    assert sum(r.duplicate_count for r in results) == 2 - expected


# --- output ------------------------------------------------------------------------
def test_enriched_record_adds_the_duplicate_count() -> None:
    alert = rule_alert(brute_force(0))
    result = DedupResult(alert, 3, alert.start, alert.end)

    record = enriched_record(result)

    assert record["argus"]["duplicate_count"] == 3
    assert record["rule"]["id"] == "SL-AUTH-001"
    assert record["argus"]["event_ids"] == [e.id for e in alert.events]


def test_write_enriched_round_trips_with_the_alert_loader(tmp_path: Path) -> None:
    events = brute_force(0)
    alert = rule_alert(events)
    events_path = tmp_path / "events.jsonl"
    output = tmp_path / "out" / "alerts.enriched.jsonl"
    write_events(events_path, events)

    count = write_enriched(output, [DedupResult(alert, 0, alert.start, alert.end)])

    assert count == 1
    assert load_alerts(output, events_path) == [alert]
    assert [r["argus"]["duplicate_count"] for r in iter_jsonl(output)] == [0]


def test_write_enriched_of_nothing_writes_an_empty_file(tmp_path: Path) -> None:
    output = tmp_path / "alerts.enriched.jsonl"

    assert write_enriched(output, []) == 0
    assert output.read_bytes() == b""


# --- analyze(): the whole pipeline in memory ---------------------------------------
def test_analyze_with_a_baseline_merges_dedups_and_enriches() -> None:
    attack = [e for e in TARGET if e.source_ip == ATTACKER]
    rule = rule_alert(attack)

    report = analyze(TARGET, [rule], config(), geo_enricher(), baseline_events=BASELINE)

    assert report.baseline_is_events is False
    assert report.events == len(TARGET)
    assert report.baseline_events == len(BASELINE)
    assert report.rule_alerts == 1
    assert report.anomaly_alerts == sum(run.alerts for run in report.model_runs)
    types = {r.alert.detection_type for r in report.results}
    assert types == {DetectionType.RULE, DetectionType.ANOMALY}

    by_rule = {(r.alert.rule_id, r.alert.source_ip): r.alert for r in report.results}
    assert by_rule[("SL-AUTH-001", ATTACKER)].geo_country_iso == "US"
    assert by_rule[(zscore.RULE_ID, SCANNER)].as_org_name == "GOOGLE"
    for result in report.results:
        if result.alert.source_ip in NORMAL_IPS:
            assert result.alert.geo_country_iso is None


def test_analyze_deduplicates_before_enriching() -> None:
    """Two rule alerts of the same attack become one enriched result (FR-GEO-04)."""
    attack = [e for e in TARGET if e.source_ip == ATTACKER]
    first = rule_alert(attack[:30], alert_id="r1")
    second = rule_alert(attack[30:], alert_id="r2")
    enricher = geo_enricher()

    report = analyze(TARGET, [first, second], config(), enricher, baseline_events=BASELINE)

    rules = [r for r in report.results if r.alert.rule_id == "SL-AUTH-001"]
    assert len(rules) == 1
    assert rules[0].duplicate_count == 1
    assert rules[0].alert.event_count == 60
    assert rules[0].alert.geo_country_iso == "US"


def test_analyze_without_a_baseline_trains_on_the_events_and_warns(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    events = BASELINE + TARGET

    report = analyze(events, [], config(), GeoIPEnricher())

    assert report.baseline_is_events is True
    assert report.baseline_events == report.events == len(events)
    assert "No baseline events given" in caplog.text
    assert ATTACKER in {r.alert.source_ip for r in report.results}


def test_analyze_of_nothing_gives_an_empty_report() -> None:
    report = analyze([], [], config(), GeoIPEnricher(), baseline_events=[])

    assert report.results == ()
    assert report.anomaly_alerts == 0
    assert report.alerts_by_rule() == {
        zscore.RULE_ID: 0,
        iforest.RULE_ID: 0,
        random_forest.RULE_ID: 0,
    }


def test_alerts_by_rule_adds_up_both_sources() -> None:
    report = AnalysisReport(
        events=0,
        baseline_events=0,
        baseline_is_events=False,
        rule_alerts=0,
        anomaly_alerts=5,
        model_runs=(
            ModelRun("AN-ZSCORE", "auth", 30, 1, True, 2),
            ModelRun("AN-ZSCORE", "web", 30, 1, True, 1),
            ModelRun("AN-IFOREST", "auth", 30, 1, True, 2),
        ),
    )

    assert report.alerts_by_rule() == {"AN-ZSCORE": 3, "AN-IFOREST": 2}
    assert report.results == ()


def test_report_and_model_run_are_immutable() -> None:
    run = ModelRun("AN-ZSCORE", "auth", 30, 1, True, 0)

    with pytest.raises(FrozenInstanceError):
        run.alerts = 3  # type: ignore[misc]


# --- run_analysis(): files in, one file out ----------------------------------------
def write_inputs(tmp_path: Path, rules: list[Alert]) -> tuple[Path, Path, Path]:
    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.jsonl"
    baseline_path = tmp_path / "baseline.jsonl"
    write_events(events_path, TARGET)
    write_alerts(alerts_path, rules)
    write_events(baseline_path, BASELINE)
    return events_path, alerts_path, baseline_path


def test_run_analysis_writes_rule_and_anomaly_alerts(tmp_path: Path) -> None:
    attack = [e for e in TARGET if e.source_ip == ATTACKER]
    events_path, alerts_path, baseline_path = write_inputs(tmp_path, [rule_alert(attack)])
    output = tmp_path / "out" / "alerts.enriched.jsonl"

    report = run_analysis(
        events_path,
        alerts_path,
        output,
        config(),
        baseline_path=baseline_path,
        enricher=geo_enricher(),
    )

    records = list(iter_jsonl(output))
    assert len(records) == len(report.results)
    assert {r["argus"]["detection_type"] for r in records} == {"rule", "anomaly"}
    assert all("duplicate_count" in r["argus"] for r in records)
    reloaded = load_alerts(output, events_path)
    assert [a.id for a in reloaded] == [r.alert.id for r in report.results]
    assert report.baseline_is_events is False


def test_run_analysis_opens_the_configured_geoip_databases(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    events_path, alerts_path, baseline_path = write_inputs(tmp_path, [])
    output = tmp_path / "alerts.enriched.jsonl"

    report = run_analysis(events_path, alerts_path, output, config(), baseline_path=baseline_path)

    assert str(Path("missing/country.mmdb")) in caplog.text
    assert str(Path("missing/asn.mmdb")) in caplog.text
    assert output.is_file()
    assert all(r.alert.geo_country_iso is None for r in report.results)


def test_run_analysis_without_a_baseline_uses_the_events(tmp_path: Path) -> None:
    events_path, alerts_path, _ = write_inputs(tmp_path, [])

    report = run_analysis(
        events_path, alerts_path, tmp_path / "out.jsonl", config(), enricher=GeoIPEnricher()
    )

    assert report.baseline_is_events is True
    assert report.baseline_events == len(TARGET)


def test_run_analysis_skips_corrupt_lines(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    attack = [e for e in TARGET if e.source_ip == ATTACKER]
    events_path, alerts_path, baseline_path = write_inputs(tmp_path, [rule_alert(attack)])
    with events_path.open("a", encoding="utf-8") as f:
        f.write("{not json\n")
    with alerts_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"event": {"kind": "alert"}}) + "\n")

    report = run_analysis(
        events_path,
        alerts_path,
        tmp_path / "out.jsonl",
        config(),
        baseline_path=baseline_path,
        enricher=GeoIPEnricher(),
    )

    assert report.events == len(TARGET)
    assert report.rule_alerts == 1
    assert "events.jsonl:" in caplog.text
    assert "alerts.jsonl:" in caplog.text


def test_run_analysis_raises_os_error_for_a_missing_input(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        run_analysis(
            tmp_path / "missing.jsonl",
            tmp_path / "alerts.jsonl",
            tmp_path / "out.jsonl",
            config(),
            enricher=GeoIPEnricher(),
        )


def test_run_analysis_is_deterministic(tmp_path: Path) -> None:
    events_path, alerts_path, baseline_path = write_inputs(tmp_path, [])
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"

    for output in (first, second):
        run_analysis(
            events_path,
            alerts_path,
            output,
            config(),
            baseline_path=baseline_path,
            enricher=GeoIPEnricher(),
        )

    assert first.read_bytes() == second.read_bytes()


def test_module_exports_its_public_api() -> None:
    assert set(pipeline.__all__) <= set(dir(pipeline))


# --- Random Forest: verified models from model_dir, AN-RF alerts (ARG-46) ---------
RF_ATTACK_WINDOWS = (5, 12, 20, 33)  # three in the training period, one in the test period
RF_FAST = random_forest.RandomForestSettings(n_estimators=20)


def rf_training_events() -> list[Event]:
    """Labelled lab capture: normal traffic plus brute force and web scans at known windows."""
    events = normal_traffic(0, BASELINE_WINDOWS)
    for w in RF_ATTACK_WINDOWS:
        events += brute_force(w) + web_scan(w)
    return events


def rf_labels() -> pd.DataFrame:
    rows = [
        {
            "source_ip": ip,
            "start_utc": at(w * 5).isoformat(),
            "end_utc": at(w * 5 + 4.99).isoformat(),
        }
        for w in RF_ATTACK_WINDOWS
        for ip in (ATTACKER, SCANNER)
    ]
    return pd.DataFrame(rows)


@pytest.fixture(scope="module")
def trained_models(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """rf_auth + rf_web written by train_and_save, as ``argus train`` (ARG-42) will do."""
    model_dir = tmp_path_factory.mktemp("rf") / "models"
    windows = build_windows(rf_training_events(), "5min")
    for source in SOURCES:
        split = build_training_set(windows[source.name], rf_labels())
        assert random_forest.train_and_save(split, source.name, model_dir, RF_FAST) is not None
    return model_dir


@pytest.fixture
def models(trained_models: Path, tmp_path: Path) -> Path:
    """A private copy of the trained models, so a test may damage it."""
    copy = tmp_path / "models"
    copy.mkdir()
    for path in trained_models.iterdir():
        (copy / path.name).write_bytes(path.read_bytes())
    return copy


def rf_runs(runs: list[ModelRun] | tuple[ModelRun, ...]) -> list[ModelRun]:
    return [run for run in runs if run.rule_id == random_forest.RULE_ID]


def test_valid_models_flag_the_attack_windows_as_an_rf(models: Path) -> None:
    """FR-ANA-21/22, AT-23: synthetic attack windows are flagged and become AN-RF alerts."""
    alerts, runs = classify_random_forest(TARGET, config(), model_dir=models)

    rf_alerts = [a for a in alerts if a.rule_id == random_forest.RULE_ID]
    assert flagged(rf_alerts, random_forest.RULE_ID) == {ATTACKER, SCANNER}
    assert all(a.detection_type is DetectionType.ANOMALY for a in rf_alerts)  # OI-11
    assert all(a.ruleset == "argus-anomaly" for a in rf_alerts)
    assert all(50 <= a.score <= 100 for a in rf_alerts)
    assert all("attack probability = " in a.rule_description for a in rf_alerts)
    assert rf_alerts == alerts

    by_ip = {a.source_ip: a for a in rf_alerts}
    assert {e.dataset for e in by_ip[ATTACKER].events} == {"system.auth"}
    assert by_ip[ATTACKER].event_count == 60
    assert {e.dataset for e in by_ip[SCANNER].events} == {"apache.access"}

    runs_rf = rf_runs(runs)
    assert [(r.source, r.trained) for r in runs_rf] == [("auth", True), ("web", True)]
    for run in runs_rf:
        metadata = random_forest.read_metadata(models / f"rf_{run.source}.json")
        assert run.training_windows == metadata["split"]["train_windows"] > 0
    assert sum(r.alerts for r in runs_rf) == len(rf_alerts)


def test_an_rf_alerts_name_the_model_top_feature_and_its_mitre_technique(models: Path) -> None:
    mitre = config().analytics.mitre
    alerts, _ = classify_random_forest(TARGET, config(), model_dir=models)

    for alert in alerts:
        if alert.rule_id != random_forest.RULE_ID:
            continue
        source = "auth" if alert.events[0].dataset == "system.auth" else "web"
        model = random_forest.load_model(models, source)
        assert model is not None
        top = random_forest.top_feature(model)
        assert f"top feature = {top}," in alert.rule_description
        assert alert.mitre == mitre.get(top)


def test_analyze_merges_dedups_and_enriches_an_rf_alerts(models: Path) -> None:
    """FR-ANA-22: AN-RF alerts pass through dedup and GeoIP like the other anomalies."""
    attack = [e for e in TARGET if e.source_ip == ATTACKER]

    report = analyze(
        TARGET,
        [rule_alert(attack)],
        config(),
        geo_enricher(),
        baseline_events=BASELINE,
        model_dir=models,
    )

    rf_results = [r for r in report.results if r.alert.rule_id == random_forest.RULE_ID]
    assert {r.alert.source_ip for r in rf_results} == {ATTACKER, SCANNER}
    countries = {r.alert.source_ip: r.alert.geo_country_iso for r in rf_results}
    assert countries == {ATTACKER: "US", SCANNER: "US"}
    assert all(r.duplicate_count == 0 for r in rf_results)
    assert report.alerts_by_rule()[random_forest.RULE_ID] == len(rf_results)
    assert report.anomaly_alerts == sum(run.alerts for run in report.model_runs)
    order = [(run.rule_id, run.source) for run in report.model_runs]
    assert order == [
        (rule_id, source)
        for rule_id in (zscore.RULE_ID, iforest.RULE_ID, random_forest.RULE_ID)
        for source in ("auth", "web")
    ]


def test_an_rf_alerts_are_merged_by_dedup_inside_the_window(models: Path) -> None:
    """Two flagged windows of one IP within dedup_minutes become one alert (FR-DED-04)."""
    target = TARGET + brute_force(ATTACK_WINDOW + 1)

    report = analyze(
        target, [], config(), GeoIPEnricher(), baseline_events=BASELINE, model_dir=models
    )

    rf_results = [
        r
        for r in report.results
        if r.alert.rule_id == random_forest.RULE_ID and r.alert.source_ip == ATTACKER
    ]
    assert len(rf_results) == 1
    assert rf_results[0].duplicate_count == 1
    assert rf_results[0].alert.event_count == 120


def test_no_model_skips_the_classifier_with_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    """FR-ANA-19: no valid model -> a warning per source, no AN-RF alert, the rest runs."""
    caplog.set_level(logging.WARNING)

    report = analyze(TARGET, [], config(), GeoIPEnricher(), baseline_events=BASELINE)

    assert "Random Forest (auth) skipped: no model found in models" in caplog.text
    assert "Random Forest (web) skipped: no model found in models" in caplog.text
    assert [
        (r.source, r.trained, r.training_windows, r.alerts) for r in rf_runs(report.model_runs)
    ] == [("auth", False, 0, 0), ("web", False, 0, 0)]
    assert all(r.alert.rule_id != random_forest.RULE_ID for r in report.results)
    assert report.alerts_by_rule()[zscore.RULE_ID] > 0  # the other detectors still ran


def test_a_modified_model_file_is_rejected_and_the_output_is_still_written(
    models: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """NFR-SEC-12 / T-14: a tampered model is never unpickled and yields no AN-RF alert."""
    caplog.set_level(logging.WARNING)
    with (models / "rf_auth.joblib").open("ab") as f:
        f.write(b"\x00")
    events_path, alerts_path, baseline_path = write_inputs(tmp_path, [])
    output = tmp_path / "out" / "alerts.enriched.jsonl"

    report = run_analysis(
        events_path,
        alerts_path,
        output,
        config(),
        baseline_path=baseline_path,
        enricher=GeoIPEnricher(),
        model_dir=models,
    )

    assert "Random Forest (auth) skipped: SHA-256 mismatch" in caplog.text
    runs = {r.source: r.trained for r in rf_runs(report.model_runs)}
    assert runs == {"auth": False, "web": True}
    rf_ips = {r.alert.source_ip for r in report.results if r.alert.rule_id == "AN-RF"}
    assert rf_ips == {SCANNER}  # only the intact web model classified
    records = list(iter_jsonl(output))
    assert len(records) == len(report.results)


def test_a_changed_feature_list_is_rejected(
    models: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    auth_source = replace(SOURCES[0], features=(*SOURCES[0].features, "new_feature"))
    monkeypatch.setattr(pipeline, "SOURCES", (auth_source, SOURCES[1]))

    alerts, runs = classify_random_forest(TARGET, config(), model_dir=models)

    assert "Random Forest (auth) skipped: feature list changed" in caplog.text
    assert [(r.source, r.trained) for r in runs] == [("auth", False), ("web", True)]
    assert {a.source_ip for a in alerts} == {SCANNER}


def test_rf_threshold_is_passed_to_the_classifier(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[float] = []
    real_detect = random_forest.detect

    def spy(windows: pd.DataFrame, model: Any, threshold: float = 0.5) -> pd.DataFrame:
        seen.append(threshold)
        return real_detect(windows, model, threshold)

    monkeypatch.setattr(random_forest, "detect", spy)
    run_analysis(
        *write_inputs(Path.cwd(), [])[:2],
        Path("out.jsonl"),
        config(),
        enricher=GeoIPEnricher(),
        model_dir=models,
        rf_threshold=0.9,
    )

    assert seen == [0.9, 0.9]


def test_default_threshold_and_model_dir_are_the_agreed_values(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without arguments analyze reads ./models with p >= 0.5 (spec 4.4 defaults)."""
    monkeypatch.chdir(models.parent)

    report = analyze(TARGET, [], config(), GeoIPEnricher(), baseline_events=BASELINE)

    assert all(r.trained for r in rf_runs(report.model_runs))
    assert report.alerts_by_rule()[random_forest.RULE_ID] >= 2


def test_a_higher_threshold_never_flags_more_windows(models: Path) -> None:
    def count(threshold: float) -> int:
        _, runs = classify_random_forest(TARGET, config(), model_dir=models, threshold=threshold)
        return sum(r.alerts for r in rf_runs(runs))

    assert count(0.5) >= count(0.9) >= count(1.0)


@pytest.mark.parametrize("threshold", [0, 1.5, float("nan")])
def test_a_bad_threshold_fails_before_any_work(
    threshold: float, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    monkeypatch.setattr(pipeline, "build_windows", MagicMock(side_effect=AssertionError))

    with pytest.raises(ValueError, match="threshold"):
        analyze(TARGET, [], config(), GeoIPEnricher(), rf_threshold=threshold)
    with pytest.raises(ValueError, match="threshold"):
        classify_random_forest(TARGET, config(), threshold=threshold)
    assert caplog.text == ""  # not even the "no baseline" warning


def test_a_model_trained_on_another_window_length_warns(
    models: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    ten_minutes = config(window_minutes=10)

    _, runs = classify_random_forest(TARGET, ten_minutes, model_dir=models)

    assert "Random Forest (auth) was trained on 300-second windows" in caplog.text
    assert "analyze uses 600-second windows" in caplog.text
    assert all(r.trained for r in runs)  # a warning, not a rejection


def test_the_same_window_length_does_not_warn(
    models: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)

    classify_random_forest(TARGET, config(), model_dir=models)

    assert "trained on" not in caplog.text


def test_training_windows_fall_back_to_zero_without_metadata_count(models: Path) -> None:
    model = random_forest.load_model(models, "auth")
    assert model is not None

    assert pipeline._training_windows(model) == model.split["train_windows"]
    assert pipeline._training_windows(replace(model, split={})) == 0
    assert pipeline._training_windows(replace(model, split={"train_windows": "12"})) == 0


def test_classify_random_forest_without_windows_gives_no_alert(models: Path) -> None:
    alerts, runs = classify_random_forest([], config(), model_dir=models)

    assert alerts == []
    assert [(r.trained, r.scored_windows, r.alerts) for r in runs] == [(True, 0, 0)] * 2


def test_an_rf_runs_are_reproducible(models: Path) -> None:
    first, _ = classify_random_forest(TARGET, config(), model_dir=models)
    second, _ = classify_random_forest(TARGET, config(), model_dir=models)

    assert [a.to_ecs() for a in first] == [a.to_ecs() for a in second]


# --- [analytics.random_forest]: model_dir and threshold come from the config (ARG-42) --
def spy_on_detect(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the threshold every random_forest.detect() call receives."""
    seen: list[float] = []
    real_detect = random_forest.detect

    def spy(windows: pd.DataFrame, model: Any, threshold: float = 0.5) -> pd.DataFrame:
        seen.append(threshold)
        return real_detect(windows, model, threshold)

    monkeypatch.setattr(random_forest, "detect", spy)
    return seen


def test_classify_reads_model_dir_and_threshold_from_the_configuration(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = spy_on_detect(monkeypatch)
    configured = config(random_forest=RandomForestConfig(model_dir=str(models), threshold=0.8))

    alerts, runs = classify_random_forest(TARGET, configured)

    assert [(r.source, r.trained) for r in rf_runs(runs)] == [("auth", True), ("web", True)]
    assert flagged(alerts, random_forest.RULE_ID) == {ATTACKER, SCANNER}
    assert seen == [0.8, 0.8]


def test_explicit_model_dir_and_threshold_override_the_configuration(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = spy_on_detect(monkeypatch)
    configured = config(random_forest=RandomForestConfig(model_dir="nothing-here", threshold=0.8))

    _, runs = classify_random_forest(TARGET, configured, model_dir=models, threshold=0.6)

    assert all(r.trained for r in runs)
    assert seen == [0.6, 0.6]


def test_a_configured_model_dir_without_models_skips_the_classifier(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    configured = config(random_forest=RandomForestConfig(model_dir="elsewhere"))

    alerts, runs = classify_random_forest(TARGET, configured)

    assert alerts == []
    assert [r.trained for r in runs] == [False, False]
    assert "no model found in elsewhere" in caplog.text


def test_analyze_uses_the_configured_model_dir_and_threshold(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = spy_on_detect(monkeypatch)
    configured = config(random_forest=RandomForestConfig(model_dir=str(models), threshold=0.7))

    report = analyze(TARGET, [], configured, GeoIPEnricher(), baseline_events=BASELINE)

    assert all(r.trained for r in rf_runs(report.model_runs))
    assert report.alerts_by_rule()[random_forest.RULE_ID] >= 2
    assert seen == [0.7, 0.7]


def test_analyze_arguments_override_the_configured_values(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = spy_on_detect(monkeypatch)
    configured = config(random_forest=RandomForestConfig(model_dir="nothing-here", threshold=0.7))

    report = analyze(
        TARGET,
        [],
        configured,
        GeoIPEnricher(),
        baseline_events=BASELINE,
        model_dir=models,
        rf_threshold=0.95,
    )

    assert all(r.trained for r in rf_runs(report.model_runs))
    assert seen == [0.95, 0.95]


def test_run_analysis_uses_the_configured_model_dir_and_threshold(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = spy_on_detect(monkeypatch)
    configured = config(random_forest=RandomForestConfig(model_dir=str(models), threshold=0.65))

    report = run_analysis(
        *write_inputs(Path.cwd(), [])[:2],
        Path("out.jsonl"),
        configured,
        enricher=GeoIPEnricher(),
    )

    assert all(r.trained for r in rf_runs(report.model_runs))
    assert seen == [0.65, 0.65]


def test_a_bad_configured_threshold_fails_before_any_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pipeline, "build_windows", MagicMock(side_effect=AssertionError))
    configured = config(random_forest=RandomForestConfig(threshold=0.0))

    with pytest.raises(ValueError, match="threshold"):
        analyze(TARGET, [], configured, GeoIPEnricher())
    with pytest.raises(ValueError, match="threshold"):
        classify_random_forest(TARGET, configured)
