"""Unit tests for argus.analytics.alert_builder."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd
import pytest

from argus.analytics import alert_builder, iforest, random_forest, zscore
from argus.analytics.alert_builder import (
    AnomalyModel,
    alert_id,
    build_anomaly_alerts,
    infer_dataset,
    register_model,
)
from argus.analytics.features import AUTH_FEATURES, WEB_FEATURES
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Severity

T0 = pd.Timestamp("2026-11-01T08:00Z")
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
SCANNING = MitreTechnique("TA0043", "Reconnaissance", "T1595", "Active Scanning")


# --- helpers -----------------------------------------------------------------------
def event(
    minutes: float,
    ip: str | None = ATTACKER,
    dataset: str = "system.auth",
    host: str | None = "srv-01",
    user: str | None = None,
) -> Event:
    """One event `minutes` after T0."""
    return Event(
        timestamp=(T0 + pd.Timedelta(minutes=minutes)).to_pydatetime(),
        dataset=dataset,
        action="ssh_login",
        original=f"raw line at +{minutes}",
        source_ip=ip,
        host_hostname=host,
        user_name=user,
    )


def zscore_hits(rows: list[dict[str, Any]] | None = None) -> pd.DataFrame:
    """A zscore.detect()-shaped table with one flagged auth window by default."""
    base: dict[str, Any] = {
        "source_ip": ATTACKER,
        "window_start": T0,
        "z_max": 8.0,
        "top_feature": "failed_count",
        "risk_score": 90,
        "failed_count": 150,
        "success_count": 0,
        "distinct_users": 8,
        "failure_ratio": 1.0,
    }
    return pd.DataFrame([{**base, **row} for row in (rows if rows is not None else [{}])])


def iforest_hits(rows: list[dict[str, Any]] | None = None) -> pd.DataFrame:
    """An iforest.detect()-shaped table."""
    base: dict[str, Any] = {
        "source_ip": ATTACKER,
        "window_start": T0,
        "anomaly_score": 0.71,
        "top_feature": "failed_count",
        "risk_score": 77,
        "failed_count": 150,
        "success_count": 0,
        "distinct_users": 8,
        "failure_ratio": 1.0,
    }
    return pd.DataFrame([{**base, **row} for row in (rows if rows is not None else [{}])])


def one(
    hits: pd.DataFrame, events: list[Event], rule_id: str = "AN-ZSCORE", **kwargs: Any
) -> Alert:
    alerts = build_anomaly_alerts(hits, events, rule_id, **kwargs)
    assert len(alerts) == 1
    return alerts[0]


# --- core contract: ticket ARG-36 acceptance criteria (AT-09) ------------------------
def test_zscore_row_becomes_anomaly_alert() -> None:
    alert = one(zscore_hits(), [event(1), event(2)])
    assert alert.rule_id == "AN-ZSCORE"
    assert alert.detection_type is DetectionType.ANOMALY
    assert alert.score == 90
    assert alert.source_ip == ATTACKER
    assert alert.mitre is None  # optional for anomalies
    assert alert.ruleset == "argus-anomaly"
    assert alert.rule_name == "Z-score anomaly"


def test_iforest_row_becomes_anomaly_alert() -> None:
    alert = one(iforest_hits(), [event(1)], "AN-IFOREST")
    assert alert.rule_id == "AN-IFOREST"
    assert alert.detection_type is DetectionType.ANOMALY
    assert alert.score == 77
    assert alert.rule_name == "Isolation Forest anomaly"


def test_alert_references_the_events_of_that_ip_and_window() -> None:
    inside = [event(0), event(2.5), event(4.99)]
    outside = [
        event(-0.01),  # just before the window
        event(5),  # window end is exclusive
        event(2, ip="198.51.100.7"),  # other IP, same time
        event(2, ip=None),  # no IP at all
    ]
    alert = one(zscore_hits(), outside + inside)
    assert [e.id for e in alert.events] == [e.id for e in inside]  # oldest first


def test_each_flagged_window_yields_one_alert_in_row_order() -> None:
    hits = zscore_hits(
        [
            {"window_start": T0 + pd.Timedelta(minutes=10), "z_max": 9.0},
            {"window_start": T0},
            {"source_ip": "198.51.100.7"},
        ]
    )
    events = [event(11), event(1), event(1, ip="198.51.100.7")]
    alerts = build_anomaly_alerts(hits, events, "AN-ZSCORE")
    assert [(a.source_ip, a.start.minute) for a in alerts] == [
        (ATTACKER, 11),
        (ATTACKER, 1),
        ("198.51.100.7", 1),
    ]


def test_alert_names_model_top_feature_score_and_evidence() -> None:
    text = one(zscore_hits(), [event(1)]).rule_description
    assert "Z-score anomaly" in text
    assert ATTACKER in text
    assert "z_max = 8" in text
    assert "top feature = failed_count" in text
    assert "risk score = 90" in text
    for feature in AUTH_FEATURES:
        assert f"{feature}=" in text
    assert "failed_count=150" in text and "failure_ratio=1" in text
    assert "system.auth" in text


def test_iforest_description_uses_anomaly_score() -> None:
    text = one(iforest_hits(), [event(1)], "AN-IFOREST").rule_description
    assert "anomaly_score = 0.71" in text
    assert "Isolation Forest anomaly" in text


def test_description_formats_numbers_compactly() -> None:
    hits = zscore_hits([{"failure_ratio": 0.30000000000000004, "z_max": 4.123456789}])
    text = one(hits, [event(1)]).rule_description
    assert "failure_ratio=0.3." in text
    assert "z_max = 4.123" in text


def test_missing_and_non_numeric_feature_values_do_not_crash() -> None:
    hits = zscore_hits([{"distinct_users": None, "success_count": "n/a"}])
    text = one(hits, [event(1)]).rule_description
    assert "distinct_users" not in text
    assert "success_count=n/a" in text


def test_description_without_feature_columns() -> None:
    hits = zscore_hits().loc[:, ["source_ip", "window_start", "z_max", "top_feature", "risk_score"]]
    text = one(hits, [event(1)]).rule_description
    assert text.endswith("risk score = 90.")
    assert "Features" not in text


# --- severity (derived by the schema from the score) ---------------------------------
@pytest.mark.parametrize(
    ("risk", "severity"),
    [
        (0, Severity.LOW),
        (39, Severity.LOW),
        (40, Severity.MEDIUM),
        (50, Severity.MEDIUM),
        (69, Severity.MEDIUM),
        (70, Severity.HIGH),
        (89, Severity.HIGH),
        (90, Severity.CRITICAL),
        (100, Severity.CRITICAL),
    ],
)
def test_severity_follows_the_risk_score(risk: int, severity: Severity) -> None:
    alert = one(zscore_hits([{"risk_score": risk}]), [event(1)])
    assert alert.score == risk
    assert alert.severity is severity
    assert alert.to_ecs()["argus"]["severity"] == severity.value


def test_detector_threshold_score_is_medium() -> None:
    # z = 3 -> risk 50 (zscore.z_to_risk_score): the weakest possible alert is medium
    risk = zscore.z_to_risk_score(3.0)
    assert one(zscore_hits([{"risk_score": risk}]), [event(1)]).severity is Severity.MEDIUM


@pytest.mark.parametrize(
    ("risk", "expected"),
    [
        (120, 100),
        (100.0, 100),
        (49.6, 50),
        (49.4, 49),
        (-5, 0),
        (77.0, 77),
    ],
)
def test_score_is_an_integer_between_0_and_100(risk: float, expected: int) -> None:
    alert = one(zscore_hits([{"risk_score": risk}]), [event(1)])
    assert alert.score == expected
    assert isinstance(alert.score, int)


# --- deterministic ids ---------------------------------------------------------------
def test_same_window_gives_the_same_id_on_every_run() -> None:
    events = [event(1)]
    first = one(zscore_hits(), events)
    second = one(zscore_hits(), events)
    assert first.id == second.id
    assert first.dedup_key == second.dedup_key


def test_id_is_a_uuid_string_like_event_ids() -> None:
    alert_id_text = one(zscore_hits(), [event(1)]).id
    assert str(uuid.UUID(alert_id_text)) == alert_id_text


def test_id_is_the_same_for_equivalent_window_start_spellings() -> None:
    aware = one(zscore_hits(), [event(1)])
    naive = one(zscore_hits([{"window_start": T0.tz_localize(None)}]), [event(1)])
    shifted = one(zscore_hits([{"window_start": T0.tz_convert("Africa/Tunis")}]), [event(1)])
    assert aware.id == naive.id == shifted.id


def test_id_changes_with_model_ip_window_and_dataset() -> None:
    start = T0.to_pydatetime()
    base = alert_id("AN-ZSCORE", ATTACKER, start, "system.auth")
    assert alert_id("AN-IFOREST", ATTACKER, start, "system.auth") != base
    assert alert_id("AN-ZSCORE", "198.51.100.7", start, "system.auth") != base
    assert alert_id("AN-ZSCORE", ATTACKER, start + timedelta(minutes=5), "system.auth") != base
    assert alert_id("AN-ZSCORE", ATTACKER, start, "apache.access") != base
    assert alert_id("AN-ZSCORE", ATTACKER, start, None) != base


def test_ids_do_not_depend_on_event_ids() -> None:
    # Event ids are random uuid4 values, alert ids must not be.
    assert one(zscore_hits(), [event(1)]).id == one(zscore_hits(), [event(2)]).id


def test_alert_timestamp_is_the_last_event_not_the_clock() -> None:
    alert = one(zscore_hits(), [event(3), event(1), event(2)])
    assert alert.timestamp == (T0 + pd.Timedelta(minutes=3)).to_pydatetime()
    assert alert.timestamp == alert.end


def test_duplicate_row_for_the_same_window_gives_one_alert() -> None:
    hits = zscore_hits([{}, {"z_max": 8.5}])
    assert len(build_anomaly_alerts(hits, [event(1)], "AN-ZSCORE")) == 1


# --- datasets: auth windows get auth events, web windows get web events ---------------
def test_auth_features_attach_only_auth_events() -> None:
    events = [event(1), event(2, dataset="apache.access")]
    alert = one(zscore_hits(), events)
    assert {e.dataset for e in alert.events} == {"system.auth"}


def test_web_features_attach_only_web_events() -> None:
    hits = pd.DataFrame(
        [
            {
                "source_ip": ATTACKER,
                "window_start": T0,
                "z_max": 6.0,
                "top_feature": "count_404",
                "risk_score": 95,
                **{f: 1 for f in WEB_FEATURES},
            }
        ]
    )
    events = [event(1), event(2, dataset="apache.access"), event(3, dataset="apache.access")]
    alert = one(hits, events)
    assert [e.dataset for e in alert.events] == ["apache.access", "apache.access"]
    assert "apache.access" in alert.rule_description


def test_same_ip_and_window_in_two_datasets_gives_two_different_alerts() -> None:
    web = pd.DataFrame(
        [
            {
                "source_ip": ATTACKER,
                "window_start": T0,
                "z_max": 6.0,
                "top_feature": "count_404",
                "risk_score": 95,
                "count_404": 40,
            }
        ]
    )
    events = [event(1), event(2, dataset="apache.access")]
    auth_alert = one(zscore_hits(), events)
    web_alert = one(web, events)
    assert auth_alert.id != web_alert.id


def test_explicit_dataset_overrides_the_guess() -> None:
    events = [event(1), event(2, dataset="apache.access")]
    alert = one(zscore_hits(), events, dataset="apache.access")
    assert [e.dataset for e in alert.events] == ["apache.access"]


def test_unknown_feature_columns_attach_events_of_any_dataset() -> None:
    hits = zscore_hits().loc[:, ["source_ip", "window_start", "z_max", "top_feature", "risk_score"]]
    alert = one(hits, [event(1), event(2, dataset="apache.access")])
    assert alert.event_count == 2


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        (AUTH_FEATURES, "system.auth"),
        (WEB_FEATURES, "apache.access"),
        (["failed_count", "request_count"], None),  # mixed -> no guess
        (["something_else"], None),
        ([], None),
    ],
)
def test_infer_dataset(columns: list[str], expected: str | None) -> None:
    assert infer_dataset(columns) == expected


# --- entities ---------------------------------------------------------------------------
def test_host_is_set_only_when_all_events_agree() -> None:
    assert one(zscore_hits(), [event(1), event(2)]).host_hostname == "srv-01"
    mixed = one(zscore_hits(), [event(1, host="srv-01"), event(2, host="srv-02")])
    assert mixed.host_hostname is None
    assert one(zscore_hits(), [event(1, host=None)]).host_hostname is None


def test_user_is_never_set_so_one_ip_keeps_one_dedup_key() -> None:
    first = one(zscore_hits(), [event(1, user="root")])
    later = one(
        zscore_hits([{"window_start": T0 + pd.Timedelta(minutes=5)}]), [event(6, user="admin")]
    )
    assert first.user_name is None and later.user_name is None
    assert first.dedup_key == later.dedup_key


def test_ipv6_source_is_normalised_and_matched() -> None:
    hits = zscore_hits([{"source_ip": "2001:DB8:0:0:0:0:0:1"}])
    alert = one(hits, [event(1, ip="2001:db8::1")])
    assert alert.source_ip == "2001:db8::1"


# --- MITRE (optional) --------------------------------------------------------------------
def test_fixed_mitre_mapping() -> None:
    assert one(zscore_hits(), [event(1)], mitre=BRUTE_FORCE).mitre == BRUTE_FORCE


def test_mitre_mapping_by_top_feature() -> None:
    mapping = {"failed_count": BRUTE_FORCE, "count_404": SCANNING}
    assert one(zscore_hits(), [event(1)], mitre=mapping).mitre == BRUTE_FORCE
    other = zscore_hits([{"top_feature": "distinct_users"}])
    assert one(other, [event(1)], mitre=mapping).mitre is None  # not listed


def test_mitre_appears_in_the_ecs_document() -> None:
    doc = one(zscore_hits(), [event(1)], mitre=BRUTE_FORCE).to_ecs()
    assert doc["threat"]["technique"]["id"] == ["T1110"]


# --- window handling ----------------------------------------------------------------------
def test_custom_window_length() -> None:
    events = [event(1), event(7)]
    assert one(zscore_hits(), events, window="10min").event_count == 2
    assert one(zscore_hits(), events, window=pd.Timedelta(minutes=10)).event_count == 2
    assert one(zscore_hits(), events).event_count == 1  # default 5 minutes


@pytest.mark.parametrize("window", ["0min", pd.Timedelta(minutes=-5)])
def test_window_must_be_positive(window: str | pd.Timedelta) -> None:
    with pytest.raises(ValueError, match="window must be positive"):
        build_anomaly_alerts(zscore_hits(), [event(1)], "AN-ZSCORE", window=window)


def test_event_timezone_does_not_matter() -> None:
    # 09:02 in UTC+1 is 08:02 UTC, so it belongs to the 08:00 window
    local = datetime(2026, 11, 1, 9, 2, tzinfo=timezone(timedelta(hours=1)))
    odd = Event(
        timestamp=local, dataset="system.auth", action="ssh_login", original="x", source_ip=ATTACKER
    )
    assert one(zscore_hits(), [odd]).event_count == 1


# --- empty and bad input: never crash (agreed rule) -----------------------------------------
def test_empty_hits_give_no_alerts() -> None:
    assert build_anomaly_alerts(zscore_hits([]), [event(1)], "AN-ZSCORE") == []


def test_empty_detect_output_gives_no_alerts() -> None:
    # exactly what detect() returns without a baseline / model
    assert build_anomaly_alerts(zscore.detect(zscore_hits(), None), [event(1)], "AN-ZSCORE") == []
    assert (
        build_anomaly_alerts(iforest.detect(iforest_hits(), None), [event(1)], "AN-IFOREST") == []
    )


def test_no_events_gives_no_alerts_and_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert build_anomaly_alerts(zscore_hits(), [], "AN-ZSCORE") == []
    assert "no event found in the window" in caplog.text
    assert ATTACKER in caplog.text


def test_window_without_events_is_skipped_but_the_others_are_kept(
    caplog: pytest.LogCaptureFixture,
) -> None:
    hits = zscore_hits([{}, {"window_start": T0 + pd.Timedelta(minutes=30)}])
    with caplog.at_level(logging.WARNING):
        alerts = build_anomaly_alerts(hits, [event(1)], "AN-ZSCORE")
    assert len(alerts) == 1
    assert caplog.text.count("no event found") == 1


@pytest.mark.parametrize(
    "bad_row",
    [
        {"source_ip": "not-an-ip"},
        {"source_ip": None},
        {"window_start": "yesterday-ish"},
        {"window_start": None},
        {"risk_score": float("nan")},
        {"risk_score": "high"},
        {"risk_score": float("inf")},
    ],
)
def test_bad_rows_are_skipped_with_a_warning(
    bad_row: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    hits = zscore_hits([bad_row, {"source_ip": "198.51.100.7"}])
    with caplog.at_level(logging.WARNING):
        alerts = build_anomaly_alerts(hits, [event(1), event(1, ip="198.51.100.7")], "AN-ZSCORE")
    assert [a.source_ip for a in alerts] == ["198.51.100.7"]
    assert "AN-ZSCORE: skipping" in caplog.text


def test_events_without_ip_are_ignored() -> None:
    assert build_anomaly_alerts(zscore_hits(), [event(1, ip=None)], "AN-ZSCORE") == []


def test_events_may_be_a_generator() -> None:
    alerts = build_anomaly_alerts(zscore_hits(), (e for e in [event(1)]), "AN-ZSCORE")
    assert len(alerts) == 1


def test_unknown_rule_id_is_an_error() -> None:
    with pytest.raises(ValueError, match="unknown anomaly model 'AN-NOPE'"):
        build_anomaly_alerts(zscore_hits(), [event(1)], "AN-NOPE")


def test_unknown_rule_id_is_an_error_even_for_empty_input() -> None:
    with pytest.raises(ValueError, match="unknown anomaly model"):
        build_anomaly_alerts(zscore_hits([]), [], "AN-NOPE")


def test_missing_columns_are_an_error() -> None:
    with pytest.raises(ValueError, match=r"missing columns \['z_max'\]"):
        build_anomaly_alerts(zscore_hits().drop(columns="z_max"), [event(1)], "AN-ZSCORE")
    # an iforest table is not a zscore table
    with pytest.raises(ValueError, match="missing columns"):
        build_anomaly_alerts(iforest_hits(), [event(1)], "AN-ZSCORE")


# --- output goes through the shared schema ------------------------------------------------
def test_alert_serialises_to_the_ecs_alert_document() -> None:
    doc = one(zscore_hits(), [event(1), event(2)]).to_ecs()
    assert doc["event"]["kind"] == "alert"
    assert doc["rule"]["id"] == "AN-ZSCORE"
    assert doc["rule"]["ruleset"] == "argus-anomaly"
    assert doc["argus"]["detection_type"] == "anomaly"
    assert doc["argus"]["event_count"] == 2
    assert doc["source"]["ip"] == ATTACKER
    assert "threat" not in doc  # unmapped anomaly: no MITRE block
    assert "@timestamp" in doc


# --- extensibility: the registry (AN-RF is built in since ARG-46) -----------------------------
@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> dict[str, AnomalyModel]:
    """A throw-away copy of the model registry, so tests never leak into each other."""
    copy = dict(alert_builder._MODELS)
    monkeypatch.setattr(alert_builder, "_MODELS", copy)
    return copy


def test_builtin_models_are_registered() -> None:
    assert {"AN-ZSCORE", "AN-IFOREST", "AN-RF"} <= set(alert_builder._MODELS)
    rf_model = alert_builder._MODELS["AN-RF"]
    assert rf_model.rule_id == random_forest.RULE_ID == "AN-RF"
    assert rf_model.rule_name == "Random Forest classification"
    assert rf_model.score_column == "attack_probability"
    assert rf_model.score_label == "attack probability"


def test_random_forest_rows_become_anomaly_alerts() -> None:
    """AN-RF keeps detection_type = anomaly (OI-11) and states its probability (NFR-EXP-03)."""
    hits = zscore_hits([{"attack_probability": 0.75, "risk_score": 75}]).drop(columns="z_max")
    alert = one(hits, [event(1)], "AN-RF")
    assert alert.rule_id == "AN-RF"
    assert alert.rule_name == "Random Forest classification"
    assert alert.detection_type is DetectionType.ANOMALY  # open item 11
    assert alert.ruleset == alert_builder.RULESET
    assert alert.score == 75
    assert "attack probability = 0.75" in alert.rule_description
    assert "attack_probability=" not in alert.rule_description  # the score is not a feature


def test_a_new_model_can_be_registered_and_used(registry: dict[str, AnomalyModel]) -> None:
    register_model(AnomalyModel("AN-TEST", "Test classifier", "p_test", "test probability"))
    hits = zscore_hits([{"p_test": 0.75, "risk_score": 75}]).drop(columns="z_max")
    alert = one(hits, [event(1)], "AN-TEST")
    assert alert.rule_id == "AN-TEST"
    assert alert.detection_type is DetectionType.ANOMALY
    assert alert.score == 75
    assert "test probability = 0.75" in alert.rule_description
    assert "p_test=" not in alert.rule_description  # the score column is not a feature
    assert "AN-TEST" in registry


def test_registering_a_model_twice_is_an_error(registry: dict[str, AnomalyModel]) -> None:
    with pytest.raises(ValueError, match="already registered"):
        register_model(AnomalyModel("AN-ZSCORE", "dup", "z_max", "z_max"))


@pytest.mark.parametrize("field", ["rule_id", "rule_name", "score_column", "score_label"])
def test_model_fields_must_not_be_blank(field: str) -> None:
    values = {"rule_id": "AN-X", "rule_name": "X", "score_column": "s", "score_label": "s"}
    values[field] = "  "
    with pytest.raises(ValueError, match=field):
        AnomalyModel(**values)


# --- end to end with the real detectors ------------------------------------------------------
def _normal_windows(n: int = 60) -> pd.DataFrame:
    rows = [
        {
            "source_ip": "10.0.0.1",
            "window_start": T0 - pd.Timedelta(minutes=5 * (n - i)),
            "failed_count": 1 if i % 10 == 0 else 0,
            "success_count": 1 + i % 2,
            "distinct_users": 1,
            "failure_ratio": 0.0,
        }
        for i in range(n)
    ]
    return pd.DataFrame(rows)


def test_end_to_end_zscore() -> None:
    baseline = zscore.fit_baseline(_normal_windows(), AUTH_FEATURES)
    attack = zscore_hits().loc[:, ["source_ip", "window_start", *AUTH_FEATURES]]
    hits = zscore.detect(attack, baseline)
    alerts = build_anomaly_alerts(hits, [event(0.5), event(1), event(4)], "AN-ZSCORE")
    assert len(alerts) == 1
    assert alerts[0].rule_id == "AN-ZSCORE"
    assert alerts[0].score == hits.loc[0, "risk_score"]
    assert alerts[0].event_count == 3
    top_feature = str(hits.loc[0, "top_feature"])
    assert f"top feature = {top_feature}" in alerts[0].rule_description


def test_end_to_end_iforest() -> None:
    model = iforest.fit_model(_normal_windows(200), AUTH_FEATURES)
    attack = zscore_hits().loc[:, ["source_ip", "window_start", *AUTH_FEATURES]]
    hits = iforest.detect(attack, model)
    assert len(hits) == 1
    alerts = build_anomaly_alerts(hits, [event(1)], "AN-IFOREST")
    assert [a.rule_id for a in alerts] == ["AN-IFOREST"]
    assert alerts[0].score == hits.loc[0, "risk_score"]
    assert alerts[0].to_json().startswith("{")
