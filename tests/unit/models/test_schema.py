from datetime import UTC, datetime, timedelta

import pytest

from argus.models.schema import (
    Alert,
    DetectionType,
    Event,
    MitreTechnique,
    Outcome,
    SchemaError,
    Severity,
)

T0 = datetime(2026, 11, 10, 19, 0, tzinfo=UTC)
BRUTE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


def make_event(**kw):
    base = dict(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original="Failed password for root from 10.0.2.5 port 51234 ssh2",
        category=["authentication"],
        type=["start"],
        outcome="failure",
        source_ip="10.0.2.5",
        source_port=51234,
        user_name="root",
    )
    base.update(kw)
    return Event(**base)


def make_alert(**kw):
    base = dict(
        rule_id="SL-001",
        rule_name="SSH brute force",
        rule_description=">=10 failed logins in 60s",
        ruleset="argus-auth",
        mitre=BRUTE,
        score=73,
        events=[make_event(), make_event(timestamp=T0 + timedelta(seconds=30))],
        source_ip="10.0.2.5",
        user_name="root",
    )
    base.update(kw)
    return Alert(**base)


def test_event_coerces_and_normalizes():
    e = make_event(
        source_ip=" 2001:DB8::1 ", http_method="get", category=["authentication", "authentication"]
    )
    assert e.outcome is Outcome.FAILURE
    assert e.source_ip == "2001:db8::1"
    assert e.http_method == "GET"
    assert e.category == ["authentication"]
    ecs = e.to_ecs()
    assert ecs["event"]["outcome"] == "failure"
    assert ecs["source"]["port"] == 51234


@pytest.mark.parametrize(
    "kw, field_name",
    [
        ({"timestamp": datetime(2026, 1, 1)}, "timestamp"),
        ({"timestamp": "2026-01-01"}, "timestamp"),
        ({"dataset": "  "}, "dataset"),
        ({"action": None}, "action"),
        ({"source_ip": "999.1.1.1"}, "source_ip"),
        ({"source_port": 70000}, "source_port"),
        ({"source_port": True}, "source_port"),
        ({"http_status_code": 42}, "http_status_code"),
        ({"process_pid": -1}, "process_pid"),
        ({"category": ["login"]}, "category"),
        ({"type": "start"}, "type"),
        ({"outcome": "maybe"}, "outcome"),
        ({"user_name": 5}, "user_name"),
    ],
)
def test_event_rejects_bad_data(kw, field_name):
    with pytest.raises(SchemaError) as exc:
        make_event(**kw)
    assert exc.value.field_name == field_name


def test_schema_error_is_value_error():
    with pytest.raises(ValueError):
        make_event(source_ip="nope")


@pytest.mark.parametrize(
    "score, sev",
    [
        (0, Severity.LOW),
        (39, Severity.LOW),
        (40, Severity.MEDIUM),
        (70, Severity.HIGH),
        (90, Severity.CRITICAL),
        (100, Severity.CRITICAL),
    ],
)
def test_severity_bands(score, sev):
    assert Severity.from_score(score) is sev


@pytest.mark.parametrize("bad", [-1, 101, 50.0, "50", True])
def test_severity_rejects(bad):
    with pytest.raises(SchemaError):
        Severity.from_score(bad)


def test_mitre_validation():
    assert MitreTechnique("TA0006", "Credential Access", "T1110.001", "Password Guessing")
    with pytest.raises(SchemaError):
        MitreTechnique("6", "Credential Access", "T1110", "Brute Force")
    with pytest.raises(SchemaError):
        MitreTechnique("TA0006", "Credential Access", "1110", "Brute Force")


def test_alert_to_ecs():
    a = make_alert(geo_country_iso="tn")
    d = a.to_ecs()
    assert d["event"]["kind"] == "alert"
    assert d["event"]["start"] == "2026-11-10T19:00:00Z"
    assert d["event"]["end"] == "2026-11-10T19:00:30Z"
    assert d["threat"]["technique"]["id"] == ["T1110"]
    assert d["source"]["geo"]["country_iso_code"] == "TN"
    assert d["argus"]["severity"] == "high"
    assert d["argus"]["event_count"] == 2
    assert a.to_json().startswith("{")


def test_dedup_key_stable_and_distinct():
    assert make_alert().dedup_key == make_alert().dedup_key
    assert make_alert().dedup_key != make_alert(source_ip="10.0.2.6").dedup_key


@pytest.mark.parametrize(
    "kw, field_name",
    [
        ({"events": []}, "events"),
        ({"events": ["not an event"]}, "events"),
        ({"score": 150}, "score"),
        ({"mitre": None}, "mitre"),
        ({"detection_type": "magic"}, "detection_type"),
        ({"geo_country_iso": "TUN"}, "geo_country_iso"),
        ({"rule_id": ""}, "rule_id"),
    ],
)
def test_alert_rejects_bad_data(kw, field_name):
    with pytest.raises(SchemaError) as exc:
        make_alert(**kw)
    assert exc.value.field_name == field_name


def test_anomaly_alert_without_mitre_ok():
    a = make_alert(mitre=None, detection_type="anomaly", rule_id="AN-ZSCORE")
    assert a.detection_type is DetectionType.ANOMALY
    assert "threat" not in a.to_ecs()


def test_event_roundtrip_json():
    e = make_event(http_method="get", url_original="/x", http_status_code=404)
    back = Event.from_json(e.to_json())
    assert back == e
    assert back.to_json() == e.to_json()


def test_event_from_ecs_missing_optional_fields_ok():
    data = {
        "@timestamp": "2026-11-14T10:00:00Z",
        "event": {
            "dataset": "system.auth",
            "action": "ssh_login",
            "original": "raw",
            "category": ["authentication"],
            "type": ["start"],
            "outcome": "failure",
        },
    }
    e = Event.from_ecs(data)
    assert e.source_ip is None
    assert e.timestamp.tzinfo is not None


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "[]",
        '{"@timestamp": "yesterday"}',
        '{"@timestamp": "2026-11-14T10:00:00Z"}',
    ],  # no dataset/action
)
def test_event_from_json_rejects_bad(bad):
    with pytest.raises(SchemaError):
        Event.from_json(bad)
