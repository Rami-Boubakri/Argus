"""Unit tests for argus.export.ocsf (ARG-69: FR-RPT-06, AT-22)."""

from __future__ import annotations

import copy
import importlib.metadata
import ipaddress
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from argus.export import ocsf
from argus.export.jsonl import JsonlError
from argus.export.ocsf import (
    MAX_EVIDENCE_EVENTS,
    OCSF_VERSION,
    alert_to_ocsf,
    event_to_ocsf,
    validate_ocsf,
    validate_ocsf_file,
    write_ocsf_alerts,
    write_ocsf_events,
)
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique, Outcome

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
T0_MS = 1793520000000  # 2026-11-01T08:00:00Z in epoch milliseconds
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
PASSWORD_GUESSING = MitreTechnique("TA0006", "Credential Access", "T1110.001", "Password Guessing")

SCHEMA_PATH = Path(__file__).with_name("ocsf_1_10_0_schema.json")
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CLASS_NAMES = {
    2004: "detection_finding",
    3002: "authentication",
    4002: "http_activity",
    0: "base_event",
}

Record = dict[str, Any]


# --- helpers -----------------------------------------------------------------------
def make_login(event_id: str = "e1", minutes: float = 0, **extra: Any) -> Event:
    """A failed SSH login, the way the auth parser writes it."""
    fields: dict[str, Any] = {
        "timestamp": T0 + timedelta(minutes=minutes),
        "dataset": "system.auth",
        "action": "ssh_login",
        "original": "Failed password for root from 203.0.113.66 port 4242 ssh2",
        "category": ["authentication"],
        "type": ["start"],
        "outcome": Outcome.FAILURE,
        "message": "Failed password for root",
        "source_ip": "203.0.113.66",
        "source_port": 4242,
        "user_name": "root",
        "host_hostname": "web01",
        "process_name": "sshd",
        "process_pid": 812,
        "id": event_id,
    }
    fields.update(extra)
    return Event(**fields)


def make_web(event_id: str = "w1", **extra: Any) -> Event:
    """An Apache access log event, the way the web parser writes it."""
    fields: dict[str, Any] = {
        "timestamp": T0,
        "dataset": "apache.access",
        "action": "http_request",
        "original": '10.0.0.2 - - "GET /wp-login.php?x=1 HTTP/1.1" 404 196',
        "category": ["web"],
        "type": ["access"],
        "outcome": Outcome.FAILURE,
        "message": "GET /wp-login.php?x=1 404",
        "source_ip": "10.0.0.2",
        "http_method": "GET",
        "url_original": "/wp-login.php?x=1",
        "http_status_code": 404,
        "user_agent": "Nikto/2.5",
        "id": event_id,
    }
    fields.update(extra)
    return Event(**fields)


def make_plain(event_id: str = "s1", **extra: Any) -> Event:
    """A line that is neither a login nor a web request (for example from syslog)."""
    fields: dict[str, Any] = {
        "timestamp": T0,
        "dataset": "system.syslog",
        "action": "cron_job",
        "original": "Nov  1 08:00:00 web01 CRON[1]: (root) CMD (run-parts)",
        "id": event_id,
    }
    fields.update(extra)
    return Event(**fields)


def make_alert(events: list[Event] | None = None, **extra: Any) -> Alert:
    """A rule alert with every optional field set."""
    fields: dict[str, Any] = {
        "rule_id": "SL-AUTH-001",
        "rule_name": "SSH brute force",
        "rule_description": "Many failed SSH logins from one address",
        "ruleset": "argus-auth",
        "mitre": BRUTE_FORCE,
        "score": 73,
        "events": events if events is not None else [make_login("e1"), make_login("e2", 2)],
        "timestamp": T0 + timedelta(minutes=5),
        "id": "a1",
        "source_ip": "203.0.113.66",
        "user_name": "root",
        "host_hostname": "web01",
        "geo_country_iso": "us",
        "as_org_name": "Example Networks",
    }
    fields.update(extra)
    return Alert(**fields)


def anomaly_alert(**extra: Any) -> Alert:
    fields: dict[str, Any] = {
        "rule_id": "AN-ZSCORE",
        "rule_name": "Z-score anomaly",
        "rule_description": "",
        "ruleset": "argus-anomaly",
        "mitre": None,
        "score": 95,
        "detection_type": DetectionType.ANOMALY,
        "events": [make_web()],
        "id": "a2",
    }
    fields.update(extra)
    return make_alert(**fields)


def minimal_alert(**extra: Any) -> Alert:
    """An alert with no source ip, no user, no host and no geo data."""
    fields: dict[str, Any] = {
        "events": [make_plain()],
        "source_ip": None,
        "user_name": None,
        "host_hostname": None,
        "geo_country_iso": None,
        "as_org_name": None,
    }
    fields.update(extra)
    return make_alert(**fields)


def sample_records() -> dict[str, Record]:
    """One record of every shape the module can produce."""
    return {
        "finding-rule": alert_to_ocsf(make_alert(), duplicate_count=2),
        "finding-subtechnique": alert_to_ocsf(make_alert(mitre=PASSWORD_GUESSING)),
        "finding-anomaly": alert_to_ocsf(anomaly_alert()),
        "finding-minimal": alert_to_ocsf(minimal_alert()),
        "authentication": event_to_ocsf(make_login()),
        "authentication-minimal": event_to_ocsf(
            make_login(
                source_ip=None,
                source_port=None,
                host_hostname=None,
                process_name=None,
                message=None,
            )
        ),
        "http": event_to_ocsf(make_web()),
        "http-status-only": event_to_ocsf(
            make_web(http_method=None, url_original=None, user_agent=None)
        ),
        "http-post": event_to_ocsf(make_web(http_method="post", url_original="https://x.test/a")),
        "base": event_to_ocsf(make_plain()),
        "base-login-without-user": event_to_ocsf(make_login(user_name=None)),
    }


# --- an independent check against the vendored schema ------------------------------
# ocsf_1_10_0_schema.json holds the attribute names, types, required attributes,
# enum ids and "at least one of" rules of the classes and objects Argus writes,
# copied from schema.ocsf.io (OCSF 1.10.0, no profiles). It is a second opinion:
# validate_ocsf only checks what OCSF requires, this walk also rejects any
# attribute that is not in the schema and any value of the wrong type.
_SCALAR_TYPES: dict[str, type | tuple[type, ...]] = {
    "string_t": str,
    "hostname_t": str,
    "username_t": str,
    "url_t": str,
    "email_t": str,
    "mac_t": str,
    "subnet_t": str,
    "uuid_t": str,
    "ip_t": str,
    "integer_t": int,
    "long_t": int,
    "timestamp_t": int,
    "port_t": int,
    "boolean_t": bool,
    "float_t": (int, float),
}


def _walk_value(type_text: str, value: Any, path: str, problems: list[str]) -> None:
    many = type_text.endswith("[]")
    base, _, object_name = type_text.removesuffix("[]").partition(":")
    items = value if many else [value]
    if many and not isinstance(value, list):
        problems.append(f"{path}: must be a list")
        return
    for index, item in enumerate(items):
        where = f"{path}[{index}]" if many else path
        if base == "json_t":
            continue
        if base == "object_t":
            if not isinstance(item, dict):
                problems.append(f"{where}: must be an object")
            elif object_name != "object":
                _walk(SCHEMA["objects"][object_name], item, where, problems)
            continue
        expected = _SCALAR_TYPES[base]
        if type(item) is not expected and not (
            isinstance(expected, tuple) and type(item) in expected
        ):
            problems.append(f"{where}: {item!r} is not {base}")
        elif base == "ip_t":
            ipaddress.ip_address(item)  # raises ValueError for a bad address
        elif base in ("timestamp_t", "port_t") and item < 0:
            problems.append(f"{where}: must not be negative")


def _walk(spec: dict[str, Any], record: Record, path: str, problems: list[str]) -> None:
    for key, value in record.items():
        if key not in spec["attributes"]:
            problems.append(f"{path}.{key}: is not an attribute in OCSF {SCHEMA['ocsf_version']}")
            continue
        _walk_value(spec["attributes"][key], value, f"{path}.{key}", problems)
        if key in spec["enums"] and value not in spec["enums"][key]:
            problems.append(f"{path}.{key}: {value!r} is not in the enum {spec['enums'][key]}")
    problems.extend(f"{path}.{key}: required" for key in spec["required"] if key not in record)
    options = spec["at_least_one"]
    if options and not any(key in record for key in options):
        problems.append(f"{path}: needs one of {options}")


def schema_problems(record: Record) -> list[str]:
    """Walk a record against the vendored schema of its class."""
    name = CLASS_NAMES[record["class_uid"]]
    problems: list[str] = []
    _walk(SCHEMA["classes"][name], record, name, problems)
    return problems


# --- the vendored schema and the pinned version --------------------------------------
def test_pinned_version_matches_the_vendored_schema() -> None:
    assert OCSF_VERSION == "1.10.0"
    assert SCHEMA["ocsf_version"] == OCSF_VERSION


def test_class_and_category_ids_match_the_vendored_schema() -> None:
    for class_uid, name in CLASS_NAMES.items():
        assert SCHEMA["classes"][name]["class_uid"] == class_uid
    categories = {name: SCHEMA["classes"][name]["category_uid"] for name in CLASS_NAMES.values()}
    assert categories == {
        "detection_finding": 2,
        "authentication": 3,
        "http_activity": 4,
        "base_event": 0,
    }


@pytest.mark.parametrize("name", list(sample_records()))
def test_every_record_shape_follows_the_vendored_schema(name: str) -> None:
    record = sample_records()[name]

    assert schema_problems(record) == []
    assert validate_ocsf(record) == []


def test_the_schema_walk_rejects_what_the_schema_does_not_allow() -> None:
    record = alert_to_ocsf(make_alert())
    record["made_up"] = 1
    record["time"] = "now"
    record["severity_id"] = 42
    record["finding_info"]["analytic"]["type_id"] = 1.5
    del record["metadata"]["version"]

    found = schema_problems(record)

    assert any("made_up" in problem for problem in found)
    assert any("time: 'now' is not timestamp_t" in problem for problem in found)
    assert any("severity_id" in problem and "enum" in problem for problem in found)
    assert any("type_id: 1.5 is not integer_t" in problem for problem in found)
    assert any("metadata.version: required" in problem for problem in found)


# --- alerts -> Detection Finding -------------------------------------------------------
def test_rule_alert_becomes_a_detection_finding() -> None:
    record = alert_to_ocsf(make_alert())

    assert record["class_uid"] == 2004
    assert record["class_name"] == "Detection Finding"
    assert record["category_uid"] == 2
    assert record["category_name"] == "Findings"
    assert record["activity_id"] == 1
    assert record["activity_name"] == "Create"
    assert record["type_uid"] == 200401 == 2004 * 100 + 1
    assert record["type_name"] == "Detection Finding: Create"
    assert record["status_id"] == 1
    assert record["is_alert"] is True
    assert record["risk_score"] == 73
    assert record["message"] == "Many failed SSH logins from one address"
    assert "count" not in record


def test_alert_times_are_epoch_milliseconds() -> None:
    record = alert_to_ocsf(make_alert())

    assert record["time"] == T0_MS + 5 * 60 * 1000  # when the alert was created
    assert record["start_time"] == T0_MS  # first contributing event
    assert record["end_time"] == T0_MS + 2 * 60 * 1000  # last contributing event
    info = record["finding_info"]
    assert info["created_time"] == record["time"]
    assert info["first_seen_time"] == record["start_time"]
    assert info["last_seen_time"] == record["end_time"]


def test_finding_info_and_analytic_of_a_rule_alert() -> None:
    info = alert_to_ocsf(make_alert())["finding_info"]

    assert info["uid"] == "a1"
    assert info["title"] == "SSH brute force"
    assert info["desc"] == "Many failed SSH logins from one address"
    assert info["types"] == ["rule"]
    assert info["analytic"] == {
        "uid": "SL-AUTH-001",
        "name": "SSH brute force",
        "type_id": 1,
        "type": "Rule",
        "desc": "Many failed SSH logins from one address",
        "category": "argus-auth",
    }


def test_anomaly_alert_is_a_statistical_analytic_without_attacks() -> None:
    record = alert_to_ocsf(anomaly_alert())
    info = record["finding_info"]

    assert info["analytic"]["type_id"] == 3
    assert info["analytic"]["type"] == "Statistical"
    assert info["types"] == ["anomaly"]
    assert "attacks" not in info
    assert "desc" not in info
    assert "desc" not in info["analytic"]
    assert record["message"] == "Z-score anomaly"  # no description: the rule name is used
    assert record["severity_id"] == 5


@pytest.mark.parametrize(
    ("score", "severity_id", "severity", "risk_level_id", "risk_level"),
    [
        (0, 2, "Low", 1, "Low"),
        (39, 2, "Low", 1, "Low"),
        (40, 3, "Medium", 2, "Medium"),
        (69, 3, "Medium", 2, "Medium"),
        (70, 4, "High", 3, "High"),
        (89, 4, "High", 3, "High"),
        (90, 5, "Critical", 4, "Critical"),
        (100, 5, "Critical", 4, "Critical"),
    ],
)
def test_severity_follows_the_argus_score_bands(
    score: int, severity_id: int, severity: str, risk_level_id: int, risk_level: str
) -> None:
    record = alert_to_ocsf(make_alert(score=score))

    assert record["risk_score"] == score
    assert (record["severity_id"], record["severity"]) == (severity_id, severity)
    assert (record["risk_level_id"], record["risk_level"]) == (risk_level_id, risk_level)


def test_technique_is_mapped_to_mitre_attack() -> None:
    attacks = alert_to_ocsf(make_alert())["finding_info"]["attacks"]

    assert attacks == [
        {
            "tactic": {
                "name": "Credential Access",
                "uid": "TA0006",
                "src_url": "https://attack.mitre.org/tactics/TA0006/",
            },
            "technique": {
                "name": "Brute Force",
                "uid": "T1110",
                "src_url": "https://attack.mitre.org/techniques/T1110/",
            },
        }
    ]


def test_sub_technique_is_split_from_its_technique() -> None:
    attacks = alert_to_ocsf(make_alert(mitre=PASSWORD_GUESSING))["finding_info"]["attacks"]

    assert attacks[0]["technique"] == {
        "uid": "T1110",
        "src_url": "https://attack.mitre.org/techniques/T1110/",
    }
    assert attacks[0]["sub_technique"] == {
        "name": "Password Guessing",
        "uid": "T1110.001",
        "src_url": "https://attack.mitre.org/techniques/T1110/001/",
    }


def test_alert_entities_become_the_first_evidence() -> None:
    first = alert_to_ocsf(make_alert())["evidences"][0]

    assert first == {
        "name": "Alert entities",
        "src_endpoint": {
            "ip": "203.0.113.66",
            "location": {"country": "US"},
            "autonomous_system": {"name": "Example Networks"},
        },
        "user": {"name": "root"},
        "device": {"hostname": "web01", "type_id": 0, "type": "Unknown"},
    }


def test_alert_with_a_source_ip_only_has_no_geo_or_user_data() -> None:
    first = alert_to_ocsf(minimal_alert(source_ip="203.0.113.66"))["evidences"][0]

    assert first == {"name": "Alert entities", "src_endpoint": {"ip": "203.0.113.66"}}


def test_alert_without_entities_has_only_the_event_evidence_and_no_observables() -> None:
    record = alert_to_ocsf(minimal_alert())

    assert [e["uid"] for e in record["evidences"]] == ["s1"]
    assert "observables" not in record


def test_alert_with_user_and_host_but_no_ip_has_no_src_endpoint() -> None:
    first = alert_to_ocsf(minimal_alert(user_name="admin", host_hostname="db01"))["evidences"][0]

    assert "src_endpoint" not in first
    assert first["user"] == {"name": "admin"}
    assert first["device"]["hostname"] == "db01"


def test_alert_observables_list_the_ip_user_and_host() -> None:
    observables = alert_to_ocsf(make_alert())["observables"]

    assert observables == [
        {"type_id": 2, "type": "IP Address", "value": "203.0.113.66"},
        {"type_id": 4, "type": "User Name", "value": "root"},
        {"type_id": 1, "type": "Hostname", "value": "web01"},
    ]


def test_every_contributing_event_is_evidence() -> None:
    record = alert_to_ocsf(make_alert())
    event_evidence = record["evidences"][1:]

    assert [e["uid"] for e in event_evidence] == ["e1", "e2"]
    assert event_evidence[0] == {
        "uid": "e1",
        "name": "system.auth",
        "data": {
            "timestamp": "2026-11-01T08:00:00Z",
            "action": "ssh_login",
            "outcome": "failure",
            "original": "Failed password for root from 203.0.113.66 port 4242 ssh2",
        },
        "src_endpoint": {"ip": "203.0.113.66", "port": 4242},
        "dst_endpoint": {"hostname": "web01"},
        "user": {"name": "root"},
    }


def test_web_evidence_carries_the_request_and_the_response() -> None:
    evidence = alert_to_ocsf(anomaly_alert())["evidences"][-1]

    assert evidence["http_request"] == {
        "http_method": "GET",
        "url": {"path": "/wp-login.php", "query_string": "x=1"},
        "user_agent": "Nikto/2.5",
    }
    assert evidence["http_response"] == {"code": 404}


def test_evidence_without_a_user_or_original_line() -> None:
    event = make_plain(original="", user_name=None)

    evidence = alert_to_ocsf(minimal_alert(events=[event]))["evidences"][0]

    assert evidence["data"] == {
        "timestamp": "2026-11-01T08:00:00Z",
        "action": "cron_job",
        "outcome": "unknown",
    }
    assert "user" not in evidence


def test_evidence_is_capped_but_every_event_id_is_kept() -> None:
    events = [make_plain(f"s{n}") for n in range(MAX_EVIDENCE_EVENTS + 5)]

    record = alert_to_ocsf(minimal_alert(events=events))

    assert len(record["evidences"]) == MAX_EVIDENCE_EVENTS
    argus = record["unmapped"]["argus"]
    assert argus["event_count"] == MAX_EVIDENCE_EVENTS + 5
    assert argus["event_ids"] == [f"s{n}" for n in range(MAX_EVIDENCE_EVENTS + 5)]
    assert argus["evidence_events_omitted"] == 5
    assert validate_ocsf(record) == []


def test_unmapped_keeps_the_argus_only_fields() -> None:
    alert = make_alert()

    argus = alert_to_ocsf(alert, duplicate_count=3)["unmapped"]["argus"]

    assert argus == {
        "ruleset": "argus-auth",
        "dedup_key": alert.dedup_key,
        "duplicate_count": 3,
        "event_count": 2,
        "event_ids": ["e1", "e2"],
    }


@pytest.mark.parametrize(("duplicates", "count"), [(0, None), (1, 2), (2, 3)])
def test_count_is_the_number_of_occurrences(duplicates: int, count: int | None) -> None:
    record = alert_to_ocsf(make_alert(), duplicate_count=duplicates)

    assert record.get("count") == count


@pytest.mark.parametrize("bad", [-1, True, 1.5, "2", None])
def test_duplicate_count_must_be_a_whole_number(bad: Any) -> None:
    with pytest.raises(ValueError, match="duplicate_count must be a whole number"):
        alert_to_ocsf(make_alert(), duplicate_count=bad)


def test_metadata_names_the_pinned_version_and_the_product() -> None:
    metadata = alert_to_ocsf(make_alert())["metadata"]

    assert metadata["version"] == "1.10.0"
    assert metadata["product"]["name"] == "Argus"
    assert metadata["product"]["vendor_name"] == "Argus Project"
    assert metadata["product"]["version"] == ocsf.PRODUCT_VERSION != ""
    assert "profiles" not in metadata  # profiles would add attributes Argus cannot fill


def test_product_version_is_unknown_when_argus_is_not_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)

    assert ocsf._read_product_version() == "unknown"


def test_times_use_integer_milliseconds_for_any_time_zone_and_before_1970() -> None:
    tunis = timezone(timedelta(hours=1))
    local = make_plain(timestamp=datetime(2026, 11, 1, 9, 0, 0, 999999, tzinfo=tunis))
    old = make_plain(timestamp=datetime(1969, 12, 31, 23, 59, 59, 500000, tzinfo=UTC))

    assert event_to_ocsf(local)["time"] == T0_MS + 999
    assert event_to_ocsf(old)["time"] == -500


# --- events -> Authentication ------------------------------------------------------------
def test_ssh_login_becomes_an_authentication_event() -> None:
    record = event_to_ocsf(make_login())

    assert record["class_uid"] == 3002
    assert record["class_name"] == "Authentication"
    assert record["category_uid"] == 3
    assert record["category_name"] == "Identity & Access Management"
    assert record["activity_id"] == 1
    assert record["activity_name"] == "Logon"
    assert record["type_uid"] == 300201 == 3002 * 100 + 1
    assert record["type_name"] == "Authentication: Logon"
    assert record["time"] == T0_MS
    assert record["severity_id"] == 1
    assert (record["status_id"], record["status"]) == (2, "Failure")
    assert record["message"] == "Failed password for root"
    assert record["user"] == {"name": "root"}
    assert record["service"] == {"name": "sshd"}
    assert record["src_endpoint"] == {"ip": "203.0.113.66", "port": 4242}
    assert record["dst_endpoint"] == {"hostname": "web01"}
    assert record["raw_data"] == "Failed password for root from 203.0.113.66 port 4242 ssh2"
    assert record["metadata"]["uid"] == "e1"
    assert record["metadata"]["log_name"] == "system.auth"


def test_authentication_keeps_the_other_fields_under_unmapped() -> None:
    unmapped = event_to_ocsf(make_login())["unmapped"]

    assert unmapped == {
        "dataset": "system.auth",
        "action": "ssh_login",
        "category": ["authentication"],
        "type": ["start"],
        "process_pid": 812,
    }


@pytest.mark.parametrize(
    ("outcome", "status_id", "status"),
    [
        (Outcome.SUCCESS, 1, "Success"),
        (Outcome.FAILURE, 2, "Failure"),
        (Outcome.UNKNOWN, 0, "Unknown"),
    ],
)
def test_event_outcome_becomes_the_status(outcome: Outcome, status_id: int, status: str) -> None:
    record = event_to_ocsf(make_login(outcome=outcome))

    assert (record["status_id"], record["status"]) == (status_id, status)


def test_authentication_observables_point_at_real_attributes() -> None:
    observables = event_to_ocsf(make_login())["observables"]

    assert observables == [
        {"name": "src_endpoint.ip", "type_id": 2, "type": "IP Address", "value": "203.0.113.66"},
        {"name": "user.name", "type_id": 4, "type": "User Name", "value": "root"},
        {"name": "dst_endpoint.hostname", "type_id": 1, "type": "Hostname", "value": "web01"},
    ]


def test_authentication_service_falls_back_to_ssh_or_the_action() -> None:
    ssh = event_to_ocsf(make_login(process_name=None))
    other = event_to_ocsf(make_login(process_name="  ", action="console_login"))

    assert ssh["service"] == {"name": "ssh"}
    assert other["service"] == {"name": "console_login"}
    assert other["unmapped"]["action"] == "console_login"


def test_authentication_without_addresses_still_has_a_service() -> None:
    record = event_to_ocsf(
        make_login(source_ip=None, source_port=None, host_hostname=None, process_name=None)
    )

    assert "src_endpoint" not in record
    assert "dst_endpoint" not in record
    assert record["service"] == {"name": "ssh"}
    assert [o["name"] for o in record["observables"]] == ["user.name"]
    assert validate_ocsf(record) == []


def test_destination_port_without_an_address_is_kept_under_unmapped() -> None:
    record = event_to_ocsf(make_login(host_hostname=None, destination_port=22))

    assert "dst_endpoint" not in record
    assert record["unmapped"]["destination_port"] == 22


def test_destination_address_and_port_become_dst_endpoint() -> None:
    record = event_to_ocsf(make_login(destination_ip="10.0.0.5", destination_port=22))

    assert record["dst_endpoint"] == {"ip": "10.0.0.5", "hostname": "web01", "port": 22}
    assert "destination_ip" not in record["unmapped"]


def test_other_authentication_category_events_are_authentication_too() -> None:
    record = event_to_ocsf(
        make_login(action="sudo", process_name=None, category=["authentication"])
    )

    assert record["class_uid"] == 3002
    assert record["service"] == {"name": "sudo"}


def test_login_without_a_user_falls_back_to_a_base_event() -> None:
    record = event_to_ocsf(make_login(user_name=None))

    assert record["class_uid"] == 0
    assert record["unmapped"]["source_ip"] == "203.0.113.66"
    assert record["unmapped"]["process_name"] == "sshd"


def test_blank_user_name_counts_as_no_user() -> None:
    assert event_to_ocsf(make_login(user_name="   "))["class_uid"] == 0


# --- events -> HTTP Activity ------------------------------------------------------------
def test_web_access_log_becomes_an_http_activity_event() -> None:
    record = event_to_ocsf(make_web())

    assert record["class_uid"] == 4002
    assert record["class_name"] == "HTTP Activity"
    assert record["category_uid"] == 4
    assert record["category_name"] == "Network Activity"
    assert record["activity_id"] == 3
    assert record["activity_name"] == "Get"
    assert record["type_uid"] == 400203 == 4002 * 100 + 3
    assert record["type_name"] == "HTTP Activity: Get"
    assert record["http_request"] == {
        "http_method": "GET",
        "url": {"path": "/wp-login.php", "query_string": "x=1"},
        "user_agent": "Nikto/2.5",
    }
    assert record["http_response"] == {"code": 404}
    assert record["src_endpoint"] == {"ip": "10.0.0.2"}
    assert "dst_endpoint" not in record
    assert record["unmapped"] == {
        "dataset": "apache.access",
        "action": "http_request",
        "category": ["web"],
        "type": ["access"],
    }
    assert [o["name"] for o in record["observables"]] == [
        "src_endpoint.ip",
        "http_request.user_agent",
    ]


@pytest.mark.parametrize(
    ("method", "activity_id", "activity_name"),
    [
        ("GET", 3, "Get"),
        ("post", 6, "Post"),
        ("HEAD", 4, "Head"),
        ("PUT", 7, "Put"),
        ("DELETE", 2, "Delete"),
        ("OPTIONS", 5, "Options"),
        ("PROPFIND", 99, "Other"),
    ],
)
def test_http_activity_comes_from_the_method(
    method: str, activity_id: int, activity_name: str
) -> None:
    record = event_to_ocsf(make_web(http_method=method))

    assert record["activity_id"] == activity_id
    assert record["activity_name"] == activity_name
    assert record["type_uid"] == 400200 + activity_id
    assert record["http_request"]["http_method"] == method.upper()
    assert validate_ocsf(record) == []


def test_http_event_without_a_method_is_other() -> None:
    record = event_to_ocsf(make_web(http_method=None))

    assert (record["activity_id"], record["type_uid"]) == (99, 400299)
    assert "http_method" not in record["http_request"]


def test_http_event_with_only_a_status_code_has_a_response_and_no_request() -> None:
    record = event_to_ocsf(make_web(http_method=None, url_original=None, user_agent=None))

    assert "http_request" not in record
    assert record["http_response"] == {"code": 404}
    assert [o["name"] for o in record["observables"]] == ["src_endpoint.ip"]


def test_http_event_without_a_status_code_has_no_response() -> None:
    record = event_to_ocsf(make_web(http_status_code=None))

    assert "http_response" not in record
    assert "http_request" in record


def test_http_destination_comes_from_the_host() -> None:
    record = event_to_ocsf(make_web(host_hostname="web01", destination_ip="10.0.0.9"))

    assert record["dst_endpoint"] == {"ip": "10.0.0.9", "hostname": "web01"}
    assert record["observables"][1] == {
        "name": "dst_endpoint.hostname",
        "type_id": 1,
        "type": "Hostname",
        "value": "web01",
    }


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("/index.html", {"path": "/index.html"}),
        ("/search?q=a b&x=1", {"path": "/search", "query_string": "q=a b&x=1"}),
        ("/a?", {"path": "/a", "query_string": ""}),
        ("?only=query", {"path": "?only=query"}),
        ("*", {"path": "*"}),
        ("http://example.test/a?b=1", {"url_string": "http://example.test/a?b=1"}),
        ("HTTPS://example.test:8443/", {"url_string": "HTTPS://example.test:8443/"}),
    ],
)
def test_request_target_is_split_into_path_and_query(url: str, expected: Record) -> None:
    record = event_to_ocsf(make_web(url_original=url))

    assert record["http_request"]["url"] == expected
    assert validate_ocsf(record) == []


def test_http_event_without_a_source_address() -> None:
    record = event_to_ocsf(make_web(source_ip=None))

    assert "src_endpoint" not in record
    assert [o["name"] for o in record["observables"]] == ["http_request.user_agent"]
    assert record["unmapped"].get("source_ip") is None


def test_web_event_with_nothing_to_show_is_a_base_event() -> None:
    event = make_web(http_method=None, url_original=None, http_status_code=None, user_agent=None)

    assert event_to_ocsf(event)["class_uid"] == 0


def test_a_non_web_event_with_http_fields_stays_a_base_event() -> None:
    record = event_to_ocsf(make_plain(http_method="GET", http_status_code=200))

    assert record["class_uid"] == 0
    assert record["unmapped"]["http_method"] == "GET"
    assert record["unmapped"]["http_status_code"] == 200


def test_web_category_alone_is_enough_for_http_activity() -> None:
    record = event_to_ocsf(make_web(action="proxy_request", dataset="squid.access"))

    assert record["class_uid"] == 4002


def test_action_alone_is_enough_for_http_activity() -> None:
    record = event_to_ocsf(make_web(category=[]))

    assert record["class_uid"] == 4002


# --- events -> Base Event -----------------------------------------------------------------
def test_other_events_become_a_base_event() -> None:
    record = event_to_ocsf(make_plain(host_hostname="web01", log_level="info", process_pid=1))

    assert record["class_uid"] == 0
    assert record["class_name"] == "Base Event"
    assert record["category_uid"] == 0
    assert record["category_name"] == "Uncategorized"
    assert record["activity_id"] == 99
    assert record["activity_name"] == "cron_job"  # the Argus action, as OCSF asks for "Other"
    assert record["type_uid"] == 99
    assert record["type_name"] == "Base Event: Other"
    assert record["raw_data"] == "Nov  1 08:00:00 web01 CRON[1]: (root) CMD (run-parts)"
    assert "observables" not in record
    assert record["unmapped"] == {
        "dataset": "system.syslog",
        "action": "cron_job",
        "host_hostname": "web01",
        "process_pid": 1,
        "log_level": "info",
    }
    assert (record["status_id"], record["status"]) == (0, "Unknown")


def test_blank_original_and_message_are_left_out() -> None:
    record = event_to_ocsf(make_plain(original="   ", message="  "))

    assert "raw_data" not in record
    assert "message" not in record


# --- untrusted text -----------------------------------------------------------------------
HOSTILE = (
    "<script>alert(1)</script>\r\n\x00 ' \" \\ "
    "\u00fcn\u00efc\u00f6d\u00e9 \u65e5\u672c\u8a9e \U0001f600 \u2028"
)


def test_hostile_and_non_ascii_text_is_kept_as_plain_values(tmp_path: Path) -> None:
    event = make_login(
        original=HOSTILE,
        user_name='ro"ot\n',
        host_hostname="h\u00f6st",
        message=HOSTILE,
    )
    alert = make_alert(events=[event], rule_name=HOSTILE, rule_description=HOSTILE)
    path = tmp_path / "ocsf.jsonl"

    write_ocsf_alerts(path, [alert])
    write_ocsf_events(tmp_path / "events.jsonl", [event])
    raw = path.read_bytes()

    assert raw.count(b"\n") == 1  # CR, LF and U+2028 inside the text never split a record
    assert b"\r" not in raw
    assert "\u65e5\u672c\u8a9e".encode() in raw  # UTF-8, not \u escapes
    loaded = json.loads(raw.decode("utf-8"))
    assert loaded["finding_info"]["title"] == HOSTILE
    assert loaded["evidences"][1]["data"]["original"] == HOSTILE
    assert validate_ocsf_file(path) == []
    assert validate_ocsf_file(tmp_path / "events.jsonl") == []


def test_lone_surrogates_are_replaced_so_the_file_can_be_written(tmp_path: Path) -> None:
    event = make_login(original="bad \ud800 byte", user_name="us\udfffer")

    record = event_to_ocsf(event)
    write_ocsf_events(tmp_path / "e.jsonl", [event])

    assert record["raw_data"] == "bad \ufffd byte"
    assert record["user"] == {"name": "us\ufffder"}
    assert "\ufffd" in (tmp_path / "e.jsonl").read_text(encoding="utf-8")


# --- writing ------------------------------------------------------------------------------
def test_write_ocsf_alerts_writes_one_finding_per_line(tmp_path: Path) -> None:
    path = tmp_path / "out" / "alerts.ocsf.jsonl"
    alerts = [make_alert(), anomaly_alert()]

    count = write_ocsf_alerts(path, alerts, duplicate_counts={"a1": 2})

    assert count == 2
    lines = path.read_bytes().split(b"\n")
    assert lines[-1] == b""  # the last line ends with LF
    first, second = (json.loads(line) for line in lines[:-1])
    assert first["count"] == 3
    assert "count" not in second
    assert [first["finding_info"]["uid"], second["finding_info"]["uid"]] == ["a1", "a2"]
    assert validate_ocsf_file(path) == []


def test_write_ocsf_events_writes_each_class(tmp_path: Path) -> None:
    path = tmp_path / "events.ocsf.jsonl"

    count = write_ocsf_events(path, [make_login(), make_web(), make_plain()])

    assert count == 3
    classes = [json.loads(line)["class_uid"] for line in path.read_text("utf-8").splitlines()]
    assert classes == [3002, 4002, 0]
    assert validate_ocsf_file(path) == []


def test_output_is_deterministic_compact_and_lf_only(tmp_path: Path) -> None:
    first, second = tmp_path / "1.jsonl", tmp_path / "2.jsonl"

    write_ocsf_alerts(first, [make_alert()])
    write_ocsf_alerts(second, [make_alert()])
    raw = first.read_bytes()

    assert raw == second.read_bytes()
    assert b"\r" not in raw
    text = raw.decode("utf-8")
    assert text == json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":")) + "\n"
    keys = list(json.loads(raw)["finding_info"])
    assert keys[:3] == ["uid", "title", "desc"]  # fixed key order


def test_writing_an_empty_list_creates_an_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "none.jsonl"

    assert write_ocsf_alerts(path, []) == 0
    assert path.read_bytes() == b""
    assert validate_ocsf_file(path) == []


def test_a_failed_write_leaves_no_file_behind(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"

    with pytest.raises(ValueError, match="duplicate_count"):
        write_ocsf_alerts(path, [make_alert()], duplicate_counts={"a1": -1})

    assert list(tmp_path.iterdir()) == []


# --- validate_ocsf (AT-22) -------------------------------------------------------------------
def _walk_path(record: Record, path: str) -> tuple[Any, str]:
    node: Any = record
    *parents, last = path.split(".")
    for part in parents:
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node, last


def _set(record: Record, path: str, value: Any) -> None:
    node, last = _walk_path(record, path)
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


def _drop(record: Record, path: str) -> None:
    node, last = _walk_path(record, path)
    if isinstance(node, list):
        del node[int(last)]
    else:
        del node[last]


# fmt: off
MUTATIONS: list[tuple[str, str, str, Any, str]] = [
    # (sample, operation, path, value, expected text in a problem)
    ("finding-rule", "drop", "finding_info", None, "finding_info: required attribute is missing"),
    ("finding-rule", "drop", "metadata", None, "metadata: required attribute is missing"),
    ("finding-rule", "drop", "time", None, "time: required attribute is missing"),
    ("finding-rule", "drop", "type_uid", None, "type_uid: required attribute is missing"),
    ("finding-rule", "set", "category_uid", 3, "category_uid: 3 is not one of [2]"),
    ("finding-rule", "set", "activity_id", 7, "activity_id: 7 is not one of"),
    ("finding-rule", "set", "activity_id", True, "activity_id: True is not one of"),
    ("finding-rule", "set", "type_uid", 200402, "type_uid: must be class_uid * 100 + activity_id"),
    ("finding-rule", "set", "time", "now", "time: must be epoch milliseconds"),
    ("finding-rule", "set", "time", -1, "time: must be epoch milliseconds"),
    ("finding-rule", "set", "severity_id", 7, "severity_id: 7 is not one of"),
    ("finding-rule", "set", "status_id", 9, "status_id: 9 is not one of"),
    ("finding-rule", "set", "risk_level_id", 9, "risk_level_id: 9 is not one of"),
    ("finding-rule", "set", "metadata", "x", "metadata: must be an object"),
    ("finding-rule", "set", "metadata.version", "1.0.0", "metadata.version: must be '1.10.0'"),
    ("finding-rule", "drop", "metadata.product", None, "metadata.product: required attribute"),
    ("finding-rule", "set", "metadata.product", "x", "metadata.product: must be an object"),
    ("finding-rule", "set", "metadata.product", {}, "metadata.product: needs at least one of"),
    ("finding-rule", "set", "observables", "x", "observables: must be a list"),
    ("finding-rule", "set", "observables", ["x"], "observables[0]: must be an object"),
    ("finding-rule", "set", "observables", [{}], "observables[0].type_id: required"),
    ("finding-rule", "set", "finding_info", "x", "finding_info: must be an object"),
    ("finding-rule", "set", "finding_info.uid", "", "finding_info.uid: required"),
    ("finding-rule", "drop", "finding_info.uid", None, "finding_info.uid: required"),
    ("finding-rule", "set", "finding_info.analytic", "x", "finding_info.analytic: must be"),
    ("finding-rule", "set", "finding_info.analytic.type_id", 40, "type_id: 40 is not one of"),
    ("finding-rule", "drop", "finding_info.analytic.type_id", None, "analytic.type_id: required"),
    ("finding-rule", "set", "finding_info.analytic", {"type_id": 1}, "analytic: needs at least"),
    ("finding-rule", "set", "finding_info.attacks", "x", "finding_info.attacks: must be a list"),
    ("finding-rule", "set", "finding_info.attacks", ["x"], "attacks[0]: must be an object"),
    ("finding-rule", "set", "finding_info.attacks", [{}], "attacks[0]: needs at least one of"),
    ("finding-rule", "set", "evidences", "x", "evidences: must be a list"),
    ("finding-rule", "set", "evidences", ["x"], "evidences[0]: must be an object"),
    ("finding-rule", "set", "evidences", [{"name": "n"}], "evidences[0]: needs at least one"),
    ("finding-rule", "set", "evidences.1.src_endpoint", {}, "src_endpoint: needs at least one"),
    ("finding-rule", "set", "evidences.1.user", {}, "evidences[1].user: needs at least one"),
    ("http", "set", "http_request.url", {}, "http_request.url: needs at least one of"),
    ("http", "set", "http_request", "x", "http_request: must be an object"),
    ("http", "set", "http_request.url", "x", "http_request.url: must be an object"),
    ("http", "drop", "http_response.code", None, "http_response.code: required"),
    ("http", "set", "http_response", "x", "http_response: must be an object"),
    ("http", "set", "http_response.code", "404", "http_response.code: required"),
    ("http", "set", "src_endpoint", {}, "src_endpoint: needs at least one"),
    ("http", "set", "src_endpoint", "x", "src_endpoint: must be an object"),
    ("http", "set", "status_id", 3, "status_id: 3 is not one of"),
    ("authentication", "drop", "user", None, "user: required attribute is missing"),
    ("authentication", "set", "user", {}, "user: needs at least one of"),
    ("authentication", "set", "user", "x", "user: must be an object"),
    ("authentication", "set", "service", {}, "service: needs at least one of"),
    ("authentication", "set", "service", "x", "service: must be an object"),
    ("authentication", "set", "dst_endpoint", {}, "dst_endpoint: needs at least one"),
    ("authentication", "set", "src_endpoint", {}, "src_endpoint: needs at least one"),
    ("authentication", "set", "activity_id", 8, "activity_id: 8 is not one of"),
    ("base", "set", "activity_id", 1, "activity_id: 1 is not one of"),
    ("base", "set", "category_uid", 1, "category_uid: 1 is not one of [0]"),
]
# fmt: on


@pytest.mark.parametrize(
    ("sample", "operation", "path", "value", "expected"),
    MUTATIONS,
    ids=[f"{m[0]}-{m[1]}-{m[2]}-{n}" for n, m in enumerate(MUTATIONS)],
)
def test_validate_ocsf_reports_what_is_wrong(
    sample: str, operation: str, path: str, value: Any, expected: str
) -> None:
    record = copy.deepcopy(sample_records()[sample])
    if operation == "drop":
        _drop(record, path)
    else:
        _set(record, path, value)

    problems = validate_ocsf(record)

    assert any(expected in problem for problem in problems), problems


def test_the_analytic_and_the_attacks_are_optional() -> None:
    record = alert_to_ocsf(anomaly_alert())
    del record["finding_info"]["analytic"]

    assert validate_ocsf(record) == []


def test_authentication_needs_a_service_or_a_destination() -> None:
    record = copy.deepcopy(sample_records()["authentication"])
    del record["service"]
    del record["dst_endpoint"]

    assert validate_ocsf(record) == ["record: needs at least one of ['service', 'dst_endpoint']"]
    record["dst_endpoint"] = {"hostname": "web01"}  # one of the two is enough
    assert validate_ocsf(record) == []


def test_http_activity_needs_a_request_or_a_response() -> None:
    record = copy.deepcopy(sample_records()["http"])
    del record["http_request"]
    del record["http_response"]

    assert validate_ocsf(record) == [
        "record: needs at least one of ['http_request', 'http_response']"
    ]


def test_validate_ocsf_rejects_what_is_not_a_record() -> None:
    assert validate_ocsf("x") == ["record: must be a JSON object"]
    assert validate_ocsf([]) == ["record: must be a JSON object"]
    assert "class_uid: None is not supported" in validate_ocsf({})[0]
    assert "class_uid: 1 is not supported" in validate_ocsf({"class_uid": 1})[0]
    assert "class_uid: True is not supported" in validate_ocsf({"class_uid": True})[0]
    assert "class_uid: [2004] is not supported" in validate_ocsf({"class_uid": [2004]})[0]


def test_validate_ocsf_reports_every_missing_required_attribute() -> None:
    problems = validate_ocsf({"class_uid": 2004})

    assert sorted(problems) == sorted(
        f"{name}: required attribute is missing"
        for name in (
            "activity_id",
            "category_uid",
            "metadata",
            "severity_id",
            "time",
            "type_uid",
            "finding_info",
        )
    )


def test_every_class_requires_the_attributes_of_the_vendored_schema() -> None:
    for class_uid, name in CLASS_NAMES.items():
        required = set(SCHEMA["classes"][name]["required"])
        problems = validate_ocsf({"class_uid": class_uid})
        missing = {p.split(":")[0] for p in problems if p.endswith("required attribute is missing")}

        assert missing == required - {"class_uid"}


def test_enum_ids_in_validate_ocsf_match_the_vendored_schema() -> None:
    for class_uid, name in CLASS_NAMES.items():
        spec = ocsf._SPECS[class_uid]
        enums = SCHEMA["classes"][name]["enums"]

        assert sorted(spec.activity_ids) == enums["activity_id"]
        assert enums["severity_id"] == sorted(ocsf._SEVERITY_IDS)
        assert enums["category_uid"] == [spec.cls.category_uid]
    assert SCHEMA["classes"]["detection_finding"]["enums"]["status_id"] == sorted(
        ocsf._FINDING_STATUS_IDS
    )
    assert SCHEMA["classes"]["authentication"]["enums"]["status_id"] == sorted(
        ocsf._EVENT_STATUS_IDS
    )
    assert SCHEMA["objects"]["analytic"]["enums"]["type_id"] == sorted(ocsf._ANALYTIC_TYPE_IDS)
    assert SCHEMA["classes"]["detection_finding"]["enums"]["risk_level_id"] == sorted(
        ocsf._RISK_LEVEL_IDS
    )
    assert list(ocsf._EVIDENCE_KEYS) == SCHEMA["objects"]["evidences"]["at_least_one"]
    assert list(ocsf._ENDPOINT_KEYS) == SCHEMA["objects"]["network_endpoint"]["at_least_one"]


def test_validate_ocsf_file_names_the_record_with_the_problem(tmp_path: Path) -> None:
    good = event_to_ocsf(make_plain())
    bad = copy.deepcopy(good)
    bad["severity_id"] = 42
    path = tmp_path / "mixed.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in (good, bad)) + "\n", encoding="utf-8")

    problems = validate_ocsf_file(path)

    assert len(problems) == 1
    assert problems[0].startswith("record 2: severity_id: 42 is not one of")


def test_validate_ocsf_file_raises_on_a_line_that_is_not_json(tmp_path: Path) -> None:
    path = tmp_path / "broken.jsonl"
    path.write_text("{not json}\n", encoding="utf-8")

    with pytest.raises(JsonlError, match=r"broken\.jsonl:1"):
        validate_ocsf_file(path)

    with pytest.raises(OSError):  # noqa: PT011
        validate_ocsf_file(tmp_path / "missing.jsonl")
