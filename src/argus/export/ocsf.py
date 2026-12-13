"""Convert Argus events and alerts to OCSF records (ARG-69: FR-RPT-06, AT-22).

OCSF (Open Cybersecurity Schema Framework) is an open, vendor-neutral format for
security telemetry. This module is an optional export: the rest of Argus never
imports it. It reads nothing and keeps no state; every function takes Argus
objects and returns plain dictionaries (or writes a JSON Lines file).

Pinned schema: OCSF 1.10.0 (``OCSF_VERSION``), checked against schema.ocsf.io.
In every class, ``type_uid = class_uid * 100 + activity_id``.

What is produced:

    Alert  ->  Detection Finding   class_uid 2004, category 2 (Findings),
                                   activity 1 (Create), type_uid 200401
    Event  ->  Authentication      class_uid 3002, category 3, activity 1 (Logon),
                                   for SSH logins that name a user
               HTTP Activity       class_uid 4002, category 4, activity from the
                                   method (GET 3, POST 6, ...), for web access logs
               Base Event          class_uid 0, category 0, activity 99 (Other),
                                   for every other event (for example syslog lines)

Anomaly explanations (ARG-72): the top features of an anomaly alert go to the Detection
Finding's own ``anomaly_analyses`` attribute (Anomaly Analysis objects of OCSF 1.10.0).
One analysis targets the alert's source (``analysis_targets``), lists one ``anomalies``
entry per feature (the observed value, with the human sentence as ``observed_pattern``)
and one ``baselines`` entry per feature (the normal value). OCSF observations hold text
values only, so the exact numbers (deviation, ratio, model weight) are also kept under
``unmapped.argus.explanation``, in the same form as ``alerts.enriched.jsonl``.

Design rules:
    * Only attributes that exist in the pinned schema are written, and every
      attribute the schema marks as required is filled. ``metadata.profiles`` is
      left empty on purpose: profiles add required attributes (for example
      ``cloud`` and ``osint`` on a Detection Finding) that Argus cannot fill.
    * Nothing is invented. Values Argus does not have (an ATT&CK version, an ASN
      number, a vendor-side id) are left out. Argus fields without an OCSF
      attribute are kept under ``unmapped``.
    * ``time`` is epoch milliseconds. A finding's ``time`` is when the alert was
      created; the time range of its events is ``start_time`` and ``end_time``.
    * The output is deterministic: fixed key order, compact JSON, UTF-8 with LF
      line ends, written atomically (through ``write_jsonl``). The same input gives
      a byte-identical file on Windows and on Linux.
    * Log text is untrusted. It is only ever stored as JSON string values (the
      JSON encoder escapes quotes, control characters and line breaks) and lone
      UTF-16 surrogates, which UTF-8 cannot hold, are replaced by U+FFFD.

``validate_ocsf`` checks a record against the required attributes, enum values
and "at least one of" rules of the classes above (AT-22). It needs no network.
"""

from __future__ import annotations

import importlib.metadata
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeGuard

from argus.export.jsonl import PathLike, iter_jsonl, write_jsonl
from argus.models.schema import (
    Alert,
    DetectionType,
    Event,
    FeatureContribution,
    MitreTechnique,
    Outcome,
    Severity,
)

__all__ = [
    "MAX_EVIDENCE_EVENTS",
    "OCSF_VERSION",
    "PRODUCT_NAME",
    "PRODUCT_VENDOR",
    "PRODUCT_VERSION",
    "alert_to_ocsf",
    "event_to_ocsf",
    "validate_ocsf",
    "validate_ocsf_file",
    "write_ocsf_alerts",
    "write_ocsf_events",
]

Record = dict[str, Any]

OCSF_VERSION = "1.10.0"
PRODUCT_NAME = "Argus"
PRODUCT_VENDOR = "Argus Project"

# A finding lists at most this many contributing events as evidence. The ids of
# all of them are always kept under ``unmapped.argus.event_ids``.
MAX_EVIDENCE_EVENTS = 100


def _read_product_version() -> str:
    """The installed package version, or "unknown" when Argus is not installed."""
    try:
        return importlib.metadata.version("argus")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


PRODUCT_VERSION = _read_product_version()

# ---------------------------------------------------------------------------
# SCHEMA CONSTANTS (OCSF 1.10.0)
# ---------------------------------------------------------------------------
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SURROGATES = re.compile("[\ud800-\udfff]")
_ABSOLUTE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")
_ATTACK_URL = "https://attack.mitre.org"


@dataclass(frozen=True, slots=True)
class _Class:
    """One OCSF event class: its ids and names."""

    class_uid: int
    class_name: str
    category_uid: int
    category_name: str


_DETECTION_FINDING = _Class(2004, "Detection Finding", 2, "Findings")
_AUTHENTICATION = _Class(3002, "Authentication", 3, "Identity & Access Management")
_HTTP_ACTIVITY = _Class(4002, "HTTP Activity", 4, "Network Activity")
_BASE_EVENT = _Class(0, "Base Event", 0, "Uncategorized")

# activity_id values and captions that Argus can produce
_ACTIVITY_CREATE = (1, "Create")  # Detection Finding
_ACTIVITY_LOGON = (1, "Logon")  # Authentication
_ACTIVITY_OTHER = (99, "Other")  # Base Event and unknown HTTP methods

# HTTP Activity activity_id by method (the ids of the pinned schema). Any other
# method is "Other" (99); the method itself is still written to http_method.
_HTTP_ACTIVITY_BY_METHOD = {
    "CONNECT": (1, "Connect"),
    "DELETE": (2, "Delete"),
    "GET": (3, "Get"),
    "HEAD": (4, "Head"),
    "OPTIONS": (5, "Options"),
    "POST": (6, "Post"),
    "PUT": (7, "Put"),
    "TRACE": (8, "Trace"),
    "PATCH": (9, "Patch"),
}

_SEVERITY_INFORMATIONAL = (1, "Informational")
_SEVERITY = {
    Severity.LOW: (2, "Low"),
    Severity.MEDIUM: (3, "Medium"),
    Severity.HIGH: (4, "High"),
    Severity.CRITICAL: (5, "Critical"),
}
_RISK_LEVEL = {
    Severity.LOW: (1, "Low"),
    Severity.MEDIUM: (2, "Medium"),
    Severity.HIGH: (3, "High"),
    Severity.CRITICAL: (4, "Critical"),
}
_STATUS_NEW = (1, "New")  # Detection Finding status
_STATUS = {  # Authentication, HTTP Activity and Base Event status
    Outcome.SUCCESS: (1, "Success"),
    Outcome.FAILURE: (2, "Failure"),
    Outcome.UNKNOWN: (0, "Unknown"),
}
_ANALYTIC_TYPE = {  # analytic.type_id
    DetectionType.RULE: (1, "Rule"),
    DetectionType.ANOMALY: (3, "Statistical"),
}
_DEVICE_TYPE_UNKNOWN = (0, "Unknown")

# observable.type_id values
_OBS_HOSTNAME = (1, "Hostname")
_OBS_IP = (2, "IP Address")
_OBS_USER = (4, "User Name")
_OBS_USER_AGENT = (16, "HTTP User-Agent")


# ---------------------------------------------------------------------------
# SMALL HELPERS
# ---------------------------------------------------------------------------
def _text(value: str) -> str:
    """Replace lone UTF-16 surrogates (not encodable as UTF-8) with U+FFFD."""
    return _SURROGATES.sub("\ufffd", value)


def _clean(value: str | None) -> str | None:
    """Safe text, or None when the value is missing or only blanks."""
    if value is None or not value.strip():
        return None
    return _text(value)


def _epoch_ms(ts: datetime) -> int:
    """Epoch milliseconds of an aware datetime, using integer arithmetic only."""
    delta = ts - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _iso_utc(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _metadata(*, uid: str | None = None, log_name: str | None = None) -> Record:
    """metadata: the pinned schema version and the Argus product (both required)."""
    metadata: Record = {
        "version": OCSF_VERSION,
        "product": {
            "name": PRODUCT_NAME,
            "vendor_name": PRODUCT_VENDOR,
            "version": PRODUCT_VERSION,
        },
    }
    if uid is not None:
        metadata["uid"] = uid
    if log_name is not None:
        metadata["log_name"] = log_name
    return metadata


def _observables(items: Iterable[tuple[str | None, tuple[int, str], str | None]]) -> list[Record]:
    """Build observables from (attribute path, (type_id, type), value); skip empty values."""
    result: list[Record] = []
    for name, (type_id, type_name), value in items:
        if value is None:
            continue
        observable: Record = {}
        if name is not None:
            observable["name"] = name
        observable.update({"type_id": type_id, "type": type_name, "value": value})
        result.append(observable)
    return result


def _count(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a whole number >= 0 (got {value!r})")
    return value


# ---------------------------------------------------------------------------
# ALERT -> DETECTION FINDING
# ---------------------------------------------------------------------------
def _attacks(mitre: MitreTechnique) -> list[Record]:
    """finding_info.attacks. A sub-technique (T1110.001) is split from its technique."""
    tactic: Record = {
        "name": _text(mitre.tactic_name),
        "uid": mitre.tactic_id,
        "src_url": f"{_ATTACK_URL}/tactics/{mitre.tactic_id}/",
    }
    parent, dot, number = mitre.technique_id.partition(".")
    technique_url = f"{_ATTACK_URL}/techniques/{parent}/"
    if not dot:
        technique: Record = {
            "name": _text(mitre.technique_name),
            "uid": parent,
            "src_url": technique_url,
        }
        return [{"tactic": tactic, "technique": technique}]
    # Argus stores one technique name. For T1110.001 it is the sub-technique's
    # name, so the parent technique is given by id only.
    sub_technique: Record = {
        "name": _text(mitre.technique_name),
        "uid": mitre.technique_id,
        "src_url": f"{technique_url}{number}/",
    }
    return [
        {
            "tactic": tactic,
            "technique": {"uid": parent, "src_url": technique_url},
            "sub_technique": sub_technique,
        }
    ]


def _src_endpoint(event: Event, used: set[str]) -> Record | None:
    if event.source_ip is None:
        return None
    used.add("source_ip")
    endpoint: Record = {"ip": event.source_ip}
    if event.source_port is not None:
        used.add("source_port")
        endpoint["port"] = event.source_port
    return endpoint


def _dst_endpoint(event: Event, used: set[str]) -> Record | None:
    """The host the event happened on: its address, its name and the port."""
    endpoint: Record = {}
    if event.destination_ip is not None:
        used.add("destination_ip")
        endpoint["ip"] = event.destination_ip
    hostname = _clean(event.host_hostname)
    if hostname is not None:
        used.add("host_hostname")
        endpoint["hostname"] = hostname
    if not endpoint:
        return None  # a port alone is not an endpoint in OCSF
    if event.destination_port is not None:
        used.add("destination_port")
        endpoint["port"] = event.destination_port
    return endpoint


def _http_request(event: Event, used: set[str]) -> Record | None:
    request: Record = {}
    method = _clean(event.http_method)
    if method is not None:
        used.add("http_method")
        request["http_method"] = method
    url = _clean(event.url_original)
    if url is not None:
        used.add("url_original")
        request["url"] = _url(url)
    agent = _clean(event.user_agent)
    if agent is not None:
        used.add("user_agent")
        request["user_agent"] = agent
    return request or None


def _url(url: str) -> Record:
    """A full URL goes to url_string; a request target (/a?b=1) is split into path and query."""
    if _ABSOLUTE_URL.match(url):
        return {"url_string": url}
    path, mark, query = url.partition("?")
    result: Record = {"path": path or url}
    if mark and path:
        result["query_string"] = query
    return result


def _http_response(event: Event, used: set[str]) -> Record | None:
    if event.http_status_code is None:
        return None
    used.add("http_status_code")
    return {"code": event.http_status_code}


def _evidence_for(event: Event) -> Record:
    """One evidences entry: the event as the detection saw it."""
    ignored: set[str] = set()
    data: Record = {
        "timestamp": _iso_utc(event.timestamp),
        "action": _text(event.action),
        "outcome": event.outcome.value,
    }
    original = _clean(event.original)
    if original is not None:
        data["original"] = original
    evidence: Record = {"uid": event.id, "name": _text(event.dataset), "data": data}
    for key, value in (
        ("src_endpoint", _src_endpoint(event, ignored)),
        ("dst_endpoint", _dst_endpoint(event, ignored)),
        ("http_request", _http_request(event, ignored)),
        ("http_response", _http_response(event, ignored)),
    ):
        if value is not None:
            evidence[key] = value
    user = _clean(event.user_name)
    if user is not None:
        evidence["user"] = {"name": user}
    return evidence


def _entities_evidence(alert: Alert) -> Record | None:
    """The alert's own entities (source with GeoIP data, user, host) as one evidence entry."""
    entities: Record = {}
    if alert.source_ip is not None:
        source: Record = {"ip": alert.source_ip}
        if alert.geo_country_iso is not None:
            source["location"] = {"country": alert.geo_country_iso}
        as_org = _clean(alert.as_org_name)
        if as_org is not None:
            source["autonomous_system"] = {"name": as_org}
        entities["src_endpoint"] = source
    user = _clean(alert.user_name)
    if user is not None:
        entities["user"] = {"name": user}
    host = _clean(alert.host_hostname)
    if host is not None:
        entities["device"] = {
            "hostname": host,
            "type_id": _DEVICE_TYPE_UNKNOWN[0],
            "type": _DEVICE_TYPE_UNKNOWN[1],
        }
    if not entities:
        return None
    return {"name": "Alert entities", **entities}


def _number_text(value: float) -> str:
    """An observation value: OCSF observations are strings ("42", "1.2")."""
    return str(int(value)) if value.is_integer() else f"{value:.6g}"


def _anomaly_analyses(alert: Alert) -> list[Record]:
    """The ``anomaly_analyses`` of a Detection Finding (ARG-72).

    One Anomaly Analysis for the alert: its target is the source IP (or the model when
    the alert has none), then one anomaly and one baseline per explained feature.
    """
    target: Record = (
        {"name": alert.source_ip, "type": "Source IP"}
        if alert.source_ip is not None
        else {"name": _text(alert.rule_id), "type": "Detector"}
    )
    anomalies: list[Record] = []
    baselines: list[Record] = []
    for item in alert.explanation:
        feature = _text(item.feature)
        anomalies.append(
            {
                "observation_parameter": feature,
                "observation_type": "Observed value",
                "observations": [{"value": _number_text(item.value)}],
                "observed_pattern": _text(item.summary),
            }
        )
        baselines.append(
            {
                "observation_parameter": feature,
                "observation_type": "Baseline value",
                "observations": [{"value": _number_text(item.baseline)}],
            }
        )
    return [{"analysis_targets": [target], "anomalies": anomalies, "baselines": baselines}]


def _explanation_data(items: Iterable[FeatureContribution]) -> list[Record]:
    """The exact explanation numbers kept under ``unmapped.argus.explanation``."""
    data: list[Record] = []
    for item in items:
        entry = item.to_dict()
        entry["feature"] = _text(item.feature)
        entry["summary"] = _text(item.summary)
        data.append(entry)
    return data


def alert_to_ocsf(alert: Alert, *, duplicate_count: int = 0) -> Record:
    """Convert one alert to an OCSF Detection Finding (class 2004).

    ``duplicate_count`` is ``argus.duplicate_count`` from ``argus analyze``: how
    many later repeats were merged into this alert. When it is above 0 the
    finding gets ``count = 1 + duplicate_count``.
    """
    repeats = _count(duplicate_count, "duplicate_count")
    severity_id, severity = _SEVERITY[alert.severity]
    risk_level_id, risk_level = _RISK_LEVEL[alert.severity]
    analytic_id, analytic_type = _ANALYTIC_TYPE[alert.detection_type]
    activity_id, activity_name = _ACTIVITY_CREATE
    status_id, status = _STATUS_NEW

    analytic: Record = {
        "uid": _text(alert.rule_id),
        "name": _text(alert.rule_name),
        "type_id": analytic_id,
        "type": analytic_type,
    }
    description = _clean(alert.rule_description)
    if description is not None:
        analytic["desc"] = description
    analytic["category"] = _text(alert.ruleset)

    finding_info: Record = {"uid": _text(alert.id), "title": _text(alert.rule_name)}
    if description is not None:
        finding_info["desc"] = description
    finding_info.update(
        {
            "types": [alert.detection_type.value],
            "created_time": _epoch_ms(alert.timestamp),
            "first_seen_time": _epoch_ms(alert.start),
            "last_seen_time": _epoch_ms(alert.end),
            "analytic": analytic,
        }
    )
    if alert.mitre is not None:
        finding_info["attacks"] = _attacks(alert.mitre)

    evidences: list[Record] = []
    entities = _entities_evidence(alert)
    if entities is not None:
        evidences.append(entities)
    shown = alert.events[:MAX_EVIDENCE_EVENTS]
    evidences.extend(_evidence_for(event) for event in shown)

    argus_info: Record = {
        "ruleset": _text(alert.ruleset),
        "dedup_key": alert.dedup_key,
        "duplicate_count": repeats,
        "event_count": alert.event_count,
        "event_ids": [_text(event.id) for event in alert.events],
    }
    if len(shown) < alert.event_count:
        argus_info["evidence_events_omitted"] = alert.event_count - len(shown)
    if alert.explanation:
        argus_info["explanation"] = _explanation_data(alert.explanation)

    record: Record = {
        "activity_id": activity_id,
        "activity_name": activity_name,
        "category_uid": _DETECTION_FINDING.category_uid,
        "category_name": _DETECTION_FINDING.category_name,
        "class_uid": _DETECTION_FINDING.class_uid,
        "class_name": _DETECTION_FINDING.class_name,
        "type_uid": _DETECTION_FINDING.class_uid * 100 + activity_id,
        "type_name": f"{_DETECTION_FINDING.class_name}: {activity_name}",
        "time": _epoch_ms(alert.timestamp),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "is_alert": True,
        "risk_score": alert.score,
        "risk_level_id": risk_level_id,
        "risk_level": risk_level,
        "message": _text(alert.rule_description.strip() or alert.rule_name),
        "start_time": _epoch_ms(alert.start),
        "end_time": _epoch_ms(alert.end),
    }
    if repeats > 0:
        record["count"] = 1 + repeats
    record["finding_info"] = finding_info
    record["evidences"] = evidences
    if alert.explanation:
        record["anomaly_analyses"] = _anomaly_analyses(alert)
    observables = _observables(
        (
            (None, _OBS_IP, alert.source_ip),
            (None, _OBS_USER, _clean(alert.user_name)),
            (None, _OBS_HOSTNAME, _clean(alert.host_hostname)),
        )
    )
    if observables:
        record["observables"] = observables
    record["metadata"] = _metadata()
    record["unmapped"] = {"argus": argus_info}
    return record


# ---------------------------------------------------------------------------
# EVENT -> AUTHENTICATION, HTTP ACTIVITY OR BASE EVENT
# ---------------------------------------------------------------------------
# Event fields that have no OCSF attribute in the chosen class are listed here, in
# this order, under ``unmapped``.
_UNMAPPED_FIELDS = (
    "category",
    "type",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "user_name",
    "host_hostname",
    "process_name",
    "process_pid",
    "log_level",
    "http_method",
    "url_original",
    "http_status_code",
    "user_agent",
)


def _unmapped(event: Event, used: set[str]) -> Record:
    """dataset, action and every Event field that the chosen class did not take."""
    unmapped: Record = {"dataset": _text(event.dataset), "action": _text(event.action)}
    for name in _UNMAPPED_FIELDS:
        if name in used:
            continue
        value = getattr(event, name)
        if isinstance(value, str):
            value = _clean(value)
        if value is None or value == []:
            continue
        unmapped[name] = value
    return unmapped


def _event_record(
    event: Event,
    cls: _Class,
    activity: tuple[int, str],
    body: Record,
    used: set[str],
    observables: Iterable[tuple[str | None, tuple[int, str], str | None]],
    *,
    activity_name: str | None = None,
    caption: str | None = None,
) -> Record:
    """The attributes every event class shares, around the class-specific ``body``."""
    activity_id, default_name = activity
    name = default_name if activity_name is None else activity_name
    status_id, status = _STATUS[event.outcome]
    severity_id, severity = _SEVERITY_INFORMATIONAL
    record: Record = {
        "activity_id": activity_id,
        "activity_name": name,
        "category_uid": cls.category_uid,
        "category_name": cls.category_name,
        "class_uid": cls.class_uid,
        "class_name": cls.class_name,
        "type_uid": cls.class_uid * 100 + activity_id,
        "type_name": f"{cls.class_name}: {caption or default_name}",
        "time": _epoch_ms(event.timestamp),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
    }
    message = _clean(event.message)
    if message is not None:
        record["message"] = message
    record.update(body)
    found = _observables(observables)
    if found:
        record["observables"] = found
    original = _clean(event.original)
    if original is not None:
        record["raw_data"] = original
    record["metadata"] = _metadata(uid=_text(event.id), log_name=_text(event.dataset))
    record["unmapped"] = _unmapped(event, used)
    return record


def _is_authentication(event: Event) -> bool:
    return (event.action == "ssh_login" or "authentication" in event.category) and _clean(
        event.user_name
    ) is not None


def _authentication(event: Event) -> Record:
    used: set[str] = {"user_name"}
    body: Record = {"user": {"name": _clean(event.user_name)}}
    service = _clean(event.process_name)
    if service is not None:
        used.add("process_name")
    else:
        service = "ssh" if event.action == "ssh_login" else _text(event.action)
    body["service"] = {"name": service}
    source = _src_endpoint(event, used)
    if source is not None:
        body["src_endpoint"] = source
    destination = _dst_endpoint(event, used)
    if destination is not None:
        body["dst_endpoint"] = destination
    observables = (
        ("src_endpoint.ip", _OBS_IP, source["ip"] if source else None),
        ("user.name", _OBS_USER, _clean(event.user_name)),
        (
            "dst_endpoint.hostname",
            _OBS_HOSTNAME,
            destination.get("hostname") if destination else None,
        ),
    )
    return _event_record(event, _AUTHENTICATION, _ACTIVITY_LOGON, body, used, observables)


def _is_web(event: Event) -> bool:
    """A web access log that has something to put in http_request or http_response."""
    if event.action != "http_request" and "web" not in event.category:
        return False
    ignored: set[str] = set()
    return _http_request(event, ignored) is not None or _http_response(event, ignored) is not None


def _http_activity(event: Event) -> Record:
    used: set[str] = set()
    body: Record = {}
    source = _src_endpoint(event, used)
    if source is not None:
        body["src_endpoint"] = source
    destination = _dst_endpoint(event, used)
    if destination is not None:
        body["dst_endpoint"] = destination
    request = _http_request(event, used)
    if request is not None:
        body["http_request"] = request
    response = _http_response(event, used)
    if response is not None:
        body["http_response"] = response
    method = _clean(event.http_method)
    activity = _HTTP_ACTIVITY_BY_METHOD.get(method.upper() if method else "", _ACTIVITY_OTHER)
    observables = (
        ("src_endpoint.ip", _OBS_IP, source["ip"] if source else None),
        (
            "dst_endpoint.hostname",
            _OBS_HOSTNAME,
            destination.get("hostname") if destination else None,
        ),
        (
            "http_request.user_agent",
            _OBS_USER_AGENT,
            request.get("user_agent") if request else None,
        ),
    )
    return _event_record(event, _HTTP_ACTIVITY, activity, body, used, observables)


def _base_event(event: Event) -> Record:
    """Fallback: the event keeps its message and raw line; the rest goes to ``unmapped``."""
    action = _clean(event.action)
    return _event_record(
        event,
        _BASE_EVENT,
        _ACTIVITY_OTHER,
        {},
        set(),
        (),
        activity_name=action,
    )


def event_to_ocsf(event: Event) -> Record:
    """Convert one event to the OCSF class that fits it.

    * SSH logins (and other authentication events) that name a user: Authentication.
    * Web access logs with a method, a URL, a user agent or a status code: HTTP Activity.
    * Everything else: Base Event, with the original line in ``raw_data``.
    """
    if _is_authentication(event):
        return _authentication(event)
    if _is_web(event):
        return _http_activity(event)
    return _base_event(event)


# ---------------------------------------------------------------------------
# WRITING
# ---------------------------------------------------------------------------
def write_ocsf_alerts(
    path: PathLike,
    alerts: Iterable[Alert],
    *,
    duplicate_counts: Mapping[str, int] | None = None,
) -> int:
    """Write one Detection Finding per line (atomically). Returns the count.

    ``duplicate_counts`` maps an alert id to its ``argus.duplicate_count``.
    """
    counts = duplicate_counts or {}
    return write_jsonl(
        path,
        (alert_to_ocsf(alert, duplicate_count=counts.get(alert.id, 0)) for alert in alerts),
    )


def write_ocsf_events(path: PathLike, events: Iterable[Event]) -> int:
    """Write one OCSF record per event (atomically). Returns the count."""
    return write_jsonl(path, (event_to_ocsf(event) for event in events))


# ---------------------------------------------------------------------------
# VALIDATION (AT-22)
# ---------------------------------------------------------------------------
# The required attributes, enum ids and "at least one of" rules of OCSF 1.10.0
# for the four classes above, copied from schema.ocsf.io (no profiles).
_COMMON_REQUIRED = ("activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time")
_SEVERITY_IDS = frozenset({0, 1, 2, 3, 4, 5, 6, 99})
_FINDING_STATUS_IDS = frozenset({0, 1, 2, 3, 4, 5, 6, 99})
_EVENT_STATUS_IDS = frozenset({0, 1, 2, 99})
_RISK_LEVEL_IDS = frozenset({0, 1, 2, 3, 4, 99})
_ANALYTIC_TYPE_IDS = frozenset(range(12)) | {99}
_ENDPOINT_KEYS = (
    "ip",
    "mac",
    "uid",
    "name",
    "hostname",
    "svc_name",
    "instance_uid",
    "interface_uid",
    "interface_name",
    "domain",
)
_EVIDENCE_KEYS = (
    "actor",
    "ai_agent",
    "api",
    "connection_info",
    "data",
    "database",
    "databucket",
    "device",
    "dst_endpoint",
    "email",
    "file",
    "process",
    "query",
    "src_endpoint",
    "url",
    "user",
    "job",
    "script",
    "reg_key",
    "reg_value",
    "win_service",
)


@dataclass(frozen=True, slots=True)
class _Spec:
    """What a record of one class must contain."""

    cls: _Class
    activity_ids: frozenset[int]
    required: tuple[str, ...]


_SPECS = {
    spec.cls.class_uid: spec
    for spec in (
        _Spec(
            _DETECTION_FINDING,
            frozenset({0, 1, 2, 3, 99}),
            (*_COMMON_REQUIRED, "type_uid", "finding_info"),
        ),
        _Spec(
            _AUTHENTICATION,
            frozenset(range(8)) | {99},
            (*_COMMON_REQUIRED, "type_uid", "user"),
        ),
        _Spec(
            _HTTP_ACTIVITY,
            frozenset(range(41)) | {99},
            (*_COMMON_REQUIRED, "type_uid"),
        ),
        _Spec(_BASE_EVENT, frozenset({0, 99}), (*_COMMON_REQUIRED, "type_uid")),
    )
}


def _is_int(value: object) -> TypeGuard[int]:
    return type(value) is int


def _member(
    problems: list[str], where: Mapping[str, Any], key: str, allowed: Iterable[int]
) -> None:
    """When `key` is present, its value must be an integer from `allowed`."""
    if key not in where:
        return
    value = where[key]
    options = sorted(allowed)
    if not _is_int(value) or value not in options:
        problems.append(f"{key}: {value!r} is not one of {options}")


def _object(problems: list[str], value: object, path: str) -> Mapping[str, Any] | None:
    if isinstance(value, dict):
        return value
    problems.append(f"{path}: must be an object")
    return None


def _at_least_one(
    problems: list[str], where: Mapping[str, Any], path: str, names: Iterable[str]
) -> None:
    options = list(names)
    if not any(name in where for name in options):
        problems.append(f"{path}: needs at least one of {options}")


def _check_endpoint(problems: list[str], value: object, path: str) -> None:
    endpoint = _object(problems, value, path)
    if endpoint is not None:
        _at_least_one(problems, endpoint, path, _ENDPOINT_KEYS)


def _check_user(problems: list[str], value: object, path: str) -> None:
    user = _object(problems, value, path)
    if user is not None:
        _at_least_one(problems, user, path, ("account", "name", "uid"))


def _check_http_request(problems: list[str], value: object, path: str) -> None:
    request = _object(problems, value, path)
    if request is not None and "url" in request:
        url = _object(problems, request["url"], f"{path}.url")
        if url is not None:
            _at_least_one(problems, url, f"{path}.url", ("url_string", "path"))


def _check_http_response(problems: list[str], value: object, path: str) -> None:
    response = _object(problems, value, path)
    if response is not None and not _is_int(response.get("code")):
        problems.append(f"{path}.code: required, must be an integer")


def _check_metadata(problems: list[str], value: object) -> None:
    metadata = _object(problems, value, "metadata")
    if metadata is None:
        return
    if metadata.get("version") != OCSF_VERSION:
        problems.append(
            f"metadata.version: must be {OCSF_VERSION!r}, got {metadata.get('version')!r}"
        )
    if "product" not in metadata:
        problems.append("metadata.product: required attribute is missing")
        return
    product = _object(problems, metadata["product"], "metadata.product")
    if product is not None:
        _at_least_one(problems, product, "metadata.product", ("name", "uid"))


def _check_observables(problems: list[str], value: object) -> None:
    if not isinstance(value, list):
        problems.append("observables: must be a list")
        return
    for index, item in enumerate(value):
        observable = _object(problems, item, f"observables[{index}]")
        if observable is not None and not _is_int(observable.get("type_id")):
            problems.append(f"observables[{index}].type_id: required, must be an integer")


def _check_attack(problems: list[str], value: object, path: str) -> None:
    attack = _object(problems, value, path)
    if attack is not None:
        _at_least_one(problems, attack, path, ("tactic", "technique", "sub_technique"))


def _check_evidence(problems: list[str], value: object, path: str) -> None:
    evidence = _object(problems, value, path)
    if evidence is None:
        return
    _at_least_one(problems, evidence, path, _EVIDENCE_KEYS)
    for key in ("src_endpoint", "dst_endpoint"):
        if key in evidence:
            _check_endpoint(problems, evidence[key], f"{path}.{key}")
    if "user" in evidence:
        _check_user(problems, evidence["user"], f"{path}.user")
    if "http_request" in evidence:
        _check_http_request(problems, evidence["http_request"], f"{path}.http_request")
    if "http_response" in evidence:
        _check_http_response(problems, evidence["http_response"], f"{path}.http_response")


def _check_observations(problems: list[str], value: object, path: str) -> None:
    if not isinstance(value, list):
        problems.append(f"{path}: required, must be a list")
        return
    for index, item in enumerate(value):
        observation = _object(problems, item, f"{path}[{index}]")
        if observation is not None and not isinstance(observation.get("value"), str):
            problems.append(f"{path}[{index}].value: required, must be a string")


def _check_anomaly_list(problems: list[str], value: object, path: str) -> None:
    """Anomaly and Baseline objects: observation_parameter and observations are required."""
    if not isinstance(value, list):
        problems.append(f"{path}: must be a list")
        return
    for index, item in enumerate(value):
        entry = _object(problems, item, f"{path}[{index}]")
        if entry is None:
            continue
        parameter = entry.get("observation_parameter")
        if not isinstance(parameter, str) or not parameter:
            problems.append(f"{path}[{index}].observation_parameter: required, must be a string")
        _check_observations(problems, entry.get("observations"), f"{path}[{index}].observations")


def _check_anomaly_analyses(problems: list[str], value: object) -> None:
    """Anomaly Analysis: analysis_targets (each with a name) and anomalies are required."""
    if not isinstance(value, list):
        problems.append("anomaly_analyses: must be a list")
        return
    for index, item in enumerate(value):
        path = f"anomaly_analyses[{index}]"
        analysis = _object(problems, item, path)
        if analysis is None:
            continue
        targets = analysis.get("analysis_targets")
        if not isinstance(targets, list):
            problems.append(f"{path}.analysis_targets: required, must be a list")
        else:
            for number, target in enumerate(targets):
                found = _object(problems, target, f"{path}.analysis_targets[{number}]")
                if found is not None and not isinstance(found.get("name"), str):
                    problems.append(
                        f"{path}.analysis_targets[{number}].name: required, must be a string"
                    )
        if "anomalies" not in analysis:
            problems.append(f"{path}.anomalies: required attribute is missing")
        else:
            _check_anomaly_list(problems, analysis["anomalies"], f"{path}.anomalies")
        if "baselines" in analysis:
            _check_anomaly_list(problems, analysis["baselines"], f"{path}.baselines")


def _check_finding(problems: list[str], record: Mapping[str, Any]) -> None:
    _member(problems, record, "status_id", _FINDING_STATUS_IDS)
    _member(problems, record, "risk_level_id", _RISK_LEVEL_IDS)
    info = (
        _object(problems, record["finding_info"], "finding_info")
        if "finding_info" in record
        else None
    )
    if info is not None:
        uid = info.get("uid")
        if not isinstance(uid, str) or not uid:
            problems.append("finding_info.uid: required, must be a non-empty string")
        analytic = info.get("analytic")
        if analytic is not None:
            found = _object(problems, analytic, "finding_info.analytic")
            if found is not None:
                _member(problems, found, "type_id", _ANALYTIC_TYPE_IDS)
                if "type_id" not in found:
                    problems.append("finding_info.analytic.type_id: required attribute is missing")
                _at_least_one(problems, found, "finding_info.analytic", ("name", "uid"))
        attacks = info.get("attacks", [])
        if not isinstance(attacks, list):
            problems.append("finding_info.attacks: must be a list")
        else:
            for index, attack in enumerate(attacks):
                _check_attack(problems, attack, f"finding_info.attacks[{index}]")
    evidences = record.get("evidences", [])
    if not isinstance(evidences, list):
        problems.append("evidences: must be a list")
    else:
        for index, evidence in enumerate(evidences):
            _check_evidence(problems, evidence, f"evidences[{index}]")
    if "anomaly_analyses" in record:
        _check_anomaly_analyses(problems, record["anomaly_analyses"])


def _check_authentication(problems: list[str], record: Mapping[str, Any]) -> None:
    if "user" in record:
        _check_user(problems, record["user"], "user")
    _at_least_one(problems, record, "record", ("service", "dst_endpoint"))
    if "service" in record:
        service = _object(problems, record["service"], "service")
        if service is not None:
            _at_least_one(problems, service, "service", ("name", "uid"))
    for key in ("src_endpoint", "dst_endpoint"):
        if key in record:
            _check_endpoint(problems, record[key], key)


def _check_http(problems: list[str], record: Mapping[str, Any]) -> None:
    _at_least_one(problems, record, "record", ("http_request", "http_response"))
    if "http_request" in record:
        _check_http_request(problems, record["http_request"], "http_request")
    if "http_response" in record:
        _check_http_response(problems, record["http_response"], "http_response")
    for key in ("src_endpoint", "dst_endpoint"):
        if key in record:
            _check_endpoint(problems, record[key], key)


def validate_ocsf(record: object) -> list[str]:
    """Check one record against the required attributes and enums of its class.

    Returns the problems found, one short text each; an empty list means the record
    is valid. Supported classes: 2004, 3002, 4002 and 0. This checks what OCSF
    requires, not every optional attribute.
    """
    if not isinstance(record, dict):
        return ["record: must be a JSON object"]
    class_uid = record.get("class_uid")
    spec = _SPECS.get(class_uid) if _is_int(class_uid) else None
    if spec is None:
        return [f"class_uid: {class_uid!r} is not supported (expected one of {sorted(_SPECS)})"]

    problems = [
        f"{name}: required attribute is missing" for name in spec.required if name not in record
    ]
    _member(problems, record, "category_uid", (spec.cls.category_uid,))
    _member(problems, record, "activity_id", spec.activity_ids)
    _member(problems, record, "severity_id", _SEVERITY_IDS)
    activity_id = record.get("activity_id")
    if _is_int(activity_id) and "type_uid" in record:
        expected = spec.cls.class_uid * 100 + activity_id
        if record["type_uid"] != expected:
            problems.append(f"type_uid: must be class_uid * 100 + activity_id = {expected}")
    if "time" in record and (not _is_int(record["time"]) or record["time"] < 0):
        problems.append("time: must be epoch milliseconds (an integer >= 0)")
    if "metadata" in record:
        _check_metadata(problems, record["metadata"])
    if "observables" in record:
        _check_observables(problems, record["observables"])

    if spec.cls is _DETECTION_FINDING:
        _check_finding(problems, record)
        return problems
    _member(problems, record, "status_id", _EVENT_STATUS_IDS)
    if spec.cls is _AUTHENTICATION:
        _check_authentication(problems, record)
    elif spec.cls is _HTTP_ACTIVITY:
        _check_http(problems, record)
    return problems


def validate_ocsf_file(path: PathLike) -> list[str]:
    """Validate every record of an OCSF JSONL file; problems are prefixed ``record N:``.

    Raises ``JsonlError`` when a line is not a JSON object and ``OSError`` when the
    file cannot be read.
    """
    problems: list[str] = []
    for number, record in enumerate(iter_jsonl(path), start=1):
        problems.extend(f"record {number}: {problem}" for problem in validate_ocsf(record))
    return problems
