"""Shared ECS-inspired data models for Argus events and alerts.

Every parser produces ``Event`` objects and every detector produces ``Alert``
objects. Invalid data raises ``SchemaError`` (a ``ValueError`` subclass) so a
parser can catch it, log the bad line and keep going.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, ClassVar

__all__ = [
    "SchemaError",
    "Outcome",
    "Severity",
    "DetectionType",
    "Event",
    "MitreTechnique",
    "FeatureContribution",
    "Alert",
    "explanation_from_ecs",
]


# ---------------------------------------------------------
# ERRORS
# ---------------------------------------------------------


class SchemaError(ValueError):
    """Raised when an Event or Alert contains invalid data."""

    def __init__(self, field_name: str, message: str, value: Any = None) -> None:
        self.field_name = field_name
        self.value = value
        super().__init__(f"{field_name}: {message} (got {value!r})")


# ---------------------------------------------------------
# ENUMS
# ---------------------------------------------------------


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: int) -> Severity:
        _check_int("score", score, 0, 100)
        if score >= 90:
            return cls.CRITICAL
        if score >= 70:
            return cls.HIGH
        if score >= 40:
            return cls.MEDIUM
        return cls.LOW


class DetectionType(StrEnum):
    RULE = "rule"
    ANOMALY = "anomaly"


# Allowed values from the ECS 8.x specification.
ECS_CATEGORIES = frozenset(
    {
        "api",
        "authentication",
        "configuration",
        "database",
        "driver",
        "email",
        "file",
        "host",
        "iam",
        "intrusion_detection",
        "library",
        "malware",
        "network",
        "package",
        "process",
        "registry",
        "session",
        "threat",
        "vulnerability",
        "web",
    }
)
ECS_TYPES = frozenset(
    {
        "access",
        "admin",
        "allowed",
        "change",
        "connection",
        "creation",
        "deletion",
        "denied",
        "end",
        "error",
        "group",
        "indicator",
        "info",
        "installation",
        "protocol",
        "start",
        "user",
    }
)

_TACTIC_RE = re.compile(r"^TA\d{4}$")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


# ---------------------------------------------------------
# VALIDATION HELPERS
# ---------------------------------------------------------


def _check_int(name: str, value: Any, lo: int, hi: int | None = None) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise SchemaError(name, "must be an integer", value)
    if value < lo or (hi is not None and value > hi):
        bound = f"between {lo} and {hi}" if hi is not None else f">= {lo}"
        raise SchemaError(name, f"must be {bound}", value)


def _check_opt_int(name: str, value: Any, lo: int, hi: int | None = None) -> None:
    if value is not None:
        _check_int(name, value, lo, hi)


def _check_str(name: str, value: Any) -> None:
    """Required, non-blank string."""
    if not isinstance(value, str):
        raise SchemaError(name, "must be a string", value)
    if not value.strip():
        raise SchemaError(name, "cannot be empty", value)


def _check_opt_str(name: str, value: Any) -> None:
    if value is not None and not isinstance(value, str):
        raise SchemaError(name, "must be a string or None", value)


def _check_timestamp(name: str, ts: Any) -> None:
    if not isinstance(ts, datetime):
        raise SchemaError(name, "must be a datetime", ts)
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise SchemaError(name, "must be timezone-aware", ts)


def _normalize_ip(name: str, value: Any) -> str | None:
    """Validate an IPv4/IPv6 address and return its canonical form."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise SchemaError(name, "is not a valid IP address", value) from None


def _check_allowed(name: str, values: Any, allowed: frozenset[str]) -> list[str]:
    if not isinstance(values, list):
        raise SchemaError(name, "must be a list", values)
    bad = [v for v in values if v not in allowed]
    if bad:
        raise SchemaError(name, f"contains non-ECS values {bad}", values)
    return list(dict.fromkeys(values))  # drop duplicates, keep order


def _coerce_enum(name: str, value: Any, enum_cls: type[Enum]) -> Any:
    """Accept either the enum member or its string value ('failure')."""
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except ValueError:
        options = [m.value for m in enum_cls]
        raise SchemaError(name, f"must be one of {options}", value) from None


def _iso(ts: datetime | None) -> str | None:
    """Convert a datetime to UTC ISO-8601 with a trailing Z."""
    if ts is None:
        return None
    _check_timestamp("timestamp", ts)
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _set(d: dict[str, Any], dotted: str, value: Any) -> None:
    """Set a nested field from an ECS dotted path. Skips None, [] and blank strings."""
    if value is None or value == []:
        return
    if isinstance(value, str) and not value.strip():
        return

    keys = dotted.split(".")
    current = d
    for key in keys[:-1]:
        existing = current.setdefault(key, {})
        if not isinstance(existing, dict):
            raise SchemaError(dotted, "conflicts with an existing non-object field", existing)
        current = existing
    current[keys[-1]] = value


def _get(d: dict[str, Any], dotted: str) -> Any:
    """Read a dotted ECS path ("source.ip") from a nested dict. Reverse of _set().

    Returns None when any part of the path is missing.
    """
    if dotted in d:  # "@timestamp" or an already-flat key
        return d[dotted]
    node: Any = d
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _parse_ts(value: Any) -> datetime:
    """Parse an ISO-8601 @timestamp (as written by _iso) back to an aware datetime."""
    if not isinstance(value, str):
        raise SchemaError("timestamp", "must be an ISO-8601 string", value)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise SchemaError("timestamp", "is not valid ISO-8601", value) from None


# ---------------------------------------------------------
# EVENT MODEL
# ---------------------------------------------------------


@dataclass(slots=True)
class Event:
    """One normalized log event."""

    timestamp: datetime
    dataset: str  # system.auth, apache.access, syslog
    action: str  # ssh_login, http_request, sudo ...
    original: str  # raw log line, kept as evidence

    category: list[str] = field(default_factory=list)
    type: list[str] = field(default_factory=list)
    outcome: Outcome = Outcome.UNKNOWN
    message: str | None = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    # Network
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None

    # Identity and system
    user_name: str | None = None
    host_hostname: str | None = None
    process_name: str | None = None
    process_pid: int | None = None
    log_level: str | None = None

    # HTTP
    http_method: str | None = None
    url_original: str | None = None
    http_status_code: int | None = None
    user_agent: str | None = None

    # ECS path -> Event field. Same pairs as to_ecs(), so from_ecs() is its exact reverse.
    # ClassVar = shared constant, not a dataclass field.
    _ECS_FIELDS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("event.id", "id"),
        ("event.category", "category"),
        ("event.type", "type"),
        ("event.action", "action"),
        ("event.outcome", "outcome"),
        ("event.dataset", "dataset"),
        ("event.original", "original"),
        ("message", "message"),
        ("source.ip", "source_ip"),
        ("source.port", "source_port"),
        ("destination.ip", "destination_ip"),
        ("destination.port", "destination_port"),
        ("user.name", "user_name"),
        ("host.hostname", "host_hostname"),
        ("process.name", "process_name"),
        ("process.pid", "process_pid"),
        ("log.level", "log_level"),
        ("http.request.method", "http_method"),
        ("url.original", "url_original"),
        ("http.response.status_code", "http_status_code"),
        ("user_agent.original", "user_agent"),
    )

    def __post_init__(self) -> None:
        _check_timestamp("timestamp", self.timestamp)
        _check_str("dataset", self.dataset)
        _check_str("action", self.action)
        _check_str("id", self.id)
        if not isinstance(self.original, str):
            raise SchemaError("original", "must be a string", self.original)

        self.category = _check_allowed("category", self.category, ECS_CATEGORIES)
        self.type = _check_allowed("type", self.type, ECS_TYPES)
        self.outcome = _coerce_enum("outcome", self.outcome, Outcome)

        self.source_ip = _normalize_ip("source_ip", self.source_ip)
        self.destination_ip = _normalize_ip("destination_ip", self.destination_ip)
        _check_opt_int("source_port", self.source_port, 0, 65535)
        _check_opt_int("destination_port", self.destination_port, 0, 65535)
        _check_opt_int("process_pid", self.process_pid, 0)
        _check_opt_int("http_status_code", self.http_status_code, 100, 599)

        for name in (
            "message",
            "user_name",
            "host_hostname",
            "process_name",
            "log_level",
            "http_method",
            "url_original",
            "user_agent",
        ):
            _check_opt_str(name, getattr(self, name))
        if self.http_method is not None:
            self.http_method = self.http_method.upper()

    def to_ecs(self) -> dict[str, Any]:
        """Convert to a nested ECS-style dictionary."""
        d: dict[str, Any] = {}
        _set(d, "@timestamp", _iso(self.timestamp))
        _set(d, "event.id", self.id)
        _set(d, "event.kind", "event")
        _set(d, "event.category", self.category)
        _set(d, "event.type", self.type)
        _set(d, "event.action", self.action)
        _set(d, "event.outcome", self.outcome.value)
        _set(d, "event.dataset", self.dataset)
        _set(d, "event.original", self.original)
        _set(d, "message", self.message)
        _set(d, "source.ip", self.source_ip)
        _set(d, "source.port", self.source_port)
        _set(d, "destination.ip", self.destination_ip)
        _set(d, "destination.port", self.destination_port)
        _set(d, "user.name", self.user_name)
        _set(d, "host.hostname", self.host_hostname)
        _set(d, "process.name", self.process_name)
        _set(d, "process.pid", self.process_pid)
        _set(d, "log.level", self.log_level)
        _set(d, "http.request.method", self.http_method)
        _set(d, "url.original", self.url_original)
        _set(d, "http.response.status_code", self.http_status_code)
        _set(d, "user_agent.original", self.user_agent)
        return d

    def to_json(self) -> str:
        """One JSON line, ready for a .jsonl file."""
        return json.dumps(self.to_ecs(), ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def from_ecs(cls, data: dict[str, Any]) -> Event:
        """Rebuild an Event from to_ecs() output.

        __post_init__ still validates everything, so a bad record raises
        SchemaError instead of producing a broken Event.
        """
        if not isinstance(data, dict):
            raise SchemaError("event", "must be a JSON object", data)
        kwargs: dict[str, Any] = {
            "timestamp": _parse_ts(_get(data, "@timestamp")),
            "original": "",  # _set() drops an empty original, so restore it
        }
        for path, name in cls._ECS_FIELDS:
            value = _get(data, path)
            if value is not None:  # missing -> keep the dataclass default
                kwargs[name] = value
        try:
            return cls(**kwargs)
        except TypeError as exc:  # e.g. missing dataset/action
            raise SchemaError("event", f"incomplete record: {exc}", data) from None

    @classmethod
    def from_json(cls, line: str) -> Event:
        """Parse one JSONL line written by to_json()."""
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            raise SchemaError("event", "is not valid JSON", line[:80]) from None
        return cls.from_ecs(data)


# ---------------------------------------------------------
# MITRE ATT&CK MODEL
# ---------------------------------------------------------


@dataclass(slots=True, frozen=True)
class MitreTechnique:
    """MITRE ATT&CK tactic and technique (sub-techniques like T1110.001 allowed)."""

    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str

    def __post_init__(self) -> None:
        for name in ("tactic_id", "tactic_name", "technique_id", "technique_name"):
            _check_str(name, getattr(self, name))
        if not _TACTIC_RE.match(self.tactic_id):
            raise SchemaError("tactic_id", "must look like TA0006", self.tactic_id)
        if not _TECHNIQUE_RE.match(self.technique_id):
            raise SchemaError(
                "technique_id", "must look like T1110 or T1110.001", self.technique_id
            )


# ---------------------------------------------------------
# ANOMALY EXPLANATION MODEL (ARG-72)
# ---------------------------------------------------------


def _check_finite(name: str, value: Any) -> float:
    """A real, finite number (int or float, not bool), returned as a float."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise SchemaError(name, "must be a number", value)
    number = float(value)
    if not math.isfinite(number):
        raise SchemaError(name, "must be a finite number", value)
    return number


def _short_number(value: float) -> str:
    """Compact number for a sentence: 42, 1.2, 0.3333 (no 42.0 or long fractions)."""
    if value.is_integer():
        return str(int(value))
    return f"{value:.4g}"


@dataclass(slots=True, frozen=True)
class FeatureContribution:
    """One feature that drove an anomaly alert, compared with its normal value.

    feature    the feature column, for example failed_count
    value      the value observed in the flagged window
    baseline   the normal value of the feature (baseline mean, or median for Isolation Forest)
    deviation  signed standardized distance from normal: (value - baseline) / spread,
               where spread is the floored standard deviation of normal traffic
    weight     the model's importance of the feature (Random Forest only), else None
    """

    feature: str
    value: float
    baseline: float
    deviation: float
    weight: float | None = None

    def __post_init__(self) -> None:
        _check_str("feature", self.feature)
        object.__setattr__(self, "value", _check_finite("value", self.value))
        object.__setattr__(self, "baseline", _check_finite("baseline", self.baseline))
        object.__setattr__(self, "deviation", _check_finite("deviation", self.deviation))
        if self.weight is not None:
            weight = _check_finite("weight", self.weight)
            if weight < 0:
                raise SchemaError("weight", "must be >= 0", self.weight)
            object.__setattr__(self, "weight", weight)

    @property
    def ratio(self) -> float | None:
        """How many times the normal value was observed; None when the baseline is not above 0."""
        if self.baseline <= 0:
            return None
        return self.value / self.baseline

    @property
    def summary(self) -> str:
        """One short sentence, for example "failed_count 42 vs baseline 1.2 (35.0x normal)"."""
        ratio = self.ratio
        detail = f"{ratio:.1f}x normal" if ratio is not None else f"z = {self.deviation:.1f}"
        return (
            f"{self.feature} {_short_number(self.value)} vs baseline "
            f"{_short_number(self.baseline)} ({detail})"
        )

    def to_dict(self) -> dict[str, Any]:
        """The JSON form written under argus.explanation (derived fields included)."""
        data: dict[str, Any] = {
            "feature": self.feature,
            "value": self.value,
            "baseline": self.baseline,
            "deviation": self.deviation,
        }
        if self.ratio is not None:
            data["ratio"] = self.ratio
        if self.weight is not None:
            data["weight"] = self.weight
        data["summary"] = self.summary
        return data

    @classmethod
    def from_dict(cls, data: Any) -> FeatureContribution:
        """Rebuild a contribution from to_dict() output. ratio and summary are recomputed."""
        if not isinstance(data, dict):
            raise SchemaError("explanation", "every item must be a JSON object", data)
        try:
            return cls(
                feature=data["feature"],
                value=data["value"],
                baseline=data["baseline"],
                deviation=data["deviation"],
                weight=data.get("weight"),
            )
        except KeyError as exc:
            raise SchemaError("explanation", f"item is missing {exc}", data) from None
        

# ---------------------------------------------------------
# ALERT MODEL
# ---------------------------------------------------------


@dataclass(slots=True)
class Alert:
    """One detection generated by a YAML rule or an anomaly model."""

    rule_id: str
    rule_name: str
    rule_description: str
    ruleset: str
    mitre: MitreTechnique | None
    score: int  # 0-100 risk score
    events: list[Event]  # contributing events, at least one

    detection_type: DetectionType = DetectionType.RULE
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    # Main entities
    source_ip: str | None = None
    user_name: str | None = None
    host_hostname: str | None = None

    # Enrichment (filled later by the GeoIP step)
    geo_country_iso: str | None = None
    as_org_name: str | None = None

    # Why an anomaly alert fired: its top features (ARG-72). Empty for rule alerts.
    explanation: list[FeatureContribution] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name in ("rule_id", "rule_name", "ruleset", "id"):
            _check_str(name, getattr(self, name))
        if not isinstance(self.rule_description, str):
            raise SchemaError("rule_description", "must be a string", self.rule_description)

        _check_int("score", self.score, 0, 100)
        _check_timestamp("timestamp", self.timestamp)
        self.detection_type = _coerce_enum("detection_type", self.detection_type, DetectionType)

        if self.mitre is not None and not isinstance(self.mitre, MitreTechnique):
            raise SchemaError("mitre", "must be a MitreTechnique or None", self.mitre)
        if self.detection_type is DetectionType.RULE and self.mitre is None:
            raise SchemaError("mitre", "rule alerts must be mapped to MITRE ATT&CK", None)

        if not isinstance(self.events, list) or not self.events:
            raise SchemaError("events", "must be a non-empty list of Event", self.events)
        if not all(isinstance(e, Event) for e in self.events):
            raise SchemaError("events", "every item must be an Event", self.events)

        self.source_ip = _normalize_ip("source_ip", self.source_ip)
        for name in ("user_name", "host_hostname", "as_org_name"):
            _check_opt_str(name, getattr(self, name))
        if self.geo_country_iso is not None:
            if not (
                isinstance(self.geo_country_iso, str)
                and re.fullmatch(r"[A-Za-z]{2}", self.geo_country_iso)
            ):
                raise SchemaError(
                    "geo_country_iso", "must be a 2-letter ISO code", self.geo_country_iso
                )
            self.geo_country_iso = self.geo_country_iso.upper()
        if not isinstance(self.explanation, list) or not all(
            isinstance(item, FeatureContribution) for item in self.explanation
        ):
            raise SchemaError(
                "explanation", "must be a list of FeatureContribution", self.explanation
            )

    @property
    def severity(self) -> Severity:
        return Severity.from_score(self.score)

    @property
    def start(self) -> datetime:
        return min(e.timestamp for e in self.events)

    @property
    def end(self) -> datetime:
        return max(e.timestamp for e in self.events)

    @property
    def event_count(self) -> int:
        return len(self.events)

    @property
    def dedup_key(self) -> str:
        """Stable key for grouping repeats. The time window belongs to the dedup step."""
        identity = {
            "rule_id": self.rule_id,
            "source_ip": self.source_ip,
            "user_name": self.user_name,
            "host_hostname": self.host_hostname,
            "detection_type": self.detection_type.value,
        }
        raw = json.dumps(identity, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def to_ecs(self) -> dict[str, Any]:
        """Convert to a nested ECS-style dictionary."""
        d: dict[str, Any] = {}
        _set(d, "@timestamp", _iso(self.timestamp))
        _set(d, "event.kind", "alert")
        _set(d, "event.id", self.id)
        _set(d, "event.category", ["intrusion_detection"])
        # Capped at 99 per team decision; risk_score keeps the full 0-100 range
        _set(d, "event.severity", min(self.score, 99))
        _set(d, "event.risk_score", float(self.score))
        _set(d, "event.risk_score_norm", float(self.score))
        _set(d, "event.start", _iso(self.start))
        _set(d, "event.end", _iso(self.end))

        _set(d, "rule.id", self.rule_id)
        _set(d, "rule.name", self.rule_name)
        _set(d, "rule.description", self.rule_description)
        _set(d, "rule.ruleset", self.ruleset)

        if self.mitre:
            _set(d, "threat.framework", "MITRE ATT&CK")
            _set(d, "threat.tactic.id", [self.mitre.tactic_id])
            _set(d, "threat.tactic.name", [self.mitre.tactic_name])
            _set(d, "threat.technique.id", [self.mitre.technique_id])
            _set(d, "threat.technique.name", [self.mitre.technique_name])

        _set(d, "source.ip", self.source_ip)
        _set(d, "source.geo.country_iso_code", self.geo_country_iso)
        _set(d, "source.as.organization.name", self.as_org_name)
        _set(d, "user.name", self.user_name)
        _set(d, "host.hostname", self.host_hostname)

        _set(
            d,
            "related.ip",
            sorted({ip for e in self.events for ip in (e.source_ip, e.destination_ip) if ip}),
        )
        _set(d, "related.user", sorted({e.user_name for e in self.events if e.user_name}))
        _set(d, "related.hosts", sorted({e.host_hostname for e in self.events if e.host_hostname}))

        _set(d, "argus.severity", self.severity.value)
        _set(d, "argus.detection_type", self.detection_type.value)
        _set(d, "argus.event_count", self.event_count)
        _set(d, "argus.dedup_key", self.dedup_key)
        _set(d, "argus.event_ids", [e.id for e in self.events])
        _set(d, "argus.explanation", [item.to_dict() for item in self.explanation])
        return d

    def to_json(self) -> str:
        """One JSON line, ready for alerts.jsonl."""
        return json.dumps(self.to_ecs(), ensure_ascii=False, separators=(",", ":"))


def explanation_from_ecs(data: dict[str, Any]) -> list[FeatureContribution]:
    """Read argus.explanation from Alert.to_ecs() output (ARG-72).

    A record without the field (a rule alert, or a file written before ARG-72) gives an
    empty list. A field that is present but malformed raises SchemaError.
    """
    if not isinstance(data, dict):
        raise SchemaError("alert", "must be a JSON object", data)
    items = _get(data, "argus.explanation")
    if items is None:
        return []
    if not isinstance(items, list):
        raise SchemaError("argus.explanation", "must be a list", items)
    return [FeatureContribution.from_dict(item) for item in items]