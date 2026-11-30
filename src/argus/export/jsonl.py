"""Read and write JSON Lines files: events.jsonl and alerts.jsonl (ARG-33).

The two halves of Argus exchange data only through JSONL files (CON-04):

    argus detect   ->  events.jsonl + alerts.jsonl
    argus analyze  ->  reads both  ->  alerts.enriched.jsonl

File format (FR-NRM-14):
    * One JSON object per line, UTF-8 without a BOM. Every line ends with LF
      ("\\n"), the last one included. No CR is ever written.
    * Each line is exactly ``Event.to_json()`` / ``Alert.to_json()``: compact
      separators, non-ASCII kept as UTF-8, fixed key order. The same objects
      therefore give byte-identical files on Windows and on Linux.
    * Files are written atomically: into a temporary file in the same folder,
      then renamed over the target with ``os.replace()``. A crash or a bad
      record never leaves a half-written file behind.

Reading:
    * Blank lines are skipped. A BOM or CRLF added by another tool is tolerated.
    * A bad line raises ``JsonlError`` with the file name and the line number
      (``strict=True``, the default), or is logged and skipped with
      ``strict=False`` (agreed rule: bad input never stops the pipeline).
    * Readers are generators, so a large events.jsonl is streamed line by line.

The alert loader (FR-NRM-13, open item OI-1): ``Alert.to_json()`` stores only
the ids of the contributing events (``argus.event_ids``), not the events.
``load_alerts()`` re-attaches them by joining those ids against events.jsonl, so
the reloaded alerts are equal to the ones ``argus detect`` wrote. The shared
schema (``models/schema.py``) is not changed.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import uuid
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from argus.models.schema import Alert, Event, MitreTechnique, SchemaError

__all__ = [
    "JsonlError",
    "alert_from_ecs",
    "iter_alerts",
    "iter_events",
    "iter_jsonl",
    "load_alerts",
    "read_alerts",
    "read_events",
    "write_alerts",
    "write_events",
    "write_jsonl",
]

logger = logging.getLogger(__name__)

PathLike = str | os.PathLike[str]

ENCODING = "utf-8"
NEWLINE = b"\n"  # LF only, on every OS
_BOM = b"\xef\xbb\xbf"  # UTF-8 byte order mark; never written, skipped on read


# ---------------------------------------------------------------------------
# ERRORS
# ---------------------------------------------------------------------------
class JsonlError(ValueError):
    """A line of a JSONL file could not be read. Names the file and the line."""

    def __init__(self, path: PathLike, line_number: int, message: str) -> None:
        self.path = Path(path)
        self.line_number = line_number
        self.message = message
        super().__init__(f"{self.path}:{line_number}: {message}")


# ---------------------------------------------------------------------------
# WRITING
# ---------------------------------------------------------------------------
def _write_lines(path: PathLike, lines: Iterable[str]) -> int:
    """Atomically write one line per string, each ended by LF. Return the count."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Same folder as the target, so os.replace() is a rename on the same disk.
    temp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    count = 0
    try:
        with temp.open("xb") as f:  # binary: Python never turns "\n" into "\r\n"
            for line in lines:
                if "\n" in line or "\r" in line:
                    raise ValueError(f"record {count + 1} contains a line break")
                f.write(line.encode(ENCODING))
                f.write(NEWLINE)
                count += 1
            f.flush()
            os.fsync(f.fileno())  # data is on disk before the rename
        os.replace(temp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise
    return count


def write_jsonl(path: PathLike, records: Iterable[dict[str, Any]]) -> int:
    """Write plain dicts, one per line, with the same JSON settings as to_json().

    NaN and Infinity are refused (they are not valid JSON). Returns the number
    of lines written.
    """
    return _write_lines(
        path,
        (
            json.dumps(r, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            for r in records
        ),
    )


def write_events(path: PathLike, events: Iterable[Event]) -> int:
    """Write events.jsonl: one ``Event.to_json()`` per line. Returns the count."""
    return _write_lines(path, (event.to_json() for event in events))


def write_alerts(path: PathLike, alerts: Iterable[Alert]) -> int:
    """Write alerts.jsonl: one ``Alert.to_json()`` per line. Returns the count."""
    return _write_lines(path, (alert.to_json() for alert in alerts))


# ---------------------------------------------------------------------------
# READING
# ---------------------------------------------------------------------------
def _reject_constant(name: str) -> Any:
    """json.loads hook: NaN, Infinity and -Infinity are not valid JSON."""
    raise ValueError(f"{name} is not valid JSON")


def _decode(raw: bytes) -> dict[str, Any]:
    """Turn one raw line into a dict, or raise ValueError saying why not."""
    try:
        text = raw.decode(ENCODING)
    except UnicodeDecodeError as exc:
        raise ValueError(f"not valid UTF-8 ({exc.reason} at byte {exc.start})") from None
    try:
        value = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg} (column {exc.colno})") from None
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object, got {type(value).__name__}")
    return value


def _skip_or_raise(
    path: Path, line_number: int, message: str, strict: bool, cause: Exception | None
) -> None:
    """strict: raise JsonlError. Otherwise log a warning and let the caller skip."""
    if strict:
        raise JsonlError(path, line_number, message) from cause
    logger.warning("Skipping line %d of %s: %s", line_number, path, message)


def _records(path: PathLike, strict: bool) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield (line number, JSON object) for every non-blank line of the file."""
    source = Path(path)
    with source.open("rb") as f:  # binary: lines split on b"\n" only
        for line_number, raw in enumerate(f, start=1):
            if line_number == 1 and raw.startswith(_BOM):
                raw = raw[len(_BOM) :]
            if not raw.strip():
                continue  # blank line (also "\r\n" alone)
            try:
                record = _decode(raw)
            except ValueError as exc:
                _skip_or_raise(source, line_number, str(exc), strict, exc)
                continue
            yield line_number, record


def _event_lines(path: PathLike, strict: bool) -> Iterator[tuple[int, Event]]:
    """Yield (line number, Event) for every valid line of events.jsonl."""
    source = Path(path)
    for line_number, record in _records(source, strict):
        try:
            event = Event.from_ecs(record)
        except (ValueError, TypeError) as exc:  # SchemaError is a ValueError
            _skip_or_raise(source, line_number, str(exc), strict, exc)
            continue
        yield line_number, event


def iter_jsonl(path: PathLike, *, strict: bool = True) -> Iterator[dict[str, Any]]:
    """Stream the JSON objects of any JSONL file (for example rejected.jsonl)."""
    for _, record in _records(path, strict):
        yield record


def iter_events(path: PathLike, *, strict: bool = True) -> Iterator[Event]:
    """Stream events.jsonl as Event objects (rebuilt with ``Event.from_ecs``)."""
    for _, event in _event_lines(path, strict):
        yield event


def read_events(path: PathLike, *, strict: bool = True) -> list[Event]:
    """Read the whole events.jsonl into a list of Event objects."""
    return list(iter_events(path, strict=strict))


# ---------------------------------------------------------------------------
# THE ALERT LOADER
# ---------------------------------------------------------------------------
# ECS path -> Alert field, the same pairs Alert.to_ecs() writes. Missing optional
# values keep the dataclass default (None, or DetectionType.RULE).
_ALERT_FIELDS: tuple[tuple[str, str], ...] = (
    ("rule.id", "rule_id"),
    ("rule.name", "rule_name"),
    ("rule.description", "rule_description"),
    ("rule.ruleset", "ruleset"),
    ("argus.detection_type", "detection_type"),
    ("source.ip", "source_ip"),
    ("user.name", "user_name"),
    ("host.hostname", "host_hostname"),
    ("source.geo.country_iso_code", "geo_country_iso"),
    ("source.as.organization.name", "as_org_name"),
)


def _get(data: dict[str, Any], dotted: str) -> Any:
    """Read a dotted ECS path ("source.ip") from a nested dict; None when missing."""
    if dotted in data:  # "@timestamp"
        return data[dotted]
    node: Any = data
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _timestamp(data: dict[str, Any]) -> datetime:
    """@timestamp, written by to_ecs() as UTC ISO-8601 with a trailing Z."""
    value = _get(data, "@timestamp")
    if not isinstance(value, str):
        raise SchemaError("@timestamp", "must be an ISO-8601 string", value)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise SchemaError("@timestamp", "is not valid ISO-8601", value) from None


def _score(data: dict[str, Any]) -> int:
    """The 0-100 score, from event.risk_score (event.severity is capped at 99)."""
    value = _get(data, "event.risk_score")
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value != int(value)
    ):
        raise SchemaError("event.risk_score", "must be a whole number", value)
    return int(value)


def _single(data: dict[str, Any], dotted: str) -> str:
    """One threat.* value. to_ecs() writes each as a list holding one string."""
    value = _get(data, dotted)
    if not (isinstance(value, list) and len(value) == 1 and isinstance(value[0], str)):
        raise SchemaError(dotted, "must be a list with exactly one string", value)
    return value[0]


def _mitre(data: dict[str, Any]) -> MitreTechnique | None:
    """Rebuild the MITRE mapping from threat.*; None when the alert has none."""
    if _get(data, "threat") is None:
        return None
    return MitreTechnique(
        tactic_id=_single(data, "threat.tactic.id"),
        tactic_name=_single(data, "threat.tactic.name"),
        technique_id=_single(data, "threat.technique.id"),
        technique_name=_single(data, "threat.technique.name"),
    )


def _event_ids(data: dict[str, Any]) -> list[str]:
    """argus.event_ids: a non-empty list of event id strings."""
    ids = _get(data, "argus.event_ids")
    if not (isinstance(ids, list) and ids and all(isinstance(i, str) for i in ids)):
        raise SchemaError("argus.event_ids", "must be a non-empty list of strings", ids)
    return ids


def alert_from_ecs(data: dict[str, Any], events_by_id: Mapping[str, Event]) -> Alert:
    """Rebuild an Alert from ``Alert.to_ecs()`` output.

    The contributing events are looked up by id in `events_by_id` (built from
    events.jsonl) and attached in the order of ``argus.event_ids``. Alert's own
    validation still runs, so a bad record raises SchemaError. The derived
    fields ``argus.event_count`` and ``argus.dedup_key`` are checked against the
    rebuilt alert, so a record that was edited or joined against the wrong
    events file is refused instead of loaded wrong.
    """
    if not isinstance(data, dict):
        raise SchemaError("alert", "must be a JSON object", data)
    kind = _get(data, "event.kind")
    if kind != "alert":
        raise SchemaError("event.kind", "must be 'alert'", kind)
    alert_id = _get(data, "event.id")
    if not isinstance(alert_id, str):
        raise SchemaError("event.id", "must be a string", alert_id)

    ids = _event_ids(data)
    missing = [i for i in ids if i not in events_by_id]
    if missing:
        raise SchemaError(
            "argus.event_ids",
            f"{len(missing)} event id(s) not found in the events file",
            missing[:3],
        )

    kwargs: dict[str, Any] = {
        "id": alert_id,
        "timestamp": _timestamp(data),
        "score": _score(data),
        "mitre": _mitre(data),
        "events": [events_by_id[i] for i in ids],
        "rule_description": "",  # _set() drops an empty description, so restore it
    }
    for path, name in _ALERT_FIELDS:
        value = _get(data, path)
        if value is not None:
            kwargs[name] = value
    try:
        alert = Alert(**kwargs)
    except TypeError as exc:  # e.g. rule.id missing
        raise SchemaError("alert", f"incomplete record: {exc}", alert_id) from None

    count = _get(data, "argus.event_count")
    if count is not None and count != alert.event_count:
        raise SchemaError("argus.event_count", f"does not match {alert.event_count} events", count)
    key = _get(data, "argus.dedup_key")
    if key is not None and key != alert.dedup_key:
        raise SchemaError("argus.dedup_key", "does not match the alert's fields", key)
    return alert


def iter_alerts(
    path: PathLike, events_by_id: Mapping[str, Event], *, strict: bool = True
) -> Iterator[Alert]:
    """Stream alerts.jsonl as Alert objects, with events taken from `events_by_id`."""
    source = Path(path)
    for line_number, record in _records(source, strict):
        try:
            alert = alert_from_ecs(record, events_by_id)
        except (ValueError, TypeError) as exc:
            _skip_or_raise(source, line_number, str(exc), strict, exc)
            continue
        yield alert


def read_alerts(
    path: PathLike, events_by_id: Mapping[str, Event], *, strict: bool = True
) -> list[Alert]:
    """Read alerts.jsonl when the events are already in memory, keyed by Event.id."""
    return list(iter_alerts(path, events_by_id, strict=strict))


def load_alerts(
    alerts_path: PathLike, events_path: PathLike, *, strict: bool = True
) -> list[Alert]:
    """The alert loader: alerts.jsonl + events.jsonl -> list[Alert] with their events.

    Two passes keep memory small even for a large events.jsonl: first the alerts
    are read to learn which event ids they need, then events.jsonl is streamed
    and only those events are kept.
    """
    records = list(_records(alerts_path, strict))
    wanted: set[str] = set()
    for _, record in records:
        ids = _get(record, "argus.event_ids")
        if isinstance(ids, list):
            wanted.update(i for i in ids if isinstance(i, str))

    events_by_id: dict[str, Event] = {}
    events_source = Path(events_path)
    for line_number, event in _event_lines(events_source, strict):
        if event.id not in wanted:
            continue
        known = events_by_id.get(event.id)
        if known is not None and known != event:
            message = f"event id {event.id!r} appears twice with different content"
            _skip_or_raise(events_source, line_number, message, strict, None)
            continue
        events_by_id.setdefault(event.id, event)

    alerts: list[Alert] = []
    alerts_source = Path(alerts_path)
    for line_number, record in records:
        try:
            alerts.append(alert_from_ecs(record, events_by_id))
        except (ValueError, TypeError) as exc:
            _skip_or_raise(alerts_source, line_number, str(exc), strict, exc)
    return alerts
