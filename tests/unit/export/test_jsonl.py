"""Unit tests for argus.export.jsonl (ARG-33: FR-NRM-13, FR-NRM-14, AT-06)."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from argus.analytics.alert_builder import build_anomaly_alerts
from argus.export import jsonl
from argus.export.jsonl import (
    JsonlError,
    alert_from_ecs,
    iter_events,
    iter_jsonl,
    load_alerts,
    read_alerts,
    read_events,
    write_alerts,
    write_events,
    write_jsonl,
)
from argus.models.schema import (
    Alert,
    DetectionType,
    Event,
    MitreTechnique,
    Outcome,
    SchemaError,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


# --- helpers -----------------------------------------------------------------------
def make_event(minutes: float = 0, *, name: str, original: str = "raw", **extra: Any) -> Event:
    """One auth event `minutes` after T0 with a fixed id."""
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=original,
        id=name,
        source_ip=ATTACKER,
        **extra,
    )


def make_alert(events: list[Event], *, name: str = "alert-1", **extra: Any) -> Alert:
    """A rule alert (what argus detect will write) with every optional field set."""
    fields: dict[str, Any] = {
        "rule_id": "SL-AUTH-001",
        "rule_name": "SSH brute force",
        "rule_description": "Many failed SSH logins from one IP",
        "ruleset": "argus-auth",
        "mitre": BRUTE_FORCE,
        "score": 80,
        "events": events,
        "timestamp": T0 + timedelta(minutes=10),
        "id": name,
        "source_ip": ATTACKER,
        "user_name": "root",
        "host_hostname": "srv-01",
        "geo_country_iso": "NL",
        "as_org_name": "Example Hosting B.V.",
    }
    fields.update(extra)
    return Alert(**fields)


def alert_fields(alert: Alert) -> dict[str, Any]:
    """Alert -> constructor kwargs (slots dataclass, so no __dict__)."""
    return {name: getattr(alert, name) for name in Alert.__dataclass_fields__}


def write_pair(tmp_path: Path, alerts: list[Alert]) -> tuple[Path, Path]:
    """Write every event of `alerts` (once each) and the alerts; return both paths."""
    events = list({e.id: e for a in alerts for e in a.events}.values())
    events_path, alerts_path = tmp_path / "events.jsonl", tmp_path / "alerts.jsonl"
    write_events(events_path, events)
    write_alerts(alerts_path, alerts)
    return events_path, alerts_path


def alert_record(alert: Alert, **changes: Any) -> dict[str, Any]:
    """alert.to_ecs() with some dotted paths replaced (None removes the path)."""
    data = alert.to_ecs()
    for dotted, value in changes.items():
        *parents, last = dotted.split("__")
        node = data
        for part in parents:
            node = node[part]
        if value is None:
            node.pop(last, None)
        else:
            node[last] = value
    return data


# --- writing: the file format (FR-NRM-14) -------------------------------------------
GOLDEN_EVENT_LINE = (
    b'{"@timestamp":"2026-11-01T08:00:00Z",'
    b'"event":{"id":"evt-1","kind":"event","category":["authentication"],"type":["start"],'
    b'"action":"ssh_login","outcome":"failure","dataset":"system.auth",'
    b'"original":"Failed password for root from 203.0.113.66 port 4242 ssh2"},'
    b'"message":"connexion refus\xc3\xa9e",'
    b'"source":{"ip":"203.0.113.66","port":4242},'
    b'"user":{"name":"root"},"host":{"hostname":"srv-01"}}\n'
)


def golden_event() -> Event:
    return Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original="Failed password for root from 203.0.113.66 port 4242 ssh2",
        category=["authentication"],
        type=["start"],
        outcome=Outcome.FAILURE,
        message="connexion refusée",
        id="evt-1",
        source_ip=ATTACKER,
        source_port=4242,
        user_name="root",
        host_hostname="srv-01",
    )


def test_events_file_matches_golden_bytes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    assert write_events(path, [golden_event(), golden_event()]) == 2
    data = path.read_bytes()
    assert data == GOLDEN_EVENT_LINE * 2
    assert b"\r" not in data  # LF only, never CRLF
    assert not data.startswith(b"\xef\xbb\xbf")  # no BOM
    assert data.endswith(b"\n")  # the last line ends with LF too


def test_output_does_not_depend_on_the_os_line_separator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    linux, windows = tmp_path / "linux.jsonl", tmp_path / "windows.jsonl"
    write_events(linux, [golden_event()])
    monkeypatch.setattr(os, "linesep", "\r\n")  # what Windows would use in text mode
    write_events(windows, [golden_event()])
    assert windows.read_bytes() == linux.read_bytes() == GOLDEN_EVENT_LINE


def test_writing_twice_gives_identical_bytes(tmp_path: Path) -> None:
    alert = make_alert([make_event(1, name="e1"), make_event(2, name="e2")])
    first, second = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    write_alerts(first, [alert])
    write_alerts(second, [alert])
    assert first.read_bytes() == second.read_bytes()


def test_line_breaks_inside_values_stay_on_one_line(tmp_path: Path) -> None:
    tricky = ["two\nlines", "windows\r\nline", "tab\there", "sep\u2028par\u2029end"]
    events = [make_event(i, name=f"e{i}", original=text) for i, text in enumerate(tricky)]
    path = tmp_path / "events.jsonl"
    write_events(path, events)
    data = path.read_bytes()
    assert data.count(b"\n") == len(events)  # exactly one LF per record
    assert b"\r" not in data
    assert read_events(path) == events


def test_unicode_is_written_as_utf8_not_escaped(tmp_path: Path) -> None:
    text = "café Ünïcødé 日本語 😀"
    event = make_event(name="e-unicode", original=text, user_name="josé")
    path = tmp_path / "events.jsonl"
    write_events(path, [event])
    data = path.read_bytes()
    assert text.encode("utf-8") in data
    assert b"\\u" not in data  # ensure_ascii=False, like Event.to_json()
    assert read_events(path) == [event]


def test_empty_input_writes_an_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    assert write_alerts(path, []) == 0
    assert path.read_bytes() == b""
    assert read_events(path) == []
    assert load_alerts(path, path) == []


def test_parent_folders_are_created(tmp_path: Path) -> None:
    path = tmp_path / "out" / "run-1" / "events.jsonl"
    write_events(path, [make_event(name="e1")])
    assert path.is_file()


def test_accepts_a_plain_string_path(tmp_path: Path) -> None:
    path = str(tmp_path / "events.jsonl")
    write_events(path, [make_event(name="e1")])
    assert [e.id for e in read_events(path)] == ["e1"]


def test_overwrite_replaces_the_old_content(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    write_events(path, [make_event(name="old-1"), make_event(name="old-2")])
    write_events(path, [make_event(name="new")])
    assert [e.id for e in read_events(path)] == ["new"]


def test_failed_write_keeps_the_old_file_and_leaves_no_temp_file(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    write_events(path, [make_event(name="old")])
    before = path.read_bytes()

    def broken() -> Iterator[Event]:
        yield make_event(name="new-1")
        raise RuntimeError("parser crashed")

    with pytest.raises(RuntimeError, match="parser crashed"):
        write_events(path, broken())
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["events.jsonl"]


def test_a_raw_line_with_a_line_break_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "x.jsonl"
    with pytest.raises(ValueError, match="record 2 contains a line break"):
        jsonl._write_lines(path, ['{"a":1}', '{"a":\n2}'])
    assert not path.exists()


def test_write_jsonl_round_trip_and_refuses_nan(tmp_path: Path) -> None:
    path = tmp_path / "rejected.jsonl"
    records = [{"file": "auth.log", "line_number": 3, "error": "bad timestamp é"}, {}]
    assert write_jsonl(path, records) == 2
    assert path.read_bytes().splitlines()[0] == (
        '{"file":"auth.log","line_number":3,"error":"bad timestamp é"}'.encode()
    )
    assert list(iter_jsonl(path)) == records
    with pytest.raises(ValueError, match="Out of range float"):
        write_jsonl(tmp_path / "nan.jsonl", [{"score": float("nan")}])


# --- reading ------------------------------------------------------------------------
def test_blank_lines_crlf_bom_and_missing_final_newline_are_tolerated(tmp_path: Path) -> None:
    first, second = make_event(name="e1"), make_event(1, name="e2")
    path = tmp_path / "events.jsonl"
    path.write_bytes(
        b"\xef\xbb\xbf"  # BOM from a Windows editor
        + first.to_json().encode("utf-8")
        + b"\r\n\n   \n\r\n"  # CRLF and blank lines
        + second.to_json().encode("utf-8")  # no final newline
    )
    assert read_events(path) == [first, second]


def test_reading_is_lazy(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_bytes(make_event(name="e1").to_json().encode("utf-8") + b"\nnot json\n")
    stream = iter_events(path)
    assert next(stream).id == "e1"  # the bad line 2 is not read yet
    with pytest.raises(JsonlError):
        next(stream)


@pytest.mark.parametrize(
    ("bad_line", "message"),
    [
        (b"{not json", "invalid JSON"),
        (b"[1, 2, 3]", "expected a JSON object, got list"),
        (b'"just a string"', "expected a JSON object, got str"),
        (b'{"score": NaN}', "NaN is not valid JSON"),
        (b'{"x": "caf\xe9"}', "not valid UTF-8"),
    ],
)
def test_bad_line_reports_file_and_line_number(
    tmp_path: Path, bad_line: bytes, message: str
) -> None:
    good = make_event(name="e1").to_json().encode("utf-8")
    path = tmp_path / "events.jsonl"
    path.write_bytes(good + b"\n\n" + bad_line + b"\n" + good + b"\n")
    with pytest.raises(JsonlError) as info:
        read_events(path)
    err = info.value
    assert err.line_number == 3  # blank line 2 still counts
    assert err.path == path
    assert message in err.message
    assert str(err).startswith(f"{path}:3: ")
    assert isinstance(err, ValueError)


def test_invalid_event_reports_line_number_and_keeps_the_schema_error(tmp_path: Path) -> None:
    record = make_event(name="e1").to_ecs()
    record["source"]["ip"] = "999.1.1.1"
    path = tmp_path / "events.jsonl"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(JsonlError, match=r":1: source_ip: is not a valid IP") as info:
        read_events(path)
    assert isinstance(info.value.__cause__, SchemaError)


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("event", "category"), [{"not": "hashable"}], "unhashable type"),
        (("event", "dataset"), None, "event: incomplete record"),
        (("@timestamp",), None, "timestamp: must be an ISO-8601 string"),
    ],
)
def test_broken_event_records_never_crash_the_reader(
    tmp_path: Path, path: tuple[str, ...], value: Any, message: str
) -> None:
    record = make_event(name="e1").to_ecs()
    node = record
    for part in path[:-1]:
        node = node[part]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    good = make_event(1, name="e2")
    file = tmp_path / "events.jsonl"
    file.write_text(
        json.dumps(record) + "\n" + good.to_json() + "\n", encoding="utf-8", newline="\n"
    )
    with pytest.raises(JsonlError, match=":1: ") as info:
        read_events(file)
    assert message in info.value.message
    assert read_events(file, strict=False) == [good]


def test_non_strict_skips_bad_lines_with_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    good = [make_event(name="e1"), make_event(1, name="e2")]
    path = tmp_path / "events.jsonl"
    path.write_bytes(
        good[0].to_json().encode("utf-8") + b"\n{oops\n[]\n" + good[1].to_json().encode("utf-8")
    )
    with caplog.at_level(logging.WARNING, logger="argus.export.jsonl"):
        assert read_events(path, strict=False) == good
    assert [r.getMessage() for r in caplog.records] == [
        f"Skipping line 2 of {path}: invalid JSON: Expecting property name enclosed in "
        "double quotes (column 2)",
        f"Skipping line 3 of {path}: expected a JSON object, got list",
    ]


def test_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_events(tmp_path / "nope.jsonl")


# --- the alert loader: round trip (FR-NRM-13, AT-06) ---------------------------------
def test_rule_alert_round_trip_keeps_rule_score_mitre_and_events(tmp_path: Path) -> None:
    events = [make_event(1, name="e1", user_name="root"), make_event(2, name="e2")]
    original = make_alert(events)
    events_path, alerts_path = write_pair(tmp_path, [original])

    [loaded] = load_alerts(alerts_path, events_path)

    assert loaded.rule_id == original.rule_id
    assert loaded.score == original.score
    assert loaded.mitre == original.mitre == BRUTE_FORCE
    assert loaded.events == original.events
    assert loaded == original  # every field, including id, timestamp and GeoIP fields


def test_anomaly_alerts_from_the_real_builder_round_trip(tmp_path: Path) -> None:
    events = [make_event(m, name=f"e{m}", host_hostname="srv-01") for m in (1, 2, 6)]
    hits = pd.DataFrame(
        [
            {
                "source_ip": ATTACKER,
                "window_start": pd.Timestamp(T0 + timedelta(minutes=minutes)),
                "z_max": 8.0,
                "top_feature": "failed_count",
                "risk_score": score,
                "failed_count": 150,
                "success_count": 0,
                "distinct_users": 8,
                "failure_ratio": 1.0,
            }
            for minutes, score in ((0, 100), (5, 61))
        ]
    )
    plain = build_anomaly_alerts(hits, events, "AN-ZSCORE")
    mapped = build_anomaly_alerts(hits, events, "AN-ZSCORE", mitre={"failed_count": BRUTE_FORCE})
    mapped = [Alert(**{**alert_fields(a), "id": a.id + "-m"}) for a in mapped]  # distinct ids
    built = plain + mapped
    assert len(built) == 4
    assert {a.detection_type for a in built} == {DetectionType.ANOMALY}
    assert built[0].score == 100  # event.severity is capped at 99, the score is not

    events_path, alerts_path = write_pair(tmp_path, built)
    loaded = load_alerts(alerts_path, events_path)

    assert loaded == built
    assert [a.mitre for a in loaded] == [None, None, BRUTE_FORCE, BRUTE_FORCE]
    assert [a.rule_id for a in loaded] == ["AN-ZSCORE"] * 4


def test_reload_then_rewrite_gives_identical_bytes(tmp_path: Path) -> None:
    events = [make_event(1, name="e1", original="caf\u00e9\nline"), make_event(3, name="e2")]
    alerts = [
        make_alert(events, name="a1"),
        make_alert(events[1:], name="a2", rule_description="", user_name=None),
    ]
    events_path, alerts_path = write_pair(tmp_path, alerts)
    again_events, again_alerts = tmp_path / "events2.jsonl", tmp_path / "alerts2.jsonl"

    write_events(again_events, read_events(events_path))
    write_alerts(again_alerts, load_alerts(alerts_path, events_path))

    assert again_events.read_bytes() == events_path.read_bytes()
    assert again_alerts.read_bytes() == alerts_path.read_bytes()


def test_empty_description_and_missing_optional_fields_come_back(tmp_path: Path) -> None:
    alert = Alert(
        rule_id="AN-IFOREST",
        rule_name="Isolation Forest anomaly",
        rule_description="",
        ruleset="argus-anomaly",
        mitre=None,
        score=0,
        events=[make_event(name="e1")],
        detection_type=DetectionType.ANOMALY,
        timestamp=T0,
        id="a-min",
    )
    events_path, alerts_path = write_pair(tmp_path, [alert])
    assert load_alerts(alerts_path, events_path) == [alert]


def test_alerts_sharing_events_get_the_same_event_objects(tmp_path: Path) -> None:
    shared = make_event(1, name="shared")
    alerts = [make_alert([shared], name="a1"), make_alert([shared], name="a2", score=95)]
    events_path, alerts_path = write_pair(tmp_path, alerts)
    first, second = load_alerts(alerts_path, events_path)
    assert first.events[0] is second.events[0]


def test_event_order_follows_argus_event_ids(tmp_path: Path) -> None:
    late, early = make_event(9, name="late"), make_event(1, name="early")
    alert = make_alert([late, early])
    events_path, alerts_path = write_pair(tmp_path, [alert])
    [loaded] = load_alerts(alerts_path, events_path)
    assert [e.id for e in loaded.events] == ["late", "early"]


def test_read_alerts_with_events_already_in_memory(tmp_path: Path) -> None:
    events = [make_event(1, name="e1")]
    alert = make_alert(events)
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [alert])
    assert read_alerts(path, {e.id: e for e in events}) == [alert]


def test_read_alerts_reports_or_skips_a_bad_line(tmp_path: Path) -> None:
    event = make_event(1, name="e1")
    good = make_alert([event])
    path = tmp_path / "alerts.jsonl"
    path.write_text("{}\n" + good.to_json() + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(JsonlError, match=r":1: event\.kind: must be 'alert'"):
        read_alerts(path, {"e1": event})
    assert read_alerts(path, {"e1": event}, strict=False) == [good]


def test_unrelated_events_are_not_kept_and_identical_duplicates_are_fine(tmp_path: Path) -> None:
    needed, other = make_event(1, name="needed"), make_event(2, name="other")
    alert = make_alert([needed])
    events_path, alerts_path = tmp_path / "events.jsonl", tmp_path / "alerts.jsonl"
    write_events(events_path, [needed, other, needed])  # same event twice, same content
    write_alerts(alerts_path, [alert])
    assert load_alerts(alerts_path, events_path) == [alert]


def test_conflicting_duplicate_event_id_is_refused(tmp_path: Path) -> None:
    first = make_event(1, name="dup", original="first")
    second = make_event(1, name="dup", original="second")
    events_path, alerts_path = tmp_path / "events.jsonl", tmp_path / "alerts.jsonl"
    write_events(events_path, [first, second])
    write_alerts(alerts_path, [make_alert([first])])
    with pytest.raises(JsonlError, match=r"events\.jsonl:2: event id 'dup' appears twice"):
        load_alerts(alerts_path, events_path)
    assert load_alerts(alerts_path, events_path, strict=False)[0].events == [first]


# --- the alert loader: bad records ----------------------------------------------------
def test_unknown_event_id_names_the_alerts_line(tmp_path: Path) -> None:
    kept, lost = make_event(1, name="kept"), make_event(2, name="lost")
    good, orphan = make_alert([kept], name="good"), make_alert([lost], name="orphan")
    events_path, alerts_path = tmp_path / "events.jsonl", tmp_path / "alerts.jsonl"
    write_events(events_path, [kept])  # "lost" was never written
    write_alerts(alerts_path, [good, orphan])

    with pytest.raises(JsonlError, match=r"alerts\.jsonl:2: argus\.event_ids: 1 event id"):
        load_alerts(alerts_path, events_path)
    assert load_alerts(alerts_path, events_path, strict=False) == [good]


def test_events_file_given_as_alerts_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    write_events(path, [make_event(name="e1")])
    with pytest.raises(JsonlError, match=r":1: event\.kind: must be 'alert'"):
        load_alerts(path, path)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"argus__dedup_key": "0" * 24}, "argus.dedup_key: does not match"),
        ({"source__ip": "198.51.100.7"}, "argus.dedup_key: does not match"),
        ({"argus__event_count": 5}, "argus.event_count: does not match 1 events"),
        ({"rule__id": None}, "incomplete record"),
        ({"rule__name": "  "}, "rule_name: cannot be empty"),
        ({"event__id": None}, "event.id: must be a string"),
        ({"event__risk_score": 80.5}, "event.risk_score: must be a whole number"),
        ({"event__risk_score": "80"}, "event.risk_score: must be a whole number"),
        ({"event__risk_score": True}, "event.risk_score: must be a whole number"),
        ({"event__risk_score": None}, "event.risk_score: must be a whole number"),
        ({"event__risk_score": 101}, "score: must be between 0 and 100"),
        ({"@timestamp": "yesterday"}, "@timestamp: is not valid ISO-8601"),
        ({"@timestamp": 1700000000}, "@timestamp: must be an ISO-8601 string"),
        ({"@timestamp": "2026-11-01T08:00:00"}, "timestamp: must be timezone-aware"),
        ({"threat__tactic": {"id": ["TA0006", "TA0001"], "name": ["a", "b"]}}, "exactly one"),
        ({"threat__technique": {"id": ["X1"], "name": ["bad"]}}, "technique_id: must look like"),
        ({"argus__event_ids": []}, "argus.event_ids: must be a non-empty list"),
        ({"argus__event_ids": "e1"}, "argus.event_ids: must be a non-empty list"),
        ({"argus__detection_type": "magic"}, "detection_type: must be one of"),
    ],
)
def test_bad_alert_record_is_refused(changes: dict[str, Any], message: str) -> None:
    event = make_event(1, name="e1")
    data = alert_record(make_alert([event]), **changes)
    with pytest.raises(SchemaError) as info:
        alert_from_ecs(data, {"e1": event})
    assert message in str(info.value)


def test_rule_alert_without_mitre_is_refused() -> None:
    event = make_event(1, name="e1")
    data = alert_record(make_alert([event]), threat=None)
    with pytest.raises(SchemaError, match="rule alerts must be mapped to MITRE"):
        alert_from_ecs(data, {"e1": event})


def test_missing_detection_type_defaults_to_rule() -> None:
    event = make_event(1, name="e1")
    original = make_alert([event])
    data = alert_record(original, argus__detection_type=None)
    assert alert_from_ecs(data, {"e1": event}) == original


def test_alert_from_ecs_needs_a_dict() -> None:
    bad: Any = ["not", "a", "dict"]
    with pytest.raises(SchemaError, match="alert: must be a JSON object"):
        alert_from_ecs(bad, {})


def test_jsonl_error_keeps_its_parts() -> None:
    err = JsonlError("data/alerts.jsonl", 7, "invalid JSON")
    assert (err.path, err.line_number, err.message) == (
        Path("data/alerts.jsonl"),
        7,
        "invalid JSON",
    )
    assert str(err) == f"{Path('data/alerts.jsonl')}:7: invalid JSON"
