"""Unit tests for argus.reporting.html_report (ARG-52)."""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from jinja2 import DictLoader, Environment, StrictUndefined, UndefinedError

from argus.export.jsonl import write_alerts, write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique
from argus.reporting import html_report
from argus.reporting.html_report import (
    DEFAULT_REPORT_PATH,
    REPORT_TITLE,
    TEMPLATE_NAME,
    AlertRow,
    ReportAlert,
    ReportData,
    SourceSummary,
    SummaryCount,
    build_report_data,
    create_environment,
    format_timestamp,
    read_report_alerts,
    render_report,
    write_report,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
GENERATED = datetime(2026, 12, 8, 9, 30, tzinfo=UTC)
ATTACKER = "203.0.113.66"
SCANNER = "198.51.100.23"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


# --- helpers -----------------------------------------------------------------------
def make_event(minutes: float, event_id: str, ip: str = ATTACKER) -> Event:
    """One failed SSH login `minutes` after T0."""
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"Failed password for root from {ip} port 22 ssh2 (+{minutes})",
        source_ip=ip,
        id=event_id,
    )


def make_alert(
    events: list[Event],
    *,
    alert_id: str,
    rule_id: str = "SL-AUTH-001",
    rule_name: str = "SSH brute force",
    score: int = 73,
    kind: DetectionType = DetectionType.RULE,
    ip: str | None = ATTACKER,
) -> Alert:
    return Alert(
        rule_id=rule_id,
        rule_name=rule_name,
        rule_description="test alert",
        ruleset="argus-auth",
        mitre=BRUTE_FORCE if kind is DetectionType.RULE else None,
        score=score,
        events=events,
        detection_type=kind,
        timestamp=events[0].timestamp,
        source_ip=ip,
        id=alert_id,
    )


@pytest.fixture
def events() -> list[Event]:
    return [
        make_event(0, "e1"),
        make_event(1, "e2"),
        make_event(30, "e3", SCANNER),
        make_event(-5, "e0", SCANNER),  # out of order on purpose: the earliest event
    ]


@pytest.fixture
def alerts(events: list[Event]) -> list[ReportAlert]:
    rule = make_alert(events[:2], alert_id="a-rule")
    anomaly = make_alert(
        [events[2]],
        alert_id="a-anomaly",
        rule_id="AN-ZSCORE",
        rule_name="Z-score anomaly",
        score=95,
        kind=DetectionType.ANOMALY,
        ip=SCANNER,
    )
    low = make_alert([events[3]], alert_id="a-low", score=20, ip=None)
    return [ReportAlert(rule, 2), ReportAlert(anomaly), ReportAlert(low)]


def write_inputs(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> tuple[Path, Path]:
    """Write events.jsonl and an alerts.enriched.jsonl with argus.duplicate_count."""
    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.enriched.jsonl"
    write_events(events_path, events)
    lines = []
    for item in alerts:
        record = item.alert.to_ecs()
        record["argus"]["duplicate_count"] = item.duplicate_count
        lines.append(json.dumps(record, separators=(",", ":")))
    alerts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return events_path, alerts_path


def alert_ids_in(html: str) -> list[str]:
    return re.findall(r'<tr class="alert" id="alert-([^"]+)">', html)


# --- constants and data classes ----------------------------------------------------
def test_constants() -> None:
    assert Path("reports") / "report.html" == DEFAULT_REPORT_PATH
    assert TEMPLATE_NAME == "report.html.j2"
    assert REPORT_TITLE == "Argus security report"


def test_report_alert_defaults_to_no_merged_repeat(alerts: list[ReportAlert]) -> None:
    assert ReportAlert(alerts[1].alert).duplicate_count == 0


def test_data_classes_are_frozen(alerts: list[ReportAlert]) -> None:
    with pytest.raises(AttributeError):
        alerts[0].duplicate_count = 5  # type: ignore[misc]


# --- format_timestamp --------------------------------------------------------------
def test_format_timestamp_utc() -> None:
    assert format_timestamp(T0) == "2026-11-01 08:00:00 UTC"


def test_format_timestamp_converts_other_zones_to_utc() -> None:
    tunis = timezone(timedelta(hours=1))
    assert format_timestamp(datetime(2026, 11, 1, 9, 0, 59, tzinfo=tunis)) == (
        "2026-11-01 08:00:59 UTC"
    )


def test_format_timestamp_rejects_naive_datetime() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        format_timestamp(datetime(2026, 11, 1, 8, 0))  # noqa: DTZ001


# --- build_report_data -------------------------------------------------------------
def test_build_counts_events_and_time_span(events: list[Event], alerts: list[ReportAlert]) -> None:
    data = build_report_data(events, alerts, generated_at=GENERATED)
    assert data.event_count == 4
    assert data.first_event == "2026-11-01 07:55:00 UTC"
    assert data.last_event == "2026-11-01 08:30:00 UTC"
    assert data.generated_at == "2026-12-08 09:30:00 UTC"


def test_build_defaults(events: list[Event], alerts: list[ReportAlert]) -> None:
    data = build_report_data(events, alerts, generated_at=GENERATED)
    assert data.title == REPORT_TITLE
    assert data.events_file == "events.jsonl"
    assert data.alerts_file == "alerts.enriched.jsonl"


def test_build_custom_labels(events: list[Event], alerts: list[ReportAlert]) -> None:
    data = build_report_data(
        events,
        alerts,
        generated_at=GENERATED,
        events_file="e.jsonl",
        alerts_file="a.jsonl",
        title="Lab run",
    )
    assert (data.title, data.events_file, data.alerts_file) == ("Lab run", "e.jsonl", "a.jsonl")


def test_build_sorts_by_score_then_start(events: list[Event], alerts: list[ReportAlert]) -> None:
    data = build_report_data(events, reversed(alerts), generated_at=GENERATED)
    assert [row.alert_id for row in data.alerts] == ["a-anomaly", "a-rule", "a-low"]


def test_build_ties_are_broken_by_start_rule_and_id(events: list[Event]) -> None:
    late = make_alert([events[1]], alert_id="z-late")
    early_b = make_alert([events[0]], alert_id="b", rule_id="SL-AUTH-002")
    early_a2 = make_alert([events[0]], alert_id="a2")
    early_a1 = make_alert([events[0]], alert_id="a1")
    items = [ReportAlert(a) for a in (late, early_b, early_a2, early_a1)]
    data = build_report_data([], items, generated_at=GENERATED)
    assert [row.alert_id for row in data.alerts] == ["a1", "a2", "b", "z-late"]


def test_build_counts_alerts_and_occurrences(
    events: list[Event], alerts: list[ReportAlert]
) -> None:
    data = build_report_data(events, alerts, generated_at=GENERATED)
    assert data.alert_count == 3
    assert data.occurrence_count == 5  # (1 + 2) + (1 + 0) + (1 + 0)


def test_build_row_fields(events: list[Event], alerts: list[ReportAlert]) -> None:
    row = build_report_data(events, alerts, generated_at=GENERATED).alerts[1]
    assert row == AlertRow(
        alert_id="a-rule",
        rule_id="SL-AUTH-001",
        rule_name="SSH brute force",
        detection_type="rule",
        score=73,
        severity="high",
        source_ip=ATTACKER,
        start="2026-11-01 08:00:00 UTC",
        end="2026-11-01 08:01:00 UTC",
        event_count=2,
        duplicate_count=2,
    )


def test_build_severity_and_type_of_anomaly(events: list[Event], alerts: list[ReportAlert]) -> None:
    row = build_report_data(events, alerts, generated_at=GENERATED).alerts[0]
    assert (row.severity, row.detection_type) == ("critical", "anomaly")


def test_build_missing_source_ip_shows_dash(events: list[Event], alerts: list[ReportAlert]) -> None:
    row = build_report_data(events, alerts, generated_at=GENERATED).alerts[2]
    assert (row.source_ip, row.severity) == ("-", "low")


def test_build_with_no_events_and_no_alerts() -> None:
    data = build_report_data([], [], generated_at=GENERATED)
    assert data == ReportData(
        title=REPORT_TITLE,
        generated_at="2026-12-08 09:30:00 UTC",
        events_file="events.jsonl",
        alerts_file="alerts.enriched.jsonl",
        event_count=0,
        first_event=None,
        last_event=None,
        alert_count=0,
        occurrence_count=0,
        alerts=(),
        by_severity=(
            SummaryCount("critical", 0, 0),
            SummaryCount("high", 0, 0),
            SummaryCount("medium", 0, 0),
            SummaryCount("low", 0, 0),
        ),
        by_type=(SummaryCount("rule", 0, 0), SummaryCount("anomaly", 0, 0)),
        by_rule=(),
        top_sources=(),
        source_count=0,
        evidence=(),
    )


def test_build_summary_of_the_fixture_alerts(
    events: list[Event], alerts: list[ReportAlert]
) -> None:
    data = build_report_data(events, alerts, generated_at=GENERATED)
    assert data.by_severity == (
        SummaryCount("critical", 1, 1),
        SummaryCount("high", 1, 3),
        SummaryCount("medium", 0, 0),
        SummaryCount("low", 1, 1),
    )
    assert data.by_type == (SummaryCount("rule", 2, 4), SummaryCount("anomaly", 1, 1))
    assert data.by_rule == (SummaryCount("SL-AUTH-001", 2, 4), SummaryCount("AN-ZSCORE", 1, 1))
    assert data.source_count == 3
    assert data.top_sources == (
        SourceSummary(SCANNER, 1, 1, "critical", 95, ("AN-ZSCORE",)),
        SourceSummary(ATTACKER, 1, 3, "high", 73, ("SL-AUTH-001",)),
        SourceSummary("-", 1, 1, "low", 20, ("SL-AUTH-001",)),
    )


def test_build_accepts_a_generator_of_events(events: list[Event]) -> None:
    def stream() -> Iterator[Event]:
        yield from events

    assert build_report_data(stream(), [], generated_at=GENERATED).event_count == 4


# --- read_report_alerts ------------------------------------------------------------
def test_read_reattaches_events_and_duplicate_count(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    _, alerts_path = write_inputs(tmp_path, events, alerts)
    loaded = read_report_alerts(alerts_path, {e.id: e for e in events})
    assert [item.alert.id for item in loaded] == ["a-rule", "a-anomaly", "a-low"]
    assert [item.duplicate_count for item in loaded] == [2, 0, 0]
    assert loaded[0].alert == alerts[0].alert


def test_read_plain_alerts_file_has_no_merged_repeats(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [item.alert for item in alerts])  # no argus.duplicate_count
    loaded = read_report_alerts(path, {e.id: e for e in events})
    assert [item.duplicate_count for item in loaded] == [0, 0, 0]


@pytest.mark.parametrize("bad", [-1, -2, True, "3", 2.5, None])
def test_read_invalid_duplicate_count_falls_back_to_zero(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert], bad: object
) -> None:
    record = alerts[0].alert.to_ecs()
    record["argus"]["duplicate_count"] = bad
    path = tmp_path / "alerts.jsonl"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    loaded = read_report_alerts(path, {e.id: e for e in events})
    assert loaded[0].duplicate_count == 0


def test_read_argus_section_that_is_not_an_object(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    record = alerts[0].alert.to_ecs()
    path = tmp_path / "alerts.jsonl"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    # Same record, then the private helper with a broken "argus" section.
    assert read_report_alerts(path, {e.id: e for e in events})[0].duplicate_count == 0
    assert html_report._duplicate_count({"argus": "not an object"}) == 0
    assert html_report._duplicate_count({}) == 0
    assert html_report._duplicate_count({"argus": {"duplicate_count": 0}}) == 0
    assert html_report._duplicate_count({"argus": {"duplicate_count": 4}}) == 4


def test_read_skips_corrupt_and_orphan_alerts(
    tmp_path: Path,
    events: list[Event],
    alerts: list[ReportAlert],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, alerts_path = write_inputs(tmp_path, events, alerts)
    with alerts_path.open("a", encoding="utf-8") as f:
        f.write("{not json\n")
        f.write(json.dumps({"event": {"kind": "event"}}) + "\n")
    known = {e.id: e for e in events if e.id != "e3"}  # the anomaly's evidence is missing
    with caplog.at_level(logging.WARNING):
        loaded = read_report_alerts(alerts_path, known)
    assert [item.alert.id for item in loaded] == ["a-rule", "a-low"]
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "Skipping alert record 2" in messages  # orphan anomaly
    assert "event.kind" in messages  # record that is not an alert


def test_read_missing_file_raises_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        read_report_alerts(tmp_path / "missing.jsonl", {})


# --- create_environment ------------------------------------------------------------
def test_environment_escapes_and_is_strict() -> None:
    env = create_environment()
    assert env.autoescape is True
    assert env.undefined is StrictUndefined


def test_environment_finds_the_packaged_template() -> None:
    template = create_environment().get_template(TEMPLATE_NAME)
    assert template.filename is not None
    assert Path(template.filename).parts[-3:] == ("reporting", "templates", "report.html.j2")


def test_environment_escapes_a_template_from_a_string() -> None:
    env = create_environment()
    assert env.from_string("{{ x }}").render(x="<b>") == "&lt;b&gt;"


# --- render_report -----------------------------------------------------------------
@pytest.fixture
def data(events: list[Event], alerts: list[ReportAlert]) -> ReportData:
    return build_report_data(events, alerts, generated_at=GENERATED)


def test_render_is_a_complete_html_document(data: ReportData) -> None:
    html = render_report(data)
    assert html.startswith("<!DOCTYPE html>\n")
    assert html.endswith("</html>\n")
    assert '<meta charset="utf-8">' in html
    assert "<title>Argus security report</title>" in html


def test_render_shows_the_overview(data: ReportData) -> None:
    html = render_report(data)
    for text in (
        "Generated 2026-12-08 09:30:00 UTC",
        "<td>events.jsonl</td>",
        "<td>alerts.enriched.jsonl</td>",
        '<td class="num">4</td>',
        "<td>2026-11-01 07:55:00 UTC</td>",
        "<td>2026-11-01 08:30:00 UTC</td>",
        '<td class="num">3</td>',
        '<td class="num">5</td>',
    ):
        assert text in html


def test_render_has_one_row_per_alert_in_order(data: ReportData) -> None:
    html = render_report(data)
    assert alert_ids_in(html) == ["a-anomaly", "a-rule", "a-low"]
    assert len(alert_ids_in(html)) == data.alert_count


def test_render_shows_each_alert_field(data: ReportData) -> None:
    html = render_report(data)
    for text in (
        '<span class="sev sev-high">high</span>',
        '<span class="sev sev-critical">critical</span>',
        '<span class="sev sev-low">low</span>',
        "<td>SL-AUTH-001</td>",
        "<td>SSH brute force</td>",
        "<td>AN-ZSCORE</td>",
        "<td>anomaly</td>",
        "<td>rule</td>",
        f"<td>{ATTACKER}</td>",
        "<td>-</td>",
        "<td>2026-11-01 08:01:00 UTC</td>",
    ):
        assert text in html


def test_render_without_alerts_says_so() -> None:
    html = render_report(build_report_data([], [], generated_at=GENERATED))
    assert '<p class="empty">No alerts were found in alerts.enriched.jsonl.</p>' in html
    assert '<table class="alerts">' not in html
    assert alert_ids_in(html) == []
    assert html.count("<td>-</td>") == 2  # no first and no last event


def test_render_is_self_contained(data: ReportData) -> None:
    html = render_report(data).lower()
    for forbidden in (
        "<script",
        "<link",
        "<img",
        "<iframe",
        "src=",
        "href=",
        "@import",
        "url(",
        "http://",
        "https://",
    ):
        assert forbidden not in html
    assert "content-security-policy" in html
    assert "default-src 'none'" in html


def test_render_escapes_log_derived_text(events: list[Event]) -> None:
    hostile = make_alert(
        [events[0]], alert_id="x", rule_name='<script>alert("x")</script>', score=50
    )
    html = render_report(build_report_data([], [ReportAlert(hostile)], generated_at=GENERATED))
    assert "<script>" not in html
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in html


def test_render_escapes_the_title_and_file_names() -> None:
    data = build_report_data(
        [], [], generated_at=GENERATED, title="<i>t</i>", events_file="<e>", alerts_file="&a"
    )
    html = render_report(data)
    assert "<title>&lt;i&gt;t&lt;/i&gt;</title>" in html
    assert "<td>&lt;e&gt;</td>" in html
    assert "<td>&amp;a</td>" in html


def test_render_uses_a_given_environment(data: ReportData) -> None:
    env = Environment(
        loader=DictLoader({TEMPLATE_NAME: "{{ report.alert_count }} alerts"}), autoescape=True
    )
    assert render_report(data, environment=env) == "3 alerts"


def test_render_strict_undefined_catches_template_typos(data: ReportData) -> None:
    env = create_environment()
    env.loader = DictLoader({TEMPLATE_NAME: "{{ report.no_such_field }}"})
    with pytest.raises(UndefinedError):
        render_report(data, environment=env)


def test_render_is_deterministic(data: ReportData) -> None:
    assert render_report(data) == render_report(data)


# --- write_report ------------------------------------------------------------------
def test_write_creates_the_report(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    output = tmp_path / "reports" / "nested" / "report.html"  # folders are created
    data = write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert output.is_file()
    assert data.event_count == 4
    assert data.alert_count == 3
    assert data.occurrence_count == 5
    assert output.read_text(encoding="utf-8") == render_report(data)


def test_write_matches_the_in_memory_build(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    data = write_report(events_path, alerts_path, tmp_path / "r.html", generated_at=GENERATED)
    assert data == build_report_data(events, alerts, generated_at=GENERATED)


def test_write_shows_file_names_not_full_paths(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    output = tmp_path / "r.html"
    data = write_report(str(events_path), str(alerts_path), output, generated_at=GENERATED)
    assert (data.events_file, data.alerts_file) == ("events.jsonl", "alerts.enriched.jsonl")
    assert str(tmp_path) not in output.read_text(encoding="utf-8")


def test_write_uses_utf8_and_lf_only(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    output = tmp_path / "r.html"
    write_report(events_path, alerts_path, output, generated_at=GENERATED, title="Rapport été")
    raw = output.read_bytes()
    assert b"\r\n" not in raw
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert "Rapport été".encode() in raw


def test_write_is_reproducible_with_a_fixed_time(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    first, second = tmp_path / "1.html", tmp_path / "2.html"
    write_report(events_path, alerts_path, first, generated_at=GENERATED)
    write_report(events_path, alerts_path, second, generated_at=GENERATED)
    assert first.read_bytes() == second.read_bytes()


def test_write_defaults_generated_at_to_now(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    before = datetime.now(UTC).replace(microsecond=0)
    data = write_report(events_path, alerts_path, tmp_path / "r.html")
    after = datetime.now(UTC)
    stamp = datetime.strptime(data.generated_at, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    assert before <= stamp <= after


def test_write_replaces_an_existing_report_and_leaves_no_temp_file(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    output = out_dir / "report.html"
    output.write_text("old", encoding="utf-8")
    write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert output.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert [p.name for p in out_dir.iterdir()] == ["report.html"]


def test_write_failure_keeps_the_old_report_and_removes_the_temp_file(
    tmp_path: Path,
    events: list[Event],
    alerts: list[ReportAlert],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    output = out_dir / "report.html"
    output.write_text("old", encoding="utf-8")

    def broken_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert output.read_text(encoding="utf-8") == "old"
    assert [p.name for p in out_dir.iterdir()] == ["report.html"]


def test_write_skips_bad_lines_instead_of_stopping(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> None:
    events_path, alerts_path = write_inputs(tmp_path, events, alerts)
    with events_path.open("a", encoding="utf-8") as f:
        f.write("{broken\n")
    with alerts_path.open("a", encoding="utf-8") as f:
        f.write("{broken\n")
    data = write_report(events_path, alerts_path, tmp_path / "r.html", generated_at=GENERATED)
    assert (data.event_count, data.alert_count) == (4, 3)


def test_write_with_empty_inputs(tmp_path: Path) -> None:
    events_path, alerts_path = write_inputs(tmp_path, [], [])
    alerts_path.write_text("", encoding="utf-8")
    output = tmp_path / "r.html"
    data = write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert (data.event_count, data.alert_count) == (0, 0)
    assert "No alerts were found" in output.read_text(encoding="utf-8")


def test_write_missing_events_file_raises_and_writes_nothing(tmp_path: Path) -> None:
    output = tmp_path / "r.html"
    with pytest.raises(OSError):
        write_report(tmp_path / "missing.jsonl", tmp_path / "a.jsonl", output)
    assert not output.exists()
