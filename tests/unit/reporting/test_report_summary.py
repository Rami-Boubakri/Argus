"""Unit tests for the summary of argus.reporting.html_report (ARG-54, FR-RPT-04)."""

from __future__ import annotations

import itertools
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from argus.export.jsonl import write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique
from argus.reporting.html_report import (
    DETECTION_TYPE_ORDER,
    SEVERITY_ORDER,
    TOP_SOURCES_LIMIT,
    UNKNOWN_SOURCE,
    ReportAlert,
    ReportData,
    SourceSummary,
    SummaryCount,
    build_report_data,
    render_report,
    write_report,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
GENERATED = datetime(2026, 12, 8, 9, 30, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


# --- helpers -----------------------------------------------------------------------
def make_alert(
    alert_id: str,
    *,
    ip: str | None = "203.0.113.66",
    rule_id: str = "SL-AUTH-001",
    score: int = 73,
    minute: int = 0,
    kind: DetectionType = DetectionType.RULE,
) -> Alert:
    """One alert with a single evidence event `minute` minutes after T0."""
    event = Event(
        timestamp=T0 + timedelta(minutes=minute),
        dataset="system.auth",
        action="ssh_login",
        original=f"Failed password for root from {ip}",
        source_ip=ip,
        id=f"ev-{alert_id}",
    )
    return Alert(
        rule_id=rule_id,
        rule_name=f"name of {rule_id}",
        rule_description="test alert",
        ruleset="argus-auth",
        mitre=BRUTE_FORCE if kind is DetectionType.RULE else None,
        score=score,
        events=[event],
        detection_type=kind,
        timestamp=event.timestamp,
        source_ip=ip,
        id=alert_id,
    )


def item(alert_id: str, merged: int = 0, **kwargs: object) -> ReportAlert:
    return ReportAlert(make_alert(alert_id, **kwargs), merged)  # type: ignore[arg-type]


def build(items: list[ReportAlert]) -> ReportData:
    return build_report_data([], items, generated_at=GENERATED)


def counts(lines: tuple[SummaryCount, ...]) -> list[tuple[str, int, int]]:
    return [(line.label, line.alerts, line.occurrences) for line in lines]


@pytest.fixture
def mixed() -> list[ReportAlert]:
    """A rule alert and an anomaly alert on one IP, a second IP, and one without an IP."""
    return [
        item("r1", 4, ip="203.0.113.66", rule_id="SL-AUTH-001", score=73),
        item("z1", 0, ip="203.0.113.66", rule_id="AN-ZSCORE", score=95, kind=DetectionType.ANOMALY),
        item(
            "i1", 1, ip="203.0.113.66", rule_id="AN-IFOREST", score=55, kind=DetectionType.ANOMALY
        ),
        item("w1", 0, ip="198.51.100.23", rule_id="SL-WEB-001", score=45),
        item("n1", 2, ip=None, rule_id="SL-AUTH-001", score=10),
    ]


def section(html: str, name: str) -> str:
    """The text of `<section id="name">...</section>`."""
    match = re.search(rf'<section id="{name}">(.*?)</section>', html, re.DOTALL)
    assert match is not None
    return match.group(1)


def table(html: str, table_id: str) -> str:
    match = re.search(rf'<table class="summary" id="{table_id}">(.*?)</table>', html, re.DOTALL)
    assert match is not None
    return match.group(1)


def _cells(row: str) -> list[str]:
    """The cell texts of one table row, tags removed."""
    cells = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.DOTALL)
    return [re.sub(r"<[^>]+>", "", cell).strip() for cell in cells]


def body_cells(table_html: str) -> list[list[str]]:
    """The cell texts of every <tbody> row of a table."""
    body = re.search(r"<tbody>(.*?)</tbody>", table_html, re.DOTALL)
    assert body is not None
    return [_cells(row) for row in re.findall(r"<tr[^>]*>(.*?)</tr>", body.group(1), re.DOTALL)]


# --- constants and data classes ----------------------------------------------------
def test_constants() -> None:
    assert SEVERITY_ORDER == ("critical", "high", "medium", "low")
    assert DETECTION_TYPE_ORDER == ("rule", "anomaly")
    assert TOP_SOURCES_LIMIT == 10
    assert UNKNOWN_SOURCE == "-"


def test_summary_classes_hold_their_fields_and_are_frozen() -> None:
    line = SummaryCount("high", 2, 5)
    source = SourceSummary("203.0.113.66", 2, 5, "high", 73, ("A", "B"))
    assert (line.label, line.alerts, line.occurrences) == ("high", 2, 5)
    assert (source.source_ip, source.alerts, source.occurrences) == ("203.0.113.66", 2, 5)
    assert (source.max_severity, source.max_score, source.rule_ids) == ("high", 73, ("A", "B"))
    with pytest.raises(AttributeError):
        line.alerts = 3  # type: ignore[misc]
    with pytest.raises(AttributeError):
        source.max_score = 1  # type: ignore[misc]


# --- by severity and by type -------------------------------------------------------
def test_severity_lines_follow_the_fixed_order_and_show_zero(mixed: list[ReportAlert]) -> None:
    data = build(mixed)
    assert counts(data.by_severity) == [
        ("critical", 1, 1),  # z1
        ("high", 1, 5),  # r1: 1 + 4
        ("medium", 2, 3),  # i1 (1 + 1) and w1 (1)
        ("low", 1, 3),  # n1: 1 + 2
    ]


def test_every_severity_and_type_shows_with_no_alert() -> None:
    data = build([])
    assert counts(data.by_severity) == [
        ("critical", 0, 0),
        ("high", 0, 0),
        ("medium", 0, 0),
        ("low", 0, 0),
    ]
    assert counts(data.by_type) == [("rule", 0, 0), ("anomaly", 0, 0)]


def test_a_missing_severity_stays_in_place_between_the_others() -> None:
    data = build([item("a", score=95), item("b", score=5)])
    assert [line.label for line in data.by_severity] == ["critical", "high", "medium", "low"]
    assert counts(data.by_severity)[1:3] == [("high", 0, 0), ("medium", 0, 0)]


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (0, "low"),
        (39, "low"),
        (40, "medium"),
        (69, "medium"),
        (70, "high"),
        (89, "high"),
        (90, "critical"),
        (100, "critical"),
    ],
)
def test_severity_boundaries(score: int, severity: str) -> None:
    data = build([item("a", score=score)])
    assert [line.label for line in data.by_severity if line.alerts] == [severity]
    assert data.top_sources[0].max_severity == severity


def test_type_lines_count_rule_and_anomaly(mixed: list[ReportAlert]) -> None:
    data = build(mixed)
    assert counts(data.by_type) == [("rule", 3, 9), ("anomaly", 2, 3)]


def test_only_anomalies_leaves_rule_at_zero() -> None:
    data = build([item("a", kind=DetectionType.ANOMALY, rule_id="AN-RF", score=80)])
    assert counts(data.by_type) == [("rule", 0, 0), ("anomaly", 1, 1)]


def test_occurrences_are_one_plus_the_merged_repeats() -> None:
    data = build([item("a", 0), item("b", 3)])
    assert counts(data.by_severity)[1] == ("high", 2, 5)  # (1 + 0) + (1 + 3)
    assert data.occurrence_count == 5


def test_every_summary_adds_up_to_the_alert_list(mixed: list[ReportAlert]) -> None:
    data = build(mixed)
    for lines in (data.by_severity, data.by_type, data.by_rule):
        assert sum(line.alerts for line in lines) == data.alert_count == 5
        assert sum(line.occurrences for line in lines) == data.occurrence_count == 12
    assert sum(line.alerts for line in data.top_sources) == data.alert_count
    assert sum(line.occurrences for line in data.top_sources) == data.occurrence_count


# --- by rule ------------------------------------------------------------------------
def test_rule_lines_are_sorted_by_alerts_then_occurrences_then_id(
    mixed: list[ReportAlert],
) -> None:
    data = build(mixed)
    assert counts(data.by_rule) == [
        ("SL-AUTH-001", 2, 8),  # most alerts
        ("AN-IFOREST", 1, 2),  # same alerts as the three below, most occurrences
        ("AN-ZSCORE", 1, 1),  # tie on alerts and occurrences: by id
        ("SL-WEB-001", 1, 1),
    ]


def test_rule_lines_are_empty_without_alerts() -> None:
    assert build([]).by_rule == ()


# --- top sources -------------------------------------------------------------------
def test_top_sources_group_by_ip(mixed: list[ReportAlert]) -> None:
    data = build(mixed)
    assert data.source_count == 3
    assert data.top_sources == (
        SourceSummary(
            "203.0.113.66", 3, 8, "critical", 95, ("AN-IFOREST", "AN-ZSCORE", "SL-AUTH-001")
        ),
        SourceSummary("198.51.100.23", 1, 1, "medium", 45, ("SL-WEB-001",)),
        SourceSummary("-", 1, 3, "low", 10, ("SL-AUTH-001",)),
    )


def test_alerts_without_an_ip_are_grouped_as_a_dash() -> None:
    data = build([item("a", ip=None), item("b", ip=None, rule_id="SL-AUTH-002")])
    assert data.top_sources == (
        SourceSummary("-", 2, 2, "high", 73, ("SL-AUTH-001", "SL-AUTH-002")),
    )
    assert data.source_count == 1


def test_rule_ids_of_a_source_are_distinct_and_sorted() -> None:
    items = [item(str(i), rule_id=rule) for i, rule in enumerate(["B", "A", "B", "C", "A"])]
    assert build(items).top_sources[0].rule_ids == ("A", "B", "C")


def test_sources_sort_by_score_then_alert_count_then_ip() -> None:
    items = [
        item("a", ip="10.0.0.9", score=60),
        item("b", ip="10.0.0.2", score=60),
        item("c", ip="10.0.0.5", score=60),
        item("d", ip="10.0.0.5", score=10),  # 10.0.0.5 has two alerts at max score 60
        item("e", ip="10.0.0.7", score=99),
        item("f", ip="10.0.0.1", score=20),
    ]
    order = [line.source_ip for line in build(items).top_sources]
    assert order == ["10.0.0.7", "10.0.0.5", "10.0.0.2", "10.0.0.9", "10.0.0.1"]


def test_sources_use_the_highest_score_of_their_alerts() -> None:
    data = build([item("a", score=30), item("b", score=88), item("c", score=50)])
    line = data.top_sources[0]
    assert (line.alerts, line.max_score, line.max_severity) == (3, 88, "high")


def test_only_the_top_ten_sources_are_kept() -> None:
    items = [item(f"a{i}", ip=f"10.0.0.{i}", score=50 + i) for i in range(1, TOP_SOURCES_LIMIT + 3)]
    data = build(items)
    assert len(data.top_sources) == TOP_SOURCES_LIMIT == 10
    assert data.source_count == 12
    assert data.top_sources[0].source_ip == "10.0.0.12"  # the highest score
    assert data.top_sources[-1].source_ip == "10.0.0.3"  # 10.0.0.1 and 10.0.0.2 are cut
    # The summaries by severity and rule still count every alert.
    assert sum(line.alerts for line in data.by_severity) == 12


def test_exactly_ten_sources_are_all_kept() -> None:
    items = [item(f"a{i}", ip=f"10.0.0.{i}") for i in range(TOP_SOURCES_LIMIT)]
    data = build(items)
    assert (len(data.top_sources), data.source_count) == (10, 10)


def test_no_sources_without_alerts() -> None:
    data = build([])
    assert (data.top_sources, data.source_count) == ((), 0)


def test_summary_does_not_depend_on_the_input_order(mixed: list[ReportAlert]) -> None:
    expected = build(mixed)
    for permutation in itertools.islice(itertools.permutations(mixed), 24):
        assert build(list(permutation)) == expected


# --- rendering ---------------------------------------------------------------------
def test_summary_sits_between_the_overview_and_the_alerts(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    positions = [html.index(f'<section id="{name}">') for name in ("overview", "summary", "alerts")]
    assert positions == sorted(positions)
    assert len(set(positions)) == 3


def test_render_severity_table_shows_every_severity_in_order(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    assert body_cells(table(html, "by-severity")) == [
        ["critical", "1", "1"],
        ["high", "1", "5"],
        ["medium", "2", "3"],
        ["low", "1", "3"],
    ]
    assert '<span class="sev sev-critical">critical</span>' in table(html, "by-severity")


def test_render_severity_table_shows_zero_rows() -> None:
    html = render_report(build([item("a", score=95)]))
    assert body_cells(table(html, "by-severity")) == [
        ["critical", "1", "1"],
        ["high", "0", "0"],
        ["medium", "0", "0"],
        ["low", "0", "0"],
    ]


def test_render_type_table(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    assert body_cells(table(html, "by-type")) == [["rule", "3", "9"], ["anomaly", "2", "3"]]


def test_render_rule_table(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    assert body_cells(table(html, "by-rule")) == [
        ["SL-AUTH-001", "2", "8"],
        ["AN-IFOREST", "1", "2"],
        ["AN-ZSCORE", "1", "1"],
        ["SL-WEB-001", "1", "1"],
    ]


def test_render_totals_match_the_overview(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    for table_id in ("by-severity", "by-type", "by-rule"):
        footer = re.search(r"<tfoot>(.*?)</tfoot>", table(html, table_id), re.DOTALL)
        assert footer is not None
        assert _cells(footer.group(1)) == ["Total", "5", "12"]


def test_render_top_sources_table(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    assert body_cells(table(html, "top-sources")) == [
        ["203.0.113.66", "3", "8", "critical", "95", "AN-IFOREST, AN-ZSCORE, SL-AUTH-001"],
        ["198.51.100.23", "1", "1", "medium", "45", "SL-WEB-001"],
        ["-", "1", "3", "low", "10", "SL-AUTH-001"],
    ]
    assert "3 of 3 source(s)" in html


def test_render_explains_why_an_ip_appears_in_several_alerts(mixed: list[ReportAlert]) -> None:
    text = " ".join(section(render_report(build(mixed)), "summary").split())
    assert "different detectors flag the same attack" in text
    assert "deduplication keys on the rule" in text


def test_render_says_how_many_sources_are_shown() -> None:
    items = [item(f"a{i}", ip=f"10.0.0.{i}") for i in range(1, 14)]
    html = render_report(build(items))
    assert "10 of 13 source(s)" in html
    assert len(body_cells(table(html, "top-sources"))) == 10


def test_render_summary_of_an_empty_report() -> None:
    html = render_report(build([]))
    assert body_cells(table(html, "by-severity")) == [
        ["critical", "0", "0"],
        ["high", "0", "0"],
        ["medium", "0", "0"],
        ["low", "0", "0"],
    ]
    assert body_cells(table(html, "by-type")) == [["rule", "0", "0"], ["anomaly", "0", "0"]]
    assert 'id="by-rule"' not in html
    assert 'id="top-sources"' not in html
    assert '<p class="empty">No alerts to count.</p>' in html
    assert '<p class="empty">No source IPs to list.</p>' in html


def test_render_summary_agrees_with_the_alert_table(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed))
    rows = re.findall(r'<tr class="alert" id="alert-[^"]+">(.*?)</tr>', html, re.DOTALL)
    assert len(rows) == 5
    severities = [_cells(row)[0] for row in rows]
    summary = {line[0]: int(line[1]) for line in body_cells(table(html, "by-severity"))}
    for severity in SEVERITY_ORDER:
        assert severities.count(severity) == summary[severity]


def test_render_escapes_rule_ids_in_the_summary() -> None:
    hostile = '<script>alert("x")</script>'
    html = render_report(build([item("a", rule_id=hostile)]))
    assert "<script>" not in html
    assert html.count("&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;") >= 3  # table, source, rule
    assert hostile not in section(html, "summary")


def test_render_summary_keeps_the_report_self_contained(mixed: list[ReportAlert]) -> None:
    html = render_report(build(mixed)).lower()
    for forbidden in ("<script", "<link", "<img", "src=", "href=", "url(", "http://", "https://"):
        assert forbidden not in html
    assert "default-src 'none'" in html


def test_render_is_deterministic_with_a_summary(mixed: list[ReportAlert]) -> None:
    assert render_report(build(mixed)) == render_report(build(list(reversed(mixed))))


# --- from files --------------------------------------------------------------------
def test_write_report_summarises_the_alerts_file(tmp_path: Path, mixed: list[ReportAlert]) -> None:
    events = [event for entry in mixed for event in entry.alert.events]
    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.enriched.jsonl"
    write_events(events_path, events)
    lines = []
    for entry in mixed:
        record = entry.alert.to_ecs()
        record["argus"]["duplicate_count"] = entry.duplicate_count
        lines.append(json.dumps(record, separators=(",", ":")))
    alerts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    output = tmp_path / "reports" / "report.html"
    data = write_report(events_path, alerts_path, output, generated_at=GENERATED)

    assert data == build_report_data(events, mixed, generated_at=GENERATED)
    html = output.read_text(encoding="utf-8")
    assert body_cells(table(html, "by-type")) == [["rule", "3", "9"], ["anomaly", "2", "3"]]
    assert body_cells(table(html, "top-sources"))[0][:3] == ["203.0.113.66", "3", "8"]
    assert html.endswith("</html>\n")
