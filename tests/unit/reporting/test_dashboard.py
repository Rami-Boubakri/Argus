"""Unit tests for argus.reporting.dashboard (ARG-68, FR-RPT-05, AT-22).

The web layer is tested with Flask's test client on small JSONL files written in tmp_path;
nothing listens on a port.
"""

from __future__ import annotations

import dataclasses
import json
import os
import runpy
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient

from argus.export.jsonl import write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique
from argus.reporting import dashboard
from argus.reporting.dashboard import (
    DEFAULT_ALERTS_PATH,
    DEFAULT_HOST,
    DEFAULT_LIMIT,
    DEFAULT_PORT,
    MAX_LIMIT,
    MAX_TEXT_CHARS,
    MITRE_TACTICS,
    ORDERS,
    SORT_KEYS,
    AlertStore,
    ChartBar,
    DashboardQuery,
    QueryError,
    build_console_view,
    build_parser,
    create_app,
    filter_alerts,
    main,
    parse_query,
    sort_rows,
)
from argus.reporting.html_report import AlertRow, ReportAlert, build_report_data

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
SCANNING = MitreTechnique("TA0043", "Reconnaissance", "T1595", "Active Scanning")
DISCOVERY = MitreTechnique("TA0007", "Discovery", "T1082", "System Information Discovery")
SCANNER = "8.8.8.8"
INTERNAL = "192.168.56.10"
SMALL = "10.0.0.2"
BIG = "10.0.0.10"
RAW = "Nov  1 08:00:00 host sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2"


# --- helpers -----------------------------------------------------------------------
def make_event(
    event_id: str,
    *,
    minute: float = 0,
    original: str = RAW,
    ip: str | None = SCANNER,
    user: str | None = "root",
) -> Event:
    return Event(
        timestamp=T0 + timedelta(minutes=minute),
        dataset="system.auth",
        action="ssh_login",
        original=original,
        source_ip=ip,
        user_name=user,
        id=event_id,
    )


def make_alert(
    events: list[Event],
    alert_id: str,
    *,
    rule_id: str = "SL-AUTH-001",
    rule_name: str = "SSH brute force",
    description: str = "Five failed logins in five minutes",
    score: int = 73,
    kind: DetectionType = DetectionType.RULE,
    mitre: MitreTechnique | None = BRUTE_FORCE,
    ip: str | None = SCANNER,
) -> Alert:
    return Alert(
        rule_id=rule_id,
        rule_name=rule_name,
        rule_description=description,
        ruleset="argus-auth",
        mitre=mitre,
        score=score,
        events=events,
        detection_type=kind,
        timestamp=events[0].timestamp,
        source_ip=ip,
        geo_country_iso="US" if ip == SCANNER else None,
        as_org_name="GOOGLE" if ip == SCANNER else None,
        id=alert_id,
    )


def sample() -> tuple[list[Event], list[ReportAlert]]:
    """Four alerts: high rule, critical anomaly (no MITRE), medium rule, low rule without IP."""
    events = [
        make_event("e1", minute=0),
        make_event("e2", minute=1),
        make_event("e3", minute=10, ip=INTERNAL, user="admin", original="web scan from internal"),
        make_event("e4", minute=20, ip=SMALL, user=None, original="GET /wp-login.php 404"),
        make_event("e5", minute=30, ip=None, user=None, original="kernel: low noise"),
    ]
    rule = make_alert(events[:2], "a-rule")
    anomaly = make_alert(
        [events[2]],
        "a-anom",
        rule_id="AN-ZSCORE",
        rule_name="Z-score anomaly",
        description="Unusual request rate",
        score=95,
        kind=DetectionType.ANOMALY,
        mitre=None,
        ip=INTERNAL,
    )
    web = make_alert(
        [events[3]],
        "a-web",
        rule_id="SL-WEB-001",
        rule_name="Web scan",
        score=45,
        mitre=SCANNING,
        ip=SMALL,
    )
    low = make_alert(
        [events[4]],
        "a-low",
        rule_id="SL-SYS-001",
        rule_name="Kernel noise",
        score=20,
        mitre=DISCOVERY,
        ip=None,
    )
    return events, [ReportAlert(rule, 2), ReportAlert(anomaly), ReportAlert(web), ReportAlert(low)]


def write_inputs(
    tmp_path: Path, events: list[Event], alerts: list[ReportAlert]
) -> tuple[Path, Path]:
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


@pytest.fixture
def alerts() -> list[ReportAlert]:
    return sample()[1]


@pytest.fixture
def paths(tmp_path: Path) -> tuple[Path, Path]:
    events, items = sample()
    return write_inputs(tmp_path, events, items)


@pytest.fixture
def app(paths: tuple[Path, Path]) -> Flask:
    return create_app(paths[1], paths[0])


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def ids_in(html: str) -> list[str]:
    """Alert ids linked from the table, in table order."""
    found = []
    for part in html.split('href="/alerts/')[1:]:
        found.append(part.split('"', 1)[0])
    return found


def api(client: FlaskClient, query: str = "") -> dict[str, Any]:
    response = client.get(f"/api/alerts{query}")
    assert response.status_code == 200
    body = response.get_json()
    assert isinstance(body, dict)
    return body


# --- constants ---------------------------------------------------------------------
def test_constants() -> None:
    assert Path("data") / "alerts.enriched.jsonl" == DEFAULT_ALERTS_PATH
    assert DEFAULT_HOST == "127.0.0.1"
    assert DEFAULT_PORT == 8050
    assert (DEFAULT_LIMIT, MAX_LIMIT, MAX_TEXT_CHARS) == (100, 500, 200)
    assert ORDERS == ("asc", "desc")
    assert tuple(SORT_KEYS) == ("score", "time", "rule", "source", "events", "occurrences")


# --- parse_query -------------------------------------------------------------------
def test_parse_query_defaults() -> None:
    query = parse_query({})
    assert query == DashboardQuery()
    assert (query.sort, query.order, query.page, query.limit) == ("score", "desc", 1, 100)
    assert query.as_params() == {}


def test_parse_query_reads_every_parameter() -> None:
    query = parse_query(
        {
            "severity": "High",
            "type": "RULE",
            "rule": " SL-AUTH-001 ",
            "source": SCANNER,
            "q": "root",
            "sort": "time",
            "order": "asc",
            "page": "2",
            "limit": "10",
        }
    )
    assert query == DashboardQuery(
        "high", "rule", "SL-AUTH-001", SCANNER, "root", "time", "asc", 2, 10
    )
    assert query.as_params() == {
        "severity": "high",
        "type": "rule",
        "rule": "SL-AUTH-001",
        "source": SCANNER,
        "q": "root",
        "sort": "time",
        "order": "asc",
        "page": "2",
        "limit": "10",
    }


def test_parse_query_empty_values_mean_not_set() -> None:
    blank = {name: "  " for name in ("severity", "type", "rule", "source", "q", "sort", "order")}
    blank |= {"page": "", "limit": ""}
    assert parse_query(blank) == DashboardQuery()


def test_parse_query_ignores_unknown_parameters() -> None:
    assert parse_query({"color": "red", "severity": "low"}) == DashboardQuery(severity="low")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"severity": "urgent"}, "severity must be one of: critical, high, medium, low"),
        ({"type": "magic"}, "type must be one of: rule, anomaly"),
        ({"sort": "colour"}, "sort must be one of: score, time"),
        ({"order": "up"}, "order must be one of: asc, desc"),
        ({"q": "x" * (MAX_TEXT_CHARS + 1)}, "q is longer than 200 characters"),
        ({"rule": "x" * (MAX_TEXT_CHARS + 1)}, "rule is longer than 200 characters"),
        ({"source": "x" * (MAX_TEXT_CHARS + 1)}, "source is longer than 200 characters"),
        ({"page": "abc"}, "page must be a whole number"),
        ({"page": "1.5"}, "page must be a whole number"),
        ({"page": "0"}, "page must be at least 1"),
        ({"page": "-3"}, "page must be at least 1"),
        ({"limit": "0"}, "limit must be between 1 and 500"),
        ({"limit": "501"}, "limit must be between 1 and 500"),
        ({"limit": "ten"}, "limit must be a whole number"),
    ],
)
def test_parse_query_refuses_bad_values(args: dict[str, str], message: str) -> None:
    with pytest.raises(QueryError, match=message):
        parse_query(args)


def test_parse_query_accepts_the_limits() -> None:
    assert parse_query({"limit": "1"}).limit == 1
    assert parse_query({"limit": "500"}).limit == MAX_LIMIT
    assert parse_query({"q": "x" * MAX_TEXT_CHARS}).text == "x" * MAX_TEXT_CHARS


def test_query_error_is_a_value_error() -> None:
    assert issubclass(QueryError, ValueError)


def test_dashboard_query_is_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        DashboardQuery().page = 2  # type: ignore[misc]


# --- filter_alerts -----------------------------------------------------------------
def ids(items: list[ReportAlert]) -> list[str]:
    return [item.alert.id for item in items]


def test_filter_without_filters_keeps_everything_in_order(alerts: list[ReportAlert]) -> None:
    assert ids(filter_alerts(alerts, DashboardQuery())) == ["a-rule", "a-anom", "a-web", "a-low"]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        (DashboardQuery(severity="high"), ["a-rule"]),
        (DashboardQuery(severity="critical"), ["a-anom"]),
        (DashboardQuery(severity="medium"), ["a-web"]),
        (DashboardQuery(detection_type="anomaly"), ["a-anom"]),
        (DashboardQuery(detection_type="rule"), ["a-rule", "a-web", "a-low"]),
        (DashboardQuery(rule="SL-WEB-001"), ["a-web"]),
        (DashboardQuery(rule="SL-WEB"), []),
        (DashboardQuery(source=SCANNER), ["a-rule"]),
        (DashboardQuery(source="-"), ["a-low"]),
        (DashboardQuery(source="8.8.8"), []),
        (DashboardQuery(severity="high", detection_type="anomaly"), []),
        (DashboardQuery(severity="high", rule="SL-AUTH-001", source=SCANNER), ["a-rule"]),
    ],
)
def test_filter_by_field(
    alerts: list[ReportAlert], query: DashboardQuery, expected: list[str]
) -> None:
    assert ids(filter_alerts(alerts, query)) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("brute", ["a-rule"]),  # rule name
        ("BRUTE FORCE", ["a-rule"]),  # ignores case; also the MITRE technique name
        ("unusual request", ["a-anom"]),  # description
        ("credential access", ["a-rule"]),  # MITRE tactic
        ("T1110", ["a-rule"]),
        ("google", ["a-rule"]),  # ASN organisation
        ("admin", ["a-anom"]),  # user of an evidence event
        ("wp-login", ["a-web"]),  # raw log line of an evidence event
        ("argus-auth", ["a-rule", "a-anom", "a-web", "a-low"]),  # ruleset
        ("nothing like this", []),
    ],
)
def test_free_text_search(alerts: list[ReportAlert], text: str, expected: list[str]) -> None:
    assert ids(filter_alerts(alerts, DashboardQuery(text=text))) == expected


def test_free_text_search_combines_with_the_other_filters(alerts: list[ReportAlert]) -> None:
    assert ids(filter_alerts(alerts, DashboardQuery(text="argus-auth", severity="low"))) == [
        "a-low"
    ]


# --- sort_rows ---------------------------------------------------------------------
def rows_of(alerts: list[ReportAlert]) -> tuple[AlertRow, ...]:
    return build_report_data((), alerts, generated_at=T0).alerts


def test_sort_by_every_key(alerts: list[ReportAlert]) -> None:
    rows = rows_of(alerts)
    by = {key: [row.alert_id for row in sort_rows(rows, key, "asc")] for key in SORT_KEYS}
    assert by["score"] == ["a-low", "a-web", "a-rule", "a-anom"]
    assert by["time"] == ["a-rule", "a-anom", "a-web", "a-low"]
    assert by["rule"] == ["a-anom", "a-rule", "a-low", "a-web"]
    # 8.8.8.8, 10.0.0.2, 192.168.56.10 in numeric order, then the alert without IP
    assert by["source"] == ["a-rule", "a-web", "a-anom", "a-low"]
    assert by["events"][-1] == "a-rule"  # the only alert with two events
    assert by["occurrences"][-1] == "a-rule"  # 2 repeats merged
    for key in SORT_KEYS:
        assert [r.alert_id for r in sort_rows(rows, key, "desc")][0] == by[key][-1]


def test_sort_orders_ip_addresses_by_number() -> None:
    low, high = make_event("x1", ip=SMALL), make_event("x2", ip=BIG)
    items = [
        ReportAlert(make_alert([high], "big", ip=BIG)),
        ReportAlert(make_alert([low], "small", ip=SMALL)),
    ]
    rows = rows_of(items)
    assert [r.alert_id for r in sort_rows(rows, "source", "asc")] == ["small", "big"]


def test_sort_puts_ipv4_ipv6_and_text_in_a_fixed_order() -> None:
    keys = [dashboard._ip_key(value) for value in ("zzz", "::1", "1.2.3.4", "-")]
    assert sorted(keys) == [
        dashboard._ip_key("1.2.3.4"),
        dashboard._ip_key("::1"),
        dashboard._ip_key("-"),
        dashboard._ip_key("zzz"),
    ]


def test_sort_is_stable_for_equal_values(alerts: list[ReportAlert]) -> None:
    rows = rows_of(alerts)
    same = [dataclasses.replace(row, event_count=1) for row in rows]
    assert [r.alert_id for r in sort_rows(same, "events", "asc")] == [r.alert_id for r in same]
    assert [r.alert_id for r in sort_rows(same, "events", "desc")] == [r.alert_id for r in same]


def test_sort_default_matches_the_report_order(alerts: list[ReportAlert]) -> None:
    rows = rows_of(alerts)
    assert sort_rows(rows, "score", "desc") == rows


def test_sort_refuses_unknown_key_and_order(alerts: list[ReportAlert]) -> None:
    rows = rows_of(alerts)
    with pytest.raises(QueryError, match="sort must be one of"):
        sort_rows(rows, "colour", "asc")
    with pytest.raises(QueryError, match="order must be one of"):
        sort_rows(rows, "score", "sideways")


# --- AlertStore --------------------------------------------------------------------
def test_store_reads_alerts_and_reuses_the_result(
    paths: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AlertStore(paths[1], paths[0])
    first = store.snapshot()
    assert first.status == "ok"
    assert first.message == ""
    assert (first.alerts_file, first.events_file) == ("alerts.enriched.jsonl", "events.jsonl")
    assert len(first.alerts) == 4
    assert first.skipped == 0
    assert first.alerts[0].duplicate_count == 2

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the files did not change, nothing should be read")

    monkeypatch.setattr(dashboard, "read_report_alerts", boom)
    assert store.snapshot() is first


def test_store_reads_again_when_a_file_changes(paths: tuple[Path, Path]) -> None:
    events_path, alerts_path = paths
    store = AlertStore(alerts_path, events_path)
    assert len(store.snapshot().alerts) == 4
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    alerts_path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    os.utime(alerts_path, ns=(1, 1))  # a different modification time, whatever the clock
    assert len(store.snapshot().alerts) == 2


def test_store_uses_the_events_file_next_to_the_alerts_by_default(
    paths: tuple[Path, Path],
) -> None:
    store = AlertStore(paths[1])
    assert store.events_path == paths[0]
    assert store.snapshot().status == "ok"


def test_store_accepts_text_paths(paths: tuple[Path, Path]) -> None:
    assert len(AlertStore(str(paths[1]), str(paths[0])).snapshot().alerts) == 4


def test_store_without_alerts_file(tmp_path: Path) -> None:
    snap = AlertStore(tmp_path / "alerts.enriched.jsonl").snapshot()
    assert snap.status == "no_alerts_file"
    assert snap.alerts == ()
    assert "alerts.enriched.jsonl was not found" in snap.message
    assert str(tmp_path) not in snap.message


def test_store_without_events_file(paths: tuple[Path, Path]) -> None:
    paths[0].unlink()
    snap = AlertStore(paths[1], paths[0]).snapshot()
    assert snap.status == "no_events_file"
    assert snap.alerts == ()
    assert "events.jsonl was not found" in snap.message


def test_store_sees_a_file_that_appears_later(tmp_path: Path) -> None:
    store = AlertStore(tmp_path / "alerts.enriched.jsonl")
    assert store.snapshot().status == "no_alerts_file"
    events, items = sample()
    write_inputs(tmp_path, events, items)
    assert store.snapshot().status == "ok"


@pytest.mark.parametrize("content", ["", "\n\n", "this is not json\n"])
def test_store_with_an_empty_alerts_file(tmp_path: Path, content: str) -> None:
    events, items = sample()
    events_path, alerts_path = write_inputs(tmp_path, events, items)
    alerts_path.write_text(content, encoding="utf-8")
    snap = AlertStore(alerts_path, events_path).snapshot()
    assert snap.status == "empty"
    assert snap.alerts == ()
    assert snap.skipped == 0
    assert snap.message == "alerts.enriched.jsonl has no alert yet."


def test_store_counts_alert_lines_it_cannot_rebuild(paths: tuple[Path, Path]) -> None:
    events_path, alerts_path = paths
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["argus"]["event_ids"] = ["missing-event"]
    alerts_path.write_text("\n".join([json.dumps(record), *lines[1:]]) + "\n", encoding="utf-8")
    snap = AlertStore(alerts_path, events_path).snapshot()
    assert (snap.status, len(snap.alerts), snap.skipped) == ("ok", 3, 1)


def test_store_with_only_unusable_alerts_is_ok_but_empty(paths: tuple[Path, Path]) -> None:
    events_path, alerts_path = paths
    record = json.loads(alerts_path.read_text(encoding="utf-8").splitlines()[0])
    record["argus"]["event_ids"] = ["missing-event"]
    alerts_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    snap = AlertStore(alerts_path, events_path).snapshot()
    assert (snap.status, snap.alerts, snap.skipped) == ("ok", (), 1)


def test_store_with_an_unreadable_file(tmp_path: Path) -> None:
    events, items = sample()
    events_path, _ = write_inputs(tmp_path, events, items)
    folder = tmp_path / "alerts-folder"
    folder.mkdir()
    snap = AlertStore(folder, events_path).snapshot()
    assert snap.status == "unreadable"
    assert snap.alerts == ()
    assert "could not be read" in snap.message


def test_snapshot_is_frozen(paths: tuple[Path, Path]) -> None:
    snap = AlertStore(paths[1], paths[0]).snapshot()
    with pytest.raises(dataclasses.FrozenInstanceError):
        snap.status = "x"  # type: ignore[misc]


# --- the pages ---------------------------------------------------------------------
def test_index_lists_every_alert_by_score(client: FlaskClient) -> None:
    response = client.get("/")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert response.mimetype == "text/html"
    assert ids_in(html) == ["a-anom", "a-rule", "a-web", "a-low"]
    assert "<td>Alerts in the file</td>" not in html
    assert 'Alerts in the file</th><td class="num">4</td>' in html
    assert 'Alerts matching the filters</th><td class="num">4</td>' in html
    assert 'Occurrences (incl. merged repeats)</th><td class="num">6</td>' in html
    assert "Page 1 of 1" in html
    assert "Top sources (4 in total)" in html


def test_index_shows_only_the_file_names(client: FlaskClient, tmp_path: Path) -> None:
    assert str(tmp_path) not in client.get("/").get_data(as_text=True)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("?severity=high", ["a-rule"]),
        ("?severity=HIGH", ["a-rule"]),
        ("?type=anomaly", ["a-anom"]),
        ("?rule=SL-WEB-001", ["a-web"]),
        ("?source=8.8.8.8", ["a-rule"]),
        ("?source=-", ["a-low"]),
        ("?q=wp-login", ["a-web"]),
        ("?sort=rule&order=asc", ["a-anom", "a-rule", "a-low", "a-web"]),
        ("?sort=time&order=desc", ["a-low", "a-web", "a-anom", "a-rule"]),
        ("?severity=high&type=anomaly", []),
        ("?color=red&severity=low", ["a-low"]),
        ("?severity=&q=", ["a-anom", "a-rule", "a-web", "a-low"]),
    ],
)
def test_index_applies_the_query(client: FlaskClient, query: str, expected: list[str]) -> None:
    html = client.get(f"/{query}").get_data(as_text=True)
    assert ids_in(html) == expected
    if not expected:
        assert '<p class="empty">No alert matches the filters.</p>' in html


def test_index_summary_follows_the_filters(client: FlaskClient) -> None:
    html = client.get("/?type=rule").get_data(as_text=True)
    assert 'Alerts matching the filters</th><td class="num">3</td>' in html
    assert 'Alerts in the file</th><td class="num">4</td>' in html
    by_rule = html.split('id="by-rule"')[1].split("</section>")[0]
    assert "SL-AUTH-001" in by_rule
    assert "AN-ZSCORE" not in by_rule


def test_index_filter_form_keeps_the_selected_values(client: FlaskClient) -> None:
    html = client.get("/?severity=high&type=rule&rule=SL-AUTH-001&source=8.8.8.8&q=root").get_data(
        as_text=True
    )
    assert '<option value="high" selected>' in html
    assert '<option value="rule" selected>' in html
    assert '<option value="SL-AUTH-001" selected>' in html
    assert 'name="source" value="8.8.8.8"' in html
    assert 'name="q" value="root"' in html
    assert '<option value="score" selected>' in html
    assert '<option value="desc" selected>' in html


def test_index_links_keep_the_filters_and_reset_the_page(client: FlaskClient) -> None:
    html = client.get("/?type=rule&limit=1&page=2&sort=rule&order=asc").get_data(as_text=True)
    assert 'href="/?type=rule&amp;sort=rule&amp;order=desc&amp;limit=1"' in html  # flips the order
    assert 'href="/?type=rule&amp;sort=score&amp;order=desc&amp;limit=1"' in html  # new column
    assert 'href="/?type=rule&amp;sort=time&amp;order=asc&amp;limit=1"' in html
    assert 'href="/?type=rule&amp;sort=rule&amp;order=asc&amp;limit=1&amp;severity=high"' in html
    assert 'href="/?type=rule&amp;sort=rule&amp;order=asc&amp;limit=1&amp;page=1"' not in html


def test_index_summary_links_filter_by_severity_rule_and_source(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    assert 'href="/?severity=critical"' in html
    assert 'href="/?type=anomaly"' in html
    assert 'href="/?rule=SL-AUTH-001"' in html
    assert 'href="/?source=8.8.8.8"' in html


def test_index_pagination(client: FlaskClient) -> None:
    first = client.get("/?limit=3").get_data(as_text=True)
    assert ids_in(first) == ["a-anom", "a-rule", "a-web"]
    assert "Page 1 of 2" in first
    assert ">Next</a>" in first
    assert ">Previous</a>" not in first
    second = client.get("/?limit=3&page=2").get_data(as_text=True)
    assert ids_in(second) == ["a-low"]
    assert "Page 2 of 2" in second
    assert 'href="/?limit=3">Previous</a>' in second
    assert ">Next</a>" not in second


def test_index_page_out_of_range_is_a_400(client: FlaskClient) -> None:
    response = client.get("/?limit=3&page=3")
    assert response.status_code == 400
    assert "page must be between 1 and 2" in response.get_data(as_text=True)
    assert client.get("/?severity=low&page=2").status_code == 400
    assert client.get("/?severity=low&page=1").status_code == 200


@pytest.mark.parametrize(
    "query", ["?severity=urgent", "?sort=colour", "?page=x", "?limit=9999", "?order=up"]
)
def test_index_bad_query_is_a_400_page(client: FlaskClient, query: str) -> None:
    response = client.get(f"/{query}")
    html = response.get_data(as_text=True)
    assert response.status_code == 400
    assert response.mimetype == "text/html"
    assert "<h2>Error 400</h2>" in html
    assert 'href="/">Back to the alerts</a>' in html


def test_bad_value_is_escaped_in_the_error_message(client: FlaskClient) -> None:
    response = client.get("/?sort=<script>alert(1)</script>")
    assert response.status_code == 400
    assert "<script>" not in response.get_data(as_text=True)


# --- the detail page ---------------------------------------------------------------
def test_alert_page_shows_the_evidence(client: FlaskClient) -> None:
    response = client.get("/alerts/a-rule")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "SL-AUTH-001" in html
    assert "SSH brute force" in html
    assert "TA0006 Credential Access" in html
    assert "T1110 Brute Force" in html
    assert f"{SCANNER} (public)" in html
    assert "GOOGLE" in html
    assert "2 (merged repeats: 2)" not in html
    assert "3 (merged repeats: 2)" in html
    assert html.count('<tr class="event">') == 2
    assert f'<pre class="raw">{RAW}</pre>' in html
    assert '<a class="btn primary" href="#evidence">Review evidence (2 events)</a>' in html
    assert html.index('id="evidence"') < html.index("<dt>Alert id</dt>")  # evidence first
    assert '<span class="usr">root</span>' in html
    assert 'href="/">Back to the alerts</a>' in html


def test_alert_page_without_mitre_or_ip(client: FlaskClient) -> None:
    no_mitre = client.get("/alerts/a-anom").get_data(as_text=True)
    assert "<dt>MITRE tactic</dt><dd>-</dd>" in no_mitre
    assert f"{INTERNAL} (internal)" in no_mitre
    no_ip = client.get("/alerts/a-low").get_data(as_text=True)
    assert "<dt>Source IP</dt><dd>- (-)</dd>" in no_ip


def test_alert_page_unknown_id_is_a_404_page(client: FlaskClient) -> None:
    response = client.get("/alerts/nope")
    assert response.status_code == 404
    assert response.mimetype == "text/html"
    assert "No alert has the id &#39;nope&#39;." in response.get_data(as_text=True)


def test_unknown_page_is_a_404_page(client: FlaskClient) -> None:
    response = client.get("/nothing/here")
    assert response.status_code == 404
    assert "<h2>Error 404</h2>" in response.get_data(as_text=True)


def test_only_get_is_allowed(client: FlaskClient) -> None:
    assert client.post("/").status_code == 405
    assert client.post("/api/alerts").status_code == 405


# --- the JSON API ------------------------------------------------------------------
def test_api_lists_alerts_with_a_summary(client: FlaskClient) -> None:
    body = api(client)
    assert body["status"] == "ok"
    assert body["message"] == ""
    assert (body["total"], body["occurrences"], body["skipped"]) == (4, 6, 0)
    assert (body["page"], body["pages"], body["limit"]) == (1, 1, 100)
    assert [row["alert_id"] for row in body["alerts"]] == ["a-anom", "a-rule", "a-web", "a-low"]
    first = body["alerts"][0]
    assert first["rule_id"] == "AN-ZSCORE"
    assert first["severity"] == "critical"
    assert first["source_ip"] == INTERNAL
    summary = body["summary"]
    assert [line["label"] for line in summary["by_severity"]] == [
        "critical",
        "high",
        "medium",
        "low",
    ]
    assert [line["alerts"] for line in summary["by_severity"]] == [1, 1, 1, 1]
    assert [line["label"] for line in summary["by_type"]] == ["rule", "anomaly"]
    assert {line["label"] for line in summary["by_rule"]} == {
        "AN-ZSCORE",
        "SL-AUTH-001",
        "SL-SYS-001",
        "SL-WEB-001",
    }
    assert summary["source_count"] == 4
    assert summary["top_sources"][0]["source_ip"] == INTERNAL


def test_api_uses_the_same_query_as_the_page(client: FlaskClient) -> None:
    body = api(client, "?type=rule&sort=rule&order=asc&limit=2&page=2")
    assert body["total"] == 3
    assert (body["page"], body["pages"], body["limit"]) == (2, 2, 2)
    assert [row["alert_id"] for row in body["alerts"]] == ["a-web"]
    assert body["summary"]["by_type"][1] == {"label": "anomaly", "alerts": 0, "occurrences": 0}


def test_api_bad_query_is_a_json_400(client: FlaskClient) -> None:
    response = client.get("/api/alerts?severity=urgent&page=x")
    assert response.status_code == 400
    assert response.mimetype == "application/json"
    assert response.get_json() == {"error": "severity must be one of: critical, high, medium, low"}
    assert client.get("/api/alerts?page=9").status_code == 400


def test_api_one_alert_with_its_evidence(client: FlaskClient) -> None:
    response = client.get("/api/alerts/a-rule")
    body = response.get_json()
    assert response.status_code == 200
    assert body["row"]["alert_id"] == "a-rule"
    assert body["row"]["duplicate_count"] == 2
    assert body["occurrences"] == 3
    assert body["mitre_technique"] == "T1110 Brute Force"
    assert [event["event_id"] for event in body["events"]] == ["e1", "e2"]
    assert body["events"][0]["original"] == RAW


def test_api_unknown_alert_is_a_json_404(client: FlaskClient) -> None:
    response = client.get("/api/alerts/nope")
    assert response.status_code == 404
    assert response.get_json() == {"error": "No alert has the id 'nope'."}
    other = client.get("/api/nothing")
    assert other.status_code == 404
    assert other.mimetype == "application/json"


# --- missing, empty or changing files ----------------------------------------------
def test_missing_alerts_file_is_a_friendly_page(tmp_path: Path) -> None:
    client = create_app(tmp_path / "alerts.enriched.jsonl").test_client()
    response = client.get("/")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '<p class="notice" data-status="no_alerts_file">' in html
    assert "alerts.enriched.jsonl was not found" in html
    assert "<table" not in html.split('id="notice"')[1].split("</section>")[0]
    assert str(tmp_path) not in html


def test_missing_events_file_is_a_friendly_page(paths: tuple[Path, Path]) -> None:
    paths[0].unlink()
    html = create_app(paths[1], paths[0]).test_client().get("/").get_data(as_text=True)
    assert 'data-status="no_events_file"' in html
    assert "start the dashboard with --events" in html


def test_empty_alerts_file_is_a_friendly_page(tmp_path: Path) -> None:
    events, items = sample()
    events_path, alerts_path = write_inputs(tmp_path, events, items)
    alerts_path.write_text("", encoding="utf-8")
    response = create_app(alerts_path, events_path).test_client().get("/")
    assert response.status_code == 200
    assert 'data-status="empty"' in response.get_data(as_text=True)


def test_unreadable_alerts_file_is_a_friendly_page(tmp_path: Path) -> None:
    events, items = sample()
    events_path, _ = write_inputs(tmp_path, events, items)
    folder = tmp_path / "folder"
    folder.mkdir()
    response = create_app(folder, events_path).test_client().get("/")
    assert response.status_code == 200
    assert 'data-status="unreadable"' in response.get_data(as_text=True)


def test_api_with_a_missing_file_returns_the_status(tmp_path: Path) -> None:
    client = create_app(tmp_path / "alerts.enriched.jsonl").test_client()
    body = api(client)
    assert body["status"] == "no_alerts_file"
    assert body["total"] == 0
    assert body["alerts"] == []
    assert body["pages"] == 1
    assert "was not found" in body["message"]
    assert client.get("/api/alerts/a-rule").status_code == 404


def test_page_reports_alert_lines_that_could_not_be_loaded(paths: tuple[Path, Path]) -> None:
    events_path, alerts_path = paths
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["argus"]["event_ids"] = ["missing-event"]
    alerts_path.write_text("\n".join([json.dumps(record), *lines[1:]]) + "\n", encoding="utf-8")
    client = create_app(alerts_path, events_path).test_client()
    assert "1 line(s) of alerts.enriched.jsonl could not be loaded" in (
        client.get("/").get_data(as_text=True)
    )
    assert api(client)["skipped"] == 1


def test_new_run_shows_up_without_restarting(paths: tuple[Path, Path]) -> None:
    events_path, alerts_path = paths
    client = create_app(alerts_path, events_path).test_client()
    assert api(client)["total"] == 4
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    alerts_path.write_text("\n".join(lines[:1]) + "\n", encoding="utf-8")
    os.utime(alerts_path, ns=(2, 2))
    assert [row["alert_id"] for row in api(client)["alerts"]] == ["a-rule"]
    assert client.get("/alerts/a-anom").status_code == 404


def test_app_reads_nothing_until_the_first_request(tmp_path: Path) -> None:
    app = create_app(tmp_path / "later" / "alerts.enriched.jsonl")
    assert isinstance(app.extensions["argus_store"], AlertStore)
    assert app.test_client().get("/").status_code == 200


# --- hostile content and headers ---------------------------------------------------
def hostile_app(tmp_path: Path) -> FlaskClient:
    evil = '<script>alert("xss")</script>\x1b[31m\u202e'
    events = [make_event("h1", original=f"Failed password for {evil}", user=evil)]
    alert = make_alert(
        events,
        "a-evil",
        rule_id="SL-EVIL-001",
        rule_name='<img src=x onerror="alert(1)">',
        description=evil,
    )
    events_path, alerts_path = write_inputs(tmp_path, events, [ReportAlert(alert)])
    return create_app(alerts_path, events_path).test_client()


@pytest.mark.parametrize("path", ["/", "/alerts/a-evil", "/?q=%3Cscript%3E", "/?source=%3Cb%3E"])
def test_log_text_is_escaped_on_every_page(tmp_path: Path, path: str) -> None:
    html = hostile_app(tmp_path).get(path).get_data(as_text=True)
    assert "<script>" not in html
    assert "<img" not in html
    assert "\x1b" not in html
    assert "\u202e" not in html


def test_alert_page_shows_hostile_text_as_visible_text(tmp_path: Path) -> None:
    html = hostile_app(tmp_path).get("/alerts/a-evil").get_data(as_text=True)
    assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in html
    assert "\\x1b[31m\\u202e" in html
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in html


def test_filters_echoed_in_the_form_are_escaped(client: FlaskClient) -> None:
    html = client.get('/?q="><script>x</script>').get_data(as_text=True)
    assert "<script>" not in html
    assert 'value="&#34;&gt;&lt;script&gt;x&lt;/script&gt;"' in html


def test_alert_id_with_markup_in_the_url_is_not_echoed_raw(client: FlaskClient) -> None:
    response = client.get("/alerts/<script>")
    assert response.status_code == 404
    assert "<script>" not in response.get_data(as_text=True)


@pytest.mark.parametrize("path", ["/", "/alerts/a-rule", "/api/alerts", "/nothing", "/?page=x"])
def test_every_response_has_the_security_headers(client: FlaskClient, path: str) -> None:
    headers = client.get(path).headers
    policy = headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src" not in policy
    assert "form-action 'self'" in policy
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"


def test_pages_have_no_script_and_no_external_link(client: FlaskClient) -> None:
    for path in ("/", "/alerts/a-rule", "/?q=zzz"):
        html = client.get(path).get_data(as_text=True).lower()
        assert "<script" not in html
        assert "http://" not in html
        assert "https://" not in html
        assert "<link" not in html


# --- the console view (charts) ----------------------------------------------------
def view_of(items: list[ReportAlert], buckets: int = 3) -> Any:
    data = build_report_data((), items, generated_at=T0)
    return build_console_view(items, data, buckets=buckets)


def test_console_view_counts_the_headline_numbers(alerts: list[ReportAlert]) -> None:
    view = view_of(alerts)
    assert (view.total, view.critical, view.high, view.sources) == (4, 1, 1, 4)
    assert (view.rule_alerts, view.anomaly_alerts) == (3, 1)
    assert (view.max_score, view.max_severity) == (95, "critical")


def test_console_view_severity_slices_and_donut(alerts: list[ReportAlert]) -> None:
    view = view_of(alerts)
    assert view.severity == (
        ChartBar("critical", 1, 25, "critical"),
        ChartBar("high", 1, 25, "high"),
        ChartBar("medium", 1, 25, "medium"),
        ChartBar("low", 1, 25, "low"),
    )
    assert view.donut == (
        "var(--sev-critical) 0% 25%, var(--sev-high) 25% 50%, "
        "var(--sev-medium) 50% 75%, var(--sev-low) 75% 100%"
    )


def test_console_view_donut_skips_empty_severities(alerts: list[ReportAlert]) -> None:
    view = view_of([alerts[0], alerts[2]])  # one high and one medium
    assert view.donut == "var(--sev-high) 0% 50%, var(--sev-medium) 50% 100%"
    assert [bar.percent for bar in view.severity] == [0, 50, 50, 0]


def test_console_view_timeline_uses_equal_slices(alerts: list[ReportAlert]) -> None:
    view = view_of(alerts, buckets=3)  # alerts at minutes 0, 10, 20 and 30
    assert [bar.count for bar in view.timeline] == [1, 1, 2]
    assert [bar.percent for bar in view.timeline] == [50, 50, 100]
    assert [bar.label for bar in view.timeline] == [
        "2026-11-01 08:00:00 UTC",
        "2026-11-01 08:10:00 UTC",
        "2026-11-01 08:20:00 UTC",
    ]
    assert (view.timeline_start, view.timeline_end) == (
        "2026-11-01 08:00:00 UTC",
        "2026-11-01 08:30:00 UTC",
    )


def test_console_view_timeline_with_one_moment(alerts: list[ReportAlert]) -> None:
    view = view_of([alerts[0]], buckets=4)
    assert [bar.count for bar in view.timeline] == [1, 0, 0, 0]
    assert view.timeline_start == view.timeline_end == "2026-11-01 08:00:00 UTC"


def test_console_view_mitre_tactics_in_kill_chain_order(alerts: list[ReportAlert]) -> None:
    view = view_of(alerts)
    assert [bar.label for bar in view.tactics] == list(MITRE_TACTICS)
    counts = {bar.label: bar.count for bar in view.tactics}
    assert counts["Credential Access"] == counts["Reconnaissance"] == counts["Discovery"] == 1
    assert sum(counts.values()) == 3  # the anomaly has no MITRE mapping
    assert view.tactic_coverage == 3
    assert {bar.percent for bar in view.tactics} == {0, 100}


def test_console_view_ignores_a_tactic_outside_the_matrix() -> None:
    odd = MitreTechnique("TA0099", "Custom Tactic", "T1999", "Custom")
    item = ReportAlert(make_alert([make_event("x1")], "a-odd", mitre=odd))
    view = view_of([item])
    assert view.tactic_coverage == 0
    assert all(bar.count == 0 and bar.percent == 0 for bar in view.tactics)


def test_console_view_top_sources_have_bar_sizes(alerts: list[ReportAlert]) -> None:
    extra = ReportAlert(make_alert([make_event("x2", minute=5)], "a-more", score=80))
    view = view_of([*alerts, extra])
    bars = {bar.label: bar for bar in view.top_sources}
    assert bars[SCANNER] == ChartBar(SCANNER, 2, 100, "high")
    assert bars[INTERNAL] == ChartBar(INTERNAL, 1, 50, "critical")
    assert sorted(bar.percent for bar in view.top_sources) == [50, 50, 50, 100]


def test_console_view_of_nothing() -> None:
    view = view_of([])
    assert (view.total, view.max_score, view.max_severity) == (0, 0, "")
    assert view.donut == "var(--line) 0% 100%"
    assert view.timeline == ()
    assert view.top_sources == ()
    assert (view.timeline_start, view.timeline_end) == ("-", "-")
    assert all(bar.percent == 0 for bar in view.severity)


def test_console_view_refuses_zero_buckets(alerts: list[ReportAlert]) -> None:
    with pytest.raises(ValueError, match="buckets"):
        view_of(alerts, buckets=0)


def test_index_draws_the_console(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    assert 'id="kpis"' in html
    assert "conic-gradient(var(--sev-critical) 0% 25%" in html
    assert 'aria-label="Severity split: 1 critical, 1 high, 1 medium, 1 low"' in html
    assert "MITRE ATT&amp;CK coverage" in html
    assert "3 of 14 tactics observed" in html
    assert (
        '<th scope="col" aria-sort="descending"><a href="/?sort=score&amp;order=asc">Score</a></th>'
        in html
    )
    assert 'class="alert s-critical"' in html
    assert 'class="chip"' not in html  # no filter, no chip
    assert "Showing <strong>4</strong> of 4 alerts" in html
    assert 'class="kpi crit" href="/?severity=critical"' in html
    assert 'href="/?rule=SL-AUTH-001" title="Show only SL-AUTH-001"' in html
    assert "Read-only view: inspect and filter alerts; nothing here changes the data." in html


def test_kpi_cards_are_links_with_a_visible_cue(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    assert '<a class="kpi" href="/"' in html
    assert 'class="kpi crit" href="/?severity=critical"' in html
    assert 'class="kpi high" href="/?severity=high"' in html
    for cue in ("View all &rarr;", "View critical &rarr;", "View high &rarr;"):
        assert f'<span class="k-cue">{cue}</span>' in html


def test_kpi_links_keep_the_other_filters(client: FlaskClient) -> None:
    html = client.get("/?type=rule&page=1").get_data(as_text=True)
    assert 'class="kpi crit" href="/?type=rule&amp;severity=critical"' in html


def test_top_source_rows_link_to_the_source_filter(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    bars = html.split('<ul class="bars">')[1].split("</ul>")[0]
    for ip in (SCANNER, INTERNAL, SMALL):
        assert f'<a href="/?source={ip}" aria-label="{ip}: 1 alert(s)' in bars
    assert bars.count("<a ") == bars.count("<li>")  # every row is a link


def test_severity_legend_items_are_links(client: FlaskClient) -> None:
    html = client.get("/?type=rule").get_data(as_text=True)
    legend = html.split('<ul class="legend">')[1].split("</ul>")[0]
    for name in ("critical", "high", "medium", "low"):
        assert f'<a href="/?type=rule&amp;severity={name}">' in legend


def test_more_filters_disclosure_counts_what_is_set(client: FlaskClient) -> None:
    plain = client.get("/").get_data(as_text=True)
    assert "More filters: source IP and sort order</summary>" in plain
    assert '<details class="more">' in plain
    assert 'class="count"' not in plain
    one = client.get("/?source=8.8.8.8").get_data(as_text=True)
    assert '<details class="more" open>' in one
    assert '<span class="count" aria-label="1 set">1</span>' in one
    three = client.get("/?source=8.8.8.8&sort=time&order=asc").get_data(as_text=True)
    assert '<span class="count" aria-label="3 set">3</span>' in three


def test_overview_group_and_compact_timestamps(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    assert '<h2 id="h-overview">Overview</h2>' in html
    assert html.index('id="h-overview"') < html.index('id="alerts"')
    assert '<td class="when"><b>08:00:00</b><span>2026-11-01 UTC</span></td>' in html


def test_index_shows_a_removable_chip_per_filter(client: FlaskClient) -> None:
    html = client.get("/?severity=high&q=root&sort=time").get_data(as_text=True)
    assert html.count('class="chip"') == 2
    assert 'class="clear" href="/">Clear all</a>' in html
    assert "Showing <strong>1</strong> of 4 alerts" in html
    assert 'href="/?q=root&amp;sort=time" aria-label="Remove the severity filter"' in html
    assert 'href="/?severity=high&amp;sort=time" aria-label="Remove the search filter"' in html
    assert (
        '<th scope="col" aria-sort="descending">'
        '<a href="/?severity=high&amp;q=root&amp;sort=time&amp;order=asc">Start</a></th>'
    ) in html


# --- command line ------------------------------------------------------------------
def test_parser_defaults() -> None:
    args = build_parser().parse_args([])
    assert args.alerts == DEFAULT_ALERTS_PATH
    assert args.events is None
    assert (args.host, args.port) == ("127.0.0.1", 8050)


def test_parser_reads_every_option(tmp_path: Path) -> None:
    args = build_parser().parse_args(
        ["--alerts", "a.jsonl", "--events", "e.jsonl", "--host", "0.0.0.0", "--port", "9000"]  # noqa: S104
    )
    assert (args.alerts, args.events) == (Path("a.jsonl"), Path("e.jsonl"))
    assert (args.host, args.port) == ("0.0.0.0", 9000)  # noqa: S104


@pytest.mark.parametrize("port", ["0", "65536", "-1", "http", ""])
def test_parser_refuses_a_bad_port(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        build_parser().parse_args(["--port", port])
    assert stop.value.code == 2
    assert "port" in capsys.readouterr().err


def test_main_starts_the_server_on_the_loopback_address(
    paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    started: list[dict[str, Any]] = []

    def fake_run(self: Flask, **kwargs: Any) -> None:
        started.append(kwargs)

    monkeypatch.setattr(Flask, "run", fake_run)
    code = main(["--alerts", str(paths[1]), "--events", str(paths[0]), "--port", "8123"])
    out = capsys.readouterr()
    assert code == 0
    assert started == [{"host": "127.0.0.1", "port": 8123, "debug": False}]
    assert out.out == "Argus dashboard: http://127.0.0.1:8123/  (Ctrl+C to stop)\n"
    assert out.err == ""


def test_main_warns_when_the_host_is_not_the_loopback_address(
    paths: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(Flask, "run", lambda self, **kwargs: None)
    assert main(["--alerts", str(paths[1]), "--host", "192.168.33.1"]) == 0
    assert "Warning: the dashboard has no login" in capsys.readouterr().err


# --- the launcher ------------------------------------------------------------------
LAUNCHER = Path(__file__).resolve().parents[3] / "dashboard" / "app.py"


def test_launcher_starts_main(monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[bool] = []

    def fake_main() -> int:
        called.append(True)
        return 0

    monkeypatch.setattr(dashboard, "main", fake_main)
    with pytest.raises(SystemExit) as stop:
        runpy.run_path(str(LAUNCHER), run_name="__main__")
    assert stop.value.code == 0
    assert called == [True]


def test_launcher_explains_a_missing_flask(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "argus.reporting.dashboard")
    monkeypatch.setitem(sys.modules, "flask", None)  # makes "import flask" fail
    with pytest.raises(SystemExit, match="uv sync --extra dashboard"):
        runpy.run_path(str(LAUNCHER), run_name="dashboard_app")


def test_launcher_does_not_hide_other_import_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "argus.reporting.dashboard")
    monkeypatch.setitem(sys.modules, "jinja2", None)
    with pytest.raises(ModuleNotFoundError):
        runpy.run_path(str(LAUNCHER), run_name="dashboard_app")
