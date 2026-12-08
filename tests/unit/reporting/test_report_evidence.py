"""Unit tests for the alert evidence of argus.reporting.html_report (ARG-53, FR-RPT-03).

The first half tests the data (build_report_data, visible_text); the second half tests the
HTML, including hostile log content (AS-06, NFR-SEC-05).
"""

from __future__ import annotations

import dataclasses
import json
import re
from datetime import UTC, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest
from markupsafe import escape

from argus.export.jsonl import write_events
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique
from argus.reporting import html_report
from argus.reporting.html_report import (
    MAX_DESCRIPTION_CHARS,
    MAX_EVIDENCE_EVENTS,
    MAX_FIELD_CHARS,
    MAX_ORIGINAL_CHARS,
    NOT_AVAILABLE,
    AlertEvidence,
    EvidenceEvent,
    ReportAlert,
    ReportData,
    build_report_data,
    render_report,
    visible_text,
    write_report,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
GENERATED = datetime(2026, 12, 8, 9, 30, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
PUBLIC_IP = "8.8.8.8"
INTERNAL_IP = "192.168.56.10"
RAW = "Nov  1 08:00:00 host sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2"


# --- helpers -----------------------------------------------------------------------
def make_event(
    event_id: str = "e1",
    *,
    minute: float = 0,
    original: str = RAW,
    ip: str | None = PUBLIC_IP,
    dataset: str = "system.auth",
    action: str = "ssh_login",
    user: str | None = "root",
    when: datetime | None = None,
) -> Event:
    return Event(
        timestamp=when if when is not None else T0 + timedelta(minutes=minute),
        dataset=dataset,
        action=action,
        original=original,
        source_ip=ip,
        user_name=user,
        id=event_id,
    )


def make_alert(
    events: list[Event] | None = None,
    *,
    alert_id: str = "a1",
    rule_id: str = "SL-AUTH-001",
    rule_name: str = "SSH brute force",
    description: str = "Five failed logins in five minutes",
    ruleset: str = "argus-auth",
    score: int = 73,
    kind: DetectionType = DetectionType.RULE,
    mitre: MitreTechnique | None = BRUTE_FORCE,
    ip: str | None = PUBLIC_IP,
    country: str | None = "US",
    org: str | None = "GOOGLE",
) -> Alert:
    evts = events if events is not None else [make_event()]
    return Alert(
        rule_id=rule_id,
        rule_name=rule_name,
        rule_description=description,
        ruleset=ruleset,
        mitre=mitre,
        score=score,
        events=evts,
        detection_type=kind,
        timestamp=evts[0].timestamp,
        source_ip=ip,
        geo_country_iso=country,
        as_org_name=org,
        id=alert_id,
    )


def build(*items: ReportAlert) -> ReportData:
    return build_report_data([], list(items), generated_at=GENERATED)


def evidence_of(alert: Alert, merged: int = 0) -> AlertEvidence:
    return build(ReportAlert(alert, merged)).evidence[0]


def cards(html: str) -> list[str]:
    """The text of every `<article class="evidence" ...>...</article>`."""
    return re.findall(r'<article class="evidence" id="[^"]*">(.*?)</article>', html, re.DOTALL)


def render(*alerts: Alert) -> str:
    return render_report(build(*(ReportAlert(alert) for alert in alerts)))


class TagCollector(HTMLParser):
    """Collects every (tag, attribute names) pair of a document."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: set[tuple[str, tuple[str, ...]]] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add((tag, tuple(sorted(name for name, _ in attrs))))


def tags_of(html: str) -> set[tuple[str, tuple[str, ...]]]:
    collector = TagCollector()
    collector.feed(html)
    return collector.tags


# --- constants and data classes ----------------------------------------------------
def test_constants() -> None:
    assert NOT_AVAILABLE == "-"
    assert MAX_EVIDENCE_EVENTS == 50
    assert MAX_ORIGINAL_CHARS == 2000
    assert MAX_DESCRIPTION_CHARS == 1000
    assert MAX_FIELD_CHARS == 200


def test_evidence_classes_are_frozen() -> None:
    item = evidence_of(make_alert())
    with pytest.raises(dataclasses.FrozenInstanceError):
        item.country = "FR"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        item.events[0].original = "x"  # type: ignore[misc]


def test_empty_report_has_no_evidence() -> None:
    assert build().evidence == ()


# --- visible_text ------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        "",
        "plain text",
        RAW,
        "caf\u00e9 \u00fc\u00f1\u00ee \u4e2d\u6587 \U0001f600",
        "a\\nb \\x1b",
        "<>&\"'",
    ],
)
def test_visible_text_keeps_normal_text(text: str) -> None:
    assert visible_text(text) == text


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("a\nb", "a\\nb"),
        ("a\rb", "a\\rb"),
        ("a\tb", "a\\tb"),
        ("\x1b[31mred", "\\x1b[31mred"),
        ("nul\x00", "nul\\x00"),
        ("bell\x07", "bell\\x07"),
        ("del\x7f", "del\\x7f"),
        ("next\x85line", "next\\x85line"),
        ("rtl\u202eevil", "rtl\\u202eevil"),
        ("zero\u200bwidth", "zero\\u200bwidth"),
        ("line\u2028sep", "line\\u2028sep"),
        ("para\u2029sep", "para\\u2029sep"),
        ("lone\ud800surrogate", "lone\\ud800surrogate"),
        ("tag\U000e0001x", "tag\\U000e0001x"),
    ],
)
def test_visible_text_shows_invisible_characters_as_escapes(raw: str, shown: str) -> None:
    assert visible_text(raw) == shown


def test_visible_text_result_has_no_control_character() -> None:
    everything = "".join(chr(code) for code in range(0x20)) + "\x7f\x80\x9f"
    result = visible_text(everything)
    assert all(ord(char) >= 0x20 and char != "\x7f" for char in result)
    assert result.count("\\") == len(everything)


def test_visible_text_result_can_be_written_as_utf8() -> None:
    visible_text("x\ud800\udfffy").encode("utf-8")  # a lone surrogate would raise here


# --- the evidence of one alert -----------------------------------------------------
def test_evidence_has_one_entry_per_alert_in_table_order() -> None:
    low = make_alert(alert_id="low", score=20)
    top = make_alert(alert_id="top", score=95, rule_id="AN-ZSCORE", kind=DetectionType.ANOMALY)
    data = build(ReportAlert(low), ReportAlert(top))
    assert [e.row for e in data.evidence] == list(data.alerts)
    assert [e.row.alert_id for e in data.evidence] == ["top", "low"]


def test_only_the_first_alert_is_expanded() -> None:
    data = build(
        ReportAlert(make_alert(alert_id="a", score=90)),
        ReportAlert(make_alert(alert_id="b", score=80)),
        ReportAlert(make_alert(alert_id="c", score=70)),
    )
    assert [e.expanded for e in data.evidence] == [True, False, False]


def test_evidence_of_a_rule_alert() -> None:
    item = evidence_of(make_alert(), merged=2)
    assert item.row.rule_id == "SL-AUTH-001"
    assert item.row.rule_name == "SSH brute force"
    assert (item.row.detection_type, item.row.score, item.row.severity) == ("rule", 73, "high")
    assert item.ruleset == "argus-auth"
    assert item.description == "Five failed logins in five minutes"
    assert item.description_omitted == 0
    assert item.mitre_tactic == "TA0006 Credential Access"
    assert item.mitre_technique == "T1110 Brute Force"
    assert item.row.source_ip == PUBLIC_IP
    assert (item.network, item.country, item.asn) == ("public", "US", "GOOGLE")
    assert item.row.start == item.row.end == "2026-11-01 08:00:00 UTC"
    assert (item.occurrences, item.row.duplicate_count) == (3, 2)
    assert (item.hidden_events, item.expanded) == (0, True)


def test_evidence_of_an_alert_without_mitre() -> None:
    alert = make_alert(kind=DetectionType.ANOMALY, mitre=None)
    item = evidence_of(alert)
    assert (item.mitre_tactic, item.mitre_technique) == (NOT_AVAILABLE, NOT_AVAILABLE)


def test_evidence_of_a_sub_technique() -> None:
    mitre = MitreTechnique("TA0006", "Credential Access", "T1110.003", "Password Spraying")
    assert evidence_of(make_alert(mitre=mitre)).mitre_technique == "T1110.003 Password Spraying"


@pytest.mark.parametrize(
    "ip", ["10.0.0.5", "172.16.0.9", "192.168.56.10", "127.0.0.1", "169.254.1.1", "::1", "fd00::1"]
)
def test_internal_addresses_are_marked_internal(ip: str) -> None:
    alert = make_alert([make_event(ip=ip)], ip=ip, country=None, org=None)
    item = evidence_of(alert)
    assert (item.network, item.country, item.asn) == ("internal", NOT_AVAILABLE, NOT_AVAILABLE)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"])
def test_public_addresses_are_marked_public(ip: str) -> None:
    alert = make_alert([make_event(ip=ip)], ip=ip)
    assert evidence_of(alert).network == "public"


def test_public_address_without_geoip_data_shows_dashes() -> None:
    item = evidence_of(make_alert(country=None, org=None))
    assert (item.network, item.country, item.asn) == ("public", NOT_AVAILABLE, NOT_AVAILABLE)


def test_country_only_and_asn_only() -> None:
    assert evidence_of(make_alert(country="fr", org=None)).country == "FR"
    assert evidence_of(make_alert(country=None, org="OVH SAS")).asn == "OVH SAS"


def test_alert_without_source_ip_has_no_network() -> None:
    item = evidence_of(make_alert([make_event(ip=None)], ip=None, country=None, org=None))
    assert item.row.source_ip == "-"
    assert (item.network, item.country, item.asn) == (NOT_AVAILABLE,) * 3


def test_evidence_events_carry_the_raw_line_and_the_event_fields() -> None:
    event = make_event("ev-7", minute=3)
    [shown] = evidence_of(make_alert([event])).events
    assert shown == EvidenceEvent(
        event_id="ev-7",
        time="2026-11-01 08:03:00 UTC",
        dataset="system.auth",
        action="ssh_login",
        source_ip=PUBLIC_IP,
        user_name="root",
        original=RAW,
        original_omitted=0,
    )


def test_event_without_ip_or_user_shows_dashes() -> None:
    [shown] = evidence_of(make_alert([make_event(ip=None, user=None)])).events
    assert (shown.source_ip, shown.user_name) == ("-", "-")


def test_event_times_are_shown_in_utc() -> None:
    tunis = timezone(timedelta(hours=1))
    event = make_event(when=datetime(2026, 11, 1, 9, 0, tzinfo=tunis))
    assert evidence_of(make_alert([event])).events[0].time == "2026-11-01 08:00:00 UTC"


def test_events_are_listed_oldest_first_then_by_id() -> None:
    events = [
        make_event("c", minute=5),
        make_event("b", minute=1),
        make_event("a", minute=1),
        make_event("d", minute=0),
    ]
    shown = evidence_of(make_alert(events)).events
    assert [e.event_id for e in shown] == ["d", "a", "b", "c"]


def test_the_alert_events_list_is_not_modified() -> None:
    events = [make_event("c", minute=5), make_event("a", minute=0)]
    alert = make_alert(events)
    evidence_of(alert)
    assert [e.id for e in alert.events] == ["c", "a"]


@pytest.mark.parametrize("count", [1, 49, 50])
def test_every_event_is_listed_up_to_the_limit(count: int) -> None:
    events = [make_event(f"e{n:03d}", minute=n) for n in range(count)]
    item = evidence_of(make_alert(events))
    assert len(item.events) == count
    assert item.hidden_events == 0
    assert item.row.event_count == count


@pytest.mark.parametrize(("count", "hidden"), [(51, 1), (60, 10), (2000, 1950)])
def test_events_over_the_limit_are_counted_not_listed(count: int, hidden: int) -> None:
    events = [make_event(f"e{n:04d}", minute=n % 500) for n in range(count)]
    item = evidence_of(make_alert(events))
    assert len(item.events) == MAX_EVIDENCE_EVENTS
    assert item.hidden_events == hidden
    assert item.row.event_count == count  # the table still shows the real number


def test_the_listed_events_are_the_earliest_ones() -> None:
    events = [make_event(f"e{n:03d}", minute=n) for n in range(60)]
    shown = evidence_of(make_alert(list(reversed(events)))).events
    assert [e.event_id for e in shown] == [f"e{n:03d}" for n in range(50)]


def test_a_line_of_exactly_the_limit_is_not_cut() -> None:
    line = "x" * MAX_ORIGINAL_CHARS
    [shown] = evidence_of(make_alert([make_event(original=line)])).events
    assert (shown.original, shown.original_omitted) == (line, 0)


def test_a_line_one_over_the_limit_is_cut() -> None:
    line = "x" * (MAX_ORIGINAL_CHARS + 1)
    [shown] = evidence_of(make_alert([make_event(original=line)])).events
    assert shown.original == "x" * MAX_ORIGINAL_CHARS
    assert shown.original_omitted == 1


def test_a_huge_line_is_cut_and_counted() -> None:
    line = "A" * 1_000_000
    [shown] = evidence_of(make_alert([make_event(original=line)])).events
    assert len(shown.original) == MAX_ORIGINAL_CHARS
    assert shown.original_omitted == 1_000_000 - MAX_ORIGINAL_CHARS


def test_the_cut_happens_before_the_escaping() -> None:
    line = "\x1b" * (MAX_ORIGINAL_CHARS + 5)
    [shown] = evidence_of(make_alert([make_event(original=line)])).events
    assert shown.original == "\\x1b" * MAX_ORIGINAL_CHARS  # never half an escape
    assert shown.original_omitted == 5


def test_an_empty_raw_line_is_allowed() -> None:
    [shown] = evidence_of(make_alert([make_event(original="")])).events
    assert (shown.original, shown.original_omitted) == ("", 0)


def test_control_characters_of_a_raw_line_become_escapes() -> None:
    line = "ok\x1b[2J\nsecond line\x00\u202e"
    [shown] = evidence_of(make_alert([make_event(original=line)])).events
    assert shown.original == "ok\\x1b[2J\\nsecond line\\x00\\u202e"


def test_a_long_description_is_cut() -> None:
    item = evidence_of(make_alert(description="d" * (MAX_DESCRIPTION_CHARS + 30)))
    assert item.description == "d" * MAX_DESCRIPTION_CHARS
    assert item.description_omitted == 30


def test_other_event_text_is_cut_and_made_visible() -> None:
    event = make_event(
        "i" * 500, dataset="d" * 500, action="a\x1b" * 500, user="u" * 500, ip=PUBLIC_IP
    )
    [shown] = evidence_of(make_alert([event])).events
    assert shown.event_id == "i" * MAX_FIELD_CHARS
    assert shown.dataset == "d" * MAX_FIELD_CHARS
    assert shown.action == "a\\x1b" * (MAX_FIELD_CHARS // 2)
    assert shown.user_name == "u" * MAX_FIELD_CHARS


def test_alert_level_text_is_cut_and_made_visible() -> None:
    mitre = MitreTechnique("TA0006", "Credential\x1bAccess", "T1110", "B" * 500)
    item = evidence_of(make_alert(ruleset="r\x07" * 300, org="o" * 300, mitre=mitre))
    assert item.mitre_tactic == "TA0006 Credential\\x1bAccess"
    assert item.mitre_technique == ("T1110 " + "B" * 500)[:MAX_FIELD_CHARS]
    assert item.ruleset == ("r\\x07" * 100)
    assert item.asn == "o" * MAX_FIELD_CHARS


def test_evidence_does_not_depend_on_the_input_order() -> None:
    items = [
        ReportAlert(make_alert(alert_id=f"a{n}", score=40 + n, ip=f"203.0.113.{n}"), n)
        for n in range(6)
    ]
    forward = build(*items)
    backward = build(*reversed(items))
    assert forward == backward


# --- rendering: the required fields ------------------------------------------------
@pytest.fixture
def full_html() -> str:
    events = [
        make_event("ev-1", minute=0, original="first raw line"),
        make_event("ev-2", minute=2, original="second raw line", user=None),
    ]
    alert = make_alert(events, alert_id="alert-full")
    return render_report(build(ReportAlert(alert, 4)))


def card_of(html: str) -> str:
    [card] = cards(html)
    return card


def test_render_has_an_evidence_section_after_the_alert_table(full_html: str) -> None:
    order = [full_html.index(f'<section id="{name}">') for name in ("alerts", "evidence")]
    assert order == sorted(order)
    assert full_html.index("</section>", order[0]) < order[1]  # not nested in the alerts section


@pytest.mark.parametrize(
    ("field", "text"),
    [
        ("rule or model id", "<dt>Rule / model</dt><dd>SL-AUTH-001 (argus-auth)</dd>"),
        ("rule or model id in the title", "SL-AUTH-001 &ndash; SSH brute force"),
        ("name", "<dt>Name</dt><dd>SSH brute force</dd>"),
        ("alert id", "<dt>Alert ID</dt><dd>alert-full</dd>"),
        ("detection type", "<dt>Detection type</dt><dd>rule</dd>"),
        ("score and severity", "<dt>Score</dt><dd>73 (high)</dd>"),
        ("severity badge", '<span class="sev sev-high">high</span>'),
        ("mitre tactic", "<dt>MITRE tactic</dt><dd>TA0006 Credential Access</dd>"),
        ("mitre technique", "<dt>MITRE technique</dt><dd>T1110 Brute Force</dd>"),
        ("source ip and network", "<dt>Source IP</dt><dd>8.8.8.8 (public)</dd>"),
        ("country", "<dt>Country</dt><dd>US</dd>"),
        ("asn", "<dt>ASN organisation</dt><dd>GOOGLE</dd>"),
        ("start", "<dt>Start</dt><dd>2026-11-01 08:00:00 UTC</dd>"),
        ("end", "<dt>End</dt><dd>2026-11-01 08:02:00 UTC</dd>"),
        ("occurrences", "<dt>Occurrences</dt><dd>5 (merged repeats: 4)</dd>"),
        ("description", "<dt>Description</dt><dd>Five failed logins in five minutes</dd>"),
        ("event count", "<summary>Evidence events (2)</summary>"),
        ("event 1 id", "<td>ev-1</td>"),
        ("event 1 time", "<td>2026-11-01 08:00:00 UTC</td>"),
        ("event 1 dataset and action", "<td>system.auth / ssh_login</td>"),
        ("event 1 raw line", '<pre class="raw">first raw line</pre>'),
        ("event 2 raw line", '<pre class="raw">second raw line</pre>'),
        ("event 2 without user", "<td>-</td>"),
        ("column of event.original", '<th scope="col">event.original</th>'),
    ],
)
def test_render_shows_each_required_field(full_html: str, field: str, text: str) -> None:
    assert text in card_of(full_html), field


def test_render_shows_internal_instead_of_country_and_asn() -> None:
    alert = make_alert([make_event(ip=INTERNAL_IP)], ip=INTERNAL_IP, country=None, org=None)
    card = card_of(render(alert))
    assert "<dt>Source IP</dt><dd>192.168.56.10 (internal)</dd>" in card
    assert "<dt>Country</dt><dd>-</dd>" in card
    assert "<dt>ASN organisation</dt><dd>-</dd>" in card


def test_render_shows_dashes_for_an_alert_without_mitre() -> None:
    card = card_of(render(make_alert(kind=DetectionType.ANOMALY, mitre=None)))
    assert "<dt>MITRE tactic</dt><dd>-</dd>" in card
    assert "<dt>MITRE technique</dt><dd>-</dd>" in card
    assert "<dt>Detection type</dt><dd>anomaly</dd>" in card


def test_render_shows_an_alert_without_source_ip() -> None:
    card = card_of(render(make_alert([make_event(ip=None)], ip=None, country=None, org=None)))
    assert "<dt>Source IP</dt><dd>- (-)</dd>" in card


def test_render_has_one_card_per_alert_in_table_order() -> None:
    html = render(
        make_alert(alert_id="low", score=10),
        make_alert(alert_id="top", score=99),
        make_alert(alert_id="mid", score=50),
    )
    ids = re.findall(r'<article class="evidence" id="evidence-([^"]+)">', html)
    table_ids = re.findall(r'<tr class="alert" id="alert-([^"]+)">', html)
    assert ids == table_ids == ["top", "mid", "low"]


def test_render_opens_only_the_first_evidence() -> None:
    html = render(
        make_alert(alert_id="a", score=90),
        make_alert(alert_id="b", score=80),
        make_alert(alert_id="c", score=70),
    )
    assert html.count("<details open>") == 1
    assert html.count("<details>") == 2
    first_card, *others = cards(html)
    assert "<details open>" in first_card
    assert all("<details>" in card for card in others)


def test_render_lists_every_event_in_its_own_row() -> None:
    events = [make_event(f"e{n}", minute=n, original=f"line {n}") for n in range(7)]
    card = card_of(render(make_alert(events)))
    assert card.count('<pre class="raw">') == 7
    assert [m for m in re.findall(r'<pre class="raw">(.*?)</pre>', card)] == [
        f"line {n}" for n in range(7)
    ]


def test_render_without_alerts_says_there_is_no_evidence() -> None:
    html = render_report(build())
    assert '<section id="evidence">' in html
    assert '<p class="empty">No evidence to show.</p>' in html
    assert cards(html) == []
    assert '<table class="events">' not in html


def test_render_says_how_many_events_are_not_shown() -> None:
    events = [make_event(f"e{n:03d}", minute=n) for n in range(60)]
    card = card_of(render(make_alert(events)))
    assert card.count('<pre class="raw">') == MAX_EVIDENCE_EVENTS
    assert "<summary>Evidence events (60, first 50 shown)</summary>" in card
    assert "10 more event(s) of this alert are not shown (showing the first 50)." in card


def test_render_has_no_note_when_all_events_are_shown() -> None:
    assert "more event(s)" not in render(make_alert())


def test_render_says_how_much_of_a_long_line_is_not_shown() -> None:
    event = make_event(original="B" * (MAX_ORIGINAL_CHARS + 123))
    card = card_of(render(make_alert([event])))
    assert f'<pre class="raw">{"B" * MAX_ORIGINAL_CHARS}</pre>' in card
    assert '<span class="cut">&hellip; [123 more characters not shown]</span>' in card


def test_render_says_how_much_of_a_long_description_is_not_shown() -> None:
    card = card_of(render(make_alert(description="d" * (MAX_DESCRIPTION_CHARS + 7))))
    assert '<span class="cut">&hellip; [7 more characters not shown]</span>' in card


def test_render_has_no_cut_note_for_short_text() -> None:
    assert 'class="cut"' not in render(make_alert())


def test_a_huge_line_does_not_make_the_report_huge() -> None:
    event = make_event(original="Z" * 5_000_000)
    html = render(make_alert([event]))
    assert len(html) < 50_000
    assert "[4998000 more characters not shown]" in html


def test_many_events_do_not_make_the_report_huge() -> None:
    events = [make_event(f"e{n}", minute=n % 100, original="L" * 3000) for n in range(3000)]
    html = render(make_alert(events))
    assert html.count("<pre") == MAX_EVIDENCE_EVENTS
    assert len(html) < 400_000


def test_render_is_deterministic_with_evidence(full_html: str) -> None:
    events = [
        make_event("ev-1", minute=0, original="first raw line"),
        make_event("ev-2", minute=2, original="second raw line", user=None),
    ]
    again = render_report(build(ReportAlert(make_alert(events, alert_id="alert-full"), 4)))
    assert again == full_html


def test_render_with_evidence_ends_with_one_newline(full_html: str) -> None:
    assert full_html.endswith("</html>\n")
    assert not full_html.endswith("\n\n")


def test_render_with_evidence_is_still_self_contained(full_html: str) -> None:
    html = full_html.lower()
    for forbidden in ("<script", "<link", "<img", "<iframe", "src=", "href=", "@import", "url("):
        assert forbidden not in html
    assert "http://" not in html
    assert "https://" not in html
    assert "default-src 'none'" in html
    assert "<details" in html  # expandable evidence without any script


# --- hostile content ---------------------------------------------------------------
PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='alert(1)",
    '" autofocus onfocus="alert(1)',
    "</pre><script>alert(1)</script>",
    "</td></tr></table></details></article><script>alert(1)</script>",
    "<!-- <script>",
    "<svg/onload=alert(1)>",
    "<iframe src=javascript:alert(1)></iframe>",
    "javascript:alert(1)",
    "<style>body{display:none}</style>",
    '<meta http-equiv="refresh" content="0;url=http://evil.example">',
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "&#60;script&#62;",
    "{{ 7 * 7 }}",
    "{{ config }}",
    "{% for x in range(3) %}x{% endfor %}",
    "{# comment #}",
    "${7*7} #{7*7} <%= 7*7 %>",
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_hostile_raw_line_is_escaped_not_executed(payload: str) -> None:
    html = render(make_alert([make_event(original=payload)]))
    assert str(escape(payload)) in html  # present, as text
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    benign = render(make_alert([make_event(original="benign")]))
    assert tags_of(html) == tags_of(benign)  # no tag, no attribute was added


@pytest.mark.parametrize("payload", PAYLOADS)
def test_hostile_text_in_every_field_is_escaped_not_executed(payload: str) -> None:
    mitre = MitreTechnique("TA0006", payload, "T1110", payload)
    event = make_event(
        payload[:150],
        original=payload,
        dataset=payload,
        action=payload,
        user=payload,
    )
    alert = make_alert(
        [event],
        alert_id=payload,
        rule_id=payload,
        rule_name=payload,
        description=payload,
        ruleset=payload,
        mitre=mitre,
        org=payload,
    )
    html = render(alert)
    benign = render(make_alert())
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "<svg" not in html.lower()
    assert "<iframe" not in html.lower()
    assert "<style>body" not in html
    assert tags_of(html) == tags_of(benign)


def test_hostile_text_is_escaped_in_the_exact_form() -> None:
    payload = '<script>alert("x")</script>'
    html = render(make_alert([make_event(original=payload)], rule_name=payload))
    escaped = "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;"
    assert f'<pre class="raw">{escaped}</pre>' in html
    assert f"<dt>Name</dt><dd>{escaped}</dd>" in html
    assert "<script>" not in html


def test_attribute_breakout_in_the_alert_id_is_escaped() -> None:
    html = render(make_alert(alert_id='x"><script>alert(1)</script>'))
    assert 'id="evidence-x&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"' in html
    assert "<script" not in html.lower()


def test_template_expressions_in_a_log_line_are_not_evaluated() -> None:
    html = render(
        make_alert([make_event(original="{{ 7 * 7 }} {{ config }} {% if 1 %}x{% endif %}")])
    )
    assert '<pre class="raw">{{ 7 * 7 }} {{ config }} {% if 1 %}x{% endif %}</pre>' in html
    assert "<td>49</td>" not in html


def test_control_characters_never_reach_the_html() -> None:
    line = "a\x00b\x07c\x1b[2Jd\ne\rf\u202eg\u200bh\u2028i\x7fj"
    html = render(make_alert([make_event(original=line)]))
    for char in "\x00\x07\x1b\r\u202e\u200b\u2028\x7f":
        assert char not in html
    assert (
        '<pre class="raw">a\\x00b\\x07c\\x1b[2Jd\\ne\\rf\\u202eg\\u200bh\\u2028i\\x7fj</pre>'
        in html
    )


def test_a_raw_line_with_a_line_break_stays_in_one_cell() -> None:
    card = card_of(render(make_alert([make_event(original="first\nsecond\nthird")])))
    assert card.count('<pre class="raw">') == 1
    assert "first\\nsecond\\nthird" in card


def test_the_report_with_hostile_content_can_be_encoded_as_utf8() -> None:
    html = render(make_alert([make_event(original="a\ud800b")]))
    html.encode("utf-8")
    assert "a\\ud800b" in html


def test_neither_the_template_nor_the_module_marks_log_text_as_safe() -> None:
    template = Path(html_report.__file__).parent / "templates" / "report.html.j2"
    for source in (
        template.read_text(encoding="utf-8"),
        Path(html_report.__file__).read_text("utf-8"),
    ):
        assert "|safe" not in source.replace(" ", "")
        assert "Markup(" not in source
        assert "autoescape=False" not in source.replace(" ", "")
    assert "autoescape=True" in Path(html_report.__file__).read_text("utf-8")


def test_the_environment_escapes_by_default() -> None:
    assert html_report.create_environment().autoescape is True


# --- write_report end to end -------------------------------------------------------
def write_inputs(tmp_path: Path, events: list[Event], alerts: list[Alert]) -> tuple[Path, Path]:
    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.enriched.jsonl"
    write_events(events_path, events)
    lines = []
    for alert in alerts:
        record = alert.to_ecs()
        record["argus"]["duplicate_count"] = 1
        lines.append(json.dumps(record, separators=(",", ":")))
    alerts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return events_path, alerts_path


def test_write_report_shows_the_evidence_from_the_files(tmp_path: Path) -> None:
    events = [make_event("e1", minute=0), make_event("e2", minute=1, original="second")]
    alert = make_alert(events, alert_id="from-file")
    events_path, alerts_path = write_inputs(tmp_path, events, [alert])
    output = tmp_path / "out" / "report.html"
    data = write_report(events_path, alerts_path, output, generated_at=GENERATED)
    html = output.read_text(encoding="utf-8")
    [card] = cards(html)
    assert len(data.evidence) == 1
    for text in (
        "<dt>Rule / model</dt><dd>SL-AUTH-001 (argus-auth)</dd>",
        "<dt>MITRE technique</dt><dd>T1110 Brute Force</dd>",
        "<dt>Source IP</dt><dd>8.8.8.8 (public)</dd>",
        "<dt>Country</dt><dd>US</dd>",
        "<dt>ASN organisation</dt><dd>GOOGLE</dd>",
        "<dt>Occurrences</dt><dd>2 (merged repeats: 1)</dd>",
        f'<pre class="raw">{RAW}</pre>',
        '<pre class="raw">second</pre>',
    ):
        assert text in card


def test_write_report_escapes_a_hostile_log_file(tmp_path: Path) -> None:
    payload = '<script>alert("pwned")</script>'
    event = make_event("e1", original=payload)
    alert = make_alert([event], alert_id="hostile")
    events_path, alerts_path = write_inputs(tmp_path, [event], [alert])
    output = tmp_path / "report.html"
    write_report(events_path, alerts_path, output, generated_at=GENERATED)
    html = output.read_text(encoding="utf-8")
    assert "<script" not in html.lower()
    assert "&lt;script&gt;alert(&#34;pwned&#34;)&lt;/script&gt;" in html


def test_write_report_survives_a_lone_surrogate_in_a_log_line(tmp_path: Path) -> None:
    event = make_event("e1", original="bad\ud800line")
    alert = make_alert([event], alert_id="surrogate")
    events_path, alerts_path = write_inputs(tmp_path, [make_event("e1")], [alert])
    line = json.loads(events_path.read_text(encoding="utf-8"))
    line["event"]["original"] = "bad\ud800line"
    events_path.write_text(json.dumps(line) + "\n", encoding="utf-8")  # ensure_ascii escapes it
    output = tmp_path / "report.html"
    write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert "bad\\ud800line" in output.read_text(encoding="utf-8")
    assert event.original == "bad\ud800line"


def test_write_report_survives_a_lone_surrogate_in_an_alert_field(tmp_path: Path) -> None:
    event = make_event("e1")
    alert = make_alert([event], alert_id="surrogate-name")
    events_path, alerts_path = write_inputs(tmp_path, [event], [alert])
    record = json.loads(alerts_path.read_text(encoding="utf-8"))
    record["rule"]["name"] = "bad\ud800name"
    alerts_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    output = tmp_path / "report.html"
    write_report(events_path, alerts_path, output, generated_at=GENERATED)
    assert "bad\\ud800name" in output.read_text(encoding="utf-8")
