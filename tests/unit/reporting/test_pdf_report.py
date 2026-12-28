"""Unit tests for the PDF incident report (argus.reporting.pdf_report)."""

from __future__ import annotations

from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from argus.export.jsonl import write_alerts, write_events
from argus.models.schema import Alert, DetectionType, Event, FeatureContribution, MitreTechnique
from argus.reporting.html_report import ReportAlert, build_report_data
from argus.reporting.pdf_report import (
    DEFAULT_PDF_REPORT_PATH,
    PDF_REPORT_TITLE,
    engine_label,
    pdf_text,
    render_pdf,
    write_pdf_report,
)

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
GENERATED = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")


def make_event(event_id: str = "e-1", original: str = "Failed password for root") -> Event:
    return Event(
        timestamp=T0,
        dataset="system.auth",
        action="ssh_login",
        original=original,
        source_ip=ATTACKER,
        id=event_id,
    )


def rule_alert(**changes: Any) -> Alert:
    values: dict[str, Any] = {
        "rule_id": "SL-AUTH-001",
        "rule_name": "SSH Brute Force",
        "rule_description": "Many failed SSH logins from one IP",
        "ruleset": "auth",
        "mitre": BRUTE_FORCE,
        "score": 73,
        "events": [make_event()],
        "timestamp": T0,
        "id": "rule-alert-1",
        "source_ip": ATTACKER,
    }
    values.update(changes)
    return Alert(**values)


def anomaly_alert(**changes: Any) -> Alert:
    values: dict[str, Any] = {
        "rule_id": "AN-ZSCORE",
        "rule_name": "Z-score anomaly",
        "rule_description": "Z-score anomaly for 203.0.113.66",
        "ruleset": "argus-anomaly",
        "mitre": BRUTE_FORCE,
        "score": 95,
        "events": [make_event("e-2")],
        "detection_type": DetectionType.ANOMALY,
        "timestamp": T0,
        "id": "anomaly-alert-1",
        "source_ip": ATTACKER,
        "explanation": [
            FeatureContribution("failed_count", 42, 1.2, 40.8),
            FeatureContribution("distinct_users", 8, 0, 7.0, weight=0.25),
        ],
    }
    values.update(changes)
    return Alert(**values)


def data_for(alerts: list[ReportAlert], events: list[Event] | None = None) -> Any:
    return build_report_data(
        events if events is not None else [make_event()],
        alerts,
        generated_at=GENERATED,
        title=PDF_REPORT_TITLE,
    )


def text_of(payload: bytes) -> str:
    return "\n".join(page.extract_text() for page in PdfReader(BytesIO(payload)).pages)


def test_default_path_is_a_pdf() -> None:
    assert Path("reports") / "report.pdf" == DEFAULT_PDF_REPORT_PATH


def test_engine_labels() -> None:
    assert engine_label("SL-AUTH-001", "rule") == "rule"
    assert engine_label("AN-ZSCORE", "anomaly") == "zscore"
    assert engine_label("AN-IFOREST", "anomaly") == "isolation_forest"
    assert engine_label("AN-RF", "anomaly") == "random_forest"
    assert engine_label("AN-OTHER", "anomaly") == "AN-OTHER"


def test_empty_alerts_still_make_a_pdf() -> None:
    payload = render_pdf(data_for([], events=[]))

    assert payload.startswith(b"%PDF-")
    text = text_of(payload)
    assert PDF_REPORT_TITLE in text
    assert "No alerts were found." in text
    assert "Page 1 of 1" in text


def test_single_rule_alert_shows_its_fields() -> None:
    payload = render_pdf(data_for([ReportAlert(rule_alert())]))
    text = text_of(payload)

    assert payload.startswith(b"%PDF-")
    for expected in (
        "SL-AUTH-001",
        "SSH Brute Force",
        "HIGH",
        "Score 73/100",
        ATTACKER,
        "T1110 Brute Force",
        "TA0006 Credential Access",
        "Failed password for root",
        "Detailed alert findings",
    ):
        assert expected in text, expected


def test_rich_alerts_show_engines_geoip_dedup_and_explanations() -> None:
    forest = anomaly_alert(
        rule_id="AN-IFOREST",
        rule_name="Isolation Forest anomaly",
        id="anomaly-alert-2",
        score=91,
    )
    supervised = anomaly_alert(
        rule_id="AN-RF",
        rule_name="Random Forest classification",
        id="anomaly-alert-3",
        score=88,
    )
    public = rule_alert(
        id="rule-alert-2",
        source_ip="8.8.8.8",
        geo_country_iso="US",
        as_org_name="GOOGLE",
        events=[make_event("e-3")],
    )
    alerts = [
        ReportAlert(anomaly_alert(), duplicate_count=2),
        ReportAlert(forest),
        ReportAlert(supervised),
        ReportAlert(public, duplicate_count=1),
    ]
    events = [make_event(), make_event("e-2"), make_event("e-3")]
    text = text_of(render_pdf(data_for(alerts, events)))

    for expected in (
        "zscore",
        "isolation_forest",
        "random_forest",
        "WHY THIS ANOMALY FIRED",
        "failed_count",
        "distinct_users",
        "US / GOOGLE",
        "2 merged",
        "CRITICAL",
    ):
        assert expected in text, expected


def test_hostile_unicode_and_long_text_do_not_crash() -> None:
    hostile = (
        '<script>alert("pwned")</script> \x1b[31m \u202e rtl '
        + "世界 😀 \ud800 "  # noqa: PLE2502 - a lone surrogate on purpose
        + "A" * 5000
    )
    alert = rule_alert(
        rule_name=hostile,
        rule_description=hostile,
        events=[make_event(original=hostile)],
    )
    payload = render_pdf(data_for([ReportAlert(alert)], [make_event(original=hostile)]))

    assert payload.startswith(b"%PDF-")
    text = text_of(payload)
    assert "<script>" in text
    assert "\\x1b" in text
    assert "\\u202e" in text


def test_pdf_text_escapes_characters_the_font_cannot_draw() -> None:
    safe = pdf_text("ok \x00 世")
    assert "\x00" not in safe
    assert "\\x00" in safe
    assert "世" not in safe
    assert "\\u4e16" in safe


def test_many_alerts_span_pages_with_page_numbers() -> None:
    alerts = [
        ReportAlert(rule_alert(id=f"rule-{index}", score=40 + index % 50)) for index in range(12)
    ]
    payload = render_pdf(data_for(alerts))
    reader = PdfReader(BytesIO(payload))

    assert len(reader.pages) >= 3
    last = reader.pages[-1].extract_text()
    assert f"Page {len(reader.pages)} of {len(reader.pages)}" in last


def test_write_pdf_report_reads_files_and_replaces_the_output(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    alerts = tmp_path / "alerts.enriched.jsonl"
    output = tmp_path / "reports" / "report.pdf"
    write_events(events, [make_event()])
    write_alerts(alerts, [rule_alert()])
    output.parent.mkdir()
    output.write_bytes(b"old")

    data = write_pdf_report(events, alerts, output, generated_at=GENERATED)

    assert data.alert_count == 1
    assert output.read_bytes().startswith(b"%PDF-")
    assert "SL-AUTH-001" in text_of(output.read_bytes())
    assert not list(output.parent.glob(".*.tmp"))


def test_same_inputs_give_the_same_pdf_bytes(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    alerts = tmp_path / "alerts.enriched.jsonl"
    write_events(events, [make_event()])
    write_alerts(alerts, [rule_alert()])

    first = tmp_path / "a.pdf"
    second = tmp_path / "b.pdf"
    write_pdf_report(events, alerts, first, generated_at=GENERATED)
    write_pdf_report(events, alerts, second, generated_at=GENERATED)

    assert first.read_bytes() == second.read_bytes()
