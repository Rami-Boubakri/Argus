"""Render the PDF incident report written by `argus report`.

`argus report` reads the same two files as before and writes one PDF:

    events.jsonl            (written by argus detect)
    alerts.enriched.jsonl   (written by argus analyze)
        -> the ReportData snapshot of argus.reporting.html_report
           (counts, time span, summary, alert rows, evidence, explanations)
        -> pdf_report.render_pdf
        -> report.pdf       (by default reports/report.pdf)

The snapshot is shared with the dashboard, so the PDF shows exactly the same numbers,
evidence and ARG-72 explanations as the rest of Argus.

Layout (A4):
    page 1   forest banner with the title and the generation time, four KPI cards,
             the severity bar chart, alerts by detection type and by rule or model,
             the top source IPs (with country and ASN) and the MITRE ATT&CK techniques
    next     one card per alert, highest score first: severity badge, rule or model,
             score, engine, source IP and GeoIP, first and last seen, events and merged
             repeats, MITRE tactic and technique, description, top feature
             contributions and the first evidence lines
    all      running header (from page 2) and footer with the generation time and
             "Page X of Y"

Drawing uses fpdf2, a pure-Python library (no GTK, no native DLL), so it installs with
`uv sync` on Windows and on Linux CI. The DejaVu fonts are bundled in reporting/fonts,
so the report looks the same on every machine and renders accents and most scripts.

Untrusted content: every text taken from a log goes through `visible_text` (control and
invisible characters become escapes), characters the font cannot draw become U+XXXX
escapes, and long words are wrapped character by character, so no log line can crash the
PDF or change its layout. Text is drawn as text, never interpreted as markup.
"""

from __future__ import annotations

import contextlib
import os
import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from fontTools.ttLib import TTFont
from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos

from argus.export.jsonl import read_events
from argus.models.schema import Severity
from argus.reporting.html_report import (
    NOT_AVAILABLE,
    AlertEvidence,
    ReportData,
    build_report_data,
    read_report_alerts,
    visible_text,
)

__all__ = [
    "DEFAULT_PDF_REPORT_PATH",
    "PDF_REPORT_TITLE",
    "engine_label",
    "pdf_text",
    "render_pdf",
    "write_pdf_report",
]

PathLike = str | os.PathLike[str]

DEFAULT_PDF_REPORT_PATH = Path("reports") / "report.pdf"
PDF_REPORT_TITLE = "Argus Security Incident Report"

FONT_DIR = Path(__file__).resolve().parent / "fonts"
FONT = "DejaVu"
MONO = "DejaVuMono"

# Palette: Deep Forest and Emerald of the Argus identity, plus one colour per severity.
RGB = tuple[int, int, int]
FOREST: RGB = (15, 36, 31)
FOREST_SOFT: RGB = (27, 58, 50)
EMERALD: RGB = (3, 143, 99)
EMERALD_LIGHT: RGB = (222, 241, 233)
MINT: RGB = (150, 214, 190)
INK: RGB = (24, 36, 32)
MUTED: RGB = (96, 112, 106)
LINE: RGB = (214, 224, 219)
PAPER: RGB = (246, 249, 247)
WHITE: RGB = (255, 255, 255)

SEVERITY_COLORS: dict[str, RGB] = {
    "critical": (153, 27, 27),
    "high": (214, 90, 32),
    "medium": (196, 146, 20),
    "low": (37, 110, 160),
}
SEVERITY_TINTS: dict[str, RGB] = {
    "critical": (250, 232, 232),
    "high": (252, 238, 229),
    "medium": (250, 243, 222),
    "low": (229, 239, 246),
}

ENGINE_BY_RULE: dict[str, str] = {
    "AN-ZSCORE": "zscore",
    "AN-IFOREST": "isolation_forest",
    "AN-RF": "random_forest",
}
ENGINE_ORDER: tuple[str, ...] = ("rule", "zscore", "isolation_forest", "random_forest")

PAGE_W = 210.0
PAGE_H = 297.0
MARGIN = 14.0
CONTENT_W = PAGE_W - 2 * MARGIN
HEADER_H = 12.0
FOOTER_H = 14.0
TOP_AFTER_HEADER = 20.0

MAX_EVIDENCE_LINES = 3  # raw log lines printed per alert card
MAX_DESCRIPTION_CHARS = 400
TOP_MITRE_LIMIT = 8


def engine_label(rule_id: str, detection_type: str) -> str:
    """The detection engine of an alert: rule, zscore, isolation_forest or random_forest."""
    if rule_id in ENGINE_BY_RULE:
        return ENGINE_BY_RULE[rule_id]
    return "rule" if detection_type == "rule" else rule_id


@lru_cache(maxsize=4)
def _cmap(font_file: str) -> frozenset[int]:
    font = TTFont(FONT_DIR / font_file, lazy=True)
    try:
        return frozenset(font.getBestCmap() or {})
    finally:
        font.close()


def pdf_text(text: str, *, mono: bool = False) -> str:
    """Untrusted text made safe for the PDF: visible escapes, and no undrawable glyph."""
    supported = _cmap("DejaVuSansMono.ttf" if mono else "DejaVuSans.ttf")
    parts: list[str] = []
    for char in visible_text(str(text)):
        if ord(char) in supported:
            parts.append(char)
        elif ord(char) <= 0xFFFF:
            parts.append(f"\\u{ord(char):04x}")
        else:
            parts.append(f"\\U{ord(char):08x}")
    return "".join(parts)


def _clip(text: str, limit: int, *, mono: bool = False) -> str:
    safe = pdf_text(text, mono=mono)
    if len(safe) <= limit:
        return safe
    return safe[:limit].rstrip() + f" ... ({len(safe) - limit} more characters)"


def _severity_color(severity: str) -> RGB:
    return SEVERITY_COLORS.get(severity, MUTED)


class _ReportPDF(FPDF):
    """A4 document with the Argus running header and footer."""

    def __init__(self, generated_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.generated_at = generated_at
        self.add_font(FONT, "", str(FONT_DIR / "DejaVuSans.ttf"))
        self.add_font(FONT, "B", str(FONT_DIR / "DejaVuSans-Bold.ttf"))
        self.add_font(MONO, "", str(FONT_DIR / "DejaVuSansMono.ttf"))
        self.set_margins(MARGIN, TOP_AFTER_HEADER, MARGIN)
        self.set_auto_page_break(True, FOOTER_H + 4)
        self.alias_nb_pages()
        self.set_title(PDF_REPORT_TITLE)
        self.set_creator("Argus")

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_fill_color(*FOREST)
        self.rect(0, 0, PAGE_W, HEADER_H, style="F")
        self.set_fill_color(*EMERALD)
        self.rect(0, HEADER_H, PAGE_W, 0.8, style="F")
        self.set_xy(MARGIN, 3.2)
        self.set_font(FONT, "B", 9)
        self.set_text_color(*WHITE)
        self.cell(40, 5.5, "ARGUS", new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font(FONT, "", 8.5)
        self.set_text_color(*MINT)
        self.cell(0, 5.5, "Security Incident Report", align="R")
        self.set_y(TOP_AFTER_HEADER)

    def footer(self) -> None:
        self.set_y(-FOOTER_H + 3)
        self.set_draw_color(*LINE)
        self.set_line_width(0.2)
        self.line(MARGIN, self.get_y(), PAGE_W - MARGIN, self.get_y())
        self.set_y(-FOOTER_H + 4.5)
        self.set_font(FONT, "", 7.5)
        self.set_text_color(*MUTED)
        self.set_x(MARGIN)
        self.cell(
            CONTENT_W / 2,
            5,
            f"Argus  |  Generated {self.generated_at}",
            align="L",
            new_x=XPos.RIGHT,
            new_y=YPos.TOP,
        )
        self.cell(CONTENT_W / 2, 5, f"Page {self.page_no()} of {{nb}}", align="R")


class _Painter:
    """Small drawing helpers on top of one _ReportPDF."""

    def __init__(self, pdf: _ReportPDF) -> None:
        self.pdf = pdf

    # -- primitives ---------------------------------------------------------------
    def font(self, size: float, style: str = "", color: RGB = INK, mono: bool = False) -> None:
        self.pdf.set_font(MONO if mono else FONT, style, size)
        self.pdf.set_text_color(*color)

    def fill(self, x: float, y: float, w: float, h: float, color: RGB) -> None:
        self.pdf.set_fill_color(*color)
        self.pdf.rect(x, y, w, h, style="F")

    def rounded(
        self, x: float, y: float, w: float, h: float, color: RGB, radius: float = 1.6
    ) -> None:
        self.pdf.set_fill_color(*color)
        self.pdf.rect(x, y, w, h, style="F", round_corners=True, corner_radius=radius)

    def text(
        self,
        x: float,
        y: float,
        w: float,
        text: str,
        *,
        size: float = 9,
        style: str = "",
        color: RGB = INK,
        align: str = "L",
        h: float = 5,
        mono: bool = False,
    ) -> None:
        self.font(size, style, color, mono)
        self.pdf.set_xy(x, y)
        self.pdf.cell(w, h, pdf_text(text, mono=mono), align=align)

    def fit(self, text: str, width: float, size: float, style: str = "", mono: bool = False) -> str:
        """`text` cut with an ellipsis when it is wider than `width`."""
        safe = pdf_text(text, mono=mono)
        self.pdf.set_font(MONO if mono else FONT, style, size)
        if self.pdf.get_string_width(safe) <= width:
            return safe
        ellipsis = "..."
        while safe and self.pdf.get_string_width(safe + ellipsis) > width:
            safe = safe[:-1]
        return safe.rstrip() + ellipsis

    def paragraph(
        self,
        x: float,
        w: float,
        text: str,
        *,
        size: float = 8.5,
        color: RGB = INK,
        line_h: float = 4.4,
        mono: bool = False,
        style: str = "",
    ) -> None:
        self.font(size, style, color, mono)
        self.pdf.set_x(x)
        self.pdf.multi_cell(
            w,
            line_h,
            pdf_text(text, mono=mono),
            align="L",
            wrapmode=WrapMode.CHAR,
            new_x=XPos.LEFT,
            new_y=YPos.NEXT,
        )

    def lines_of(self, text: str, w: float, size: float, mono: bool = False) -> int:
        self.pdf.set_font(MONO if mono else FONT, "", size)
        lines = self.pdf.multi_cell(
            w,
            4.4,
            pdf_text(text, mono=mono),
            align="L",
            wrapmode=WrapMode.CHAR,
            dry_run=True,
            output="LINES",
        )
        return max(1, len(lines)) if isinstance(lines, list) else 1

    def section(self, title: str, subtitle: str = "") -> None:
        pdf = self.pdf
        if pdf.get_y() + 16 > pdf.page_break_trigger:
            pdf.add_page()
        y = pdf.get_y()
        self.fill(MARGIN, y + 0.8, 1.6, 5.2, EMERALD)
        self.text(MARGIN + 4, y, CONTENT_W - 4, title, size=12, style="B", color=FOREST, h=6.6)
        pdf.set_y(y + 7.2)
        if subtitle:
            self.text(MARGIN + 4, pdf.get_y(), CONTENT_W - 4, subtitle, size=8, color=MUTED, h=4)
            pdf.set_y(pdf.get_y() + 4.6)
        pdf.set_y(pdf.get_y() + 1.2)

    def ensure(self, height: float) -> None:
        if self.pdf.get_y() + height > self.pdf.page_break_trigger:
            self.pdf.add_page()


# ---------------------------------------------------------------------------
# PAGE 1: BANNER, KPIs, SUMMARY
# ---------------------------------------------------------------------------
def _banner(p: _Painter, data: ReportData) -> None:
    pdf = p.pdf
    banner_h = 46.0
    p.fill(0, 0, PAGE_W, banner_h, FOREST)
    p.fill(0, banner_h, PAGE_W, 1.6, EMERALD)
    # Decorative emerald block on the right.
    p.fill(PAGE_W - 46, 0, 46, banner_h, FOREST_SOFT)
    p.fill(PAGE_W - 46, 0, 1.2, banner_h, EMERALD)

    p.text(MARGIN, 9, 80, "ARGUS", size=11, style="B", color=MINT, h=6)
    p.text(MARGIN, 17, 150, PDF_REPORT_TITLE, size=22, style="B", color=WHITE, h=10)
    p.text(
        MARGIN,
        29,
        150,
        "Signature rules and machine-learning anomaly detection, mapped to MITRE ATT&CK",
        size=8.5,
        color=MINT,
        h=5,
    )
    span = (
        f"{data.first_event}  to  {data.last_event}"
        if data.first_event and data.last_event
        else "no events"
    )
    p.text(MARGIN, 38.5, 150, f"Observation window: {span}", size=8, color=WHITE, h=4.5)

    right_x = PAGE_W - 42
    p.text(right_x, 10, 38, "GENERATED", size=6.5, style="B", color=MINT, h=4)
    p.text(right_x, 14, 38, data.generated_at.replace(" UTC", ""), size=7.5, color=WHITE, h=4)
    p.text(right_x, 18, 38, "UTC", size=7.5, color=WHITE, h=4)
    p.text(right_x, 25, 38, "INPUTS", size=6.5, style="B", color=MINT, h=4)
    p.text(right_x, 29, 38, p.fit(data.events_file, 38, 7.5), size=7.5, color=WHITE, h=4)
    p.text(right_x, 33, 38, p.fit(data.alerts_file, 38, 7.5), size=7.5, color=WHITE, h=4)
    p.text(right_x, 39, 38, f"{data.event_count} events", size=7.5, color=WHITE, h=4)
    pdf.set_y(banner_h + 6)


def _engines(data: ReportData) -> list[str]:
    found = {engine_label(row.rule_id, row.detection_type) for row in data.alerts}
    ordered = [engine for engine in ENGINE_ORDER if engine in found]
    return ordered + sorted(found - set(ordered))


def _kpis(p: _Painter, data: ReportData) -> None:
    pdf = p.pdf
    severity = {item.label: item.alerts for item in data.by_severity}
    serious = severity.get(Severity.CRITICAL.value, 0) + severity.get(Severity.HIGH.value, 0)
    engines = _engines(data)
    cards = (
        ("TOTAL ALERTS", str(data.alert_count), f"{data.occurrence_count} occurrences", EMERALD),
        (
            "CRITICAL / HIGH",
            str(serious),
            f"{severity.get('critical', 0)} critical, {severity.get('high', 0)} high",
            SEVERITY_COLORS["critical"],
        ),
        ("UNIQUE SOURCE IPS", str(data.source_count), "distinct sources in alerts", FOREST_SOFT),
        (
            "DETECTION ENGINES",
            str(len(engines)),
            ", ".join(engines) if engines else "none triggered",
            SEVERITY_COLORS["low"],
        ),
    )
    gap = 4.0
    w = (CONTENT_W - 3 * gap) / 4
    h = 24.0
    y = pdf.get_y()
    for index, (label, value, note, accent) in enumerate(cards):
        x = MARGIN + index * (w + gap)
        p.rounded(x, y, w, h, PAPER, 2)
        p.fill(x, y + 2.5, 1.4, h - 5, accent)
        p.text(x + 4.5, y + 2.6, w - 6, label, size=6.6, style="B", color=MUTED, h=4)
        p.text(x + 4.5, y + 6.8, w - 6, value, size=19, style="B", color=FOREST, h=9)
        p.text(x + 4.5, y + 17.2, w - 6, p.fit(note, w - 6.5, 6.8), size=6.8, color=MUTED, h=4)
    pdf.set_y(y + h + 6)


def _severity_chart(p: _Painter, data: ReportData, x: float, w: float) -> float:
    """Horizontal bars of alerts by severity. Returns the y below the chart."""
    pdf = p.pdf
    y = pdf.get_y()
    counts = list(data.by_severity)
    top = max((item.alerts for item in counts), default=0)
    label_w = 20.0
    value_w = 22.0
    bar_w = w - label_w - value_w
    row_h = 8.0
    for item in counts:
        color = _severity_color(item.label)
        p.text(x, y, label_w, item.label.upper(), size=7.2, style="B", color=color, h=row_h)
        p.rounded(x + label_w, y + 2.2, bar_w, 3.6, PAPER, 1.2)
        if item.alerts and top:
            length = max(2.0, bar_w * item.alerts / top)
            p.rounded(x + label_w, y + 2.2, length, 3.6, color, 1.2)
        p.text(
            x + label_w + bar_w + 2,
            y,
            value_w - 2,
            f"{item.alerts}  ({item.occurrences} occ.)",
            size=7,
            color=INK,
            h=row_h,
        )
        y += row_h
    return y


def _table_header(
    p: _Painter,
    x: float,
    y: float,
    w: float,
    headers: Sequence[tuple[str, float, str]],
    widths: Sequence[float],
) -> float:
    p.fill(x, y, w, 6, FOREST)
    cx = x
    for (label, _, align), cw in zip(headers, widths, strict=True):
        p.text(cx + 1.5, y, cw - 3, label, size=6.8, style="B", color=WHITE, h=6, align=align)
        cx += cw
    return y + 6


def _mini_table(
    p: _Painter,
    x: float,
    w: float,
    headers: Sequence[tuple[str, float, str]],
    rows: Sequence[Sequence[str]],
    empty: str,
    row_colors: Sequence[RGB | None] | None = None,
    color_column: int = 0,
) -> None:
    """A compact table. headers are (label, width fraction, align).

    A row that does not fit above the footer moves to the next page, with the header
    repeated, so a row is never split across pages.
    """
    pdf = p.pdf
    widths = [w * fraction for _, fraction, _ in headers]
    y = _table_header(p, x, pdf.get_y(), w, headers, widths)
    if not rows:
        p.text(x + 1.5, y, w - 3, empty, size=7.5, color=MUTED, h=6.5)
        pdf.set_y(y + 7)
        return
    for index, row in enumerate(rows):
        if y + 6 > pdf.page_break_trigger:
            pdf.add_page()
            y = _table_header(p, x, pdf.get_y(), w, headers, widths)
        if index % 2 == 1:
            p.fill(x, y, w, 6, PAPER)
        cx = x
        for col, ((_, _, align), cw) in enumerate(zip(headers, widths, strict=True)):
            color = INK
            style = ""
            if row_colors is not None and col == color_column and row_colors[index] is not None:
                color = row_colors[index] or INK
                style = "B"
            value = p.fit(row[col], cw - 3, 7.2, style)
            p.text(cx + 1.5, y, cw - 3, value, size=7.2, style=style, color=color, h=6, align=align)
            cx += cw
        y += 6
    pdf.set_draw_color(*LINE)
    pdf.set_line_width(0.2)
    pdf.line(x, y, x + w, y)
    pdf.set_y(y + 1)


def _geo_by_source(data: ReportData) -> dict[str, str]:
    geo: dict[str, str] = {}
    for item in data.evidence:
        ip = item.row.source_ip
        if ip in geo:
            continue
        if item.network == "internal":
            geo[ip] = "internal"
            continue
        parts = [part for part in (item.country, item.asn) if part and part != NOT_AVAILABLE]
        geo[ip] = " / ".join(parts) if parts else NOT_AVAILABLE
    return geo


def _mitre_rows(evidence: Iterable[AlertEvidence]) -> list[tuple[str, str, int]]:
    totals: dict[tuple[str, str], int] = {}
    for item in evidence:
        if item.mitre_technique == NOT_AVAILABLE:
            continue
        key = (item.mitre_technique, item.mitre_tactic)
        totals[key] = totals.get(key, 0) + 1
    ordered = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0][0]))
    return [(tech, tactic, count) for (tech, tactic), count in ordered[:TOP_MITRE_LIMIT]]


def _summary_page(p: _Painter, data: ReportData) -> None:
    pdf = p.pdf
    left_w = 86.0
    gap = 8.0
    right_x = MARGIN + left_w + gap
    right_w = CONTENT_W - left_w - gap

    p.section("Executive summary", "Alerts by severity and by detection engine")
    top = pdf.get_y()
    bottom_left = _severity_chart(p, data, MARGIN, left_w)

    pdf.set_y(top)
    type_rows = [(item.label, str(item.alerts), str(item.occurrences)) for item in data.by_type]
    # Draw the right column with its own cursor, then continue below both columns.
    _mini_table(
        p,
        right_x,
        right_w,
        (("Detection type", 0.5, "L"), ("Alerts", 0.25, "R"), ("Occurrences", 0.25, "R")),
        type_rows,
        "No alerts",
    )
    after_types = pdf.get_y()
    pdf.set_y(after_types + 2)
    rule_rows = [(item.label, str(item.alerts), str(item.occurrences)) for item in data.by_rule[:8]]
    _mini_table(
        p,
        right_x,
        right_w,
        (("Rule or model", 0.5, "L"), ("Alerts", 0.25, "R"), ("Occurrences", 0.25, "R")),
        rule_rows,
        "No alerts",
    )
    pdf.set_y(max(bottom_left, pdf.get_y()) + 5)

    p.section("Top source IPs", "Sorted by highest risk score, then by number of alerts")
    geo = _geo_by_source(data)
    source_rows = [
        (
            item.source_ip,
            geo.get(item.source_ip, NOT_AVAILABLE),
            item.max_severity.upper(),
            str(item.max_score),
            str(item.alerts),
            str(item.occurrences),
            ", ".join(item.rule_ids),
        )
        for item in data.top_sources
    ]
    _mini_table(
        p,
        MARGIN,
        CONTENT_W,
        (
            ("Source IP", 0.17, "L"),
            ("Country / ASN", 0.25, "L"),
            ("Max severity", 0.13, "L"),
            ("Score", 0.08, "R"),
            ("Alerts", 0.08, "R"),
            ("Occ.", 0.07, "R"),
            ("Rules and models", 0.22, "L"),
        ),
        source_rows,
        "No source IP was reported.",
        [_severity_color(item.max_severity) for item in data.top_sources],
        color_column=2,
    )
    pdf.set_y(pdf.get_y() + 5)

    mitre = _mitre_rows(data.evidence)
    p.ensure(14 + 6 + 6 * max(1, len(mitre)) + 2)
    p.section("MITRE ATT&CK techniques", "Techniques named by the alerts, most frequent first")
    _mini_table(
        p,
        MARGIN,
        CONTENT_W,
        (("Technique", 0.46, "L"), ("Tactic", 0.40, "L"), ("Alerts", 0.14, "R")),
        [(tech, tactic, str(count)) for tech, tactic, count in mitre],
        "No alert is mapped to a MITRE ATT&CK technique.",
    )


# ---------------------------------------------------------------------------
# ALERT CARDS
# ---------------------------------------------------------------------------
def _badge(p: _Painter, x: float, y: float, label: str, color: RGB, w: float = 20) -> None:
    p.rounded(x, y, w, 5.4, color, 1.2)
    p.text(x, y, w, label.upper(), size=6.8, style="B", color=WHITE, h=5.4, align="C")


def _field(
    p: _Painter, x: float, y: float, w: float, label: str, value: str, color: RGB = INK
) -> None:
    p.text(x, y, w, label.upper(), size=6.2, style="B", color=MUTED, h=3.4)
    p.text(x, y + 3.4, w, p.fit(value, w - 2, 8), size=8, color=color, h=4.4)


def _geo_text(item: AlertEvidence) -> str:
    if item.network == "internal":
        return "internal"
    parts = [part for part in (item.country, item.asn) if part and part != NOT_AVAILABLE]
    if parts:
        return " / ".join(parts)
    return item.network if item.network != NOT_AVAILABLE else NOT_AVAILABLE


def _card_height(p: _Painter, item: AlertEvidence) -> float:
    inner = CONTENT_W - 10
    height = 9.5 + 10.5 + 10.5 + 3  # header + two field rows + padding
    description = _clip(item.description, MAX_DESCRIPTION_CHARS)
    if description:
        height += 3.6 + p.lines_of(description, inner, 8) * 4.2
    if item.explanation:
        height += 5 + 5 + len(item.explanation) * 5
    shown = item.events[:MAX_EVIDENCE_LINES]
    if shown:
        height += 5 + len(shown) * 4.2
    if item.hidden_events or len(item.events) > MAX_EVIDENCE_LINES:
        height += 4
    return height + 3


def _alert_card(p: _Painter, index: int, item: AlertEvidence) -> None:
    pdf = p.pdf
    row = item.row
    height = _card_height(p, item)
    usable = pdf.page_break_trigger - TOP_AFTER_HEADER
    if height <= usable:
        p.ensure(height + 3)
    elif pdf.get_y() + 40 > pdf.page_break_trigger:
        pdf.add_page()

    x = MARGIN
    y0 = pdf.get_y()
    color = _severity_color(row.severity)
    inner_x = x + 6
    inner_w = CONTENT_W - 10

    # Header band of the card.
    p.rounded(x, y0, CONTENT_W, 9.5, SEVERITY_TINTS.get(row.severity, PAPER), 1.6)
    p.fill(x, y0, 2.2, 9.5, color)
    _badge(p, inner_x, y0 + 2, row.severity, color)
    title = f"{index}.  {row.rule_id}  {row.rule_name}"
    p.text(
        inner_x + 23,
        y0,
        inner_w - 50,
        p.fit(title, inner_w - 52, 9.5, "B"),
        size=9.5,
        style="B",
        color=FOREST,
        h=9.5,
    )
    p.text(
        x + CONTENT_W - 30,
        y0,
        26,
        f"Score {row.score}/100",
        size=8.5,
        style="B",
        color=color,
        h=9.5,
        align="R",
    )
    y = y0 + 11.5

    col = inner_w / 4
    engine = engine_label(row.rule_id, row.detection_type)
    _field(p, inner_x, y, col, "Engine", f"{engine} ({row.detection_type})")
    _field(p, inner_x + col, y, col, "Source IP", row.source_ip)
    _field(p, inner_x + 2 * col, y, col, "GeoIP", _geo_text(item))
    _field(p, inner_x + 3 * col, y, col, "Alert ID", row.alert_id)
    y += 10.5

    occurrences = item.occurrences
    repeats = f"{row.event_count} ev, {occurrences} occ"
    if row.duplicate_count:
        repeats += f", {row.duplicate_count} merged"
    _field(p, inner_x, y, col, "First seen", row.start.replace(" UTC", ""))
    _field(p, inner_x + col, y, col, "Last seen", row.end.replace(" UTC", ""))
    _field(p, inner_x + 2 * col, y, col, "Evidence", repeats)
    mitre = NOT_AVAILABLE if item.mitre_technique == NOT_AVAILABLE else f"{item.mitre_technique}"
    _field(p, inner_x + 3 * col, y, col, "MITRE ATT&CK", mitre)
    y += 10.5
    if item.mitre_tactic != NOT_AVAILABLE:
        p.text(
            inner_x + 3 * col,
            y - 3.2,
            col,
            p.fit(f"Tactic: {item.mitre_tactic}", col - 2, 6.6),
            size=6.6,
            color=MUTED,
            h=3.2,
        )

    pdf.set_y(y)
    description = _clip(item.description, MAX_DESCRIPTION_CHARS)
    if description:
        p.text(
            inner_x, pdf.get_y(), inner_w, "DESCRIPTION", size=6.2, style="B", color=MUTED, h=3.4
        )
        pdf.set_y(pdf.get_y() + 3.6)
        p.paragraph(inner_x, inner_w, description, size=8, line_h=4.2)

    if item.explanation:
        pdf.set_y(pdf.get_y() + 1.5)
        p.text(
            inner_x,
            pdf.get_y(),
            inner_w,
            "WHY THIS ANOMALY FIRED (TOP FEATURES)",
            size=6.2,
            style="B",
            color=EMERALD,
            h=3.6,
        )
        pdf.set_y(pdf.get_y() + 4.2)
        headers = (
            ("Feature", 0.21, "L"),
            ("Observed", 0.10, "R"),
            ("Baseline", 0.10, "R"),
            ("Deviation", 0.11, "R"),
            ("Ratio", 0.09, "R"),
            ("Weight", 0.08, "R"),
            ("Summary", 0.31, "L"),
        )
        rows = [
            (
                line.feature,
                line.value,
                line.baseline,
                line.deviation,
                line.ratio,
                line.weight,
                line.summary,
            )
            for line in item.explanation
        ]
        _feature_table(p, inner_x, inner_w, headers, rows)

    shown = item.events[:MAX_EVIDENCE_LINES]
    if shown:
        pdf.set_y(pdf.get_y() + 1.5)
        p.text(
            inner_x,
            pdf.get_y(),
            inner_w,
            "EVIDENCE (RAW LOG LINES)",
            size=6.2,
            style="B",
            color=MUTED,
            h=3.6,
        )
        pdf.set_y(pdf.get_y() + 4)
        for event in shown:
            line = p.fit(visible_text(event.original), inner_w, 6.6, mono=True)
            p.text(inner_x, pdf.get_y(), inner_w, line, size=6.6, mono=True, h=3.6)
            pdf.set_y(pdf.get_y() + 4.2)
        hidden = item.hidden_events + max(0, len(item.events) - MAX_EVIDENCE_LINES)
        if hidden:
            p.text(
                inner_x,
                pdf.get_y(),
                inner_w,
                f"{hidden} more evidence event(s) not shown",
                size=6.6,
                color=MUTED,
                h=3.6,
            )
            pdf.set_y(pdf.get_y() + 3.6)

    y1 = pdf.get_y() + 2.5
    # Outline drawn after the content, only when the card stayed on one page.
    if y1 > y0 and pdf.page_no() >= 1 and y1 < PAGE_H:
        pdf.set_draw_color(*LINE)
        pdf.set_line_width(0.25)
        if y1 - y0 < usable + 5:
            pdf.rect(x, y0, CONTENT_W, y1 - y0, style="D", round_corners=True, corner_radius=1.6)
    pdf.set_y(y1 + 3.5)


def _feature_table(
    p: _Painter,
    x: float,
    w: float,
    headers: Sequence[tuple[str, float, str]],
    rows: Sequence[Sequence[str]],
) -> None:
    pdf = p.pdf
    widths = [w * fraction for _, fraction, _ in headers]
    y = pdf.get_y()
    p.fill(x, y, w, 5, EMERALD_LIGHT)
    cx = x
    for (label, _, align), cw in zip(headers, widths, strict=True):
        p.text(cx + 1.2, y, cw - 2.4, label, size=6.4, style="B", color=FOREST, h=5, align=align)
        cx += cw
    y += 5
    for row in rows:
        cx = x
        for col, ((_, _, align), cw) in enumerate(zip(headers, widths, strict=True)):
            p.text(
                cx + 1.2,
                y,
                cw - 2.4,
                p.fit(row[col], cw - 2.4, 6.8),
                size=6.8,
                color=INK,
                h=5,
                align=align,
            )
            cx += cw
        y += 5
    pdf.set_y(y)


def _findings(p: _Painter, data: ReportData) -> None:
    pdf = p.pdf
    if data.evidence and pdf.get_y() + 70 > pdf.page_break_trigger:
        pdf.add_page()
    else:
        pdf.set_y(pdf.get_y() + 8)
    p.section(
        "Detailed alert findings",
        "One card per alert, highest risk score first. Times are UTC.",
    )
    if not data.evidence:
        y = pdf.get_y() + 2
        p.rounded(MARGIN, y, CONTENT_W, 16, PAPER, 2)
        p.text(
            MARGIN,
            y,
            CONTENT_W,
            "No alerts were found.",
            size=11,
            style="B",
            color=EMERALD,
            h=16,
            align="C",
        )
        pdf.set_y(y + 20)
        return
    for index, item in enumerate(data.evidence, start=1):
        _alert_card(p, index, item)


def render_pdf(data: ReportData, *, generated_at: datetime | None = None) -> bytes:
    """Render `data` as a PDF and return its bytes."""
    pdf = _ReportPDF(data.generated_at)
    if generated_at is not None:
        pdf.creation_date = generated_at
    pdf.add_page()
    painter = _Painter(pdf)
    _banner(painter, data)
    _kpis(painter, data)
    _summary_page(painter, data)
    if data.alert_count == 0:
        # Keep the empty notice on the summary page when it fits.
        pdf.set_y(pdf.get_y() + 4)
    _findings(painter, data)
    return bytes(pdf.output())


def _write_bytes_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temp.unlink()
        raise


def write_pdf_report(
    events_path: PathLike,
    alerts_path: PathLike,
    output_path: PathLike = DEFAULT_PDF_REPORT_PATH,
    *,
    generated_at: datetime | None = None,
) -> ReportData:
    """Read the events and enriched alerts, render the PDF report and write it.

    Returns the report data (the same snapshot the HTML report used), so the CLI can
    print its summary. The output folder is created when missing and the file is
    replaced atomically.
    """
    moment = generated_at if generated_at is not None else datetime.now(UTC)
    events = read_events(events_path, strict=False)
    alerts = read_report_alerts(alerts_path, {event.id: event for event in events})
    data = build_report_data(
        events,
        alerts,
        generated_at=moment,
        events_file=Path(events_path).name,
        alerts_file=Path(alerts_path).name,
        title=PDF_REPORT_TITLE,
    )
    _write_bytes_atomic(Path(output_path), render_pdf(data, generated_at=moment))
    return data
