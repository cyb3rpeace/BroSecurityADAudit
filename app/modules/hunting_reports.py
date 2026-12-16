"""Structured forensic exports for one tenant-scoped hunting result."""
from __future__ import annotations

import json
import os
import re
import threading
from html import escape
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont


_FONT_LOCK = threading.Lock()


def _pdf_font() -> str:
    """Use a Unicode font on both the deployment image and Windows development host."""
    name = 'HuntingUnicode'
    with _FONT_LOCK:
        if name not in pdfmetrics.getRegisteredFontNames():
            candidates = [
                Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'),
                Path(os.environ.get('WINDIR', 'C:/Windows')) / 'Fonts' / 'arial.ttf',
            ]
            font = next((path for path in candidates if path.is_file()), None)
            if font is None:
                raise ValueError('Unicode font is required for forensic PDF export')
            pdfmetrics.registerFont(TTFont(name, str(font)))
    return name


def _pdf_text(value: Any) -> str:
    # Evidence is plain text, never ReportLab markup or external resource links.
    return escape(str(value)).replace('\n', '<br/>')


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)[:120] or "result"


def _review_map(reviews: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(item.get("finding_key", "")): item for item in reviews}


def _finding_key(finding: dict[str, Any]) -> str:
    return "|".join(str(finding.get(key, "")) for key in ("rule_id", "source", "row_number"))


def _rows(analysis: dict[str, Any], reviews: list[dict[str, Any]]) -> list[list[Any]]:
    review_map = _review_map(reviews)
    result = []
    for finding in analysis.get("findings", []):
        review = review_map.get(_finding_key(finding), {})
        result.append([
            finding.get("rule_id", ""), finding.get("title", ""), finding.get("triage_level", ""),
            finding.get("classification", ""), finding.get("risk_score", ""), finding.get("confidence", ""),
            finding.get("source", ""), finding.get("row_number", ""), finding.get("reason", ""),
            review.get("status", finding.get("status", "needs_review")), review.get("note", ""),
            review.get("updated_at", ""),
        ])
    return result


def _timeline(analysis: dict[str, Any]) -> list[list[Any]]:
    return [[item.get("timestamp", ""), item.get("source", ""), item.get("row_number", "")] for item in analysis.get("triage_summary", {}).get("timeline", [])]


def _correlations(analysis: dict[str, Any]) -> list[list[Any]]:
    return [["process_network", analysis.get("triage_summary", {}).get("correlations", {}).get("process_network", 0)],
            ["process_persistence", analysis.get("triage_summary", {}).get("correlations", {}).get("process_persistence", 0)]]


def build_xlsx(path: Path, result: dict[str, Any], analysis: dict[str, Any], reviews: list[dict[str, Any]]) -> None:
    workbook = Workbook()
    overview = workbook.active
    overview.title = "Overview"
    overview_rows = [
        ["Field", "Value"], ["Result ID", result.get("id", "")], ["SHA-256", result.get("sha256", "")],
        ["Created at", result.get("created_at", "")], ["Ruleset", analysis.get("ruleset", "")],
        ["Verdict", analysis.get("verdict", "not_determined")], ["Matched rules", analysis.get("matched_rules", 0)],
        ["Rows reviewed", json.dumps(analysis.get("rows_reviewed", {}), ensure_ascii=False)],
        ["Generated at", datetime.now(timezone.utc).isoformat()],
    ]
    for row in overview_rows:
        overview.append(row)

    findings = workbook.create_sheet("Findings")
    headers = ["rule_id", "title", "triage_level", "classification", "risk_score", "confidence", "source", "row_number", "reason", "review_status", "review_note", "reviewed_at"]
    findings.append(headers)
    for row in _rows(analysis, reviews):
        findings.append(row)

    timeline = workbook.create_sheet("Timeline")
    timeline.append(["timestamp_utc", "source", "row_number"])
    for row in _timeline(analysis):
        timeline.append(row)

    correlations = workbook.create_sheet("Correlations")
    correlations.append(["type", "count"])
    for row in _correlations(analysis):
        correlations.append(row)

    for sheet in workbook.worksheets:
        for row in sheet.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    # Force literal OOXML strings, including values beginning with '='.
                    cell.data_type = 's'
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F4E78")
        for column in sheet.columns:
            width = min(max(max(len(str(cell.value or "")) for cell in column) + 2, 10), 60)
            sheet.column_dimensions[column[0].column_letter].width = width
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(path)


def build_pdf(path: Path, result: dict[str, Any], analysis: dict[str, Any], reviews: list[dict[str, Any]]) -> None:
    styles = getSampleStyleSheet()
    font = _pdf_font()
    title = ParagraphStyle("ThreatHuntingTitle", parent=styles["Title"], fontName=font, fontSize=16, leading=20)
    body = ParagraphStyle("ThreatHuntingBody", parent=styles["BodyText"], fontName=font, fontSize=8, leading=10)
    small = ParagraphStyle("ThreatHuntingSmall", parent=body, fontSize=6.5, leading=8)
    path.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(str(path), pagesize=landscape(A4), rightMargin=10 * mm, leftMargin=10 * mm, topMargin=10 * mm, bottomMargin=10 * mm)
    story: list[Any] = [Paragraph("Threat Hunting forensic report", title), Spacer(1, 4 * mm)]
    story.append(Paragraph(_pdf_text(f"Result: {result.get('id', '')} · SHA-256: {result.get('sha256', '')}"), body))
    story.append(Paragraph(_pdf_text(f"Ruleset: {analysis.get('ruleset', '')} · Verdict: {analysis.get('verdict', 'not_determined')} · Findings: {len(analysis.get('findings', []))}"), body))
    story.append(Spacer(1, 4 * mm))
    table_data = [[Paragraph("Rule", small), Paragraph("Citation", small), Paragraph("Risk", small), Paragraph("Status", small), Paragraph("Reason / analyst note", small)]]
    for row in _rows(analysis, reviews):
        table_data.append([Paragraph(_pdf_text(row[0]), small), Paragraph(_pdf_text(f"{row[6]} · row {row[7]}"), small), Paragraph(_pdf_text(row[4]), small), Paragraph(_pdf_text(row[9]), small), Paragraph(f"{_pdf_text(row[8])}<br/>{_pdf_text(row[10])}", small)])
    table = Table(table_data, colWidths=[35 * mm, 52 * mm, 15 * mm, 32 * mm, 130 * mm], repeatRows=1)
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E78")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")])]))
    story.append(table)
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("Limitations: heuristic triage is not a confirmed incident verdict; citations refer to the immutable imported evidence and require analyst validation.", small))
    document.build(story)
