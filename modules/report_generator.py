"""
Report Generator Module
Generates professional PDF security audit reports using ReportLab.
"""

import os
from datetime import datetime
from pathlib import Path

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, PageBreak
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

REPORTS_DIR = Path(__file__).parent.parent / "reports"

DARK_BG = colors.HexColor("#0d1117")
ACCENT = colors.HexColor("#00ff88")
DANGER = colors.HexColor("#ff0040")
WARNING = colors.HexColor("#ffcc00")
INFO = colors.HexColor("#00bfff")
PANEL = colors.HexColor("#161b22")
MUTED = colors.HexColor("#8b949e")
WHITE = colors.white


def _severity_color(severity: str):
    mapping = {
        "Critical": DANGER,
        "High": colors.HexColor("#ff6600"),
        "Medium": WARNING,
        "Low": ACCENT,
    }
    return mapping.get(severity, MUTED)


def _score_color(score: float):
    if score >= 75:
        return ACCENT
    elif score >= 55:
        return WARNING
    elif score >= 30:
        return colors.HexColor("#ff6600")
    return DANGER


def generate_pdf_report(scan_id: str, scan_data: dict, assessment: dict, ml_result: dict | None = None) -> str:
    """
    Generate a PDF security audit report and return its file path.
    Raises RuntimeError if ReportLab is not available.
    """
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError("reportlab not installed. Run: pip install reportlab")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"security_report_{timestamp}.pdf"
    filepath = REPORTS_DIR / filename

    doc = SimpleDocTemplate(
        str(filepath),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Title", parent=styles["Title"],
        fontSize=22, textColor=ACCENT, spaceAfter=6, alignment=TA_CENTER
    )
    subtitle_style = ParagraphStyle(
        "Subtitle", parent=styles["Normal"],
        fontSize=11, textColor=MUTED, spaceAfter=12, alignment=TA_CENTER
    )
    h1_style = ParagraphStyle(
        "H1", parent=styles["Heading1"],
        fontSize=15, textColor=ACCENT, spaceBefore=14, spaceAfter=6
    )
    h2_style = ParagraphStyle(
        "H2", parent=styles["Heading2"],
        fontSize=12, textColor=INFO, spaceBefore=10, spaceAfter=4
    )
    body_style = ParagraphStyle(
        "Body", parent=styles["Normal"],
        fontSize=9, textColor=WHITE, spaceAfter=4, leading=14
    )
    muted_style = ParagraphStyle(
        "Muted", parent=styles["Normal"],
        fontSize=8, textColor=MUTED, spaceAfter=3
    )

    story = []

    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("🛡 Secure Laptop Health Score System", title_style))
    story.append(Paragraph("Security Audit Report — Confidential", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=ACCENT, spaceAfter=12))

    meta_data = [
        ["Report ID", scan_id[:8] + "…"],
        ["Generated", datetime.now().strftime("%d %b %Y %H:%M:%S")],
        ["Hostname", scan_data.get("hostname", "N/A")],
        ["Platform", scan_data.get("platform", "N/A")],
        ["Scan Timestamp", scan_data.get("timestamp", "N/A")[:19].replace("T", " ")],
    ]
    meta_table = Table(meta_data, colWidths=[5 * cm, 12 * cm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), PANEL),
        ("TEXTCOLOR", (0, 0), (0, -1), ACCENT),
        ("TEXTCOLOR", (1, 0), (1, -1), WHITE),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [PANEL, DARK_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#30363d")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Executive Summary", h1_style))
    score = assessment.get("score", 0)
    category = assessment.get("risk_category", "Unknown")
    sc = _score_color(score)

    score_data = [
        ["Security Health Score", f"{score} / 100"],
        ["Risk Classification", category],
        ["Total Risk Penalty", f"{assessment.get('total_penalty', 0)} pts"],
        ["Recommendations", str(len(assessment.get("recommendations", [])))],
    ]
    score_table = Table(score_data, colWidths=[9 * cm, 8 * cm])
    score_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("TEXTCOLOR", (0, 0), (0, -1), MUTED),
        ("TEXTCOLOR", (1, 0), (1, 0), sc),
        ("TEXTCOLOR", (1, 1), (1, -1), WHITE),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("FONTSIZE", (1, 0), (1, 0), 20),
        ("FONTNAME", (1, 0), (1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#30363d")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph(assessment.get("summary", ""), body_style))
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Security Factor Breakdown", h1_style))
    breakdown_header = [["Security Control", "Max Weight", "Penalty", "Score", "Status"]]
    breakdown_rows = []
    for b in assessment.get("factor_breakdown", []):
        status = "✓ Pass" if b["pct"] == 100 else ("⚠ Warn" if b["pct"] >= 50 else "✗ Fail")
        breakdown_rows.append([
            b["label"], str(b["max_weight"]), str(b["penalty"]),
            f"{b['score']}/{b['max_weight']}", status
        ])

    breakdown_table = Table(breakdown_header + breakdown_rows, colWidths=[7 * cm, 3 * cm, 2.5 * cm, 3 * cm, 2 * cm])
    breakdown_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#21262d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), ACCENT),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [PANEL, DARK_BG]),
        ("TEXTCOLOR", (0, 1), (-1, -1), WHITE),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#30363d")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
    ]))
    story.append(breakdown_table)
    story.append(Spacer(1, 0.5 * cm))

    recs = assessment.get("recommendations", [])
    if recs:
        story.append(Paragraph("Vulnerabilities & Recommendations", h1_style))
        for i, rec in enumerate(recs, 1):
            sev_color = _severity_color(rec.get("severity", "Low"))
            sev_data = [[
                f"#{i} [{rec.get('severity', 'Info')}] {rec.get('category', '')}",
                rec.get("issue", ""),
                f"→ {rec.get('action', '')}"
            ]]
            rec_table = Table(sev_data, colWidths=[17.5 * cm])
            rec_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PANEL),
                ("TEXTCOLOR", (0, 0), (-1, 0), sev_color),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("TEXTCOLOR", (0, 1), (-1, 1), WHITE),
                ("TEXTCOLOR", (0, 2), (-1, 2), INFO),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("BOX", (0, 0), (-1, -1), 1, sev_color),
            ]))
            story.append(rec_table)
            story.append(Spacer(1, 0.2 * cm))

    if ml_result and ml_result.get("available"):
        story.append(PageBreak())
        story.append(Paragraph("Machine Learning Analysis", h1_style))
        ml_data = [
            ["ML Predicted Risk Label", ml_result.get("predicted_label", "N/A")],
            ["ML Predicted Score", f"{ml_result.get('predicted_score', 'N/A')}/100"],
            ["Model Confidence", f"{ml_result.get('confidence', 'N/A')}%"],
            ["Model Accuracy", f"{ml_result.get('model_accuracy', 'N/A')}%"],
            ["Model MAE", f"±{ml_result.get('model_mae', 'N/A')} pts"],
        ]
        ml_table = Table(ml_data, colWidths=[9 * cm, 8 * cm])
        ml_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PANEL),
            ("TEXTCOLOR", (0, 0), (0, -1), MUTED),
            ("TEXTCOLOR", (1, 0), (1, -1), INFO),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#30363d")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(ml_table)
        story.append(Spacer(1, 0.5 * cm))

        importances = ml_result.get("feature_importances", {})
        if importances:
            story.append(Paragraph("Feature Importances (Random Forest)", h2_style))
            sorted_imp = sorted(importances.items(), key=lambda x: x[1], reverse=True)
            imp_data = [["Feature", "Importance"]] + [
                [feat.replace("_", " ").title(), f"{val:.4f}"]
                for feat, val in sorted_imp
            ]
            imp_table = Table(imp_data, colWidths=[12 * cm, 5.5 * cm])
            imp_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#21262d")),
                ("TEXTCOLOR", (0, 0), (-1, 0), ACCENT),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [PANEL, DARK_BG]),
                ("TEXTCOLOR", (0, 1), (-1, -1), WHITE),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#30363d")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(imp_table)

    story.append(Spacer(1, 1 * cm))
    story.append(HRFlowable(width="100%", thickness=1, color=MUTED))
    story.append(Paragraph(
        f"Generated by Secure Laptop Health Score System | {datetime.now().strftime('%d %b %Y %H:%M')} | CONFIDENTIAL",
        muted_style
    ))

    doc.build(story)
    return str(filepath)
