from collections import Counter
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


def generate_pdf_report(alerts, events, output_path):
    output_path = Path(output_path)

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=30,
        leftMargin=30,
        topMargin=30,
        bottomMargin=30,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "TitleStyle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=10,
    )

    section_style = ParagraphStyle(
        "SectionStyle",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=10,
        spaceAfter=6,
    )

    body_style = ParagraphStyle(
        "BodyStyle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#111827"),
    )

    small_style = ParagraphStyle(
        "SmallStyle",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#374151"),
    )

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    severity_counts = Counter(alert["severity"] for alert in alerts)
    attack_counts = Counter(alert["alert_type"] for alert in alerts)
    unique_ips = sorted(set(alert["ip"] for alert in alerts))

    story = []

    story.append(Paragraph("SOC Log Analysis Dashboard Report", title_style))
    story.append(Paragraph(f"<b>Generated At:</b> {generated_at}", body_style))
    story.append(Spacer(1, 0.15 * inch))

    summary_text = (
        f"This report summarizes the results of a simulated SOC log analysis. "
        f"The engine parsed {len(events)} security events and generated {len(alerts)} alerts. "
        f"The detections include authentication attacks, privileged account attempts, "
        f"web reconnaissance, SQL injection, command injection, and path traversal activity."
    )

    story.append(Paragraph("Executive Summary", section_style))
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 0.15 * inch))

    metrics_data = [
        ["Total Events", "Total Alerts", "Unique Suspicious IPs"],
        [str(len(events)), str(len(alerts)), str(len(unique_ips))],
    ]

    metrics_table = Table(metrics_data, colWidths=[2.2 * inch, 2.2 * inch, 2.2 * inch])
    metrics_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#E0F2FE")),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 11),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#CBD5E1")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    story.append(metrics_table)
    story.append(Spacer(1, 0.18 * inch))

    story.append(Paragraph("Severity Summary", section_style))

    severity_data = [["Severity", "Count"]]
    for severity, count in severity_counts.items():
        severity_data.append([severity, str(count)])

    severity_table = Table(severity_data, colWidths=[3.2 * inch, 3.2 * inch])
    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))

    story.append(severity_table)
    story.append(Spacer(1, 0.18 * inch))

    story.append(Paragraph("Detected Attack Types", section_style))

    attack_data = [["Attack Type", "Count"]]
    for attack_type, count in attack_counts.items():
        attack_data.append([attack_type, str(count)])

    attack_table = Table(attack_data, colWidths=[4.8 * inch, 1.6 * inch])
    attack_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))

    story.append(attack_table)
    story.append(Spacer(1, 0.18 * inch))

    story.append(Paragraph("Alert Details", section_style))

    alert_data = [["Severity", "Alert Type", "IP Address", "Description"]]

    for alert in alerts:
        alert_data.append([
            Paragraph(alert["severity"], small_style),
            Paragraph(alert["alert_type"], small_style),
            Paragraph(alert["ip"], small_style),
            Paragraph(alert["description"], small_style),
    ])

    alert_table = Table(
        alert_data,
        colWidths=[0.9 * inch, 2.0 * inch, 1.4 * inch, 2.8 * inch],
        repeatRows=1
    )
    alert_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))

    story.append(alert_table)
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Analyst Notes", section_style))
    story.append(Paragraph(
        "This project uses simulated sample logs for safe portfolio demonstration. "
        "The detected alerts do not indicate real compromise of the local machine or network unless real production logs are supplied.",
        body_style
    ))

    doc.build(story)