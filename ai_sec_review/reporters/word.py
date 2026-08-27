"""Word (.docx) reporter - human-readable report for presentations/reviews.

Returns ``bytes`` (a complete .docx) instead of ``str`` because docx is a
binary format; the CLI writes it with ``wb``.
"""
from __future__ import annotations

from datetime import datetime

_SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

_CATEGORY_LABELS = {
    "hallucinations": "Hallucination",
    "security": "Security",
    "memory_safety": "Memory Safety",
    "ai_deep_scan": "AI Deep Scan",
    "syntax": "Syntax",
}


def render_word(result, config=None) -> bytes:
    """Render a validation result as a .docx report."""
    try:
        from docx import Document
        from docx.shared import Pt, RGBColor
    except ImportError:
        return b""

    min_score = config.min_score if config else 70
    passed = result.trust_score >= min_score and not result.critical_issues

    doc = Document()
    doc.add_heading("AI-SecReview 安全审查报告", level=0)

    doc.add_paragraph(f"扫描路径: {result.file_path or '-'}")
    doc.add_paragraph(f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    doc.add_paragraph(
        f"Trust Score: {result.trust_score}/100  "
        f"({('PASSED' if passed else 'FAILED')})"
    )

    # ── 分类评分表 ──
    doc.add_heading("分类评分", level=1)
    table = doc.add_table(rows=1, cols=4)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    for i, text in enumerate(["分类", "评分", "权重", "问题数"]):
        hdr[i].text = text
    for name, cat in result.categories.items():
        row = table.add_row().cells
        row[0].text = _CATEGORY_LABELS.get(name, name)
        row[1].text = str(cat.score)
        row[2].text = str(cat.weight)
        row[3].text = str(len(cat.issues))

    # ── 问题列表 ──
    doc.add_heading(f"问题明细 ({len(result.all_issues)})", level=1)
    if not result.all_issues:
        doc.add_paragraph("未发现问题。")
    for issue in result.all_issues:
        sev = _SEVERITY_LABEL.get(issue.severity, issue.severity.upper())
        p = doc.add_paragraph()
        run = p.add_run(f"[{sev}] ")
        run.bold = True
        if issue.severity == "critical":
            run.font.color.rgb = RGBColor(0xC0, 0x00, 0x00)
        loc = f" ({issue.file or result.file_path}"
        if issue.line:
            loc += f":{issue.line}"
        p.add_run(f"{issue.message}{loc})")
        if issue.suggestion:
            doc.add_paragraph(f"    建议: {issue.suggestion}")

    import io
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
