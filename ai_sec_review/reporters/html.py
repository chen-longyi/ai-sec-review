"""Self-contained HTML dashboard reporter (no external assets)."""
from __future__ import annotations

import html as html_module

_SEVERITY_STYLE = {
    "critical": ("#dc3545", "#f8d7da"),
    "high": ("#fd7e14", "#ffe5d0"),
    "medium": ("#ffc107", "#fff3cd"),
    "low": ("#6c757d", "#e9ecef"),
    "info": ("#17a2b8", "#d1ecf1"),
}

_CATEGORY_LABELS = {
    "hallucinations": "Hallucination",
    "security": "Security",
    "memory_safety": "Memory Safety",
    "ai_deep_scan": "AI Deep Scan",
    "syntax": "Syntax",
}

_CSS = """
:root { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; color: #1f2937; }
* { box-sizing: border-box; }
body { margin: 0; background: #f3f4f6; padding: 24px; }
.container { max-width: 960px; margin: 0 auto; }
h1 { margin: 0 0 4px; font-size: 26px; }
.path { color: #6b7280; margin: 0 0 24px; font-family: monospace; }
.card { background: #fff; border-radius: 12px; padding: 24px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.score-row { display: flex; align-items: center; gap: 24px; }
.score { font-size: 64px; font-weight: 700; line-height: 1; }
.score.good { color: #16a34a; } .score.warn { color: #d97706; } .score.bad { color: #dc2626; }
.verdict { font-size: 20px; font-weight: 600; padding: 6px 16px; border-radius: 999px; }
.verdict.good { background: #dcfce7; color: #16a34a; }
.verdict.warn { background: #fef3c7; color: #d97706; }
.verdict.bad { background: #fee2e2; color: #dc2626; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
th { color: #6b7280; font-size: 13px; text-transform: uppercase; letter-spacing: .03em; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.mono { font-family: monospace; }
"""


def render_html(result, config=None) -> str:
    """Render a validation result as a self-contained HTML dashboard."""
    min_score = config.min_score if config else 70
    score = result.trust_score
    passed = score >= min_score and not result.critical_issues

    if score >= 80:
        grade = "good"
    elif score >= 60:
        grade = "warn"
    else:
        grade = "bad"

    verdict_text = "PASSED" if passed else "FAILED"
    verdict_grade = "good" if passed else "bad"

    # Category table
    category_rows = []
    for name, cat in result.categories.items():
        critical = sum(1 for i in cat.issues if i.severity == "critical")
        issue_str = f"{len(cat.issues)} issues"
        if critical:
            issue_str += f" ({critical} critical)"
        category_rows.append(
            f"<tr><td>{_CATEGORY_LABELS.get(name, name)}</td>"
            f"<td class='mono'>{cat.score}</td>"
            f"<td>{html_module.escape(issue_str)}</td></tr>"
        )

    # Issue table
    issue_rows = []
    for issue in result.all_issues:
        fg, bg = _SEVERITY_STYLE.get(issue.severity, ("#6c757d", "#e9ecef"))
        line = str(issue.line) if issue.line else "-"
        suggestion = html_module.escape(issue.suggestion) if issue.suggestion else ""
        issue_rows.append(
            f"<tr>"
            f"<td><span class='badge' style='background:{bg};color:{fg}'>{html_module.escape(issue.severity)}</span></td>"
            f"<td>{html_module.escape(_CATEGORY_LABELS.get(issue.category, issue.category))}</td>"
            f"<td class='mono'>{line}</td>"
            f"<td>{html_module.escape(issue.message)}"
            f"<div style='color:#6b7280;font-size:13px;margin-top:4px'>{suggestion}</div></td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI-SecReview Report</title>
<style>{_CSS}</style>
</head>
<body>
<div class="container">
  <h1>🛡️ AI-SecReview Report</h1>
  <p class="path">{html_module.escape(result.file_path or "")}</p>

  <div class="card">
    <div class="score-row">
      <div class="score {grade}">{score}<span style="font-size:20px;color:#9ca3af">/100</span></div>
      <div class="verdict {verdict_grade}">{verdict_text}</div>
      <div style="margin-left:auto;color:#6b7280;font-size:14px">
        {len(result.all_issues)} issues · {len(result.critical_issues)} critical
      </div>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0">分类得分</h2>
    <table>
      <thead><tr><th>Category</th><th>Score</th><th>Issues</th></tr></thead>
      <tbody>{''.join(category_rows) or '<tr><td colspan="3">无分类数据</td></tr>'}</tbody>
    </table>
  </div>

  <div class="card">
    <h2 style="margin-top:0">问题列表</h2>
    <table>
      <thead><tr><th>级别</th><th>分类</th><th>行</th><th>描述 / 建议</th></tr></thead>
      <tbody>{''.join(issue_rows) or '<tr><td colspan="4">未发现问题</td></tr>'}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""
