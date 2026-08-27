"""PNG reporter - single-image summary dashboard (pitch screenshots).

Returns ``bytes`` (PNG) instead of ``str`` because PNG is binary; the CLI
writes it with ``wb``.

Chinese fonts are resolved at runtime (Windows msyh/simhei, Linux Noto CJK);
falls back to Pillow's default font when none is found (English-only text).
"""
from __future__ import annotations

import io
from pathlib import Path

_CATEGORY_LABELS = {
    "hallucinations": "Hallucination",
    "security": "Security",
    "memory_safety": "Memory Safety",
    "ai_deep_scan": "AI Deep Scan",
    "syntax": "Syntax",
}

# Candidate TrueType fonts that contain CJK glyphs, in priority order.
_CJK_FONT_CANDIDATES = [
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/msyhbd.ttc",
    "C:/Windows/Fonts/simhei.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/System/Library/Fonts/PingFang.ttc",
]


def _load_fonts():
    """Return (title_font, body_font, small_font) with CJK support if any
    candidate font exists, else Pillow defaults."""
    from PIL import ImageFont

    for cand in _CJK_FONT_CANDIDATES:
        if Path(cand).is_file():
            try:
                return (
                    ImageFont.truetype(cand, 40),
                    ImageFont.truetype(cand, 24),
                    ImageFont.truetype(cand, 18),
                )
            except OSError:
                continue
    return ImageFont.load_default(), ImageFont.load_default(), ImageFont.load_default()


def render_png(result, config=None) -> bytes:
    """Render a validation result as a PNG summary dashboard."""
    from PIL import Image, ImageDraw

    min_score = config.min_score if config else 70
    passed = result.trust_score >= min_score and not result.critical_issues
    title_font, body_font, small_font = _load_fonts()

    categories = list(result.categories.items())
    n_rows = max(1, len(categories)) + 3  # title row + score row + category rows + footer
    W, row_h = 900, 64
    H = n_rows * row_h
    img = Image.new("RGB", (W, H), "#f3f4f6")
    draw = ImageDraw.Draw(img)

    # ── Title ──
    draw.text((32, 20), "AI-SecReview Security Report", font=title_font, fill="#1f2937")

    # ── Score row ──
    score_color = "#16a34a" if passed else "#dc2626"
    verdict = "PASSED" if passed else "FAILED"
    draw.text((32, 84), f"Trust Score: {result.trust_score}/100", font=body_font, fill="#111827")
    draw.text((520, 84), verdict, font=body_font, fill=score_color)

    # ── Category bars ──
    y = 150
    for name, cat in categories:
        label = _CATEGORY_LABELS.get(name, name)
        bar_w = int(640 * cat.score / 100)
        draw.text((32, y), f"{label:<18}", font=body_font, fill="#374151")
        draw.rectangle([260, y + 4, 900 - 60, y + 28], fill="#e5e7eb")  # track
        bar_color = "#16a34a" if cat.score >= 80 else ("#d97706" if cat.score >= 60 else "#dc2626")
        draw.rectangle([260, y + 4, 260 + bar_w, y + 28], fill=bar_color)
        draw.text((900 - 52, y), f"{cat.score}", font=body_font, fill="#111827")
        y += row_h

    # ── Footer: issue counts ──
    sev_counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for i in result.all_issues:
        sev_counts[i.severity] = sev_counts.get(i.severity, 0) + 1
    counts = "   ".join(
        f"{s.upper()} {sev_counts.get(s, 0)}" for s in ("critical", "high", "medium", "low")
    )
    draw.text((32, H - 40), f"Issues: {counts}   |   {result.file_path or ''}", font=small_font, fill="#6b7280")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
