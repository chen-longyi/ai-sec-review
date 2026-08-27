"""Output reporters for validation results."""
from ai_sec_review.reporters.console import render_console
from ai_sec_review.reporters.json_reporter import render_json
from ai_sec_review.reporters.sarif import render_sarif
from ai_sec_review.reporters.html import render_html
from ai_sec_review.reporters.word import render_word
from ai_sec_review.reporters.png import render_png

FORMATS = ("console", "json", "sarif", "html", "word", "png")

# Reporters that return binary bytes (must be written with "wb").
BINARY_REPORTERS = {"word": render_word, "png": render_png}

__all__ = [
    "render_console",
    "render_json",
    "render_sarif",
    "render_html",
    "render_word",
    "render_png",
    "FORMATS",
    "BINARY_REPORTERS",
]
