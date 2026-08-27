"""Tests for output reporters."""
import json

from ai_sec_review.reporters import (
    BINARY_REPORTERS,
    FORMATS,
    render_html,
    render_json,
    render_png,
    render_sarif,
    render_word,
)
from ai_sec_review.validator import Validator


def _validate(tmp_path, code: str, name: str = "a.py"):
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    return Validator().validate(f)


def test_json_structure(tmp_path):
    result = _validate(tmp_path, "import numpys\n")  # typosquat -> critical
    data = json.loads(render_json(result))
    assert data["trust_score"] < 100
    assert data["categories"]["hallucinations"]["score"] == 75  # one critical (-25)
    assert data["issue_count"] >= 1


def test_sarif_structure(tmp_path):
    result = _validate(tmp_path, "x = eval(1)\n")
    data = json.loads(render_sarif(result))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "AI-SecReview"
    assert len(run["results"]) >= 1
    assert run["results"][0]["level"] == "error"  # eval is critical


def test_html_contains_essentials(tmp_path):
    result = _validate(tmp_path, "x = eval(1)\n")
    html = render_html(result)
    assert "AI-SecReview" in html
    assert "<table" in html
    assert "critical" in html.lower()


def test_json_issues_include_file(tmp_path):
    result = _validate(tmp_path, "import shujuku\n", name="app.py")
    data = json.loads(render_json(result))
    assert data["issues"][0]["file"] is not None
    assert "app.py" in data["issues"][0]["file"]


def test_sarif_issues_include_file_uri(tmp_path):
    result = _validate(tmp_path, "x = eval(1)\n", name="app.py")
    data = json.loads(render_sarif(result))
    loc = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert "app.py" in loc["artifactLocation"]["uri"]


def test_word_returns_valid_docx(tmp_path):
    result = _validate(tmp_path, "x = eval(1)\n")
    data = render_word(result)
    # PK is the ZIP magic for .docx; an empty payload means python-docx missing.
    assert data.startswith(b"PK")
    assert len(data) > 1000


def test_png_returns_valid_png(tmp_path):
    result = _validate(tmp_path, "import numpys\n")
    data = render_png(result)
    assert data.startswith(b"\x89PNG")
    assert len(data) > 500


def test_binary_reporters_requires_output():
    from click.testing import CliRunner
    from ai_sec_review.cli import main

    runner = CliRunner()
    res = runner.invoke(main, ["--format", "word", "."])
    assert res.exit_code == 1  # ClickException
    assert "requires --output" in res.output


def test_word_report_via_cli(tmp_path):
    from click.testing import CliRunner
    from ai_sec_review.cli import main

    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")  # clean file -> exit 0
    out = tmp_path / "report.docx"
    runner = CliRunner()
    res = runner.invoke(main, [str(target), "--format", "word", "-o", str(out)])
    assert res.exit_code == 0
    assert out.read_bytes().startswith(b"PK")


def test_png_report_via_cli(tmp_path):
    from click.testing import CliRunner
    from ai_sec_review.cli import main

    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")  # clean file -> exit 0
    out = tmp_path / "report.png"
    runner = CliRunner()
    res = runner.invoke(main, [str(target), "--format", "png", "-o", str(out)])
    assert res.exit_code == 0
    assert out.read_bytes().startswith(b"\x89PNG")


def test_binary_report_generated_even_when_failing(tmp_path):
    """A failing scan (critical issue) still writes the report; exit code 1
    is the CI contract, not a reporter failure."""
    from click.testing import CliRunner
    from ai_sec_review.cli import main

    target = tmp_path / "app.py"
    target.write_text("import numpys\n", encoding="utf-8")  # critical
    out = tmp_path / "report.docx"
    runner = CliRunner()
    res = runner.invoke(main, [str(target), "--format", "word", "-o", str(out)])
    assert res.exit_code == 1  # failing scan
    assert out.read_bytes().startswith(b"PK")  # but report was written


def test_formats_include_word_png():
    assert "word" in FORMATS
    assert "png" in FORMATS
    assert set(BINARY_REPORTERS) == {"word", "png"}
