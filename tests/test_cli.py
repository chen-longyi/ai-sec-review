"""Tests for the CLI."""
import json

from click.testing import CliRunner

from ai_sec_review.cli import main


def test_cli_json_output(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("import shujuku\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f), "--json"])
    data = json.loads(result.output)
    assert "trust_score" in data
    assert any("pinyin" in i["message"] for i in data["issues"])


def test_cli_sarif_output(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f), "--format", "sarif"])
    data = json.loads(result.output)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "AI-SecReview"


def test_cli_html_output(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f), "--format", "html"])
    assert "AI-SecReview" in result.output


def test_cli_exit_code_on_critical(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f)])
    assert result.exit_code == 1


def test_cli_exit_code_on_clean(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = 1\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f)])
    assert result.exit_code == 0


def test_cli_quiet_suppresses_output(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    result = CliRunner().invoke(main, [str(f), "--quiet"])
    assert result.output == ""
    assert result.exit_code == 1


def test_cli_quiet_with_output_still_writes_file(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        main, [str(f), "--format", "sarif", "-o", str(out), "--quiet"]
    )
    assert result.output == ""  # quiet suppresses stdout
    assert out.exists()  # but the file is still written
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"


def test_cli_version():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "version" in result.output.lower()
