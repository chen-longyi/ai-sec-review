"""Tests for output reporters."""
import json

from ai_sec_review.reporters import render_html, render_json, render_sarif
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
