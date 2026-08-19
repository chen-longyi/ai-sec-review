"""Tests for the core validator orchestration."""
from ai_sec_review.config import Config
from ai_sec_review.validator import Validator


def test_validate_python_file(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("x = eval(user_input)\n", encoding="utf-8")
    result = Validator().validate(f)
    assert result.trust_score < 100
    assert any("eval" in i.message for i in result.all_issues)


def test_validate_directory_aggregates_categories(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "a.py").write_text("import shujuku\n", encoding="utf-8")
    (d / "b.py").write_text("API_KEY = 'x'\n", encoding="utf-8")
    result = Validator().validate(d)
    assert result.categories, "directory result should aggregate categories"
    assert "hallucinations" in result.categories
    assert "security" in result.categories


def test_syntax_error_reported(tmp_path):
    f = tmp_path / "bad.py"
    f.write_text("def f(:\n", encoding="utf-8")
    result = Validator().validate(f)
    assert any(i.category == "syntax" for i in result.all_issues)


def test_ignore_pattern(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "tests").mkdir()
    (d / "tests" / "a.py").write_text("x = eval(1)\n", encoding="utf-8")
    (d / "main.py").write_text("y = eval(2)\n", encoding="utf-8")

    cfg = Config.from_dict({"ignore": ["tests/*"]})
    result = Validator(cfg).validate(d)
    eval_issues = [i for i in result.all_issues if "eval" in i.message]
    assert len(eval_issues) == 1


def test_disabled_check_skipped(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("API_KEY = 'x'\n", encoding="utf-8")
    cfg = Config.from_dict({"checks": {"security": {"enabled": False}}})
    result = Validator(cfg).validate(f)
    assert not any(i.category == "security" for i in result.all_issues)


def test_unsupported_extension_skipped(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("x = eval(1)\n", encoding="utf-8")
    result = Validator().validate(f)
    assert result.trust_score == 100
    assert result.all_issues == []


def test_nonexistent_path_raises(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        Validator().validate(tmp_path / "does_not_exist.py")


# --- 默认忽略目录测试 ---

def test_default_ignored_dirs(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / ".git").mkdir()
    (d / ".git" / "evil.py").write_text("import shujuku\n", encoding="utf-8")
    (d / "__pycache__").mkdir()
    (d / "__pycache__" / "c.py").write_text("x = eval(1)\n", encoding="utf-8")
    (d / "app.py").write_text("import shujuku\n", encoding="utf-8")
    result = Validator().validate(d)
    pinyin = [i for i in result.all_issues if "shujuku" in i.message]
    assert len(pinyin) == 1
