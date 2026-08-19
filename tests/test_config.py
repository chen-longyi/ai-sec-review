"""Tests for configuration loading."""
from ai_sec_review.config import Config


def test_default_config():
    cfg = Config()
    assert cfg.min_score == 70
    assert cfg.strict_mode is False
    assert cfg.ignore == []
    assert cfg.checks.security.weight == 2.0
    assert cfg.checks.hallucinations.weight == 2.5
    assert cfg.checks.memory_safety.weight == 3.0
    assert cfg.checks.ai_deep_scan.weight == 1.5


def test_from_dict_overrides():
    cfg = Config.from_dict({
        "min_score": 80,
        "strict_mode": True,
        "ignore": ["tests/*"],
        "checks": {"security": {"enabled": False, "weight": 1.0}},
    })
    assert cfg.min_score == 80
    assert cfg.strict_mode is True
    assert cfg.ignore == ["tests/*"]
    assert cfg.checks.security.enabled is False
    assert cfg.checks.security.weight == 1.0
    # Unspecified checks keep defaults
    assert cfg.checks.hallucinations.enabled is True


def test_load_missing_file_uses_defaults(tmp_path):
    cfg = Config.load(tmp_path / "nonexistent.yaml")
    assert cfg.min_score == 70


def test_load_yaml_file(tmp_path):
    p = tmp_path / ".aitrust.yaml"
    p.write_text("min_score: 85\nchecks:\n  memory_safety:\n    weight: 5.0\n",
                 encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.min_score == 85
    assert cfg.checks.memory_safety.weight == 5.0


def test_load_directory_defaults_to_dotfile(tmp_path):
    (tmp_path / ".aitrust.yaml").write_text("min_score: 60\n", encoding="utf-8")
    cfg = Config.load(tmp_path)
    assert cfg.min_score == 60


def test_min_score_clamped():
    assert Config.from_dict({"min_score": 999}).min_score == 100
    assert Config.from_dict({"min_score": -5}).min_score == 0


def test_malformed_values_ignored():
    cfg = Config.from_dict({"min_score": "not-a-number", "checks": {"security": {"weight": "x"}}})
    assert cfg.min_score == 70  # fallback
    assert cfg.checks.security.weight == 2.0  # fallback
