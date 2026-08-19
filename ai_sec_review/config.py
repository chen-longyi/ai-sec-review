"""Configuration for AI-SecReview.

Configuration can be loaded from a YAML file (default: ``.aitrust.yaml``)
placed in the project root. If no file is found, safe defaults are used.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


@dataclass
class CheckConfig:
    """Per-check configuration."""

    enabled: bool = True
    weight: float = 1.0


@dataclass
class ChecksConfig:
    """Weight/enable configuration for each analyzer."""

    security: CheckConfig = field(default_factory=lambda: CheckConfig(weight=2.0))
    hallucinations: CheckConfig = field(default_factory=lambda: CheckConfig(weight=2.5))
    memory_safety: CheckConfig = field(default_factory=lambda: CheckConfig(weight=3.0))
    ai_deep_scan: CheckConfig = field(default_factory=lambda: CheckConfig(weight=1.5))


DEFAULT_CONFIG_PATH = ".aitrust.yaml"

# Analyzer keys accepted in the YAML "checks" block, in display order.
CHECK_NAMES = ("security", "hallucinations", "memory_safety", "ai_deep_scan")


@dataclass
class Config:
    """Top-level configuration for a validation run."""

    min_score: int = 70
    strict_mode: bool = False
    checks: ChecksConfig = field(default_factory=ChecksConfig)
    ignore: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: Optional[str | Path] = None) -> "Config":
        """Load config from a YAML file, falling back to defaults.

        ``path`` may be a file or directory. When a directory is given, the
        default ``.aitrust.yaml`` inside it is used. Missing files silently
        produce a default config.
        """
        cfg = cls()
        resolved = cls._resolve_path(path)
        if resolved is None:
            return cfg
        try:
            data = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return cfg
        if isinstance(data, dict):
            cfg._apply(data)
        return cfg

    @classmethod
    def from_dict(cls, data: dict) -> "Config":
        """Build a config from a plain dict (e.g. for tests)."""
        cfg = cls()
        cfg._apply(data or {})
        return cfg

    @staticmethod
    def _resolve_path(path: Optional[str | Path]) -> Optional[Path]:
        if path is None:
            p = Path(DEFAULT_CONFIG_PATH)
        else:
            p = Path(path)
        if p.is_dir():
            p = p / DEFAULT_CONFIG_PATH
        return p if p.is_file() else None

    def _apply(self, data: dict) -> None:
        if "min_score" in data:
            try:
                self.min_score = max(0, min(100, int(data["min_score"])))
            except (TypeError, ValueError):
                pass
        if "strict_mode" in data:
            self.strict_mode = bool(data["strict_mode"])
        if "ignore" in data:
            self.ignore = [str(i) for i in (data["ignore"] or [])]

        checks = data.get("checks") or {}
        if not isinstance(checks, dict):
            return
        for name in CHECK_NAMES:
            if name not in checks:
                continue
            cc = checks[name]
            if not isinstance(cc, dict):
                continue
            check = getattr(self.checks, name)
            if "enabled" in cc:
                check.enabled = bool(cc["enabled"])
            if "weight" in cc:
                try:
                    check.weight = float(cc["weight"])
                except (TypeError, ValueError):
                    pass
