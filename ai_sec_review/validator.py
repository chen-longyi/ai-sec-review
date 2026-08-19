"""Core Validator - orchestrates analyzers and produces trust scores."""
from __future__ import annotations

import ast
import fnmatch
from pathlib import Path
from typing import Optional

from ai_sec_review.analyzers.hallucination import HallucinationAnalyzer
from ai_sec_review.analyzers.security import SecurityAnalyzer
from ai_sec_review.analyzers.memory_safety import MemorySafetyAnalyzer
from ai_sec_review.analyzers.ai_deep_scan import AIDeepScanAnalyzer
from ai_sec_review.config import Config
from ai_sec_review.models import CategoryScore, Issue, ValidationResult

PY_EXTENSIONS = {".py", ".pyw"}
C_EXTENSIONS = {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}
SUPPORTED_EXTENSIONS = PY_EXTENSIONS | C_EXTENSIONS

# Directories always skipped during directory scans (VCS, caches, venvs...).
# These are cheap to skip by default and rarely contain code worth reviewing.
DEFAULT_IGNORED_DIRS = {
    ".git", ".hg", ".svn",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".tox", ".nox",
    "venv", ".venv", "env", ".env", "node_modules",
    "dist", "build", ".idea", ".vscode", ".eggs", "site-packages",
}


class Validator:
    """Main validator that coordinates all analyzers."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config()

    def validate(self, source: str | Path) -> ValidationResult:
        """Validate a file or directory and return results."""
        path_obj = Path(source)
        if not path_obj.exists():
            raise ValueError(f"Path does not exist: {source}")

        if path_obj.is_file():
            return self._validate_file(path_obj)
        return self._validate_directory(path_obj)

    # ------------------------------------------------------------------
    # File-level validation
    # ------------------------------------------------------------------
    def _validate_file(self, file_path: Path) -> ValidationResult:
        suffix = file_path.suffix.lower()
        code = file_path.read_text(encoding="utf-8", errors="ignore")

        if suffix in PY_EXTENSIONS:
            return self._validate_python(file_path, code)
        if suffix in C_EXTENSIONS:
            return self._validate_c(file_path, code)
        # Unsupported language: skipped, not an error.
        return ValidationResult(
            file_path=str(file_path), trust_score=100, categories={}, all_issues=[]
        )

    def _validate_python(self, file_path: Path, code: str) -> ValidationResult:
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return ValidationResult(
                file_path=str(file_path),
                trust_score=0,
                categories={},
                all_issues=[Issue(
                    severity="critical", category="syntax",
                    message=f"Syntax error: {e.msg}", line=e.lineno,
                    suggestion="Fix syntax errors before validation",
                    file=str(file_path),
                )],
            )

        analyzers = {
            "hallucinations": HallucinationAnalyzer(),
            "security": SecurityAnalyzer(),
            "ai_deep_scan": AIDeepScanAnalyzer(),
        }
        return self._run_analyzers(str(file_path), tree, code, analyzers)

    def _validate_c(self, file_path: Path, code: str) -> ValidationResult:
        analyzers = {"memory_safety": MemorySafetyAnalyzer()}
        return self._run_analyzers(str(file_path), None, code, analyzers)

    def _run_analyzers(
        self, file_path: str, tree, code: str, analyzers: dict
    ) -> ValidationResult:
        categories: dict[str, CategoryScore] = {}
        all_issues: list[Issue] = []

        for name, analyzer in analyzers.items():
            if not getattr(analyzer, "available", True):
                continue
            check = getattr(self.config.checks, name, None)
            if check is not None and not check.enabled:
                continue
            weight = check.weight if check is not None else 1.0
            issues = analyzer.analyze(tree, code, file_path)
            for issue in issues:
                if issue.file is None:
                    issue.file = file_path
            score = self._calculate_score(issues, analyzer.base_score)
            categories[name] = CategoryScore(score=score, weight=weight, issues=issues)
            all_issues.extend(issues)

        total_weight = sum(c.weight for c in categories.values())
        weighted_sum = sum(c.weighted_score() for c in categories.values())
        trust_score = int(weighted_sum / total_weight) if total_weight > 0 else 0

        return ValidationResult(
            file_path=file_path,
            trust_score=min(100, max(0, trust_score)),
            categories=categories,
            all_issues=all_issues,
        )

    # ------------------------------------------------------------------
    # Directory-level validation
    # ------------------------------------------------------------------
    def _validate_directory(self, directory: Path) -> ValidationResult:
        results: list[ValidationResult] = []

        for file_path in sorted(directory.rglob("*")):
            if not file_path.is_file():
                continue
            if file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            rel = file_path.relative_to(directory)
            if self._is_ignored(rel):
                continue
            results.append(self._validate_file(file_path))

        if not results:
            return ValidationResult(
                file_path=str(directory), trust_score=100,
                categories={}, all_issues=[],
            )

        return self._merge_results(str(directory), results)

    def _is_ignored(self, rel_path: Path) -> bool:
        """Glob-style ignore matching against a project-relative path."""
        rel_str = rel_path.as_posix()
        name = rel_path.name

        # Default ignores: any path component inside a VCS/cache/venv dir.
        if any(part in DEFAULT_IGNORED_DIRS for part in rel_path.parts):
            return True

        for pattern in self.config.ignore:
            p = (pattern or "").strip().replace("\\", "/")
            if not p:
                continue
            if fnmatch.fnmatch(rel_str, p) or fnmatch.fnmatch(name, p):
                return True
            # Directory-style pattern (e.g. "tests/*" or "tests/"): match prefix.
            prefix = p.rstrip("*").rstrip("/")
            if prefix and (rel_str == prefix or rel_str.startswith(prefix + "/")):
                return True
        return False

    def _merge_results(self, file_path: str, results: list[ValidationResult]) -> ValidationResult:
        """Aggregate per-file results into a single directory result."""
        category_issues: dict[str, list[Issue]] = {}
        category_scores: dict[str, list[int]] = {}
        category_weights: dict[str, float] = {}

        for r in results:
            for name, cat in r.categories.items():
                category_issues.setdefault(name, []).extend(cat.issues)
                category_scores.setdefault(name, []).append(cat.score)
                category_weights[name] = cat.weight

        categories: dict[str, CategoryScore] = {}
        for name, scores in category_scores.items():
            avg = sum(scores) // len(scores)
            categories[name] = CategoryScore(
                score=avg, weight=category_weights[name], issues=category_issues[name]
            )

        all_issues = [i for issues in category_issues.values() for i in issues]
        trust_score = sum(r.trust_score for r in results) // len(results)

        return ValidationResult(
            file_path=file_path,
            trust_score=min(100, max(0, trust_score)),
            categories=categories,
            all_issues=all_issues,
        )

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------
    @staticmethod
    def _calculate_score(issues: list[Issue], base_score: int) -> int:
        score = base_score
        deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3}
        for issue in issues:
            score -= deductions.get(issue.severity, 1)
        return min(100, max(0, score))
