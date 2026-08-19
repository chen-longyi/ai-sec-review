"""Base analyzer module."""
import ast
from abc import ABC, abstractmethod
from typing import List, Optional

from ai_sec_review.models import Issue


class BaseAnalyzer(ABC):
    """Base class for all analyzers."""

    base_score: int = 100
    # Whether this analyzer can actually run in the current environment
    # (e.g. LLM-backed analyzers are unavailable without an API key).
    available: bool = True

    def __init__(self):
        pass

    @abstractmethod
    def analyze(self, tree: ast.AST, code: str, file_path: Optional[str] = None) -> List[Issue]:
        """Analyze AST and code, returning list of issues found."""
        pass

    def _get_line(self, node: ast.AST) -> int:
        """Get line number from AST node."""
        return getattr(node, "lineno", 0)
