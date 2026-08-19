"""JSON reporter - structured output for tooling and other agents."""
from __future__ import annotations

import json


def render_json(result, config=None) -> str:
    """Render a validation result as a JSON string."""
    min_score = config.min_score if config else 70
    payload = {
        "file": result.file_path,
        "trust_score": result.trust_score,
        "passed": result.trust_score >= min_score and not result.critical_issues,
        "issue_count": len(result.all_issues),
        "critical_count": len(result.critical_issues),
        "categories": {
            name: {
                "score": cat.score,
                "weight": cat.weight,
                "issue_count": len(cat.issues),
            }
            for name, cat in result.categories.items()
        },
        "issues": [
            {
                "severity": i.severity,
                "category": i.category,
                "message": i.message,
                "file": i.file,
                "line": i.line,
                "column": i.column,
                "suggestion": i.suggestion,
            }
            for i in result.all_issues
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
