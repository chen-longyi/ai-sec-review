"""SARIF 2.1.0 reporter - for GitHub Security / CI integration."""
from __future__ import annotations

import json

from ai_sec_review import __version__

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "warning",
    "medium": "note",
    "low": "note",
    "info": "note",
}


def render_sarif(result, config=None) -> str:
    """Render a validation result as a SARIF 2.1.0 document."""
    results = []
    for issue in result.all_issues:
        artifact_uri = (issue.file or result.file_path or "").replace("\\", "/")
        result_entry = {
            "ruleId": issue.category or "unknown",
            "level": _SEVERITY_TO_LEVEL.get(issue.severity, "note"),
            "message": {"text": issue.message},
            "locations": [],
        }
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": artifact_uri},
            }
        }
        if issue.line:
            location["physicalLocation"]["region"] = {
                "startLine": issue.line,
                **({"startColumn": issue.column} if issue.column else {}),
            }
        result_entry["locations"].append(location)
        if issue.suggestion:
            result_entry["message"]["markdown"] = (
                f"{issue.message}\n\n**建议:** {issue.suggestion}"
            )
        results.append(result_entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI-SecReview",
                        "version": __version__,
                        "informationUri": "https://github.com/chen-longyi/ai-sec-review",
                        "rules": [
                            {"id": name, "name": name}
                            for name in sorted({i.category for i in result.all_issues})
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
