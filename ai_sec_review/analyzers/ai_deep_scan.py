"""
AI-Powered Deep Scan Analyzer

Sends suspicious code to an LLM for deeper context-aware analysis.
This goes beyond pattern matching - the LLM understands:
- Whether a flagged issue is a true positive in context
- The intent behind the code and if it's actually exploitable
- How to fix it properly with real code examples

Supports: Claude API, DeepSeek API, or any OpenAI-compatible endpoint.
"""
from __future__ import annotations

import json
import os
import re
from typing import List, Optional

import httpx

from ai_sec_review.analyzers import BaseAnalyzer
from ai_sec_review.models import Issue


# Prompt template for deep analysis
DEEP_SCAN_PROMPT = """You are a senior security engineer reviewing AI-generated code.
Analyze the following code snippet for security issues.

## Code Context
```
{code}
```

## Static Analysis Flag
The static analyzer flagged: **{static_finding}**

## Your Task
1. Confirm if this is a real security issue or a false positive
2. Explain WHY it is (or isn't) dangerous in this specific context
3. If real, provide a specific code fix
4. Rate severity: critical/high/medium/low/info

Respond in JSON format only:
{{"is_real": true/false, "severity": "critical/high/medium/low/info", "explanation": "brief Chinese explanation", "fix_code": "fixed code snippet"}}"""


class AIDeepScanAnalyzer(BaseAnalyzer):
    """
    LLM-powered deep analysis for suspicious code.
    Requires API key in environment variable or config.
    """

    base_score = 100

    # Supported providers
    PROVIDERS = {
        "deepseek": {
            "url": "https://api.deepseek.com/v1/chat/completions",
            "model": "deepseek-chat",
            "env_key": "DEEPSEEK_API_KEY",
        },
        "claude": {
            "url": "https://api.anthropic.com/v1/messages",
            "model": "claude-sonnet-4-6",
            "env_key": "ANTHROPIC_API_KEY",
            "provider_type": "anthropic",
        },
        "openai": {
            "url": "https://api.openai.com/v1/chat/completions",
            "model": "gpt-4o-mini",
            "env_key": "OPENAI_API_KEY",
        },
    }

    def __init__(self, provider: str = "deepseek", api_key: Optional[str] = None):
        super().__init__()
        self.provider = provider
        self.api_key = api_key or os.environ.get(self.PROVIDERS[provider]["env_key"])
        self._enabled = self.api_key is not None
        self.available = self._enabled

    def analyze(self, tree, code: str, file_path: Optional[str] = None) -> List[Issue]:
        """Run deep scan on suspicious code patterns."""
        if not self._enabled:
            return []  # Skip if no API key configured

        issues = []
        # Find suspicious patterns worth LLM review
        suspicious_sections = self._find_suspicious_sections(code)

        for section in suspicious_sections:
            result = self._query_llm(section["code"], section["finding"])
            if result and result.get("is_real"):
                severity = result.get("severity", "high")
                if section.get("line"):
                    line = section["line"]
                else:
                    line = None

                issues.append(Issue(
                    severity=severity,
                    category="ai_deep_scan",
                    message=f"[LLM] {result.get('explanation', 'AI confirmed security issue')}",
                    line=line,
                    suggestion=result.get("fix_code", "")
                ))

        return issues

    def _find_suspicious_sections(self, code: str) -> list[dict]:
        """
        Extract code sections that need LLM review.
        We look for patterns that static analysis struggles with.
        """
        sections = []
        lines = code.split('\n')

        # Pattern 1: f-string with SQL keywords (needs context to confirm injection)
        for i, line in enumerate(lines, 1):
            if re.search(r'(?i)f["\'].*\b(SELECT|INSERT|DELETE|UPDATE|DROP)\b', line):
                # Extract surrounding context (5 lines before, 3 after)
                start = max(0, i - 6)
                end = min(len(lines), i + 3)
                context = '\n'.join(f"{start+j+1}: {lines[j]}" for j in range(start, end))
                sections.append({
                    "code": context, "line": i,
                    "finding": "Potential SQL injection via f-string"
                })

        # Pattern 2: User-controlled input flowing to dangerous sinks
        for i, line in enumerate(lines, 1):
            if re.search(r'(?i)(request\.(args|form|json)\[|request\.get_data|sys\.argv)', line):
                # Found user input - look ahead for dangerous usage
                for j in range(i + 1, min(i + 15, len(lines) + 1)):
                    if re.search(r'(?i)(eval|exec|os\.system|subprocess|pickle\.load)', lines[j - 1]):
                        start = max(0, i - 2)
                        end = min(len(lines), j + 3)
                        context = '\n'.join(f"{start+k+1}: {lines[k]}" for k in range(start, end))
                        sections.append({
                            "code": context, "line": j - 1,
                            "finding": "User input flows to dangerous function - needs context analysis"
                        })
                        break

        # Pattern 3: Cryptographic usage with suspicious defaults
        for i, line in enumerate(lines, 1):
            if re.search(r'(?i)(hashlib\s*\.\s*(md5|sha1)|random\s*\.\s*(random|choice))', line):
                start = max(0, i - 3)
                end = min(len(lines), i + 3)
                context = '\n'.join(f"{start+k+1}: {lines[k]}" for k in range(start, end))
                sections.append({
                    "code": context, "line": i,
                    "finding": "Weak crypto or predictable randomness - needs context to confirm if security-critical"
                })

        # Limit to avoid excessive API calls
        return sections[:5]

    def _query_llm(self, code_snippet: str, finding: str) -> Optional[dict]:
        """Send code to LLM and parse the response."""
        if not self.api_key:
            return None

        prompt = DEEP_SCAN_PROMPT.format(code=code_snippet, static_finding=finding)
        provider_info = self.PROVIDERS[self.provider]

        try:
            if provider_info.get("provider_type") == "anthropic":
                return self._query_anthropic(prompt, provider_info)
            else:
                return self._query_openai_compatible(prompt, provider_info)
        except Exception:
            return None

    def _query_openai_compatible(self, prompt: str, info: dict) -> Optional[dict]:
        """Call OpenAI-compatible API (DeepSeek, OpenAI, etc)."""
        with httpx.Client(timeout=30) as client:
            resp = client.post(
                info["url"],
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": info["model"],
                    "messages": [
                        {"role": "system", "content": "You are a code security expert. Always respond in valid JSON."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 1024,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return self._parse_json_response(content)

    def _query_anthropic(self, prompt: str, info: dict) -> Optional[dict]:
        """Call Anthropic Claude API."""
        with httpx.Client(timeout=30) as client:
            resp = client.post(
                info["url"],
                headers={
                    "x-api-key": self.api_key,
                    "Content-Type": "application/json",
                    "anthropic-version": "2023-06-01",
                },
                json={
                    "model": info["model"],
                    "max_tokens": 1024,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["content"][0]["text"]
            return self._parse_json_response(content)

    def _parse_json_response(self, text: str) -> Optional[dict]:
        """Extract JSON from LLM response."""
        try:
            # Try direct parse first
            return json.loads(text)
        except json.JSONDecodeError:
            # Try to find JSON block in response
            match = re.search(r'\{[\s\S]*\}', text)
            if match:
                try:
                    return json.loads(match.group())
                except json.JSONDecodeError:
                    pass
        return None
