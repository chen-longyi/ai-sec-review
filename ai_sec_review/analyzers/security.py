"""
Security Analyzer

Detects security vulnerabilities in AI-generated code:
- SQL injection patterns
- Command injection
- Hardcoded secrets
- Insecure configurations
- Dangerous function calls
"""

import ast
import re
from typing import List, Optional

from ai_sec_review.analyzers import BaseAnalyzer
from ai_sec_review.models import Issue

# SQL keywords used to recognize query-building strings (f-strings / format).
_SQL_KEYWORD_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE)\b",
    re.IGNORECASE,
)


class SecurityAnalyzer(BaseAnalyzer):
    """Analyzes code for security vulnerabilities."""

    base_score = 100

    # Patterns for hardcoded secrets. The value char class excludes braces so
    # f-string placeholders (e.g. `password='{p}'` inside a query string) are
    # not mistaken for hardcoded secrets.
    SECRET_PATTERNS = [
        (r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\'{}]+(["\'])', "Hardcoded password"),
        (r'(?i)(api_key|apikey|api-key)\s*=\s*["\'][^"\'{}]+(["\'])', "Hardcoded API key"),
        (r'(?i)(secret|token)\s*=\s*["\'][^"\'{}]+(["\'])', "Hardcoded secret/token"),
        (r'(?i)(aws_access_key|aws_secret)\s*=\s*["\'][^"\'{}]+(["\'])', "Hardcoded AWS credentials"),
    ]

    # AI 生成的占位符密钥（还没填真实值，部署即泄露）
    PLACEHOLDER_SECRET_PATTERNS = [
        (r'(?i)(api_key|apikey|secret|token|password|passwd)\s*=\s*["\'][^"\']*(?:your_?|changeme|change_?me|replace|example|placeholder|todo|dummy|xxxx+)[^"\']*["\']',
         "Placeholder secret left in code (AI-generated stub)"),
    ]

    # Dangerous functions that should be flagged
    DANGEROUS_FUNCTIONS = {
        "eval": "Use of eval() can execute arbitrary code",
        "exec": "Use of exec() can execute arbitrary code",
        "compile": "Compiling strings can execute arbitrary code",
        "__import__": "Dynamic imports can be exploited",
    }

    # Path traversal patterns
    PATH_TRAVERSAL_PATTERNS = [
        (r'open\s*\(\s*f["\']', "Potential path traversal via f-string in open()"),
        (r'open\s*\(\s*["\'].*\.\.', "Path traversal: '..' in file path"),
        (r'Path\s*\(\s*f["\']', "Potential path traversal via f-string in Path()"),
    ]

    # SSRF (Server-Side Request Forgery) patterns
    SSRF_PATTERNS = [
        (r'urllib\.request\.urlopen\s*\(\s*f["\']', "SSRF risk: user-controlled URL via f-string"),
    ]

    # YAML deserialization risk
    YAML_DESERIALIZATION = [
        (r'yaml\.load\s*\(', "yaml.load() without Loader is unsafe, use yaml.safe_load()"),
        (r'yaml\.load\s*\([^)]*\bLoader\s*=\s*None\b', "yaml.load with Loader=None is unsafe"),
        (r'pickle\.load\s*\(', "pickle.load() can execute arbitrary code, use json instead"),
        (r'pickle\.loads\s*\(', "pickle.loads() can execute arbitrary code"),
    ]

    # TLS certificate verification disabled - MITM risk
    TLS_VERIFICATION_PATTERNS = [
        (r'(?i)\bverify\s*=\s*False\b', "TLS certificate verification disabled (verify=False) - susceptible to MITM"),
    ]

    # Weak/default credentials as os.getenv()/environ.get() fallback values
    ENV_DEFAULT_CREDENTIAL_PATTERNS = [
        (r'(?i)(?:os\.)?(?:getenv|environ\.get)\s*\(\s*["\']'
         r'[^"\']*(?:pass|pwd|secret|token|api[_-]?key|key)[^"\']*["\'][^)]*,\s*["\'][^"\']+["\']\)',
         "Weak/default credential as os.getenv() fallback value"),
    ]

    _INTERNAL_URL_RE = re.compile(
        r'https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+|192\.168\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+)'
    )

    def analyze(self, tree: ast.AST, code: str, file_path: Optional[str] = None) -> List[Issue]:
        """Analyze code for security issues."""
        issues: List[Issue] = []

        # Check for placeholder secrets (AI stubs) first - more severe
        issues.extend(self._check_placeholder_secrets(code))

        # Check for hardcoded secrets
        issues.extend(self._check_secrets(code))

        # Walk AST for structural issues
        for node in ast.walk(tree):
            # Check for dangerous function calls
            if isinstance(node, ast.Call):
                issues.extend(self._check_dangerous_call(node))

            # Check for SQL injection patterns
            if isinstance(node, ast.Call):
                issues.extend(self._check_sql_injection(node, code))

            # Check for insecure subprocess calls
            if isinstance(node, ast.Call):
                issues.extend(self._check_subprocess(node))

            # Check for os.system calls
            issues.extend(self._check_os_system(node))

        # Check for SQL injected via f-strings assigned to a variable
        issues.extend(self._check_sql_assignment(tree))

        # Check for path traversal, SSRF, YAML deserialization
        issues.extend(self._check_pattern_list(code, self.PATH_TRAVERSAL_PATTERNS, "high", "security"))
        issues.extend(self._check_ssrf(tree))
        issues.extend(self._check_pattern_list(code, self.YAML_DESERIALIZATION, "critical", "security"))
        issues.extend(self._check_internal_urls(code))
        issues.extend(self._check_pattern_list(code, self.TLS_VERIFICATION_PATTERNS, "medium", "security"))
        issues.extend(self._check_env_default_credentials(code))

        return issues

    def _check_secrets(self, code: str) -> List[Issue]:
        """Check for hardcoded secrets."""
        issues: List[Issue] = []
        lines = code.split("\n")

        for pattern, message in self.SECRET_PATTERNS:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    issues.append(Issue(
                        severity="high",
                        category="security",
                        message=message,
                        line=i,
                        suggestion="Use environment variables or secret management"
                    ))

        return issues

    def _check_placeholder_secrets(self, code: str) -> List[Issue]:
        """Check for placeholder secrets AI leaves behind (e.g. 'your_api_key_here')."""
        issues: List[Issue] = []
        lines = code.split("\n")

        for pattern, message in self.PLACEHOLDER_SECRET_PATTERNS:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    issues.append(Issue(
                        severity="critical",
                        category="security",
                        message=message,
                        line=i,
                        suggestion="Replace with a real secret from environment variables or a secret manager",
                    ))

        return issues

    def _check_dangerous_call(self, node: ast.Call) -> List[Issue]:
        """Check for dangerous function calls."""
        issues: List[Issue] = []

        func_name = self._get_func_name(node)
        if func_name in self.DANGEROUS_FUNCTIONS:
            # `re.compile()` is a safe pattern compiler - not the builtin compile().
            if func_name == "compile" and isinstance(node.func, ast.Attribute):
                return issues
            severity = "critical" if func_name in ("eval", "exec") else "high"
            issues.append(Issue(
                severity=severity,
                category="security",
                message=self.DANGEROUS_FUNCTIONS[func_name],
                line=self._get_line(node),
                suggestion=f"Avoid {func_name}() or sanitize inputs carefully"
            ))

        return issues

    def _check_sql_injection(self, node: ast.Call, code: str) -> List[Issue]:
        """Check for SQL injection patterns."""
        issues: List[Issue] = []

        func_name = self._get_func_name(node)
        if func_name in ("execute", "executemany", "raw"):
            # Check if the call uses f-string or string formatting
            if node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr):  # f-string
                    if not any(isinstance(v, ast.FormattedValue) for v in arg.values):
                        return issues  # constant f-string: no interpolation
                    literal = self._joinedstr_literal(arg)
                    if _SQL_KEYWORD_RE.search(literal):
                        issues.append(Issue(
                            severity="critical",
                            category="security",
                            message="Potential SQL injection via f-string",
                            line=self._get_line(node),
                            suggestion="Use parameterized queries with placeholders"
                        ))
                elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                    left = arg.left
                    if isinstance(left, ast.Constant) and isinstance(left.value, str):
                        if _SQL_KEYWORD_RE.search(left.value):
                            issues.append(Issue(
                                severity="high",
                                category="security",
                                message="Potential SQL injection via string formatting",
                                line=self._get_line(node),
                                suggestion="Use parameterized queries instead of % formatting"
                            ))

        return issues

    @staticmethod
    def _joinedstr_literal(node: ast.JoinedStr) -> str:
        """Concatenate the constant parts of a JoinedStr into a literal."""
        return "".join(
            v.value
            for v in node.values
            if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )

    def _check_sql_assignment(self, tree: ast.AST) -> List[Issue]:
        """Detect SQL built as an interpolated f-string assigned to a variable.

        Covers the common ``query = f"SELECT ... {x}"`` + ``db.execute(query)``
        pattern, which the per-call check misses because the argument is a bare
        name rather than an inline f-string.
        """
        issues: List[Issue] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            if not isinstance(node.value, ast.JoinedStr):
                continue
            if not any(isinstance(v, ast.FormattedValue) for v in node.value.values):
                continue
            literal = "".join(
                v.value
                for v in node.value.values
                if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            if _SQL_KEYWORD_RE.search(literal):
                issues.append(Issue(
                    severity="critical",
                    category="security",
                    message="Potential SQL injection via f-string interpolation into SQL query",
                    line=node.lineno,
                    suggestion="Use parameterized queries with placeholders (e.g. cursor.execute(sql, params))",
                ))
        return issues

    def _check_subprocess(self, node: ast.Call) -> List[Issue]:
        """Check for insecure subprocess calls."""
        issues: List[Issue] = []

        func_name = self._get_func_name(node)
        if func_name in ("call", "run", "Popen"):
            # Check if shell=True
            for kw in node.keywords:
                if kw.arg == "shell":
                    if isinstance(kw.value, ast.Constant) and kw.value.value:
                        issues.append(Issue(
                            severity="high",
                            category="security",
                            message="subprocess with shell=True is vulnerable to injection",
                            line=self._get_line(node),
                            suggestion="Remove shell=True and pass arguments as list"
                        ))

        return issues

    def _check_os_system(self, node: ast.AST) -> List[Issue]:
        """Check for os.system calls (explicit os receiver to avoid FPs)."""
        issues: List[Issue] = []

        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "system"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
        ):
            issues.append(Issue(
                severity="high",
                category="security",
                message="os.system() is vulnerable to command injection",
                line=self._get_line(node),
                suggestion="Use subprocess.run() with shell=False"
            ))

        return issues

    def _get_func_name(self, node: ast.Call) -> str:
        """Extract function name from Call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return ""

    def _check_ssrf(self, tree: ast.AST) -> List[Issue]:
        """Detect SSRF in requests/httpx calls with f-string URLs.

        Only URLs whose interpolated value looks user-controlled are rated
        high; f-strings over config values (``self.mcp_url``, env defaults...)
        are rated low to avoid false positives.
        """
        issues: List[Issue] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in ("get", "post", "put", "delete", "patch"):
                continue
            if not isinstance(node.func.value, ast.Name):
                continue
            if node.func.value.id not in ("requests", "httpx"):
                continue
            if not node.args or not isinstance(node.args[0], ast.JoinedStr):
                continue
            if not any(isinstance(v, ast.FormattedValue) for v in node.args[0].values):
                continue
            user_input = self._joinedstr_has_user_input(node.args[0])
            issues.append(Issue(
                severity="high" if user_input else "low",
                category="security",
                message=(
                    "SSRF risk: user-controlled URL via f-string"
                    if user_input else
                    "URL built with f-string - confirm the interpolated value is not user-controlled"
                ),
                line=self._get_line(node),
                suggestion="Validate URL scheme/host against an allowlist before requesting",
            ))
        return issues

    @staticmethod
    def _joinedstr_has_user_input(node: ast.JoinedStr) -> bool:
        """Heuristic: does an f-string interpolate user-controlled values?"""
        for v in node.values:
            if not isinstance(v, ast.FormattedValue):
                continue
            val = v.value
            # request.args['x'] / request.form / request.json ...
            if isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name) and val.value.id == "request":
                return True
            if isinstance(val, ast.Subscript):
                base = val.value
                if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) and base.value.id == "request":
                    return True
            name = None
            if isinstance(val, ast.Name):
                name = val.id
            elif isinstance(val, ast.Attribute):
                name = val.attr
            if not name:
                continue
            n = name.lower()
            # Config constants (WAZUH_API_URL) and config-style params
            # (api_url, base_url, mcp_url, indexer_url) are not user input.
            if name.isupper():
                continue
            if n.endswith("_url") and not any(
                k in n for k in ("user", "input", "param", "query", "arg", "keyword")
            ):
                continue
            if not any(k in n for k in ("user", "input", "param", "query", "arg", "keyword", "url")):
                continue
            # Config/self values are not user input.
            if isinstance(val, ast.Attribute) and isinstance(val.value, ast.Name) \
                    and val.value.id in ("self", "config", "settings", "os", "env", "constants"):
                continue
            return True
        return False

    def _check_internal_urls(self, code: str) -> List[Issue]:
        """Hardcoded internal URLs, skipping dev defaults (function default
        args, os.getenv fallbacks, argparse help, comments)."""
        issues: List[Issue] = []
        lines = code.split("\n")
        for i, line in enumerate(lines, 1):
            if not self._INTERNAL_URL_RE.search(line):
                continue
            if re.search(
                r"\bdef\s+\w+.*=|getenv\(|environ|default\s*=|help\s*=|#|'''|\"\"\"",
                line,
            ):
                continue
            issues.append(Issue(
                severity="medium",
                category="security",
                message="Hardcoded internal URL detected",
                line=i,
                suggestion="Move internal endpoints to configuration/environment variables",
            ))
        return issues

    def _check_env_default_credentials(self, code: str) -> List[Issue]:
        """Detect weak/default credentials used as os.getenv() fallbacks."""
        issues: List[Issue] = []
        lines = code.split("\n")
        for pattern, message in self.ENV_DEFAULT_CREDENTIAL_PATTERNS:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    issues.append(Issue(
                        severity="high",
                        category="security",
                        message=message,
                        line=i,
                        suggestion="Remove the default credential; require it to be configured explicitly",
                    ))
        return issues

    def _check_pattern_list(self, code: str, patterns: list, severity: str, category: str) -> List[Issue]:
        """Check code against a list of (regex, message) patterns."""
        issues: List[Issue] = []
        lines = code.split("\n")
        for pattern, message in patterns:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    issues.append(Issue(
                        severity=severity,
                        category=category,
                        message=message,
                        line=i,
                    ))
        return issues
