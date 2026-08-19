"""
Memory Safety Analyzer

Detects AI-generated C/C++ code patterns that lead to:
- Buffer overflow (unsafe functions: gets, strcpy, strcat, sprintf)
- Format string vulnerabilities
- Integer overflow before memory allocation
- Use-after-free / dangling pointers
- Missing bounds checks / NULL checks
"""
import re
from typing import List, Optional

from ai_sec_review.analyzers import BaseAnalyzer
from ai_sec_review.models import Issue


class MemorySafetyAnalyzer(BaseAnalyzer):
    """Analyzes C/C++ code for memory safety issues."""

    base_score = 100

    # Unsafe C functions that should never appear in new code
    BANNED_FUNCTIONS = {
        "gets": ("critical", "gets() has no bounds checking - always leads to buffer overflow",
                 "Use fgets(buf, size, stdin) instead"),
        "strcpy": ("high", "strcpy() does not check destination buffer size",
                   "Use strncpy() or strlcpy() with explicit bounds"),
        "strcat": ("high", "strcat() does not check destination buffer size",
                   "Use strncat() with explicit bounds"),
        "sprintf": ("high", "sprintf() does not check buffer bounds",
                    "Use snprintf() with size limit"),
        "scanf": ("medium", "scanf() without width limit enables buffer overflow",
                  'Use scanf("%Ns", buf) with width specifier'),
        "sscanf": ("medium", "sscanf() without width limit enables buffer overflow",
                   'Use sscanf("%Ns", buf) with width specifier'),
        "vsprintf": ("high", "vsprintf() does not check bounds",
                     "Use vsnprintf() instead"),
    }

    # Format string vulnerability patterns
    FORMAT_STRING_PATTERNS = [
        (r'printf\s*\(\s*\w+\s*\)', "critical", "printf(user_input) is a format string vulnerability",
         'Use printf("%s", user_input) or puts()'),
        (r'fprintf\s*\(\s*\w+\s*,\s*\w+\s*\)', "high", "fprintf with user-controlled format string",
         'Use fprintf(fp, "%s", user_input)'),
        (r'sprintf\s*\(\s*\w+\s*,\s*\w+\s*\)', "high", "sprintf with user-controlled format string",
         "Use snprintf with fixed format"),
    ]

    # Integer overflow before allocation
    INTEGER_OVERFLOW_PATTERNS = [
        (r'malloc\s*\(\s*\w+\s*\*\s*(?:\w+|sizeof\s*\([^)]*\))\s*\+', "high",
         "Potential integer overflow before malloc",
         "Check for overflow: if (n > SIZE_MAX / m) return NULL;"),
        (r'malloc\s*\(\s*\w+\s*\*\s*\w+\s*\)', "medium",
         "malloc(n * m) may overflow silently - prefer calloc(n, m)",
         "Use calloc(n, m) which checks for overflow, or validate the product"),
        (r'calloc\s*\(\s*\w+\s*,\s*\w+\s*\*[^)]+\)', "medium",
         "calloc with multiplication may overflow", "Use a safe multiplication check"),
        (r'(new\s+\w+\[\s*\w+\s*\*\s*\w+\s*\])', "medium",
         "new[] with untrusted size may overflow", "Validate array size before allocation"),
        (r'\w+\s*\[\s*\w+\s*\*\s*\w+\s*\]', "medium",
         "Array index with multiplication may overflow or alias (out-of-bounds risk)",
         "Validate indices and use size_t with explicit overflow checks"),
        (r'strlen\s*\([^)]*\)\s*-\s*1\b', "low",
         "strlen(s) - 1 underflows when s is empty (wraps to SIZE_MAX)",
         "Guard against empty string before subtracting"),
        (r'1\s*<<\s*\w+', "low",
         "Left shift may overflow or be undefined if shift count >= width",
         "Validate shift amount and use unsigned types"),
    ]

    # Type confusion / unsafe reinterpretation of memory
    TYPE_CONFUSION_PATTERNS = [
        (r'reinterpret_cast\s*<', "medium",
         "reinterpret_cast can cause type confusion and undefined behavior",
         "Prefer static_cast or a type-safe design"),
        (r'memcpy\s*\(\s*\w+\s*,\s*&\w+\s*,\s*sizeof\s*\([^)]*\)\s*\)', "low",
         "memcpy between distinct types may indicate type punning/confusion",
         "Use explicit struct/union fields or serialization instead"),
        (r'\bunion\s+\w+\s*\{', "medium",
         "union type punning can cause type confusion / undefined behavior (strict aliasing)",
         "Avoid unions for type punning; use memcpy or explicit serialization"),
    ]

    # Thread-unsafe functions (race conditions in multi-threaded code)
    RACE_CONDITION_PATTERNS = [
        (r'\bstrtok\s*\(', "medium",
         "strtok() is not thread-safe (relies on static state)",
         "Use strtok_r() for reentrant/thread-safe parsing"),
        (r'\bgethostbyname\s*\(', "medium",
         "gethostbyname() is not thread-safe",
         "Use getaddrinfo() instead"),
        (r'\b(?:asctime|localtime|gmtime|ctime)\s*\(', "low",
         "Returns pointer to shared static storage - not thread-safe",
         "Use asctime_r()/localtime_r()/gmtime_r()"),
        (r'\brand\s*\(\s*\)', "low",
         "rand() is not thread-safe and is cryptographically weak",
         "Use a CSPRNG (e.g. getrandom) or rand_r() for threading"),
        (r'\bstrerror\s*\(', "medium",
         "strerror() is not thread-safe (static buffer in some implementations)",
         "Use strerror_r() for reentrant error messages"),
        (r'\b(?:tmpnam|mktemp|tempnam)\s*\(', "medium",
         "tmpnam()/mktemp() introduce a TOCTOU race (predictable temp file)",
         "Use mkstemp() and open with O_EXCL"),
        (r'\bgetenv\s*\(', "low",
         "getenv() returns a pointer to static storage - not thread-safe and mutable",
         "Copy the value immediately or use a secure config API"),
        (r'\b(?:setenv|unsetenv)\s*\(', "low",
         "setenv()/unsetenv() are not safe for concurrent use",
         "Set environment once at startup before spawning threads"),
    ]

    # Return address of local variable: `return &x;`
    ADDRESS_OF_LOCAL_PATTERN = re.compile(r'return\s+&\w+\s*;')

    # Local array declaration (stack buffer), e.g. `char buf[256];`
    STACK_ARRAY_DECL = re.compile(
        r'\b(?:char|int|float|double|long|short|unsigned|size_t)\s+(\w+)\s*\[\s*\d*\s*\]\s*;'
    )

    # A single free() call; use-after-free is decided by block scanning
    # (see _find_use_in_block) so `free(d); d = NULL;` is not flagged.
    UAF_FREE_PATTERN = re.compile(r'\bfree\s*\(\s*(\w+)\s*\)\s*;')

    # malloc/calloc/realloc call, optionally capturing the assigned variable.
    # `[^;]*?` (instead of `[^)]+`) tolerates nested parens like
    # `malloc(n * sizeof(int))`, which the old pattern silently missed.
    NULL_CHECK_PATTERN = re.compile(
        r'(?:(\w+)\s*=\s*)?(?:malloc|calloc|realloc)\s*\([^;]*?\)\s*;'
    )

    # Integer signedness / size issues
    INTEGER_BUG_PATTERNS = [
        (r'int\s+\w+\s*=\s*(?:strlen|sizeof)', "medium",
         "int may overflow for large sizes (use size_t)", "Use size_t for sizes and lengths"),
        (r'for\s*\(\s*int\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*(?:strlen|sizeof)', "low",
         "Loop counter type mismatch with strlen/sizeof", "Use size_t for loop counter with strlen"),
    ]

    # AI-generated C code common mistakes
    AI_C_MISTAKES = [
        (r'void\s+main\s*\(', "low", "Non-standard void main() - use int main(void)",
         "Standard C requires int main(void)"),
        (r'#include\s+<bits/', "info", "bits/stdc++.h is AI-generated lazy C++ include",
         "Include only the specific headers you need"),
        (r'memcpy\s*\(\s*\w+\s*,\s*\w+\s*,\s*sizeof\s*\([^)]*\)\s*\*\s*\w+', "medium",
         "memcpy with computed size may overflow", "Verify the total size fits in destination buffer"),
    ]

    def analyze(self, tree, code: str, file_path: Optional[str] = None) -> List[Issue]:
        """Can't use Python AST for C code - analyze raw text."""
        issues: List[Issue] = []

        if not self._is_c_or_cpp(code):
            return issues

        issues.extend(self._check_banned_functions(code))
        issues.extend(self._check_format_strings(code))
        issues.extend(self._check_integer_overflow(code))
        issues.extend(self._check_null_checks(code))
        issues.extend(self._check_integer_bugs(code))
        issues.extend(self._check_ai_c_mistakes(code))
        issues.extend(self._check_type_confusion(code))
        issues.extend(self._check_race_conditions(code))
        # Multi-line / cross-line checks
        issues.extend(self._check_dangling_pointer(code))
        issues.extend(self._check_use_after_free(code))

        return issues

    @staticmethod
    def _is_c_or_cpp(code: str) -> bool:
        """Heuristic: does this look like C/C++ code?"""
        indicators = [
            r'#include\s*<', r'#include\s*"',
            r'int\s+main\s*\(', r'void\s+main\s*\(',
            r'malloc\s*\(', r'free\s*\(',
            r'printf\s*\(', r'scanf\s*\(',
            r'char\s+\*', r'\*argv\[\]',
            # C++-only signals (never appear in Python source)
            r'\b(?:reinterpret|static|dynamic|const)_cast\s*<',
            r'\bnamespace\s+\w+',
            r'std::',
            r'\btemplate\s*<',
        ]
        return any(re.search(p, code) for p in indicators)

    def _check_banned_functions(self, code: str) -> List[Issue]:
        issues = []
        lines = code.split('\n')
        for i, line in enumerate(lines, 1):
            for func, (severity, msg, suggestion) in self.BANNED_FUNCTIONS.items():
                if re.search(r'\b' + func + r'\s*\(', line):
                    issues.append(Issue(
                        severity=severity, category="memory_safety",
                        message=f"Unsafe function '{func}()': {msg}",
                        line=i, suggestion=suggestion,
                    ))
        return issues

    def _check_format_strings(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.FORMAT_STRING_PATTERNS)

    def _check_integer_overflow(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.INTEGER_OVERFLOW_PATTERNS)

    def _check_integer_bugs(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.INTEGER_BUG_PATTERNS)

    def _check_ai_c_mistakes(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.AI_C_MISTAKES)

    def _check_type_confusion(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.TYPE_CONFUSION_PATTERNS)

    def _check_race_conditions(self, code: str) -> List[Issue]:
        return self._match_patterns(code, self.RACE_CONDITION_PATTERNS)

    def _check_dangling_pointer(self, code: str) -> List[Issue]:
        """Detect returning address of local variable or stack array."""
        issues = []

        for m in self.ADDRESS_OF_LOCAL_PATTERN.finditer(code):
            issues.append(Issue(
                severity="high", category="memory_safety",
                message="Returning address of local variable (dangling pointer)",
                line=self._line_of(code, m.start()),
                suggestion="Use malloc() or a caller-provided buffer instead",
            ))

        for m in self.STACK_ARRAY_DECL.finditer(code):
            var = m.group(1)
            ret = self._find_return_in_block(code, m.end(), var)
            if ret is None:
                continue
            # If the array was re-pointed at heap memory before returning
            # (`buf = malloc(...)`), returning it is safe - skip.
            between = code[m.end():ret.start()]
            if re.search(
                r'(?<![A-Za-z0-9_])' + re.escape(var) + r'\s*=(?!=)', between
            ):
                continue
            issues.append(Issue(
                severity="high", category="memory_safety",
                message=f"Returning pointer to stack buffer '{var}'",
                line=self._line_of(code, m.start()),
                suggestion="Allocate on heap or use a caller-provided buffer",
            ))

        return issues

    def _find_return_in_block(self, code: str, start: int, var: str):
        """Scan forward from ``start`` for ``return <var>;`` inside the same
        brace block (nested blocks allowed). Returns the match or None.
        """
        depth = 0
        i = start
        n = len(code)
        ret_re = re.compile(
            r'\breturn\s+(?:&\s*)?' + re.escape(var) + r'\s*;'
        )
        while i < n:
            c = code[i]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth < 0:
                    return None
            if depth == 0:
                m = ret_re.match(code, i)
                if m:
                    return m
            i += 1
        return None

    def _check_use_after_free(self, code: str) -> List[Issue]:
        """Detect use-after-free and flag plain free() calls."""
        issues = []
        uaf_free_starts = set()

        for m in self.UAF_FREE_PATTERN.finditer(code):
            var = m.group(1)
            use_pos = self._find_use_in_block(code, m.end(), var)
            if use_pos is not None:
                uaf_free_starts.add(m.start())
                issues.append(Issue(
                    severity="high", category="memory_safety",
                    message=f"Use-after-free: '{var}' is used after free()",
                    line=self._line_of(code, m.start()),
                    suggestion=f"Set {var} = NULL after free(), or avoid using it afterwards",
                ))

        # Reminder for free() calls that did not already produce a UAF finding,
        # so the pointer is verified dead (no duplicate report).
        for m in re.finditer(r'\bfree\s*\(\s*\w+\s*\)\s*;', code):
            if m.start() in uaf_free_starts:
                continue
            issues.append(Issue(
                severity="medium", category="memory_safety",
                message="free() called - verify the pointer is not used afterwards",
                line=self._line_of(code, m.start()),
                suggestion="Set the pointer to NULL after free()",
            ))

        return issues

    def _find_use_in_block(self, code: str, start: int, var: str):
        """Scan forward from ``start`` for the first use of ``var`` in the same
        brace block. Returns the offset, or None if the block ends or ``var``
        is reassigned (including ``= NULL``) first.
        """
        depth = 0
        i = start
        n = len(code)
        name_re = re.compile(
            r'(?<![A-Za-z0-9_])' + re.escape(var) + r'(?![A-Za-z0-9_])'
        )
        assign_re = re.compile(
            r'(?<![A-Za-z0-9_])' + re.escape(var) + r'\s*=(?!=)'
        )
        while i < n:
            c = code[i]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth < 0:
                    return None
            if depth == 0:
                if assign_re.match(code, i):
                    return None  # pointer was reassigned - not a UAF
                if name_re.match(code, i):
                    # `if (p == NULL)` / `p != NULL` after free is a null
                    # check, not a dangerous use.
                    rest = code[i + len(var):].lstrip()
                    if rest.startswith(("==", "!=")):
                        i += 1
                        continue
                    return i
            i += 1
        return None

    def _check_null_checks(self, code: str) -> List[Issue]:
        issues = []
        for m in self.NULL_CHECK_PATTERN.finditer(code):
            line = self._line_of(code, m.start())
            var_name = m.group(1) or "ptr"
            if self._has_null_check(code, m.end(), var_name):
                continue
            issues.append(Issue(
                severity="medium", category="memory_safety",
                message="malloc/calloc/realloc result not checked for NULL",
                line=line,
                suggestion=f'Add: if ({var_name} == NULL) {{ perror("malloc"); exit(1); }}',
            ))
        return issues

    def _has_null_check(self, code: str, start: int, var: str) -> bool:
        """True if the same block already guards ``var`` with a NULL check."""
        depth = 0
        i = start
        n = len(code)
        chk_re = re.compile(
            r'\bif\s*\(\s*' + re.escape(var) + r'\s*(?:==|!=)\s*'
            r'(?:NULL|nullptr|0)\b'
        )
        while i < n:
            c = code[i]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth < 0:
                    return False
            if depth == 0:
                if chk_re.match(code, i):
                    return True
            i += 1
        return False

    def _match_patterns(self, code: str, patterns: list) -> List[Issue]:
        issues = []
        lines = code.split('\n')
        for i, line in enumerate(lines, 1):
            for pattern, severity, msg, suggestion in patterns:
                if re.search(pattern, line):
                    issues.append(Issue(
                        severity=severity, category="memory_safety",
                        message=msg, line=i, suggestion=suggestion,
                    ))
        return issues

    @staticmethod
    def _line_of(code: str, pos: int) -> int:
        """1-based line number for a character offset."""
        return code[:pos].count('\n') + 1
