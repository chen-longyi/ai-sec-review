"""Tests for the C/C++ memory safety analyzer."""
from ai_sec_review.analyzers.memory_safety import MemorySafetyAnalyzer


def analyze(code: str):
    return MemorySafetyAnalyzer().analyze(None, code)


def test_banned_gets():
    code = "#include <stdio.h>\nvoid f() { char b[10]; gets(b); }\n"
    issues = analyze(code)
    assert any("gets" in i.message and i.severity == "critical" for i in issues)


def test_banned_strcpy():
    code = "#include <string.h>\nvoid f(char *s) { char d[10]; strcpy(d, s); }\n"
    issues = analyze(code)
    assert any("strcpy" in i.message for i in issues)


def test_format_string():
    code = "#include <stdio.h>\nvoid f(char *u) { printf(u); }\n"
    issues = analyze(code)
    assert any("format string" in i.message for i in issues)


def test_return_stack_buffer_cross_line():
    code = 'char *f() {\n  char buf[256];\n  snprintf(buf, 256, "x");\n  return buf;\n}\n'
    issues = analyze(code)
    assert any("stack buffer" in i.message for i in issues)


def test_use_after_free_cross_line():
    code = 'void f(char *d) {\n  free(d);\n  printf("%s", d);\n}\n'
    issues = analyze(code)
    assert any("Use-after-free" in i.message for i in issues)


def test_integer_overflow_malloc():
    code = "int *f(int n) { int *b = malloc(n * sizeof(int) + 128); return b; }\n"
    issues = analyze(code)
    assert any("overflow" in i.message.lower() for i in issues)


def test_malloc_null_check():
    code = "#include <stdlib.h>\nint *f(int n) { int *b = malloc(n); return b; }\n"
    issues = analyze(code)
    assert any("NULL" in i.message for i in issues)


def test_void_main():
    code = "#include <stdio.h>\nvoid main() { }\n"
    issues = analyze(code)
    assert any("void main" in i.message for i in issues)


def test_non_c_code_skipped():
    issues = analyze("def not_c_code():\n    return 1\n")
    assert issues == []


def test_malloc_multiplication_overflow():
    code = "#include <stdlib.h>\nvoid f(int n, int m) { int *p = malloc(n * m); }\n"
    issues = analyze(code)
    assert any("overflow" in i.message.lower() and "calloc" in (i.suggestion or "") for i in issues)


def test_reinterpret_cast_type_confusion():
    code = "int f(void *p) { return *reinterpret_cast<int *>(p); }\n"
    issues = analyze(code)
    assert any("type confusion" in i.message for i in issues)


def test_strtok_race_condition():
    code = "#include <string.h>\nchar *f(char *s) { return strtok(s, \",\"); }\n"
    issues = analyze(code)
    assert any("strtok" in i.message and "thread-safe" in i.message for i in issues)


def test_gethostbyname_race_condition():
    code = "#include <netdb.h>\nvoid f() { gethostbyname(\"x\"); }\n"
    issues = analyze(code)
    assert any("gethostbyname" in i.message and "thread-safe" in i.message for i in issues)


# --- 修复回归 + 新规则测试 ---

def test_uaf_reassign_null_not_flagged():
    # 安全写法：free 后立即置 NULL 不应报 use-after-free
    code = '#include <stdlib.h>\nvoid f(char *d) {\n  free(d);\n  d = NULL;\n  if (d) printf("%s", d);\n}\n'
    issues = analyze(code)
    assert not any("Use-after-free" in i.message for i in issues)


def test_uaf_only_reported_once():
    # 真 UAF 报 high 一次，fallback 的 medium 不应重复
    code = '#include <stdlib.h>\nvoid f(char *d) {\n  free(d);\n  printf("%s", d);\n}\n'
    issues = analyze(code)
    uaf = [i for i in issues if "Use-after-free" in i.message]
    assert len(uaf) == 1 and uaf[0].severity == "high"


def test_malloc_nested_parens_null_check():
    # 带嵌套括号的 malloc（sizeof）此前因正则漏报
    code = "#include <stdlib.h>\nvoid f(int n) { int *buf = malloc(n * sizeof(int)); }\n"
    issues = analyze(code)
    hit = [i for i in issues if "not checked for NULL" in i.message]
    assert hit and "buf" in (hit[0].suggestion or "")


def test_null_check_present_not_flagged():
    code = "#include <stdlib.h>\nvoid f(int n) { int *buf = malloc(n); if (buf == NULL) return; }\n"
    issues = analyze(code)
    assert not any("not checked for NULL" in i.message for i in issues)


def test_return_stack_buffer_nested_block():
    # 跨嵌套 if 块返回栈缓冲（旧正则 [^{}]*? 会漏报）
    code = 'char *f(int x) {\n  char buf[256];\n  if (x) { snprintf(buf, 256, "y"); }\n  return buf;\n}\n'
    issues = analyze(code)
    assert any("stack buffer" in i.message for i in issues)


def test_return_reassigned_heap_buffer_not_flagged():
    code = 'char *f(int n) {\n  char buf[10];\n  buf = malloc(n);\n  return buf;\n}\n'
    issues = analyze(code)
    assert not any("stack buffer" in i.message for i in issues)


def test_sscanf_detected():
    code = '#include <stdio.h>\nvoid f(char *s) { sscanf(s, "%s", buf); }\n'
    issues = analyze(code)
    assert any("sscanf" in i.message for i in issues)


def test_snprintf_not_flagged_as_sprintf():
    code = '#include <stdio.h>\nvoid f(char *s) { char b[10]; snprintf(b, 10, "%s", s); }\n'
    issues = analyze(code)
    assert not any("sprintf" in i.message for i in issues)


def test_array_index_multiplication():
    code = "#include <stdio.h>\nvoid f(int *a, int i, int j) { int x = a[i * j]; }\n"
    issues = analyze(code)
    assert any("multiplication" in i.message for i in issues)


def test_strlen_minus_one_underflow():
    code = '#include <string.h>\nvoid f(char *s) { int n = strlen(s) - 1; }\n'
    issues = analyze(code)
    assert any("underflow" in i.message for i in issues)


def test_union_type_punning():
    code = "#include <stdio.h>\nunion U { int a; float b; };\n"
    issues = analyze(code)
    assert any("type punning" in i.message for i in issues)


def test_strerror_not_thread_safe():
    code = '#include <string.h>\nvoid f(int e) { strerror(e); }\n'
    issues = analyze(code)
    assert any("strerror" in i.message and "thread-safe" in i.message for i in issues)


def test_strerror_r_not_flagged():
    code = '#include <string.h>\nvoid f(int e, char *b) { strerror_r(e, b, 100); }\n'
    issues = analyze(code)
    assert not any("strerror" in i.message for i in issues)


def test_tmpnam_toctou():
    code = '#include <stdio.h>\nvoid f(char *s) { tmpnam(s); }\n'
    issues = analyze(code)
    assert any("TOCTOU" in i.message for i in issues)
