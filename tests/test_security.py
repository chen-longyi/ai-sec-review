"""Tests for the security analyzer."""
import ast

from ai_sec_review.analyzers.security import SecurityAnalyzer


def analyze(code: str):
    return SecurityAnalyzer().analyze(ast.parse(code), code)


def test_sql_injection_fstring():
    code = "def f(q):\n    db.execute(f\"SELECT * FROM t WHERE id={q}\")\n"
    issues = analyze(code)
    assert any("SQL injection" in i.message for i in issues)


def test_eval_detected():
    issues = analyze("x = eval(user_input)\n")
    assert any("eval" in i.message and i.severity == "critical" for i in issues)


def test_hardcoded_api_key():
    issues = analyze('API_KEY = "sk-abc123"\n')
    assert any("API key" in i.message for i in issues)


def test_placeholder_secret():
    issues = analyze('API_KEY = "your_api_key_here"\n')
    assert any("Placeholder" in i.message for i in issues)


def test_hardcoded_password():
    issues = analyze('password = "admin123"\n')
    assert any("password" in i.message.lower() for i in issues)


def test_pickle_loads():
    issues = analyze("obj = pickle.loads(data)\n")
    assert any("pickle" in i.message for i in issues)


def test_yaml_unsafe_load():
    issues = analyze("cfg = yaml.load(f)\n")
    assert any("yaml.load" in i.message for i in issues)


def test_subprocess_shell_true():
    issues = analyze("import subprocess\nsubprocess.run(cmd, shell=True)\n")
    assert any("shell=True" in i.message for i in issues)


def test_ssrf_fstring():
    issues = analyze("import requests\nrequests.get(f\"{url}\")\n")
    assert any("SSRF" in i.message for i in issues)


def test_sql_injection_variable_fstring():
    code = (
        "def f(q):\n"
        "    query = f\"SELECT * FROM t WHERE id={q}\"\n"
        "    db.execute(query)\n"
    )
    issues = analyze(code)
    assert any("SQL injection" in i.message and i.severity == "critical" for i in issues)


def test_os_system_detected():
    issues = analyze("import os\nos.system('ls')\n")
    assert any("os.system" in i.message for i in issues)


def test_custom_system_method_not_flagged():
    code = "class X:\n    def system(self):\n        pass\nx.system()\n"
    issues = analyze(code)
    assert not any("os.system" in i.message for i in issues)


def test_password_interpolation_not_hardcoded():
    code = "query = f\"SELECT * FROM t WHERE password='{p}'\"\n"
    issues = analyze(code)
    assert not any("Hardcoded password" in i.message for i in issues)


def test_python3_input_not_flagged():
    issues = analyze("name = input('name: ')\n")
    assert issues == []


# --- 修复回归测试 ---

def test_non_sql_fstring_not_flagged():
    # 无 SQL 关键字的 execute(f-string) 不应误报 SQL 注入
    code = "def f(x):\n    db.execute(f\"CALL api {x}\")\n"
    issues = analyze(code)
    assert not any("SQL injection" in i.message for i in issues)


def test_constant_fstring_not_flagged():
    code = "def f():\n    db.execute(f\"SELECT * FROM t\")\n"
    issues = analyze(code)
    assert not any("SQL injection" in i.message for i in issues)


def test_popen_shell_true():
    code = "import subprocess\nsubprocess.Popen(cmd, shell=True)\n"
    issues = analyze(code)
    assert any("shell=True" in i.message for i in issues)


# --- 本轮真实项目扫描暴露的问题修复测试 ---

def test_tls_verify_false_detected():
    code = "import requests\nresp = requests.get(url, verify=False, timeout=10)\n"
    issues = analyze(code)
    assert any("verify=False" in i.message for i in issues)


def test_tls_verify_true_not_flagged():
    code = "resp = requests.get(url, verify=True)\n"
    issues = analyze(code)
    assert not any("verify=False" in i.message for i in issues)


def test_env_default_weak_credential():
    code = "import os\nWAZUH_PASS = os.getenv(\"WAZUH_PASS\", \"admin\")\n"
    issues = analyze(code)
    assert any("os.getenv() fallback" in i.message for i in issues)


def test_env_without_default_not_flagged():
    code = "import os\nKEY = os.getenv(\"DEEPSEEK_API_KEY\")\n"
    issues = analyze(code)
    assert not any("os.getenv() fallback" in i.message for i in issues)


def test_ssrf_config_url_low_not_high():
    # 配置项拼接的 URL 不应判为高危 SSRF
    code = "import requests\nr = requests.get(f\"{self.mcp_url}/tools\")\n"
    issues = analyze(code)
    hits = [i for i in issues if "f-string" in i.message or "SSRF" in i.message]
    assert hits and all(i.severity == "low" for i in hits)


def test_ssrf_user_input_still_high():
    code = "import requests\nurl = request.args['u']\nr = requests.get(f\"{url}\")\n"
    issues = analyze(code)
    assert any(i.severity == "high" and "SSRF" in i.message for i in issues)


def test_internal_url_default_arg_not_flagged():
    code = 'def f(self, mcp_url="http://localhost:8000"):\n    pass\n'
    issues = analyze(code)
    assert not any("internal URL" in i.message for i in issues)


def test_internal_url_env_default_not_flagged():
    code = 'import os\nURL = os.getenv("WAZUH_API_URL", "https://localhost:55000")\n'
    issues = analyze(code)
    assert not any("internal URL" in i.message for i in issues)


def test_internal_url_hardcoded_still_flagged():
    code = 'API = "http://192.168.1.100:8080/api"\n'
    issues = analyze(code)
    assert any("internal URL" in i.message for i in issues)


def test_ssrf_config_style_url_low():
    # indexer_url / api_url 等配置型变量拼接不判高危 SSRF
    code = "import requests\nr = requests.post(f\"{indexer_url}/_search\", json=q)\n"
    issues = analyze(code)
    hits = [i for i in issues if "f-string" in i.message or "SSRF" in i.message]
    assert hits and all(i.severity == "low" for i in hits)


def test_re_compile_not_flagged():
    # re.compile() 是安全的正则编译，不应误报 compile()
    code = "import re\npat = re.compile(r'\\d+', re.IGNORECASE)\n"
    issues = analyze(code)
    assert not any("compile" in i.message for i in issues)


def test_builtin_compile_still_flagged():
    code = "x = compile(src, 'f', 'exec')\n"
    issues = analyze(code)
    assert any("compil" in i.message.lower() for i in issues)
