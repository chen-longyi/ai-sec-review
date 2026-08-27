"""Tests for the hallucination analyzer."""
import ast

from ai_sec_review.analyzers.hallucination import HallucinationAnalyzer


def analyze(code: str):
    tree = ast.parse(code)
    return HallucinationAnalyzer(verify_online=False).analyze(tree, code)


def test_pinyin_module_detected():
    issues = analyze("import shujuku\n")
    assert any("pinyin" in i.message for i in issues)


def test_pinyin_module_importfrom():
    issues = analyze("from wenjian import duqu\n")
    assert any("pinyin" in i.message for i in issues)


def test_cloud_sdk_fake_method():
    code = "import oss2\nbucket.quick_upload('f')\n"
    issues = analyze(code)
    assert any("quick_upload" in i.message for i in issues)


def test_hallucinated_import_prefix():
    issues = analyze("from smart_validator import validate_email\n")
    assert any("smart_validator" in i.message for i in issues)


def test_undefined_suspicious_function():
    issues = analyze("def main():\n    quick_process(data)\n")
    assert any("quick_process" in i.message for i in issues)


def test_chinese_comment_fake_function():
    code = (
        "def login():\n"
        "    # 验证用户名是否合法\n"
        "    if verify_username(name):\n"
        "        return True\n"
    )
    issues = analyze(code)
    assert any("verify_username" in i.message for i in issues)


def test_real_package_not_flagged():
    issues = analyze("import os\nimport json\n")
    assert not any(i.severity in ("critical", "high") for i in issues)


def test_slopsquatting_hint_on_fake_import():
    issues = analyze("from smart_validator import validate_email\n")
    fake = [i for i in issues if "smart_validator" in i.message]
    assert fake
    assert any("Slopsquatting" in (i.suggestion or "") for i in fake)


def test_real_cloud_sdk_not_flagged():
    code = (
        "import oss2\nimport aliyunsdkdysmsapi\nimport qcloud_cos\n"
        "import obs\nimport yaml\nimport httpx\n"
    )
    issues = analyze(code)
    assert not any("not in standard/popular packages" in i.message for i in issues)


def test_new_pinyin_module():
    issues = analyze("from sousuo import chaxun\n")
    assert any("pinyin" in i.message for i in issues)


def test_compound_pinyin_module():
    issues = analyze("from kuaisu_gongju import fast_encrypt\n")
    assert any("pinyin" in i.message and i.severity == "low" for i in issues)


def test_baidubce_fake_method():
    code = "import baidubce\nclient.quick_upload('f')\n"
    issues = analyze(code)
    assert any("quick_upload" in i.message for i in issues)


# --- 修复回归 + 新规则测试 ---

def test_local_module_common_name_not_flagged():
    # 项目内常见模块名（config/utils/settings）不应报 hallucination
    issues = analyze("import config\nimport utils\nfrom settings import load\n")
    assert not any("not in standard/popular packages" in i.message for i in issues)


def test_local_module_sibling_file_not_flagged(tmp_path):
    # 同目录存在的 .py 文件模块名不应报
    (tmp_path / "auth.py").write_text("def login(): pass\n", encoding="utf-8")
    code = "from auth import login\n"
    tree = ast.parse(code)
    issues = HallucinationAnalyzer(verify_online=False).analyze(tree, code, file_path=str(tmp_path / "app.py"))
    assert not any("auth" in i.message for i in issues)


def test_defined_function_not_flagged_by_comment():
    code = (
        "def verify_username(n):\n"
        "    return True\n"
        "\n"
        "def login():\n"
        "    # 验证用户名是否合法\n"
        "    if verify_username(name):\n"
        "        return True\n"
    )
    issues = analyze(code)
    assert not any("verify_username" in i.message for i in issues)


def test_cloud_fake_method_deduped():
    # 同方法名在多个 SDK 假方法列表中：只报一次
    code = "import oss2\nimport baidubce\nbucket.quick_upload('f')\n"
    issues = analyze(code)
    hits = [i for i in issues if "quick_upload" in i.message]
    assert len(hits) == 1


def test_new_pinyin_module_dengluxitong():
    issues = analyze("import dengluxitong\n")
    assert any("pinyin" in i.message and i.severity == "low" for i in issues)


def test_new_pinyin_module_yonghuguanli():
    issues = analyze("from yonghuguanli import chaxun\n")
    assert any("pinyin" in i.message for i in issues)


def test_new_oss2_fake_async_upload():
    code = "import oss2\nb.async_upload('f')\n"
    issues = analyze(code)
    assert any("async_upload" in i.message for i in issues)


def test_new_qcloud_fake_one_click_backup():
    code = "import qcloud_cos\nc.one_click_backup('d')\n"
    issues = analyze(code)
    assert any("one_click_backup" in i.message for i in issues)


def test_aliyunsdkecs_fake_method():
    code = "import aliyunsdkecs\nclient.quick_create_instance()\n"
    issues = analyze(code)
    assert any("quick_create_instance" in i.message for i in issues)


# --- 本轮真实项目扫描暴露的问题修复测试 ---

def test_installed_package_not_flagged():
    # 已安装的真实包（markdown/networkx/urllib3）不应报 hallucination
    import importlib.metadata
    have = {d.metadata.get("Name", "").lower().replace("-", "_")
            for d in importlib.metadata.distributions() if d.metadata.get("Name")}
    if not ({"markdown"} & have or {"networkx"} & have or {"urllib3"} & have):
        return  # 环境里没装这些包则跳过
    issues = analyze("import markdown\nimport networkx\nimport urllib3\n")
    assert not any("not in standard/popular packages" in i.message for i in issues)


def test_namespace_package_local_module_not_flagged(tmp_path):
    # PEP 420 命名空间包（无 __init__.py 的目录）不应误报为幻觉导入
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "core.py").write_text("class Agent: pass\n", encoding="utf-8")
    code = "from agent.core import Agent\n"
    tree = ast.parse(code)
    issues = HallucinationAnalyzer(verify_online=False).analyze(tree, code, file_path=str(tmp_path / "app.py"))
    assert not any("agent" in i.message for i in issues)


def test_nested_namespace_package_local_module(tmp_path):
    # 嵌套命名空间包：skills/ 自身无 .py，只有 skills/vulnerability/*.py
    (tmp_path / "skills" / "vulnerability").mkdir(parents=True)
    (tmp_path / "skills" / "vulnerability" / "scanner.py").write_text("x=1", encoding="utf-8")
    code = "from skills.vulnerability import VulnerabilitySkill\n"
    tree = ast.parse(code)
    issues = HallucinationAnalyzer(verify_online=False).analyze(tree, code, file_path=str(tmp_path / "app.py"))
    assert not any("skills" in i.message for i in issues)


def test_cross_dir_local_module_project_root(tmp_path):
    # 跨目录本地模块：app/main.py import 项目根下的 agent.core
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "core.py").write_text("class Agent: pass\n", encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("from agent.core import Agent\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")  # 项目根标记
    code = "from agent.core import Agent\n"
    tree = ast.parse(code)
    issues = HallucinationAnalyzer(verify_online=False).analyze(tree, code, file_path=str(tmp_path / "app" / "main.py"))
    assert not any("agent" in i.message for i in issues)


def test_src_layout_local_module_not_flagged(tmp_path):
    # src-layout：src/task_app/ 包应识别为本地模块，而非幻觉依赖
    (tmp_path / "src" / "task_app").mkdir(parents=True)
    (tmp_path / "src" / "task_app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    code = "from task_app import create_app\n"
    tree = ast.parse(code)
    issues = HallucinationAnalyzer(verify_online=False).analyze(
        tree, code, file_path=str(tmp_path / "make_celery.py")
    )
    assert not any("task_app" in i.message for i in issues)


def test_relative_import_not_flagged():
    # `from . import X` 是包内相对导入，绝不可能是外部幻觉依赖
    issues = analyze("from . import SNIMissingWarning\n")
    assert not any("SNIMissingWarning" in i.message for i in issues)


def test_py2_stdlib_not_flagged():
    # py2/py3 兼容 shim 里的 py2 标准库名不是幻觉
    issues = analyze("import cStringIO\nimport BaseHTTPServer\nimport SimpleHTTPServer\n")
    assert not any("not on PyPI" in i.message for i in issues)


def test_openssl_import_name_not_flagged():
    # import 名 OpenSSL ≠ PyPI 发行名 pyOpenSSL，不应误报
    issues = analyze("import OpenSSL\n")
    assert not any("not on PyPI" in i.message for i in issues)


# --- 差异化深化：typosquatting / 拼音建议 / 国产生态 ---

def test_typosquat_numpys():
    issues = analyze("import numpys\n")
    assert any("typosquat" in i.message and "numpy" in i.message for i in issues)


def test_typosquat_requets():
    issues = analyze("import requets\n")
    assert any("typosquat" in i.message and "requests" in i.message for i in issues)


def test_typosquat_reverse_hijack_request():
    # request（真实但易混包）→ 提示可能想用 requests
    issues = analyze("import request\n")
    assert any("typosquat" in i.message and "requests" in i.message for i in issues)


def test_real_package_not_typosquat():
    issues = analyze("import pandas\nimport numpy\nimport requests\n")
    assert not any("typosquat" in i.message for i in issues)


def test_pinyin_suggestion_shujuku():
    issues = analyze("import shujuku\n")
    hit = [i for i in issues if "pinyin" in i.message]
    assert hit and "sqlite3" in (hit[0].suggestion or "") and "pymysql" in (hit[0].suggestion or "")


def test_pinyin_suggestion_wenjian():
    issues = analyze("from wenjian import duqu\n")
    hit = [i for i in issues if "pinyin" in i.message]
    assert hit and "pathlib" in (hit[0].suggestion or "")


def test_wechat_fake_method():
    code = "import wechatpy\nclient.quick_send_message('hi')\n"
    issues = analyze(code)
    assert any("quick_send_message" in i.message for i in issues)


def test_lark_fake_method():
    code = "import lark_oapi\nclient.auto_sync_contacts()\n"
    issues = analyze(code)
    assert any("auto_sync_contacts" in i.message for i in issues)


def test_modelscope_fake_method():
    code = "import modelscope\nm.one_click_finetune('qwen')\n"
    issues = analyze(code)
    assert any("one_click_finetune" in i.message for i in issues)


def test_domestic_sdk_whitelist_not_flagged():
    code = "import wechatpy\nimport dingtalkchatbot\nimport lark_oapi\nimport modelscope\nimport zhipuai\nimport dashscope\n"
    issues = analyze(code)
    assert not any("not in standard/popular packages" in i.message for i in issues)


# --- Slopsquatting 供应链防御（在线 PyPI 验证） ---
from ai_sec_review.supply_chain import PackageVerdict, slopsquat_score


class _FakeVerifier:
    """模拟 PyPIVerifier，避免测试打真实网络。"""

    def __init__(self, verdict):
        self._v = verdict

    def verify(self, name):
        return self._v


def _analyze_online(code: str, verdict):
    hc = HallucinationAnalyzer(verify_online=True)
    hc._verifier = _FakeVerifier(verdict)
    return hc.analyze(ast.parse(code), code)


def test_slopsquat_missing_package_critical():
    issues = _analyze_online("import not_on_pypi_xyz\n", PackageVerdict(exists=False))
    assert any("not on PyPI" in i.message and i.severity == "critical" for i in issues)


def test_slopsquat_new_package_high():
    issues = _analyze_online("import freshpkg\n", PackageVerdict(exists=True, age_days=5))
    assert any("slopsquatting" in i.message and i.severity == "high" for i in issues)


def test_slopsquat_young_package_medium():
    issues = _analyze_online("import youngpkg\n", PackageVerdict(exists=True, age_days=100))
    assert any("less than a year" in i.message and i.severity == "medium" for i in issues)


def test_established_package_no_finding():
    issues = _analyze_online("import oldpkg\n", PackageVerdict(exists=True, age_days=1000))
    assert not any("PyPI" in i.message for i in issues)


def test_network_failure_skips_conservatively():
    # 在线验证失败（verify 返回 None，网络抖动）→ 保守跳过，不产生误报。
    # 真实依赖（werkzeug/chardet）不会因网络抖动被误判成"幻觉包"。
    issues = _analyze_online("import unknownmod\n", None)
    assert not any("not in standard/popular packages" in i.message for i in issues)
    assert not any("not on PyPI" in i.message for i in issues)


def test_verify_offline_flag_no_network():
    # verify_online=False 纯离线：不产生供应链告警，走原逻辑
    issues = HallucinationAnalyzer(verify_online=False).analyze(
        ast.parse("import unknownmod\n"), "import unknownmod\n"
    )
    assert not any("not on PyPI" in i.message for i in issues)
    assert any("not in standard/popular packages" in i.message for i in issues)


# --- Slopsquatting 风险评分 + 下载量/OSV 信号 ---

def test_slopsquat_score_missing():
    assert slopsquat_score(PackageVerdict(exists=False)) == 90


def test_slopsquat_score_malicious():
    assert slopsquat_score(PackageVerdict(exists=True, age_days=10, is_malicious=True)) == 100


def test_slopsquat_score_new_no_downloads():
    assert slopsquat_score(PackageVerdict(exists=True, age_days=5, downloads_last_month=0)) == 85


def test_slopsquat_score_new_with_downloads():
    assert slopsquat_score(PackageVerdict(exists=True, age_days=5, downloads_last_month=1000)) == 60


def test_slopsquat_score_young():
    assert slopsquat_score(PackageVerdict(exists=True, age_days=100)) == 40


def test_slopsquat_score_established():
    assert slopsquat_score(PackageVerdict(exists=True, age_days=1000)) == 0


def test_osv_malware_package_critical():
    issues = _analyze_online(
        "import evilpkg\n",
        PackageVerdict(exists=True, age_days=30, is_malicious=True),
    )
    assert any("malware" in i.message and i.severity == "critical" for i in issues)


def test_new_package_no_downloads_high():
    issues = _analyze_online(
        "import squatted\n",
        PackageVerdict(exists=True, age_days=5, downloads_last_month=0),
    )
    assert any("slopsquat" in i.message and i.severity == "high" for i in issues)
