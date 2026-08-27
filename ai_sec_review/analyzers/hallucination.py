"""
Hallucination Analyzer

Detects AI hallucinations in code:
- Non-existent imports
- Invented function calls
- Fake attributes/methods
- Imaginary modules
"""

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

from ai_sec_review.analyzers import BaseAnalyzer
from ai_sec_review.models import Issue
from ai_sec_review.supply_chain import (
    NEW_PACKAGE_DAYS,
    YOUNG_PACKAGE_DAYS,
    PyPIVerifier,
    slopsquat_score,
)

# Known standard library modules (Python 3.8+)
STDLIB_MODULES = {
    "abc", "aifc", "argparse", "array", "ast", "asynchat", "asyncio",
    "asyncore", "atexit", "audioop", "base64", "bdb", "binascii",
    "binhex", "bisect", "builtins", "bz2", "calendar", "cgi", "cgitb",
    "chunk", "cmath", "cmd", "code", "codecs", "codeop", "collections",
    "colorsys", "compileall", "concurrent", "configparser", "contextlib",
    "contextvars", "copy", "copyreg", "cProfile", "crypt", "csv",
    "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal",
    "difflib", "dis", "distutils", "doctest", "email", "encodings",
    "enum", "errno", "faulthandler", "fcntl", "filecmp", "fileinput",
    "fnmatch", "fractions", "ftplib", "functools", "gc", "getopt",
    "getpass", "gettext", "glob", "graphlib", "grp", "gzip", "hashlib",
    "heapq", "hmac", "html", "http", "imaplib", "imghdr", "imp",
    "importlib", "inspect", "io", "ipaddress", "itertools", "json",
    "keyword", "lib2to3", "linecache", "locale", "logging", "lzma",
    "mailbox", "mailcap", "marshal", "math", "mimetypes", "mmap",
    "modulefinder", "multiprocessing", "netrc", "nis", "nntplib",
    "numbers", "operator", "optparse", "os", "ossaudiodev", "pathlib",
    "pdb", "pickle", "pickletools", "pipes", "pkgutil", "platform",
    "plistlib", "poplib", "posix", "posixpath", "pprint", "profile",
    "pstats", "pty", "pwd", "py_compile", "pyclbr", "pydoc", "queue",
    "quopri", "random", "re", "readline", "reprlib", "resource",
    "rlcompleter", "runpy", "sched", "secrets", "select", "selectors",
    "shelve", "shlex", "shutil", "signal", "site", "smtpd", "smtplib",
    "sndhdr", "socket", "socketserver", "spwd", "sqlite3", "ssl",
    "stat", "statistics", "string", "stringprep", "struct", "subprocess",
    "sunau", "symtable", "sys", "sysconfig", "syslog", "tabnanny",
    "tarfile", "telnetlib", "tempfile", "termios", "test", "textwrap",
    "threading", "time", "timeit", "tkinter", "token", "tokenize",
    "trace", "traceback", "tracemalloc", "tty", "turtle", "turtledemo",
    "types", "typing", "unicodedata", "unittest", "urllib", "uu",
    "uuid", "venv", "warnings", "wave", "weakref", "webbrowser",
    "winreg", "winsound", "wsgiref", "xdrlib", "xml", "xmlrpc",
    "zipapp", "zipfile", "zipimport", "zlib", "_thread", "__future__",
    "_typeshed", "_collections_abc", "tomllib", "zoneinfo",
}

# Python 2 stdlib modules that still appear in py2/py3 compat shims
# (``try: import cStringIO / except ImportError: ...``). Real standard-library
# names, just removed in Python 3 - not AI hallucinations.
PY2_STDLIB_MODULES = {
    "cStringIO", "StringIO", "BaseHTTPServer", "SimpleHTTPServer",
    "SocketServer", "ConfigParser", "Cookie", "cookielib", "urlparse",
    "urllib2", "httplib", "xmlrpclib", "HTMLParser", "htmlentitydefs",
    "__builtin__", "commands", "Queue", "UserDict", "UserList", "UserString",
    "reload", "cmp", "long", "unicode", "xrange", "basestring",
}

# Popular third-party packages
POPULAR_PACKAGES = {
    "numpy", "pandas", "matplotlib", "scipy", "sklearn", "tensorflow",
    "torch", "keras", "requests", "flask", "django", "fastapi", "pydantic",
    "pytest", "selenium", "beautifulsoup4", "bs4", "pillow", "PIL",
    "sqlalchemy", "celery", "redis", "pymongo", "boto3", "click",
    "rich", "tqdm", "polars", "pyarrow",
    "opencv", "cv2", "scikit-learn", "xgboost", "lightgbm",
    "transformers", "huggingface_hub", "langchain", "openai", "anthropic",
    # Common web/IO/data libraries AI code frequently imports
    "yaml", "httpx", "aiohttp", "uvicorn", "gunicorn", "starlette",
    "dotenv", "loguru", "pymysql", "psycopg2", "asyncpg", "aiosqlite",
    "cryptography", "bcrypt", "passlib", "jwt", "streamlit", "gradio",
    "chainlit", "beautifulsoup", "lxml", "pydantic_settings",
    # Import names whose PyPI distribution name differs (the lookup would 404
    # on these real packages): OpenSSL -> pyOpenSSL.
    "OpenSSL",
}

# Real Chinese cloud vendor SDK modules. The hallucination checker treats
# these as legitimate (so a project using 阿里云/腾讯云/华为云 SDKs is not
# falsely flagged), while CHINESE_CLOUD_FAKES still catches invented methods.
CHINESE_CLOUD_SDK_MODULES = {
    "oss2",                # 阿里云 OSS
    "aliyunsdkcore",       # 阿里云 SDK core
    "aliyunsdkdysmsapi",   # 阿里云短信
    "aliyunsdkecs",        # 阿里云 ECS
    "aliyunsdkrds",        # 阿里云 RDS
    "qcloud_cos",          # 腾讯云 COS
    "qcloudsms_py",        # 腾讯云短信
    "obs",                 # 华为云 OBS
    "baidubce",            # 百度智能云 BOS
    # 微信/钉钉/飞书/国产 AI 生态真实 SDK
    "wechatpy",            # 微信公众平台
    "wechatpayv3",         # 微信支付 v3
    "dingtalkchatbot",     # 钉钉机器人
    "lark_oapi",           # 飞书开放平台
    "dashscope",           # 阿里百炼（通义千问）
    "zhipuai",             # 智谱 AI
    "modelscope",          # 魔搭 ModelScope
    "paddlex",             # 百度飞桨
    "paddleocr",           # 百度 OCR
}


class HallucinationAnalyzer(BaseAnalyzer):
    """Detects AI hallucinations in imports and function calls."""

    base_score = 100

    # 拼音模块 → 正确库名建议（服务中国开发者：告诉 AI 该用什么真实库）
    # 值: (中文含义, [推荐替代库])。推荐库均为真实存在的包/标准库。
    PINYIN_SUGGESTIONS = {
        "shujuku": ("数据库", ["sqlite3", "pymysql", "redis"]),
        "shujubiao": ("数据表", ["sqlite3", "sqlalchemy"]),
        "wenjian": ("文件", ["pathlib", "os"]),
        "wenjianjia": ("文件夹", ["pathlib", "os"]),
        "lujing": ("路径", ["pathlib", "os.path"]),
        "yanzheng": ("验证", ["re", "pydantic"]),
        "qingqiu": ("请求", ["requests", "httpx"]),
        "xiangying": ("响应", ["requests.Response", "fastapi.Response"]),
        "rizhi": ("日志", ["logging", "loguru"]),
        "huancun": ("缓存", ["functools.lru_cache", "redis"]),
        "jiami": ("加密", ["hashlib", "cryptography"]),
        "jiemi": ("解密", ["cryptography"]),
        "hashi": ("哈希", ["hashlib"]),
        "mima": ("密码", ["hashlib", "bcrypt", "passlib"]),
        "denglu": ("登录", ["flask-login", "自建 auth 模块"]),
        "sousuo": ("搜索", ["数据库 LIKE 查询", "elasticsearch"]),
        "chaxun": ("查询", ["sqlalchemy", "数据库驱动"]),
        "fasong": ("发送", ["smtplib", "requests"]),
        "jieshou": ("接收", ["smtplib", "fastapi 路由"]),
        "xiazai": ("下载", ["requests", "urllib.request"]),
        "shangchuan": ("上传", ["requests", "fastapi.UploadFile"]),
        "shijian": ("时间", ["datetime", "time"]),
        "riqi": ("日期", ["datetime"]),
        "suiji": ("随机", ["random", "secrets"]),
        "zifuchuan": ("字符串", ["re", "str 内置方法"]),
        "shuzu": ("数组", ["list", "numpy"]),
        "zidian": ("字典", ["dict", "collections"]),
        "liebiao": ("列表", ["list"]),
        "beifen": ("备份", ["shutil", "数据库导出"]),
        "tongbu": ("同步", ["threading", "asyncio"]),
        "jiekou": ("接口", ["fastapi", "flask"]),
        "weidu": ("纬度", ["geopy"]),
        "jingdu": ("经度", ["geopy"]),
        "bianma": ("编码", ["base64", "codecs"]),
        "jiedu": ("解码", ["base64", "codecs"]),
        "jiexi": ("解析", ["json", "xml.etree", "beautifulsoup4"]),
        "yasuo": ("压缩", ["zipfile", "gzip"]),
        "jiankong": ("监控", ["psutil"]),
        "cunchu": ("存储", ["sqlite3", "redis", "minio"]),
        "gongju": ("工具", ["自建 utils 模块"]),
        "peizhi": ("配置", ["os.environ", "pydantic-settings", "pyyaml"]),
        "yonghu": ("用户", ["自建 models.User", "数据库"]),
    }

    def _pinyin_suggestion(self, base_module: str) -> str:
        """为拼音模块名给出正确的库名建议（若有映射）。"""
        for part in base_module.lower().split("_"):
            entry = self.PINYIN_SUGGESTIONS.get(part)
            if entry:
                meaning, libs = entry
                return f"（{meaning}）建议使用: {' / '.join(libs)}"
        return ""

    # 供应链攻击提示：AI 编造的包名可能已被攻击者抢注（slopsquatting）
    SLOP_SQUATTING_HINT = (
        "Slopsquatting risk: this AI-invented name may already be registered by "
        "attackers - never `pip install` it without verification"
    )

    # 已知真实包名（标准库 + 流行包 + 国产云 SDK）——typosquatting 相似度
    # 引擎的参照集合：任何与这些名字编辑距离 ≤1 的 import 都高度可疑。
    KNOWN_REAL_MODULES = (
        STDLIB_MODULES | POPULAR_PACKAGES | CHINESE_CLOUD_SDK_MODULES
    )

    def __init__(self, verify_online: bool = True):
        super().__init__()
        self._known_modules: Optional[Set[str]] = None
        self._installed_packages: Optional[Set[str]] = None
        self._local_modules: Optional[Set[str]] = None
        # Live PyPI verification for unknown imports (slopsquatting defense).
        # Disabled (e.g. in offline tests) -> falls back to pure offline rules.
        self._verifier: Optional[PyPIVerifier] = PyPIVerifier() if verify_online else None

    def analyze(self, tree: ast.AST, code: str, file_path: Optional[str] = None) -> List[Issue]:
        """Analyze code for hallucinations."""
        issues: List[Issue] = []
        self._local_modules = self._get_local_modules(file_path)
        imports = self._collect_imports(tree)
        issues.extend(self._check_imports(imports))
        issues.extend(self._check_undefined_calls(tree, imports))
        issues.extend(self._check_suspicious_patterns(tree, code))
        # Chinese-specific checks
        issues.extend(self._check_chinese_cloud_fakes(code))
        issues.extend(self._check_chinese_comments(tree, code))
        return issues

    def _collect_imports(self, tree: ast.AST) -> Dict[str, str]:
        """Collect all imports and their aliases."""
        imports: Dict[str, str] = {}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.asname or alias.name
                    imports[name] = alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    name = alias.asname or alias.name
                    if node.level > 0:
                        # 相对导入是项目内模块:名字记录为本地符号(供
                        # _check_undefined_calls 识别),但以 "." 前缀标记,
                        # _check_imports 跳过,不做外部依赖验证。
                        imports[name] = f".{module}.{alias.name}" if module else f".{alias.name}"
                    else:
                        imports[name] = f"{module}.{alias.name}" if module else alias.name

        return imports

    def _check_imports(self, imports: Dict[str, str]) -> List[Issue]:
        """Check for potentially hallucinated imports."""
        issues: List[Issue] = []

        for alias, full_name in imports.items():
            # 相对导入(以 "." 开头)是项目内模块,不查外部依赖
            if full_name.startswith("."):
                continue
            base_module = full_name.split(".")[0]

            # Check if it's a known module
            if base_module in STDLIB_MODULES:
                continue
            if base_module in PY2_STDLIB_MODULES:
                continue
            if base_module in POPULAR_PACKAGES:
                continue
            if base_module in CHINESE_CLOUD_SDK_MODULES:
                continue
            if base_module in self._get_installed_packages():
                continue
            if base_module in self._get_local_modules():
                continue

            # Suspicious patterns that suggest hallucination
            suspicious_patterns = [
                r"^ai_",  # AI-prefixed fake modules
                r"^smart_",  # Smart-prefixed
                r"^auto_",  # Auto-prefixed
                r"^quick_",  # Quick-prefixed
                r"^easy_",  # Easy-prefixed
                r"_v\d+$",  # Versioned fake modules
                r"^lib\d+",  # Numbered libraries
                r".*_utils_.*",  # Generic utils
            ]

            # Check Chinese pinyin modules first (single word or compound
            # like `kuaisu_gongju` = "快速工具").
            if any(part in self.PINYIN_MODULES for part in base_module.lower().split("_")):
                suggestion = self._pinyin_suggestion(base_module)
                issues.append(Issue(
                    severity="low",
                    category="hallucination",
                    message=f"Import '{full_name}' uses pinyin module name - typical Chinese AI hallucination",
                    suggestion=(
                        f"'{base_module}' is not a real package. Use the correct English library name. "
                        f"{suggestion}".strip()
                    )
                ))
                continue

            for pattern in suspicious_patterns:
                if re.search(pattern, base_module.lower()):
                    issues.append(Issue(
                        severity="critical",
                        category="hallucination",
                        message=f"Import '{full_name}' appears to be hallucinated",
                        suggestion=f"Verify '{base_module}' exists. {self.SLOP_SQUATTING_HINT}"
                    ))
                    break

            # Unknown package: verify against live PyPI (slopsquatting defense).
            # Online verdicts are authoritative (exists? how old?). The offline
            # heuristics below (typosquat + generic warning) only run when there
            # is no network at all - a transient network *failure* must not
            # invent a finding and turn real deps into false positives.
            else:
                online = None
                if self._verifier is not None:
                    online = self._verify_supply_chain(base_module)
                if online == "ok":
                    continue
                if online is not None:
                    severity, message, suggestion = online
                    issues.append(Issue(
                        severity=severity, category="hallucination",
                        message=message, suggestion=suggestion,
                    ))
                    continue

                # online is None: two very different cases.
                if self._verifier is not None:
                    # Network failed -> conservative skip (no finding).
                    continue

                # --- offline mode (verify_online=False): no network at all ---
                # Typosquatting: name within edit distance 1 of a real package.
                squatted = self._find_typosquat(base_module)
                if squatted:
                    issues.append(Issue(
                        severity="critical",
                        category="hallucination",
                        message=f"Import '{full_name}' is a typosquat of real package '{squatted}' - likely AI hallucination",
                        suggestion=(
                            f"Did you mean '{squatted}'? Never `pip install` '{base_module}' "
                            f"without verifying it: attackers register lookalike names. "
                            f"{self.SLOP_SQUATTING_HINT}"
                        )
                    ))
                    continue
                if not self._is_likely_real(base_module):
                    issues.append(Issue(
                        severity="medium",
                        category="hallucination",
                        message=f"Import '{full_name}' is not in standard/popular packages",
                        suggestion=f"Verify '{base_module}' is installed: pip install {base_module}"
                    ))

        return issues

    def _check_undefined_calls(self, tree: ast.AST, imports: Dict[str, str]) -> List[Issue]:
        """Check for calls to undefined functions."""
        issues: List[Issue] = []

        # Collect all defined functions and classes
        defined_names: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) or isinstance(node, ast.ClassDef):
                defined_names.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        defined_names.add(target.id)

        # Built-in functions
        builtins = set(dir(__builtins__))

        # Check calls
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                    if func_name not in defined_names and func_name not in imports and func_name not in builtins:
                        # Check for hallucinated function patterns
                        if self._is_suspicious_function_name(func_name):
                            issues.append(Issue(
                                severity="critical",
                                category="hallucination",
                                message=f"Function '{func_name}' appears hallucinated (not defined or imported)",
                                line=self._get_line(node),
                                suggestion=f"Define '{func_name}' or import it from a real module"
                            ))

        return issues

    def _check_suspicious_patterns(self, tree: ast.AST, code: str) -> List[Issue]:
        """Check for other hallucination patterns."""
        issues: List[Issue] = []

        # AI-generated code often has these patterns
        suspicious = [
            (r"# TODO: implement", "Unimplemented TODO suggests incomplete AI code"),
            (r"# Your code here", "Placeholder comment suggests incomplete AI code"),
            (r"pass\s*# placeholder", "Placeholder code"),
            (r"raise NotImplementedError", "Unimplemented method"),
            (r"# \.\.\.", "Ellipsis comment suggests incomplete code"),
        ]

        lines = code.split("\n")
        for i, line in enumerate(lines, 1):
            for pattern, message in suspicious:
                if re.search(pattern, line, re.IGNORECASE):
                    issues.append(Issue(
                        severity="low",
                        category="hallucination",
                        message=message,
                        line=i,
                        suggestion="Complete the implementation or remove placeholder"
                    ))

        return issues

    # ============================================================
    # Chinese-specific AI hallucination detection
    # ============================================================

    # AI 编造的拼音模块名 (通义灵码/文心快码常见幻觉)
    PINYIN_MODULES = {
        "shujuku", "wenjian", "lianjie", "peizhi", "qingqiu", "xiangying",
        "yanzheng", "bianliang", "hanshu", "duixiang", "caozuo", "guanli",
        "chuli", "gongju", "moban", "fuwu", "kehuduan", "fuwuduan",
        "jiazaide", "kuaisu", "zidong", "zhineng", "tongyong",
        # 常用业务词直译
        "xianshi", "dianzi", "tongji", "paixu", "sousuo", "chaxun",
        "shanchu", "xiugai", "tianjia", "zhuce", "denglu", "tuichu",
        "fasong", "jieshou", "xiazai", "shangchuan", "mima", "yonghu",
        "quanxian", "jiaose", "rizhi", "huancun", "duqu", "xieru",
        "lianjiechi", "shiwu", "jiaoyi", "zhifu", "dingdan", "shangpin",
        "gouwuche", "xinxi", "xiaoxi", "tongzhi", "wenben", "shuzi",
        "zifuchuan", "zhengshu", "fudianshu", "buer", "shuzu", "liebiao",
        "zidian", "yuanzu", "wenjianjia", "lujing",
        # 账号/登录/用户域
        "dengluxitong", "yonghuguanli", "yonghubiao", "shenfenzheng",
        "shoujihao", "youxiang", "dengluqi", "huanying", "mimajiucuo",
        # 数据/存储域
        "shujubiao", "ziduan", "jilu", "shujuyuan", "shujucun", "huanchun",
        "cunchu", "beifen", "huifu", "qianyi", "tongbu", "suoyin",
        # 业务域（电商/内容）
        "wenzhang", "pinglun", "dianzan", "shoucang", "kucun", "jiage",
        "shuliang", "zongjia", "tuikuan", "fapiao", "kuaidi", "wuliu",
        "shangcheng", "huodong", "youhuiquan", "jifen", "huiyuan",
        # 功能域
        "jiansuo", "piliang", "daoru", "daochu", "shengcheng", "gengxin",
        "baobiao", "huizong", "fenxi", "yuce", "tuijian", "paihang",
        "jiankong", "yujing", "diaodu", "yanshi", "jihua", "renwu",
        # 技术域
        "jicheng", "buju", "yunxing", "jiami", "jiemi", "hashi", "suiji",
        "zifu", "bianma", "jiedu", "yasuo", "jiefeng", "liuliang",
        "jiekou", "xieyi", "banben", "riqi", "shijian", "shijianchuo",
        "weidu", "jingdu", "dizhi", "yuancheng", "benji", "shishi",
    }

    # 阿里云/腾讯云/华为云/百度云 SDK 中 AI 常编造的方法
    CHINESE_CLOUD_FAKES = {
        # 阿里云 OSS
        ("oss2", "Bucket"): [
            ("quick_upload", "critical"),
            ("fast_download", "critical"),
            ("auto_backup", "high"),
            ("smart_sync", "high"),
            ("batch_rename", "medium"),
            ("quick_download", "critical"),
            ("fast_upload", "critical"),
            ("smart_download", "high"),
            ("auto_sync", "high"),
            ("batch_download", "medium"),
            ("async_upload", "critical"),
            ("one_click_upload", "critical"),
            ("magic_upload", "high"),
            ("ai_compress", "high"),
            ("smart_upload", "high"),
            ("chunk_upload", "medium"),
            ("stream_upload", "medium"),
            ("encrypt_upload", "medium"),
            ("batch_copy", "medium"),
            ("auto_compress", "high"),
        ],
        # 腾讯云 COS
        ("qcloud_cos", "CosClient"): [
            ("quick_upload_file", "critical"),
            ("auto_compress", "high"),
            ("fast_query_objects", "high"),
            ("quick_download_file", "critical"),
            ("smart_upload", "high"),
            ("fast_delete_objects", "high"),
            ("auto_backup_bucket", "medium"),
            ("one_click_backup", "high"),
            ("async_upload", "critical"),
            ("fast_upload", "critical"),
            ("magic_compress", "medium"),
            ("ai_compress", "high"),
            ("smart_sync", "high"),
            ("auto_sync", "high"),
            ("batch_upload", "medium"),
            ("quick_list", "high"),
        ],
        # 华为云 OBS
        ("obs", "ObsClient"): [
            ("quick_put", "critical"),
            ("fast_get_object", "high"),
            ("auto_list_bucket", "medium"),
            ("quick_get", "critical"),
            ("fast_put", "high"),
            ("smart_download", "high"),
            ("batch_delete", "medium"),
            ("async_put", "high"),
            ("one_click_sync", "high"),
            ("magic_get", "medium"),
            ("fast_upload", "critical"),
            ("quick_list", "high"),
            ("smart_upload", "high"),
            ("auto_sync", "high"),
            ("batch_upload", "medium"),
        ],
        # 百度智能云 BOS
        ("baidubce", "BosClient"): [
            ("quick_upload", "critical"),
            ("fast_download", "high"),
            ("smart_sync", "high"),
            ("batch_upload", "medium"),
            ("async_upload", "critical"),
            ("one_click_upload", "high"),
            ("magic_download", "medium"),
            ("auto_backup", "high"),
            ("fast_upload", "critical"),
        ],
        # 阿里云短信
        ("aliyunsdkdysmsapi",): [
            ("send_batch_sms", "medium"),
            ("quick_send", "high"),
            ("auto_send_sms", "high"),
            ("smart_send", "medium"),
            ("send_verify_code", "high"),
            ("batch_send", "medium"),
            ("quick_send_sms", "critical"),
            ("auto_verify", "high"),
        ],
        # 阿里云 ECS
        ("aliyunsdkecs",): [
            ("quick_create_instance", "high"),
            ("auto_scaling", "high"),
            ("smart_start", "medium"),
            ("fast_reboot", "medium"),
            ("auto_backup", "high"),
            ("quick_restart", "medium"),
        ],
        # 腾讯云短信
        ("qcloudsms_py",): [
            ("quick_send", "high"),
            ("auto_send_sms", "high"),
            ("send_batch_sms", "medium"),
            ("smart_send", "medium"),
        ],
        # 微信公众平台
        ("wechatpy",): [
            ("quick_send_message", "critical"),
            ("auto_reply", "high"),
            ("smart_share", "high"),
            ("batch_send", "medium"),
            ("fast_send_text", "critical"),
            ("auto_sync_fans", "high"),
        ],
        # 微信支付 v3
        ("wechatpayv3",): [
            ("quick_pay", "critical"),
            ("auto_refund", "high"),
            ("smart_transfer", "high"),
            ("batch_pay", "medium"),
            ("fast_query_order", "medium"),
        ],
        # 钉钉机器人
        ("dingtalkchatbot",): [
            ("quick_send_robot", "critical"),
            ("auto_notify", "high"),
            ("smart_card", "high"),
            ("batch_notify", "medium"),
            ("fast_send_text", "critical"),
        ],
        # 飞书开放平台
        ("lark_oapi",): [
            ("quick_send_message", "critical"),
            ("auto_sync_contacts", "high"),
            ("smart_approval", "high"),
            ("batch_send", "medium"),
            ("fast_upload_file", "high"),
        ],
        # 阿里百炼（通义千问）
        ("dashscope",): [
            ("quick_generate", "critical"),
            ("auto_train", "high"),
            ("smart_embedding", "high"),
            ("fast_inference", "medium"),
            ("auto_finetune", "high"),
        ],
        # 智谱 AI
        ("zhipuai",): [
            ("quick_chat", "critical"),
            ("auto_finetune", "high"),
            ("smart_embedding", "high"),
            ("fast_generate", "medium"),
        ],
        # 魔搭 ModelScope
        ("modelscope",): [
            ("quick_download", "critical"),
            ("auto_train", "high"),
            ("smart_deploy", "high"),
            ("fast_inference", "medium"),
            ("one_click_finetune", "high"),
        ],
    }

    def _check_chinese_cloud_fakes(self, code: str) -> List[Issue]:
        """Detect AI-hallucinated Chinese cloud SDK methods.

        启发式：同一行同一方法名只报一次 —— 多个国产云 SDK 的假方法列表
        可能包含同名方法（如 quick_upload），避免重复告警。
        """
        issues = []
        lines = code.split('\n')
        seen: Set[tuple] = set()
        for keys, fakes in self.CHINESE_CLOUD_FAKES.items():
            base_module = keys[0]
            if base_module.lower() not in code.lower():
                continue
            for method, severity in fakes:
                for i, line in enumerate(lines, 1):
                    if not re.search(rf'\.{method}\s*\(', line):
                        continue
                    key = (method, i)
                    if key in seen:
                        continue
                    seen.add(key)
                    issues.append(Issue(
                        severity=severity, category="hallucination",
                        message=f"Suspected hallucinated SDK method: '{method}()'",
                        line=i,
                        suggestion=f"{base_module} SDK has no '{method}()' method. Check the official docs."
                    ))
        return issues

    def _check_chinese_comments(self, tree: ast.AST, code: str) -> List[Issue]:
        """Detect patterns where Chinese comments precede hallucinated code."""
        issues = []
        lines = code.split('\n')

        # 已定义/已导入的函数不算幻觉 —— 注释后调用它们不应告警。
        known = self._collect_defined_names(tree)

        for i, line in enumerate(lines, 1):
            # 中文注释后紧跟可能是假函数
            # 匹配: # 验证用户名\n 后面跟 verify_username() 且函数未定义
            if re.search(r'#\s*[一-鿿]', line):
                # Extract potential function names from the comment
                action_words = re.findall(r'[一-鿿]+', line)
                comment_text = ''.join(action_words)

                # Check if next 1-5 lines contain suspicious calls
                for j in range(i + 1, min(i + 5, len(lines) + 1)):
                    call_match = re.search(r'(\w+)\s*\(', lines[j - 1])
                    if call_match:
                        func_name = call_match.group(1)
                        if func_name in known:
                            continue
                        # If function name looks auto-generated from Chinese context
                        if self._is_chinese_generated_func(func_name, comment_text):
                            issues.append(Issue(
                                severity="medium", category="hallucination",
                                message=f"Function '{func_name}()' may be hallucinated from Chinese comment",
                                line=j - 1,
                                suggestion=f"Verify '{func_name}()' exists or implement it properly"
                            ))
        return issues

    @staticmethod
    def _collect_defined_names(tree: ast.AST) -> Set[str]:
        """函数/类/赋值/导入名集合，用于排除已定义的调用。"""
        names: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names.add(target.id)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    names.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    names.add(alias.asname or alias.name)
        return names

    def _is_chinese_generated_func(self, func_name: str, comment_text: str) -> bool:
        """Check if function name is AI-generated from Chinese context."""
        # Heuristic: function name contains English words translated from Chinese
        key_mappings = {
            "verify": ["验证", "校验", "检查"],
            "validate": ["验证", "校验"],
            "process": ["处理", "加工"],
            "query": ["查询", "检索", "搜索"],
            "fetch": ["获取", "拉取"],
            "upload": ["上传", "提交"],
            "download": ["下载"],
            "convert": ["转换", "转化"],
            "parse": ["解析", "分析"],
            "generate": ["生成", "创建"],
            "calculate": ["计算", "统计"],
        }
        func_lower = func_name.lower()
        for eng, chinese_words in key_mappings.items():
            if eng in func_lower:
                for cn in chinese_words:
                    if cn in comment_text:
                        return True
        return False

    # ============================================================

    def _is_suspicious_function_name(self, name: str) -> bool:
        """Check if function name looks hallucinated."""
        patterns = [
            r"^quick\w+",  # quickSort, quickProcess
            r"^fast\w+",   # fastHash, fastProcess
            r"^smart\w+",  # smartParse, smartHandle
            r"^auto\w+",   # autoProcess, autoHandle
            r"^easy\w+",   # easyConvert
            r"^simple\w+", # simpleHash
            r"_v\d+$",     # function_v1, function_v2
            r"\d+$",       # function2, process1
        ]
        name_lower = name.lower()
        return any(re.search(p, name_lower) for p in patterns)

    def _find_typosquat(self, module: str) -> Optional[str]:
        """Return a real package name within edit distance 1 of ``module``,
        or None. Short module names (< 4 chars) are skipped to avoid noise."""
        if len(module) < 4:
            return None
        m = module.lower()
        best, best_dist = None, 2
        for real in self.KNOWN_REAL_MODULES:
            r = real.lower()
            if abs(len(m) - len(r)) > 1:
                continue  # edit distance cannot be <= 1
            d = self._dl_distance(m, r)
            if d < best_dist:
                best, best_dist = r, d
                if d == 0:
                    return None  # exact match - not a typosquat
        return best if best_dist <= 1 else None

    @staticmethod
    def _dl_distance(a: str, b: str) -> int:
        """Damerau-Levenshtein distance (insert/delete/substitute/swap)."""
        if a == b:
            return 0
        la, lb = len(a), len(b)
        d = [[0] * (lb + 1) for _ in range(la + 1)]
        for i in range(la + 1):
            d[i][0] = i
        for j in range(lb + 1):
            d[0][j] = j
        for i in range(1, la + 1):
            for j in range(1, lb + 1):
                cost = 0 if a[i - 1] == b[j - 1] else 1
                d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
                if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                    d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
        return d[la][lb]

    def _verify_supply_chain(self, base_module: str):
        """Live PyPI verification -> slopsquatting risk verdict.

        Returns:
          ``"ok"``                  - real, established package (no finding)
          ``(severity, msg, sugg)`` - a risk finding to report
          ``None``                  - verification unavailable (offline) -
                                      caller falls back to offline heuristics
        """
        verdict = self._verifier.verify(base_module)
        if verdict is None:
            return None
        if not verdict.exists:
            return (
                "critical",
                f"Import '{base_module}' is not on PyPI - AI-hallucinated dependency that attackers can squat (slopsquat score 90/100)",
                f"'{base_module}' does not exist on PyPI. An attacker can register it and "
                f"hijack future `pip install {base_module}`. "
                f"If it is an internal/private package, use a private index and add it to ignore. "
                f"{self.SLOP_SQUATTING_HINT}"
            )
        score = slopsquat_score(verdict)
        if score == 0:
            return "ok"
        severity = self._severity_for_score(score)
        if verdict.is_malicious:
            return (
                severity,
                f"Import '{base_module}' is flagged as malware in the OSV database (slopsquat score {score}/100)",
                f"'{base_module}' has a MAL-* entry on osv.dev. Do not install it. "
                f"{self.SLOP_SQUATTING_HINT}"
            )
        age = verdict.age_days
        if age is not None and age < NEW_PACKAGE_DAYS:
            return (
                severity,
                f"Import '{base_module}' exists on PyPI but was registered <{NEW_PACKAGE_DAYS} days ago - possible slopsquatting (slopsquat score {score}/100)",
                f"'{base_module}' was first published ~{age} days ago. Verify the publisher "
                f"before installing. {self.SLOP_SQUATTING_HINT}"
            )
        if age is not None and age < YOUNG_PACKAGE_DAYS:
            return (
                severity,
                f"Import '{base_module}' exists on PyPI but is less than a year old (slopsquat score {score}/100)",
                f"'{base_module}' was first published ~{age} days ago. "
                f"Confirm it is the package you intended before installing."
            )
        return "ok"

    @staticmethod
    def _severity_for_score(score: int) -> str:
        """Map a 0-100 slopsquat score back to the Issue severity scale."""
        if score >= 90:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 30:
            return "medium"
        return "low"

    def _is_likely_real(self, module: str) -> bool:
        """Check if module name looks like a real package or common project module."""
        # Common real package patterns
        real_patterns = [
            r"^django", r"^flask", r"^fastapi", r"^py", r"^python",
            r"^google", r"^aws", r"^azure", r"^boto", r"^kubernetes",
            # 常见项目内模块名 —— 单独一个 `config`/`utils` 包被抢注利用的风险极低，
            # 而真实项目里几乎必有这些文件，误报成本远高于漏报成本。
            r"^config$", r"^settings$", r"^utils?$", r"^helpers?$",
            r"^models?$", r"^views?$", r"^services?$", r"^controllers?$",
            r"^routes?$", r"^schemas?$", r"^serializers?$", r"^middleware",
            r"^constants?$", r"^main$", r"^app$", r"^db$", r"^core$",
            r"^extensions?$", r"^api$", r"^tests?$", r"^fixtures?$",
            r"^migrations?", r"^tasks?$", r"^admin$", r"^forms?$",
            r"^urls?$", r"^wsgi$", r"^asgi$", r"^manage$",
        ]
        return any(re.search(p, module.lower()) for p in real_patterns)

    def _get_local_modules(self, file_path: Optional[str] = None) -> Set[str]:
        """Return module names that resolve inside the project (sibling
        ``.py`` files, sibling packages, and top-level packages of the project
        root). This stops the analyzer from flagging the project's own modules
        (``import config``, ``agent.core``...) as hallucinated packages, even
        across directories (e.g. ``app/main.py`` importing ``agent.core``).
        """
        if file_path is not None:
            modules: Set[str] = set()
            try:
                directory = Path(file_path).resolve().parent
                # Always collect the file's own directory (sibling modules).
                self._add_dir_modules(modules, directory)

                # Walk up to the nearest project root, collecting intermediate
                # dirs so a subpackage importing its parent package
                # (``from ..templating import X`` in ``src/flask/sansio/app.py``
                # resolves to ``flask.templating``). Only scan these ancestors if
                # a project root is found within a few levels - otherwise the
                # file is standalone and we must not glob parent system dirs.
                chain: List[Path] = []
                d = directory
                found_root = False
                for _ in range(8):
                    parent = d.parent
                    if parent == d:
                        break
                    d = parent
                    chain.append(d)
                    if self._is_project_root(d):
                        found_root = True
                        break
                if found_root:
                    for ancestor in chain:
                        self._add_dir_modules(modules, ancestor)
            except OSError:
                pass
            self._local_modules = modules
        return self._local_modules or set()

    @staticmethod
    def _add_dir_modules(modules: Set[str], directory: Path) -> None:
        """Collect sibling ``.py`` modules and sub-packages (incl. PEP 420
        namespace packages) of ``directory`` into ``modules``."""
        if not directory.is_dir():
            return
        for p in directory.glob("*.py"):
            if p.name != "__init__.py":
                modules.add(p.stem)
        for p in directory.iterdir():
            if not p.is_dir():
                continue
            # Regular package (has __init__.py) or namespace package: any
            # .py file anywhere inside (e.g. `skills/` containing only
            # `skills/vulnerability/*.py`) marks it as a local package.
            if any(p.rglob("*.py")):
                modules.add(p.name)
        # src-layout: sources under <dir>/src/ are imported as top-level
        # modules (``from task_app import X`` for src/task_app/).
        src = directory / "src"
        if src.is_dir():
            for p in src.iterdir():
                if p.is_dir():
                    if any(p.rglob("*.py")):
                        modules.add(p.name)
                elif p.name.endswith(".py") and p.name != "__init__.py":
                    modules.add(p.stem)

    @staticmethod
    def _is_project_root(directory: Path) -> bool:
        """True if ``directory`` looks like the top of a project (contains a
        VCS dir or a packaging/config marker)."""
        markers = (".git", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")
        return any((directory / m).exists() for m in markers)

    def _get_installed_packages(self) -> Set[str]:
        """Get set of installed packages (cached), normalized to import-style names.

        Uses ``importlib.metadata`` (stdlib) instead of ``pkg_resources``,
        which is absent on modern Python/setuptools setups and silently
        disabled the whole check (causing installed packages such as
        ``markdown``/``networkx`` to be flagged as hallucinated).
        """
        if self._installed_packages is None:
            self._installed_packages = set()
            try:
                from importlib import metadata
                for dist in metadata.distributions():
                    name = (dist.metadata.get("Name") or "").strip()
                    if name:
                        # Normalize so both `streamlit-agraph` (dist name) and
                        # `streamlit_agraph` (import name) compare equal.
                        self._installed_packages.add(name.lower().replace("-", "_"))
            except Exception:
                pass
        return self._installed_packages
