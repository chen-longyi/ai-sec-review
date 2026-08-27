"""从生成代码中提取 import 包名 —— 幻觉检测的数据入口。

输出结构化的候选包名,供后续 PyPI 查证/人工标注。只做 AST 提取,
不做任何判定(判定是 benchmark 阶段的事)。
"""
from __future__ import annotations

import ast
import re


def extract_imports(code: str) -> tuple[list[str], list[tuple[str, str]]]:
    """返回 (top_level_modules, [(kind, module), ...])。

    - top_level_modules: 去重后的顶层包名(如 ``requests``、``oss2``)
    - imports: 原始 import 记录,kind 为 "import" / "from"
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return [], []

    modules: set[str] = set()
    records: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                modules.add(top)
                records.append(("import", alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.level > 0:
                continue  # 相对导入是项目内模块,非第三方依赖
            top = node.module.split(".")[0]
            modules.add(top)
            records.append(("from", node.module))
    return sorted(modules), records


def strip_markdown(code: str) -> str:
    """去掉 LLM 回复常见的 ```python ... ``` 代码围栏,提取纯代码。"""
    m = re.search(r"```(?:python)?\s*\n(.*?)```", code, re.S)
    if m:
        return m.group(1)
    return code
