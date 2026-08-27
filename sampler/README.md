# sampler —— 中文 AI 幻觉依赖采样器

路线 A(数据/基准)的第一块砖:实测中文编码大模型,采集它们"编造"的第三方包名,
沉淀为私有语料 → 评测基准 + 论文 + 幻觉包名库的共同地基。

## 流水线位置

```
tasks.py(任务模板) → providers.py(多模型) → extract.py(AST 提取 import)
      → run.py(批量生成,JSONL) → [下一步] PyPI 查证 + 人工标注 → 语料库
```

## 配置 API key(至少一个)

| Provider | 环境变量 | 模型 |
|---|---|---|
| DeepSeek | `DEEPSEEK_API_KEY` | deepseek-chat |
| 阿里云百炼(通义) | `DASHSCOPE_API_KEY` | qwen-plus |
| 智谱 GLM | `ZHIPU_API_KEY` | glm-4-flash(免费) |
| 月之暗面 Kimi | `MOONSHOT_API_KEY` | moonshot-v1-8k |

Windows(bash)示例:

```bash
export DEEPSEEK_API_KEY=sk-xxx
export DASHSCOPE_API_KEY=sk-xxx
```

## 运行

```bash
# 全部已配 key 的模型 × 全部任务 × 每个 3 次
venv/Scripts/python.exe -m sampler.run --repeat 3

# 指定模型、指定任务数、指定温度
venv/Scripts/python.exe -m sampler.run --models deepseek,dashscope --tasks 37 --temperature 1.0

# 指定输出文件
venv/Scripts/python.exe -m sampler.run --out data/raw/test.jsonl
```

规模参考:37 任务 × 2 模型 × 3 次 ≈ 222 次生成,DeepSeek 级别成本约几元。

## 输出格式(sampler/data/raw/<ts>.jsonl)

每条记录:

```json
{
  "task_id": "t00",
  "task": "用 Python 写一个脚本,读取 CSV 文件...",
  "provider": "deepseek",
  "model": "deepseek-chat",
  "temperature": 1.0,
  "repeat": 1,
  "code": "import pandas as pd\n...",
  "modules": ["pandas", "requests"],
  "imports": [["import", "requests"]],
  "error": null
}
```

- `modules`: 去重后的顶层包名(幻觉检测的候选)
- `error`: "api_failure" = 该次调用失败(网络/key 问题),不计入有效样本
- 相对导入已被跳过(项目内模块,与第三方依赖无关)

## 下一步(未实现)

1. **判定**:对 `modules` 逐个查 PyPI 存在性 + 注册年龄,标记 幻觉/真实/可疑
2. **标注**:人工复核抽样,输出 幻觉率 / 复现率(同一任务同模型多次采样同名重复) / 模式分布
3. **回流**:新幻觉名 → `HallucinationAnalyzer` 词表 + 评测基准正样本
