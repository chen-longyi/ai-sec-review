# Demo 漏洞示例项目

这里放的是**故意带漏洞的 AI 生成代码**，用来演示 AI-SecReview 的检测能力。

直接跑：

```bash
# 扫描整个 demo 目录，看三类漏洞同时被扫出
ai-sec-review demo/

# 只看某个文件
ai-sec-review demo/chinese_ai_app.py
ai-sec-review demo/vulnerable_ai_server.c

# 生成 HTML 报告（路演截图用）
ai-sec-review demo/ --format html -o report.html
```

## 文件说明

| 文件 | 演示内容 |
|------|----------|
| `ai_generated_app.py` | ChatGPT/Copilot 常生成的 Web 漏洞：幻觉导入、硬编码密钥、SQL 注入、命令注入、pickle/eval/yaml |
| `chinese_ai_app.py` | **中文 AI 幻觉**（核心差异化）：拼音模块名、国产云 SDK 假方法、中文注释→假函数 |
| `vulnerable_ai_server.c` | **C 内存安全**：gets/strcpy/sprintf、格式化字符串、返回栈地址、use-after-free、整数溢出 |

## 预期检测结果

`ai_generated_app.py` 应扫出：
- 幻觉导入（`smart_validator`、`quick_encrypt`、`auto_logger`）
- 硬编码密钥（`SECRET_KEY`、`DATABASE_PASSWORD`、`API_KEY`）
- SQL 注入、命令注入、路径遍历、pickle/eval/yaml

`chinese_ai_app.py` 应扫出：
- 拼音模块（`shujuku`、`wenjian`、`yanzheng`）
- 云 SDK 假方法（`bucket.quick_upload`、`bucket.smart_sync`、`client.quick_send`）
- 中文注释→假函数（`verify_username`、`query_user_info` 等）

`vulnerable_ai_server.c` 应扫出：
- 危险函数（`gets`、`strcpy`、`sprintf`、`scanf`）
- 格式化字符串（`printf(user_data)`）
- 返回栈地址（`return buf`）
- use-after-free（`free(data)` 后使用 `data`）
- 整数溢出（`malloc(n * sizeof(int) + 128)`）

> 这些文件是示例，别真的拿去运行（尤其 C 文件有缓冲区溢出）。
