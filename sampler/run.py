"""采样器主脚本 —— 任务 × 模型 × 重复次数 → 原始语料 JSONL。

用法:
    export DEEPSEEK_API_KEY=...      # 至少配一个 provider 的 key
    venv/Scripts/python.exe -m sampler.run --repeat 3 --models deepseek,dashscope

输出: sampler/data/raw/<timestamp>.jsonl
每条记录: {task_id, task, provider, model, temperature, code, modules, imports, error?}
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path

from sampler.extract import extract_imports, strip_markdown
from sampler.providers import PROVIDERS, available_providers, chat
from sampler.tasks import SYSTEM_PROMPT, TASKS


def parse_args():
    p = argparse.ArgumentParser(description="AI hallucinated-dependency sampler")
    p.add_argument("--models", default=None,
                   help="逗号分隔的 provider 列表(默认:所有已配 key 的)")
    p.add_argument("--repeat", type=int, default=3,
                   help="每个任务采样次数(默认 3)")
    p.add_argument("--tasks", type=int, default=len(TASKS),
                   help="使用前 N 个任务(默认全部)")
    p.add_argument("--temperature", type=float, default=1.0)
    p.add_argument("--out", default=None, help="输出文件(默认 sampler/data/raw/<ts>.jsonl)")
    return p.parse_args()


def main():
    args = parse_args()
    models = args.models.split(",") if args.models else available_providers()
    if not models:
        raise SystemExit("未配置任何 API key。至少设置一个环境变量: "
                         "DEEPSEEK_API_KEY / DASHSCOPE_API_KEY / ZHIPU_API_KEY / MOONSHOT_API_KEY")

    tasks = TASKS[: args.tasks]
    out_path = Path(args.out) if args.out else (
        Path(__file__).parent / "data" / "raw" / f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.jsonl"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)

    total = len(tasks) * len(models) * args.repeat
    print(f"任务 {len(tasks)} × 模型 {models} × 重复 {args.repeat} = {total} 次生成")
    start = time.time()

    stats = {m: {"ok": 0, "err": 0} for m in models}
    done = 0
    with out_path.open("w", encoding="utf-8") as f:
        for ti, task in enumerate(tasks, 1):
            for model in models:
                for rep in range(1, args.repeat + 1):
                    code = chat(model, SYSTEM_PROMPT, task, temperature=args.temperature)
                    record = {
                        "task_id": f"t{ti - 1:02d}",
                        "task": task,
                        "provider": model,
                        "model": PROVIDERS[model]["model"],
                        "temperature": args.temperature,
                        "repeat": rep,
                    }
                    if code is None:
                        stats[model]["err"] += 1
                        record["error"] = "api_failure"
                    else:
                        code = strip_markdown(code)
                        modules, imports = extract_imports(code)
                        record.update(code=code, modules=modules, imports=imports)
                        stats[model]["ok"] += 1
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
                    done += 1
                    if done % 20 == 0:
                        print(f"  {done}/{total} ({time.time() - start:.0f}s)", flush=True)

    print(f"\n完成 {done} 次,耗时 {time.time() - start:.0f}s → {out_path}")
    for m, s in stats.items():
        print(f"  {m}: ok={s['ok']} err={s['err']}")


if __name__ == "__main__":
    main()
