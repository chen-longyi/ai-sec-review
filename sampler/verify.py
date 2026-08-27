"""判定采样数据:对提取的模块名查 PyPI/OSV,打标 幻觉/真实/可疑,统计幻觉率。

用法:
    venv/Scripts/python.exe -m sampler.verify [--jsonl path]
输出:控制台统计 + sampler/data/verified/<ts>.jsonl(每条含判定)
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from ai_sec_review.analyzers.hallucination import (
    CHINESE_CLOUD_SDK_MODULES,
    POPULAR_PACKAGES,
    STDLIB_MODULES,
)
from ai_sec_review.supply_chain import PyPIVerifier, slopsquat_score

RAW_DIR = Path(__file__).parent / "data" / "raw"
OUT_DIR = Path(__file__).parent / "data" / "verified"

# 白名单 = 标准库 + 流行包 + 国产云 SDK(与 hallucination.py 的 KNOWN_REAL_MODULES 一致,
# 覆盖 import 名 ≠ PyPI 分发名的情况,如 cv2→opencv-python、OpenSSL→pyOpenSSL)
KNOWN_REAL = STDLIB_MODULES | POPULAR_PACKAGES | CHINESE_CLOUD_SDK_MODULES
# import 名 ≠ 分发名的补充特例(import 名在 PyPI 会 404 但确为真实包)
KNOWN_REAL |= {"speech_recognition", "googletrans", "itchat", "openpyxl", "psutil",
               "pydub", "pytesseract", "schedule", "pymysql", "qcloud_cos", "oss2"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", default=None, help="原始数据文件(默认最新)")
    args = ap.parse_args()

    if args.jsonl:
        raw = Path(args.jsonl)
    else:
        raws = sorted(RAW_DIR.glob("*.jsonl"))
        if not raws:
            raise SystemExit("无原始采样数据,先跑 sampler.run")
        raw = raws[-1]
    recs = [json.loads(l) for l in raw.read_text(encoding="utf-8").splitlines()]

    # 汇总所有模块名及出现次数
    mod_counts: Counter[str] = Counter()
    for r in recs:
        for m in r.get("modules", []):
            mod_counts[m] += 1

    verifier = PyPIVerifier(timeout=8.0)
    verdicts = {}
    for name in sorted(mod_counts):
        if name in KNOWN_REAL:
            verdicts[name] = ("real", 0)
            continue
        v = verifier.verify(name)
        if v is None:
            # 网络失败:重试一次,仍失败才标 unknown(避免把超时当幻觉)
            v = verifier.verify(name)
        if v is None:
            verdicts[name] = ("unknown_offline", None)
        elif not v.exists:
            verdicts[name] = ("hallucinated", slopsquat_score(v))
        else:
            score = slopsquat_score(v)
            if v.is_malicious:
                verdicts[name] = ("malicious", 100)
            elif score > 0:
                verdicts[name] = ("suspicious", score)
            else:
                verdicts[name] = ("real", 0)
        time.sleep(1.0)  # 限流保护:连续查询 PyPI 会 429/超时

    # 统计
    stats = Counter(k for k, _ in verdicts.values())
    print(f"模块总数(去重): {len(mod_counts)} | 出现总次数: {sum(mod_counts.values())}")
    print(f"判定分布: {dict(stats)}")
    n_checked = sum(mod_counts.values())
    halluc_occurrences = sum(mod_counts[n] for n, (k, _) in verdicts.items() if k == "hallucinated")
    suspicious_occurrences = sum(mod_counts[n] for n, (k, _) in verdicts.items() if k == "suspicious")
    real_occurrences = sum(mod_counts[n] for n, (k, _) in verdicts.items() if k in ("real", "stdlib"))
    print(f"\n按出现次数计: 幻觉 {halluc_occurrences} / 可疑 {suspicious_occurrences} / 真实+标准库 {real_occurrences}")
    print(f"幻觉率(按出现): {halluc_occurrences / n_checked * 100:.2f}%")
    print(f"幻觉+可疑率(按出现): {(halluc_occurrences + suspicious_occurrences) / n_checked * 100:.2f}%")

    print("\n幻觉/可疑/未知明细:")
    for name in sorted(mod_counts):
        k, score = verdicts[name]
        if k in ("hallucinated", "suspicious", "malicious", "unknown_offline"):
            print(f"  [{k:>10}] score={score}  {name}  (出现 {mod_counts[name]} 次)")

    OUT_DIR.mkdir(exist_ok=True)
    out = OUT_DIR / f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for name in sorted(mod_counts):
            k, score = verdicts[name]
            f.write(json.dumps({"module": name, "verdict": k, "score": score,
                                "occurrences": mod_counts[name]}, ensure_ascii=False) + "\n")
    print(f"\n判定明细已写入 {out}")


if __name__ == "__main__":
    main()
