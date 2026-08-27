"""回流:把确认的幻觉名累积进 known_hallucinated.json(数据资产)。

护城河机制的核心文件:每次采样验证出的"真实幻觉包名"都累积到这里,
附带来源(模型/任务/时间),形成持续增长的私有数据集。

用法:
    venv/Scripts/python.exe -m sampler.feed            # 读最新 verified,累积幻觉名
    venv/Scripts/python.exe -m sampler.feed --list     # 查看当前累积
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
VERIFIED_DIR = DATA_DIR / "verified"
ASSET = DATA_DIR / "known_hallucinated.json"


def load_asset() -> dict:
    if ASSET.exists():
        return json.loads(ASSET.read_text(encoding="utf-8"))
    return {"schema": "known_hallucinated/v1", "entries": []}


def save_asset(data: dict) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    ASSET.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true", help="查看当前累积")
    args = ap.parse_args()

    asset = load_asset()
    if args.list:
        entries = asset["entries"]
        print(f"累积幻觉名: {len(entries)}")
        for e in entries:
            print(f"  {e['module']:30s} 来源={e['source']} 时间={e['added']}")
        return

    verified_files = sorted(VERIFIED_DIR.glob("*.jsonl"))
    if not verified_files:
        raise SystemExit("无 verified 数据,先跑 sampler.verify")
    latest = verified_files[-1]
    verdicts = [json.loads(l) for l in latest.read_text(encoding="utf-8").splitlines()]

    existing = {e["module"] for e in asset["entries"]}
    added = 0
    for v in verdicts:
        if v["verdict"] in ("hallucinated", "malicious"):
            if v["module"] in existing:
                continue
            asset["entries"].append({
                "module": v["module"],
                "verdict": v["verdict"],
                "score": v["score"],
                "occurrences": v["occurrences"],
                "source": latest.stem,          # 来源批次
                "added": datetime.now().isoformat(timespec="seconds"),
            })
            existing.add(v["module"])
            added += 1
            print(f"  + 新增幻觉名: {v['module']} (score={v['score']})")

    save_asset(asset)
    print(f"\n本批新增 {added} 个,累积 {len(asset['entries'])} 个 → {ASSET}")


if __name__ == "__main__":
    main()
