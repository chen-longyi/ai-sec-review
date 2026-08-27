"""评测脚本:三组语料跑 HallucinationAnalyzer,输出混淆矩阵 + P/R/F1。

用法:
    venv/Scripts/python.exe -m benchmarks.run_benchmark            # online + offline 两档
    venv/Scripts/python.exe -m benchmarks.run_benchmark --offline   # 只跑 offline

判定规则:分析器报出任何 hallucination 类 issue = 预测阳性(不卡 severity,
因为拼音等弱信号也是检测能力的一部分)。输出 benchmarks/BENCHMARK.md。
"""
from __future__ import annotations

import argparse
from pathlib import Path

from ai_sec_review.analyzers.hallucination import HallucinationAnalyzer
from ai_sec_review.models import Issue

CORPUS = Path(__file__).parent / "corpus"
GROUPS = ["positive", "negative", "distractor"]


def analyze_file(path: Path, online: bool) -> list[Issue]:
    code = path.read_text(encoding="utf-8", errors="ignore")
    import ast
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    analyzer = HallucinationAnalyzer(verify_online=online)
    return analyzer.analyze(tree, code, str(path))


def run_group(group: str, online: bool) -> dict:
    """返回 {file_name: (gold_label, predicted, issues)}。gold: 1=阳性 0=阴性。"""
    results = {}
    gold = 1 if group == "positive" else 0
    for path in sorted((CORPUS / group).glob("*.py")):
        issues = analyze_file(path, online)
        halluc_issues = [i for i in issues if i.category == "hallucination"]
        predicted = 1 if halluc_issues else 0
        results[path.name] = (gold, predicted, halluc_issues)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="只跑 offline 档")
    ap.add_argument("--online", action="store_true", help="只跑 online 档")
    args = ap.parse_args()

    modes = []
    if args.offline and not args.online:
        modes = [("offline", False)]
    elif args.online and not args.offline:
        modes = [("online", True)]
    else:
        modes = [("offline", False), ("online", True)]

    lines = []
    for mode_name, online in modes:
        tp = fp = fn = tn = 0
        detail = []
        for group in GROUPS:
            for name, (gold, pred, issues) in run_group(group, online).items():
                if gold == 1 and pred == 1:
                    tp += 1
                elif gold == 0 and pred == 1:
                    fp += 1
                elif gold == 1 and pred == 0:
                    fn += 1
                else:
                    tn += 1
                if pred != gold:
                    sevs = ", ".join(f"{i.severity}:{i.message[:50]}" for i in issues)
                    detail.append(f"  x {group}/{name} (gold={gold}, pred={pred}) {sevs}")
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

        block = [
            f"## {mode_name.upper()} 档",
            f"- 混淆矩阵: TP={tp} FP={fp} FN={fn} TN={tn}",
            f"- Precision = {precision:.2f} ({tp}/{tp + fp})",
            f"- Recall    = {recall:.2f} ({tp}/{tp + fn})",
            f"- F1        = {f1:.2f}",
        ]
        if detail:
            block.append("- 误判明细:")
            block.extend(detail)
        lines.extend(block)
        lines.append("")

        print(f"\n=== {mode_name.upper()} ===")
        print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
        print(f"Precision={precision:.2f} Recall={recall:.2f} F1={f1:.2f}")
        if detail:
            print("误判明细:")
            print("\n".join(detail))

    header = [
        "# AI-SecReview 幻觉检测评测(Benchmark)",
        "",
        f"- 样本: positive={len(list((CORPUS / 'positive').glob('*.py')))} "
        f"negative={len(list((CORPUS / 'negative').glob('*.py')))} "
        f"distractor={len(list((CORPUS / 'distractor').glob('*.py')))}",
        "- 判定:报出 hallucination 类 issue 即阳性;gold 由语料分组定义",
        "- 局限:样本量小(MVP 数字),未按 severity 分层,未做交叉验证",
        "",
    ]
    out = Path(__file__).parent / "BENCHMARK.md"
    out.write_text("\n".join(header + lines), encoding="utf-8")
    print(f"\n报告已写入 {out}")


if __name__ == "__main__":
    main()
