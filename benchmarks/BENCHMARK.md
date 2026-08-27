# AI-SecReview 幻觉检测评测(Benchmark)

- 样本: positive=4 negative=3 distractor=4
- 判定:报出 hallucination 类 issue 即阳性;gold 由语料分组定义
- 局限:样本量小(MVP 数字),未按 severity 分层,未做交叉验证

## OFFLINE 档
- 混淆矩阵: TP=4 FP=1 FN=0 TN=6
- Precision = 0.80 (4/5)
- Recall    = 1.00 (4/4)
- F1        = 0.89
- 误判明细:
  x distractor/src_layout.py (gold=0, pred=1) medium:Import 'task_app.run' is not in standard/popular p, medium:Import 'task_app.utils.parse_config' is not in sta

## ONLINE 档
- 混淆矩阵: TP=4 FP=1 FN=0 TN=6
- Precision = 0.80 (4/5)
- Recall    = 1.00 (4/4)
- F1        = 0.89
- 误判明细:
  x distractor/src_layout.py (gold=0, pred=1) critical:Import 'task_app' is not on PyPI - AI-hallucinated, critical:Import 'task_app' is not on PyPI - AI-hallucinated
