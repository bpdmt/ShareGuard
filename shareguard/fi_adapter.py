"""Future AGI 适配层：把 ShareGuard 的体检输出变成可评测、可护栏、可留痕的数据。

定位（面向 Future AGI Hacks「Agent 可靠性 / Open innovation」）：
- 确定性评测（离线可跑）：用带标注的固定样例集算 precision / recall / F1 与「脱敏后不残留秘密」；
- 可对接 Future AGI 平台（可选）：安装 ai-evaluation SDK 并配置 FI_API_KEY / FI_SECRET_KEY 后，
  把评测行转成 TestCase 交给 Evaluator（不可用则自动降级为本地评测，绝不因缺依赖而崩溃）；
- 护栏：`guard_export()` 模拟 "未人工确认不得导出"，正是 Agent 可靠性的护栏点。

用法：
  python -m shareguard.fi_adapter selftest        # 打印本地评测报告（JSON）
"""
from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Optional

from .agent import run_review
from .detectors import Finding
from .redact import apply_decisions

# ---------------------------------------------------------------------------
# 带标注的评测样例（fixture）——每个样例标注「应命中的类型」与「脱敏后不得残留的明文」
# ---------------------------------------------------------------------------
FIXTURES: List[dict] = [
    {
        "name": "weekly_report_mixed",
        "text": ("周报：手机 13800138000，邮箱 lin@sharetask.cn，身份证 11010519900307451X，"
                 "银行卡 6222 0202 0011 2233 446，内网 192.168.31.40，"
                 "https://ops.corp.example.com:8443/admin，password=ShareGuard@2027，"
                 "key sk-demo1234567890abcdefgh，项目代号 天枢计划。"),
        "terms": ["天枢计划"],
        "expect_types": {"phone", "email", "cn_id", "bank_card", "private_ip",
                         "internal_url", "access_code", "api_key", "custom_term"},
        "must_not_remain": ["13800138000", "11010519900307451X", "6222 0202 0011 2233 446",
                            "ShareGuard@2027", "sk-demo1234567890abcdefgh", "天枢计划"],
    },
    {
        "name": "clean_doc",
        "text": "本周完成 3 项需求评审，代码已合并，下周计划做性能优化。",
        "terms": [],
        "expect_types": set(),
        "must_not_remain": [],
    },
    {
        "name": "code_only",
        "text": "def add(a, b):\n    return a + b\n\nprint(add(1, 2))",
        "terms": [],
        "expect_types": set(),
        "must_not_remain": [],
    },
    {
        "name": "fake_id_low_conf",
        "text": "流水号 110105199003074512 已归档。",
        "terms": [],
        "expect_types": {"cn_id_suspect"},
        "must_not_remain": [],
    },
    {
        "name": "private_key_block",
        "text": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        "terms": [],
        "expect_types": {"private_key"},
        "must_not_remain": ["BEGIN RSA PRIVATE KEY"],
    },
]


def evaluate_fixtures() -> dict:
    """离线确定性评测：逐 fixture 跑 review + 默认处置，汇总 micro P/R/F1 与脱敏安全。"""
    tp = fp = fn = 0
    per_case = []
    leak_total = 0
    for fx in FIXTURES:
        res = run_review(fx["text"], custom_terms=fx["terms"], doc_name=fx["name"], use_llm=False)
        findings = [Finding(**d) for d in res["findings"]]
        pred_types = {f.type for f in findings}
        exp_types = set(fx["expect_types"])
        case_tp = len(pred_types & exp_types)
        case_fp = len(pred_types - exp_types)
        case_fn = len(exp_types - pred_types)
        tp += case_tp
        fp += case_fp
        fn += case_fn

        # 默认按建议处置，检查「秘密不残留」
        decisions = {f.id: f.advice for f in findings}
        out = apply_decisions(fx["text"], findings, decisions, doc_name=fx["name"])
        leaks = [s for s in fx["must_not_remain"] if s in out["sanitized"]]
        leak_total += len(leaks)
        per_case.append({
            "name": fx["name"], "tp": case_tp, "fp": case_fp, "fn": case_fn,
            "predicted": sorted(pred_types), "expected": sorted(exp_types),
            "redaction_leaks": leaks,
        })
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "engine": "rule+human-confirm",
        "cases": len(FIXTURES),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "redaction_leaks": leak_total,
        "redaction_safety": 1.0 if leak_total == 0 else 0.0,
        "per_case": per_case,
    }


def build_eval_rows() -> List[dict]:
    """把 fixture 转成通用评测行（可喂给 Future AGI Evaluate / 任意评测框架）。"""
    rows = []
    for fx in FIXTURES:
        res = run_review(fx["text"], custom_terms=fx["terms"], doc_name=fx["name"], use_llm=False)
        rows.append({
            "input": fx["text"],
            "output": json.dumps({"finding_types": sorted({f["type"] for f in res["findings"]}),
                                  "risk_level": res["risk"]["level"]}, ensure_ascii=False),
            "expected": json.dumps({"finding_types": sorted(fx["expect_types"])}, ensure_ascii=False),
            "metadata": {"case": fx["name"], "source": "shareguard/fi_adapter.py"},
        })
    return rows


def guard_export(decisions: Optional[dict], confirmed: bool) -> dict:
    """可复用的可靠性护栏：未人工确认不允许导出。"""
    if not confirmed:
        return {"allowed": False, "reason": "human_confirmation_required",
                "message": "导出前必须由人工在界面点击确认；Agent 不得自行导出。"}
    if not decisions:
        return {"allowed": True, "reason": "no_findings", "message": "无命中项，允许导出。"}
    if "keep" in set(decisions.values()):
        return {"allowed": True, "reason": "human_kept_some", "message": "存在人工保留项，报告已单独列出待复核。"}
    return {"allowed": True, "reason": "confirmed", "message": "人工已确认全部处置。"}


def run_futureagi_evaluate() -> dict:
    """可选：调用 Future AGI 云端评估（需要 ai-evaluation SDK + FI_API_KEY / FI_SECRET_KEY）。

    任何缺依赖 / 缺密钥 / 调用失败 → 返回 {ok: False, note}，绝不抛异常影响主流程。
    """
    if not (os.environ.get("FI_API_KEY") and os.environ.get("FI_SECRET_KEY")):
        return {"ok": False, "note": "未配置 FI_API_KEY / FI_SECRET_KEY，跳过云端评估（本地评测已可用）"}
    try:
        from fi.evals import Evaluator  # type: ignore
        from fi.testcases import TestCase  # type: ignore
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "note": f"未安装 ai-evaluation SDK（{type(exc).__name__}），跳过云端评估"}
    try:
        rows = build_eval_rows()
        cases = [TestCase(input=r["input"], output=r["output"], expected=r["expected"]) for r in rows]
        evaluator = Evaluator()
        # 说明：模板/指标名以 Future AGI 控制台为准；这里只演示把 ShareGuard 结果送入其 Evaluator
        result = evaluator.evaluate(eval_templates=[], inputs=cases)
        return {"ok": True, "result": str(result)[:2000]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "note": f"云端评估调用失败：{type(exc).__name__}: {exc}"}


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    if argv and argv[0] == "rows":
        print(json.dumps(build_eval_rows(), ensure_ascii=False, indent=2))
        return 0
    if argv and argv[0] == "cloud":
        print(json.dumps(run_futureagi_evaluate(), ensure_ascii=False))
        return 0
    rep = evaluate_fixtures()
    rep["futureagi_cloud"] = run_futureagi_evaluate()
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
