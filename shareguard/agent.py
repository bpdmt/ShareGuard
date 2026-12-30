"""ShareGuard 审查 Agent：把「扫描 → 风险研判 → 处置计划」串成可回放步骤。

- 规则引擎（detectors）负责确定性识别；
- 可选：调用本机 Ollama（127.0.0.1:11434）做语义层「内部代号/客户名」候选提示，
  不可达时静默降级为规则模式，绝不访问公网；
- Agent 只产出「建议」，最终处置由用户在界面逐条确认（human in control）。
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import List, Optional, Tuple

from .detectors import Finding, risk_summary, scan_text


def _ollama_semantic_hints(text: str, timeout: float = 25.0) -> Tuple[List[str], str]:
    """让本机 Ollama 找出可能是未公开内部代号/客户名的词。不可达返回 ([], note)。"""
    base = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    model = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")
    snippet = text[:6000]
    prompt = (
        "你是一个隐私审查助手。下面是要对外分享的文档片段。"
        "请找出其中可能是未公开的内部项目代号、客户名称、内部系统名（不包含人名、电话、证件号）。"
        "只输出词语本身，每行一个，最多 8 个；没有就输出 NONE。不要解释。\n\n---\n" + snippet
    )
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False,
                          "options": {"temperature": 0}}).encode("utf-8")
    req = urllib.request.Request(base.rstrip("/") + "/api/generate", data=payload,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        raw = (data.get("response") or "").strip()
        terms = []
        for line in raw.splitlines():
            t = re.sub(r"^[\-\*\d\.、\s]+", "", line).strip().strip("「」\"'")
            if 2 <= len(t) <= 20 and t.upper() != "NONE" and not re.search(r"[\s:：,，。]", t):
                terms.append(t)
        # 去重保序
        seen, out = set(), []
        for t in terms:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out[:8], f"本机 Ollama（{model}）语义提示 {len(out)} 个候选"
    except Exception as exc:  # noqa: BLE001
        return [], f"本机 Ollama 不可用（{type(exc).__name__}），仅使用规则引擎"


def run_review(text: str, custom_terms: Optional[List[str]] = None, doc_name: str = "未命名文档",
               use_llm: bool = False) -> dict:
    """执行一次 Agent 审查，返回 findings、风险结论、处置建议与可回放步骤。"""
    steps = []
    text = text or ""
    lines = text.splitlines()

    # Step 1 读取
    non_empty = sum(1 for ln in lines if ln.strip())
    steps.append({"n": 1, "tool": "read_document", "title": "读取文档",
                  "detail": f"共 {len(text)} 字符 / {len(lines)} 行（非空行 {non_empty} 行）"})

    # Step 2 可选语义提示
    llm_terms: List[str] = []
    llm_note = "未启用语义层（仅规则引擎）"
    if use_llm and text.strip():
        llm_terms, llm_note = _ollama_semantic_hints(text)
        steps.append({"n": 2, "tool": "semantic_hints", "title": "语义线索（本机模型）",
                      "detail": llm_note + (f"：{('、'.join(llm_terms))}" if llm_terms else "")})

    merged_terms = list(dict.fromkeys([t for t in (custom_terms or []) if t and t.strip()] + llm_terms))

    # Step 3 规则扫描
    findings: List[Finding] = scan_text(text, merged_terms)
    steps.append({"n": 3, "tool": "scan_sensitive", "title": "规则引擎扫描",
                  "detail": f"命中 {len(findings)} 处（自定义/语义词 {len(merged_terms)} 个）"})

    # Step 4 风险研判
    risk = risk_summary(findings)
    steps.append({"n": 4, "tool": "assess_risk", "title": "风险研判", "detail": risk["headline"]})

    # Step 5 生成处置计划（等待人工确认）
    proposals = []
    for f in findings:
        why = f.basis if not f.note else f"{f.basis}（{f.note}）"
        proposals.append({"id": f.id, "action": f.advice, "why": why})
    steps.append({"n": 5, "tool": "propose_plan", "title": "生成处置计划",
                  "detail": f"给出 {len(proposals)} 条建议，等待人工逐条确认后才会导出"})

    return {
        "doc_name": doc_name,
        "findings": [f.to_dict() for f in findings],
        "risk": risk,
        "steps": steps,
        "llm_terms": llm_terms,
        "llm_note": llm_note,
        "asked_terms": merged_terms,
    }
