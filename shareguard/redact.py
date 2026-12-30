"""ShareGuard 脱敏执行器：按「人工确认后的决策」生成脱敏副本与审计报告（Markdown）。"""
from __future__ import annotations

import bisect
from datetime import datetime
from typing import Dict, List

from .detectors import Finding

SHORT = {
    "cn_id": "身份证号", "cn_id_suspect": "疑似证件号", "phone": "手机号", "bank_card": "银行卡号",
    "email": "邮箱", "private_ip": "内网IP", "internal_url": "内网链接", "api_key": "密钥",
    "jwt": "令牌", "private_key": "私钥", "access_code": "口令", "custom_term": "敏感词",
    "uscc": "信用代码", "passport": "护照号", "plate": "车牌号",
}

VALID_DECISIONS = {"token", "mask", "delete", "keep"}
VALID_SEVERITIES = {"high", "medium", "low"}


def _md_cell(value, limit: int = 120) -> str:
    """把任意值压成可安全放进 Markdown 表格单元格的一行文本（防 | 和换行破坏表格）。"""
    s = str(value if value is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = s.replace("|", "\\|")
    s = " ".join(s.split())
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def mask_value(text: str, ftype: str) -> str:
    """打码保留少量首尾位，仅用于书面分享时给读者可辨认的锚点。"""
    t = text
    if ftype == "phone" and len(t) == 11:
        return t[:3] + "****" + t[-4:]
    if ftype in ("cn_id",) and len(t) >= 10:
        return t[:4] + "*" * (len(t) - 8) + t[-4:]
    if ftype == "email" and "@" in t:
        local, _, dom = t.partition("@")
        return (local[:2] + "***@" + dom) if dom else "***"
    if ftype == "bank_card":
        digits = "".join(ch for ch in t if ch.isdigit())
        if len(digits) >= 8:
            return digits[:4] + "*" * (len(digits) - 8) + digits[-4:]
    if ftype == "private_key":
        return "-----BEGIN…PRIVATE KEY-----〔已删除〕"
    if ftype in ("api_key", "jwt", "access_code"):
        return (t[:4] + "***" + t[-2:]) if len(t) > 8 else "***"
    if ftype == "private_ip":
        parts = t.split(".")
        return f"{parts[0]}.*.*.{parts[-1]}" if len(parts) == 4 else "***"
    if ftype == "internal_url":
        return t[:8] + "…〔内部链接〕"
    if ftype == "passport" and len(t) >= 6:
        return t[:2] + "***" + t[-2:]
    if ftype == "plate" and len(t) >= 6:
        return t[:2] + "***" + t[-1]
    if ftype == "uscc" and len(t) >= 8:
        return t[:4] + "***" + t[-2:]
    if len(t) <= 4:
        return "*" * len(t)
    return t[:2] + "*" * (len(t) - 4) + t[-2:]


def _line_col(text: str, pos: int) -> str:
    line = text.count("\n", 0, pos) + 1
    last_nl = text.rfind("\n", 0, pos)
    col = pos - last_nl
    return f"L{line}:C{col}"


def apply_decisions(text: str, findings: List[Finding], decisions: Dict[str, str],
                    doc_name: str = "未命名文档", meta: dict | None = None) -> dict:
    """按决策生成脱敏文本 + 审计报告。

    decisions: {finding.id: "token"|"mask"|"delete"|"keep"}；缺省用 finding.advice。
    """
    decisions = decisions or {}
    plan = []
    token_seq: Dict[str, int] = {}
    for f in findings:
        d = decisions.get(f.id, f.advice)
        if d not in VALID_DECISIONS:
            d = "token"
        if d == "keep":
            repl = f.text
        elif d == "delete":
            repl = ""
        elif d == "mask":
            repl = mask_value(f.text, f.type)
        else:  # token
            short = SHORT.get(f.type, "敏感")
            token_seq[short] = token_seq.get(short, 0) + 1
            repl = f"〔{short}-{token_seq[short]:02d}〕"
        plan.append({"finding": f, "decision": d, "replacement": repl})

    # 从后往前替换，避免位置漂移
    out = text
    for item in sorted(plan, key=lambda p: p["finding"].start, reverse=True):
        f = item["finding"]
        out = out[:f.start] + item["replacement"] + out[f.end:]

    counts: Dict[str, Dict[str, int]] = {}
    for item in plan:
        f = item["finding"]
        row = counts.setdefault(f.label, {"命中": 0, "token": 0, "mask": 0, "delete": 0, "keep": 0})
        row["命中"] += 1
        row[item["decision"]] += 1

    meta = meta or {}
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = text.splitlines() or [""]
    sev_cn = {"high": "高", "medium": "中", "low": "低"}
    nl_positions = [i for i, ch in enumerate(text) if ch == "\n"]

    def line_col(pos: int) -> str:
        idx = bisect.bisect_left(nl_positions, pos)
        last_nl = nl_positions[idx - 1] if idx > 0 else -1
        return f"L{idx + 1}:C{pos - last_nl}"

    lines_out = [
        "# ShareGuard 分享前隐私体检报告", "",
        f"- 生成时间：{now}",
        f"- 文档：{_md_cell(doc_name)}（{len(text)} 字符 / {len(lines)} 行）",
        "- 体检引擎：ShareGuard 规则引擎 v0.1（本地离线，候选由 Agent 生成，处置由人工逐条确认）",
        f"- 使用场景：{_md_cell(meta.get('purpose') or '对外分享前体检')}",
        "",
        "## 一、处置统计", "",
        "| 类型 | 命中 | 占位符替换(token) | 打码(mask) | 删除(delete) | 人工保留(keep) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for label, row in counts.items():
        lines_out.append(f"| {_md_cell(label)} | {row['命中']} | {row['token']} | {row['mask']} "
                         f"| {row['delete']} | {row['keep']} |")
    if not counts:
        lines_out.append("| （无） | 0 | 0 | 0 | 0 | 0 |")

    lines_out += ["", "## 二、逐条明细", "",
                  "| # | 类型 | 位置 | 原文（脱敏预览） | 严重级 | 处置 | 依据 |",
                  "|---|---|---|---|---|---|---|"]
    for item in plan:
        f = item["finding"]
        preview = mask_value(f.text, f.type).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        if len(preview) > 40:
            preview = preview[:37] + "…"
        sev = f.severity if f.severity in VALID_SEVERITIES else "medium"
        lines_out.append(
            f"| {_md_cell(f.id, 20)} | {_md_cell(f.label)} | {line_col(f.start)} | {preview} | {sev_cn[sev]} "
            f"| {_md_cell(item['decision'], 20)} | {_md_cell(f.basis, 200)} |"
        )
    if not plan:
        lines_out.append("| - | 未发现规则内敏感信息 | - | - | - | - | - |")

    kept = [p for p in plan if p["decision"] == "keep"]
    lines_out += ["", "## 三、人工确认记录", ""]
    if kept:
        lines_out.append(f"- 共 {len(kept)} 处被人工判定为「可保留」，请在分享前再次确认理由：")
        for p in kept:
            f = p["finding"]
            lines_out.append(f"  - {_md_cell(f.id, 20)} {_md_cell(f.label)}（{line_col(f.start)}）")
    else:
        lines_out.append("- 本次所有命中项均按建议处置，无人工保留项。")
    lines_out += ["", "## 四、声明", "",
                  "- 本报告由 ShareGuard 在本机离线生成；文档内容未上传到任何外部服务。",
                  "- 规则引擎可能漏报（如语义型内部信息、变形写法），报告结论不构成法律意见。",
                  "- 建议：对外分享前，由第二人按本报告复核一遍脱敏副本。", ""]
    report = "\n".join(lines_out)

    return {
        "sanitized": out,
        "report_md": report,
        "stats": {
            "findings": len(plan),
            "token": sum(1 for p in plan if p["decision"] == "token"),
            "mask": sum(1 for p in plan if p["decision"] == "mask"),
            "delete": sum(1 for p in plan if p["decision"] == "delete"),
            "keep": sum(1 for p in plan if p["decision"] == "keep"),
            "chars_before": len(text),
            "chars_after": len(out),
        },
    }
