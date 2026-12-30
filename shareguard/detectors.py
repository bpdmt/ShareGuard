"""ShareGuard 分享前隐私体检台 — 规则检测引擎（纯标准库，本地运行）。

设计目标：
- 只做「确定性」识别（身份证/手机号/银行卡/Luhn/邮箱/密钥/IP/内网域名/自定义词），不联网、不调外部 API；
- 每个命中项给出 类型、区间、严重级别、合规依据、处置建议，供「Agent 复核 + 人工确认」使用。
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field, asdict
from typing import List, Optional

# --------------------------------------------------------------------------
# 校验辅助
# --------------------------------------------------------------------------
_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK = "10X98765432"


def valid_cn_id(s: str) -> bool:
    """18 位居民身份证号校验（GB 11643-1999）。"""
    if len(s) != 18 or not s[:17].isdigit():
        return False
    if s[17].upper() not in "0123456789X":
        return False
    total = sum(int(c) * w for c, w in zip(s[:17], _ID_WEIGHTS))
    return _ID_CHECK[total % 11] == s[17].upper()


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_W = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]


def valid_uscc(s: str) -> bool:
    """统一社会信用代码校验（GB 32100-2015，18 位，mod 31）。"""
    s = s.upper()
    if len(s) != 18 or any(c not in _USCC_CHARS for c in s):
        return False
    total = sum(_USCC_CHARS.index(c) * w for c, w in zip(s[:17], _USCC_W))
    check = (31 - total % 31) % 31
    return _USCC_CHARS[check] == s[17]


# --------------------------------------------------------------------------
# 数据结构
# --------------------------------------------------------------------------
@dataclass
class Finding:
    id: str
    type: str            # 机器类型，例如 cn_id / phone
    label: str           # 中文名
    start: int
    end: int
    text: str
    severity: str        # high / medium / low
    basis: str           # 依据（法规/标准/常识）
    advice: str          # 默认处置：token / mask / delete / review
    confidence: str = "rule"
    note: str = ""

    def to_dict(self):
        d = asdict(self)
        return d


# --------------------------------------------------------------------------
# 规则表：顺序即优先级（高优先级先占位，低优先级不与之重叠）
# --------------------------------------------------------------------------
@dataclass
class Rule:
    type: str
    label: str
    pattern: re.Pattern
    severity: str
    basis: str
    advice: str
    group: int = 0          # 取哪个分组（默认整体）


RULES: List[Rule] = [
    Rule("private_key", "私钥 / 证书私钥块",
         re.compile(r"-----BEGIN [A-Z 0-9]*PRIVATE KEY-----[\s\S]*?-----END [A-Z 0-9]*PRIVATE KEY-----"),
         "high", "《数据安全法》重要数据 / 密钥泄露即失守", "delete"),
    Rule("api_key", "疑似 API Key / Token",
         re.compile(r"(?<![A-Za-z0-9_\-])(?:sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{30,})(?![A-Za-z0-9_\-])"),
         "high", "凭据类敏感信息，泄露可直接冒用账号 / 计费资源", "delete"),
    Rule("jwt", "JWT 令牌",
         re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
         "high", "凭据类敏感信息", "delete"),
    # 口令字段要先于手机号/邮箱等占位：password=13800138000 应整条按口令删除，
    # 而不是只把里面的手机号打码、留下 password=138****8000
    Rule("access_code", "口令 / 验证码类字段",
         re.compile(r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*[^\s,;，；。]{4,64}"),
         "high", "凭据类敏感信息", "delete"),
    Rule("cn_id", "居民身份证号（18 位）",
         re.compile(r"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])"),
         "high", "《个人信息保护法》第 28 条 敏感个人信息（身份证件号码）", "token"),
    Rule("bank_card", "银行卡号（Luhn 通过）",
         re.compile(r"(?<!\d)(?:\d[ \-]?){15,18}\d(?!\d)"),
         "high", "《个人信息保护法》敏感个人信息（金融账户）", "token"),
    Rule("phone", "手机号（中国大陆）",
         re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
         "high", "《个人信息保护法》个人信息（联系方式）", "mask"),
    Rule("email", "电子邮箱",
         re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
         "medium", "《个人信息保护法》个人信息（联系方式）", "mask"),
    Rule("uscc", "统一社会信用代码（18 位）",
         re.compile(r"(?<![0-9A-HJ-NPQRTUWXY])[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}(?![0-9A-HJ-NPQRTUWXY])"),
         "medium", "GB 32100 法人和其他组织统一社会信用代码，可关联企业/组织主体", "mask"),
    Rule("passport", "护照号（中国）",
         re.compile(r"(?<![A-Za-z0-9])(?:E[A-Z0-9]\d{7}|G\d{8})(?![A-Za-z0-9])"),
         "high", "《个人信息保护法》第 28 条 敏感个人信息（出入境证件号码）", "token"),
    Rule("plate", "车牌号（中国大陆）",
         re.compile(r"(?<![A-Za-z0-9\u4e00-\u9fff])[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼]"
                    r"[A-HJ-NP-Z](?:[A-HJ-NP-Z0-9]{5}|[A-HJ-NP-Z0-9]{6})[挂学警港澳]?(?![A-Za-z0-9])"),
         "medium", "《个人信息保护法》个人信息（车辆/行踪关联信息）", "mask"),
    Rule("private_ip", "内网 IP 地址",
         re.compile(r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"),
         "medium", "内网资产信息，对外分享会暴露网络拓扑", "mask"),
    Rule("internal_url", "内部域名 / 链接",
         re.compile(r"https?://[A-Za-z0-9.\-]+\.(?:internal|intranet|corp|local|oa)(?![a-z])[^\s，。；)）]*", re.IGNORECASE),
         "medium", "内网资产信息", "mask"),
]


def _overlaps(a: tuple, b: tuple) -> bool:
    return not (a[1] <= b[0] or b[1] <= a[0])


def scan_text(text: str, custom_terms: Optional[List[str]] = None) -> List[Finding]:
    """对 text 做规则扫描，返回不重叠的 Finding 列表（按出现位置排序）。

    占位区间用「按起点有序 + 二分查找」维护（已接受区间互不重叠），
    复杂度 O(n log n)，避免长文档下 O(n²) 卡顿。
    """
    if not text:
        return []
    taken_s: List[int] = []          # 已占用区间的起点（升序）
    taken_e: List[int] = []          # 与 taken_s 平行的终点
    findings: List[Finding] = []
    counter = 0

    def is_taken(s: int, e: int) -> bool:
        i = bisect.bisect_left(taken_s, e)   # 起点 < e 的区间个数
        return i > 0 and taken_e[i - 1] > s

    def add(ftype, label, s, e, raw, severity, basis, advice, note=""):
        nonlocal counter
        counter += 1
        findings.append(Finding(
            id=f"F{counter:02d}", type=ftype, label=label, start=s, end=e,
            text=raw, severity=severity, basis=basis, advice=advice, note=note,
        ))
        i = bisect.bisect_left(taken_s, s)
        taken_s.insert(i, s)
        taken_e.insert(i, e)

    for rule in RULES:
        for m in rule.pattern.finditer(text):
            s, e = m.span()
            raw = m.group(0)
            if rule.type == "cn_id":
                if not valid_cn_id(raw):
                    # 校验位不对：降级为低置信提示，避免误报淹没真阳性
                    if is_taken(s, e):
                        continue
                    add("cn_id_suspect", "疑似身份证号（校验位不符，需人工确认）", s, e, raw,
                        "low", "可能是形近数字串，也可能是错号", "review", note="校验位不符")
                    continue
            if rule.type == "bank_card":
                digits = re.sub(r"\D", "", raw)
                if not luhn_ok(digits):
                    continue  # Luhn 不过多半是普通长数字（订单号等），不报
            if rule.type == "uscc" and not valid_uscc(raw):
                continue  # 校验位不过的多半是普通编码/流水号，不报
            if is_taken(s, e):
                continue
            add(rule.type, rule.label, s, e, raw, rule.severity, rule.basis, rule.advice)

    # 自定义敏感词（用户自己给的内部代号 / 客户名 / 项目名）
    for term in (custom_terms or []):
        term = (term or "").strip()
        if len(term) < 2:
            continue
        for m in re.finditer(re.escape(term), text):
            s, e = m.span()
            if is_taken(s, e):
                continue
            add("custom_term", f"自定义敏感词「{term}」", s, e, m.group(0),
                "high", "用户声明的内部信息（未公开项目名/客户名/代号）", "token")

    findings.sort(key=lambda f: (f.start, -(f.end - f.start)))
    # 排序后重新编号，保证前端按出现顺序展示
    for i, f in enumerate(findings, 1):
        f.id = f"F{i:02d}"
    return findings


def risk_summary(findings: List[Finding]) -> dict:
    """汇总风险：等级 / 计数 / 一句话结论。"""
    high = sum(1 for f in findings if f.severity == "high")
    med = sum(1 for f in findings if f.severity == "medium")
    low = sum(1 for f in findings if f.severity == "low")
    if high:
        level, headline = "high", f"高风险：发现 {high} 处高敏内容，建议全部脱敏后再对外分享"
    elif med:
        level, headline = "medium", f"中风险：发现 {med} 处需处理的信息，建议逐条确认后分享"
    elif low:
        level, headline = "low", f"低风险：{low} 处疑似项，请人工确认是否为敏感信息"
    else:
        level, headline = "safe", "未发现规则内敏感信息（不代表绝对安全，请仍做人工复核）"
    return {"level": level, "high": high, "medium": med, "low": low, "total": len(findings), "headline": headline}
