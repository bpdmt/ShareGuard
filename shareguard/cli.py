"""ShareGuard 命令行入口（供脚本 / QwenPaw Skill / 自动化调用）。

用法：
  python -m shareguard.cli check draft.md                         # 只体检，打印命中
  python -m shareguard.cli check draft.md --terms 天枢计划,星海科技
  python -m shareguard.cli check draft.md --out-dir out/         # 写 sanitized.md + report.md + findings.json
  python -m shareguard.cli check draft.md --keep F04,F07          # 指定的命中项按「保留」处理（需人工复核）
  python -m shareguard.cli check draft.md --decisions {"F01":"mask"}
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import run_review
from .detectors import Finding
from .docx_reader import load_any_text
from .redact import apply_decisions


def _load_text(path: str) -> str:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"找不到文件：{path}")
    try:
        return load_any_text(p)
    except ValueError as exc:
        raise SystemExit(f"读取失败：{exc}") from exc


def cmd_check(args) -> int:
    text = _load_text(args.file)
    terms = [t.strip() for t in (args.terms or "").replace("，", ",").split(",") if t.strip()]
    res = run_review(text, custom_terms=terms, doc_name=Path(args.file).name, use_llm=args.llm)
    findings = [Finding(**d) for d in res["findings"]]
    decisions = {f.id: f.advice for f in findings}
    for fid in (args.keep or "").replace("，", ",").split(","):
        fid = fid.strip()
        if fid:
            decisions[fid] = "keep"
    if args.decisions:
        try:
            decisions.update(json.loads(args.decisions))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"--decisions 需为 JSON 对象：{exc}")

    out = apply_decisions(text, findings, decisions, doc_name=Path(args.file).name,
                          meta={"purpose": "对外分享前体检"})

    # 终端可读输出
    print(f"== ShareGuard 体检：{Path(args.file).name} ==")
    print(res["risk"]["headline"])
    for f in findings:
        print(f"  {f.id} [{f.severity}] {f.label} @ {f.start}-{f.end} -> {decisions[f.id]} | {f.basis}")
    st = out["stats"]
    print(f"-- 处置：token={st['token']} mask={st['mask']} delete={st['delete']} keep={st['keep']} "
          f"({st['chars_before']} -> {st['chars_after']} 字符)")

    if args.out_dir:
        od = Path(args.out_dir)
        od.mkdir(parents=True, exist_ok=True)
        stem = Path(args.file).stem
        (od / f"{stem}.sanitized.md").write_text(out["sanitized"], encoding="utf-8")
        (od / f"{stem}.report.md").write_text(out["report_md"], encoding="utf-8")
        (od / f"{stem}.findings.json").write_text(
            json.dumps({"doc_name": res["doc_name"], "risk": res["risk"], "findings": res["findings"],
                        "decisions": decisions, "stats": st, "steps": res["steps"]},
                       ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"-- 已写出：{od / (stem + '.sanitized.md')}、{stem}.report.md、{stem}.findings.json")

    if args.json:
        print(json.dumps({"risk": res["risk"], "stats": st, "findings": res["findings"]},
                         ensure_ascii=False))
    # 退出码：高风险 2 / 中风险 1 / 安全或低 0（方便脚本/CI 判断）
    level = res["risk"]["level"]
    return 2 if level == "high" else 1 if level == "medium" else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="shareguard", description="ShareGuard 分享前隐私体检台 CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="体检一份文本文件")
    c.add_argument("file")
    c.add_argument("--terms", default="", help="自定义敏感词，逗号分隔")
    c.add_argument("--keep", default="", help="按「保留」处理的命中编号，逗号分隔，如 F04,F07")
    c.add_argument("--decisions", default="", help='JSON 对象，如 {"F01":"mask"}')
    c.add_argument("--out-dir", default="", help="写出 sanitized/report/findings 的目录")
    c.add_argument("--llm", action="store_true", help="尝试用本机 Ollama 做语义提示（不可达自动降级）")
    c.add_argument("--json", action="store_true", help="额外打印一行 JSON")
    c.set_defaults(func=cmd_check)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
