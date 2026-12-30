#!/usr/bin/env python3
"""QwenPaw Skill 入口：调用 ShareGuard CLI 做体检。

定位：从本技能目录（qwenpaw-skill/shareguard-privacy-check/scripts/）向上找到仓库根，
把 ShareGuard 仓库加入 sys.path 后调用 shareguard.cli.main。
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
# 依次尝试：技能目录的 ../../..（仓库根）→ 环境变量 SHAREGUARD_HOME → 当前工作目录
candidates = [HERE.parents[3] if len(HERE.parents) > 3 else HERE.parent, Path.cwd()]
root = None
for c in candidates:
    if (c / "shareguard" / "cli.py").exists():
        root = c
        break
if root is None:
    sys.stderr.write("找不到 ShareGuard 仓库（shareguard/cli.py）。请先 pip 安装或设置工作目录到仓库根。\n")
    sys.exit(1)

sys.path.insert(0, str(root))
from shareguard.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["check"] + sys.argv[1:]))
