# QwenPaw Agent Card / Skill 包：shareguard-privacy-check

这是 ShareGuard 的 QwenPaw Skill 形态，用于 QwenPaw 开发大赛「Agent Card 共创 · 自主命题」赛道（题 09：文档对外分享前的隐私检查）。

## 包结构

```
shareguard-privacy-check/
├── SKILL.md                  # QwenPaw Skill 入口（YAML front matter + 使用说明 + 规则）
├── agent-card.json           # Agent Card 元数据（名称/描述/版本/输入输出/技能）
└── scripts/shareguard_check.py  # Skill 调用入口 → shareguard.cli check
```

## 本地验证（不需要 QwenPaw 也能测）

```bash
# 在 ShareGuard 仓库根目录
python qwenpaw-skill/shareguard-privacy-check/scripts/shareguard_check.py examples/draft.md --out-dir out
# 期望：打印命中清单；out/ 下生成 draft.sanitized.md、draft.report.md、draft.findings.json
```

## 发布到 ModelScope AgentHub（需用户本人操作：登录 modelscope 账号）

参考同赛道参赛者的安装方式（`modelscope agent install -r <namespace>/<agent>` + `qwenpaw tui --agent <agent>`），
把本目录（`shareguard-privacy-check/`）作为 Agent Card 上传到魔搭 AgentHub（命名空间 `bpdmtcc`）后即可：

```bash
modelscope agent install -r bpdmtcc/shareguard-privacy-check
qwenpaw tui --agent shareguard-privacy-check
```

> 提交截止：2027-01-12 23:59；需同时交演示视频 + 代码仓库链接（`https://github.com/bpdmt/ShareGuard`）。
> 上传时若 AgentHub 要求补字段，以平台页面为准；本目录的 `SKILL.md` + `agent-card.json` 是通用最小集。
