# ShareGuard · 分享前隐私体检台（App + Agent）

> 先把要发出去的东西体检一遍，再分享。—— 本地离线运行，Agent 负责扫描与建议，人负责逐条确认。

## 这是什么

ShareGuard 是一个**本地网页 App + 审查 Agent**：把准备对外发出的周报、复盘、工单、笔记粘进来（或选文件载入，支持 `.txt/.md/.csv/.json/.log/.html/.docx`），Agent 会自动扫描其中的身份证号、手机号、银行卡、邮箱、护照号、车牌号、统一社会信用代码、内网 IP / 内网链接、API Key / 口令 / 私钥、以及你自定义的内部代号；逐条给出**处置建议 + 依据**，由你在界面上确认（占位符替换 / 打码 / 删除 / 保留），最后一键生成**脱敏副本**、一份可归档的**审计报告**和**改动对比**视图。

- 真实痛点：对外分享前靠肉眼逐行检查，漏一个手机号/密钥就是事故；通用大模型脱敏又要上传原文。
- 我们的做法：**数据不出本机**（只监听 127.0.0.1、无外部 CDN/请求），确定性规则引擎保证不胡编，Agent 只做"候选 + 建议"，**导出前必须人工确认**。
- 对应赛道：AICD Global Hackathon 2027「App + Agent」、魔搭 QwenPaw 共创·题 09「文档对外分享前的隐私检查」、Future AGI Hacks（Agent 可靠性）。

## 快速开始（Windows / macOS / Linux，只需 Python 3.10+，零第三方依赖）

```bash
cd ShareGuard
python -m shareguard.server            # 默认 http://127.0.0.1:8090
# 或指定端口
python -m shareguard.server 8091
```

Windows 也可以双击 `start.cmd`，Linux/macOS 用 `bash start.sh`。

打开浏览器访问 http://127.0.0.1:8090 ，然后：
1. 点「载入示例文档」（或粘贴自己的文本 / 选文件）；
2. 点「① 让 Agent 开始体检」，看 Agent 的 5 步轨迹与风险横幅；
3. 在「人工复核」区逐条确认处置方式（默认已按建议选好）；
4. 点「② 生成脱敏副本与审计报告」，切换「脱敏副本 / 审计报告 / 改动对比」标签，下载两个文件。

可选：勾选「启用本机语义提示（Ollama）」时，会调用本机 `http://127.0.0.1:11434` 上的 Ollama（默认模型 `qwen3.5:9b`，可用环境变量 `OLLAMA_MODEL` / `OLLAMA_BASE_URL` 覆盖）提示可能的内部代号 / 客户名；不可达时自动降级为纯规则模式，不会报错，也不会访问公网。

## 它能检出什么

| 类型 | 规则 | 严重级 | 默认处置 | 依据 |
|---|---|---|---|---|
| 居民身份证号（18 位） | 正则 + GB 11643 校验位；校验位不符降级为「疑似」提示 | 高/低 | 占位符替换 | 《个人信息保护法》第 28 条 敏感个人信息 |
| 银行卡号 | 16–19 位 + Luhn 校验 | 高 | 占位符替换 | 敏感个人信息（金融账户） |
| 手机号（中国大陆） | `1[3-9]` 11 位边界匹配 | 高 | 打码（前 3 后 4） | 个人信息 |
| 电子邮箱 | 标准邮箱格式 | 中 | 打码 | 个人信息 |
| 统一社会信用代码 | 18 位 + GB 32100 mod 31 校验 | 中 | 打码 | 可关联企业/组织主体 |
| 护照号（中国） | `E`+8 位 / `G`+8 位等旧新版格式 | 高 | 占位符替换 | 敏感个人信息（出入境证件） |
| 车牌号（中国大陆） | 省份简称 + 字母 + 5–6 位（含新能源/警学挂港澳） | 中 | 打码 | 个人信息（车辆/行踪关联） |
| 私钥 / 证书私钥块 | `-----BEGIN ... PRIVATE KEY-----` | 高 | 删除 | 密钥泄露即失守 |
| API Key / Token / JWT | `sk-` / `ghp_` / `AKIA` / `xox*` / `AIza` / JWT | 高 | 删除 | 凭据类敏感信息 |
| 口令 / 验证码字段 | `password=` `pwd:` `token=` 等赋值写法 | 高 | 删除 | 凭据类敏感信息 |
| 内网 IP | 10.x / 192.168.x / 172.16–31.x | 中 | 打码 | 内网资产信息 |
| 内网链接 | `*.internal` `*.corp` `*.local` `*.oa` `*.intranet` | 中 | 打码 | 内网资产信息 |
| 自定义敏感词 | 用户当场输入（内部代号/客户名），或在界面勾选语义提示由本机 Ollama 给出候选 | 高 | 占位符替换 | 用户声明 |

> 说明：全部为**本地确定性规则**，不会上传任何内容；规则会漏报（变形写法、语义型内部信息），所以界面始终提示「分享前再人工复核一遍」。

## Agent 工作流（5 步轨迹，可在界面回放）

1. `read_document`：统计字符 / 行数；
2. `semantic_hints`（可选）：本机 Ollama 给出语义候选，不可达则记录降级说明；
3. `scan_sensitive`：规则引擎扫描，返回带区间的命中项（不重叠、按出现顺序编号 F01…）；
4. `assess_risk`：汇总高/中/低计数，给出一句话风险结论；
5. `propose_plan`：为每条命中给出默认处置与依据，**状态停在「等待人工确认」**，不会自动导出。

人工在界面逐条确认（或改选「保留（需复核）」）后，`/api/redact` 才执行替换并生成审计报告（含处置统计、逐条明细、人工保留项记录、免责声明）。**人始终握有最终决定权**。

## 架构与目录

```
ShareGuard/
├── shareguard/
│   ├── detectors.py   # 规则引擎：校验位/Luhn/正则 + 自定义词；Finding 数据类 + 风险汇总
│   ├── redact.py      # 按人工决策替换，生成脱敏副本 + Markdown 审计报告
│   ├── agent.py       # 审查 Agent：5 步轨迹 + 可选本机 Ollama 语义提示
│   ├── server.py      # 标准库 http.server：/、/api/health、/api/review、/api/redact、/api/extract（仅 127.0.0.1）
│   ├── docx_reader.py # 纯标准库 .docx 文本提取（zipfile + ElementTree，带解压体积上限）
│   ├── cli.py         # 命令行入口（check，退出码 2/1/0，可写 out-dir，支持 .docx）
│   └── fi_adapter.py  # Future AGI 适配：fixture 评测、eval rows、guard_export 护栏、可选云端评估
├── web/index.html     # 单页控制台（无外部资源，原生 JS；?demo= 自动演示模式；含改动对比视图）
├── qwenpaw-skill/shareguard-privacy-check/  # QwenPaw Skill 包（SKILL.md、agent-card.json、scripts/）
├── tests/             # unittest：test_core(13)、test_extras(6)、test_security(15)、test_features(10)
├── examples/draft.md  # 示例文档
├── scripts/make_demo_video.py  # 截图+TTS→demo.mp4 合成脚本
├── docs/参赛说明.md、docs/路演稿_2分钟.md + docs/demo/ # 参赛文案、路演稿、90 秒分镜、截图与旁白素材
├── LICENSE            # MIT
├── demo.mp4           # 演示视频（约 52 秒，1080p）
├── start.cmd / start.sh
└── README.md
```

API（JSON）：
- `POST /api/review` `{text, doc_name?, custom_terms?: [], use_llm?: bool}` → `{findings, risk, steps, llm_note}`
- `POST /api/redact` `{text, doc_name?, findings, decisions: {F01:"token"|"mask"|"delete"|"keep"}}` → `{sanitized, report_md, stats}`（服务端会再校验命中区间与原文是否对得上，防篡改；`stats.skipped` 为对不上而被跳过的条数）
- `POST /api/extract` `{data_base64}`（.docx 文件内容，≤3MB）→ `{text, chars}`（本机解析，不落盘）

安全基线（v0.1 安全审查后加固）：
- 仅监听 `127.0.0.1`，并校验 `Host`（防 DNS rebinding）、`Origin`（防跨站 POST）、`Content-Type`（只收 `application/json`，不合法返回 415）；
- 响应带 `CSP`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；
- 上限：请求体 4MB、单次文本 50 万字符、单次 findings 2 万条；任何异常都返回 JSON 错误，不裸断连接；连接 30 秒读超时；
- 性能：区间占位用「有序区间 + 二分」，94 万字符 / 2 万处命中从 15.2s 降到 0.17s；报告行号一次预计算；
- 规则顺序：`access_code` 提前到手机号/邮箱之前，`password=13800138000` 整条按口令删除而不是只打码手机号；
- 审计报告对 label / basis / doc_name 做 Markdown 表格转义，非法严重级回退为「中」，防构造内容污染报告；
- 前端：体检后再改正文会立即禁用「生成脱敏副本」并提示重新体检，避免旧区间静默跳过造成漏脱敏。

## 测试

```bash
cd ShareGuard
python -m unittest discover -s tests -p "test_*.py" -v    # 44 个用例（核心 13 + CLI/FI 6 + 安全/性能 15 + 新规则/docx 10）
```

## 命令行（CLI）与 QwenPaw Skill

```bash
# 1) 命令行体检：打印命中清单；--out-dir 写出脱敏副本 + 审计报告 + findings.json
python -m shareguard.cli check examples/draft.md --terms 天枢计划,星海科技 --out-dir out
#    退出码：2=高风险 1=中风险 0=安全/低风险（便于脚本/CI 判断）
#    人工保留某项：--keep F01     自定义处置：--decisions {"F01":"mask"}

# 2) QwenPaw Skill 包（qwenpaw-skill/shareguard-privacy-check/：SKILL.md + agent-card.json + scripts/）
python qwenpaw-skill/shareguard-privacy-check/scripts/shareguard_check.py examples/draft.md --out-dir out
```

QwenPaw Skill 包用于魔搭 QwenPaw 共创大赛「Agent Card 共创 · 题 09 文档对外分享前的隐私检查」；发布与安装方式见 `qwenpaw-skill/shareguard-privacy-check/README.md`（`modelscope agent install -r bpdmtcc/shareguard-privacy-check`，需用户本人登录上传）。

## Future AGI 适配层（Agent 可靠性）

```bash
python -m shareguard.fi_adapter selftest   # 5 个带标注样例：precision/recall/F1 + 脱敏后零明文残留
python -m shareguard.fi_adapter rows       # 转成通用评测行（input/output/expected），可喂 Future AGI Evaluate
python -m shareguard.fi_adapter cloud      # 可选：配置 FI_API_KEY / FI_SECRET_KEY + ai-evaluation SDK 后调云端评估；否则自动降级
```

- `shareguard/fi_adapter.py` 还提供 `guard_export()` 护栏（未人工确认不得导出），以及可复现的标注样例集；
- 未安装 SDK / 未配密钥时一切照常本地运行（实测 `precision=1.0, recall=1.0, redaction_leaks=0`）。

## 演示视频

`demo.mp4`（1920×1080，30fps，约 52 秒，含中文旁白与字幕）：真实界面截图（Chrome 无头打开 `?demo=sample|review|report` 自动演示模式）+ TTS 旁白，由 `scripts/make_demo_video.py` 可复现生成。仓库：`https://github.com/bpdmt/ShareGuard`。

## 负责任 AI 设计

- **本地优先**：默认不联网、不调外部 API，原文只在本机内存里处理；页面不加载任何外部资源。
- **人机边界清晰**：Agent 产出的是"候选 + 建议"，导出动作必须由人点确认；「保留」项会在报告里单独列出并要求复核。
- **可解释**：每条命中给出类型、位置（Lx:Cy）、原文预览（仅打码后）、依据、处置方式。
- **不夸大**：界面与报告都写明"规则可能漏报，结论不构成法律意见"。
- **可审计**：报告记录时间、文档名、处置统计与逐条明细，可归档。

## 已知限制与路线图

- 目前支持纯文本（.txt/.md/.csv/.json/.log/.html 按文本读入）；.docx/.pdf 解析、图片 OCR 在路线图中（需引入本地解析库）。
- 语义型敏感内容（如未公开的项目代号）依赖自定义词或本机 Ollama 提示，规则引擎无法保证召回。
- 不支持多人协作 / 账本；所有处理都是单次会话内存态。
- 路线图：批量体检、历史报告对比、导出脱敏前后 diff、可配置规则开关。

—— License: MIT
