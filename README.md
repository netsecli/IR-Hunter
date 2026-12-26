# 猎影 · IR-Hunter

面向应急响应工程师 / SOC 值守的**网络安全自动化应急响应平台**：从接警、现场排查、证据链与结论，到六章报告的完整闭环。

- 公开源码版本：**v1.6.6**（Linux 容器版）
- 仓库：[netsecli/IR-Hunter](https://github.com/netsecli/IR-Hunter)
- 产品定位与设计：[PRODUCT.md](PRODUCT.md) · [DESIGN.md](DESIGN.md)

> 仅用于已获得授权的资产。请遵守所在组织的安全合规要求与 [LICENSE](LICENSE)。

## 平台 Web 页面

暗 / 亮双主题、中 / 英双语，1600×1000 桌面视口如下（截图中的靶机地址、账号等做了展示脱敏）。

![工作台](docs/screenshots/01-workbench-dark.png)

**研判明细 · 案件简报**（暗 / 浅）：

| 暗色 | 浅色 |
|---|---|
| ![案件简报](docs/screenshots/02-case-brief-dark.png) | ![案件简报浅色](docs/screenshots/06-case-brief-light.png) |

**结论与覆盖**：结论三态（已证实 / 高度可疑 / 待验证）可点击并按状态筛选；覆盖账本按已读 / 部分读 / 已放弃分色。

| 三态筛选 | 覆盖账本 |
|---|---|
| ![结论三态筛选](docs/screenshots/03-claims-confirmed.png) | ![覆盖账本](docs/screenshots/04-coverage-colors.png) |

**高危执行审批**：页内弹窗填写申请事由，提交后需另一名成员批准。

![申请高危执行审批](docs/screenshots/05-approval-modal.png)

## 核心能力

- **8 阶段应急响应流程**：环境检查 → 工具试跑 → 方案确认 → 判定依据 → 现场取证 → 证据比对 → 攻击链路 → 交付检验。
- **双目标机采集**：Linux 走 SSH、Windows 走 WinRM/vmrun；凭据管理、连通性测试、口令保存状态，界面统一称「登录账号」。
- **模型 BYOK**：OpenAI 兼容接口；模型自检；模型不可用时仍可查看案件与产物。
- **结论必须挂证据**：结论三态（已证实 / 高度可疑 / 待验证）；已证实必须有引用；覆盖账本 16 个关注面；未决项不允许收口。
- **六章报告同源**：网页研判报告与 Word 报告共用同一份报告模型（事件概述 / 应急响应过程 / 影响评估 / 安全建议与改进措施 / 结论 / 附件），支持报告版本对比与攻击链路 SVG。
- **多用户 RBAC**：管理员 / 案件负责人 / 分析师 / 只读 / 审计员；登录图形验证码、哈希链审计日志、API 密钥、API 文档、凭据管理。
- **第三方 API**：`/api/v1/*`（Bearer Key）；SOAR 告警入站（`POST /api/v1/alerts`，按 `(source, alert_id)` 幂等）。
- **界面**：暗 / 亮双主题，中 / 英双语；≤900 抽屉导航，≤600 密集表卡片化；结论、覆盖账本、应急流程等状态颜色语义区分。

## 架构与目录

| 目录 | 内容 |
|---|---|
| `app/` | 平台本体：`ir_ui.py`（HTTP/WebUI API）、单文件 `ui.html`、`auth_layer.py`、`ir_agent.py`、`ir_report_model.py`、`ir_report_docx.py`、`ir_toolclient.py`、告警存储等 |
| `gate_proto/` · `mcp_proto/` · `modelcfg_proto/` | 交付门禁与报告模型、MCP 工具服务、模型配置模块 |
| `tools/kit-patches/` · `tools/toolsvc/` | 采集脚本补丁（SSH/WinRM、Windows 采集、evtlog）与工具容器服务入口 |
| `release/VERSION` | 当前版本 |
| `release/qa/` | 本快照包含 3 个可离线运行的静态自检脚本 |
| `Dockerfile` · `Dockerfile.ps7` · `Dockerfile.tools` | 基础镜像、带 PowerShell 7 的平台镜像、工具镜像 |

**数据与密钥不进入镜像**：运行时数据在 `/data`，案件在 `/cases`；口令只存哈希。配置应落在 `/data` 持久卷，不得写进镜像层。

## 快速开始

### 预构建镜像（GHCR，推荐）

`ash
docker pull ghcr.io/netsecli/irhunter:1.6.6
docker pull ghcr.io/netsecli/irhunter-tools:1.6.6
`

latest 同步指向最新版本（v1.6.6）。镜像由 GitHub Actions（.github/workflows/publish-ghcr.yml）从本仓库源码构建并公开，可匿名拉取。

离线镜像包也可从 [GitHub Release v1.6.6](https://github.com/netsecli/IR-Hunter/releases/tag/v1.6.6) 下载（irhunter-1.6.6-linux.tar.gz、irhunter-tools-1.6.6.tar.gz、SHA256SUMS），下载后 docker load -i <file>。
### 容器（正式运行形态）

镜像入口：

```bash
python /app/app/ir_ui.py --host 0.0.0.0 --port 8765 \
  --cases-root /cases --auth on --auth-init-admin <管理员>
```

首次启动用环境变量 `IR_HUNTER_INIT_PASSWORD` 传入初始口令（不写文件、不进命令行）；之后通过登录页进入。绑非回环地址必须 `--auth on`；绑 `127.0.0.1` 可使用单机免登录模式。

> 本仓库已包含 `release/build/vendor/ir-kit-work/` 工具链，可直接作为 Docker 构建上下文；按 `Dockerfile` → `Dockerfile.ps7` → `Dockerfile.tools` 的顺序构建。

常用环境变量：

- `IR_HUNTER_DB`：任务/审计数据库路径（默认 `/data/irhunter.db`）
- `IR_HUNTER_CASES_ROOT`：案件根目录（默认 `/cases`）
- `IR_HUNTER_AUTH_DIR`：鉴权目录（默认 `/data/auth`）
- `IR_HUNTER_CONFIG_DIR`：配置目录（默认 `/data/model`）
- `IR_HUNTER_ALERT_DB`：告警 PostgreSQL DSN
- `IR_HUNTER_INIT_PASSWORD`：仅首次初始化管理员时使用
- `IR_HUNTER_CAPTCHA=off` / `IR_HUNTER_CAPTCHA_TEST_ANSWER=1`：**仅自动化测试实例**使用；生产请勿设置

### 静态自检（无需启动服务）

```bash
python3 release/qa/test_ui_features.py --file app/ui.html   # 期望 pass=196 fail=0 RESULT=PASS
python3 release/qa/test_i18n_snapshot.py --file app/ui.html  # 期望 I18N_GATE: PASS=YES
python3 release/qa/test_captcha.py                           # 期望 pass=12 fail=0 RESULT=PASS
```

## 安全与授权

- 本项目只允许用于**已获得明确授权**的资产，禁止未授权扫描、测试或处置。
- 高危执行类工具需通过第二人审批；审批通过后按授权范围执行。
- 登录验证码是 5×7 点阵字形，用于交互式人机验证，**不承诺抗 OCR**。
- 请勿把 `IR_HUNTER_CAPTCHA=off` 或 `IR_HUNTER_CAPTCHA_TEST_ANSWER=1` 用于生产环境。

## 许可

本项目采用 **Apache License 2.0** 授权，全文见 [LICENSE](LICENSE)；署名与第三方声明见 [NOTICE.md](NOTICE.md)。再分发或引用时请保留 `LICENSE`、`NOTICE.md`、作者署名「安全孺子牛」及版本号。

## 公开快照说明

本仓库由内部 v1.6.6 源码树导出，包含核心源码、容器构建文件、工具服务、采集补丁、`release/build/vendor/ir-kit-work/` 工具链与 3 个静态自检脚本。**不包含**：`/cases` 与 `/data` 运行数据、凭据/密钥、内部 STATE 与验收记录、历史测试快照、内网环境说明。
