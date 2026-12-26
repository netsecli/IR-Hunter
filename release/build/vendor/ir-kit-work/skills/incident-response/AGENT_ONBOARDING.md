# 其他 Agent 接入契约（AGENT ONBOARDING）

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

**这页是写给「调用本专家包的 agent」看的，不是写给最终客户看的。**

> **★ 本文件在包内有两处，逐字节一致**：包根 `AGENT_ONBOARDING.md`（首次接入时最容易被扫到）
> 与 `skills/incident-response/AGENT_ONBOARDING.md`（随技能一起被加载）。
> 改一处必须同步另一处 —— `scripts/capability_smoke.py` 的 **SM-12** 会逐字节比对，不一致即 FAIL。
> 这不是洁癖：**同一份内容抄两处、又没有机器断言，必然漂移**（本包在 README 计数上栽过多次）。

如果你只读了 `SKILL.md` 的目录、凭经验写了份报告就交出去 —— 请先回到这一页。
下面三步是**开工动作**，不是"建议阅读"。

---

## 零、为什么有这一页（三次真实故障）

| 现象 | 真因 | 现在的对策 |
|:--|:--|:--|
| agent 只读框架，没跑过任何判据检索就出结论 | 「请先熟悉能力」写在文档里，**没有任何东西会执行它** | 开工跑 `capability_smoke.py`，把**能力指纹**抄进回复 |
| 报告交的是 Markdown，不是 Word | 包内 `report_gate.py` 有 **G-11/G-12 docx 门禁**，但**没有 md→docx 生成器**，输出规范也没写交付格式 | 新增 `report_to_docx.py`；`SKILL.md` 输出规范写明「正式报告必须 .docx」 |
| agent 报「环境不支持」，实际只是没装工具 | 前提条件散落在多个文档，没有机器可判的清单 | 新增 `env_probe.py`，三档分级 + 缺什么影响哪条能力 |

★ 一句话：**能跑的检查才会被执行；写进规范但不落成动作的约束，等于没有。**

---

## 一、开工动作（第一轮回复里就要做完）

> **★ 第 0 步 · Linux 落包必做（v2.10.90 新增，漏了后面全白跑）**
> 用标准库 `python3 -m zipfile -e` 解压、或从 Windows 拷到 Linux 时，
> **zip 内的 0755 不会变成执行位** —— 实测 `bin/linir` 与全部 `.sh` 落成 644，
> `./bin/linir` 直接 `Permission denied (rc=126)`，Linux 侧三维分诊与所有采集脚本当场失效。
>
> ```bash
> cd <L3>/skills/incident-response && chmod +x bin/linir scripts/*.sh
> ```
>
> `env_probe.py` 的 **PKG-EXECBIT** 与冒烟 **SM-13** 会把这项判成 REQUIRED FAIL 并给出同一条命令；
> 按输出补齐即可。★ **不要把「脚本没跑起来」说成「环境不支持」** —— 前者能修，后者只能标注未覆盖。

```bash
# 1) 环境前提：能不能干，缺什么，缺了影响哪条能力
python scripts/env_probe.py

# 2) 冒烟自证：包里的能力是不是真的活着（8 条关键用例，约 5 秒）
python scripts/capability_smoke.py --quick

# 3) 把指纹抄进回复
#    ⇒ 全部通过（8/8）· 能力指纹 4f7adc70ee45b1ae
```

| 命令 | 什么时候跑 | 跑不通怎么办 |
|:--|:--|:--|
| `env_probe.py` | 每次换机器 / 换宿主 agent / 第一次接活 | `REQUIRED` 不通过 ⇒ **不能开工**，按输出的「处置」列修；`RECOMMENDED` 缺失 ⇒ 可以开工，但**对应能力必须在报告里标注「未覆盖」** |
| `capability_smoke.py --quick` | 每次接活 | 退码 6 ⇒ 先修再开工。**不要把「脚本没跑起来」说成「环境不支持」** —— 前者能修，后者只能如实标注 |

> `--quick` 只跑 9 条关键用例（约 5 秒）；交报告前建议跑**全量 14 条**（指纹 `1f3bb51ad69fa061`），全量才含 SM-04/06/09/10/11 这些慢用例。

---

## 二、能力地图（18 个能力域 · 入口命令 · 最小验证动作）

**用法**：先按「现场怎么问」找到行，再跑「入口命令」。
不要试图读完 `references/`；每个能力域都有**一条命令**能把你带到正确位置。

| # | 能力域 | 现场怎么问 | 入口命令 | 深读（按需，别整读） |
|:--|:--|:--|:--|:--|
| 1 | 主机取证与分诊 | 「服务器被入侵了」「先采什么」 | `bash scripts/01-triage.sh /tmp/ir_out` | `references/linux-ir-checklist.md` `references/evidence-collection.md` |
| 2 | 攻击路径还原 | 「攻击者怎么进来的」 | `python scripts/attack_path_diagram.py --help` | `references/attack-chain-mapping.md` `templates/attack-chain-diagram.md` |
| 3 | 事件定级与影响面 | 「这算几级」「影响多大」 | —（流程题，读手册） | `references/ir-program-and-reporting.md` |
| 4 | 处置与加固 | 「怎么清、怎么加固」 | `python scripts/advice_evidence_check.py <报告>` | `references/persistence-write-verification.md` `templates/remediation-change-template.md` |
| 5 | 体系与复盘 | 「帮我出个复盘报告」 | — | `references/ir-program-and-reporting.md` `templates/improvement-tracker-template.md` |
| 6 | 内存取证与符号表 | 「内存镜像怎么分析」 | `python scripts/10-lime-inspect.py <镜像>` | `references/cross-kernel-isf-and-memory-analysis.md` `references/offline-ir-playbook.md` |
| 7 | 国产化 / 云原生 | 「麒麟被入侵」「K8s 集群」 | `bash scripts/06-kysec-trust.sh` / `bash scripts/ir_k8s_controlplane_profile.sh` | `references/kylin-kysec-and-cloudnative-forensics.md` `references/k8s-*.md` |
| 8 | 攻击链端到端验证 | 「这个检测真能发现吗」 | —（实验设计，读手册） | `references/attack-chain-live-validation.md` |
| 9 | 分诊工具采信边界 | 「LinIR 打了 100 分要紧吗」 | `bash scripts/08-linir-triage.sh` | `references/linir-three-state-triage.md` |
| 10 | 离线工具包自举 | 「断网了怎么取证」 | —（构建指南） | `references/ir-kit-bootstrap.md` `references/offline-ir-playbook.md` |
| 11 | Windows 持久化 | 「Windows 有没有后门」 | `powershell scripts/ir_persist_collect.ps1` | `references/windows-persistence-triage.md` |
| 12 | 报告与外部资料 | 「怎么写报告」「这份资料能用吗」 | `python scripts/report_to_docx.py <报告.md>` | `references/ir-program-and-reporting.md` `references/external-knowledge-intake.md` |
| 13 | 持久化写入式验证 | 「怎么证明检测生效」 | `powershell scripts/ir_persist_write_verify.ps1` | `references/persistence-write-verification.md` |
| 14 | 恶意样本转交 | 「样本要不要反编译」 | —（边界题） | `references/malware-handoff.md` |
| 15 | Web 取证与勒索 | 「网站被挂马」「中了勒索」 | `python scripts/case_route.py --symptom "<原话>"` | `references/web-security-forensics.md` `references/ransomware-response.md` |
| 16 | 域控 / AD 取证 | 「域控被拿了」 | `python scripts/case_route.py --symptom "域控"` | `references/ad-forensics.md` |
| 17 | 能力边界声明 | 「这个能做吗」 | `python scripts/case_route.py --list` | `references/capability-boundaries.md` `references/known-limits.md` |
| 18 | **报告交付（Word）** | 「出份报告」 | `python scripts/report_to_docx.py <报告.md>` | `templates/incident-report-template.md` |

### 取用的两级深度（先摘要、后全文）

```bash
# ① 先花 260 字节看摘要，判断相不相关
python scripts/judgment_search.py "V-726"
# ② 只对相关的那 2~3 条取全文（单条约 2~3 KB）
grep -A 60 "^### V-726" references/field-verified-baseline.md
```

★ 三个大文件**禁止整读**：`field-verified-baseline.md`（3.4 MB）、
`capability-boundaries.md`（825 KB）、`judgment-index.md`（426 KB）。
整读一次索引要 142 KB，且拿不到任何可执行步骤；按需取用一次约 8 KB。

---

## 三、报告交付形态（硬规则）

### 3.1 正式报告**必须**交付 `.docx`

Markdown 只作为中间稿。交付前转换：

```bash
python scripts/report_to_docx.py 报告.md -o 交付/应急响应报告.docx \
       --title "XX 单位入侵事件应急响应报告" --author "应急响应组"
```

生成器会自动：① 把引用的 SVG 图源按 `报告名.svg` 落到同目录（报告门禁 G-12 要求）；
② 做 OOXML 结构反解校验（部件齐全 / XML 可解析 / 关系 id 无悬空 / **子元素顺序合规**）。

### 3.2 交付前必跑报告门禁

> ★ **v2.10.91 交付总闸**：`report_to_docx.py` 生成 Word 后会**自动调用**
> `python scripts/delivery_gate.py <现场证据目录>`（真调 `report_gate.py`、写 `gate_result.json`），
> 退 0 才允许交付；缺攻击链图 / 图无连线 / 门禁 HARD FAIL 一律拦下。
> 全场景断链排查与挂点表见 `references/delivery-chain-gate.md`。

```bash
python scripts/delivery_gate.py 交付
```

| 退码 | 含义 | 动作 |
|:--:|:--|:--|
| 0 | 通过（可能有 WARN） | 可交付 |
| 4 | 不通过 | **不得交付**，按输出的 FAIL 逐条补 |

**HARD 项**：G-11 docx 必须真嵌图（`word/media` 非空 + `<w:drawing>` ≥1）；
G-12 同目录必须有本报告专属 SVG 图源，且图内 ≥3 个时间戳、≥4 个文本节点、**≥3 条链路连线**（v2.10.91：只数文字会放行孤立方框）。

### 3.3 宿主有 docx 技能时

如果当前宿主提供 docx/office 类技能（如 WorkBuddy 的 `workbuddy-docx`），
可以用它做高级排版；但**仍须过 G-11/G-12**，且排版质量不能替代门的检查。
没有该技能时一律用 `report_to_docx.py`，**不要因此交 Markdown**。

### 3.4 版式模板：默认就用包内通用模板，不要等客户模板

`templates/incident-report-template.md` 就是**标准通用版式**（摘要一页纸 / 接报六要素与授权边界 /
时间线 / 攻击链与 TTP / 影响面 / 处置记录 / 改进项 / 附录证据清单）。
**拿到报告任务直接按它填，不要因为"客户没给模板"就卡住或改交 Markdown。**

- 客户另有强制模板时再按其样式适配 —— 那是**可选项，不是前置条件**；
- 无论用哪套版式，`report_gate.py` 的 G-11/G-12 都照常适用（图与图源是硬要求）。

---

## 四、能力自证清单（交付前逐项打勾）

- [ ] `env_probe.py` 已跑，`REQUIRED` 全通过，`RECOMMENDED` 缺失项已记入报告「未覆盖」
- [ ] `capability_smoke.py` 全绿，**能力指纹**已抄进报告附录
- [ ] 每条判断都标了置信度（【已证实】/【高度可疑】/【待验证】）
- [ ] 报告里引用的 V / A 编号，都是**检索出来**的，不是凭印象写的
- [ ] 加固建议每条都挂了判据号（`advice_evidence_check.py` 通过）
- [ ] 报告已转 `.docx`，`report_gate.py` 退 0
- [ ] 时间线、资产清单、IOC、处置动作均为表格
- [ ] 报告末尾有出处标识（版本号 = 当前包版本，不得沿用旧版号）

---

## 五、四条禁令

1. **不许只读框架就下结论** —— 没跑过 `judgment_search.py` / `case_route.py`，
   你说的「本包支持 X」就是猜测。
2. **不许整读三大文件** —— 读不进来，也拿不到可执行步骤。
3. **不许编造脚本名与参数** —— 命令必须能在 `scripts/` 里找到；不确定就跑 `--help`。
4. **不许把「没跑」说成「环境不支持」** —— 前者是没做，后者是有边界，两者在报告里的写法完全不同。

---

## 六、和其余入口的关系

| 文件 | 给谁看 | 什么时候读 |
|:--|:--|:--|
| 本文件 `AGENT_ONBOARDING.md` | **调用本包的 agent** | 开工第一份 |
| `SKILL.md` | 双方 | 找方法论与铁律 |
| `FIRST_RUN.md` | 客户侧使用者 | 解压后自检 |
| `references/prerequisites.md` | 使用者 / 运维 | 装环境、查依赖 |
| `RESOURCE-INDEX.md` | 双方 | 查某个文件是干什么的 |
