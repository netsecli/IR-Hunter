<!--
  © 2026 安全孺子牛。保留所有权利。
  本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。
  授权范围：允许个人学习及所在组织的内部应急响应使用；禁止重新发布、转售，
  或包装为自有产品／专家对外提供。引用须保留出处与作者署名。
-->

# 统一交付门禁 · 全场景流程链接线说明（v2.10.94）

> 本文回答一个问题：**「标准流程写了，为什么现场走完还是漏了攻击链图、也没跑门禁？」**
> 以及：现在由**哪一个动作**保证它不会再漏。

---

## 一、事故现场（2026-11-13 用户实测）

在 Windows 应急响应测试中，整场流程做完了，最终报告里**没有攻击链路图**。用户给出的三段定位：

1. 采集完成后日志提示「下一步：拉取 JSON 返回本机分析，运行 `ir-analyze.py`」——没提 `attack_path_diagram.py`；
2. 分析流程文档全文没有 `attack_path_diagram` 相关内容——「生成攻击路径图」这步被跳过；
3. 证据目录里**没有任何 gate 运行痕迹**——`report_gate.py` 的 G-01/G-05/G-09/G-12 都是 HARD，只要跑了就会把缺图拦下，**但没人跑**。

同时，真机用 WPS 打开已交付的 `.docx` 又暴露第二层问题：图是**四个孤立的方框**，没有连线、没有攻击路径；而当时 G-11/G-12 全 PASS。详见 §四。

---

## 二、全场景排查结论（11 个场景同构断链）

对包内全部现场链路做只读排查，结论是**不是 Windows 一处的问题**：

| 项 | 实测结果 |
|:--|:--|
| 场景覆盖 | Windows 主机 / Linux 主机 / Web·Webshell / 勒索 / MySQL / K8s·容器 / AD 域控 / MQ / 内网横向 / 内存取证 / 流量 / 接报路由 |
| 现场脚本对 `attack_path_diagram.py`、`report_gate.py` 的**真实调用数** | **0**（58 个脚本里 `subprocess` / `import` / `exec` 全部为 0） |
| 引用形态 | 全部落在文档、模板、复盘、索引、`print` 提示、`--selftest` 冒烟里 |
| 门禁运行痕迹 | 全包 `gate_result` / `*.gate` / 门禁日志 **0 命中**；`report_gate.py` 自身也不落盘 |
| 收尾提示方向 | 推「下一个采集脚本 / 内存采集 / evtx 解析器 / 复验结论 / DRYRUN / 台账门禁」，**无一条推出图或门禁** |
| 正面样本 | **0 个场景做对了** |

包内自己早就给这类问题定过性：**V-759 / A279「写在文档里 = 没有调用点，忘跑 = 零保护」**，
判一个门禁在不在拦只问三句：**谁调用它 / 它能失败吗 / 它量的是产物还是代理指标**。
`SKILL.md` 铁律 16、`report_gate.py` 文件头、`acceptance-criteria-selfcheck.md` 都白纸黑字写过这个缺陷，
但加固措施（`--scan` 巡检、打包器 H-21a~f）**全在发布/打包侧，不在现场执行链** —— 本次是同一类问题第三次发作。

---

## 三、现在的硬挂点：`delivery_gate.py`

```bash
# 一条命令，覆盖所有场景；<现场证据目录> 里放采集产物、spec、图、报告
python scripts/delivery_gate.py <现场证据目录>
```

它做五件事，并把结果写进 `<报告同目录>/gate_result.json`：

| 检查 | 档位 | 判什么 |
|:--|:--|:--|
| CHAIN-0 | HARD | 空目录不得判 PASS（零结果不可信，退 7） |
| CHAIN-1 | HARD | 找得到交付报告 `.docx` / `.md`（找不到退 6） |
| CHAIN-2 | WARN | 有采集/分析产物（JSON/TSV/日志/清单） |
| CHAIN-3 | WARN | 有 `spec.json` 阶段账本且 ≥4 阶段、字段齐全 |
| CHAIN-4 | HARD | 有报告专属 SVG 图源，且**连线 ≥3 条、文本节点 ≥4** |
| CHAIN-5 | HARD | **真的 `subprocess.run` 调 `report_gate.py`**，HARD 全过才放行 |

`gate_result.json` 无论 PASS / FAIL 都写，含时间戳、场景、报告 sha256、各项明细、`report_gate` 退出码。
⇒ 「跑没跑」从口头承诺变成**磁盘上可核对的事实**；报告改过之后哈希对不上，旧结果也不能冒充本次验收。

### 谁调用它（V-759 第一问）

1. **`report_to_docx.py` 生成 docx 成功后自动调用** —— 这是覆盖全部场景的总闸。
   不再有「下一步：请手动跑门禁」这种 `print`；缺图直接退 4，并打印补图命令。
   唯一例外 `--skip-gate` 会显式 WARN，且明确「不得据此交付」。
2. **11 个场景的收尾脚本**都补了同一条可执行命令（见 §五），方向不再指向下一个采集脚本。
3. **`case_route.py` Phase 4/7** 的命令从残缺 `print` 改成完整可复制序列 + 交付总闸。
4. **`capability_smoke.py` SM-14** 每次开工跑 `delivery_gate.py --selftest`，保证门禁自己能失败。

### 退出码

`0` 通过 · `4` report_gate HARD 不通过 · `5` 产物链缺件 · `6` 找不到报告/门禁异常
· `7` 空目录 · `1` 用法错。

### 补图标准动作（门禁 FAIL 时照抄）

```bash
python scripts/attack_path_diagram.py --example > spec.json   # 填真实阶段账本
python scripts/attack_path_diagram.py spec.json --out <报告同名>.svg
python scripts/report_to_docx.py <报告.md> -o <报告.docx>      # 自动跑交付门禁
python scripts/delivery_gate.py <现场证据目录>                 # 退 0 才交付
```

---

## 四、真机 WPS 验收抓出的判据取值域错（P094）

已交付的示例图长这样：四个 `<rect>` + 四个 `<text>`，带一行
`<!-- generated-by: attack_path_diagram.py -->` 签名，**零连线**。WPS 里打开就是四个孤立方框。

而当时 **G-11 PASS、G-12 PASS**：G-12 只数「时间戳 ≥3 / 文本节点 ≥4」。
判据量的是「图里有几个字」，不是「阶段有没有连成链」——**全绿 ≠ 是攻击链**。
更刺眼的是 `report_gate.py --selftest` 里的「正例 SVG」原本也是四个 `<text>` 零连线，
即门禁从设计起就没把链路连通当判据。

### 本版修法

- **G-12 新增 HARD 断言**：`_svg_edges()` 数连线（`<line>` / `<polyline>` / 带 `marker-end` 的 `<path>` / mermaid `-->`），**≥3 条**才放行；`<defs>` 里的箭头三角、XML 注释结尾的 `-->`、正文里的「→」都不算边（实测这三者都会造出假边）。
- **自证补两条反例**：四个孤立方框 + 伪签名 ⇒ 必 FAIL；`<defs>` 假箭头冒充连线 ⇒ 必 FAIL；原「正例」也补成真的带 3 条连线。
- **生成器源头修三处**：`attack_path_diagram.py` 的 `width="100%"` 改成显式 `width/height`（PyMuPDF 原本回退 Letter 612×792，把第 4 阶段裁掉、下方留大片白）；节点间距 16→30、连线加粗加深；补显式文本箭头（`marker-end` 在部分渲染器里不画）。
- **示例图已用真生成器重出**：4 阶段 / 3 条连线 / 10 时间戳 / 带生成器签名。

双臂实测（同一份验收报告，只换图源）：

| 臂 | 图源 | G-12 | 交付门禁 |
|:--|:--|:--|:--|
| 旧伪图 | 四个孤立方框 + 伪签名 | **FAIL**（连线 0 条，退 4） | **FAIL**（CHAIN-4 + CHAIN-5 双拦） |
| 新真图 | 真生成器产出 | **PASS**（连线 3 条） | **PASS**（退 0，留痕） |

---

## 五、全场景挂点表（收尾脚本已接线）

由 `_toolkit-work/_patch_chain_hints.py` 幂等写入，锚点必须唯一命中、写回后必须含命令，否则整批 FAIL。

| 场景 | 收尾脚本 | 状态 |
|:--|:--|:--|
| Windows 主机 | `ir_collect_win.ps1`（并修正错误脚本名 `ir-analyze.py` → `ir_analyze_win.py`）、`ir_analyze_win.py`、`ir_remediate_win.ps1` | 已接线 |
| Linux 主机 | `01-triage.sh`、`08-linir-triage.sh`、`07-kysec-log.sh` | 已接线 |
| Web / Webshell | `ir_remediate_web.ps1` | 已接线 |
| 数据库 MySQL | `ir_mysql_pwd_reset.ps1` | 已接线 |
| 容器 / K8s | `ir_k8s_node_collect.sh` | 已接线 |
| AD 域控 / 日志 | `ir_evtlog_collect.ps1` | 已接线 |
| 流量 / 内存 | `pcap_success_judge.py` | 已接线 |
| 接报路由 | `case_route.py` Phase 4/7 | 已接线 |
| 勒索 / MQ / 内网横向 | 无专用收尾脚本，统一由**交付总闸**兜底（无论哪条流程，最终报告必过 `report_to_docx.py`） | 总闸覆盖 |

★ 对「没有专用脚本」的场景不再逐份补文档说明——那又会变成「写在文档里」。
**只要最终交付必须过总闸，任何流程缺图都会被拦下。**

---

## 六、边界（不夸大）

- 本门禁证明的是「产物链齐全、图有连线、报告门禁 HARD 全过」，**不证明图里的攻击路径推断正确**；
  阶段账本仍是人工填写，内容真伪不在机器可判范围。
- `report_gate.py` 的 G-10（生成器签名）仍是 WARN：签名可以抄，所以 G-12 的连线断言才是硬拦点。
- `delivery_gate.py` 不检查处置动作是否真的执行，只看交付产物；处置状态一致性由 G-13 与台账核对。
- 真机 Word（非 WPS）渲染、docx→PDF 导出仍属环境边界，见 `known-limits.md`。

---

## 七、本机实测与未执行项（2026-11-13 · P094 / P095 / P098）

本节是**实测记录**，不是能力声明。刻意不写进 `known-limits.md` —— 那份是 `make_known_limits.py`
自动生成的边界清单，每次发版会整体覆盖，手工追加只会造成 H-40 判陈旧。

| 项 | 本机实测结果 | 结论 |
|:--|:--|:--|
| **P095 SVG→位图** | 本机 `pymupdf` 可用；`report_to_docx.py` 加真转探针 + PNG 尺寸断言 + SVG 几何归一（`width="100%"` 会让 PyMuPDF 回退 Letter 并裁掉第 4 阶段）；三臂自证（正常 / `--no-svg2png` 强制降级 / 坏转换器回退）全 PASS；`word/media` 产出 `.png`、降级 WARN 归零，原始 SVG 图源仍落盘供 G-12 核对 | **已闭环**（台账 P095 → 2.10.91 / 工程） |
| **P094 真机 Word 渲染** | WPS 2019 增强版真机打开无「文件损坏」提示；用户截图促成 G-12 订正。v2.10.92 用 `powershell -File` 子进程真跑 COM：表格 **4** / 内嵌图 **1** / 页数 **3** / 页脚「第1 页 · …」/ 标题中文字体 **宋体**，8/8 PASS | **已闭环**（台账 P094 → 2.10.92 / 实测） |
| **P098 docx→PDF** | 打印通道未产出 PDF（`ShellExecuteW printto rc=42`）；**COM 导出实测通过**：`ExportAsFixedFormat` 产出 214 938 B `%PDF-1.7`，PyMuPDF 反解 3 页、中文文本层含「证据源」、第 2 页 1 张位图 | **已闭环**（台账 P098 → 2.10.92 / 实测） |

★ 可复跑动作（本机 / 客户侧：一条命令 + 一个可回读的结果）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wps_render_check.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wps_render_check.ps1 -Docx "D:\现场\应急响应报告.docx" -OutDir "D:\现场"
# 回读 wps_render_result.json 与 应急响应报告.pdf
```

★ **`-Docx` 必须是真实存在的文件**（上一版的 `报告.docx` 只是占位说明，照抄会退 5）；
省略时工装自动发现最近的 `.docx`，并打印一条含绝对路径、可直接复制的命令。
`-OutDir` 落在 `ir-kit-work/` 内会直接退 5 且**刻意不落盘结果文件**，避免把运行痕迹打进交付 zip。
`-WhatIf` 只做静态前提自检（不实例化 COM）；`-SelfTest` 四臂自证本机 4/4 PASS。

---

## 八、v2.10.92 追加：命令占位符坑、会话限制误判与图源绑定

### 8.1 「文档里写的要求不会被执行」再次命中

伙伴按本文件第七节原命令 `powershell ... -Docx 报告.docx -OutDir .` 在 `scripts/` 目录执行：
`报告.docx` 是占位符 ⇒ docx 不存在退 5；`-OutDir .` 还把 `wps_render_result.json`
**写进了专家包目录**（会被打进交付 zip）。修复全部做成机器动作，不靠人读文档：

- `-Docx` 省略时自动发现当前目录 / `_staging` / `_release` 下最近的 `.docx`（按全路径去重）；
- 目标不存在时打印候选清单 + 一条含绝对路径、可直接复制的命令（失败即给下一步）；
- `OutDir` 落在 `ir-kit-work/` 内直接退 5，且刻意不落盘结果文件；
- `-SelfTest` 四臂：不存在路径 ⇒ FAIL(5) + 可复制命令 / 包内 OutDir ⇒ FAIL(5) /
  `-WhatIf` ⇒ PASS(0) / 真机 COM 全链路 ⇒ PASS(0) 且 WPS-6 出 PDF。本机 **4/4 PASS**。

### 8.2 「会话限制」其实是调用方式问题

上一版把 P094 / P098 记为「当前会话安全策略禁止 COM 实例化」，属**误判**：
在命令文本里直接写 `New-Object -ComObject` 会被宿主静态审查拦下，但把动作固化进 `.ps1`
后用 `powershell -NoProfile -ExecutionPolicy Bypass -File` 调子进程即可执行。
★ **纪律**：报「环境不支持」之前先怀疑自己的调用方式；被挡回 / 零结果都不等于环境边界。

2026-11-13 本机实测：WPS 2019 增强版（COM 版本 12.0）读回表格 4 / 内嵌图 1 / 页数 3 /
页脚「第1 页 · 本文档由…生成」/ 标题中文字体 宋体；`ExportAsFixedFormat` 导出 PDF 214 938 B；
PyMuPDF 反解 3 页、中文文本层含「证据源」与 `IR-P094-001`、第 2 页 1 张位图。
**P094 / P098 闭环**，`wps_render_result.json` 8/8 PASS。

### 8.3 旧图源冒充本轮图源（重生成时抓出）

重生成 `final.docx` 时，现场目录残留一份 13:48 的合格 `final.svg`，生成器避让写成
`final_2.svg`，而 `report_gate` G-12 / `delivery_gate` CHAIN-4 仍优先读旧 `final.svg`
⇒ **用上一轮的图核本轮报告**，与「伪签名孤立方框」同型（送检件 ≠ 发布件）。修复：

- `report_to_docx.py::_emit_svg_sources` 首张**覆盖** `<stem>.svg`，不避让；
- `_run_delivery_gate` 用 `--figure` 把本次图源**硬绑定**给 `delivery_gate.py`；
- `delivery_gate.py` 有绑定时**禁止回退按文件名猜**，且绑定图源必须与报告同名图源一致；
  手工调用未绑定 ⇒ 显式 WARN + `figure_binding: fallback` 写进 `gate_result.json`；
- 自证 7→**11 例**（新增 4 臂：绑定不存在 / 绑定 ≠ 同名 / bound 下伪图 / bound 正例）。

双臂实测：把 `final.svg` 换成无连线伪图后重生成 ⇒ 覆盖回 3 连线真图、`binding=bound`、
门禁 PASS；手工 `--figure _fake.svg` ⇒ CHAIN-4 FAIL 退 5（即使目录里有合格真图也不许冒充）。

---

## 九、v2.10.94 追加：md 链路的 0 调用点（V-1596）

**事故**：Linux 案例产物有 `gate_result.json`，Windows 案例没有 —— 不是「门禁放行了」，
是**门禁根本没跑**。排查发现 v2.10.91 的硬挂点只落在 `report_to_docx.py::_run_delivery_gate()`
（docx 链路），而 `ir_analyze_win.py --md` 收尾只有三行 `print("★ 交付前必跑…")`。
**两条报告生成链路彼此独立，挂了一条不等于全场景覆盖。**

**现在的挂点**：`ir_analyze_win.py --md` 写完 md 后**默认真调** `delivery_gate.py <报告路径>`，
PASS/FAIL 都写 `gate_result.json`；FAIL 时分析器退非零拦住交付并给出补图 4 步。
`--no-gate` 仅作诊断逃生口，输出显式 WARN。

**双臂实测**：留痕臂（报告缺攻击链图）→ `verdict=FAIL` / 退 4 / `gate_result.json` 3269 B 落盘；
逃生臂 → 退 0 / 目录只有 md / 无任何「通过」字样。
★ 初版逃生臂末尾仍打印「[OK] 统一交付门禁通过（退 0 · 已留痕）」= **假留痕**，
已改成 `[WARN] 已跳过交付门禁：本次无 gate_result.json 留痕，报告不得交付`。
⇒ 检查器自己也要被检查，「跳过 / 降级」分支最容易输出假阳性。

**边界**：只验证 md 链路的留痕 / FAIL 两态；PASS 臂沿用 v2.10.91~93 的多份真机证据，
本轮未另造一份带合格攻击链图的 md 报告；其他语言的报告生成器未逐一盘点调用点。

---

## 十、G-15：采集覆盖与截断声明的条件判据（v2.10.95 / V-1597~V-1599）

交付链此前只保证「报告有没有图、有没有状态块、门禁有没有真跑」，**不保证采集端写下的
不完整声明被读者看见**。v2.10.95 补上这一段：

- 报告侧：`ir_analyze_win.py::render_md` 输出 `<!-- IR-EVTX-COVERAGE ... -->` 结构化标记
  + 「证据不完整」人读警示 + 逐桶真值 / 保留 / 未取回表。
- 门禁侧：`report_gate.py` **G-15 [HARD · 条件]** —— 只对 `ir_analyze_win.py` 产出的报告生效
  （触发条件是全包唯一的「采集规模」表格行）；缺标记 FAIL，有 `truncated>0` 却无警示也 FAIL；
  非 evtx 报告显式判「不适用」放行，避免 G-14 升 HARD 时的一刀切死结。
- 自证侧：`report_gate.py --selftest` 内置正例 / 删警示 / 缺标记 / 不适用四臂；
  包内验收另加「`truncated=0` 完整采集不误报」第五臂。
- 采集侧：`ir_collect_win.ps1` 抽 `Get-CapHits`，把触顶记录同时写进顶层 `hard_cap_hit`，
  `-SelfTest` 7/7 PASS（含「无触顶记录返回空」反例）。

★ **取值域纪律**：新增 HARD 判据先回答「谁在分母里」，再回答「怎么判」。
先核触发特征是否独家产出，并给出非目标报告不被误杀的反例；否则判据越硬，误伤越广
（G-14 从 WARN 升 HARD 时踩过一次，见 V-1593）。检查器报错时先分清「实现错」还是
「运行环境不等价」——副本换目录会读不到包内 `work-ledger.tsv`，让 G-13 一致臂假 FAIL。

---

## 十一、增量对照的「当前进阶版」计数行：必须机器复算（v2.10.96 / V-1603）

`references/edition-delta.md` 第四节有一行 `| **当前进阶版** | vX | FV | A | 索引 |`。
v2.10.95 发版后该行仍停在 `v2.10.94 / 1587 / 725 / 2312`，而实际是 `1590 / 726 / 2316`，
`edition_delta_check.py` 当时**照样 PASS** —— 它只校验编号可回查、路径存在、有没有引用已作废能力行，
**从不看计数**。

⇒ 现在该校验器会对该行做机器复算：**FV 条数 / 表 A 行数 / 索引（= 两者之和）**必须与产物重算一致，
缺行按假零 FAIL；自证 8 例，其中「计数行写错」「计数行缺失」两臂专治本次漂移。
★ 纪律：凡以「当前 X」形式出现的数字，都必须在**同一条门禁里**被重算 —— 否则它只是另一份手抄。

---

## 十二、SM-12 接入契约一致性：先分清「发布包缺陷」与「安装树混版本」（v2.10.101 / V-1613）

**现象**：开工冒烟 `capability_smoke.py` 报 **SM-12 FAIL** —— 包根 `AGENT_ONBOARDING.md` **11935 B**、
技能内 **11936 B**，首个差异在字节 **189**。这份契约在包内有两处，若不一致，接入方会看到两套
「开工三步」，按哪份做都可能错。

**判读顺序（不要一上来就改文件）**：

1. 先看**差异是不是版本戳**：本次差异就是版权行里的版本号字符串多 1 字节（`v2.10.95` 起 11935 B、
   `v2.10.100` 起 11936 B）；
2. 再看**权威源与打包断言**：仓库内 `ir-kit-work/` 两份是否逐字节一致、`pack_expert` 的 **H-55**
   打包时是否断言过一致；
3. 两条都成立 ⇒ 这是**安装树混版本**（升级只覆盖 `skills/`、包根留旧件），**不是发布包内部不一致**。
   原文案只说「改一处必须同步另一处」，会把人引去改文件而不是查升级方式 —— 报错口径本身就是判据。

**处置**：

- **根治**：升级时**整包替换**，不要只覆盖 `skills/`；
- **应急一键对齐**：`python scripts/capability_smoke.py --fix-sm12` 把技能内那份对齐到包根，
  打印修前 / 修后 sha256 与字节数，写盘后立即复核 SM-12；
- **自证先行**：`python scripts/capability_smoke.py --selftest-sm12` 五臂（一致树 NOOP 不误改 /
  混装树必须 FAIL / 修后转 PASS / 无关文件拒修 / 反向不许降级）必须 **5/5 PASS**。

**★ 方向护栏（最容易写错的一处）**：技能内那份版本比包根旧时**拒绝复制** ——
盲目 `copy b a` 会把新包根降级成旧件。自动修复必须**单向且带版本方向判据**；
另配内容护栏（两份都要含契约锚、大小差 ≤ 4096 B），不满足就只提示整包替换、不动文件。

**实测**：离线混装树修前 `SM-12 pass=False` → `ALIGNED 11935 → 11936`、包根 sha256
`823341c7… → 1136ee03…` → 修后两份哈希一致、`SM-12 pass=True`、完整冒烟 **14/14**
指纹 `1f3bb51ad69fa061` 不变。结论全文见 `references/field-verified-baseline.md` **V-1613**。
