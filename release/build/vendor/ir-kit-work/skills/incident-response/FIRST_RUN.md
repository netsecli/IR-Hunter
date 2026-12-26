# 首次使用（客户侧）· 应急响应专家包

> 本文件是**发行包内的首启入口**。离线可用，全部依赖随包，不需要访问维护侧仓库。

## 一、先确认拿到的是哪一档

| 档 | 内容 | 适用 |
|:--|:--|:--|
| L1 审批档 | 4 份说明，无任何脚本 | 安全/合规审批、管理层 |
| **L2 文档档** | 全部方法论与判据，**不含执行脚本** | 企业内网传阅 |
| **L3 完整档** | L2 + `scripts/` + `bin/linir` | 现场执行（推荐） |

本文件随 L2/L3 提供；文中 `<L3>` 指 **L3 解压目录**。

## 二、六步自检（解压后立刻跑）

```bash
cd <L3>/skills/incident-response

# ⓪ Linux 落包必做（Windows 可跳过）：zip 解压会丢 Unix 执行位
#    v2.10.90 实测：bin/linir 与全部 .sh 落成 644，./bin/linir 直接 rc=126
chmod +x bin/linir scripts/*.sh

cd scripts
python env_probe.py                      # ① 前提条件：能不能跑、缺什么、缺了影响哪条能力
python capability_smoke.py --quick        # ② 冒烟：8 条关键能力是不是真的活着（约 5 秒）
python parser_selftest.py --check         # ③ 解析器与生成物基准一致
python prework_gate.py --coverage         # ④ 判据/能力接线覆盖率
python judgment_search.py "webshell 落地" --limit 3   # ⑤ 检索一条判据验证索引可用
python capability_smoke.py                # ⑥ 交报告前跑全量（13 条），把能力指纹抄进附录
```

**判读口径**：

- ① 的 `REQUIRED` 不通过 ⇒ **先按输出的「处置」列补齐再往下走**；`RECOMMENDED` 缺失 ⇒ 可以继续，
  但对应能力要在报告里标注「未覆盖」。
- ② 退 6 ⇒ 有基础能力没跑起来，按输出逐条修。★ **不要把它当成「环境不支持」**。
- ② 全绿时会打印一行**能力指纹**，建议抄进报告附录，作为"本次开工确实跑过"的凭据。

> 完整前提清单（六层依赖、按场景的最小集合、七个常见误判）见 `references/prerequisites.md`。

## 三、日常怎么找判据

```bash
python scripts/judgment_search.py "<现场现象或关键词>" --limit 5
python scripts/judgment_search.py --topics          # 17 个主题目录
python scripts/judgment_search.py "V-933"           # 按编号直取
```

- 判据总索引 `references/judgment-index.md`：2309 条 / 17 主题。
- 完整资源索引（逐文件用途、何时加载）：`RESOURCE-INDEX.md`（与 SKILL.md 同目录）。
- 交付报告前：`python scripts/prework_gate.py --entry <报告.md>`，**入口未闭环禁止交付**。

## 三bis、报告怎么交（Word，不是 Markdown）

```bash
# ① Markdown 定稿 → Word
python scripts/report_to_docx.py 报告.md -o 应急响应报告.docx --title "XX 事件应急响应报告"

# ② 出攻击链图（★ 以前漏了这步，交付总闸会直接拦下）
python scripts/attack_path_diagram.py spec.json --out 应急响应报告.svg

# ③ 交付门禁：report_to_docx.py 生成后会自动调用 delivery_gate.py；也可单独复核
python scripts/delivery_gate.py <现场证据目录>   # 退 0 才允许交付
```

- **正式交付物是 `.docx`**，Markdown 只是中间稿 —— 客户要的是能进流程、能盖章的 Word。
- 生成器**零第三方依赖**（不需要 python-docx），会自动把 SVG 图源落到同目录并做结构自检。
- 门禁 **G-11/G-12 是 HARD**：docx 里必须真嵌图，且同目录必须留本报告专属的 SVG 图源。
- 报告里若无攻击链流程图，**一律不得交付**（这是门禁，不是建议）。

> ★ **v2.10.91 交付总闸**：`report_to_docx.py` 生成 Word 后会**自动调用**
> `python scripts/delivery_gate.py <现场证据目录>`（真调 `report_gate.py`、写 `gate_result.json`），
> 退 0 才允许交付；缺攻击链图 / 图无连线 / 门禁 HARD FAIL 一律拦下。
> 全场景断链排查与挂点表见 `references/delivery-chain-gate.md`。

## 四、三条硬纪律

1. **动手前先查重**，禁止重复验证已入包判据。
2. **零结果不可信**：日志 0 字节、面板 0 条、扫描无命中，都先怀疑判据与采集器，再下「没发生」的结论。
3. **高风险操作须授权**：关机/重启、停服务、杀进程、删数据、改防火墙/系统配置，一律先说明风险、给备选、等明确授权。

## 五、常见坑

- 命令里的 `<L3>` 是 L3 解压目录占位符，L2 档没有脚本，需先取 L3。
- `bin/linir` 是 Linux ELF，仅 Linux 主机可用；Windows 侧用 `scripts/` 下的 Python/PS 工具。
- 包内不提供任何外部链接下载；离线工具包由使用者**本地自行构建**。
- 本包结论来自授权环境真机实测；换发行版 / 换配置后要重新过「零结果四道门」。

---
