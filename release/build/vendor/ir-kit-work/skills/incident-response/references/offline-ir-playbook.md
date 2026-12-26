> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 断网 / 离线应急作业手册（Air-gapped IR Playbook）

> **本文件解决什么**：主机**已拔网线 / 已断网 / 处于隔离网段**时的应急响应与取证。
>
> **前提**：本能力包其余 reference（`linux-ir-checklist.md`、`evidence-collection.md`）默认
> **网络可用**——在线下载工具、`apt install`、`pip install`、告警上报、NTP 对时都还能用。
> 一旦断网，这些隐含前提**同时失效**，之前所有"照抄命令即可"的路线都要重新审视。
>
> **本文件所有结论均来自授权主机的端到端实测**，对应 `field-verified-baseline.md` 的
> V-24 ～ V-30（Ubuntu 26.04）+ **V-31 ~ V-41**（2026-09-11 新增：CentOS 7.9 + 银河麒麟 V10 SP3）。
> 未实测项在末节如实标注。

---

## 一、断网能力缺口矩阵（实测）

断网后，**哪些能力归零、哪些仍可用**——这是断网现场的第一张地图。

| 能力 | 断网前 | 断网后 | 应对 |
|---|---|---|---|
| 远程接入（SSH） | ✅ | ❌ **归零** | 只能物理接触 / 串口 / 带外管理（IPMI、iDRAC、iLO） |
| 装工具（`apt`/`pip`/`dnf`） | ✅ | ❌ **归零** | 走离线包；本环境实测连 `pip`/`ensurepip` 都没有 |
| 取工具（`curl`/`wget`） | ✅ | ❌ **归零** | 工具必须**提前**固化在介质里 |
| 告警上报（HIDS agent 上报，如 Wazuh） | ✅ | ❌ **归零** | 告警在 agent 内存里排队，见第四节 |
| 时间同步（NTP/chrony） | ✅ | ❌ **归零** | 时钟开始漂移，见第四节 |
| **读 `/proc` / `/sys`** | ✅ | ✅ **不受影响** | 进程、网络、模块、挂载状态的**第一手来源** |
| **读 `/proc/kcore`** | ✅ | ✅ **不受影响** | **内存采集照常可行** |
| 本地已有命令（`ps`/`ss`/`find`/`lsof`） | ✅ | ✅ 可用（但可能被劫持） | 必须用独立副本交叉验证 |
| 磁盘读写、日志文件、`journalctl` | ✅ | ✅ 不受影响 | 磁盘侧取证完全不受断网影响 |

> **一句话**：断网**夺走的是"获取工具与远程协作"的能力，不夺走"读取本机状态与内存"的能力**。
> 所以断网应急的核心，是**把工具提前搬进去**，而不是"断网了就取不了证"。

---

## 二、断网现场的第一原则

在在线环境里，我们有"容器/快照/回滚"这类兜底。断网现场没有，必须**用纪律替代工具**：

1. **内存证据窗口最短，优先级最高。**
   断电、重启、休眠都会让内存内容永久消失。断网现场往往伴随"准备重启试试"的冲动——
   **任何重启决策之前，先完成内存采集**（见第四节）。
2. **工具必须来自独立副本，且先自校验再使用。**
   受害机上的 `ps`/`ls`/`ss` 可能已被替换或 `LD_PRELOAD` 劫持（`field-verified-baseline.md` V-14
   实测：`ps` C 实现被劫持后目标进程完全消失）。离线包内的**静态 busybox** 免疫劫持，是交叉验证基准。
   但**离线包自身也可能在摆渡途中被篡改**——所以上机第一件事是**自校验**（哈希比对），不是直接跑。
3. **介质只进不出，只读挂载。**
   从外部带进去的 U 盘，在你打开它的那一刻就可能成为攻击者的投毒载体。
   `mount -o ro`，且**不要把受害机上的任何可写介质带回内网**。
4. **先固定、后分析，动作本身会污染现场。**
   断网现场证据更少、更没有回头路，污染代价更高。顺序铁律（`SKILL.md`）在这里尤其不可打折。

---

## 三、离线应急工具包（ir-kit）：设计与实测

### 3.1 为什么必须自建工具包

断网现场最尴尬的一幕：**手里有方法论，却没有一个能跑的工具**。本能力包因此固化了一个
**自包含、零外部依赖、可离线自校验**的工具包（单文件 tar.gz 分发）。
★★ **版本声明以 `references/ir-kit-bootstrap.md` 为唯一权威出口** —— 该文件 §10.1 给出
「能力 ↔ 最低工具箱版本」对照表，本专家包**期望 `ir-kit v24` 或更高**。
本节以下的 v10 / v11 / v12 数值与体积/hash **全部是带日期戳的历史实测记录**（v12 = 2026-09-17
的整合包，v12 补丁已整合进 v11 基底），
**不代表当前最新版本** —— ★ 别据此判断手上工具包的能力有无，**按 bootstrap §10.1 对号入座**。

| 项 | v10 实测值 |
|---|---|
| 发行包大小 | **80,923,628 B**（约 77 MB） |
| 成员数 | **5,731** |
| `sha256` | `c0fd819e0e4cc44b4b598a93d2376331dd74310d7b6a8ae24efab791beae0540` |
| 分发验证 | **四台主机逐台 sha256 一致** |
| 自带运行时 | CPython 3.12.14（`py-runtime/`，install_only_stripped，34 MB）⇒ 覆盖无 Python 3 的目标机 |

> **体积说明**：从 v9（约 9.8 MB / 873 条目）增长到 v10（约 77 MB / 5,731 条目），
> 主要来自 **自带 Python 运行时** 与 **Volatility 3 完整源码树 + 符号表**。
> 这是"到目标机即用、不依赖目标机环境"的必要代价。

> **★ 版本关系：v10 / v11 / v12（2026-09-17 更新）** —
> ★ **v13 及以后不在本文档维护**，见本地私有层索引 `memory/ir-kit-toolkit-location.md`
> （该文件含各版本 sha256 / 包体大小 / 双平台复验结论，随发布包不随包分发）。
>
> **v10 = 上机实测基线**（四台主机逐台 sha256 一致），**仍然权威**。
> **v11 = 对 v10 的增量发版**（完整包，84,376,532 B，sha256 `91be9fb1…60ae8`）：
> v10 的 5,425 个文件在 v11 中**逐字节一致、无一丢失**，另新增 `bin/linir`、
> `scripts/08-linir-triage.sh`，并**补回** v10 包内缺失的 `scripts/02-validate-dump.sh`。
> **v12 = 单一完整分发包**（`ir-kit-v12.tar.gz`，**91,094,725 B**，
> sha256 `da4e831c2636d68be487070549e93e68b9a2ae82bb2ab9b006047b6f8e07c6af`）
> —— 由 **v11 完整包 + v12 修复补丁整合**而成，**无需再叠加任何补丁**
> （此前 v12 仅以叠加补丁形式存在，2026-09-17 已合并为完整包）。
> 修复 3 个脚本（`02`/`03`/`08`）并把 LinIR 升到 v0.2.2；包内另附
> `v12-RELEASE-NOTES.txt`（完整修复清单 + 复测证据）与 `v12-src-diff/`（源码变更材料）。
>
> **★ v12 已完成真机复测**（2026-09-15，4 台靶机 + **活体真实攻击现场**）——
> 这是本工具包**首次带着"检测能力验证"上机**，而非只验"能不能跑"：
>
> - **贡献最大的修复**：`03` 的 **yarascan 参数顺序 bug**（插件选项被当成子命令）→
>   修复后单机 **116 命中 / 4 规则**。**此前所有基于 `03` 的结论都缺 YARA 这一层。**
> - **LinIR v0.2.0 → v0.2.2**，新增 **5 类规则**：`.ssh/authorized_keys` 后门
>   （跨账户同指纹 / 可疑注释 / 近期写入）、`~/.bashrc` 注入（临时目录执行 / 混淆命令）、
>   ★ **`/dev/tcp` 反弹 shell 命令行**（在活体真实反弹 shell 上直接命中，强度高于合成样本）。
> - **攻击后现场证据条目 26 → 37**（净增 11，其中 10 条为新增检测能力）；
>   **干净对照机零误报**（4 条 / LOW / `host_trust=high`）。
> - `02` 的 **76% 比值假阳性**改为**子集校验 + 僵尸分类** —— 同一镜像旧版判 `WARN`、新版判 `PASS`。
> - `03` 新增**「部分结果」分流**（`data_rows ≥ 3` 判 ⚠️ 而非 ⛔）：**96 行真实数据不再被当"全挂"丢弃**。
> - 消除**「无匹配 ISF 却标 ✅」**的误导性显示（Ubuntu 26.04 上 20 个插件曾全部假绿）。
>
> 四台靶机的 `bin/linir` / `02` / `03` / `08` sha256 **全部一致**（摆渡一致性成立）。
> **未修复项如实标注**：7 个 Volatility 插件在 vol3 2.28.0 上崩溃（**上游 bug**）、
> 套件仅自带 CentOS 7.9 一个 ISF、AVML 0.20.0 在 kernel 7.0 产出残缺镜像 —— 详见第十节。
>
> ★ **后续版本（v13 起）的变更与实测结论**不在本文档维护，见本地私有层索引；
> 其中与本文件直接相关的两条重要更正在 **ir-kit v16** 落地：
> ① 套件现**自带两个 ISF**（CentOS 7.9 与 麒麟 V10 SP3 / 89.11），麒麟开箱即可内存分析；
> ② 本文件上方"版本关系"止于 v12 属带日期戳的历史记录，**不代表当前最新版本**。

| 组件 | 内容 | 为什么是它 |
|---|---|---|
| `bin/avml` | AVML v0.20.0（**静态**二进制，7,593,712 字节） | 读 `/proc/kcore` 采内存，**不加载内核模块**、零依赖 |
| `bin/busybox` | busybox（**静态**） | 免疫 `LD_PRELOAD` 劫持的交叉验证基准（V-14 / V-17） |
| `bin/vol` | Volatility 3 包装器（**529 字节** shell 垫片） | 设定 `PYTHONPATH` 后调用 `volatility3.cli:main`，**不依赖 pip** |
| `bin/linir` | LinIR **v0.2.2** 静态单二进制（8.0 MiB）**★ v11 新增 / v12 升级** | 三维状态快速分诊（Runtime 运行态 / Retained 历史残留态 / Triggerable 可触发态 + 加权证据评分 + 统一时间线）；纯只读、零依赖、不调用目标机命令。**v12 新增 5 类规则**：SSH 后门、profile 注入、`/dev/tcp` 反弹 shell（详见本节版本关系）。**须从非 tmp 路径运行**，否则会把自身判为 `exe_in_tmp` 致评分虚高失真 |
| `py/` | Volatility 3 **2.28.0** + `pefile` 2024.8.26（纯 Python 源码目录） | 唯一必需依赖只有 `pefile`，其余全是标准库 |
| `py-runtime/` | CPython 3.12.14（自带，不依赖目标机 Python） | 目标机可能只有 Python 2.7（CentOS 7）或 3.7（麒麟 V10） |
| `scripts/00-kit-verify.sh` | 包自校验 | 上机第一步，哈希 + 可运行性 + 离线能力三重校验 |
| `scripts/01-triage.sh` | 现场只读取证快照（**11 个采集面**） | 一键抓全易失性数据，含 `manifest.sha256` |
| `scripts/02-acquire-mem.sh` | 内存采集 | 自动检查落点是否 tmpfs、预留空间、注入验证标记 |
| `scripts/02-validate-dump.sh` | 内存镜像三步核验（**★ v11 补回**） | v10 包内**缺失该文件**（`03-analyze-mem.sh` 引用它却始终被优雅跳过，即该核验在 v10 **从未真正执行过**）；v11 已补入。**已在 v12 真机复测中执行通过**（128 上 PASS 3 / WARN 0 / FAIL 0，含子集校验明细） |
| `scripts/03-analyze-mem.sh` | 离线内存分析（`--offline`） | 9 步插件序列，带超时保护；**步骤 0 校验符号表，只 WARN 不 abort**。**★ v12 修复**：yarascan 参数顺序（此前 YARA 层从未生效）、ISF 检查漏目录、失败自检过严、"无匹配 ISF 却标 ✅"、异常插件无汇总 |
| `scripts/04-package-evidence.sh` | 证据分卷打包 | 生成 `SHA256SUMS` + 链路监管 README |
| `scripts/05-symbol-gen.sh` | **符号表生成（准备阶段用，需联网）** | 从 dbgsym 生成 ISF，见第五节 |
| `scripts/patch_isf_anon.py` | **ISF 匿名展开修补**（v10 起内建；**由 `05-symbol-gen.sh` 第 6.5 步自动调用**，单独使用须加 `--apply`） | 修补 `dwarf2json` 的匿名 struct 塌陷，见 `cross-kernel-isf-and-memory-analysis.md` |
| `scripts/08-linir-triage.sh` | **LinIR 驱动脚本（工具箱「第 0 层」）★ v11 新增 / v12 修复** | 分钟级第一响应。内置 SHA256 自校验 + 强制非 tmp 路径 + 非 root 降级横幅 + 摘要仅用 `grep/sed` 提取（不依赖目标机 python）+ 7 条采信纪律现场提示。**★ v12 修复**：置信度取值失真（旧版 `head -1` 取到的是进程级字段）、摘要不落日志、preflight 明细不可见。**已在 v12 真机复测中执行通过**（136 报 37 条证据 / 139 干净机 4 条） |
| `symbols/linux/` | `<内核版本>.json.xz` 内核符号表 | **断网分析内存的必要条件，缺了它 Volatility 一步都跑不了**。落点必须是 **kit 自身目录**，不是兄弟目录 |

> ⚠️ **`05-symbol-gen.sh` 必须在"有网阶段"完成**。断网之后再去生成符号表是没有意义的——
> 它需要从发行版 debug 源下载 2 GB 级别的 `dbgsym`。**这是最容易遗漏的备战动作。**
>
> ⚠️ **`05-symbol-gen.sh` 已内建修补与门禁（第 6.5 步：`patch_isf_anon.py` + 硬门禁），
> 不达标会直接中止** —— 直接生成的 ISF 在含匿名 struct 的内核上**是废的**（`rc=0` 无告警）。
> 若需对**已有的** ISF 单独动手：`python3 scripts/patch_isf_anon.py <isf.json> --apply`。
> **详见 `cross-kernel-isf-and-memory-analysis.md` 第二节。**

**v10 端到端实测结果（Ubuntu 26.04 / kernel 7.0）**：

| 项 | 实测 |
|---|---|
| `00-kit-verify.sh` | **16 OK / 3 WARN / 0 FAIL** |
| `pslist` / `kthreads` | **258 / 222** |
| `proc.Maps` / `pagecache` | **4,986（35 PID）/ 38,550** |
| 步骤 3.5 门禁 | **`PASS 35/36 = 97.2%`**（自动折算内核线程） |
| 干净机误报 | **0 / 35** |

### 3.2 部署与自校验

```bash
# 持久化部署（推荐，注意不要放 tmpfs——/tmp 与 /var/tmp 可能被清理）
sudo cp -r ir-kit /opt/ir-kit && sudo chmod -R 755 /opt/ir-kit

# U 盘携带（只读挂载，防投毒）
mount -o ro /dev/sdX1 /mnt
/mnt/ir-kit/scripts/00-kit-verify.sh

# 自校验覆盖：① bin/ 与 py/ 关键文件的 SHA256 比对 MANIFEST.sha256
#             ② 静态性判定（readelf 数 INTERP 段 = 0 才算静态）
#             ③ 在"无网络"命名空间里实际跑一次 vol，确认离线可用
```

**实测结果**：完整离线包自校验 **13 项通过 / 0 警告 / 0 失败**；`MANIFEST.sha256` 覆盖 **771 个文件**，全部比对通过。

> **校验不过就不要用于取证**。一个哈希对不上的工具，产出的证据在举证环节是站不住的。

---

## 四、断网环境下的两个隐形杀手：告警缓冲与时钟漂移

这两个坑**不会让你"跑不动命令"**，但会让你**在报告里写下错误的结论**。

### 4.1 告警缓冲是"内存队列"，断电即永久丢失

以 Wazuh agent 为例，实测其 `client_buffer` 配置：

| 参数 | 实测值 | 含义 |
|---|---|---|
| `disabled` | `no` | 缓冲启用 |
| `queue_size` | `5000` | 最多缓冲 **5000 条**事件 |
| `events_per_second` | `500` | 每秒向 manager 发送的上限 |

**关键事实**：`client_buffer` 是 **agent 进程内存中的环形队列，不落盘**——
agent 上**没有** `alerts` 日志目录，缓冲内容不写任何文件。

> **判读要点**：
> 1. 断网期间产生的告警**只存在于内存**，一旦 agent 进程重启或主机断电，**永久丢失，不可恢复**。
> 2. 因此断网现场的**告警取证，等价于内存取证** —— 想保住断网期的告警，就得**先采内存**。
> 3. 反过来：断网期间"什么告警都没有"，**不能推断为"没有攻击发生"**，只能推断为
>    "告警没能送出来"。这一点必须写进结论的证据强度说明里。

### 4.2 时间源失效 → 时钟漂移 → 时间线失真

断网后 NTP/chrony 拿不到上游，本机时钟按晶振自由运转，**开始漂移**（且漂移量随时间累积）。

- **取证含义**：断网时段的日志时间戳**系统性偏移**，用它与联网主机的日志对齐会**错位**。
- **必做动作**：
  1. 取证时**登记本机时钟与可信源的偏差**（哪怕只能靠外部手表/手机对一次）。
  2. 报告里**显式标注**该主机时钟在断网期间不可信，时间线为**近似区间**而非精确时刻。
  3. 用**同一主机内部的相对顺序**（`/proc` 的 `jiffies`、日志文件内的连续行序）作为交叉锚点，
     减少对绝对时间的依赖。

---

## 五、离线内存取证路线：AVML + Volatility 3（纯 PYTHONPATH）

这是本手册的**技术核心**。目标：在**无 pip、无 venv、无网络**的机器上，完成
"采内存 → 解析内存"的完整闭环。**已端到端实测通过。**

### 5.1 采集：AVML 读 `/proc/kcore`，不加载内核模块

```bash
sudo /opt/ir-kit/bin/avml acquire --source /proc/kcore /var/tmp/mem.lime
od -An -c -N4 /var/tmp/mem.lime      # 头部应为 E M i L（LiME 兼容格式）
```

| 项 | 实测 |
|---|---|
| 是否需要模块 | **不需要**（因此绕开了"加载内核模块可能 panic"的全部风险） |
| 权限要求 | **必须 root**（要读 `/proc/iomem`），否则报 `need CAP_SYS_ADMIN` |
| 输出格式 | LiME 格式（魔数 `EMiL`），可直接全文检索 |
| 采集速度 | 约 **168 MB/s** |

> ⚠️ 采集的三条纪律（与 `linux-ir-checklist.md` 第 62–64 项一致）：
> 落点**不能是 tmpfs**、**镜像大小 ≠ 额定内存**、**上一份镜像会污染下一次采集**。

### 5.2 解析：Volatility 3 的"零依赖"加载方式

本环境的 Python **3.14** 既**没有 `pip`、也没有 `ensurepip`、也没有 `python3-venv`**——
常规的 `pip install volatility3` 路线**在这里根本走不通**。

**实测可行的方式**：把 Volatility 3 源码目录 + 依赖（`pefile`）直接放进离线包，
**通过 `PYTHONPATH` 加载**，完全跳过打包/安装环节（V-25：在无 pip / 无 venv 的机器上实测跑通）。

```python
# bin/vol（529 字节的包装垫片，核心就这三行）
import os, sys
_HERE = os.path.dirname(os.path.abspath(__file__))
_KIT  = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_KIT, "py"))   # 把离线 py/ 塞进搜索路径
from volatility3.cli import main                # 入口点：volatility3.cli:main
if __name__ == "__main__":
    sys.exit(main())
```

| 踩坑 | 现象 | 正确做法 |
|---|---|---|
| 用 `python3 -m volatility3.cli` | `No module named volatility3.cli.__main__` | **改用 `from volatility3.cli import main`**（它不是包，是模块） |
| 想 `pip install` | 无 pip / 无 ensurepip / 无 venv | 放弃安装，**走 `PYTHONPATH` + 源码目录** |
| 担心依赖多 | Volatility 3 依赖树很浅 | **必需依赖实际只有 `pefile`**（纯 Python），其余均为标准库 |

**必须用 `--offline`**：该参数禁止 Volatility 自行联网下载符号表——断网环境下不加它，
Volatility 会在符号表解析环节卡在超时上，表现为"跑着跑着不动了"，而非明确报错。

```bash
/opt/ir-kit/bin/vol --offline -f /var/tmp/mem.lime -s /opt/ir-kit/symbols linux.pslist
```

---

## 六、离线符号表（ISF）与 **Schema 强约束**（含一次自我纠错）

**没有符号表，Volatility 一步都跑不了。** 这是离线内存分析里最容易卡死的一环。

### 6.1 符号表从哪来：由 dbgsym 用 dwarf2json 生成

| 环节 | 实测 |
|---|---|
| 符号来源 | 发行版 debug 源（Ubuntu 上游 `ddebs` 仓库），7.0.0-31-generic 的 dbgsym ≈ **2.09 GB** |
| 生成工具 | `dwarf2json` v0.9.0（Linux 静态二进制） |
| 输入 | dbgsym 包里的 `vmlinux`（**必须带 `debug_info`**） |
| 产出 | ISF JSON：未压缩 **≈ 74 MB**（**360,829 个符号 / 15,518 个类型**），`xz` 压缩后 **≈ 3.2 MB** |
| 匹配机制 | Volatility 用 ISF 中的 **`symbols.linux_banner.constant_data`**（base64）与**内存镜像里的 banner 字符串**精确匹配（AVML 采出的 LiME 镜像走的就是这条路径，属正常，V-29） |

> ⚠️ **空间与时机**：dbgsym 解包需要数 GB 临时空间，且需要联网。**必须在"有网准备阶段"完成**，
> 并把生成的 `symbols/linux/<内核版本>.json.xz` 一并放进离线包。
> 断网当天再想着生成符号表，是来不及的。（V-27：dbgsym → `dwarf2json` 生成的 ISF 能精确匹配 LiME 镜像）

### 6.2 ⚠️ 最容易犯的错：往 ISF 里加 `metadata.banner`

**背景**：当符号表匹配失败时，一个"看起来合理"的直觉是——"是不是缺了个 banner 字段？
我手动补一个 `metadata.banner` 进去就好了"。**实测证明：这个直觉是错的，而且会让符号表整体失效。**

**根因（已逐字核对 Volatility 3 自带的 JSON Schema `schema-6.3.0.json`）**：

```
顶层:                    "additionalProperties": false
metadata -> $ref  element_metadata
element_metadata:        "oneOf" 四个分支, 每支 "additionalProperties": false
  分支1  { format, producer }
  分支2  { format, producer, windows }
  分支3  { format, producer, linux   }
  分支4  { format, producer, mac     }
```

→ `metadata` **只允许**上述四种组合之一，**多一个键就同时违反全部四个分支**，
报错 `... is not valid under any of the given schemas`（V-26）。

**实测现象链（值得完整记住，这是最典型的"自己把自己坑了"）**：

| 阶段 | 现象 |
|---|---|
| banner 识别 | ✅ 成功（Volatility 正确识别出内核版本） |
| `linux_banner.constant_data` | ✅ 存在且正确 |
| 符号索引 | ✅ 正确指向该 ISF |
| **`linux.pslist`** | ❌ 报 `symbol_table_name not fulfilled`，**一行进程都出不来** |
| 真正的报错（需看日志全量输出） | `... is not valid under any of the given schemas` —— 即 ISF 校验未通过 |

**修正**：**删除**自行添加的 `metadata.banner` 字段（保持 `metadata` 仅含 `format`/`producer`/`linux`），
符号表立即恢复正常，`linux.pslist` 成功输出完整进程列表。

> ✅ **已回写到工具链**：离线包的 `05-symbol-gen.sh` 已删除原先"修正 metadata.banner"的错误逻辑，
> 改为**校验 `metadata` 键的合法性**（只允许 `format`/`linux`/`producer`）
> 与 **`linux_banner.constant_data` 是否存在**。README 中对应的错误排障建议也已一并更正。

**正确排障顺序**（当 Volatility 说找不到符号时）：

1. 先看 `banners` —— banner 识别出来了吗？识别出的版本与符号表文件名一致吗？
2. 再看 `symbols.linux_banner.constant_data` —— 存在吗？解码后的字符串与镜像 banner 一致吗？
3. 再看 ISF 的 `metadata` —— **是不是被自己加了非法字段**（这是本包实测踩过的坑）。
4. 都正常才怀疑"符号表与内核不匹配"，回到 `05-symbol-gen.sh` 重新生成。

### 6.3 RHEL 系（CentOS 7 / 麒麟 V10）的插件矩阵与一个「假根因」（V-32 / V-33）

**插件矩阵在 RHEL 系是整体跑通的，不是「能起但多数插件空转」**（V-32）。同一套
`采集 → 符号表 → Vol3 → 插件` 链路，在麒麟 V10（4.19 内核 / glibc 2.28）与 CentOS 7
（3.10 / glibc 2.17）上都出数：`pslist`（247 / 130）、`pstree`、`lsof`、`kallsyms`、
`elfs`、`check_syscall` 均有实质输出，`banners.Banners` 各 4 段且内核串正确。
⇒ 判据是**「插件有没有出量」而不是「vol 有没有报错」**：报错为 0 但插件全空表，
说明符号表没被用上，不是「该发行版不支持」。

**`translation layer requirement not fulfilled` 的真因是路径，不是镜像**（V-33）。
报错形如 `Unsatisfied requirement plugins.PsList.kernel.layer_name` +
`kernel.symbol_table_name`，一行进程都出不来。直觉会去怀疑镜像不完整、banner 不匹配、
ISF schema 不合法 —— 本场景实测真因只有一个：**vol 只在 `symbols/linux/*.json` 找符号表**，
而 ISF 被放在了 `/var/tmp/isf-ky10.json`。一行即可修复：

```bash
mkdir -p symbols/linux && cp /var/tmp/isf-ky10.json symbols/linux/ky10.json
vol -f mem.lime --offline -s symbols linux.pslist     # -> 247 进程
```

⇒ ★★ **排障优先级：路径 > banner 匹配 > schema 校验 > 镜像完整性**（V-33）。
§6.2 的四步顺序，**前提是路径已经正确**；路径不对时，那四步全都在查一个没被加载的文件。

---

## 七、离线能力验证方法：`unshare -n` 构造真断网

> 判据（V-28）：`unshare -n` 造出来的是**真断网**（只有 `lo` 且 DOWN、无路由），且
> **不影响主机原有 SSH 会话** —— 所以可以放心在活机上先验一遍再上断网现场。

**怎么证明"这东西真的断网可用"？** 不能靠"我觉得它不联网"。

```bash
# root：直接进新网络命名空间（只有 lo，且 DOWN，无路由）
sudo unshare -n -- bash -c 'ip link; ip route; /opt/ir-kit/bin/vol --offline -f mem.lime -s symbols linux.pslist'

# 非 root：borrow 用户命名空间（能力受限，效果视发行版而定）
unshare -rn -- bash -c '...'
```

| 验证点 | 实测 |
|---|---|
| 隔离效果 | `ip link` 仅见 `lo`（且 DOWN）、`ip route` 为空 → **真断网** |
| 对主机影响 | **不影响主机自身 SSH**（隔离只作用于该命名空间内的进程） |
| 隔离下跑 vol | ✅ **成功**，输出与联网时**完全一致** |

> **方法学意义**：这给"离线可用"提供了一个**可复现的、不依赖拔网线的**验证手段。
> 每次改动离线包后，都应在 `unshare -n` 里复跑一遍核心链路，而不是相信"应该不联网"。

---

## 八、端到端实测结果（断网下的完整闭环）

环境：Ubuntu 26.04.1 / 内核 7.0.0-31-generic / 镜像 7.6 GB（LiME 格式，含三类植入标记）。

| 验证项 | 结果 |
|---|---|
| `vol --offline -f mem.lime -s symbols linux.pslist` | ✅ 输出完整进程列表（含 `systemd` pid=1 等） |
| **`unshare -n` 真断网下**复跑同一命令 | ✅ **同样成功**，结果一致 |
| 标记 A（进程**环境变量**） | ✅ 命中 **3 次**；`linux.envars` 读出 `sleep MARK_A IRKITMEM-ENV-…` |
| 标记 B（进程**堆内存**） | ✅ 命中 **229,026 次** |
| 标记 C（**已删除文件**内容） | ✅ 命中 **5 次** |

> **`linux.envars` 能读出 `MARK_A` 那行，是"镜像有效 + 符号表有效 + 插件链路有效"三重证明**——
> 它要求 Volatility 不仅认出了内核版本，还要能正确遍历进程的 `mm_struct` 与环境块。

**关于 LiME 镜像的一个技术细节**：LiME 格式**没有 ELF note**，因此 Volatility 的
`VMCOREINFO` 自动探测路径不可用，实际走的是 **`LayerStacker` 的 banner 匹配路径**——
这是**正常且预期**的行为，不是错误。看到日志里走 banner 路径**不必惊慌**。

---

## 九、磁盘镜像 / 容器 / ESE 库的离线读取（2026-10-17 实测）

断网现场最先递到手里的往往不是内存，而是**一块盘、一个取证容器、或一个 `.edb` 库**。
这一节的写法是**反向的**——先讲「哪个面读不出、读不出时该怎么说」，因为这一类的错误结论
几乎全是**把「我的工具没读出来」写成「盘上没有」**。

### 9.1 先问一句：这是哪个文件系统？（它决定「删了还能不能捞」· V-503）

**同一手法、两个文件系统，唯一变量 = FS 类型**（各造 64 MB 镜像，写含唯一指纹的文件、`sync`、删除、正常卸载）：

| 判据 | **ext4** | **NTFS** |
|---|---|---|
| `fls -rd` 的已删条目 | **`$OrphanFiles/OrphanFile-14`** —— **原文件名已丢** | **`-/r * 64-128-2: n_deleted.txt`** —— **原文件名完整保留** |
| `istat` 的删除痕迹 | **`Deleted: <时间>`**（`dtime` 保留） | `Not Allocated File` / `Links: 0`；**`$FILE_NAME` 属性仍在**（含 `Parent MFT Entry: 5`） |
| 恢复**内容** | ❌ `icat <inode>` → **0 字节**，`size: 0`、`Direct Blocks` 空（extent 已回收） | ✅ `icat -f ntfs <img> 64` → **18 字节，指纹命中 1 次，内容完整** |
| `tsk_recover` | 只吐出未删文件 | —— |

⇒ ★★ **判据**：
- **NTFS**：已删 ≠ 取不回。只要 **MFT 记录未被重用**，文件名与内容都在 ⇒ `icat -f ntfs` 直接取回；
  **判据 = `istat -f ntfs` 里是否仍列出 `$FILE_NAME`**。
- **ext4**：删除是**元数据级**的。目录项被清 ⇒ 文件名不可从文件系统结构恢复；extent 被回收 ⇒ `icat` 拿不回内容。
  ★ **唯一留下的结构化证据是 inode 的 `Deleted:`（`dtime`），可证明「此 inode 何时被删」**。
- ⇒ 现场问「这台被删的东西能不能捞回来」，**第一句反问必须是「盘是什么文件系统」**，不能笼统答能/不能。

**边界**：仅 ext4 默认参数 / `mkntfs`；删除后未做任何写入；**未测 SSD/TRIM 与后续覆盖**；NTFS 侧用的是 resident 小文件，**非 resident 大文件未测**。

### 9.2 「未分配空间里找不到」≠「内容没了」—— NTFS 的 resident 数据在 MFT 内（V-504）

同一份数据，两个面给出相反答案：`blkls -f ntfs ntfs.img > unalloc.bin` 后 grep 指纹 ⇒ **0**；
而 `icat -f ntfs ntfs.img 64` ⇒ **内容完整取回**。

机制：小文件的内容（resident data）**直接存在 MFT 记录里**，而 **`$MFT` 属于【已分配】区**
⇒ `blkls`（只输出未分配块）**在结构上就看不到它**，删除痕迹同理也在 MFT 里。

⇒ ★★ **判「内容是否还在」必须先分 resident / non-resident**；对 NTFS **必须查 `$MFT` 本身**
（`istat` / `icat` / `fls`），**不得只看 `blkls` 的未分配区**。
★ 反向对照：ext4 侧同一手法，`blkls` 未分配区里指纹**命中 2 次** ⇒ 两个 FS 在这一步行为**相反**，不可互相套用。

### 9.3 编码层：NTFS 文件名是 UTF-16LE，磁盘 `grep -a` 必 0 命中（V-505）

- `grep -ac "<已删文件名>" ntfs.img` ⇒ **0**，**而该文件名确实在盘上**（`fls -rd` 看得见）
- ``grep -ac "b_deleted" ext4.img`` ⇒ **1**（ext4 文件名以 **UTF-8** 存，ASCII grep 可命中）

⇒ ★★ **「在镜像上 grep 不到某文件名」不能作为「该名字不在盘上」的判据**（V-505）。
正确做法：**按 UTF-16 搜（`strings -e l`）或走解析（`fls` / `istat`）**。
★ **引用纪律**：拿「磁盘 strings 没搜到」当结论前，**先拿一个已知存在的名字做阳性对照**。
**边界**：仅 ASCII 文件名对照；**中文 / 长文件名行为未测**。

### 9.4 ext4 journal 不是删除溯源面；carving 只对有【魔数】的类型有效（V-506）

- `debugfs -R "logdump -a"` 对**正常卸载**的 ext4 镜像：输出**仅 1 行**，原文件名与指纹**均 0 命中**
  ⇒ ★★ **别指望从 ext4 journal 恢复「删除前的文件名」**。这一面**必须实测后再声称可用**，
  不得据「ext4 有 journal」直接推断「能查删除动作」。
- `foremost -i ext4.img -o carv` ⇒ **只产 1 个 `audit.txt`，未雕出任何目标文件**
  ⇒ ★★ **carving 依赖文件头魔数**：纯文本文件没有可识别魔数 ⇒ **必然雕不出**；
  而同一镜像 `blkls` + `grep` 能直接命中指纹 ⇒ ★ **「内容还在」与「carving 能捞出来」是两件事**。
  ⇒ **先用未分配区关键词检索（快、广），再用 carving 定型（慢、挑类型）**。
- **分区表阳性对照**：`mmls` 能正确识别 MBR（`DOS Partition Table` + `Linux (0x83)`）与 GPT
  （`GUID Partition Table (EFI)` + Safety Table / GPT Header / Partition Table / primary）。
  ★ **工程坑**：造 GPT 测试镜像必须用 `parted -s <img> mklabel gpt && mkpart`；
  **`sfdisk` 的 `label: gpt` 会「返回成功但静默不建分区」**（`sgdisk -p` 显示有表、分区行为空、`mmls` 输出为空）。

### 9.5 E01 / AFF：容器对 TSK **完全透明**，但有三条不许踩（V-507）

**结论**：E01 与 AFF 都是「只封装不改变」的容器 —— 挂载/解出后给 TSK 的字节与原始镜像**逐字节一致**，
`fsstat` / `fls` / `icat` / `blkls` **无须任何改动即可直读**。

| 环节 | 命令 | 实测结果 |
|---|---|---|
| 造 E01 | `ewfacquire -u -t case01 -f encase6 -c none -M logical -d sha1 -S 32MiB src.ext4` | ★ **输入可以是普通文件，不必是物理设备** ⇒ 容器可完全自造（演练/校验用） |
| 读元数据 | `ewfinfo case01.E01` | 案件号 / Examiner / 采集日期 / 扇区 / chunk 全可读；**内建 MD5 + SHA1** |
| 完整性 | `ewfverify -u case01.E01` | rc=0，**存储哈希 == 回算哈希** |
| 挂载 | `ewfmount case01.E01 mnt_ewf` → `mnt_ewf/ewf1` | sha256 **== 源** |
| 解出 | `ewfexport -u case01.E01 -t exp/out.raw -f raw` | 往返 sha256 **== 源** |
| 造 AFF | `affconvert -q disk.raw disk.aff` | `affinfo` 可读 **18 个 segment**（`imagesize` / `md5` / `sha1` / `pagesize` / `badsectors`） |
| 挂载 AFF | `affuse disk.aff maff` → `maff/disk.aff.raw` | sha256 **== 源**；`fls` 得 3 条目 |

⇒ **四条判据**：
1. 拿到容器，**先 `ewfinfo`/`affinfo` 读内建哈希并 `ewfverify`/`affverify` 回算**，再挂给 TSK；
2. **不要对容器文件本身做 `blkls` / `grep` / 挂载** —— 容器里没有文件系统；
3. 挂载物（`ewf1` / `disk.aff.raw`）**须回读 sha256 与原始镜像比对** —— 这是「挂载成功」的唯一可靠判据
   （**FUSE 返回 rc=0 不等于数据正确**）；
4. ★ **`ewfmount` / `affuse` 的挂载产物时间戳为 1970-01-01**（容器不保留宿主 mtime）
   ⇒ **不能用挂载物 mtime 推算证据时间**。

★ **跨容器哈希一致性**：E01 与 AFF 内建的 MD5/SHA1 完全相同 ⇒ **容器携带的是「源数据哈希」，不是「容器文件哈希」**
⇒ 两容器可互为校验；但**不可**拿容器文件自身的 sha256 与源比对。
★ **`ewfmount` vs `ewfexport` 取舍**：挂载是惰性读取（不占额外磁盘、但每次读走 FUSE，慢）；
`ewfexport` 一次性解出（占等量磁盘、后续全速）。**大镜像优先 `ewfexport`**。

### 9.6 容器上 `grep` 能不能命中，取决于**压缩档位**而不是格式（V-508）

现场常见做法是「`grep -a` 直接搜 E01/AFF，搜不到就判这块没数据」。实测（同一份源镜像、同一份指纹）：

| 对象 | 档位 | 体积 | `grep -ac 指纹` |
|---|---|---|---|
| 源 raw | — | 100,663,296 B | **1** |
| `case01.E01` | `-c none` | 33,536,200 B | **1** ← 未压缩时**能**命中 |
| `cbest.E01` | `-c best` | **195,691 B** | **0** |
| `disk.aff` | 默认压缩 | 90,427 B | **0** |
| 挂出物 `ewf1` / `disk.aff.raw` | — | 100,663,296 B | **1** |

⇒ ① 压缩容器里 grep 必 0 命中，**而这不是「内容不存在」**（压缩流里明文不连续）；
② **「E01 不可 grep」是不成立的半句真话**，说这话的人多半没区分档位；
③ **正确姿势**：`ewfmount`/`affuse` 挂载后 grep 挂出物，或 `ewfexport` 解出 raw 再 grep。
**在容器上 grep 只能当「存在性否定」的弱证据，绝不可当「无此数据」的结论。**

★ 与 9.3 是**两个独立成因、同一表象**：一个由**字符编码**造成，一个由**压缩**造成。**归因前必须先排掉另一个**——
判据：**把挂出物也 grep 一遍**。挂出物能命中 ⇒ 内容在盘上，是容器压缩问题；挂出物也不命中 ⇒ 查编码层。

### 9.7 E01 / AFF 工具链的三个静默失败（全部「没报错但结果不对」· V-509）

| # | 现象 | 真因 | 正确做法 |
|---|---|---|---|
| 1 | `ewfexport` → **rc=1**，日志只有 5 行重复的 `Error reading input, please try again` | 默认**交互提问**内容段大小，**无 tty（脚本/管道/paramiko）**下读不到输入就死循环重试 | ★ 加 **`-u`**。**凡 libewf 工具进自动化，一律带 `-u`**（`ewfacquire`/`ewfverify`/`ewfexport` 同族） |
| 2 | `ewfexport -t exp/out.raw` ⇒ 产物叫 **`out.raw.raw`** | `-t` 给的是**基名**，libewf **自己补 `.raw`**；`-f raw` 指定的是**格式**不是扩展名 | `-t` 只给到扩展名前（`exp/out`），并留意伴随文件 `out.raw.info`（内含 `<integrity_hash_values><MD5>`） |
| 3 | `affconvert src.ext4 disk.aff` → **`Invalid argument`**，`--help` 只一行 usage | ★★ **`affconvert` 靠【源文件扩展名】判输入格式**（manpage 明写须为 `raw`/`aff`），**没有 `-F` 选项** | 先改名：`cp src.ext4 disk.raw` 再转 |

⇒ **判据**：
1. ★ **凡「rc=1 但日志只有重复的同一行」⇒ 几乎一定是工具在等交互输入**，先加 `-u` 类开关，别去读那行错误；
2. ★★ **libewf/afflib 的参数不能用别家经验套**（版本间差异大）⇒ **先 `man` 再动手**；
3. **`affverify` 的 `no signing certificate present` 不是失败**（「容器未签名」的事实陈述），**rc 才是判据**。
★ **`E01 → AFF` 不支持**（`affconvert case01.E01 x.aff` ⇒ `Invalid argument`）⇒ 跨容器请**先 `ewfexport` 解出 raw 再 `affconvert`**。

### 9.8 「工具缺失」≠「环境不可达」：三层排查（AFF4 是这个判据的样板 · V-510）

现场最容易写出的一句错话是「某格式**环境不可达**」，理由写「工具都没装」。实测下来理由**完全错了**。

| 层 | 问题 | 核查动作 |
|---|---|---|
| **L1 包在不在源内** | 「没装」还是「源里根本没有」？ | `apt-cache policy <pkg>` |
| **L2 装了支不支持这个格式** | 装上了却不支持？ | **`grep -ri <格式名> <包目录>`** 看符号级有无；`dpkg -s <pkg>` 看 `Depends` |
| **L3 生态是否断代** | 格式与实现都在，但实现跑不动？ | 查依赖里**是否有已被移除的标准库模块**（`imp` / `lib2to3`，PEP 594） |

**本样板的实测**：L1 `ewf-tools` / `afflib-tools` / `python3-dfvfs` **源内都有**，只是没装（原判据在此就错了）；
L2 dfvfs 装好后 `import` OK（349 文件 / 37 类型 / 含 `EWF`），但 **`aff4` 符号级 0 命中**、`vfs/` 下只有 `gzip_*`/`zip_*`、
**`Depends` 无 pyaff4** ⇒ **上游从未把 AFF4 列为支持格式**；
L3 `pyaff4` 引用 **`imp`（3.12 移除）→ 补 shim 后推进到 `lib2to3`（3.13 移除）** ⇒ **两个 PEP 594 塌方点连续 ⇒ 生态断代**，
且本机只有 3.13/3.14、`apt-cache policy python3.11` 无候选。

⇒ ★★ **结论方向要改写成「哪一层不过」，不是「工具缺」**。
★ **`--no-deps` 报成功 ≠ 能用** —— 它只跳过依赖解析，**必须用 `import <子模块>` 反证**。
★ **判「某模块不存在」前先看 wheel 里到底有什么**（`unzip -l`）：
本轮一度把 `No module named 'aff4'` 当成「环境不支持」，**其实是自己导入路径写错**（顶层是 `pyaff4/` 不是 `aff4/`）。

★★ **零依赖判据（生态断代时仍可用）**：AFF4 的底座是 **ZIP64**，元数据用 RDF/Turtle 写在 `information.turtle`
⇒ **只用 `unzip -l <file>.aff4` 即可**判定：能列出 ZIP64 目录 **且** 存在 `information.turtle` ⇒ 是 AFF4 容器，
再读 turtle 可判**物理镜像 v1.0 / 逻辑镜像 AFF4-L 1.1 / 2.1 草案**以及是否稀疏/多卷。

### 9.9 ESE 库（`Windows.edb`）：库是**一组文件**，且「导不出」不等于「表是空的」（V-515 / V-516 / V-517）

**★ 首要事实（比「怎么打开」更前置）**：**ESE 库不是一个文件，而是一个文件集合** —— 实测同目录 **15 个条目**：
`Windows.edb`(25,165,824 B) · `Windows.jfm`(16,384 B) · `edb.jtx` / `edb00007.jtx` / `edb00008.jtx` / `edb00009.jtx` /
`edbtmp.jtx`（各 1,048,576 B）· `edb.jcp`(8,192 B) · `edbres00001.jrs` / `edbres00002.jrs` · 目录 `Config` / `GatherLogs` / `Projects`。
⇒ ★★ **只拷 `Windows.edb` 一个文件在原理上就不构成一个可解析的库** ⇒ **必须整目录成组拷贝**，缺 `.jfm` 会成为恢复阻断点。

**① 获取链（在线态三重阻断，全部有明确错误码）**

| 路径 | 结果 | 判据 |
|---|---|---|
| 在线单文件 `copy` / `findstr` | `另一个程序正在使用此文件` / `无法打开` | **SearchIndexer 独占**（`WSearch=Running`）——**不是读权限问题** |
| `esentutl /y <目录> /d <目录>`（系统自带 ESE 备份） | **`JET_wrnNyi, Function Not Yet Implemented`** + `CreateFile: (5)` | ★★ **最反直觉**：系统自带、专为此场景设计的备份工具直接报「未实现」⇒ **不能假设「有系统自带工具 ⇒ 拿得到」** |
| `esentutl /mh` | `JET_errFileAccessDenied` | 系统工具同样被独占锁挡住 |
| 已有卷影（10/14、10/15） | `All Users\…` 报占用；`ProgramData\…` 语法错误 | ★ **`All Users` 是 junction**，卷影前缀下解析不成立；且 `<实验主机路径>` 与 `C:\ProgramData` 是**同一文件的两个入口** ⇒ **按路径统计会重复计数同一份数据**；★ `cmd` 不支持 `\\?\GLOBALROOT` 前缀与通配符组合 |
| 创建当前卷影 | `wmic shadowcopy call createvolume` → **rc=44029** | **本会话账号无权创建卷影** ⇒ VSS 依赖授权，非默认可用 |

★ **闭环路径只有一条**：`net stop WSearch` → `SearchIndexer.exe` 退出 ⇒ **三重阻断同时消失** ⇒
`edb/jfm/5×jtx/2×jrs/jcp` **一次拷齐**（32,530,432 B）⇒ `net start WSearch` + 复验（`STATE=4 RUNNING`、`WIN32_EXIT_CODE=0`、新 PID）。
★ 停服务属**改变系统状态，须单独授权**，且采完必须起回并复验。

**② 完整性判据（`esentutl /mh`，停服务后才读得到）**

| 字段 | 实测值 | 含义 |
|---|---|---|
| `File Type` / `Format ulMagic` / `Engine ulMagic` | `Database` / `0x89abcdef` / `0x89abcdef` | ★ 确认 ESE（首 4 字节签名） |
| `Expected Checksum` / `Actual Checksum` | **同为 `0x1bf5ac70`** | ★★ **ESE 的完整性判据** —— 两者相等才算可解析 |
| `State` | `Clean Shutdown` | ★ 拷贝一致（`Dirty Shutdown` 才需日志恢复） |
| `Log Recovering` / `Log Required` | `0` / `0-0` | ★ 无日志恢复需求 ⇒ 整组拷贝自洽 |
| `Format ulVersion` | `0x620,20,0` | ★ Win10 1803 起格式（**实测值，勿套文献旧版**） |
| `Last Consistent` | 具体 UTC 时刻 | ★★ **索引的数据截止时刻** —— 比文件 mtime 更强的「新鲜度上界」 |

**③ 离线解析（Kali · libesedb）：能读结构，不能读内容**

- ★ **包名是 `libesedb-utils`（不是 `libesedb-tools`）** —— 后者报 `E: 无法定位软件包`，而 `esedbinfo`/`esedbexport`
  **本来就在 `/usr/bin/`** ⇒ 又是「源内有、只是包名不同」（同 9.8 的 L1）⇒ **确认包归属用 `dpkg -S /usr/bin/esedbinfo`**；
- `esedbexport` 打开时报 **`Database type: Windows Search.`** ⇒ libesedb 能正确识别该库类型，无需专用解析器；
- `esedbinfo` ⇒ **41 张表**，三段结构：ESE 系统表（`MSysObjects*` / `MSysObjids` / `MSysLocales` / `CatalogManager_*`）·
  ★ **词项表** `SystemIndex_Gthr`(7) / `GthrPth`(8) / `GthrAppOwner`(9)（`Gthr` = gathered terms）·
  ★ **分区数据表** `SystemIndex_1`(11) + **`SystemIndex_1_DATA_1…14` 与 `OCC_1…14` 成对**（14 分区，`szKey` 是文件名列，类型 `Large binary data`）·
  `ChangeTracking`(29)（判断「索引最后何时更新」的首选面）；
- `esedbexport` 正确用法（**`-f` 选项不存在**）：`-t <目标目录> -T <表名> <源文件>`；`-m all` 连索引一起导出。

**④ ★★★ 假零教科书：「导出为空」不是「表是空的」**

| 调用形态 | 工具自报 | 实际产出 | 判读 |
|---|---|---|---|
| `-T SystemIndex_Gthr` | `Export completed.` | ★ **0 文件** | ★★ **报成功、无产出 ⇒ 静默假零** |
| `-c windows-1252 -T SystemIndex_1` | `Export completed.` | **0 文件** | ⇒ **不是编码问题** |
| `-T SystemIndex_1_DATA_13` | `Export completed.` | **0 文件** | ⇒ **不是某张表的问题** |
| `-m all` | **报错中止**：`libesedb_long_value_get_utf8_string_size` → `unable to export record value: 309` → `unable to export table: 11` | 0 文件 | ★★★ **遇 `Long value`（`szKey` 那类）即整体中止** |

⇒ ★★ **两种失败形态必须分开判**：**「报成功 + 0 产出」= 静默假零**（最危险，不看产出文件数就会当成「表是空的」）；
**「报错 + 中止」** 至少给了错误文本。
★ **纪律：导出类工具的判据是【产出文件数 / 行数】，绝不是退出码或「completed」字样。**

⇒ **假零的四层互斥归因**：① 表确实为空 ② 数据在别的表 ③ **工具遇 `Long value` 导不出**（本例）④ 索引本身没有该数据（晚于 `Last Consistent`）。
★★★ 实测只能排除 ③④ 的组合 ⇒ **①② 未被排除** ⇒ **结论只能是「本工具导不出，不能判有无」**。

**⑤ 能力边界（可直接对外说的那张表）**

| 能做（已实测） | 不能做（已实测） |
|---|---|
| 识别库类型、列全部 41 张表及列定义 | **导不出数据行**（三态实测） |
| 配合 `esentutl /mh` 读 header 全字段（Checksum / State / `Last Consistent` / `ulVersion`） | `-m all` 遇 `Long value` 即中止 |
| ⇒ **足以做「结构取证」** | ⇒ **不足以做「内容检索」**（某文件是否被索引过、搜过什么关键字） |

★ Kali 侧 `libesedb-utils` **只装两个命令** —— `esedbinfo` / `esedbexport`；
`esedbverify` / `esedbcat` / `esedbhashtable` / `esedbcheck` **均不存在**；`python3-libesedb` 源内无候选 ⇒ **无 Python 绑定**。
★ **`esentutl /ms`（表流导出）实测 >300 s 未完成** ⇒ **不可用于现场**。
★ **在线查（`Search.CollatorDSO`）8 轮变量隔离【不通】**：ProgID 可创建（CLSID `{9E175B8B-F52A-11D8-B9A5-505054503030}`），
但 4 种 OLE DB DSN 串全 FAIL、3 种 COM 方法名全 FAIL、RCW 反射看不到方法名 ⇒ **降级为「未证实」边界**，不要写进能力清单。

**⑥ 修订后的推荐顺序（在线 → 离线 → 结构）**
① **在线** = `RecentDocs` / `TypedPaths` / `Jump Lists`（本包已有面，可得且比 edb 更权威，**无需停服务**）
② **离线** = 停 `WSearch` 后整组拷贝 + `esentutl /mh` 取 `Last Consistent`
③ **结构取证** = Kali `esedbinfo`（表/列/库类型）
★ **不推荐** `Search.CollatorDSO` · **不推荐** `esedbexport` 做内容检索 · **不推荐** `esentutl /ms`。

★ **表述纪律**：索引面缺失时写「**本轮索引面不可得，最近打开面显示……**」，
**不得写「未搜索到相关内容」** —— 前者是采信边界，后者是伪结论。
★★ 且 **搜索索引是【可重建的派生数据】⇒ 其存在不能作为「原始证据」**（与 `$MFT` / `Prefetch` 的本质差别）。

### 9.10 时间线：sleuthkit 免挂载管线的三个坑（都会让「时间线是假的」· V-113）

管线：`mke2fs` + `debugfs` 造镜像 → `fls -r -m` 产 bodyfile → `mactime` 出时间线。**全流程不需要 root（不挂载）**。

1. ★★ **`debugfs write` 不保留源文件时间戳** —— 写入后 inode 的 m/a/c **全变成镜像构造时刻**
   （bodyfile 里 6 行时间完全相同，与源文件真实 mtime 完全不符）
   ⇒ **必须 `set_inode_field … mtime @<epoch>` 显式写回**；
2. ★★ **免挂载构造会产生 `...b`（birth）行 = 构造时刻伪影** —— 同一文件在时间线里出现两条（真实 `mac.` 行 + 构造 `...b` 行）
   ⇒ **按字段类型过滤**（查「改动」只看 `mac`，`b` 视为构造产物）；
3. ★★ **`mactime` 默认按本地时区渲染**（实测 UTC `23:30` 显示成本地 `07:30`）
   ⇒ 跨源比对（evtx / journal）**必须显式 `-z UTC`**，否则得到「差 8 小时」的假偏移。

★ **判据**：时间线可用于「定位攻击时间窗内被改动的文件」（按日期过滤精确命中被改的 `/etc/startup.sh`，
而同窗口之前的 `/etc/web.conf` 不命中）；**前提是时间戳来源可信**（即先过坑 ①②）。

### 9.11 NTFS 时间戳篡改（timestomp）：单时间源必判错（V-538）

`SetCreationTime` / `SetLastWriteTime` / `SetLastAccessTime` 三个**用户态 API 只能改 `$STANDARD_INFORMATION`**；
`$FILE_NAME` 由内核维护 ⇒ **双源比对就是判据**。实测把 Creation 改到 2020-01-01：

| 字段 | `$SI`（用户态可改） | `$FN`（内核维护） |
|---|---|---|
| Creation / Modified / Accessed | 2019-12-31 19:04:05 (UTC) | **2026-10-18 01:33:55.760** ⇒ 差 **2482.3 天** |
| **MFTChanged** | **2026-10-18 01:33:56.479** | 2026-10-18 01:33:55.760 ⇒ **差 0.719 秒** |

★ `Get-Item` 回读 `CreationTime` 显示 2020-01-01 ⇒ **单时间源取证必得出「文件 2020 年就存在」的错误结论**。
★★★ **`$SI.MFTChanged` 是漏网之鱼**：`SetCreationTime` **不重置它**，它保留「SI 最后一次被修改」的真实时刻，
与 `$FN.MFTChanged` 差 **0.719 秒** —— 正是「文件创建后 0.7 秒执行了篡改」
⇒ **即使三个可改字段被改成一致值，`MFTChanged` 仍会出卖它**。

★ **`$MFT` 的读取路径：四条全堵，第五条才通**：
`File::Open('C:\$MFT')` 占用 · `vmrun copyFileFromGuestToHost`（Tools 以 SYSTEM 跑）报 `do not have access rights` ·
启用 `SeBackupPrivilege`（回读 `ok=True err=0`）后 `CreateFile` 仍 **err=5** · 四种组合（`\\.\C:\$MFT` / `C:\$MFT` × share × flags）全 err=5 ·
✅ **卷句柄 `\\.\C:` + `DeviceIoControl(FSCTL_GET_NTFS_FILE_RECORD = 0x00090068)`** ⇒ `ret=1036 recLen=1024 sig='FILE'`。
输出结构：`+0` 记录号、`+8` `FileRecordLength`(DWORD)、**`+12` 起为记录本体**；输入 8 字节 `LARGE_INTEGER` 记录号
（= `fsutil file queryfileid` 的低 48 位）⇒ ★★ **`SeBackupPrivilege` 对 `$MFT` 无效，别在这上面浪费时间**。

★ **两个假值陷阱**：① `fsutil usn readdata` 的 `Time Stamp` 篡改前后**均 `0x0` → 1601/1/1**、`Reason=0x0`
⇒ 拿它比对会得出「文件创建于 1601 年」；② `$SI` 与 `$FN` 的 resident 数据起点都是 **`pos + 0x18`**
（属性头 `0x10` + resident 值头 `0x08`），写成 `pos + 0x10` 会把 `parent_ref` 当 Creation 读、**四个时间戳整体错位一格**。
**边界**：未测第三方工具能否同改 `$FN`；`$FN` 在同卷重命名/移动时被内核刷新（未测）；本机记录大小 1024 B，4096 B 需改偏移。

---

## 十、断网现场操作顺序（专用）

```
阶段 0（有网时就该做）
  ├─ 05-symbol-gen.sh 生成目标内核的 ISF，随包携带
  └─ 全包自校验通过，记下哈希存于异地

断网现场
  ├─ 1. 00-kit-verify.sh            ← 介质自校验，不过就不用于取证
  ├─ 2. 登记时钟偏差               ← 断网时间线的前提
  ├─ 3. 02-acquire-mem.sh          ← ★ 最优先：内存（含断网期告警缓冲）
  ├─ 4. 01-triage.sh               ← 11 面只读取证快照（模块表先于 ss/netstat）
  ├─ 5. 03-analyze-mem.sh <镜像>   ← 离线解析内存
  ├─ 6. 04-package-evidence.sh     ← 分卷 + SHA256SUMS + 链路文档
  └─ 7. 结论：标注证据强度与未覆盖项
```

**为什么"先内存"而不是"先快照"**：`01-triage.sh` 跑完约 1–2 分钟，其中包含 `ss`/`netstat`，
会改动内核模块表（V-23）；而内存窗口受断电威胁最大。**两者都要做，但内存优先，且模块表要在跑 `ss` 之前单独采集。**

---

## 十一、已知边界与未实测项（如实标注，不得当结论用）

| 项 | 状态 |
|---|---|
| 本手册全部结论的环境 | Ubuntu 26.04.1 / 内核 7.0.0-31-generic / Python 3.14.4 / x86_64 ｜ **其他环境需重测** |
| 无 Python 3 的目标机 | ✅ **已实测（V-31）** —— 自带 `py-runtime/`（CPython 3.12.14 install_only_stripped 34 MB），覆盖 CentOS 7 (Python 2.7.5) / 麒麟 V10 (Python 3.7.9) |
| **非 x86_64 架构**（ARM/aarch64） | ⚠️ **部分实测（2026-09-29，V-68）** —— **采集**（换上游 `avml-aarch64` 后采出完整镜像）与**符号表**（aarch64 ISF 已生成并经 ELF `.symtab` 交叉验证 **7/7 一致**）**均已通过**；**结构化分析：上游发布版不可用 / 套用未合并的 PR #1088 后 ✅ 实测可用**（★ 2026-09-30 更正，V-73）。详见 `cross-kernel-isf-and-memory-analysis.md` §十 |
| **Windows 内存镜像的离线解析** | ✅ **已实测（2026-09-23）** —— WinPmem 采集 → RSDS GUID 提取 → 微软符号服务器下 PDB → 包内 `pdbconv.py` 转 ISF → vol3 `windows.pslist` 完整解析。**详见 `cross-kernel-isf-and-memory-analysis.md` 第九节** |
| 符号表在**断网机**上生成 | ❌ **不建议**：dbgsym 需联网下载，应在准备阶段完成 |
| **符号表的正确性验证** | ✅ **已实测（V-47）** —— `05-symbol-gen.sh` 第 6.5 步已内建修补 + 硬门禁（不达标中止）。**详见 `cross-kernel-isf-and-memory-analysis.md`** |
| **跨内核结构化分析（麒麟 V10）** | ✅ **已实测（2026-09-19 推翻 V-50 旧判定）** —— `kernel-debuginfo` 包在独立 `debug/` 子仓库、带完整 DWARF；ir-kit v16 起 ISF 已随包携带，**开箱即可做结构化分析**（★ **沿革陈述，非当前版本声明** —— 本包单点期望版本见 `ir-kit-bootstrap.md`「期望 ir-kit v24 或更高」）。**详见 `cross-kernel-isf-and-memory-analysis.md` 第四节** |
| **K8s / 容器环境** | ✅ **已实测（V-51 批次）** —— **详见 `kylin-kysec-and-cloudnative-forensics.md`** |
| LiME **内核模块**路线（编译 + `insmod`） | ✅ **已实测（2026-09-18，第 3 批报告 §4）** —— `lime-3.10.0-1160.el7.x86_64.ko` 采出 **100% 覆盖 / 8.59 GB** 镜像、不崩机；AVML 经 `/proc/kcore` 路线则覆盖率受主机负载影响（21.1%~89.9%）。**模块加载有内核 panic 风险，须先授权 + 快照 + 优先克隆机** |
| 15 GiB 级大内存主机的采集 | ✅ **已实测（2026-09-30，V-75）** —— 16 GiB 主机（MemTotal 15.067 GiB）avml 0.20.0 采出 **13.249 GiB / 850 段 / ≈63 s**，覆盖率 **82.8 %**（/System RAM）；vol3 端到端解析 284 进程（含采集器自身 PID 自证）；⚠️ 低端 4 GiB 覆盖仅 9.4 %（★ 已定因：avml 16 MiB 块级零消除，设计行为非采集失败） |
| 离线包在 CentOS 7 / RHEL 上运行 | ✅ **已实测（v17，2026-09-23 复验）** —— 00-kit-verify **25 通过 / 0 警告 / 0 失败**（MANIFEST 5003 文件通过），02 采集 + 03 分析端到端跑通 |
| **离线包在银河麒麟 V10 上运行** | ✅ **已实测（v17，2026-09-19）** —— 00-kit-verify **25 通过 / 0 警告 / 0 失败**；`unshare -n` 真断网下 vol 可跑 |
| **离线包 v10 在 Ubuntu 26.04 / kernel 7.0** | ✅ **已实测** —— 00-kit-verify **16 OK / 3 WARN / 0 FAIL**，端到端全流程跑通 |
| **v11 新增组件**（`bin/linir` / `scripts/08-linir-triage.sh` / 补回的 `02-validate-dump.sh`） | ✅ **已实测（2026-09-15，v12 补丁后）** —— 三者在真机执行通过：`02-validate-dump.sh` 在 128 上 **PASS 3 / WARN 0 / FAIL 0**；`08-linir-triage.sh` 在 136 报 **37 条证据**、139 干净机 **4 条**；`bin/linir` 升至 **v0.2.2**，5 类新规则全部命中 |
| **离线包 v11 / v12 的主机摆渡实测** | ✅ **v12 已完成（2026-09-15）** —— 4 台靶机 `bin/linir` / `02` / `03` / `08` 的 sha256 **全部一致**。★ **2026-09-17 已整合为单一完整分发包** `ir-kit-v12.tar.gz`（91,094,725 B，sha256 `da4e831c…7c6af`）—— 无需再叠加补丁。整合包已过**本地全量校验**：MANIFEST 4,994 条逐条 sha256 吻合、可执行位（0755×44）保留、除预期 7 文件外与 v11 **逐字节一致** |
| **Volatility 3 插件在 2.28.0 上的崩溃** | ❌ **未修复（上游 bug，非本箱代码）** —— `05-tty` / `06-kthreads` / `10-netfilter` / `11-sockstat` / `20-lsof` / `30-check_syscall` / `31-check_afinfo` 七个插件崩溃。脚本已按「数据行数」标注 ⚠️ 部分结果 / ⛔ 内部异常，**不再把已有情报当失败丢弃** |
| **套件自带 ISF 的内核覆盖范围** | ⚠️ **仅 CentOS 7.9（3.10.0-1160）一个** —— 其他内核（含 Ubuntu 26.04 / kernel 7.0）**无法离线做结构化内存分析**，`02` 会正确判 FAIL。**处置新内核主机前必须先用 `05-symbol-gen.sh` 补 ISF**，否则内存取证这条路走不通 |
| **AVML 0.20.0 在 kernel 7.0 上的采集** | ❌ **产出残缺镜像** —— kallsyms 仅 23 行、`psscan` 0 个 PID。需等上游适配或更换采集器 |

> **输出纪律**：以上未实测项，在报告中**必须标注"未实测"**，不得写成"不支持"或"可用"。
> 正确表述示例："本次离线分析覆盖了进程、环境变量、网络连接三类证据面；未覆盖 Windows
> 内存解析，原因为当前离线包未在该场景实测。"

---

## 判据接线：AVML 路线的准入前提（v2.9.25 · V-21）

### 端到端内存采集成功，且无需加载内核模块

AVML 路线的端到端内存采集实测成功，**无需加载内核模块**（V-21）。
★ 这条的意义在**前提判断**上：如果目标机**不允许加载 LKM**（签名强制 / 内核不允许 /
合规禁止），AVML 是可行路线；反过来说，`LiME` 需要内核模块，在签名强制环境下要先解决签名,
否则「采不到内存」的原因是**加载失败**，不是「内存不可采」。

⇒ 现场顺序：先判「能不能加载模块」，再选采集工具；不要先选工具再去撞模块签名。
（配套：`lkm-kernel-hide-mechanism.md` 的签名结论、本包 §十一 的镜像准入判据。）

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A11** → 全文 · **A137** → V-503 / V-506 · **A138** → V-507 / V-508 / V-509 / V-510
- **A142** → V-503 / V-504 · **A144** → V-516 · **A145** → V-517
- **A166** → V-538
