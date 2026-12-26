> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 跨内核结构化分析与 ISF 符号表生成（强制步骤）

> **本文件解决什么**：内存镜像拿到了、Volatility 3 也跑起来了，但**符号表（ISF）这一步出问题**——
> 表现为"插件全空表"、"0 命中"、"symbol_table_name not fulfilled"，而工具**不报错、返回码为 0**。
> 这是离线内存取证里**最隐蔽、最容易把错误结论写进报告**的一环。
>
> **本文件所有结论源于授权主机的端到端实测**（2026-09-11 ~ 2026-09-23），覆盖
> Ubuntu 26.04 / kernel 7.0、CentOS 7.9 / kernel 3.10、银河麒麟 V10 SP3 / kernel 4.19、
> **Windows 10 1909 / 10.0.18363（第九节，PDB→ISF 路线）**。
> 未实测项在末节如实标注。
>
> **与其他 reference 的关系**：`offline-ir-playbook.md` §6 讲"符号表从 dbgsym 怎么生成"；
> **本文件讲"生成出来的符号表到底对不对、怎么量化验证、错了怎么修"**——两者必须合起来读。

---

## 一、为什么单独讲这一节：一个 `rc=0` 的静默失败

**真实踩坑（2026-09-14，Ubuntu 26.04 / kernel 7.0.0-31-generic）**：

用 `dwarf2json` 从上游发行版 dbgsym 的 `vmlinux` 生成 ISF，全流程：

| 环节 | 结果 |
|---|---|
| `dwarf2json` 退出码 | **`rc=0`** ✅ |
| 产出 JSON 合法性 | **通过** ✅ |
| JSON Schema 校验 | **通过** ✅ |
| `linux.banners` 识别内核 | **成功** ✅ |
| `symbols.linux_banner.constant_data` | **存在且正确** ✅ |
| **`linux.pslist`** | ⚠️ **能出结果，但大量本该有的插件输出为空/残缺** |
| **`linux.mm_struct` 关键类型** | ❌ **`mm_struct` 只有 2 个成员（正确应为 73 个）** |

**根因（上游工具缺陷，非使用者错误）**：

`dwarf2json v0.9.0` **未实现 DWARF `DW_AT_export_symbols = 1` 的匿名 struct 展开（flatten）**。

Linux 内核源码里大量存在这种写法：

```c
struct mm_struct {
    struct {
        struct maple_tree mm_mt;   /* 匿名内嵌 struct，无字段名 */
        ...
    };
    unsigned long task_size;
    ...
};
```

GCC 会把它编译成"**匿名成员**"——DWARF 里带 `DW_AT_export_symbols=1` 标记，
语义等同于把内层字段**直接提升到外层**。`dwarf2json` 不认这个标记 ⇒ **内层字段全部丢失**，
外层结构体只剩真正有名字的那几个字段。

**实测塌陷规模（7.0 内核，951 个类型受影响）**：

| 类型 | 正确成员数 | 塌陷后 | 丢失内容 |
|---|---|---|---|
| `mm_struct` | **73** | **2** | 进程地址空间的全部关键字段（`arg_start`/`env_start`/`start_stack`/`pgd`… 全丢） |
| `maple_node` | **11** | **1** | `parent`、`slot[31]` 等树结构字段全丢 |

**危害分级：P0**。因为 `mm_struct` 塌陷会直接废掉 `proc.Maps`、`envars`、`pagecache`
等一大批依赖进程地址空间的插件——**而它们不报错，只是输出空**。

> **判据铁律**：**"插件跑了、没报错"绝不等于"插件拿到了正确数据"。**
> 必须先量化符号表本身的正确性，再谈插件输出。

---

## 二、强制第一步：ISF 匿名展开修补（不可跳过）

### 2.1 修补脚本与门禁

工具链内已固化 `scripts/patch_isf_anon.py`，且**已由 `scripts/05-symbol-gen.sh` 的第 6.5 步
自动调用**（先 dry-run 报告、再 `--apply` 原地写回并自动备份 `.orig`）——
即在 ISF 生成后、投入分析前**必然被执行**。它做三件事：

1. 扫描 ISF 中所有**匿名内嵌 struct/union**（`unnamed_*` 或 `__anon_*` 命名的成员）
2. 按 `DW_AT_export_symbols` 语义**递归提升**内层字段到外层（union 分支的 offset **不叠加**，是覆盖语义）
3. 对**具名引用**做递归展开，深度上限 **24**

```bash
# 常规路径：交给 05-symbol-gen.sh，第 6.5 步自动修补 + 硬门禁（无需手工跟跑）
bash scripts/05-symbol-gen.sh

# 仅当要对「已有的」ISF 单独动手时（★ 原地修改，须加 --apply；不加则只报告不生效）
python3 scripts/patch_isf_anon.py <isf.json> --apply
xz -9 <isf.json>          # 产出 <isf.json>.xz，放入 symbols/linux/
```

### 2.2 硬门禁阈值（v10 起为强制）

修补**是否有实际效果**不能靠"看起来字段变多了"判断，必须量化：

| 检查项 | 门禁阈值 | 不达标含义 |
|---|---|---|
| `mm_struct` 成员数 | **≥ 5** | 匿名展开未生效 ⇒ 所有依赖进程地址空间的插件结果不可信 |
| `maple_node` 成员数 | **≥ 8** | 同上，且影响 `pagecache`/VMA 遍历 |

```bash
# 门禁自检（可直接执行）
python3 - <<'PY'
import json,sys
isf=json.load(open("patched.json"))
def n(t):
    for i in isf["symbols"]:
        for k,v in isf["symbols"][i]["types"].items():
            if k.endswith(":struct "+t) or k=="struct "+t:
                return len(v.get("fields",{}) if isinstance(v,dict) else {})
    return 0
mm,mp=n("mm_struct"),n("maple_node")
print("mm_struct=%d maple_node=%d"%(mm,mp))
print("GATE:", "PASS" if mm>=5 and mp>=8 else "FAIL — 制品不可用于取证")
sys.exit(0 if mm>=5 and mp>=8 else 3)
PY
```

> ⚠️ **门禁不通过 ⇒ 这份 ISF 不得用于取证，更不得据此下"无异常"结论。**
> 正确动作：回到 `05-symbol-gen.sh` 重生成 + 重修补；若仍不过，判定该内核**暂不支持结构化分析**（见第五节）。

### 2.3 ⚠️ 修补脚本的命名陷阱（实测踩过）

**真实 ISF 里的匿名字段名是 hashed 形式，不是 `X__anon_0`**：

```
真实产物：unnamed_615deef4ae78592c
错误假设：mm_struct__anon_0
```

写修补脚本或写单测 fixture 时**必须照抄真实产物结构**。我们曾因此误判"修补脚本有 gap"——
单测 fixture 用了假名字，跑通了却发现对真实产物无效，**双向复现后才定位是 fixture 的问题**。

> **方法论铁律**：**单测 fixture 必须从真实产物逐字复制结构**（含 hashed 名、union 分支层次），
> 自造的"简化 fixture"只能证明脚本自洽，**不能证明脚本可用**。

---

## 三、符号表落点：只能对，不能猜

**实测踩坑（2026-09-14，E2E）**：把符号表放到 kit 的**兄弟目录**（`/var/tmp/irkit/v10-test/symbols`），
`linux.pslist` 等 **22 个插件全部空表**。

**根因**：`03-analyze-mem.sh` 读的是 **`$_KIT/symbols`（工具包自身目录）**，不是外部路径。

**正确落点（二选一，不要混）**：

```bash
# ① 放进离线包自身（推荐，随包分发）
<kit>/symbols/linux/<内核版本>.json.xz

# ② 放进用户级 Volatility 缓存（仅当次机器有效，不随包走）
~/.cache/volatility3/symbols/linux/<内核版本>.json.xz
```

| 陷阱 | 说明 |
|---|---|
| `-s <path>` 参数 | **只对当次命令有效，不写入缓存** ⇒ 下次忘了加就找不到 |
| Volatility 缓存库 | 是 **`identifier.cache`（Python pickle）**，**不是 sqlite**；删除后重跑即重建 |
| `03-analyze-mem.sh` 步骤 0 | 找不到符号表时**只 WARN 不 abort** ⇒ 脚本会继续跑，最后得到一堆空表。**看到 WARN 就必须停下来处理** |

> **操作纪律**：跑 `03-analyze-mem.sh` 前，先确认步骤 0 **没有 WARN**。有 WARN 就先把符号表放对位置。

---

## 四、跨内核能力边界：什么能做、什么不能做

**核心结论（★ 2026-09-19 实测推翻 2026-09-14 的判定）**：

> **银河麒麟 V10【可以】生成 ISF，且已在真机端到端跑通。**
> 2026-09-14 的"不可生成"结论**已被实测推翻** —— 原因不是"厂商不提供 DWARF"，
> 而是**当时找错了位置**：厂商确实提供带 DWARF 的 `kernel-debuginfo` 包，
> 只是它放在**独立的 `debug/` 子仓库**里；顶层 base 仓库的 repodata **不索引**该子仓库，
> 因此 `yum search` / `yum provides` **必然搜不到**（原作者的观测本身没错，错的是由此推出的结论）。
>
> ★ **对外表述请用**："麒麟 V10 具备内存结构化分析能力，前提是取到厂商 debuginfo 仓库中的
> `kernel-debuginfo` 包（实测可直接下载）" —— 不要再写"不得宣称支持"。
> ★ **ir-kit v16 起该 ISF 已随包携带**（`.json.xz`，仅 1.6 MB）⇒ 麒麟**开箱即可**做内存结构化分析。

### 4.1 原判定过程 × 2026-09-19 逐条复验（麒麟 V10 SP3 / kernel 4.19.90-89.11.v2）

| 尝试路径 | 结果 | 原因 |
|---|---|---|
| 仓库找 `kernel-debuginfo`（**顶层 base 仓库**） | ❌ `No matching Packages` | ★ **观测没错、结论错了**：厂商确有该包，只是放在**独立的 `debug/` 子仓库**里，顶层 repodata 未索引它。`debug/` 子目录**自带 repodata**，索引 `kernel-debuginfo` **5 次**（x86_64 与 **aarch64 各 5 次**） |
| 从 `bzImage` 提取 `vmlinux` | ⚠️ 部分成功 | gzip 流起始于偏移 `0x487c`，可解出 vmlinux（**但取样对象选错了**，见下两行） |
| 检查**从 bzImage 提取的** `vmlinux` | ❌ **37 个节，0 个 debug 节** | ★ 观测正确，但**发行版一律剥离主镜像的 DWARF**；带 DWARF 的 vmlinux 在 debuginfo 包内（`/usr/lib/debug/lib/modules/<rel>/vmlinux`） |
| `dwarf2json linux --elf vmlinux` | 用 bzImage 的 vmlinux：❌ `rc=1`、0 字节<br>**用 debuginfo 包内的 vmlinux：✅ `rc=0`、直接成功** | 因取样对象而**必然**失败；换成正确的 vmlinux 后**一次通过** |
| `System.map` 替代 | ❌ 不可行 | 只有符号地址，**无类型/结构体布局** |
| BTF 转换通道 | ❌ **当前链路无** | ISF 需要结构体类型布局，BTF 在本工具链无转换实现 |

**★ 更正后的结论（2026-09-19 实测）**：

ISF 的**充分必要条件是有 DWARF 调试信息** —— 这一点没错。
错的是"麒麟 V10 没有可用的 DWARF"这个前提：**`kernel-debuginfo` 包内的 vmlinux 带完整 DWARF**。

实测证据链（2026-09-18，麒麟 V10 SP3）：

| 环节 | 实测 |
|---|---|
| 目标包 | `<baseurl>/debug/kernel-debuginfo-4.19.90-89.11.v2401.ky10.x86_64.rpm` → **HTTP 200 / 491,183,700 B（468 MiB）**；aarch64 同名包同样可下载（HTTP 200，repodata 索引 5 条） |
| 包内 vmlinux | `/usr/lib/debug/lib/modules/<rel>/vmlinux` → **610 MB，ELF 标注 `with debug_info, not stripped`** |
| `dwarf2json` | **`rc=0`**，产出 ISF（原始 33 MB → 匿名修补后 21.2 MB → 压缩 **1.6 MB**），无 OOM |
| `05-symbol-gen.sh` 端到端 | **`rc=0` / 1170 秒**跑通。★ 该脚本第 22 / 95 / 103 行**早已内建**这条麒麟路径（第 95 行注明"麒麟 89.11 实测如此"）⇒ **脚本知道，文档当时不知道** |
| 采 + 析端到端 | `02-acquire-mem.sh` rc=0（镜像 6.9 G，覆盖率 105.8%）；`03-analyze-mem.sh` rc=0，**22 ✅ / 2 ⚠️ / 0 ⛔**（`01-pslist` 263 行、`21-maps` 11,389 行、`22-pagecache` 179,827 行） |
| 随包交付 | ★ **ir-kit v16 起把该 ISF 随包携带**（`.json.xz`，1,651,600 B）⇒ 麒麟**开箱即可**，无需现场在线生成 |

⇒ 这不是"上游制品形态决定的硬边界"，而是**获取路径的问题**。**边界已解除。**

### 4.2 降级路线（★ 仅在**确实**取不到 debuginfo 时才需要）

★ 先回看 4.1：**麒麟 V10 已可生成 ISF，且 ir-kit v16 已随包携带**。
只有当目标内核确实取不到 debuginfo 包时，才需要走下面这条路。
跨内核**结构化分析**不可行 ≠ 什么都做不了 —— 降级到**跨内核原始内容检索**，
实际取证价值仍然很高（2026-09-14 G55b 已证可用）：

| 能力 | 是否可用 | 说明 |
|---|---|---|
| 全文/字节串检索（IOC、路径、命令、密钥） | ✅ **完全可用** | LiME 格式无压缩，`grep -abo` 直接打 |
| 凭证素材提取（环境变量块、token 字串） | ✅ **可用** | 走字节模式匹配，不依赖符号表 |
| 已删除文件内容残留 | ✅ **可用** | 同上 |
| 进程列表 / 地址空间 / VMA | ❌ **不可用** | 需符号表 |
| 网络连接解析（`netstat`） | ❌ **不可用** | 需符号表 |

> ★ **适用前提**：仅当**确实没有**可用 ISF 时才用下面这套降级表述 ——
> **麒麟 V10 已不属此列**（见 4.1，ir-kit v16 起开箱可用）。
>
> **输出纪律**：跨内核场景下，报告里的能力声明必须**降级表述**：
> ✅ 正确："本次对麒麟 V10 主机完成了**内存原始内容检索**（IOC / 凭证 / 路径三类），
> 未覆盖进程结构、网络连接与地址空间，原因为该内核无可用 ISF 符号表。"
> ❌ 错误："完成了内存取证分析"（会被理解为结构化分析已完成）。

### 4.3 解锁路径（给未来留门）

| 路径 | 成本 | 评价 |
|---|---|---|
| **厂商 debuginfo 仓库取 `kernel-debuginfo`** | 低（**已实测可直接下载**） | ★ **本路径已解锁** —— 麒麟 V10 x86_64 与 aarch64 均有；`05-symbol-gen.sh` 已内建 |
| **直接用 ir-kit v16 随包携带的麒麟 ISF** | **零** | ★ **首选** —— 麒麟 `4.19.90-89.11.v2401.ky10` 开箱即可用，无需联网 |
| 自研 BTF → ISF 转换器 | 高 | 理论可行，需实现完整类型布局映射 |
| 降级走原始内容检索 | 零 | 仅在**取不到 debuginfo** 时使用；已实测可用 |

---

## 五、门禁分母铁律：检测类脚本的覆盖率必须折算

**真实踩坑（2026-09-14，kernel 7.0）**：自研检测器 `detect_pathless_rx.py` v3.1
以 `pslist` 全集为分母计算"无路径可执行映射"覆盖率，
在 kernel 7.0 上**恒定判假 FAIL（rc=3）**。

**根因**：`pslist` 输出**包含内核线程**（kthread）。7.0 上 `pslist` 共 **258** 行，
其中**内核线程 222 个**。内核线程本来就**没有用户态文件映射**，
把它们算进分母 ⇒ 分母虚高 ⇒ 覆盖率永远不达标 ⇒ **误报**。

**修正（v3.2）**：

```bash
# 新增 --kthreads 参数，把内核线程从分母里剔除
python3 detect_pathless_rx.py --dump mem.lime --kthreads 222
# 254 - 218 = 36 个用户态进程；35 个有路径映射 ⇒ 35/36 = 97.2%  PASS ✅
```

**安全默认三态门禁（关键设计）**：

| 场景 | 行为 |
|---|---|
| 提供了 `--kthreads` | 按折算后分母判定，覆盖率达标 ⇒ `PASS` |
| **未提供 `--kthreads`** | **低覆盖度仍然判 `FAIL`**（不静默放行） |
| 覆盖率偏高但存在已知盲区 | `ADVISORY` |

**退出码约定**：`{PASS: 0, ADVISORY: 4, FAIL: 3}` —— 脚本化流程里可直接用退出码做门禁。

> **为什么"安全默认"很重要**：如果把"没传 kthreads"处理成"跳过检查直接放行"，
> 那么一个忘传参数的调用会产生**假 PASS**——这比假 FAIL 危险得多。
> **门禁脚本的设计原则：宁可误报，不可漏报；缺参数时收紧，不放宽。**

**实证（2026-09-14）**：在一次符号表落点错误的 E2E 中，
步骤 3.5 的门禁**主动报出"门禁未过（结果不可采信）"**，
而不是静默报"0 命中/全通过"——这正是"安全默认"设计的价值所在。

---

## 六、端到端实测基线（v10 工具链）

环境：Ubuntu 26.04.1 / kernel **7.0.0-31-generic** / 镜像 7.6 GB（LiME 格式）。

| 插件 / 脚本 | 实测基线值 | 用途 |
|---|---|---|
| `linux.pslist` | **258** 行 | 进程全集（含内核线程） |
| `linux.kthreads` | **222** | 内核线程数 ⇒ 门禁折算分子基准 |
| `linux.proc.Maps` | **4,986**（35 个 PID） | 进程地址空间映射（**依赖 `mm_struct` 正确性**） |
| `linux.pagecache` | **38,550** | 页缓存文件（**依赖 `maple_node` 正确性**） |
| `linux.check_syscall` | **457** | 系统调用表校验 |
| `linux.kmsg` | **3,431** | 内核环形缓冲 |
| 步骤 3.5 门禁 | **`PASS 35/36 = 97.2%`** | 自动折算并判定 |
| 干净机（139）误报数 | **0 / 35** | 零误报验证 |

> **这套基线怎么用**：换一台主机做内存分析时，**先跑出这 6 个数字**，
> 与基线**同数量级**才说明符号表与插件链路正常。
> **数量级明显偏低（例如 `proc.Maps` 只有几十行）⇒ 立刻怀疑 `mm_struct` 塌陷，回到第二节跑门禁。**

---

## 七、上游缺陷上报（应做未做，如实标注）

| 项 | 状态 |
|---|---|
| `dwarf2json` 匿名 struct flatten 缺陷 | ⚠️ **已定位根因，尚未向上游提交 issue** |
| 影响版本 | `dwarf2json v0.9.0`（当前最新） |
| 影响面 | 所有含匿名内嵌 struct 的内核（现代 Linux 内核普遍存在） |
| 触发条件 | 无需特殊操作，**默认生成即触发**，且 `rc=0` 无任何告警 |
| 缓解方式 | 本工具链的 `patch_isf_anon.py`（`05-symbol-gen.sh` 第 6.5 步自动调用）+ 硬门禁 |

> **给使用者的提醒**：在**任何**用 `dwarf2json` 生成 ISF 的场景（不只本工具链），
> 都应执行第二节的门禁检查。**这是上游工具的行为，不是某个工具包的私有问题。**

---

## 八、已知边界与未实测项（如实标注，不得当结论用）

| 项 | 状态 |
|---|---|
| 本文件全部结论的环境 | Ubuntu 26.04 / 7.0 · CentOS 7.9 / 3.10 · 麒麟 V10 / 4.19（x86_64）· **Windows 10 1909 / 10.0.18363（第九节）**｜**其他环境需重测** |
| 门禁阈值（`mm_struct≥5` / `maple_node≥8`） | ✅ 在 7.0 实测标定 ｜**其他内核版本的最优阈值未标定**，当前阈值作**下限**用 |
| **ARM / aarch64** 的 ISF 生成 | ✅ **已实测（2026-09-29，V-68）** —— 麒麟 V10 SP3 aarch64 / 内核 4.19.90：厂商 `debug/aarch64/` 子仓库 `kernel-debuginfo` **HTTP 200**（383 MB）→ `vmlinux` **314,176,576 B**（含 DWARF）→ dwarf2json **29 秒**出 ISF（151,102 符号 / 11,162 类型），修补后 `mm_struct` **10→67**；★ 并与 vmlinux 的 **ELF `.symtab` 独立交叉验证 7/7 逐位一致**。详见 **第十节**｜★ **v1.31.16 补测：从零生成的路径已打通并可复现** ——目标机跑 `05-symbol-gen.sh` 的第 1-4 步解出 `vmlinux`（sha256 `ffe5b89f…`，与手工产物逐位一致），在 x86_64 上用 `--elf <vmlinux>` 生成 ⇒ ISF **解压后 JSON 与既有正本逐字节一致**（`a08931e2…`），`linux.pslist` 得 **141 进程**。工具：`ir-kit v21`（`05-symbol-gen.sh --elf` / `09-aarch64-mem.sh isf`） |
| **CentOS 7（3.10）** 兼容性 | ✅ 已实测 —— glibc 2.17 下 `dwarf2json` 原生可用，22 秒出 ISF（27,685,105 B） |
| **麒麟 V10（4.19）** ISF 生成 | ✅ **已实测可行**（2026-09-19 推翻旧判定）—— `kernel-debuginfo` 包在独立 `debug/` 子仓库，带完整 DWARF；ir-kit v16 起 ISF 已随包携带，见第四节 |
| 修补脚本对 union 分支 offset 的处理 | ✅ 已实测修正（offset **不叠加**），深度上限 24 |
| `dwarf2json` 上游 issue | ⚠️ **未提交** |

> **对"二进制一跑就崩"的归因纪律**（2026-09-11 踩坑）：
> 曾把 `dwarf2json` 在 CentOS 7 上的失败归因为"glibc 2.17 不兼容"——
> **实测证明是误判**：真因是 `curl -L` 被 keep-alive 挂住导致**文件截断**。
> **危险跳跃**：把"二进制跑不起来"直接归因成"环境不兼容"。
> **正确顺序**：① 先证明二进制完整（上游发布的 sha256 / 文件大小比对）② 再怀疑环境。

---

## 九、Windows 内存取证：PDB → ISF 路线（2026-09-23 实测闭环）

> 本文件前八节只覆盖 Linux（Ubuntu / CentOS / 麒麟）。本节补齐 **Windows** 面：
> **WinPmem 采集镜像 → PE 提取 RSDS GUID → 微软符号服务器下 PDB → 包内 `pdbconv.py` 转 ISF → vol3 `windows.pslist` 解析**，
> 全链路已在 Win10 1909（10.0.18363 / x86_64）真机端到端闭环。
>
> 这与 Linux 的 `dwarf2json` 路线是**两套独立的符号表生成机制**：
> Linux 走 DWARF（dbgsym/debuginfo），Windows 走 **PDB（CodeView RSDS）**。

### 9.1 全链路五环（每环都有确定性锚点）

| 环 | 动作 | 实测结果（Win10 1909） |
|---|---|---|
| ① 采集 | `winpmem.exe <output>` | `mem140.raw` 9,663,676,416 B（完整 `0x240000000` 地址空间），11.2s 完成；返回 exitcode=1 属正常，文件非空即成功 |
| ② GUID 提取 | 解析 PE 的 CodeView 段（`IMAGE_DIRECTORY_ENTRY_DEBUG` → RSDS） | `ntoskrnl.exe` PDB GUID `F3A4F64B6F639A058AD6F33155ACA4F6`，Age=1，pdb 名 `ntkrnlmp.pdb` |
| ③ PDB 下载 | 微软公共符号服务器（主机 `msdl.microsoft.com`，路径 `/download/symbols/<pdb>/<guid><age>/<pdb>`） | HTTP 200，7,719,936 B，魔数 `Microsoft C/C++ MSF 7.00` |
| ④ 转 ISF | 包内 `py/volatility3/framework/symbols/windows/pdbconv.py` | `ntkrnlmp.json` 5,031,305 B，**35800 符号 / 1549 类型**，schema 6.1.0 |
| ⑤ 解析 | `bin/vol.py -f mem140.raw -s <kit>/symbols windows.pslist` | 进程列表完整：System/lsass/Sysmon64/explorer 全在列，符号零报错 |

### 9.2 GUID 字节序坑（首次 404 的根因）

RSDS 记录里的 GUID **前 4+2+2 字节是 little-endian、后 8 字节保持原样**。
微软符号服务器用的是**标准 GUID 文本序**（`Data1` 段反读）。

```
RSDS 原始字节（LE）:  4B F6 A4 F3  6F 63  9A 05  8A D6 F3 31 55 AC A4 F6 1
标准 GUID 文本序:     F3A4F64B-6F63-9A05-8AD6-F33155ACA4F6  （URL 里去掉连字符）
```

- 前 4 字节 `4B F6 A4 F3` → 反读为 `F3A4F64B`
- 后 8 字节 `8A D6 F3 31 55 AC A4 F6` → 原样 `8AD6F33155ACA4F6`
- **做错顺序 ⇒ 下载 URL 404**（第一次踩坑就是这么定位的）。

### 9.3 PDB 转 ISF 的调用坑

1. **入口是 `bin/vol.py`，不是 `python -m volatility3.cli`** —— 后者报
   `No module named volatility3.cli.__main__`。`bin/vol.py` 内容即 `from volatility3.cli import main; main()`。
2. **`PdbReader` 的方法名是 `get_json()`**，不是 `get_isf()`。
3. **volatility3 的 `FileLayer` 需要 `file:///` URL** —— 传 Windows 原生路径 `C:\...` 会被 urllib 当成 scheme `c`，
   报 `unknown url type: c`。修法：`file:///C:/Users/...`（三斜杠）。CLI 的 `-f` 会先做 `os.path.exists`（不认 file://），
   故 **Python 直调 `PdbReader` 比 CLI 更稳**。
4. **pefile 2024.8.26 字段名不兼容旧脚本** —— CodeView 字段是 `CvSignature`（bytes），无顶层 `Guid` 属性；
   **直接按原始字节手工解析 RSDS 最稳**（不依赖 pefile 版本）。

### 9.4 符号表落点与随包分发

```bash
# 与 Linux 路线一致，落进包自身（随包分发）
<kit>/symbols/windows/ntkrnlmp.json
```

- vol3 的 `-s <kit>/symbols` 指向 `symbols/` 根目录即可，Windows/linux 子目录自动识别。
- 注意：包内 `py-runtime/bin/python3` 是 **Linux ELF**；在 Windows 本机验证需用 Windows Python +
  `PYTHONPATH=<kit>/py`。**真实取证仍在目标机所属平台或分析机上跑**，不依赖目标机装 Python。

### 9.5 Windows 面能力边界

| 能力 | 是否可用 |
|---|---|
| `windows.pslist` / `psscan` / `cmdline` / `handles` | ✅ 已实测（`pslist` 全字段正常） |
| 需另下载对应 PDB 的其它 Windows 插件（如 `registry`、`filescan`） | 路线相同，但**每个内核/模块的 PDB 都要单独获取**，未逐一实测 |
| **不同 Windows 版本/构建**（如 Win11、Server） | 路线一致，但 GUID 会变，需按目标机 `ntoskrnl.exe` 重新提取下载 |
| 无网络环境的 PDB 获取 | ⚠️ 微软符号服务器需联网；离线场景须**预先按目标机构建号备好 PDB/ISF 再进现场** |

> **与 Linux 路线的关键差异**：Linux ISF 靠 dbgsym 的 DWARF（`dwarf2json`），
> Windows ISF 靠 PDB 的 CodeView（`pdbconv.py`）。两者共享 vol3 的符号表消费层，
> 但**生成工具、输入格式、字节序坑完全不同**，不可混用。

---

## 十、aarch64（ARM64）路线：采集与符号表可行，**分析——上游发布版不可行 / 套 PR #1088 后可用**（2026-09-29 首测 · 2026-09-30 更正）

> **触发**：能力总表长期列「ARM / aarch64 —— 未实测」。本次在**本机 QEMU 模拟的麒麟 V10 SP3 aarch64**
> （内核 `4.19.90-89.11.v2401.ky10.aarch64`；8×Cortex-A72；7.9 GiB）上做端到端验证。
> ★★ **结论必须分环节说**，否则会把「分析不可用」误读成「整条路不可用」。
> ★★★ **2026-09-30 更正（V-73）**：下表的「③ 结构化分析」结论**只对上游发布版成立** —— 套用未合并的 **PR #1088** 后**实测可用**（麒麟 ARM 真机镜像 `linux.pslist` 141 进程）。**「没合并」≠「不能用」。**
> ★★★★ **2026-10-08 复核（V-287）：「未合并」这个说法的精度与风险等级要更新** —— 一手 API 核实：
> `draft=true` / `merged=false` / **`mergeable_state=dirty`（已与 `develop` 脱节、无法自动合并）** /
> 最后活动 `2026-01-03`；**上游维护者已关闭 issue #161 并声明「closed in favour of #1088」**（上游权威口径指定其为规范路径）
> ⇒ ★★ 合起来读 = **「方向被认可、但未排期且分支已老化」**，不是「上游不要 AArch64」；
> ⇒ ★ 实操上须按 **「长期自行维护一条分叉」** 估算，**不能挂在「上游迟早会合并」的时间预期上**；
> 且 `base=develop` 而**发布走 tag** ⇒ 即便合并也**不进正式 release** ⇒ **「实验复现」口径长期有效**。

| 环节 | 结论 | 实测要点 |
|---|---|---|
| **① 内存采集** | ✅ **可用，但必须换架构二进制** | 套件 `bin/avml` 是 **x86-64 ELF** ⇒ aarch64 上 `cannot execute binary file: Exec format error`；上游 `avml-aarch64`（6,342,704 B，`e_machine=0xb7`）运行正常（`avml 0.20.0`），采集 **5,305,246,876 B** 完整镜像、`rc=0`、3 分 38 秒 |
| **② 符号表 ISF** | ✅ **可为 aarch64 生成，且不必在目标架构上做** | `…/V10SP3-2403/os/adv/lic/base/aarch64/debug/kernel-debuginfo-<内核>.rpm` **HTTP 200**（383,262,292 B；`rpm -qpi` = `kernel-debuginfo 4.19.90-89.11.v2401.ky10 aarch64`）→ `rpm2cpio\|cpio` 解出 `vmlinux` **314,176,576 B**（`with debug_info, not stripped`，7 个 `.debug_*` 段）→ **dwarf2json 在本机 x86_64 上 29 秒**出 ISF（**151,102 符号 / 11,162 类型**），修补后 `mm_struct` **10 → 67** |
| **③ 结构化分析** | ⚠️ **上游发布版不可用；套用未合并的 PR #1088 后 ✅ 实测可用** —— ★ **2026-09-30 更正**：上游发布版无 ARM64 层（见 §10.1）；**套用未合并的 PR #1088 后，在麒麟 ARM 真机镜像上实测跑通**（`linux.pslist` **141 进程**）= **V-73** | 见 §10.1 / §10.2 |

### 10.1 ★★★ 为什么**上游发布版**的「分析」这一步走不通

| 证据 | 内容 |
|---|---|
| 层目录 | `volatility3/framework/layers/` = `avml, cloudstorage, crash, elf, intel, leechcore, lime, linear, msf, physical, qemu, registry, resources, segmented, vmware, xen` —— **无任何 ARM/AArch64 层** |
| 栈器注册 | `volatility3/framework/automagic/linux.py` **只定义** `LinuxIntelStacker` 与 `LinuxIntelVMCOREINFOStacker` —— **Linux 侧只有 Intel 栈器** |
| 上游一致性 | GitHub 上 `volatility3/framework/layers` 目录与套件**完全相同** ⇒ **不是套件裁剪，是上游能力边界** |
| 代码级检索 | 全 `framework/` 搜 `class .*(Arm\|ARM\|AArch64\|Aarch64).*(Layer\|Stacker\|Translation)` ⇒ **0 命中** |
| 运行表现 | 喂入完整镜像后进入 `LayerStacker` **持续 98% CPU 空转**（实测 43 分钟无输出）—— 它在用 **Intel** 栈器扫描一个**不存在 Intel 内核**的 aarch64 地址空间 |

> ★★ **结论口径**：**aarch64 内存取证的「采集 + 符号表」两环可用；
> 「结构化分析」不在本包能力内，且当前无替代方案**（除非改用其他框架）。
> 引用本包时**不得**给出 aarch64 内存分析结论。

★ **2026-10-08 复核补强（V-287）**：上表「无任何 ARM/AArch64 层」这条证据**已核到最新正式 tag** ——
`framework/layers/` @ **`v2.28.2`（2026-09-17，最新 release）** = **19 项，仍无 `arm.py`**；
@ **`develop`**（主干）同样无；`v2.28.2` release notes 全文 1,462 字符**零 `arm`/`aarch64`/`arm64` 命中**
⇒ ★ **「上游发布版不可用」不是「旧版本缺、新版本可能有」，而是至今所有版本都没有**（证据链比 2026-09-30 那轮更强：当轮只核了 `develop`）。
★ 顺带更正：涉 vol3 版本的表述写 `2.28.0`（2026-04-30）之处，**最新已到 `2.28.2`**（不影响本节结论方向）。

### 10.2 ★★ 符号表的独立验证：不依赖分析工具链

「跑不了 vol3」**不等于**「符号表没生成对」。ISF 的正确性可用**两个独立数据源**互证 ——
把 ISF 的符号地址与 **vmlinux 自己的 ELF `.symtab`** 对照（DWARF 与符号表是两套独立信息）：

| 符号 | ELF `.symtab` | ISF（dwarf2json） |
|---|---|---|
| `linux_banner` | `0xffff000008d800b0` | `0xffff000008d800b0` |
| `init_task` | `0xffff000009bff800` | `0xffff000009bff800` |
| `init_mm` | `0xffff000009c581e8` | `0xffff000009c581e8` |
| `init_uts_ns` | `0xffff000009bff5a8` | `0xffff000009bff5a8` |
| `init_nsproxy` | `0xffff000009c18e98` | `0xffff000009c18e98` |
| `jiffies` | `0xffff000009bf1980` | `0xffff000009bf1980` |
| `modules` | `0xffff000009c3b940` | `0xffff000009c3b940` |

**7/7 逐位一致**（ELF 符号表共 144,314 条；自写 ELF64 解析器即可复跑）。
★ **这是本包第一次给出「分析工具不可用时如何证明符号表可信」的方法。**

### 10.3 ★★★ 方法学：跨架构三环节分离

| 环节 | 能否跨架构 | 依据 |
|---|---|---|
| 内存采集 | ❌ **必须目标架构** | 读 `/proc/kcore`，二进制必须同架构 |
| 符号表生成 | ✅ **不需要目标架构** | 只解析 ELF / vmlinux 文件 |
| 离线分析 | ⚠️ 取决于工具链是否支持该架构**内存层** | 本例卡在这里 |

⇒ **决策顺序**：**先确认第三步可行，再投入前两步。**

### 10.4 ★★ 性能与运维纪律（本次踩坑）

- **别在被模拟的低速目标机上跑重 CPU 任务**：同一个解包动作，模拟 aarch64 客机 **4 分 36 秒**、
  本机 x86_64 **约 10 秒**（**≈28×**）；dwarf2json 在客机上估**数小时**、在本机 **29 秒**。⇒ 重 CPU 动作一律搬大机器。
- **`nohup … &` 不足够**：首轮采集被 SSH 通道关闭连带杀死，产出 **3.09 GB 截断镜像且日志为空**。
  ⇒ 统一 `setsid nohup … < /dev/null &` + 脚本内写 `DONE rc=$?` + 起止时间戳 + 尾部字节；**不以文件大小判断完成**。
- **截断的 AVML × 无边界检查的 ctypes 库 = 静默段错误**：`layers/avml.py` 用
  `ctypes.cdll.LoadLibrary("libsnappy.so.1")` 调 `snappy_uncompress` 且**不做边界校验**；
  截断镜像会溢出崩溃，**表象是「工具不支持这种格式」而非「文件坏了」** ⇒ 排查静默崩溃**先验镜像完整性**。
- **探针的进程名必须先在阳性对照上验过**：本次用 `pgrep -x python3.12` 判进程存活，
  而该进程 `comm` 实为 **`python3`**（截断 15 字符），探针**永远报「已结束」**，据此写下的根因**全错**。

---

## 十一、内存镜像的四个「准入」与三个「污染」（v2.9.25 接线 · V-72 / V-79 / V-393 / V-486~V-488 / V-491~V-492 / V-498）

> 本章与 §九（Windows PDB→ISF）· §十（aarch64）分工：那两章讲**怎么把符号表弄对**,
> 本章讲**「手上这个镜像到底能不能用、用了之后结论能不能信」**。
> 顺序即判序：先验镜像准入 → 再验符号落点 → 最后才读进程。

### 11.1 镜像准入：配置值不等于产物类型（V-491）

崩溃转储的准入是一条**链**：`DumpType` 的取值映射 → 文件头偏移 → 实际产物类型。
★ 核心判据是 **「配置值 ≠ 产物类型」**：系统配成「完整转储」，但**实际落盘的可能是一个
小得多的内核转储**（空间不足、写盘中断、或配置被策略覆盖）。
⇒ 拿 `vol3` 之前先核**文件头**，不要读注册表配置就宣布「这是完整内存镜像」。

### 11.2 符号表：能对上不等于全覆盖（V-72 / V-393）

**aarch64 分析不可用的真因是上游未合并的 PR**，不是打包问题（V-72）；
套用 PR #1088（2 文件 + 插件加 `AArch64` 声明）后**可用**——这是 V-393 的端到端复跑结论。
★ 两条要一起读：V-72 讲「为什么不可用」，V-393 讲「改完以后真的能跑」。
判「某内核版本不支持」时，先分清是**上游未合并**、**打包缺文件**、还是**符号表不匹配**。

### 11.3 Linux 采集：两个静默失败（V-79 / V-498）

**`AVML --compress` 的压缩格式**会影响后续解析路径，且**文件型 swap** 是独立的取证面（V-79）——
「没有 swap 分区」不代表「没有 swap 数据」，文件型 swap 要单独采。

**`linux.proc.Maps` 存在静默截断，LiME 镜像有段表空洞**（V-498）。⇒
「vol3 输出里少了某个进程的映射」有两层原因：工具截断，或镜像本身缺段。
**先验镜像完整性，再怀疑工具**——这与 V-491 的「配置 ≠ 产物」是同一条纪律在 Linux 侧的表现。

### 11.4 VMware 快照内存：`vmware.log` 是跨层基准（V-486）

VMware 快照内存的采集有三层证据：**元数据硬判据 / 符号落点 / 「半截缓存」陷阱**（V-486）。
★ 最实用的一条是 **`vmware.log` 作为跨层基准**：它能同时回答「快照是什么时候做的」
「客机当时是否在运行」「内存是否被完整写入」——现场拿不到客机日志时，这是唯一的对时依据。
「半截缓存」指的是：快照内存里存在**尚未刷盘的用户态缓存**，读出来会被误当「进程真的持有该数据」。

### 11.5 vol3 Windows 插件：三个操作纪律（V-487 / V-488 / V-492）

**插件名 + 已知误报 + 差集法**（V-487）：`vol3` 的插件输出**默认不是「可疑列表」**,
多数条目是正常的系统行为。可靠用法是**差集**——同一类主机取「干净基线」与「嫌疑镜像」的
插件输出差集，只追差出来的部分。★ 单机单镜像直接看 `malfind` 会一片假阳。

**镜像不能当洁净基线**（V-488）：采集动作本身会改内存（我们的工具进程、命令历史、网络连接）。
⇒ 差集法的「干净基线」必须是**同样方式采的**另一台机器，而不是「理论上干净」的机器。

**受控崩溃「免落盘二进制」实现 + 崩溃后的两个反直觉行为**（V-492）：
这条是为「需要触发崩溃转储但不能往目标机落工具」的场景准备的。两个反直觉行为里,
最关键的是**崩溃后的产物时机**——重启后再去找 dump 可能已经被系统清理或覆盖。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A4** → V-68 / V-72 / V-73 · **A119** → V-486 · **A120** → V-487
- **A121** → V-488 · **A124** → V-491 · **A125** → V-492
- **A131** → V-498
