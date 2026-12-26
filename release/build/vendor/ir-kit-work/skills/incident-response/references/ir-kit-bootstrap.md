# 离线应急工具包（ir-kit）· 本地自举构建指南

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

---

## 〇、先明确一件事：本专家包**不含**工具包

**本专家包是"方法论 + 判据"包，不是"工具"包。** 包内**没有任何工具二进制**，
只有"怎么建、怎么验、怎么用"的文本知识。原因是硬性的：

| 约束 | 说明 |
|---|---|
| 体积 | 可用工具包是 **100 MB 级**（v24-r1 实物 **121,482,762 B ≈ 116 MiB**；自带 Python 运行时 + Volatility 3 全源码 + aarch64 分析树 + 符号表），而上传平台的专家包**体积上限是 20 MB** —— **物理上装不下** |
| 分发规则 | 发布渠道**不接受**随包分发二进制工具包 |
| 安全 | 取证工具链必须**由使用者自行构建、自行校验哈希**，才谈得上证据链可信 |

⇒ **所以你必须先在本机把工具包构建出来**，之后本专家的离线取证能力才有落点。

> 本文给的是**可执行的构建路径**。若你只想先看能力边界与用法，先读
> `offline-ir-playbook.md`；两篇配合使用 —— 本文负责"**怎么把工具包造出来**"，
> 那篇负责"**造出来之后怎么用、哪些结论不能下**"。

---

## 〇之一、整包获取（推荐路径 · 本包不写地址）

> **平台要求包内零外链**，因此本节**不给 URL**，只给**检索关键词**与**校验指纹**。
> 拿到地址的途径有两个：① 按下方关键词在公开代码托管平台检索发布页；② 看作者的站外发布说明。

**整包指纹（必须逐项对上，任何一项不符即停，不得执行包内任何二进制）**

| 项 | 值 |
|---|---|
| 文件名 | `ir-kit-v24-r2.tar.gz` |
| 大小 | `121,488,588` 字节 |
| sha256 | `ea651393bb043dee4e05864be9053ed30752dbf3f35f4c80a6a264c0f36c4a29` |
| 解包顶层目录 | `ir-kit/` |
| 条目数 | `6,232` |
| 内置清单 | `ir-kit/MANIFEST.sha256` |

**检索关键词**：`ir-kit 应急响应工具箱` · `安全孺子牛 ir-kit` · `ir-kit 离线取证`

**取回后的三步校验**（缺一不可）

1. 算摘要：`sha256sum ir-kit-v24-r2.tar.gz` ⇒ 与上表一致
2. 核体积：`wc -c ir-kit-v24-r2.tar.gz` ⇒ 与上表一致
3. 逐条比对内置清单：解包后 `cd ir-kit && sha256sum -c MANIFEST.sha256` ⇒ 全部 OK

> ★ **三条任一不过就停**：不执行、不安装、不上机。宁可回落到自建。

**拿不到整包时**：回落到第二章「组件清单与获取方式」逐件自建（九步流程）。
两条路产出的工具包**不保证逐字节一致**，但能力等价 —— 自建版仍须过第六章的 `unshare -n` 真断网验证。

**离线前提（最容易踩）**：整包获取与构建都必须在**联网的准备机**上完成。
断网当天再下载已经来不及 —— 这是本包反复强调的一条纪律。

## 〇之二、★ 先分清：**这些脚本已经在包内，不用等工具箱**

**在动手建工具箱之前，先确认你要的能力是不是已经被随包脚本覆盖** —— 包内
`skills/incident-response/scripts/` 与 `bin/` 下已**随包携带 11 份可直接运行的脚本**
（10 份脚本 + 1 份静态二进制），**多数零第三方依赖，拷到目标机即可只读运行**：

| 随包脚本 | 落点能力 | 是否随包 | 是否需要工具箱本体 |
|---|---|---|---|
| `scripts/01-triage.sh` | Linux 主机现场只读分诊采集（13 段 + `manifest.sha256`） | ✅ 随包 | ❌ **不需要**（★ 双通道交叉验证需 `bin/busybox`，该二进制**不随包**，补件见 **§〇之三 三步清单**） |
| `scripts/detect_pathless_rx.py` | 「有可执行权限却无路径」映射检测 | ✅ 随包 | ❌ 不需要（纯 stdlib） |
| `scripts/06-kysec-trust.sh` / `07-kysec-log.sh` | 银河麒麟 KYSEC 标签信任面 / 拒绝记录 | ✅ 随包 | ❌ 不需要（纯 shell） |
| `scripts/08-linir-triage.sh` + `bin/linir` | LinIR 三维状态快速分诊 | ✅ 随包 | ❌ 不需要（二进制已随包） |
| `scripts/10-lime-inspect.py` / `11-kcore-vs-lime.py` | 内存镜像体检 / 采集范围归因 | ✅ 随包 | ❌ 不需要（纯 stdlib） |
| `scripts/12-ntfs-mft-scan.py` | NTFS `$MFT` 只读扫描 + 恢复 | ✅ 随包 | ❌ 不需要（纯 stdlib） |
| `scripts/patch_isf_anon.py` / `sym-verify.py` | ISF 符号表修补 / 结构自校验 | ✅ 随包 | ⚠️ 脚本本身不需要，但**待校验的 ISF 需由工具包生成** |
| **Volatility 3 结构化分析 / aarch64 分析链 / YARA / 符号表生成** | 内存结构化分析全链 | ❌ **不随包** | ✅ **需要** —— 继续读本文其余各节自建 |

★ **只有最后一行才需要建工具箱**。不要把"没建工具箱"当成"什么都不能做"。
★ 随包脚本与 ir-kit 内同名原件**逐字节一致**（可 `sha256sum` 复核），
例外仅 `bin/busybox`（不随包，补件见 §〇之三）与 `bin/linir`（随包，构建期按字节数 + SHA256 钉死）。

---

## 〇之三、★ busybox 三步补件清单（取 → 验 → 放 · 约 2 分钟）

**为什么只有它需要补**：`scripts/01-triage.sh` 的「双通道交叉验证」要一个**独立可信的 `ps`/`netstat` 实现**
（防系统工具被 rootkit 替换）。这个角色由静态 `busybox` 担任。

★ **两条实测前提**（V-17）：被处置的两台主机（130 / 133）`/usr/bin/busybox` **均存在且为静态链接**
⇒ 系统自带的 busybox 通常就能做「免疫用户态劫持」的交叉验证；但**本包脚本只认 `<专家包根>/bin/busybox`**，
系统里那个不会被自动采用（见下）。而 **busybox 是 GPLv2**（其余随包资产均为
MIT 或本包自有），随包分发会引入 copyleft 附随义务，且平台规则不接受随包分发二进制工具 ⇒ **不随包，改由使用者自补**。

> ★★ **补之前先记住这一条（实测）**：脚本**只认 `<专家包根>/bin/busybox`**
> （即 `skills/incident-response/bin/busybox`）。
> 脚本内第 142/199 行的 `BB="${BB:-/usr/bin/busybox}"` 是**死代码** —— `BB` 已在第 18 行被赋值为
> `$_KIT/bin/busybox`，**永远非空**，该回落从不触发 ⇒ **把 busybox 放到 `/usr/bin/` 不会被用到**。

### 第 1 步 · 取（架构必须与**目标机**一致）

| 来源 | 说明 |
|---|---|
| 发行版**静态**包 | Debian / Ubuntu 系 `busybox-static`；RHEL 系取发行版仓库里的静态构建（非静态的不行） |
| busybox 项目发布页 | 取 **static** 构建（`busybox-x86_64` / `busybox-aarch64` 之类） |

★ **x86_64 ↔ aarch64 不通用** —— 本包覆盖**银河麒麟 aarch64**，给 ARM 目标机就得取 aarch64 那份。

### 第 2 步 · 验（三条，缺一不可）

```bash
file ./busybox                     # ★ 必须出现 statically linked
./busybox | head -1                # 应形如：BusyBox v1.3x.x (...) multi-call binary
arch                               # 或 uname -m —— 必须与【目标机】一致
```

★ **`file` 输出里没有 `statically linked` 就是不合格** —— 动态链接的 busybox 一旦遇到
被替换的 `libc`/`ld.so`，交叉验证就失去意义（而 `ld.so.preload` 恰恰是常见劫持点）。

### 第 3 步 · 放进去 + 回读确认（★ 这一步不能省）

```bash
cp ./busybox <专家包根>/skills/incident-response/bin/busybox
chmod 755 <专家包根>/skills/incident-response/bin/busybox
bash <专家包根>/skills/incident-response/scripts/01-triage.sh /tmp/irtest
```

**通过判据（两条都要满足）**：
1. 采集日志**前置横幅**里出现 `busybox : .../bin/busybox  <非空 sha256>`；
2. `########## B. 包内 busybox 独立复跑 ##########` 段出现 `[busybox ps -ef 共 N 行，限额 200]` 且 **N > 0**。

⚠️ **若 sha256 为空 或 N = 0 ⇒ 路径不对**（最常见就是放去了 `/usr/bin/`）。此时该段**不会有任何报错**，
看起来像"没问题"—— 这正是本包反复强调的那类**静默失效**，务必按上面两条判据回读。

### 对齐用指纹（不要求一致）

本工具包内那份：**BusyBox v1.35.0 / x86_64 / 静态 / 1,131,168 B /
`6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348`**。
★ 发行版或自行编译的构建**哈希必然不同**，**不要求与之一致**，只要求「**静态 + 架构对**」。

> **没有它不影响取证完成度**：`01-triage.sh` 照常完成全部只读采集；
> `/proc` 原始视图与「`/proc` 目录 vs `ps` 报告 双向比对」**不依赖 busybox**。
> ★ 别把「降级」说成「不可用」。

---

## 一、三个前提（不满足就别开始）

1. **准备机必须联网。** 构建依赖多个上游项目的发布物，**离线状态下造不出来**。
   断网的是**取证目标机**，不是你的准备机 —— 这两个概念不能混。
2. **目标机与准备机架构一致。** 静态二进制可以跨发行版，但**不能跨 CPU 架构**（x86_64 ↔ ARM 不通用）。
3. **工具包一旦构建完成，之后必须能脱离网络运行。** 这是验收目标，不是可选项 ——
   详见第六节的 `unshare -n` 真断网验证。

> ⚠️ **最容易翻车的一点**：工具包**必须在取证之前就备好**。
> 符号表生成需要拉取 GB 级调试符号 —— **断网当天再做已经来不及了**。

---

## 二、组件清单与获取方式

| 组件 | 放哪 | 作用 | 获取方式 |
|---|---|---|---|
| **AVML**（v0.20.0） | `bin/avml` | 读 `/proc/kcore` 采内存，**不加载内核模块**（这是它相对 LiME 的核心优势） | Microsoft 开源的 Linux 内存采集工具，从其**项目发布页**取 **静态** x86_64 构建 |
| **busybox**（静态） | `bin/busybox` | 免疫 `LD_PRELOAD` 劫持的**交叉验证基准** | busybox 项目发布页，或发行版静态包 |
| **Volatility 3**（2.28.0） | `py/` | 离线内存结构化分析 | PyPI 源码包，或项目源码树（取**源码目录**即可，无需安装） |
| **pefile** | `py/` | Volatility 3 的**唯一必需第三方依赖** | PyPI 源码包 |
| **CPython 3.12**（install_only_stripped） | `py-runtime/` | **自带运行时** —— 目标机可能只有 Python 2.7（CentOS 7）或 3.7（麒麟 V10） | Python 项目发布页的**standalone / install_only** 构建 |
| **yara-python**（4.5.4，cp312 ABI） | `py/` | 让 `vol yarascan` 真正可用（**默认不内置 = YARA 层整层空转**） | PyPI 的 **manylinux wheel**，解包取 `.so` |
| **libcrypto 1.1** | `yara_python.libs/` | yara-python 的运行时依赖 | 随 wheel 自带，或发行版兼容包 |
| **LinIR**（v0.2.2） | `bin/linir` | 三维状态快速分诊（Runtime / Retained / Triggerable） | 开源项目 `dogadmin/LinIR` 的发布页，取**静态**单二进制 |
| **dwarf2json** | `bin/` | 由调试符号生成 ISF 符号表 | 项目源码自行编译（Go） |
| **YARA 规则** | `rules/` | 检测规则目录 | 自备；务必含 `selftest.yar`（known-positive 标定用） |

> **⚠️ 两处"缺了整层能力就消失"的组件**：**符号表**（第二节第四节）与 **YARA 引擎**。
> 缺 YARA 引擎时，`yarascan` 会**静默返回 0 命中**，看起来像"没有恶意文件"，实为**没在扫**。

---

## 三、构建步骤（九步）

### 第 1 步：建目录骨架

```bash
mkdir -p ir-kit/{bin,py,py-runtime,rules,scripts,symbols/linux}
```

### 第 2 步：放入静态二进制

```bash
cp avml busybox linir ir-kit/bin/
chmod +x ir-kit/bin/*
```

**校验静态性**（关键，不是走过场）：

```bash
for f in ir-kit/bin/*; do
  printf '%-24s INTERP=%s\n' "$f" "$(readelf -l "$f" 2>/dev/null | grep -c INTERP)"
done
```

**INTERP = 0 才是真静态。** 有 INTERP 说明它依赖目标机 glibc —— 在 CentOS 7（glibc 2.17）上大概率直接起不来。

### 第 3 步：放入 Volatility 3 与自带运行时

Volatility 3 **不需要 pip 安装**，`PYTHONPATH` 指到源码目录即可：

```bash
# py/ 下放：volatility3/ 源码目录 + pefile/ 目录
# py-runtime/ 下放：自带 CPython 3.12（bin/python3）
```

写一个极薄的包装垫片 `ir-kit/bin/vol`（约 500 字节，核心就三行）：

```bash
#!/bin/sh
KIT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHONPATH="$KIT/py" exec "$KIT/py-runtime/bin/python3" -c \
  'from volatility3.cli import main; main()' "$@"
```

**为什么不依赖目标机的 Python**：实测目标机只有 **Python 2.7.5（CentOS 7）** 与 **Python 3.7.9（麒麟 V10）**，
而 Volatility 3 要求 **≥3.8**。自带运行时是唯一稳的路。

### 第 4 步：内置 YARA 引擎

```bash
# 取 yara-python 的 manylinux wheel，解包
unzip yara_python-4.5.4-*.whl -d /tmp/yp
cp /tmp/yp/yara_python/*.so ir-kit/py/
cp -r /tmp/yp/yara_python.libs ir-kit/          # 随包 libcrypto
```

**RPATH 关键点**：确认 `.so` 的依赖用**相对路径**解析（`$ORIGIN/yara_python.libs`）。
用 `readelf -d` 检查 —— 若指向构建机的绝对路径，换机即失效。

> **验收**：放入一条**必然命中**的 known-positive 规则到 `rules/selftest.yar`，
> 跑 `vol yarascan` 必须**命中**。**命中不了 = YARA 层没装对。**

### 第 5 步：生成符号表（**最易漏、也最关键的一步**）

见第四节。

### 第 6 步：放入脚本套件

| 脚本 | 作用 |
|---|---|
| `scripts/00-kit-verify.sh` | 工具包自校验（哈希 + 静态性 + 离线可运行性） |
| `scripts/01-triage.sh` | 现场只读取证快照（多采集面，含模块表） |
| `scripts/02-acquire-mem.sh` | 内存采集（自动查 tmpfs 落点、预留空间） |
| `scripts/02-validate-dump.sh` | 内存镜像三步核验 |
| `scripts/03-analyze-mem.sh` | 离线内存分析（带超时保护） |
| `scripts/04-package-evidence.sh` | 证据分卷 + `SHA256SUMS` |
| `scripts/05-symbol-gen.sh` | 符号表生成（**准备阶段用，需联网**） |
| `scripts/patch_isf_anon.py` | ISF 匿名展开修补（**已由 `05-symbol-gen.sh` 第 6.5 步自动调用**，无需手工跟跑；单独使用须加 `--apply`，不加仅 dry-run 报告） |
| `scripts/08-linir-triage.sh` | LinIR 驱动（工具箱「第 0 层」） |

> **采集顺序铁律**：`01-triage.sh` 里的**模块表必须先于 `ss`/`netstat` 采集** ——
> 进程/网络采集动作本身会污染模块表，顺序反了证据就不可信。

### 第 7 步：生成本地 MANIFEST

```bash
cd ir-kit && find . -type f ! -name MANIFEST.sha256 | sort \
  | xargs sha256sum > MANIFEST.sha256
```

**用相对路径**，这样目标机上 `sha256sum -c MANIFEST.sha256` 才能直接过。

### 第 8 步：打包（**必须在 Linux 上打**）

```bash
tar czf ir-kit.tar.gz ir-kit
```

> ⚠️ **不要在 Windows 上打包** —— 会丢掉可执行位，Linux 解出来脚本**不可执行**。
> 若条件所限只能在 Windows 上打，打完必须回到 Linux `chmod +x` 全部脚本与二进制，
> **并重算 MANIFEST**（权限位变了，虽然哈希不变，但可信度依赖"打包环境已知"）。

### 第 9 步：部署到目标机并自校验

```bash
sudo cp -a ir-kit /opt/ir-kit && sudo chmod -R 755 /opt/ir-kit
cd /opt/ir-kit && bash ./scripts/00-kit-verify.sh     # 必须 0 失败
```

> **不要放 `/tmp` 或 `/var/tmp`**：这两个位置可能被清理，且 LinIR 会把自己判成 `exe_in_tmp` 致评分虚高失真。
> **不要只在准备机上验** —— 必须在**最终部署位置**再跑一遍自校验。

---

## 四、符号表：整个构建里最容易漏的一步

**没有符号表，Volatility 一步都跑不了。** 而它需要从发行版调试源拉 **GB 级**数据 —— **必须联网阶段做完**。

```bash
bash scripts/05-symbol-gen.sh      # 拉 dbgsym → 生成 ISF → 第 6.5 步自动修补 + 硬门禁
# ★ 无需手工跟跑补丁：05 内部会调用 scripts/patch_isf_anon.py（先 dry-run 再 --apply），
#   并做 mm_struct≥5 / maple_node≥8 硬门禁，不达标直接中止（它不会静默放过废 ISF）。
#   仅当要对【已有的】ISF 单独动手时才手工执行：
#   python3 scripts/patch_isf_anon.py <isf.json> --apply   # 不加 --apply 只报告、不生效
```

**为什么修补是强制的**：`dwarf2json` 未实现匿名 struct 展开时，
**`rc=0`、JSON 合法、banner 也能识别，但结构体已经塌陷** ——
表现为 `mm_struct` 只剩 2 个成员、`proc.Maps` / `envars` / `pagecache` 全是空表，**且不报任何错**。

**硬门禁（不过就不能用）**：

| 字段 | 阈值 |
|---|---|
| `mm_struct` | **≥ 5** |
| `maple_node` | **≥ 8** |

**符号表落点**：必须是**工具包自己的目录** `symbols/linux/`，不是兄弟目录。

> **内核无 DWARF 怎么办**（如银河麒麟 V10）：**无法生成 ISF**，
> 只能降级为原始内容检索。此时必须**如实声明"未覆盖内存结构化分析"**，不得当作已覆盖。

---

## 五、部署位置的三条纪律

1. **不要在部署前只在本机验过就算数** —— 最终位置要再跑一次 `00-kit-verify.sh`。
2. **介质只进不出、只读挂载** —— 外部 U 盘可能是投毒载体：
   ```bash
   mount -o ro /dev/sdX1 /mnt && /mnt/ir-kit/scripts/00-kit-verify.sh
   ```
3. **校验不过就不要用于取证** —— 一个哈希对不上的工具，产出的证据在举证环节站不住。

---

## 六、真断网能力验证（"离线可用"必须被证明）

```bash
sudo unshare -n -- bash -c 'ip link; ip route; \
  /opt/ir-kit/bin/vol --offline -f mem.lime -s symbols linux.pslist'
```

- 命名空间内应**只见 `lo`（DOWN）、路由为空**
- 此时 `vol` **仍能成功出结果** ⇒ 离线能力成立
- **不影响主机自身 SSH**

> **"它应该不联网"是最容易翻车的一类断言。** 必须实测。
> （非 root 用户可尝试借用用户命名空间，但能力受限，效果视发行版而定。）

---

## 七、首次使用检查清单

上目标机前，逐条打勾：

- [ ] ★ **工具箱版本 ≥ 本专家包期望版本**（见第十节；低于期望版本 ⇒ 相应能力**视为不存在**）
- [ ] 工具包在**非 tmpfs** 位置（`/opt/ir-kit`）
- [ ] `00-kit-verify.sh` → **0 FAIL**
- [ ] `bin/*` 全部 **INTERP=0**（真静态）
- [ ] `py-runtime/bin/python3` 可执行且版本 **≥ 3.8**
- [ ] `rules/selftest.yar` 跑 `yarascan` **能命中**（YARA 层活着）
- [ ] `symbols/linux/<目标内核版本>.json.xz` **存在且过门禁**（`mm_struct ≥ 5`、`maple_node ≥ 8`）
- [ ] `MANIFEST.sha256` 与包内文件**逐条比对通过**
- [ ] `unshare -n` 真断网下核心链路**跑通**
- [ ] `bin/linir` 与 `bin/avml` 的 **sha256 已记录归档**（摆渡一致性凭据）
- [ ] **内存采集落点已确认不是 tmpfs，且预留空间充足**

---

## 八、构建期最容易踩的六个坑

| # | 坑 | 症状 | 正确做法 |
|---|---|---|---|
| 1 | **Windows 打包** | Linux 解出后脚本"不可执行" | 在 Linux 上 `tar czf`，或打完 `chmod +x` |
| 2 | **ISF 未修补** | `rc=0`、JSON 合法，但插件输出**全是空表** | `05-symbol-gen.sh` 第 6.5 步内建修补（`patch_isf_anon.py`）+ **硬门禁**，不达标即中止 |
| 3 | **多一层目录** | 解包后是 `ir-kit/ir-kit/...` | 打包前确认顶层即 `ir-kit/` |
| 4 | **漏打包 `02-validate-dump.sh`** | `03` **优雅跳过**了核验步骤，**从不报错** | 打包后**清点脚本数量**，逐个数 |
| 5 | **采集落点是 tmpfs** | 采到一半失败，或镜像被清掉 | 用 `/var/tmp` 之外的位置，`02` 脚本会自查 |
| 6 | **把 `rc=0` 当"镜像完整"** | 同一台机 4 次采集体积差 **3.5 倍**，**返回码全为 0** | 采集后必做三步核验（见 `offline-ir-playbook.md` 第五节） |


### 8bis、七个「文档写过、真跑才会撞上」的坑（V-34 ~ V-40）

> 上表六条是**构建流程**层面的坑；本节七条是**构建完、真上手跑**时才暴露的坑，
> 且多数会被误读成「工具坏了 / 环境不支持」。按踩坑顺序排。

| # | 坑 | 症状 | 判据 / 正确做法 |
|---|---|---|---|
| 1 | **`linux.banners` 不是插件名**（V-34） | `vol -f mem.lime linux.banners` 报 `Unrecognized plugin` | 真实插件名是顶层 **`banners.Banners`**，不在 `linux.*` 命名空间 ⇒ 报这个错**先查命名空间**，别急着怀疑镜像 |
| 2 | **麒麟仓库路径里的 `2403` 不能省**（V-35） | 拼出 `…/V10SP3/…/base/debug/…rpm` ⇒ **404** | 真路径是 `V10SP3-**2403**/…`（`2403` = 2024 年 3 月版本串）⇒ **路径从 `/etc/yum.repos.d/*.repo` 的 baseurl 推导**，绝不靠记忆；`05-symbol-gen.sh` 已内建该推导 |
| 3 | **CentOS debuginfo 走错镜像源**（V-36） | 下载慢到以为网络不通 | 实测 aliyun **338 KB/s**（同步延迟）vs **CentOS 上游 debuginfo（`7/x86_64/`）1.31 MB/s ≈ 4×** ⇒ 优先级：repo 推导 → 上游 → aliyun 兜底 |
| 4 | **Windows 打包丢 exec 位**（V-37） | Linux 解开后 `bin/*` 全是 `-rw-r--r--`，`00-kit-verify.sh` 报「AVML 缺失或不可执行」 | **两个根因叠加**：NTFS 不存 POSIX `+x`；`git-bash tar --mode='a+rX'` 只对**已经 +x** 的文件加 X ⇒ 修法：`build.sh` 用 `tarfile.GNU_FORMAT` 硬写 `0o755`（实测），`00-kit-verify.sh` 第 0 段兜底 `chmod 755 bin/*`；另 **MANIFEST 必须排除 `__pycache__/` 与 `*.dist-info/`**（Python 启动会改写 `.pyc` 元数据 ⇒ 哈希永远不稳定） |
| 5 | **`01-triage.sh` 语法错误**（V-38） | `bash -n` 直接 syntax error，而此前所有「已验证」都只是 README 层面的说法 | 原脚本第 242 行 `echo \"...` 嵌套引号未转义 ⇒ **判据：交付前 `bash -n` 全场 + 至少一台机器真跑过一次**；「打包成功了」不等于「跑得起来」 |
| 6 | **CentOS 7 SELinux Enforcing 被当成取证阻断**（V-39） | `00-kit-verify.sh` 第 6 段报 WARN，于是判「这台机器不能取证」 | 实测 AVML 采 `/proc/kcore` ✅、解析后 pslist / lsof / kallsyms ✅、用户权限跑 vol ✅ ⇒ **Enforcing ≠ 阻断**；WARN 的真因是 **user namespace 被禁**（`kernel.unprivileged_userns_clone=0`），可临时 `sysctl -w` 开启，属**预期内**，不是故障 |
| 7 | **给 ISF 多加一个 metadata 键**（V-40） | Volatility 不报「多了字段」，而是报 **`under no schema`**，让人无从排查 | Volatility 3.2.28 的 schema 只许 **`format` / `producer` / `linux`（或 `windows` / `mac`）**；多一个键即触发 `oneOf` 四分支的 `additionalProperties:false` ⇒ **报错信息与真因完全不对应**，看到 `under no schema` 先数 metadata 键 |

> ★ 这七条的共同点：**报错文本指向的位置，几乎都不是真因**（插件名 / 路径 / 镜像源 / 权限位 / 引号 / SELinux / schema）。
> 现场纪律：**先把「我这句命令的写法」和「环境的能力边界」分开**，再决定改哪边。

---

## 九、已知边界（如实标注）

| 项 | 状态 |
|---|---|
| **工具包本体随专家包分发** | ❌ **不做** —— ★ **根本原因是发布平台的硬限制：上传专家包**大小上限 20 MB**，而可用工具包是 **100 MB 级**（v24-r1 实物 **121,482,762 B ≈ 116 MiB**；自带 Python 运行时 + Volatility 3 全源码 + aarch64 分析树 + 符号表），**物理上装不下**。⇒ 须由使用者按本指南自行构建与校验；本专家包只携带**期望版本与自检方法**（见第十节） |
| 构建流程在本专家包内的**完整度** | ⚠️ 给了**可执行骨架与关键判据**；发行版特有的调试源路径、镜像源选速等细节见 `offline-ir-playbook.md` 与 `cross-kernel-isf-and-memory-analysis.md` |
| **跨 CPU 架构** | ❌ 不支持 —— 二进制与架构绑定 |
| **无 DWARF 内核** | ❌ 不可生成 ISF，只能降级为原始内容检索 |
| 构建产物的**哈希一致性** | ⚠️ **自建包与本文档所述包不保证逐字节一致**（上游版本随时间变化）⇒ **以你自己构建时的哈希为准并归档** |

> **本条最重要**：本文给的是**方法**，不是"照抄就能得到和我一样字节的包"。
> **你的包的可信度来自你自己的构建与校验记录。**

---

## 十、工具箱版本对齐自检（★ 专家包只随「期望版本」，工具本体单独分发）

**为什么会不一致**：专家包（含随包脚本）是 **10 MB 级**，工具包是 **100 MB 级**；受发布平台
「**上传专家包上限 20 MB**」的硬限制，**工具包无法随包上传** ⇒ 两者**各自独立迭代**，
你手上的工具包**可能是旧版**。而工具包的版本直接决定**能力有无** ——
所以「先对齐版本，再谈判据」。

> **本专家包期望的工具箱版本：`ir-kit v24` 或更高。**

### 10.1 能力 ↔ 最低工具箱版本（低于此版本 = 该能力**不存在**，不要假设）

| 能力 | 最低工具箱版本 | 说明 |
|---|---|---|
| x86_64 内存结构化分析（含随包 ISF） | **v16** | 随包携带麒麟 V10 SP3（x86_64）ISF，开箱即可分析 |
| Windows 持久化「写入式」验证 | **v17** | `windows/` 两份资产与专家包同步 |
| Windows 事件日志采集 + 离线解析 | **v18** | `windows/ir_evtlog_collect.ps1` + `scripts/evtx_query.py`（**v2**：只给日期的时间窗不再被静默忽略） |
| 跨架构解释器探测（`py_probe`） | **v19** | 修 4 个脚本里 `[ -x ]` 的静默失效（aarch64 上会整步跳过） |
| **aarch64 内存采集** | **v20** | `bin/avml-aarch64`（★ 套件原有的 `bin/avml` 是 x86-64，在 ARM 上 `Exec format error`） |
| **aarch64 内存结构化分析** | **v20** | `aarch64/vol3`（PR #1088 已打补丁）+ `scripts/09-aarch64-mem.sh` |
| **aarch64 符号表「从零生成」** | **v21** | `05-symbol-gen.sh --elf <vmlinux>` / `09-aarch64-mem.sh isf <vmlinux>` |
| **aarch64 目标机本机分析（随包 py-runtime）** | **v22** | `aarch64/py312-aarch64.tar.gz`（解压即用，V-76 治本项） |
| **NTFS 被删文件 $MFT 只读扫描/恢复** | **v22** | `scripts/12-ntfs-mft-scan.py`（Windows 须管理员，V-78） |
| **LiME 镜像体检 / AVML v2 压缩格式识别 / 采集范围归因** | **v22** | `scripts/10-lime-inspect.py` / `11-kcore-vs-lime.py`（V-75） |
| **K8s 节点容器约束只读核查（seccomp / maskedPaths / devices 档位）** | **v23** | `scripts/13-k8s-container-constraint-check.sh`（须 root；★ 内置阳性对照 + 双源交叉验证，V-172~V-187） |
| **kubelet 10250 取证面现状自查（三面记录+ verbosity 档位）** | **v23** | 同上一脚本第 5 节（V-179~V-181：★ verbosity ≤2 时「没记录」≠「没发生」） |
| **seccomp 双源交叉验证（运行时 × OCI 声明）** | **v23** | 同上一脚本第 3b 节（V-187：单源无法区分「判据整体偏」与「真实差异」） |
| **K8s 控制面只读画像（静态 Pod / etcd 落盘 / PKI 私钥 / apiserver 审计四面）** | **v23** | `scripts/14-k8s-controlplane-profile.sh`（★ 须 root 档；V-188~V-195；★ `VERSION` 仍为 23 —— **v23 为增量包**，在原 v23 基底上补入本脚本，未升版本号） |
| **控制面角色判定 + kubeconfig 硬门禁** | **v23** | 同上一脚本第 1 节（V-193/V-195：★ **kubeconfig 不可读时须整节 SKIP 并报「判据无法工作」**，不得静默结论；★ 角色判据是数 `*.yaml` 个数，**不是**看 `/etc/kubernetes/manifests` 目录是否存在 —— 该目录在 worker 上也存在） |
| **K8s 审计策略「悬空规则」只读核查 + 命中归因** | **v24** | `scripts/15-k8s-audit-dangling-check.sh`（★ 须 root；纯只读；V-196~V-201；★ 退出码 **2 = 判据无法工作**，与「没有问题」严格区分；★ 内置双向对照：虚构身份能被抓出、仍存在的身份判 `[ OK ]`） |

#### 10.1.1 ★ 上表已由实物逐条核验（2026-10-08 · v19 → v24-r1 实测 diff）

★ **上表 16 行能力载体在实物 `ir-kit-v24-r1.tar.gz` 中已逐条核验存在（16/16）**，
「期望 v24 或更高」这一声明**成立**。双侧基线：v19 = 5,456 份 / v24-r1 = 5,869 份；
sha256 实算 `4f6bc871…21e4` 与随包 `.sha256` 逐字一致。

**v19 → v24-r1 是纯增量、无回收**：新增 7 份能力脚本（09~15 号）+ `bin/avml-aarch64` +
`aarch64/` 整层（399 份；v19 该层 **0 份** ⇒ 实物佐证「v19 之前 aarch64 全链不可用」）+
`05-symbol-gen.sh` 增长 5,499 B（`--elf` 跨架构入口 + ISF 自检改硬门禁）；
**删除 0 份**；`bin/` 同名二进制 **0 处内容变化**；`windows/` 五份资产两侧集合完全相同、无漂移。

★ **「跨架构解释器探测（`py_probe`）」一行的载体形态须注意**：
`py_probe` **不是独立文件，而是 shell 函数**，内嵌于 `scripts/00-kit-verify.sh`、
`02-acquire-mem.sh`、`03-analyze-mem.sh`、`05-symbol-gen.sh` **四处**（v19 与 v24-r1 均 4/4 在位）。
函数体为「逐个候选**实际执行 `-c pass`**，第一个成功的才采用」——
★ 这正是 v19 修掉 `[ -x ]` 静默失效后的形态（`[ -x ]` 在 aarch64 上会整步跳过而**不报错**）。
按文件名搜 `py_probe` 会得到「不存在」的假零结论。

> ⚠️ **工具箱自身缺陷（2026-10-08 实测发现，包内留痕）**：
> **README 首行「本包版本」横幅自 v18 之后就没再更新过** ——
> **v19 / v23 / v24-r1 三个包的 README 首行全部写「v18」**，
> 且 **v23 与 v24-r1 的 `README.txt` 逐字节完全相同**（同一 sha256）
> ⇒ 不是「v24 忘了更新」，而是 README 自 v18 起就未随版本递进。
> ⇒ **危害与 v17 修过的「采集输出 `CollectorVersion` 横幅停在 7 个版本前」完全同构**：
> 现场拿到 v24-r1，读 README 首行会得到「v18」，据此会误判
> 「aarch64 全链不可用/ 无 15 号脚本 / 无K8s 容器约束判据」—— 而这恰是 v20~v24 五轮迭代的核心增量。
> ⇒ ★ **采信纪律：包内能力有无一律以 §10.1 本表 + `VERSION` 文件为准，
> 不要用 README 首行的版本横幅判断**（该横幅自 v18 起不可信）。
> 修复该横幅属工具箱构建侧工作，不在本专家包职责内。

> ⚠️ **证明缺口（如实标注，不等于「已确认」）**：`toolkit/` 下**只有 `ir-kit-v24-r1`，没有 `v24` 原件**，
> 两者差异**无法直接比对**。可确认的仅：`VERSION=24`、`BUILD_DATE=2026-10-03`、
> `PATCH_SRC` 描述与 v24 变更块一致 ⇒ `r1` 应为重打包/修订号而 `VERSION` 未升位
> （与 v23 增量的处理方式一致）；★ **这是推断而非实测**，拿到 v24 原件后须补一次逐成员比对。

> ★ **历史版本（v12~v23）已合并清理，现只保留 `v24-r1`**（2026-10-08 执行）。
> ⇒ **删除前已逐条证明可替代**（不是只看版本号）：`v24-r1` 对 v17 / v20 / v23 的
>   **实质文件差集 = 0**（排除 `VERSION`/`README`/`MANIFEST`/`RELEASE-NOTES` 元数据）；
>   v12唯一差异是一个补丁**前**的备份 `…/extensions/__init__.py.orig-l4`（118,957 B），
>   而 v24-r1 对应文件为 119,207 B 且含 l4 痕迹 ⇒ **补丁已合并，备份无价值**。
> ⇒ **沿革未丢**：`v24-r1` 包内**自带 `v12-RELEASE-NOTES.txt` ~ `v23-RELEASE-NOTES.txt` 全套**
>   （另含 `v23-incr-B412-NOTES.txt`）⇒ 历史判据的回溯入口是**最新版本包内**，不是外部归档。
> ⇒ ★ **删除前的 sha256 留证**：`toolkit/archive/DELETED-INDEX.json`（26 个文件逐条实算哈希 + 字节数）；
>   文件本体暂存于 `D:\tmp\irkit_staging\`（**可还原**）。
> ⇒★ **诚实边界**：**「旧版本已清理」不等于「旧版本曾可用」** —— v12~v23 **从未做解压可用性验证**，
>   本次结论是「v24-r1 在**文件成员层面**覆盖它们」，**不等于**「v12~v23 的功能都已被 v24-r1 验证过」。

> 历史对照：v19 之前**aarch64 全链不可用**；v20 打通「采集 + 分析」；v21 打通「符号表生成」；v22 随包 py-runtime + NTFS/LiME 工具三件；v23 补上**容器运行时侧**的约束判据（此前容器判据只在文档里，未固化成可执行脚本）。v23 增量再补**控制面侧**只读画像（静态 Pod 清单、etcd 落盘面、PKI 私钥面、apiserver 审计实际档位），并首次把「`privileged: true` 使显式 `seccompProfile` 失效」做成 **2×2 因子对照**（V-188）。**v24 = 首次收录 15 号审计悬空规则核查脚本**（v22/v23 包内均无此文件，已逐包开包核对确认）；同时修掉 13 号脚本继承自 v23 基底的 3 个 U+FFFD 损坏字符，并把全部 tar 成员的属主（`uid/gid/uname/gname`）与 `mtime` 归一，使包在**任意机器上解包出完全一致的字节**（含构建可复现性验证）。

### 10.2 三步自检（3 分钟，建议每次上目标机前做）

```bash
# ① 版本号（最快，先看这个）
tar xzf ir-kit-vNN.tar.gz -O ir-kit/VERSION | head -1     # 期望 VERSION=24 或更高
                                                          #★ 纪律：期望值必须跟上面「期望版本」一致
                                                          #  —— 此前此处写的是 21，与声明的 v22 已经脱节，
                                                          #     属「文档里的判据自身失效」，等于没有判据。

# ② 包完整性（哈希必须与随包 .sha256 一致）
sha256sum -c ir-kit-vNN.tar.gz.sha256

# ③ 能力自检（解包后，在套件目录内执行）
bash scripts/00-kit-verify.sh              # 期望「通过 N / 警告 0 / 失败 0」
bash scripts/09-aarch64-mem.sh selftest    # 若要做 aarch64：期望「自检通过」

# ④ 若要做 K8s / 容器（v23 新增）—— ★ 须 root，否则脚本会明确报
#    「判据【无法工作】」并给出确诊依据，不会谎报「无容器 / 无 seccomp」
sudo bash scripts/13-k8s-container-constraint-check.sh | tee /tmp/13ccc.log
grep -E '反查阳性对照|两源|负对照' /tmp/13ccc.log
#   期望：反查成功数 == 运行中任务数；两源不一致清单为空；负对照全 0
#   ★ 任一条不满足 ⇒ 该节判据【无法工作】，不要据此下「无 seccomp」结论。

# ⑤ 控制面只读画像（v23 增量 · 14 号脚本）—— 建议在控制面节点以 root 档执行
sudo bash scripts/14-k8s-controlplane-profile.sh | tee /tmp/14cpp.log
grep -E '角色判定|硬门禁|恒真排除' /tmp/14cpp.log
#   期望：角色判定与实际一致（控制面 master 报 N 个 *.yaml，worker 报 0）；
#         kubeconfig 门禁为 PASS（若为 FAIL，脚本会整节 SKIP 并说明判据无法工作）；
#         末节恒真排除项全部为「排除成功」。
#   ★ worker 节点出现 SKIP 是正常形态（无静态 Pod），但若在**控制面**节点看到 SKIP，先查权限与 kubeconfig，
#     不要据此断言「该面无痕迹」。

# ⑥ 审计悬空规则核查（v24 新增 · 15 号脚本）—— 须 root
sudo bash scripts/15-k8s-audit-dangling-check.sh | tee /tmp/15dangling.log
echo "退出码=$?"      # ★ 0=已核查  2=判据无法工作  —— 与「没有问题」严格区分
grep -E '阳性对照|阴性对照' /tmp/15dangling.log
#   期望：阳性对照能被虚构身份触发命中；阴性对照（仍存在的身份）判 [ OK ]；
#         退出码为 0 或 2，**任何情况下都不得把 2 当成「未发现问题」**。
#   ★ 若你的工具箱是 v23 或更低，本脚本不存在 —— 该版本**没有**此项能力，不要靠文档猜。
```

### 10.3 对不上时怎么办

| 情况 | 处置 |
|---|---|
| 工具包**低于**期望版本 | 按第二～三节**重建**；若来不及，**明确声明"某能力未覆盖"** —— 例如没有 v20/v21 就**不得**声称能做 aarch64 内存分析 |
| 工具包**高于**期望版本 | 通常可用（向后兼容）；但**新增判据以你手上工具包的版本为准**（可能更准，也可能有未在本专家包登记的改动） |
| 哈希**不符** | **不得用于取证**（见第五节第 3 条）——一个哈希对不上的工具，产出的证据在举证环节站不住 |
| 只是**想知道**有没有某能力 | 直接跑 `bash scripts/00-kit-verify.sh` 与对应 `selftest`，**不要靠版本号猜** |

> **与第六节的关系**：本节验的是「**工具对不对**」，第六节（`unshare -n`）验的是「**离线能不能跑**」。
> 两者都过，工具包才算就位。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A11** → 全文
