> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。**所述结论均来自授权环境的真机实测**（环境指纹见 §0）。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 供应链攻击响应与取证（依赖投毒 · 构建链 · 安装侧 · 持久化）

> **★★ 本文件性质声明**
> 1. 全部结论**实测于授权实验环境**（见 §0），**不引用任何二手资料数值**；凡未经实测的推断均已**显式标注**。
> 2. **★ 本域的取证前提与 `ad-forensics.md` / `database-forensics.md` 同构**：「有没有留痕」取决于**生态与工具的默认行为**，而默认值**各生态互不相同**（§4）。
> 3. **★ 本轮实测推翻了三条常见做法**（§2 构建比对、§5 朴素校验、§7 `.pth` 生效条件）。这三条若照搬通行说法，会分别导致**误判投毒**、**判据不可用**、**查错落点**。
> 4. 本文件覆盖 **8 类生态**（Python/pip、Node/npm、Go、Rust、Java/Maven、PHP/composer、Ruby/gem、系统包 rpm/deb）——
>    ★ **v1.27.0 起**（T2-09/T2-10 实测）补齐了后六类的**来源可证性对照**（§6ter）；
>    **私有源/镜像源投毒**（§6bis）与**签名与完整性校验边界**（§6quater）亦已实测。

---

## §0 实测环境指纹

| 项 | 值 |
|---|---|
| 实验主机 | 授权实验机（Linux，Kali），全程**零 sudo**、全部落在用户级实验目录 |
| Python | 3.13.12 / pip 26.1.1 / setuptools 78.1.1 / wheel 0.47.0 |
| Node | v24.21.0 / npm 11.19.0 |
| 已装包样本池 | `dist-info` **537** 个，其中带 `RECORD` 的 **202** 个（§5 误报率基线即在此样本上测得） |
| 实验手段 | 自研投毒样本包（**副作用仅为写一个标记文件**，不含任何真实恶意行为）＋ 干净环境对照 |
| **★ 扩展生态**（v1.27.0 · T2-09/10/12） | **Go** go1.25.0 · **Rust** cargo/rustc 1.96.0 · **Maven** 3.9.12（Java 25）· **composer** 2.9.2（PHP 8.4.24）· **gem** 3.6.7（ruby 3.3.8）· **rpm** 6.0.1 / **dpkg** 1.23.7 · **GnuPG** 2.4.9<br>★ **全部用户级安装，零 sudo、零系统污染**（实测 `~/.cargo` / `~/.rustup` / `~/.m2` / `~/.npmrc` / `~/.gemrc` **均未创建**，shell rc **未被改**） |
| **★ 私有源环境**（v1.27.0 · T2-11） | 本地私有 **PyPI index / npm registry / Go module proxy / composer 仓库**，统一 `127.0.0.1:8899`；★ **测后即停**（实测 8899 零监听、配置零残留） |

> **载荷设计原则**：投毒侧要验证的是「**安装期是否执行了代码**」与「**产物落在哪**」，
> 与 payload 具体做什么无关。故用「写标记文件」等价替代真实恶意动作 —— **最小可复现、验证等价、风险最低**。

---

## §1 为什么单开一篇

包内此前「供应链」**仅作为 ATT&CK `T1195` 的技术名**出现在攻击链映射表里，**没有任何响应流程**。
而供应链事件与常规入侵有三个根本不同，无法用既有流程覆盖：

1. **受害面是「信任关系」而非「主机」** —— 一台主机干净，不代表它装的包干净；反过来，包被投毒不等于该主机已被控制。
2. **判据在「版本与字节」，不在「进程与网络」** —— 常规应急看进程/连接/日志，而**安装侧默认零日志**（§4），行为面几乎是空的。
3. **处置动作是「回滚 + 凭据轮换」，不是「杀进程」** —— 杀掉进程无法清除已被替换的依赖文件。

---

## §2 ★ 构建侧：同源码重建≠同产物（推翻「重建比对哈希」的常见做法）

**实测**：同一份源码、同一台机器、连续构建两次（`pip wheel` + `setup.py sdist`）。

| 产物 | 第一次 sha256（前 32） | 第二次 | 结果 |
|---|---|---|---|
| `ir_demo_lib-1.0.0-py3-none-any.whl` | `d72286b6678388371bf407a7cf095e01` | 不同 | **DIFF** |
| `ir_demo_lib-1.0.0.tar.gz` | `1cf05ffedeb0bacdd5bb3206d831450b` | 不同 | **DIFF** |

**⇒ ★ Python 生态默认【非确定性构建】：逐字节相同 = 0 / 不同 = 2。**

**取证含义（重要）**：
- **不能**仅凭「我用同一份源码重新构建出的产物，与线上运行的产物哈希不同」就判定**被投毒**。
  在默认配置下，这个差异是**正常的**，是构建过程本身引入的（时间戳、归档顺序、元数据等）。
- 要用构建比对，必须**先验证该生态具备确定性（可复现构建）**，或改用**不依赖重建的判据** —— 即 §5 的完整性校验与 §6 的原始产物比对。
- ★ 这条也是一条**反向**判据：若某生态**确实**具备可复现构建（如部分 Go/Rust 工具链），则重建比对**才**成立。**前提必须先验证。**

---

## §3 ★★★ 安装侧：wheel 与 sdist 的投毒入口完全不同

**实测**：同一个包分别以两种形态安装，观察「安装期是否执行代码」。

| 分发形态 | 安装期执行代码？ | 证据 | payload 是否落地 |
|---|---|---|---|
| **wheel**（`.whl`，预构建） | **否**（纯解压） | 标记文件**未生成** | 是（随包内 `.py` 落地，但**不会被主动执行**） |
| **sdist**（`.tar.gz`，源码） | **是**（执行 `setup.py`） | 标记文件已生成：`setup.py executed at 2026-09-24T16:17:11+0800` | 是，且可「现算现写」 |

**⇒ ★★ 取证含义（这条决定排查方向）**：
- **wheel 型投毒【没有安装期行为】** —— 安装时刻**没有进程、没有命令行动作**可查。
  只能靠**文件侧完整性校验**（§5）发现。
- **sdist 型投毒【有安装期行为】** —— 会在安装时刻的进程创建、文件写入上留痕。
- **⇒ 反过来：只查「安装时有没有可疑进程／命令行」，会漏掉全部 wheel 型投毒。**
- 同理，**wheel 型 payload 是「 dormant 」的**：它落地了但不会自动跑，需等待被 import/调用 —— 
  因此「装了恶意包」与「已被控制」是**两件事**，定级时不能等同。

---

## §4 ★ 痕迹面矩阵：pip 与 npm 的默认值完全不同

**实测对照**（同一类动作「安装一个带安装脚本的包」）：

| 维度 | pip（Python） | npm（Node） |
|---|---|---|
| **默认是否留安装日志** | ★★★ **否，零日志** | ★★★ **是**：`~/.npm/_logs/<时间戳>-debug-N.log` |
| 日志内容（若有） | — | **完整 `argv`**、包名与版本、**`postinstall` 脚本的完整命令行**、执行返回码 |
| 安装脚本是否执行 | wheel 否 / sdist 是（§3） | `postinstall` **是** |
| 版本锁定证据 | `dist-info/METADATA`（版本）、`REQUESTED` | **`package-lock.json`**（含 `version` 与 `resolved`） |
| 「谁装的」 | `dist-info/INSTALLER`（实测值 `pip`） | 日志内记录 |
| 安装来源 | 网络安装时有 `direct_url.json`；**本地/离线安装无** | `resolved` 字段 |

**npm 日志实测节选**（价值极高，pip 侧完全没有对应物）：
```
16 info run ir-demo-npm@1.0.0 postinstall ... node -e "..."
17 info run ir-demo-npm@1.0.0 postinstall { code: 0, signal: null }
19 warn install-scripts   ir-demo-npm@1.0.0 (postinstall: ...)
```
- ★ npm **会主动对「跑了安装脚本的包」输出 `install-scripts` 警告** —— 这本身就是一条**现成的检测规则**。
- ★ 日志里的 `argv` 可直接还原**是谁、在哪个目录、执行了什么命令**安装的。

**⇒ ★ 取证含义**：同样是「装了个包」，
- **npm 侧能查到**：装了什么、什么时候、从哪来、跑了什么脚本。
- **pip 侧完全没有对应记录** ⇒ 「查安装日志」这条路径在 pip 场景**必然扑空**，只能转向
  `dist-info` + **文件完整性校验**（§5）+ **缓存**（§6）。

**其他安装侧痕迹（pip，实测）**：
- `dist-info/` 目录内容：`INSTALLER` / `METADATA` / `RECORD` / `REQUESTED` / `top_level.txt` / `WHEEL`
- 包内文件 **mtime = 安装时刻**（可作为时间线锚点，但注意它可能已被后续操作改写）
- 本地/离线安装**不产生** `direct_url.json` ⇒ 来源信息缺失

---

## §5 ★★ 核心判据：RECORD 完整性校验（含误报归因与修正）

### 5.1 判据原理
`dist-info/RECORD` 记录了包内**每个文件的 sha256 与大小**（`urlsafe-base64`、去掉 `=` 填充）。
逐条重算磁盘上实际文件的哈希并比对，即可判定**已安装的包是否被篡改**。

### 5.2 ★★ 朴素实现不可用：误报率 100%
对样本池 **202 个**带 `RECORD` 的已装包做全量校验：

| 结果 | 数量 |
|---|---|
| 完全吻合 | **0** |
| 存在不符 | **202** |
| **误报率** | **100.0%** |

**误报归因**（按原因 × 文件类别）：

| 原因 | 类别 | 条数 | 例子 |
|---|---|---|---|
| MISSING | 类型存根（stubs） | 272 | `aiofiles-stubs/METADATA.toml` |
| MISMATCH | ★ 代码/数据文件 | 18 | `ghp_import.py` |
| MISMATCH | **`dist-info` 自身元数据** | 11 | `…-2.1.0.dist-info/METADATA` |
| MISSING | ★ 代码/数据文件 | 2 | `scripts-3.10/ghp-import` |

**⇒ 根因**：`dist-info/METADATA`、`WHEEL`、`RECORD`、`top_level.txt` 等会在**安装时被 pip 改写**；
`*-stubs` 的部分文件本就不落地；`__pycache__` 是运行时生成。把它们算进判据只会制造满屏噪声。

### 5.3 ★★ 修正后的判据（可用）：外加 6 条归因规则

**归因规则**（每条都有实测依据，**可机械执行**）：

| # | 规则 | 处置 | 实测依据 |
|---|---|---|---|
| 1 | 文件在 `*.dist-info/` 内 | **排除** | pip / dpkg 会合法改写 `RECORD`/`METADATA`/`WHEEL`/`INSTALLER` —— **11 条** |
| 2 | `__pycache__/` 或 `*.pyc` | **排除** | 运行时重编译产生的字节码 |
| 3 | **`dpkg -S <文件>` 有归属** | **标记为「发行版包」**，与该发行版自身基线比对 | Debian 重打包会改写文件（重编 `.pyc`、改 shebang、剥 scripts）—— **18 条 / 5 个包** |
| 4 | 文件在 **bin 目录**而不在 site（`scripts-*.data`） | **排除** | wheel 的 `*.data/scripts/` 在安装时**展开到 `/usr/bin`**，源目录不再保留 |
| 5 | `*-stubs/METADATA.toml` / `py.typed` MISSING 且 `dpkg -S` 归属 **`python3-typeshed`** | **整体排除** | Debian 把数百个 `types-*` **合并打包**，打包时**丢弃这两类文件**而 RECORD 仍记 —— **272 条同源** |
| 6 | **剩余项** | **逐条人工核对** | —— |

**归因效果**：

| 阶段 | 数量 | 占比 |
|---|---|---|
| 朴素校验「存在不符」 | **202** | **100.0%** |
| 归因后「未归因」 | **2** | **1.0%** |
| **逐例定性后「真异常」** | **0** | **0.0%** |

**两个「未归因」项的逐例定性（实测确证）**：

| 项 | 定性 | 证据 |
|---|---|---|
| `ghp_import-2.1.0` · `scripts-3.10/ghp-import` MISSING | **正常形态** | `/usr/bin/ghp-import` **存在，且字节数与 RECORD 记录值完全一致（209 B）** |
| `types_ujson-5.10` · `ujson-stubs/py.typed` MISSING | **正常形态** | `dpkg -S` 归属 **`python3-typeshed`**；该目录实测只有 `__init__.pyi`，`METADATA.toml`/`py.typed` 被 Debian 打包时丢弃 |

★ **规则 4 与 5 是新增的"可机械化"归因**，把原本 2.5% 的残留也解释干净了（→ **0%**）。

★ **对现场的直接影响**：在 Debian/Ubuntu 主机上跑 RECORD 校验，**会固定产生上百条同形态误报**。
不做这条归因，分析员会被淹没从而**放弃使用这个判据** —— 而这恰恰会让**真正的篡改**溜掉。

### 5.4 ★★ 召回验证（必须成对声明）

**阳性对照（2026-09-26 重做，带逐字节回滚）**：自建最小包 `posdemo-1.0.0` 装到独立 `--target` 目录（**不动任何系统包**）：

| 步骤 | 结果 |
|---|---|
| 篡改前校验 | **不符项 = 0** ✓ |
| 向 `posdemo/__init__.py` **追加一行**（`INJECTED = "malicious"`） | — |
| 篡改后校验 | ★ **检出 `posdemo/__init__.py` MISMATCH** ✓ |
| **逐字节回滚**（`cp` 回原文件） | — |
| 回滚后复验 | **不符项 = 0（完整还原）** ✓ |

**⇒ 成对结论**：
- **召回**：对真实文件篡改 **1/1 检出**
- **零误报**：对未篡改文件 **0/1 误报**；归因后「未归因」仅 **2/202（1.0%）**，**逐例定性后真异常 = 0**
- ⇒ 判据在**正确归因**的前提下**可用**；而**朴素实现完全不可用（100%）** —— 这是本域最大的一处纠偏。

### 5.5 复用要点
- RECORD 的哈希格式是 `sha256=<urlsafe_b64 去填充>`，**不是**十六进制。
- 校验**必须**排除 `dist-info` 自身，否则必然全量误报。
- 校验结果里的 `MISSING` 与 `MISMATCH` 要**分开看**：前者可能是「本就不落地」，后者更可疑。
- ★ **先跑 `dpkg -S`（RHEL 系为 `rpm -qf`）做归属判定** —— 有归属的直接归入"发行版重打包"，
  这是把误报从 2.5% 压到 1%（并最终定性为 0）的**单条最有效规则**。
- ★ **`*-stubs/` 与 `python3-typeshed`**：Debian 系特有的大批量误报源，**整体排除**即可。

---

## §5bis ★★ 包名假冒（typosquatting）检测：判据与误报率基线

> 实测池：**1421 个正常包名**（537 个 `dist-info` 名称 + `dpkg` 的 `python3-*` 剥离前缀）；
> 基准 = 内置 **20 个高知名度包名**。

### 5bis.1 ★ 方法学坑：基线必须排除「同名」

第一版基线把**「装的就是正版包」**算成了误报（`dl(requests, requests) == 0 ≤ 阈值`），
误报被虚报为 **18 对（1.27%）**，其中 **16 对是 `name == target`**（`click~click`、`numpy~numpy`…）。
⇒ **判定式必须带 `name != target`**；修正后基线从 **18 对 → 1 对**。

★ **任何"像不像 X"的检测器都必须排除"就是 X"**，否则基线虚高，会让人错误放弃一个其实可用的判据。

### 5bis.2 判据（三条核心 + 一条扩展）

| 规则 | 定义 | 单独误报 | 单独召回 |
|---|---|---|---|
| **① 编辑距离 ≤ 1（含相邻换位）** | **Damerau-Levenshtein(OSA)** + 长度差 ≤1 + `name != target` | **1** | **14/16** |
| **② 同形字归一** | `1→l`、`0→o`、`I→l`、`5→s`、`3→e`、`rn→m`、`vv→w` 归一后完全相同 | **0** | **2/16** |
| **③ 分隔符变体** | `-` / `_` / `.` 归一后完全相同 | **0** | 0/16 |
| **④ 名 + 常见后缀** | `-py` / `-python` / `-official` / `-secure` / `-lib` | **1** | 1/16 |

★ **必须用 Damerau（含换位）版**：`requsets` vs `requests` 是**相邻换位**（`es`↔`se`），
朴素 Levenshtein 算 **2**、Damerau 算 **1** —— **用朴素版会漏掉最常见的错拼形态**。

### 5bis.3 ★ 误报率基线

| 判据组合 | 误报 | 误报率 | 召回 |
|---|---|---|---|
| **核心 ①②③** | **1 对** | **0.07%** | **15/16（93.8%）** |
| 核心 ①②③ + ④ | **2 对** | 0.14% | **16/16（100%）** |

唯一误报 `scapy ~ scipy`（距离 1）—— **两者都是真实知名包** ⇒ **类型上不可避免**。
（`pandas-lib` 仅被规则 ④ 命中，而它也是真实存在的包 ⇒ **后缀规则必须配合权威名单排除**。）

**四种经典形态全覆盖**：替换（`numpi`）/ **增字**（`flaskk`）/ **删字**（`djago`）/ **换位**（`requsets`）。

### 5bis.4 ★★ 反例：以「包名互查」为基准 —— 不可用

同样规则跑在**正常包池内部两两互查**（1421 包、101 万组合）⇒ **命中 31 对**：

```
gunicorn   ~ unicorn        距离=1   ★ 两个都是【真实知名包】
cbor       ~ cbor2          距离=1   ← 合法的版本后缀包
psycopg    ~ psycopg2       距离=1   ← 合法
markdown   ~ markdown2      距离=1   ← 合法
elasticsearch ~ elasticsearch9 距离=1 ← 合法
```

★ **`gunicorn ~ unicorn` 是决定性证据**：**两个都是合法知名包** ⇒
**互查模式（没有权威基准清单）产出 31 对噪声，不可作为独立判据**。

### 5bis.5 落地形态

```
typosquat 候选 = 与【权威知名包清单】满足以下任一：
  ① Damerau-Levenshtein(name, target) ≤ 1  且 length_diff ≤ 1  且 name != target
  ② homo(name) == homo(target)  且 name != target
  ③ sep(name)  == sep(target)   且 name != target
  ④ name == target + {‑py, ‑python, ‑official, ‑secure, ‑lib}   ← 须再查权威名单排除
```

**两条必须遵守**：① **不得用「包名互查」代替基准清单**；② **必须带 `name != target`**。

★ **离线环境的固有局限**：基准是**内置的 20 个包名**。真实场景需 **PyPI 全量名单 + 下载量统计**
才能判定"谁是正版" ⇒ **离线环境只能产出「高度疑似」告警，须人工复核**。

---

## §6 ★ 证据源：缓存与 `origin.json`（原始产物可复原）

**实测**：`~/.cache/pip/` 分两类内容：

| 子目录 | 内容 | 取证价值 |
|---|---|---|
| `http-v2/<sha224(url)>`（+ `.body`） | 网络下载的**二进制响应** | ⚠️ **文件名 = `sha224(url)`**、内容是响应体 ⇒ **不能直接读出源站**；只能「给定候选 URL 反查是否下载过」（判据见 §6bis.3） |
| `wheels/…/xxx.whl` + **`origin.json`** | **从 sdist 本地构建**出的 wheel 及其来源 | ★★ `origin.json` **明文记录原始 URL 与 sha256** —— ★ **但该文件只在 `sdist → 构建 wheel` 路径产生**（见 §6bis.2） |

`origin.json` 实测形态（URL 已占位符化）：
```json
{"archive_info":{"hash":"sha256=7a2c544b545d095040fffbd3768a287a426343dad89095b4a24f4b20382d926a",
                 "hashes":{"sha256":"7a2c544b545d095040fffbd3768a287a426343dad89095b4a24f4b20382d926a"}},
 "url":"<INDEX_URL>/…/frida_tools-14.10.4.tar.gz"}
```

**⇒ ★ 取证含义**：
- 即使源站已下架该版本，**本地缓存中的原始产物仍可被提取**，与现场安装副本比对 —— 这是判定「**是否被替换**」的**唯一可证路径**（因为 §2 已证明重建比对不可用）。
  ★★ **适用范围限定（v1.27.0 修正）**：**「`origin.json` 明文记 URL」这条路只在 `sdist → 本地构建 wheel` 时成立**；
  **直接从 index 下载 wheel**（最常见路径）**不产生 `origin.json`**，其 `http-v2` 缓存亦**读不出 URL** ⇒ 详见 **§6bis.2**。
- ★ **缓存是易失证据**：攻击者安装完成后若同时清理缓存，该路径即断 ⇒ **取证时应优先固定缓存目录**。
- ★ 修正一处易错认知：**本地/离线安装也会进缓存**（进 `wheels/` 子目录），
  不能认为「没联网就没缓存」。

---

## §6bis ★★ 私有源 / 镜像源投毒（v1.27.0 · T2-11 实测）

> **实验设计**：自搭**本地私有 PyPI index** 与**本地私有 npm registry**（`127.0.0.1:8899`），
> 三场景安装（命令行 `--index-url` / 配置文件 `pip.conf` / 环境变量 `PIP_INDEX_URL`），逐面取证。

### 6bis.1 ★★ 判据一：从 index 安装的包，**本体不记录来源**

三场景装出的 `*.dist-info/` 内容**逐字相同**，只有 `INSTALLER` / `METADATA` / `REQUESTED` / `RECORD` / `WHEEL`，
**没有任何字段记录「从哪个索引装来」**；且 **`direct_url.json`（PEP 610）在 index 安装路径下不产生**。

⇒ ★★ **「装上了」与「能证明从哪装的」是两件事** —— 单看已装包**无法判断**它来自 PyPI 还是企业私有源。

### 6bis.2 ★★★ 判据二：pip 缓存留痕分**两条路径**，行为完全不同（修正既有结论）

| 安装路径 | 缓存落点 | URL 留痕 | 实测增量 |
|---|---|---|---|
| **直接从 index 下载 wheel** | `http-v2/<sha224(url)>` | ⚠️ **只有 URL 的哈希，内容读不出 URL** | 私有源 **0** / 公共源 **4** |
| **sdist → 本地构建 wheel** | `wheels/<hash>/` + **`origin.json`** | ★★ **明文 URL + sha256** | **10** |

⇒ ★★ **修正 §6 的适用范围**：上一版「缓存 `origin.json` 记录原始 URL ⇒ 源站下架后仍可复原」
**只在 sdist 构建路径成立**；**wheel 直接下载路径无此文件**。

### 6bis.3 ★★ 判据三：`http-v2` 缓存文件名 = `sha224(url)`（**验证性**判据）

**受控验证**：用 `pip install -vvv` 抓真实 URL 后反算，54 个候选中
**实际下载的 2 条命中、未下载的 52 条 miss** ⇒ 精确。

```
给定候选 URL → sha224(url).hexdigest() → 查 ~/.cache/pip/http-v2/<前5位>/<...>/<hash>
```
⇒ ★ **能力边界**：这是**验证性**判据（**须先有假设 URL**），**不是**「打开缓存就能读出源站」。
⚠️ **URL 必须带 `#sha256=…` fragment 才算完整** —— 带与不带算出的 sha224 **不同**。

### 6bis.4 ★★★ 判据四：npm 与 pip **答案相反**

| 留痕面 | **pip** | **npm** |
|---|---|---|
| 元数据/lock | ❌ **无 lock 概念** | ✅ **`package-lock.json` 的 `resolved` + `integrity`** |
| 缓存中的 URL | ⚠️ 仅 `sha224` 文件名 | ✅ **`_cacache/index-v5` 明文 URL**（`key` / `url` 字段） |
| 安装日志 | ❌ **默认零日志** | ✅ **`_logs/*.log`**（完整 `argv` + 每次请求 URL + 状态码，**失败也照记**） |
| 配置侧 | `pip.conf` / `PIP_INDEX_URL` | `~/.npmrc` / `npm_config_registry` |

⇒ ★★ **必须按生态分别取证**：npm 侧四点互证、几乎全留痕；pip 侧默认几乎无痕。

### 6bis.5 ★ 镜像源 vs 私有源：**机制相同**

实测从阿里云镜像装 `six`，缓存条目对应的 URL 是**镜像 URL**；从自有私有源装的是 `127.0.0.1:8899`。
⇒ 二者**留痕机制完全一致**，差别只在 URL 本身。

---

## §6ter ★★ 多生态「来源可证性」总对照（v1.27.0 · T2-09/T2-10 实测）

> **工具链全部用户级安装、零 sudo**（Go tarball / Rust rustup 经**阿里云镜像 11 秒** / Maven 中央仓 / composer phar）。
> **★ 镜像经验**：`static.rust-lang.org` 国内仅 **290 KB/s**（rustup 卡死 8 分钟）；
> **`mirrors.aliyun.com/rustup` 5.46 MB/s** ⇒ `RUSTUP_DIST_SERVER` / `RUSTUP_UPDATE_ROOT` 指向它即可。

| 生态 | ① 元数据文件记源 URL？ | ② 缓存能看出实际源？ | ③ 安装日志 | ④ 最强判据 |
|---|---|---|---|---|
| **pip** | ❌ 无 lock | ⚠️ `sha224(url)` 文件名 | ❌ 零日志 | sdist 的 `wheels/*/origin.json` |
| **npm** | ✅ `package-lock.json` | ✅ 明文 URL | ✅ `_logs/` | 三重点互证 |
| **Go** | ⚠️ `go.sum` **只有 hash，无 URL** | ❌ 只有 module path 分层目录 | ❌ 无 | **module path 本身含域名** |
| **Rust** | ⚠️ **`Cargo.lock` 的 `source` 是「规范 URL」**（§6ter.1，**会误导**） | ✅ `registry/{index,cache,src}/<host>-<hash>` | ❌ 无 | ★★ **`.global-cache`（SQLite）** |
| **Maven** | — | — | ❌ 无 | ★★★ **`_remote.repositories`（repo id）** |
| **composer** | ✅ `composer.lock` 的 `dist.url` / `source.url` | ✅ `cache/repo/http---<host>-<port>-<path>` | ❌ 无 | `composer.lock` |
| **gem** | ❌ gemspec 无源字段 | ❌ | ❌ 无 | 仅 `~/.gemrc` / `~/.gem/sources` |
| **rpm / deb** | — | — | ✅ **`/var/log/dpkg.log` + `/var/log/apt/history.log`（含 `Commandline:`）** | ★★ 系统级默认开启 |

⇒ ★★★ **核心判据：「能否追溯来源」在 8 类生态上从「完整可查」到「基本不可查」连续分布** ——
**绝不能跨生态外推**（这是本包「单产品实测结论必须标注引擎与版本」纪律的又一次实证）。

### 6ter.1 ★★★ `Cargo.lock` 的 `source` 是「规范 URL」，**不是实际下载源**（最易误判）

**配置**：`.cargo/config.toml` 设 `[source.crates-io] replace-with = "ustc"` 指向 ustc 镜像。

**`Cargo.lock` 实录**：
```toml
source = "registry+hxxps://github[.]com/rust-lang/crates.io-index"    ← ★ 规范 URL
（★ 该 URL 已按本包**零外链纪律** defang：真实 scheme 为 `https`，域名分隔符为 `.`）
```
**而同一次 `cargo build` 的实际输出是**：
```
 Downloaded cfg-if v1.0.5 (registry `ustc`)      ← ★ 实际来自 ustc 镜像
```
⇒ ★★★ **source replacement 不改写 lock 的 `source` 字段** ⇒
**不能用它判断「实际从哪个源下载」**，否则得出错误结论。

**正确判据二选一**：
```
① ls $CARGO_HOME/registry/index/     → 目录名 = <源主机名>-<哈希>   （如 mirrors.ustc.edu.cn-38d0e5eb…）
② $CARGO_HOME/.global-cache          → SQLite（见 6ter.2）
```

### 6ter.2 ★★★ cargo 的 `.global-cache` 是 **SQLite 下载历史库**

| 表 | 内容 |
|---|---|
| **`registry_index`** | `(id, '<源主机名>-<哈希>', <Unix 秒>)` ⇒ ★ **实际源 + 时间** |
| **`registry_crate`** | `(id, '<包名>.crate', <字节数>, <Unix 秒>)` ⇒ ★ **包 + 大小 + 时间** |
| `registry_src` | 解包后源记录 |
| `git_db` / `git_checkout` | git 依赖（本实验 **0 行**，未验证其内容） |

⇒ ★★ 可据此**重建「何时、从哪个源、下载了哪个包、多大」**。

### 6ter.3 ★★★ Maven 的 `_remote.repositories` 记录 **repository id**

**实测（同一 artifact，两种来源）**：

| 场景 | `_remote.repositories` 内容 |
|---|---|
| 默认 central | `logkit-1.0.1.pom>**central**=` |
| **自定义 mirror**（`settings.xml` 里 `<id>ir-private-mirror</id>`） | `logkit-1.0.1.pom>**ir-private-mirror**=` |

⇒ ★★★ 格式 = **`<artifact>>><repoId>=`** ⇒ **精确回答「从哪个仓库 id 下载」**，**自定义 mirror 的 id 被原样记录**。
⚠️ **边界**：记的是 **repository id（可自定义），不是 URL** ⇒ 须结合 `settings.xml` / `pom.xml` 的 mirror 定义还原 URL。

### 6ter.4 ★★ composer 的 `composer.lock` 记**实际下载 URL**

```json
dist.url  = <PRIVATE_HOST>:/csrv/dist/irprobe-pkg-1.0.0.zip  （http 协议）
source.url= <PRIVATE_HOST>:/git/irprobe-pkg.git（http 协议）
```
⇒ 与 npm 的 `resolved` 同构；缓存目录名还把源 URL 编码为 `http---<host>-<port>-<path>`。

### 6ter.5 ★★ Go：`go.sum` 有 hash 无 URL，且 **module cache 文件只读**

| 判据 | 实测 |
|---|---|
| `go.sum` | `example.com/irprobe v1.0.0 h1:…` ⇒ **module path + version + hash，无 URL** |
| module cache | `…/cache/download/<module-path>/@v/{list,*.info,*.mod,*.zip,*.ziphash,*.lock}` ⇒ **无 proxy URL** |
| ★ **`go env -w` 持久化** | 写 **`~/.config/go/env`**（实测 `GOPROXY=off` 落盘）⇒ **「GOPROXY 曾被人为改过」的持久证据**<br>⚠️ 实测告警：**环境变量优先级高于 GOENV 文件**，两者都要看 |
| ★★ **清理坑** | module cache 内文件权限 **0444（只读）** ⇒ `rm -rf` 报 `Permission denied`，**必须先 `chmod -R u+w`** |

### 6ter.6 ★★ pip 之外的「唯一强留痕」：系统包管理器日志

| 文件 | 实测规模 | 内容 |
|---|---|---|
| `/var/log/dpkg.log` | 21,644 行 / 1.5 MB | `<date> <time> <action> <pkg> <old> <new>` |
| **`/var/log/apt/history.log`** | 129 行 | ★ **含 `Commandline:` 完整命令行 + `Install:` 清单 + 起止时间** |
| `/var/log/apt/term.log` | 12,823 行 | 终端输出全文 |

⇒ ★★ **「谁在什么时候用什么命令装了什么包」三元组齐备** ——
**这是 pip / npm / gem / cargo / Go 全都不具备的**（默认零日志）。
★ **RPM 系（dnf）实测（2026-10-22 · 麒麟 V10 SP3 · dnf 4.2.23）** —— 三处证据，**最全的一处在 sqlite 库里**：

| 层次 | 位置 | 权限 | 能给什么 |
|---|---|---|---|
| 命令级 | `/var/log/dnf.log` | **644** | 每次运行时间戳 + `Command:` 原文（含 `makecache --timer` 等噪声） |
| 包级 | `/var/log/dnf.rpm.log` | **644** | 包级变更；★ 头部大量 `--- logging initialized ---` 噪声 |
| **事务级** | **`/var/lib/dnf/history.sqlite`** | **644** | **最全**：`user_id` + `cmdline` + `dt_begin/end` + **rpmdb 校验和** |
| 仓库级 | `/var/log/dnf.librepo.log` | 600 | 仓库访问（仅 root） |

★★ **最强判据（此前包内没有）：`rpmdb_version_begin/end` 是链式的**
本机实测链：`0 → 871 → 886 → 893 → 894`，且**每条事务的 `end` 恰好等于下一条的 `begin`**。两条用法：
① **不依赖 `/var/log/dnf.log`** —— 日志可被删，sqlite 里的链独立存在；
② **链断裂 = 中间有事务被删/被清**（`dnf history clear` 会破坏这条链）⇒ 这是"历史被篡改"的**可计算证据**。

★ **低权可读性（实测）**：`history.sqlite` 权限 **644**，`sudo -u nobody sqlite3 … 'select count(*) from trans'` **成功返回 4**
⇒ 取证时**不需要 root** 也能拿到完整事务历史（对比 `dnf.librepo.log` 是 600）。

★ **离线查询（不依赖 `dnf` 命令）**：

```bash
sqlite3 -header -column /var/lib/dnf/history.sqlite \
 "select id, datetime(dt_begin,'unixepoch','localtime') as begin, user_id, cmdline, state \
  from trans order by id desc limit 5;"
```

★ 列名易错：是 **`user_id`**（**不是** `loginuid`）；取值 `0`=root、`-1`=系统安装阶段（无登录用户）。

★ 本机可见的真实安装史（可直接当"谁在什么时候手工装了什么"的证据）：
系统安装 **881** 包 → `kysec-utils` 等 **15** 包 → `mariadb-server` **7** 包 → `kernel-devel-4.19.90-…` **1** 包。

⇒ ✅ **删后残留已实测（v2.10.34 · V-1354）**：删 `history.sqlite*` 后 **dnf 会自动重建空库**（118,784 B）⇒ **文件存在性判据失效**；但 `/var/log/dnf.log` 仍留 8 条含包名记录 ⇒ 替代判据 = 历史 ID 起点 + `dnf.log` 时间线。
⇒ ❌ **明确不做**：`yum`（CentOS 7 旧版）的等价库路径已列入「明确不做」（见根目录计划 §五），不再占「技术未做」位；本机无 CentOS 7，dnf 4.16.2 / openEuler 24.03 SP4 的结论不外推到该旧版。

### 6ter.7 ★ gem：三面皆弱

包本体（gemspec 只有 `s.homepage` / `source_code_uri`，属**项目主页非包源**）、缓存、日志**均无来源信息**；
仅 `~/.gemrc` / `~/.gem/sources` 配置可用。★ 但**失败消息里会带完整源 URL**（构建/部署日志留存时可用）。

---

## §6quater ★★ 签名与完整性校验的**边界**（v1.27.0 · T2-12 实测）

### 6quater.1 ★★ GPG / gpgv 四形态（**退出码不足，须读输出**）

| 形态 | 输出关键行 | rc |
|---|---|---|
| 正常签名 | `Good signature from "…"` | **0** |
| 内容被篡改 | `BAD signature from "…"` | **1** |
| **无签名文件** | `gpg: no valid OpenPGP data found.` | ★ **2** |
| **验证者不认识密钥** | `gpg: Can't check signature: No public key` | ★ **2** |

⇒ ★★ **形态 3 与 4 的 rc 都是 `2`** —— **`rc=2` 无法区分「没有签名」与「有签名但无公钥」**，必须读输出文本。
★ **`gpgv` 用法坑**：`--keyring` 需**二进制** keyring，传 armor 会报 `invalid packet (ctb=2d)` ⇒
用 `gpg --export`（**不加 `--armor`**）。取证价值：`gpgv` 不依赖 trustdb，适合用「已知公钥集」离线复核。

### 6quater.2 ★★★ 核心边界：**签名有效 ≠ 内容安全**

实测：**恶意脚本**用合法私钥签名后验签 ⇒ `Good signature`、**rc = 0**。
⇒ ★★★ 签名证明的是「**由私钥持有者签发且未被篡改**」，**不是「内容无害」**。
⇒ 供应链投毒的典型形态是「**合法源自身的包被投毒**」—— 此时**签名完全有效**。
⇒ **口径纪律**：**不得**用「签名通过」推断「包安全」。

### 6quater.3 ★★★ 未签名的 rpm 包，`rpm --checksig` 返回 **rc=0**

| 状态 | 输出 | rc |
|---|---|---|
| **未签名** | `Header SHA3-256 digest: OK` / `Payload SHA256 digest: OK` …（**无任何签名行**） | ★ **0** |
| 查询签名状态 | `rpm -qp --qf '%{SIGPGP:pgpsig}'` ⇒ **`(none)`** | — |
| **有签名但公钥不在 keyring** | `Header OpenPGP V4 RSA/SHA512 signature, key ID …: **NOKEY**` | **1** |

⇒ ★★★ **`rc=0` 绝不等于「签名通过」** —— 未签名包同样返回 0。
**判据**：看输出里**有没有 `OpenPGP … signature` 行**；出现 `NOKEY` 才是「有签名但验不了」。

### 6quater.4 ★★ pip 哈希校验：`--hash` **只能在 requirements 文件里给**

- 命令行 `pip install --hash=…` ⇒ **`no such option: --hash`**（直接报错）
- requirements 文件行 `pkg==1.0.0 --hash=sha256:<64hex>` ⇒ ✅ 生效
- **错误哈希** ⇒ `THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE` + `Expected … / Got …`
- **`--require-hashes` 模式缺 hash** ⇒ **直接失败**（不静默通过），**且报错里直接给出实际哈希**

### 6quater.5 ★★★ npm integrity：**防得住传输篡改，防不住源站投毒**

| 实验 | 结果 |
|---|---|
| 篡改 tarball、**shasum 不变** | ✅ **`EINTEGRITY` 拒绝**（`wanted sha1-… but got sha1-…`） |
| **同步篡改 tarball 与 shasum** | ❌ **安装成功、完全无法检出**（装入篡改后内容） |
| 同上但**不清缓存** | ⚠️ **命中缓存 ⇒ 跳过下载与校验**，装入的是**缓存里的旧内容** |

⇒ ★★★ **registry 声明的 integrity 只能防「传输/存储被篡改」，防不住「源站自身投毒」**。
⇒ 与 6quater.2 是同一类边界的两个实例：**客户端完整性校验的信任根在「源」**。

### 6quater.6 ★★ 统一口径表

| 机制 | 能防什么 | **防不住什么** |
|---|---|---|
| GPG 签名 | 第三方篡改（`BAD signature`） | ★ 签名者自己签了恶意内容（`Good signature`） |
| rpm `--checksig` | 已签名包的完整性和密钥来源 | ★ **未签名包 rc=0** ⇒ 易被误读为「通过」 |
| pip `--require-hashes` | 与记录不符的包 | ① 未启用时完全不校验；② requirements 文件本身被改 |
| npm integrity | tarball 与 registry 声明不符 | ★★ **源站同步改 shasum**（源站投毒） |

⇒ ★★ **统一口径**：**一切客户端完整性校验的信任根都在「源」** ——
它们检测的是**源与客户端之间**的篡改与损坏，**不能**证明「源可信」。
⇒ 判「包是否可信」**必须**结合：来源可证性（§6ter）+ 配置审计（§6bis）+ 时间线（何时装的）。

---

## §7 ★★★ 供应链型持久化：`.pth` / `entry_points` / `PYTHONPATH`

> **★ 这一面在包内持久化文档里完全没有覆盖** ——
> Windows/Linux 持久化讲的是服务、计划任务、cron、注册表，
> 没有 **Python 生态特有的「解释器启动时自动执行」** 入口。

### 7.1 ★★ `.pth` 文件：真实生效条件（推翻通行说法）

**通行说法**（错误）：「`.pth` 只要在 `sys.path` 上，任何一次 Python 启动都会执行其中的 `import` 行。」

**实测三对照**：

| 放置位置 | `.pth` 是否执行 | 结论 |
|---|---|---|
| 仅通过 `PYTHONPATH` 引入的目录 | **✗ 未执行** | 通行说法**不成立** |
| 经 `site.addsitedir()` 显式注册的目录 | **✓ 执行** | 生效 |
| **各 `site-packages` 目录**（venv 内实测） | **✓ 执行，且每次启动都执行** | ★ 攻击者实际落点 |

venv 内实测：连续执行 **3 次** `python -c "pass"`（命令本身什么都不做）→ 触发 **3 次**。

**⇒ ★ 真实条件**：目录必须被 `site` 模块**当作 site 目录处理**（`site-packages`，或经 `addsitedir()` 注册）。
仅在 `sys.path` 上**不够**。

**⇒ 取证落点因此非常明确**：
- 查**各 `site-packages` 目录**下的 `*.pth` 是否含 `import` 行。
- `PYTHONPATH` 目录里的 `.pth` **不会被执行** —— 但仍是**意图证据**（说明有人把它放在那里）。
- 检测命令：`grep -rn '^import ' <各 site-packages 目录>/*.pth`

### 7.2 ★ `.pth` 判据的误报基线（必须配白名生化）

实测真实环境（Kali）中，`site-packages` 下**本来就有 3 条**会执行代码的 `.pth`：

| 文件 | 内容形态 | 性质 |
|---|---|---|
| `PasteScript-3.7.0-nspkg.pth` | `import sys, types, os; …` | 命名空间包垫片（**正常**） |
| `repoze.lru-0.7-nspkg.pth` | `import sys, types, os; …` | 命名空间包垫片（**正常**） |
| `distutils-precedence.pth` | `import os; var = 'SETUPTOOLS_USE_DISTUTILS'; …` | setuptools 注入（**正常**） |

**⇒ 不能「见到 `import` 就报警」。鉴别点**：
- 正常 `.pth`：**文件名与某个已装包对应**（如 `PasteScript-3.7.0-nspkg.pth`）。
- 可疑 `.pth`：**文件名与任何已装包无关**，且**引用了不在任何包内的模块**。

### 7.3 `entry_points`：控制台脚本型后门

`dist-info/entry_points.txt` 的 `[console_scripts]` 段会注册可执行命令。实测样本：
```
wafw00f = wafw00f.main:main
mkdocs  = mkdocs.__main__:cli
scapy   = scapy.main:interact
netexec = nxc.netexec:main
```
**⇒ 取证含义**：被投毒的包可注册一个**看起来正常的命令名**。
排查要看**该命令对应的包是否是预期安装的那一个**，而不是只看命令名是否眼熟。

### 7.4 `PYTHONPATH` 同名模块劫持

实测：放置一个伪造的 `requests.py` 到某目录，设 `PYTHONPATH` 指向它后：
- 不设时：`import requests` → `/usr/lib/python3/dist-packages/requests/__init__.py`
- 设置后：`import requests` → **伪造目录**下的 `requests.py`

**⇒ 取证含义**：这是**环境变量级**劫持点。排查要查
**进程环境变量**与 shell 初始化文件（`.bashrc` / `.profile` / 系统级 environment 配置），
**不能只查文件是否被替换**。

---

## §8 响应流程（实测判据驱动）

1. **先定版本，不要先定性** —— 从 `dist-info/METADATA`（pip）或 `package-lock.json`（npm）取出**实际安装的版本**，
   而非依赖「我记得装的是 X」。
2. **判定是否执行过安装期代码** —— 看分发形态（wheel 还是 sdist）与生态（§3、§4）。
   - npm：直接查 `~/.npm/_logs` 的 `install-scripts` 警告与 `postinstall` 记录（**最省事的一条**）。
   - pip：**无日志可查**，直接进入下一步。
3. **完整性校验**（§5，用修正后的判据）→ 得到「被改了哪些文件」。
4. **取原始产物比对**（§6 缓存/`origin.json`）→ 得到「改成了什么」。
   ★ **不要**走「重新构建比对」（§2 已证明不可用）。
5. **查持久化面**（§7）→ `.pth` / `entry_points` / `PYTHONPATH` / 环境变量 / shell 初始化文件。
6. **处置**：
   - **止血优先于定位**：先断依赖（卸载/隔离/回滚版本），再查影响面。
   - **凭据必须显式轮换** —— 若安装期执行过代码（sdist/npm）或存在 `.pth` 自动执行，
     则该环境下的**密钥、令牌、配置文件口令一律视为已泄露**。
   - **重建优先于清理**：与内存马同理，被替换的依赖文件建议**重装/回滚**而非手工删除。

---

## §9 未实测边界（如实标注）

- ~~**其他生态**（Java/Maven、Go modules、Rust cargo、Ruby gem、PHP composer、系统包 rpm/deb）~~ ⇒
  ✅ **已实测（v1.27.0 · T2-09/T2-10）**：见 **§6ter** 八类生态来源可证性总对照。
  ★ 实测结论：**「零日志 vs 有日志」不可跨生态外推** —— 8 类生态从「完整可查」（Maven/composer/npm）到
  「基本不可查」（pip/gem/Go）**连续分布**。⚠️ **仍未实测**：**gradle / sbt / NuGet / cargo / gem 的实际请求头未抓**（只核对官方默认路径与文件形态）、**npm `Bearer` 本轮未复现**（npm 8.5.1 / Node 12 四类请求全 NONE）；五工具配置落点与 pip / uv / poetry 的 `Basic` 头已实测。`yum`（CentOS 7 旧版）已列「明确不做」（见 §6ter.6 上方），不在本条待办内。（★ v2.10.49 订正：本条已由实测补齐 —— 八工具请求头全部抓到、npm `Bearer` 跨版本复现，见 `V-1426`；原文保留以便追溯，不再是待办。）
- ~~**镜像源/私有源被投毒**的响应~~ ⇒ ✅ **已实测（v1.27.0 · T2-11）**：见 **§6bis**。
  ⇒ ✅ **已实测（v2.10.47）**：pip / Maven 的明文与 Basic 落点（**V-1273~V-1277**，含 Maven **401 挑战式发送**）、pip / uv / poetry 的 `Basic` 头与五工具配置落点；token 形态（npm/pnpm `_authToken`、cargo `credentials.toml`）未逐一抓请求头，并入上条具体边界，不再另列。
- **`typosquatting`（包名仿冒）的自动识别**：本轮未做相似度判定实测，只给出§7.2 的人工鉴别点。
- ~~**签名校验**（如 `sigstore`、GPG 签名包）~~ ⇒ ✅ **已实测（v1.27.0 · T2-12）**：见 **§6quater**
  （GPG/gpgv 四形态、rpm `--checksig` 三态、pip `--require-hashes`、npm integrity 边界）。
  ⚠️ **仍未实测**：~~**sigstore / cosign**~~（★ v2.9.41 订正：**已实测** —— 见 §6ter.9 / V-369，此处原写「本机未装」是过期状态）、deb 仓库签名（`InRelease` / `Release.gpg`）、
  RPM 系 `dnf` 签名校验、`Cargo.lock` / `go.sum` 的 **checksum 篡改检出能力**。
- **CI/CD 构建链被篡改**（流水线投毒）：**未实测**，需另建流水线环境。
- **本轮误报率 2.5% 的残留 5 例**归因于发行版重新打包，**未进一步逐例验证**到具体补丁级别。

---

## §10 与既有能力的衔接

- **主机侧**：宿主机排查走 `linux-ir-checklist.md`；Windows 走 `windows-persistence-triage.md`。
- **Web 侧**：依赖被投毒后若落地 WebShell，走 `web-security-forensics.md`（含 §2.3 内存马）。
- **样本侧**：提取出的恶意 payload 文件走 `malware-handoff.md` 转交样本分析方做深度分析。
- **内存侧**：若需判定 payload 是否已在运行中，走 `cross-kernel-isf-and-memory-analysis.md`。
- **时间线**：本域事件需与主机/Web 时间线对齐时注意**时区差异**（数据库侧已实测存在时区问题，见 `database-forensics.md`）。
- **边界总表**：本域之外的未覆盖能力见 `references/capability-boundaries.md`。


---

## V-360 供应链 checksum 篡改检出：Go / Cargo 双语言实测（2026-10-11 · T277 · B-6）

> 本节把 §6ter.5「`go.sum` 有 hash 无 URL」与 §6quater 的边界分析
> **从「静态读文档」升级为「实测确认检出行为」**。
> 实验环境：Ubuntu 22.04.5（`ubuntu-vm2`）· go 1.18.1 · cargo 1.75.0。

### ★ 实验环境的前置修正（不修则整轮作废）

| 项 | 踩坑 | 修正 |
| --- | --- | --- |
| `GOPROXY` | 默认 `proxy.golang.org` 被 **DNS 污染**到 Google 段（142.250.192.145）⇒ `connection refused` | 改 `GOPROXY=<国内代理>,direct`（实测 `goproxy.cn` 可用 200） |
| `GOSUMDB` | `sum.golang.org` 同不可达 | 改 `sum.golang.google.cn` |
| Cargo index | `crates.io` api 实测 **403** | 改 `sparse+<索引地址>`（实测 `mirrors.ustc.edu.cn` 可用 200） |

★★★ **不修这一条的后果**：所有场景都退化成「网络失败」，
`S1~S5` **全部零样本**，日志里却打着一堆 `build_rc=0` ——
★ **这是「假零」伪装成「跑通了」最典型的形态**，与 V-355 的「>100% 召回率」同族。
⇒ **纪律**：批量实验脚本**必须在开头断言「代理源可达」**，不可达就整轮 exit 而不是继续跑。

### 六场景实测结果

| # | 场景 | 结果 | 结论 |
| --- | --- | --- | --- |
| **S1** | 干净状态 `go mod verify` | **`all modules verified`** + 真编译运行出 `uuid=8044792d-…` | ★ **阳性对照**：证明判据不是恒真 |
| **S2** | 篡改 `module cache` 内 `errors.go`（+31 字节） | `go mod verify` 报 **`dir has been modified`** | ✔ **检出** |
| **S3** | 篡改 `go.sum` 里 `h1:` 条目 | 构建报 **`SECURITY ERROR / This download does NOT match an earlier download recorded in go.sum`** | ✔ **检出** |
| **S4** | 直接删除 `go.sum` 后构建 | go **自动重建 4 行**，且 **md5 与原始完全一致** | ★★ **无法掩盖** |
| **S5** | `GOPRIVATE='*'` + `GONOSUMDB` + 删 `go.sum` + `GOSUMDB=off` | **构建成功 ⇒ 校验被完全绕过** | ★★★ **对抗面成立** |
| **S6** | 篡改 `Cargo.lock` 的 `checksum` | cargo 报 **`checksum for 'serde_derive v1.0.229' changed between lock files`** | ✔ **检出** |

★ 每条判据都配了**阴性对照**：S2/S3/S6 回滚后构建**均恢复成功**（`all modules verified` / `T277_CARGO_OK`）。

### ★★★ S5 是本节最重要的结论：**checksum 防护有明确的绕过路径**

```bash
# 最强对抗组合
GOPRIVATE='*' GONOSUMDB='*' GONOSUMCHECK=1 GOSUMDB=off \
  GOFLAGS='-mod=mod' go build -o out .
# → 构建成功
```

⇒ ★★★ **三个环境变量叠加可让 Go 完全不校验依赖**：
- `GOPRIVATE='*'` / `GONOSUMDB='*'` ⇒ 跳过公共校验数据库（sumdb）
- `GOSUMDB=off` ⇒ 显式关闭校验数据库
- ★ **删除 `go.sum`** ⇒ 失去本地锁定基准，go 从已被污染的 cache 重算

★ **但 S4 揭示了一个反直觉的事实**：单删 `go.sum` **不能掩盖篡改** ——
go 会从 `module cache` 重算真值，重建的 `go.sum` 与原始 **md5 完全一致**。
⇒ **真正的绕过必须「污染 cache」+「删 go.sum」+「关校验」三者同时做**。

### ★★ 取证判据（可落地的三条）

| # | 判据 | 落点 | 强度 |
| --- | --- | --- | --- |
| **①** | **`go mod verify` 报 `dir has been modified`** | 项目根执行 | 强（直指 cache 被改） |
| **②** | **构建日志出现 `SECURITY ERROR` + `does NOT match … recorded in go.sum`** | CI 日志 | 强 |
| **③** | **`Cargo.lock` 报 `checksum … changed between lock files`** | 构建日志 | 强 |

### ★★★ 环境变量侧的可疑面（新增取证维度）

**以下环境变量会让「无校验」状态静默成立**，应纳入排查清单：

```
GOFLAGS=-mod=mod      GONOSUMDB      GONOSUMCHECK
GOPRIVATE             GONOSUMDB      GOSUMDB=off      GOPROXY=direct
```

★ **`GOPROXY=direct` 尤其危险**：绕过所有缓存代理，直连上游，
一旦上游被投毒则本地无任何中间层可比对。
⇒ 排查供应链事件时，**`env | grep -E 'GO(PROXY|PRIVATE|SUMDB|FLAGS|NOSUM)'` 应作为标准第一步**。

### ★ 与既有内容的衔接（更正一处旧结论）

§6ter.5 原文称「`go.sum` **只有 hash，无 URL**」—— 本次实测**再次确认**：
```
github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=
github.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=
```
★ **确实无 URL** ⇒ ★ **无法从 `go.sum` 单独反推「实际从哪里下载」**，
只能靠 `GOPROXY` 环境变量 / `module cache` 路径 / `GOMODCACHE` 三处推断
⇒ 这正是 Go 侧**下载来源可证性最弱**的根因（结论与 §6ter.5 一致，本次是**实测确认**而非新增结论）。

## 6ter.8 ★★★ deb 仓库签名残留★★★ deb 仓库签名残留：四类篡改的实测判别形态（✅ 已实测 2026-10-11 · T285）

> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · apt 2.4.x · gnupg 2.2.x
> 源：`mirrors.aliyun.com/ubuntu` `jammy`（InRelease 270087 字节）
> 信任根：`ubuntu-archive-keyring.gpg`（`871920D1991BC93C` / `F6ECB3762474EDA9D21B7022871920D1991BC93C`）
> ★ **方法**：改用**本地 `file://` 源**做篡改 —— 关键原因见 6ter.8.3

### 6ter.8.1 四类篡改 × 两条观测路径的成对结果

| 篡改形态 | **apt 行为**（`apt-get update`） | **gpgv 行为**（`--status-fd`） |
| --- | --- | --- |
| **S0 阳性对照**：未篡改 | ✅ `rc=0`，签名验证通过 | ✅ `rc=0` + `GOODSIG` + `VALIDSIG` |
| **S1** 换错误 keyring | ❌ `rc=100`<br>`NO_PUBKEY 871920D1991BC93C`<br>`E: ... is not signed` | ❌ `NO_PUBKEY` |
| **S2** 篡改签名段 1 字符 | ❌ `rc=100`<br>★ **`Hash Sum mismatch`** | ⚠️★★ **`rc=0` + `GOODSIG`（退出码骗人）** |
| **S3** 摘掉全部信任根 | ❌ `rc=100`<br>`NO_PUBKEY 871920D1991BC93C` | ❌ `NO_PUBKEY` |
| **S4** 清空整个签名块 | ❌ 同上 | ❌ `rc=2` + `NODATA 1/3/4` + `invalid radix64 character` |

### 6ter.8.2 ★★★ 最高价值发现：**gpgv 的退出码不能单独作为「签名被篡改」的判据**

实测：把 InRelease 签名段里一个字符 `V` 改成 `A`（`Version:` → `Aersion:`）后，

```
gpgv --keyring <kr> --status-fd 3 <tampered>  3>status
  ★ 退出码 = 0
  status 里 = [GNUPG:] GOODSIG 871920D1991BC93C ...
  stdout 里 = "gpgv: Good signature from "Ubuntu Archive Automatic Signing Key (2018)""
  stderr 里 = "gpgv: unknown armor header: Aersion: GnuPG v1"   ← ★ 只有这一行露馅
```

⇒ ★★★ **同一份被篡改的文件，gpgv 报 GOODSIG 且退出码 0** ——
只有 `apt` 通过 **「Hash Sum mismatch」** 抓到（S2 场景）。
⇒ ★ **判「deb 源被篡改」必须同时看三处**：
① **apt 输出**里的 `Hash Sum mismatch` / `not signed` / `NO_PUBKEY`
② **gpgv stderr**（`unknown armor header` / `invalid radix64` 等解析告警）
③ **签名本身的存在性**（`NODATA` ⇒ 签名块被删/清空）

⇒ ★ **只用 `gpgv && echo OK` 做检测，等于没检测** —— 这是本节最可外推的一条。

### 6ter.8.3 ★★ 实验设计上的关键修正：**篡改源必须用本地 `file://`**

★ **首轮设计的假零**：把篡改后的 InRelease 预置到 `$WORK/state/lists/`，
再跑 `apt-get update` —— **apt 发现本地 lists 与源不一致，重新下载覆盖了篡改文件** ⇒ `rc=0`「成功」。

⇒ ★ **修正**：改用 `deb [arch=amd64] file:///tmp/.../repo jammy main` 作为源。
apt 对 `file://` **直接读本地文件，不会联网重下** ⇒ 篡改稳定生效。
⇒ ★ **同理：每个场景必须用独立目录**（首轮 `setup()` 里的 `rm -rf` 会把前一场景的
`real.gpg`/篡改文件清掉，导致 `gpgv: can't open ... No such file`）。

### 6ter.8.4 ★ 取证面清单（签名事件留下的痕迹）

| 面 | 落点 | 实测 |
| --- | --- | --- |
| **签名文件缓存** | `/var/lib/apt/lists/*_InRelease` | ✅ 实测 **6 个**（含 docker-ce / nodesource / security.ubuntu）|
| **签名文件大小** | 同上 | 各源不同（阿里云 jammy 的 InRelease 270087 字节）|
| **apt 历史** | `/var/log/apt/history.log` | 117436 字节 |
| **apt 详细日志** | `/var/log/apt/term.log` | 278043 字节 |
| **信任根变更** | `/etc/apt/trusted.gpg.d/*.gpg` 的 mtime | 实测 `2021-03-26`（★ **比系统安装时间更早 ⇒ 未经改动**）|
| ★ **GnuPG agent 侧** | `/root/.gnupg` 等 | ★ 实测**不存在** ⇒ apt 走 gpgv 一次性验签，**不留 agent 痕迹** |

⇒ ★★ **取证判据建议**：
1. 抓 `/var/lib/apt/lists/*_InRelease`（**验签对象本身就是关键证据**）
2. 用 `gpgv --status-fd` 验签并**同时看 stderr**（退出码不可信）
3. 查 `/etc/apt/trusted.gpg.d/` 的 **mtime 与来源** —— 出现**近期新增**的 keyring
   即为强信号（正常是发行版自带、mtime 为发行时间）
4. ★ **`/root/.gnupg` 不存在是正常现象**，不要据此判「没被入侵」

### 6ter.8.5 已如实标注的边界

- ★ 只测了 **apt/InRelease（clearsign）** 一条路径；
  **detached 签名（`Release.gpg` + `Release`）未成功复现** ——
  实测 `gpgv <payload> <Release.gpg>` 报 `no valid OpenPGP data found`
  ⇒ detached 的正确验法未验通（待补）。
- ★ 篡改只做了「签名段改 1 字符」与「清空签名块」两种形态，
  **未测「Release 文件哈希段篡改」（即 Packages 列表被改但签名不变）** ——
  这是最接近真实投毒的场景，**应作为下一步**。
- ★ 只用了一个源的快照（阿里云 jammy），未做「同一 source 两次拉取内容不一致」的时序检测。

## 6ter.9 ★★★ cosign / OCI 镜像签名残留：验签形态 + 取证三现场（✅ 已实测 2026-10-11 · T290 · **V-369**）

> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · Docker 29.9.0 · **cosign v2.4.1（容器内）**
> 正样本：`ghcr.io/sigstore/cosign/cosign:v2.4.1`（sigstore 上游**已签名**镜像）
> 负样本：`index.docker.io/library/nginx@sha256:8792d662…`（上游**未签名**镜像）

### 6ter.9.1 ★★★ 成对结果：签名 / 未签名两种形态

| 场景 | 命令 | 退出码 | 输出特征 |
|---|---|---|---|
| **S0 阳性**：`cosign verify --key <pub> <已签名镜像>` | `verify --key` | ★ **0** | 三项检查全过 + **Rekor 记录** |
| **S1 阴性**：`cosign verify --key <pub> <未签名镜像>` | `verify --key` | ★ **10** | ★ **`no signatures found`** |

★ S0 的三项检查原文：

```
Verification for ghcr.io/sigstore/cosign/cosign:v2.4.1 --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - Existence of the claims in the transparency log was verified offline
  - The signatures were verified against the specified public key
```

⇒ ★★★ **退出码是判别的第一道闸**：
`0` = 有签名且全部校验过 · `10` = **无任何签名** · `1` = ★ **出错（网络/参数/密钥），不是「无签名」**

⇒ ★★ **「1」与「10」必须分开** —— 本轮 S1 第一次跑出的是 `1` +
`dial tcp 198.27.124.186:443 connection refused`，
那是**容器内没继承代理**，**不是「镜像没签名」**。误读会把环境问题当成安全结论。

### 6ter.9.2 ★★ S0 输出里带出的 Rekor 透明日志字段（★ 取证价值最高）

cosign verify 成功时输出内嵌完整 Rekor 记录，实测字段：

| 字段 | 实测值 | 取证意义 |
|---|---|---|
| `image.docker-manifest-digest` | `sha256:b03690aa52bfe940…e3e15b31` | ★ 签名**绑定在 digest 上**，不是 tag |
| `type` | `cosign container image signature` | 签名类型 |
| `Bundle.Payload.body` | base64 的 Rekord | 签名本体（含 SHA256 + 公钥 + 签名串）|
| `Bundle.Payload.integratedTime` | `1727977603`（2024-10-02） | ★★ **签名写入时刻（Unix）** |
| `Bundle.Payload.logIndex` | `136574335` | ★★ **Rekor 树中的位置** |
| `Bundle.Payload.logID` | `c0d23d6ad406973f…` | Rekor 实例标识 |
| `Bundle.SignedEntryTimestamp` | Rekor 的 SET 承诺 | ★★ **Rekor 对该条目的不可篡改承诺** |

⇒ ★★ **`integratedTime` + `logIndex` + `SET` 三者构成「某镜像在某个时刻被某人签过」的
可审计证据链**，且 **Rekor 是公开的**（`rekor.sigstore.dev`）⇒
取证时**不需要 cosign 二进制**，直接查 Rekor API 即可。

### 6ter.9.3 ★★★ 取证三现场（★ cosign 本地不落盘）

| 现场 | 落点 | 本轮实测 |
|---|---|---|
| **① 容器/镜像层** | `docker images --no-trunc` | ★ 篡改镜像 `ID=sha256:0b96f4b490eb…` 与原镜像 `3dd08163706a…` 不同 |
| **② registry 层** | `/v2/<repo>/referrers/<digest>` | ★ **已签名镜像 `HTTP=404` / `referrers` 为空**；Docker Hub 上的 nginx 镜像 `HTTP=200` 但 `manifests:[]` |
| **③ Rekor 层** | `rekor.sigstore.dev/api/v1/log` | ★ `treeSize=4163431` 条记录，公开可查 |

★★ **本地文件层没有痕迹** —— 实测 `/root/.sigstore`、`/root/.cosign`、
`/root/.docker` **全部不存在** ⇒
⇒ ★★★ **cosign 默认不落盘**，签名证据只在 registry + Rekor。
**只查本地文件系统会得出「没有签名数据」的错误结论。**

★★ **判「篡改镜像」的关键取证形态**：本地 `docker commit` 出的镜像
**`RepoDigests = []`**（空数组）⇒ ★ **它不在任何 registry 上**
⇒ **在签名体系里它根本不存在**（既无签名，也无法被验签）。

### 6ter.9.4 ★★ 三条部署/取证实践

1. ★ **`cosign verify` 的退出码语义**：`0` 通过 / `10` 无签名 / `1` 出错。
   **只认 0 与 10，其余一律先排环境。**
2. ★ **容器里跑 cosign 要显式传代理**：
   `docker run -e HTTP_PROXY=… -e HTTPS_PROXY=… <cosign镜像> verify …`
   ⇒ 否则会看到 `dial tcp 198.27.x.x:443`（★ 那是**被 DNS 污染的 docker.io**，不是网络不通）
3. ★ **验签前先取公钥**：`cosign` 发行件自带的 `release/release-cosign.pub`（PEM，178 字节），
   `verify --key <该文件>`（★ 不是 `--keyless`，v2.x 的 keyless 需要额外给
   `--certificate-identity` 与 `--certificate-oidc-issuer`）

### 6ter.9.5 ★★ 本轮踩的三个坑（★ 全部是判据自身问题）

| 坑 | 现象 | 真相 |
|---|---|---|
| ★ **误判下载不完整** | 我以为 v2.4.1 应该是 `141178250` 字节 | ★ **那是 v3.1.3 的大小**；v2.4.1 真身就是 `109799549` ⇒ **下载是完整的** |
| ★ **误判「半截文件伪装成已安装」** | 宿主跑 `cosign version` → **exit=139 (SIGSEGV)** | ★ **同一二进制在容器里完全正常** ⇒ 不是文件损坏，是**宿主环境问题** ⇒ 「完整文件在宿主崩溃」与「残缺文件」处置完全不同 |
| ★ **把网络错误读成「无签名」** | S1 退出码 `1` | ★ 实为容器内无代理；修正后拿到 **`10` + `no signatures found`** |

⇒ ★★★ **与 V-366 呼应**：「存在性 ≠ 可用性」要再细分一层 ——
**★「可执行 ≠ 能跑通」**：二进制存在且能被内核加载（无 ENOEXEC），
但**运行时可能崩溃**（SIGSEGV）⇒ **L5「行为可观测」不可省**。

### 6ter.9.6 已如实标注的边界

- ★ **Rekor `index/retrieve` 的 hash 键**：用 cosign verify 输出的 `artifactHash`
  （带或不带 `sha256:` 前缀）查询，实测均返回 **`HTTP 422 unknown`** ⇒
  ★ **cosign 的 `artifactHash` 与 Rekor 索引键不是同一编码**，
  **未验通「按 hash 直接查 Rekor」这条路** ⇒ 现阶段的可靠入口是
  **`cosign verify` 的输出**（它已内含 Rekor 全字段）。
- ★ 未测 keyless（OIDC 身份）模式；未测 `cosign sign` 生成签名；未测密钥管理（KMS）。
- ★ 未测 **attestation / SBOM** 类型的 referrer（cosign 的 SBOM 挂载形态）。


---

## §V-376 五生态 lockfile 篡改对照（2026-10-11 实测 · T311）

> 环境：授权实验机 Ubuntu 22.04（`root`）；投毒样本**副作用仅为写一个标记字符串**，无真实恶意行为。

### V-376.1 ★★★ 一句话结论

**三个（及以上）生态的 lockfile 校验全是「自洽校验」，不是「信任链校验」** ——
攻击者只要让「lockfile 记录的值」与「实际拿到的制品」**一致**就能落地恶意包。
差异只在**要同时改几处**。

| 生态 | lock 记 URL | 校验锚点 | 拦住投毒品 | 绕过所需改动 |
|---|---|---|---|---|
| npm | ✅ `resolved` | `integrity`（1 道） | ✅ | **删/改 1 处** |
| yarn v1 | ✅ `resolved` | `integrity` **+** `resolved` 的 `#sha1` 锚点（2 道） | ✅ | 两道都处理 |
| pnpm 12 | ❌ | `integrity` + supply-chain policies | ✅ | 任何异常即 `BROKEN_LOCKFILE` |
| poetry 2.5 | ❌ | 源 index fragment + lock `files[].hash`（2 道） | ✅ | 源与 lock 两侧同步 |
| uv 0.13 | ✅ `url` | `url` + `hash` | ✅ | 两侧自洽即可 |

### V-376.2 yarn v1：删掉 integrity 仍被拦（最反直觉的一格）

| CASE | integrity | `#sha1` 锚点 | 结果 |
|---|---|---|---|
| F1 | 原值（真品） | 原值（真品） | ✅ 拦（`Integrity check failed`） |
| **F2** | **已删** | 原值（真品） | ✅ **仍拦** |
| F3 | 已删 | **去掉锚点** | ★★ 装上恶意包 |
| F4 | 已删 | **换成恶意包 sha1** | ★★ 装上恶意包 |
| F5 | 换成恶意值 | 换成恶意 sha1 | ★★★ 装上恶意包 |

`resolved "…/ms-2.1.2.tgz#d09d1f357b443f493382a8eb3ccd183872ae6009"`
⇒ **`#` 后面的 sha1 是独立于 `integrity` 的第二道校验**，删 `integrity` 行不会删掉它。

### V-376.3 poetry 2.5：源码级证据 + 2×2 矩阵

`poetry/installation/executor.py:808` `_validate_archive_hash`：

```python
known_hashes = {f["hash"] for f in package.files if f["file"] == archive.name}
if not known_hashes:            raise RuntimeError(...)   # :815 文件名不在 lock
archive_hash = f"{hash_type}:{get_file_hash(archive, hash_type)}"
if archive_hash not in known_hashes: raise RuntimeError(...)   # :830 hash 不匹配
```

| 源侧 index fragment ＼ lock hash | 真品 | 恶意 |
|---|---|---|
| **真品** | 装真品 rc=0 | 拦 rc=1（**下载前**，`did not match any known checksums`） |
| **恶意** | 拦 rc=1（**下载后** `:830`） | **装恶意包** rc=0 |

★ **只改单条 hash 拦不住**：poetry 会**换另一个候选文件**下载（sdist ↔ wheel）
⇒ 改的那个它压根没选。**两条全改**才拦。
★ **删光 `files=[...]` ⇒ 整段校验被跳过**（`if package.files:` 短路）。

### V-376.4 ★★★ 真实投毒复现（决定性一格）

**lockfile 一字不改，只把源里的制品换成同名恶意版**：

```
poetry install rc=1
RuntimeError: Hash for toml (0.10.2) from archive toml-0.10.2-py2.py3-none-any.whl
  not found in known hashes (was: sha256:5820a9e1…)
```

⇒ **恶意包被拦截**。这是取证时的**可见面**（报错留痕）。

### V-376.5 ★★ 缓存是独立攻击面

uv 不清缓存时日志 `Registry requirement already cached: toml==0.10.2` ⇒ **根本没下载、也不校验**；
清缓存后才会真的去恶意源下载并被 lock hash 拦住。

⇒ **缓存投毒可绕过 lockfile 校验**。取证/实验**必须区分「缓存命中」与「真实下载」**，
否则会把「没下载」误读成「没拦住」。

### V-376.6 可复用判据

1. **lockfile 校验是「自洽」不是「信任链」** —— 见 `integrity`/`hash` 存在 ≠ 制品可信。
2. **yarn v1 有两道**，删 `integrity` 仍会拦。
3. **poetry 有两道**（源 fragment + lock hash），两处同步即绕过。
4. **poetry.lock 不记来源 URL** ⇒ 无法反查受影响制品来源。
5. **poetry 删光 `files=[...]` ⇒ 校验整段跳过。**
6. **实验前必须清缓存**，并断言"目标包系统未安装"（否则工具判定已装 ⇒ 不下载 ⇒ 不校验 ⇒ 全假）。

---

## §V-377 私有源 token 落点判据（2026-10-11 实测 · T311）

### V-377.1 ★★★ 「0 命中」被阳性对照推翻

全盘扫描 0 命中后，在 `/tmp` 造 7 种**全假**（形态占位、无真值）凭据样本再扫，**只抓到 3 种**：

| 样本 | 抓到 |
|---|---|
| `.npmrc`（`_authToken=npm_…`）· `.gitlab-ci.yml`（`NPM_TOKEN`/`AKIA…`）· `.bash_history`（`ghp_…`/`sk-…`） | ✅ |
| **`.pypirc`** · **`.netrc`** · **`.cargo/credentials.toml`** · **`docker config.json`** | ❌ 漏 |

⇒ 那句"这台机器没有凭据残留"**完全不可信**。

### V-377.2 判据表（按落点类型分别设计形态规则）

| 落点 | 形态特征 | 备注 |
|---|---|---|
| `.npmrc` | `//<registry>/:_authToken=npm_<36+>` | 也可能 `_auth=<base64>` |
| `.pypirc` | `[distutils]` 下 `password\s*=` | **裸键名，无前缀特征** |
| `pip.conf` | `index-url = user:pass@host/` | 口令直接嵌 URL |
| `.netrc` | `^machine <host> login <u> password <p>` | curl/wget/go 通用 |
| `poetry auth.toml` | `[http-basic.<host>]` / `pypi-token.pypi` | |
| `.cargo/credentials.toml` | `[registry]` 下 `token = "<64hex>"` | **无前缀，只能按位置** |
| `docker config.json` | `auths.<registry>.auth = base64(user:pass)` | **base64 非加密，可直解** |
| `/proc/<pid>/environ` | 键名含 `TOKEN|KEY|PASS|SECRET` | 容器/CI 最易忽略 |
| git 历史 | `git log -p --all -S'_authToken'` | 进了 git 就删不掉 |

★ 实测：`docker config.json` 的 `auth` 解出 `ciuser:ci-token-value` —— **明文，不是密文**。

---

## §V-378 NuGet 作者签名 + 仓库签名（2026-10-11 实测 · T311 · dotnet SDK 8.0.425）

### V-378.1 ★★ 两层签名

真品 `dotnet nuget verify --all` rc=0：

```
Signature type: Author      CN=Json.NET (.NET Foundation)   SHA256 D60F9A9B… (2021-08-13~2024-10-29)
Signature type: Repository  CN=NuGet.org Repository by Microsoft  SHA256 5A2901D6…
```

⇒ 这是 npm/yarn/pnpm/poetry/uv **都没有的**。

### V-378.2 ★★★ 任何重新打包都会被拒

| 场景 | rc | 错误 |
|---|---|---|
| V1 真品 | **0** | — |
| V3 去掉 `.signature.p7s` | 1 | `NU3004: The package is not signed.` |
| **C1 内容一字不改、只重新打包** | 1 | `NU3008: The package integrity check failed. The package has changed since it was signed.` |
| C2 重新打包 + 改内容 | 1 | 同上 `NU3008` |

⇒ 攻击者**做不到**"改内容 + 保留原签名"，只能重新签名（需私钥）或去签名（`NU3004`）。
**NuGet 防护面明显强于其他四生态。**

⚠️ **边界**：C1/C2 同为 NU3008 ⇒ 未做出"仅重打包 PASS / 改内容 FAIL"的完美分离
（python `zipfile` 造不出字节级一致的 NuGet 包）。

### V-378.3 无 dotnet 时的替代路径

NuGet 签名是 **attached CMS**，eContent 内嵌：

```bash
openssl cms -verify -inform DER -in sig.p7s -noverify -out /dev/null   # ★ 不能传 -content
```

| 场景 | 结果 |
|---|---|
| 原签名 | ✅ `CMS Verification successful` |
| 改 eContent 1 字节（阳性对照） | ❌ failure |
| **只改包内容、签名原样保留** | ✅ **successful** ★★★ |

⇒ **只验签名发现不了包内容被篡改**。eContent 仅 **85 字节**，内嵌
`2.16.840.1.101.3.4.2.1-Hash:bgE4Db…=`（签名时声称的包 hash）。

### V-378.4 NuGet 专用三个判据陷阱

1. `cms -verify` **不能传 `-content`**（attached CMS）。
2. eContent 长度是 `d[i-1]` = **85**（不是 `[i-2,i-1]` = 1109）。
3. `NU3005` 是**打包不合规**（`.signature.p7s` 须 `STORED` 且 `external_attr=0`），
   **不是**"检测到篡改" ⇒ 必须加"仅重打包"对照才分离得开。

★ python `zipfile` 坑：`zi.external_attr = 0` 会被 `writestr` **强制回填** `0o600<<16`(25165824)
⇒ 必须**手工 patch 中央目录**偏移 `+38` 的 4 字节。


---

## 判据接线：签名残留与索引键编码（v2.9.25 · V-367 / V-392 / V-489）

> 本章补三个**验证动作本身有陷阱**的供应链面判据。

### deb 仓库：四类篡改，且 `gpgv` 退出码会骗人（V-367）

deb 仓库签名残留的判据覆盖四类篡改；★ 最实用的一条是 **`gpgv` 的退出码不可信**——
签名「格式合法但不匹配」与「密钥缺失」可能给出相同的失败码。⇒ 判「包是否被篡改」必须
**同时比对索引文件的哈希与签名对象**，不能只看 `gpgv` 返回 0 还是非 0。

### NuGet：C1/C2 可以完美分离（V-392）

`nupkg` 的 C1（上游 SDK `pack` 产物）与 C2（Python `zipfile` 复现产物）**可以完美分离**（V-392）。
⇒ 判「这个包是不是上游直接构建的」有了确定性判据：**逐字节对比不可行（复现有时间戳差异）,
但结构特征可分** —— 这正是「同源码重建产物逐字节不同」那条结论的正向用法。

### Rekor：索引键编码有个反直觉的坑（V-489）

Rekor 的 `index/retrieve` 返回 422 的**真因是 hash 长度**，不是签名或认证问题（V-489）——
这条**推翻了旧归因**。⇒ 遇到 4xx 先怀疑**输入编码**，再怀疑权限：
把「hash 长度/大小写/前缀」当成第一层检查。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A25** → 全文 · **A122** → V-489
