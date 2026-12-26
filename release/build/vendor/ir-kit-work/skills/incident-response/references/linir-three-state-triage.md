# LinIR 三维状态分诊 · 采集加速器与采信纪律

> **★★ 判据溯源（v2.9.24 订正 · 原文「未并入全局基线」在 v2.4.0 时期属实，现已补齐）**
> - 能力收口：表 A **A13**（`capability-boundaries.md`）；
> - **全局判据编号：v2.9.24 起并入** —— 本文件是 **V-634~V-638** 五条结论的来源文档。
>   原声明写「未并入全局基线 ⇒ 引用本文结论时不得自行编造 V 编号」，前半句当时是对的，
>   但它意味着**本文的实测结论在结论库里没有对应条目**：这正是「零回溯」的第二种形态 ——
>   **L2 有内容、L1 完全空白**（区别于 `linux-cookbook-errata.md` 那种 L1 早已闭环却从不回引）。
>   两种形态都必须先补齐 L1 再接线，否则编号本身就是编造的。
> - **逐节对应**：§3.1→**V-634** · §3.2→**V-635** · §3.3→**V-636** · §3.4/§3.5/§3.6→**V-637** · §5.1→**V-638**；
>   其余小节（§2 部署、§4 误报、§6 盲区、§六·续 静默失败）为**操作规范与经验条目**，
>   未逐条立 V 编号，引用时按「本文规范」而非「已实测判据」表述。


> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

> ★★ **二进制现已随包分发（2026-10-16 · 专家包 v1.84.0 起）**：本地修补版 **v0.2.2（linux-amd64）**
> 已放入 `skills/incident-response/bin/linir`，**字节数 9,375,904 / SHA256 `0f8b793b…a9410`**
> （与 `scripts/08-linir-triage.sh` 的 `EXPECT_SHA` 一致，构建期三重钉死）。
> ⇒ **使用者无需再到上游取二进制**，直接把 `scripts/08-linir-triage.sh` 拷过去即可运行。
> ★ 该二进制是**全包唯一的可执行体**；随其分发的**采信纪律不变** —— 见下文各节。

> 适用工具：**LinIR v0.2.0 / v0.2.2**（开源项目 `dogadmin/LinIR`，MIT，单二进制静态零依赖）
> —— 本文主体基于 **v0.2.0** 源码审查；**v0.2.2 的增量规则与行为修正见第六节「v0.2.2 更新」**。
> 本文性质：**源码级审查 + 双机真机实测**得出的使用规范。**不是工具说明书，是采信边界说明书。**
> 实测环境：CentOS 7.9.2009 / kernel 3.10.0-1160（k3s worker，root）· Ubuntu 26.04.1 / glibc 2.43（sudo）
> —— **主机寻址已按脱敏惯例隐去**（本文件随公开发布包分发，不承载任何具体网络地址）。

---

## 〇、一句话定位

**LinIR 是本专家包的「证据采集器 + 线索生成器」，不是「裁决器」。**
它的三维状态模型与只读零依赖采集值得**全量信任**；它的**风险评分与 rootkit 判定必须打折扣采信**，理由见第三章。

> **硬性纪律**：本专家包任何"主机已失陷 / 未失陷"的结论，**不得**以 LinIR 的 `Risk Score` 单独作为依据。分数只能用于**排优先级**，不能用于**下判决**。

---

## 一、授权门禁（先于一切，不可省）

LinIR 虽为只读工具，但**投放二进制 + 远程执行 + 采集**仍触碰生产主机。动手前必走：

1. 说清风险点（会在目标机新建目录、放一个 8.8MB 二进制、执行只读采集；不改数据、不重启、不杀进程）
2. 给出可选方案（含优点 / 代价 / 适用场景 / 风险点）
3. 取得**明确授权**
4. 记录投放路径与文件，**收尾时登记待清理项**（本包不擅自删除）

**授权范围内仍禁止**：关机 / 重启 / 重启或关停服务 / 杀进程 / `rmmod` / 改引导参数 / 防火墙变更 / 删改数据 / 写持久化机制。

---

## 二、正确的部署与运行

### 2.1 获取与校验

```bash
# 从上游同版本路径获取（版本号与 SHA256 必须成对锁定）
# 参考值（v0.2.0 linux-amd64）：8,781,986 字节
sha256sum linir-linux-amd64
# 期望：ed55e2913da6584b1909001d3c8100aa7c17663e2323ab06c00a055f6a53e605
```

**投放前核对大小；投放后核对远端 `sha256sum`。** 不一致停手排查——这条来自本包铁律"先证明二进制完整，再怀疑环境"。

### 2.2 投放位置（**有硬性要求**）

```bash
# ✅ 正确：非临时目录
mkdir -p /opt/.ir && cp linir /opt/.ir/linir && chmod +x /opt/.ir/linir

# ❌ 禁止：/tmp、/var/tmp、/dev/shm
```

**理由（实测）**：从 `/tmp` 运行 → 命中**它自己的** `process/exe_in_tmp` 规则 → 并连带触发 `combo_rootkit_plus_active_suspicious`。实测同一主机 **99(CRITICAL) → 79(HIGH)**，且 `preflight` 自检置信度从 medium 升到 high。**这是工具自我污染，不是主机问题。**

### 2.3 非 root + sudo 需密码

普通用户写不了 `/opt`：**先传 `/tmp` 暂存 → `sudo mv` 到位**；sudo 密码用 `sudo -S -p ''` 从 stdin 喂（`-p ''` 抑制提示串污染输出）。

### 2.4 采集档位

```bash
./linir preflight                                  # 自检：先判断环境可信度
./linir collect --output-dir /opt/.ir --timeline    # 三维分析 + 统一时间线（最常用）
./linir collect --output-dir /opt/.ir --timeline --hash-processes --collect-env
./linir collect --yara-rules /path/rules/ --bundle  # 需自带规则，见 3.4
./linir process|network|persistence|integrity|retained|triggerable|timeline   # 单项聚焦
./linir watch --iocs ./iocs.txt                     # 判明 IOC 后盯实时外联（需自备 IOC）
```

### 2.5 ★ 禁止在目标机运行 GUI

```bash
./linir gui                  # ❌ 取证场景不要跑
./linir gui --host 0.0.0.0   # ❌❌ 绝对不要
```

三条理由（均来自源码审查）：
1. **GUI 内置云端 AI**：`internal/ai/minimax.go` 会把 `BuildForensicContext`（**取证上下文，上限 8000 字符**）POST 到 **MiniMax 云端 AI 接口**（其 Anthropic 兼容端点）。→ **证据离开主机、离开你的控制**。涉密/受监管环境**禁用**。
2. **GUI 在目标机开监听服务 + 调 `xdg-open` 打开浏览器**（全仓唯一的 `os/exec`）。**在疑似失陷主机上新增监听服务本身就不合规。**
3. `--host 0.0.0.0` 会把 `/api/collect`（HTTP 触发采集）、`/api/fs/browse`（**文件系统浏览**）、`/api/yara/scan` 暴露到网络。虽有 bearer token，但 token 支持 **`?token=` 查询串**传递，且 `generateToken()` 失败时会**回退硬编码 `"linir-fallback-token"`**。

> **只跑 CLI。** GUI 仅可在**独立的分析机**上、对已回拉的 JSON 使用。

---

## 三、★ 采信纪律（**本文最有价值的部分**）

> 以下每条都有源码位置或真机复现证据，不是"感觉"。

### 3.1 分数：当"线索密度"，不当"风险等级"（判据 V-634）

**(a) 同一根因会被重复计分——"三态交叉"实为分数放大器。**
实测：**一条** cron 残留被拆成 **5 条**证据：

| 证据 | 分 |
|---|---|
| `persistence/persist_in_tmp` | +15 |
| `retained/retained_persist_changed` | +5 |
| `retained/retained_persist_tmp_target` | +10 |
| `triggerable/triggerable_tmp_autostart` | +10 |
| `cross_state/cross_retained_and_triggerable` | +8 |
| **单条事实合计** | **+48** |

**判读动作**：看到多态重复命中时，**先合并成一条事实**再评估。

**(b) 封顶 100 摧毁区分度。** `Total` 超 100 直接截断。实测 118 → 100。**意味着"基线噪声 100 分"与"基线噪声 + 一处实锤后门 100 分"在输出上完全一样。** → **分数到顶时，必须找"哪条是实锤"，而不是看总分**。

**(c) 无归一化，跨主机不可比。** 分数随主机基线噪声总量线性增长。**不要拿两台主机的分数直接比大小。**

### 3.2 ★ `rootkit_suspected`：**一律不采信**（最严重的一条）（判据 V-635）

**判定实现在 `internal/integrity/checker.go`，是个纯数量阈值**：

```go
weight = ProcessViewMismatch×10 + NetworkViewMismatch×3 + FileViewMismatch×3
       + ModuleViewMismatch×15 + VisibilityAnomalies×10
if weight >= 50 { RootkitSuspected = true }
if len(ModuleViewMismatch) > 0 { RootkitSuspected = true }
```

**双机实测分解**：

| 主机 | process | network | **file** | module | visibility | **weight** | rootkit_suspected |
|---|---|---|---|---|---|---|---|
| 128 (CentOS 7.9) | 0 | 0 | **9** | 0 | 1 | **37** | **False（离阈值仅差 4）** |
| 136 (Ubuntu 26.04) | 0 | 0 | **51** | 0 | 0 | **153** | **True** |

**权重 100% 来自 `file_view_mismatch`**，其内容是"systemd 单元 `ExecStart` 目标路径解析不到"：
`dracut-*.service`（×7）· `systemd-*`（×25）· `cloud-config.service` 目标写成了 `sh`（×4）· `initrd-*` · `getty` · `halt` · `quotaon` · `lxd`…

→ **这是发行版打包与 dracut/cloud-init 生成器的基线现象，与 rootkit 无关。** 128 与 136 的差别不是"有没有 rootkit"，而是"哪个发行版打包残留多"。

**叠加缺陷：`file_view_mismatch` 不在证据详情里。** `scorer.go` 组装 rootkit 证据时只放 `process/network/module/visibility_anomalies` **四个字段，唯独漏掉真正超阈的 `file_view_mismatch`**。→ 分析师看到 `+15 high / "多项可见性异常指向可能存在 rootkit"`，**四个字段全 null，无法复核**。

**→ 处置口径**：`rootkit_suspected` 出现时，**既不当真阳性、也不判假阳性**，一律**标注【待验证】并转离线内存取证**（AVML + Volatility，见 `cross-kernel-isf-and-memory-analysis.md`、`offline-ir-playbook.md`）。

### 3.3 ★ 对"自摘链 LKM"原理性失效（决定性局限）（判据 V-636）

`checkModuleVisibility` 靠 **`/proc/modules` vs `/sys/module` 双源不一致** 找 rootkit。**它只能发现"单边隐藏"。**

而实测存在的 `lkm_hidden` 模块（`modinfo`：`Self-unlinking LKM for vol plugin calibration`）采用 **`list_del`（移出模块链表）+ `kobject_del`（删 `/sys/module/<name>`）= 双边同时消失 = 双源一致 = 零 mismatch = 检测不到**。

→ **对这类威胁，LinIR 不仅无效，还会因"未发现不一致"给出虚假安心。**
→ **结论：内核级 / 自隐藏威胁必须转离线内存取证。** 本包已备 AVML 读 `/proc/kcore`（免加载内核模块）路线。

### 3.4 YARA 通道默认空转（判据 V-637）

**仓库不含任何 `.yar` 文件。** 因此 `YARA Hits: 0` 的含义是 **"没有规则可打"，不是"没有恶意文件"**。

- 要用，必须**自带规则**：`./linir collect --yara-rules /path/rules/`
- 其 YARA 是**子集引擎**：不支持完整 PCRE、hex 跳跃、模块；遇到不支持的 token 会产生解析错误（`internal/yara/parser.go`）
- **判读要求**：报告写 `YARA Hits: 0` 时必须同时注明"未加载规则"，否则是危险误读。

### 3.5 `confidence` 是"采集置信度"，不是"结论置信度"（判据 V-637）

`score.confidence` 初始化自**自检采集置信度**，之后**只降不升**。输出成 `Risk Score: 100 (CRITICAL) / Confidence: high` 时，读者会误读为"高置信度地判定严重"——**实际只表示"采得比较全"**。

→ **引用时改写成**："采集置信度 high（= 采集未被干扰、覆盖完整），**结论置信度需由人工复核给出**"。

### 3.6 severity 与分值解耦，不要按 severity 排序（判据 V-637）

`+5` 的证据被标 `"high"`（如 `persistent_networked_abnormal_path`），`+10` 也标 `"high"`。**severity 字段不表示分值档位**，报告里两者并列时不要用 severity 排序。

---

## 四、实测暴露的三类"必然误报"（判读前先扣掉）

| # | 规则 | 为什么会误报 | 判读动作 |
|---|---|---|---|
| 1 | `process/persistent_networked`（+10）<br>`persistence/persist_active_net`（+10/条） | **sshd 天生"常驻 + 监听 22"**。实测 128 命中 `sshd: root@notty`——**那就是我们自己的 SSH 会话**（`ps -ef` 比对 PID/PPID 可认领）。同理 `sshd.service`/`sshd@.service` 各 +10 | **先认领自己的会话与已知系统守护**，再排除。实测 128 的 +30 全来自此处 |
| 2 | `retained/retained_tmp_executable`（+5/个） | `/tmp` 下"可执行 + 无关联进程"即计分，**不做内容判读**。运维脚本、CI 残留、kickstart 脚本全中 | **逐个 `head` 看文件头确权**。实测 128 的 +40 全是自有运维脚本（`cleanup.sh`/`health.sh`/`install_k3s.sh`/`ks-script-*` 等） |
| 3 | `integrity/rootkit_suspected`（+15） | 见 3.2（`file_view_mismatch` 数量阈值） | 不采信，转离线 |

**另需注意**：目标主机若跑容器/K8s，`tainted≠0` 是**常态**（见 5.2），不要当异常。

---

## 五、CentOS / RHEL 特有的两条基线（别当异常）

### 5.1 `tainted ≠ 0`：CentOS 7 + 容器 = 必然（判据 V-638）

实测 128：`/proc/sys/kernel/tainted = 536870912 = 0x20000000 = 1<<29`。
查该机内核头文件 `/usr/src/kernels/$(uname -r)/include/linux/kernel.h`：**`#define TAINT_TECH_PREVIEW 29`**。
旁证：`/sys/module/overlay/taint = T`，dmesg 原文 `TECH PREVIEW: Overlay filesystem may not be fully supported.`

→ **`overlay`（overlayfs，容器存储驱动）在 CentOS 7 内核上被标为 Tech Preview，加载即置位。任何跑 Docker/k3s/containerd 的 CentOS 7 主机会 `tainted≠0`。**

**并且：LinIR 的 taint 解码表只到 bit 13**（`integrity/checker_linux.go` 的 `parseTaintBits`），**bit 29 一位都解不出来**，却仍把 `内核 taint=... (非零)` 计入 `visibility_anomalies`（+10）喂给 rootkit 权重。→ **一个完全良性的标志，被计入 rootkit 判定且无解释。**

**正确解读 taint**：直接读内核头文件或按版本查表；**bits ≥14 一律手工解码，不要采信工具的语义描述**。

### 5.2 `maps_missing` `/tmp/#<inode> (deleted)` 是良性

实测 128：`tuned`(pid 1065) 与 `firewalld`(pid 744) 各持一个已 unlink 的 1 页 `rw-s`/`r-xs` 共享映射。→ **Python 类系统守护自建临时映射后 unlink 的常见形态，非攻击特征。**

### 5.3 URL/路径类基线（128 实测，逐条确权）

| 观察 | 定性 |
|---|---|
| root crontab `*/5 * * * * /tmp/.l3_keepalive_l3a.sh` 而**目标文件不存在** | **真信号**（幽灵持久化，属残留待清理），但来源是自有测试，非入侵 |
| `/tmp/lkm_hidden/`（含 `.ko`+`.c`） | 自有 Volatility 校准模块，**当前未加载**；**测试后应清理**（`.ko` 留在 /tmp 属可被滥用的形态） |
| `/root/.ssh/authorized_keys` 含 `ir-test-key` | **持久化项**，须向资产方确认；工具**只记为"文件已变更"，不做风险判定**（账号侧无规则） |
| `systemctl` 单元 `/usr/lib/systemd/system/dracut-*.service` 等 | 打包基线，见 3.2 |

---

## 六、★ 盲区补齐清单（**LinIR 报了 0 也不能跳过**）

> **★ v0.2.2 更新（2026-09-15 实测）**：本清单基于 **v0.2.0**。**v0.2.2 已新增 5 类规则** ——
> 其中 **`authorized_keys` 后门检测**（`ssh_key_shared_across_accounts` /
> `ssh_key_suspicious_comment` / `ssh_key_added_recently`）与 **`~/.bashrc` profile 注入**
> （`profile_tmp_exec` / `profile_obfuscated_command`）**已由盲区转为已覆盖**
> （实测：136 攻击机报 **6 + 2 条**、139 干净机 **0 条**）；另新增 **`/dev/tcp` 反弹 shell 命令行**判定。
> 下列清单中的相应条目**保留作交叉验证用**，不再视为"LinIR 检不出"。

LinIR **无**以下规则。用 `linux-ir-checklist.md` 与 `evidence-collection.md` **手工补齐**：

| 盲区 | 手工补齐动作 | 关联 reference |
|---|---|---|
| **账号侧**：UID 0 新账号、sudoers 变更、~~`authorized_keys` 内容~~（**v0.2.2 起已覆盖，本条保留作交叉验证**） | `awk -F: '$3==0' /etc/passwd`；`ls -la /etc/sudoers.d/`；`cat ~/.ssh/authorized_keys` 逐把核对指纹与注释 | `linux-ir-checklist.md` 账户节 |
| **日志篡改 / 反取证**：wtmp/utmp 改写、日志断档、时间戳伪造 | 比对 `wtmp`/`btmp`/`lastlog` 与 `auth.log` 时间线断裂；`stat` 看 mtime/ctime 倒挂 | 同左（反取证对抗节） |
| **SUID/SGID 变更、隐藏文件** | `find / -perm -4000 -newermt '-7 days'`；`ls -la` 找异常点号/非常规字符文件名 | 同左 |
| **数据外泄** | 外发连接与流量节律、`scp/rsync/curl -T` 进程参数、临时目录打包文件（tar/zip/7z） | `evidence-collection.md` |
| **横向移动** | SSH 私钥被读、`known_hosts` 新增内网主机、异常 `sudo`/`su`、内网扫描 | `attack-chain-mapping.md` |
| **文件内容判读**（WebShell 内容等） | 自带 YARA 规则，或逐文件读源码 | `linux-ir-checklist.md` |
| **内核级威胁** | **离线内存取证**（AVML + Volatility） | `cross-kernel-isf-and-memory-analysis.md` · `offline-ir-playbook.md` |

---

## 六·续、★ 工具自身的"静默失败"陷阱（2026-09-16 实测新增）

> **"工具跑过了" ≠ "工具真的产出了"。** 以下是实测中真实发生的三类"看似成功、实则零产出/误判"。

### 1. `-o` 输出目录不自建，且退出码仍为 0

```bash
linir collect ... -o /nonexistent/dir/     # 目录不存在
# 现象：目录不会被创建，仅 stderr 一行报错，但 rc 仍为 0
```

**后果**：任何"只看退出码"的封装脚本都会把**零产出**判成**成功**。

**规避**：调用方自己 `mkdir -p "$OUT" || exit 1`，**并在跑完后校验产物文件确实存在**（不是只看 `rc`）。

### 2. 查"故障有没有停"，先确认**单元名**对不对

```bash
journalctl -u k3s          # ❌ k3s worker 上这是空单元 → 读出"0 条"，误判"故障已停"
journalctl -u k3s-agent    # ✅ 真实单元名
```

**通用纪律**：先 `systemctl list-units --all | grep -i <关键字>` 拿**真名**再查日志。
**`rc=0` / "无输出" / "0 条匹配"，都不等于"没问题"。** 实测曾因此把"故障仍在"误判成"已恢复"。

### 3. `--version` 之类探针可能**本就不存在**

实测 `linir --version` 返回 `NOVERSION` / `unknown command "version"` ——
**这不是"被安全模块拦了"，而是该工具根本没有这个 flag**。
**下"某能力被阻断"的结论前，先确认你的探针命令本身受支持。**

---

## 七、输出与对接

- 产物：`linir-<主机>-<ID>.json`（SIEM 对接）· `.txt`（人读）· `-*.csv` · 三维分析 `linir-analysis-<主机>-<ID>.*` · `--bundle` 出 `linir-bundle-*.tar.gz`
- 报告落地顺序：**结论 → 风险评分 + 证据链（逐条定性）→ 三态明细 → 时间线 → IOC → 处置建议 → 采集完整性说明**
- **采集完整性必须注明**：是否非 root 受限、是否超时、**是否加载了 YARA 规则**
- 引用本工具结论时**必须**带上第三章的采信限定，否则视为无效引用

---

## 八、附：工程事实（供评估采信权重）

| 项 | 实测 |
|---|---|
| 许可 | MIT（可用于商用/内部，保留版权声明） |
| 二进制 | 8.78MB，静态零依赖，x86-64 实测通过 CentOS 7.9 / glibc 2.17 |
| **只读性** | ✅ 属实。采集路径**零外部命令**（全仓唯一 `os/exec` 在 web 模块的 `xdg-open`） |
| 采集方式 | 直读 `/proc`、`/sys`、`/etc`，不调 `ps`/`netstat`/`ss`（**低可信主机上的关键优势**） |
| **单元测试** | **0 个（143 个 Go 文件）** → 缺陷（过时 taint 表、误报阈值、证据字段缺失）无自动化拦截 |
| CHANGELOG | 无 → 版本行为变更需读代码验证 |
| 已知显示缺陷 | `linir preflight` 的 `Host/Platform/Kernel` **恒为空**（字段在 `collect` 阶段才填充）→ 属"工具自述看起来坏了"，正好印证铁律 1 |

> **上游反馈建议（若有机会）**：P0 = rootkit 判定拆分基线/异常 + `file_view_mismatch` 进证据详情 + 同根因去重；P1 = taint 位表运行时解析 + `confidence` 拆字段 + 系统守护抑制。

---

*本文所有结论均标注来源：源码缺陷给出文件与行号；误报机制均在 128 / 136 真机复现。**被证伪的假设亦保留记录**（如"`pipe_to_shell` 是死代码""内建模块会造成 module mismatch 误报"——经复核均不成立），以标明审查本身的可证伪性。*

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A13** → 全文
