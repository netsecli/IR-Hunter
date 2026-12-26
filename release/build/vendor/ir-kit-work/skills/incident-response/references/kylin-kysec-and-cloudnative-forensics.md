> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 国产化与云原生环境取证专项（麒麟 KYSEC / K8s 容器）

> **本文件解决什么**：两类**通用应急手册完全未覆盖**的环境——
> ① 国产化操作系统（以**银河麒麟 V10** 的 KYSEC 内核安全模块为代表）
> ② 云原生（Kubernetes / k3s / 容器运行时）。
>
> **本文件所有结论源于授权主机实测**（2026-09-13 ~ 2026-09-14；KYSEC 运行态操作与容器兼容性为 2026-09-16 实测新增）。
> 未实测项在末节如实标注。
>
> ⚠️ **阅读前提**：这两类环境的取证**不能套用通用 Linux 手册的判据**。
> 最容易犯的错是：把"工具没输出"当成"没有异常"——在 KYSEC 下尤其危险（见第三节）。

---

# 第一部分：银河麒麟 KYSEC 专项

## 一、KYSEC 是什么、怎么知道它在不在

**KYSEC 是银河麒麟（KylinOS）自研的内核安全模块**，提供文件标签（`verified` 等）、
执行控制、内核模块授权、进程保护等强制访问控制能力。对标 RHEL 系的 SELinux。

### 1.1 激活方式（实测，含踩坑）

```bash
# 激活（enforcing）
sudo setstatus kysec -s enforcing

# 查询当前状态
getstatus
```

**⚠️ 实测踩坑**：`setstatus kysec -s enforcing` 会**自动写入 grub 的
`GRUB_CMDLINE_LINUX_SECURITY`**，重启后生效。

> **不要**再手动往 `GRUB_CMDLINE_LINUX` 里补 `security=kysec`——
> 会造成**参数重复**，可能引发启动异常。**让 `setstatus` 自己写。**

**★★ 命令名随版本变（2026-10-22 实测 · 麒麟 V10 SP3 / `4.19.90-89.11.v2401.ky10`）**：
这台机上 **`setstatus` / `getstatus` 都不存在**，只有 `/usr/bin/kysec_get`、`/usr/bin/kysec_set`。
⇒ 上手先 `command -v setstatus getstatus kysec_get kysec_set`，**别照抄命令名**：
命令不存在时要按「无输出/找不到命令」处理，不能当成「状态未变」。

| 命令 | 作用 |
|---|---|
| `getstatus` | 查询 KYSEC / 执行控制 / 内核模块授权 的总体状态 |
| `setstatus kysec -s <mode>` | 设置 KYSEC 模式（`disable` / `warning` / `enforcing`） |
| `setstatus exectl -s <mode>` | 设置执行控制模式 |
| `getstatus exectl` | 查询执行控制状态 |

### 1.2 用户态套件清单（实测）

KYSEC 的完整套件（2026-09-13 实测补齐）：

| 包 / 组件 | 作用 |
|---|---|
| `kysec-daemon` | 主守护进程 |
| `kysec-utils` | 命令行工具（`getstatus` / `setstatus` / `kysec_set` 等） |
| `kysec-sync-daemon` | 策略同步 |
| `kyseclog-daemon` | 日志记录 |
| `libkysecwhlist` | 白名单库 |
| `libkysec-extend` | 扩展库 |
| `libkysec-module-authorize` | 内核模块授权 |
| `/etc/kysec/db/whlist.db` | 白名单数据库（实测 **2.7 MB**） |

> **取证要点**：`whlist.db` 是**策略基线**，可用于比对"哪些文件被显式信任"。
> 攻击者若把自己加入白名单，这里是必查点。

---

### 1.2 SELinux 到底有没有生效 —— 别看 `/etc/selinux/config`

**★★ 2026-10-22 实测（麒麟 V10 SP3）**：`/etc/selinux/config` 写着 **`SELINUX=enforcing`**，
但 SELinux **连 LSM 都没加载**：

| 检查点 | 实测 |
|---|---|
| `/etc/selinux/config` | `SELINUX=enforcing`（**会骗人**） |
| `getenforce` | **不存在**（`selinux-utils` 未安装） |
| `/sys/fs/selinux` | **不存在** |
| `/proc/cmdline` | **`security=kysec lsm=kysec`** |
| `/sys/kernel/security/lsm` | **`capability,kysec,kyextend`** —— **无 selinux** |
| 内核 | `CONFIG_SECURITY_SELINUX=y`（支持，未启用） |

⇒ **判据**：判断麒麟上 SELinux 是否生效，**只看两处** —— `/sys/kernel/security/lsm` 里有没有 `selinux`、
`/sys/fs/selinux` 是否存在。**配置文件的 `SELINUX=` 值不能作为证据**（本机就是 enforcing 却完全没加载）。
⇒ 这也解释了「现场报告 SELinux 已启用、却没有任何拦截」的常见矛盾。
> ★★ **再追一步（2026-10-22 实测 · 已真做了这个实验）：改 `lsm=` **也没用** ——
> 把 `GRUB_CMDLINE_LINUX_SECURITY` 改成 `security=kysec lsm=kysec,selinux`、`grub2-mkconfig`、`touch /.autorelabel`、重启之后：
> `/proc/cmdline` **确实带上了 `lsm=kysec,selinux`**，但 `/sys/kernel/security/lsm` **仍然是 `capability,kysec,kyextend`**，
> `/.autorelabel` **没被消费**（说明 relabel 根本没触发）。
>
> **根因：Linux 4.19 内核不认 `lsm=` 多栈参数。** `dmesg` 里 LSM 注册只有三行
> （`capability` index 0 / `kysec` index 1 / `kyextend` index 2），**selinux 从未注册**；
> 而内核 config 明明是 `CONFIG_SECURITY_SELINUX=y`。
> `CONFIG_LSM` 与 `lsm=` 是 **Linux 5.1+** 才有的 **LSM stacking** 机制，4.19 用的是旧式单 LSM 模型
> （`CONFIG_DEFAULT_SECURITY` / 单个 `security=`），所以 `lsm=kysec,selinux` 被**整条静默丢弃**（不报错）。
>
> ⇒ ★ **结论（这条边界可以关闭了）**：在麒麟 V10（`4.19.90-89.11.v2401.ky10`）上
> **「KYSEC 与 SELinux 同时启用」不可行** —— 不是配置问题、不是策略问题，是**内核机制不支持**。
> 要验证只能换 5.1+ 内核（麒麟更高版本或自编译），**不要在现场反复试 `lsm=` 参数**，那是白费时间。
> ⇒ 顺带记一条通用判据：**`lsm=` 里有名字 ≠ 该模块被加载**。唯一可信的是 `/sys/kernel/security/lsm` 的实际列表
> 与 `dmesg` 里的 `LSM: module … registered`。

### 1.3 KYSEC 各模块读数（麒麟 V10 · 4.3 实测）

| 模块 | 值 | 含义 |
|---|---|---|
| `status` | `2` | 总开关（启用） |
| `version` | `4.3` | |
| `exectl` | `0` | 执行管控**关** |
| `fpro` | `1` | 文件保护开 |
| **`kmod`** | **`1`** | 模块防卸载**开** |
| `ppro` | `1` | 进程保护开 |
| `netctl` | `3` | 应用联网控制 |
| `pblk` / `sm` / `3adm` / `devctl` | `0` | 均关 |
| `khtable` | `total: 468 verified: 468 original: 0` | 内核完整性表 |

### 1.4 `kmod` 开关**不影响**只读取证的可见性（两格实测）

把 `/sys/kernel/security/kysec/kmod` 从 `1` 切到 `0` 再切回（先做「原样写回」自检确认可逆），
同一组采集**完全不变**：

| 采集项 | `kmod=1` | `kmod=0` |
|---|---|---|
| `lsmod` 条数 | 84 | 84 |
| `/proc/kallsyms` 条数 | 116176 | 116176 |
| `khtable` | total 468 | total 468 |
| `dmesg` 行数 | 1790 | 1790 |

⇒ **`kmod` 约束的是「卸载模块」这个动作，不是「看得到什么」。**
★ 诚实边界：**拦截面（能否加载/卸载未授权模块）本轮未测** —— 需要构造测试 `.ko`，属高危动作。

## 二、文件标签机制（三态 + 可逆）

KYSEC 通过 **xattr（扩展属性）** 给文件打标签，控制其是否可执行。

### 2.1 标签三态

| 标签状态 | 含义 | 执行行为 |
|---|---|---|
| `verified` | 显式信任（哈希已登记） | ✅ 放行 |
| `none:none:unknown` | **未知** | ❌ **拦截** |
| `none:none:original` | **原始** | ✅ 放行 |

### 2.2 ⚠️ 关键实测结论：初始标签取决于"创建时是否 enforcing"

| 文件创建时的 KYSEC 状态 | 打上的初始标签 | 后果 |
|---|---|---|
| **`disable`（未启用）** | `none:none:original` | ✅ **放行** |
| **`enforcing`（启用中）** | `none:none:unknown` | ❌ **拦截** |

**由此推出两条极重要的实战含义**：

> ① **攻击者视角**：在 KYSEC 启用**之前**落地的载荷，启用**之后**仍可继续执行。
> 因为标签是 `original`（放行）。**"启用 KYSEC 之后新落地的文件跑不起来"不等于"之前的载荷也失效"。**
>
> ② **应急人员视角**：把工具（ir-kit）拷进 enforcing 机器，**不显式打标签就用不了**——
> 会被自己的安全模块拦住。这是"安全加固妨碍应急"的典型案例，**必须提前准备**（见 2.4）。

### 2.3 标签操作（实测）

```bash
# 查看标签（注意 --absolute-names，否则 getfattr 对绝对路径行为异常）
getfattr -m - --absolute-names -d /path/to/file

# 打 trust 标签（把文件登记为可信）
kysec_set exectl -f verified /path/to/file

# 重置标签（注意：是"重置"不是"删除"）
kysec_set exectl -c -f /path/to/file
# ↑ 效果：标签变为 none:none:unknown（xattr 仍在，不是真正移除）
```

**标签操作的可逆性（实测）**：

| 步骤 | 标签状态 |
|---|---|
| 初始（未标记） | 未标记（`kysec_set` 返回码 126） |
| 打 `verified` | ✅ 成功（返回码 0） |
| `revert`（回退） | 回到未标记（返回码 126） |

> **重要**：**标签写入不依赖 KYSEC 是否激活**——KYSEC `disable` 时照样能写 xattr、能 verify。
> 因为**标签机制本质是 xattr**，不是纯 LSM 依赖。

### 2.4 ⚠️ 应急工具进场 SOP（实测踩坑）

**踩坑实录**：把工具包拷进 enforcing 机器后，脚本跑不起来。

**根因**：KYSEC 的补丁版 `bash` 会检查**被解释脚本自身**的标签——

```bash
bash /path/to/script.sh     # ❌ 被拦截
```

**"解释器（bash）可信"不会传递到"脚本可信"。** 这是最反直觉的一点。

| 尝试方式 | 结果 |
|---|---|
| `bash <path>` | ❌ 被拦截（脚本自身标签不符） |
| 给脚本打 `verified` 标签后按真实路径执行 | ✅ **正解** |
| `cat s.sh \| bash`（经 stdin） | ⚠️ 能过检查，但**丢失 `$0`** ⇒ 脚本内基于 `$0` 的路径推导会失败（实测：把工具包路径探测成了 `/var/tmp`，`--apply` 空转 0 文件） |

**正确的进场流程**：

```bash
# ① 落地工具
tar -xf ir-kit.tar.gz -C /var/tmp/

# ② 给所有脚本打 verified 标签（关键步骤，不能少）
find /var/tmp/ir-kit -name '*.sh' -exec kysec_set exectl -f verified {} \;

# ③ 按真实路径执行（不要经 stdin）
/var/tmp/ir-kit/scripts/00-kit-verify.sh
```

> **给客户的加固建议反向提醒**：KYSEC 的这套机制会**同时挡住攻击者和应急人员**。
> 部署时应当**预先为应急工具目录建立信任标签**（或明确规划应急时的打标签流程），
> 否则事件当天会卡在第一步。

---

## 三、⚠️ 最危险的取证盲区：拒绝执行"零留痕"（实测）

**这是本文件最需要记住的一节。**

### 3.1 实测发现

在 **KYSEC enforcing + `audit=0`** 的组合下，触发三类拒绝
（ELF 可执行、`.so` 共享库、脚本），**审计日志零增长**：

| 计数器 | 实测增量 |
|---|---|
| `audit_delta` | **0** |
| `kysec_delta` | **0** |
| `KYSEC_delta` | **0** |

### 3.2 但"零留痕"需要精确表述

**实测发现一个例外**，不能笼统说"全无日志"：

| 拒绝类型 | 是否有日志 |
|---|---|
| **脚本类**拒绝 | ⚠️ **仍进入 `kysec.log`** |
| `fpro`（文件保护）拒绝 | ❌ **无任何日志** |
| `ppro`（进程保护）拒绝 | ❌ **无任何日志** |
| `kmod`（内核模块）拒绝 | ❌ **无任何日志** |

> **精确表述**：KYSEC 在 `audit=0` 下，**fpro / ppro / kmod 三类拒绝完全无日志**，
> 脚本类拒绝**仍进 `kysec.log`**。
> **不得**笼统宣称"KYSEC 拒绝不产生任何日志"。

### 3.3 `audit=0` 的真正含义（实测纠正）

**常见误解**：`audit=0` 是"关掉了审计功能"。

**实测真相**：`audit=0` 意味着**审计子系统根本不加载**。

```bash
# 验证方式（必须实际跑，不能只读状态）
auditctl -e 1
# 输出：Error - audit support not in kernel
```

| 动作 | 结果 |
|---|---|
| 读 `auditctl -s` | 报错（不足以证明） |
| **实际执行 `auditctl -e 1`** | ❌ `Error - audit support not in kernel` |
| 运行期补开 | ❌ **不可能** —— 需要内核启动参数，只能重启 |

> **判据纪律**：下"审计不可用"的结论，**必须实际执行 `auditctl -e 1` 观察报错**，
> 不能只读 `auditctl -s` 的输出。同样，下"零留痕"结论必须做**同 boot 对照实验**。

### 3.4 同 boot 对照实验法（关键手法）

要证明"某类操作不留日志"，**必须排除混淆变量**：

```
同一 boot 周期内：
  ① 记录 audit/kysec/KYSEC 计数器基线
  ② 触发目标操作（如执行未标记 ELF）
  ③ 再次记录计数器
  ④ 求 delta
```

**为什么必须同 boot**：跨 boot 会有启动期日志噪声，
delta 无法归因到目标操作。**这是排除混淆变量的关键手法。**

### 3.5 检测能力缺口与应对

| 检测面 | 是否可用 | 应对 |
|---|---|---|
| 审计日志 | ❌（`audit=0`） | 无法补开 |
| `kysec.log` | ⚠️ 仅脚本类拒绝 | 只能部分覆盖 |
| fpro/ppro/kmod 拒绝 | ❌ **零日志** | **只能靠配置基线比对** |

> **应对策略**：在没有日志的情况下，**只能走"配置基线比对"**——
> 预先固化 KYSEC 策略/白名单/标签状态基线，事后 diff。
> **这是唯一可行的检出路径**，必须在事件前就准备好基线。

---

## 四、⚠️ 常见误判纠正：`audit=0` ≠ SELinux 式行为

**不要拿 SELinux 的经验套 KYSEC**：

| 维度 | SELinux | KYSEC |
|---|---|---|
| 拒绝日志 | `audit.log` + AVC 记录（通常有） | ⚠️ 视类型，fpro/ppro/kmod **完全无日志** |
| 拒绝查询 | `ausearch -m avc` | ⚠️ 依赖 `kysec.log`，覆盖不全 |
| 标签机制 | `security.selinux` xattr | `user.kysec*` xattr（**不等同**） |
| 策略基线 | `.te` 策略文件 | `/etc/kysec/db/whlist.db` |
| 加载方式 | `security=selinux` | `security=kysec`（**由 `setstatus` 自动写**） |

> **取证含义**：SELinux 现场常用的"查 AVC 日志"手法在 KYSEC 上**可能一无所获**，
> 而你会误以为"没有拒绝发生"。**必须改用标签状态 + 白名单基线比对。**

---

## 五、实测踩坑清单（KYSEC）

| # | 坑 | 正确做法 |
|---|---|---|
| 1 | `setstatus` 后还手动补 grub 参数 | 让 `setstatus` 自动写，**不要重复** |
| 2 | 以为 `audit=0` 是"关审计" | 是"审计子系统未加载"，**运行期不可开** |
| 3 | 以为 KYSEC 拒绝"完全无日志" | 脚本类**仍进 `kysec.log`**，精确表述 |
| 4 | 拷工具进 enforcing 机直接跑 | 先 `/etc/kysec/db` 基线 + 打 `verified` 标签 |
| 5 | 用 `cat s.sh \| bash` 绕过 | 会丢 `$0`，脚本内路径推导失效 |
| 6 | `getfattr -m -` 对绝对路径行为异常 | 加 `--absolute-names` |
| 7 | 以为 `kysec_set -c` 是"删除标签" | 是**重置**为 `none:none:unknown`，xattr 仍在 |
| 8 | 以为标签写入需要 KYSEC 激活 | 是 xattr 机制，`disable` 时也能写 |
| 9 | 拿 SELinux 的 `ausearch` 查 KYSEC | 用 `kysec.log` + 配置基线 diff |
| 10 | 认为"启用 KYSEC 后新载荷失效 ⇒ 老载荷也失效" | **老载荷标签是 `original`，仍然放行** |

---

# 第一部分·续：KYSEC 运行态操作与容器兼容性（★ 2026-09-16 实测新增）

> **本节解决什么**：第一部分讲的是「KYSEC 的取证盲区」。本节讲**三件在麒麟现场更常被问到的事**——
> ① 怎么确认 KYSEC **到底生没生效**（状态口径）；
> ② 怎么**开 / 关 / 从 grub 层恢复** KYSEC；
> ③ ★ **为什么开了 KYSEC 之后容器全军覆没**，以及怎么处置。
>
> **实测环境**：银河麒麟 V10 SP3 x86_64 / kernel `4.19.90-89.11.v2401.ky10` / KySec `version 4.3`（2026-09-16）。
> 本节所有数值均来自该环境的真机实测，**换机型 / 换版本必须重测**。

## 续一、状态判定必须查"三处口径"，缺一会误判

```bash
getstatus                                 # 运行时总览（含子模块）
grep -E 'kysec_' /etc/kysec/kysec.conf    # 持久配置（重启后以此为准）
cat /sys/kernel/security/kysec/status     # 内核当前状态
cat /sys/kernel/security/lsm              # ★ LSM 栈里到底有没有 kysec
```

| 查询点 | 语义 | 典型陷阱 |
|---|---|---|
| `getstatus` | **内核运行时**判定 | 用户唯一能感知的"实际状态" |
| `kysec.conf` | **下次重启后**生效的目标配置 | 改了它但没重启 → `getstatus` 仍是旧值 |
| `/sys/kernel/security/lsm` | ★ **最硬的一处**：内核是否真的挂载了 kysec LSM | **不在栈里 = 根本没生效，配置文件再对也没用** |

**状态值映射**（Kylin V10 SP3，2026-09-16 运行态实测）：`kysec_status` `0` = disable、
`2` = enforcing、**`4` = permissive**（`setstatus kysec -s permissive -t` 后
`/sys/kernel/security/kysec/status` 实测读到 `4`，`kysec.log` 同步记录 `set kysec status to 4`；
切回 enforcing 读回 `2`）。

> ★ **这个数字本身就是取证判据**：audit 记录里的 `kysec_status=<n>` 字段用同一套取值 ——
> **同一行 `denied`，`kysec_status=2` 才是真拦，`kysec_status=4` 只是纸面记录**（见续六·permissive 语义实测）。

> **判据纪律**：**"配置文件写着 enforcing" ≠ "正在 enforcing"。**
> 实测踩坑：`kysec.conf` 里 `kysec_status = 2`，但 `getstatus` 显示 `disable`、
> `/sys/kernel/security/lsm` 里只有 `capability` —— 原因是内核参数被摘掉了（见续三）。

## 续二、开关语法与 `-t` 的真实语义

```bash
setstatus kysec -s {disable|enforcing|permissive}                  # 设主状态
setstatus kysec -f {exectl|netctl|ppro|fpro|kmod} -c {on|off}       # 设子模块
setstatus kysec -f exectl -c off -t                                 # -t = 临时，重启即复原
```

**★ `-t` 的边界（实测帮助原文）**：

> `-t` **只支持** selinux / kysec 的 **permissive ↔ enforcing** 之间、以及 **kysec 子模块状态** 的临时切换。
> `disable → enforcing` **必须走持久化路径**（改配置 + 重启），带 `-t` 会被明确拒绝：
> `只支持selinux、kysec模块的permissive和enforcing状态间及kysec子模块状态的切换!请去掉-t参数!`

子模块语义（`-f`）：

| 子模块 | 作用 | enforcing 下的效果 |
|---|---|---|
| **`exectl`** | 应用执行控制 | **阻止执行未认证 / 已篡改的程序** ← ★ 容器冲突的元凶（见续六） |
| `netctl` | 应用联网管控 | 按策略放行 / 阻断联网 |
| `ppro` | 进程防杀死 | 保护关键进程 |
| `fpro` | 文件保护 | 保护指定文件 |
| `kmod` | 模块防卸载 | 阻止卸载内核模块 |

> **★ permissive 的应急价值 —— 已于 2026-09-16 实测定案（修正本节早前表述）**：帮助原文——
> 「kysec 为 permissive 状态时，**允许执行任何应用程序并记录执行日志**」。
> **"留痕"这一半实测为真**：permissive 下 fpro / ppro 的动作**照样写入 audit 的
> `KYSEC_PROTECT` / `KYSEC_PPRO` 记录，条数与 enforcing 时完全相同**。
> **但"只降 exectl"是误读 —— permissive 是全局降级**：已测的 **fpro 与 ppro 同时失去拦截能力**
> （只读文件的追加写入 `rc=0` 放行、受保护进程 `kill -9` 成功），
> 而 `enforcing + exectl off` 方案下这两个模块**仍在实际拦截**。
> ⇒ **"关 exectl"优于"降 permissive"**（前者只牺牲 1 个模块、整体状态仍 `enforcing`）；
> permissive 只在**明确需要执行/保护类审计轨迹、且接受子模块停拦**时才选用。

## 续三、★ 从 grub 层恢复 KYSEC 的四步闭环（实测）

**典型受污染形态**：为便于测试，把内核参数 `security=kysec lsm=kysec` 从 grub 里摘掉
→ 重启后 kysec LSM 不再加载。
**症状极具迷惑性**：`kysec.conf` 里 `kysec_status = 2`（**看起来是开的**），但 `getstatus` = `disable`。

**恢复四步（顺序不可颠倒）**：

```bash
# 步骤 0：先备份（为可回退）—— ★ 应急铁律：改动前必留可回退点
TS=$(date +%Y%m%d_%H%M%S); BK=/root/__kysec_restore_backup_$TS; mkdir -p "$BK"
cp -a /etc/default/grub      "$BK/grub.default.now"
cp -a /boot/grub2/grub.cfg   "$BK/grub.cfg.now"
cp -a /etc/kysec/kysec.conf  "$BK/kysec.conf.now"
( cd "$BK" && sha256sum * > SHA256SUMS )

# 步骤 1：还原 /etc/default/grub —— 补回内核参数
#   原厂行：GRUB_CMDLINE_LINUX_SECURITY="security=kysec lsm=kysec"

# 步骤 2：重新生成引导配置
grub2-mkconfig -o /boot/grub2/grub.cfg
grep -c "security=kysec lsm=kysec" /boot/grub2/grub.cfg   # 期望 ≥2（正常项 + rescue 项）

# 步骤 3：还原 /etc/kysec/kysec.conf（kysec_status = 2）

# 步骤 4：★ 重启 —— 唯一能让 LSM 真正加载的方式
setstatus kysec -s enforcing    # 系统答："需要重启系统才能生效!"（这是**成功**，不是失败）
```

## 续四、★ 切 enforcing 前的"白名单风险核算"（防把 SSH 锁死）

`exectl on` + `enforcing` 会阻止**未认证程序**执行 —— 切之前**必须**确认关键程序在认证列表内：

```bash
cat /sys/kernel/security/kysec/khtable          # 分类统计
sqlite3 /etc/kysec/db/whlist.db ".tables"        # 白名单库表结构（见续七）
```

**实测（Kylin V10 SP3 出厂基线）**：`sshd` / `sudo` / `systemctl` / `ssh` / `crond` 均为 `original`，
`bash` 为 `script` ⇒ **切 enforcing 不会锁死 SSH**。

> **⚠️ 但这是"该机型该版本"的结论**。换机器 / 换发行版 / 存在自建程序时必须重算。
> 另注意一大批看起来吓人的 `unknown` 条目，语义往往是 `status=3`（**已解除** = 对象不存在），
> 需逐条判断是否指向**已被删除的路径**（实测 2,509 条 `unknown` 全部指向已清理的临时目录）。

## 续五、重启后的"生效验证六项"（逐项实测，缺一不可）

| # | 检查 | 期望 |
|---|---|---|
| 1 | `cat /proc/sys/kernel/random/boot_id` | **与重启前不同** ⇒ 证明确实重启过（否则后续结论全不可信） |
| 2 | `cat /proc/cmdline` | 含 `security=kysec lsm=kysec` |
| 3 | `cat /sys/kernel/security/lsm` | 含 `kysec`（实测 `capability,kysec,kyextend`） |
| 4 | `getstatus` | `KySec status: enforcing` + 子模块全 `on` |
| 5 | `dmesg \| grep -iE "kysec\|KYSEC"` | 有 `LSM: module kysec registered`、`KYSEC: Initialized successfully` |
| 6 | 三处配置的 `sha256sum` | 与重启前**逐字节一致**（证明"重启未意外改动配置"，廉价的排除干扰项手段） |

> **⚠️ 日志判读纪律（本节最重要的一条）**：
> **查"有没有被拒绝"必须以 `/var/log/kysec.log` 与 audit 的 `KYSEC_AVC` 为准，不能只查 `dmesg`。**
> `dmesg` **只记录加载过程，不记录运行期拒绝** ——
> 实测第一轮就因只查 `dmesg` 而**漏掉了"容器被拦"**这一事实。

## 续六、★★ 与容器运行时不兼容（本节核心结论）

### 现象

`KySec enforcing` + `exectl on` 下，**runc 无法创建容器**（k3s / docker 均受影响）：

```
"CreatePodSandbox for pod failed" err="... OCI runtime create failed:
 runc create failed: unable to start container process:
 unable to start init: fork/exec /proc/self/fd/6: permission denied"
```

### 因果链（四路交叉验证，非推测）

```bash
# ① 被拒对象是 name='/'，不是 runc 二进制本身
journalctl -b | grep KYSEC_AVC
#   KYSEC_AVC denied { execute } for comm='runc' name='/' ... kysec_status=2 res=warn

# 而 runc 自身是原厂认证的：
getfattr -d /usr/local/bin/runc
#   security.kysec="none:none:original"      ← 已认证，本该允许执行

# ② 被拒进程只有 runc 一个
journalctl -b | grep -a KYSEC_AVC | grep -aoE "comm='[^']*'" | sort | uniq -c
#      38 comm='runc'                        ← 无其他进程被拒

# ③ 与运行时报错精确对应：runc 通过 fd 执行容器 init
# ④ 时间线：失败全部在 KySec 生效之后（生效前时段 0 条）
```

**机理**：OCI 运行时（runc）通过 **`/proc/self/fd/N`（fd 传递）** 执行容器 init。
KySec 的 exectl 做执行检查时，**解析到的路径是 `/`**，无法匹配任何白名单条目 → 拒绝。

> ★★ **关键结论（已实测确认）**：白名单按**文件路径**匹配，而被拒路径恒为 `/` ——
> 因此「**给 runc 加白名单 / 提高 runc 的 exectl 标签**」这条最直觉的思路 **无效**
> （runc 本身已是 `original` 认证；改 `trusted`/`verified` 也不改变 fd 解析结果）。
>
> **另注意**：audit 里该记录标着 `res=warn`，但**实际执行仍被拒**（返回 EACCES）。
> **不要因为看到 `warn` 就以为"只是告警、没真拦"。**

### 影响面（实测）

| 项 | 状态 |
|---|---|
| 容器 / Pod 创建 | ❌ 不可用，且**持续重试**（实测 22 分钟 824 行失败日志，每 ~10 秒一轮） |
| 容器运行时进程 / systemd 单元 | ✅ 仍 active（`systemctl --failed` 仍为 **0** —— **容器失败不计入单元失败**） |
| SSH / 系统服务 / 取证工具链 | ✅ 无影响 |

> **判定提示**：`systemctl --failed` 为 0 **不代表一切正常**。
> 容器创建失败是 **Pod 级错误**，不体现在单元状态里 ——
> 必须查 `journalctl -u <容器运行时单元>`。
> **⚠️ 且要查对单元名**：k3s worker 的单元是 **`k3s-agent`** 而非 `k3s`
> —— 实测中查错单元名会读出"0 条失败"，**把"故障仍在"误判为"已恢复"**。
> 查 `journalctl` 前先 `systemctl list-units --all | grep -i <关键字>` 拿到真名。

### ★ 处置方案（2026-09-16 已实测定案）

| 选项 | 命令 | 优点 | 代价 | 适用场景 |
|---|---|---|---|---|
| **1 保持现状** | — | 完全符合原厂安全基线；最安全 | 容器不可用；日志持续噪音 | 容器已无用途 / 主机即将下线 |
| **2 关 exectl（★ 本项目采用）** | `setstatus kysec -f exectl -c off` | 容器恢复；**KySec 整体仍 `enforcing`**；netctl/fpro/kmod/ppro **实测仍实际拦截** | 失去执行控制；无执行日志 | 必须共存，且要**保留最多防护** |
| **3 降 permissive** | `setstatus kysec -s permissive` | 容器恢复；**执行与 fpro/ppro 类动作仍留审计**（实测） | **整体降级**（不再是 enforcing）；**fpro / ppro 实测同时失去拦截**（netctl 未取得有效判别、kmod 未测） | 需要"看得见"的审计轨迹，且能接受子模块停拦 |
| **4 回退 disable** | `setstatus kysec -s disable` | 完全恢复容器能力 | 完全放弃 KySec | KySec 非必需 |

> **★ 实测修正（2026-09-16 定案）**：本节早前推荐"选项 3 permissive 是 IR 折中（看得见 > 挡得住）"，
> **实测后改判：优先选选项 2**。理由：
> ① 只牺牲 **1 个**（且是唯一无法兼容的）子模块，`kysec_status` 仍为 `2`（enforcing），
>   其余 **4 个子模块继续实际拦截**（fpro 已实测写入被拒）；
> ② 选项 3 把**整体状态**降到 permissive（偏离原厂基线更多）；其下子模块行为已于
>   **2026-09-16 完成两态对照实测 —— fpro / ppro 同时失去拦截**（详见下方"permissive 语义实测"），
>   即"宽松 = 观测模式"的代价**远大于只关一个 exectl**。
> ⇒ 原则：**以"最小必要代价"换容器可用，而不是整体降级**。

### 落地 + 验证（实测序列）

```bash
# ① 备份持久配置（可回退）
cp -a /etc/kysec/kysec.conf /etc/kysec/kysec.conf.bak-$(date +%Y%m%d-%H%M%S)

# ② 落地：不带 -t = 持久（写入 kysec.conf）
setstatus kysec -f exectl -c off
grep -E 'kysec_status|kysec_exectl' /etc/kysec/kysec.conf
#   kysec_status = 2     ← ★ 仍 enforcing（关键：没有整体降级）
#   kysec_exectl = 0

# ③ 验证"其余子模块仍实际拦截"——不能只看状态值，必须实测写入被拒
echo hello > /tmp/_fpro
kysec_set fpro -f /tmp/_fpro -v readonly
getfattr -d /tmp/_fpro
#   security.kysec="none:readonly:unknown"    ← 三段式 identify:protect:exectl
echo extra >> /tmp/_fpro     # rc=1 ⇒ 被拒：fpro 仍生效 ✅
kysec_set fpro -f /tmp/_fpro -c >/dev/null 2>&1; rm -f /tmp/_fpro
```

> **★★ 持久性已实测确认（2026-09-16 12:28，经一次真实重启）**
> `setstatus` 不带 `-t` 写入 `kysec.conf` 后，**重启一次**再验：
> `kysec.conf` 与运行期**双双** `kysec_status = 2` / `kysec_exectl = 0`，
> `getstatus` 显示 `enforcing` + `exectl : off` + `netctl/fpro/kmod/ppro` 全 `on`。
> **最有力的证据**：`journalctl -b`（**本 boot 周期累计**）`KYSEC_AVC = 0`、`runc create failed = 0`
> —— 不是"窗口内恰好没有"，而是**重启后从头到尾零拒绝**；
> 容器在**开机约 1 分钟内自行恢复**（2 容器 `Running` / 2 pod `Ready`）。
> ⇒ **改 `kysec.conf` 的 exectl 项 = 永久生效，无需每次开机重设**；
> 且"重启修复了它"这类猜测性说法可被直接排除。
>
> **重启留证带来的额外价值**：`/proc/sys/kernel/random/boot_id` 重启前后对比
> （`6618fab7…` → `13ca653d…`）是**证明"重启确实发生"最廉价、最不可伪造**的手段——
> 排查"改了配置到底生效没有"时，先取 boot_id，比 `uptime` 更硬。

### ★★ permissive 语义实测：**审计照记，拦截全停**（2026-09-16 · 两态对照）

**设计**：同一台主机、**同一次会话内**做 `enforcing → permissive → 复回 enforcing` 三态对照；
每个子模块都用**同一动作**跑三遍。permissive 用 `-t`（**临时，零持久副作用**），
并预先布置**看门狗**（"N 秒后自动回 enforcing"），防止会话中断把主机留在宽松态。

| 子模块 | 探针动作 | enforcing | permissive | 回退后 |
|---|---|---|---|---|
| `fpro` | 打 `readonly` 标签后**追加写入** | `rc=1` **拒绝** | `rc=0` **放行** | `rc=1` 拒绝 |
| `ppro` | 设 `deny` 后 **`kill -9`** | `rc=1` **拒绝**（杀不掉） | `rc=0` **放行**（杀成功） | `rc=1` 拒绝 |
| `netctl` | 设 `deny` 后**外连** | ⚠️ 仍放行 ⇒ **策略未生效，未取得有效判别** | —— | —— |
| `kmod` | `rmmod` | ❌ 未测（`rmmod` 属禁止直接执行类高风险动作） | —— | —— |

**★ 核心发现 1：permissive 下审计会"谎报"**

```
# permissive（kysec_status=4）：动作已被放行，审计仍写 denied
type=KYSEC_PROTECT msg=audit(...): denied { write } for pid=… comm='bash' name='/_fpro' … kysec_status=4 res=warn
type=KYSEC_PPRO    msg=audit(...): { kill } for msg="… killed pid=… comm=_pp kill_sig=9 result=denied … kysec_status=4" res=warn
```

实测 **enforcing 与 permissive 的审计条数完全相同**（fpro 各 2 条、ppro 各 1 条），
唯一差别是字段 `kysec_status`（`2` vs `4`）—— 而**操作在 permissive 下已经成功**。
⇒ **`denied` 字面 ≠ 实际被拦**；判"这条拒绝到底生效没有"，**只能看 `kysec_status` 字段**。

**★ 核心发现 2：拒绝记录按模块分流，`KYSEC_AVC` 不是通用指标**

| 审计类型 | 对应模块 | 本机累计实测条数 |
|---|---|---|
| `KYSEC_AVC` | **仅 `exectl`**（执行管控） | 263 |
| `KYSEC_PROTECT` | **`fpro`** | 16 |
| `KYSEC_PPRO` | **`ppro`** | 3 |
| `KYSEC_KMOD` | `kmod` | 3 |
| `KYSEC_NETCTL` | `netctl` | 0 |

⇒ 只 `grep KYSEC_AVC` 判"有没有拒绝"，会对 **fpro / ppro / kmod 全部假阴性**
（实测该计数为 `0` 时，`KYSEC_PROTECT` / `KYSEC_PPRO` 仍在正常产出）。
且 **`journalctl -b`（本 boot）与 `audit.log`（跨重启累积）的计数不是一回事**（本案 0 条 vs 263 条）。

**★ 核心发现 3：`res=warn` 没有判别力**

实测 **enforcing 真拦（`rc=1`）** 与 **permissive 放行（`rc=0`）** 的记录**都是 `res=warn`**。
⇒ 早前"`res=warn` 是否意味着只告警不拦截"的疑虑**就此关闭** —— 它不是拦截状态字段。

**★ 复现要点**

```bash
setstatus kysec -s permissive -t     # ★ -t 实测不写 kysec.conf（前后 md5 一致）
#   ...运行子模块探针（同一动作跑 enforcing / permissive 两遍）...
setstatus kysec -s enforcing -t      # ★ 立即回退，别把主机留在宽松态
```

> **风险纪律**：变更安全状态属"敏感 / 高风险操作"，**必须先取得授权**；
> 并**同时**布置看门狗 `setsid nohup sh -c 'sleep 180; /usr/sbin/setstatus kysec -s enforcing -t' &`，
> 使会话中断也能自动回退。实测确认：**`-t` 全程未改动 `kysec.conf`**（前后 md5 一致、mtime 未变），
> 运行态 `2 ↔ 4` 可自由切换，业务容器（2 个 `Running`）不受影响。

### ★ 判别器纪律：**别用"日志滚动计数"下结论**

```bash
# ❌ 错误：数 journalctl 滚动窗口内的失败条数
journalctl -u k3s-agent --since '70 sec ago' | grep -c "runc create failed"
#   → Pod 失败有【指数退避】+ 窗口滑动 ⇒ 计数递减，会被误读成"故障正在缓解"

# ✅ 正确 1：ctr 直接建容器（不经 k3s，不受退避影响）
k3s ctr -n k8s.io run --rm IMAGE probe1 /bin/true && echo OK
# ✅ 正确 2：看 CRI 侧真实状态
k3s crictl pods ; k3s crictl ps
# ✅ 正确 3：端到端自愈验证 —— 停掉容器，看 kubelet 是否 15~30s 内重建
k3s crictl stop CONTAINER_ID
```

> **脚本陷阱**：`out=$(cmd | tail -2); rc=$?` 取到的是 **`tail` 的退出码（恒为 0）**，
> 判别器会永远"通过"。必须写成 `if cmd > file 2>&1; then ...`。

### 判别实验（需硬因果证据、又不留持久副作用时）

```bash
setstatus kysec -f exectl -c off -t      # ★ -t = 临时，重启即自动复原
# 观察容器是否立即创建成功 ⇒ 不论结果，重启后状态自动回滚
```

> **属"变更安全配置"，须先取得授权才能执行**。但因 `-t` **零持久化副作用**，
> 是可接受的判别手段 —— 前提仍是先拿到许可。
> （本次实测：`-t off` 下 `ctr run` 立即成功、`KYSEC_AVC` 归零；`-t` 恢复后失败重现 ⇒ 因果锁定。）

### ★ 附带实测要点：k3s 用的 runc 不在白名单库里

```bash
ls -l /usr/local/bin/runc                    # k3s 安装时放置
find / -name runc -type f 2>/dev/null        # 另有 /var/lib/rancher/k3s/data/<hash>/bin/runc
strings /etc/kysec/db/whlist.db | grep runc
#   /usr/bin/runc...programkysoftnone         ← 白名单里只有系统自带的这一个
```
即便把 `/usr/local/bin/runc` 加进白名单也**解决不了** —— 被拒的是 fd 解析出的 `/`，与 runc 路径无关。

## 续七、白名单库与分类统计

```bash
sqlite3 /etc/kysec/db/whlist.db ".tables"
#   exectl_whlist      ← 执行管控白名单（实测 13,876 条）
#   objects_list       ← 对象分类总表（实测 16,507 条）
#   kmodpro_whlist / filepro_whlist / ...

cat /sys/kernel/security/kysec/khtable
#   total / original / kysoft / trusted / parent / script / verified
```

**分类语义**：`original` = 原厂认证、`kysoft` = 麒麟软件、`trusted` = 已信任、
`script` = 脚本、`parent` = 派生。

> **⚠️ 计数陷阱**：`objects_list` 的条目**可能含已删除路径且仍被计数** ——
> **判"对象是否存在"要看条目的状态值，不要只看总数**。
> （实测总数从 17,775 → 16,505 的差异，正是被清理掉的"已解除"条目。）

## 续八、日志位置（判读速查）

| 位置 | 内容 |
|---|---|
| `/var/log/kysec.log` | ★ 运行期拒绝 / 告警（`type=LIB(kysec)` + `Permission denied by kysec!`）、子模块切换（`set kysec status to N`） |
| audit / journal 的 `KYSEC_AVC` | ★ 内核层 AVC 拒绝明细（`denied { execute } for comm='...' name='...'`、`res=`、`kysec_status=`） |
| `dmesg` | **仅启动期加载过程，无运行期拒绝** |

## 续九、运行态踩坑补充（7 条）

| # | 坑 | 正确做法 |
|---|---|---|
| 1 | 只看 `kysec.conf` 就以为 KYSEC 生效 | 查 `getstatus` + `/sys/kernel/security/lsm`（三处口径） |
| 2 | 只查 `dmesg` 判断有无拒绝 | 运行期拒绝只进 `kysec.log` 与 audit `KYSEC_AVC` |
| 3 | 以为 `-t` 能切 `disable → enforcing` | 会被明确拒绝，必须走持久化 + 重启 |
| 4 | 见 `setstatus` 答"需要重启生效"就当失败 | 那是**成功**：配置已就绪，重启后才加载 LSM |
| 5 | 切 enforcing 前不核算白名单 | 关键程序不在认证列表可能**锁死 SSH**（出厂基线安全，但换机型必须重算） |
| 6 | 把"容器起不来"归因到容器自身 | 麒麟上先 `journalctl \| grep KYSEC_AVC`，`comm='runc' name='/'` 是典型特征 |
| 7 | 重启后忘记验证配置指纹 | 用 `sha256sum` 比对，证明"重启未意外改动配置" |

---

# 第二部分：K8s / 容器环境取证专项

> ## ★★★ 进场第一件事：判这个集群"是活的还是半死的"（三级判据 · 2026-10-22 实测）
>
> 现场最容易犯的错是看到 `kubectl get nodes` 全 `Ready` 就认为集群正常。
> 实测过一个集群：**三个节点全 Ready、`kubectl` 一切正常，却建不出任何 pod** ——
> `FailedCreatePodSandBox … calico failed (add) … 10.96.0.1:443: connection refused`，
> 真实原因是 **eBPF 数据面没起来**（`calico-node 0/3`、`/var/lib/cni/networks/calico` 都不存在）。
>
> | 级 | 判据 | 能否发现问题 |
> |---|---|---|
> | **L1** | `kubectl get nodes` 是否全 `Ready` | ❌ **发现不了**（只证明 kubelet 在跟 apiserver 说话） |
> | **L2** | `kubectl get ds -A` 的 `READY` 列（calico-node / csi-node-driver） | ✅ 能看出数据面没起 |
> | **L3** | ★ **真建一个 pod，等它 `Running`** | ✅ **唯一能证明"能跑起来"的** |
>
> **做 L3 的两个实操要点**：
> ① 用**镜像里有 shell** 的镜像当探针（`quay.io/calico/calico:v3.33.0` **没有 `/bin/sh`**，
>   会得到 `StartError: stat /bin/sh: no such file` —— 那是镜像问题，**别误判成集群坏了**；
>   `quay.io/calico/node:v3.33.0` 有）；
> ② 看到 `kubectl exec` 报 **`container not found`** 时，**先看 pod 的 Events**——
>   最常见的原因不是"镜像没拉下来"，而是 **sandbox 都没建起来**（CNI 报错）。
>
> **两条容易走反的判据**：
> - **`kube-proxy` 不存在 ≠ 集群坏了**：`linuxDataplane: BPF` 的 Calico 是 eBPF 模式，
>   本来就没有 kube-proxy。判 Service 转发看 `iptables -t nat -L KUBE-SERVICES`（0 行才是问题）或直连 ClusterIP。
> - **`crictl: command not found`（在 `sudo` 下）≠ 没有镜像**：`sudo` 的 `secure_path` 常不含 crictl。
>   用 `ctr -n k8s.io images ls -q` 查（本机 52 个镜像，calico 全在）。
>   ★ **先确认镜像在本地，再决定删不删 pod** —— 镜像不在时删掉 `Unknown` 的 pod 只会变成 `ImagePullBackOff`，更糟。
>
> **eBPF 模式自举死锁的应急解法（可逆）**：数据面没起 ⇒ ClusterIP 不通 ⇒ calico 连不上 apiserver ⇒ 数据面更起不来。
> 一条 iptables 规则可解（**前提：先确认 apiserver 证书 SAN 含 `10.96.0.1`**）：
> - master：`iptables -t nat -A OUTPUT -d 10.96.0.1/32 -p tcp --dport 443 -j REDIRECT --to-ports 6443`
> - 其他节点：`… -j DNAT --to-destination <master-ip>:6443`（★ 节点上**没有** apiserver，用 REDIRECT 会打到空端口）
>
> ★ **不要**改 `KUBERNETES_SERVICE_HOST` 去直连 apiserver —— Calico 的 Typha 发现机制需要
> `kubernetes` Service 的 IP/端口，改了会报 `Typha discovery enabled but discovery failed: missing Kubernetes service IP or port`。
>
> ### 附：审计档位能不能用，别只看"审计开了"
>
> `--audit-policy-file` 配了不等于"你的操作有日志"：策略是**首条匹配**语义，**未命中即 `None`（不记录）**。
> 实测同一策略下：`pods/create` 命中 `RequestResponse`（有完整请求体+响应体）、
> `pods/get` 命中 `Metadata`（**无请求体**）、`secrets/get` 命中一条 `None`（专门降噪）。
> ⇒ 判断某个操作会不会留痕，要**按 (资源, 动词) 查它命中的第一条规则**；
> 维护侧工具：`_toolkit-work/audit_policy_probe.py`（输入 `pods/create` 直接给规则序号与档位）。
> ★ 另注意 `omitStages: [RequestReceived]` ⇒ 审计里**看不到"请求已接收但未完成"**这一段。

## 六、容器取证的核心问题：证据在哪个节点

### 6.1 容器证据的"驻留性"（实测）

**实测判据（2026-09-14）**：

| 指标 | 驻留节点 | 对端节点 |
|---|---|---|
| 容器 UID 字节命中次数 | **1,700 – 2,100** | **≤ 1** |
| 判别器 | **本机 hostname 命中 > 远端 100× ⇒ 驻留节点** | —— |

> **结论：容器取证必须在该容器真正驻留的节点上采集内存。**
> 采错节点 ≈ 白干。**取证前先用 Pod 名 / 镜像 tag / namespace 确认位置。**

### 6.2 容器 UID 不可跨重启比对（重要）

| 项 | 说明 |
|---|---|
| 容器 UID 的生成 | 由 containerd **创建容器时**生成 |
| 重启后 | **全新 UID**，与重启前无任何关系 |
| 跨重启追踪正确姿势 | 用 **Pod 名 / 镜像 tag / namespace** |

> **Pod 元数据跨节点对称**（集群管理面统一），
> 但 **"Pod 名 → UID → 容器进程 → 文件 fd" 这条证据链必须在本节点 dump 完成**。

### 6.3 多运行时共存

**实测发现**：同一主机可能**同时存在多个容器运行时**（如 Moby + k3s 并存）。

```bash
# 区分方式：看命名空间字串
grep -a 'moby' -r /proc/*/mountinfo 2>/dev/null
grep -a 'k8s.io' -r /proc/*/mountinfo 2>/dev/null
```

> **取证含义**：枚举容器清单时**必须多查一条 namespace 字串**，
> 否则会漏掉另一个运行时的容器。

---

## 七、集群凭证挥发性取证（★ 关键成果）

### 7.1 `envars` 是凭证的"金矿"

**实测**：K8s worker 上的 **shim 进程**（`containerd-shim`）环境变量中
**必然包含完整集群凭证**：

| 环境变量 | 内容 |
|---|---|
| `K3S_TOKEN` | **完整集群 token（cluster admin 等价）** |
| `K3S_URL` | 集群接入地址 |
| `NODE_NAME` | 节点名 |
| `NAMESPACE` | `k8s.io` |

**取证流程**：

```bash
# ① 找 shim 进程
vol -f mem.lime linux.pslist | grep containerd-shim

# ② 读它的环境变量（完整摘录）
vol -f mem.lime linux.envars --pid $SHIM_PID
```

> ⚠️ **记忆点**：`psscan`/`pslist` 只显示 **16 字节短名**（`task_struct.comm`）。
> 长命令行需要 `strings` / 字节搜 / `proc.Maps` 才能拿到。

### 7.2 凭证的四个取样面（与 L4 一致，此处聚焦集群场景）

| # | 位置 | 取证方式 |
|---|---|---|
| ① | **进程内存** | Volatility 3 `linux.envars` |
| ② | **`/proc` 实时** | `cat /proc/<pid>/environ \| tr '\0' '\n'` |
| ③ | **落盘明文** | `/etc/systemd/system/k3s-agent.service.env` |
| ④ | **服务端 token 文件** | `/var/lib/rancher/k3s/server/token` |

**实测结论**：

| 结论 | 证据 |
|---|---|
| **token 跨重启不变** | 四个取样面 `sha256` **完全一致**（实测 `8ec6f959…`） |
| 无自动过期 / 无定时轮换 / 无重启轮换 | 同上 |
| 轮换必须**显式执行** | `k3s token rotate --new-token` |
| 落盘文件 `mtime` 会被服务启动刷新 | **内容不变** ⇒ **判"是否轮换"必须比对 `sha256`，不能看 `mtime`** |
| 服务端 token 相关文件多为**符号链接** | `server/agent-token`、`server/node-token` → `server/token` |

### 7.3 处置要求（必须显式轮换）

> **从内存恢复的凭证 ≠ 已失活凭证。**
>
> **唯一有效处置**：
> 1. 显式轮换 token（`k3s token rotate --new-token`）
> 2. **更新所有 worker 的 `service.env`**
> 3. **重启各节点 agent**
>
> **只删除内存/文件不轮换 ⇒ 凭证仍然有效。**

---

## 八、集群环境取证操作要点

### 8.1 判活方式（`systemd` 会漏报）

```bash
# ❌ 不可靠
systemctl is-active k3s        # 可能返回 unknown，但进程实际在跑

# ✅ 可靠（必须交叉确认）
ps aux | grep -E 'k3s|containerd|dockerd'
ss -tlnp
```

### 8.2 集群重启 ≠ 现场冻结

| 认知 | 实际 |
|---|---|
| "重启后集群停了，现场冻住了" | ❌ **重启后自动拉起** server/agent + containerd，**立即重建 pod**，产生新容器与新内存痕迹 |
| 旧容器证据在哪 | **只存在于重启前的 dump / 磁盘** |

> **纪律**：**内存采集必须在重启之前完成**（与第四节 L3 的 LKM 纪律同源）。

### 8.3 k3s 特殊路径速查

| 路径 | 内容 |
|---|---|
| `/var/lib/rancher/k3s/server/token` | 服务端集群 token（真身） |
| `/var/lib/rancher/k3s/server/{agent,node}-token` | **符号链接** → `server/token` |
| `/etc/systemd/system/k3s-agent.service.env` | agent 落盘凭证明文 |
| `/etc/systemd/system/k3s.service.env` | server 落盘凭证明文 |
| `/var/lib/rancher/k3s/agent/containerd/` | 容器运行时数据 |

### 8.4 镜像层分析（断网约束）

```bash
# ❌ 实测失败：dive --json 在非 TTY SSH 会话下 tcell 报错
dive --json <image>

# ✅ fallback：docker save + manifest + 逐层 extract
docker save <image> -o image.tar
mkdir -p layers
tar -xf image.tar -C layers
tar -xf layers/<layer-digest>.tar -C extracted/
```

> **这是断网取证机的固有约束**——任何依赖 TTY / 在线元数据的镜像工具都可能不可用。
> **镜像分析必须准备纯 tar 手工路线作为兜底。**

---

## 九、已知边界与未实测项（如实标注，不得当结论用）

| 项 | 状态 |
|---|---|
| KYSEC 部分的环境 | 银河麒麟 V10 SP3 x86_64 / kernel 4.19.90-89.11.v2 ｜**其他麒麟版本需重测** |
| K8s 部分的环境 | k3s `v1.30.14+k3s1`，3 节点（1 server + 2 worker）｜**其他发行版/版本需重测** |
| **KYSEC 与 SELinux 同时启用** | ✅ **已实测 · 不可行**（2026-10-22）——4.19 内核**不支持 `lsm=` 多栈**（5.1+ 特性），把它加进 cmdline 后 `dmesg` 里 selinux **从未注册**；详见 §1.2 |
| **K8s 大集群**（多 master、多 namespace、多租户） | ⚠️ 仅 3 节点小集群 |
| **eBPF 类反取证 / 内核态隐藏** | ⚠️ **部分已覆盖**：进程隐藏（V-1316 / V-1418 稳定形态）与 kprobe 改参数（V-1417）已实测；**BPF LSM 行为面受阻** —— `bpf_program__attach_lsm` 成功（LOAD_RC=0 / pin 3 文件 / prog 12→13 / link 0→1）但活动 LSM 栈不含 `bpf`，`call_int_hook` 不遍历 bpf 回调 ⇒ mprotect 三臂 rc=0、hits/denies=0；`CONFIG_BPF_LSM=y` ≠ 已激活，正样本需 `lsm=...,bpf` 单独授权（V-1415 / 纪律 64）。其余形态（日志/审计篡改、hook `read`/`write` 伪造内容）见 V-1428 的边界说明。★ **v2.10.50 订正**：BPF LSM 行为面已取得正样本（`lsm=...,bpf` 激活后 `mprotect` 被 -EPERM 拦截、map hits/denies 0→1、卸载恢复），本行不再作为「技术未做」；剩余两种形态属同一机制下的高风险写操作分支，只在 V-1428 边界里如实标注。 |
| **`kubectl` 层审计日志取证** | ⚠️ 未系统验证（本环境以节点侧取证为主） |
| **Windows 容器** | ❌ 未实测 |
| 麒麟 V10 内存**结构化分析** | ✅ **已实测可行（2026-09-19 推翻旧判定）** —— `kernel-debuginfo` 包带完整 DWARF（独立 `debug/` 子仓库）；ir-kit v16 起 ISF 已随包携带，见 `cross-kernel-isf-and-mem（★ **沿革陈述，非当前版本声明** —— 本包单点期望版本见 `ir-kit-bootstrap.md`「期望 ir-kit v24 或更高」）ory-analysis.md` 第四节 |
| KYSEC 的 `enforcing` 对**取证工具链本身**的完整影响面 | ⚠️ 已实测**两条路径**：脚本执行被拦（2.4 节）、**容器运行时被拦**（第一部分·续六）；其他路径未测 |
| **`netctl`（应用联网管控）的拦截有效性** | ⚠️ **未取得有效判别** —— 实测：即使在 `enforcing` 下、策略回读为"阻止"、并**等待 65 s 同步周期**后，外连**依然可达**，`KYSEC_NETCTL` 记录 **0 条**。⇒ **不能用它来支持或否定"permissive 是否削弱子模块"**；疑与策略匹配条件、程序是否被识别为"应用"有关，需另行研究 |
| **`kmod`（模块防卸载）在 permissive 下是否停拦** | ✅ **已实测（v2.10.39 · V-1371~V-1374）**：四臂对照（自编空模块）—— `deny` 下 `rmmod` 与 `rmmod -f` 均 **EPERM**；**全局 `kmod=0`（permissive）后同一模块立刻可卸**（rc=0）；按模块 `allow` 同样放行；拦截留痕**只在 `dmesg`**（`audit` 里 0 条）；`kysec_get` 对不存在模块 **rc=0**（退出码陷阱）；**只防卸载不防加载**（`insmod` 未签名模块 rc=0）。见手册 **§四十九** |
| **容器逃逸漏洞（CVE）逐项验证** | ❌ 未逐一实测 |

> **输出纪律**：以上未实测项在报告中**必须标注"未实测"**，
> 不得写成"不支持"或"已支持"。

---

## 十、把两套环境的关键差异记住（速查）

| 维度 | 通用 Linux（SELinux） | 麒麟 KYSEC | 云原生（K8s） |
|---|---|---|---|
| **最危险盲区** | AVC 日志缺失 | **`audit=0` 时 fpro/ppro/kmod 拒绝零留痕；且记录按模块分流（`KYSEC_AVC` 只对应 exectl）** | 采错节点 ≈ 白干 |
| **取证前必做** | 查 auditd 状态 | **查 KYSEC 状态 + 标签基线** | **确认容器驻留节点** |
| **"无日志"的正确解读** | 可能是 auditd 没跑 | **可能是内核不支持审计** | **可能是采错节点** |
| **凭证处置** | 改密码 | —— | **必须显式轮换 token** |
| **重启纪律** | 先取证再重启 | **先取证再重启** | **先取证再重启**（重启会重建 pod） |
| **开安全模块的连带代价** | SELinux 拦自有服务（需 `setsebool`） | ★ **exectl 会拦 runc ⇒ 容器全部起不来**（第一部分·续六） | —— |
| **宽松态（permissive）的判读** | —— | ★ **审计照记、但全部子模块停拦；记录里的 `denied` 可能是"纸面拒绝"（看 `kysec_status` = 2/4）** | —— |
| **硬边界** | —— | **无 DWARF ⇒ 无结构化内存分析** | 容器 UID 跨重启不可比 |

---

## 十一、★★★ 容器逃逸 CVE 取证判据（runc 用户态族，2026-09-27 实测 · T2-15）

> 靶：**CVE-2024-21626**（runc ≤ 1.1.11 的 fd 泄漏）。环境：Kali 6.19.14 + Docker 28.5.2 + cgroup v2。
> 方法：★ **另起独立 `dockerd`（`--add-runtime` 注册旧版 runc，独立 socket/data-root）** ——
> **未重启、未改动既有 docker 服务**。
> ★★ **范围界定**：**内核 6.19.14 已修补全部内核态逃逸 CVE** ⇒ **内核态族在本环境不可复现**；
> 本节**只覆盖 runc/运行时用户态族**。

### 11.1 ★★★ 逃逸链（实测成功）

```
# 容器内（runc 1.1.11 + --workdir /proc/self/fd/8）
readlink /proc/self/cwd   →  /sys/fs/cgroup
ls -a /proc/self/cwd/../../..   →  .cache bin boot dev etc home initrd.img lib …
cat /proc/self/cwd/../../../home/kali/ir-lab/t215/host_marker.txt  →  ★ 读到宿主文件
cat /proc/self/cwd/../../../etc/passwd → 宿主（/usr/bin/zsh，alpine 无 zsh）
```

### 11.2 ★★★ 三版本差分对照（决定性）

同一 `--workdir /proc/self/fd/8`：

| runtime | 结果 |
|---|---|
| **1.1.11** | ★ **逃逸成功**（rc=0，读到宿主文件） |
| **1.1.12** | 拒绝 rc=125 `mkdir /proc/self/fd/8: not a directory` |
| **1.3.6** | 拒绝 rc=127 `mkdir /proc/self/fd/8: no such file or directory` |

★ 另测 `fd/7` 时 **1.1.11 与 1.1.12 都失败** ⇒ **可利用的 fd 号在 1.1.11 上是 `8`（不是 7）**，
**必须逐 fd 号实测确认**。

### 11.3 ★★★ 判据 C-1 ~ C-8

| # | 判据 | 要点 |
|---|---|---|
| **C-1** | 版本指纹（先决） | **可利用 `runc ≤ 1.1.11`**；`docker --version` **不反映 runc 版本** ⇒ 必须单独取 |
| **C-2** | ★★★ **恶意配置签名** | `docker inspect … --format '{{.Config.WorkingDir}}'` = **`/proc/self/fd/<N>`**（或 OCI `process.cwd`）⇒ **静态可查，不需运行** |
| **C-3** | ★★★ **`cwd` 的值本身无区分力** | 合法 `--workdir /sys/fs/cgroup` 与逃逸态**都**返回 `/sys/fs/cgroup`；区分力在**「相对向上穿越的落点」**：**容器根有 `.dockerenv`，宿主根没有** |
| **C-4** | ★★ 绝对路径无效 | 逃逸只能用**相对路径**；用绝对路径会得到**假阴性** |
| **C-5** | ★★ 宿主侧辅助判据 | `cwd` 不以容器 `MergedDir` 为前缀 ⇒ 可疑；⚠️ **单独用会假阳性**（合法 `workdir=/sys/fs/cgroup` 也满足）⇒ 须与 C-2 联用 |
| **C-6** | ★★ **必须排除 `PID=0`** | 容器未运行/已退出时 `readlink /proc/0/cwd` 为空 ⇒ 误判（本轮实测踩到） |
| **C-7** | ★ 泄漏的 fd **不在容器进程里** | 容器 init 的 fd 表**只有 0/1/2**（三版本一致）⇒ **不能用「枚举容器 fd」找泄漏** |
| **C-8** | ★★ 内核态族不可复现 | `cgroup v2` 下无 `release_agent` ⇒ 本内核不可复现内核态逃逸 |

### 11.4 成对声明

| 方向 | 实测 |
|---|---|
| **召回** | 逃逸容器 `cwd` 越界检出 **5/5**；宿主标记文件读取 **2/2** |
| **零误报** | **10 个干净容器：有效 10 / 误报 0**（排除 `PID=0` 后） |
| ★ **一条判据被证伪** | 「`cwd` 不在 mountinfo」**不成立**（`/sys/fs/cgroup` 本就在容器挂载里） |
| ★ **一条判据被降级** | 「cwd 越出 MergedDir」**单独不足**，降为**辅助** |

### 11.5 ⚠️ 4 处实验无效 / 方法错（已修正）

1. ★★ **「独立 `runc run` + `cwd=/proc/self/fd/N`」对 1.1.11 与 1.1.12 表现完全相同** ⇒
   一度倾向「不可复现」——**那是方法错**：真路径必须经 **Docker 的 `WORKDIR` 处理**。
   ⇒ ★ **「用什么姿势复现」决定成败；一条路走不通 ≠ 漏洞不存在**。
2. **`runc` 子进程会吞掉 `bash -s` 的 stdin** ⇒ 脚本被截断（连续两次）⇒ **一律加 `</dev/null`**。
3. 首轮干净基线误报 ⇒ 真因 `PID=0` 未过滤。
4. 系统 docker 的 `docker0` 桥缺失 ⇒ 本项全部改用 `--network=none`（**桥未修复，属门禁动作**）。

### 11.6 未覆盖

~~**CVE-2019-5736 未实测**（`v1.0.0-rc6` 资产 404）~~ → ★ **2026-10-15 订正：已闭环**（**V-386**：在 vulnerable runc **1.0-rc6** 上真复现）· **rootless / runsc(gVisor) 未实测**（V-340）·

**2026-10-10 已补齐（单机线 · V-333 ~ V-339）**：

- **逃逸后的提权 / 持久化 / 横向** ✅ 四落点（cron / `authorized_keys` / systemd unit / `ld.so.preload`）
  **全部在宿主侧验证并做了行为验证**（cron 真实产出 `/tmp/PWN_CRON_MARK`、`systemctl is-enabled`=enabled）；
  横向三条路径（宿主 overlay2 `merged` 读邻居容器、宿主 docker CLI 控 daemon、读宿主 `/etc/shadow`）。
- **containerd/`ctr` native 路径** ✅ 已实测：`ctr run` 起的容器**对 docker 面完全隐形**
  （`docker ps`/`docker events` 全 0），只在 containerd journal 留 4 条 shim 生命周期记录。
- **`--systemd-cgroup`** ✅ 已实测（与 cgroupfs 双档对照）：硬编码 cgroup 路径在非匹配 driver 下**恒零命中**；
  K8s 侧 Pod UID 在 cgroup 路径里**连字符被换成下划线**（V-337 / V-338）。
- **crun** ✅ 已实测（1.28）：cgroup 路径比 runc **多一层 `/container`**；`/run/crun` 是 runtime 残留面；
  containerd 日志**不区分** runtime（V-339）。
- ⚠️ **仍为零覆盖、不可外推**：**rootless**（Kali 的 `docker.io` 包不含 `dockerd-rootless*.sh`）与
  **runsc**（gVisor 两个发布 URL 均 404）。

#### 11.7 ★★★ CVE-2019-5736 族的判据有效性验证（V-357 · 2026-10-10 · T274）

> ★★ **口径界定（引用本节必须带上这句）**：本节**没有复现 CVE-2019-5736**，
> 也**不是**该 CVE 的利用代码。做的是复现它的**可观测语义**
> ——「运行时的磁盘副本被 unlink + 覆盖写」，用来验证**运行时完整性类检测判据**是否有效。
> A-27 真正缺的是判据有效性证据，而不是 CVE 本身的真阳性。

**环境**：Kali `6.19.14+kali-amd64` · Docker 28.5.2 · runc 1.3.6+ds1（**已修复版**）· cgroup v2 · alpine 3.20。

##### 11.7.1 ★★★ 三条决定性判据（外部采集面）

| # | 判据 | 采集命令 | 阳性 | 正常态 |
| --- | --- | --- | --- | --- |
| **J-1** | **`/proc/<pid>/exe` 带 `(deleted)`** | `readlink /proc/<pid>/exe` | ✅ 命中 | 无该后缀 |
| **J-2** | ★★★ **`maps` inode ≠ 磁盘 inode**（进程与磁盘脱钩） | `grep 'r-xp' /proc/<pid>/maps \| awk '{print $5}'` vs `stat -c %i <file>` | ✅ `7491734` ≠ `7491720` | **两者相等** |
| **J-3** | 覆盖后文件首 4 字节非 ELF 魔数 | `head -c 4 <file> \| od -An -tx1` | ✅ `4132372d`（= `A27-`） | `7f454c46` |

★ **J-2 是决定性的那一条**：J-1 只说明「路径被删」，J-2 说明**运行中的代码与磁盘上的文件已脱钩** ——
这才是「运行时被替换」的证据。

##### 11.7.2 ★★ 一条决定设计的事实（实测踩出来的）

| 尝试 | 结果 | 含义 |
| --- | --- | --- |
| `open("/proc/self/exe", O_WRONLY\|O_TRUNC)` | **errno 26 `ETXTBSY`** | ★ **内核禁止覆盖正在执行的 inode** ⇒ CVE 的写入对象必然是「磁盘上的另一副本」，不是当前运行的那个 |
| `unlink(self)` + `creat(self)` + 写 payload | ✅ 成功 | 这才是等价路径：旧 inode `nlink→0` ⇒ `/proc/<pid>/exe` 出现 `(deleted)` |

##### 11.7.3 ★★ 判据必须由**外部视角**采集（本轮实测更正过一次结论）

| 采集方式 | 结果 |
| --- | --- |
| 被检进程**自读** `/proc/self/maps` | 早期版本返回 `none` —— ★ **根因是按 inode 匹配 maps 行时字段解析写错**（把 `$6` 当 inode，实际 `$5` 才是），**不是「自读面不可靠」** |
| **外部**读 `/proc/<pid>/maps` | ✅ 稳定命中（`r-xp 00001000 08:01 <inode> … (deleted)`） |
| ⇒ 结论 | **取证一律走外部采集**（`/proc/<pid>/` 由宿主侧读），自读仅作辅助 |

##### 11.7.4 成对声明（召回 + 零误报成对，缺一则判据不可用）

| 方向 | 实测 |
| --- | --- |
| **召回（宿主侧）** | 阳性 T2 命中 **3/3**（J-1 / J-2 / J-3）；覆盖写 23 字节与 payload 一致 |
| **召回（容器内）** | 命中 **3/3**；`docker top` 取到容器内 PID，**宿主直接扫 `/proc/<pid>/exe` 即可，无需 `docker exec`** |
| **零误报** | **10 个长驻干净容器 0 命中**（长驻才有意义，秒退容器无观察窗口）· **宿主全部进程 0 命中** |
| **失败对照** | `O_RDONLY` 后写必失败（**EBADF / errno 9**）且文件未变 ⇒ **失败不产生假阳性** |
| **回滚自证** | 跑前备份、跑后 sha256 比对一致、靶子可正常执行 |

##### 11.7.5 ⚠️ 方法论坑（写给下一轮）

1. ★ **阴性对照的扫描时序**：宿主侧扫 `(deleted)` 必须**在清理完实验容器之后**做 ——
   本轮曾在容器还在时扫，命中自己刚建的靶子 ⇒ 假阳性。
2. ★ **容器内靶子必须长驻**（`A27_HOLD`）：秒退进程给不了观察窗口 ⇒ 宿主侧必然扫不到 ⇒ 易被读成「判据失效」。
3. ★ **只看容器 init PID 会漏判**：init 是 `sleep`/`sh`，`(deleted)` 在**业务进程**上 ⇒ 必须遍历容器内全部 PID。
4. ★ **编译后要先备份再回滚**：本轮「先回滚后编译」的顺序把新编译产物覆盖成了旧备份 ⇒ 判据读数全错。
5. ★ **musl 容器需 `-static`**：动态链接的靶子在 alpine 里跑不起来（`applet not found` 是 busybox 按 argv[0] 分发的坑，不是靶子失败）。
6. ★ **`maps` 字段序**：`start-end perms offset dev inode path` ⇒ **inode 是 `$5`**。

##### 11.7.6 仍未覆盖（诚实边界）

- ~~**CVE-2019-5736 本身的真阳性复现**（须 vulnerable runc ≤1.0-rc6 资产，本机 apt 仅 1.3.6）~~ → ★ **2026-10-15 订正：已闭环（V-386）**；
- **containerd native 路径**（`ctr run`）下 `(deleted)` 判据的可见性**未测**（docker 面已闭环）；
- **加密信道 / 反取证手法**（进程名伪装、maps 清理）未做对抗。

---

## 十二、kysec 拒绝事件的「落点」与「副本链」（V-897 ~ V-901 · 2026-11-02 麒麟 V10 SP3 实测）

> 本节回答现场最常被问错的一句话：**「日志删了 / 审计停了，是不是就查不到了？」**
> 答案取决于**发行版**与**审计子系统的初始化路径**，不取决于 `auditctl -s` 的那一行。

### 12.1 副本链（麒麟 V10 SP3 2403 · kernel 4.19.90）

```
内核 audit netlink
   ├── ① auditd  ─────────────→ /var/log/audit/audit.log     （8 MB × 5 = 40 MB，ROTATE）
   ├── ② journald（systemd-journald-audit.socket，Listen: audit 1 (Netlink)）
   │                          → /var/log/journal              （实测 89.5 MB）
   └── ③ rsyslog imjournal ───→ /var/log/messages             （从 journal 再转一份，链式非独立）
```

- ①② 是**两个独立进程**同时挂在 audit netlink 上；③ 依赖 ②。
- `systemctl status systemd-journald-audit.socket` 与 `ss -alnp | grep audit` 是**进场必看的两条**。
- ★ openEuler 24.03 上 ②③ 都**不成立**（`journalctl _TRANSPORT=audit`=0、`messages`=0，见 V-890）⇒ **两家结论相反，严禁互推**。

### 12.2 三种「审计不在」的形态，结果完全不同

| 形态 | `audit.log` | `journal` / `messages` | `dmesg` | 依据 |
|:---|:---|:---|:---|:---|
| 引导参数 `audit=0` | 无（子系统未初始化） | 无 | 无 | V-866 |
| 运行期 `auditctl -e 0` | **照写** | 照写 | 无 | **V-897** |
| `systemctl stop auditd` | **0 行** | **有（完整 `name=`）** | **0 行（假零）** | **V-898** |

⇒ 判「这段有没有记录」**只认行数**；判「审计是不是被关过」要看 `DAEMON_END op=terminate` + systemd `Stopped Security Auditing Service`（两个来源，前者随轮转丢、后者随 journal 留）。

### 12.3 拒绝类型的名字要查全（9 个）

`/usr/include/linux/audit.h`：`AUDIT_KYSEC 1168` + `AVC 1450` / `STATUS 1451` / **`PROTECT 1452`** /
`VERIFY 1453` / **`KMODULE 1454`** / `MODIFY 1455` / `PPRO 1456` / `NETCTL 1457` / `PBLK 1458`。

| 类型 | 落点 | 备注 |
|:---|:---|:---|
| `KYSEC_PROTECT` | 只在 `audit.log` | `fpro`；`dmesg` 恒 0（别当假零） |
| `KYSEC_KMODULE` | `audit.log` **+** `dmesg` | `kmod` 防卸载；`{ rmmod } … reason='protect list'` |
| `KYSEC_PPRO` | 只在 `audit.log` | 防杀死（V-869） |
| `KYSEC_NETCTL` | 只在 `audit.log` | 联网控制（V-875） |
| `KYSEC_MODIFY` | 只在 `audit.log` | **不是拒绝**（策略变更） |
| `VERIFY` / `PBLK` / `AVC` / `STATUS` | 本环境 0 条 | `pblk` 无用户态入口 |

### 12.4 两条硬纪律

1. **`kysec_set` 的 `rc=0` 不算成功**：`-n dummy` 报「模块名称错误」、`exectl -v none` 报「无效的参数」，
   **两者 rc 都是 0**。必须读回 `kysec_get`（V-901）。
2. **`dmesg` 得零不是证据**：`fpro` 拒绝天生不进 `dmesg`；`auditd` 停掉时 `dmesg` 也是 0（V-898）。
   要么按类型名查 `audit.log`/`journal`，要么按数字 `type=1452|1454` 查 printk。


## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A9** → 全文 · **A10** → 全文
- **A314** → V-878
- **A315** → V-879
- **A316** → V-880
- **A317** → V-881
- **A318** → V-882
- **A319** → V-883
- **A320** → V-884
- **A321** → V-885
- **A322** → V-886
- **A323** → V-887
- **A324** → V-888
- **A325** → V-889
- **A326** → V-890
- **A327** → V-891
- **A328** → V-892
- **A329** → V-893
- **A330** → V-894
- **A333** → V-897 V-866
- **A334** → V-898 V-890
- **A335** → V-876 V-899
- **A336** → V-900
- **A337** → V-901

