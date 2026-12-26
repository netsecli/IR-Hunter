# 审计覆盖度评估与证据损失控制（V-715 ~ V-718）

> **适用场景**：Windows 主机应急响应，尤其是「找不到攻击者命令」的场合。
> **本主题回答三个问题**：① 这台机器**到底记了什么**？② 我的**采集动作会不会毁掉证据**？③ 什么样的结论只能写「不可证」。
> **实测来源**：2026-10-23 · Windows Server 2019（默认审计策略）＋ 两轮前后对照；配套双机案例见 `multi-host-lateral-ledger.md`。
>
> 本文件属「**专家包（v2.10.130）**」的组成部分，判据编号 V-715~V-718 · 能力 A254。

---

## 零、为什么单独立一章

绝大多数「无法还原攻击过程」的报告，最后都倒在同一个地方：

```
推断链走得很好 → 一到要有证据的地方 → 写「日志中未发现相关记录」→ 结案
```

这句话在三种完全不同的情形下被同样地写出来，而它们的处置含义正好相反：

| 真实情形 | 「未发现记录」的真正含义 | 正确处置 |
|---|---|---|
| **审核从未开启** | 这类事件**根本不会被生产** | 改配置（不是这件事的问题，是机制问题） |
| **日志被清除 / 覆盖** | 记录**曾经存在**，被销毁了 | 按入侵升级处理（有人在擦痕迹，或**我们自己**擦的） |
| 事件确实没发生 | 记录不存在是正常的 | 可以结案 |

⇒ **进场必须先把这三者分开，再谈能不能结案。** 本章的四节分别解决：怎么量（§一）、怎么不毁（§二）、怎么排除伪信号（§三）、怎么正确写「不可证」（§四）。

---

## 一、进场三步：先量覆盖度，再决定取证口径（V-715）

### 1.1 第一步：看当前策略

```powershell
auditpol /get /category:*
```

要点：**只看「进程创建」这一项是不够的**，要看整张表，因为你不知道这次攻击用了哪一类行为
（进程、服务、任务、账户、共享、句柄——每一类都是独立开关）。

### 1.2 第二步：全库计数，不是「取一条看」

★ **这是最容易出错的地方**。下面两种写法给出的结论完全相反：

```powershell
# ❌ 错误：取到一条就以为审核已开
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688} -MaxEvents 1

# ✅ 正确：全库计数 + 看最老一条
(Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688} | Measure-Object).Count
Get-WinEvent -LogName Security -MaxEvents 4000 | Sort-Object TimeCreated |
  Select-Object -First 1 TimeCreated, Id
```

本次实测（Server 2019）：

```
4688 全库 = 56 条
最老 5 条 = 2025-12-22 11:16:18  Id 4688 / 4696 / 4826 / 4688 / 4688
```

**最老的 4688 落在系统首次引导的那一秒** ⇒ 这 56 条全是**引导期噪声**，
之后一整个月的运行期**一条都没有** ⇒ 进程创建审核**从未真正生效**。

### 1.3 第三步：拉覆盖度矩阵

本次实测的完整矩阵（同一台机、同一时刻）：

| 类别 | 事件 ID | 实测计数 | 判定 | 说明 |
|---|---|---|---|---|
| 进程创建 | 4688 | **56**（52 条为引导期） | ❌ 未启用 | `ProcessCreationIncludeCmdLine_Enabled` 为空值 |
| 服务安装 | 4697 | **0** | ❌ 未启用 | 服务安装实际记在 **System 日志 7045** |
| 计划任务 | 4698 | **0** | ❌ 未启用 | `TaskScheduler/Operational` **整体未启用** |
| 审核策略变更 | 4719 | **0** | ❌ 未启用 | 无法判断策略是否被改过 |
| 账户创建 | 4720 | 2 | ✅ 默认开 | 隐藏账户可见 |
| 账户改密 | 4724 | 2 | ✅ 默认开 | |
| 加入特权组 | 4732 | 6 | ✅ 默认开 | 提权入组可见 |
| 登录 / 注销 | 4624 / 4634 | 504 / 94 | ✅ 默认开 | |
| 特权登录 | 4672 | 489 | ✅ 默认开 | |
| 系统时间 | 4616 | 20 | ✅ 默认开 | |

**结论（可直接复用的判断）**：

> **Windows 默认审计只保「账户 + 登录 + 特权」三类，不保「进程 + 服务 + 任务」。**
> 所以「用 4688 还原攻击者命令行」在**未做过加固的机器上必然失败** ——
> 这不是采集不够努力，而是**证据从未被生产**。

### 1.4 顺手确认：日志有没有被清除

```powershell
# 1102 = 审核日志已清除；104 = 日志已清除
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=1102,104}
# 辅证：文件创建时间是否等于系统安装时间
Get-Item C:\Windows\System32\winevt\Logs\Security.evtx |
  Select-Object Length, CreationTime, LastWriteTime
Get-WinEvent -ListLog Security | Select-Object RecordCount, FileSize, MaximumSizeInBytes, LogMode
```

本次结果：`1102 = 0`、`104 = 0`、`Security.evtx.CreationTime = 2025-12-22 11:16:29`（= 系统安装）、
`RecordCount 3714 / FileSize 3.07MB / 上限 20MB`。

★ **三条一起看才能下结论**：

- 只有 `1102 = 0` 不够 —— 清日志的人也可能把 1102 一起滚掉；
- 只有「文件创建时间 = 安装时间」不够 —— 清空（Clear）**不改变文件创建时间**；
- 加看 **`RecordCount` 与 `FileSize` 的比例**：如果日志开了很久但条数极少、体积远低于上限，
  要么从没产生过事件（= 审核没开），要么被清过一次后重新累积 —— 这时再找"最早事件"来区分。

---

## 二、取证自污染：采集动作本身会覆盖证据（V-716）

### 2.1 一个可复算的对照

同一台机、同一轮排查，两组数字：

| 日志 | 上限 | 当前 | 记录区间 | 攻击期记录 |
|---|---|---|---|---|
| `Security` | 20 MB | **3.07 MB**（3714 条） | `2025-12-22 ~ 2026-10-23` 完整 | ✅ 完好（12-23~26 共 593 条） |
| `PowerShell/Operational` | 15 MB | **15 MB（已满）** 712 条 | `2026-10-23 17:40:28 ~ 19:03:14` | ❌ **全部被挤出** |

**同一轮操作，一个大日志毫发无伤，一个小日志被自己的记录填满。**
后者 712 条里**没有一条属于攻击期** —— 全是本次排查产生的
（每次 `run_ps` 会话都会写入 `Preparing modules for first use` 之类的大记录）。

### 2.2 为什么小日志更危险

关键变量是**单条体积**，不是条数：

```
PowerShell/Operational : 15 MB / 712 条   ≈ 21 KB / 条   ← 模块加载详情，极大
Security               : 3.07 MB / 3714 条 ≈ 0.87 KB / 条
```

差距约 **24 倍**。同样跑 700 次查询，Security 只吃掉 0.6 MB，PowerShell 日志直接归零。

★ **高危清单（≤15MB 且单条较大，进场必先导出）**：
`PowerShell/Operational`、`Windows PowerShell`、
`TerminalServices-LocalSessionManager/Operational`、`TerminalServices-RemoteConnectionManager/Operational`、
`TaskScheduler/Operational`、`WinRM/Operational`、
`Microsoft-Windows-Sysmon/Operational`（若已装）、`*AppLocker*`、`*CodeIntegrity*`。

### 2.3 导出纪律（写进开工清单，顺序不可颠倒）

```powershell
# 1) 先导出，后采集 —— 对所有目标日志全量落盘
wevtutil epl Security                                   D:\ir\evtx\Security.evtx
wevtutil epl "Microsoft-Windows-PowerShell/Operational" D:\ir\evtx\PS-Operational.evtx
# ... 逐个导出高危清单里的每一条

# 2) 导出后立刻固化：条数 + 时间区间 + md5
Get-WinEvent -Path D:\ir\evtx\PS-Operational.evtx | Measure-Object
Get-FileHash D:\ir\evtx\PS-Operational.evtx -Algorithm MD5

# 3) 之后所有查询只读导出副本，不再直连活动日志
Get-WinEvent -Path D:\ir\evtx\Security.evtx -FilterXPath "*[System[(EventID=4624)]]"
```

四条硬规矩：

1. **导出先于一切采集**。不要"先跑两个脚本看看情况"—— 那两个脚本可能就把证据吃了；
2. **导出的副本算 md5 并记录条数/区间**，之后所有结论都基于副本，保证可复算；
3. **活动日志只读一次**（就是导出那一次）；
4. **报告必须单列一节说明"哪些证据因本次操作而损失"** —— 隐瞒自污染比自污染本身更严重。

### 2.4 怎么判断"是不是上一批人已经覆盖过"

如果进场时日志**已满**，且**记录区间起点晚于攻击时间**，说明不是本次造成的，
而是**上一批取证者已经覆盖过一次**。这时：

- 报告中标注「攻击期记录**首批即缺失**」，不要把责任笼统归给"本次采集"；
- 从**其他副本**找补：中央日志服务器（WEF）、SIEM、EDR 后端、`C:\Windows\System32\winevt\Logs` 的
  备份文件（`.evtx.old`）、镜像快照。

---

## 三、时间类事件的三种主体（V-717）

### 3.1 `4616` 的判别：看主体，不看条数

4616（系统时间已更改）是**高频噪声**，20 条不代表有人动了钟。逐条看 `Subject`：

```
2025-12-23 15:57:56 | S-1-5-18  <TARGET_HOST>$  Logon ID 0x3E7   ← 机器账户
2025-12-23 16:00:42 | S-1-5-19  LOCAL SERVICE      Logon ID 0x3E5   ← 本地服务
2025-12-24 10:28:31 | S-1-5-18  <TARGET_HOST>$  Logon ID 0x3E7
...
```

★ **判据**：

| 主体 | Logon ID | 含义 |
|---|---|---|
| `LOCAL SERVICE`（S-1-5-19） | `0x3E5` | `w32time` 周期性校时 |
| 机器账户 `HOST$`（S-1-5-18） | `0x3E7` | 系统账户校时 / 组策略 |
| **交互用户**（`Administrator`、`$xxx` 等） | 其他 | ★ **这才是人改钟** |

本次 20 条**全部**属于前两类，**无一条来自交互用户** ⇒ 排除「攻击者回拨时钟」，
时间线无需校正，「跨年两段日志」也不是改钟造成的（真因是停机跨年，见 §3.3）。

### 3.2 「没记录」的三种成因必须分开（承接 §1.4）

```
① 从未生产    → 审核开关是关的          → 结论：结构性盲区，改配置
② 被覆盖/清除 → 1102 有记录，或区间起点晚于攻击 → 结论：证据被销毁，按入侵升级
③ 真没发生    → 记录不存在是正常的      → 结论：可以结案
```

**只有把 ①②③ 分开，写出来的"未发现"才有意义。**

### 3.3 停机窗口会解释"运行态证据全无"

本次开关机事件链（`System` 日志 `6005/6006/1074/12/13`）：

```
2025-12-22 11:16:13  Id=12    首次启动
2025-12-25 11:33:42  Id=1074  用户发起关机
2025-12-25 11:33:54  Id=6006  事件日志服务停止
2026-10-23 17:33:41  Id=12    再次启动          ← 间隔 302 天
```

⇒ `netstat`、进程表、内存注入、RDP 会话状态**必然全部丢失，与攻击者是否清理无关**。
⇒ 这类机器上所有结论都必须建立在**磁盘态**证据上；**「看不到进程在跑」不能写成「进程已停止」**。

★ **一个常被忽略的推论**：若"停机 → 开机"之间跨越很久，那么
「`Get-Process` 里没有可疑进程」「`netstat` 里没有外联」这类结论**信息量为零**，不应写进报告正文。

---

## 四、「不可证」的正确写法（V-718）

### 4.1 拓扑会变

本次前后两轮实测：

```
第一轮（数小时前）：发现配置中泄露 jdbc:mysql://192.168.NN.x:3306/solar_order_db
第二轮（现在）  ：主机网卡 = 192.168.NN.x / 192.168.NN.x   ← 第二块网卡已从 70 段变为 54 段
                  探测 192.168.NN.x:3306/3389/22            → 全 False
                  探测 192.168.NN.x / 192.168.NN.x / 192.168.NN.x → 全 False（Ping 亦不通）
```

**攻击发生时的 `70.0/24`、`59.0/24` 已从当前拓扑中消失** ⇒ 下一跳**已无验证路径**。

★ **判据**：

1. 对「当时存在、现在不可达」的目标，结论只能是 **「不可证」**，并注明**「验证路径已不存在」**；
2. **禁止**写成「该库未被横向」—— 那是把「我没法查」说成「没问题」，属于典型错误结案；
3. 移交时指明**下一跳主机自身日志**（MySQL general log / 审计插件 / 登录表）才是权威源 ——
   受控机上本来就不会有「从 A 打 B」的完整记录；
4. **同一轮次内先探测一次并留证**（含时间戳）。跨轮次后拓扑一变，这一项就永久降级为不可证。

### 4.2 代理隧道会让"源机无痕"

若攻击者持有代理隧道（本例 frp `socks5:1080`，`serverAddr=192.168.NN.x:7000`），
后续所有横向动作**从隧道出口发出** ⇒ **两台受控机上都不会留痕**，
连"间接证据"都没有，只能靠对端。

### 4.3 措辞模板（直接抄）

```markdown
| OPEN-xx | 下一跳 <IP>:<Port> **不可证**（拓扑已拆） | <日期> 实测：主机仅剩 A/B 两块网卡，
<原网段> 全线不可达（Ping 与关键端口全 False）⇒ **无法从现有拓扑验证是否被横向**。
这是「验证路径已不存在」，不是「未发生」 | 移交：以 <目标主机> 自身日志为准；
另注意攻击者持有 <隧道类型>，若经代理访问则两台受控机上均无痕迹 |
```

---

## 五、auditd 的终止面、规则面与留存窗口（V-902 ~ V-912）

> 前四节讲「怎么量、怎么不毁、怎么排除伪信号、怎么写不可证」；本节讲三个更底层的问题：
> **证据是被谁弄断的**、**规则是不是真的还在**、**还能留多久**。
> 实测环境：麒麟 V10 SP3（kernel 4.19.90-89.11.v2401.ky10.x86_64）· `auditd 3.0` · `format=enriched`。
>
> ★ 本节 5.1~5.5 是「停得掉吗」，5.6~5.10 是「停完还剩什么、规则还生效吗、日志活多久」——
> 后半段的结论**多半与直觉相反**（SIGTERM 比 SIGKILL 停得更彻底、重启服务不能让规则生效、
> journal 活不过一次重启），现场务必按后五条走一遍再写报告。

### 5.1 三种「停审计」在 `audit.log` 上的指纹不同（V-902 · A338）

| 停止方式 | `DAEMON_END` | `DAEMON_START` | 旁证在哪 |
|:---|:---:|:---:|:---|
| `systemctl stop auditd` | **+1**，`op=terminate auid=0 pid=1 res=success` | 手动起时 +1 | journal：`Stopping…` / `Stopped Security Auditing Service.` |
| `kill -9 <pid>` | **+0** | **+1**（被自动拉起） | journal：`Main process exited, code=killed, status=9/KILL` |
| 断电 / 崩溃 | +0 | +0（直到下次开机） | 无 |

★★ **`DAEMON_END` 的「缺失」是「被强杀」的签名，不是「没停过」。**
把「有 START、没 END」读成「服务一直活着」，恰好把最需要解释的那次强杀读没了。
★ `START − END` 的差值才是**非正常退出次数**（强杀 + 断电）；
而 `code=killed` 这一行**永远不在 `audit.log` 里** —— 写它的是 systemd。

### 5.2 自动重启让「杀 auditd」几乎无效（V-903 · A339）

```
Restart=on-failure          RestartUSec=100ms
RestartPreventExitStatus=2 4 6
```

| 动作 | 结果 |
|:---|:---|
| `kill -9` | 新 pid 出现耗时 **0.153 s**（0.05 s 轮询），`NRestarts=1` |
| `systemctl stop` | **8 秒后仍无 pid**（正常退出不触发 `on-failure`） |

⇒ 想靠 `kill` 制造审计真空，实际只有约 **150 毫秒**；要真断必须 `stop` 或 `mask`。
★★ 而 `stop` 之后 `auditctl -s` 是 **`enabled 1` + `pid 0`**：
**内核审计开着、但没有任何消费者**，记录产生后直接丢弃、重启不回填。
⇒ **判「审计是否被中断」：别看 `enabled`，看 `pid`。**

### 5.3 数 `DAEMON_*` 必须先躲开自己的命令行（V-904 · A340）

| 写法 | `DAEMON_END` | `DAEMON_START` |
|:---|:---:|:---:|
| `grep -ac 'type=DAEMON_END'`（宽匹配） | **8** | **11** |
| `grep -ac '^type=DAEMON_END'`（行首锚） | **5** | **6** |
| 偏差 | +60% | +83% |

execve 审计会把 grep 的参数记成 `a2="type=DAEMON_END"`，宽匹配把这条也算进去。
⇒ 两步都要做：① 锚**行首** `^type=`；② 模式写 **`DAEMON[_]END`**（命令行里是带方括号的字面，与正则不匹配）。
★ 本轮首测因此**差点写成「SIGKILL 也写 `DAEMON_END`」**，那 +1 全是自己那条 grep。

### 5.4 留存窗口：两步算，不要一步（V-905 · A341）

同一台静置机，三次测出 **116 / 348 / 181 B/s** —— 差三倍，因为**测量自己在写被测介质**。

| 量 | 值 |
|:---|:---|
| 180 s 窗口 Δbytes / Δevents / ΔEXECVE | 32,668 B / 28 / **19** |
| 每事件成本 | **1,166 B · 5 行**（enriched） |
| 自造占比 | **68%** |

```
① 每事件字节 = 长窗口 Δbytes / Δevents     （与负载无关，可复用）
② 现场事件率 = 从业务侧取，不从这段窗口取   （否则量的是自己）
留存 = 容量 / (每事件字节 × 事件率)
```

40 MB ÷ 1,166 B ≈ **35,971 个事件**。这个数可以直接和「现场一天多少事件」对除；
而「能存 33 / 64 / 100 小时」三个值都是自己测出来的幻觉。
★ **判「有没有丢记录」读 `auditctl -s` 的 `lost` / `backlog`**，内核计数器不被自身命令污染。

### 5.5 取证会话自己就是审计噪音（V-906 · A342）

180 秒静置窗口里 9 个非自造事件：

| 来源 | 记录 | 说明 |
|:---|:---|:---|
| `sysstat-collect` | `SERVICE_STOP` | 周期采集（每 10 分钟） |
| `kylin-kms-activation` | `SERVICE_STOP res=failed` | 厂商激活服务反复失败，与安全事件无关 |
| `user@0` + `user-runtime-dir@0` | `SERVICE_START` / `SERVICE_STOP` **成对** | ★ **取证者自己的 SSH 会话边界** |

★★ 每一次远程登录都在 `audit.log` 里留一对记录，不区分就把「我来过」读成「有人登录过」。
这是取证自污染在**会话层**的形态：V-904 污染**计数**，本条污染**结论**。
⇒ 判「有没有人登录」先把 `ses=` 里的自己标出来；`auid=4294967295` 是**非登录会话**，
不是「没登录的 root」。

### 5.6 停法不止三种：`kill -TERM` 比 `kill -9` 停得更彻底（V-907 / V-908 · A343 / A344）

V-902 只测了 `stop` 与 `kill -9`，`kill -TERM` 是第三种，也是**最该防**的一种：

| 动作 | 5 s 后 | 恢复耗时 | `DAEMON_END` |
|:---|:---|:---|:---|
| `kill -TERM <pid>` | **`inactive` / `MainPID=0`** | **不自愈** | **+1，`pid=` 是发信号的 shell** |
| `kill -9 <pid>` | `active` / 新 pid | **0.325 s** | +0 |
| `systemctl restart` | `active` / 新 pid | **0.048 ~ 0.059 s** | +1，`pid=1` |

★ 根因：SIGTERM 走正常退出 ⇒ exit 0 ⇒ `Succeeded` ⇒ `Restart=on-failure` **不触发**。
⇒ **想长期关掉审计，`kill -9` 是错的选择**（0.3 秒就回来了）；`kill -TERM` 才是「停到底」的那个。
反过来 `kill -TERM` 会留下带发起 pid 的 `DAEMON_END` ⇒ **「既不留痕又停得久」在 `audit.log` 里不存在**。

★★ `DAEMON_END` 的 `pid=` **不是常量 1**：`pid=1` 说明经 systemd 正规停服；
`pid=24123` 说明有人直接发了信号，而**这个 pid 能在同一份 `audit.log` 里用 `ausearch -p` 反查到进程**：

```
type=EXECVE  msg=audit(...): argc=2 a0="sh" a1="/tmp/_kx70_term.sh"
type=PROCTITLE proctitle=7368002F746D702F5F6B7837305F7465726D2E7368   ← "sh\0/tmp/_kx70_term.sh"
```

★ 但 `kill` 是 **shell 内建，不产生 `EXECVE`**（全量 `a0="kill"` 零命中）⇒ 只能查到「哪个 shell 发的信号」，
查不到「谁敲的」。对照 `auditctl -D` 是外部程序，`EXECVE a0="auditctl" a1="-D"` 直接可读。
⇒ **一个动作可不可被直接读到命令行，取决于它是不是 shell 内建**。

### 5.7 「重启 auditd 让规则生效」是无效且静默的动作（V-909 · A345）

现场最常见的处置是「改完 `rules.d` 重启服务」。实测这条**不成立**：

```
/sbin/augenrules: No change
Error sending add rule data request (Rule exists)
There was an error in line 6 of /etc/audit/audit.rules
```

生成的 `audit.rules`（43 行）**不含 `-D`**，加载是逐条 add ⇒ 撞上第一条**已存在**的规则就报
`Rule exists` 并在**第 6 行中止**，其后 37 条全部跳过。第 6 行正是第一条 `-a` 规则：

```
6	-a always,exit -F arch=b64 -S execve -k ir_exec
```

（前 5 行是 `-b 8192` / `-f 1` / `--backlog_wait_time 60000` 这类**可重复置位**的设置项，重复不报错。）

两向实测：

| 实验 | 内存 | `restart` 后 | 含义 |
|:---|:---:|:---:|:---|
| 运行期 `-w` 加了 `rules.d` 里没有的规则 | 38 | **38（仍在）** | 中止在第 6 行 ⇒ 后段含 `-D` 都没执行 |
| 运行期 `-W` 删掉 `rules.d` 里的 `/etc/passwd` | 37 | **37（没回来）** | 同上，`/etc/passwd` 在第 6 行之后 |

⇒ ★★★ **被 `auditctl -d` 删掉的规则，不会因为 `restart` 回来**；运维以为「重启过了」，
实际规则集在第一条重复处就已停止加载。而 `ExecStartPost=-/sbin/augenrules --load` 的
**`-` 前缀把失败吞掉**，systemd 照样显示 `Started`。

★ 唯一有效路径 = **先清空再加载**（实测恢复 37 条且 `/etc/passwd` 回位）：

```
auditctl -D  &&  auditctl -R /etc/audit/audit.rules
```

★ 反证：停服后内存为空，`start` 时 `augenrules` 能**全量**加载 ⇒ 它不是「跳过」而是「撞冲突即中止」。

### 5.8 先停服再清规则 = 完整抹除（V-910 · A346）

同一句 `auditctl -D`，auditd 活着时**留痕很响**：

```
type=CONFIG_CHANGE msg=audit(1793600813.441:24655): auid=0 ses=210 op=remove_rule key="ir_persist" list=4 res=1
type=CONFIG_CHANGE msg=audit(1793600813.441:24656): auid=0 ses=210 op=remove_rule key="ir_persist" list=4 res=1
... （37 条规则 = 37 条记录，全部落在同一秒）
```

⇒ 判据是**批量性**：同一时间戳内成批 `op=remove_rule` 且 `key=` 覆盖多类监控 = 「规则集被整体清空」，
`auid` / `ses` 还能定位到操作会话；`journal` 里另有 `EXECVE a0="auditctl" a1="-D"`。

★ 但**先停服、再清规则**，两条通道同时归零：

| 场景 | `audit.log` 的 `op=remove_rule` | `dmesg` 的 `CONFIG_CHANGE` |
|:---|:---:|:---:|
| auditd 运行中 `-D` | **37** | 0（走 audit.log，不进 printk） |
| `systemctl stop` 后 `-D` | **0** | **0** |

★★ `start` 之后**不回填**：重启窗口内新增 41 条 `CONFIG_CHANGE`，`op=remove_rule` **0 条**，
41 条全是 `add_rule`（`ExecStartPost` 加载产生）。
停服期间内核仍在记，但走 printk 旁路（`type=1300/1302/1309/1327` 可见），
而 **`CONFIG_CHANGE`（type=1305）不进这条旁路** ⇒ 「规则被清」这件事在停服态下**没有任何介质承接**。

⇒ 现场判「规则是不是被恶意清过」：先看 `audit.log` 有没有成批 `remove_rule`；
**若服务在事发时段被停过，就不能用「没有 remove_rule」证明「规则没被清」**。

### 5.9 journal 的寿命比想象短得多：一个 `mkdir` 就能翻转，反向 `rm` 不可逆（V-911 · A347）

麒麟 V10 SP3 的默认状态（未做任何修改）：

```
/etc/systemd/journald.conf  →  只有空的 [Journal] 段，Storage 一项都没配（默认 auto）
/var/log/journal            →  不存在
--header File Path          →  /run/log/journal/01e6e5ad…/system.journal
/run                        →  tmpfs 3.2G，已用 114.8M
```

`Storage=auto` 判定「`/var/log/journal` 存不存在」，不存在 ⇒ **volatile** ⇒
整个 journal（114 M）在**内存盘**上，**重启即灭**。同时 `/var/log/messages` 在磁盘，
归档最早到 `messages-20260913`（**50 天**）。

| 动作 | 存储路径 | 占用 | 旁证 |
|:---|:---|:---|:---|
| `mkdir -p /var/log/journal` + `restart systemd-journald` | 翻到 `/var/log/journal` | **120.0M** | `/run/log` 剩余变空（被 flush 搬走） |
| 反向 `rm -rf /var/log/journal` + `restart` | 回到 `/run/log` | **8.0M** | **120M → 8.0M，那批永久消失** |

★★ 切换时 journald **自己会把动作写进 `messages`（持久介质）**：

```
systemd-journald[26343]: Time spent on flushing to /var is 2.075540s for 130965 entries.
systemd-journald[26343]: System Journal (/var/log/journal/01e6e5ad…) is 120.0M, max 4.0G
```

⇒ 「改存储配置」**可检测**（这行在 messages 里，清 journal 清不掉它）；但被 flush 的
**130965 条一旦 `rm` 就零残留** —— messages 只留「我搬过 130965 条」，不留内容。

★★★ **journal 灭 ≠ 灭迹**：本实验把那 114 M journal 销毁后，`messages` 里同期 audit 事件完整幸存：

```
grep -ac 'The audit daemon is exiting'        /var/log/messages  →  12
grep -ac 'Stopped Security Auditing Service'  /var/log/messages  →  14
```

⇒ 本机副本链的**寿命排序是 `messages`（归档 50 天）> `audit.log`（按速率挤占）> `journal`（活不过重启）**，
与「journal 最全所以最重要」的直觉相反。
★ 处置顺序：先固定 `messages*` 与 `audit.log*`，再谈 journal；
只看到 journal 是 volatile 就判「无法回溯」是错的。

### 5.10 两个「数数」和「判丢量」的陷阱（V-912 · A348）

**① `auditctl -l | wc -l` 在零规则时返回 1** —— 因为输出不是空的：

```
# auditctl -D; auditctl -l
No rules
# auditctl -l | wc -l
1
```

⇒ 用 `wc -l` 判「有没有规则」**恒为真**。正确写法 `auditctl -l | grep -c '^-'`。
这与 5.3 的自指污染同族，只是换了个位置：**判据自己成了一行**。

**② `auditctl -l` 与 `rules.d` 直接 `diff` 会误报** —— `-D` 后补加的规则排在末尾，
同一集合**顺序不同**，实测报 2 行差异而内容完全一致。比对前两侧都要 `sort`。

**③ `kauditd_printk_skb: N callbacks suppressed` 是停服期丢事件量的直接刻度**：

```
Nov  2 14:28:05 kernel: kauditd_printk_skb: 22 callbacks suppressed
```

N 由**内核自己数**，不受取证者命令行污染 ⇒ 可直接当「停服窗口里丢了多少条」的下界，
与 5.4 的「每事件字节 × 事件率」是两条独立口径，可互校。
★ 为 0 时**这一行不出现** ⇒ 「没看到」既可能是没丢、也可能是没记，须合 `auditctl -s` 的 `lost`。

---

## 六、会话链、副本链与配置面（V-913 ~ V-919）

> §五 讲「证据是被谁弄断的、还能留多久」。本节讲三个更贴现场动作的问题：
> **一次登录到底留几条**、**副本链能不能当备份**、**改配置这个动作会不会把自己弄死**。
> 实测环境同 §五：麒麟 V10 SP3 · `auditd 3.0` · rsyslog 8.2006 · kernel 4.19.90。

### 6.1 判「有没有人登录过」：只认 `USER_LOGIN`，且要看 `terminal=`（V-913）

一次交互式 SSH 登录在 `audit.log` 里落 **10 条** `USER_*`：

```
USER_AUTH(pubkey_auth) → USER_ACCT(PAM:accounting) → CRED_ACQ ×2
  → USER_START(PAM:session_open) → USER_LOGIN(login) → USER_START(login)
  → 退出 USER_END(login) → USER_LOGOUT(login)
  → USER_END(PAM:session_close) → CRED_DISP
```

现场最容易踩的三处：

| 错法 | 后果 |
|:---|:---|
| `grep -c USER_START` 当登录次数 | **翻倍**（`PAM:session_open` 与 `op=login` 是两条独立链，历史累计 47+25=70） |
| 以为 `ssh host cmd` 不记登录 | **错**，非交互同样记 `USER_LOGIN` |
| 用 `USER_ACCT` 与 `USER_END(PAM)` 求「异常退出会话数」 | 差值 18 全是**非交互会话**（有 `session_open` 无 `session_close`），不是异常 |

正确做法：**数 `USER_LOGIN`**（它与 `USER_LOGOUT` / `USER_START(login)` / `USER_END(login)` **四者严格一一对应**，任选一个自校），**要分交互/非交互就读 `terminal=`** —— `/dev/pts/N` 是有 pty，`ssh` 是无 pty。

### 6.2 追「谁切了身份」：`ses` 不变，看 `acct` 与 `auid`（V-914）

`su` 与 `sudo` **都不新开 `ses`**，全程沿用父会话的 `ses`。所以 `ses` 只能数「登录了几次」，不能数「切了几次身份」。

| 字段 | 含义 | `su` / `sudo` 后是否变 |
|:---|:---|:---|
| `auid` | 登录时的**原始**身份 | **不变**（仍是 `0`） |
| `acct` | 本次操作的**目标**账户 | 变成 `omm` |
| `uid`/`euid` | 有效身份 | 变 |
| `ses` | 登录会话 | **不变** |

★★ `sudo` 的命令在 `USER_CMD` 里是 **hex**：`cmd=6964202D756E` = `id -un`。**直接 grep 命令文本恒零**，先解码。
★ `sudo` 走 **`CRED_REFR`** 而不是 `CRED_ACQ` ⇒ 用 `CRED_ACQ` 数「提权次数」会**整条漏掉 sudo**。

### 6.3 副本链能不能当备份：`messages` 能，但它的 89.6% 就是 audit 本身（V-916）

`imjournal` 按 `/var/lib/rsyslog/imjournal.state`（`s=<seqnum>;i=<seqid>;b=<bootid>`）逐条搬运，实测：

- 停 `rsyslog` 期间打标：`messages` **0** 条、`journal` **1** 条；
- 启动 `rsyslog` 后同一标记 `messages` **1** 条 ⇒ **完整回填**；
- 全量对账：journal **18** 条 = messages **18** 条，**差额 0**；`--rotate` **不造成断层**。

⇒ 可以当备份。**但必须同时知道**：`messages` 里 **90,507 / 101,067 = 89.6%** 的行就是 audit 事件（`journald-audit.socket` → journal → `imjournal`）。
这不是 rsyslog 特意处理，而是链路本身 ⇒ **「去 messages 找 audit 痕迹」等于「去 journal 找」，两者同时灭才算灭迹**。

★★ **验证「搬没搬过来」的正则必须带行首锚 + tag 紧跟冒号（含 `[pid]`）**：
`^[A-Z][a-z][a-z] [ 0-9][0-9] [0-9:]+ [^ ]+ IRMK(\[[0-9]+\])?: `
写成 `IRMK: ` 会**恒零**（实际格式是 `IRMK[9389]: `），写成宽 `grep IRMK` 会被 `EXECVE a2="IRMK"` 抬高 **220%**。

### 6.4 清 journal：先 `--rotate`，否则 `freed 0B`（V-915）

| 动作 | 结果 |
|:---|:---|
| `--vacuum-size=512K` / `--vacuum-files=1` / `--vacuum-time=1s`（active） | **全部 `freed 0B`**（只删 archived） |
| `journalctl --rotate` 后 | `/run` 文件数 **1 → 2** |
| 再 `--vacuum-size=512K` | `Deleted archived journal …(8.0M)` ⇒ 真删 |

★★ **`freed 0B` 是假成功**：人以为清过了，实际一条没删。与 `kysec_set rc=0`、`auditctl -W` 在 immutable 下 rc=0 同族 —— **「跑完没报错」不等于「生效」**。

另两条口径：

- **`Storage=volatile` 压过目录存在**（`/var/log/journal` 在也不落盘）；反向 `auto` + 目录存在 ⇒ **`restart systemd-journald` 即迁盘**，不必重启系统。
- **`--disk-usage` 是文件大小，不是文本量**：实测 **40.0M** vs `journalctl | wc -c` **8.0M**，**差 5 倍** ⇒ 用文本字节估留存会低估约 5 倍。
- `audit.log` 的留存上限 = `num_logs` × `max_log_file` = **5 × 8 MB = 40 MB**，超出后**最老一段被覆盖**（实测发生过：7.57 MB → 875 KB 新文件 + `audit.log.1` 8,388,856 B）。

### 6.5 `-e 2` 是**一次不可逆的现场变更**（V-917）

`auditctl -e 2` 之后：加规则 rc=1、删规则 rc=255、`-W` **rc=0 但什么都没做**、`-e 1` 被拒、`systemctl restart auditd` 被拒（rc=4）⇒ **只能重启系统**。

★★ **失败也留痕，但形态会骗人**：

| 动作 | `CONFIG_CHANGE` 实际记录 |
|:---|:---|
| `-e 2` 成功 | `audit_enabled=2 old=1 … res=1` |
| `-D` 失败（rc=255） | `pid=… audit_enabled=2 res=0` |
| `-e 1` 解锁失败 | `audit_enabled=1 old=2 … res=0` |
| 全程 `op=remove_rule` | **+0** |

⇒ **按 `op=remove_rule` 判「有人删过规则」会得到假零**；要按 **`res=0`** 数（本机 19 条 `res=0` / 405 条 `res=1`）。
另：**带 `pid=` 的 `CONFIG_CHANGE` 是删除/改规则类，不带的（只有 `audit_enabled=` 这类）是置位类**。

### 6.6 改配置时的静默失败：`log_format` 与 `status=6`（V-918）

键名是 **`log_format`**，写成 `format =` ⇒ `status=6/NOTCONFIGURED` ⇒ 服务起不来，**而 `auditctl -s` 仍 `enabled 1`、`auditctl -l` 仍 37 条、`pgrep` 仍能看到 `kauditd`** —— 因为 `kauditd` 是**内核线程**。

⇒ **判 auditd 死活只看两处**：`systemctl is-active` + **`audit.log` 是否还在增长**。内核侧的 `enabled`/规则集**完全不能作为存活证据**。

三个连带坑：

1. **`RestartPreventExitStatus=2 4 6` 含 6** ⇒ 配置错误**不触发自动重启**（`on-failure` 在这里救不了你）。
2. **碰 start limit 后 `systemctl start` 也会被拒**（`Start request too quickly`）⇒ 先 `systemctl reset-failed auditd`。
3. ★★ **`DAEMON_START` 自带 `format=enriched|raw`** ⇒ 判「某时刻的格式」不必猜；**同一份 `audit.log` 可以有两种格式**。
4. ★ **`msg=` 序号在重启后重置**（8659 → 426）⇒ **判时序只能用时间戳，不能用序号**。

格式的代价实测：

| 格式 | 每事件字节 | 40 MB 装 |
|:---|:---:|:---:|
| ENRICHED | **1,111 B** | 37,752 事件 |
| RAW | **920 B**（省 18%） | 45,590 事件 |

★★ **订正 V-887 的表述**：`0x1D` **不是 ENRICHED 的特征** —— RAW 下同样含 `0x1D`（`file` 仍判 `data`）。判格式看 `DAEMON_START format=`，不要看分隔符。

### 6.7 IMA 的真实代价：不灌审计，但会让 `policy` 文件消失（V-919）

| 检验 | 结果 |
|:---|:---|
| 注入 `measure` 策略前/后静置 45 s | 102 B/s → 135 B/s，**SYSCALL 数不变（5 vs 5）** |
| 50 次 `/bin/true` | audit.log +60,438 B（≈1,209 B/次，与基线一致）、**`type=180x` +0**、measurement **+2** |
| 50 次 `cat` / 20 次 `ls` | `180x` **+0**、measurement **+0** |
| `type=1800~1806` 全量 | **一条都没有** |

⇒ 三条：

1. ★ **`measure` 不写 `audit.log`**（只进内存的 `ascii_runtime_measurements`）⇒「开 IMA 会自激灌满审计」**不成立**；真正写 `type=1805` 的是 **`appraise` 失败**（V-894）。
2. ★★ **measurement 是「每文件首次一次」**：50 次 `/bin/true` 只 +2 条，后续全命中缓存 ⇒ **不线性增长**。
3. ★ **`policy` 文件的存亡 = 策略是否已固化**：写入非空策略**成功后文件本身消失**（`stat` ENOENT，`policy_digest` 也无）；重启后它**重现（0 字节）**、measurement 从 **426 → 1 行** ⇒ 策略与缓冲区都不持久。

⚠ **别把 `violations` 的内容当证据**：该文件内容就是一行 `0`，`res=0`/`violations=0` 都不能证明「没拦」（V-888 已记该假绿）。

---

## 七、格式面与转发链：四个会让计数说谎的陷阱（V-920 ~ V-923）

这一节的四条都不讲「怎么找攻击」，讲**你怎么把数字数错**。它们的共同点是：**日志本身没坏，是读法坏了**。

### 7.1 `0x1D` 不是 RAW 的特征，是 ENRICHED 的特征（V-920）

`audit.log` 里出现 `0x1D`（GS）只说明一件事：**这里有一段 auditd 追加的解释段**（`OUID="root" OGID="root"` 这类把数字 uid 解析成用户名）。RAW 格式一条都没有。

同一动作成对对照（`/etc/profile.d` 建临时文件再删）：

| 观测量 | RAW | ENRICHED |
|:---|:---|:---|
| `type=PATH` 含 `0x1D` | **0 / 2** | **2 / 2** |
| 行尾 | `… cap_fver=0` | `… cap_fver=0` + `0x1D` + `OUID="root" OGID="root"` |

**三条用法**：

1. **别用 `grep -c $'\x1d'` 判格式** —— 数大只说明 ENRICHED 段多。判格式只认 `DAEMON_START … format=`。
2. **别在混格式文件上做格式特征统计** —— 同一份 `audit.log` 里切换过格式时，全文件统计必然捞到另一种格式的段，结论必错。分段前先按 `DAEMON_START` 切。
3. **两种格式两套切法**：按 `0x1D` 切字段的解析器在 RAW 上会把整行当一个字段（不丢记录，但少解析）；按空格切的在 ENRICHED 上会把 `OUID="root"` 误当独立字段。

★ 还要一起记住：**「RAW 下 grep 会少算」这个担心不成立**。字段分隔符两种格式**都是空格**，`grep 'a0="..." a1='` 两边都命中。

### 7.2 配了限速的 `imjournal`，突发会整批消失（V-921）

`/etc/rsyslog.conf` 里 `$imjournalRatelimitInterval` 不是 0 时，一次突发（批量登录、攻击、脚本刷日志）会让 `messages` **一条不留**，而 `journal` 是全的。

| 配置 | journal | messages |
|:---|--:|--:|
| `Interval 0` | +300 | **+300** |
| `Interval 600` + `Burst 50` | +300 | **+0** |

★★ **`Burst=50` 并没有放过前 50 条** —— 不能按「丢超出部分」去估损失量。

**现场含义**：**「journal 有、messages 没有」不等于有人清过日志。** 先跑一句：

```bash
grep -n imjournalRatelimit /etc/rsyslog.conf   # 见 0 才算没限速
journalctl -u rsyslog --since '-2h' | grep -i 'drop messages'
```

### 7.3 `imuxsock` 和 `imjournal` 并存不会双写（V-922）

两个模块同时 load 时，本地消息不会记两遍：`systemd-cat` 发 20 条 ⇒ journal **20** / messages **20**。

**判法**：用**同一个 tag 的两个分母同时数**。只看 messages 分不出「单写」和「丢了一半」——后者在 V-921 的限速场景里天天发生。

### 7.4 「几个人登进来」有三套分母，用错差 3~4 倍（V-923）

| 你想回答的问题 | 用哪个计数 | 为什么 |
|:---|:---|:---|
| **几个人登进来**（认证次数） | `USER_ACCT` | 每次连接做一次 PAM accounting |
| **开了几个会话** | `USER_LOGIN` | 每个 SSH session 一条 |
| **几次连接** | distinct `ses=` | 复用连接的多会话共用一个 `ses` |

实测对照（同一个 Transport 开 3 个 session vs 3 个独立连接）：

| 组 | 连接 | 会话 | `USER_LOGIN` | `ses` | `USER_ACCT` |
|:---|--:|--:|--:|:---|--:|
| 同连接 3 会话（+主连接） | 1 | 3 | 4 | **只有 35** | **0** |
| 3 个独立连接（+主连接） | 3 | 3 | 4 | 35/37/38/39 | **3** |

★★★ **复用连接时 `USER_ACCT` / `CRED_ACQ` 全为 0**（PAM 只做一次）⇒ 拿它们数登录**会漏成 0**；反过来按 `ses` 去重会把 4 次会话压成 1 次。

★ 统计前排除 `ses=4294967295`（`0xFFFFFFFF`）—— 那是 `PAM:accounting` 阶段「尚未分配会话号」的占位，不是真实会话。

---

## 八、提权链与完整性度量：三个「以为」和三个「其实」（V-924 ~ V-926）

这一节三条都关于**「动作有没有真的生效」**。它们的共同点是：**命令回了 0，但你什么都没做成**。

### 8.1 锁死审计后，`auditctl -R` 会假装成功（V-924）

`auditctl -e 2` 之后，四种改规则的动作四种反应：

| 动作 | rc | 输出 | 规则数 | audit 留痕 |
|:---|:--:|:---|:---|:---|
| `-R /etc/audit/audit.rules` | **0** | **无** | 37 → 37 | **无** |
| `-D` | 255 | `Error deleting rule (Operation not permitted)` | 37 → 37 | ✅ `res=0` |
| `-e 1` | 255 | `Error sending enable request (Operation not permitted)` | — | ✅ `res=0` |
| `-w …` | **0** | `The audit system is in immutable mode, no rule changes allowed` | 37 → 37 | 无 |

**用法**：`-R` 是最危险的那个——**报成功、不吭声、日志里也查不到**。
判「规则到底有没有变」**只认 `auditctl -l | grep -c '^-'` 的前后对比**，不要看 rc。
解药只有重启（`-e 1` 会被拒）。

### 8.2 `su -` 之后执行的命令，看 `auid` 与 `euid` 的错位（V-925）

`omm`(1000) 在会话里 `su -` 拿到 root shell 后执行 `id`，日志里是这样一条：

```
type=SYSCALL ... auid=1000 uid=0 euid=0 ... tty=pts0 ses=15 comm="id"
```

**一条记录同时回答四个问题**：谁（`auid=1000`）、以什么身份（`euid=0`）、在哪个会话（`ses=15`）、做了什么（`comm` + `EXECVE`）。

- 只按 `uid=0` 搜 ⇒ 把 root 自己的操作全混进来；
- 只按 `auid` 搜 ⇒ 看不出「身份变了」；
- **`auid≠0` 且 `euid=0` 才是「提权后执行」**。

★★ 顺带纠正一个很常见的误判：**`sudo -n id` 报「需要密码」不能说明这人有 sudo 权限**。
sudo 在验证密码**之前**就先要密码，验证完才报「不在 sudoers 文件中」。
本例 `omm` 不在 wheel、`/etc/sudoers.d/` 空、`sudoers` 只有 `%wheel` 一条——**实际没有权限**，但 `sudo -n` 的文案看着像有。
要判「能不能 sudo」，要么喂密码真跑一次（`sudo -S`），要么直接读 `sudoers` 与组归属。

### 8.3 IMA 拦得住，但拦截面与留痕面是两回事（V-926）

用 `fowner` 限定单文件（安全测法，系统不受影响）后，同一个 `cat` 在四种状态下：

| 状态 | 拦没拦 | audit.log | INTEGRITY 记录 |
|:---|:---|--:|:---|
| 37 条规则在 | 拒 | +4,531 B | ✅ |
| `auditctl -D`（0 规则，auditd 在） | 拒 | **+729 B** | ✅ **照样写** |
| `systemctl stop auditd` | 拒 | **+0** | ❌ **断** |
| 恢复 auditd | 拒 | +3,750 B | ✅ |

**两条现场结论**：

1. ★★★ **「规则被清了」不等于「没人记录了」** —— IMA 走内核旁路，`auditctl -D` 清空规则后它照样写 `INTEGRITY_DATA`。
   反取证的人清规则**白费力气**。
2. ★★★ **停 auditd 才真断** —— 但注意：**拦住这件事照旧**，只是没人写证据。
   ⇒ **「既拦又留证」的前提是 auditd 在跑**；只清规则是自欺。

★ **判拦截别用 `res`**：麒麟是 `res=0`、openEuler 是 `res=1`（V-894）——**跨发行版相反**。
认 `op=appraise_data` + `cause=IMA-signature-required` 这两个字段。

---

## 九、交付前自检（22 条，逐条打勾）

- [ ] 1. 是否跑过 `auditpol /get /category:*` 并记下**当前**策略？
- [ ] 2. 关键 ID 是否做了**全库计数**，而不是「取一条看」？
- [ ] 3. 是否看了**最老一条**的时间，确认那些记录不是引导期噪声？
- [ ] 4. `1102`/`104` 是否查过？`Security.evtx` 的文件创建时间是否核对过？
- [ ] 5. **是否在跑任何脚本之前**把高危小日志全部 `wevtutil epl` 导出了？
- [ ] 6. 导出的副本是否记了 md5 + 条数 + 时间区间？
- [ ] 7. `4616` 是否逐条看了 `Subject`，而不是只数条数？
- [ ] 8. `6005/1074/12/13` 是否拉过？停机窗口是否与"看不到进程"相互解释？
- [ ] 9. 「不可证」的项是否**全部**改成了「不可证」措辞，没有混进「未发现」？
- [ ] 10. 报告里是否**如实写了**本次采集造成的证据损失（若无可写"无"）？
- [ ] 11. Linux 侧是否读过 `auditctl -s` 的 **`pid`**？`enabled 1` + `pid 0` ＝ 审计开着但没人收（记录直弃、不回填）
- [ ] 12. 数 `DAEMON_*` / `KYSEC_*` 是否用了**行首锚 + `[_]` 规避自匹配**？`lost` 是否为 0？
- [ ] 13. 有 `DAEMON_END` 的，是否核过 **`pid=`**？`pid=1` ＝ 经 systemd 正规停服；**其他值 ＝ 有人直接发了信号**，可用 `ausearch -p` 反查到进程
- [ ] 14. 规则集是否**按 `auditctl -l` 的内容逐条核过**，而不是只看「服务已重启」？（`augenrules --load` 会在第一条重复规则处中止，其后全部不加载）
- [ ] 15. 是否确认过 `/var/log/journal` **存不存在**？不存在 ⇒ journal 是 volatile（`/run/log` tmpfs）、**重启即灭**，须改以 `messages*` 为主副本
- [ ] 16. 统计规则数是否用了 `grep -c '^-'` 而非 `wc -l`？（`auditctl -l` 在零规则时输出 `No rules`，`wc -l` 得 1）
- [ ] 17. 数「登录次数」是否只数了 `USER_LOGIN`？`USER_START` 是 `PAM:session_open` 与 `op=login` **两条链相加**，直接数会翻倍
- [ ] 18. 判「交互登录」是否读了 `terminal=`？非交互 `ssh host cmd` **同样记 `USER_LOGIN`**，唯一区分是 `terminal=/dev/pts/N` vs `terminal=ssh`
- [ ] 19. 追身份切换是否还在看 `ses`？`su`/`sudo` **不新开 `ses`**，要看 `acct`（当前）与 `auid`（原始）；`USER_CMD` 的 `cmd=` 是 **hex，必须解码**
- [ ] 20. 清 journal 是否先 `--rotate`？`--vacuum-*` 对 active 段一律 `freed 0B`（**假成功**）
- [ ] 21. 判 auditd 死活是否只看了 `systemctl is-active` 与 **`audit.log` 是否增长**？`enabled=1`、`auditctl -l`、`pgrep kauditd` **三者全绿时服务仍可能是 `status=6` 死的**
- [ ] 22. 引用「退出码非零 = 被锁」前是否核过发行版？`auditctl -W` 在 immutable 下 openEuler 是 rc=1、麒麟是 **rc=0**（**退出码不可跨发行版引用**）

---

## 十、边界与未实测

- 本主题的实测样本为 **Windows Server 2019 默认审计策略**；
  **未实测**：加固过（全量审核开启）的机器、域控、Server 2003/2008 等旧版本（事件 ID 与字段差异较大）；
- `V-715` 的覆盖度矩阵来自单机实测，**不同 OS 版本默认值不同**（尤其 Server 2012 起的部分子类默认值有调整），
  结论必须现场复算，不能直接套用本表；
- `V-716` 的自污染量级与"查询次数"强相关，**本次未做定量模型**（多少次查询吃多少 MB），只给了对照事实；
- `V-718` 的「拓扑会变」在**真实生产**里通常不会发生（网络结构稳定），
  主要出现在靶场/演练环境；但**云环境的安全组变更、容器重建**同样会造成同类问题。
- §五（V-902~V-912）实测平台为**麒麟 V10 SP3 · auditd 3.0 · `format=enriched`**；
  `Restart` / `RestartUSec` 取自该发行版的 unit 文件，**换发行版必须现场 `systemctl show` 读**，
  不能引用本文的 150 ms；150 ms 也**不含内核 backlog 排空**，高负载下的实际丢失量未测。
- §5.4 的「每事件 1,166 B」是**平均值**，随 `PATH` 条目数波动。
  ★ **本版已补测**（§6.6）：`log_format = RAW` 为 **920 B/事件**、ENRICHED 复测 **1,111 B/事件**，
  RAW 只省 **18%**；★ 并订正一条：**`0x1D` 不是 ENRICHED 的特征**，RAW 下同样含（`file` 仍判 `data`）。
  ★ **IMA 的自激也已补测**（§6.7）：`measure` 策略 **不产生任何 `180x` 记录**，measurement 是「每文件一次」。
- §5.6 的「SIGTERM 不自愈」只在 `Restart=on-failure` 下成立；改成 `Restart=always` 后 SIGTERM 也会被拉起，
  必须现场读 unit。`si_pid` 只对**可捕获信号**成立，且发送者退出后 **pid 可能被复用**，
  引用时必须同时给时间戳。
- §5.7 的中止点（第 6 行）**取决于 `rules.d` 的实际内容**：若首条就是重复规则，中止点会前移，
  连前 5 行的设置项都可能没生效。`augenrules` 的 `No change` 是「与上次生成结果相同」，
  **不代表内存状态正确**，不能当「已加载」的证据。
- §5.8 **本版已补测**（§6.5）：`-e 2` 下 `-D` 在麒麟上 rc=**255**（与 openEuler 一致），
  且失败**留痕**为 `CONFIG_CHANGE … audit_enabled=2 res=0`（**不带 `op=`**）⇒ 按 `op=remove_rule` 数会得假零。
  ★ 但 `auditctl -W` 在麒麟上 rc=**0**（openEuler 是 rc=1）⇒ **退出码不可跨发行版引用**。
  `-D` 的留痕粒度是「一条规则一条」，**规则越多痕迹越响**，规则少的机器上批量性可能不明显。
- §5.9 的 `rm -rf` 回退**不是可逆操作**（`/run` 侧旧段已被 flush 搬走）：本条实测销毁了 114 M 当日 journal，
  **这是有意的实验代价，不代表现场可以这样做**。`max 4.0G` 来自 `SystemMaxUse` 默认（磁盘的 10%）。
- ★ **§六 的三处实验代价，如实列出**：
  ① 为解锁 `-e 2` **重启了整台机器**（`-e 1` 与 `restart auditd` 都被拒，无运行期解药）；
  ② 为测 `format=RAW` 把 `log_format` 改成 `format`（**错误键名**）⇒ auditd `status=6` 起不来，
     期间 `audit.log` **停止增长约 2 分钟**，该窗口的审计证据**永久缺失**；
  ③ 为测「重启是否清 IMA」再重启一次。**这三次都是有意代价，不代表现场可以这样做**。
- §6.3 的「`messages` 是完整副本」**依赖 `imuxsock` 的 `SysSock.Use="off"`**（本机配置）；
  若发行版默认让 `imuxsock` 与 `imjournal` 并存，回填行为需重测。
  未测 `$imjournalRatelimitInterval` 非 0 时突发是否丢。
- §6.7 的 IMA 结论**只覆盖 `measure`**（`FILE_MMAP` + `BPRM_CHECK`）；**未测 `appraise` 的写入成本**，
  也未测 IMA 与 `auditctl -D` / 停服动作的叠加。`violations` 文件的内容就是一行 `0`，
  **不能反向当「没违规」的证据**。
- §6.1 / §6.2 的会话面结论来自**麒麟 V10 SP3 + OpenSSH 默认 PAM 栈**；
  换 `pam_tty_audit`、`sssd`、或 `loginuid` 未启用的发行版，`auid` 的取值会变（可能恒为 `4294967295`）。
  未测 `USER_LOGOUT` 在 `MaxSessions>1` 复用连接时的配对形态。
  未测 `Storage=volatile` 显式配置、`journalctl --vacuum-*` 三法在 volatile 下的差异。
- §5.10 的 `No rules` 文案随 `audit` 版本变化（3.0 实测），老版本可能输出空或 `no rules`；
  判据应写成「首字符不是 `-`」的正向匹配。`callbacks suppressed` 只在 printk 路径限速触发时打印，
  **只给下界**，不代表精确总量。
- 运行期 `-e 0` 与引导 `audit=0` 的区别、`auditd` 停掉后的三链副本，见
  `kylin-kysec-and-cloudnative-forensics.md` §十二（V-897 / V-898），本节不重复。

---

## 十一、起算点与分母：重新起算的四个锚（V-934）

「干净窗口攒够 72 小时」这类结论，全部押在一个**起算点**上。起算点错，后面每个数字都错。

### 1. 陷阱：我写的那份 ≠ 实际加载的那份

```
C:\IR\sysmon_lab.xml    1,708 B   mtime 2026-10-30 09:36:42   ← 旧原件，从未被覆盖
C:\IR\sysmon_lab2.xml   2,322 B   mtime 2026-11-02 15:42:44   ← 实际加载
```

按前者起算 ⇒ 得出「配置今天没动过」⇒ 把补盲前的窗口当成补盲后的。

### 2. 三锚对齐（缺一个不算数）

| # | 锚 | 怎么读 |
|:--|:---|:---|
| ① | 生效路径 | `HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters\ConfigFile` —— **从运行态读，不从自己记的路径读** |
| ② | 该文件 mtime | 必须是 ① 读出来的那个路径 |
| ③ | 生效 hash | 同键 `ConfigHash`，与改完时打印的比对 |

### 3. 观测能力一变，必须重新起算

改采集规则、开关审计、挂/卸 Sysmon，都会让改前改后变成「两把尺子量的长度」。
本例改前 58 个窗口里有 **42 个**是「每 10 分钟被计划任务预热一次」的窗口，本就不该算空转 ——
把它们累进去，等于用掺水的分母算出一个好看的 `λ`。

### 4. 指标变好先查分母

| 口径 | `λ` 上界 | 分母构成 |
|:---|--:|:---|
| `summary.ps1` 的 `T_zero` | `0.284/h` | 跨日全量累加 + 只判 `children==0`，含 42 个预热窗口 |
| 重新起算后 | `2.996/h` | 只算配置变更后 + 剔除污染窗口，样本仅 1.0 h |

**样本少 ⇒ 上界高**。一个漂亮数字往往只是分母掺了不该算的时间。
报告里写 `λ` 必须同时写：起算点、分母小时数、排除了哪些窗口、为什么排除。

---

## 八、日志链归属：journal 与 syslog 不是两份副本（2026-11-05 · V-1093 ~ V-1097 · A521）

**① 一条链，不是两条**：

```text
应用 → /dev/log → /run/systemd/journal/dev-log      (journald 收)
                        │  ForwardToSyslog=yes（默认）
                        └→ /run/systemd/journal/syslog → rsyslogd imuxsock → /var/log/syslog
```

`/dev/log` 是软链；`/run/systemd/journal/syslog` 的监听者是 `rsyslogd`；本机 rsyslog 只加载
`imuxsock`、没有 `imjournal`；走 journald 原生套接字发的 30000 条同样进了 syslog
⇒ **syslog 是 journal 的下游副本**。

**② 停摆实测（这张表就是本节的结论）**：

| 观测 | 值 | 读法 |
|:--|:--|:--|
| 只 `stop rsyslog` 后 `is-active` | **active** | 停不住，`syslog.socket` 拉回（V-1094） |
| 先停 socket 再停 service | inactive | 这才真停 |
| 停摆期间 journal | 1 | journald 照收（它才持有 `/dev/log`） |
| 停摆期间 syslog | 0 | 下游断档 |
| 恢复后是否补写 | **0** | 永久缺失，不补 |

⇒ **journal 有、syslog 没有 = 转发断过，不是被删**；**syslog 有、journal 没有 = journal 被
rotate/vacuum 过**。采集以 journal 为主副本。

**③ 三个「查不到 ≠ 没发生」**：

- **业务自写文件**：应用把日志写自己的文件时，`journalctl -u X` 只有
  `Starting/Finished` 等生命周期行、业务行 0（实测 50 vs 0）。连 `Started` 都没有才算「没跑过」。
- **cron**：`SYSLOG_IDENTIFIER` 是字段不是正文，`journalctl | grep "cron.*CMD"` 恒为 0；
  要 `journalctl -u cron`。
- **转发队列**：接收端不通时消息留在源机 `queue.filename`（实测 6,207→8,277 B），
  接收端恢复后 5/5 补投 ⇒ 中心侧空白不代表源机没产生，且**到达时间 ≠ 发生时间**。
  ★ 队列文件里的内容含 rsyslog 自己的启停消息，「有内容」不等于「业务积压」。

**④ 一条未复现的（只作边界）**：journald 限流在本机**没复现** —— 20000 条/1.7 s（`/dev/log`）、
30000 条/2.8 s（原生套接字）零丢弃、零 `Suppressed` 告警。所以**不能拿「限流」解释日志缺失**；
也不能据此断言别处不会丢（版本/配置不同）。

**⑤ 边界**：Ubuntu 22.04.5 + rsyslog 8.2112；RHEL/CentOS 若用 `imjournal`，
syslog 同样是下游但实现不同，**未验证**；RabbitMQ / Kafka 这类独立中间件**未测**。

## 十二、跨机外送：收集端「0 条」的三种成因（2026-11-05 · V-1107 · A531）

> 上一节（§八 日志链归属）讲的是**同一台机内部** journal 与 syslog 两条链的关系。
> 本节讲**跨机外送**这一侧：收集端一条都没收到时，到底该怀疑什么。
> 实测环境：OPNsense 26.7（syslog-ng 4.12）· 设备 LAN 直连收集端 · 收集端 Python UDP:514。

### 12.1 四组对照（A 是判据的一部分，不是装饰）

| 组 | 设备侧配置 | 触发事件 | 收集端 | 设备本地落盘 | 结论 |
|:--|:--|:--|--:|--:|:--|
| **A 阳性** | 外送已配（`udp4` → 收集端 :514，不设 level） | `auth.info` | **1** | **1** | 通路与配置正常 |
| **B 关键** | `<destinations/>`（默认空） | `auth.info` | **0** | **1** | 事件发生了，远端仍是 0 |
| **C 阴性** | 外送已配但 `level(err)` | `auth.info`（info 级） | **0** | **1** | 级别过滤造出 0 条 |
| **D 加测** | `<destinations/>` | `user.info` | **0** | **0** | 设施无落地，连本地都 0 |

★ **A 组不成立时，B/C/D 的 0 条一律不采信** —— 分不清是「判据成立」还是「通路本来就不通」。

### 12.2 两个产物级证据（比读配置更硬）

1. **默认态渲染出的外送文件是 0 字节**：
   `/usr/local/etc/syslog-ng.conf.d/syslog-ng-destinations.conf` = **0 B**
   ⇒ 「默认没有外送」这件事不需要推理，看渲染产物即可。
2. **有些设施压根没有落盘路径**：本设施的 destination 清单只有
   `auth/audit`、`configd`、`dnsmasq`、`filter`、`firewall`、`gateways` 等，
   **`user`、`local0` 完全没有** ⇒ `logger -p user.info` 写进去就被丢弃，
   `/var/log` 全库搜 0 命中。**「本地搜不到」不等于「没产生」**。

### 12.3 现场要一起报的三项状态

| 项 | 怎么查 | 为什么必须报 |
|:--|:--|:--|
| 外送目的地配置 | `<Syslog><destinations>` 是否为空 + 渲染产物字节数 | 空 = 压根没配，0 条是必然 |
| 过滤级别 | 配置里的 `level` vs 该事件的 syslog level | `level(err)` 挡掉 info |
| 该设施有无本地落地 | 设施对应的 `filter` / `destination` 是否存在 | `user`/`local0` 写了即丢 |

### 12.4 附带的布局订正（现场最容易踩）

26.x **不再写** `system.log` / `auth.log` / `filter.log` 这种平铺文件，改成：

```
/var/log/system/latest.log   -> system_YYYYMMDD.log     （实测 43 KB）
/var/log/filter/latest.log   -> filter_YYYYMMDD.log     （实测 54 KB）
/var/log/audit/  configd/  ntpd/  resolver/  dnsmasq/  lighttpd/  各自一个 *_YYYYMMDD.log
/var/log/boot.log  /var/log/userlog
```

⇒ 按 `system.log` 找不到文件，**不代表这台设备没有日志**；要找 `system/latest.log`。

### 12.5 配置字段名的来源（不凭记忆写）

`Syslog/syslog-ng-destinations.conf` 模板源码里读到的真实字段：
`destination['@uuid']` / `enabled` / `transport`（`udp4|udp6|tcp4|tcp6|tls4|tls6`）/ `hostname` / `port` /
`rfc5424` / `description`，可选过滤器 `program` / `level` / `facility`；源固定为 `s_all`。
生效路径：`configctl template reload OPNsense/Syslog` → `service syslog-ng restart`（实测 RC=0）。

### 12.6 边界

- 实测对象 **OPNsense 26.7 + syslog-ng 4.12**；rsyslog / journald / 其他设备默认落地策略不同，**不得外推**；
- 只证明「**0 条 ≠ 没发生**」，**不给**「如何证明发生了」的完整方法；
- 事件由 `logger` 自造；纯内核态直写文件、不经 syslog 的路径未覆盖；
- 只测 **UDP** 外送，TCP/TLS 未测；
- 外送走设备 LAN 直连、中间无网络设备；真实环境中间设备可能额外丢弃，属另一层成因。


## 十三、设备时钟与时间轴：三种「对不上」，只有一种是真的（2026-11-05 · V-1108 ~ V-1111 · A532）

> 上一节（§十二）讲「收集端一条都没有」。本节讲**时间轴这一侧**：设备日志的时间戳，到底能不能直接和主机侧对齐。
> 实测环境：OPNsense 26.7（FreeBSD 15.1）· SSH over tap · 事件由 `logger` 自造。

### 13.1 三种「时间对不上」，判别式只有一条

| 现象 | 真实成因 | 换算成 UTC 后 | 处置 |
|:--|:--|:--|:--|
| 差**整 8 小时 / 整 30 分钟** | **时区表达不同**（设备 UTC、主机本地时） | **差归零** | 统一到 UTC 再比，不改设备 |
| 差**任意秒数**且稳定 | **设备时钟有固定偏移**（被改过 / 未同步后停在那里） | **差不变** | 找 `date set` 记录算偏移（§13.2） |
| 差值**在缓慢变化** | **从未同步、持续漂移** | 差在变 | 查 `stratum`/`refid`（§13.3），整段历史都要打问号 |

★ 实测支撑：时区组（只改 `/etc/localtime` 为 `+08:00`，不动系统时刻）换算回 UTC 后偏移 **−0.7 s**；
真偏移组（+3600 s / −1800 s / +86400 s）换算后仍是 **+3597.4 / −1803.8 / +86394.8 s**。

### 13.2 ★ 改过时钟会留 `date set from A to B`，但这条记录的时间戳是「改后」

```
<37>1 2026-11-05T12:19:26+00:00 … date 35872 - date set from 1793877566 to 1793881166 by root
```
- `to − from` = **3600 s** ⇒ 偏移量可直接算出，不必猜；
- ★ 行首 `12:19:26` 是**改后**时间（真实是 `11:19:26`）⇒ **只用 `from`/`to`，不用行首时间戳**。

### 13.3 「ntpd 在跑」不等于「时间准」

```
ntpq -c rv ⇒ stratum=16, refid=INIT, reftime=(no time)
ntpq -p    ⇒ 所有 peer 的 reach=0
/var/log/ntpd/ ⇒ 反复 kernel reports TIME_ERROR: 0x41: Clock Unsynchronized
```
判同步看 **`stratum < 16`**、**`refid != INIT`**、**`reftime != (no time)`**、**`reach != 0`**。

### 13.4 两个连带陷阱

| 陷阱 | 实测 | 现场后果 |
|:--|:--|:--|
| 时钟跳变触发**服务自重启** | lighttpd 记 `warning: clock jump` → `graceful shutdown` → `server stopped/started` | 误判成「服务被打崩 / 被人重启」 |
| **`latest.log` 不跟随跨日** | `audit_20261106.log` 已建，`latest.log` 仍指 `audit_20261105.log` | 只 `tail latest.log` 会**漏掉被拨到未来那段** |

### 13.5 边界

- 实测 OPNsense 26.7 / FreeBSD 15.1 · 只测**人为拨时钟**，**自然漂移率未量化**；
- 只测 `date` 改时钟；`ntpd -g -q` 强制 step **未测成**（端口占用 + NTP 上游不可达）；GUI 改时间、`settimeofday` 未测；
- `date set` 这句是 **OPNsense wrapper 行为**，多数国产/商用设备**完全不留**，**不得外推**；
- 设备为 live mode + 虚拟 KVM，时钟源与真实硬件不同。

## 十四、配置变更留痕：查过 / 改了运行态 / 改了配置 / 改了没生效（2026-11-05 · V-1112 ~ V-1115 · A533）

> 「规则被改了但查不到」这句话里，「查不到」有四种含义，对应四种完全不同的处置。

### 14.1 四态对照（每态都取「改前改后」行数差，不靠关键词）

| 态 | 动作 | config.xml | `/conf/backup/` | pf 运行态 | 配置类日志 |
|:--|:--|--:|--:|:--|--:|
| ① **查过** | `pfctl -sr` / `cat config.xml` | 不变 | 不变 | 不变 | **0** |
| ② **改了运行态** | `pfctl -t sshlockout -T add` | **不变** | **不变** | **生效** | **0** |
| ③ **改了配置** | `write_config()` | **+1** | **+1 份** | **不变** | 有 |
| ④ **改了配置+apply** | `configctl filter reload` | 同上 | 同上 | **+1 条** | 有 |

### 14.2 三个必须分开报的量

| 量 | 查法 | 单独看会怎么错 |
|:--|:--|:--|
| **配置里有几条** | `grep -c '<rule>' /conf/config.xml` | 有 ≠ 生效（③态） |
| **pf 里有没有** | `pfctl -sr` 全文 diff（**不是**总数、**不是** grep 描述） | 总数会被合并；label 是哈希 |
| **备份有几份** | `ls /conf/backup/` | 份数 ≠ 改动次数，且有上限滚动 |

### 14.3 来源区分器：`in <路径>`

```
user (root) changed configuration to /conf/backup/config-1793877888.5255.xml in /tmp/p9c_j4b
```
- `in /usr/local/www/…` ⇒ **Web GUI**
- `in /tmp/…` / 自定义路径 ⇒ **命令行或脚本**
- 文件名里的 epoch 就是**改动时刻**

### 14.4 边界

- 实测 OPNsense 26.7；国产/商用防火墙的配置审计**格式完全不同**，多数不记来源路径 ⇒ 不得外推；
- 只测 `pfctl -T add` 一种运行态改动与 **filter 规则**一种配置改动；NAT/别名/接口未测；
- `backupcount` 默认值与滚动覆盖那一刻**未实测**，只写「有上限、会滚动」。

---

## 十五、出向 NAT 的五元组归因：外发侧那一半对内网没有区分力（2026-11-05 · V-1116 ~ V-1119 · A534）

### 15.1 一句话结论

**出向 NAT 之后，外发侧五元组里的「源」对内网拓扑零区分力** —— 地址被换成设备自己的外网地址，
端口被**整体重写且偏移随机**；而**防火墙日志只记转换后的这一侧**，所以「拿日志归因到内网主机」
这条路走不通。唯一可靠路径是**会话表**，但它易失、而且按内网地址**删不掉**。

### 15.2 四组实测（内网侧固定源端口发起，读设备状态表「转换前 ↔ 转换后」）

| 组 | 做什么 | 实测结果 | 说明 |
|:--|:--|:--|:--|
| **A 阳性** | 1 条连接 | 恰好 **1 条**成对映射 + WAN 口 **4** 个包 + 状态表**无洪水** | 仪器在动、基准正确 |
| **B 端口** | 5 条连接，内网源端口固定 41001~41005 | 外发侧变成 **54225 / 45699 / 17682 / 9803 / 4098**；保持 **0/5**；偏移集合 `{−36907, −31201, −23321, 4697, 13224}` | **不是固定偏移**，不能算术还原 |
| **C 多对一** | 两台内网主机、**故意同一个源端口** | 外发侧 **源地址完全相同**、端口 **9096 / 18034** | 只能靠端口区分主机 |
| **D 时效** | 整表清空 | 目标状态 **7 → 0**（连带清掉 **146** 条）；按内网地址杀状态「killed 18」但目标 **一条没少** | 会话表易失、按内网地址匹配不到 |
| **E 日志** | 读设备自己的 `filterlog` | 内网源地址出现 **0 次**、WAN 地址 **14 次**；字段尾部就是 `src,dst,srcport,dstport` | **日志只记转换后那一侧** |

### 15.3 取证顺序（这一节是方法，不是结论）

1. **先存会话表**（`pfctl -ss` 或厂商等价命令**落盘**）—— 它易失且会被超时回收；
2. 再取**日志**（`filterlog` 等）—— 它只能证明「有过这次出网」，**证明不了谁发起的**；
3. 用会话表里的「NAT 后端口 → 原始源 IP:端口」做**反查**，这是唯一可靠映射；
4. 若会话表已清空：**放弃五元组归因**，改走「同一时段其他证据」（进程/网络连接/认证日志），
   不要拿端口做算术还原（V-1116 已证偏移随机）；
5. 报结论时把「**日志能证明什么 / 不能证明什么**」分开写。

### 15.4 三种最常见误报

| 现场说法 | 实际可能是 | 怎么破 |
|:--|:--|:--|
| 「日志里源地址是设备自己的外网地址 ⇒ **设备自己在扫描**」 | 内网主机出网被 NAT 成设备地址 | 先看**方向字段**（`out`），再判断发起方 —— 这是「设备自己在扫」类误报的头号来源 |
| 「两条连接源地址相同 ⇒ **同一台主机**」 | 可能来自**两台不同内网主机** | 用会话表比「原始源 IP」，不要比外发地址 |
| 「端口是 54225 ⇒ **那台机器上跑着 54225 服务**」 | 该端口是**设备侧分配的临时端口** | 外发侧端口与内网进程无关，同一进程每次连接也不同 |

### 15.5 边界

- 实测 OPNsense 26.7 / FreeBSD 15.1，默认 outbound NAT（automatic）；
- **只测出向**。**入向 DNAT（端口转发）未测** —— 本环境 WAN 侧是 slirp，只允许 guest 主动出、
  host 不能主动进，缺「外网侧主动发包的客户端」⇒ 要另加一段网络才能测；
- **只测 TCP**；UDP 的端口分配与超时未测；
- 端口分配实测为**随机**，但各实现差异极大（有的递增、有的保留低位、有的做端口保留）⇒ **不得外推**；
- 状态表用**主动清空**模拟「事后查不到」，**真实超时值未量化**；
- `filterlog` 列号依厂商模板，**不能照抄**；多数国产/商用设备**不记方向字段**，不得外推；
- ★ 生产环境**绝不可**整表清空会话（会断掉全部业务会话）—— 本实验在一次性虚拟环境内做。

---

## 十六、入向端口转发：括号的方向会骗人，日志里的目的端口不是对外端口（2026-11-05 · V-1120 ~ V-1121 · A535）

### 16.1 一句话结论

**会话表括号里装的是哪一侧，取决于方向** —— 出向装「原始源」，入向装「**原始目的**」；
而**日志两个方向都只记「转换后」**，所以「对外开放了哪些端口」这件事，**日志答不了**。

### 16.2 数据（外网客户端 → 外网口:8080 → 内网服务:8888）

**两侧抓包，同一源端口、同一 seq、相隔 74 微秒：**

```
外网侧: <外网客户端>.41001 > <外网口>.8080:     Flags [S], seq 3744348063
内网侧: <外网客户端>.41001 > <内网服务>.8888:   Flags [S], seq 3744348063
```

**状态表：**

```
all tcp <内网服务>:8888 (<外网口>:8080) <- <外网客户端>:41001      CLOSED:SYN_SENT
```

**日志（按接口 + 方向分开统计）：**

| 统计 | 次数 |
|:--|--:|
| 入接口日志含**原始目的端口 8080** | **0** |
| 入接口日志含**改写后端口 8888** | **2** |
| 出接口日志含**改写后端口 8888** | **2** |

### 16.3 ★ 方向读法对照（这一张表是本节的核心）

| 方向 | 状态行形态 | 括号里是 | 箭头 | 日志记的是 |
|:--|:--|:--|:--:|:--|
| **出向 NAT** | `NAT后源 (原始源) -> 目的` | **原始源** | `->` | 转换后的**源**（V-1118） |
| **入向 DNAT** | `改写后目的 (原始目的) <- 源` | **原始目的** | `<-` | 转换后的**目的**（本节） |

⇒ **两个方向都只记「转换后」那一侧**，原始值一律只在会话表里。
⇒ 判方向**只看箭头**，不要按出向经验套。

### 16.4 现场三种误导

| 现场说法 | 实际 | 怎么破 |
|:--|:--|:--|
| 「日志显示外网访问了内网 **:8888** ⇒ **对外开放了 8888**」 | 对外开的是 **8080**，8888 只是被转发到的**内部端口** | 看端口转发配置，不要从日志目的端口反推 |
| 「会话表括号里是 `:8080` ⇒ **发起方是 8080 端口**」 | 那是**原始目的**，发起方端口在箭头右侧 | 先看箭头方向（`->` / `<-`） |
| 「内网服务日志里源是外网地址 ⇒ **中间有代理**」 | **端口转发默认不做 SNAT**，内网看到的就是真实外网源 | 先确认设备有没有开源地址伪装；没有就是**可溯源的真实值** |

### 16.5 怎么把 DNAT 配进一个「未分配接口」（方法备忘）

本环境没有可挂的 anchor，`rules.debug` 里未分配接口**零规则**，手工加载要踩三件事：

1. **`rdr` 必须在 translation 段**。追加到文件末尾 ⇒ `pfctl: Rules must be in order: …
   queueing, translation, filtering` ⇒ **RC=1，一条都没加载**（文件行数变多 ≠ 规则生效）。
2. **插入点是第一个 `antispoof` 之前**，不是第一个 `block` 之前 —— `antispoof` 属于 **filtering 段**，
   它排在第一个 `block` 前面。
3. 默认拒绝是 `block in … from any to any`（**不带 `quick`**）⇒ 末尾追加 `pass … quick` 可以命中。

★ 内网目的**必须是真实在线主机**：用不存在的地址 ⇒ **ARP 失败 ⇒ 包根本出不了网卡** ⇒
内网侧抓包 0 条，看起来像「DNAT 没生效」。

### 16.6 边界

- 实测 OPNsense 26.7 / FreeBSD 15.1，**未启用 SNAT**（有实现默认开，不得外推）；
- `reflection / hairpin`（内网访问自己的外网地址）**未测**；
- 只测 **TCP 单向 DNAT**；UDP 端口转发、双向 NAT（DNAT+SNAT 同时）**未测**；
- 本环境用 **`pfctl -f` 手工加载 rdr**，非 GUI/API 路径，规则形态可能不同；
- 「**`rdr` 先于 filter**」是 pf 的实现行为，**其他厂商是否同样如此不得外推**
  （有的设备会额外记一条「NAT 前」的专用日志）；
- 状态用 **SYN_SENT** 观察（回程不走设备），**完整握手后的状态迁移未测**。

---

## 十七、端口转发的三个边界：反射默认没开 · 源伪装毁掉溯源 · UDP 不能判「通」 （2026-11-05 · V-1122 ~ V-1124 · A536）

### 17.1 一句话结论

**端口转发的三个"看起来该通"的场景，默认都不成立** ——
内网访问自己的外网地址默认打不开（无反射）· 开了源伪装后内网日志的源失去意义 · UDP 没有握手所以"通不通"问不出来。

### 17.2 三组数据

| 组 | 规则 | 实测 | 现场后果 |
|:--|:--|:--|:--|
| **R 反射** | 默认 / 加 `rdr on <内网口>` | 默认**超时**，状态行**没有括号**；加规则后出现 `<内网服务>:8888 (<外网口>:8080) <- <内网主机>:42003` | 「内网访问公司公网地址打不开」不是服务挂了 |
| **B 双向** | `rdr` + `nat`（源伪装） | 内网侧抓包三行**源全是网关**，外网客户端地址**一次没出现** | **内网日志的源失去溯源价值** |
| **U UDP** | `rdr … proto udp` | `:5353 → :9999` 同样改写，state 是 `SINGLE`/`NO_TRAFFIC`（单边） | 不能问「通没通」，只能分三步报 |

### 17.3 ★ 自环陷阱（方法学，比结论更重要）

当「发起方」与「最终服务」是**同一台主机**时，反射后的包**源与目的同址** ⇒ 内核按 martian 丢弃
⇒ **连接必然失败**。

⇒ **在自环环境里，「连接成功」不能作为「反射生效」的判据。**
正确判据是：**状态表里有没有出现「改写后目的 (原始目的) <- 内网源」这一行**。

本轮第一版脚本就是拿 `CONNECTED` 当判据，把「反射成功」判成了失败。

### 17.4 ★ 溯源能力的二分（与 V-1120 一起看）

| 设备是否开源地址伪装 | 内网服务看到的源 | 日志能不能定位发起方 |
|:--|:--|:--|
| **不开**（本环境默认） | 真实外网客户端地址 | **能**（V-1120） |
| **开了**（DNAT+SNAT） | **网关地址** | **不能**（本节） |

⇒ 这两条**必须一起报**。只报「能溯源」会让现场在开了伪装的设备上得出错误结论；
只报「不能溯源」又会让人放弃本来可用的证据。

★ 状态表里同一会话会有**两行**，读法不同：

```
all tcp <内网服务>:8888 (<外网口>:8080) <- <外网客户端>:42011      ← DNAT 行，括号=原始目的
all tcp <网关>:63744 (<外网客户端>:42011) -> <内网服务>:8888        ← SNAT 行，括号=原始源
```

### 17.5 UDP 要分三步报（不能合成一句「转发成功」）

1. **改写发生没有**：状态表 / 抓包里目的端口是否已变（本实验 `5353 → 9999`）；
2. **state 是单边还是双边**：`SINGLE` / `NO_TRAFFIC` = **没有回程流量**，**单边 ≠ 失败**；
3. **应用层有没有回包**：本节**未验证**（内网监听未收到，原因未定位）⇒ 这一项必须单独测。

★ UDP state 靠**超时回收**，没有 FIN/RST 这类结束信号 ⇒ **不能用 state 数量当请求次数**。

### 17.6 边界

- 反射只测「内网段 → 自己外网口」一种；**纯 NAT 反射 vs 带 `nat-to` 的反射未区分**；
- **自环环境**导致反射的**应用层连通性未验证**，只验证「改写发生」；
- 双向 NAT 只测「DNAT + SNAT 同时」一种组合；源端口是否保持未单独统计；
- UDP 只测**单个数据包**；多包会话的 state 超时与端口保持**未测**、应用层**未验证**；
- 全部用 **`pfctl -f` 手工规则**（非 GUI/API）；OPNsense 的「NAT reflection」开关未逐一比对；
- 各厂商「源地址转换默认开关」（部分国产防火墙默认开）与「反射范围」差异大，**不得外推**。

---

## 十八、Credential Guard 状态判读（双向）：四个「像 CG」不是 CG，而「Pro 不可能有」也有例外（2026-11-05 · V-1125 ~ V-1126 · A537）

### 18.1 一句话结论

**判「有没有 Credential Guard」，看进程、看 `{2}`、看 PPL、看 VBS 全都会错**；
真正的读法只有一条：**`SecurityServicesRunning` 是否含 `1`**（位掩码：**1=CG，2=HVCI**）。
反过来，「Pro 版不可能有 CG」也有一个例外：**曾在 Enterprise 开过、后降级到 Pro 的机器会保留**。

### 18.2 四个「像 CG」的东西（本机同时命中，而 CG 未运行）

| # | 现象 | 实测 | 为什么不是 CG |
|--:|:--|:--|:--|
| 1 | **`LsaIso.exe` 在跑** | PID 1544 | 官方明写「用任务管理器看 `LsaIso` **不是推荐方法**」；**本机 CG 没开也有** |
| 2 | **`SecurityServicesRunning = {2}`** | `{2}` | **位掩码 1=CG / 2=HVCI**，按「第几个」读就反了 |
| 3 | **`RunAsPPL = 2`** | 2 | **LSA Protection**：lsass 变 PPL，**不隔离凭据** |
| 4 | **`VirtualizationBasedSecurityStatus = 2`** | 2 | VBS 在跑；**有底座 ≠ 有 CG** |

三源交叉（官方推荐顺序）**全部指向「只有 HVCI」**：`msinfo32`（服务列表）· `Win32_DeviceGuard` · `Get-ComputerInfo`。

### 18.3 ★ 注册表读空 ≠ 没开

| 键 | 本机 | 能否当判据 |
|:--|:--|:--|
| `…\DeviceGuard\Scenarios\CredentialGuard` | **不存在** | ❌ 默认启用**不写**这个键 |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard` | **不存在** | ❌ 无组策略时本来没有 |
| `…\Control\Lsa\LsaCfgFlags` | **空** | ❌ 只有显式配置才写 |
| `…\DeviceGuard\EnableVirtualizationBasedSecurity` | **1** | ⚠️ 只证 VBS 开了 |

⇒ 按注册表判 CG，在**默认启用形态**下会全部读空。本机碰巧确实没开，但**推理链是错的** ——
一台真开了 CG（默认启用）的机器，注册表同样读空。

### 18.4 ★ 「Pro 不可能有 CG」的例外

官方许可表：**Pro = No** · Enterprise = Yes · Pro Education/SE = No · Education = Yes。

但同页另有条款：**Win11 Pro/Pro Edu 22H2 及以后，「曾在 Enterprise 开过 CG 后降级到 Pro」的机器，
VBS 和/或 CG 可能仍自动启用**。
判据：`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\IsolatedCredentialsRootSecret` **键是否存在**。
（本机：不存在 ⇒ 不曾运行过。）

### 18.5 ★ 两种 0 的含义不同（与 V-567 合看）

| `SecurityServicesRunning` | 场景 | 含义 | 处置含义 |
|:--|:--|:--|:--|
| `0` | Pro / Pro Education / SE，从未开过 | **不可能启用**（许可层面） | 别指望有凭据保护 |
| `0` | 降级机（曾 Enterprise 开过） | **曾启用、现不跑** | 这台机器**换过版本或被人关过**，要问为什么 |
| 含 `1` | 任意支持版本 | **CG 在跑** | LSASS 抓不到明文是**预期**，不是「没人登录过」 |

### 18.6 快速排除法

**CG 硬性要求 Secure Boot；VBS 不要求。**
⇒ 现场看到「**Secure Boot 关闭**」⇒ 这台**不可能有 CG**（本机：Secure Boot 关 + UEFI + VBS 在跑，正好是「有 VBS、无 CG」的形态）。
⇒ 但**不能**因为 Secure Boot 关就说「没有 VBS」。

### 18.7 边界

- **只在一台 Win11 26H2 Pro 上实测，且该机 CG 未运行** ⇒ **CG 真正运行时的形态本轮未观测**；
- **未做 LSASS dump**（生产环境）⇒「开了 CG 后 LSASS 里有没有明文」**未验证**；
- 无 Enterprise / 降级机样本；`IsolatedCredentialsRootSecret` 只验证「不存在」一侧；
- Secure Boot 取自 `msinfo32`（`Confirm-SecureBootUEFI` 权限不足）；
- Hyper-V 内跑 CG 需 **IOMMU + 第 2 代虚拟机**，未测；各版本默认启用策略不同，**不得外推**；
- ★ **本节只解决「状态判读」，不提供任何绕过手段**。

---

## 十九、MSIX 应用：存在性判读、执行痕迹与卸载残留（V-1127 ~ V-1135 / A538 A539）

> 实测环境：Windows 10 专业版 10.0.18363.592（1909）· 单机单用户 `admin` · 2026-11-05

### 19.1 存在性：`Get-AppxPackage` 的假零

无人登录时（远程执行落 Session 0）：

```
Get-AppxPackage  →  0x80070002 / 0 条
HKEY_USERS       →  .DEFAULT  S-1-5-19  S-1-5-20  S-1-5-18      （4 个，无用户 SID）
```

让 `admin` 登录后，**同一执行位置（Session 0 未变）**：

```
Get-AppxPackage  →  OK / 112 条
HKEY_USERS       →  多出 <用户SID> 与 <用户SID>_Classes          （6 个）
```

⇒ **唯一变量是用户 hive 是否加载。** Appx API 要读
`HKCU\Software\Classes\Local Settings\...\AppModel\Repository\Packages`，hive 未加载即「文件未找到」。

**第一步永远是数 `HKEY_USERS` 的键**：4 个 ⇒ 假零；6 个 ⇒ 可查。

### 19.2 存在性：四个口径四个数

| 口径 | 取法 | 数量 |
|:--|:--|--:|
| 当前用户可见 | `Get-AppxPackage` | 112 |
| 有用户数据目录 | `C:\Users\<u>\AppData\Local\Packages` 子目录 | 99 |
| 机器上所有包目录 | `C:\Program Files\WindowsApps` 子目录 | 175 |
| 预置包 | `Get-AppxProvisionedPackage -Online` | 41 |

差值含义：`112−99=13` 注册了但没建用户数据目录；`175−112=63` split resource/language/多架构；
`112−41=71` 用户级后装或已更新。

### 19.3 存在性：装在 WindowsApps 之外

`Add-AppxPackage -Register`（开发者模式 loose 注册）后：

```
InstallLocation   = C:\IR\msix\probe     ← 任意目录
SignatureKind     = None                    ← 未签名
WindowsApps 目录数 = 175 → 175              ← 一个没多
```

⇒ 「WindowsApps 没有可疑目录」**不能排除** MSIX 应用。补 `Get-AppxPackage | Select Name,InstallLocation,SignatureKind`。

### 19.4 存在性：默认装不进去

- 未改策略：`Add-AppxPackage -Register` → **`0x80073CFF`**（「需要开发者许可证或启用旁加载」）
- 四个相关策略实测 **全 ABSENT**
- 只有 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1`
  能让 loose 注册通过；**`Policies\Microsoft\Windows\Appx\AllowAllTrustedApps` 不是同一处**

⇒ **「这台机器能装 MSIX」本身就是异常配置的证据。**

### 19.5 执行痕迹：哪里留、哪里查不到

留下：

| 位置 | 内容 |
|:--|:--|
| `AppModel-Runtime/Admin` `id=201` | 「已经为程序包 `<AUMID>` 中的应用程序 … 创建进程」★ 给 AUMID |
| `AppModel-Runtime/Admin` `id=211` | 「已将进程 `<PID>` 添加到程序包 … 的桌面 AppX 容器 `<id>`」 |
| `AppModel-Runtime/Admin` `id=217` | 「已销毁 … 桌面 AppX 容器」 |
| `TWinUI/Operational` `id=1621` | 「已尝试激活应用 `<AUMID>`」 |
| `Prefetch` | `PROBE.EXE-<hash>.pf` —— **按路径算哈希，两个路径两个 .pf** |
| 用户数据目录 | `…\AppData\Local\Packages\<pkg>\` 下 `AC` `AppData` `LocalCache` `LocalState` `RoamingState` `Settings` `SystemAppData` `TempState` |

查不到：`WindowsApps`（loose 不落这里）· `ShimCache`（1909 此法不通）· 开始菜单 `.lnk`（FullTrust 无 AppListEntry，
虚拟化目录只建了空的 `\Programs\`）· `4688`（**审计未开**，见 19.7）。

### 19.6 进程与权限：三处反直觉

同一 exe 的严格 A/B（同在 session 1，只差是否打包）：

| 字段 | 裸跑 | MSIX 激活 |
|:--|:--|:--|
| 父进程 | `cmd.exe`，命令行**完整可见** | `explorer.exe`，命令行**不含应用名** |
| 参数 | 2 个 | **0 个** |
| 工作目录 | 启动目录 | **`C:\Windows\system32`** |
| 完整性级别 | **High(0x3000)** | **Medium(0x2000)** |
| token 里 `S-1-15-2-*` | 0 | **0** |
| `LOCALAPPDATA` | 正常 | **正常（未重定向）** |

- **进程树读不出「启动了什么」** ⇒ 查 `id=201/211` + `TWinUI 1621`
- **不继承提升状态** ⇒ 「管理员装的」≠「有高权限」
- **「桌面 AppX 容器」≠ AppContainer** ⇒ 日志说在容器里，token 里没有 `S-1-15-2-*` 就是没隔离

### 19.7 4688 是假零：有记录 ≠ 审计开着

```
Security 4688 近 20 分钟：22 条，全部落在开机阶段（smss csrss wininit winlogon services lsass autochk）
目标进程（裸跑 + MSIX 激活各一次）：0 条
auditpol /backup → Process Creation = No Auditing    （63 子类仅 12 个开成功审核）
```

⇒ **「日志里有 4688」不能证明进程创建审计开着。** 而且**裸跑也 0 条** ⇒
只做 MSIX 一侧会把「审计没开」写成「MSIX 不留 4688」。

### 19.8 卸载残留与复活

卸载后清掉：`Get-AppxPackage`=0 · 用户 Repo/Families/SystemAppData 全无 · 用户 Packages 目录删除 ·
机器级 `StateRepository` 209→208、含包名键 0。

卸载后**仍在**：`probe.exe` / `AppxManifest.xml` / `Assets\logo.png` · Prefetch **2 个** ·
`AppModel-Runtime` 含包名 **24 条** · `TWinUI` **2 条** · `AllowDevelopmentWithoutDevLicense` **仍是 1**。

```
Add-AppxPackage -Register 'C:\IR\msix\probe\AppxManifest.xml'  →  OK，0.5 秒
```

⇒ **「卸载 = 清除」是错的；只删包不删文件等于没处置。**

### 19.9 边界

- 仅 **Windows 10 1909 build 18363.592** 一台；Win11 / Server 未测。
- **只做 loose 注册**，未做 `.msix` 打包 + 签名安装（本机 `MAKEAPPX_FOUND=0`，无 `makeappx`/`signtool`/Kits）。
  ⇒ 「文件不在 WindowsApps」只对 loose 注册成立；**打包安装的卸载会不会删 WindowsApps 目录未测**。
- 只测 `runFullTrust` 桌面应用；**UWP / AppContainer 形态未测**，其 token 与重定向行为必然不同。
- 开始菜单**未生成 .lnk** ⇒ 「开始菜单有图标但找不到 lnk」本次未复现。
- `Amcache` 未采到（`reg load` rc=1 文件被占用）；`ShimCache` 在 1909 上此法不通。
- 4688 审计未开 ⇒ 「审计开着时 MSIX 激活会不会记 4688」**无法回答**。

## 二十、打印后台：缓解状态、远程可达性与落地目录（V-1136 ~ V-1139 / A540 A541）

> 实测：Win10 1909 build 18363（VM4，未打 PrintNightmare 补丁）+ Win11 26H2 build 26300（宿主机，已打补丁）· 2026-11-05 · 全部只读

### 20.1 缓解键全 ABSENT ≠ 未缓解

八个键（`HKLM\SYSTEM\CurrentControlSet\Control\Print`）：

```
RpcAuthnLevelPrivacyEnabled                   RegisterSpoolerRemoteRpcEndPoint
RestrictDriverInstallationToAdministrators    DisableWebPnPDownload
DisableHTTPPrinting                           RpcUseNamedPipeProtocol
RpcProtocols                                  ForceKerberosForRpc
```

| 系统 | 八个键 | `PointAndPrint` 策略键 |
|:--|:--|:--|
| Win10 1909（未打补丁） | **全 ABSENT** | 不存在 |
| Win11 26H2（已打补丁） | **全 ABSENT** | 不存在 |

⇒ 这些键是「**需要覆盖内置默认时才写**」；不存在＝走默认，**默认值随补丁级别变化**。
⇒ **不能用「键不存在」判未缓解**；判缓解只有「看补丁级别」或「做行为验证」两条路。
⇒ 反过来：**某个键被显式设过**，说明有人动过（加固脚本 / 组策略），这比「不存在」更值得追。

### 20.2 防火墙：规则层与 profile 层是两件事

```
规则（看着放行）：3 条打印规则，Private / Allow / TCP
  后台打印程序服务 - RPC-EPMAP  lport=RPCEPMap  svchost.exe
  后台打印程序服务 - RPC       lport=RPC       spoolsv.exe

profile（整个不工作）：
  Domain=True   Private=False   Public=False     当前网络：Private
```

外部实测（从另一台机）：**445 / 135 / 139 / 49670 全 OPEN**（49670 = `spoolsv.exe` 动态 RPC 端点）。
宿主机 Win11 同样是 `Domain=True / Private=False / Public=False`、当前 `Private`。

⇒ 端口通是因为**该 profile 的入站没拦**，与打印规则无关。**关打印规则没用**。

### 20.3 落地目录有四个

| 目录 | 文件 | 说明 |
|:--|--:|:--|
| `spool\drivers\x64\3` | 42（23 个 DLL） | `kernelbase.dll` `winhttp.dll` `PrintConfig.dll` `FXS*.DLL` `mxdwdrv.dll` `PSCRIPT5.DLL` … |
| `spool\drivers\x64\PCC` | 6 | 全 `.cab`（`tsprint` / `prnms00x` / `ntprint`），2026-10-14/15 |
| `spool\drivers\W32X86\3` | 4 | `PrintConfig.dll` `mxdwdrv.dll` `unishare.gpd` … |
| `spool\drivers\color` | 10 | `.gmmp` |
| `spool\PRINTERS` | 0 | 空 |

`x64\3` 的 23 个 DLL **全部是 2020-01-10 05:26**（系统安装时间）⇒ 无近期落地。

⇒ 判可疑文件用两个筛子：**修改时间 ≠ 系统安装时间** · **签名主体**。
⇒ 「`PCC` 里时间新」不等于可疑（可能是 Windows 更新写入的 `.cab`）。

### 20.4 内置驱动没有加载点

```
Version-3（Windows x64）共 3 个驱动：
  Microsoft enhanced Point and Print compatibility driver | ConfigurationFile= | DataFile= | Driver=mxdwdrv.dll
  Microsoft Shared Fax Driver                            | ConfigurationFile= | DataFile= | Driver=FXSDRV.DLL
  Remote Desktop Easy Print                              | ConfigurationFile= | DataFile= | Driver=mxdwdrv.dll
```

三项 `ConfigurationFile` / `DataFile` **全空**；`Driver` 字段登记的文件**都在盘上**（`MISSING_FILE` 0 条）。

⇒ 「`pConfigFile` 指向 UNC」**对出厂状态天然不成立**；
但**不等于现在没有** —— 攻击者可先 `RpcAddPrinterDriverEx` 注册驱动，再让它带 UNC 的 `ConfigurationFile`。
⇒ 取证顺序：先数驱动与第三方占比，再挑 `ConfigurationFile`/`DataFile` 非空的逐个查。

### 20.5 边界

- 两台机：`1909 未缓解` 与 `Win11 26H2 已缓解`；**中间补丁级别未测**。
- `Get-HotFix` 在 Win11 上只返回 5 条（累积更新不再逐条列）⇒ **不能靠它数补丁**。
- **未做行为验证**（会向 `spool\drivers` 写文件）。
- 两台机 Private/Public 防火墙都关，**不能据此说「Windows 默认关 Private」**。
- 只测入站；未测 Domain 配置文件生效的域环境。
- 未复现写入攻击链（见 V-1084 / V-1098）；未测 `ARM64`/`ARM` 驱动目录。

## 二十一、MSIX 打包签名安装：门槛、签名语义、卸载部位（V-1140 ~ V-1143 / A542 A543）

> 实测：Windows 10 1909 build 18363 · 本机自签证书 `CN=P9Lab` · `makeappx` / `signtool` 取自
> `Microsoft.Windows.SDK.BuildTools 10.0.26100.9457`（nuget 直取，无需装 SDK）

### 21.1 两种形态的门槛完全不同

| 形态 | 必需条件 | 缺了会怎样 |
|:--|:--|:--|
| **loose 注册** | `AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1` | **`0x80073CFF`**（见 V-1130） |
| **打包签名安装** | 证书在 **`Cert:\LocalMachine\TrustedPeople`** | **`0x800B0109`**（证书链不受信任） |

安装成功那一刻的策略实况：

```
ALLOW_DEV            = ABSENT
ALLOW_TRUSTED_POLICY = ABSENT
CERT_TRUSTED_PEOPLE  = 1
→ INSTALL = OK
```

⇒ **签名包不需要开发者模式。** `TrustedPeople` 里出现业务无关的自签证书，是「这台机器能被装任意同
Publisher 的 MSIX」的直接证据。

### 21.2 落点与签名语义的完整对照

| 维度 | loose 注册 | 打包签名安装 |
|:--|:--|:--|
| `InstallLocation` | 任意目录（本次 `C:\IR\msix\probe`） | **`C:\Program Files\WindowsApps\<pkg>`** |
| `SignatureKind` | **`None`** | **`Enterprise`** |
| `IsDevelopmentMode` | **`True`** | **`False`** |
| `WindowsApps` 目录数 | 175 → **175** | 175 → **176** |
| 目录内文件 | 原始 3 个（exe / manifest / png） | **6 个**（多 `AppxBlockMap.xml` · `AppxSignature.p7x` · `CodeIntegrity.cat`） |

★ **`Enterprise` 与签发者无关** —— 自签证书装出来就是 `Enterprise`。
三种取值：`None`（未签名）· `Enterprise`（签名且受策略信任，**自签也算**）· `Store`（商店）。

### 21.3 卸载的部位要分开说

| 项 | 卸载后 |
|:--|:--|
| `WindowsApps` 下包目录 | **已删除**（`Test-Path`=False，6 文件全清） |
| `WindowsApps` 目录总数 | **176 → 175** |
| `Get-AppxPackage` / 用户 `Packages` 目录 | 0 / 0 |
| **`TrustedPeople` 里的签名证书** | **仍在（1 张）** |
| `Prefetch\PROBE.EXE-*.pf` | **2 个** |
| `AppModel-Runtime/Admin` 含包名记录 | **4 条** |
| 原始 `.msix` | **仍在盘上** |

⇒ **「卸载干净了」只对 `WindowsApps` 成立。** 证书还在 ⇒ **随时能重装**，每装一次只多几条日志。
⇒ 取证不能靠「`WindowsApps` 没有可疑目录」排除「装过 MSIX」，
要查 **Prefetch + `AppModel-Runtime` 日志 + `TrustedPeople` 证书**。

### 21.4 两个错误码的分工

| 前置状态 | 错误码 | 含义 |
|:--|:--|:--|
| 证书未导入，无人登录 | **`0x800B0109`** | 证书链不受信任（**还没走到用户会话那一步**） |
| 证书已导入，仍无人登录 | **`0x80073D19`** | 「由于用户已注销」⇒ **没人登录** |
| 证书已导入 + 用户已登录 | **OK** | — |

★ `0x80073D19` 与 V-1127 的 `0x80070002` **同一个根因**：用户注册表 hive 未加载。
快速判据：`quser` 有输出 + `HKEY_USERS` **6 个键**（4 个＝未加载）。

### 21.5 边界

- 只有 Win10 1909 一台；证书为本机自签（`CN=P9Lab`），未测企业 CA 签发。
- **未测证书装在 `Trusted Root` 而非 `TrustedPeople`** 是否同样可行。
- 未测 `Store` 形态（无商店环境）；未测 `AllowAllTrustedApps` 开启后的差异。
- **应用激活未成功复测**（计划任务 `/run` 返回 1），进程链沿用 v2.10.10 的 loose 结果 —— 见 V-1131。
- 未测 `Remove-AppxPackage` 失败时的残留形态；未测多用户与 `-AllUsers` 卸载。

## 附：能力映射（表 A）

| 能力 | 判据 | 本文落点 |
|---|---|---|
| **A254** 审计覆盖度评估 ＋ 取证自污染防护 ＋ 「不可证」口径 | V-715 V-716 V-717 V-718 | §一 §二 §三 §四 |
| **A338** `auditd` 停止方式的指纹 ＋ **A339** 自动重启让 kill 无效 ＋ **A340** 计数自指污染 ＋ **A341** 留存窗口两步口径 ＋ **A342** 会话自污染 | V-902 V-903 V-904 V-905 V-906 | §五（5.1~5.5） |
| **A343** `DAEMON_END` 的 `pid=` 是发起者 ＋ **A344** SIGTERM 停得更彻底 ＋ **A345** `augenrules --load` 非幂等 ＋ **A346** 停服+清规则=完整抹除 | V-907 V-908 V-909 V-910 | §五（5.6~5.8） |
| **A347** journal 默认 volatile 且一个 `mkdir` 可翻转 ＋ **A348** `auditctl -l \| wc -l` 零规则得 1 / 丢事件刻度 | V-911 V-912 | §五（5.9~5.10） |
| **A349** 一次登录 10 条 / `USER_START` 双链 / 唯一计数是 `USER_LOGIN`（且要用 `terminal=` 分交互） | V-913 | §六 6.1 |
| **A350** `su`/`sudo` 不新开 `ses` ＋ `USER_CMD` 是 hex ＋ sudo 走 `CRED_REFR` | V-914 | §六 6.2 |
| **A351** `--vacuum-*` 只删 archived（须先 `--rotate`）＋ `Storage` 显式值压过目录 ＋ `--disk-usage` 是文件大小 | V-915 | §六 6.4 |
| **A352** `messages` 是 `journal` 的完整副本（回填差额 0）＋ 它 89.6% 就是 audit 事件 | V-916 | §六 6.3 |
| **A353** immutable 下失败留痕 = `CONFIG_CHANGE res=0`（无 `op=`）＋ `-W` rc=0 假成功 ＋ `-e 2` 只能重启解 | V-917 | §六 6.5 |
| **A354** 键名是 `log_format` ＋ `status=6` 静默失败 ＋ `DAEMON_START` 带 `format=` ＋ 序号重启重置（★ 原「RAW 也含 `0x1D`」已被 **A356** 推翻，见 §七 7.1） | V-918 | §六 6.6 |
| **A355** IMA `measure` 不写审计 ＋ measurement 每文件一次 ＋ `policy` 文件消失 = 策略已固化 | V-919 | §六 6.7 |
| **A252**（交叉）无命令行条件下的取证换面 | V-706 V-707 V-708 V-709 V-710 | 见 `multi-host-lateral-ledger.md` §六 |
| **A253**（交叉）应用层入口定性（Nacos） | V-711 V-712 V-713 V-714 | 见 `web-security-forensics.md` §V-711~V-714 |
- **A357** → V-921
- **A358** → V-922
- **A359** → V-923
- **A360** → V-924
- **A361** → V-914 V-925
- **A362** → V-894 V-926
- **A521** → V-1093 V-1094 V-1095 V-1096 V-1097 · §八（日志链归属）
- **A532** → V-1108 V-1109 V-1110 V-1111 · §十三（设备时钟与时间轴）
- **A533** → V-1112 V-1113 V-1114 V-1115 · §十四（配置变更留痕）
- **A534** → V-1116 V-1117 V-1118 V-1119 · §十五（出向 NAT 五元组归因）
- **A535** → V-1120 V-1121 · §十六（入向端口转发归因）
- **A536** → V-1122 V-1123 V-1124 · §十七（端口转发三个边界）
- **A537** → V-1125 V-1126 · §十八（Credential Guard 状态判读双向）
- **A538** → V-1127 V-1128 V-1129 V-1130 · §十九 19.1~19.4（MSIX 存在性判读）
- **A539** → V-1131 V-1132 V-1133 V-1134 V-1135 · §十九 19.5~19.8（执行痕迹与卸载残留）
- **A540** → V-1136 V-1137 · §二十 20.1~20.2（缓解状态与可达性）
- **A541** → V-1138 V-1139 · §二十 20.3~20.4（落地目录与加载点）
- **A542** → V-1140 V-1141 · §二十一 21.1~21.2（门槛与签名语义）
- **A543** → V-1142 V-1143 · §二十一 21.3~21.4（卸载部位与错误码）
- **A544** → V-1144 V-1145 V-1146 V-1147 · §二十二 22.1~22.2（独立 MQ 四面）
- **A545** → V-1148 V-1149 V-1150 V-1151 · §二十二 22.3~22.4（调度执行器侧四面）
- **A546** → V-1152 V-1153 V-1154 V-1155 V-1156 V-1157 · §二十三 23.1~23.2（真 admin 调度中心侧）
- **A547** → V-1158 V-1159 V-1160 V-1161 V-1162 V-1163 · §二十三 23.3~23.4（GLUE 家族与真实断链）
- **A548** → V-1164 V-1165 V-1166 V-1167 V-1168 V-1169 · §二十四 24.1~24.2（admin 集群与告警投递）
- **A549** → V-1170 V-1171 V-1172 V-1173 · §二十四 24.3（Quartz RAMJobStore）
- **A550** → V-1174 V-1175 V-1176 V-1177 · §二十四 24.4（跨主机分区与手动录入）
- **A551** → V-1178 V-1179 V-1180 V-1181 V-1182 V-1183 V-1184 · §二十五 25.1~25.3（Kafka broker 侧）
- **A552** → V-1185 V-1186 V-1187 V-1188 V-1189 · §二十五 25.4（RocketMQ broker 侧）
- **A554** → V-1200 V-1201 V-1202 V-1203 V-1204 V-1205 V-1206 V-1207 V-1208 V-1209 · §二十六 26.3~26.6（RocketMQ 主从）
- **A553** → V-1190 V-1191 V-1192 V-1193 V-1194 V-1195 V-1196 V-1197 V-1198 V-1199 · §二十六 26.1~26.2（Kafka 多副本）
- **A555** → V-1210 V-1211 V-1212 V-1213 V-1214 V-1215 V-1216 V-1217 · §二十七 27.1~27.4（RocketMQ 自动主备切换）
- **A556** → V-1218 V-1219 V-1220 V-1221 V-1222 V-1223 V-1224 · §二十八 28.1~28.5（RabbitMQ quorum 与 classic 镜像）
- **A557** → V-1225 V-1226 V-1227 V-1228 V-1229 V-1230 V-1231 V-1232 · §二十九 29.1~29.8（凭据内存取证与中间虚拟化层能力判定）
- **A558** → V-1233 V-1234 V-1235 V-1236 V-1237 · §三十 30.1~30.6（classic 镜像未同步 mirror 提升的两种结局）
- **A559** → V-1238 V-1239 V-1240 V-1241 V-1242 V-1243 V-1244 V-1245 V-1246 V-1247 · §三十一 31.1~31.5（P5 第八线：消费侧全链与副本一致性三题）
- **A560** → V-1248 V-1249 V-1250 V-1251 V-1252 V-1253 V-1254 V-1255 · §三十二 32.1~32.5（P5 第九线：定量补测与 controller 自身 HA）
- **A561** → V-1256 V-1257 V-1258 V-1259 V-1260 V-1261 V-1262 V-1263 V-1264 V-1265 · §三十三 33.1~33.5（P5 第十线）
- **A562** → V-1266 V-1267 V-1268 V-1269 V-1270 V-1271 V-1272 V-1273 V-1274 V-1275 V-1276 V-1277 · §三十四 34.1~34.4（P2/P3）
- **A563** → V-1278 V-1279 V-1280 V-1281 V-1282 V-1283 V-1284 V-1285 V-1286 V-1287 V-1288 V-1289 V-1290 V-1291 V-1292 V-1293 V-1294 V-1295 V-1296 · §三十五 35.1~35.5（P3）
- **A564** → V-1297 V-1298 V-1299 V-1300 V-1301 V-1302 V-1303 · §三十六 36.1~36.5（P3）
- **A565** → V-1304 V-1305 V-1306 V-1307 V-1308 V-1309 · §三十七 37.1~37.4（P2）
- **A566** → V-1310 V-1311 V-1312 V-1313 V-1314 V-1315 · §三十八 38.1~38.5（P2）
- **A567** → V-1316 V-1317 V-1318 V-1319 V-1320 V-1321 V-1322 V-1323 V-1324 V-1325 V-1326 · §三十九 39.1~39.4（P5 新线）
- **A568** → V-1327 V-1328 V-1329 V-1330 V-1331 V-1332 V-1333 V-1334 V-1335 · §四十 40.1~40.6（P5 补测）
- **A569** → V-1336 V-1337 V-1338 V-1339 V-1340 · §四十一 41.1~41.5（P5 补测）
- **A570** → V-1341 V-1342 V-1343 · §四十二 42.1~42.5（P5 补测 / 方法学）
- **A571** → V-1344 V-1345 V-1346 · §四十三 43.1~43.5（容器逃逸全链）
- **A572** → V-1347 V-1348 V-1349 · §四十四 44.1~44.4（MQ 三台同挂 / recover）
- **A573** → V-1351 V-1352 · §四十五 45.2~45.3（数据库日志面）
- **A574** → V-1350 V-1353 V-1354 · §四十五 45.1 / 45.4 / 45.5（清理面与扫描器边界）
- **A575** → V-1355 V-1356 V-1357 · §四十六 46.1~46.5（Kafka 跨机假死）
- **A576** → V-1358 V-1359 V-1360 V-1361 · §四十七 47.1~47.4（供应链 token / 镜像与 QR）
- **A577** → V-1362 V-1363 V-1364 V-1365 V-1366 V-1367 V-1368 V-1369 V-1370 · §四十八 48.1~48.7（清理面自伤 / 零通道 / 端口判活 / 独立副本来源）
- **A578** → V-1371 V-1372 V-1373 V-1374 · §四十九 49.1~49.4（麒麟 kysec kmod 防卸载：策略 / 留痕 / 退出码 / 持久性）
- **A579** → V-1375 V-1376 V-1377 V-1378 · §五十 50.1~50.4（gVisor 沙箱：假内核 / 进程可见性 / 文件不隔离 / 无残留）
- **A580** → V-1379 V-1380 V-1381 V-1382 V-1383 · §五十一 51.1~51.5（AD CS OCSP：签名证书 / 管理入口 / 端点行为 / AIA / 留痕）
- **A581** → V-1384 V-1385 V-1386 V-1387 V-1388 V-1389 · §五十二 52.1~52.6（flowLogs 配置生效面 / 文件输出缺失 / pending 分叉 / API 鉴权）
- **A583** → V-1393 V-1394 V-1395 V-1396 V-1397 · §五十三 53.1~53.5（LKM 摘链隐藏 / ghostscan 盲区 / 基线口径 / 清理面 / OCSP 通道）
- **A584** → V-1398 V-1399 V-1400 V-1401 · §五十三 53.6~53.9（pid 摘链 / 改表静默失效 / 改只读页 oops / kprobe 对照）
- **A585** → V-1402 V-1403 V-1404 V-1405 V-1406 V-1407 V-1408 V-1409 · §五十四 54.1~54.8（OCSP 缓存假阴性 / 吊销两态 / nonce / 工具坑 / Revoked 两态闭环）
- **A586** → V-1410 V-1411 V-1412 V-1413 V-1414 V-1415 V-1416 V-1417 V-1418 V-1419 · §五十五 55.1~55.11（P1 批次：行为面 / 稳定形态 / 配置面补强 + C1~C4 结论订正）
- **A587** → V-1420 V-1421 V-1422 · §五十六 56.1~56.5（P2 批次：三条已落盘判据 + C5 边界口径订正）
- **A588** → V-1423 V-1424 V-1425 V-1426 V-1427 · §五十七 57.1~57.6（P2 批次（二）：OCSP 事件留痕 / 条目上限 / 附件判型 / 供应链认证头 / 审计日志三态假零 + C1 推论订正）
- **A589** → V-1428 V-1429 · §五十八 58.1~58.3（P3 批次：BPF LSM 行为面 + override 白名单）
- **A590** → V-1430 V-1431 V-1432 · §五十九 59.1~59.4（P3 批次（二）：数据面切换 / syslog 轮转 / MQ 拓扑变更）
- **A591** → V-1433 V-1434 V-1435 V-1436 V-1437 · §六十 60.1~60.5（P3 批次（三）：信创中间件 TongWeb 授权绕过与时间回拨取证）
- **A592** → V-1438 · §六十一 61.1~61.4（P3 批次（四）：行尾双 CR 订正与结构假零判别）
- **A593** → V-1439 V-1440 V-1441 · §六十二 62.1~62.3（P4 批次：基于现有虚拟机环境推进）
- **A594** → V-1442 V-1443 V-1444 V-1445 · §六十三 63.1~63.4（P5 批次：全量推进）
- **A595** → V-1446 · §六十四 64.1~64.3（P5 收尾：复盘反向假零与查重四级回查）
- **A596** → V-1447 V-1448 V-1449 · §六十五 65.1~65.4（P6 批次：A4/A6/A7 推进）
- **A597** → V-1450 · §六十六 66.1~66.3（P6 收尾：审计归因对照臂）
- **A598** → V-1451 V-1452 · §六十七 67.1~67.4（P6 续：审计粒度与致远日志布局）
- **A599~A602** → V-1453~1456 · §六十八 68.1~68.5（P6 续 2：审计明文与粒度订正）
- **A603~A607** → V-1457~1461 · §六十九 69.1~69.5（P6 收官：四账户权限矩阵与 A7 离线抢救）
- **A608~A618** → V-1462~1472 · §七十 70.1~70.7（MySQL 5.7.44 取证面与一主两从集群）

## 二十二、P5 平台侧：独立 MQ 与调度执行器的两面可见性（V-1144 ~ V-1151 / A544 A545）

> 实测：RabbitMQ 3.9.27 + management / pika 1.2.0；XXL-JOB 2.4.0 `xxl-job-core`
> frameless 执行器 + 最小 HTTP 调度中心桩。均为 Ubuntu 22.04.5 单机 localhost。
> ★ **调度中心未跑 `xxl-job-admin`、未装数据库** ⇒ 本节只讲执行器侧与回调面。

### 22.1 独立 MQ：三个「0 条」加一个「对不上」

| 面 | 现场看到的 | 实际 | 正确查法 |
|:--|:--|:--|:--|
| 调用侧 | `basic_publish` 无异常 | `mandatory=false` 路由不到就**静默丢弃** | `mandatory=True` + Return 回调（`312 / NO_ROUTE`） |
| 确认侧 | publisher confirm 回 `Basic.Ack` | **只证明 exchange 收到** | confirm / Return / `message_stats.publish` 分开看 |
| 日志侧 | broker 日志文件命中 0 | 默认级别不逐条记消息 | 开 tracing 插件；或查 HTTP API 计数 |
| 队列侧 | `messages_ready=0` | 取出未 ack 时卡在 `messages_unacknowledged` | 同时读 ready / unacked / 消费者连接 |
| ★ 面板 | `messages_ready` 显示 2（或 0） | **采样快照**，`collect_statistics_interval=5000` | `rabbitmqctl list_queues` / AMQP `passive` |

### 22.2 判「此刻队列深度」的四面交叉验证

| 状态点 | AMQP `passive` | `rabbitmqctl` | API 默认 | `disable_stats=true` |
|:--|--:|--:|--:|:--|
| 空队列 | 0 | 0 | **2** | `null` |
| 发 3 条 | 3 | 3 | **2** | `null` |
| purge 后 | 0 | 0 | **2** | `null` |
| 等 6.5 s | 0 | 0 | 0 | `null` |

- **AMQP `passive` 与 `rabbitmqctl` 四点全一致**（0/3/0/0）⇒ 权威来源本身被独立验证。
- 13 个采样点 **9 处双向错位（偏高 5 / 偏低 4）** ⇒ 不是单向偏差，**不能加固定补偿**。
- `disable_stats=true` 把字段省略（返回 `null`），**不是正解**；面板只作趋势参考。
- 面板为何停留/跳变的内部机制未查明 ⇒ 不给「一定滞后 N 秒」这类定量结论。

### 22.3 调度执行器侧：三条独立的链

| 链 | 现场看到的 | 实测 | 判据 |
|:--|:--|:--|:--|
| 触发 | `/run` 回 `{"code":200}` | **10 ms** 返回，任务仍在 `sleep 6000 ms`，marker 尚未写 | 200 只证明「收下了」 |
| 结果上报 | 调度中心 0 条结果 / 挂「运行中」 | 桩返回 500 或直接断连接时，任务跑完、本地日志写好 | 结果靠异步回调，**没送到 ≠ 没执行** |
| 本地日志 | 有 `yyyy-MM-dd/<logId>.log` 且有业务行 | 失败任务写同样完整的日志，回执仍 200 | 成功/失败只认 `handleCode` |
| 补报 | 迟到的成功结果 | 恢复回调后补报 `handleCode=200 / logId=1004`，**任务没重跑** | 别误判成执行了两次 |

★ **断链的直接物证**：`logs/callbacklog/xxl-job-callback-*.log` —— 存在即说明「结果没送出去」，
而不是「结果没产生」。

### 22.4 三个落盘路径（现场取证直接按这个找）

```
xxl.job.executor.logpath/
├── yyyy-MM-dd/<logId>.log                       任务执行日志（成败都写）
├── callbacklog/xxl-job-callback-<epoch>.log       回调失败落盘（断链证据 + 补报来源）
└── gluesource/<jobId>_<glueUpdatetime>.<ext>    GLUE 脚本源码副本
```

`GLUE_SHELL` 实测：落盘文件 `#!/bin/bash` + `echo P5GLUE_MARKER`，与调度中心下发的
`glueSource` 逐字一致 ⇒ **判「脚本有没有被改」要取执行器这份物证**，不能只看调度中心版本记录。
★ **v2.10.14 收窄**：本条只对**脚本型** GlueType 成立；`GLUE_GROOVY`（非脚本型）与 BEAN 不落 `gluesource`（V-1159 / V-1160），且**有源码 ≠ 执行成功**（V-1158）。

### 22.5 边界

- 只在 RabbitMQ 3.9.27 / XXL-JOB 2.4.0 / Ubuntu 22.04.5 / 单机 localhost 实测。
- **本节记录的是 v2.10.13 当时的边界**（调度中心是最小 HTTP 桩，未跑 `xxl-job-admin` / 未装数据库）。
  ★ **v2.10.14 已起真 `xxl-job-admin` + MySQL 补齐 admin 状态机、`xxl_job_log` 表与失败重试**（V-1152~V-1157 / §二十三 23.1）。
- 断链在 v2.10.13 只测「桩 500」与「桩断连接」；★ **v2.10.14 已补真实网络分区 / 调度中心重启 / 回调超时**（V-1161~V-1163 / §二十三 23.3）。
- 未测 Kafka / RocketMQ / 镜像队列 / 持久化消息；★ **v2.10.14 已补 GLUE 六种真实枚举与 BEAN 模式**（V-1158~V-1160，且真实枚举**没有 `GLUE_JAVA`**）。
- 仍未测 `logretentiondays` 清理后的残留形态；marker 是实验注入的观测手段。


## 二十三、P5 平台侧（续）：真调度中心与 GLUE 家族（V-1152 ~ V-1163 / A546 A547）

> 实测：`xxl-job-admin 2.4.0` + MySQL 8.0.46 + 真实 `xxl-job-core 2.4.0` frameless 执行器；
> 以及最小 HTTP 桩下的六种真实 GlueType 与三类断链。均为 Ubuntu 22.04.5 单机。
> ★ 本版把 §22.5 自己写下的「不外推 admin」「未测真实断链 / GLUE 其它模式 / BEAN」逐条收掉。

### 23.1 调度中心侧：六种状态都不是执行状态

| 现场看到 | 会误判成 | 实际（实测） | 应该怎么做 |
|:--|:--|:--|:--|
| `trigger_code=500` 一条触发失败 | 执行器挂了 | `xxl_job_registry` 已有注册，但 `xxl_job_group.address_list` 仍 NULL；`trigger_msg` 写「执行器地址为空」；直连 `/run` 200 | 查 registry / address_list / 直连 `/run`，读 `trigger_msg` 全文 |
| `handle_code=0`「运行中」 | 任务还在跑 / 要重跑 | admin 停机期间任务已跑完、`callbacklog` 落盘；重启后同一 logId 补报改 200、条数 1→1 | 去执行器 `logpath` 找 `<logId>.log` 与 `callbacklog/` |
| 调度中心重启 | 历史记录没了（旧桩结论） | 真 admin 的 `xxl_job_log` **落 MySQL 不丢**；最小 HTTP 桩才内存清零 | 先判调度中心实现与存储面，别互相外推 |
| 一次操作出现 2 条日志 | 被点了两次 | `executorFailRetryCount=2` 自动重试；`alarm_status` 与 `handle_code` 是不同字段 | 读配置 + `trigger_msg` 触发类型 |
| 该任务 0 条日志 | 从没执行 | 官方 `/joblog/clearLog type=9` 清得掉 admin，清不掉执行器 `<logId>.log` | 两面独立取证，核清理/保留策略 |
| 本地有日志、中心没结果 | 等补报就好 | admin 里**不存在**该 logId 时补报永远补不出（等 34 s 仍 0 条） | 先确认 admin 有没有这个 logId |

### 23.2 真 admin 的落点（现场按这个找）

```
xxl_job_group.address_list       自动注册线程回填的地址（NULL 时触发必然 500）
xxl_job_registry                 执行器周期注册记录
xxl_job_log.trigger_code / handle_code / handle_msg / alarm_status
xxl_job_info.executor_fail_retry_count
执行器 logpath/<date>/<logId>.log、callbacklog/、markers（实验观测手段）
```

### 23.3 GLUE 家族：先分型，再找物证

| GlueType | 型 | `gluesource` | 实测回调 |
|:--|:--|:--|:--|
| `BEAN` | 非脚本 | **不落** | 200（任务确实执行） |
| `GLUE_GROOVY` | 非脚本（枚举名是 `GLUE_GROOVY`，**没有 `GLUE_JAVA`**） | **不落**，`/run` 500 `loadNewInstance error` | 无回调 |
| `GLUE_SHELL` / `GLUE_PYTHON` / `GLUE_PHP` / `GLUE_NODEJS` / `GLUE_POWERSHELL` | 脚本型 | **都落**，后缀 `.sh/.py/.php/.js/.ps1` 逐字等于 `GlueTypeEnum` | SHELL/PHP 200；PYTHON/NODEJS/POWERSHELL 500（`script exit value(-1)`，本机缺 `cmd` 运行时） |

★ **源码落盘 ≠ 执行成功**：`/run` 回执两种都是 200，只有回调 `handleCode`/`handleMsg` 与 `command -v <cmd>` 能定性。
★ **收窄 V-1151/K4**：「GLUE 有源码落盘副本」只对脚本型成立。

### 23.4 三类真实断链（与 §22.3 的桩断链同族）

| 形态 | 调度中心侧 | 执行器本地 | 恢复后 |
|:--|:--|:--|:--|
| 网络分区（`iptables OUTPUT DROP`） | 回调 **0 条** | 任务跑完 + `callbacklog` 落盘 | 补报同一 logId 200，任务不重跑 |
| 桩重启（内存态） | 历史回调 **0 条** | — | 执行器**重新注册** 1 次；记录不会自己回来 |
| 回调慢响应（9 s 后才回 200） | 最终记 **200** | **记失败并落 `callbacklog`** | 两面同时为真，按时间戳对齐 |

### 23.5 边界

- 只在 XXL-JOB 2.4.0 / `xxl-job-admin` 2.7.9 / MySQL 8.0.46 / frameless 执行器 / Java 11 / Ubuntu 22.04.5 / 单机实测。
- `GLUE_GROOVY` 用的是故意不符合 `IJobHandler` 的样例；未验证合法 Groovy handler 成功执行时是否另有落盘。
- 未安装缺失运行时验证「装了就成功」；**v2.10.15 已补 admin 集群 / 其它调度平台 / 真实邮件告警投递（§二十四）**；仍未测 `xxl_job_log_report` 口径。
- 网络分区是单机 loopback 上的 `iptables`，**跨主机分区已于 v2.10.15 补测（V-1174~V-1177，§二十四）**；桩重启不是真 admin 重启。
- Kafka / RocketMQ **单机 broker 侧已于 v2.10.16 实测（V-1178~V-1189，§二十五）**；**Kafka 多副本 / ISR / unclean 与 RocketMQ 主从已于 v2.10.17 实测（V-1190~V-1209，§二十六）**；**DLedger / `enableControllerMode` 与 RabbitMQ quorum / 镜像队列已于 v2.10.18 实测（`V-1210~V-1224`，§二十七·§二十八）**，但**仍未覆盖：RabbitMQ 未同步 mirror 被提升后的数据丢弃、quorum 5 副本、消费者侧全链、跨主机部署**，不许外推。

## 附：能力映射（表 A）

## 二十四、admin 集群 / 告警投递 / Quartz / 跨主机分区（2026-11-06 · v2.10.15 · V-1164~V-1177）

### 24.1 告警状态机不是投递凭证

`alarm_status` 是 `0 → -1 → 2/3` 的流程状态：`alarmEmail` 为空时 `doAlarm` 直接返回 true ⇒ **状态 2、零邮件**；SMTP 断链置 3 且**恢复不补发**（`findFailJobLogIds` 只扫 0）；持锁节点被 SIGKILL 后状态**永久 -1**，另一节点也不接手。⇒ 查投递去 MTA 侧，看到 -1 按「告警永久丢失」人工补发；两节点靠 CAS 只投一封，别按节点数乘。

### 24.2 集群下「谁触发的」不在日志表里

双 admin 共享 DB 时，从 B 触发的任务 A 的日志页同样可见，而 `xxl_job_log` 没有来源字段 ⇒ 归因要查各 admin 访问日志与 `trigger_msg` 触发类型。告警邮件正文（MIME 解码后）只有 `Alarm Job LogId=`，参数与结果要按 logId 回 DB 对齐。

### 24.3 另一类调度平台（Quartz RAMJobStore）

重启后调度状态清零但 marker 仍在（与 V-1154 真 admin 落库相反，不许外推）；默认零 JobListener / 零历史文件 ⇒ 「0 条记录」≠「没跑」。misfire 补发是一串时间戳阶梯（`fireTime` 与 `scheduledFireTime` 分离），`EXECUTED` 只给本实例总数 ⇒ 时间线要靠外部 marker / 插件历史。

### 24.4 真跨主机分区：两面独立取证

只拦回调端口时中心 `handle_code=0`，另一主机已执行并落 marker / `callbacklog`；恢复后**同一 logId 补报 200、日志不增**。手动录入地址（`address_type=1`）时 `xxl_job_registry` 0 条但执行器可用 ⇒ 查执行器面要看 `address_list`。同一 epoch 两面本地字符串可差 8 小时（VM3 UTC / 宿主 GMT+8）⇒ 先归一化到 UTC 再关联。

### 24.5 边界

单机双 admin（非跨主机集群）；自写最小 SMTP sink；Quartz 只测 RAMJobStore；只测回调方向分区一种。**未测**：MQ 集群、跨主机 admin 集群、真实 MTA、CG 第二步；**Kafka / RocketMQ broker 侧已于 v2.10.16 补测（§二十五）**；Windows 容器明确不做。

## 二十五、Kafka / RocketMQ broker 侧（2026-11-06 · v2.10.16 · V-1178~V-1189）

### 25.1 三族 MQ 的「发送成功」语义完全不同

RabbitMQ 无 confirm 时静默丢弃、Kafka `acks=0` 只写进本机 TCP 缓冲（`offset=-1`）、RocketMQ `SEND_OK` 带 broker 生成的 `msgId`。Kafka `acks=0` 的三种结局已实测分开：进程死（RST）抛 `TimeoutException: Expiring 1 record(s)`；链路丢包但 TCP 未断时**报成功、恢复后经重传补达**（段文件 99 B→390 B）；DROP 期间杀 broker 才真丢。⇒ 生产端返回值与「是否/何时到达」解耦，判投递只能看 broker 侧。

### 25.2 Kafka：消费不删、位点不等于处理、日志不记消息体

消费完 8 条后 `LED` 仍 8、段文件 848 B、消息体命中 8 次，新 group 可全量重读（与 RabbitMQ 队列相反）。一次 `poll` 返回整批，`commitSync()` 一次提交整批位点 ⇒ 未处理的消息永不重投。`server.log` 436 行 0 处含消息体。`auto.create.topics.enable=true` 让打错 topic 名也 `SEND_OK` 并自动建 topic ⇒「发送成功 + 消费 0 条」先核名字。默认保留期 7 天，改 60 s 后 110 s 内不可消费，**段文件被截成 0 字节但文件仍在**（`ls` 有文件 ≠ 有内容）。

### 25.3 装配期三件事会造出假零（写给下一位自己拼中间件的人）

Kafka 不加 `-Dlog4j.configuration` 就**完全不写日志** ⇒「日志 0 命中」是假零，必须先拿到阳性对照行数；`netty-all 4.1.65` 与 split `4.1.94` 混装抛 `NoSuchMethodError: ReferenceCountUpdater.setInitialValue`，而**症状表现为「send request to namesrv failed」**；JDK 17 抛 `IllegalAccessError: sun.nio.ch.DirectBuffer`，换 JDK 11 解决。

### 25.4 RocketMQ：SEND_OK 有凭证、失败重投留原文、Diff=0 只表示 offset 追上

`SEND_OK` + `msgId` + `queue` 是 broker 侧凭证；换新 group 仍拿到全部消息，commitlog 命中 16 次，`fileReservedTime=48` 小时才回收；失败重投 `reconsume=1` 且 `body` 原文一致，`%RETRY%<group>` 在 `topicList` 可见；`consumerProgress` 的 `Diff Total=0` 只表示位点追上，同时刻 commitlog 仍在；commitlog **1 GiB 预分配 / 实际 8 KiB**（稀疏）⇒ `ls` 看 1 GiB ≠ 1 GiB 消息。

### 25.5 边界

单机 localhost；Kafka KRaft 单节点 `replication.factor=1`；RocketMQ 单 master / `ASYNC_FLUSH`。**未覆盖**：同步刷盘、事务/延时消息、真实丢包网络下的 acks 语义、`consumerProgress` 消费卡住时的口径、`%DLQ%` 回灌；**Kafka 多副本 / ISR / unclean 与 RocketMQ 主从已于 v2.10.17 补测（§二十六）**；**DLedger / `enableControllerMode` 与 RabbitMQ quorum / 镜像队列已于 v2.10.18 补测（§二十七·§二十八）**；CG 第二步；Windows 容器明确不做。

## 二十六、Kafka 多副本与 RocketMQ 主从（2026-11-06 · v2.10.17 · V-1190~V-1209）

### 26.1 Kafka：ISR 会撒谎，`acks=all` 只管 `min.insync`

合并模式（`process.roles=broker,controller`）杀掉 2 个节点，打掉的其实是 **controller quorum**：元数据面冻结，ISR 在 103.8 s 内 18 次采样全部停在 3，而同刻 `NODES` 只剩 1。⇒ **ISR 必须与 `NODES`、副本目录三面对**。`min.insync.replicas` 不足时 broker **不拒绝只挂起**，45 s 后报 `Expiring 1 record(s) 45001 ms`，**没有** `NotEnoughReplicasException`；同刻 `acks=1` 成功即可证明「集群活着、只是冗余不足」。`acks=all` 的强度由 `min.insync.replicas` 决定：`min=1` 时 `replicas=3 isrN=1` 也算成功。ISR 收缩有窗口（12.2 / 10.0 s，由 `replica.lag.time.max.ms` 决定），不是瞬时。

### 26.2 Kafka：`unclean` 在 KRaft 不生效，别按配置推断数据丢没丢

三 broker 都写 `unclean.leader.election.enable=true` 并重启后，ISR 只剩已死副本时分区的 `leader` 仍是 -1，落后副本**始终没上台**，LED 5→5 没退，恢复后 5 条齐全；broker/controller 日志 `grep -aiE unclean` **0 行**；130 个 jar 里**没有** `LeaderElectionCommand` ⇒ 手动路径也不通。而 `leader=-1` 本身只表示暂时没有可写 leader：恢复原 leader 后 LED 仍完整 ⇒ **不要把它当丢数据**。多副本也不改变「消费不删」；三副本 `du` 差 56 B 是索引文件，不是不一致。

### 26.3 RocketMQ 主从：`SEND_OK` 不代表有副本

`brokerRole=SYNC_MASTER` / `syncFlushTimeout=5000` 都用 `getBrokerConfig` 读回确认过。副本 `SIGKILL`（连接断）与 `SIGSTOP`（进程冻住、RPC 超时、HA `conn=1`、传输速率 0）两种形态下，发送都是 **3~5 ms `SEND_OK`**；冻结时 4 条发完 master 侧 `diff` 涨 **896 B** 未被 ack。⇒ **判冗余只能看 HA 面**（`slaveAckOffset` / `diff` / `inSyncSlaveNums`）。副本冻结后 HA 连接 **21.7 s** 才掉（4.4/8.7/13.0/17.3 s 采样均 `conn=1`）⇒「副本还连着」只有约 22 秒有效期。缺副本期间**不会**出现 `FLUSH_SLAVE_TIMEOUT` / `SLAVE_NOT_AVAILABLE`（日志 0 命中），别等这两个状态。

### 26.4 ★ RocketMQ：主节点两种死法，两套完全不同的现场

同一条 `produce`、同一个 topic，只改死法：

| | `SIGKILL`（有 FIN/RST） | `SIGSTOP`（无 FIN，假死） |
|---|---|---|
| namesrv 路由 `id=0` | **≤3 s 剔除**（channel close 驱动） | **保留到 t=130 s**（`brokerLiveMaxIdleTimeMillis` 空闲扫描） |
| 写失败报文 | `No route info of this topic: <T>`（**极像 topic 不存在**） | `RemotingTooMuchRequestException: sendDefaultImpl call timeout`（20 026 ms） |
| 新消费组读 | **读到 22 条**（自动退到 slave） | **got=0 卡住** |
| `consumerProgress` | 正常出数（也退到 slave） | `RemotingTimeoutException … timeout, 14996(ms)` |

★ 最危险的是第三行：master 从路由里消失后，客户端 `findBrokerAddressInSubscribe(..., MASTER_ID, false)` 会**退到表里任意 brokerId**，于是**消费照跑、控制台有数、只有写失败**。反过来，master 还在路由里但不应答时，消费会卡死而不是降级 —— 两种行为差别只在「路由表里还有没有那个死地址」。

### 26.5 RocketMQ：重投是阶梯，`%DLQ%` 的闸门在客户端

重投间隔随 `reconsumeTimes` 递增：实测 **10.1 / 30.0 / 60.1 / 120.1 s**，即 `delayLevel = reconsumeTimes + 3`，5 次投递累计 220 s。`%DLQ%` 的触发闸门在**客户端** `setMaxReconsumeTimes(N)`：broker 侧 `retryMaxTimes=0`（`gconf` 读回确认生效）下重投 5 次、220 s，`%DLQ%` **始终没创建**；客户端设 0 时**第 1 次失败即进** `%DLQ%<group>`。默认 `-1` ⇒ **永不进 DLQ**，消息在 `%RETRY%` 里指数延迟无限循环 ——看到 `%RETRY%` 堆积而 `%DLQ%` 空，不是异常而是默认行为。

### 26.6 边界

Kafka：3 副本 1 分区为主；`replica.lag.time.max.ms` 调到 10000（默认 30000）以缩短测量窗口，**收缩时间不能直接外推到默认配置**；未测 5 副本、多分区再均衡、`reassignment`、事务消息多副本、ELR（KIP-966）。RocketMQ：**同机三进程**（非跨主机），HA 走 loopback；**未测 DLedger / `enableControllerMode`（自动主备切换）**、跨主机网络分区（用 `SIGSTOP` 模拟无 FIN，内核仍会 ACK TCP 层，**不等价于网络黑洞**）、`%DLQ%` 回灌。**没拿到 `FLUSH_SLAVE_TIMEOUT` 的触发条件**、**没定位 `retryMaxTimes` 的真实作用** —— 只写「没试出来」，不断言「不存在」。Windows 容器明确不做。

---

## 二十七、RocketMQ 自动主备切换（controller mode / DLedger）（2026-11-06 · v2.10.18 · V-1210~V-1217）

> 入包依据：`_实验_P5_MQ4_自动切换_20261106.md`（V-1210 ~ V-1217）。本轮把 v2.10.17 自己写下的
> 「DLedger / `enableControllerMode` 未测」这条边界收掉。

### 27.1 装配三坑（踩过才写）

| 坑 | 现象 | 实情 |
|:--|:--|:--|
| `controllerDLegerPeers` 分隔符 | 报 `StringIndexOutOfBoundsException: -1` | 必须 `-` 分隔：`n0-127.0.0.1:19866`；反汇编 `initSelfAddress` 确认按 `;` 拆项、按 `-` 拆 id/addr |
| controller 对 broker 的服务端口 | 照文档配 `controllerAddr=...:19876`，每 2 s 刷 `Failed to init controller metadata` | `ControllerStartup` 里 `sipush 19876` 是**死代码**：`getRemotingServer()` 委托 `dLedgerServer`，实际收在 **DLedger RPC 端口**（本例 19866）。判服务在哪只认 `ss` + 反汇编委托链 |
| 同机多 controller | 起第二个就失败 | 19876 是字节码常量 ⇒ 同机只能单节点 controller（quorum=1）；controller 自身 HA 本轮未测 |

### 27.2 三个必须分开的量

1. **broker 侧可写**（≤1.2 s，新客户端首条 `SEND_OK`）
2. **老客户端恢复**（默认 25.9 s / 130 条失败 —— 由 `pollNameServerInterval=30 s` 决定）
3. **客户端报错形态**（`SIGKILL` ⇒ `connect failed` 2 ms；`SIGSTOP` ⇒ `wait response 3000ms` 每条卡 3 s）

★ 报「切换耗时」时三个都要报；只报第 1 个会得出「切换很快、业务没问题」的错误印象。

### 27.3 DLedger 与 controller 的差别

- DLedger：`enableDLegerCommitLog=true` + `dLegerGroup` / `dLegerPeers` / `dLegerSelfId`，leader 选举 **7.1 s**、term 加一、**零丢失**（377 = 10+362+5）。
- 失败指纹：DLedger ⇒ `No route info of this topic`（namesrv 上没有 master 记录）；controller ⇒ `connect failed`。
- 两者都会让旧主回归时**自动降 SLAVE**，`enableElectUncleanMaster=false` 下未观察到双主。

### 27.4 未测边界

controller 自身 HA · `enableElectUncleanMaster=true` 脑裂 · 跨主机部署 · DLedger 在 `SYNC_MASTER` 下对**未 ack** 消息的落盘边界 · 5.x gRPC 客户端。

---

## 二十八、RabbitMQ quorum queue 与 classic 镜像（2026-11-06 · v2.10.18 · V-1218~V-1224）

> 入包依据：`_实验_P5_MQ5_RabbitMQ镜像与法定人数_20261106.md`（V-1218 ~ V-1224）。
> 本轮把 v2.10.17 写下的「RabbitMQ 镜像队列 / quorum queue 未测」这条边界收掉。

### 28.1 判「同步了没有」用两套字段，不能互套

| 队列类型 | 判据 | 达到什么算「有副本」 |
|:--|:--|:--|
| **quorum** | `rabbitmq-queues quorum_status <q>` ⇒ 每节点 `Raft State` / `Log Index` / `Commit Index` / `Term` | 三节点 `Log/Commit Index` 一致 |
| **classic 镜像** | `list_queues pid slave_pids synchronised_slave_pids` | `synchronised_slave_pids` 有 2 个 |

★ `synchronised_slave_pids` 为空**既可能是「没镜像」也可能是「正在同步」**，必须与 `slave_pids` 一起看。
★ 3.9 的镜像队列默认 `ha-sync-mode=manual`，要显式改成 `automatic` 才会有两个已同步 mirror。

### 28.2 ★ 少数派下两族是完全相反的行为

| 同一故障（3 副本杀到剩 1 台） | quorum queue | classic 镜像 |
|:--|:--|:--|
| 发布 | **挂起 49 142 ms**（不报错、不 NACK、不放行） | **照常成功，2522 条 0 失败** |
| 少数派期间计数 | **读不到**（空载对照 10/10 `None`） | **读得到**（586→1650 递增） |
| 恢复后数据 | 守恒（486 = 48+438） | 守恒（2570 = 48+2522） |
| 本质 | 宁可挂住也不让少数派改写 | 没有多数派概念，那台就是唯一真相 |

★ **「零失败」不等于「可用」**：quorum 的现场是**生产者静默卡死**，没有 `socket_timeout` / 心跳的生产者会永远挂住且不报错。
★ 判 quorum 是否可服务要看**单条延迟分布的上尾**，不能只看失败计数。
★ **故障窗口内的面板读数默认不可用**：必须用空载对照组（发布者进程数断言 = 0）先证明「读数读不到」，再用「客户端侧 + 终态计数」两条独立链互证。

### 28.3 客户端连接位置决定故障感知

- 客户端连**非 leader/master**：quorum 2456 条零失败零断连（迁移 563 ms）；classic 2449 / 2522 条零失败 ⇒ **完全无感**。
- 客户端连**就是 leader**：327 条（326 ok）但**连接失败 418 次**，单条失败 p50 仅 **6 ms**（快失败）。
- ⇒ 做切换实验必须先报「客户端连在哪台」；生产上把客户端连到非 leader 是**便宜的可用性提升**。

### 28.4 探针必须先标定（本条线的核心方法学）

AMQP 的「成功」语义容易误判，标定四项（`_mq5_cal.py`）：

| 项 | 实测 |
|:--|:--|
| confirm **关** | `basic_publish` 返回 `None`，消息**仍落地** |
| confirm **开** | 成功**也返回 `None`**（pika 1.2.0，**不是 `True`**） |
| confirm 开 + `mandatory` + 不存在的队列 | 抛 **`UnroutableError`** ← 唯一可靠反向自检 |
| 连发 10 条 | mgmt `messages` = `basic_get` 实取 |

★ 只记 `str(ex)` 会丢掉指纹：`AMQPConnectionError` 的 `str()` 是**空串**，真因在 `args[0]`（`ConnectionRefusedError(111)`）。

### 28.5 未测边界

**未同步 mirror 被提升后的数据丢弃**（classic 最危险处）· quorum 5 副本 / `x-quorum-initial-group-size` / classic→quorum 迁移 · **消费者侧全链**（`basic_ack` / prefetch / 重投 / 死信）· 跨主机部署（本轮全同机 loopback）· 3.9 deprecation 告警文本。

---

## 二十九、凭据内存取证与中间虚拟化层的能力判定

> 入包依据：`_实验_CG第二步_WSL2KVM嵌套_20261106.md`（V-1225 ~ V-1232）。
> 本节两条主线：**① dump 拿到了但读错**（29.1~29.4）；**② 想在虚机里验 CG，卡在哪一层**（29.5~29.7）。

### 29.1 「dump 成功」不等于「dump 完整」

| 采集方式 | 产物 | MDMP 头 | 流数 | 能搜到凭据吗 |
|:--|--:|:--|:--:|:--|
| `rundll32 comsvcs.dll, MiniDump <pid> <file> full` | **176,860 B** | `Flags=0x00200000` | 11 | **0 处**（连 `lsass.exe` 都搜不到） |
| `MiniDumpWriteDump(..., MiniDumpWithFullMemory=0x2, ...)` | **148,365,520 B** | 含 `0x2` | — | 3 处 NTLM |

★ 判据是**产物形态**——文件大小（LSASS 全内存是百 MB 级）＋ MDMP 头 `Flags` 是否含 `0x2`，
**不是**退出码、不是命令回显、不是「文件存在」。

### 29.2 ★★ 「dump 里没有凭据」的分母是登录方式

| 组 | 登录方式 | dump 大小 | `SELFTEST(lsass.exe)` | NTLM 命中 | 明文 |
|:--|:--|--:|:--:|:--:|:--:|
| A（无效对照） | 仅 WinRM（网络登录） | 148,365,520 B | 5 | **0** | 0 |
| B（有效对照） | 控制台交互登录 | 148,469,679 B | 5 | **3** | 0 |

命中偏移：**37,433,743 / 37,433,759 / 37,433,775**（间距 **16 字节**）。
★ 报「未提取到凭据」时**必须同时报「取证时是否存在交互登录会话」**，否则结论不可用。
★ 远程管理通道（WinRM / SMB）**不会**把可提取凭据留在 LSASS。

### 29.3 「搜不到明文」是反向假阴性

两组（**含有效对照**）明文命中都是 0：`WDigest\UseLogonCredential` 默认关闭，LSASS 不留明文。
⇒ 「搜不到明文」既可能没缓存、也可能保护生效，**两者不可区分**，不能支持任何一方。
要判明文缓存先读那个注册表值。

### 29.4 搜索器必须先自检

`[Array]::IndexOf` 对 148 MB 的 `byte[]` **静默返回 0**，连 `lsass.exe` 都搜不到——
现象与「dump 里真的没有」完全同形。⇒ 搜索逻辑改 C# 编译执行，并把
**已知串命中数写成硬断言**（`SELFTEST(lsass.exe)=0 ⇒ exit 6`），不产出结论。

### 29.5 ★ 端口转发下的「端口通」是假阳性

端口转发（QEMU slirp `hostfwd`、`ssh -L`、`socat`、nginx `stream`、`kubectl port-forward`）
**先在本机 listen 并 accept，再去连后端**；后端不可达时 accept 已经发生过。

| 证据层 | 能当证据吗 |
|:--|:--|
| `nc -z` / `/dev/tcp` / `Test-NetConnection` / `ss -ltn` | ❌ 只证明转发器在监听 |
| **应用层应答**（HTTP 状态码、SMB 协商、协议 banner） | ✅ 唯一可用判据 |

★ 实测：WinRM 活着时裸 HTTP 请求回 **`405`**；**没有任何字节回来**就是后端没起
（14 次采样 `ACCEPT_NO_BYTES`）。

### 29.6 中间虚拟化层的 CG 硬件门

| WMI 属性 | VMware | **QEMU/KVM（`-accel kvm -cpu host`）** |
|:--|:--:|:--:|
| `VMMonitorModeExtensions` | **False** | **True** |
| `SecondLevelAddressTranslationExtensions` | **False** | **True** |
| `AvailableSecurityProperties` | `4,5,6` | **`1,5`** |
| `VirtualizationBasedSecurityStatus` / `LsaIso` | 0 / 无 | 0 / 无 |

★ 开 CG 前先读这两个属性；**任一项 False 就判定这条路开不了**，不必再改注册表试探。
★ `AvailableSecurityProperties` 的集合**随 hypervisor 变**，不是跨平台常量。

### 29.7 排查「UEFI 起不来」的顺序

1. **先看 ESP 里 `\EFI\BOOT\BOOTX64.EFI` 在不在** —— Windows 会同时放两份相同的引导器
   （与 `\EFI\Microsoft\Boot\bootmgfw.efi` **字节相同**，sha256 `c637ff8e…`），空 NVRAM 走回退路径即可自举，
   屏幕会显示 `BdsDxe: starting Boot0002`。
2. 再看 NVRAM / BCD。
3. 两者都正常，才去看固件与虚拟化层。

★ `0xc0000189` 的报错文案「blocked until reboot」是通用模板，**重启无效**；先确认它要求的能力项
（TPM / Secure Boot）在不在，补 TPM 后该错误消失。

### 29.8 未测边界

CG **真开启后**哪几条取证路径失效（**仍空白**——本环境九组对照都没能把 guest 启动到可管理状态）·
HVCI · `RunAsPPL` · `WDigest` 显式开启场景 · 其他 Windows 版本上 `comsvcs` 是否同样退化为 triage ·
SYN-proxy 型中间设备下的端口假阳性。

---

## 三十、RabbitMQ classic 镜像：未同步 mirror 提升的两种结局

> 入包依据：`_实验_P5_MQ6_未同步mirror提升_20261106.md`（V-1233 ~ V-1237）。
> 口径来自 RabbitMQ 官方文档 Classic Queue Mirroring 一节（域名 rabbitmq.com · 3.13 路径）。
> 本轮把 v2.10.18 自己写下的「未同步 mirror 被提升后的数据丢弃（classic 最危险处，未测）」这条边界收掉。

### 30.1 两个参数的默认值不一样（这是机制本身）

| 参数 | 默认值 | 行为 |
|:--|:--|:--|
| `ha-promote-on-shutdown` | **`when-synced`** | **受控**关闭（`rabbitmqctl stop` / 关机）时**拒绝**提升未同步 mirror，整个队列关闭 |
| `ha-promote-on-failure` | **`always`** | **非受控**关闭（crash / 网络中断）**仍会**提升未同步 mirror ⇒ 数据丢失 |

★ 只记「master 挂了」无法判断结局——必须同时知道**怎么挂的**和**这两个键的值**。

### 30.2 2×2 实测矩阵（同队列、同消息量、只改一个变量）

| | 受控 stop | 崩溃 SIGKILL |
|:--|:--|:--|
| **默认参数** | **不提升 ⇒ 队列不可用**（30 s 无 leader，`404 NOT_FOUND`） | **提升 ⇒ 300 条全丢** |
| **改参数** | `shutdown=always` ⇒ **提升 ⇒ 300 条全丢** | `failure=when-synced` ⇒ **不提升 ⇒ 不可用** |

### 30.3 ★★ 两种失败形态，现场判读完全相反

| 形态 | 表面 | 实际 |
|:--|:--|:--|
| **提升**（未同步） | 新 leader 就位、队列可用、客户端连得上、`list_queues` 正常 | **消息静默消失**，无日志、无告警；发布侧 confirm 仍然全成功 |
| **不提升** | 队列在存活节点查不到、操作超时、客户端报错 | 数据仍在磁盘，**恢复 leader 即可**（受控关闭的保护动作） |

★ 结论：**看到「队列不可用」不要急着说数据丢了**；**看到「队列正常但消息对不上」才是真丢**。
★ 判冗余的唯一可靠字段是 `synchronised_slave_pids`（3.11+ 为 `synchronised_mirror_pids`）：
  为空即「未同步」，此时任何提升都带数据缺口。**发布成功在这条链上完全看不出来**
  （与 v2.10.17「`SEND_OK` 不代表有副本」同型）。

### 30.4 ★ 造「未同步」的正确顺序

**空队列加 mirror 会瞬间同步**——没有内容需要同步，`synchronised_slave_pids` 立刻有值。
实测：`ha-sync-mode=manual` + 空队列 ⇒ `synced=2`（假未同步）；用它测「未同步提升」会得到
**零丢失的假结论**。

正确顺序：**声明队列 → 灌入存量数据 → 再加 policy**（`ha-sync-mode=manual`）⇒ `synced=0`。
★ 加完 policy 后**必须断言 `synced==0` 才继续**，否则拒跑。

### 30.5 已同步基线（对照）

`synced=2` 的队列杀 leader：**2.5 s** 内新 leader 就位（mq1 → mq3），300 条零丢失。
没有这一臂，任何「丢了多少」的数字都不可信。

### 30.6 未测边界

跨主机部署 · **网络分区**（`net_ticktime` / `prevent_overlapping_partitions`）· 跨主机 ·
`ha-sync-batch-size` / `mirroring_sync_max_throughput` 调参 ·
**mirror rejoin 时丢弃本地内容丢多少**（只观察到 rejoin 后重新同步，未量化）· 3.11+ 字段名差异。

---

## 三十一、P5 第八线：消费侧全链与副本一致性三题

> 入包依据：`_实验_P5_MQ7_消费者侧全链_20261106.md` · `_实验_P5_M7_mirror_rejoin量化_20261106.md` ·
> `_实验_P5_M4_quorum5副本与多数派_20261107.md` · `<维护侧实验记录>`
> （V-1238 ~ V-1247）。口径来自 RabbitMQ 官方文档 confirms / nack / dlx / quorum-queues 各节与
> RocketMQ 官方文档「主备自动切换模式部署」（域名 rabbitmq.com / rocketmq.apache.org，本包不收外链）。
> 本轮把 v2.10.20 自己写下的四条边界收掉：**消费者侧全链** · **mirror rejoin 丢多少** ·
> **quorum 5 副本** · **`enableElectUncleanMaster` 脑裂**。

### 31.1 消费侧：先标定探针，再谈判据（RabbitMQ 3.9.27 / pika 1.4.4）

★ pika 1.2.0 与 **1.4.4** 一样，`confirm_delivery()` 之后 `basic_publish` 返回 `NoneType:None`。
判发布成功**只能靠是否抛异常**；按返回值判会把真 ack 全判成失败。反向自检只有
`mandatory=True` + 不存在的队列 ⇒ `UnroutableError`。7/7 标定通过后才允许进实验臂。

| 臂 | 配置 | 实测 |
|:--|:--|:--|
| A | prefetch=1 + 逐条 `basic_ack` | 50 发 / 50 ack / 终态 0,0,0 · 守恒 PASS |
| B | 取 50 条全不 ack，直接 close | 断连前 50/0/50 → 断连后 50/50/0 → 重连 50/50，**逐条 redelivered=True** |
| C1 / C0 | `basic_get` + prefetch=1 / 0 | **都取满 50 条**，`unacked=50` |
| P1 / P0 | `basic_consume` + prefetch=1 / 0 | 回调 1 条 / 20 条 |
| DR / DN | quorum `delivery-limit=3`，reject / nack ×8 | `x-delivery-count` 都 0→1→2→3，DLQ=1 |
| EREJECT / ENACK | `requeue=False` | DLQ=1，`x-death.reason=rejected` |
| ETTL | `expiration=1000` | DLQ=1，`reason=expired`，带 `original-expiration=1000` |
| EMAXLEN | `x-max-length=5` 发 8 条 | 原队列留 5，**DLQ=3**，`reason=maxlen` |

**三条硬结论**：

1. **`prefetch` 的作用域取决于消费方式** —— 只约束 push consumer（`basic.consume`），
   对轮询式 `basic_get` 完全无效。现场「设了 prefetch=1，消费者还是一口气拉走全部」先查用的是哪种 API，
   **不要据此判定配置没生效**。
2. **连接 / 通道关闭 = 隐式全量重投**。消费者崩后「消息数没变」**不代表没处理过**；
   `redelivered` 标志和 `unacked` 瞬时值才是那次处理的痕迹；`messages` 在 unacked 期间**本来就不下降**。
3. **`x-death` 是死信唯一溯源链**：`count / reason / queue / time(UTC) / exchange / routing-keys`。
   DLQ 突增且 reason 全是 `maxlen` ⇒ 方向是**队列容量 / 消费停滞**（批量死信），不是投毒。

★ **版本差异（不得套用）**：4.x 文档写「`basic.reject` 递增 delivery-count、`basic.nack` 不递增」，
本机 3.9.27 实测**两者都递增、轨迹完全相同**，连 `x-death.reason` 都同记 `rejected`。
⇒ 跨版本判据必须带版本戳（与「生成物表头带版本号」同型）。

### 31.2 mirror rejoin：丢多少、重传多少（J0 基线 / J1 rejoin）

| 环节 | J0 | J1 |
|:--|:--|:--|
| 灌 300 后 | 300 / mirrors=2 / synced=2 | 同左 |
| 停 n3 | — | `running` 3→2（0.7 s 断言 PASS） |
| 再灌 200 | ok=200，500/2/2 | ok=200，500/**1**/**1** |
| 重启 n3 | — | `running`=3（14.5 s），rejoin 后 500/2/2 |
| 消费 | 500 / 500 / **dup=0** | 500 / 500 / **dup=0** |
| **本地过期副本回流** | — | **0 条**（300 条整份丢弃） |

三条独立证据链：① 守恒 + 重复数（无一条重复 ⇒ 没回流）；
② leader 日志 `Synchronising: 500 messages to synchronise` + `batch size: 4096`
（**全量 500，不是增量 200**）；③ n3 日志 `Adding mirror on node ...` + `synced` 1→2。

⇒ **同步量 = 队列全长，不等于宕机期间增量**；大队列回归要按全长预估同步流量。
与第六线 B 臂对照：**「未同步 mirror 被提升」是静默丢业务消息；「rejoin 丢弃本地副本」是正常的一致性修复**，
两者不丢业务消息的方向相反，别混成一类。

### 31.3 quorum 副本数：节点数 ≠ 副本数，少数派是比例不是台数

| 臂 | 集群节点 | group-size | `quorum_status` 成员 | 杀 2 台后 |
|:--|:--|:--|:--|:--|
| D | 5 | 不设（默认） | **3** | — |
| Q5 | 5 | 显式 5 | **5** | 3/5 仍为多数派 ⇒ 发布 100/100 **0.34 s**，消费 200=200、dup=0 |
| 第五线 V-1218 | 3 | 默认 3 | 3 | 1/3 失去多数派 ⇒ 发布**静默挂起 49 142 ms**，438 ok / **0 失败** |

★ 官方文档：`x-quorum-initial-group-size` 默认 3；**加节点不会自动扩副本**，
要 5 副本必须显式设置或 `grow/add_member`。判冗余只认 `quorum_status` 成员列表。
★ 「发布零失败」**既可能是 3/5 健康，也可能是 1/3 已挂死** ⇒ 唯一可信的链是
消费守恒 + 成员数，不是发布日志（与 V-1218 同一条母判据）。

### 31.4 `enableElectUncleanMaster`：一个开关，两种完全不同的事故

官方文档：该参数控制「是否可以从 SyncStateSet **以外**选举 Master」；为 true 时
**可能选到数据落后的副本为主并丢失消息**，默认 false。

故障注入（两臂完全一致）：slave `SIGSTOP` 移出 SyncStateSet → master 独写 30 条全部 `SEND_OK`
（broker 日志 `Notify the syncStateSet has been changed into [1]`）→ 同刻 `SIGKILL` master + `SIGCONT` slave。

| 臂 | 开关 | 故障后写入 | 消费读数 | 定性 |
|:--|:--|:--|:--|:--|
| A | `false`（默认） | **0/3**，`MQClientException: No route info of this topic` | got=0 | **拒绝选主 ⇒ 无主、读写不可用**，数据仍在磁盘 |
| B | `true` | **3/3 成功** + `Broker role change from SLAVE to SYNC_MASTER` | 独写 30 条三轮只见 **14 / 2 / 19 条**（复验轮换组 2→19 不一致） | **选到落后副本 ⇒ 能写但数据不完整，定量丢失量未测** |

★ ★ **A 臂的 `got=0` 只说明「读不到（无主）」，不等于「数据丢了」** ——
实验脚本曾机械地打印「30 条丢失」，属自造假数据，已作废。
★ **B 臂不是「全丢」而是「部分不可见」，而且这个数不能只采一次**：两轮实验三次消费分别见到
14 / 2 / 19 条；**复验轮内部**首次消费 2 条（got=5）、换消费组复验 19 条（got=42），
两次不一致 ⇒ 消费探针在恢复窗口内**没有被标定**，单次读数不能当「丢了多少」。
⇒ 能站住的只有两条：① 三轮读数**都不足 30**，即「能写 ≠ 数据完整」；
② **定量丢失量标为未测**，不写任何固定数字。现场必须等集群稳定后多次按消息前缀做消费守恒，
不能只测「能不能写」。`SEND_OK` 只证明当时 master 收下了，不证明新主有副本。
★ 这是本轮**又一次自造假数据**：脚本首轮曾把 `n_div==0` 机械写成「30 条丢失」，
又把首轮 14 条当成可写进判据的固定丢失量，均已作废（与「检查器自己也要被检查」同型）。

### 31.5 未测边界

RocketMQ `%DLQ%` 回灌 · 多消费者 / 多 channel 的 prefetch 分配 · `consumer_timeout` 重投 ·
quorum `delivery-limit` 默认值 20 · 4.x / 3.11+ 字段名（`mirror_pids`）·
`ha-sync-mode=manual` 的 rejoin · `ha-sync-batch-size` / `mirroring_sync_max_throughput` 调参对照 ·
classic→quorum 迁移 · quorum 5 副本杀 3 台 · **controller 自身 HA**（内嵌 NameServer 三副本路线已判定可行，未实测）·
RabbitMQ 网络分区（`net_ticktime` / `prevent_overlapping_partitions`）· **跨主机部署**（本轮仍全部同机 loopback）。

---

## 三十二、P5 第九线：定量补测与 controller 自身 HA

> 入包依据：`_实验_P5_M6_定量补测_20261107.md` · `_实验_P5_M5_controller内嵌HA_20261107.md`
> （V-1248 ~ V-1255）。口径来自 RocketMQ 官方文档「消费进度管理」（MinOffset / MaxOffset /
> ConsumerOffset）与「主备自动切换模式部署」（域名 rocketmq.apache.org，本包不收外链）。
> 本轮收掉 v2.10.21 自己写下的两条边界：**定量丢失量标为未测** · **controller 自身 HA 未测**。

### 32.1 M6 定量：先标定探针，再谈「丢了多少」

上一轮 B 臂（`enableElectUncleanMaster=true`）master 独写 30 条，三轮消费只见
14 / 2 / 19 条，同轮换组从 2 变 19。根因不是「HA 追平了一部分」，而是
`consume` 用**固定 20 s 窗口**采样，恢复窗口里客户端路由与订阅还在收敛
（`syncControllerMetadataPeriod=10000 ms`），读到的是中间态。

**标定链四条，缺一不采数**：

| # | 做法 | 防的是什么 |
|:--|:--|:--|
| 0 | **空载对照**：无故障时 `SENT=20` + `tstat=20` + 新组 20 条唯一 body、零重复；不过则整轮拒跑 | 先证「该通过时能通过」 |
| 1 | **服务端位点真值**：独立探针 `examineTopicStats → TopicStatsTable.getOffsetTable → TopicOffset.getMin/MaxOffset` | 位点与 push consumer 完全独立 |
| 2 | **位点收敛**：每 5 s 轮询，连续 3 次完全一致才认为恢复窗口结束 | `checkSyncStateSetPeriod=5000 ms` / 元数据 10 s |
| 3 | **定 want + 三组校验**：`want` 取收敛后位点总数（收齐即退出），3 个独立新组按 body 去重，签名一致且 `base+diverge+after == tstat` | 单次采样不可定量 |

**实测**：B1/B2/B3 全部 `tstat=23`、三组各 `got=23 / base=20 / diverge=0 / after=3 / dup=0`、
守恒 True ⇒ **30/30 全量不可读**（本环境、本注入时序，跨轮一致）。
A 臂 `=false` 故障后 0/3 + `No route info`，但 `tstat=20`、三组仍读到 20 条基线
（`slaveReadEnable=true`）⇒ **无主只锁写入**，上一轮 `got=0` 也是窗口内假零。

★ 边界：30/30 只对**本环境 + SIGSTOP/SIGCONT 竞态注入时序**成立；中间态短暂可读的
机制（订阅收敛 / 旧 master 路由残留 / HA 传输可见性）**未测，不编造**。

### 32.2 一次实验里的三处「检查器自造假数据」

| # | 现象 | 根因 | 修法与复验 |
|:--|:--|:--|:--|
| 1 | 汇总输出 `loss=[30,30,30,30]`，把 A 臂也算成丢 30 条 | 机械 `30 − div_seen`，把「无主读不到」当「丢失」 | loss 只统计 `unclean=true` + 收敛 + 守恒；**按修正口径从原日志重算** `loss=[30,30,30]`，A 臂显式排除并标「不计 loss」 |
| 2 | 端口断言报 9878 缺失、装配拒跑 | `sh().strip()` 吃掉 `sort -u` 后最后一个 token 的尾空格，字典序最后的 `:9878 ` 被 `r":(\d+)\s"` 漏掉 | 改 `r":(\d+)"`；`ss -lntp` 复核 9878 正在 LISTEN；改后 5 端口断言 PASS |
| 3 | 位点探针编译失败 | 5.1.4 `DefaultMQAdminExt` **没有** `fetchPublishMessageQueues(String)`（4.x 印象） | 脚本按设计**拒跑**、没拿未验证探针采数；`javap` 坐实后改 `examineTopicStats` |

⇒ 「检查器自己也要被检查」同型一次实验复发三次 ⇒ 应写进门禁而不是靠自觉：
位点读数必须有服务端真值；端口断言必须能打印原始 `ss` 行；编译失败必须拒跑。

### 32.3 M5 路线 B：同机三 controller 装配实证

`javap` 坐实 5.1.4 的真实配置键：`NamesrvConfig.isEnableControllerInNamesrv()`、
`ControllerConfig` 的 Group / Peers / SelfId / StorePath、`NettyServerConfig.setListenPort(int)`。
`ss -lntp` 实证三个 namesrv 进程**各自同时监听 namesrv 端口与自己的 DLedger peer 端口**：

| 进程 | NameServer | DLedger peer |
|:--|:--|:--|
| n0 | 9876 | 19866 |
| n1 | 9877 | 19867 |
| n2 | 9878 | 19868 |

⇒ 第四线「同机无法跑多个 controller」只是**路线 A（`ControllerStartup` 里 19876 硬编码）
的装配限制**，不是能力限制，更不是「环境不支持 controller HA」。

★ 设计要点：C 臂固定起 **3 个 NameServer、只有 n0 开启 controller**（官方文档允许选择性开启），
否则杀掉唯一 controller 时路由同进程一起消失，会把「连带损失」误记成文档结论。
两个 Java 探针的 `NS` 改为可配置且**默认值不变**，保证老实验产物仍可原样复算。

### 32.4 三臂对照：多数派决定切换能力，不决定路由获取

故障注入完全一致：空载 20 条 → 杀 1~2 个内嵌 controller 的 NameServer →
逐 pid 断言 `GONE` → SIGKILL 原 master → 观察选主与故障后写入。

| 臂 | controller 剩余 | 路由获取 | 是否选主 | 故障后写入 | 终态 tstat |
|:--|:--|:--|:--|:--|:--|
| A | **2/3**（多数派） | `CLUSTER_COUNT=1` 仍在 | **是** `b0→b1` | **3/3** | 23 |
| B | 1/3（失多数派） | `CLUSTER_COUNT=1` 仍在 | **否** `master=None` | **0/3** + `No route info` | 20 |
| C | 0/1（全挂，2 个纯 NameServer 存活） | `CLUSTER_COUNT=1` 仍在 | **否** `master=None` | **0/3** + `No route info` | 20 |

⇒ 官方文档「内嵌模式下挂掉多数派只影响切换能力，不影响原来路由获取等功能」被完整复现。
**「切换能力丧失」的现场指纹** = `master=None` + 0/3 + `No route info` + 位点停在故障前；
与 M6 `=false` 无主形态同型但**成因不同**（这里是 controller 多数派/全挂，那里是拒绝非干净选举）。
v2.10.18「选主 1.2 s」建立在单节点 controller（quorum=1）上，本轮补的是三副本可用性边界，不改原数字。

### 32.5 未测边界

M6 中间态短暂可读的机制 · 跨主机 / 真实网络分区 · 不同 `checkSyncStateSetPeriod` 下的丢失分布 ·
原 master 回归后的数据合并 · `%DLQ%` 回灌 · Raft 选举精确计时 · controller 单独僵死 / 网络半开 ·
内嵌模式跨主机部署（本轮仍全部同机 loopback）。


---

## 三十三、P5 第十线：发布包零明文、死信回灌、真实分区与迁移压缩

> 入包依据：`_发布包凭据复核_20261107.md` · `_实验_P5_M1_DLQ回灌_20261107.md` ·
> `_实验_P5_M3_真实网络分区_20261107.md` · `_实验_P5_M4_classic到quorum迁移_20261107.md` ·
> `_实验_P5_MQ2_Kafka压缩_20261107.md`（V-1256 ~ V-1265）。
> 口径先查官方文档：RabbitMQ《Clustering and Network Partitions》《Net Tick Time》
> 《Migrate MCQ to QQ》、RocketMQ 消费重试与死信、Kafka producer 压缩配置
> （域名不写入本包）。本轮把 v2.10.23 候选清单里的「文档结论、未实测」全部升级为实测。

### 33.1 发布包零明文：三条独立证据链 + 检查器假阳性

7 个发件/留档 zip 与 `ir-kit-work/` 全树 128 个文本文件，5 类高置信规则
（已知口令形态 / 实验靶机网段 / VM1 基线机 / 真实 Windows 主机名 / 真实实验域名）
**0 命中**，与 `pack_expert.py` H-10、`_release_audit.py` C0~C11 交叉印证。

★ 首版检查器用宽形态（所有 `192.168.*`、任意 `Xxxx@2024`）报 **61 处 FAIL**，
逐条打开上下文后确认是占位符代换规则说明、已示例化的 IP 段、口令策略教学示例。
按根因收窄到「可定位真实资产」的形态，示例段降级为提示级——
**判据命中了也要怀疑判据**。

★ 口径边界：`git grep` 只检索 tracked 文件。271 个 tracked 文件 / 396 处已形态化、
`git grep` 0 命中，但工作区仍有 **264 个未跟踪/备份文件**含历史明文；
`ir-kit-work/` 与 `_release/` 命中 0。伙伴口径为「git 历史只要不在专家包中没事」
⇒ **不重写 git 历史**，对外只说「发布包 0 命中」，不说「全仓零残留」。
提示级候选里的口令字面量是**历史案例证据值**（webshell 参数、爆破成功请求体、
审计日志明文示例），属判据正文，不是实验资产凭据，本轮保留。

### 33.2 RocketMQ `%DLQ%`：生成、读回、回灌与幂等

`retryMaxTimes=1` 回读断言 → 5 条毒消息首轮 `reconsume=0` → **10.1 s** 后第二轮
`reconsume=1` → 进 `%DLQ%dlq_grp`（`queues=1 perm=6`）→ 读回 5 条 `reconsume=2`
→ 新增探针命令 `redeliver` 逐条原样重投 **5/5 `SEND_OK`** → body 集合守恒 PASS。

★ 回灌后新组 `CONSUME_FROM_FIRST_OFFSET` 读到 **10 条**（原始 5 + 回灌 5），
去重才是 5 种 ⇒ **死信回灌是复制、不是搬运**，现场须按业务键做幂等。

★ 两轮工装假零：毒消息消费者 `want=5` 提前退出（`retry=1 / dlq=0`）、
重启时 HA 端口 TIME_WAIT 触发 `BindException`。都按「先怀疑工装」修掉，
**没有写成「本环境不支持 DLQ」**（纪律 29）。

### 33.3 RabbitMQ 真实网络分区：最小影响面下的三臂对照

官方文档：3.9 时代 `cluster_partition_handling` 有 `ignore`（默认）/
`pause_minority` / `autoheal` / `pause_if_all_down`；节点失联靠 Erlang net tick，
默认 `net_ticktime=60s`（±25%）；4.3+ 的 Khepri 语义**不适用本机**。

- **注入**：独立端口段 `5682~5684 / 25682~25684`，`iptables` 只 DROP
  `-i lo / -o lo` 上这三个实验 dist 端口、恰 2 条带注释规则；
  **不停 systemctl、不碰系统 5672、不碰其他主机**。
- **四层回滚**：`iptables-save` 备份 + `systemd-run --on-active` 定时守护 +
  `try/finally` 显式还原 + 统一还原脚本检查 `-A` 零残留；
  每臂开头还无条件先还原一次（幂等）。
- **观察**：走 management HTTP API（15682~15684），不走被 DROP 的 dist 端口，
  否则 `rabbitmqctl` 一起挂住会造出「全都连不上」的假读数。
- **A 臂 `ignore`**：75 s 后三个节点各 `running=1`；日志
  `node ... down: net_tick_timeout` ×6、Mnesia
  `inconsistent_database, running_partitioned_network` ×4；撤规则 35 s 后
  各节点仍 `running=1`，`cluster_status` 保留 `Network Partitions` 段
  ⇒ **split-brain 且不会自动合并，需手工恢复**。
- **B 臂 `pause_minority`**：分区期 management HTTP **全部无应答**、
  `running=0/0/0`，日志 Mnesia `inconsistent_database, starting_partitioned_network`
  （与 A 臂的 `running_partitioned_network` 指纹**不同**）；恢复后自动 `3/3/3` 互通
  ⇒ 少数派自动暂停、分区结束自动 unpause，用可用性换一致性。
- **C 臂 `autoheal`**：分区期仍 `1/1/1`（策略在分区中不处理），恢复后日志出现
  `Autoheal request received` / `Autoheal decision` / `Partitions: [[...],[...]]` /
  `Winner: 'p2@ubuntu-vm3'` / `Keeping ... listeners`，三节点自动 `3/3/3` 互通
  ⇒ 分区**结束后**自动选 winner 并重启 loser。
- ★ 三臂按策略重算（`_m3_recheck.py`，**不重跑实验**、只从原日志复算）**全 PASS**：
  原脚本拿「恢复后必须三节点互通 / 分区期 HTTP 必须有应答」一条判据套三种策略，
  把 A（ignore 本就不自动合并）与 B（少数派本就该停止服务）的正确行为判成 FAIL。
  **改的是判据口径，不是放宽或删断言**（检查器自己也要被检查）。

### 33.4 classic → quorum 与 Kafka compression

**迁移**：同名原地声明 quorum 返回
`inequivalent arg 'x-queue-type' ... received 'quorum' but current is none`，
被拒后原队列 `type=classic / messages=30` 不变。按官方就地路径：
临时队列 + 动态 shovel 搬 30/30（4.3 s）→ 删旧建新停机窗口 **154 ms** →
shovel 回灌 30/30（4.3 s）→ 终态 `type=quorum / messages=30`、
消费 `GOT=30 / 去重 30 种`。守恒须三条齐：消息数 + 类型回读 + body 集合。

**压缩**：Kafka 3.7.0 单 broker，同步逐条 50 条高重复 payload，
段文件 `none=24,140 B` → `gzip=5,388 B`（**0.2232**），
两臂 `SENT/GOT/UNIQ` 均 50/50/50 ⇒ 压缩对消费者透明。
判「生效」用段文件字节数，不看配置回读或 `SEND_OK`。

### 33.5 检查器假零四型与未测边界

本轮连续出现的 FAIL 全是检查器自己造的：① management `messages` 是 **5 s 统计快照**
（publish 后 1 s 读到 0，shovel 随后搬到 30/30 反证消息在）；
② `cluster_status` 把 Banner/Versions 段含 `@` 的行一起数进 running；
③ `erl +kernel net_ticktime 10` 报 `beam.smp unknown flag -kernel`，
节点在写日志前就退出、日志目录全空（**不是被测系统不支持**）；
④ body 前缀取 11 字符却与 9 字符比较。全部按根因改口径并复跑：
迁移 10/10、Kafka 8/8 全 PASS。**改的是口径，不是删断言。**

**未测 / 不做（不编造）**：跨主机与真实交换机故障、2v1 机架型分区、
4.3+ Khepri、多节点 3/5 副本迁移与 Blue-Green、迁移期并发生产者、
Kafka 事务消息 / 其它压缩算法 / broker 端覆盖、M8 3.11+ 字段名（本机 3.9.27
客观做不了）、B1 CG guest（本环境没把 guest 跑起来，按纪律 29 不写「环境不支持」）、
`M3` 之外的 iptables 场景（未获明确授权不做）。

---

## 三十四、Kafka 事务消息与供应链私有源凭据（2026-11-07 · v2.10.24 · V-1266~V-1277）

> 入包依据：`_实验_P2_Kafka事务消息_20261107.md` · `_实验_P3_O3_供应链凭据落点_20261107.md`
> （V-1266 ~ V-1277）。口径先查官方文档：Kafka 事务与 `isolation.level`、`endTxnMarker`、
> `describeTransactions` 与 `listTransactions` 语义、producer `transaction.timeout.ms`；
> pip / Maven / npm 的凭据配置位置（域名不写入本包）。
> 同批另做 O1 DMARC 严格对齐，**只搭到 4/5、未产出 `Authentication-Results`**，
> 因此**不入判据**，如实记在实验记录里。

### 34.1 同一批记录，两种隔离级别结论相反

Kafka 3.7.0 KRaft 单 broker，事务内同步发 20 条后**不提交**：

| 观察点 | `read_uncommitted` | `read_committed` | 段文件 |
|:--|--:|--:|--:|
| 提交前 | **20** | **0**（`position=0`，`endOffset=0`） | 1570 B |
| 提交后 | 20 | 20 | — |

★ 「消费到 0 条」**不能**证明 broker 上没有这条数据。判「有没有数据」必须先报消费者的
`isolation.level` 与分区位点；`endOffset` 在涨而 `position` 不动，是「有数据但被 LSO 挡住」的指纹。

### 34.2 中止、悬挂与跨 topic：三种「看起来像丢数据」

- **中止**：`abortTransaction` 后段文件 **1648 B**（比提交臂多一条 control batch），
  `read_uncommitted` 读到 20 条、`read_committed` 永久 **0** 条
  ⇒ 「盘上有、应用读不到」是**事务中止**，不是损坏。离线判据是段文件 dump 的
  `isControl: true` + `endTxnMarker: ABORT`。
- **悬挂**：生产者 `halt(137)` 绕过 close 收尾，`transaction.timeout.ms=15000`。此时同分区
  再写一条**普通消息**，`read_committed` 仍 0（`position=0`、`endOffset` 在涨），
  `read_uncommitted` 读到 2 条。`describeTransactions` 返回 `state=Ongoing`，
  超时后变 `state=CompleteAbort`，消费从 0 → 1 → 2 逐步恢复
  ⇒ **「新消息消费不到」先排除长事务，再看消费者**。
- **跨 topic**：一个事务对两个 topic 各写 10 条，commit 后 `10/10`；再各写 10 条后 abort，
  仍 `10/10` ⇒ 同一事务内**不会出现部分可见**；看到「A 有 B 没有」说明它们本来就不在同一事务里。

### 34.3 三个接口与超时的坑

1. **`listTransactions()` 会漏刚创建的事务**：事务正在阻塞 LSO 时，list 返回的 14 条全是
   历史项（`CompleteAbort` / `CompleteCommit`），不含该 txid；同一时刻
   `describeTransactions(txid)` 明确返回 `Ongoing`。判「是否已结束」看 `state=CompleteAbort`，
   **不是「从列表里消失」**。
2. **`transaction.timeout.ms < 业务等待` ⇒ `ProducerFencedException`**：本轮用 60 s 超时配
   90 s hold，broker 先超时中止并 fence，提交报
   `There is a newer producer with the same transactionalId which fences the current one`，
   那 20 条对 committed 永久不可见。**Fenced 不一定是双生产者**，超时同样会 fence。
3. **dump 的 grep 别带 `isTransactional`**：每条普通事务记录都命中，`head` 会把 control 行挤掉，
   制造「没有 control batch」的假零。只 grep `isControl: true` 与 `endTxnMarker`。

### 34.4 供应链私有源凭据：上线形态、落点、权限与残留

- **上线形态**：`Authorization: Basic` 是 **Base64 不是加密**。假私服抓到 pip 三臂
  （`pip.conf` / `PIP_INDEX_URL` / 命令行 `--index-url`）各 1 次请求，解码均为
  `u1:` + 明文口令 ⇒ 现场拿到 Basic 必须**按明文处置**，并报「发给了哪个地址」。
- **落点按四类形态搜**：① URL userinfo（pip / sbt / poetry）② 明文键值
  （Maven `settings.xml`、Gradle `gradle.properties`、NuGet `ClearTextPassword`）
  ③ 令牌（npm/pnpm `_authToken`、cargo `credentials.toml`）
  ④ Base64 伪装（docker `config.json` 的 `auths`）。只搜 `password=` 会漏掉一半。
- **权限**：`pip.conf` 与 `settings.xml` 实测均 **644** ⇒ 「有凭据」与「同机他人可读」是两件事。
- **残留面**：命令行传参必落 `~/.bash_history`（实测 1 行）；环境变量**不落** history
  （实测 0 行）但存在于 `/proc/<pid>/environ` 与 unit ⇒ **「配置里搜不到」不等于「没配过」**。
- ★★ **「没看到认证头」只能写「未观察到」**：Maven **50 次请求 0 次 Authorization**，
  而 `settings.xml` 里确有明文口令；已排除四种 `server id`（mirror id / 原仓库 id / 两者 /
  常见私服名）与「服务端 401 挑战」两种情况，仍未发出。根因未定位 ⇒ 按未复现记录，
  **不写「Maven 不发凭据」**。同环境 `curl -u` 对照为 200，证明私服 401 与 Basic 放行正常。

### 34.5 本版顺便修掉的出版事故（v2.10.22 / v2.10.23 的章节被自己冲掉）

两版入包脚本都写成：`man = read()` → `append(SEC)` → `lines = man.split()` → `write(join(lines))`。
最后一步用的是**追加前的旧内容**，把刚 append 的章节覆盖掉 ⇒
手册只有 §三十一 结尾，**§三十二 / §三十三 正文缺失**，而 SKILL 索引行与
`- **A560/A561** → V-… · §三十二/§三十三` 接线行都在，形成**死链**；
C0~C11 全 PASS（门禁不校验章节正文是否落地）。

★ 教训：**同一文件在同一轮里「先 append 再整体 write」必然自吞**。正确写法是
「读一次 → 在内存里拼好全部改动 → 只写一次」；出包后必须 grep 章节标题本身，
而不是只信任门禁的 PASS。本版已把两章原文补回，并新增 §三十四。

**未测 / 不做（不编造）**：Kafka 多副本事务与 `sendOffsetsToTransaction`·跨主机·
`min.insync.replicas>1`·3.11 之前字段名；npm/gradle/sbt/nuget/cargo/uv/poetry 凭据落点
（工具链未装，只核对默认路径）；HTTPS 私服与代理记录认证头；Maven 0 认证头的根因；
O1 DMARC strict 对齐（本轮未跑通，**不出判据**）。

---

## 三十五、附件判型、挂载痕迹与 DMARC 严格对齐（2026-11-07 · v2.10.25 · V-1278~V-1296）

> 入包依据：`_实验_P3_O2_附件与挂载痕迹_20261107.md` · `_实验_P3_O1_DMARC严格对齐_20261107.md`。
> 环境：Win10 18363（VM4）+ 本机 WPS 12.0；postfix 3.6.4 + opendkim 2.11 + opendmarc 1.4.2 + dnsmasq。
> 口径先查官方文档：OpenDMARC `opendmarc.conf(5)`（`IgnoreHosts` 默认值、参数类型）、
> OpenDKIM `opendkim.conf(5)`（`InternalHosts` 与 `Mode`）、DMARC 对齐规则（域名不写入本包）。

### 35.1 附件判型：扩展名可以完全对调

| 文件 | 大小 | 前 8 字节 | 真实类型 |
|:--|--:|:--|:--|
| `fake.doc` | 117 B | `504B030414000000` | **zip** |
| `fake.docx` | 512 B | `D0CF11E0A1B11AE1` | **OLE** |
| `wps_real.docx` | 9,728 B | `D0CF11E0A1B11AE1` | **OLE**（WPS 自己存的） |
| `wps_real.xlsm` | 8,506 B | `504B0304` | zip（OOXML） |

- 判型一律读前 8 字节：`D0CF11E0A1B11AE1`=OLE、`504B0304`=zip。
- **宏判定**：`.xlsm/.docm/.pptm` 是 zip，列条目看 `vbaProject.bin`；含宏样本 2 条目、不含 1 条目。
- ★ **`.xlsm` 扩展名 ≠ 有宏**：WPS 正常存出的 `.xlsm` 17 个条目里没有 `vbaProject.bin`。
- ★ **`zipfile.is_zipfile()` 有假阳性**：`.xls` 头是 `D0CF11E0`，但内部偏移 11291 有 `PK\x03\x04`、
  14530 有 `PK\x05\x06`（Workbook 流里嵌了 OOXML 部件）⇒ 返回 True。判容器**先读魔数**。

### 35.2 WPS 指纹与「装了 Office」的误判

- **存盘指纹**：Writer 的 OLE 有 `WpsCustomData`（28 B）；表格的 OLE 有 `ETExtData`（562 B）。
  这两个流 MS Office 不写 ⇒ 可判「被 WPS **保存**过」。
- ★ **ProgID 会被冒充**：只装 WPS 12.0 的机器上，`Word.Application` / `Excel.Application` 同样存在，
  `Name` 报 `Microsoft Word`、`Version` 报 **12.0**（撞 Office 2007 的版本号）。
  判「装了什么」看安装目录与 LocalServer32 指向的 exe，不看 ProgID。
- `.docx` 与 `.doc` 的 6 个 stream 完全一致（`WordDocument`/`0Table`/`Data`/`WpsCustomData` 等），
  说明 `SaveAs2(...,16)` 在 WPS 上产出的是 OLE。

### 35.3 挂载与来源痕迹

- **LNK**：Win10 自造 958 B，头 `4C 00 00 00 01 14 02 00`，全文件无 `60 00 00 00 03 00 00 00`
  （Tracker 签名），块扫描只命中 `PROPERTY_STORE@340`
  ⇒ **「LNK 里没有机器名/MAC」不能证明被清理过**；有 Tracker 才是溯源线索。
- **`MountedDevices`**：`\DosDevices\C:` 24 B 以 `DMIO:ID:` 开头（固定卷 GUID）；
  `\DosDevices\D:` 216 B 是 UTF-16 `\??\SCSI#CdRom&Ven_NECVMWar&Prod_VMware_SATA_CD01#…#{53f5630d-…}`
  （CDROM 类 GUID）；`\DosDevices\U:` 12 B（卷序列号）。**卸载 ISO 后这些键仍在**。
- **MOTW**：`Zone.Identifier` 102 B，`ZoneId=3` + `ReferrerUrl` + `HostUrl`（钓鱼载荷 URL 直证）。

### 35.4 DMARC：`adkim/aspf` 能把结论整体翻转

同一封邮件（`From: user@sub.lab.test`、envelope `bounce@lab.test`、签名 `d=lab.test s=sel`）：

| 轮 | DMARC 记录 | `Authentication-Results` |
|:--|:--|:--|
| R | `adkim=r; aspf=r` | `dmarc=pass (p=reject dis=none) header.from=sub.lab.test` + `spf=pass smtp.mailfrom=lab.test` |
| S | `adkim=s; aspf=s` | **`dmarc=fail (p=reject dis=none) header.from=sub.lab.test`** + 同样的 `spf=pass` |

- **`dmarc=pass` 只代表某条链与 `header.from` 对齐**，不代表该域被授权；relaxed 下父子域互认。
- **`dmarc=none (p=none dis=none)` = 没查到记录**，不是通过（本轮真因是解析器查不到实验域）。
- **AR 逐条独立追加**：`DKIM-Signature` 头一直在，AR 里可以完全没有 `dkim=`（opendkim 对
  `InternalHosts` 内邮件只签不验），那两行 AR 是 opendmarc 写的。
- ★★★ **「签过名」只能由签名方日志证明**：opendkim **默认只在启动/退出时写日志**，逐封签名动作不留痕；
  需 `LogWhy yes` + `SyslogSuccess yes` 才有 `884E31488CB: DKIM-Signature field added (s=sel, d=lab.test)`
  这一行。头里的签名只作旁证（无法区分本轮签的、上一轮残留、别的链写的）。
- ★★ **第三方验签有三种结果，不是两种**：`NO_SIG` = 没有签名头 —— 实测成因是 **opendkim 没在跑**：
  postfix 只记 `connect to Milter service inet:127.0.0.1:8891: Connection refused`，邮件**照样 250**、
  头里 0 行签名；`FALSE` = 有头验不过（验签方解析不到选择器公钥时同样返回 False，不是签名坏了）；
  `VERDICT=True` 才算通过。
- ★ **`dmarc=fail` ≠ 邮件被拒**：`RejectFailures no` 时 strict 邮件仍 `250` 投递；
  改成 `yes` 后同封被 `550 5.7.1 rejected by DMARC policy for sub.lab.test`，
  postfix 记 `milter-reject: END-OF-MESSAGE`，投递箱不存在。同一 queue id 上三行日志连着看：
  `DKIM-Signature field added` → `SPF(mailfrom): lab.test pass` + `sub.lab.test fail` → `550`。

### 35.5 milter 静默失效四型（自建邮件链必踩）

1. **`IgnoreHosts` 默认值就是 `127.0.0.1`**（官方 sample 明写）⇒ 本地投递被整封跳过，
   syslog 留 `ignoring connection from localhost`。
2. **`IgnoreHosts` 的参数是文件路径**，写地址会 `can't load ignore list from …` 并以 **RC=65** 退出。
3. **重启不等端口释放** ⇒ 新实例 bind 失败静默退出；postfix 只记
   `connect to Milter service inet:127.0.0.1:8893: Connection refused`，**邮件照样 250**。
4. **`milter_default_action = accept`** 下 milter 挂了也继续投递 ⇒ 「邮件到了」不代表链路健康。
   实测这一型：停掉 opendkim 后邮件 `status=sent`、头里 0 行 `DKIM-Signature`、第三方验签打印 `NO_SIG`。

★ 判「milter 在工作」要三处齐：端口在听 · postfix 日志无 `Connection refused` · 邮件头里有该 milter 的结果。

**未测 / 不做（不编造）**：真实 Office 生成的 `.xlsm/.docm`（本机无 MS Office，只有 WPS）·
U 盘等其它设备类的 GUID · 真实公网 DMARC 与 `rua` 报告 · `adkim=s` 单独生效（无 SPF 参与）的分离验证 ·
真实邮件网关的处置策略（不可外推具体动作）。

---

## 三十六、结论订正与分离验证（v2.10.26 · V-1297 ~ V-1303）

> 本章全部来自 11-07 P0 清单第二轮实测。**四条既有结论被改写**：V-1277（Maven）、
> V-1281（LNK Tracker）、V-1283（MOTW）、V-1290（DMARC 翻转归因）、V-1294（验签三态→四态）。
> 原始证据：`_实验_P3_O1_DMARC严格对齐_20261107.md` §8.8~§8.11 ·
> `_实验_P3_O2_附件与挂载痕迹_20261107.md` §六 · `_实验_P3_O3_供应链凭据落点_20261107.md` §八。

### 36.1 ★ 两条「日志 0 命中」的翻案

- **Maven（V-1277 改写）**：v2.10.24 写「50 次请求 0 凭据，根因未定位」。决定性两臂证明
  **根因是服务端没给 401 挑战**：同样配置下 auth 模式 50 请求 / **40 带 `Authorization: Basic`**，
  noauth 直接 200 时 40 请求 / 0 凭据。Maven 是**挑战式**发送，不是不发凭据。
- **由此得纪律 59**：「日志 0 命中」按四层排除 —— ① 日志在不在写（`curl -u` 对照）
  ② 输入有没有（请求数 / 签名头）③ 服务端形态（是否给挑战、是否旧实例占端口直接 200）
  ④ 客户端能力。跳过 ②③ 直接归咎客户端，就会把「假零」写成结论。

### 36.2 DMARC：把两条链拆开才能谈归因

- V-1290 原来同时改 `adkim` 与 `aspf`、SPF 链仍在 ⇒ **翻转归因未隔离**。
- A3 四臂（同一封签名件重放、`SPFSelfValidate no`、无 SPF milter）：
  A(r,r) pass · B(r,s) pass · C(s,s) fail · D(去掉 `dkim=pass`) fail，11 项断言全 PASS。
  ⇒ **`adkim` 单独决定结论、`aspf` 无 SPF 时无作用、结论确实来自 DKIM 链**。
- 边界必须写明：同机 opendkim 只签不验、验签实例在本环境解析不到公钥，
  故 `dkim=pass` 由 `TrustedAuthservIDs` 注入模拟上游；签名由 opendkim 真签（日志
  `field added`）+ `dkimpy` 验 True，DMARC 仍由 opendmarc **真组件**计算。**不要写成「整条链都真实」**。

### 36.3 三处「组件默认行为」制造的假象

| 假象 | 真实成因 | 判据 |
|:--|:--|:--|
| `dmarc=none` 但 `dig @127.0.0.2` 有记录 | `printf > /etc/resolv.conf` **写穿 symlink**，被 systemd-resolved 改回 `127.0.0.53`；显式 `dig @` 恰好掩盖 | V-1300 |
| 没挂 SPF milter 却恒有 `spf=pass` | `SPFSelfValidate yes` 对 loopback 无条件 pass，连 `v=spf1 -all` 都不查 | V-1301 |
| 重放邮件 AR 读不到 | 重放件带 `Delivered-To`/`X-Original-To`，postfix 判 `mail forwarding loop` 直接 bounce | V-1297 |

判「组件用的解析器对不对」一律用**不带 `@` 的默认解析器回读**，不要用显式指定 DNS 的查询自证。

### 36.4 三值失败形态与验签四态

- `milter_default_action`：`accept` ⇒ 250 + 0 签名头；`tempfail` ⇒ **MAIL FROM 阶段 451**，
  **队列不新增**（清单原写「队列保留」已订正）；`reject` ⇒ **CONNECT 阶段**客户端 554 / 日志 550（V-1298）。
- 验签**四态**（V-1294 改写）：`NO_SIG`（无签名头，先查 milter 端口与 `Connection refused`）·
  `False`（公钥类问题，静默返回）· `ValidationError: body hash mismatch`（正文被改，抛异常并带
  got/expected 两个哈希）· `True`。加未签名头仍 `True` 是负对照。
- AR 里有没有 `dkim=` 由 **`InternalHosts` 判 internal/external** 决定，`Mode` 只是开关；
  且必须邮件里本来就有签名头，否则验签路径只有 `no signature data`（V-1299）。

### 36.5 两处 Windows 侧跨系统/跨宿主反例

- **LNK Tracker（V-1281 改写 / V-1302）**：系统自带 122 个 LNK **81 个带 `TrackerDataBlock`**，
  可读 `MachineID`、卷 Droid、文件 Droid；Win10 18363 自造 958 B 无、Win11 26100 自造 827/909 B **有**、
  bare 80 B 无。⇒ 「无 Tracker = 被清理」「现代 Windows 自己造就不写」**都不能跨系统外推**；
  `MachineID`/Droid 只是关联线索，v1 UUID 的 node 不当 MAC 断言。
- **MOTW（V-1283 改写 / V-1303）**：十臂对照里 8 条裸 API 下载（含外部站）**全不写
  `Zone.Identifier`**，只有手工写 ADS 的正对照有。⇒ 写 MOTW 的是带 Attachment Manager 的宿主，
  **「无 ADS ≠ 非下载」**；本环境未测浏览器/邮件客户端下载（需 GUI 会话），不外推成
  「所有下载都不写 MOTW」（纪律 29）。

### 36.6 工装纪律（本轮新假 FAIL）

1. PS 5.1 按 ANSI 读无 BOM 的中文 `.ps1` 会把 `param()` 解析打挂 ⇒ Windows 脚本**全 ASCII**、
   路径用 `$PSScriptRoot` 推导（纪律 41）。
2. `pkill` 与启动写在同一命令串会杀掉执行它的 shell（本轮 O1 变体）⇒ 分两次 exec。
3. ★ **检查器把「预期」写成硬断言**：B5 汇总初版断言「Win11 自造 LNK 应无 Tracker」，
   实测反直觉就报 FAIL。检查器只该断言**证据链完整**，事实由输出给出（纪律 2 / 18）。
4. 中文标签（含括号）拼进 shell 路径会让 mvn 根本没执行、两臂都「请求=0」⇒ tag 只用 ASCII
   且每臂断言请求数 > 0。

---

## 三十七、双机真实网络与历史清除（v2.10.27 · V-1304 ~ V-1309）

> 本章全部来自 11-07 伙伴授权「可以选择合适的虚拟机」后的 P2 三项实测。
> 原始证据：`_实验_P3_O1_DMARC严格对齐_20261107.md` §8.12 ·
> `_实验_P3_O4_dnf历史清除_20261107.md` · `_实验_P5_M2_双机接入_20261107.md`。
> ★ **11-07 后续订正（V-1310）**：本段原写「VM2 `.153` 实测已不存在」是**假零** —— 实体在 VMware 默认库，只是不在台账声明的 `E:\虚拟机\`；当时观测到的是「未开机」。A7 本轮改由 Kali 与 VM3 组成双机，其跨机结论**仍然成立**；v2.10.27 已打 tag，按纪律 15 不回改历史包，订正落在 v2.10.28。VM1 基线机全程未触碰。

### 37.1 ★ 一条通用结论：回环测不到「按来源放行」的拒绝分支

| 组件 | 控制 | local（`127.0.0.1`） | cross（另一台真机） |
|:--|:--|:--|:--|
| postfix 3.6.4 | `mynetworks = 127.0.0.0/8` → 非本地域 | `RCPT 250` → `EOM 250` | `RCPT 454 4.7.1 Relay access denied` |
| RabbitMQ 3.9.27 | `loopback_users = guest` | HTTP `200` | HTTP `401 User can only log in via localhost` |

显式给 RabbitMQ 建可远程账号后两臂都 `200`，跨机 `publish` + `get` 还能真读回
payload ⇒ 差异来自**来源判定**，不是网络不通或服务没起。
注意 postfix 回的是 **454（4xx 临时失败）不是 554**：现场表现为「反复重试」，
与 DMARC 的 `550 5.7.1`（永久拒收）完全不同族。

### 37.2 哪些单机结论可以外推到跨机

| 类别 | 结论 | 能否外推 |
|:--|:--|:--|
| 策略计算 / 组件降级 | `adkim=s` ⇒ `550 5.7.1`；`tempfail` ⇒ MAIL FROM `451`；`reject` ⇒ CONNECT `554`；baseline `250` | **可以**（两臂逐字一致，V-1306） |
| 来源相关 | `mynetworks` relay 授权、`loopback_users`、`SPFSelfValidate` 对回环的自校验 | **不可以**（V-1304 / V-1305） |
| 送达判定 | `250` 只表示收下并排队 | 两臂都成立，但 `NO_DELIVERY` 的形态依赖目标域可解析性（V-1307） |

`SPFSelfValidate yes` 同一封签名件：local `spf=pass`（连 `v=spf1 -all` 都不查）、
cross `spf=fail`，而两臂 `dmarc=pass` 完全相同 ⇒ **回环测出的 SPF 通过率会系统性偏高**。

### 37.3 `250` 之后的两种「看不见」

往非本地域投递、来源在 `mynetworks` 内时，local 臂 `EOM 250` 但 mailbox 始终为空：
`dsn=5.4.4, status=bounced (Host or domain name not found ... type=A)`，
退信通知自己也 `bounced`，两条随后 `qmgr removed`，`postqueue -p` 显示
**Mail queue is empty**。⇒ **队列空既不能证明没发过，也不能证明送到了**；
写「送达」必须有投递侧证据（`status=sent` / mailbox / 下游 `Received`）。

### 37.4 dnf 历史：命令、残留与清理痕迹

1. **`dnf history clear` 在 dnf 4.16.2 不是子命令**，返回
   `No transaction which manipulates package 'clear' was found.`（`clear` 被当包名）。
   真实清理是 `rm -f /var/lib/dnf/history.sqlite*`，三件套含 `-wal`（本例 4 MB，
   比 233472 B 主库大得多，**只备份主库会丢事务**）。
2. **删库 ≠ 抹掉安装痕迹**：`dnf.log` 21 行旧痕迹（含 `Command: yum -y install
   open-vm-tools`）一条不少、`dnf.rpm.log` 3 条 `SUBDEBUG Installed:` 全在、
   `rpm -qa` 仍 540 包；`history info 4` 变成 `No transactions`。
3. **空库本身是可识别的清理痕迹**：dnf 一读 history 就重建一套新的
   `history.sqlite`（118784 B）+ `-shm` + 0 B `-wal`，时间戳在清理之后。
   ⇒ 「只有表头 + 库是刚创建的」应判为**被清过**。
4. 边界：只删了 sqlite，没同时清日志/缓存/shell history；未测 logrotate 之后，
   不写「日志永远在」。整机快照已建但本轮用文件级恢复（9/9 PASS，4 条事务回来）。

### 37.5 边界（不外推）

- 两台靶机在同一 NAT 网段，非公网/跨路由；未测 TLS、PTR 反查成功、认证代理。
- ★ **11-07 后续订正**：三节点跨主机集群与 2v1 机架分区已由 V-1311 / V-1312 / V-1313 实测补齐（§三十八）；仍列未测的是真实交换机故障、跨路由、公网、`pause_if_all_down` 与跨主机三策略矩阵（第十线 §七 其余项不变，纪律 29）。
- 本轮三条工装假象已记：客户端脚本只推到一台机 ⇒ 对照臂没跑（纪律 20）；
  检查器按 `| 4 |` 匹配 dnf 输出造成假 FAIL + **假 PASS**（纪律 18）；
  `vmrun snapshot` 返回 `rc=1` 但 `listSnapshots` 里快照已存在（判活只认实际状态）。

---

## 三十八、三节点跨主机 MQ、2v1 机架分区与台账边界订正（v2.10.28 · V-1310 ~ V-1315）

> 本章全部来自 11-07 伙伴「按照下一步推进吧」+「54.153 已经开机了」后的实测。
> 原始证据：`_实验_P5_M2_三节点跨主机_20261107.md` ·
> `_实验_环境_VM2台账边界订正_20261107.md` · `_toolkit-work/_m2_*_out.txt`。
> ★ 纪律 9 裁决：V-1263 / §33.3 已闭环「同机三节点完全分区 × 三策略」，
> 本轮只做它边界里明确写「未测」的跨主机 + 2v1 机架分区，**不重跑三策略矩阵**。

### 38.1 ★ 「VM2 不存在」是扫描目录边界造成的假零

v2.10.27 的判读链：台账写「虚拟机位置：E:\虚拟机」→ 只扫该目录得 13 个 vmx →
14 条台账差集一台 → 该 IP 关机时网关回不可达 → 结论「虚拟机已不存在」。
两处跳跃：**「台账声明目录里没有」≠「全局不存在」**；**「关机时不可达」≠「没有实体」**。
实测实体在 VMware **默认库** `<实验主机路径>`，
`vmrun list` 开机后第 7 台；更硬的是本仓库 10-11 日志与 V-357 / V-374 / V-390 / V-392
的实验现场就是这台机 ⇒ **后一次目录扫描把已有真值盖掉了**。

| 层 | 订正 |
|:--|:--|
| 事实 | VM2 存在，只是不在台账声明目录；当时观测到的是「未开机」 |
| 台账 | 14 条 ↔ **14 个实体**，差集 = 1 个在默认库；「虚拟机位置」应读作主要位置 |
| 实验边界 | A7 用 Kali 做出的跨机结论**仍成立**，不推翻；「因此 VM2 不存在」这句因果作废 |
| 工装 | 判在不在要四路合一：`vmrun list` / 全库 vmx / 历史日志与包内判据回读 / 开机后端口+认证复核 |

★ 单次 TCP 探测也不可作否定结论：本轮首轮 22 报 `closed`，紧接着 SSH 成功，
随后连测 5 次 **5/5 OPEN**（纪律 30 / 61 同型）。
v2.10.27 **已打 tag，按纪律 15 不回改历史包**；订正只落在 v2.10.28 的判据与发布记录。

### 38.2 跨发行版 / 跨 patch / 跨 OTP 大版本混部

| 节点 | 系统 | 版本 |
|:--|:--|:--|
| n1 | Ubuntu 22.04.5 | RabbitMQ **3.9.27 / Erlang 24.2.1** |
| n2 / n3 | openEuler 24.03 SP4 | RabbitMQ **3.9.23-4 / Erlang 25.3.2.6** |

统一 `.erlang.cookie`（56 B / 400 / rabbitmq:rabbitmq）、hosts 短名与 management 插件后，
两次 `join_cluster` 都 `join_rc=0`，`Running Nodes` 齐三个、`Network Partitions: none`；
队列主在 n1、镜像到 n2/n3，`publish routed=True` → `get` 真读回 payload。
⇒ **版本差不是要先抹平的障碍**；「成集群」要给出版本字段 + 读写回读，不能只给 `join_rc=0`。

### 38.3 2v1 机架分区 ≠ 同机完全分区

固定 `cluster_partition_handling = pause_minority`、生产默认 `net_ticktime = 60 s`，
在少数派用 `iptables` DROP 到另两台的 4369/25672 双向、恰 **8 条**带注释规则，观察 80 s。

| 臂 | 现象 | 与 V-1263 对照 |
|:--|:--|:--|
| 多数派 n1/n2 | `running` 2 个；`publish routed=True`；从 n2 `get` 真读回分区期写入的 payload | V-1263 完全分区 `pause_minority` 是 **0/0/0 全停** |
| 少数派 n3 | 按策略暂停、management 拒绝连接 | 暂停是**正确行为**，不写成 FAIL（纪律 55） |
| 恢复（第 1 轮） | 40 s 后三节点 3/3 | 与 V-1263 B 臂「自动 unpause」一致 |

⇒ **完全分区没有多数派所以全停；2v1 有多数派所以「少数派停、多数派活」**。
观察走 management HTTP（15672），不走被 DROP 的 dist 口；注入必须断言规则条数并四层回滚。

### 38.4 ★★★ `running=True` 只代表分布层连通

第 2 轮撤规则后累计 ≥145 s，少数派一直是 `5672=0 / 15672=0 / 25672=1`、
本机 management `000`、`rabbitmqctl status` 空、日志停在
`Cluster minority/secondary status detected - awaiting recovery` 与 Mnesia
`inconsistent_database, starting_partitioned_network` 后不再写；
**同一时刻**多数派 `/api/nodes` 却报它 `running=True` 且 **`partitions=None`**
（另两节点是 `partitions=[]`）。⇒ 多数派拿不到它的分区信息仍列成 running。

`systemctl restart rabbitmq-server` 后立刻三端口全开、本机 management `200`、
三节点 `Running Nodes` 齐、独立客户端 3/3 全 200（13~16 ms）。
⇒ 判「恢复完成」必须走**节点自身三路 + 客户端实测**，再看多数派；
自动恢复不保证时按人工重启兜底。两轮结果不一致且**根因未定位**，
因此只写「自动恢复不保证」，**不写**「`pause_minority` 不会自动恢复」，
也不推翻 V-1263 在同机完全分区形态的「自动 unpause」（纪律 29/55）。

### 38.5 装包与工装假零

- **`erlang` 元包把 21 包撑成 170 包 / 220 MB**（含 GUI、字体、43 MB JDK），
  源站 9~211 kB/s，两台都在 540 s 被砍 `install_rc=124`（163/170、155/170）；
  改「只装 `rabbitmq-server` + `install_weak_deps=False`」⇒ **21 包 / 15 MB**，
  2 分 19 秒装完 `install_rc=0`。★ `rpm -q erlang` 报「未安装」但 `erl` 回报 **OTP 25**
  ⇒ 元包不是运行时能力。
- **工装假零七型**（V-1315）：`bash -s` 的 stdin 被 `rabbitmqctl` 吃掉（join 只执行到
  `stop_app`、账号 `tags=[]` 导致 401）· hosts 短名解析到回环 · `GET` 当 `PUT` ·
  `/api/nodes` 24,141 B 被截断 · cookie 拼进 shell 撞 `%` 格式化 ·
  客户端计时跑在宿主机而非 VM2 · `\b` 经 Python 字符串变退格符导致端口全零。
  统一修法：**远程脚本落地 + stdin 重定向 /dev/null、凭据走 SFTP、检查器先在正样本读出非零**。

### 38.6 边界（不外推）

- 三台在同一 NAT 网段（RTT 0.455~2.178 ms），分区是 `iptables` 丢包模拟，
  **不是**拔线 / 跨路由 / 公网 / 真实交换机故障。
- 只测 `pause_minority` 单策略；`ignore` / `autoheal` / `pause_if_all_down` 的同机矩阵
  由 V-1263 闭环，本轮未重跑，不写「跨主机三策略已验证」。
- 未测 quorum/Raft、Khepri、feature flags 冲突、TLS dist、AMQP 5672 的 `ACCESS_REFUSED`
  （本轮走 management HTTP API）。
- VM8/VM9 是 OceanBase 双节点的宿主机，装 RMQ 前后均复核 `observer`、2881、2882 全 0，
  **未验证 OB 正常运行时的共存影响**。
- 四层回滚已实测：n1 账号/策略/队列清零且服务仍在跑；n2/n3 rpm 卸载、端口归零、
  hosts/iptables/guard 零残留、OB 面与基线一致；VM2 只删探针。快照 `m2_pre_20261107` 保留作兜底，
  **整机 revert 未实测**。

---

## 三十九、eBPF 隐藏进程检测、core_pattern 后门与 MQ 策略矩阵（v2.10.29 · V-1316 ~ V-1326）

> 本章两个来源：① 伙伴给的 `github.com/aidlx/ghostscan` 与 eunomia-bpf 教程文章
> （问「对 Linux eBPF 检查是否有用」）② 盘点发现的 `core_pattern` 真空 + 上一版自留的
> 「跨主机 `autoheal`/`ignore` 矩阵未测」。
> 原始证据：`_实验_P5_eBPF隐藏进程检测_20261107.md` · `_实验_P5_core_pattern后门_20261107.md` ·
> `_实验_P5_MQ策略矩阵autoheal_20261107.md` · 工装 `_toolkit-work/_ebpf_hide/` / `_cp_test*.sh` / `_mq29_*.py`。

### 39.1 eBPF 隐藏进程：正样本复现与五路检测

在 Ubuntu 22.04.5 / kernel **5.15.0-202** 上用 `getdents64` 双 hook +
改前一项 `d_reclen` + `bpf_probe_write_user` 复现成功：`ps -p` 不可见、`ls /proc` 命中 0，
而 `/proc/<pid>/status` 可读、`kill -0` 仍 ALIVE。

五路检测的**可用性差别极大**：

| 路 | 手段 | 隐藏态 | 可用性 |
|:--|:--|:--|:--|
| 1 | `ps` / `ls /proc` / `pgrep` | 全漏 | ✘ 不可作否定证据 |
| 2 | `/proc/<pid>` 直接路径 · `kill -0` | 可见、ALIVE | ✔ 有 PID 时可用 |
| 3 | **cgroup 交叉** | 命中 `cgroup.procs` | ✔ 强（不经 readdir） |
| 4 | **eBPF 自身审计** | `tracepoint` 0→2 · `link` 0→2 · 告警 251 条 | ✔ 最硬 |
| 5 | **`d_reclen` 自洽校验** | 1 项不自洽（64 vs 32） | ✔ 字节级可复算 |

★ **判据 5 的基础误报率**：三台（5.15 + 6.6 两内核、Ubuntu + openEuler 两发行版）
共 **5,629** 个目录项，**天然不自洽 = 0** ⇒ 触发即值得核查。

★ **最值钱的反而是三个「看起来成了其实没成」**：
① `static __always_inline` 辅助函数没被内联 → 变 BPF 子程序 →
`arg#0 reference type('UNKNOWN ') size cannot be determined: -22`，**整个 `handle_exit` 被拒**，
而 `handle_enter` 照常挂上，日志无错、退出码 0 ⇒ **必须断言 `link` 条数**；
② `MAX_ITER` 写小（256）时 `maxitems` 恰好卡在上限、`hit=0` ⇒「跑满上限却没命中」就是指纹；
③ `ps -p`/`ls /proc`/`pgrep` 全漏，但 `ls -d /proc/<pid>` **仍可见**（直接路径不经 readdir）。

### 39.2 core_pattern：`|/` handler 以 root 在宿主 init ns 执行

普通用户（uid 1001）的进程崩溃时，handler 内 `euid=0`、`pid`/`mnt` namespace 为
**宿主 init ns**（`4026531836` / `4026531841`），stdin 拿到完整 core（557,056 B / 442,368 B）。
⇒ 这是「任何用户让 root 执行我的程序」+「容器内崩溃、宿主执行」的关键一环。

★ **内核会主动告警**，且**在写入那一刻**触发（不是崩溃时）：
`Unsafe core_pattern used with fs.suid_dumpable=2. Pipe handler or fully qualified core dump path required.`
触发条件 = `fs.suid_dumpable=2` **且** 形态不安全（**既非 `|` 管道、也非绝对路径**）。
四格对照：相对路径+2 ⇒ 1 条；绝对路径+2 / 管道+2 / 任意+0 ⇒ 0 条。
⇒ **单向证据**：有告警 ⇒ 一定动过；无告警 ⇒ 不确定（攻击者用管道即规避）。

★ **崩溃痕迹随 `core_pattern` 指向而变**：指向 apport ⇒ 只在 `/var/crash/*.crash`；
指向文件 ⇒ 只在该路径；`dmesg` 与 `syslog` 可能**都是 0 条** ⇒
「日志没有 segfault」不能证明没有崩溃。

### 39.3 MQ 策略矩阵：`autoheal` 与 `pause_minority` 现象反向

固定 `autoheal`、`net_ticktime=60`，少数派 n3 上 8 条 iptables 规则隔离，观察 ≥180 s：

| 节点 | 角色 | 端口/HTTP | `cluster_status` |
|:--|:--|:--|:--|
| n1 / n2 | **多数派** | 全开 / 200 | ★ **rc=124 挂住** |
| n3 | 少数派 | 全开 / 200 | rc=0 正常 |

⇒ ① `autoheal` 下**两侧都继续服务**（对照 `pause_minority` 少数派停，V-1312）；
② **多数派 `cluster_status` 挂住、少数派正常**，与 V-1313（多数派 `running=True` 掩盖少数派不可用）
**正好反向** ⇒ 「`cluster_status` 能否返回」与「哪侧是多数派」**没有固定对应**，取决于策略；
③ `nodes()` 是「除自己之外的可见节点」，**判集群规模要 +1**。

撤规则后三台 `Running Nodes` 自动回到 3，**无需人工重启**；三台 `beam.smp` 的 `etimes`
连续增长（1795~1851 s 未重置）⇒ **「uptime 没重置」不能证明没愈合**。

### 39.4 本版同时修正的边界（不是新判据，但性质是「说了假话」）

`phishing-email-forensics.md` 有三处仍写「未实测/未覆盖」，而对应判据早在 v2.10.2/v2.10.25 入包：

| 原边界 | 实际已有判据 |
|:--|:--|
| strict 模式（`adkim=s`/`aspf=s`）未实测 | **V-1290 / V-1297** |
| `.doc`/`.xlsm`/`.pptm` 未覆盖 | **V-1278~V-1288** |
| LNK `ExtraData`/`Tracker`、ISO 挂载未覆盖 | **V-1281 / V-1282** |
| OAuth 授权型钓鱼未实测 | **V-1101~V-1105**（Keycloak 26.8.1） |

⇒ 已改为「已覆盖 + 指向判据号」，`known-limits.md` 由 41 条降到 **40 条**（重生成）。
★ **「边界声明过期」与「虚报能力」同样有害** —— 会让使用者以为没有证据而不去用。

### 39.5 边界（纪律 29）

- 只测 Ubuntu 22.04.5 / 5.15.0-202 与 openEuler 24.03 SP4 / 6.6.0；其他发行版与 6.x 的
  `bpf_probe_write_user` 收紧情况**未测**。
- eBPF 只测 `getdents64` 一种手法（`filldir`/`iterate_shared` 未测）；只隐藏单 PID 目录项。
- **容器内崩溃 → 宿主执行**全链**已实测**（V-1344~V-1346）：子进程崩溃 ⇒ handler 在宿主 init ns 以 root 执行，
  且 PID 1 崩溃不产生 core；`/proc/sys` 的只读挂载是唯一拦阻。
  **仍空白**：真 docker/podman 的 cgroup/seccomp/apparmor/user ns 维度、`systemd-coredump` 发行版。
- MQ 用 iptables 模拟分区（非真实交换机故障）。`autoheal` 见 V-1325/V-1326，
  **`pause_if_all_down` 两臂已实测**（V-1327/V-1328，部分可见照常服务、全部不可见才停服）；
  **仍空白**：三台同挂、`recover=ignore`、真实交换机故障。
- **ghostscan 已实测**（VM3 编译成功后跑通）：干净系统基线与假阳性见 §40.5 / V-1334，
  **正样本召回 1/1 但区分度 0** 见 §42.2 / V-1341；**仍空白**：同时屏蔽 `bpf_iter` 的内核态隐藏、
  多进程/线程级隐藏、openEuler 6.6 未跑。
- **Kafka 事务多副本已有实测**（V-1331~V-1333，单机三进程 KRaft + 三副本）：
  ISR 收到 `min.insync.replicas` 仍可提交、剩 1 台卡 `InitProducerId`、悬挂事务让 `read_committed` 静默截断；
  **仍空白**：跨主机部署、`transaction.timeout.ms` 自动 abort。

---

## 四十、pause_if_all_down 两臂、Kafka 事务多副本、扫描器假阳性与声明漂移（v2.10.30 · V-1327 ~ V-1335）

### 40.1 三策略补齐：`pause_if_all_down` 到底什么时候停服

| 策略 | 分区期本节点 | 少数派 | `cluster_status` |
|:--|:--|:--|:--|
| `ignore` | 继续服务，**不自动合并** | 继续服务 | 可用 |
| `pause_minority` | 少数派**停服** | 停服 | 少数派无应答 |
| `autoheal` | **两侧都服务**，撤规则自动合并、不重启进程 | 继续服务 | **多数派挂住 rc=124** |
| **`pause_if_all_down`** | **列出的节点全不可见才停服；部分可见照常服务** | 看它自己的策略 | **部分可见 rc=0；全不可见 rc=64** |

两臂实测（三节点、n1 挂该策略、按 peer IP 全端口双向隔离）：

- **臂 B 只隔离 n3**（n1 仍看得到 n2）⇒ n1 `5672`/`15672` 在听、management **200**、
  `cluster_status` **rc=0 且 Disk Nodes 仍 3 个**；同臂内被隔离的 n3 走 `pause_minority` ⇒ 停服。
- **臂 A 再隔离 n2**（列出的两个节点全不可见）⇒ n1 `5672`/`15672` 归零、management **000**、
  `cluster_status` **rc=64**。

★ **配置形态是这一步最容易翻车的地方**：节点列表是**映射**不是逗号列表。
`nodes = a,b` ⇒ `there is no setting with that name`；
`nodes.<节点名> = true`（节点名含 `@`）⇒ `failed_to_parse_configuration_file`；
**只有 `advanced.config` 的 Erlang 元组** `{pause_if_all_down, [节点列表], recover}` 可用。
两次失败的错误**都只在 `rabbitmq-server.log`（stdout）**，`rabbit@<host>.log` 里没有。

### 40.2 「工具挂住」不能反推角色

同一分区场景下：`autoheal` 的多数派 `cluster_status` 挂住、少数派正常；
`pause_if_all_down` 部分可见时 **rc=0 且能读出 3 个 Disk Nodes**；
mnesia 残留 `inconsistent_database` 时**任何角色都可能挂住**（且会把可见节点也判 down）。

⇒ 判分区只用三路：**端口在不在听** + **management HTTP 码** + **进程 `etimes` 是否被重置**。
`cluster_status` 只能作为辅助，且挂住时要先排除 mnesia 不一致。

### 40.3 网络隔离实验的两条硬前置

★ **必须双向断言**。erlang dist 的连接是**主动方用随机源端口**去连对方 25672，
按端口写 `INPUT --dport` / `OUTPUT --sport` 只断一半。实测：`n3 -> n1:4369` BLOCKED
但 `n1 -> n2:4369` 仍 OPEN ⇒ 分区没真注入，两臂结论全是假的。

★ **必须有对照臂**。隔离 A↔B 之后要断言 A→C 仍通，证明不是把整机网络搞断了。

### 40.4 Kafka 事务在**多副本**下的三件事

单节点结论（`replication.factor=1`）不能外推。三副本实测：

1. **ISR 收缩到恰好等于 `min.insync.replicas` 仍可提交**（掉 1 台：ISR 3→2，事务 30 条成功）。
2. **剩 1 台时事务失败在 `InitProducerId`**（`Timeout expired after 60000ms while awaiting
   InitProducerId`），**不是** `NotEnoughReplicas` —— 因为 `__transaction_state` 自己也需要
   2/3 才选得出协调者。同一次故障里非事务写入的报错是分区级的
   `Expiring N record(s) for <topic>-<partition> ... since batch creation`。
   ⇒ **报错文字能区分「协调层缺副本」与「数据层缺副本」**。
3. **悬挂事务让 `read_committed` 静默截断**：`read_committed` 90 条 / `read_uncommitted` 207 条，
   差 117 条是悬挂事务已写未提交的记录，**消费端不报错、不卡死，只是停在 LSO**。
   ⇒ 「消费条数比预期少且无报错」必须查 `kafka-transactions.sh list` 里的 `Ongoing`；
   并且**取证报告必须写明 `isolation.level`**，否则条数不可比。

### 40.5 扫描器输出不可直采（ghostscan 基线）

干净机器上 53 个 scanner 有 9 类输出，逐条核实后 **6 类是环境常态**：

| 它报的 | 实际 |
|:--|:--|
| syscall 表地址不一致 | **KASLR 偏移**（两基线 `_text` 差 `0xa400000`），它不做基址归一化 |
| 12 个「无主 BPF 对象」 | 全是 `cgroup_device`/`cgroup_skb`，容器/系统常规程序；`owner_pids=∅` = 没解析出持有者 |
| netlink 与 `/proc/net` 有差异 | `SOCK_DIAG` **不返回 inode**，两视图天生对不齐 |
| 3 个 systemd 单元 `exec_missing` | 发行版**预置但未安装**（lxd-agent / quotaon / rc-local） |
| 内核对打印消息做了压制 | `printk` = `4 4 1 7`，console loglevel 4 就是默认值 |

⇒ 用它当**检查清单**，每条命中都要回到「基线对照 + 视图差异归因」。
⇒ 现场**不要临时编译**：`edition = 2024` 需 rustc ≥ 1.85，
`libbpf-sys vendored` 要 autotools 全套（`autoconf automake libtool gettext flex bison`），
且 `bpf/task_snapshot.bpf.c` 缺 `TASK_COMM_LEN` 宏（内核头宏，`vmlinux.h` 里没有）必须打补丁。

★ 当时未做正样本对照 ⇒ 召回未知；**v2.10.32 已补**：目录项隐藏形态 **1/1 两路命中**，但**区分度 0**（见 §42.2~42.3 / V-1341 / V-1342）。**仍空白**：内核态隐藏（同时屏蔽 `bpf_iter`）。

### 40.6 「已做却仍写未实测」是系统性漂移

一轮内连抓 **7 处**（strict 模式、`.doc`/`.xlsm`/`.pptm`、LNK Tracker·ISO、OAuth 钓鱼、
eBPF 内核态隐藏、私有源带认证、`dnf history clear`）。这类漂移的危害与「虚报能力」同向：
**让使用者以为没有证据而不去用**。

机检的正确边界：

- **机器只保证两件确定性的事** —— ① 不漏项（把所有否定声明逐条列出）
  ② 不漂回去（登记为已过期的若仍在正文就 FAIL）。
- **语义判断交给人**：把 1300+ 条判据与 1200+ 句否定声明做词面共现，连 DDoS、PSL
  这种真未测的也报候选，信噪比不足以做门禁。
- 修的时候用「**部分覆盖 + 指向判据号**」，不要简单删掉边界 —— 没覆盖的部分仍然是边界。

---

---

## 四十一、mirror 同步调参、PSL 口径与投递假数据（v2.10.31 · V-1336 ~ V-1340）

### 41.1 `ha-sync-batch-size`：是 policy key，且不是同步瓶颈

| 检查 | 结果 |
|:--|:--|
| `rabbit.schema` 找该键 | **没有**（全局配置项已删） |
| `application:get_env(rabbit, ha_sync_batch_size)` | `undefined` |
| `set_policy ... "ha-sync-batch-size":1` | **被接受**，`rabbit_policy:get` 读回 `65536` |

三臂对照（同队列、同数据量，唯一变量是该值）：

| 臂 | batch | 数据量 | 同步耗时 |
|:--|--:|:--|--:|
| B | 1 | 10,000 × 8 KB = 80 MB | **2.34 s** |
| C | 65536 | 同上 | **2.38 s** |

（另一轮 50 MB：两者均 2.59 s）

★ **调 mirror 同步速度不要先动 batch** —— 实测 34 MB/s 的瓶颈在消息拷贝与链路。
★ 验证参数生效不能看 policy 列表，要 `rabbit_policy:get` 读**队列实际值**。

### 41.2 `mirroring_sync_max_throughput` 在本版本不存在

两条独立证据：`strings ebin/*.beam` 全目录 **0 命中**（对照 `ha-sync-batch-size` 命中 1 次）；
`set_policy` 直接拒绝 `are not recognised policy settings`。

★ **「版本移除」与「环境不具备」是两件事**：前者换环境也做不了，后者换环境就能做。
把前者挂进「需资产」栏，会被反复当成待补缺口捞回来。

### 41.3 PSL：快照滞后是量化的，private 段口径会改结论

- ★★ 同日对比：`tldextract 5.4.0` 内置 **6,871** 条 vs 最新 **10,406** 条 ⇒ **缺 3,560 条（34%）**。
  取证报告要写「快照日期 + 条数」；跨时点比较两份报告前先确认快照是否相同。
- ★★★ **private 段**：`u.v.w.example.github.io` 在 `tldextract` 默认下注册域是 `github.io`，
  在 `publicsuffix2` 默认下是 `example.github.io`。差别来自
  `include_psl_private_domains` 的默认值。
  ⇒ 默认口径会把 `example.github.io` 与 `evil.github.io` 判成**同一组织域**（假对齐漏报），
  而 GitHub Pages 上它们是互不相关的租户。
  ⇒ **做 DMARC 对齐必须显式设 `include_psl_private_domains=True` 并在报告里写明。**
- ★★ 「取末两段」的简化实现独立复现 4/5 假对齐（`co.uk` / `com.cn` / `co.jp` / `co.kr` 全少一层）。
- ★ **一致 ≠ 正确**：`github.io` 在两种口径下都只剩两段，**同错也一致**。

### 41.4 投递类实验的两个假数据

**① 开 confirm 却不读确认帧 ⇒ 服务端静默丢消息。**
pika 的 `confirm_delivery()` 之后不调 `process_data_events`，未读的确认帧会把连接堵住：

```
发送侧：published=50000 elapsed=0.2s rate=301666/s     ← 看着"成了"
服务端：m8q  100                                        ← 只有 100 条
```

三臂同步耗时全是 2.3 s —— 因为实际只同步了 100 条，**整轮作废**。
（另：pika 1.2.0 的 `BlockingChannel` **没有** `wait_for_confirms()`。）

**② 发完立刻回读 ⇒ 误判少发。**
实测 49,848 / 9,836 两例，等 3 秒再查即为 50,000 / 10,000。
⇒ 投递断言必须留收敛窗口，并把**两次读数都记下来**。

★ 正确用法：不 confirm + `queue_declare(passive)` 回读断言，1,000/1,000 准确，
速率 2,197 条/秒（confirm+events 只有 359 条/秒）。

### 41.5 维护侧：边界清单按性质分块 + 硬门禁

`known-limits.md` 自本版起分四块：**技术未做（15）/ 环境不具备（10）/ 明确不做（10）/ 已实测的边界说明（5）**。
前三块的处理方式完全不同 —— 第一块是「包还没覆盖」（可催、可自测），
第二块是「换环境就有机会」，第三块是「别再来问」；混在一张表里读者分不清。

同时 `pack_expert.py` 新增 **H-50 声明过期硬门禁**：登记为 stale 的条目若仍出现在正文 ⇒ **阻断打包**。
★ 它**不做语义判断**（1300+ 判据 × 1200+ 句否定声明的词面共现信噪比不足），
只保证「不漏项」（清单由 `--report` 生成、人判读）与「不漂回去」（本条）。

---

---

## 四十二、扫描器召回实测、ownerless 判词与配置键取证（v2.10.32 · V-1341 ~ V-1343）

### 42.1 三臂法：测扫描器「能不能看见」

> 上一版（§40.5）只跑了干净系统一次，结论停在「9 类输出里 6 类是环境常态」，
> **没报错 ≠ 能检出**。本节的目的是把「召回」变成可测的量。

| 臂 | 状态 | 目的 |
|:--|:--|:--|
| A · base | 干净系统 | 基线；确认目标 scanner 报 `OK` |
| B · pos | 植入隐藏（eBPF 摘 `getdents64` 目录项） | 正样本；看能否检出 |
| C · post | 卸载后复跑 | 复位；排除环境漂移 |

先断言正样本**真的生效**，再谈检测：`ps` 命中 **0** · `ls /proc` 命中 **0** ·
`/proc/<pid>` 仍存在 · `kill -0` 为 live。

### 42.2 结果：召回 1/1，两个 scanner 独立命中

`diff base.txt pos.txt` 只有三处差异，全部指向同一 pid：

```
29a30,31
> object=prog, id=97, name=handle_enter, pinned=false, owner_pids=∅
> object=prog, id=98, name=handle_exit,  pinned=false, owner_pids=∅
55c57
< OK
---
> seen_by=bpf_only, pid=15186, comm=sleep, sources=ghostscan_bpf_iter      # [Task list mismatch]
57c59
< OK
---
> pid=15186, comm=sleep, seen_by=bpf_only, sources=ghostscan_bpf_iter      # [Hidden PIDs (bpf-only)]
```

| 臂 | 行数 | ownerless 条数 | Task list mismatch | Hidden PIDs |
|:--|--:|--:|:--|:--|
| A base | 135 | **12** | OK | OK |
| B pos | 137 | **14**（+2） | **命中 pid=15186** | **命中 pid=15186** |
| C post | 135 | **12** | OK | OK |

⇒ ★★★ **能力成立**：证据链是 `bpf_iter` 内核任务快照 vs `/proc` 目录流的差集，两路互证。
⇒ ★★★ **区分度不成立**：见 42.3。
★ 单次全量扫描 **4~5 s**（53 scanner），现场可以反复跑对照臂。

### 42.3 「ownerless」不是存在性判据

| 对象 | 输出 |
|:--|:--|
| 基线 12 条 | `object=prog, id=10, name=unknown, pinned=false, owner_pids=∅`（`cgroup_device`/`cgroup_skb`） |
| 正样本 2 条 | `object=prog, id=97, name=handle_enter, pinned=false, owner_pids=∅` |

**同一个判词、同一个格式。** `owner_pids=∅` 只说明「没解析出持有进程」，
既不是「无主」也不是「恶意」。现场可用的区分量只有两个：
① `name` 是否 `unknown`（真程序带符号名）② **条数增量**（12 → 14）。

⇒ 报告里不要写「发现无主 BPF 对象」，要写「基线 12 条、现 14 条，新增 2 条 `name=…`」。
★ 名称可被伪造：木马改个名字就回到 `name=unknown` 的噪声里 ⇒ 名称只作线索，增量才是判据。

### 42.4 配置键取证：三层 + 两对照

| 层 | 检查 | 结果 |
|:--|:--|:--|
| ① 校验器 | `set_policy ... "ha-sync-batch-size":12345` | **接受**，`list_policies` 读回 |
| ② 存储 | `rabbit_policy:get(...)` | **12345**；键不存在 → `undefined`；队列不存在 → `undefined` |
| ③ 消费 | `beam_disasm` 反汇编 `rabbit_mirror_queue_misc.beam` | 命中 `sync_batch_size/1`、`validate_policy/1`、`validate_sync_batch_size/1` |

`sync_batch_size/1` 就在同步分批的取值路径上 ⇒ **键被代码消费**，不只是存着。

对照组（缺了就不能下结论）：

| 键 | 结果 |
|:--|:--|
| `mirroring_sync_max_throughput` | 拒绝：`are not recognised policy settings` |
| `deadbeef-policy`（自编） | **同一句拒绝** |

⇒ ★★ 「被拒」**不能区分**「版本删了这个键」与「名字写错了」。
要否定一个键，必须再加一路「beam 全目录 0 命中」。

★★★ **假零新形态**：`grep -rlF <键> /usr/lib/.../rabbitmq_server-*/ebin` 返回 **0 命中**，
真实原因是 **glob 没展开**（真实路径多一层 `plugins/rabbit-3.9.27/ebin`，182 个 beam），
路径不存在时 `grep -r` **静默返回 0**。
⇒ **凡「0 命中」结论，先打印「扫了几个文件 / 目录是否存在」。**
修正后重扫：`ha-sync-batch-size` 命中 1 文件 3 函数、`mirroring_sync_max_throughput` **0/182**。

★ 另一个坑：`rabbitmqctl eval 'ok'` 打 usage（看着像不支持 eval），**要带结尾句点** `'ok.'`。

### 42.5 机检的边界：未登记的过期声明照样漏

本版订正了 §39.5 里三处**未登记**的过期声明（`ghostscan 未实测` / `pause_if_all_down 未完成` /
`Kafka 事务多副本未测`）—— 三者都已在 v2.10.30 实测过。

⇒ ★★ H-50 硬门禁只保证「**已登记**为 stale 的条目不会漂回来」，
**没有登记的过期声明它看不见**。所以：每版出包前要跑一次 `--report` 人工判读，
而不是「门禁绿了就没事」。

---

---

## 四十三、容器逃逸全链：容器内崩溃 → 宿主执行（v2.10.33 · V-1344 ~ V-1346）

### 43.1 五臂设计

| 臂 | 做什么 | 结果 |
|:--|:--|:--|
| A | 宿主进程崩溃 | handler hits=**1** |
| B1 | 容器内 **PID 1** 崩溃 | hits=**0** |
| B2 | 容器内**子进程**崩溃 | hits=**1** |
| C | 容器内直接写 `core_pattern` | `write_rc=0`，宿主值随之改变 |
| D | `/proc/sys` 只读重绑后再写 | `Read-only file system` |

### 43.2 handler 落在宿主 init ns

B2 的记录（摘录）：`uid=0` · `self_pidns=pid:[4026531836]`（宿主 init ns，容器是 4026532703）·
`self_mntns=mnt:[4026531841]` · `cwd=/` · `pid1_comm=systemd` · `stdin_bytes=380928` ·
成功写宿主 `/root/...`。

⇒ ★★★ **容器内一个子进程段错误，就能让宿主以 root、在宿主初始 namespace 执行任意 handler**。
链条前提是攻击者先能让 `core_pattern` 指向自己的程序（见 43.4）。

### 43.3 PID 1 不产生 core —— 两个方向的现场含义

- **利用**：docker 里容器主进程通常是 pid 1 ⇒ 打崩主进程**不会**触发这条链，必须打**子进程**。
- **取证**：看到「容器内崩溃但没有任何 core/handler 痕迹」，先查那个进程当时是不是 pid 1，
  不能据此断言「core 没开」或「有人在清痕迹」。

### 43.4 `/proc/sys` 不被 namespace 隔离

容器内 `echo "|/bin/true" > /proc/sys/kernel/core_pattern` → `write_rc=0`，**宿主值同时变成 `|/bin/true`**。
把 `/proc/sys` 只读重绑后 → `EROFS`。

⇒ ★★ 拦截点只有**只读挂载**（docker/podman 默认），与 seccomp、apparmor、cgroup 都无关。

### 43.5 `%P` 与 `%p`：core 侧判「崩溃在哪个 ns」

宿主臂 `%P=%p=17411`；容器臂 `%P=17495`（全局 pid）/ `%p=3`（容器内 pid）。

⇒ ★★ **`%P ≠ %p` ⇒ 崩溃进程不在宿主初始 pid ns**。
反过来 `%P = %p` 不能反证（`--pid=host` 的容器两者相同）。

---

## 四十四、`pause_if_all_down` 三台同挂与 `recover=ignore`（v2.10.33 · V-1347 ~ V-1349）

### 44.1 三台同挂 ⇒ 全员停服

三台各配 `{pause_if_all_down, [另两台], ignore}` 后做**全互断**：

| 指标 | 三台 |
|:--|:--|
| `systemctl is-active` | **active**（进程都在） |
| 5672 / 15672 | **0 / 0** |
| management | **000** |
| 本机 `cluster_status` | **rc=64**，running=0 |
| 日志 | `Cluster minority/secondary status detected - awaiting recovery` |

★ 与 `pause_minority` 的少数派停服**指纹完全相同**，差别只在**拓扑**：
`pause_minority` 至少留一个能服务的多数派，三台同挂时一个都不剩。
⇒ 判读要「三件套 + 拓扑」，不能只看 `is-active`。

### 44.2 撤分区不保证全员自愈

撤掉隔离后：n1/n2 **自行恢复**（5672/15672 在听、mgmt 200），
**n3 停在 awaiting recovery 超过 2 分钟**；而 n1/n2 的 `cluster_status` **仍报 running=3**。

⇒ ★★★ 面板 `running` 数**掩盖**单台停服。恢复判活必须**逐台在本机**看端口与 rc。

### 44.3 `recover=ignore` 的人工恢复：`start_app` 是假成功

| 动作 | 结果 |
|:--|:--|
| `rabbitmqctl start_app` | 打印 `Starting node rabbit@ogcm1 ...`（命令成功），但 **5672 仍 0、cs_rc=64** |
| `systemctl restart rabbitmq-server` | **8 s 内**恢复：5672/15672 在听、running=3 |

⇒ 恢复动作选重启服务；任何「启动成功」的打印都要用端口复核。

### 44.4 配置形态

`advanced.config` 的 Erlang 元组可用：

```erlang
[{rabbit, [{cluster_partition_handling,
            {pause_if_all_down, ['rabbit@ubuntu-vm3','rabbit@ogcm2'], ignore}}]}].
```

★ 若把 `rabbitmq.conf` 写成含**字面量 `\n`** 的一行，会 `failed_to_prepare_configuration` +
`Kernel pid terminated`，且 `systemctl status` 里看不出配置内容问题 ⇒ **写完必须 `od -c` 回读**。
★ 重启铁律：**一次只重启一台**，三台同时冷启动会互相等 ⇒ 全 pause。

---

---

## 四十五、日志面与清理面四处缺口（v2.10.34 · V-1350 ~ V-1354）

### 45.1 `autoheal` 三台同挂：与 `ignore` 同型，且有半死中间态

三台各配 `{pause_if_all_down,[另两台],autoheal}`，全互断后撤规则：

| 时刻 | n1 | n2 | n3 |
|:--|:--|:--|:--|
| 全互断 t+45s | 端口在听、mgmt 200、**running=0** | 端口在听、**mgmt 000**、running=0 | **端口 0**、mgmt 000 |
| 全互断 t+90s | 端口 0 | 端口 0 | 端口 0 |
| 撤规则 t+45s / +90s | 恢复 | 恢复 | **仍 0 / 000 / 0** |

⇒ ★★★ `autoheal` **不会**让全员自动回来；卡住的节点需 `systemctl restart`（8 s），`start_app` 无效。
⇒ ★★ 「5672 在听 + mgmt 000 + running=0」是 autoheal 的**过渡态**，别读成服务正常。

### 45.2 MySQL：配置切到 syslog ≠ 日志进了 syslog

```
SET GLOBAL log_error_services='log_filter_internal; log_sink_syseventlog';
读回一致 → /var/log/syslog 增量 0 · journal 无 mysqld · error.log 停写（16 行）
```

⇒ ★★★ 判「错误日志去了 syslog」必须三处交叉；只有 error.log 停写时，只能写「落点未观测到」。

### 45.3 MySQL 不截断长语句（MariaDB 语义不可外推）

| 语句长度 | general_log 命中行长度 |
|--:|--:|
| 300 | 358 |
| 1,200 | 1,259 |
| 5,000 | **5,059** |

★ 连续字符段 5,000 完整 ⇒ MySQL 8 的 general/slow log 不截断；
MariaDB `server_audit_query_log_limit=1024` 的截断**不能**套到 MySQL 上。

★★★ **方法学**：第一遍测出「只剩 64 字节」，实为**生成器没产出内容**（`$LONG` 为空），
真正的语句是 `SELECT /**/ 1 AS long_marker`。
⇒ **用外部命令造测试输入，必须先把输入长度打出来**，否则测的是「命令装没装」。

### 45.4 差集型扫描器不能在 pid ns 里跑

| 臂 | Hidden PIDs | Task list mismatch |
|:--|:--|:--|
| 宿主直跑 | 0（OK） | 0（OK） |
| `unshare -p -f -m` 内跑 | **2** | **4** |

两条命中的 comm 是 `sh` 与 `ghostscan` —— **扫描器把自己和父 shell 报成了隐藏进程**。
根因是 `/proc`（ns 本地 pid）与 `bpf_iter`（另一套编号）的编号体系不同。
⇒ 差集型扫描器只在宿主 pid ns 里跑；命中自身 comm 时先怀疑编号错位。

### 45.5 `dnf` 删历史库：自动重建，日志才是留痕面

| 动作 | 结果 |
|:--|:--|
| 删 `history.sqlite`（含或不含 `-wal`/`-shm`） | `dnf history` **空表、不报错**；dnf **自建 118,784 B 空库** |
| `/var/log/dnf.log` | **仍留 8 条**含包名记录 |
| rpmdb | 不受影响 |

⇒ ★★★ 「文件不存在」判据失效，改用 ① 历史 **ID 起点** ② `dnf.log` 时间线对账。
★ WAL 大小是瞬态（曾达主库 17 倍，checkpoint 后 0）⇒ 不作异常判据。

---

---

## 四十六、Kafka 跨机假死：三臂同型与「本机三件套」（v2.10.35 · V-1355 ~ V-1357）

### 46.1 环境

真跨机三节点 KRaft（3.9.0 / Java 17）：node1 + node2 + node3，topic 1 分区 / RF=3 /
`min.insync.replicas=2` / `unclean.leader.election.enable=false`。故障注入落在 node2。

### 46.2 三臂在集群层面**完全同型**

| 臂 | 注入 | ISR 收缩 | 故障期生产 | 恢复 |
|:--|:--|--:|:--|:--|
| A 真死 | `kill -9` | 3→2 约 14 s | 未中断（36 万条 / 7 MB/s） | 重启后回 3 |
| B 假死 | `SIGSTOP` | 3→2 约 15 s | 未中断 | `SIGCONT` 后回 3 |
| C 网络断 | 双向 `DROP` | 3→2 约 11 s | 未中断（38 万条 / 7.3 MB/s） | 撤规则后回 3 |

⇒ ★★★ **「ISR 掉了」「生产没断」都不能用来判故障性质。**

### 46.3 真正的判据在故障机自身

| 观察点 | 真死 | 假死 | 网络断 |
|:--|:--|:--|:--|
| 进程 | **无** | 有（`Tsl`） | 有（`Ssl`） |
| 9092 监听 | **0** | **1** | 1 |
| established 到 9092 | 0 | **≥1（僵尸）** | 1 |

★★★ **`T` 状态 + 端口在听 + 僵尸连接 = 假死**；**端口消失 = 真死**；
**进程与端口都正常 = 网络侧问题**（此时故障机自证一切正常，不能反推外部可达）。

### 46.4 管理命令「卡住」也是指纹

B 臂首次 `kafka-topics.sh --describe` **超过 60 s 未返回**，加 `timeout 15` 重测为 2.6 s。
⇒ ★★ 命令异常变慢/卡住时先怀疑对端假死；**取证脚本必须给所有管理命令加 `timeout`**，
否则会被假死拖死（本轮 `isr()` 就因为没加超时挂住了脚本）。

### 46.5 工具坑

- `kafka-server-start.sh -daemon` 与 `nohup` 在本环境**都起不来**（进程在、端口不开）⇒ 用 `systemd-run --unit=kafka-broker`。
- KRaft 的 `CONTROLLER` 监听**不能绑 `0.0.0.0`**（`advertised.listeners cannot use the nonroutable meta-address`），必须绑节点 IP。
- `pkill -STOP -f 'kafka.Kafka'` 会把**执行命令的 shell 自己**停掉 ⇒ 通道挂死；必须写 `[k]afka.Kafka`。

---

---

## 四十七、供应链 token 与镜像/QR 样本（v2.10.36 · V-1358 ~ V-1361）

### 47.1 token 的传输形态：Bearer 与 Basic 不是一回事

| 包管理器 | 配置 | 发出的头 | 本地回显 |
|:--|:--|:--|:--|
| npm | `//host/:_authToken=…` | **`Authorization: Bearer <token>`** | `npm config get` **不回显** |
| pip | `index-url = u:TOKEN@host/simple`（带内嵌凭据） | **`Authorization: Basic`**（base64 解出 `u:TOKEN`） | **`pip config list` 打印明文** |

⇒ ★★★ 代理/网关日志要同时搜 `Bearer` 与 `Basic`；后者必须 base64 解码后再匹配，**直接搜明文必然 0 命中**。

### 47.2 落盘权限与活体泄露面

两个配置文件都是 `600 root:root`（`nobody` 读被拒）。
但 `PIP_INDEX_URL` 形态会进 `/proc/<pid>/environ`：root 可读、`nobody` 不可读。

⇒ ★★ 凭据泄露面按「同 uid / 跨 uid / 跨机」三层写；`/proc` 是活体证据，优先于配置文件。

### 47.3 镜像类附件：`file` 会漏 vhd，条目数会打架

| 形态 | `file` | 可信的识别方式 | 提取 |
|:--|:--|:--|:--|
| `.img`(vfat) | FAT | — | `mount -o loop,ro` 与 `7z l` 均可 |
| `.vhd`(vpc) | **`data`** | `qemu-img info` → `vpc` | `7z l` 可列（有 warning） |
| `.cab` | Cab 正确 | — | `cabextract` **2 项** vs `7z` **1 项** |

⇒ ★★★ 类型分诊不能只靠 `file`；「包内 N 个文件」必须注明提取器。
★ `7z a -tcab` 造不出 cab，用 `gcab -c`。

### 47.4 QR：边距是杀手，不是清晰度

| 样本 | 参数 | zbar |
|:--|:--|:--|
| 正常 | `-s 8 -l M` | ✅ |
| 低质 | `-s 1 -l L` | **✅ 仍可解** |
| 极紧 | `-s 1 -l L -m 0` | **❌** |
| 分片 | 两片各带前缀 | 各自可解，须拼接 |
| PDF 内嵌 | EPS→`ps2pdf` | `gs -r150` 渲染后 ✅ |

⇒ ★★★ 「扫不出」先量 quiet zone；带 `S1:/S2:` 前缀的是分片；PDF 内嵌靠渲染而非专项解析。

---

---

## 四十八、清理面自伤、机内零通道与端口判活（v2.10.37 · V-1362 ~ V-1370）

### 48.1 「按用户杀进程」在 IR 脚本里不可用

`pkill -u <账户>` 匹配 **effective UID**，用户名只是查表手段。影子账户（`useradd -o -u 0`）的 UID 是 0，
条件因此退化成「所有 root 进程」：

| 写法 | 影子账户 UID=0 时的真实含义 | 后果 |
|:--|:--|:--|
| `pkill -u zzsvc` | `pkill -u 0` | sshd / cron / dockerd / logind / getty / **脚本自身 shell** 全灭 |
| `pkill -f '<特征>'` | 按 cmdline 匹配 | 可能命中调用者自身的命令行 |

⇒ ★★★ **只按登记 PID 终止**，且 kill 前校验 `/proc/<pid>/cmdline`。
★ 破坏性脚本必须自带**无害性自证**（`sshd=active` + root 进程数 > 0）——
没有自证的清理脚本，成功与灾难长得一样。

### 48.2 同一个 UID=0 的第二面：`userdel` 删不掉

`userdel` 报 `user zzsvc is currently used by process 1`（中文环境：「用户 zzsvc 当前被进程使用 1」）。
**这不是被控**，而是因为所有 root 进程都算「该账户的使用者」，PID 1 也在其中。
⇒ `userdel -f`；报告里把「账户存在」与「账户有进程」拆成两个事实。

### 48.3 root 全灭 ⇒ 机内零通道

| 通道 | root 全灭后 | 失效形态 |
|:--|:--|:--|
| SSH | ✗ | **refused**（一眼可见） |
| guest-ops（虚拟化工具） | ✗ | **挂死到超时**（不报错，最容易误判成「网络慢」） |
| 控制台 getty | ✗ | **没有登录提示符**（agetty 也是 root） |
| 串口 | ✗ | 未配置即无兜底 |

⇒ ★★★ 机内通道在 root 层是「全有或全无」。唯一通道是**宿主侧复位**；
复位后 systemd 仍存活会自动拉起 sshd。
★ 「有虚拟化控制台」≠「能登录」——进控制台也要一个 root 级的 getty。

### 48.4 端口判活：读协议应答，不读 `connect`

| 观测 | 25/tcp | 5672/tcp | 15672/tcp |
|:--|:--|:--|:--|
| TCP connect | 成功 | 成功 | 成功 |
| 协议应答 | **4 秒无 banner（服务已死）** | 无 banner（**正常**，等客户端握手） | `HTTP/1.1 401`（活着） |

⇒ ★★ 守护进程（root）被杀后，子进程仍持有监听 fd ⇒ **connect 成功但服务不存在**。
判活读「协议层的第一个应答」，并先确认该协议的**正常静默**形态。

### 48.5 日志删行：优先按偏移截回

| 做法 | 结果 | 风险 |
|:--|:--|:--|
| `truncate -s <登记偏移>` | 精确删掉自己追加的尾部 | 无（推荐） |
| `grep -v` 后整体重写 | 两发行版实测 `nul_diff=0` | 依赖 rsyslog `O_APPEND`；异步写会留 NUL 空洞 |

⇒ ★★ 增量改动**先记起点偏移**；重写只作兜底，且要复核「长度差 = 删除量」「命中归零」。
★ 行号必须在重写**之前**抓。

### 48.6 `/proc/net/*` 的端口是十六进制

`local_address` 形如 `00000000:7A69`：**31337 在表里是 `7A69`**。

⇒ ★★★ 直接 grep 十进制端口**恒 0 命中**，会被读成「没监听」——这是**假零**。
查端口先 `printf '%04X' <端口>`；或把状态 `0A`(LISTEN) 的行翻回十进制。
★★ `ss` 与 `/proc/net/tcp` 的 LISTEN 集合**可以不同**（IPv6 栈上的服务只在 tcp6 表）
⇒ 「端口不存在」的否定结论至少两表交叉。

### 48.7 独立副本的「来源」必须写出来

| 来源 | 含义 | 能否证明工具未被替换 |
|:--|:--|:--|
| `pack` | 包内自带副本 | 能（前提是副本本身可信） |
| `system` | 发行版自带（如 `/usr/bin/busybox`） | **不能**——与系统工具同源 |
| `missing` | 本机没有 | 通道不可用，**必须显式告警**，不得打印 0 行 |

⇒ ★★ 缺通道时打印「0 行」与「无进程/无连接」长得一样，属**能力声明与实际不符**。
★ 无效 `/etc/ld.so.preload` 只 `ignored` 不致命，但每次 exec 都打 ERROR，会污染整份证据
（实测 52 / 51 行）；真木马加载成功则在拦截范围内——这正是需要独立副本的理由。

---

---

## 四十九、麒麟 `kysec` 的 `kmod` 防卸载面（v2.10.39 · V-1371 ~ V-1374）

> 麒麟 V10 · 内核 4.19.90 · `kysec_get` / `kysec_set`。四臂对照均用**自编空模块**（只 printk）。

### 49.1 permissive 是真停拦，不是只记录

| 策略 | `kysec_get kmod -n` 读回 | `rmmod` | `rmmod -f` | `lsmod` |
|:--|:--|:--|:--|:--|
| `deny` | 防卸载保护: **开** | **rc=1 / EPERM** | **rc=1 / EPERM** | 仍在 |
| `allow`（permissive） | 防卸载保护: **关** | **rc=0** | — | 归 0 |
| 未设置（新模块） | 无输出（默认 `关`） | rc=0 | — | 归 0 |

⇒ ★★★ 把策略改成 permissive **就是真的放行**；`rmmod -f` 也过不了 `deny`。
★ 报错文案是 `Operation not permitted`（EPERM）——**不是**「模块不存在」也不是「忙」。

### 49.2 留痕只在 dmesg

```
$ rmmod zzprobe
rmmod: ERROR: could not remove 'zzprobe': Operation not permitted
$ dmesg | tail -1
[  412.788441] KYSEC: zzprobe is protected by kysec, rmmod not allowed
$ ausearch -ts recent | grep -ci kysec
0
```

⇒ ★★★ **auditd 是 active，但这条拦截不进 audit**。取证落点唯一 = `dmesg` 环形缓冲
⇒ 重启或日志洪水即灭；**「audit 里没有」推不出「没发生」**（同族：中间件默认静默不写日志）。

### 49.3 退出码陷阱（最容易写错的一条）

```
$ kysec_get kmod -n zzprobe ; echo rc=$?
zzprobe: 模块名称错误            ← stderr
rc=0
```

⇒ ★★ **错误在 stderr、退出码是 0**。只判 `$?` 会把「模块不存在」写成「未受保护」——
而这恰好发生在模块刚被卸掉、最该怀疑的时刻。
判据：**stdout 里出现 `防卸载保护` 才算查到**。

### 49.4 它到底挡什么

- **不挡加载**：自编未签名模块 `insmod` **rc=0** ⇒ 这是「装卸载闸门」，不是「模块白名单」。
- **不按名持久**：设过 `deny` → 改 `allow` → 卸载 → 重新 `insmod` 同一模块，读回 **`关`**（默认值），条目随卸载消失。
- **但留残留**：`strings /etc/kysec/db/whlist.db | grep -c <模块名>` = 1 ⇒ 可作「该模块曾被管理过」的痕迹
  （配置目录 `600 root:root`，跨用户读不到）。

---

---

## 五十、gVisor（runsc）沙箱的取证面（v2.10.40 · V-1375 ~ V-1378）

> 环境：宿主 5.15.0-202 / `runsc release-20261102.0` / **无 `/dev/kvm` ⇒ ptrace 平台**
> （`runsc --platform=kvm do …` 直接报 `error opening /dev/kvm`）。

### 50.1 沙箱里是「另一个内核」

| 读数 | 宿主 | 沙箱内 |
|:--|:--|:--|
| `uname -a` | `5.15.0-202-generic` | **`4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016`** |
| `/proc/version` | 同上 | 同一串假版本 |

⇒ ★★★ 见到 **`-gvisor`** 后缀即可判定「在 gVisor 沙箱里」，**不要再套内核版本类判据**
（漏洞可利用性、eBPF、`io_uring` 全都对不上）。
★「版本串对不上」优先怀疑沙箱，而不是 rootkit 改版本。

### 50.2 宿主只看得到 4 个进程

```
runsc do sleep 90
  → runsc            （pid 10594，argv: runsc do sleep 90）
  → runsc-gofer      （--root=/tmp/runsc-do<rand>）
  → runsc-sandbox    （exe → /usr/local/bin/gvisor-bin/gvisor_sentry）★
  → runsc-fd-parking
pgrep -c -f '^sleep 90' → 0        ← 沙箱内的进程在宿主**不存在**
```

⇒ ★★★ 判「有没有沙箱」看 **`exe` 是 `gvisor_sentry`**，不要看 argv（argv 写的是 `runsc-sandbox`）。
★★ 沙箱内反向：`ls /proc` 只有 3 个 PID、**PID 1 是被执行的命令**、`cgroup` 7 个 controller 但**路径全 `/`**。
「进程少」与「cgroup 路径是 `/`」在这种沙箱里是**常态**。

### 50.3 ★★★ 隔离的是内核，不是数据

```
$ runsc do sh -c 'head -1 /etc/shadow; ls /root | head -3; ls /var/log | head -3'
root:$y$j9T$bv.2uCw2…        ← 宿主 shadow
0 / 0.326976 / 0.327461      ← 宿主 /root
alternatives.log / apport.log ← 宿主 /var/log
```

`--overlay2=all:memory` 只约束**写**（进内存覆盖层、不落盘），**读是透到宿主根文件系统的**。
⇒ 「丢进沙箱跑」≠「碰不到宿主数据」；反过来「宿主文件没变」也**推不出「没读过」**。

### 50.4 跑完就走

| 时点 | `/tmp/runsc-*` | `dmesg \| grep -c gvisor` |
|:--|:--|:--|
| 运行期 | `/tmp/runsc-do<随机>` 存在 | 0 |
| 退出后 | **0 个** | **0** |

⇒ ★★ 事后可查的只有：**shell history** · **audit 的 execve（若开启）** · **`runsc` 与 `gvisor-bin/` 二进制本身**。
要抓运行痕迹必须在**运行期**取证。

### 50.5 仪器坑

- **平台是全局 flag**：`runsc do --platform=ptrace …` 报 `flag provided but not defined: -platform`（**rc=0**，只打 usage）；
  正确写法 `runsc --platform=ptrace do …`。
- `runsc --platforms` / `runsc platforms` 在本版本**都不存在**，别照文档抄。
- `pgrep -f runsc` 会匹配到自己的命令行 ⇒ 用 `pgrep -f '^runsc'` 锚行首。

---

---

## 五十一、AD CS 的 OCSP：三条「看起来能用」的假象（v2.10.41 · V-1379 ~ V-1383）

> 环境：WS2019 · <LAB_DOMAIN> 主域控 · Enterprise Root CA。
> 前置：**V-122**（服务名 `ocsvc` 拼错造出三重假阴性）· **V-123**（模板 ACL / 发布两条判据）·
> **V-394**（吊销全链 + 端点 HTTP 200 + 三个未闭环）。本章只补未闭环部分。

### 51.1 签名证书：重装被拒、重启不申领

| 尝试 | 结果 |
|:--|:--|
| `Install-AdcsOnlineResponder -Force`（角色已装） | **FAIL**：`already installed … must first uninstall it` |
| `Restart-Service OcspSvc` | 8 s 后签名证书 **count 仍 0** |
| `Get-Certificate -Template OCSPResponseSigning -CertStoreLocation Cert:\LocalMachine\My` | **Status=Issued**（指纹 `FBDD975A…`） |

⇒ ★★ 判「签名证书在不在」只看 **`LocalMachine\My` 里 EKU = `1.3.6.1.5.5.7.3.9`**，不看服务状态。
★ 发布模板时的 `自动注册: 拒绝访问` 提示 ≠ CA 坏了，先查模板 ACL（V-123）。

### 51.2 吊销配置：没有命令行入口

```
Get-Command *Ocsp*       → ocsp.msc · ocspsvc.exe     （文件，不是 cmdlet）
Get-Command *Revocation* → 空
HKLM:\…\Services\OcspSvc\Responder → 0 子键 / 0 值（只剩 OCSPSecurity）
```

⇒ ★★ 远程会话里**配不了**吊销配置，只有 `ocsp.msc`（GUI）；「手工填注册表」也不可行 —— 没有 schema 样例。

### 51.3 ★★★ 端点 200 ≠ 能应答

```
POST  /ocsp   （任意请求体，Host 用本机）
HTTP=200  Content-Type=application/ocsp-response  Server=Microsoft-IIS/10.0
body = 30 03 0A 01 01        ← responseStatus = malformedRequest(1)
```

签名证书**已装**、`Responder` 未配 ⇒ 响应仍然恒为这一串。
⇒ ★★★ **状态码只能证明 IIS + ISAPI 活着**；判 OCSP 能不能应答必须**解响应体**。
★ 这一臂把 V-394 的「恒固定值」收敛到**吊销配置缺失**（排除了签名证书缺失）。

### 51.4 「验证通过」也不是证据

`certutil -verify -urlfetch` 输出里 `---- 证书 OCSP ----` **为空**、`---- 证书 CRL CDP ----` 有内容（拉到了 `CRL 07`）。
原因是该 CA **没配 AIA**，签发的证书里**没有 OCSP URL** ⇒ 验证器压根不问 OCSP。
⇒ ★★ 「verify 返回 0」= **CRL 链**通过，与 OCSP 无关。

### 51.5 服务端零留痕

| 面 | 实测 |
|:--|:--|
| `CertificationAuthority/OnlineResponder`（+`/Debug` `/Diagnostics` `/Admin`） | **5 个通道全 MISSING**（重装角色后仍缺） |
| `C:\Windows\System32\LogFiles\W3SVC*` | **目录不存在**（IIS 访问日志未开） |
| Application 日志 | 748 条中 OCSP 相关 **0 条** |

⇒ ★★★ 一次**成功拿到 200 的**查询在服务端查不到任何痕迹。
取证口径：写「未在 OCSP 服务端发现访问记录」，**不要**写「无人查询」。

> **v2.10.47 订正（C1）**：本节的「服务端零留痕」是**找错 IIS 日志目录**造成的假阴性 —— 真实目录 `C:\inetpub\logs\LogFiles\W3SVC1`（旧结论查 `System32\LogFiles`），且按 `OCSP` 子串漏掉 `OnlineResponder` provider。IIS 层默认**有痕**（ON/OFF/ON 命中 44→47→47→50→53），**事件层才是固有缺陷**；W3C 约 60 s 缓冲会造假零，须等 flush 复核。取证口径相应改为「IIS 访问日志层有痕、事件通道层零留痕」，见 §五十五 55.11 / V-1412~V-1413。

---

---

## 五十二、Calico `flowLogs`：三个「写了不生效」的开关 + 一条被夸大的排除条件（v2.10.42 · V-1384 ~ V-1389）

> 环境：Calico **v3.33.0** · eBPF(TCX) 数据面 · tigera-operator 安装 · kubeadm v1.37.1 三节点。
> 前置：**V-589**（flowLogs 打通 / 策略名 + 规则索引 / 无鉴权 / goldmane 纯内存）· **V-591**（保留窗口 60 分钟）。
> 本章补 V-589 留下的三条边界，结论与预期不同：**配置读回是对的，行为没变**。

### 52.1 ★★★★ 配置读回 ≠ 生效

| 来源 | `PolicyEvaluationMode` | `LocalReporter` | `CollectorDebugTrace` |
|:--|:--|:--|:--|
| `FelixConfiguration.spec`（我们写的） | `None` | `Enabled` | `true` |
| **felix 启动配置（实际）** | **`Continuous`** | **`Disabled`** | **`false`** |

felix 把完整生效配置打在 `/var/log/calico/felix/@*.u` 的 `Successfully loaded configuration` 行里。
⇒ **判「开关有没有生效」只认这一行**，不认 CR。
行为层三臂（`Continuous` / `None` / `None`+重启 felix）**完全同型**，都出现 `pending` 分叉。

### 52.2 ★★★★★ 这行日志是节点侧唯一的「事实」

```bash
ls -t /var/log/calico/felix/*.u | head -1
grep -o 'FlowLogs[A-Za-z]*:[^,}]*' <file> | sort -u
```

- 位置在**宿主机**（hostPath），文件名 `@400000…u`（daemontools 风格），不是 `kubectl logs` 的内容。
- env 来源的字段带 `(from environment variable)` ⇒ 能区分「这个值是谁给的」：
  `GoldmaneServer` / `FlushInterval` 带标注（生效），三个无效字段不带。
- **只在启动时打印**；运行期改配置不产生新行 —— 所以「日志里没有这一行变化」不能证明配置没被改。

### 52.3 ★★ DS 的 env 不是可写入口，`rollout` 会空转成功

```
kubectl set env ds/calico-node FELIX_FLOWLOGSPOLICYEVALUATIONMODE=None  → env updated
kubectl rollout status ds/calico-node                                   → successfully rolled out（5 秒）
读回                                                                    → env 已消失 · Pod age 22m 不变
```

`ownerReferences` 指向 `Installation/default`（`controller:true`）⇒ **operator 秒级回滚模板**。
⇒ 两个「成功」同时是假的；判据是 **Pod age / UPDATED 计数**，不是 `rollout` 的返回值。

### 52.4 ★★★ 枚举与「文件输出不存在」

- `flowLogsPolicyEvaluationMode` = **`None` / `Continuous`**（文档常写的 `Policy` 不存在）
- `flowLogsLocalReporter` = **`Disabled` / `Enabled`**
- 本版**没有 `flowLogsFile*`** ⇒ 想把 flow 落成文件**做不到**；`LocalReporter=Enabled` 也不产生 socket
  （`/var/run/calico` 只有 `bird.ctl` / `bird6.ctl` / `ipam.lock` / `endpoint-status`）。

取证口径：写「**本版无文件输出能力**」，不要写「未测」——后者会让人误以为换个开关就能落盘。

### 52.5 ★★★★ `pending` 分叉 = 策略变更已生效到流量层

```json
{"action":"Deny",
 "policies":{"enforced":[""], "pending":["allow-cli5-srv5"]}}
```

`policies` 是**对象**不是数组。平时 `pending` 等于 `enforced`，只有在**流活跃期间发生策略变更**时才分叉。
⇒ 只读 `enforced` 会得出「策略还没生效」的错判；分叉本身就是「新策略已被重新评估」的签名。

### 52.6 ★★★ 无鉴权与 `calico-apiserver` 无关

| 请求 | 结果 |
|:--|:--|
| 无 token | **200** + 完整记录（20,920 B） |
| 伪造 `Bearer eyJhbGciOiJub25lIn0…` | **200**，同尺寸 |
| 垃圾 Basic | **200**，同尺寸 |
| 错误路径 `/api/v1/flows` | 200 + **`text/html`**（`error_page 404 =200`） |

`calico-apiserver` **两副本 Running** 也照样如此 —— 因为 `whisker-backend` 的 env 里
`LOG_LEVEL`/`PORT`/`GOLDMANE_HOST`/`TLS_*` **没有任何认证变量**。
⇒ ★ 订正 V-589 的排除条件：不是「未部署 apiserver 才无鉴权」，而是**这一版没有可开的鉴权**。
★ 仪器：正确路径 `Content-Type` 是 **`text/plain`**，判「返回是不是记录」只能**解析 body**。

---

---

## 五十三、LKM 摘链隐藏：四个面一起消失，扫描器全判 OK（v2.10.43 · V-1393 ~ V-1397）

> 环境：Ubuntu 22.04 · 内核 **5.15.0-202-generic** · ghostscan（Rust，本地编译）· 自编三级隐藏样本。
> 前置：**V-1334**（53 个 scanner / 9 类输出，6 类是环境常态）· **V-1341**（eBPF 目录项隐藏召回 1/1 但区分度 0）。

### 53.1 ★★★★★ 摘链让「四源」同时失效

| 面 | 基线 | L1（摘链表） | L2（+删 sysfs） | L3（+留全局符号） |
|:--|--:|--:|--:|--:|
| `/proc/modules` | 0 | **0** | **0** | **0** |
| `lsmod` | 0 | **0** | **0** | **0** |
| `/sys/module/<name>` | — | **在** | **无** | **无** |
| `/proc/kallsyms` | 0 | **0** | **0** | **0** |

★★★ **kallsyms 列模块符号是遍历 modules 链表**（同机 `nft_fib_ipv6` 等模块符号共 23,939 行），
所以摘链等于把 kallsyms 这一面一起拿走 —— 「proc / sysfs / kallsyms 三源互证」在这类隐藏面前**结构性失效**。

样本做法（L2）：

```c
list_del_init(&__this_module.list);      /* /proc/modules、lsmod、kallsyms 一起消失 */
kobject_del(&__this_module.mkobj.kobj);  /* /sys/module/<name> 也没了 */
```

### 53.2 ★★★★ ghostscan 全判 OK（召回 0 / 区分度 0）

同一次开机内四次运行，输出 **md5 全为 `c2c9f8f1`、141 行逐字相同**：

| 扫描器 | 输出 | 备注 |
|:--|:--|:--|
| `[Module list linkage tamper]` | **OK** | 我们正是在改 modules 链表（摘了 3 个模块） |
| `[Kernel taint with no visible cause]` | **OK** | 当时 `tainted=12288`（out-of-tree + 未签名模块） |
| `[Hidden LKM (proc/sysfs vs kallsyms clusters)]` | 只有基线就有的 `bpf missing_in=…` | 对三个样本无感 |

⇒ 报告口径：**「ghostscan 未告警」不能作为「未发现隐藏模块」的依据**。

### 53.3 ★★★ 基线只能同一次开机内取

重启后复跑与重启前差 **42 行**：`io.systemd.nat` 的 `anon_set_unresolved` 告警消失、
`netlink_only`/`proc_only` socket 归属因服务重启而 pid 变化。⇒ 跨重启的输出差异先归因环境，再谈隐藏。

### 53.4b ⚠️ 本轮只测一种隐藏手法

只覆盖「**摘 modules 链表 + 删 sysfs kobject**」这一种 LKM 隐藏；**pid 摘链（`detach_pid`）/ 系统调用表改写 / kprobe 过滤** 未测，不得据此外推。
⇒ ✅ **已实测（v2.10.43 · V-1393~V-1396）**：三级 LKM 摘链隐藏样本（L1 摘链表 / L2 +删 sysfs / L3 +留全局符号）在 ghostscan 上四次输出 md5 全同、全判 OK、召回 0 / 区分度 0（见 §53.2），本条不再列为边界。★ 「只测一种隐藏手法」指手法类型，不外推到 pid 摘链 / 系统调用表改写 / kprobe 过滤 —— 后者的 ghostscan 召回见 V-1400 边界，按纪律 29 不在本清单单列。

### 53.4 ★★ 清理只能重启

`rmmod zzhide3` → `Module zzhide3 is not currently loaded`（**rc=1**）；`rmmod zzhide` → `No such file or directory`（**rc=1**）；
`grep <名字> /proc/vmallocinfo` → **0 命中**。重启后 `lsmod/proc_modules/sysfs/dmesg/tainted` **全 0**（模块只在内存、不落盘）。

### 53.5 ★★ OCSP 吊销配置：三条程序化通道都没有（V-1397）

| 通道 | 实测 |
|:--|:--|
| WMI | 只有 `Win32_Perf*Data_OcspSvc_OCSPServer*` / `OCSPISAPICounters`（性能计数器） |
| `certutil` | 只有 `-downloadOcsp` / `-vocsproot`，**无配置动词** |
| 注册表 | `…\Services\OcspSvc\Responder` 下只有 `OCSPSecurity` 一个值 |

且 **`quser` → `No User exists for *`**（本机无交互式会话）⇒ **必须控制台 + GUI**。

### 53.6 ★★★★★ 改 `sys_call_table` 在这版内核上静默失效（V-1398）

```
[模块侧] sys_call_table[217] ffffffff943bdee0 -> ffffffffc0a1f000   (rc=0，读回一致)
[用户态] /proc/kcore 直读表项 = 0xffffffffc0983000                 (写入确实落盘)
[行为]   ls 仍看得到被过滤的文件；getpid/write 探针 hits=0
[对照]   register_kprobe("__x64_sys_write") rc=0, addr=0xffffffff943a3b60, hits=20
         ↑ addr 与改表前 sys_call_table[1] 的原值完全相同 ⇒ 函数被直接调用，表没被读
```

根因一眼可见：

```
T x64_sys_call      ← 派发走这里的 switch
D sys_call_table    ← 仍在，但已是遗留符号
```

⇒ **判据：动手前 `grep -w x64_sys_call /proc/kallsyms`**。有它，改表就是白改 —— 不报错、不崩溃、行为不变，
最容易被当成「hook 成功」。

### 53.7 ★★★ 用 `set_memory_rw` 改表项会 oops（V-1399）

```
BUG: unable to handle page fault   CR2: ffffffff9f2009e8   (= sys_call_table + 217*8)
RIP: 0010:patch_slot+0x3e/0x5e [zzsct]
insmod ... Killed   (rc=137 = SIGKILL)
```

页仍是只读 ⇒ 写只读页直接 oops，模块 refcnt 卡 1，只能重启。同机改用 **CR0.WP 清位**才写入成功。
★ `insmod` 失败可能是 SIGKILL，要看 **rc**，不能只看有没有输出。

### 53.8 ★★★★ 粗暴 `detach_pid`：隐藏成功与可判同时发生（V-1400）

| 观测 | 结果 |
|:--|:--|
| `/proc/<pid>` / `ps` | 均消失 |
| 心跳文件 | 仍在增长（进程没死） |
| 内核 | `watchdog: BUG: soft lockup - CPU#2 stuck for 179s! [sh:4871]` |
| 栈顶 | `RIP: wait_consider_task+0x60/0x340` |
| dmesg 身份行 | `CPU: 2 PID: 4871 Comm: sh` |

⇒ **一个不在 `/proc` 里的 pid 出现在 dmesg 里** = 矛盾证据，可直接当线索。
★ ghostscan 的反应是 `pid=4871: No such file or directory (os error 2)` —— 是**错误行**，不是「隐藏进程」告警；
判读时别当噪声跳过。

### 53.9 ★★ kprobe 是这版内核可行的间接面（V-1401）

`register_kprobe` 对 `__x64_sys_write` 返回 rc=0、`addr` 等于改表前表项值、两次操作 **hits=20**
⇒ 「kprobe 挂得上」与「改表无效」同时成立：问题在**派发路径**，不在权限或加固。
要在这类内核上做 syscall 级观测，用 **kprobe/ftrace**，别改表。

---

## 五十四、AD CS OCSP 吊销配置落地后的 Good 态 / 缓存假阴性 / nonce / 工具坑（v2.10.45 · V-1402 ~ V-1408）

### 54.1 ★★★ 垃圾请求体回 `malformedRequest` 是应然（V-1402）

```
[旧做法] POST /ocsp  body = 30 03 0A 01 01   (5 字节垃圾请求体)
         → OCSPResponse{ responseStatus = malformedRequest(1) }
         ⇒ 写成「端点不能应答 / 恒回固定串」
[真实请求] openssl ocsp -issuer ca.der -cert leaf.der -url /ocsp -resp_text -noverify -no_nonce
         → OCSP Response Status: successful (0x0) / Cert Status: good
```

`30 03 0A 01 01` 是**任何合规 responder 对非法请求的正常反应**（坏输入得坏输出），
拿它当「不会应答」的证据等于用坏输入验证坏输出。⇒ **判「能应答」必须用真实 OCSP 请求 + 解响应体的
`responseStatus` 与 `singleResponse`**；`HTTP 200` + `application/ocsp-response` 只证明 ISAPI 活着。
订正对象是 v2.10.41 §2.3 的推理，不改写其已发事实。

### 54.2 ★★ 吊销配置落地后的 Good 态闭环（V-1403）

控制台「添加吊销配置」`lab1-ca-ocsp`（`CAConfig` / `SigningCertificateTemplate=OCSPResponseSigning` /
`BaseCrlUrls` 固定 UNC）后，现有机器证书与一次性证书两臂真实请求均：

```
OCSP Response Status: successful (0x0)
Response Type: Basic OCSP Response
Responder Id: ECD168D5AFA62914B420C8DEE9060A7427FE75C3
Cert Status: good
This Update: Nov 8 11:46:13 GMT   Next Update: Nov 16 00:06:13 GMT
```

⇒ v2.10.41 未闭环的 Good 态已闭环。V-1397「无程序化通道」结论不变，只是已被 GUI 绕过。
两臂 `This/Next Update` 完全相同 ⇒ 响应按 CertID 分别缓存，且来自生成它的那份 CRL。

### 54.3 ★★★★★ 吊销 + 发新 CRL 后 OCSP 仍报 `good`：缓存假阴性（V-1404）

| 时刻 | 动作 | OCSP 结果 | `Produced At` | `This Update` |
|:--|:--|:--|:--|:--|
| 22:31 | 吊销前首次查询 | `good` | 14:31:44 | 11:46:13 |
| 22:32 | `certutil -revoke <serial> 1` + `certutil -crl` | — | — | — |
| 22:33 | 吊销后立即查询 | **`good`** | **14:31:44（冻结）** | 11:46:13 |
| 22:34 | `Restart-Service OcspSvc -Force` 后 | **`good`** | **14:31:44（仍冻结）** | 11:46:13 |

对照硬证据：新 CRL `Number 8` / `Last Update: Nov 8 14:22:22 GMT` **已含**
`Serial Number: 5B0000000E…000E` / `Reason Code: Key Compromise`；
但响应 `This Update = 11:46:13` 对应**旧 CRL**，响应 `1.3.6.1.4.1.311.21.4 = 261115115613Z`
而新 CRL 是 `261115143222Z` ⇒ 两份不是同一代 CRL，返回的是**缓存的响应体**。

⇒ **取证口径：「OCSP 查到 good」推不出「证书未被吊销」**。判吊销必须同时看
**CA 的 CRL 内容**与 **OCSP 响应的 `This Update` / `Produced At`**，不能只信 `Cert Status`。
这是「假零 / 假阴性」家族在 PKI 面的新成员，窗口到 `Nov 16`。

### 54.4 ★★★ 重启 `OcspSvc` 不刷缓存：ISAPI 内存缓存（V-1405）

官方《Modify the Online Responder Web Proxy》：Web proxy 缓存
「implemented as an **ISAPI extension hosted by IIS**」「**an in-memory cache only**」
⇒ 缓存在 IIS/w3wp 的 ISAPI 扩展内存，**不在 OcspSvc 服务进程**；
同页「The cache item validity period is set by default to the certificate revocation list (CRL)
validity period from which the response was generated」⇒ 缓存项有效期 = 生成它的 **CRL 有效期**，
与实测 `Next Update Nov 16` 一致。[MS-OCSPA] §3.2.1.2 `MaxNumOfCacheEntries=5000` 是条数上限、不是时长。

⇒ 别用 `Restart-Service OcspSvc -Force` 想清缓存（实测 `Produced At` 仍冻结、仍 good）。

### 54.5 ★★ 带 nonce 默认被拒 `unauthorized (6)`（V-1406）

```
openssl ocsp ... -resp_text -noverify        # 不带 -no_nonce ⇒ 带 nonce
→ Responder Error: unauthorized (6)
```

官方《Revocation Provider Signing》：NONCE 支持默认关闭，收到带 nonce 的请求会
「reject the request with an "unauthorized" error」；「The Microsoft OCSP client does not support
the nonce extension」；选中后才会「ignore any cached OCSP response」并重新生成响应。
⇒ **「加 nonce 绕缓存」这条通用手法在 AD CS 默认配置下直接失败**，失败形态是 `unauthorized (6)`，
容易被误判成「OCSP 服务不可用 / 无权限」。★ [MS-OCSP] §3.2.5：`unauthorized` 也可来自
请求条目超上限 / CertID 哈希非 SHA-1 / 未识别 critical 扩展 ⇒ **不可单一归因**。

### 54.6 ★★ `certutil -getconfig` 多行输出致 `certreq` 挂死（V-1407）

`certutil -getconfig` 是**带标签的多行文本**（`配置: <CA>` + `CertUtil: -getconfig 命令成功完成`），
`.Trim()` 后整个喂给 `certreq -submit -config` ⇒ certreq 解析失败并**弹交互式 CA 选择框，挂死 180 s**
（`rc=124` / 输出 0 字节，看起来像通道断了）。诊断时 `certreq -new` 其实早已成功、产物在盘上
⇒ 又一次「零结果不可信」。

⇒ **`CAConfig` 写死**（或从注册表 `CertSvc\Configuration` 读子键名）；
外部命令一律装进 `Start-Job` + `Wait-Job -Timeout`。

### 54.7 ★★ `User` 模板按 AD 重建 Subject（V-1408）

请求写 `CN=ocsp-test-01`，实际签发 `CN=Administrator, CN=Users, DC=lab1, DC=com`；
`certreq -submit` 带 `0x80094004`（AD 发布失败）但证书仍签出。
⇒ **造测试输入必须回读产物**（看实际 Subject 与 serial），不能假设请求字段被保留。

---

### 54.8 ★★★★★ Good / Revoked 两态闭环：清 ISAPI 缓存后的 `revoked` 与两个刷新信号（V-1409）

22:52 重启 `W3SVC` 清 IIS ISAPI 扩展内存里的 OCSP 响应缓存并恢复后，Good / Revoked 两态闭合：

| 时刻 | 动作 | OCSP 结果 | `Produced At` | `This Update` |
|:--|:--|:--|:--|:--|
| 22:34 | `Restart-Service OcspSvc -Force` 后 | `good` | 14:31:44（仍冻结） | 11:46:13 |
| 22:52 | `Restart-Service W3SVC` 清 ISAPI 缓存并恢复后 | **`revoked`** | **14:52:41（前进）** | **14:22:22（追上新 CRL）** |

返回 `Cert Status: revoked` / `Revocation Time: Nov 8 14:32:22 GMT` /
`Revocation Reason: keyCompromise (0x1)`，与新 CRL 里的 `Key Compromise` 条目完全一致。

⇒ **判「响应是否已刷新」看两个可观测信号**：`Produced At` 是否前进、`This Update` 是否追上当前
CRL 的 `Last Update`。两者都冻结 ⇒ 拿到的是缓存副本（V-1404 的假阴性）；两者前进 ⇒ 才是新签发的响应。
与 V-1404 构成**正反两臂**：同一张证书，CRL 缓存窗口内报 `good`、清 ISAPI 缓存后报 `revoked`。

★ **运维坑**：`Restart-Service W3SVC -Force` 会卡在 `StopPending`，期间 `/ocsp` 返回 **HTTP 503**
（openssl 报 `content type mismatch`），必须显式 `Start-Service W3SVC` 恢复；已恢复
`W3SVC=Running / OcspSvc=Running`。别把这段 503 误判成「OCSP 服务挂了」。

> 边界：臂②启用 NONCE 支持后带 nonce 查询、臂③等 11-16 02:42 GMT CRL 过 `NextUpdate` 自然刷新，
> 本轮均未执行（按纪律 29 写「本轮未执行」，不写「环境不支持」）；只测 WS2019 + 单层 Enterprise Root CA。

---

## 五十五、P1 批次 · 行为面 / 稳定形态 / 配置面补强与四条结论订正（v2.10.47 · V-1410 ~ V-1419）

> 本版按「补强 / 订正」收敛（查重裁决已登记于维护侧开工门禁凭据，不随包发布）：命中的
> V-1316（`getdents64` 改 `d_reclen` 隐藏）、V-1406（nonce 默认被拒）、V-340（rootless 仍未实测）、
> A584（内核 hook 面）都是**已有判据**，本轮只补行为面 / 稳定形态 / 配置面，不写「首次发现」。
> 事实源为 11-09 四组 P1 实验文档（根目录，不随包发布）。

### 55.1 ★★★★★ `query_log_limit` 截断不破坏行结构（V-1410）

```
query_log_limit=1024  →  超长查询被静默截到固定 1085 B
无 `...` 标记 · 仍 `,0` 结尾 · H5000 丢 4001 B · 半行 0
```

⇒ **「行数齐全」推不出「内容完整」**。判日志完整要**数字节**不是数行；`,0` 结尾只证明
切在事件边界，不证明字段齐全。与 V-350（活动审计文件在不在）互补：那次管「文件」，本条管「单行」。

### 55.2 ★★★★★ 真 rootless 容器数据不在 `/var/lib/containers`（V-1411 · 订正 V-340）

| 形态 | 数据目录 | owner | 存储 |
|:--|:--|:--|:--|
| rootful | `/var/lib/containers` | 0 | overlay |
| rootless | `~/.local/share/containers` | 1000 | vfs 全量副本 |

宿主 `/proc` 见 `uid_map 0 1000 1 + 1 100000 65536`。⇒ 按 rootful 路径找必假零
（纪律 66 差集型扫描器同族）。**订正 V-340**「rootless 形态仍未实测」，本轮已闭环。

### 55.3 ★★★ OCSP 缓存窗口由 CRL 有效期定（V-1412）

`MaxAge 86400→60` 只改 HTTP `Cache-Control`；`RefreshRate=1` 等 80 s，响应体 B64 / ETag
逐字节不变、`Produced At` 冻结，`Expires` / `Last-Modified` 恒锚定生成它的 CRL。
⇒ `MaxAge` / `RefreshRate` 都缩不了缓存窗口；与 V-1404 互补（怎么刷 vs 刷不了什么）。

> **订正注记（v2.10.49 · C6）**：`RefreshRate` 官方单位 = **毫秒**（`[MS-OCSPA] §3.2.4.1.1 GetOCSPProperty (Opnum 3)` 处理规则表逐属性写明单位；
> `[MS-OCSPA] §3.2.1.2 ResponderProperties` 表本身不写单位，是上轮「按分钟理解」的陷阱源）。
> `RefreshRate=1` = 1 ms，等 80 s 覆盖约 **8 万个周期** ⇒ 本条结论不变且更强、不重跑。

### 55.4 ★★★★★ `SigningFlags` 位 `0x100` 启用 NONCE（V-1413 · 补强 V-1406）

`OCSP_SF_ALLOW_NONCE_EXTENSION=0x100` 把 `SigningFlags` 由 `605` 改到 `861` 后，带 nonce
请求**逐字节回带 nonce**、good / revoked 两态正确（1569 / 1592 B 新签名）；但
`Produced At` 仍冻结 ⇒ 「实时」判据须改用「nonce 回带 / 响应体每次不同」。恢复 `605` 后
nonce 回 `unauthorized (6)`。8+1 臂确认四类成因，且 **responder 按 hash 值而非算法 OID
匹配**（sha256 OID + 20B SHA1 值 → good）。⇒ 不把「nonce 默认被拒」再写一条。

### 55.5 ★★★ CAB / MSI 签名链三门（V-1414）

带 `-CAfile` 验签 `ok` / 不带 `failed` / Windows `UnknownError` 但能读 Signer ⇒
**「有签名」≠「校验通过」**。CAB 签名落尾部 extra bytes（工具报具体值，上轮自签样本 1648 B）；MSI 是 OLE（`d0cf11e0`）+ 28 表 +
内嵌 CAB，签名在内部流（+2560 B）且 `7z l` 不显式列出 ⇒ 工具口径必须注明。

> **v2.10.49 补强·订正**：官方 `access-x-none.msp` 本身无内嵌签名、签名在外层分发 CAB；
> 外层微软签名（Issuer `Microsoft Windows Code Signing PCA 2024`）在默认信任集下仍
> `Signature verification: failed` 但 `Number of verified signatures: 1`、摘要自洽 ⇒
> 「有签名」≠「校验通过」是信任集机制问题、非自签特例（补强 V-1414）。另 CAB 尾部
> `extra bytes` 随样本而变（自签 1648 B / 官方 10704 B），不写死定值，用工具报具体值。

### 55.6 ★★★★★ 检测面可见 ≠ 行为面生效：BPF LSM（V-1415）

`bpf_program__attach_lsm` **成功**（`LOAD_RC=0`、pin 3 文件、prog 12→13 / link 0→1 /
bpffs 0→3），失败的是 **hook 分发** —— 活动 LSM 栈不含 `bpf`，`call_int_hook` 不遍历
bpf 回调 ⇒ mprotect 三臂 rc=0、hits/denies=0。官方 LSM 管理文档：`CONFIG_LSM` 是编译期
有序列表、`lsm=` 可覆盖、活动栈读 `/sys/kernel/security/lsm` ⇒ `CONFIG_BPF_LSM=y` ≠ 已激活。
**状态 NOTE（受阻但定位到官方机制）/ 检测面 PASS**，与纪律 64 同族。

### 55.7 ★★★★★ 断言器假 PASS：证据自引用污染（V-1416）

`audit_lines 4→10→16` 全是 `type=EXECVE` 里 argv 含 `p1d_lsm` 的 `find` / `auditctl` /
`grep` 命令自身，无一条 mprotect 事件、`audit_denies=0` ⇒ 据此判「审计日志变化 PASS」是
**假 PASS**（纪律 18「检查器自己也要被检查」）。断言前先剔命令自身事件，判「发生」看目标
事件类型与 deny 计数。

### 55.8 ★★★ kprobe 改参数造成行为分叉（V-1417 · 补强 A584 / V-1401）

臂0 `hits=470 changed=0 open_fd=3`；臂1 `hits=184 changed=15 open_fd=-1
open_errno=9 (EBADF)`。`pre_handler` 写 `regs->di` 改入参且 `return 0` 让原函数照常执行。
双限：safe mode 拒 `override()`、`--unsafe` 挂非白名单仍 `EINVAL`；臂3 NOTE（候选全是
宏 token、`fail_function/` 不存在）。与 v2.10.44 只测 hits=20 形成对照。

### 55.9 ★★★★★ pid 稳定形态成立（V-1418 · 补强 V-1316 · 与 V-1400 正反臂）

不动 pid 结构、只在 proc 枚举输出面并 `d_reclen` ⇒ `proc_ls=0` / `ps_lines=0` 隐藏成功、
`taskcount=262 victim_seen=1` 与基线相同（旁路枚举器 ground truth）、心跳 `grow=1945`、
60 s `softlockup_hits=0`、卸载全回基线。map 名修复 `p1d_target`→`p1d_ph_target`。
**任务3 = PASS，不是 FAIL**。边界：**枚举面隐藏 ≠ `/proc/<pid>` 路径不可达**。

### 55.10 ★★★★ `FlowLogsEnabled` 生效证据在 attach 行（V-1419）

`attach.go 245` 的 `AttachPoint` 行内 26/24/10 条 `FlowLogsEnabled:true`，而全局
`Successfully loaded configuration` 行无该字段 ⇒ 只 grep config 行会假「未启用」（纪律 2）。
`/api/v1/flows` 等 200 是 SPA HTML、正确路径 `/whisker-backend/flows`；`curl code=000`
不采信为「0 条」（纪律 61）。阳性对照必须查到 >0 条记录。

### 55.11 四条既有结论订正（C1~C4 · 不占判据编号 · 纪律 27 四层一起改）

| # | 被订正的旧结论 | 本版实测 |
|:--|:--|:--|
| C1 | v2.10.41 / v2.10.45「OCSP 服务端零留痕」 | 是**找错 IIS 日志目录**造成的假阴性：真实目录 `C:\inetpub\logs\LogFiles\W3SVC1`（旧结论查 `System32\LogFiles`），且按 `OCSP` 子串漏掉 `OnlineResponder` provider。IIS 层默认有痕（ON/OFF/ON 命中 44→47→47→50→53），**事件层才是固有缺陷**；W3C 约 60 s 缓冲会造假零 |
| C2 | v2.10.36「跨用户不可读归因于凭证文件 600」 | 根因是 **`/root` 目录 700**；`/tmp` 双臂 644 / 600 才分离出「目录权限」与「文件权限」；uv 自建凭证 644 / `.lock` 666 |
| C3 | v2.10.36「静态 `.vhd` 要 `qemu-img info` 才能认」 | 静态 VHD 的 `qemu-img info` **竟报 `raw`**（头是 FAT 引导扇区、`conectix` 只在尾部 footer）；动态 VHD 头即 `conectix`、VHDX 头 `vhdxfile` ⇒ **判据改看头 8 字节魔数** |
| C4 | v2.10.43「iptables 下 flowLogs 假零」只有现象面 +「felix 0 报错」口径过粗 | ① 官方 `bpf-observability.md` 静态根因：flow logs 是 BPF `tc.c` 写 `BPF_MAP_TYPE_RINGBUF` 的 per-flow 事件、`CALI_GLOBALS_FLOWLOGS_ENABLED` 属 eBPF 数据面专属；② §A-2E 运行时证据：BPF 臂 75 s `items=13` 含 `Deny cli-a2→srv`、Iptables 窗口 0 条、切回 `items=7` 全在切回之后，`cali-* 0→384/339/155`、`globals 38→0`、`cali_rb_evnt` pin 消失；③ **报错分层**：Iptables 稳定期 30+ 条 `Failed to connect to flow server` WARNING、node02 22 条 `[ERROR]` 全是 nftables 表加载 ⇒ **flow 相关 ERROR=0**，切回后 WARNING 归 0 ⇒ 属切换期服务网络副作用，**不推翻功能层静默，但不能笼统写「0 报错」** |

> 四条订正已在 FV 旧判据段、CB 能力行、本手册、专题 reference 边界行四处同步回写；
> 根目录实验文档（历史已发事实）不改内容，只在发布记录里给出订正说明。

---

## 五十六、P2 批次 · 三条证据已落盘的判据与 C5 边界口径订正（v2.10.48 · V-1420 ~ V-1422）

> 本版按「补强 / 订正 / 新变量」收敛（查重裁决已登记于维护侧开工门禁凭据与计划文件，均不随包发布）：N7 / N8 / N16 三条证据均已在 11-09 实验文档落盘，**零实验成本**，
> 一律不写「首次发现」。事实源为根目录 11-09 实验文档（不随包发布）。
> 另含 **C5 边界口径订正**（kernel 3.10 由「待办」改「边界订正」，见 56.4）。

### 56.1 ★★★★★ `rawlog_dir`「有 rawlog」≠「凭据可见」（V-1420 · N7 · 补强）

```
dovecot 2.4.5 隔离服务 · rawlog_dir=...
.in  (103 B)   A2 SELECT INBOX / A3 FETCH 1 (BODY[]) / A4 LOGOUT   ← 从 A2 起
.out (1397 B)  A1 OK … Logged in + FETCH 正文 P1C-RAWLOG-BODY-SECRET-42
★ A1 LOGIN（含明文口令）请求行缺失 ⇒ 不落 .in
```

⇒ `rawlog_dir` 记录的是 imap 进程 **post-login** 之后的原始流，LOGIN 属 login 进程 / 被口令保护排除。
报告写「逐条 IMAP 命令」必须注明这一截断；找凭据不要指望 `.in`，`.out` 只有 `A1 OK` 响应。
该结论在 v2.10.47 已作为「已实测的边界说明」落在 known-limits，本版升为 FV 判据（补强）。

### 56.2 ★★★★★ M7 rejoin 丢弃量化：0/30 全丢弃、10/10 保留（V-1421 · N8 · 新变量）

| 通道 | 读数 | 判读 |
|:--|:--|:--|
| 面板（离线前） | `messages=0` | 假象 |
| 面板（改内容后） | `messages=30` | 假象（实际应为 10） |
| `/get` 真实读取 | `old_payload_hits=0/30` · `new_payload_hits=10/10` · `returned_items=10` | **权威** |
| 同步态 | 「全同步」· 全程无报错 | 不等于本地旧数据保留 |

⇒ **判「数据有没有丢」不能取面板快照，必须 `/get` 真实读取消息体并数序号**（纪律 20/21/51）。
与 V-1410「行数齐全推不出内容完整」同族：本条是「面板齐全推不出消息完好」。
**边界**：本轮是 stop/start（镜像队列自动重新同步），**未经过 `forget_cluster_node` 拓扑变更**，
两者同型但路径不同，结论不外推到 forget 场景。

### 56.3 ★★★★★ operator「双假成功」形态取决于是否真重建 Pod（V-1422 · N16 · 订正 v2.10.42）

```
BEFORE   gen=17 · 三 pod 13h（gfp8d / bxjsk / hk564）
set env  → env updated                      （假成功 1）
rollout  → successfully rolled out（5 s）    （假成功 2）
t+6s     gen=19 · env 回两条原值 · master 出现 calico-node-9td79 0/1 PodInitializing 6s
稳定后   gen=19/19 3/3 · 9td79 1/1 Running 86 s · node01/02 仍 13h
```

⇒ env 被 operator 秒级回滚（根因 `ownerReferences` → `Installation/default` · `controller:true`）
与 v2.10.42 一致，但**本轮 master 一个 calico-node 确实重建**、另两台未动 ⇒ **订正 v2.10.42
「Pod 全未重建」**：双假成功的形态取决于 operator 是否真重建 Pod，本轮为**部分重建**。
判「是否真重建」必须读 `creationTimestamp` / AGE **逐个 pod 比对**，不能只看 `rollout status`。
gen 17→19 属 operator 正常渲染、非残留改动，终态 env 恢复、3/3 Ready。
按纪律 27 在 FV 的 V-1386 段**只加订正注记、不改写已发事实原句**。

### 56.4 C5 边界口径订正（kernel 3.10 由「待办」改「边界订正」）

`true-positive-recall-kernel7.md` **§4 边界行**写「3.10 未覆盖该规则」，但同文档 **§6 状态表 L116**
写「S4 规则在 kernel 3.10 上的回测 ✅ 已完成（T2-13，见 §8）」、**§8** 有
`2026-09-27 · CentOS 7.9 / 3.10.0-1160.el7` 完整 6 路载荷回测（召回 3/3、CentOS 误报 2 条
glibc `/tmp/#\d+ (deleted)` 需白名单、`flags=='r-x'` 在 `/proc` 源恒 0）⇒ §4 是
**补测前时点快照未同步**，不是真缺口。

按惯例**只加醒目订正注记、不删原句**：说明 S4 在 3.10 已回测；**真实残留是数据源差异**
（实时 `/proc` vs Volatility `proc.Maps` 镜像，字段位不同）⇒ 采用前仍须在
**目标内核 + 目标数据源**复跑并做阳性对照。`known-limits` 对应源行同步收窄、重生成，
收窄后的边界归入「已实测的边界说明」；只读工装 `_boundary_conflict_check.py --check` 的
STRONG 由 1 归零（30 条里唯一一处「负面边界 ↔ 已完成结论」冲突）。
查重裁决第 4 / 15 条：3.10 = 订正（改边界口径）/ 跳过（已闭环，不重跑、不造靶机、不降内核）。

### 56.5 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.48.tsv`（27 条查询 / 21 条命中逐条裁决）、
  `_release/_gate2148_plan.log`（`--plan` 实证日志）。出包时由 `pack_expert.py` 的
  **H-19f**（凭据校验）/ **H-19g**（5 例自证）硬挂接，FAIL 不出包。
- 纪律 27 四层：FV 旧判据段（V-1386 加订正注记、V-1419 边界注记「N7/N8/N16 已入包」）·
  新判据 V-1420~V-1422 · 本手册 §五十六 · 发布记录「查重裁决」小节。
- 一律按「补强 / 订正 / 新变量」写，不写「首次发现」；证据均来自 11-09 已落盘实验文档，零实验成本。

---

## 五十七、P2 批次（二）· OCSP 事件留痕 / 条目上限 / 附件判型 / 供应链认证头 / 审计日志三态假零（v2.10.49 · V-1423 ~ V-1427）

### 57.1 ★★★★★ OCSP 事件留痕可开启：AuditFilter 位掩码与 Security 5125（V-1424 · C1 推论订正）

`AuditFilter` 默认 `0`：请求照常返回 200，Security 日志 0 条。置 `0x4` 后每次合法 POST 都写 **5125**
（A request was submitted to OCSP Responder Service.）；置 `0x1` 写 **5120**（服务启停）；
`0x2` / `0x8` 本环境实测 0 条。另开 SACL 后 `0x4` 仍只 1 条 5125，与无 SACL 完全相同 ⇒ 5125 是应用层审计、
**SACL 不是前提**。取证口径：查请求留痕查 Security 5125、查启停查 5120，并先读 `AuditFilter` 当前值；
`OnlineResponder` 通道 MISSING 是事实，但**不能推出「事件层没有留痕能力」**（默认关闭而已）。

### 57.2 ★★★★ MaxNumOfRequestEntries 与 W3SVC 重启顺序；双条目被拒 = 200 + 5 B（V-1425）

缺省时双条目请求返回 HTTP **200** + 响应体 **5 B** `30 03 0A 01 06`（`unauthorized(6)`）；置 2 后
只重启 `OcspSvc` 仍是 5 B，追加 `Restart-Service W3SVC` 才返回 **1709 B**（双 `SingleResponse`）。
四臂全程 HTTP 200、Application 500 相关 0 条 ⇒ 上轮「HTTP 500」是配置竞态误读。
删值后不重启 W3SVC 仍返回 1709 ⇒ 收尾必须「删值 + 重启 W3SVC + 复探拒绝」三件齐全。
`MaxIncomingMessageSize` 不是放行前提。

### 57.3 ★★★ MSP / MSI 判型：魔数不够，看 msiinfo 4 表与 PATCH_CAB（V-1423 · 补强 V-1414）

官方 `access-x-none.msp`（19,894,272 B）与 MSI 头 8 字节同为 `d0cf11e0`、`7z` 同为 Compound；
`file` 的 Title / Revision 与 `msiinfo suminfo` 读的**不是同一份** SummaryInformation（MSP 有多个子存储）。
判型看 `msiinfo tables` 是否出现 `MsiPatchSequence` / `MsiPatchMetadata`（MSP 仅 4 表，MSI 28 表）
与 `7z l` 是否见 `PATCH_CAB` 和 `#` 前缀 transform 子存储；引用补丁号必须注明取自哪个工具。

### 57.4 ★★★★ 供应链认证头四类形态与「挑战型」陷阱（V-1426 · 补强 V-1358）

八工具实测：Bearer（npm / pnpm）、Basic preemptive（gradle、pip / uv / poetry）、
Basic 挑战后重发（NuGet、sbt / Coursier：先 401 再带 Basic，日志成对）、裸 token（gem、cargo，无前缀）。
cargo 只有 `PUT /api/v1/crates/new` 带认证，index 与 `config.json` 全不带 ⇒ 按 index 抓不到凭证。
`npm config get` 报 protected 仍发送、gem / cargo 不回显仍发送 ⇒ 回显与发送无关。
按 `Bearer|Basic` 过滤会漏裸 token；挑战型只看首个请求会漏凭证。

### 57.5 ★★★★ 审计日志三态假零：写满静默 / 限长截断 / 轮转不归零（V-1427）

写满时 `server_audit_writes_failed` 0→31 而 `Server_audit_last_error` 为空、文件无内容 ⇒ 写满是静默失败；
`query_log_limit` 三档（0/64/1024）都以 `,0` 结尾、半行 0，但 1024 档静默丢弃 987 B ⇒
「行数齐全 / 结构完整」推不出「内容完整」；`rotate_now=ON` 后 21 行 1978 B 全量进 `.1`（diff rc=0），
但活动文件不归零（轮转后 SQL 立刻写入）⇒ 判据用「轮转前活动文件 vs `.1`」而不是「活动文件必须为空」。
`rotate_size=0` 会被取最小值 100，干扰判据，实验须显式设大。

### 57.6 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.49.tsv`（26 条查询 / 19 条命中，逐条四选一）、
  凭据 `.start_gate_2.10.49.json`；打包时 `pack_expert.py` 的 **H-19f** / **H-19g** 硬挂接，FAIL 不出包。
- 纪律 27 四层：FV`V-1383` 段 C1 注记 + 本手册 §51.5 / §55.11 + 能力行 + 专题 `ad-forensics.md` §4q.6；
  V-1413 补强段与 V-1413 / V-1414 边界收窄同步。
- 一律按「补强 / 订正 / 新变量」写，不写「首次发现」；证据均来自 11-09 已落盘实验文档，零实验成本。

## 五十八、P3 批次 · BPF 行为面：LSM 拦截与 override 白名单（v2.10.50 · V-1428 ~ V-1429）

### 58.1 ★★★★ BPF LSM 行为面成立：判「生效」的两个仪器条件（V-1428 · 补强 V-1415）

`lsm=lockdown,capability,landlock,yama,apparmor,bpf` 启动后：`/sys/kernel/security/lsm` 含 `bpf`、
dmesg 有 `LSM support for eBPF active`。挂载 LSM 程序后，目标进程（`comm=p1d_trg`）的
`mprotect` 由 `rc=0` 变 **`rc=-1 errno=1 Operation not permitted`**；map 的
hits / denies 由 0/0 变 **1/1**、非目标进程放行 **63→89**；删 pin 卸载后恢复 `rc=0`。

★ 两处假零（不改仪器就会误判「未生效」）：
1. **动态链接的 trigger 会在 libc 加载阶段就被拦死**（`libc.so.6: cannot change memory protections`），
   stdout 没有触发行；用 `grep` 取 `rc` 取不到就默认成 0 ⇒ 把「被拦死」记成「rc=0 未生效」。
   修法：静态链接 + `-Wl,-z,norelro`，直接 `syscall(SYS_mprotect)`。
2. **`bpftool map dump name` 会取到残留的同名旧 map**（全 0）。修法：先 `bpftool map show name` 取 id，
   再 `dump id`。

另：`attach_btf_id=0`（link 只有 `type tracing / attach_type lsm_mac`、没有 btf_id）**不代表没挂上** ——
本内核实测 `file_mprotect` 仍被调用；但它是否等价于「通配所有 hook」**未验证，不外推**。

### 58.2 ★★★★ `bpf_override_return`：白名单在 `error_injection/list`（V-1429）

白名单真值是 **`/sys/kernel/debug/error_injection/list`**（本机 1088 行，格式「函数名 + ERRNO」），
不是 `/sys/kernel/debug/fail_function/`（该路径不存在）。挑 `__do_sys_getpid` 挂 kprobe 并
`bpf_override_return(ctx, 4242)`：目标进程 `getpid()` 由真实 4135 变 **4242**（三次一致），
loader detach 后回 4297。前提：`CONFIG_BPF_KPROBE_OVERRIDE=y` 与 `CONFIG_FUNCTION_ERROR_INJECTION=y`；
必须做 `comm` 过滤，否则全局改 syscall 返回值会影响系统。

### 58.3 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.50.tsv`（逐条四选一）；`pack_expert.py` 的 H-19f / H-19g 硬挂接。
- 纪律 27：FV `V-1415` 边界收窄 + 补强注记、新判据 V-1428 / V-1429、本手册 §五十八、
  `capability-boundaries.md` A589、`known-limits` 技术未做归零（源行行内订正）。
- 一律按「补强 / 新变量」写，不写「首次发现」。

## 五十九、P3 批次（二）· 数据面切换 / syslog 轮转 / MQ 拓扑变更（v2.10.51 · V-1430 ~ V-1432）

### 59.1 ★★★★★ Calico 数据面切换的正确入口与可用性陷阱（V-1430）

`felixconfiguration.spec.bpfEnabled` **能 patch、能读回、不生效** —— 本集群的实测：
patch 成 `false` 后读回 false、`ClusterIP` 探测 240 次全 200，但 calico-node `restartCount` 不变、
节点上 `bpftool prog` 仍有 79 条 cali 程序、`iptables-save | grep KUBE-SERVICES` 为 0。
真开关是 **`Installation.spec.calicoNetwork.linuxDataplane`**。

改成 `Iptables` 后：`bpftool` 的 cali 程序归 0，而 `KUBE-SERVICES` **始终为 0**，520 次探测里 162 条
全部 `rc=28`（超时）⇒ **ClusterIP 持续黑洞**。根因：`kube-proxy` DaemonSet 的 nodeSelector 是
`kube-proxy=disabled`（0 副本），切到 Iptables 后**没有任何组件建 ClusterIP 规则**。
判「切换是否发生」要看节点真值，不能看 CR、也不能只看探测（全 200 可能是没切）。

### 59.2 ★★★★ syslog 输出模式的轮转（V-1431）

`logrotate -f /etc/logrotate.d/rsyslog` 返回 rc=1 并 `skipping ... insecure permissions`
（`/var/log` 是 775 `root:syslog`），`syslog` 的 inode 与 size 都没变 ⇒ **一个文件都没轮转**。
改手工 `mv /var/log/syslog /var/log/syslog.b4rot` + `kill -HUP rsyslogd`：
HUP 后 2 s 内新文件**不存在**，首条新事件到达才创建；新事件 2 条全落新文件、旧文件保留 5 条、
rsyslog 的 fd 指向新文件且无 `(deleted)`。
⇒ 判轮转成功看 **inode 变化 + 新事件落点**；HUP 后不要立刻要求文件存在。

### 59.3 ★★★★ RabbitMQ `forget_cluster_node` 的前提与可逆路径（V-1432）

三节点集群上：先在目标节点 `stop_app`，再从另一节点 `forget_cluster_node rabbit@ogcm2`，
Disk 与 Running **同时 3→2**；被 forget 的节点必须 `reset` 再 `join_cluster` + `start_app` 才能回来。
`join_cluster` 输出里的 `node_not_running`（管理插件建表早于应用启动）是**噪音**，不是失败。
异版本簇（3.9.23 / 3.9.27）下 `list_queues` 会卡 60 s 返回空，而 `cluster_status` 正常 ⇒ 子命令可用性不同。

### 59.4 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.51.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1430~V-1432、本手册 §五十九、`capability-boundaries.md` A590、
  `symptom-index.tsv` S99、`work-ledger.tsv` W738~W740。
- 一律按「新变量 / 补强」写，不写「首次发现」。

## 六十、P3 批次（三）· 信创中间件授权绕过与时间回拨取证（v2.10.52 · V-1433 ~ V-1437）

### 60.1 授权只在启动时校验一次（V-1433）

`bin/version.sh` 直接打印 `create_date` / `end_date` / `license_type`，**授权状态可自查**。
把时间拨到 **`create_date` 之前**（本例 2019 < 2023-10-01）仍然放行 ⇒ **只比较 `end_date`**。

更关键的是**校验时机**：启动成功之后把时间恢复为真实值，**同一 PID 继续服务**（端口在听、HTTP 200、
业务命令正常执行），而 `server.log` 里 `license` **0 命中**。
⇒ 授权是**启动闸门**，不是运行期看门狗。

判活陷阱：授权失败时 `startserver.sh` **返回 0**，输出还有 `Ready to <start>`，下一行才是
`License check failed`。**`START_RC=0` + 无监听 = 什么都没发生**，只能看端口与 HTTP。

### 60.2 落地形态与进程指纹（V-1434）

| 项 | 真值 |
|:--|:--|
| HTTP | **8088**（不是 8080），响应**无 `Server` 头** |
| 管理台 | **9060**，返回 302 跳转到同端口的 HTTPS 入口 |
| 命令行 | `-Dtongweb.home` / `-Dtongweb.base` / `com.tongweb.logger.JulLogManager` / `-javaagent:tongweb-bootstrap.jar` |
| 进程 | `startd` 起动时**两层 java**（launcher → 实例），launcher 退出后实例 PPID 变 1 |

Tomcat 的对应项是 `catalina.home/base`，**没有** `javaagent`、**没有** `com.tongweb.logger`。
按 8080 探测会得到「无服务」的错误结论；用父子关系判断存活也会误判。

### 60.3 应用层三层假零与内核兜底（V-1435）

| 层面 | 留痕 | 读数 |
|:--|:--|:--|
| `server.log` | **无** | 5193 B → 5193 B（执行命令前后一字未增），搜标记 0 命中 |
| access log | **无** | `accessLogEnabled="false"`，`logs/` 下无 access 目录 |
| `audit.log` | **密文** | 291 B / 3 行 × 96 字符，纯 base64 字符集，解码得二进制 |
| 内核 audit | **有** | `-S execve -F key=ir_exec`，`/bin/sh -c` + 实际命令全记 |

三条读法纪律：**① 应用日志没有 ≠ 没执行；② `audit.log` 不能 grep 明文；③ audit 增量必须按
`SIZE_AFTER - SIZE_BEFORE` 精确切片**（本轮用 `tail -c 6000` 而实际增长 42 KB，造出「系统层也没记录」的假零）。
另外 `EXECVE` 里带空格的参数是 **hex**（`a2=2F757372...`，无引号），明文 grep 必漏。
进程树上 webshell 的父进程**直接是 java**（`sh -c` 对单命令 exec 替换），找 java 的子进程比找 `sh` 可靠。

### 60.4 server.log 是硬链接别名（V-1436）

`server.log` 与 `server_YYYY-MM-DD_N.log` **同 inode、links=2**；JVM 的 fd 指向**日期文件**
（`/proc/<pid>/fd/14 -> .../server_2019-06-01_0.log`）。`rm server.log` 后日期文件 links 降 1、
内容 75 行完整、写入不受影响。⇒ **删主名不管用**；判日志完整性要枚举 `server_*.log` 并看 links 与日期范围，
**日期断档（只有 2019 与 2026、中间 7 年空白）本身就是异常信号**。

### 60.5 时间回拨的五条痕迹与轮转陷阱（V-1437）

1. `ir_time` 命中 `syscall=227 (clock_settime)`，`comm="date"`，`proctitle` 还原出 `date -s ...`
2. **同一 audit 文件内 epoch 倒退**：`audit.log.1` 从 2026-11-08 23:09:50 到 2019-06-01 12:03:35
3. auditd 在回拨瞬间自述 **`Audit daemon rotating log files`**
4. **轮转编号与 mtime 倒挂**：`audit.log.1`=2019，`audit.log.2/3/4`=2026
5. `find -newermt now` 非空（本轮 170 / 151 个「未来文件」）；文件名内嵌时间也可用（如 `...bak-20261101_205237`）

**最隐蔽的一条**：只读**当前** `audit.log` 会得到 `BACKWARD_COUNT=0`、首条即回拨后时间，看起来「时间连续」；
**回拨前的记录与 `ir_time` 事件全被轮转进 `audit.log.1`**。必须同时读轮转备份。
且 **`ir_time` 不覆盖 `adjtimex`（syscall=159）** ⇒ 用 `chronyc makestep` 把时间改回来**不留** `ir_time` 记录。

### 60.6 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.52.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1433~V-1437、本手册 §六十、`capability-boundaries.md` A591、
  `symptom-index.tsv` S100、`work-ledger.tsv` W741~W745。
- 一律按「新变量 / 补强」写，不写「首次发现」。

## 六十一、P3 批次（四）· 行尾双 CR 与结构假零判别（v2.10.53 · V-1438）

> 本节同时是**一次订正**：v2.10.51 发布记录 §七 曾把「CRLF 下判通过、转 LF 后报多处 TABLE_GAP」
> 记成 `seam_check` 的判定盲区并列为下一版待办。**四路实测证明该结论不成立**，见 61.1。
> 历史发布件按「只加注记、不改写已发事实」保留原文，本节为权威口径。

### 61.1 四路复核：检查器没有盲区

| 路径 | 结果 |
|:--|:--|
| 同一份 `SKILL.md` × 四种行尾（CRCRLF / 规范 CRLF / 纯 LF / 删 CR） | `check_text` 逐条相同：均 51 条 `TABLE_COLS` WARN、0 条 `TABLE_GAP` |
| 已知断表坏样本 × LF / CRLF / CRCRLF | BAD 三态**全部**抓到 `TABLE_GAP`；GOOD 三态均 0 |
| `is_new_table` 分隔行正则逐条喂三态 | 三态都匹配（正则里的空白类本就含 CR） |
| `seam_check --selftest` | rc=0，全通过 |

★ **GOOD 臂是判据的一部分**：只跑 BAD 无法区分「抓到了」和「一律都报」。
★ 顺带查清 51 条 WARN：资源索引表表头 3 列，历史追加行只有 2 列；四态下都存在，与行尾无关，
且 `TABLE_COLS` 是 WARN、`scan()` 只看 ERROR ⇒ 不阻断门禁。

### 61.2 真根因：源文件的双 CR

全包 128 个文本文件字节级扫描，只有 2 个文件命中：

| 文件 | CRCRLF | 规范前 | 规范后 |
|:--|--:|--:|--:|
| `SKILL.md` | 505 | 317,033 B | 316,528 B |
| `references/capability-boundaries.md` | 1,063 | 788,846 B | 786,721 B |

成因：文本已经是 CRLF，写盘时又做了一次「换行 → CRLF」替换 ⇒ 双 CR。
与 v2.10.52 §零修的索引生成器**同源**：那次修了生成器、没修数据源。
下游若用「删 CR」或「CRLF→LF」两种不同口径转换，双 CR 可能变成两个换行 ⇒ **凭空多出空行**
⇒ Markdown 表格被劈 ⇒ 假 `TABLE_GAP`。**报错是转换脚本造出的结构假零，不是检查器漏判**
（与「日志 0 命中先查日志有没有在写」同型）。

### 61.3 处置：修数据源，不修检查器

1. 写盘前先清 CR，再**按各产物原有风格**输出：`judgment-index.md` /
   `capability-judgment-map.md` 是 CRLF，`known-limits.md` 是 LF。**不要全局统一成一种行尾** ——
   那会让全包产物与历史版本不一致，等于用另一个错误修这个错误。
2. 生成器禁止裸「换行 → CRLF」替换；改生成器，不手改生成物（纪律 2 的推论）。
3. 结构类报错前：打印字节级行尾统计 → 同内容三态对照（GOOD/BAD 两臂）→ 再怀疑检查器。
4. **不改 `seam_check`**：三态已实测一致，动已全绿的门禁链会碰自证基线，风险高于收益。

### 61.4 查重裁决与纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.53.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1438、本手册 §六十一、`capability-boundaries.md` A592、
  `symptom-index.tsv` S101、`work-ledger.tsv` W746。
- 四层订正落点：v2.10.51 发布记录 §七 / 上传说明 §六 / 维护侧记忆 / 成果总览 §十四
  （**均在工作区，包内原本没写过这条错误结论**）。
- 一律按「新变量 / 订正」写，不写「首次发现」。

## 六十二、P4 批次 · 基于现有虚拟机环境推进（v2.10.54 · V-1439 ~ V-1441）

> 全部在已运行的 VM 上完成（VM3 / K8S 三节点 / 麒麟 V10），**未开机新 VM、未改系统时间、未碰 VM1**。
> 事实源：维护侧 11-09 P4 批次实验文档。

### 62.1 logrotate 的 su 指令与两种 skipping（V-1439）

父目录 `/var/log` 为 775 root:syslog 时，`logrotate -f` rc=1 且报
`skipping ... insecure permissions (Set "su" directive ...)`。
**加 `su root syslog` 后真轮转**：真实阳性对照里 inode 786465→786470、`.1` 生成、
新文件 640 root:syslog、新事件落新文件、旧标记在轮转文件。
把父目录改 755 也有效 ⇒ 根因是「父目录被非 root 组可写」，不是日志文件权限。

★ **假零**：加 `su` 后 `skip_count` 仍是 8，但那 8 条是
`log /var/log/mail.info does not exist -- skipping`，与权限跳过**同词不同义**。
判成功只认 `rc=0 + inode 变化 + 轮转文件生成 + 新事件落新文件`。
`logrotate -d` 只判「会不会跳过」，必须配一路独立小文件的真实轮转做阳性对照。

### 62.2 Calico 切 Iptables 的组合条件与两处观测时点（V-1440）

| 组合 | ClusterIP | 机制 |
|:--|:--|:--|
| BPF + kube-proxy 0 副本（基线） | 30/30 200 | BPF 数据面自己处理 |
| Iptables + kube-proxy **0 副本**（v2.10.51） | 全超时（持续黑洞） | **没人建 ClusterIP 规则** |
| Iptables + kube-proxy **3/3**（本版） | 60/60 200 | `KUBE-SERVICES` 28 行 + DNAT 明文 |

⇒ **不能**说 Iptables 数据面不可用；V-1430 的适用条件应写成「本集群 kube-proxy 被禁用时切过去会黑洞」。
★ 两处观测时点假零：① 切换后 45 s 读 `iptables -t nat -S KUBE-SERVICES` 为 0，60 s 后 28 行
（kube-proxy 规则同步未完成）；② 恢复 BPF 后 cali 程序数 71→110→115（稳定），
35 s 时的瞬时 154 属重建期，**单点采样会误判恢复失败**。
★ 提权：`sudo -n` 在本集群 rc=1（`interactive authentication is required`），
必须用 `sudo -S` 走 stdin；否则 `bpftool` / `iptables` 读数全 0 是假零。
★ 终态判活认五件套：稳定 cali 数 + `Installation.linuxDataplane` + kube-proxy 副本 +
ClusterIP 实测 + 三节点 Ready；脚本 `finally` 强制恢复。

### 62.3 TongWeb 配置面：凭据密文与假零根因（V-1441）

配置**不在安装根 `conf/`**（该目录为空），真实落点是 `domains/domain1/conf/`：

| 文件 | 关键字段 | 判据 |
|:--|:--|:--|
| `console.xml` | `name="auditor"`，`password` / `active` / `roles` / 2FA 全是密文 | 管理台凭据不可直接读取 ⇒「审计未验」是**需资产**，不是环境不支持，别硬试口令 |
| `tongweb.xml`:54 | `accessLogEnabled="false"` | V-1435「access log 默认关」的配置根因 |
| `tongweb.xml`:55 | `audit buffered="true" bufferedSize="65536"`、`rotationByDay="true"` | 审计密文/缓冲落盘的配置根因 |
| `*.lastUpdated` / `*.bak-<时间戳>` / `*.BackupFlag<时间>` | 三类配置副本，内嵌回拨时间 | 配置变更时间线（呼应 V-1437） |

`license.dat` 本身是密文，只有 `bin/version.sh` 解出明文授权字段（V-1433）。
本轮全程只读：停服态无 8088/9060 监听、`java=0`、`version.sh` 仍报过期。

### 62.4 纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.54.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1439~V-1441、本手册 §六十二、`capability-boundaries.md` A593、
  `symptom-index.tsv` S102、`work-ledger.tsv` W747~W749。
- 一律按「新变量 / 补强」写，不写「首次发现」。

## 六十三、P5 批次 · 全量推进（v2.10.55 · V-1442 ~ V-1445）

> 用户 11-09 19:33 授权「剩下的全部推进」；MySQL 旧版本一项由用户自行提供版本，
> **不列入「环境不具备」**，也不列入「技术未做」（见 §六十三 63.4）。

### 63.1 rsyslog 配置面（V-1442 · VM3）

默认 `/etc/rsyslog.conf` 已写 `$FileCreateMode 0640` ⇒ 新建文件 640 syslog:adm；
在 `/etc/rsyslog.d/` 加 `0600` 重启 ⇒ **600 syslog:adm**。⇒ **只改权限位，不改属主/组**
（属主由 `$FileOwner/$FileGroup` 控制）。
`imfile` 臂：写入 `P5_IM_BEFORE_ROTATE` 命中 1 → `mv` 成 `.1` 并新建同名文件写入
`P5_IM_AFTER_ROTATE` → 5 s 后输出文件仍命中 1、旧内容在 `.1` 命中 1 ⇒
**imfile 跟随 inode 变化，改名+新建同名也会继续采集，无需重启 rsyslog**。
实验全程用独立测试文件，生产 `/var/log/syslog` inode 1183139 前后不变。

### 63.2 ★ 订正 V-1433：TongWeb 授权是两层（V-1443 · 麒麟）

| 层 | 现象 |
|:--|:--|
| 主进程启动闸门 | 2019 时间下 `startserver.sh` 启动，21 s 后 8088/9060 监听、HTTP 404；此时 `server.log` license 命中 **0** |
| 应用上下文运行期再校验 | 改回真实时间 40 s 后 java 仍 2、HTTP 仍 404，**但 `server.log` 出现 4 条 `License error!`**：`Servlet.init()`、`console`、`twprobe` 上下文初始化失败 |

日志时间戳同时跳到 2026-11-09 19:53:51，并打印 `Server startup in 234,863,625 seconds`
（时间跳变污染耗时统计）。⇒ **不能**再说「授权只在启动时校验一次、运行期 0 条告警」；
正确口径是「主进程不再被停，但应用上下文重新初始化会再撞授权检查」。
v2.10.52 的 0 命中是**观察窗口在改回时间之前 + 只看了主日志层**的假零（纪律 3/4/61）。
`server.log` 仍是日期文件硬链接别名（links=2，V-1436 再次印证）。

### 63.3 时间回拨 syscall 与虚拟化环境（V-1444 · 麒麟）

- 现有 `ir_time` = `-S settimeofday,clock_settime`，**不含 adjtimex**；
  `date -s` 走 **syscall=227 clock_settime**；`adjtimex` 是 **syscall=159**。
  补 `-S adjtimex,settimeofday,clock_settime` 后，用 `libc.adjtimex()` 做阳性对照 ⇒ 新键命中 1。
- **小幅回拨 2~3 分钟不触发 auditd 轮转**（`audit.log.1` mtime 不变），但未来文件 15~17 个仍可检；
  大幅回拨到 2019 才轮转 ⇒ 判据要分幅度。
- 0 命中必须用**精确增量窗口** `(SIZE_AFTER - SIZE_BEFORE)` 复核，别用 `ausearch -k` 单键计数
  （V-1437 的 `tail -c 6000` 截断 42 KB 是同型事故）。
- 麒麟 V10：`vmtoolsd` / `open-vm-tools` 均 inactive、`vmware-toolbox-cmd` absent ⇒
  `vmrun stop soft` 挂满 240 s 超时是 guest 无 Tools 不响应，改 `hard` 1.4 s 成功。
  `/proc/self/ns/time` 存在但 util-linux 的 `unshare` 不支持 `--time` ⇒ **工具版本边界，不写环境不支持**。

### 63.4 结构自检与边界清单口径（V-1445 / 工程）

- `seam_check` 的编号倒序 / 编号重复 / 重复块 / 连续行重复四类坏样本在
  LF / CRLF / CRCRLF 三态**全部抓到**、GOOD 三态干净 ⇒ V-1438「未单独覆盖」的边界收窄。
- SKILL.md 资源索引表 51 行缺第三列，补齐后 WARN 51→1；**最后 1 条不是缺列**，
  而是 `` `diff=0 `` 少一个闭合反引号导致 `_cells` 反引号 toggle 错位、3 列被误判成 2 列。
  补闭合后 WARN 归 0 ⇒ 列数 WARN 有两种根因，别一律补列。
- **边界清单**：MySQL 5.7/8.0/MariaDB 5.5 旧版本由用户提供版本后做增量复测，
  从「环境不具备」移出（也不进「技术未做」），`known-limits` **27 → 26 条**（环境不具备 10→9）。
  ★ 开工查重发现这条**并非空白**：已有 V-541~V-546 的 5.7.44 / 8.0 / MariaDB Docker 实测基线
  （`log_error_verbosity` 5.7.44 默认 3、MariaDB 无此变量等），本项是「版本增量复测」而非「从零开始」。
- 工程侧：`_eol_gate.py` 已作为 **H-51** 挂进 `pack_expert.py`（含 4 例自证）；
  49 个历史 `_bump_v*.py` 全部加了防双 CR 防护。

### 63.5 纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.55.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1442~V-1445、本手册 §六十三、`capability-boundaries.md` A594、
  `symptom-index.tsv` S103、`work-ledger.tsv` W750~W753；V-1433 口径订正四层同步
  （发布记录 52 §七 / 上传说明 52 / 维护侧记忆 / 成果总览）。

## 六十四、P5 收尾 · 复盘反向假零与查重四级回查（v2.10.56 · V-1446）

> 触发：11-09 19:2x 的「还有哪些没做」复盘清单，把两条早已闭环的条目重新列成待办；
> 20:2x 复核时发现并订正。本版把它做成判据，而不是只留在当天日志里。
>
> ★ **定位**：本条是 `acceptance-criteria-selfcheck.md` **§五bis（v1.59.0 · L5）的补强** ——
> 那一节已经把「台账会过期、已闭环项必须标删除线 + 闭环版本号」立成纪律，本轮是**同一纪律第二次复发**
> （纪律 7）。复发说明「只写纪律、不给回查顺序」不够用，因此本节补的是**可执行的四级回查**。

### 64.1 反向假零：待办清单自己会造假

- 正常假零是「做了却查不出」（日志没开、窗口错、通道不可靠）。
- **反向假零**是「做了却被记成没做」：清单写着待办 ⇒ 下一个人（可能是明天的自己）重新排期、
  重新开机、重新造实验。
- 本轮两个实例：

| 被误列条目 | 实际状态 | 证据位置 |
|:--|:--|:--|
| OCSP 臂②「启用 NONCE 后带 nonce 查询」 | **已执行并回滚**：`SigningFlags 605→861`（`0x100`），带 nonce 请求由 `unauthorized(6)` 变 `successful`，响应体逐字节回带 nonce（1532→1569 / 1592 字节），good 与 revoked+keyCompromise 两态正确 | 实验文档 §五（同文推翻了「`Produced At` 前进＝已绕缓存」） |
| OCSP `AuditFilter` 逐位遍历 / `RefreshRate` 单位 | **已闭环**：默认 0 / `0x4`→5125 条 / `0x1`→5120 条 / `0x2`·`0x8`→0 条（带 SACL 对照）；单位经 `[MS-OCSPA] §3.2.4.1.1` 逐属性确认为**毫秒** | v2.10.49 **V-1424 / C6** |

### 64.2 查重固定四级回查

1. **标题**匹配（最弱，只能用来缩小范围）。
2. **来源行**匹配（发布记录的「边界 / 仍未做」段）。
3. **实验全文结论段** —— grep 结论词与具体数值（状态码、字节数、位掩码），标题常常不含结论。
4. **发布记录判据编号** —— 有没有 `V-x` / `A-x` 落在这件事上；编号是唯一可复算的锚。

答不出三问（哪一版 · 哪条判据 · 哪份实验哪一节）才允许进待办；
答得出但证据是旧口径，写「已完成 + 证据位置 + 口径待订正」，不写待办。

### 64.3 清单维护纪律

- 清单被订正时**只加注记、不改写已发事实**（纪律 27）：本轮在清单文首加 20:2x 订正条、
  把误列两行划掉、同步 §一 / §九 的口径，原文其余部分一字未动。
- 复盘、计划、全览**都要标时点**；跨时点引用必须写明「历史快照，勿作现状读」。
- 同一份事实抄两处必漂移：哈希 / 条数 / 版本号这类硬数字，改完必须 `diff` 复算或机器复算，
  不能只 `grep` 存在性。

### 64.4 纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.56.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- 纪律 27：FV 新增 V-1446、本手册 §六十四、`capability-boundaries.md` A595、
  `symptom-index.tsv` S104、`work-ledger.tsv` W754。

## 六十五、P6 批次 · A4/A6/A7 推进（v2.10.57 · V-1447 ~ V-1449）

> 伙伴 21:12「A4/A6/A7 推进执行吧」+ 21:44「A4 收尾，A7 forget 复现，同时查官方文档，结束后入包发版」。
> 三台实验同批：麒麟 V10（管理台）、K8S 三节点（数据面）、MQ 三节点（仲裁队列）。

### 65.1 管理台审计：缓冲 + 密文两层（V-1447）

| 观察点 | 实测 |
|:--|:--|
| 服务能否起 | 真实时间 **起不来**（60 s 无响应、`java`=0、`License error!`）；调到 2019-06-01 后 21 s 内 9060/8088 监听 |
| 2 次失败登录（HTTP 302） | `audit.log` **291 B / 3 行 / sha 不变** ⇒ 运行期不落盘 |
| 优雅停服后 | **388 B / 4 行**（新增 1 行 96 字符，前缀 `I+PVXZcfkxZS`） |
| 记录形态 | 定长 96 字符密文；**2 次请求只 1 行**（1 请求 ≠ 1 审计行） |
| 字段可读性 | `active` / `bound2FA` / `enable2FA` / `roles` 均 12 字符密文；`keyFor2FA` 空 ⇒ 只能判「未绑定」，判不了开关 |

★ 时间回拨后新事件仍写 `audit_2026-11-09_1.log`（文件名不随时间跳变）⇒ 按文件名推断日期会错。
★ 判据：**「审计目录有文件」≠「能查到登录」**；「运行期 0 增长」≠「没人登录」。

### 65.2 数据面切换：真可用 4.7~5.8 s（V-1448）

- BPF→Iptables（kube-proxy 3/3 用 3 s）：首成功 **5.8 s**、157/157 OK；
  Iptables→BPF：首成功 **4.7 s**、138 请求 1 失败（`TimeoutError 2002 ms`）。
- nf_conntrack：BPF 侧 **0 条**、Iptables 侧 **2~3 条**（CLOSE、已 DNAT 到 pod IP）。
  ⇒ **残留方向只有一个**（Iptables→BPF），且数据面不再引用它 ⇒ **不是黑洞**。
- 组件：两次切换只重建 `calico-node`（3 个 UID 全换），typha / controllers / apiserver / webhooks 全程未重建。
- ★ 判据：**spec 字段翻转 ≠ 切换完成**（差 4~5 s）；**restartCount 判重建会骗人**（新 pod 从 0 起）。

### 65.3 仲裁队列与 forget 的正确姿势（V-1449）

| 动作 | 实测 |
|:--|:--|
| 杀 leader | 幸存节点 **11.2 s 可读 / 11.7 s 可写**，失败采样 0，消息 **10/10** 不丢 |
| 原 leader 回群 | **26.2 s** 回三节点 Running，新 leader = `rabbit@ogcm2` |
| `forget --offline`（集群在线） | **三次 rc=64**（标志两种顺序 + beam 清零后一次） |
| 正确做法 | `stop_app` → `forget_cluster_node`（**不带 --offline**）**rc=0 / 1.0 s** |
| forget 后回群 | 3 节点 Running，但队列 **members 停在 2**（显式集合，不自动补） |
| 补副本 | `rabbitmq-queues add_member -p / <queue> rabbit@ogcm1` **rc=0** → members 3、消息 5/5 在 |

★ 官方口径（`rabbitmqctl(8)` 手册）：`--offline` 只用在「所有节点离线、最后关闭的节点起不来」，
此时 CLI **不连节点、而是临时变成该节点** ⇒ 集群在线时用它语义就错，**与标志位置无关**。
★ 现场三句话：① 单节点掉线**不需要** forget（队列自动降成员继续服务）；
② 要 forget 就先 `stop_app` 再执行、**不要加 --offline**；③ forget 之后**必须** `add_member` 补副本并核对 members。

### 65.4 纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.57.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- FV 新增 V-1447~V-1449、本节 §六十五、`capability-boundaries.md` A596、
  `symptom-index.tsv` S105、`work-ledger.tsv` W755~W757。
- 实验全文 → 工作区 P6 批次实验记录（A4 / A6 / A7 三节 + A4-D、A7-D 两节收尾）。

## 六十六、P6 收尾 · 审计增量的对照臂与管理台前端加密（v2.10.58 · V-1450）

> 触发：v2.10.57 发版后复核 A4 时发现，V-1447 把「失败登录后停服审计 +1 行」
> 归因为「登录事件进了审计」。本轮补做对照臂，结论被推翻。

### 66.1 被推翻的归因

| 臂 | 操作 | 审计增量 |
|:--|:--|:--|
| A（对照） | 启动 → **不登录** → 停服 | **Δlines=2 / Δbytes=194** |
| B（测试） | 启动 → **4 次失败登录** → 停服 | **Δlines=2 / Δbytes=194** |

⇒ 增量与登录无关；每周期固定 2 行 = 启动 1 行 + 停服 1 行（生命周期记录）。
反证两处：`server.log` 里 `login|logon|auth|password|thanos|401|403` **0 行**；
`audit` 行是定长 96 字符密文（内容不可读，但条数可数）。

### 66.2 管理台登录是前端 RSA

登录页引用 `jsencrypt.min.js` 且含 `PublicKey` ⇒ 口令在浏览器端加密后才 POST。
⇒ 抓包/日志里看到的登录参数是密文；脚本重放必须先复刻同样的 RSA 加密，明文 POST 一律无效
（先前 2 次明文 POST 都返回 302，**不能**当作「登录被拒绝」的证据）。

### 66.3 判据

1. 任何「日志增量 = 某操作」的结论，**先跑不操作对照臂**，标定每周期的固定行数。
2. 判「登录有没有被审计」要三查：`audit` 增量、`server.log` 关键词、是否有独立安全日志。
3. 前端加密的登录接口，先看页面是否引 `jsencrypt` / `PublicKey`，再决定复刻还是放弃。
4. 结论被推翻按纪律 27 四层订正，只加注记、不改写已发事实。

### 66.4 纪律 27 同步

- 开工查重：`_release/_start_gate_2.10.58.tsv`；`pack_expert.py` H-19f / H-19g 硬挂接。
- FV 新增 V-1450 并对 V-1447 加订正注记、本节 §六十六、`capability-boundaries.md` A597、
  `symptom-index.tsv` S106、`work-ledger.tsv` W758。

## 六十七、P6 续 · 审计粒度与致远 V5 现场日志布局（v2.10.59 · V-1451 / V-1452）

> 触发：拿到可读凭据后重做 A4。v2.10.58 的 V-1450 说「默认配置下没有可用的登录审计」，
> 本轮实测被部分推翻 —— **有审计，但只记成功、不记失败**。

### 67.1 审计粒度实测（带静置对照臂）

| 臂 | 操作 | 审计增量 |
|:--|:--|:--|
| 静置对照 | 完全不操作 90 s（t0 / t45 / t90） | **0 B / 0 行**（三次读数全等） |
| S1 | 只发登录 POST（前端 RSA 加密口令、不跟 302） | **+194 B / +2 行** |
| S2 | 登录 + 打开首页一次 GET | **+388 B / +4 行** |
| F1 | RSA 正确、口令错误（返回 `page.login.invalid,1,5`） | **+0 行** |

⇒ 粒度是「**每成功操作 2 行**」，失败不记。静置臂 0 增长，才使上述归因成立。

### 67.2 为什么上一版会错（纪律 62 的重演）

v2.10.58 做「4 次失败登录」时用的是**明文 POST**，而登录页是前端 RSA ⇒ 请求**根本没到认证层**。
于是一次「无增量」被读成「失败登录不审计」，再被升级成「没有可用的登录审计」。
**否定类结论必须先证明探针到达被判定的那一层**：本例真正到位的证据是返回
`page.login.invalid,<n>,<阈值>`，而不是那个 302。

### 67.3 致远 V5（A8-N + TongWeb）现场日志出口

> ★ 本节是**补强**：`audit.log 密文 / access log 默认关 / server.log 不记请求` 已由 **V-1435** 实测，端口指纹已由 **V-1434** 实测；本节只补「致远部署下的出口选集」与「`console.xml` 停服改」两点新事实。

厂商口径（致远官方运维文档《东方通8（TW8）项目化部署手册》）：

- **§2.4 日志检查**：东方通 `domains/domain1/logs/server.log`；应用 `ApacheJetspeed/logs_sy/`；
- **§2.1.3 设置信任 IP**：编辑 `domains/domain1/conf/console.xml`，**「注意：文件必须停服修改，否则会被还原」**；
- **§2.3 后台配置**：公开默认管理员 `<DEFAULT_ADMIN> / <DEFAULT_CRED>`。

本机实测印证三点：`server.log` 明文（改密会打印 `digestAlg: SHA-256, saltLength: 4, iterations: 5`）；
`logs/audit/*.log` **定长 96 字符密文**，grep 用户名必 0 命中；
`console.xml` 不按「停服→改→启动」顺序会被**内存模型回写覆盖**（sha 前后对比可证）。

### 67.4 判据

1. 增量归因三步：静置对照臂 → 单操作臂 → 再谈「这个操作被记录了」。
2. 下「不审计 / 不存在」结论前，先证明探针**到达被判定的那一层**。
3. 致远现场按 §2.4 两处取日志；审计密文只数条数，要看明文只能进控制台。
4. 改 `console.xml` 一律「停服 → 改 → 启动 → 回读 sha」。

## 六十八、P6 续 2 · 审计明文、离线解密与粒度订正（v2.10.60 · V-1453~1456）

> 触发：伙伴说「致远现场包没有，只有部署的 TongWeb 环境」⇒ 只用 TongWeb 靶机把 A4 剩余两块做穿。
> **本轮同时推翻 v2.10.59 的两处结论**，按纪律 27 四层订正。

### 68.1 先把「多出来的行属于谁」证明清楚（订正 V-1451）

把昨天三个轮转文件逐行离线解密：`audit_2026-11-09_0.log`(3 行)、`_1.log`(4 行)、
`audit_2026-11-10_0.log`(2 行) **全部是 `root,console,TongWeb start|stop,true`**，没有一条登录。
⇒ v2.10.59 报的「登录 +194 B/2 行、登录+首页 +388 B/4 行」实际是**增量窗口内的启停事件**。

重启清验证码后的归因四臂（每臂新增行都离线解密核对）：

| 臂 | 增量 | 明文 action |
|:--|:--|:--|
| 静置对照 | **0 B / 0 行** | — |
| 纯登录 | **+97 B / 1 行** | `console,login` |
| 登录+首页 | **+194 B / 2 行** | `console,login` + `home,index` |
| 登录+审计页 | **+206 B / 2 行** | `console,login` + `auditlog,list` |

⇒ **每个动作 1 行，启停各 1 行**。昨天恰为 2 倍，因为窗口跨了启停。
**对照臂只能证明「有没有别的写入」，证明不了「多出来的行属于谁」** —— 必须逐行解密看 `action`。

### 68.2 审计明文的两条路（订正 V-1452）

**在线**：用 `auditor`（安全审计员）登录，`/console/rest/html/auditlog/list?csrf.token=<令牌>&pageNum=N`。
`recPerPage=10`、`data-rec-total` 给总数。**系统管理员 `thanos` 对同一路径返回「无权访问」**，
用错账户会误判成「审计没开」。表格 8 列，操作类型含 `edit`/`update`，结果有 `false`。

**离线**：`javap` 定位 `AuditFilter$TextAudit` 调 `ServerUtil.encrypt/decrypt`；设 `-Dtongweb.home`
反射调 `decrypt`，**110 行全解（ok=110 / bad=0）**，明文是逗号分隔 7 字段
`user,model,action,result,requestUri,clientIp,time` ⇒ 可直接做时间线与入口溯源。
现场只需取 `logs/audit/*.log`（含硬链接 `audit.log`）+ `tongweb-bootstrap.jar`。

**密文形态订正**：不是定长 96 字符，实测 97 行的长度分布为
**96:42 / 108:13 / 120:33 / 128:8 / 140:1**；按前 32 字符可聚 36 组（固定密钥/IV，同型同前缀）。
`StaticDESPasswordCipher` 的静态密钥只解 `console.xml`（锚点解出 true），解审计行报 `BadPadding`。

### 68.3 什么记、什么不记（精确口径）

| 情况 | 是否记 |
|:--|:--|
| 认证成功（j_login） | **记 1 行** |
| 认证后有权访问页面 | **记 1 行** |
| 认证后无权访问（返回「无权访问」） | **不记** |
| 认证层失败（口令错） | **不记** |
| 已认证会话内操作失败（如改密校验不过） | **记，且 `result=false`**（历史 8 条） |
| 服务启 / 停 | **各记 1 行**，管理员字段为 `root` |

### 68.4 取证自污染与验证码假零

- **自写审计**：翻 11 页 `rec-total` 98→109、磁盘 97→110 行，每读一页自己写 1 条
  `auditlog,list` ⇒ 取证先做**磁盘快照 + sha**，别在活动文件上边读边统计；优先走离线解密。
- **验证码假零**：首轮把失败臂放最前，一次错误口令后 `SHOW_CAPTCHA_FLAG` 全局生效，
  后续登录全 302 / `captchaError`，四臂全 0。重排为「正样本先行 → 失败臂最后」、
  断言 `csrf.token` 非空、并要求正样本非零后，才得到 C=2 / B=1 / D=0 / A=0。

### 68.5 判据

1. 增量窗口内不得有启停；若有，先剔除 `start|stop` 行再归因。
2. 归因必须**逐行解密**看 `action`，不能靠行数猜粒度。
3. 查审计用 `auditor`；控制台不可用时离线解，不要只数密文条数。
4. 取证先快照；报告注明「取证引入 N 条」并剔除。
5. 失败臂放最后；每臂断言会话已建立；正样本读不出非零即整轮作废。

## 六十九、P6 收官 · 四账户权限矩阵与 A7 离线抢救（v2.10.61 · V-1457~1461）

> 触发：伙伴 11:17「全做了吧」⇒ 把剩余两项实验（四账户权限矩阵 / A7 全集群停机演练）
> 一次跑完并入包收工。高风险动作在三机 mnesia 备份完成后才执行，回滚用 mv 保留现场。

### 69.1 四权分立不是「各管一小块」（V-1457）

端点全集取**四账户各自首页菜单的并集 81 条**，逐账户带 `csrf.token` 请求共 324 行：

| 账户 | 角色 | ALLOW | DENY | 首页菜单路径 |
|:--|:--|--:|--:|--:|
| thanos | 系统管理员 | **71** | 5 | 73 |
| monitor | 监控员 | **70** | 6 | 72 |
| auditor | 安全审计员 | **4** | 73 | 4 |
| security | 安全保密员 | **3** | 74 | 4 |

★ 反直觉：**monitor 与系统管理员只差 `user/list`**，几乎同权；拿 monitor 当低权限对照臂会得到错误结论。
★ `auditlog/list` / `auditconfig/show` **只有 auditor 是 ALLOW**，thanos 返回「无权访问」；
现场用错账户会把权限拦截误判成「审计没开」。
★ `accesslog/list` / `serverlog/list` 四账户全 **404**（实际路径是 `/edit`），
**404 与 DENY 必须分开判读**；`home/index` 是登录跳转入口，四账户直接访问都落 WARN 页。

### 69.2 跨服务重启不能做「增量」（V-1458）

取证前磁盘快照 127 行 / 13,735 B，取证后 169 行。`tail -n +128` 取出的 42 行
离线解密**全部是 monitor**，一度判成「只有 monitor 被审计」。优雅停服只多 **1 行**
`root,console,TongWeb stop` ⇒ 缓冲延迟落盘被推翻；时间被反复回拨，按时间戳分组也不可靠。

改用**密文行多重集差**：`before=127 after=170 delta=170 missing_lines=127` ⇒
**before 的 127 行一行都不在当前文件里** —— 服务重启**重建**审计文件而非追加，
那 42 行只是新文件的第 128~169 行。按本次启动后全量重算（170 行全解 ok=170 bad=0）：

| 账户 | 审计行数 | ALLOW 端点 | 差额 |
|:--|--:|--:|:--|
| thanos | 76 | 71 | login 1 + home 1 + index 2 + show/overview/tree 等 |
| monitor | 75 | 70 | 同上 |
| auditor | 8 | 4 | login 1 + home 1 + index 2 |
| security | 7 | 3 | login 1 + home 1 + index 2 |
| root | 4 | — | start ×2 / stop ×2（含上一轮 2 行） |

⇒ **DENY / 404 / WARN 不写审计**；每个被授权动作 1 行，但**审计行数 ≠ HTTP 请求数**
（324 次请求只落 166 行动作审计）。判据：增量前先验同一追加时间轴、
用多重集差并打印 `missing_lines`、>0 即不得谈增量；检查器自己也要被检查（纪律 18）。

### 69.3 `--offline` 的正确前置是「全集群离线」（V-1459）

| 臂 | 前置 | 结果 |
|:--|:--|:--|
| 在线对照 | 3/3 Running | **rc=64** `this command requires the target node to be stopped` |
| 停机顺序 | 两个 follower 先停、**最后停 leader** | 三台 inactive / beam 0 / 5672 无监听，**停机断言 3/3** |
| 全停机执行 | 同上 | **rc=0**，`Impersonating node`、`Mnesia directory`、`ok` |

成功输出同时给出 `Warning: quorum queues cannot be shrunk in offline mode`；
起最后节点后 Disk Nodes 3→2、Running 仅 1。⇒ 真正前置不是标志位置、
也不是单个目标节点停没停，而是**所有节点离线**；v2.10.57 的官方口径本轮得到实测闭环。
破坏性动作前先备份三机 mnesia 并记 sha，恢复用 `mv` 保留现场。

### 69.4 1/3 的「读不到消息」是假零（V-1460）

| 状态 | Running | messages | get |
|:--|:--|:--|:--|
| 只起最后节点（1/3） | 1 | **空白** | **无任何输出**（外层 rc 仍是 0） |
| 再起第二节点（2/3） | 2 | **10** | 读回 payload，`redelivered=True` |

⇒ **10/10 零丢失**；1/3 时是缺多数派投票造成的假零，`quorum queues cannot be shrunk`
恰好说明成员集合没被破坏。数据面正样本必须在破坏前用 `get` 实读 payload，
不能只信 `publish rc=0`；`GET_RC=0` 可能只是管道末端 `head` 的返回码。

### 69.5 租约漂移（V-1461）

开机工装 rc=0、VM 在运行列表，但按台账地址 SSH 三次超时、ping 100% 丢包、ARP 无条目。
查虚拟化层租约表发现同 MAC 的旧租约已 `abandoned`、新租约给了另一个地址；
guest 内地址实测一致，且审计 `TongWeb start` 事件的客户端位置字段也记成新地址。
⇒ **「按台账 IP 连不上」≠「机器没起」**；凭据仍按台账解析，只覆盖连接地址。

### 69.6 判据

1. 端点全集取各账户菜单并集；404 / WARN / DENY / ALLOW 四类分开判读。
2. 查审计用 auditor；跨重启不做偏移增量，用多重集差并看 `missing_lines`。
3. `--offline` 只在全集群离线时用；停机要断言；动作前备份 mnesia。
4. 抢救后至少起 2/3 再判数据面；外层 rc 不等于读到数据。
5. 连接异常先查运行列表与租约表，别写「环境不支持」。

## 七十、MySQL 5.7.44 取证面与一主两从集群（v2.10.62 · V-1462~1472）

> 触发：伙伴提供官方 Linux 二进制包 `mysql-5.7.44-linux-glibc2.12-x86_64.tar.gz`，
> 明确「不要使用本机上面的 WSL，可以使用欧拉服务部署」，深度选「取证面 + 挂账闭环」，
> 并要求「VM8 单机双实例主从、VM8 + VM9 双机都要做」。
> 全部落在隔离目录、独立端口，不注册 systemd、不动 3306 与既有 OB/RMQ。

### 70.1 官方包工具集分层（V-1462）

包 694,785,800 B、sha256 双端实校、381 条目 / bin 38 个。在 openEuler 24.03 SP4（glibc 2.38）：

| 工具 | 结果 |
|:--|:--|
| `mysqlbinlog` | **直接可跑**（`Ver 3.4 for linux-glibc2.12`） |
| `mysqld` / `perror` / `my_print_defaults` | **直接可跑** |
| `mysql` 客户端 | rc=127，缺 `libncurses.so.5` / `libtinfo.so.5` ⇒ 装 `ncurses-compat-libs` 后恢复 |

★ **收窄 V-548**：`mysql:5.7` 上游 **Docker 镜像**不含 `mysqlbinlog`，但**官方 tar.gz 自带且可运行**；
镜像结论不能外推到二进制分发。★ 最小化环境没有 `strings` ⇒ 用 `tr -cd` 提取可打印字符读 `.MYD`，
按纪律 29 不写「环境不支持」。

### 70.2 默认取证面（V-1463 / V-1467）

`log_error_verbosity=3`、`log_timestamps=UTC`、**`log_bin=OFF`**、**`general_log=OFF`**、
`secure_file_priv=NULL`、`master_info_repository=FILE`、`sql_mode` 含 `NO_AUTO_CREATE_USER`。

⇒ 默认没有 binlog 也没有 general_log，事后不能指望它们；但 verbosity=3 时错误登录写
`[Note] Access denied for user ...`（error.log 48→49 行）。旧猜测「verbosity 是 8.0 引入」被推翻。

★ 配置面假零：初版 my.cnf 只有 `[mysqld]`，`mysqladmin --defaults-file=my.cnf ping` 仍走
`/tmp/mysql.sock` 并报错，而 3307 已监听、error.log 写明真实 socket。补 `[client]` 段或显式 `-S`，
并用 `mysqld is alive` + `ss -lntp` 双断言判活。

### 70.3 口令形态与 general_log 自写（V-1464 / V-1465）

| 载体 | `CREATE USER` / `SET PASSWORD` 的形态 |
|:--|:--|
| general_log | `AS '<secret>'`、`=<secret>`（`<secret>` 命中 2 次） |
| ROW binlog | `AS '*0AFEBC3C0F2F4547897E2A5BA296E087284E78D1'`（**41 字符哈希**） |

★ 两种日志形态相反，单按一种模式检索必漏；ROW 须 `--base64-output=DECODE-ROWS -v`。
★ `SET GLOBAL general_log=ON` **不记**，随后 `SELECT` 记、 `SET GLOBAL general_log=OFF` 也记 ⇒
按「开启语句」grep 假零；`log_output=FILE` 时 `mysql.general_log` 表 0 行 / CSV 0 B 是正常形态。

### 70.4 Oracle MySQL 客户端 history（V-1466 · B2 闭环）

交互会话写 `~/.mysql_history`（0600），魔数 `_HiStOrY_V2_`，空格转 `\040`、`\q` 转 `\134q`；
`-e` / 管道**非交互臂 71 B → 71 B 零写入**；`MYSQL_HISTFILE` 覆盖生效。
⇒ 与 MariaDB（`~/.mariadb_history` / libedit）、Windows（V-351 功能整体不存在）**三套不可互推**；
「没写 history」必须分交互 / 非交互判读。

### 70.5 一主两从：状态位不是数据面（V-1468 / V-1469 / V-1470）

VM8:3307 主 + VM8:3308 同机从 + VM9:3307 跨机从，一次覆盖两种拓扑。两从 IO/SQL 全 Yes、
`Seconds_Behind_Master=0`，但数据面要实读：主写 3 行，S1/S2 各 3/3。

| 证据面 | 形态 |
|:--|:--|
| `master.info` | 实际 **25 行**（head -20 自拆指纹）；**第 6 行复制口令明文**；第 4 行 host 长度 9 / 14 是同机 / 跨机指纹 |
| 从库 general_log | **不记 INSERT**，只记 `BEGIN` / `COMMIT /* implicit, from Xid_log_event */` / `Connect Out` |
| ROW binlog | `mysqlbinlog --base64-output=DECODE-ROWS -v` 解出 `### @2='CHAIN_EVIDENCE'`，停服后同样可解 |
| STOP SLAVE | `Seconds_Behind_Master=NULL`（不是 0），从库停 4 行；START 后回 0 且第 5 行 `WHILE_STOPPED` 自动补上 |

⇒ 暂停态延迟**不可判**；恢复后归零不等于数据齐，必须实读。`master.info` 要列入凭据排查与清理范围。

### 70.6 离线工具箱与 myisamchk 边界（V-1471 / V-1472）

服务运行时 `innochecksum ibdata1` 报 `Unable to lock file`，**外层 RC=0 是管道末端 `head` 的返回码**；
停服后直接取状态得 `INNO_RC=0`（正样本复验）。真实状态须用 `${PIPESTATUS[0]}` 或脱离管道。

★★★★★ **`error: 140` 的正样本反转**：停服后 `myisamchk -dvv mysql/user.MYI` 恒报
`error: 140 / Wrong create options`。按伙伴约定「超过 5 次试错查官方文档」查得官方 repair 流程
（perror、repair 前停 mysqld、必要时 `REPAIR TABLE ... USE_FRM`），**但其前提是「表损坏」**。
补正样本验证前提：

| 臂 | `CHECK TABLE`（服务端） | `myisamchk -dvv`（停服后） |
|:--|:--|:--|
| 自建 `irfrm.t_myisam_pos ENGINE=MyISAM`（2 行） | **status OK** | **error: 140 · RC=1** |
| `mysql.user` | **status OK** | error: 140 · RC=1 |
| `db` / `tables_priv` / `columns_priv` | — | 全部同型 error: 140 |

`ldd myisamchk` 只有系统基础库（静态自含、无客户端库混用）；显式 `--defaults-file` /
`--character-sets-dir` 都不改变 140；两个 `.MYI` 头都是 `fe fe 07 01` 正常魔数。
⇒ **表没坏、库没混、服务确实停了，是官方包 `myisamchk Ver 2.7` 在该环境对所有 MyISAM 表整体不可用**。
`USE_FRM` 属破坏性动作且官方前提不成立，**未获授权不执行**。

★ 若没有正样本，会错误沉淀成「5.7 系统表 create options 特殊」——「检查器自己也要被检查」（纪律 18）
在这里直接避免了一条错误判据。取证替代路径均已实测：`tr -cd` 读 `.MYD` 明文、服务端 `CHECK TABLE`、
`mysqlbinlog` 离线解 ROW、停服后 `innochecksum`；**不得**把 myisamchk 零输出当「表里没数据」。

### 70.7 判据

1. 官方包逐工具验 `ldd` + `--version`；镜像结论与二进制分发结论分开写。
2. 默认面只认 error.log（UTC），失败认证有留痕；判活双证据。
3. 口令同时扫 `<secret>` 与 41 字符哈希；开关 general_log 按内容而非开启语句判。
4. 客户端 history 分交互 / 非交互、分产品族；非交互零写入不作否定证据。
5. 复制状态位不构成数据面证明；`master.info` 全量读并纳入凭据面。
6. 从库重放按事务边界判；暂停态延迟不可判，恢复后实读行数。
7. 工具报错先做正样本 + 服务端只读检查，分清「工具坏」与「表坏」；破坏性修复须单独授权。

## 七十一、TongWeb 授权时钟 / 验证码清零 / 审计文件跨重启与配置层开关（v2.10.69 · V-1525~V-1528）

> 实测：2026-11-10 21:4x~22:2x · 麒麟 V10 + TongWeb 8.0.6.2（改 IP 后 `.181`）· 停服改配置、可回滚。

### 71.1 授权是**按请求**校验（V-1525）

```text
date -s "2019-06-01" → startd.sh → 18 s 后 9060/8088 LISTEN，/console/login = 200
date -s 复原到 2026 → 进程仍在监听，但 /console/login 与 /console/ 全部 500
server_2026-11-10_5.log 首行: RuntimeException: License error! Run version.[sh | bat] for detail.
                              LoginServlet / StandardSession 连锁 ExceptionInInitializerError
```

★ 口径订正：v2.10.67 §49.13.1 记的「授权只在启动时校验」**不成立**——回拨启动成功只说明
「该进程在回拨时钟下可以服务」，一旦时钟复原，请求路径立刻拒绝。做回拨臂必须**全程保持回拨时钟**，
收工顺序是「先停服、再复原时钟」。

### 71.2 验证码：1 次容错、进程内不清零、重启即清（V-1526）

| 臂 | 结果 |
|:--|:--|
| try1（错口令） | `302 … MSG_FLAG=page.login.invalid` |
| try2~try6 | `302 … MSG_FLAG=page.login.captcha` |
| 连续每 15 s 试，**301 s** | 仍 `captcha` |
| **静置 180 s** 后试一次 | 仍 `captcha` |
| 重启服务后 try1 | 回到 `invalid`（计数被重置） |
| 口令正确但已 cap | `MSG_FLAG=page.login.captchaError&SHOW_CAPTCHA_FLAG` |

★ **登录页 HTML 里没有验证码标志**（`has_captcha_img=False`、`pubkey` 恒 1 处）——
标志只在 302 的 `MSG_FLAG` / `SHOW_CAPTCHA_FLAG` 上；判「要不要验证码」只能看响应头。

### 71.3 审计文件跨重启：同日期追加、与轮转文件同 inode（V-1527）

```text
重启前 audit.log = 194 B / 2 行
重启后 audit.log = 388 B / 4 行（追加 stop + start 两行）
stat -c '%i %h': audit.log 与 audit_2026-11-10_4.log 同 inode、links=2  ⇒ 硬链接，任取其一即全量
文件名按主机日期：日期不变=追加；日期变（跨天/回拨）=新建 _N
面板 data-rec-total=7  vs  磁盘 audit.log 19 行（且「查审计」本身也写审计）
```

★ V-1508 的「重启后首次写入重建（388→194 B）」是**跨日期**那次的产物，不是重启的通用行为。

### 71.4 配置层开关：`buffered` 不改时延，`keepMaxFiles` 会删历史（V-1528）

| 臂 | 动作后「立即」 | 静置 30 s |
|:--|--:|--:|
| `buffered="true"`（出厂） | 1987 → **3392 B**（+1405） | 无变化 |
| `buffered="false"` | 3586 → **4991 B**（+1405） | 无变化 |

```text
keepMaxFiles="2" 一轮把 logs/audit/ 从 9 个文件淘汰到 3 个（含 13735 B 历史文件）
rotationBySize="1" 在 5 KB 量级未触发（单位不是 KB）
改 tongweb.xml 必须停服：运行期改会被内存模型回写覆盖（V-1441 同型）
还原验证: sha256 9827e870…（与本轮前备份一致）
```

- **A671** → V-1525~V-1528
- **A672** → V-1530（麒麟 soft 关机根因；三台对照见 §49.16 同批记录）

## 七十二、TongWeb 审计轮转的真实单位与跨天行为（v2.10.70 · V-1534）

```text
臂A 跨天: 时钟 2019-06-01 → 2019-06-02 后产生审计
  audit.log 同一 inode、5185 → 6372 B（追加）；未生成 audit_2019-06-02_0.log
  活动文件名日期不随系统日期改变（延续 audit_2026-11-10_*）

臂B 大小: 预填 1,255,600 B（1.2 MB），rotationBySize 500 → 1，启动
  启动即轮转：旧内容 → audit_2019-06-02_0.log = 1,255,600 B
             audit.log 新建 97 B（启动 stop/start 两行）
             audit_2019-06-01_1.log 97 B（与 audit.log 同 inode，links=2）
⇒ rotationBySize 单位 = MB，且启动时先按现有大小判一次
```

★ 判据：按日期找审计文件用 `ls -la` + mtime，不要用文件名日期当索引键；
判「是否丢行」看 inode/links 与前后字节差，不要只看 `audit.log` 的大小。

- **A676** → V-1534

## 七十三、TongWeb 审计在**运行期**按大小轮转（v2.10.71 · V-1538）

```text
配置: rotationBySize="1" buffered="false" keepMaxFiles="50"，清空 logs/audit/ 后启动
启动: audit.log 97 B；audit_2019-06-01_0.log 97 B（同 inode, links=2）
运行: 每请求 ≈109 B 审计
  1,035,791 B → 仍 2 个文件（未切）
  1,048,544 B → 当场切出 audit_2019-06-01_1.log；新 audit.log 872 B（与 _1 同 inode）
切出点 = 1,048,576(1 MiB) - 32 B ⇒ 阈值 MiB 计，逐条判，不越界写
```

★ 与 V-1534 的关系：V-1534 只证明「启动时按现有大小判一次」；
本节补上「**运行期每条写入都判**」——两者是同一开关的两个触发点，缺一个就会把"运行期不会被切"当成结论。

- **A680** → V-1538

## 七十四、`buffered=true` + 并发写者的运行期轮转（v2.10.73 · V-1543）

```text
配置：rotationBySize=1 keepMaxFiles=50 buffered=true；清空后启动（audit.log 97 B）
3 个并发写者持续打控制台 REST；每 3 s 采样：
  838,449 → 840,003 → 843,818 → …（每 3 s 涨 ~2.9 KB，无 64 KB 跳变）
  1,046,413 B 仍未切
  1,048,484 B → 当场切出 audit_2019-06-01_1.log；新 audit.log = 1,417 B（同 inode）
⇒ 阈值 1 MiB 不变；buffered=true 未把可见性推迟到 64 KB；3 并发无丢行
```

- **A685** → V-1543

## 七十五、bufferedSize 调到 1 MB 也不成批：一次典型的「零增长」假零（v2.10.74 · V-1546）

```text
主实验 4 并发写者 / 120 s：65536 档 +131,091 B（43 次增量，中位 3270 B）
                          1 MB 档     +388 B（仅第 1 s 一次）  ← 差点判成「缓冲生效」
诊断臂 单写者 + 保留 stdout：
  两档都「登录 http=302 csrf=…」，300 请求 8 s 完成
  req=250 时 audit.log 两档都 = 27,444 B；逐秒增量序列几乎逐字节一致
  两档都无 >=64 KB / >=1 MB 跳变；停服后无批量 flush（只 +97 B）
⇒ 388 B 是 4 个写者同账号并发登录互相挤掉会话导致的假零，不是缓冲
keepMaxFiles=2 臂：把 audit.log 预扩到 1,048,500 B，4 轮各 60 请求
  → 文件大小不变、不轮转 ⇒ 外部 truncate 预置不能当轮转触发器（结论未成立）
```

- **A688** → V-1546
