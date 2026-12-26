# Windows 事件日志离线取证（采集 → 解析 → 判据）

> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。
> 随「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）分发（本文件同时随 ir-kit 工具包的 `windows/` 目录分发）。
> 全部数据来自 **2026-09-24 真机实测**：授权域环境成员机
> Windows 10 1909 (Build 18363) / 已入域 / 已装 Sysmon v15.22（schema 4.90）。
> 凡未经实测的推断均已显式标注「未实测」。

---

## 0. 为什么单开一篇：事件日志不在注册表里

`windows-persistence-triage.md` + `ir_persist_collect.ps1` 回答的是
「**有什么东西会开机自启**」——读的是注册表 Run 键、服务、计划任务、WMI 订阅。

但以下三类痕迹**完全不在注册表里**：

| 行为 | 留下的证据 | 在哪 |
|---|---|---|
| Kerberos 票据滥用（黄金/白银票据、Kerberoasting） | 4768 / 4769 / 4624 | 域控 Security 日志 |
| 远程执行（WinRM / WMI / PsExec / SMBexec） | 4688 / Sysmon EID 1 / 4624 LogonType=3 | 被控机 |
| 凭据窃取（lsass 访问、编码命令） | Sysmon EID 10 / EID 1 | 被控机 |

⇒ 事件日志采集是 Windows 应急**不可省略**的一环。
本篇与 `ad-forensics.md` 是**互补关系**：AD 篇给判据（在域控上怎么看），
本篇给**采集与解析通路**（怎么把日志安全取下来、怎么在离线机上还原）。

---

## 1. 采集：`ir_evtlog_collect.ps1`

### 1.1 用法

```powershell
# 最常用：最近 7 天，默认 12 个通道
.\ir_evtlog_collect.ps1 -OutDir D:\ir_evtx_%COMPUTERNAME% -Days 7

# 子日窗口（复现 / 验证场景）：最近 30 分钟
.\ir_evtlog_collect.ps1 -OutDir D:\ir_evtx -LastMinutes 30

# 需要精确条数（代价见 1.4）
.\ir_evtlog_collect.ps1 -OutDir D:\ir_evtx -Days 2 -CountRecords

# 只探测通道是否安装，不导出
.\ir_evtlog_collect.ps1 -ListOnly
```

**默认通道集（12 个，按取证价值排序，不是「全部日志」）**：

```
Security                                                    ← 核心：登录/Kerberos/进程/AD 对象
System                                                      ← 7045 服务安装
Application
Microsoft-Windows-Sysmon/Operational                        ← 进程/网络/文件/注册表/WMI
Microsoft-Windows-PowerShell/Operational                    ← 4104 脚本块
Windows PowerShell                                          ← 引擎 400/403/600
Microsoft-Windows-TaskScheduler/Operational                 ← 计划任务
Microsoft-Windows-WMI-Activity/Operational                  ← WMI 持久化与远程执行
Microsoft-Windows-WinRM/Operational                         ← WinRM 远程命令
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational   ← RDP 登录
Microsoft-Windows-Bits-Client/Operational                   ← BITS 下载
Microsoft-Windows-Windows Defender/Operational              ← 终端防护动作
```

### 1.2 四态标注（v2 起）—— 「没日志」与「导出失败」必须分开（V-655）

| 状态 | 含义 | 现场误读的后果 |
|---|---|---|
| `OK` | 通道存在，导出成功，窗口内 ≥1 条 | — |
| `NO-EVENTS` | 通道存在、导出成功、**窗口内 0 条** | 误读成「有日志」，白花时间翻 |
| `MISSING` | 通道**不存在**（如未装 Sysmon） | 误读成「导出失败」，去查权限 |
| `FAILED` | 通道存在但**导出失败**（几乎都是权限） | 误读成「没日志」，漏掉整个通道 |

**三者绝不能合并**。`MISSING` 是环境事实（不是错误），`FAILED` 要提权重跑。

### 1.3 ★★ 实测坑：**文件字节数完全不能判断通道里有没有事件**（V-656）

evtx 按 **64 KiB chunk** 分配。实测（Win10 18363）：

```
通道                          导出的字节数      真实记录数
System                        69,632 B          7
Application                   69,632 B          4
Bits-Client/Operational       69,632 B          0
TaskScheduler/Operational     69,632 B          0
```

**同样 69,632 字节，有的是 7 条、有的是 0 条。**

⇒ v1 用 `bytes -eq 0` 判「空通道」，**该分支永不成立**，
把「确实没事件」和「有事件」统统标成 `OK` —— **摘要会骗人**。
v2 改为用原生读取真实探空：

```powershell
Get-WinEvent -Path <file>.evtx -MaxEvents 1
```

实测代价：**131 MB 的 Sysmon 导出物仅 87 ms**（对比：逐条解析要 580 s）。
⇒ 廉价、可靠，默认开启。精确条数用 `-CountRecords`（1.4）。

### 1.4 ★ 实测代价：精确条数不便宜

| 通道 | 体积 | 记录数 | 原生 `Get-WinEvent` 全量计数 | python-evtx 全量解析 |
|---|---|---|---|---|
| Sysmon/Operational | 131 MB | 135,846 | **42 s** | **580 s** |
| Security | 23 MB | 28,250 | **192 s** | **148 s** |
| System | 1.1 MB | 425 | 0.5 s | 1.7 s |

⇒ 12 通道 / 172 MB / 170,642 条：**导出只要 3.5 s，解析要 ~12 分钟**。
**时间预算要按「解析」算，不是按「导出」算。**

### 1.5 部署现实（真机撞到的三件事）（含 V-657：独占锁定必须 `wevtutil epl`）

**① 为什么必须 `wevtutil epl` 导出，不能直接拷 `.evtx`**
运行中的 evtx 被系统**独占锁定**。实测直接 open
`C:\Windows\System32\winevt\Logs\Application.evtx` 报
`PermissionError: [Errno 13] Permission denied` —— 管理员也一样。
**唯一可靠路径**：`wevtutil epl` 导出副本（实测导出物完整、可解析）。
时间窗走 XPath：`*[System[TimeCreated[timediff(@SystemTime) <= <毫秒>]]]`。

**② 执行策略会拦住脚本**（★ 真机实测，两台机器都是 `Restricted`）

```
& : File ...ir_evtlog_collect.ps1 cannot be loaded because
    running scripts is disabled on this system.
```

⇒ 现场先绕进程级策略，再跑：
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
```

**③ 权限**：非提权时 `Security` 通道导出**必然失败**，报
`无法导出日志 Security。 [need elevation]`。
脚本会把它标成 `FAILED` 并在摘要里提示重跑 —— 不要把它当成「这台机器没有安全日志」。

---

## 2. 解析：`evtx_query.py`

### 2.1 用法

```bash
python evtx_query.py <目录或.evtx...> [选项]

  --eids 4768,4769,4624    只看这些 EventID（必须为数字）
  --since <时间>           时间下限（UTC）
  --until <时间>           时间上限（UTC）
                           格式：`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM[:SS]`
  --grep <文本>            在 EventData / Provider 中不区分大小写搜索
  --limit N                明细最多打印 N 条（0=不限）
  --json OUT.json / --csv OUT.csv
  --quiet                  只出统计与覆盖率

退出码：0 正常 · 2 时间/EventID 参数非法 · 3 找不到 Evtx 包 · 4 找不到 .evtx 文件
```

#### ★★ 时间参数的两条硬规则（v2 起，实测教训）

1. **只给日期也可以**：`--since 2026-09-24` = 该日 `00:00:00`；
   `--until 2026-09-24` = 该日 `23:59:59`（**含当天全天**）。
2. **解析不了就硬失败 `exit 2`**，绝不静默忽略。

**为什么专门写这一条** —— v1 的正则强制要求 `YYYY-MM-DD HH:MM:SS`，只写日期时
解析返回 `None`，于是 `if since` / `if until` 两个分支**整体不执行**；更糟的是
头部那行 `filter time(UTC) : …` 也只在条件非空时才打印，**分析师看不到任何异常迹象**。

实测（跨 2026-09-23 ~ 09-24 的 `Microsoft-Windows-WMI-Activity/Operational`）：

```
evtx_query.py v1  --eids 5858,5857 --since 2026-09-24
    matched : 440        <-- 全量，等于没过滤
    明细首条: 2026-09-23 08:07:34   <-- 赫然是前一天
```

⇒ 这正是「**失败被伪装成成功**」：分析师以为在看「当天」，实际在看**全历史**，
据此下的时间线结论（“当天只有 N 条可疑事件”）整体失真。
v2 起过滤条件**逐项回显「生效 / 未设置」**，未设置时显式打印
`(未设置 --since/--until，**不按时间过滤** —— 覆盖全历史)`。

另：v2 新增 `ts_unknown` 计数 —— 时间窗生效时，**因时间戳缺失/畸形而无法归入窗口**
的记录会被丢弃，这个数字必须**显式上报**，否则它们就是“被时间窗吃掉、却不在任何
计数里”的幽灵记录。

### 2.2 ★ 实测：解析覆盖率与「整通道归零」风险

在**真实导出物**（12 通道 / 170,642 条）上实测：

```
 parse coverage : 170642/170642 = 100.0%   (失败 0 条)
```

**但覆盖率不是恒定的 100%。** 另一次实测（同一台机器的 `System.evtx`）：

| 度量 | 结果 |
|---|---|
| Windows 原生读出 | **439 条** |
| python-evtx 迭代出的记录对象 | **439 个**（一致 ⇒ 导出文件完好） |
| 其中 `.xml()` 能成功渲染 | **408 条** |
| 抛 `UnicodeDecodeError` / XML 解析失败 | **31 条（约 7%）** |

⇒ **失败发生在解析器内部的解码环节，不是采集或导出损坏**（已用原生工具交叉验证）。

**这为什么危险**：python-evtx 的文件级 `records()` **没有异常兜底**，
只要有**一条**记录抛异常而未被捕获，**整个通道的解析会当场中断**，
该通道产出 **0 条证据** —— 看起来像「这台机器没日志」，实际是解析器崩了。
实测极端情形：`System.evtx` 的**第 1 条**记录就抛异常 ⇒ 不容错 = 0 条，逐条容错 = 408 条。

⇒ `evtx_query.py` **逐条 try/except**，跳过坏记录并**如实上报失败数与失败模式**。
**引用结论前先看 "parse coverage"**；覆盖率不足 100% 时，用原生工具在小样本上交叉复核。

### 2.3 ★ 验收纪律：语法正确 + 复验全过 ≠ 能跑（实测实例）

v2 的**第一次**修补本身就踩了这个坑，值得作为纪律记下来：

把参数解析器由 `parse_ts` 换成 `parse_ts_exact` 时，**漏改了记录循环里那处调用**。
改造后：`py_compile` 通过、12 项回读复验全过、代码看着完全正确 ——
但一放到真实数据上跑就：

```
!! Microsoft-Windows-WMI-Activity_Operational.evtx   OPEN-FAIL name 'parse_ts' is not defined
 parse coverage : 0/0 = 0.0%
 matched        : 0
```

`NameError` 被外层 `except Exception` 兜住，于是**一个改错被翻译成了“这个文件打不开”**。
⇒ 若只做静态复验就交付，得到的是与原缺陷**完全同源**的错误：失败伪装成正常输出。

**因此本包的验收口径（对脚本类资产）**：

1. **必须在真实数据上实跑**（本包用模拟 ir-kit 布局 + 真实导出物），且
   **期望值由独立途径重算**，不接受“和上一次输出一致”。
2. 时间窗这类**过滤器**要断言**划分一致性**：各窗口计数之和 == 无过滤总数。
   实测：`≥09-24` **166** + `09-23 全天` **274** = **440** = 总数 ✔
3. 要断言**等价性**：“只给日期”与“显式 `00:00:00` / `23:59:59`”必须同值
   （166 = 166；274 = 274）。
4. 错误路径要**逐个覆盖**：非法参数 `rc=2`、路径不存在 `rc=4`、
   有效+无效混合路径应继续处理有效文件并告警。
5. 静态检查只作**必要条件**：`py_compile` / `bash -n` / PS 解析器零错误
   —— 它们能挡住语法错，**挡不住名字解析、语义与静默失效**（本例即是）。

### 2.4 ★ 交叉验证方法（必做）

原生读数与 python-evtx 迭代数**应当完全相等**；不等就意味着导出不完整：

```
通道                 原生 Get-WinEvent    python-evtx
System                     425                425   ✓
Sysmon/Operational     135,846            135,846   ✓
Security                28,250             28,250   ✓
```

```powershell
Get-WinEvent -Path <file>.evtx | Measure-Object
```

### 2.4 实测踩坑

- **时间戳格式不是 ISO 的 `T`**：python-evtx 渲染出的 `SystemTime` 形如
  `2026-09-24 04:30:11.800720+00:00` —— **空格分隔 + 显式 UTC 偏移**。
  用 `"2026-09-24T04:30"` 之类前缀去比较会得到 **0 条**，看起来像「窗口内没有事件」。
- **模块名是大写 `Evtx`**，且**没有 `PyEvtxParser`**（那是另一个库的 API）。
  正确写法：`from Evtx.Evtx import Evtx`。
- **不要用 WinRM 拉全量事件对象**。实测
  `Get-WinEvent -LogName <超大通道>` 不加过滤会把**整本日志序列化回传**，
  131 MB 级通道直接卡死（我曾因此白等一轮）。
  **正确姿势：`wevtutil epl` 原生导出 → 把文件取回 → 本地解析。**

---

## 3. Sysmon：判据矩阵（真机实测）

### 3.1 先读配置——召回上限由配置决定，不由 Sysmon 版本决定

实测取回运行中的配置原文并核对哈希（`C:\Windows\Temp\sysmon_config.xml`，
sha256 `7735 3FFC…`，与 Sysmon 自报一致 ⇒ **磁盘配置 = 运行配置**）。

该基线的覆盖度：

| EID | 事件 | 本环境配置 |
|---|---|---|
| 1 | ProcessCreate | **全记**（含 CommandLine / ParentImage / Hashes / IntegrityLevel） |
| 2 | FileCreateTime | 全记 |
| 3 | NetworkConnect | 全记，**排除 53** |
| 5 | ProcessTerminate | 全记 |
| 6 | DriverLoad | 全记（含签名与哈希） |
| 8 | CreateRemoteThread | 全记 |
| 9 | RawAccessRead | 全记 |
| 10 | ProcessAccess | **只记 TargetImage = lsass.exe** |
| 11 | FileCreate | 全记 |
| 12/13/14 | RegistryEvent | **白名单**：Run/RunOnce、`Services`、`Winlogon`、`IFEO`、`Shell Folders`、`TaskCache` |
| 17/18 | PipeEvent | 全记 |
| 19/20/21 | WmiEvent | 全记 |
| 22 | DnsQuery | 全记 |
| 23 | FileDelete | 全记 |
| **7** | ImageLoad | **不记** |
| **15** | FileCreateStreamHash | **不记** |
| **24** | ClipboardChange | **不记** |

**⇒ 排查前先确认配置**。EID 7 关闭意味着「无文件攻击落地的 DLL」根本不会有记录；
EID 10 只记 lsass 意味着**非 lsass 的内存操作（如对 lsass 之外的进程注入）不会出现在 EID 10**。

★ 注册表白名单有个盲区：**`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
（SSP / Security Packages 持久化）不在白名单内** ⇒ 该类持久化不会产生 EID 13。
（本包 `windows-persistence-triage.md` 用其它判据覆盖此面。）

### 3.1bis ★★★★★ 三处「配置回显成功、事件却是 0」的陷阱（V-817）

`Sysmon64 -c` 回显一切正常，**不代表规则真的能命中**——它只校验语法，不校验语义。
下面三处都是实测撞出来的（造动作回查才暴露）：

| # | 陷阱 | 现象 | 正解 |
|---|---|---|---|
| 1 | **多条件默认 AND** | 写了 3 条 `ImageLoaded contains …`，回显「已配置」，EID 7 恒为 0 | 回显里那句 `combine rules using 'And'` 是判据：三条必须**同时**成立才命中 ⇒ 必须包一层 `<RuleGroup groupRelation="or">` |
| 2 | **过滤字段名写错** | `LoadLibrary` 明确成功（句柄非零），EID 7 仍为 0 | `ImageLoad` 事件的过滤字段是 **`ImageLoaded`**（被加载的模块）；**`Image` 指加载者进程**。写错不报错，只是不命中 |
| 3 | **`lsass` 被访问 ≠ 恶意** | 抓到 `wmiprvse.exe → lsass.exe` | `GrantedAccess=0x1400` 是**正常 WMI 查询**的掩码 ⇒ 「lsass 被访问」**绝不能单独当判据**，必须叠掩码 + 调用者身份 |

⇒ **纪律**：Sysmon 规则上线后，**必须造一次动作回查事件**才算验收；
「配置已更新」这句话在三种情形下都出现过，而只有回查到事件的那一次是真的。

**三个可直接用的字段**（同批实测）：

- EID 1 带 **`IntegrityLevel`**，但那是**进程自身**的级别 —— 全表 23 个字段里**没有 `ParentIntegrityLevel`**
  ⇒ **不能只凭 IL 判 UAC 提权**：正常提权后子进程同样是 `High`，与「本来就在 High 上下文运行」在单条事件里**不可区分**。
  结构判据是 **`LogonId` 变化 + 同一 `ParentProcessId` 下同名 `Image` 出现多个 IL**（见 15.9 / V-823）；
- EID 7 带 **`Signed` / `SignatureStatus`** ⇒ 「从 Temp 加载 DLL」本身不判恶，
  **必须叠签名状态**（实测从 Temp 加载系统 DLL 副本仍是 `Signed=true`）；
- `ParentCommandLine = powershell -encodedcommand <base64>` 是**远程执行**的独特指纹
  （本地手工执行几乎不会出现），可直接作为高置信线索。

### 3.2 ★★ 可控投放实测：AD 攻击同形命令被记录成什么样

方法：在授权成员机上执行 **12 条只读侦察命令**（无 payload、无凭据、无写操作），
取回窄窗口（最近 20 分钟）Sysmon 导出物，逐条比对产生了哪些事件。

| # | 投放命令（攻击链同形） | Sysmon | 关键字段实测 |
|---|---|---|---|
| 1 | `net group "Domain Admins" /domain` | **EID 1** | 链：`cmd.exe` → `net.exe` → `net1.exe`，**三级全带完整命令行**；父进程链可还原到发起者 |
| 2 | `nltest /dclist:<DOMAIN>` | **EID 1 + 3 + 22** | EID 22 可见 `DnsQuery = <DC_HOSTNAME>.<DOMAIN>`；EID 3 可见 `nltest.exe → <DC_IP>:135` |
| 3 | `nltest /domain_trusts /all_trusts` | EID 1 + 22 | 同上 |
| 4 | `reg query HKLM\...\Control\Lsa /v "Security Packages"` | EID 1 | `reg.exe` 全命令行（读操作**不**产生 EID 13 —— 13 只记写） |
| 5 | `powershell.exe -nop -w hidden -enc <base64>` | **EID 1** | **完整 `-enc` base64 落盘**（可离线解码还原脚本） |
| 6 | `wmic /node:localhost process get Name,ProcessId` | **EID 1 + 10** | EID 1 = `WMIC.exe`；EID 10 = `wmiprvse.exe → lsass.exe` |
| 7 | `dir \\<DC_IP>\SYSVOL\<DOMAIN>` | EID 1（+ 网络） | 命令本身完整记录 |
| 8 | `sc.exe query type= service state= all` | EID 1 | — |
| 9 | `schtasks /query /fo LIST` | EID 1 | — |
| 10 | `cmd.exe /Q /c whoami /all` | EID 1 | 与本包 AD 篇的横向移动链对应 |
| 11 | `whoami /priv` | EID 1 | — |
| 12 | `klist` | EID 1（进程已创建） | rc=`0xC0000061`（非交互会话无凭据上下文，**进程仍被记录**） |

窄窗口内 Sysmon EID 分布：`1=85, 17=85, 18=81, 5=81, 11=79, 23=70, 3=48, 12=18, 9=9, 22=6, 10=4`

**★ 三条可直接落地的判据**

1. **远程执行（WinRM）在 Sysmon 里有独特进程链**，实测长这样：

   ```
   svchost.exe
     └─ winrshost.exe -Embedding
          └─ cmd.exe /C powershell -encodedcommand <b64>
               └─ powershell.exe -encodedcommand <b64>
   ```
   ⇒ 看到 `winrshost.exe` 作父进程 + `powershell -encodedcommand` 子进程，
   **就是一次远程 WinRM 执行**（本包 AD 篇的横向移动判据在此有主机侧对应物）。

2. **AD 侦察三件套的进程名即判据**：`net.exe`/`net1.exe`、`nltest.exe`、
   `dsquery.exe`/`dsget.exe`、`setspn.exe`、`adfind.exe` 出现在 EID 1 且命令行含
   `/domain`、`/dclist`、`/domain_trusts` ⇒ 域侦察。

3. **`-enc` / `-encodedcommand` 的 base64 会完整落进 EID 1 的 CommandLine**
   ⇒ 离线可直接解码还原脚本内容（这是 Sysmon 相对 4688 的关键增量：见 §4.2）。

### 3.3 良性基线（避免误报）

实测建立的三条「看到也别慌」的基线：

| 现象 | 实测主体 | 说明 |
|---|---|---|
| **EID 8 CreateRemoteThread 全部来自 `csrss.exe`** | `csrss.exe → *`，`StartModule=KERNELBASE.dll`，`StartFunction=CtrlRoutine` | Windows 控制台句柄管理的经典误报。**判据要排除 `CtrlRoutine`** |
| **EID 10 访问 lsass 的良性主体** | `MsMpEng.exe`（`0x1000` / `0x101000`）、`WmiPrvSE.exe`（`0x1410`） | 与 mimikatz 类工具的 `0x1010` / `0x1410` 有重叠区，**必须结合 SourceImage 与调用栈判断** |
| **EID 6 DriverLoad** | 全部 `Signature=Microsoft Windows`、`Signed=true` | 无签名/第三方驱动才是判据 |

---

## 4. Security 通道：在成员机上能拿到什么、拿不到什么（实测）

### 4.1 实测可用 EID（成员机 2 天窗口，28,250 条）

| EID | 含义 | 实测条数 |
|---|---|---|
| 4907 | 对象审核设置被改 | 12,214 |
| 5145 / 5140 | 网络共享对象检查 / 访问 | 5,017 / 2,619 |
| **4688** | 进程创建 | 2,905 |
| 4689 | 进程退出 | 2,122 |
| 4624 / 4634 | 登录 / 注销 | 680 / 176 |
| 4672 | 授予特殊权限 | 653 |
| 4799 / 4798 | 安全组枚举 / 用户本地组枚举 | 445 / 190 |
| 4776 | NTLM 凭据验证 | 148 |
| 4702 | 计划任务更新 | 111 |
| 4648 | 显式凭据登录 | 92 |
| 4697 | **服务被安装** | 76 |
| 4698 / 4699 | 计划任务创建 / 删除 | 25 / 21 |
| 4662 / 4663 | 对象访问（DS 复制等） | 38 / 37 |
| 5379 | 凭据管理器读取 | 288 |

### 4.2 ★ 4688 是否带命令行——**是本环境带，但不能想当然**

实测成员机：**2,810 / 2,905 = 96.8% 的 4688 带完整 `CommandLine`**，且带 `ParentProcessName`。

```
4688  NewProcessName = C:\Windows\System32\svchost.exe
      CommandLine    = C:\Windows\system32\svchost.exe -k DcomLaunch -p -s PlugPlay
      ParentProcessName = C:\Windows\System32\services.exe     ← 父进程名也有
```

⇒ 本环境的「进程创建命令行审计」策略**已开启**，**Security 单独也能还原命令**。

**但这不是默认值**：4688 默认**只记进程路径，不带命令行**，
需显式开启「审核进程创建」+「在进程创建事件中包含命令行」两条策略。
⇒ 现场必须先抽样验证：若 4688 的 `CommandLine` 大面积为空，
**唯一能还原攻击命令的来源就只剩 Sysmon EID 1**（或 PowerShell 4104 脚本块日志）。

### 4.3 ★ 成员机上**根本不存在**的 EID

```
4768 (TGT 请求) / 4769 (服务票据请求) / 4771 (预认证失败) = 0 条
```

**原因**：这些是 **KDC 侧事件**，只产生在**域控**上。
⇒ **只采成员机，Kerberos 攻击（黄金/白银票据、Kerberoasting、AS-REP Roasting）
完全不可见**。本包 `ad-forensics.md` 的全部票据判据都必须在**域控**上取。
**采集成败的关键是「域控 + 成员机都采」，不是「采得够不够全」。**

同理，`4662`（DS 对象访问）在本成员机上只有 38 条且非复制类 ——
它是**域控**上的 DCSync 判据（见 `ad-forensics.md` §2.2）。

### 4.4 ★★★ 目录服务审核事件**不是即时落盘**：等几秒就判「没发生」会得到假零

**适用范围**：域控上 `Directory Service Changes` / `Directory Service Access` 类别
（`5136`/`5137`/`5138`/`5139`/`5141`）。**这批事件的写盘不是同步的。**

**实测（2026-10-18 · Server 2022 域控 · V-564）**：

| 观测 | 结果 |
|---|---|
| 还原一个对象后 **等 6 s** 查 `5138` | **0 条** |
| 同一操作 **等 35 s** 再查 | **1 条**，其 `TimeCreated` = **原操作时刻**（不是落盘时刻） |
| 同一次操作产出的 `5137`（创建） | **即时可见**，等 0 s 就能查到 |

⇒ ★★★ **`5137` 即时、`5138` 延迟，两者不能互相推断。**「`5137` 查到了所以 `5138` 也该查到」
是本环境实际踩过的推理错误。

**这条坑的代价**：因为等 6 秒看到 0，曾连续三个版本把 `5138` 写成「本环境不可得」；
而该域控日志里**本来就有历史 `5138`** —— 判据本身没错，是**读得太早**。

**现场动作（判「没发生」之前必做）**：

```text
1. 记下操作完成时刻 T
2. 至少等到 T+35s 再查询
3. 查询窗口起点要早于 T（事件时间戳是操作时刻，不是落盘时刻）
   ⇒ 起止时间按「操作时刻 ± 数分钟」取，不要按「我刚才查询的时刻往前推」
4. 仍为 0 ⇒ 先做阳性对照（造一次必然产生事件的同类操作），
   对照也 0 才允许怀疑「策略未开 / 类别未配」
```

**边界（诚实声明）**：

- 延迟量级 **5–15 s** 是本环境实测区间，**不是产品规格**；负载高的域控可能更长 ⇒ **35 s 是下限而非上限**。
- `5139`/`5141` 的落盘时机**未实测**，只能按同族推断（`5139` 与 `5138` 同配方，V-531 / A159）。
- 该延迟只影响**「读得太早」**这一类判断，不影响事件内容与时间戳的可信度 ——
  事件一旦落盘，`TimeCreated` 就等同于操作时刻，**可以**用于时间线。

---

## 5. ★ 留存窗口：本环境下只有 1 天 15 小时

实测（成员机 Sysmon）：

```
LogMode   : Circular
MaxSize   : 134,217,728 B (128 MB)
FileSize  : 134,221,824 B          ← 已写满
Records   : 136,213
首记录    : 2026-09-23 20:12:41   (RecordId 386885)
末记录    : 2026-09-24 12:12:27   (RecordId 523105)
跨度      : 1 天 15 小时
```

**128 MB 的 Sysmon 日志，在这台机器上只够存 1.5 天。**

### 5.1 噪音主体已定位（可量化）

| EID | 条数 | 占比 | 主体（Top 1） |
|---|---|---|---|
| 2 FileCreateTime | 59,495 | 43.8% | **`setuphost.exe` 58,195（97.8%）** |
| 23 FileDelete | 46,677 | 34.4% | **`setuphost.exe` 38,672（82.8%）** |
| 11 FileCreate | 9,888 | 7.3% | `wazuh-agent.exe` 3,276 |
| 12 RegistryCreateDelete | 4,877 | 3.6% | — |
| 1 ProcessCreate | 1,232 | 0.9% | — |

⇒ **EID 2 + EID 23 两项就占 78.2%**；而其中 **`setuphost.exe` 一个进程占全日志的 71.3%**。

**根因也查到了**（不是猜测）：该机当时正在做 Windows 就地升级
（`C:\$WINDOWS.~BT\Sources\SetupHost.exe`，见 EID 9 `RawAccessRead` 与
EID 4907 的 `ObjectName=C:\$WINDOWS.~BT\...`）。
⇒ **一次 OS 升级就能把 Sysmon 留存窗口压到 1.5 天。**

**行动建议**：把 `FileCreateTime` / `FileDelete` 从「全记」改为**定向 include**
（否则等于用 78% 的容量记无关事件）；或提高 `MaxSize`。
**取证侧教训**：**拿到主机时先看 Retention/首末记录**——
如果跨度只有一两天，说明**更早的证据已经被环形日志覆盖掉了**，
不要再花时间去找「案发当天早些时候的 Sysmon 记录」。

---

## 6. ★★ 一条极易误判的实测现象：日志跨主机改名与入域

本机 2 天窗口内的 Security 日志**跨越了一次主机改名与域加入**，实测：

| 时间 | `SubjectUserName` | `SubjectDomainName` | 说明 |
|---|---|---|---|
| 2026-09-23 前段 | `<OLD_HOSTNAME>$` | `WORKGROUP` | 入域前的**同一台机器** |
| 2026-09-23 后段起 | `<WK_HOSTNAME>$` | `<DOMAIN_NETBIOS>` | 改名 + 入域之后 |

日志里出现了**两套完全不同的主机名、域名、SID**：

```
入域前本地账号：admin @ <OLD_HOSTNAME>    SID <OLD_HOST_SID>-1001
入域后域账号：<DOMAIN>\administrator      SID <DOMAIN_SID>-500
```

**⇒ 判据纪律**：
1. **同一台机器的日志里出现不同主机名/域名，不必然是「另一台机器」**——
   改名与入域都会如此。**按 SID 与 `LogonId` 关联，不要按主机名字符串过滤**。
2. 用当前主机名去 grep 历史日志会**漏掉入域前的全部记录**；
   用当前域去解释入域前的事件会得出**错误的主体归属**。
3. 时间线还原必须**先建立「主机身份变更时刻表」**，再往上挂事件。

**顺带一条噪音判读**：该机 4907（对象审核设置被改）实测 **12,214 条**，
密集出现在升级窗口内，`ObjectName` 指向 `C:\$WINDOWS.~BT\...`（升级暂存目录）。
⇒ **高数量不等于恶意**，先看 `ObjectName` 落在哪里。
同理 4697（服务安装）76 条中大量是升级重建的带数字后缀的每用户服务
（如 `AarSvc_753580`）—— **服务名带 RID 后缀是升级/多用户会话产物**，不是攻击者留的。

---

## 7. 与其它文档的衔接

> ★ **若事件是靠 WEF（Windows 事件转发）集中过来的**，在拿 `ForwardedEvents` 下结论之前，先用 **`scripts/ir_wef_check.ps1`（纯只读）**核查收集链路：它把实测定位的 **5 个「静默失效点」**（订阅命名空间/结构、**`<Address>` 缺端口会被发到 80**、`Wecsvc` 依赖、urlacl 缺 `Wecsvc` SID、**Security 通道 ACL 须对 `AU` 放开**）逐项给出 PASS/FLAG。判据与实测见 `field-verified-baseline.md` 之 **V-104**。
> ★ 实测结论：**转发不裁剪字段** —— 4768 的 `CertIssuerName`/`CertSerialNumber`/`CertThumbprint` 跨转发逐值一致，故**黄金证书判据可跨日志集中化使用**。


| 你手上的问题 | 去看 |
|---|---|
| 有什么会开机自启（注册表面） | `windows-persistence-triage.md` + `ir_persist_collect.ps1` |
| Kerberos 票据滥用怎么判 | `ad-forensics.md` §2.1–2.6（**必须在域控上取日志**） |
| 5136 / 4662 为什么默认看不见 | `ad-forensics.md` §4.2（对象 SACL 门控） |
| 横向移动的网络侧指纹 | `network-forensics.md` |
| 断网现场怎么把工具包送进去 | `offline-ir-playbook.md` / `ir-kit-bootstrap.md` |
| 证据采集的通用要求（哈希、链式保管） | `evidence-collection.md` |

---

---

### 7.1 跨机 WEF 推送（同域 Kerberos + 5985）：部署顺序与判据

> **现场先看这一节，再去读 V-586 / V-587。** 同域推送**不需要证书**——一上来就配 5986 双证书是本末倒置。
> 跨林场景**不要再试证书**：叶证书的 CRL/AIA 是林内相对 LDAP URL，收集器取不到 ⇒ 卡 `0x80338112`（详见 V-586 场景矩阵）。

**① 先确认走哪个场景**

| 源机与收集器的关系 | 该走什么 | 结果 |
|---|---|---|
| 同一台机器 | `5985`，无需认证 | ✅ 可用（V-571） |
| 同一域（同林） | **`5985` + Kerberos，不需要证书** | ✅ **可用，实测 8 秒** |
| 跨林 / 跨工作组 | 证书（`5986`） | ❌ 结构性不通，不要投入 |

**② 部署五步（顺序不能换）**

```powershell
# ① 收集器：配置收集服务 —— ★ 注意 qc 是假成功，必须补目录
wecutil qc /q
if (-not (Test-Path "$env:SystemRoot\System32\winevt\Subscriptions")) {
  New-Item -Path "$env:SystemRoot\System32\winevt\Subscriptions" -ItemType Directory -Force
}
Restart-Service Wecsvc -Force

# ② 收集器：建订阅（Batching 必须用 MaxItems / MaxLatencyTime，否则默认 15 分钟延迟）
wecutil cs C:\ir_wef_sub.xml
wecutil gs <订阅名>      # ★ 必须回读，确认 DeliveryMaxItems=1 / DeliveryMaxLatencyTime=5000
```

**★ `C:\ir_wef_sub.xml` 的四个格式要素（2026-10-22 实测：错一个都不行，且报错各不相同）**

```xml
<Subscription xmlns="__NS_SUBSCRIPTION__">
  <SubscriptionId>my-sub</SubscriptionId>
  <Uri>__URI_EVENTLOG__</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Pull">
    <HeartbeatInterval>PT5M</HeartbeatInterval>
    <MaxItems>5</MaxItems>
    <MaxLatencyTime>PT30S</MaxLatencyTime>
  </Delivery>
  <MaxSize>1048576</MaxSize>
  <EventSources>
    <EventSource>
      <Address>localhost</Address>
      <Query><![CDATA[<QueryList><Query Id="0" Path="System"><Select Path="System">*</Select></Query></QueryList>]]></Query>
    </EventSource>
  </EventSources>
  <Locale Language="en-US"/>
  <DataLocale Language="en-US"/>
</Subscription>
```

> **两个占位符的真值**（★ 发布纪律要求零外链，故把协议头拆开写；复制时拼回去即可）：
> - `__NS_SUBSCRIPTION__` = `http:` + `//schemas.microsoft.com/2006/03/windows/events/subscription`
> - `__URI_EVENTLOG__` = `http:` + `//schemas.microsoft.com/wbem/wsman/1/windows/EventLog`

| # | 要素 | 写错的报错 | 备注 |
|---|---|---|---|
| ① | **命名空间 `…/2006/03/windows/events/subscription`** | `0x80070057`「**根节点不是订阅**或命名空间不正确」 | ★ 与事件 XML 的 `win/2004/08/events` **不同**；也不是 `2006/05/eventschema` |
| ② | **元素名 `SubscriptionId`（小写 d）** | `0x80070057`「**无法从配置文件读取订阅 ID**」 | 写成 `SubscriptionID` 就报这句 |
| ③ | **`ConfigurationMode=Custom`** | 「该订阅的配置模式不是 Custom，**不能自定义传递属性**」 | 用 `Normal` 时不允许写 `HeartbeatInterval`/`MaxItems`/`MaxLatencyTime` |
| ④ | Query 的通道必须存在且活动 | `0x3aed`「**无法保存订阅**」 | 走到这一步说明 ①②③ 全对了，只需查通道/查询本身 |

★★ **`0x80070057` 在这一条链上出现了 4 次，但每次原因都不同**（命名空间 / 元素名 / 属性模式 / 编码），
所以**同一错误码不等于同一原因**；唯一可靠的推进法是**一次只改一个变量、看错误码是否变化**
（与 V-569「改一层、看错误码是否前进」是同一套方法）。

★ **诚实边界（2026-10-22）**：按上面 ①②③ 修正后，CLI 仍停在 **`0x3aed`**（本机 `localhost` 源 + `System` 通道，
Query 已简化成 `*` 仍报同一码）；而**历史上用 Event Viewer GUI 建 Pull 订阅是成功的**
（`DeliveryMode=Pull`，随后 `LastError=5`，属"`Wecsvc`/`NETWORK SERVICE` 无 `Event Log Readers`"的正常起点）。
⇒ **CLI 路径尚未打通，别把它当成唯一途径；GUI 建一次再回读，是更省时间的路线。**
另：`wecutil ss <订阅> /dm:Pull` 对 `SourceInitiated` 订阅**报 `0xd`（数据无效）** —— 订阅类型不可互转。

```powershell

# ③ 源机：策略指向收集器 5985
#    HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
#    "1" = "Server=hxxp://<COLLECTOR-FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=30"
gpupdate /force

# ④ 源机：重启转发服务让它重读策略与订阅
Restart-Service Wecsvc -Force

# ⑤ 判据（见下）
```

**③ 判据三件套（缺一不可）**

1. **源端** `Microsoft-Windows-Forwarding/Operational`：`103 → 100 → 104`（收到配置 → 订阅创建成功 → 连接成功）；
2. **收集器** `wecutil gr <订阅名>`：`Active` + `LastError: 0` + `EventSources` 里有**源机 FQDN** + `LastHeartbeatTime` 推进；
3. ★ **写一条带唯一 tag 的事件，等 10–20 秒**，看 `ForwardedEvents` 计数涨不涨，并核对 `Computer` = **源机 FQDN**。

**④ 四个高频误判（碰到先回来对一遍）**

| 现象 | 别急着下的结论 | 实际 |
|---|---|---|
| 订阅 `Active`、`LastError:0`、心跳正常，但事件 0 条 | 「链路没问题，是源机没产生事件」 | 先查源端 `Forwarding/Operational` 有没有 **`2150859027`** ⇒ WEC 端点 404，`winevt\Subscriptions` 目录缺失 |
| 等 30–60 秒没事件 | 「增量不推」 | 默认 `DeliveryMaxLatencyTime=900000`（**15 分钟**），实测 333 秒；观察窗口应 **≥ 6 分钟** |
| 中间某段时间的事件全缺 | 「转发有丢包」 | 想想**中间有没有重建过订阅** —— bookmark 会重置到当前时刻，期间事件永久丢失且零报错 |
| `ForwardedEvents` 里有 `id=111` | 「已经转发成功了」 | 那是收集器自己写的「源已连接」；判自身事件看 **`ProviderName`**，不看 EventID |

**⑤ 两个读输出的坑**

- `wecutil gs` / `wecutil gr` 的**输出不走 PowerShell 流**（`run_ps` 抓到空串）⇒ 用 `cmd /c "wecutil gs <名> > C:/f.txt"` 再 `Get-Content -Encoding Unicode`。
- `Microsoft-Windows-Forwarding/Debug` 是调试通道：`wevtutil sl <名> /e:true` 后 `IsEnabled` 仍为 `False`，读不到内部决策日志（不影响转发）。

**⑥ 取证视角：`ForwardedEvents` 能证明什么**

- ✅ `Computer` 字段 = **源机 FQDN** ⇒ 该条确实来自那台机器；再核对 `ProviderName` + 事件内容（转发**不裁剪字段**，V-104 已证）。
- ⚠️ **重建/修改订阅会造成无痕丢事件窗口** ⇒ 「某段时间没有日志」不能直接读成「那段时间没发生」。
- ⚠️ 默认 15 分钟延迟意味着**近 15 分钟的事件可能还没到收集器** ⇒ 调查近期事件必须回源机本机取。

## 8. 边界（★ 2026-10-15 订正：内存 / WEF / evtx 三项已闭环，其余仍为未实测）

- ~~**Windows 内存取证**：本包不含~~ → ★ **已闭环**：`cross-kernel-isf-and-memory-analysis.md` §九「Windows PDB → ISF 路线」2026-09-23 实测（WinPmem 采镜像 → RSDS GUID → 微软符号服务器下 PDB → `pdbconv.py` 转 ISF → `windows.pslist` 解析），CB A4 亦声明含。
  **剩余边界**：已验证插件仅 `pslist` / `psscan` / `cmdline` / `handles` 等基础集（见 §9.5）。
- ~~**WEF / 日志转发架构**：未实测~~ → ★ **已闭环**：V-104 全链闭环（HTTP 5985 / HTTPS 5986 双传输路）+ V-395 Win2019 DC 图形建订阅端到端（2026-10-13），CB E5 亦声明闭环。
- ~~**`.evtx` 被攻击者篡改/删条后的完整性检测**：未实测~~ → ★ **已闭环**：V-101 四类手法建判据（单字节翻转 / 文件截断 / `Clear-EventLog` 留 EventRecordID 整齐缺口 / sha256 比对），CB E4 亦声明闭环。
  **剩余边界**：**事件级「删条」**（保留头部的精细化单条删除）未单独实测；★ `1102` 只反映 `Security` 通道自身被清，**不是「任何通道被清」的通用判据**，须靠 EventRecordID 连续性 + 文件哈希 + 离线快照比对。
- **其它 Sysmon 配置基线**（SwiftOnSecurity / sysmon-modular 等）的召回对比：未实测。
- **ETW 直采 / 内核回调级采集**：未实测。
- **非 Windows 事件日志**（syslog / journald）见 `linux-ir-checklist.md`、
  `linir-three-state-triage.md`。

---

## 9. Server 2022 单机靶机实战：先做「面体检」，再决定翻哪本日志（✅ 实测 2026-10-21 · V-603~V-606 / V-608~V-612）

> 场景：Server 2022 20348 单机（phpStudy + 插件上传型 webshell + 隐藏账户 + 挖矿），
> **无域、无 Sysmon、无 4688**。这一节的顺序不能反：先体检有哪些面，再决定取证路线；
> 顺序反了会在空日志上白跑一轮，并把「没有证据」写成「没有发生」。

### 9.1 第一步永远是这张体检表（V-608）

| 面 | 本环境状态 | 后果 |
|---|---|---|
| 进程创建 `4688` | `No Auditing` | 看不到执行过什么命令 |
| 4688 的命令行记录 | 注册表值未设 | 即使开了 4688 也没有命令行 |
| Prefetch | **0 个 `.pf`**（Server 默认关闭） | 无法判断程序执行次数 |
| DNS 缓存 | 重启即空 | 无法证明外连域名 |
| Sysmon | 未安装 | 无网络 / 注册表 / 进程树 |

- 这五面同时缺失时，**「没有进程证据」不能写成「没有执行」**。只看 4688 会得出「攻击者从未执行任何程序」的荒谬结论。
- 可行路线只剩三条腿：**账户面**（4624 / 4720 / 4732，本例审核齐全）+ **Web 日志**（15 MB 全量保留）+ **落地物常量**（二进制里的 URL / 钱包）。
- Server 版默认关 Prefetch 是**设计如此**，不是被攻击者关的 ⇒ 不能当「反取证」证据。
- 判「DNS 缓存是否假零」先看 `LastBootUpTime`：机器重启过 ⇒ 缓存必空（见 9.3）。

### 9.2 隐藏账户：`net user` 看不到 ≠ 账户不存在（V-603 / V-604）

```powershell
net user                                             # 列表：★ 会过滤掉 $ 结尾的名字
Get-LocalUser                                        # 显示 hack168$ / enabled=True / SID / 创建时间
Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True"
Get-LocalGroupMember Administrators
```

| 判据 | 结论 |
|---|---|
| `net user` 列表不显示、`Get-LocalUser` 显示 | Windows 把 `$` 结尾的名字当「计算机账户」约定，**只有列表会隐藏**；`net user <名>` 仍查得到 |
| 正确口径 | 三个枚举器**取并集**，再与 4720 的 SID 序列对齐 |
| `HKLM\…\SpecialAccounts\UserList` 为 `KEY_ABSENT` | 只证明**没用注册表隐藏法**，不能证明「没有隐藏账户」；两种手法必须分开查 |
| `$` 后缀对登录 | 无任何阻碍（本例用该账户 RDP 登录成功并被加入 Administrators），它只是显示层过滤 |

- **SID 递增是重建史的唯一线索**：同名账户被反复建/删 ⇒ `…-1000 / -1001 / -1002`（内置账户占 500/501/503/504）；
  只读当前 SAM 只能看到最后一个 ⇒ **重建历史全靠 4720 / 4726 配对**，且 4726 的删除记录不随账户消失（V-604）。
- **4625 里出现近似名（`hack168&`，`&` 不是 `$`）** ⇒ 攻击者在试探非法字符/后缀是否被接受，
  是「刚学会用 `$` 隐身」的强特征；失败码 `0xc000006d`。
- 4720 里的 `Password Last Set: <never>` + `Password Not Required` + `Account Disabled` 是**创建瞬间**状态，不代表最终状态
  （本例随后 4722 启用 + 4724 设口令）。若「用户帐户管理」审核未开，这条链**整段消失**。

### 9.3 三个「越查越少」的坑：Defender / DNS / PyInstaller

**① Defender 实时保护会「边取证边销毁证据」（V-605）**

| 相对时间 | 动作 | 结果 |
|---|---|---|
| T+0 | `Get-ChildItem -Recurse` 枚举 Web 目录 | 触发 on-access 扫描 |
| T+11s | Defender **1116** | 检出 `Trojan:Script/WebShell!MSR` |
| T+22s | Defender **1117** | **隔离**，原位置消失 |
| T+7min | `Get-Content` / `Get-FileHash` | **返回空**（不报错、不抛异常） |
| T+8min | SMB `getFile` | `0xc0000034 STATUS_OBJECT_NAME_NOT_FOUND`（**不是** ACCESS_DENIED） |
| T+8min | `MpCmdRun -Restore -Name X -FilePath Y` | `0x80070057`：`-FilePath` 与 `-Name` **互斥** |
| T+9min | `MpCmdRun -Restore -Name X` | 成功，643 B，mtime 保持原值 |
| T+9min | 同脚本内 `Remove-Item` 删原件 | **隔离条目一并消失** ⇒ T+12min 再 `-Restore` 报 `No quarantined items` |

- 在开着实时保护的机器上，**「读」就是「动」**：枚举、哈希、取文本都会触发扫描。
- 被隔离文件的读取特征是**返回空值 / IOException**，SMB 侧是 `0xc0000034` ——「文件不存在」而非「没权限」，
  这是分流「被 AV 拿走」与「ACL 拒绝」的关键点。
- **顺序铁律：恢复 → 复制出第二份并校验 → 才允许删原件。** 先删会连带清掉隔离条目，证据永久丢失（本例即如此）。
- 加 `-ExclusionPath` **不能**绕过「已隔离文件的读取阻断」；隔离区元数据与 `ResourceData` **本身加密**（整块高熵），离线解不出。

**② 重启过的机器 DNS 缓存必为空（V-606）**

`Get-DnsClientCache` 只剩 `localhost` / `127.0.0.1` 的 6 条自反记录、`hosts` 干净、Prefetch 0 个 `.pf`。
★ 2026-10-22 · Server 2019 独立复现：两次开机（12:34 / 12:48）后 `Get-DnsClientCache` 都是 **1 条**（不是 6 条）⇒ 「重启即空」的实际含义是「只剩开机初期的极少数条目」，条数随系统解析行为变化；判「假零」仍只看 `LastBootUpTime`，别把固定条数当锚。
⇒ **「DNS 缓存空 + hosts 干净」≠「没有外连」**。要证明有无外连需防火墙日志 / Sysmon EID 3 / 代理日志；都没有时只能从**样本常量**取。

**③ PyInstaller 解包三处硬坑（同 V-606）**

1. **cookie 是 88 字节**（magic 8 + pkg_len 4 + toc_off 4 + toc_len 4 + pyver 4 + pylibname 64），
   `archive_start = cookie_pos + 88 − pkg_len`；**用 `+24` 会解出乱码**（相差恰好 64 字节）。
2. **PYZ 的 TOC 是 list 不是 dict**：`[(name, (typecode, off, len)), ...]`，仅 `typecode=0` 需要 zlib 解压。
3. **主脚本是 CArchive 里 `typcd='s'` 的条目**，marshal 为 Python 3.8 格式，用 3.11+/3.13 的 `marshal.loads` 直接报
   `bad marshal data (unknown type code)` ⇒ **不要试图反编译，正则抽可打印串**就能拿到 URL 与函数名。

域名形态判据：本例「矿池」是 `requests.get('hxxp://<域名>'` 形态的 **HTTP 回连地址**，不是 `stratum+tcp://`
⇒ **按 stratum 找会一条都找不到**。样本内域名按 `域名[.]tld` 形态记录，不写完整 URL。

### 9.4 蓝屏 / 硬件错误：`0x124` 不要照着「内存坏了」去查（V-609~V-612）

- **`0x124` 的 `Arg1` 是「错误源类型」**：`0x0` = MCE、`0x1` = CMC、`0x4` = PCIe 不可纠正、`0x5` = 通用硬件错误、
  **`0x10` = 设备驱动错误源**。本例 `Arg1 = 0x10` ⇒ **不是 CPU 报的**，实践中几乎总落在存储栈（`stornvme` / `storport`）。
- **不装 WinDbg 也能定位**：直读 minidump 的 `DUMP_HEADER64`（`0x38` = BugCheckCode，`0x40/0x48/0x50/0x58` = 四个参数，
  与事件 1001 逐字节一致），再按 `CPER` 魔数位置解 `WHEA_ERROR_RECORD`，Section 体里明文有
  `STORPORT`（错误源名，ASCII）、`stornvme`（UTF-16LE）、`NVMe`（设备类型）、`VMware Virtual N…`（型号）。
- **CPER 真命中要三重自洽**：`Revision = 0x0210` + `SignatureEnd = 0xFFFFFFFF` + `RecordLength == SectionOffset + SectionLength`
  （本例 `386 == 0xC8 + 186`）。**Section 偏移是相对记录起点，不是文件绝对偏移** —— 按绝对值读会读到 `PAGEPAGE` 填充，差点判成误命中。
- **`Arg1 = 0x10` 不等于「盘坏了」**：本例磁盘 `Healthy`、卷 `NOT Dirty`、读写错误计数为空，真因是宿主 I/O 停顿。
- **宿主 `vmware.log` 是跨层时间基准**（时间戳是 **UTC**，差 8 小时）（V-610）：
  `WinBSOD: Synthetic MSR[0x40000100] 0x124` + 其后 `0x101`–`0x104` 四个参数 ⇒ **不需要 guest 凭据**就能读出 bugcheck；
  `UNUSUAL: Successful write to '<vmware.log>' took 10.235110 second` ⇒ **唯一能证明「宿主存储停顿」的日志**
  （小块追加写正常 < 1 ms，秒级就是全局冻结，而此时宿主 System 日志**一条错误都没有**）；
  `nvme0:0: Command WRITE(10) took 20.289 seconds (ok)` 里那个 `ok` ⇒ 命令最终成功，不是丢命令，是排队或底层卡住；
  `Chipset: The guest has requested that the virtual machine be hard reset` ⇒ guest 自己重启，不是外力断电。
- **`6008` 的时间是「最后一次成功落盘」，不是崩溃时刻**（V-611）：本例 `6008` = 13:28:13，`WinBSOD` = 13:29:41，
  差 **88 秒**正是存储栈冻结、事件日志写不进去的窗口 ⇒ 反过来 **`6008` 与真实崩溃时刻的差值 ≈ 存储冻结时长**，差值大优先怀疑 I/O 卡死。
- **事件 `41` 的 `BugcheckCode` 是十进制**：`292` 就是 `0x124`（按十六进制读成 `0x292` 会查无此码）。另 `80 → 0x50`、`158 → 0x9E`、`30 → 0x1E`。
  「`41` 参数全 0」是**没有 bugcheck 的硬断电**，与 `0x124` 完全是两回事，别合并成「反复蓝屏」。
- **`StorPort/Operational` 与 `Disk/Operational` 是分析型日志、默认不采集，且事后开不了**：
  读取直接报 `can be read only in the forward chronological order because it is an analytical or a debug log`，加 `-Oldest` 得 0 条；
  `StorPort/Health` 通道**根本不存在**。⇒ NVMe 状态码（`CSTS.CFS`）、超时、复位原因一条都没有。
  事前开启（只能等下一次复现）：`wevtutil sl Microsoft-Windows-StorPort/Operational /e:true`、`wevtutil sl Microsoft-Windows-Disk/Operational /e:true`。
- **`WHEA-Logger` 为 0 不代表没发生硬件错误**：本例 `0x124` 确实发生，`WHEA-Logger` 与 `Kernel-WHEA/Errors` 都是 0 条，
  唯一留下的是 `Kernel-WHEA/Operational` 里每次开机必有的 `id=5`（初始化，5 个错误源）与 `id=42`
  ⇒ **这两个 id 不能当异常计数**。

### 9.5 RDP 会话取证链：失败在 Type 3，成功才在 Type 10（V-465）

一次「1 次错口令 + 1 次正确口令」的 RDP 会在四层各留痕：

| 层 | 通道 / EID | 实测要点 |
|---|---|---|
| 认证成功 | Security **`4624` LogonType `10`** | 源 IP 可见 |
| ★ 认证失败 | Security **`4625` LogonType `3`** | **NLA 在会话建立前就失败** ⇒ 只查 Type 10 会漏掉全部失败尝试 |
| 授权成功 | **`RcmOp 1149`**（用户身份验证成功） | 用户 + 源 IP |
| 连接到达 | **`RcmOp 261`**（RDP-Tcp 收到连接） | 每次尝试 1 条 |
| 会话断开 / 重连 | **`LsmOp 24 / 25`** | ★ **含源 IP，这才是 RDP 特征** |
| 会话登录 / Shell | `LsmOp 21 / 22` | ★ **不含源 IP，且会记 console 会话** ⇒ 不能单凭它判 RDP |
| 服务启动 | `RcmOp 258 / 20523` | 可定位 `TermService` 启动时刻 |

负面对照：RDP 未开时 `LsmOp = 53` 而 `RcmOp = 0` ⇒ 那 53 条**全是 console**。

---

## 10. Server 2022 平台差异与审计口子（2026-10-17 / 10-18 实测 · build 20348 UBR 2227）

> **为什么必须单列**：企业主力是 Server 2022，而本包早期判据大多来自 Win10 18363。
> 这一节的写法是「**先在 2022 上把既有判据砸一遍，看哪几条会给出错误结论**」——
> 结论里有相当一部分是**订正**，不是新增。★ 引用任何 Windows 事件判据前，先过 10.1 那三格。

### 10.1 先核三格：引用 2022 判据前必做（V-522）

| 格 | 要核什么 | 为什么 |
|---|---|---|
| **`4688` 有没有命令行** | `ProcessCreationIncludeCmdLine_Enabled` 是否设 | 「有 4688」≠「有命令行」；**默认还没有 4688**（见 10.2） |
| **`4104` 是不是真配了策略** | 三个 ScriptBlockLogging 策略键 | ★ 本机**三个键全空**，仍产生 **70 条 4104** ⇒ **V-422「4104 只在策略启用时记录」在 2022 上不成立** |
| **Defender RTP 开没开** | `Get-MpComputerStatus` | 全新装 2022 实测 **`RealTimeProtectionEnabled=False`** ⇒ 「MiniDump 被拦」不能直接套 |

★ **附带取证者污染实证**：在 2022 上跑探针脚本，**脚本正文会进目标事件日志**（抽样 3 条 4104，其中一条就是本轮上传的探针）
⇒ 现场必须把这一步算进「我改动了什么」。
★ **成因未定向**（4104 无策略也产生）：可能是默认行为变化，也可能是 GPO 缓存/AMSI 链路 —— **只记现象，不外推机制**。

### 10.2 ★★★ `4688` 的「默认开着」是我方探针污染（V-525 ⓪）

| 证据 | 值 |
|---|---|
| 全日志首条 `4688` 时间 | **落在我方上一轮探针时段内** |
| 分布 | 探针窗口 **56 条**，其后**完全断流**，直到本轮加固才续上 |
| 基线 `auditpol` | `Process Creation`(`{0CCE922B}`) = **No Auditing** |
| 复原后同窗口复测 | **`4688` = 0**（连 4 秒窗口里一条都没有） |

⇒ ★★★ **`4688` 默认不发**；上一轮把「探针自己开过审计后的残留事件」读成了「平台默认开」——典型**探针污染**。
「命令行列为空」的成因也顺带对上：那轮只开了**子类别**，没设 `ProcessCreationIncludeCmdLine_Enabled`。

⇒ ★★★ **纪律（新增，优先级很高）**：把「某事件存在」判成平台默认之前，必须做**两件核对** ——
① `auditpol` **现值**是不是真的开着；② **该事件的首条时间戳**是否落在**自己的操作之后**。
**缺任一条，结论就可能是自己的脚印。**

### 10.3 `5136` 出不来的三层门与自检纪律（V-523 / V-524 / V-530）

**① 两个 DS 子类别是两个独立开关（最常被混为一谈）**

| 子类别 | 子类别 GUID | 管什么事件 | 本机默认 |
|---|---|---|---|
| **Directory Service Access** | `{0CCE923B}` | **`4662`**（目录对象被访问） | ★ **Success（开）** |
| **Directory Service Changes** | **`{0CCE923C}`** | **`5136`/`5137`/`5138`/`5139`/`5141`**（对象被改） | ★ **No Auditing（关）** |

★ **现场高频误判**：说「DS 审计我开了」，往往只开了 **Access**（`auditpol /get /category:*` 里看到 `Success` 就放心了），
**漏掉 Changes**。排查顺序：**先** `auditpol /get /subcategory:{0CCE923C}` 看 Changes 是否 Success，**再**谈 SACL。

**② 四层都配齐，`5136` 仍为 0（而 `4738` 每次都增量）** —— 这条是「假零」的教科书形态：

| 层 | 动作 | 5136 增量 | 4738 增量（写入确实发生的对照） |
|---|---|---|---|
| L1 | Changes=No Auditing、无 SACL | 0 | —— |
| L2 | Changes=Success、仍无 SACL | **0** | **+3** |
| L3 | + 对象级通用 `WriteProperty` SACL | **0** | **+4** |
| L4 | + **属性级** SACL（`description` 的 `schemaIDGUID`） | **0** | **+4** |

⇒ ★★★ **每一层 `4738` 都有增量** ⇒ **属性写入确实发生且被记录**，唯独 `5136` 不出
⇒ **结论只能是「本机 5136 链没通」，不能是「没人改过属性」**。

**③ 收口（V-530）**：**根因是审计子类别 GUID 用错**，与 SACL、schema、功能级别都无关 ——
`{0CCE923A}` 不是 Changes 的 GUID，真值是 **`{0CCE923C}`**。改对后 `5136` 即刻产生。
★ 连带订正：早前「PowerShell 的 `ActiveDirectoryAuditRule` 无法构造继承 ACE」**是错的**
（它有 6 个重载，含 `ActiveDirectorySecurityInheritance`）；当年失败的真因是**GUID 用错 + 用了 `DirectoryEntry.CommitChanges` 而不是 `Set-Acl`**。

**④ 判据：要用 `5136`，先做「自检」** —— 授权环境下**自己改一次可控属性**（给测试用户写 `description`），立刻查 `5136`：
出 ⇒ 链通，可当证据；不出 ⇒ 链不通，**任何「5136 没有」都不构成结论**。
★ **退路（不需要 SACL，本机实测每次都增量）**：`4738`（用户）/ `4731`+`4732` / `4756`（组）/ `4728` / `4757`（成员）。

### 10.4 域控面：主力证据是账户管理事件，不是 `5136`（V-523）

- **属性级篡改**（`servicePrincipalName` / `userAccountControl` / `msDS-AllowedToActOnBehalfOfOtherIdentity`）
  ⇒ **不能看 5136**，回到 `4738` / `4720` / `4726` 等账户管理事件；
- **组变更必须按作用域分流**：**全局组 → `4727`/`4728`/`4729`**、**本地组 → `4732`/`4733`**、**通用组 → `4756`/`4757`**。
  ★ 只监控 `4732/4733` 会**漏掉全部全局组与通用组变更**（2022 实测：建全局组只出 `4727`，加成员只出 `4728`，`4732`/`4756` 均 **+0**）。
  ★ **采集侧必须跟着接线（V-1601 · v2.10.96）**：`ir_collect_win.ps1` 原先只查 `4732`，`scripts/` 里
  `4727`/`4728`/`4756` 命中 **0** —— 判据写在文档里、采集器没接（V-759/A279 同型）。现已补
  `4727/4728/4729/4733/4756/4757`，并由打包门禁 **H-56** 断言「文档点名的 EID 必须全部出现在采集器 ids 数组里」
  （单向包含 `文档 ⊆ 采集器` + 两臂反证：删 ID 须 FAIL、删文档段须 FAIL）。
  ✅ **真机已验（v2.10.97）**：`<LAB_HOST>`（`<LAB_DOMAIN>` 主域控）上 4727/4728/4729/4756/4757 逐 ID 与日志真值一致，成员机 4733=1（见 V-1604）。成员机不产生这些 ID（补入无害）。★ 证据强度：带毒靶机上只证「采集器按日志取到」，日志本身是否被篡改要靠基线差集 / 独立源。
- **`4662` 默认只覆盖机器账户自身** —— 默认 15 条 `4662` 的 Subject **全是 `<host>$`（S-1-5-18）**。
  ⚠️ **但不能据此说「默认没有 DCSync 证据」**：实测**未配任何 SACL**、用管理员跑 DCSync，
  默认 `DS Access=Success` 就记下 **3 条 `4662`**，`Properties` 带 **`{1131f6aa-…}` / `{1131f6ad-…}`**
  ⇒ ★ **`4662` + 这两个 GUID 就是 DCSync 的现成判据**（V-529）。
- **Kerberos**：默认 `4768`/`4769` 有、`Enc=0x12`（AES256）、`PreAuthType=2` ⇒ **默认不出 RC4(`0x17`)**
  ⇒ **「没有 RC4 样本」不能说明「不会发生 Kerberoasting」**。
- **`4723` 与 `4724` 的区别不在「谁做的」，而在「有没有提供旧口令」**（V-442）：
  `ChangePassword(old,new)` ⇒ `4723`、`Set-ADAccountPassword -Reset` ⇒ `4724`，
  **管理员同样能造 `4723`** ⇒ 不能据 EventID 反推「账户自改密码」。
  更稳的本地判据是 **`4723` 独有 `PrivilegeList` 字段**（本例为 `-`），`4724` 没有这个字段。
  ★★ **Subject 归属陷阱**：操作在 **DC 本机**发起时，`4723` 的 `SubjectUserName` 是**本机进程身份**
  （如 `Administrator`，LogonId 为 Type 9 会话）；**从工作站远程**发起同一操作时则为**目标账户**
  ⇒ 必须联合 **`4648`（供凭据）+ `4624` Type 3（被供凭据方网络登录）+ `4723` 的 `SubjectLogonId`** 交叉归因。
  ★ 前置陷阱：域 `MinPasswordAge` 默认 **1 天**，新建账户当日自助改密报 **`0x800708C5`**
  （`ERROR_PASSWORD_RESTRICTION`），文案极像「策略拒绝」，实则只是时间未到。
- ★ **DC 上的「登录 IP」会骗人**：经 WinRM 在**本机**操作时，所有 `4768/4769` 的 `IpAddress` 都是 **`::1`**
  ⇒ 若攻击者已落地到 DC，事件里**看不到外部 IP**。
- ★ **判「是不是 DC」不能看 `whoami`**：必须看 `(Get-CimInstance Win32_ComputerSystem).DomainRole`（4=Backup / 5=Primary）
  + `NTDS` 服务 + `SYSVOL`/`ntds.dit` 三件套。`域\用户` 格式**对 DC 与成员机毫无区分力**（本条是实测踩出来的误判）。
- ★ **`ntds.dit` 在线不可 `esentutl /mh`**（被 NTDS 独占）⇒ 库级分析必须先停 `NTDS` 或整机下电；
  与 10.6 的 `Windows.edb` **完全同形**。

★ **三条已被后续实测订正的早期结论（引用旧文时注意方向）**：
① **`5138`**：早期判「在本环境不可得、三条路全堵」，**订正为可得** —— 触发点是**还原目标容器**的 `Create` 审计，
   不是 `CN=Deleted Objects` 容器；「容器读不到」的真因是**缺 `ShowDeletedControl`**（不是权限不足），
   「域根 ACE 无效」很可能是**等待不足导致的假零**（`5138` 有 **5–15 s 落盘延迟**）（V-532 及其订正条）；
② **WEF**：早期判「端到端未闭环」，**收窄**为「**收集器服务自身**故障」—— 域管 `wevtutil qe /r:` **能**远程读日志（RC=0），
   「远程读安全日志」的**身份上下文判据成立**（V-533 及其收窄条）；
③ **`4662`**：早期判「默认拿不到 DCSync 证据」，**订正为默认就有** —— 见上，`3 条 4662` + 两个复制 GUID。

### 10.5 lsass 读取的可见性，由**两个 kobject 子类别**决定（V-525 ① · A/B 三态 3 次复现）

| 状态 | `4656`（句柄请求） | `4663`（对象访问） | 读取是否成功 |
|---|---|---|---|
| 59 子类别全开 | **2** | **2** | `read_ok=True magic=MZ` |
| 关 `Handle Manipulation`(`{0CCE9223}`) | **0** | **2** | 成功 |
| 再关 `Kernel Object`(`{0CCE921F}`) | **0** | **0** | 成功 |
| 两者恢复 | **2** | **2** | 成功 |

- ★★★ **`4656` 来自 Handle Manipulation，`4663` 来自 Kernel Object** —— **缺任何一个就缺一半证据**；
- ★★★ **`4663` 里能直接读出**：`Accesses: Read from process memory` · `Process Name: …\powershell.exe` ·
  `Object Name: \Device\HarddiskVolume3\Windows\System32\lsass.exe` · `Subject: Administrator`
  ⇒ **这是端点上唯一能把「谁读了 lsass」落到进程主语的证据**；
- ★★ **反证**：审计关掉后读取**依然成功** ⇒ 这两个子类别是**记录口子**，不是阻断手段
  ⇒ **「没日志」永远不等于「没读过」**；
- ⇒ **现场用法**：怀疑凭据窃取（`comsvcs MiniDump` / `procdump` / 自研 RPM），先看 `4656/4663` 有没有
  `Object Type: Process` + `Read from process memory`；**没有就先确认这两个子类别开没开，再谈「没发生」**。

### 10.6 Defender：`1116` 不等于已清除，`RTP=True` 也不等于拦得住（V-525 ②）

| 测试 | 结果 |
|---|---|
| EICAR 落盘（RTP 开、签名 2271 天） | `1116` 检出 · **8 秒时文件仍在** · `1117` 处置（**延迟 12 秒**）· 1.5 分钟后消失 |
| `rundll32 comsvcs.dll, MiniDump <lsass> …` | **exit 0** · 产出 `MDMP` 头文件 **160,225 B** · **无 1116/1117** |

- ★★★ **`1116`（检出）与 `1117`（已处置）是两件事**，两者相隔 12 秒，中间文件**仍在磁盘上**
  ⇒ **判「已隔离」必须看 `1117` 或文件是否真的没了**；
- ★★★ **`comsvcs MiniDump` 在 2022 + RTP 开时没有被拦** —— 与 Win10 18362 上「被 Defender 拦」的结论**相反**
  ⇒ **平台相关 + 签名相关，两边都不能外推**；
- ★★ **dump 只有 160 KB** ⇒ **有 dump 文件 ≠ 拿到可用凭据**：`MDMP` 头合法不代表流齐全；
  旁证是 `4656/4663` 里确实有 `rundll32.exe → lsass.exe [Read from process memory]`。
- ★ **命中判据顺序**：`1116` 只证明「看见了」，要证明「处置了」看 `1117`；
  要证明「拦住了」看**文件是否还在 + 程序是否真被执行**（本例 `exit 0` 就是没拦住）。

### 10.7 ScriptBlockLogging：开关与记录**严格对应**，`4104` 不能反推「有人跑脚本」（V-535）

- **策略缺失时**：11 个用例（一行/多行/`foreach`、`-Command`/`-File`/`-EncodedCommand`、体积 200/800/2000/4000 B、
  `Invoke-Expression`、`Invoke-Mimikatz` 字面量、`FromBase64String` 真解码、`Get-CimInstance`/`Get-WinEvent`）**全部 0 命中**
  ⇒ ★★ **`-EncodedCommand`、可疑关键词、脚本体积都不构成触发条件**；
- **策略 =1 时**：**连一行 `Write-Output` 都记**（阳性对照成立）。

⇒ ★★ **判据**：`4104` 的有无**只反映策略状态**，**不反映行为**；
★★ 反过来，「`4104` 很多」也**不能**说明「本机被大量脚本攻击」—— 可能只是**取证者自己跑的探针**（见 10.1）。
★ 2026-10-22 · Server 2019 独立复现：策略三键全空时，近 30 分钟**已有 66 条 4104**（来源仍未定向）；随后 `EnableScriptBlockLogging=1` → 特征命令**命中且含完整命令正文**，移除该值 → **同一命令 0 命中** ⇒ 「开关与记录严格对应」在 2019 同样成立。
★ 与 10.1 的「2022 无策略也产生 4104」**并不矛盾**：那是**平台默认行为的例外**，
两者合起来给出的正确表述是 —— **先核策略键，再核首条时间戳，最后才谈行为**。

### 10.8 计划任务：`106`/`141` 是权威，`201` 是执行（V-522 ⑤）

- `schtasks /create` ⇒ **`106`**（含 `用户"…"已注册任务计划程序任务"…"`）；`Start-ScheduledTask` ⇒ **`201`**；
  `schtasks /delete` ⇒ **`141`**（含「已删除」）⇒ **注册/删除的权威事件成立**；
- `Get-ScheduledTaskInfo` 的 `LastTaskResult=0`、`LastRunTime` **与实际一致**；
- ★ 但「`LastRunTime` 回幽灵值」在 2022 上**未复现** ⇒ **「CIM 回读不可用」不能外推为「所有平台不可用」**，它本身是平台/版本相关的。

### 10.9 命名管道判据在 2022 上同样成立（V-522 ④ / V-518）

- 枚举基线 **33 条**（Win10 为 30）；`lsarpc` / `samr` / `netlogon` **稳定缺席枚举**，但客户端 `Connect` **CONNECTED**；
- ⇒ ★ **「枚举里没有 ≠ 不存在」在 2022 上同样成立**；
- ★ 但 `winreg` 的出现与否**因机而异**（VM4：缺席 + 连不上；2022：出现 + 能连）
  ⇒ **判据不能依赖「某条管道是否出现在枚举里」**；详细判据见 `windows-persistence-triage.md` §8quater。

### 10.10 小坑：`auditpol` 在中文系统上「像坏了」（V-522 ⑧）

`auditpol /get /subcategory:"Process Creation"` 在中文系统上**子类别名已本地化** ⇒ 英文名不被识别、命令回显 usage。
⇒ 用 `auditpol /get /category:*`（返回 130 行）或本地化名。
★ 同族：`Get-WinEvent` 正文不经 `UTF8` 编码设置会**整段变 `?`**（V-524 ⑥ / V-534 ②）⇒ 读结构化字段或先设编码。

---

## 11. 防御面自己会吃掉证据：PPL / ASR / AppLocker / WDAC（2026-10-17 / 10-18 实测）

> **为什么单列**：「主机上装了防护」这件事，对取证方**同时是坏消息和好消息** ——
> 坏消息是**你也读不到**；好消息是**配置本身会留痕**。这一节给的是「哪些路会断、断在哪、留什么」。
> ★ 共同纪律：**凡是「开了防护所以拿不到」，都要先证明「它真的开了」**（见 11.1 的反例）。

### 11.1 LSA 保护（PPL）：开得起来、**注册表关不回去**、留痕未证（V-526 / V-527）

**① 开了就生效（三处独立证据）**

| 证据 | 开 PPL 前 | 开 PPL 后 |
|---|---|---|
| `NtQueryInformationProcess(61)` | —— | **`prot=0x41`**（type=1 PPL · signer=4 Lsa） |
| `OpenProcess` 五种掩码 | **`0x1010` 成功**、读到 `MZ` | **仅 `0x1000` 成功**，其余四个 **`err=5`** |
| `comsvcs MiniDump` | **rc=0**、产出 `MDMP` 160,225 B | **rc=`0x80070005`**、**无文件** |

- ★★ **判 PPL 不能靠 `Get-Process`**：`Get-Process lsass` **看不出保护级别**（`Path`/`CommandLine` 直接为空）；
- ★ **`err=5` 与 `err=87/299` 要分清**：前者是**保护拦截**，后者是**参数/地址错**（硬编码地址会给你 299 假阴性）。

**② 注册表关不掉（六轮 + 六次重启全无效）**

`RunAsPPL=1` / `=0` / `RunAsPPLBoot=0` / **删除两值** / 策略 `LsaCfgFlags=2` / 置 0 + `gpupdate /force`
⇒ **重启后 `prot` 恒 `0x41`**，而 `reg query` 里该值**已不存在**。

⇒ ★★ **「注册表里没有这个值」≠「这个功能是关的」**：`RunAsPPL` 只是**写入端**，真正被读的是**别处**。

**③ 真正开关在 UEFI 变量 `Kernel_Lsa_Ppl_Config`（V-527）**

- 开关存放在**固件变量存储**（虚拟机 `.nvram`）里，变量名以 **UTF-16LE** 存在；
- ★ **本机 Secure Boot = False，`RunAsPPL=1` 仍然写了 UEFI 变量** ⇒ 与「无 UEFI/Secure Boot 只靠注册表」的通行说法**不符**；
- 一旦写入，**注册表与策略都改不动**（微软文档即写 *"disabling the registry key has no effect"*）；
- **关闭路径（实测有效）**：① 微软 opt-out 工具 `LsaPplConfig.efi` 在 **UEFI Shell** 执行删变量；
  ② **虚拟机：关机 → 备份并删除 `.nvram` → 开机**（本机采用）。
- ★★ **代价与前提**：清 NVRAM 会重置**全部** UEFI 变量（`BootOrder`、`Boot####`）
  ⇒ **清之前必须确认 EFI 分区里有兜底引导 `\EFI\Boot\bootx64.efi`，并备份 `.nvram`**。

**④ 判据：`WinInit` 事件 12 是**每次 boot 的权威留痕**（比注册表值可信）

事件文本：`LSASS.exe 作为受保护进程启动，级别: 4`。开 PPL 的 6 次 boot **每次 1 条**；关闭后的 boot **0 条**。

**⑤ 留痕一条作废的教训（V-526 ③）**：想证「PPL 拒绝是否留 `4656/4663`」，**三次尝试 0 条，但同窗口对照也 0 条**
（未受保护的 `svchost` 用 `0x1010` **成功**打开、同样没有事件）⇒ **对照失败 ⇒ 不能得「PPL 拒绝不留痕」**。
★ 能确定的只有现象：**同一台机、同一 `auditpol` 配置，重启前 lsass 读取留 `4656`×2 + `4663`×2，重启后同类操作 0 条**
⇒ **「重启后对象访问审计静默」**，成因未定向。
⇒ ★★★ **纪律复用**：「事件没有」要**先证明这个口子本来会出事件**；三个合格对照缺一不可。

**⑥ ASR 的独立效果（V-526 ④ / V-528）**：开 `Block credential stealing from lsass`（`9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2`）+ RTP 后，
`0x1010` 仍 `err=5`、`comsvcs` 仍 `0x80070005` —— **但 PPL 已经先挡住了，无法区分是 ASR 还是 PPL**。
⇒ **要单独评 ASR，必须在 PPL 关闭的机器上做**。★ 这是「多因素同时开 ⇒ 归因失效」的典型，**做 A/B 必须先关掉另一个**。
★ **前置条件必须一起引用**：`Get-MpComputerStatus` ⇒ `RealTimeProtectionEnabled=True`，且 `Get-MpPreference` 的
`AttackSurfaceReductionRules_Ids` 里确实含该 GUID 且 `_Actions=1` —— **没回读这两项，就不能说「ASR 开了也没用」**。

**⑦ 重启就绪判据：端口通 ≠ 能登录（V-526 ⑤）** —— `shutdown /r` 后约 **35 s** `445/5985/3389` 全部 True，
但 `whoami`/WinRM 报 **`STATUS_LOGON_FAILURE`**，再等 **40–60 s** 才恢复（DC 的域认证栈后于网络栈就绪）
⇒ **自动化脚本必须用认证级探测（`whoami` 成功）判「起来了」**，只看端口会连踩认证失败、甚至误判「凭据错了」。

### 11.2 AppLocker：策略写进去**不生效**，事件 ID 与网传**相反**（V-534）

★ **前置**：Server 2022 **Datacenter（SKU=8）支持**；Win10 18363 **专业版（SKU=48）不支持** ⇒ **选靶机先看 SKU**。

**① 写入 ≠ 生效，必须重启整机**：`Set-AppLockerPolicy` 回 `GET_OK`、回读一致、`AppIDSvc` Running、
驱动手动 `sc start applockerfltr` 后 `fltmc` 显示 **5 实例 / altitude 265000** —— **仍不拦、仍 0 事件**；
**重启整机后同一条命令立刻被拦**（`This program is blocked by group policy` + `8004`）。
⇒ ★★★ **判据：「服务 Running + 策略回读正确 + 驱动已加载」三条全满足也可能完全不生效。**

**② 事件 ID 语义（本 build 实测，与流行说法相反）**

| 事件 | 本机实际含义 |
|---|---|
| **`8002`** | **已允许运行**（强制模式下的放行） |
| **`8003`** | **已允许运行，但若强制执行策略则可能会阻止** ⇒ **审计模式（本应阻止）** |
| **`8004`** | **已阻止运行** ⇒ **真拦截** |

★★★ **网传「`8003`=阻止 / `8004`=审计」是反的** ⇒ 照它读会**两个方向同时误判**。

**③ `AuditOnly` 改不动 —— 根因在「编译后 blob」**：写入 `AuditOnly` 后 `-Local` 与 `-Effective` **双双回读 `AuditOnly`**、
服务重启 + 整机重启，**程序仍被拦、日志仍只有 `8004`**。
真正被执行的是 `%windir%\System32\AppLocker\Exe.AppLocker`（**1240 B 编译后 blob**），其 **mtime 停在首次写入 `Enabled` 的时刻**。
⇒ ★★ **判「当前实际模式」不能只信 `Get-AppLockerPolicy` 回读**：看 `*.AppLocker` blob 的 **mtime 与内容**，
或**干脆跑一个越界程序看是 `8004` 还是 `8003`**。

**④ 清除要「三件套」**：删 `HKLM\…\SrpV2` + 删 `Exe.AppLocker` blob + 重启 ⇒ 程序恢复可运行，
但 **`Get-AppLockerPolicy -Local` 仍返回 637 B**（API 侧残留）；再显式写入空策略 `<AppLockerPolicy Version="1"/>` 才降到 **33 B**。
⇒ **复原判据：`policy_len` 回到 ~33 B + `AppLocker` 目录无 blob + 越界程序能跑，三者齐才算干净**。

**⑤ 两个「看起来有其实没有」的假信号**：
「`AppLocker/EXE and DLL` 日志 `IsEnabled=True`」⇒ **策略未配时 0 条**，不能凭日志启用判 AppLocker 在用；
「`applockerfltr` 服务 Stopped、`fltmc` 也不显示」⇒ **策略照样生效**，不能凭驱动 SCM 状态判「没在拦」。

**⑥ `Test-AppLockerPolicy` 会长时间阻塞**（两次调用均 **>150 s 未返回**）⇒ 现场快检**不要用它**；
改用「建越界目录放测试 exe → 跑 → 看 `8002`/`8004`」，几十秒出结论。

### 11.3 WDAC 审计模式：能加载能留痕，但三道陷阱会让它静默失效（V-536）

- ★ **落盘 ≠ 加载**：策略文件放进 `CodeIntegrity` 目录后**必须重启**才进内核，仅重启服务无效；
- ★ 本 build **没有 `CiTool.exe`**（那是 Win11 的工具）⇒ 只能走 `ConfigCI` 模块 + 文件部署；
- ★ 三道陷阱（`AvailableSecurityProperties=4,5,6` / `VBS=0` / `SecureBoot=False` 环境下实测）会让它**静默失效**：
  策略看似已部署、事件却一条不出 ⇒ **判「生效」必须造一次会被拦的样本做阳性对照**。
- ⇒ 与 11.2 同一条纪律：**「配置回读正确」不是生效判据，「跑一个样本」才是**。

### 11.4 现场含义（一句话）

**开 PPL 之前必须先留快照/检查点** —— 它不是「改个注册表再改回来」的操作（注册表关不掉，要动 UEFI 变量）。
反过来看：**PPL 对攻击方的正面含义**是「`comsvcs`/`procdump`/自研 RPM 全线失效」，
**代价是取证方也读不到**，只能走**离线内存镜像**（见 `offline-ir-playbook.md`）。
★ 而 **`WinInit` 事件 12 + `4656/4663` + `1902/1116/1117`** 这一组，是「防护开过没有、拦过没有」的三条现成留痕面。

---

## 12. 事件日志的四个「看起来有、实际没有」与 WEF 的四层归因（v2.9.25 接线 · V-69 / V-402~V-430 / V-561 / V-566~V-570）

> 本章补的是**判据层的空档**：§9~§11 讲平台差异与防御面吃证据，本章讲
> **「日志里没有某事件」到底意味着什么**。这一层最容易把「没开」误判成「没发生」。

### 12.1 PowerShell 三件套：4104 / 4103 / 4100 的语义各不相同

**`4104`（ScriptBlock）抓的是脚本体，不是命令**（V-402）。判据完全闭环的方式是**取回完整
ScriptBlock 文本并与原始脚本比对**——只看到「有 4104」不能证明「那段代码跑过」,
因为 ScriptBlock 记录的是**解析后的块**，可能来自被点号引入的函数库。

**`4103`（Module）的「缺口」是配置问题，不是平台问题**（V-428）。V-428 用 canonical 配置
做了跨平台阳性对照，**推翻了 V-423 的「Win10 无 4103」结论**——真因是原实验的配置不标准。
⇒ 见到「某事件在本机不产生」，先在**标准配置**下复现一次再下结论。

**`4100` 是「引擎错误事件」，不是「引擎启动」**（V-429）。V-429 订正了 V-424 的前提,
并给出 `4104` 的**键位纪律**：字段名与层级在不同版本上不同，硬编码键位会静默取空。

### 12.2 审计缺口与事件映射：先确认「开没开」，再解读「是什么」

**计划任务 `4698`/`4702` 在 Win10 默认策略下不记录**（V-403）。⇒ 「没有 4698」在默认配置的
工作站上是**正常现象**，与「没人建计划任务」是两回事。判持久化必须同时看**任务目录文件**,
不能只依赖事件。

**用户生命周期事件 `4720`/`4724`/`4726` 可作阳性对照基线**（V-425），但要带一条局部订正：
**`4733` 是「从本地组移除」，不是「建组」**。事件 ID 的语义近似项很容易串,
★ 用之前先按 V-430 的映射表核一遍。

**Server 2019 DC 上 13 个用户/组事件与权威文档 1:1 对齐**（V-430）。这是本包唯一一份
「域环境全量映射」——**域内解读事件语义以它为基准**，不要用网上零散表。

### 12.3 对象访问与 SID History：两个反方向的假信号

**「重启后对象访问审计静默」是假零**（V-561）。`4656` 恒为 0 的真因是**没开
Handle Manipulation 子类别**——审计策略里「对象访问」是一个大类，子类别没开就一条都没有。
⇒ 判「有没有人读过这个文件」之前，先导出 `auditpol /get /category:*` 确认子类别,
这与 §10.10「中文系统 `auditpol` 像坏了」要一起看。

**SID History 注入的判据是属性级硬保护，且 `4738` 不是注入特征**（V-69）。这条**推翻了**
「看到 4738 就是 SID History 被写」的通行说法——`4738` 是「用户账户被更改」的泛化事件,
改个描述也会产生。真判据在**属性级**：`sIDHistory` 一旦写入，常规界面改不动,
要读目录属性本体。

### 12.4 WEF：失败要按层归因，四层各有各的证据（V-566~V-570）

> ★★ **读这一节的顺序很重要**：V-566 的归因**不完整**，已被 V-568 收窄 ——
> **引用 V-566 必须同读 V-568**，否则会把「收集器服务自身的问题」错当唯一原因。

**第一层：先分清「谁发起的」**。`wevtfwd.dll` **不导出 `WSManEnumerate`** ⇒
**collector-initiated（收集器拉取）在本环境结构性不可用**，与权限无关（V-570）。
⇒ 配置成「收集器主动拉」的方案会一直失败，且**报错看起来像权限问题**——这是最容易
走错的一步。本包实验环境只能用 **source-initiated（源机推送）**。

**第二层：`WSManFault=5` 与「事件通道 ACL」是两个完全不同的层**（V-568）。
一个是 WinRM 层的「访问被拒」，一个是事件日志通道的权限——**错误码本身就是分层证据**,
不要用同一个「权限不足」去解释两种现象。

**第三层：「访问被拒」有三道门，`RootSDDL` 不是唯一那道**（V-569）。
真正的门是 **`Event Forwarding Plugin` 的资源级 SDDL**。只改 `RootSDDL` 会「看起来配了
但还是拒」；而且**错误码的变化**（从 5 变成别的）恰恰说明你打开了其中一道门、卡在下一道,
可以拿它当进度指示器。

**第四层：`EventCollector/Operational` 恒 0 条本身就是假零**（V-566）。
日志通道「存在但没有事件」不能推「没有失败」——要看**收集器服务是否在运行、订阅是否被接受**。
★ 这一层与 V-566 的主体结论（故障在收集器服务自身）是配套的，但**范围已被 V-568 收窄**,
不要直接引用「故障在收集器」这句话下结论。

**配套的两条工程纪律**（B 档，见 `linux-ir-checklist` §十六 的同类）：
`wecutil qc` 返回 0 **不代表** `winevt\Subscriptions` 真的建起来了，必须回读注册表路径；
`wecutil gs/gr` 的输出**不走 PowerShell 流**,要 `cmd /c "... > f.txt"` 再按 Unicode 读。

---

## 13. 日志没了之后还剩什么：用 `Prefetch` 重建执行时间线（v2.9.76 接线 · V-729 / V-730）

第 12 节讲的是「日志在、但读不对」；这一节讲**更坏的一种：日志根本没覆盖案发时段**（成因见
`ransomware-response.md` §5ter ①，V-726）。此时「谁在什么时候被执行」在事件日志上**结构性断了**，
必须换源 —— **`Prefetch` 通常是本机唯一还留着执行时间线的地方**。

**① 为什么是 Prefetch**

`.pf` 文件由系统在**进程首次执行时创建**、其后每次执行更新。它记录执行次数与最后执行时间，
且**不与事件日志共用环形缓冲**，不受 `maxSize` 滚动影响（只要没被清目录）。

```
dir /o-d /tw C:\Windows\Prefetch            ← 按最后执行时间倒序，先看「最近跑过什么」
dir /tc C:\Windows\Prefetch\*PDF.EXE*.pf    ← 创建时间
dir      C:\Windows\Prefetch\*PDF.EXE*.pf   ← 修改时间
```

**② 双时间判据（核心，V-729）**

| 字段 | 含义 |
|---|---|
| **创建时间 `/tc`** | **首次执行**时间 |
| **修改时间 `/tw`** | **最后执行**时间 |

- 两者**相同** ⇒ 该程序**只被执行过一次**，那一刻就是**入口时刻**。
- 两者**不同** ⇒ 被执行过多次，`/tc` 是首次、`/tw` 是最后，中间是一次或多次复用。

实测（2026-10-24 · Win7 SP1 · 勒索现场）：

```
2025/11/19  14:25   67,954   发票.PDF.EXE-A025F77D.pf     ← /tc 与 /tw 同为 14:25
```

⇒ 伪装成 PDF 的 `发票.pdf.exe`（约 8 MB）**在 14:25 被用户双击执行，且只此一次**；
全盘文件 mtime 集中在 **14:31** ⇒ **从执行到全盘加密 6 分钟**。
「日志最老一条晚于案发 58 分钟」的困境，被这一条记录直接解开。

> ★★★ **`Prefetch` 的目录本身就是筛子**：`dir /o-d /tw` 的**时间列**能把「案发那一分钟」
> 直接暴露出来 —— 一次列出 18 条时间点，异常项自己跳出来。
> 先看时间分布，再逐个查 `.pf` 名，比按进程名穷举快一个量级。

**③ 反面陷阱：`.pf` 的时间会被维护任务触碰，「文件新」≠「刚执行过」（V-730）**

```
dir /o-d C:\Windows\Prefetch
  → VSSVC.EXE-B8AFC319.pf   2026/10/24 13:52      ← 「今天还在跑」？
dir C:\Windows\System32\vssvc.exe    → 只输出目录头，无文件行
dir C:\Windows\SysWOW64\vssvc.exe    → 只输出目录头，无文件行
sc qc vss                            → BINARY_PATH_NAME : C:\Windows\system32\vssvc.exe
```

程序**根本不存在**，不可能被启动 ⇒ 这个时间戳是**假阳性**（维护任务 / 系统内置清理触碰），
**不是执行证据**。这与第 12 节那些「假零」是同一枚硬币的两面：

- **假零** = 有活动、没证据（漏判）；
- **假阳性** = 没活动、有证据（**误判，会把你带到错的进程上**）。

> ★★★★ **判据：`.pf` 时间戳只能当「候选」，必须回查执行体是否存在**
> （并且要同时查 `System32` 与 `SysWOW64` —— 64 位系统上 `dir` 单个目录为空**不构成**「文件不存在」）。
> 只看 `.pf` 就写「某进程在案发时段运行过」，是把**维护动作**写成**攻击动作**。

**④ 与本包其他时间线源的优先级**

| 源 | 覆盖 | 备注 |
|---|---|---|
| Security 日志 `4688` | 仅留存窗口内 | 会被加密自身撑爆（V-726） |
| **`Prefetch`** | **首次 / 最后执行时间** | ★ 本节的默认换源；需回查执行体（V-730） |
| `Amcache.hve` | 程序首次出现 | 实测现场**该文件不存在**（Win7 未启用） |
| `USN Journal` | 文件改名 / 删除 | ★ 需先验是否已**环绕**（见 §9 与 `offline-ir-playbook.md`） |

---

## 14. 「日志里没有 X」类判据的前置三步（v2.9.80 接线 · V-747 / A271）

> **适用面很宽**：没有爆破失败、没有清理记录（`1102`）、没有登录异常、没有进程创建、没有横向……
> 凡是**用「日志里没有」来支撑一个结论**，都必须先过这三步，否则那个「没有」是**假零**。

| 步 | 动作 | Windows | Linux |
|---|---|---|---|
| ① 读**留存配置** | 容量与覆盖策略 | `wevtutil gl Security` → `maxSize` / `retention` / `autoBackup` | `logrotate` 配置 · `/var/log` 内最早文件时间戳 |
| ② 读**窗口起点** | 能看见多久以前 | `Get-WinEvent -LogName Security -Oldest -MaxEvents 1` | 该日志**最老一条**记录 |
| ③ **相减定可用性** | 事件时刻 vs 窗口起点 | 事件早于起点 ⇒ 该类判据**一律不可用** | 同 |

**现场实例**：报告初稿写「`1102 = 0` ⇒ 日志没被清过」。真因是 Security 通道 `maxSize = 20 MB` 环形缓冲，**加密行为本身把窗口起点挤到了加密之后**（V-726）—— `1102` 物理上不可能还在。

**★ 表述纪律**：不可用 ≠ 结论为空。正确写法是「事件发生在留存窗口之外，本机结构上不可查」；
错误写法是「未发现异常」。**前者是边界声明，后者是错误断言。**

**★ 两个必须记住的细节**：

1. **窗口起点会被后续行为推动**（本例就是被加密推走的）⇒ 必须在**取证那一刻**读，不能引用报告里的历史值；
2. 同一次取证里要多次引用时，**第一次读到的值先落盘留档**，否则后一次读到的已经变了。

---

## 15. 提权与处置动作的留痕空白：七条实测 + 服务宿主身份（2026-10-30 · V-810~V-816；v2.9.109 追加 V-821）

> 本节全部来自**同一代实验机（Server 2019 成员机）**上的真机验证，方法是「造动作 → 回查事件」，
> 不是查文档。口径是「**这个动作到底会不会留日志**」，不涉及怎么做。
> ★ 凡结论为「零事件」的，现场只剩**基线差集**这一条路——翻日志必然空手，别再花时间。

### 15.1 成员机默认审计的实测值（V-810）

| 状态 | 子类别（GUID 速查） |
|---|---|
| **默认关闭** | 进程创建 `{0CCE922B}`（4688）· 安全系统扩展 `{0CCE9211}`（4697）· 文件共享 `{0CCE9224}`（5140）· **详细文件共享 `{0CCE9244}`（5145）** · 文件系统 `{0CCE921D}`（4663）· 句柄 `{0CCE9223}`（4656） |
| **默认开启** | 特殊登录 `{0CCE921B}`（4672，仅 Success）· 登录 `{0CCE9215}`（4624/4625，成功+失败） |
| **默认开启（本表此前漏列）** | **账户管理**子类别（Success）：`4720`/`4724`/`4726`/`4738` 用户生命周期 · `4727`/`4728`/`4729` 全局组 · `4732`/`4733` 本地组 · `4756`/`4757` 通用组 —— **无需任何额外策略**；**V-425**（Win10 18363）实测 `New-LocalUser` → 4720=1 / 4724=2 / 4738，`Remove-LocalUser` → 4726=1；**V-523**（Server 2022 域控）实测 4720/4738/4727/4728/4726/4730 全部 +1 |

★ **口径订正（v2.10.96 · P109 · V-1602）：本表「漏列」≠「默认关闭」** —— 曾有外部审查据本表只列 4672/4624/4625，
推断「**4720/4732 默认关闭、需特殊审计配置**」，该推断**与本包实测矛盾**：账户管理子类别的默认值就是
**Success 全记录**（V-425 明确写「无需额外策略启用，4720/4724/4726 默认产生」）；本案靶机未做任何审计配置，
4720/4732 照样存在，即为反证。⇒ 判读口径：**问「这个动作会不会留日志」时，必须按子类别默认值回答，
不能按「本表列没列」回答**；本表只负责记「实测过的那几项」。

- ★ **双口径必须都读**：`auditpol /get /category:* /r`（高级审核）与 `secedit /export`（经典审核）
  **可能给出不同画面**，只读一个会漏。
- **日志容量**：Security 上限 **128 MB**、`LogMode=Circular`，实测最老一条可回溯约 **19 天**，
  超出即被循环覆盖 ⇒ **留存窗口要靠「最老一条时间」实算，不能按「默认 20 MB / 7 天」套**。
- **边界**：本条是**成员机**默认值。域控的证书类审计另有独立开关（见 `ad-forensics.md` 4quater.6），不可外推。

### 15.2 ★★★★★ 「日志里有 4688」≠「现在正在审计」（V-811）

同一台机器上三个事实同时成立，缺一个就会得出相反结论：

1. 策略显示**进程创建 = 不审核**（`{0CCE922B}` = No Auditing，经典审核 `AuditProcessTracking=0`）；
2. 日志里**却存着上百条 4688**，跨 5 个日期；
3. 现场造一个进程，**8 秒内新增 4688 = 0 条**。

⇒ **判据**：判断「进程创建是否在审」必须**当前策略 + 造动作回查**两件事都做。
只看「有没有历史 4688」会把**历史窗口的残留**当成当前能力（假阳性），
只看策略则可能被经典/高级两套口径的差异误导（假零）。
⇒ 现场写法：先读策略，再起一个无害进程（如记事本）等 8 秒回查，**两证都成立才敢说「能查」**。
⇒ 附带实证：整段提权类操作过程 `4672 = 0` ⇒ **4672 只在登录时记录**（见 12.5），不能当「运行中提权」的判据。

### 15.3 未引号服务路径：朴素判据误报 100%（V-812）

| 判据写法 | Server 2019（206 个服务） | Windows 11（229 个服务） |
|---|---|---|
| 朴素：`ImagePath` 未加引号 **且** 含空格 | **162 条** | **229 条** |
| 严格：取第一个 `.exe` **之前**的部分再判空格 | **0 条** | **0 条** |

根因：绝大多数服务形如 `C:\Windows\system32\svchost.exe -k netsvcs`——
**空格出现在参数里，不在可执行路径里**，朴素写法把每一条 `svchost` 都收了进来。

⇒ **判据**：先切出 `ImagePath` 中**第一个 `.exe` 之前**的部分作为候选路径；
该部分**含空格** 且**整条命令未被双引号包裹** ⇒ 命中。其余一律不算。
⇒ **定位**：这是**进场一次性基线扫描项**，不是事发后翻日志项；两代系统复现同一结论，
说明这是写法问题，不是环境问题。

### 15.4 特权分配的配置面基线（V-813）

`secedit` 导出的 `[Privilege Rights]`（实测 28 条特权行）读法：

| 项 | 实测 |
|---|---|
| `SeTcbPrivilege` | **无显式分配行** ⇒ 该特权在本机没人持有；一旦出现分配，属强信号 |
| `SeImpersonatePrivilege` | 由 `NETWORK SERVICE` / `LOCAL SERVICE` / `Administrators` / `SERVICE` 天生持有 ⇒ **「有这个特权」本身不判恶** |
| `SeBackupPrivilege` / `SeRestorePrivilege` | 含 **`Server Operators`（S-1-5-32-549）** ⇒ 该组等于高权限面 |

⇒ **判据**：特权类结论一律落在**「谁被授予」的差集**上，不落在「谁有这个特权」上。
⇒ **边界**：`whoami /priv` 只反映**当前令牌**，不能替代配置面；分配变更须与变更单/安装事件联合判定。

### 15.5 改文件所有权：零安全事件（V-814）

把 `…\drivers\etc\hosts` 的属主由 `NT AUTHORITY\SYSTEM` 改为普通管理员账号，结果：

| 事件 | 结果 |
|---|---|
| `4663`（对象访问） | **0** |
| `4673`（特权服务调用） | **0** |
| `4674`（特权对象操作） | **0** |
| `4672`（特殊登录） | **0** |

⇒ **判据**：**「改文件所有权」在默认审计下彻底无痕**，日志侧查不到任何东西。
唯一可行落点是 **`owner` 属性本身**：对关键路径（系统目录、证书私钥目录、自启动目录）
做 **owner 基线 + 定期差集**，出现「属主由 SYSTEM 变为某账号」即命中。
⇒ **边界**：安装程序、管理员手工接管目录都会改 owner ⇒ 必须与「无对应变更单/安装事件」联合判定。

### 15.6 写系统目录：零安全事件（V-815）

向 `%SystemRoot%\System32\` 写入一个 **30,664 字节**的 DLL（成功落地），全程无任何安全事件。

⇒ **判据**：系统目录篡改的可疑结论必须**三条同时成立**：
① 文件哈希/大小**不在**该版本的已知基线内；② 该文件**无有效签名**或签名者不属预期厂商；
③ 落点与**已知安装/更新事件时间窗**对不上。
⇒ **禁止**用「系统目录里多了个文件」单独下结论 —— 热修复、第三方驱动、杀软自更新都会写入该目录。

### 15.7 `spool\drivers` 的 ImageLoad 可精确捕获（V-816）

把 DLL 放入 `System32\spool\drivers\` 后触发加载，Sysmon **EID 7 命中**：

```
ImageLoaded = <...>\System32\spool\drivers\<模块名>.dll
Signed      = true        （★ 用的是系统 DLL 副本）
```

⇒ **判据**：打印驱动目录的异常加载**是可观测的**，但**必须叠签名**：
「从 `spool\drivers` 加载」本身不判恶（正常装打印驱动同样落 DLL），
叠加「**未签名 / 签名者异常**」才有判别力（与 12.6 同一条逻辑）。
⇒ **前置**：Sysmon 必须启用 `ImageLoad` 且规则含该路径；字段名是 **`ImageLoaded`**（见 §3.1bis）。

---

### 15.8 服务宿主进程的身份：`w3wp` 不在 `SYSTEM` 名下（v2.9.109 · V-821）

装 IIS 后发一次普通 HTTP 请求，Sysmon `EID 1` 里 `w3wp.exe` 的实测字段（Server 2019 成员机）：

| 字段 | 实测值 |
| --- | --- |
| `User` | **`IIS APPPOOL\DefaultAppPool`**（不是 `SYSTEM`、不是 `NETWORK SERVICE`） |
| `IntegrityLevel` | `High` |
| `TerminalSessionId` | `0`（服务会话；交互登录通常 `1`） |
| `ParentImage` / `ParentCommandLine` | `svchost.exe` / `svchost.exe -k iissvcs` |
| `ParentUser` | `NT AUTHORITY\SYSTEM` |
| `CommandLine` | 含 `-ap "DefaultAppPool"`、`-a \\.\pipe\iisipm<guid>` |

**筛法（可直接照用）**：

1. 按 `Image` 尾部 `\inetsrv\w3wp.exe` 取全部实例；
2. 从 `CommandLine` 的 `-ap "<池名>"` 建「池名 ↔ 进程」表，和应用池身份表对账
   （应有几个池在跑、有没有本不该启动的池）；
3. **判恶的落点**：`User` 匹配 `IIS APPPOOL\*` 的进程名下出现 **`cmd.exe` / `powershell.exe` 子进程**
   ⇒ Web 工作进程被当作跳板。

**两个坑（都会给出错误结论）**：

- **按 `User=SYSTEM` 筛 `w3wp` 拿到的是假零** —— 默认应用池跑在虚拟账户下；
- **`TerminalSessionId=0` 不能反推"没人在线"**：实测 `quser` 显示 `console 1 Active` 的同时，
  进程列表里**没有 `explorer.exe`** ⇒ 判断「有没有人登录」必须两个工具交叉。

**边界**：`w3wp → cmd/powershell` 派生链**未实测**（需 webshell，属攻击动作，未授权）。
本条只标定宿主进程的**可辨识形态**，不宣称已观测到派生。完整实录见基线 **V-821**。

### 15.9 ★★★★★ UAC 提权的结构判据是 `LogonId`，不是 `IntegrityLevel`（v2.9.109 · V-823；v2.9.111 · V-830 / V-831 收紧条件）

一次**正常**的 UAC 提权（用户点了「是」，或系统对签名组件自动放行）在 Sysmon `EID 1` 里的完整形态：

```
eventvwr.exe  Medium  pid=6772 ppid=6496  LogonId=0xe3bab     ← 按用户令牌起
eventvwr.exe  Medium  pid=5320 ppid=6496  LogonId=0xe3bab     ← 第二条（探测/重起，见下）
consent.exe   System                      ppid=svchost         ← 提权代理，见 15.10
eventvwr.exe  High    pid=460  ppid=6496  LogonId=0xe3b80     ← 换了令牌
mmc.exe       High    pid=1412 ppid=460   LogonId=0xe3b80     ← 派生，继承新 LogonId
```

**判据（三件，前两件是主证）**：

1. **同一父进程实例（`ParentProcessGuid`）名下、同一 `Image` 出现 IL 不同的多条事件，且该父进程自身 `IntegrityLevel` = `Medium`**（实测为 `Medium×2 + High×1`）；
2. **高 IL 那条的 `LogonId` 与父进程不同**（`0xe3bab` → `0xe3b80`），且**其后派生链继承新值**；
3. `mmc.exe` / `dllhost.exe` 一类**宿主型进程**被该高 IL 进程拉起 —— 说明它拿到了完整的提权上下文，不只是"标记变高"。

⇒ **判据落 `LogonId`，不落 `IntegrityLevel`**：IL 只回答"它是什么级别"，`LogonId` 变化才回答"它换了令牌"。

**★★ 条件 1 里的两个限定词都不能省（v2.9.111 · V-830 / V-831，实测丢掉它们假阳性 75%）**：

| 限定 | 少了会怎样 | 实测 |
|:---|:---|:---|
| **父进程 `IntegrityLevel` = `Medium`** | 服务宿主（`services.exe` / `svchost.exe`）是**长生命周期**的，6 小时里拉起几十个同名子进程（不同服务账户 ⇒ 不同 `LogonId`、不同 IL）⇒ "同父 + 同名 + IL 多值"自然成立。**6 小时窗口 12 组候选中 9 组是它** | 12 组 → **3 组**（且 3 组全是真提权），召回未损 |
| **键用 `ParentProcessGuid` 不是 `ParentProcessId`** | PID 会被复用：两个不相干的父进程先后拿到同一个 PID，它们的同名子进程就被算成"同一父下的多 IL" | 14 组 → **12 组**；被合并的 2 组全是 `conhost.exe`，GUID 键下直接消失 |

★ **时间跨度不是判别器**（我先猜它是，被实测否掉）：真提权都在 250 ms 内，但最紧凑的噪声组是 **21.7 秒**，
加"跨度 ≤ 2 s"过滤后**一组都剔不掉** —— 12→3 的收缩全部来自父 IL 条件。
提权快是因为提权本身快，不是因为"快才是提权"。

**★★ 这条判据只回答"发生过一次提权"，不回答"是不是恶意"**：本机 17:44 我自己打开服务器管理器时，
`ServerManagerLauncher.exe`（Medium）→ `ServerManager.exe`（Medium→High，`LogonId` 跳变，跨度 240 ms），
**结构与攻击侧完全一样**。恶意与否要看**被提权的是哪个 image**（`fodhelper` / `computerdefaults` 属白名单外，
`ServerManager` / `eventvwr` 属正常业务）—— 不要看到结构就下结论。

**可执行查询**（只读；`$ev` 为前 6 小时的 EID 1）：

```powershell
function Props($e) { $x=[xml]$e.ToXml(); $h=[ordered]@{}
  foreach ($d in $x.Event.EventData.Data) { $h[$d.Name]=[string]$d.'#text' }; $h['_t']=$e.TimeCreated; $h }
$ev = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=(Get-Date).AddHours(-6)} | % { Props $_ })
$idx = @{}; foreach ($p in $ev) { if ($p['ProcessGuid']) { $idx[$p['ProcessGuid']] = $p } }   # 父 IL 只能这样反查
foreach ($g in ($ev | Group-Object { '{0}|{1}' -f $_.ParentProcessGuid, $_.Image })) {
  $ils  = @($g.Group | % { $_['IntegrityLevel'] } | Sort-Object -Unique)
  $lids = @($g.Group | % { $_['LogonId'] } | Sort-Object -Unique)
  if ($ils.Count -le 1 -or $lids.Count -le 1) { continue }
  $par = $idx[$g.Group[0]['ParentProcessGuid']]
  if (-not $par -or $par['IntegrityLevel'] -ne 'Medium') { continue }        # ★ 少了这一行就是 75% 假阳性
  '{0:HH:mm:ss} {1} 父IL={2} IL={3} LogonId={4}' -f $g.Group[0]['_t'],
      [IO.Path]::GetFileName($g.Group[0]['Image']), $par['IntegrityLevel'], ($ils -join '/'), ($lids -join '/')
}
```

**边界**：父进程在 Sysmon 记录前已退出时 `ParentProcessGuid` 无法反查（或为全零 GUID），
此时**不能因为拿不到父 IL 就把整组丢掉** —— 应把它降级为"候选"，靠 `LogonId` 与父 `LogonId` 的差异人工判断，
并在报告里注明"父事件缺失"。**静默丢弃与静默报出同样是错**。
⇒ **同型判据可跨场景复用**：`LogonId` 跳变同时是"服务以另一身份派生进程"、"计划任务以存储凭据运行"的判别位置。

**★ 错误写法（本包 v2.9.108 及更早版本曾这样写，已在本版修正）**：
「EID 1 带 `IntegrityLevel` ⇒ 可判中/高完整性提权」。**这条只对进程自身成立，且方向不可靠** ——

- EID 1 的 **23 个字段里没有 `ParentIntegrityLevel`**（实测全表），父进程 IL 只能用 `ParentProcessGuid` 反查父事件；
- 在**内置 Administrator 全程 High** 的主机上（`FilterAdministratorToken` 缺省不存在），
  任何普通进程启动都会记成 `High` ⇒ 按 IL 判会**把日常操作全判成提权**。

**造对照环境时的三件事（都实测过，写在这里省一次试错）**：

| 项 | 实测结论 |
|---|---|
| `runas /trustlevel:0x20000` | **不降 IL**（仍 `S-1-16-12288`），只剥组与权限 ⇒ 「受限令牌 = 中等完整性」**是错的**，不能用它造 medium 起点 |
| `FilterAdministratorToken` | **缺省不存在**（等效 0）⇒ 内置 Administrator 全程 High、永不弹框；置 `1` 且**重新登录**才得到 `Medium`（`S-1-16-8192`）。**改注册表不影响已登录的旧会话** |
| `Get-WinEvent -FilterHashtable @{StartTime=…}` | 时间参数按**本地时间**解释。传 `Kind=Utc` 的 `DateTime` 会让**整个窗口偏 8 小时**，表现为 `hits = 0`（不是"窗口太窄"，是"窗口错位"） |

**边界**：IL 的分档在不同 Windows 版本一致（Low/Medium/High/System 四档），但 `LogonId` 是**本机会话期编号**，
跨重启不可比、跨主机不可比 ⇒ 只能在同一台机、同一次采集窗口内做相对比较。

### 15.10 ★★★★ `consent.exe` 的有无 / 存活时长 / 会话号，**三个维度全不可用**（v2.9.109 · V-824）

`consent.exe`（UAC 提权代理）在**自动放行、人工同意、静默取消**三种路径下**都会**被创建。
本机四例实测（同一台机、同一 `ConsentPromptBehaviorAdmin=5`，操作者本人全程在场并事后确认是否看到界面）：

| 实例（UTC） | 存活（`EID1`→`EID5`） | 发起会话 | 同期是否提权成功 | 操作者**是否看到**界面 |
|:---|:--:|:--:|:--:|:--:|
| `12:10:16.325`（pid 6620） | **77 ms** | `Tses=1` | 是 | **看到了**（一闪而过） |
| `09:46:38.332`（pid 1812） | **99 ms** | `Tses=1` | 是 | 未看到 |
| `09:44:20.928`（pid 6312） | **1,831 ms** | `Tses=1` | 否（只有 Medium） | 未看到 |
| `09:48:08.649`（pid 5276） | **6,579 ms** | `Tses=0` | 未观察 | 未看到 |

⇒ **三条口径全部作废**：

1. **不能看「有没有 `consent.exe`」** —— 免提示的自动化路径同样会起一个（77 ms 那例就是）；
2. **不能看「存活多久」** —— 77 ms 那次人**明明看到了**，1,831 ms 与 6,579 ms 两次反而**没看到**，方向是反的；
3. **不能由 `TerminalSessionId` 推断「提示显示在哪个会话」** —— 6,579 ms 那条记在 `Tses=0`，而界面并没有出现在会话 0。

⇒ 存活差异的成因**本机未定因**（可能与 secure desktop 可用性、是否被策略重定向有关），
**不写阈值、不下结论**。UAC 类判据只用 15.9 / 15.12 的 `LogonId` 与派生链。

★ 这条写进来的价值不在结论，在**三次写错的记录**：我先写"免提示就没有 `consent.exe`"，实测有；
再写"< 200 ms = 界面没出现"，而 77 ms 那次人看到了；再写"> 1 s = 界面出现过"，而 1.8 s / 6.6 s 两次也没看到。
三次都是**从机制推测出阈值**，三次都被同一批实测推翻 ⇒ 凡"某进程活多久"类判据，**先问有没有人做过对照观测**。

### 15.11 ★★★ 从 session 0 做不出 UAC 提权对照：「只有 Medium」是环境所致（v2.9.109 · V-825）

用远程执行通道（无交互桌面，进程落在 `Tses=0`）启动 auto-elevate 组件，实测：
同一 `ParentProcessId` 下只有 `Medium` 的两条实例，**没有高 IL 的同名 Image**，提权**不完成**。

⇒ **判「没发生提权」的正确依据**是「**同一父进程实例（`ParentProcessGuid`）下没有 IL 更高的同名 `Image`**」，
而不是「这个进程是 `Medium`」——后者只说明它自己处在哪个级别，两者回答的不是同一个问题。
（★ 这里同样必须用 `ParentProcessGuid` 而非 `ParentProcessId`，理由见 15.9 的限定词表；
用 PID 判「没有高 IL 同名实例」会因 PID 复用而**误判成"没有提权"**，方向相反但同样是错。）
⇒ **实操含义**：**UAC 提权类实验必须在已登录的交互会话里做**（`Tses=1` + 有桌面），session 0 做不出来。
这条属"被查对象本身就不可能是 High"导致的假零，与 V-740（取值域错）同型。

**边界**：本次**没有观测到与该次尝试对应的 `consent.exe`**（最近一条在 8 分钟后），
因此"提权请求被转到交互会话去弹框"这一解释**未获证据支持，不下结论**。
能确定的只有上面那条反面：session 0 里拿不到 High。

### 15.12 ★★★★★ 免提示提权的铁证是**派生链**：auto-elevate 系统组件 → 命令解释器（v2.9.109 · V-826）

**判据**：**Microsoft 签名的 auto-elevate 组件以 `High` 运行，并派生 `cmd.exe` / `powershell.exe`** ⇒ 绕过成立。

实测（同一台机，全过程 **409 ms**）：

```
12:10:16.164  cmd.exe        Medium  ppid=powershell(2684)  LogonId=0x3ada4f
12:10:16.266  <auto-elevate> Medium  ppid=cmd(3440)         LogonId=0x3ada4f
12:10:16.319  <auto-elevate> Medium  ppid=cmd(3440)         LogonId=0x3ada4f
12:10:16.325  consent.exe    System                        存活 77 ms
12:10:16.420  <auto-elevate> High    ppid=cmd(3440)         LogonId=0x3ada24  ← 跳变
12:10:16.573  cmd.exe        High    ppid=<auto-elevate>   LogonId=0x3ada24  ← 派生
```

载荷以 `High Mandatory Level (S-1-16-12288)` 执行（落地标记文件 2,303 B，内容为 `whoami /groups` 的完整输出）。

**三条可独立成立的特征**（互为交叉验证，**缺一条仍可判**，因为现场常常采不全）：

1. **`LogonId` 在提权处跳变**（`0x3ada4f` → `0x3ada24`），其后的子进程继承新值；
2. **同一 `ParentProcessId` 下同名 `Image` 出现 `Medium×2 + High×1`** —— 与 15.9 的 `eventvwr` **完全同型**，
   说明这是 UAC 流程的通用形态，不是某个组件特有；
3. **`ParentImage` 是 MS 签名的系统组件、`Image` 是命令解释器** —— 正常业务里「设置类组件派生 `cmd`」不会发生。

**★ 三个常见错法**：

- 只查「有没有 `consent.exe`」（绕过路径也有，77 ms，见 15.10）；
- 只查「auto-elevate 组件是否运行」—— 用户正常打开系统设置同样会起它，**必须落到"它派生了谁"**；
- 只查「子进程是不是 `High`」—— 内建管理员账户下处处是 `High`，单看 IL 等于没筛。

**边界**：`ParentImage → cmd` 这条链在**合法运维**里也有近亲（如部署工具借系统组件提权），
定性时必须叠 ① 该组件在**该时段是否被用户主动打开**、② `cmd` 的命令行是否指向非系统路径。

### 15.13 ★★★★★ 打印后台被远程投递：`spool\drivers` 多出的文件 + 一条「空壳驱动」（v2.9.193 · V-1081~V-1083）

> 15.7 讲的是「**加载**能不能看见」（Sysmon EID 7）；本节讲**上一环**：
> 攻击者不用登录，就能让 spooler 把任意 UNC 文件**写进驱动目录**（PrintNightmare 的拷贝半侧）。
> 实测环境：Win10 **18363.592**、Spooler 运行中、`AddPrinterDrivers = 0`（默认）。

**① 现场先看这三处（顺序不能反）** —— **V-1081**

```text
1) 目录：C:\Windows\System32\spool\drivers\x64\3\   有没有非系统 DLL / 陌生名字
2) 驱动：Get-PrinterDriver                          有没有「名字就是投递时传的 pName、DriverPath 为空」的驱动
3) 日志：PrintService/Operational                    有没有 316（见下）
```

实测投递成功后：目录里凭空多一个 **87,169 B** 的 DLL；`Get-PrinterDriver` 多出名字为 **`1234`**、
**`DriverPath` 为空**、且**没有任何打印机在用**它的驱动。
删掉 DLL 后重打会**重新落地**（复现 3 次）—— 这条可以用来确认因果，不是一次性巧合。

**② 日志：869 只记失败，成功走 316 —— 而两条通道默认都关** —— **V-1082**

| 通道 | 什么情况写 | 实测增量 |
|:--|:--|--:|
| `PrintService/Admin` | **只有**驱动信息校验（`VALIDATINGDRVINFO`）**失败**时写 869 | 成功投递 **0 条** |
| `PrintService/Operational` | 成功安装/更新驱动写 **316** | **+3** |

316 的原文（实测）值得背下来：

```text
已添加或更新 Windows x64 Version-3 的打印机驱动程序 1234。
文件:- UNIDRV.DLL, winhttp.dll, evil.dll。无需用户操作。
```

★ **「无需用户操作」** = 没人点过安装向导；★ **文件清单里出现非系统 DLL** = 直接命中。
★ **两条通道默认关闭**：本机 Admin 的默认关闭有直接证据 —— 开启前同期的失败尝试**零记录**，
开启后同样动作才出现 869。

⇒ **没先 `wevtutil gl <通道>` 看到 `enabled: true`，就不能写「无相关事件」**，只能写「日志未启用，无法判时段」。

**③ 时间戳陷阱：落地文件的 `mtime` 和 `ctime` 都被设成源文件时间** —— **V-1083**

实测：文件在 **19:18:09** 写入，但 `LastWriteTime = CreationTime = 19:09:58`（= 攻击机源文件的 mtime），
删掉重打**仍是 19:09:58**。

⇒ **不能用文件时间定投递时刻**（会把攻击窗口整体前移）；定时刻只能用 316 的 `TimeCreated`。
⇒ 「`ctime` = 落地时间」这个常用兜底假设**在这里不成立**。

**④ 边界（三条都会给出错误结论）**

- **`AddPrinterDrivers = 0` 不阻断拷贝** —— 它挡的是客户端装驱动，不是驱动目录写入；
- 本条只证**写入**，**不等于代码执行**：实测该构建拷贝后**不**加载落地 DLL，
  `pConfigFile` 也不接受 UNC（`0x57`）⇒ **看到文件不等于被拿下**；
- 攻击机侧**没有**对应日志：spooler 是**出向**连 445，主机事件日志只记入向登录
  ⇒ 「主机日志干净」证明不了没被投递，得看流量/防火墙。

**⑤ 与 15.7 的关系**

15.7 的 EID 7 看的是「**加载**」；本节看「**投递**」。两者都无 ⇒ 才可以说「这台没被这条路打过」；
只有 15.7 一条、Sysmon 又没开，等于**什么都没查**。

---


### 15.14 ★★★★★ 加载侧：SYSTEM 执行的留痕全在 `Operational`，`Admin` 一条不写（v2.9.194 · V-1084~V-1086）

> 15.13 讲「文件怎么被投进来」，本节讲**投进来之后被加载执行**时现场该看什么。
> 实测：Win10 **18363.592**，靶机本地预置 `3\old\<i>\` 后 `pConfigFile` 指过去，
> Stage1 返回 **0x0**，载荷以 **`nt authority\system`** 写出证明；**两次复现**。

**① 检查顺序（顺序不能反）** —— **V-1084**

```text
1) wevtutil gl Microsoft-Windows-PrintService/Operational   ← 先确认通道开着（默认关）
2) Get-WinEvent Operational | ? Id -eq 316                  ← 逐字读「文件:- ...」清单
3) 清单里同一个 DLL 是否出现两次                            ← 双位 = 加载阶段，不是单纯投递
4) Get-WinEvent Admin | ? Id -in 869,348                    ← 只用来「补充失败尝试」，不用来排除成功
5) Get-PrinterDriver                                        ← 名字异常 + DriverPath 空 + 无打印机在用
```

**316 两种形态（实测原文）**：

```text
投递：文件:- UNIDRV.DLL, winhttp.dll, evil.dll。无需用户操作。
加载：文件:- UNIDRV.DLL, evil.dll, evil.dll。无需用户操作。   ← 同一 DLL 双位
```

★ **成功执行时 Admin 零增量**。看到「没有 869 / 348」就写「无攻击」是**假零**；
348（驱动版本不兼容）只说明 `pDriverPath` 校验失败，同一轮里 `pDataFile` 可能已成功落地。

**② 别把清理噪声扔掉** —— **V-1085**

`809 / 810 / 811 / 812` 一轮刷出 **30 条**，正文直接写出 DLL 全路径：

```text
打印后台处理程序未能删除文件 C:\Windows\system32\spool\drivers\x64\3\Old\28\evil.dll，错误代码 0x5。
```

⇒ 把这些路径**当 IOC 提取**，再回溯同窗口 316 的文件清单与驱动名。
错误码 0x5 / 0x2 / 0x0 都出现过，**不要按错误码定性**。

**③ 两个不能用的「零结果」** —— **V-1086**

| 看到的零 | 会误判成 | 实际 | 应该 |
|:--|:--|:--|:--|
| `3\Old\` 目录不存在 | 没走过加载阶段 | 清理是**异步**的，删完就没了（一次 False、一次残留 1 个子目录） | 按 316 清单形态 + 809~812 + 驱动注册表 |
| Sysmon EID 7 无该 DLL | DLL 没被加载 | 本环境 **NO_SYSMON**（没装仪器） | 先 `Get-WinEvent -ListLog` 确认仪器在位 |

**④ 边界**：316 正常驱动安装也会写（V-816 / A517）；本节留痕面汇总见能力行 **A518**（`capability-boundaries.md`）；`Old` 树本实验为**手工预置**，
未验证纯远程一次完成。判据只回答「现场看到 X 会误判成什么」，不推广成通例。

---

## 16. webshell 执行侧：w3wp 派生链在事件里到底长什么样（2026-10-30 · V-832~V-838）

> 前 15 节回答的是「**有没有** webshell」（access log 里的可疑参数名、上传痕迹、冰蝎默认密钥……）。
> 本节反过来：**已经确认有 webshell 之后，怎么证明它执行了什么**。
> 结论来自两台真机的实测：Server 2019 + IIS 10 + Sysmon 15.22（本轮授权上传最小 aspx 触发），
> 以及 Server 2022 build 20348 的对照。

### 15.15 ★★★★★ 纯远程一次完成：加载点是 `pConfigFile`，靶机不必预置 `3\old\<i>\`（v2.10.1 · V-1098~V-1100）

> 15.14 的结论建立在「靶机本地预置 old 树」这个前提上。本节把前提去掉：
> 攻击机 Kali `.137` 起 impacket `smbserver`（445），`pDataFile` 与 `pConfigFile` **同指 UNC**，
> **单次** `AddPrinterDriverEx`（flags `0x8014`）就让 spoolsv 从共享取 DLL 并**以 `nt authority\system` 执行**。
> 开打前实测：靶机无 `3\old`、无 `3\evil.dll`、无同名驱动（注册表 `Version-3` 只剩 3 个系统驱动）。

**① 三组对照（三组返回码都是 `0x0`，判据不看返回码）**

| 组 | `pConfigFile` | 载荷自证 | `316` 文件清单 |
|:--|:--|:--|:--|
| B | UNC 指向 `evil.dll` | **有 · SYSTEM** | `UNIDRV.DLL, evil.dll, evil.dll` |
| A | 本地 `winhttp.dll` | 无 | `UNIDRV.DLL, winhttp.dll, evil.dll` |
| C | 本地 `3\old\1\evil.dll` | 有 · SYSTEM | `UNIDRV.DLL, evil.dll, evil.dll` |

**② 现场怎么用** —— V-1098 / A522

1. 看到 `0x0` + 文件进了 `3\` 就写「打成了」是**过度判读**：只让 data 位走 UNC 时同样 `0x0`，但**不执行**。
2. 判「执行」只认两样：**载荷自证文件**（时间落在调用之后）与 **`316` 清单第 2、3 段同名**。
3. 「`316` 里出现两次」≠「落地两份」：实测磁盘只有 1 份，两次是 config 与 data 两个**位置**。
4. `pDataFile` 只负责「拷」，`pConfigFile` 才是「加载」—— 判据要落在后者。

**③ 两条取证禁令** —— V-1099 / V-1100 · A523 / A524

- **别调 `Get-PrinterDriver`**（上面 15.14 第 5 步在本形态下会失效）：装了 config 指向**不可达 UNC** 的驱动后
  枚举驱动会**阻塞**（实测 `rc=124`，而只跑 `whoami` 的最小探针秒回）。要列驱动读注册表
  `HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Drivers\Version-3`（不经过 spooler）。
- **`Admin 808`「未能加载插件模块 …\3\<x>.dll」≠ 利用失败**：清场时先删掉 `3\evil.dll` 也会写这一条
  （本轮两条 `808`、`0x7E`，而 proof 早 9 分钟就写了）。判「成没成」看 `316` 与 proof 的**先后**；
  `808` 正文里的全路径可直接当 IOC（与 15.14 的 `809~812` 同族）。
- **清场顺序：先删驱动，再删文件**。反过来 spooler 会崩（实测 `Stopped`），驱动项还会残留在注册表里删不掉。

**④ 边界**：Win10 18363（2021-02 前构建）· `pDriverPath` 用本机真实 `UNIDRV.DLL` · 共享为 impacket `smbserver`
（接受任意凭据，故 spoolsv 以机器账户即可连上）。**未测**：2021-06 之后打过补丁的构建、Server 2019/2022。
**Sysmon 未装**，无 EID 7 旁证。

### 16.1 先说结论：这个字段**有两种形态**，别按一种写判据

要证明「webshell 执行了命令」，最直觉的判据是「找父进程是 `w3wp.exe` 的子进程」。
实测下来：**同一台机、同一个 `w3wp` 角色，两种形态都会出现** —— 11 个实例完整、1 个实例全空。

**形态一：完整（多数）**

| 字段 | 值 |
|:---|:---|
| `ParentImage` | `C:\Windows\System32\inetsrv\w3wp.exe` |
| `ParentCommandLine` | `c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0" …` |
| `ParentUser` | `IIS APPPOOL\DefaultAppPool` |
| `ParentProcessGuid` | 真 GUID，如 `{ad60bb52-a187-6ae4-9305-…}` |
| `ParentProcessId` | 真值 |

**形态二：全空（少数）**

| 字段 | 值 |
|:---|:---|
| `ParentImage` / `ParentCommandLine` / `ParentUser` | **`-`** |
| `ParentProcessGuid` | **`{00000000-0000-0000-0000-000000000000}`** |
| `ParentProcessId` | **仍是真值**（唯一可靠的框） |

**统计（本轮实测）**

| 环境 | `w3wp` 实例 | 派生样本 | 完整 | 缺失 |
|:---|:---:|:---:|:---:|:---:|
| Server 2019 | 11 个（回收 + 闲置 + 洪水后） | 30+ | **全部** | — |
| Server 2019（**安装 IIS 时**创建的那个） | 1 | 10 | — | **全部** |
| Server 2022 build 20348 | 1 | 27 | **27** | **0** |

★ **上一版（v2.9.111）这一节写的是「恒为 `-`」，那是错的** —— 当时只观察到一个实例就下了结论。
那个实例的 PID 在它创建前 **8.4 秒**刚被 `mscorsvw` 用过（同一 PID 在 28 秒内被 4 个进程依次占用）；
其余 11 个实例的 PID 复用间隔都在 **693 秒以上**，全部完整。机理见 V-836。

**两种形态下都不变的事实**：`w3wp` 自己那条 EID1 的父字段始终完整（`svchost.exe` / SYSTEM），
第二层起（`conhost ← cmd`、`net1 ← net`）也始终正常。**只有「直系父 = w3wp」这一层会受影响。**

**已排除的解释（都做了实验，不是推理）**：

- 不是「父进程已退出」—— 缺失那次 `w3wp` 全程存活；
- 不是「进程打不开」—— 以 administrator 复现 Sysmon 的动作，`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
  **成功**、`QueryFullProcessImageName` **成功**返回 `...\inetsrv\w3wp.exe`；
- 不是 OS 版本 —— Server 2022 上 27/27 完整；
- 不是运行时长 —— 一个实例跑到 279 秒仍完整；缺失那个在创建后 2 分 13 秒的**第一条**派生就已空；
- 不是进程总量 / 并发峰值 —— 串行 900 个、并发 139 个之后仍完整；
- 不是 Sysmon 规则 —— 配置是 `ProcessCreate onmatch="exclude"` 且**没有任何 filter 行**；
- 不是「创建事件没记」—— 缺失那次 `w3wp` 自己的 EID1 存在且 `ProcessGuid` 非空。

⇒ **凡「父进程 = 服务宿主」类判据，上机前必须先采一次该字段，两种形态都要能命中。**

### 16.2 可用的判据：三条，全部自足于事件字段

> **★ v2.9.113 重要修正**：上一版的判据 A 里有一行 —— **⚠ 以下为错误写法，勿照抄**：
> `$wpid = (Get-Process w3wp | Select-Object -First 1).Id`，它把缺失形态那支从 8/8 打到了 **0/8**。
> 原因：`Get-Process` 取的是**取证那一刻**的系统状态，不是**事件发生那一刻**的。
> 实测三种场景全中：w3wp 已回收（0/8）· 多应用池（只覆盖第一个池）· 窗口边界（窗口前创建的池进程不在集合里，6/20）。
> 完整数据与四种写法对照见 **V-839**。
> 同理 `User LIKE 'IIS APPPOOL\*'` 也是假零源 —— 应用池配成自定义账号时 `User` 变成 `DOMAIN\account`（V-840）。

**判据 A（主路：只看父进程本体，10/10）**

```powershell
# 语义：父进程是 w3wp，且被执行的是 System32 下的可执行
# 不判 User、不判 PID、不调 Get-Process —— 全部条件都来自这条事件自己
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterHashtable @{Id=1} |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    if ($d['ParentImage'] -like '*\w3wp.exe' -and $d['Image'] -like 'C:\Windows\System32\*') {
      [pscustomobject]@{ T=$d['UtcTime']; Img=$d['Image']; Cmd=$d['CommandLine']
                         Pool=([regex]::Match($d['ParentCommandLine'], '-ap "([^"]+)"').Groups[1].Value)
                         User=$d['User'] }
    }
  }
```

实测：三应用池（内置 ×2 + 自定义标识 ×1）共 10 条命令，**命中 10 / 全真 10 / 误报 0**。
这是唯一全中的写法 —— 身份硬编码版 8/20，GUID/PID 集合版 6/20。

**判据 B（兜底：父字段全空时，靠路径 + 缺失）**

`ParentImage = '-'` ∧ `Image LIKE 'C:\Windows\System32\*'`
（可选收紧：∧ `User LIKE 'IIS APPPOOL\*'` —— **仅在确认池用内置标识时才加**）

实测：**命中 8 / 全真 8 / 误报 0**。
`csc.exe` 的 4 条噪声在 `Microsoft.NET\Framework64\` 下，被路径切掉。
**这一支绝不能加 PPID 条件** —— 加了就是回收后 100% 假零。

**判据 C（归因，不参与筛选）**

从 `ParentCommandLine` 抓 `-ap "([^"]+)"` ⇒ 应用池名 ⇒ 反查 IIS 站点物理路径。
`User` 会随池标识配置变（V-840），`-ap` **不变**，是稳定的归因锚点（V-841）。

**★ 三条的分工**：A 抓完整形态（多数）· B 抓父字段全空的缺失形态 · C 只用于出结论。
**B 单独用会漏完整形态（11/12），A 单独用会漏缺失形态（1/12）。**

> ★ **A / B 都只对 ASPX 成立**：换成 PHP 站点，`cmd.exe` 的父进程是 `php-cgi.exe`，这里的两条**一条都命中不了**（实测 0/132，真·假零）。PHP 现场（IIS + FastCGI、nginx + php-cgi）的写法与两跳归因见 **§16.7**（V-842~V-847）。

### 16.3 误报分母：ASP.NET 自己也在派生进程

`csc.exe` / `cvtres.exe` 是 **ASP.NET 每次编译页面都会起**的，同样满足 `PPID = w3wp`。

| 项 | 近 10 分钟 |
|:---|--:|
| ASP.NET 编译相关 EID1 | **11 条** |
| 期间真实 webshell 命令 | 8 条 / 5 分钟 |

★ **完整形态下更凶**：这时 `csc.exe` 的 `ParentImage` **也是 `w3wp.exe`**（Server 2022 实测 27/27 里就有），
所以「父进程是 w3wp」这条单独用时，**误报和真报长得一模一样**。

⇒ 判据必须再叠 `Image LIKE 'C:\Windows\System32\*'` ——
`csc` 在 `Microsoft.NET\Framework64\v4.0.30319\` 下，被路径切掉。

### 16.4 旁路：access log 直接给出命令原文，优先于进程日志

`C:\inetpub\logs\LogFiles\W3SVC1\u_exYYMMDD.log` **默认就开**，一句话 webshell 的参数值就是命令行：

```
2026-10-30 13:31:29 192.0.2.10 GET /i.aspx c=net%20user 80 - ... 200 0 0 84
2026-10-30 13:31:33 192.0.2.10 GET /i.aspx c=certutil%20-hashfile%20C%3A%5CWindows%5CSystem32%5Ccmd.exe%20MD5 ...
2026-10-30 13:31:35 192.0.2.10 GET /i.aspx c=powershell%20-NoProfile%20-Command%20Get-Date ...
```

**取证顺序应该是 access log → 进程日志**，不要反过来：
access log 不用猜父进程、不用拼时间窗、不受 Sysmon 配置影响。

**POST 场景实测（同一份 aspx，只换传参方式）**：

```
GET  /i2.aspx  m=ps&c=whoami      <- 命令原文可见
POST /i2.aspx  -                  <- 命令原文消失
```

★★ **v2.9.111 在这里写错过**：说「只剩 `sc-bytes` 长度当侧信道」。
IIS 10 全新安装的默认字段是 **15 个，不含 `sc-bytes` / `cs-bytes`**：

```
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username
         c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
```

⇒ POST 下唯一残留是 **`time-taken`（毫秒）**，不是字节数。要拿 body 只能靠
Failed Request Tracing（默认未启用）、advancedLogging（默认未安装）、HTTP.sys ETW、或流量。

**★ access log 有写盘延迟**：发完 4 条 POST 立刻读，文件里 0 条；
`Stop-Website`（关日志句柄）那一瞬 size 从 **2672 → 3080** 字节，4 条才出现。
⇒ 刚发生的攻击，access log 里可能还看不到，要等或主动 flush。

参数名本身就是连接密码（见 V-607），参数值才是命令。

### 16.5 三条「以为有、其实没有」的通道（同机实测全部否掉）

| 通道 | 实测 | 正确用法 |
|:---|:---|:---|
| **4688** | `auditpol /get /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}` = **`No Auditing`**，近 2h **0 条** | 不是「没记命令行」，是**整类没开**。Sysmon 一小时 1000+ 条 ≠ 4688 有记录，**两者必须分别验** |
| **4104** | webshell 执行 `powershell -NoProfile -Command Get-Date`，Sysmon 有该进程（PID 5940），而 **4104 同窗口 0 条** | 4104 记 `-File` 脚本块**全文**，**不记 `-Command` 内联**；攻击者用 `-Command` 即绕过 |
| **auditpol 传类别名** | `/category:"Detailed Tracking"` 与 `/category:"详细跟踪"` **都报 `0x00000057`** | 中文系统一律用 **子类别 GUID**：进程创建 `{0CCE922B-…}` · 进程终止 `{0CCE922F-…}` · 登录 `{0CCE921B-…}` |

### 16.6 边界（没验证的，别当已验证）

1. ~~只测 Server 2019；Server 2022 未测~~ → **已测**：Server 2022 build 20348 上 **27/27 完整**，与 2019 的多数形态一致。
2. ~~`w3wp` 回收后再派生未覆盖~~ → **已测**：回收后派生父字段完整，PID 变化本身不影响。
3. ~~POST 型 webshell 未测~~ → **已测**：命令原文丢失，只剩 `time-taken`（见 16.4）。
4. ~~直接 `w3wp → powershell`（不经 `cmd`）未测~~ → **已测**：父字段行为**跟随 `w3wp` 实例状态**，
   与子进程是不是 `powershell` 无关（缺失实例下 powershell 也空，完整实例下 powershell 也完整）。
5. `ParentImage = -` 的**代码层根因仍未定位**。只锁到「PID 复用间隔」这一强相关变量
   （缺失实例 **8.4 秒** vs 完整实例 **≥693 秒**），**做不出秒级复用的直接对照**，
   所以按「强相关」写、不按「已定根因」写（V-836）。
6. **缺失形态在 Server 2022 上是否会同样出现，未测**（该实例是完整的，没有缺失样本可对照）。
7. **POST 下 `time-taken` 能否作命令长度侧信道，未做定量**（样本仅 4 条）。
8. ~~非 IIS 容器完全没测~~ → **部分已测（2026-10-31）**：nginx + `php-cgi.exe` 与 IIS + PHP FastCGI **已测**，判据 A 原文在那边 **0/132**（真·假零），改用父进程集合后 **132/132**（见 §16.7 / V-842）。**Tomcat/Jetty 的 `java.exe`、Apache 的 `httpd.exe` 仍未测。**
9. **缺失形态 + 自定义池标识**的组合没造出来（缺失形态需要 PID 秒级复用，不可控）⇒
   若两者同时发生，判据 B 的收紧条件会漏。**这是理论上已知的盲区。**
10. ~~判据 A 的 10/10 来自单机三池~~ → **多站点已测（2026-10-31）**：两站点两池（8083/8084）下两跳归因可分（`DefaultAppPool` / `PHPPool2`）。**多服务器（NLB/ARR 前端）仍未测。**

### 16.7 非 IIS 容器：PHP（FastCGI）现场怎么查（2026-10-31 实测 · V-842~V-847）

> **能力编号：A301（非 IIS Web 容器）· 判据编号：V-842~V-847。** 三条判据分工见 16.7.2 / 16.7.3 / 16.7.4。

> **为什么单独一节**：16.2 的判据是从 **ASPX webshell** 反推出来的 —— 那时 `cmd.exe` 的父进程就是 `w3wp.exe`。
> 换成 PHP 站点，中间多一层 `php-cgi.exe`，**16.2 的两条判据同时归零**（实测 0/132）。这不是"查不到"，是"锚点错了"。

#### 16.7.1 三种 PHP 承载方式下的进程链

| 承载方式 | 调用链 | webshell 命令的直接父进程 |
|:---|:---|:---|
| IIS + ASP.NET（aspx） | `svchost -k iissvcs` → `w3wp.exe` → `cmd.exe` | `w3wp.exe` |
| **IIS + PHP（FastCGI）** | `svchost -k iissvcs` → `w3wp.exe` → **`php-cgi.exe`** → `cmd.exe` | **`php-cgi.exe`** |
| **nginx + php-cgi** | 手工/服务起 `php-cgi -b 127.0.0.1:9000` → `cmd.exe` | **`php-cgi.exe`** |

实测证据（IIS 侧，`php-cgi` 由 `w3wp` 拉起）：

```
php-cgi pid=740 ppid=5752 parent=w3wp.exe
  parentCmd=c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0" -l "webengine4.dll" ...
```

#### 16.7.2 判据 A：父进程是「容器工作进程」的集合

```powershell
# 不要只写 w3wp.exe
$webWorker = '\\(w3wp|php-cgi)\.exe$'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} |
  Where-Object {
    $x = [xml]$_.ToXml(); $h = @{}
    foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    # ★ 不锁 Image：容器可能不经 shell 直接起目标程序（V-855 / V-857）
    $h['ParentImage'] -match $webWorker
  }
```

同一批 132 条 `cmd.exe` 上的四种写法：

| 写法 | 命中 |
|:---|--:|
| `ParentImage LIKE '*\w3wp.exe'`（16.2 原文） | **0** |
| `ParentImage` 为空 / `-`（16.2 兜底） | **0** |
| `ParentImage ∈ {w3wp.exe, php-cgi.exe}` | **132 / 132** |
| `ParentImage LIKE '*\php.exe'`（CLI） | 1（误报源，见 16.7.4） |

#### 16.7.3 判据 B：两跳归因（拿池名 / 站点）

`cmd.exe` 的 `ParentCommandLine` 只有 `"C:\php\php-cgi.exe"`，**没有池名**。池名在**第二跳**：

```powershell
# 1) 先按 Guid 建父进程索引 —— 区间要给足，不能只用攻击窗口（见下）
$idx = @{}
foreach ($e in $eid1) { $idx[$e.ProcessGuid] = $e }
# 2) 子事件 -> 父事件（精确相等，不是 -like）
$parent = $idx[$cmdEvent.ParentProcessGuid]
if ($parent.CommandLine -match '-ap\s+"([^"]+)"') { $pool = $Matches[1] }
```

- 实测：精确 join **6 / 6**；多站点可区分（8083 → `DefaultAppPool`，8084 → `PHPPool2`）。
- **只在窗口内建索引 ⇒ 1 / 5**（父进程长期驻留，创建事件在窗口外）。
- nginx 侧 `php-cgi` 命令行是 `-b 127.0.0.1:9000`，**没有 `-ap`** ⇒ 只能归因到端点，站点要靠 access log 端口/站点 ID。

★★ **两种踩法**：① 把第二跳也塞进同一个 45 秒窗口 ⇒ 80% join 失败；
② 用 `Message -like '*{guid}*'` 找父事件 ⇒ 命中的是**子事件自己**（它自己的 XML 里就含这个 GUID）。
自检：命中的 `ProcessGuid` 应**等于** `ParentProcessGuid`，且命中的 `Image` 应是**父进程名**。

#### 16.7.4 判据 C：`php.exe`（CLI）不能作锚点

`C:\php\php.exe -r "system('whoami');"` 产生的 `cmd.exe` 与 webshell 那条**字段完全同形**
（父 = `php.exe`、`IL=High`、`User` 相同）。运维脚本/计划任务/CI 都会出现 `php.exe → cmd`。
⇒ 锚点只认 `php-cgi.exe`；现场看到 `php.exe → cmd` **不能直接判恶意**。

#### 16.7.5 三个"以为有其实没有"

| 以为 | 实测 |
|:---|:---|
| 进程回收会制造"父字段缺失" | **不会**。`instanceMaxRequests=50` 发 120 次请求、3 个实例、118 条事件，缺失 **0** |
| access log 与事件日志时间可直接对 | **差 8 小时**。IIS W3C 写 **UTC**，事件日志写本地（实测同一请求 `09:51:07` ↔ `01:51:07`） |
| 池身份 `User` 能用来判 | 不能。nginx 侧父进程 `User=CHILD\Administrator`，`User LIKE 'IIS APPPOOL*'` 只覆盖 121/132 |

#### 16.7.7 第三个容器：Tomcat（JSP）—— 两个条件都得改（V-854~V-856）

同一台机加装 JDK 17 + Tomcat 9，JSP 探针。**v2.9.114 刚定的两条写法在这里都失效**：

| 判据 | 写法 | 10 条命令上的命中 |
|:---|:---|--:|
| A | `ParentImage LIKE '*\w3wp.exe'` | **0** |
| C（16.7.2 的集合版） | `ParentImage ∈ {w3wp.exe, php-cgi.exe}` | **0** |
| D | `ParentImage LIKE '*\java.exe'` | **10 / 10** |

⇒ **"把单个进程名升级成集合"不是方案**：集合成员是猜的，而容器是开放的。**枚举永远差一个。**

**第二个坑更隐蔽**：`Image` 条件不能锁死 `cmd.exe`。JSP 的 `Runtime.exec("whoami")` **不经 shell**：

| Image | 16 条 java 子进程里的条数 |
|:---|--:|
| `cmd.exe` | **7** |
| `whoami.exe` / `HOSTNAME.EXE` / `ipconfig.exe` / `tasklist.exe` / `systeminfo.exe` | **9** |

⇒ 写 `Image LIKE '*\cmd.exe'` **漏 56%**。IIS 的 `Process.Start` 与 PHP 的 `system()` 恰好都经 shell，
所以前两轮没暴露 —— **不是"默认经 shell"，而是那两类容器碰巧经 shell**。

**PHP 侧同样有绕 shell 的写法（V-858 · 2026-10-31 补测）**：`system()` / `exec()` / `proc_open("命令串")` 都出 `cmd.exe /s /c`；但 **`proc_open(array(程序, 参数…))` 直接起程序**（`whoami.exe` / `ipconfig.exe`），不经 shell —— 窗口内父 = `php-cgi` 的 **6 条里 cmd 只 4 条**（**漏 33%**）。
⇒ **三类容器、三种语言，每一种都有绕 shell 的写法**，"一定经 `cmd.exe`" 这个假设在三类容器上**各被推翻一次**。

> ★ **补测（V-863，2026-10-31）**：七种写法里 `cmd.exe` 只占 **4/7**（漏 43%），而且 **`proc_open("字符串", …, array('bypass_shell'=>true))` 实测也不经 shell** —— 原先「预期经 shell」的判断是错的。⇒ **判据只认父进程，不锁 `Image`**。

**归因锚点换成 `-Dcatalina.base`**（三个容器三种）：

| 容器 | 锚点 | 归到什么 |
|:---|:---|:---|
| IIS | `-ap "<池名>"` | 应用池 → 站点路径 |
| nginx + php-cgi | `-b 127.0.0.1:9000` | FastCGI 端点（无站点） |
| **Tomcat** | **`-Dcatalina.base="<路径>"`** | **实例 / 工程目录** |

**结尾的正确写法（两步）**：宽召回（父进程是常驻宿主类，不靠名字清单）→ 读父进程命令行认容器与实例。
**报告里必须写未测清单**（`httpd.exe` / Jetty / WebLogic / 服务方式启动的 `java.exe` 均未测），
不能拿"已支持三类容器"当覆盖声明。

#### 16.7.6 边界

1. ~~非 IIS 容器完全没测~~ → **已测三类**：`php-cgi.exe`（nginx / IIS FastCGI，§16.7.1~16.7.3）、`java.exe`（Tomcat 控制台方式，§16.7.7）。**仍未测**：`httpd.exe`（Apache + mod_php）、Jetty / WebLogic、Tomcat 的**服务方式**启动（`tomcat9.exe` 作父）。
2. 判据 C 的 CLI 对照只有 **1 条**样本，属"观察到"。
3. 多服务器（NLB/ARR 前端）下两跳归因未测；单机多站点已测（可分）。

### 16.8 容器子进程基线：什么才算"异常派生"（2026-10-31 实测 · V-859 / V-860）

> 16.7 把判据退到了"父进程是容器工作进程"。现场下一句就问：**"那容器派生什么才算异常？"** 本节给基线。

**空转 12 分钟（三类容器同时在线）**：`w3wp` / `php-cgi` / `java` / `nginx` 派生子进程 **全 0**；
窗口 EID1 仅 11 条（0.9 条/分钟），父全是系统进程。

**正常运维 28 秒**（正常 aspx 编译 + 访问 + 应用池回收 + nginx reload + php-cgi 重启 + Tomcat 重启）：

| 容器 | 派生 | 说明 |
|:---|--:|:---|
| `w3wp.exe` | 1（`csc.exe`） | ASP.NET 首次编译 |
| `php-cgi.exe` | 1（`conhost.exe`） | 控制台宿主 |
| `java.exe` | 0 | 重启 = 旧实例消失 + 新实例 |
| `nginx.exe` | 2（`nginx.exe` + `conhost.exe`） | worker fork |

**命令类工具出现 0 次。**

**白名单判据**：

```
容器派生的子进程  AND  Image ∉ {csc.exe, conhost.exe, 同容器进程名}  → 进人工
```

★ `csc.exe` 只对 IIS/aspx 有意义；`conhost.exe` 只在**控制台方式**启动时出现（服务方式未测）。
★ 三类容器的 webshell 派生物（`cmd`/`whoami`/`ipconfig`/`HOSTNAME`/`tasklist`/`systeminfo`）
与白名单**零交集**。
★ **不要为取证者自己跑的命令另加排除规则**：判据主体是父进程，自污染天然不入集（V-860）；
但**通过 webshell 跑的命令不该排除**，那几条是真命中。

**边界**：短窗基线（12 分钟 / 28 秒），**频率未定量**，白名单只覆盖观察到的三种；
其余正常派生（`aspnet_compiler`、Tomcat 部署解包、php-fpm 慢日志）未覆盖，现场要按自己环境标定。

### 16.9 基线要采多久：零结果必须写成上界（2026-10-31 · V-861）

**为什么单开一节**：§16.8 的白名单法来自一次 **12 分钟**空转采样。**12 分钟能支持什么必须写清楚**，
否则现场会把它读成「容器从不派生子进程」。

**三份依据**：

| 来源 | 说了什么 |
|:---|:---|
| NIST SP 800-137（ISCM，2011-09 · §3.2.2） | 监测频次「不是静态的，也不是所有指标统一的」；要按**控制波动性**、风险评估结果、报告要求定。举的例子：厂商按月发补丁，就该「至少那么频繁」地监测 |
| Microsoft Learn · Defender for Identity《security-testing-best-practices》 | 告警学习期**按行为分别定**：5 天 / 8 天 / 15 天 / 1 周 / 4 周 / 1 个月 / 30 天（30 天那条另要求「最近 30 天至少 5 次」）；学习期不足 ⇒ 检测不准 |
| arXiv:2307.08349（Provenance-based EDR 工业视角） | 生产数据采 **5 天**，取**前 3 天训练**、后 2 天测试 |

**统计上界**：观察 T 时长、0 事件 ⇒ `λ ≤ 3/T`（`e^-3 = 0.0498`；医学统计称 **rule of three**）

| 窗口 | 0 事件的 95% 上界 |
|:---|:---|
| **12 分钟** | **15 次/小时**（≈ 360 次/天） |
| 1 小时 | 3 次/小时 |
| 3 小时 | 1 次/小时 |
| **24 小时** | **3 次/天** |
| 3 天 | 1 次/天 |
| 30 天 | 0.1 次/天 |

**规则（可直接抄进报告）**：

1. **基线窗口 = 该行为最长复发周期 × 3**：日级 ≥3 天，周级 ≥3 周，月级（补丁/报表）≥1 个月。
2. 拿不到这么长，就写**窗口 + 95% 上界**，**不写「未发现」**。
3. **集合型判据（§16.8 白名单法）不吃这条约束** —— 它问「在不在集合里」；但白名单是**下界不是全集**。
4. **反向无效性**：每月一次的行为落进 24 小时窗口的概率约 **1/30** ⇒ 用它证明「从不发生」结构性无效。

**边界**：三条依据都不是针对 Web 容器的原始研究（属同类类比）；`3/T` 假设泊松，只能当**平均率**上界。

> ★ **本节的落地还带来一条工程改动（V-862）**：补丁脚本「先失败再重跑」会把同一段块写两遍（v2.9.118 实测），
> 而原有 87 项门禁无一在比「相邻块是否相同」⇒ `seam_check.py` 已加第 ⑤ 项 `BLOCK_DUP`，
> 并做**真实文件破坏测试**（插一份 ⇒ 退 2 且定位到行号；原文件退 0）。

### 16.10 先问数据源，再宣布能查什么（2026-11-01 · V-864 / A305）

现场问「webshell 跑过什么命令」，答案**完全取决于手里有什么数据**。顺序不能反：

| 手里有什么 | 能回答 | 不能回答 |
|:---|:---|:---|
| **明文 + GET** | 命令原文（`cs-uri-query`，解码即得） | 谁敲的（只有源 IP） |
| **明文 + POST 无 body** | 只有 `time-taken` 这类粗粒度 | 命令原文全丢（IIS 10 默认字段**无 `sc-bytes`**；nginx `$request_body` 恒空） |
| **全加密** | SNI / ALPN / 包长节奏 | 内容；TLS 1.3 下连证书都不可见 |
| **无主机审计**（无 Sysmon、4688 关） | 什么都没有 | 端点侧判据没有数据源 |

**纪律**：

1. **先列数据源清单**，再写「能查什么 / 查不到什么」；
2. **无数据源时，禁止写「未发现命令执行」** —— 那是把"没数据"说成"没发生"；
3. 加密场景别停在「抓包就能解」：Wireshark 4.6 已移除 RSA 私钥通道，要解得靠 SSLKEYLOGFILE / pre-master；
   TLS 1.3 的包长侧信道被稀释到 1.13×，**不能用来判外泄量**。

### 16.11 无审计态还剩什么：GET 能还原、POST 会彻底消失（2026-11-01 · V-865）

**先看这张表，再决定要不要在报告里写「未发现命令执行」。** 现场：VM1 Server 2019 + nginx/php-cgi，
同一条探针同一批 5 条命令，Sysmon 卸载 vs 恢复各跑一遍。

| 证据面 | 无审计态 | 有审计态 |
|:---|:---|:---|
| access.log · GET | **命令原文** | 同 |
| access.log · POST | 只有 `POST /c.php 200`，**无 body** | 同 |
| Sysmon EID1 | **0** | 5 条（命令行 + 父命令行全） |
| 4688 | 0 | 0 |
| 内存态 | **执行中可见**（含父进程命令行） | 同 |
| Prefetch | **0 个 `.pf`**（Server SKU 默认不启用） | 0 |
| USN | 文件落地 3 条（带时间） | 同 |

**三条现场规则**：

1. **只有 access log 时，先分 GET/POST**：GET 直接给命令，POST 一律记「**不可知**」，**不记「未发现」**。
2. **要拿 POST 命令，只能靠「发现即抓」**：看到可疑请求就立刻抓 `Get-CimInstance Win32_Process`（含 `CommandLine`/`ParentProcessId`），
   **别等**——命令结束就没了。定时快照对它无效。
3. **别拿 Prefetch 兜底**：`C:\Windows\Prefetch` 在服务器版常常是空的（`EnablePrefetcher` 无值）。
   断言「跑过就有 pf」在客户现场会被打脸，先 `Get-ItemProperty ...PrefetchParameters` 看一眼。

> **与 V-864 的关系**：V-864 说「无数据源禁止写未发现」，本条给的是**实测依据**——确实存在**事后任何地方都查不到**的命令。

### 16.12 文件访问审计的两层门与两个子类别（2026-11-05 · V-1090 / V-1091 / V-1092 · A520）

**① 为什么单独立一节**：现场最常问的是「这个文件有没有被人拷走过」。
这一问的答案取决于**两层门**（子类别策略 + 文件 SACL）和**两个子类别**
（`File System` 管 `4663`、`Handle Manipulation` 管 `4656`），而它们**默认都关**。

**② 三档实测**（同一文件、同一动作，只改配置）：

| 档 | `Audit File System` `{0CCE921D}` | 文件 SACL | `4663` |
|:--|:--|:--|:--|
| A | No Auditing | 无 | **0** |
| B | **Success** | **无** | **0** |
| C | Success | 有（`Everyone` / `ReadData`） | **1** |

⇒ ★★★ **B 档是全部关键**：审计策略明明开着，仍然一条不写。
「我确认过审计是开的」和「`4663` 一条都没有」**可以同时成立**。

**③ 排查顺序（不可颠倒）**：

```powershell
auditpol /get /subcategory:{0CCE921D}          # 第一层：子类别策略
(Get-Acl 'C:\path\to\file' -Audit).Audit         # 第二层：文件 SACL
auditpol /get /subcategory:{0CCE9223}          # 旁路：Handle Manipulation（管 4656）
```

**④ 两个会让归因跑偏的坑**：

- **`4656` 不跟着 `4663`**：默认 `Handle Manipulation` 关 ⇒ 同一次读 `4663=1 / 4656=0`。
  打开后两者同时出现。所以「缺 `4656`」是配置问题，不是「没有句柄请求」。
- **`Add-Content` 追加前会先读**：SACL 只给 `ReadData` 时，「写」会以 `ReadData` 事件呈现
  （实测 R6）。判「读过/写过」要看 `Accesses` 字段，不能只看有没有 `ReadData`。

**⑤ 默认态（Win10 18363，本机实测）**：`Handle Manipulation` / `File Share` /
`Detailed File Share` / `Removable Storage` 均为 **No Auditing**。

**⑥ 边界**：`Audit File System` 的出厂默认值**未采到**（实验第一步就改了它），
上表只说明配置关系；域控下发策略与父目录继承 ACE 未测。

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A3** → 全文 · **A41** → V-402 / V-403 · **A56** → V-422
- **A59** → V-425 · **A62** → V-428 · **A63** → V-422 / V-429
- **A64** → V-430 · **A76** → V-442 · **A98** → V-465
- **A132** → V-403 · **A150** → V-422 / V-522 / V-523 / V-535 · **A151**（已并入 A158）→ V-522 / V-523 / V-524
- **A152**（已并入 A158）→ V-524 / V-530 · **A154** → V-526 · **A155** → V-527
- **A156** → V-528 · **A157** → V-523 · **A158** → V-524 / V-530
- **A159** → V-531 · **A160**（已并入 A176）→ V-532 · **A161**（已并入 A181）→ V-533
- **A162** → V-534 · **A163** → V-535 · **A164** → V-536
- **A173** → V-561 · **A176** → V-532 / V-564 · **A178**（已并入 A181）→ V-566
- **A180**（已并入 A181）→ V-569 · **A181** → V-568 · **A182** → V-570
- **A183** → V-569 · **A196** → V-571 / V-586 · **A197** → V-587
- **A213** → V-603 · **A214** → V-604 · **A215** → V-605
- **A216** → V-606 · **A218** → V-608 · **A219** → V-609
- **A220** → V-610 · **A221** → V-611 · **A222** → V-612
- **A249** → V-687 V-688 V-689
- **A517** → V-1081 / V-1082 / V-1083 · §15.13（打印后台被远程投递：拷贝侧）
- **A520** → V-1090 / V-1091 / V-1092 · §16.12（文件访问审计的两层门）

