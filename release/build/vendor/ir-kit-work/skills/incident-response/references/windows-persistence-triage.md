# Windows 持久化面排查与判据矩阵（真机实测）

> **★★ 判据溯源（v2.4.0 审计补登）**
> - 能力收口：表 A **A2**（`capability-boundaries.md`）；
> - 全局判据编号：**部分已并入**（§1 / §3 / §4.2 / §4.3 见下方「分节引用」表；其余未并入）；
> - 本文含 **27** 处「实测」表述。⇒ **引用本文结论时不得自行编造 V 编号**；需要编号支撑时，先跑 `scripts/prework_gate.py` 查重，再补测入 `field-verified-baseline.md`。


### 分节引用（v2.6.0 补登 · 逐节可核）

| 本文小节 | 全局编号 | 依据 |
|---|---|---|
| §1 九类持久化面 × 事件源矩阵 | **V-413 · V-414 · V-415 · V-416 · V-417 · V-418 · V-419 · V-420 · V-421** | FV 标题逐条对应：Run/Winlogon/AppInit · WMI · 服务 · IFEO · HKCU Run · 计划任务 · Startup · USB 4641 · 驱动 |
| §3 计划任务判读表 | **V-418** | 计划任务持久化判据闭环（含 `schtasks /sd` + `/st` 分开写陷阱） |
| §4.2 Winlogon 安全写法 | **V-413** | HKLM Run / Winlogon / AppInit_DLLs 判据闭环 |
| §4.3 IFEO 安全写法 | **V-416** | IFEO 劫持判据闭环 |
| §4.1 孤儿任务检测 | **未并入** | FV 无「文件已删、注册表仍在」的独立条目 |
| §2 分级法 · §5 环境前提 · §6 Sysmon 白名单 · §7 验证纪律 · §8 采集脚本 · §9 处置顺序 | **无编号（方法论 / 工具）** | 非实测判据，不占 V 编号 |

⇒ 正文凡「实测」结论，**能落到上表编号的才算可追溯**；标「未并入」的，引用时须注明"本文档内实测，未入基线"。


> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

> **来源声明**：本文全部结论来自 **2026-09-17 真机实测**，非文档推导。
> **2026-09-17 攻击链实测补充**：在授权 Win10 1909 靶机（PS 5.1.18362.145 / ACP=936）上
> 用 impacket 通道植入覆盖本文全部九类持久化面的对象，逐项核对采集脚本与事件源 ——
> 修订了第 3 节的 106/140 判据，并为第 8 节采集脚本修掉两处实测漏报（见第 8 节 v3 说明）。
> 环境：Windows 10 专业版 Build 18363 (1909) / UBR 592，全新安装，Sysmon **v15.22**（schema 4.90/4.91），
> 审核策略按本文第 5 节配置。**版本敏感**：Sysmon 与 Windows 构建号都可能改变行为，跨版本使用前先跑第 7 节的自检。
>
> **定位**：回答"启动项 / 计划任务 / 服务 / 注册表 / WMI 订阅这些持久化面，**到底能看到什么、看不到什么**"。
> 与 `evidence-collection.md`（采集命令清单）的分工：那份讲"采什么"，本文讲"采到的能不能当判据、怎么判读"。

---

## 1. 九类持久化面 × 事件源 覆盖矩阵（实测）

| # | 持久化面 | 主要事件源 | 实测状态 | 关键字段 |
|---|---------|-----------|---------|---------|
| 1 | Run / RunOnce（HKLM + HKCU） | Sysmon **EID 13** RegistryEvent | ✅ 可用 | `TargetObject` + **`Details`（值内容明文）** ★（V-413 HKLM / V-417 HKCU） |
| 2 | 启动文件夹（Startup） | Sysmon **EID 11** FileCreate | ✅ 可用 | `TargetFilename` ★（V-419） |
| 3 | Winlogon（Shell / Userinit / Notify） | Sysmon **EID 13** | ✅ 可用 | `TargetObject` ★（V-413） |
| 4 | IFEO 调试器劫持 | Sysmon **EID 12**（CreateKey）+ **EID 13**（SetValue） | ✅ 两条都出 | `...\Image File Execution Options\<exe>\Debugger` ★（V-416） |
| 5 | 服务（T1543.003） | System **7045** + Security **4697** + Sysmon **EID 12/13** | ✅ 三源齐出 | 7045 给服务名/类型/启动类型；Sysmon 给 `ImagePath` 的 SetValue ★（V-415） |
| 6 | 计划任务（T1053.005） | Security **4698/4699/4702** + TaskScheduler/Operational **106/140/141** + Sysmon **EID 12/13**（TaskCache） | ✅ 可用（**判读有坑，见第 3 节**） | 任务名、`TaskCache\Tree\<名>\`、`TaskCache\Tasks\{GUID}\URI` ★（V-418） |
| 7 | WMI 事件订阅（无文件持久化） | Sysmon **EID 19 / 20 / 21** | ✅ 三件套齐出 | 19=Filter、20=Consumer、21=Binding ★（V-414） |
| 8 | 启动目录重定向 | Sysmon **EID 13**（Shell Folders 路径） | ✅ 可用 | 需在白名单里含 `Shell Folders`（HKLM **和** HKCU 都要写） |
| 9 | 注册表值修改（通用） | Security **4657** | ❌ **默认不可用** | 需开「注册表」审核 **且** 目标键有 SACL —— 两者缺一不可 |

**结论**：第 1–8 类靠 **Sysmon 注册表白名单 + Sysmon 文件事件 + 系统日志** 即可闭环，**不必**开高噪声的「注册表」审核。第 9 类（4657）在只求覆盖持久化面时**应主动放弃**，改用 Sysmon。

**★ 两类不在「九类」里、但同样闭环的持久化面**（判据本体见基线 **V-420** / **V-421**，本条只是给现场一个「别只查 4641」「别以为要加载驱动」的落点）：

- **驱动持久化**（**V-421**）：**不必真的加载驱动** —— `sc.exe create … type=kernel start=disabled binPath=<某个 .sys>` 就能落地一条持久化记录；静态判据三字段 = **`Type=1`（KERNEL_DRIVER）+ `Start=4`（disabled）+ `ImagePath` 指向 `.sys`**，三者齐出即最低可靠组合；事件侧 **7045** 命中 21 次（含自建服务名）；`bcdedit` 无 `nointegritychecks` / `testsigning` 属**安全基线**，不是攻击面缺口。
  - ★ **7045 的 `ServiceName` 填的是「显示名」，不是注册表键名**（2026-10-22 · Server 2019 实测：
    键名 `T01Drv` / 显示名 `T01 test driver (disabled)`，7045 里写的是**显示名**）
    ⇒ **按服务键名去搜 7045 会一条都搜不到**。检索**以 `ImagePath` 为主键**最稳：

    ```powershell
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-7)} |
      Where-Object { $_.Properties[1].Value -match '\.sys$' } |
      Select-Object TimeCreated,
        @{n='Name';      e={$_.Properties[0].Value}},
        @{n='ImagePath'; e={$_.Properties[1].Value}},
        @{n='Type';      e={$_.Properties[2].Value}},
        @{n='Start';     e={$_.Properties[3].Value}}
    ```

  - ★ **删除服务不消除 7045**：2026-10-22 · Server 2019 实测 `sc delete` 后注册表键 / WMI / `.sys` 全消失，
    **7045 事件仍在**；创建与删除**都不产生 7040**（7040 只在「启动类型被改」时出现）。
    ⇒ 排查顺序应是 **先查 7045、再回查注册表** —— 反过来的话，服务被删时注册表会两手空空。
- **USB 接入（阳性对照）**（**V-420**）：分三层 —— 硬件层 `Win32_DiskDrive`（`InterfaceType=USB` + 序列号，**不依赖任何审计策略**）／事件层 **7045**（WPD 设备安装，默认就出）／事件层 **4641**（设备使用审计，**默认 0 条，须 GPO 开**）。⇒ **只查 4641 会漏报**，最低可靠组合是「硬件层 + 7045」。★ 另：WinRM 会话下 `auditpol /set … "Device usage auditing"` 报 `Error 0x00000057`，`auditpol /backup` 导出的策略里也不含该子类别。
  - ★ **7045 只能给「首次插入」定锚；重复接入要看 6416**：2026-10-22 · Server 2019 实测首次插入会在 System 日志留
    `7045`（`WPD 文件系统驱动程序` / `\SystemRoot\system32\DRIVERS\WUDFRd.sys`，时间戳与插入对得上）；
    但**同一次设备重枚举窗口内 `7045` = 0、`6416` = 5** ⇒ 两条事件记的不是同一件事：
    **7045 = 驱动安装（一次性）· 6416 = 每次设备识别（含卷挂载，一个盘可能产生多条）**。
    ⇒ 回答「插过几次」必须查 `6416`（前提：开「即插即用」审计），硬件层 `Win32_DiskDrive` 只给型号与序列号、**没有时间**。

  - ★ **6416 的字段要挑着读**：2026-10-22 · Server 2019 实测每条 `6416` 的**设备 ID 里带完整序列号**
    （`USBSTOR#Disk&Ven_JetFlash&Prod_Transcend_32GB&Rev_1100#01TFS1H4Q3G0ISWL&0`），但
    **账户恒为 `…$`(SYSTEM)、登录 ID 0x3E7** ⇒ **它不记录是哪个用户插的**；
    要追「谁插的」只能拿同时段的交互式登录（`4624` type 2）去凑，且**只有短时间窗内**才凑得上。
    ★ 另注意：一个 U 盘常产生**多条** 6416（`VTOYEFI` 卷 + `E:` 卷各一条）⇒ 按条数判「插了几次」会高估。

---

## 2. 三级分级法：持久化巡检的第一性问题

朴素做法"路径不在 `system32` 下就可疑"会产生**海量误报**，清单直接失效。

> **实测数据（v1 版采集脚本）**：626 个服务/驱动注册项中 **363 个**被判"可疑"，179 个计划任务中 **119 个**被判"可疑"。
> 根因是 4 类路径写法没归一化，而这 4 类恰恰全是合法写法：
> ① `\SystemRoot\system32\...`（内核驱动常见）
> ② `system32\drivers\x.sys`（无盘符相对路径，语义上相对 System32）
> ③ `%localappdata%\...`（环境变量未展开）
> ④ `Driver=AppMon.dll` 这类**裸 DLL 名**（打印监控/打印处理器，相对 System32）
>
> 修正后：626 → **4 项三方、0 项高危**；179 个任务 → **2 项非 Microsoft、4 项可疑**。

### 归一化步骤（顺序不可换）

1. 去外层引号；无引号时按第一个 ` -` / `/` 参数切换点截断，取可执行体
2. 展开环境变量：`%SystemRoot% %windir% %System32% %ProgramFiles% %ProgramData% %LocalAppData% %AppData% %UserProfile% %Temp% %Public%`
3. 剥前缀：`\??\` → 空，`\SystemRoot\` / `systemroot\` → `c:\windows\`
4. 去首部 `\`；**若仍无盘符**（且非 UNC），一律视为相对 System32 → 补 `c:\windows\system32\`
5. 统一小写后分级

### 三档定义

| 档 | 判定 | 处置 |
|---|------|------|
| `SYS` | `c:\windows\*`（**例外**：`temp/tasks/debug/fonts/help/media/addins/shellnew/twain_32` 子目录仍算高危）、Windows Defender、Common Files\microsoft shared | 默认忽略 |
| `VENDOR` | `Program Files*`、`ProgramData\<厂商>`、`Users\*`（非 Temp 区） | 列出来人工确认，**不要直接定性** |
| `HIGH` | `AppData\Local\Temp`、`Users\Public`、`PerfLogs`、`ProgramData\` 根、`C:\` 根下可执行体、UNC 路径 | 优先排查 |

> **判读纪律**：清单缩短到可人工复核的长度，才叫"可用"。
> 一个把 60% 项都标红的巡检工具，等于没做巡检 —— 与"装了 IDS 却没有规则集是装饰品"同理。

---

## 3. ★ 计划任务判读表（最容易得出错误结论的一处）

同一次操作，**新建** 与 **覆盖已有同名任务** 产生的事件**完全不同**：

| 动作 | Security | TaskScheduler/Operational | Sysmon |
|------|----------|--------------------------|--------|
| **新建**任务 | **4698**（任务已创建） | **106 + 140 各一条** ★ | EID 11 写 `C:\Windows\System32\Tasks\<名>`；EID 12/13 写 `TaskCache` |
| **覆盖/更新**已有任务 | **4702**（任务已更新） | **140**（已更新） | 同上 |
| **删除**任务 | **4699**（任务已删除） | **141**（已删除） | — |

> ★ **2026-09-17 攻击链实测修订（本条推翻原表）**：新建任务时 **106 与 140 都会出现**（各一条），
> 并非原表所写的"新建只有 106"。
> 实测数据：连续 `schtasks /create ... /f` 建 3 个**全新**任务 → `4698=3, 4702=0, 106=3, 140=3`。
> **判读结论**：**`140` 不能用来区分"新建 vs 覆盖"** —— 只看 140 会把新建误读成更新。
> 区分新建/覆盖**必须**看 Security 里的 `4698` / `4702`（这也再次说明 4698–4702 不是"锦上添花"，
> 在需要区分动作性质时它是**唯一可靠**的判据；前提是"其他对象访问事件"审核已开）。

> **实测陷阱**：`schtasks /create ... /f` 在**同名任务已存在**时走的是"覆盖"路径，
> 于是只出 `4702` + `140`，**不出** `4698` + `106`。
> 若不知道这个区别，很容易把 **"测试脚本上一轮留下同名任务"** 误读成 **"本平台不产生 4698"**。
> 排错顺序：**先确认同名任务是否已存在，再怀疑平台**。

### 4698–4702 的产生前提

- 需开启审核子类别 **「其他对象访问事件」**（Other Object Access Events，GUID `{0CCE9227-69AE-11D9-BED3-505054503030}`），成功+失败。
- **未开启时这 5 个 ID 恒为 0**，与"平台不支持"在现象上无法区分 —— 必须用 `auditpol /get` 实读政策来区分。
- **审核政策生效与制造测试事件之间要留出等待窗口**。实测：同一秒内先 `auditpol /set` 再 `schtasks /create`，可能只捕获到后半段的"更新"事件而漏掉"创建"事件。

### 判据选择建议

**TaskScheduler/Operational + Sysmon TaskCache 已足够**，4698–4702 属"锦上添花"：
- 前者的优势：不依赖审核策略、`106/140/141` 三分清晰
- 后者的优势：进 Security 日志，与登录/进程事件同源，便于跨源关联

### 隐藏任务

Windows 内置任务**绝大多数** `Hidden=true`（设计如此）。
> 实测：把 `Hidden` 单列为可疑信号 ⇒ 179 个任务中 **119 个**被标红。
> **正确用法**：`Hidden` 只对 **非 Microsoft 路径** 或 **执行体落点高危** 的任务才有判别力。

---

## 4. 三个进阶检测点

### 4.1 孤儿任务检测（文件已删、注册表仍在）

比对 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\<GUID>\Path`
与 `C:\Windows\System32\Tasks` 下的实际文件。取注册表 `Path` 的最后一段作为任务名去文件系统比对，**对不上即为孤儿**。

这是**只删任务文件、不删 TaskCache 注册项**这类"半清理"手法的直接判据，正常主机应为 0。

### 4.2 Winlogon 测试的安全写法

排查看 `Shell` / `Userinit` 是否被改是必须的，但**做验证测试时绝不要覆盖这两个值**——
改坏会导致无法登录，且即使有快照也会浪费大量时间。
**安全做法**：在 `Winlogon` 下新增一个**无关值名**（如 `IRTEST_Value=ir-test`），
同样触发 EID 13、同样验证判据，测完删除；并在收尾时**回读断言** `Shell=explorer.exe`、`Userinit` 为原值。

### 4.3 IFEO 测试的安全写法

用**不存在的进程名**建键（如 `IRTEST_notexist.exe`），`Debugger` 指向无害程序。
**不要**对 `sethc.exe` / `osk.exe` / `utilman.exe` 等真实辅助功能程序做测试——那正是攻击者用的手法，
做了就等于在自己机器上复现后门。

---

## 5. 环境前提（缺一项判据就有盲区）

| 项 | 配置 | 实测踩坑 |
|---|------|---------|
| 审核子类别 | 登录/注销、帐户锁定、特殊登录、其他登录注销、凭据验证、其他帐户登录、进程创建（成功）、进程终止（成功）、文件共享、**详细的文件共享**、审核策略更改、用户帐户管理、安全组管理、可移动存储、安全状态更改、安全系统扩展、**其他对象访问事件** | 按 **GUID** 设置，不按中文名 —— 中文 locale 下按英文名匹配会 0 命中 |
| 4688 带命令行 | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1` | 不开则 4688 无命令行 |
| 脚本块日志 | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1` | — |
| 日志容量 | Security ≥128MB、System ≥64MB、Sysmon ≥128MB | ★ 见下方坑 |
| TaskScheduler/Operational | 需从 `IsEnabled=False` 改为 `True` | 部分 SKU 默认关闭 |
| Sysmon | 注册表白名单（见第 6 节） | — |

> **★ 日志容量的坑（实测）**：`Limit-EventLog`（别名 `limit-eventlog`）**只对经典日志有效**
> （Application / System / Security）。对 **Operational 类**日志（PowerShell、TaskScheduler、Sysmon）
> **静默失败**，配合 `-ErrorAction SilentlyContinue` 后**退出码仍为 0**。
> 实测：声称设了 64MB / 32MB，实读仍是 15MB / 10MB。
> **正确写法**：`wevtutil sl "<日志名>" /ms:<字节数>`，并**逐条回读** `Get-WinEvent -ListLog` 校验。

---

## 6. Sysmon 注册表白名单（可直接复用）

```xml
<RegistryEvent onmatch="include">
  <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
  <TargetObject condition="contains">\CurrentVersion\RunOnce</TargetObject>
  <TargetObject condition="begin with">HKLM\SYSTEM\CurrentControlSet\Services</TargetObject>
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon</TargetObject>
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options</TargetObject>
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders</TargetObject>
  <TargetObject condition="begin with">HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders</TargetObject>
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache</TargetObject>
</RegistryEvent>
```

**四条实测语义/坑（与直觉相反，务必记住）**：

| # | 事实 | 说明 |
|---|------|------|
| 1 | 空 `<X onmatch="include"/>` = **不记录**；空 `<X onmatch="exclude"/>` = **记录全部** | 与直觉相反。首版把 ProcessCreate 写成空 include ⇒ EID 1 记录 **0 条** |
| 2 | 记录 HKCU 时会**展开为 `HKU\<SID>\...`** | 规则写 `begin with HKCU\...` **永不匹配**，必须用 `contains`（或用 `HKU\` 前缀） |
| 3 | **全量**注册表监控会被系统自身 churn 淹没 | 实测 16 秒产生 **1380 条** EID 12，绝大多数是 `HKLM\SAM\...\Users\<RID>\F`（账户最后登录时间戳）等；单次系统初始化窗口可产生 **9k+ 条** |
| 4 | ★ **不要用 condition 级 `onmatch="exclude"` 去做精细裁剪** | Sysmon **v15.22 实测崩溃**：在 `onmatch="include"` 块内混用 condition 级 `onmatch="exclude"`，配置加载进程以 **`0xC0000409`（STATUS_STACK_BUFFER_OVERRUN）** 直接崩溃，**不报语法错**。二分证据：只加 exclude → 崩；只加其它规则 → 正常。**失败模式是安全的**（崩的是 CLI 加载实例，服务继续用旧配置），但会白等一轮。降噪改走**分析侧过滤** |

> 白名单内仍会混入系统自噪：`Services\Tcpip\Parameters`（CreateKey 高频）、`Services\bam\State\UserSettings\...`（每次进程启动写一条）、`Services\W32Time\SecureTimeLimits\...`。
> 实测约 **210 条 / 10 分钟**（≈30k/天）。既然不能靠 Sysmon 侧排除（坑 4），就在**分析侧按路径前缀过滤**，并靠加大日志容量兜底。

---

## 7. 验证纪律：三个"观测方式本身骗你"的实例

做能力验证时，**先证明你的测量工具可信**，再相信它给出的数。

| # | 症状 | 真因 | 正确做法 |
|---|------|------|---------|
| 1 | 统计出"9447 条事件在白名单之外"，`0 条命中` | **PowerShell 的 `String.StartsWith()` / `.Contains()` 默认区分大小写**；事件里是 `HKLM\System\...`，配置里写 `HKLM\SYSTEM\...` | 判定必须用 `[System.StringComparison]::OrdinalIgnoreCase`（Sysmon 自身比较就是不区分大小写的） |
| 2 | 聚合日志得"注册表规则没生效" | **日志是累积的**；配置改良前的历史噪音仍在日志里 | 必须按**时间窗**（配置生效时刻之后）统计，不能对全历史聚合 |
| 3 | 脚本改了但报错一字不变 | 固定文件名 + 残留未清 ⇒ **轮询读回上一次的 `.out`/`.rc`** | 每次运行用**时间戳唯一 stem**，三件套（`.ps1`/`.out`/`.rc`）全清 |

> 另两条同源坑：
> - **`auditpol /get | Select-Object -Last 1` 取到的是末尾空行**（首轮复读全空）。先 `Where-Object { $_ -match '\S' }` 过滤空行再取最后一行。
> - **改完必须立刻回读**。"改完就以为成了"是假验收的常见来源。

---

## 8. 采集脚本 `scripts/ir_persist_collect.ps1`

一次运行（实测 **约 4–5 秒**）完成第 1 节全部 9 类持久化面的只读采集，输出**已按三级分级过滤**的清单。

**用法**（经 SMB/WMI 通道下发，或直接在目标机执行）：

```
# 只读，不做任何写入
powershell -NoProfile -ExecutionPolicy Bypass -File ir_persist_collect.ps1
```

> ★ **前提：脚本含中文，交付时必须带 UTF-8 BOM（否则在目标机上根本跑不起来）**
> Windows PowerShell **5.1** 读取**无 BOM** 的 `.ps1` 时按**系统 ANSI 代码页**解码
> （简体中文机 ACP=936/GBK）。含中文的 UTF-8 脚本会被误解码，**解析阶段即失败**：
> 实测同一份脚本 —— 无 BOM：`Parser::ParseFile` 报 **25 个语法错误**、执行报"字符串缺少终止符"；
> 带 BOM：**0 错误**、正常执行。
> Windows 10/11 自带的就是 PS 5.1，即**默认环境必然踩到**。
> 修复只需前置 3 字节 `EF BB BF`，**正文逐字节不改**。
> 下发前自检：`[System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$null,[ref]$e)`，`$e.Count` 必须为 0。

### v3 修订（2026-09-17 攻击链实测发现的两处漏报）

**漏报 A（高危）：自启动值写"裸解释器名 + 参数"时被判 SYS 静默丢弃。**
- 触发例：`HKLM\...\Run\X = 'powershell -w hidden -c "& <实验主机路径>"'`
- 病根链：扩展名正则 `^(.*?\.(exe|dll|...|ps1|...))(\s|$)` 匹配到**末尾的 `.ps1`**（整串唯一命中）
  → 捕获整条命令行 → 无盘符 → 命中"视为相对 System32"规则 → `c:\windows\system32\powershell ...`
  → `Get-PathTier` 见 `c:\windows\` 前缀 → 判 **SYS** → 丢弃。
- 后果形态最危险：**计数在涨（7→10）、明细为空**。只看明细会完全漏掉野外在 Run 键里
  **最常见**的一类持久化（`powershell -w hidden -c` / `cmd /c` / `mshta` / `rundll32`）。
- 修法：新增 `Get-AutostartTier`，**仅用于自启动语境** —— 首 token 为裸名时不再默认 System32：
  裸 LOLBin/解释器名 → `HIGH`；裸 `.dll`（打印监控等合法写法）→ 维持 `SYS`；其他裸名 → `VENDOR`。
  同时输出 `(已归入SYS)` 计数，使 **总数 = VENDOR + HIGH + SYS** 恒可对账。
- 实测效果：三个植入项由"1 可见 / 2 丢弃"变为 **3/3 全部列为高危**，
  且服务(627/4/1)、任务(183/5/9/1)分级预算**零变化**。

**漏报 B（中）：第 3 节 Winlogon 用固定值名白名单，任意"新增值名"永不枚举。**
- 触发例：`Winlogon\IRTEST_Value` 完全不可见（白名单里没有这个名字）。
- 修法：先列已知值，再**枚举白名单之外的全部值名**；为避免自带值把清单淹掉，
  **只列出非系统档（VENDOR/HIGH）的**，SYS 档仅计数。
- 实测效果：`[新增值名] Winlogon\IRTEST_Value = ... [档=高危]` 被列出，
  自带 19 项仅计入"20 个（其中非系统档 1 个）"。

> **通用教训**：一切"固定名单"式的枚举都会形成盲区 —— 攻击者只需换一个名字。
> 名单只能用来**降低噪音**（决定"列不列"），**不能用来决定"查不查"**。

**覆盖章节**：① Run/RunOnce（HKLM/HKU 各配置单元）② 启动文件夹实物 ③ Winlogon / 登录链
④ IFEO ⑤ AppInit_DLLs ⑥ 服务/驱动（注册表侧 + SCM 侧）⑦ 计划任务（含隐藏、非 Microsoft 全量、**孤儿任务**）
⑧ WMI 事件订阅 ⑨ 其他（BootExecute / LSA 包 / NetSh helper / 打印监控 / 时间提供程序 / 屏保 / 本地账户与管理员组 / BITS 队列）

**输出基线可比对**：同一主机改动前后各跑一次，逐项对账 —— 正常系统的关键计数应**逐项一致**（实测 12/12 项一致）。

> **对账口径（v3 起强制）**：自启动节恒输出 `总数 / VENDOR / HIGH / (已归入SYS)` 四行，四者必须自洽。
> 一旦出现"计数变了但明细没变"，**优先怀疑分级把新增项归入 SYS 后丢弃**（正是 v3 修掉的漏报 A），
> 而不是"主机没变化"。这条对账是本次攻击链实测最有价值的副产品。

**脚本已知边界**：
- `HKU` 下只能枚举**已加载**的用户配置单元；未登录用户的 `NTUSER.DAT` 不在内（用 `ProfileList` 列出候选路径，必要时离线加载）
- 内核驱动与服务混在同一注册表子树，脚本按 `ImagePath` 分级，**不区分 .exe / .sys 的语义差别**
- 分级是**启发式**：`VENDOR` 档不等于安全，只表示"需要人工确认"

---

## 8bis. 用户活动痕迹四类面（JumpList / Recent / ShellBag / USB）

> 本节回答「攻击者在这台机器上**动过什么**」，与前面「什么会在开机时自动跑」是两个问题。
> 四类面共享一条反直觉：**文件面往往不是权威面**；而「查不到」几乎总是采集方式的问题，
> 不是痕迹不存在。**完整实证与原始输出见基线 V-248~V-254、V-278~V-282、V-286。**

### 8bis.1 权威面在哪（先定面，再谈命令）

| 面 | 权威面 | 文件面可信度 | 依据 |
| --- | --- | --- | --- |
| USB 使用 | 注册表 `USBSTOR\Enum` + `MountedDevices` | ❌ `AppData` 两个 `USB` 路径**可完全不存在** | V-252 / V-281 |
| JumpList | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations` 与 `CustomDestinations` | ✅ 但**两类容器格式完全不同**，必须分档 | V-249 |
| `Recent` 目录 | 与 JumpList **同目录**、扁平混合 | ⚠️ 新平台不再生成 `Recent\*.lnk` | V-250 / V-286 |
| ShellBag | `HKCU` 三处（`Shell\BagMRU`、`Shell\Bags`、`Classes\Local Settings\...\Bags`） | ❌ 无文件面 | V-253 |

⇒ ★★★ **只查文件面会把「有 USB 使用痕迹」误判成「没有」**（V-252 实测：注册表两面都在，文件面两处都不存在）。

### 8bis.2 五个会让你得出反结论的坑

1. **用一个魔数判所有 JumpList**：初版用 `00 02 00 00` 判全部，合成样本自证 **4/4 全过**，真机 **41 个文件 100% 判错**。⇒ 合成样本的形状是自己造的，天然会过（V-248）。
2. **两类 JumpList 混算**：`AutomaticDestinations-ms` 是 **OLE2/CFB 复合文档**（首 4 字节 `D0 CF 11 E0`，15/15）；`CustomDestinations-ms` 是**裸头格式**（首 4 字节 `02 00 00 00`，26/26）。★ custom 类**后 4 字节有 3 个变体**，不是格式标识、不能当判据（V-249）。
3. **把极小文件当可疑**：custom 类体积跨度 **12 ~ 6,638 B**，其中 **12 B / 24 B 是「空跳转列表」**，属正常形态。只按体积过滤会漏条目；反之会对正常的空跳转列表误报（V-251）。
4. **只数个数**：实测 `explorer.exe` 打开目录后 `CustomDestinations` 文件数**完全不变（仍 26）**，只有 `mtime` 更新到操作时刻。⇒ 只报 `count` 的判据对这次活动**完全失明**（V-278）。应补两个时间维度字段：`mtime_max`、`touched_recent_60s`。
5. **`os.walk` 撞 junction 无限递归**：`AppData\Local\Application Data` 是指向 `..` 的循环链接，遍历会产出十几层重复路径。任何 `os.walk(用户目录)` 都会踩（V-279）。

### 8bis.3 采集纪律（三条，都曾真实踩过）

- **零落库 = 设计上不采集，不是「脱敏后输出」**：正确做法是让真值根本不进入输出，只报形态 —— 名称长度、属性**是否存在**的布尔、计数、标签长度与是否为空。★ 反过来做（先写盘再删）的风险窗口是「从落盘到删除之间的整段时间」，且**「已删」不等于「从未写过」**（V-280 / V-282）。
- **采集器必须看得见 PowerShell 的 stderr**：本机 USB 召回从「无法验证 → 三面全命中」的转折点就在这里。三种「看起来像无数据」的写法：`exit` 会终止管道并**丢弃 stdout**；花括号不配平只在 **stderr** 报 `MissingEndCurlyBrace`；把 `if` 当表达式嵌进 `$()` 在 **PS 5.1 不支持**（V-281）。⇒ 采集脚本一律同时留存 **stdout 与 stderr 的字节数**，0 字节先怀疑脚本。
- **表述纪律**：「采集点没观测到」≠「该机没有」。没装 / 装在别的用户目录 / 痕迹已清 / 便携版，这四种在**文件面完全不可区分**，只能写「当前采集点未观测到」（V-254）。

---

## 8ter. 端点执行痕迹载体：落盘时机矩阵与采集顺序（✅ 实测 2026-10-15 · V-452~V-467 / V-499 / V-511）

> **为什么单列**：坊间把 Prefetch / Amcache / ShimCache 当作「执行即写入」的等价载体。
> 四轮正交实验实测下来，**五类载体的落盘时机互不相同**，而且其中两类**根本不实时写**。
> 按「执行完就能看到」去采，会同时犯两种错：把假零当没执行，把旧数据当本次执行。

### 8ter.1 落盘时机矩阵（唯一变量 = 执行一个程序）

| 载体 | 执行后落盘？ | 硬数据 |
|---|---|---|
| **Prefetch** | ✅ **是，但有 2~6 s 延迟** | `T+2s NOT_VISIBLE` → `T+6s VISIBLE size=2527 B` |
| **ShimCache** | ❌ **否** | 92,302 B → 跨重启后 96,352 B；执行后与广播 `WM_SETTINGCHANGE` 后**字节数完全不变** |
| **Amcache.hve** | ❌ **否** | 1,048,576 B，执行后 size / mtime 完全不变 |
| **`$Recycle.Bin`** | ⚠️ **Session 0 下静默永久删除** | `SHFileOperation` 返回 **RC=0**、源文件确实消失、`$I`/`$R` **均为 0** |
| **SRUDB.dat** | ✅ **持续在写** | 3,080,192 B，mtime 落在实验时段内 |

**六个已推翻的假设（勿再重犯）**

1. 「Prefetch 需进程存活够久」—— `cmd /c exit` **秒退也入库**（2,279 B）。
2. 「Prefetch 只记系统目录路径」—— Desktop / `C:\Windows\Temp` / 含空格路径**全部入库**。
3. 「Prefetch 只记文件名」—— 含空格文件名同样入库。
4. 「回收站零条目 = SID 目录缺失」—— `A_MY_SID_DIR=True`，目录本就存在。
5. 「回收站零条目 = `NukeOnDelete=1`」—— 实测 `NukeOnDelete=0`（策略正常）。
6. 「`$Extend` 损坏」—— **`$Extend` 整个不存在**，这是**结果不是原因**。

**可直接执行的采样判据**

- Prefetch：**执行后 ≥ 6 s 再读**；< 6 s 读到的不存在是**假零**。**一次执行可能让总数 +2**（连带更新其它条目）⇒ 别拿总数差当唯一判据；
  **重跑同一 exe = 更新原条目**（3,871 → 3,877 B）而不是新建 ⇒ 判「是否执行过」看 **mtime / size 变化**。
- `Get-Service Prefetch` **查不到该服务**（不是真服务）⇒ 别据此判「服务没起」；`EnablePrefetcher=3` 为正常；★ 但 Server 上这个**值可能根本不存在**（2026-10-22 · Server 2019 实测 `<未设置>`，同时 `.pf` 计数为 0）⇒ 判「Prefetch 可不可用」**只看 `C:\Windows\Prefetch\*.pf` 计数**，别把「未设置」当「默认开启」，也别按「值是否 = 0」判。
- 双 ControlSet 须一并核对：实测 `ControlSet001` 与 `CurrentControlSet` 同为 96,352 ⇒ 先排除「看错 ControlSet」。

### 8ter.2 采集顺序：**先做卷影副本，再碰任何被锁文件**

```powershell
vssadmin list shadows        # ★ VSS 服务显示 Stopped 不代表没有卷影副本，必须实测
$src = "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\Windows\AppCompat\Programs\Amcache.hve"
Copy-Item -LiteralPath $src -Destination $dst -Force    # 必须 -LiteralPath（路径含 $ 与 ?）
```

- **`Get-Service VSS` 为 `Stopped` 是常态**（按需启动），实有 2 个卷影副本 ⇒ 判「有没有卷影」只能用 `vssadmin list shadows`（V-454）。
- **被系统独占的 hive（Amcache / SYSTEM / SAM）只能经卷影副本或关机离线采**：
  在线直拷 `Amcache.hve` 报 `being used by another process`，经快照 **1,048,576 B 且 `regf` 头完整**（V-454）。
- Win10 客户端 **`vssadmin create shadow` 不支持**（命令表无该项），但 **WMI `Win32_ShadowCopy.Create('C:\\','ClientAccessible')` 可用**
  （实测 `ReturnValue = 0`）⇒ **二者不等价**，别因为一个不行就判「本机没有卷影能力」（V-466）。
- **`\\?\GLOBALROOT\…` 对 `File::Copy` / `ReadAllBytes` 有效，对 `Test-Path` / `Get-ChildItem` 无效** ⇒ 用 `Test-Path` 探测得**假阴性**（V-463）。
- `Copy-Item` 复制受保护系统文件会**带上 `Hidden,System` 属性** ⇒ 之后不加 `-Force` 的枚举看不到它（V-463）。
- **快照 = 天然的「案发前后」分界线**：`SRUDB` 快照比实时小 128 KB（2,949,120 vs 3,080,192）、`Prefetch` 快照 232 个 vs 实时 244 个
  ⇒ **「实时有、快照无」的集合 = 快照时刻之后的行为**，且 SRUM 侧该集合**自带 `TimeStamp` 列**，无需人工比 mtime 就能切时间线（V-454）。
- 传输链完整性用 sha256 端到端核对（本案 `.156` VSS → WinRM base64 → 本地 → Kali，`Amcache.hve`
  `c9807b43…` 两端一致）；**快照与实时 SRUM 哈希不同，本身就是「两者内容不同」的判别器**（V-454）。
- **「拷贝失败」不等于「文件不存在」，也不等于「无痕」**；反过来，**「路径型 API 说不存在」也证明不了不存在**：
  `Test-Path pagefile.sys` 恒 `False`、`GetFileAttributes` 返回 `0xFFFFFFFF`，而 `Get-ChildItem -Force` 报 2,013,265,920 B ——
  机制是 `FILE_READ_ATTRIBUTES` 句柄打不开，**与真不存在的返回值完全相同**（V-460）。
  ⇒ 系统占用文件一律用 `Get-ChildItem -Force` / `cmd /c dir /a` / WMI 交叉确认；`-EA SilentlyContinue` 会把权限 / 占用错误一起吞掉。

### 8ter.3 SRUM 与 Amcache：先看文件头再选工具（选错工具会被误判成「文件损坏」）

| 载体 | 文件头特征 | 格式 | 正确工具 |
|---|---|---|---|
| `SRUDB.dat` | **offset 4 起 8 字节** `EF CD AB 89 …` | **ESE 数据库** | `esedbexport` / `esedbinfo`（`libesedb-utils`） |
| `Amcache.hve` | `regf` | **注册表 hive** | `hivexml` / `hivexget` / `hivexsh`（`libhivex-bin`） |

- ★ **旧记「`SRUDB.dat` 头 = `EF BB BF`」是错的**：`EF BB BF` 是 **UTF-8 BOM**。实测 `SRUDB.dat` = `8E E2 E3 3F EF CD AB 89`、
  `WebCacheV01.dat` = `B8 FC 59 BA EF CD AB 89` ⇒ 前 4 字节因库而异，**共同特征在 offset 4 起的 8 字节**（V-457）。
- 用 ESE 工具读 `Amcache.hve` 报 `unsupported file signature` ⇒ **不是文件损坏，是工具拿错**（V-455）。
- **PyPI 永远没有 `pyesedb`**（`pip index versions pyesedb` 实测 `No matching distribution found`）⇒「装不上」是**包不在 PyPI**，apt 才是正确通路；
  `libhivex-bin` **不提供** `hxtool` / `reglookup`。
- **`esedbexport -t <目录>` 不生效**：实测产出 **0 个文件**却仍打印 `Export completed.` ⇒ 典型「PASS 来自什么都没发生」；
  正确做法是 `cd` 到目标目录后直接 `esedbexport <file>`（产出在 `./<file>.export/`），重复导出先 `rm -rf` 撞名的目录。

**SRUM 的判据方向（关键）**

- ✅ 能：网络会话时间线（连 / 断时刻、时长、网卡 LUID）、每应用收发字节、资源消耗（14 张表，`{DD6636C4-…}` 网络连接、
  `{973F5D5C-…}` 应用能耗、`{5C8CF1C7-…}` 数据使用量、`SruDbIdMapTable`）。
- ❌ 不能：**exe 路径**。造 `SRUMPROOF22.exe` 执行后 `grep -ri SRUMPROOF22` 在**全部 14 张表零命中**
  ⇒ **SRUM 只能做资源 / 网络侧佐证，不能单独证明「某程序被执行过」**（V-455）。
- `IdBlob` 是**直接 UTF-16LE**，不要再剥「4 字节小端长度前缀」——剥了会致 `Spooler`→`ooler`、`Microsoft.*`→`crosoft.*`（各缺 2 字符）（V-457）。
- `IdType` 语义（订正旧记）：**0 = 应用（exe 路径 + 时间戳）/ 1 = Windows 服务名 / 2 = UWP AppId / 3 = 二进制**；
  旧记「2 = 应用」不准确，旧记「3/7」中的 **7 不存在**（V-457）。

**Amcache 的判据方向**

- ✅ **命中 ⇒ 该程序确实出现过**（权威清单：本案 243 个 exe/dll + 549 个完整路径，含卸载命令行原文）。
- ❌ **未命中 ⇒ 「从未执行过」推不出** —— 只能说「上次 flush 时没有」；节点最新 mtime 常比实验时间早一天 ⇒ **Amcache 不实时落盘**（V-455）。
- `ProgramEntries` / `InventoryApplicationFile` **段在本环境为空（段长 0）** —— 非解析失败（243 exe 已证），是 Win10 18363 本就没填内容
  ⇒ **别把它当必备判据**。

**另有两条同族载体**

- **`WebCacheV01.dat`**（MSIE WebCache ESE 库，50 张表 / `Container_N` 24 列，含 `Url` + `AccessedTime` + `AccessCount`）：
  记录 **WinINet / 系统组件侧**「哪个应用何时访问了什么 URL」，**与 Edge `History`（Chromium SQLite）不可互替**；
  且该文件**未被独占锁**，可直拷 SMB 拉取、无需 VSS（V-456）。
- **`UserAssist`**：GUI 程序使用痕迹面（计数 / 最后执行时间经 ROT13 编码），与 Prefetch 的「命令行不可见」互补（V-511）。

### 8ter.4 执行证据的优先级：四个面，谁都不能单独定案

| 面 | 能证明 | 不能证明 | 依据 |
|---|---|---|---|
| Prefetch（`.pf`） | 执行过、执行次数、参数指纹（同 exe 不同参数 = 不同 `.pf`） | 命令行 | V-452 / V-462 |
| Amcache | 「这台机器上出现过这个文件 / 路径」 | 何时执行、执行了几次 | V-455 |
| `TaskScheduler/Operational` **106** | 任务**确实注册在册**（权威判据）；注册表里存在、`schtasks` 返回码都不足以自证 | 任务是否跑过（那是 200/201） | V-499 |
| UserAssist | GUI 程序的启动次数与最后时刻 | 无 GUI 的程序、命令行 | V-511 |

⇒ **单一面出结论必错**：Prefetch 有延迟、Amcache 不实时、106 只管注册、UserAssist 只管 GUI。
四者交叉 + 时间线对齐，才叫「执行过」。

### 8ter.5 回收站零条目**不构成任何结论**

- 经 WinRM（NTLM，Session 0）删除：`[FileSystem]::DeleteFile(...,'SendToRecycleBin')` 与 `SHFileOperation(FO_DELETE)`
  **均返回 RC=0**、源文件确实消失，但 `$I` / `$R` **计数恒为 0**，SID 目录内只有 `desktop.ini`（V-453）。
- 根因四条同时成立：`SessionId=0`、`UserInteractive=False`、`MainWindowHandle=0`、`qwinsta` 显示 0 为 services、
  Session 0 内无 `explorer.exe`、`$Recycle.Bin\$Extend` **不存在** ⇒ 回收站依赖 **Shell + window station + `$Extend` 元数据** 三者齐全。
- **判据方向**：✅ 回收站有记录 ⇒ 可正向证明「该删除走过 Shell 路径」；❌ **回收站为空 ⇒ 不能推断「被工具删的」**。
  远程 / 服务方式删除，在 `$Recycle.Bin` 层面与正常删除**无法区分**。

### 8ter.6 浏览器面：难度由引擎决定，不由「浏览器」决定

- **Chromium 系（Edge 127+）**：`Local State\os_crypt` **同时**有 `encrypted_key`（单层 DPAPI，挂用户主密钥）与
  `app_bound_encrypted_key`（`APPB` + DPAPI blob，共 582 B）。`APPB` 结构 = `APPB`(4) + **DPAPI blob 起点在 offset 4**
  （没有额外版本 / 标志字段，误判 offset 5/8 ⇒ `struct.error`）（V-463）。
- **ABE = 双层 DPAPI**：外层 `GuidMasterKey` 在 `…\Protect\S-1-5-18\User\`（**SYSTEM**）→ 解出 322 B 内层（用户主密钥）→
  解出 73 B = `[u32][u16]["C:\Program Files\Microsoft\Edge"(31 B ASCII)][u32 32][32 B ABE 密钥]`
  ⇒ **ABE 明文里直接存应用路径**，这就是 "app-bound" 的绑定依据，离线也能读到。
- **完整采集面**：`Local State` + `Cookies` + 用户 `Protect\<SID>\<GUID>` + **`config\SYSTEM`** + **`config\SECURITY`** + 用户口令；
  链路 `SYSTEM → bootKey → SECURITY → LSA DPAPI_SYSTEM → UserKey`。实测 **47 / 47 解密成功且 47 / 47 通过域哈希自校验**
  （明文前 32 B == `SHA256(host_key)`）。**只采用户目录不够**：`v10 key` 解 `v20` = **0 / 47**（V-463）。
- **远程不可用**：WinRM（NTLM）下 `ProtectedData::Unprotect` 双 scope 均 `Key not valid for use in specified state`
  ⇒ 不能「远程活体查库」，必须采集后离线解；`impacket` 的 `DPAPI_BLOB.decrypt()` 对错密钥**抛 `ValueError: Padding is incorrect`**
  而不是返回 `None` ⇒ 朴素脚本会把「密钥不对」误报成「工具坏 / 文件损」（V-463）。
- **InPrivate 不落盘**（真实交互会话实测）：普通窗口 `History.urls` 7→8、无痕窗口**不变**；`p5test` Cookie 的
  `creation_utc = last_update_utc = 09:11:03 UTC` 正是普通窗口那次请求，**无痕那次未产生任何 Cookie 行**（V-466）。
  读 `Cookies` 判无痕必须看 **`creation_utc` / `last_update_utc`**，**不能看 cookie 值**（会被后续 `/favicon.ico` 覆盖）。
- **`--incognito` 在 headless 下不被支持**（incognito 实现在 `//chrome/browser/` 层，headless 是另一套浏览器），
  且显式传 `--user-data-dir` 会关掉 headless 的默认隐身份 ⇒ 三配置都写 History 是**假阳性**；
  **不得用无头模式做无痕实验**（V-464）。另：Edge 在 Session 0 / WinRM 启动报
  `os_crypt_win.cc:63 Failed to encrypt: (0x5)`（ACCESS_DENIED）⇒ 该会话下 **`v20` Cookie / 口令根本写不出**。
- **Firefox 是相反形态**：`cookies.sqlite` / `places.sqlite` **明文直读**，只有保存口令走 NSS（`logins.json` + `key4.db`，
  无主密码 ⇒ 可离线解）⇒ **取证门槛显著低于 Chromium 系**（V-467）。

### 8ter.7 卷与安装痕迹（两条低成本判据）

- **BitLocker 判「是否加密」只需读分区起始扇区**：OEM ID（分区起始 +3，8 字节）为 `-FVE-FS-`（`2d4656452d46532d`）即加密，`NTFS    ` 即未加密；
  明文标记在加密卷上命中 0 次（对照组 102 次）（V-459）。用 `cryptsetup` 互证时须
  `losetup -o <分区偏移> --sizelimit <字节>` 后传**分区设备**（传整盘报「不是有效的 BITLK 设备」）。
- **MSI 安装四元组**（Application 通道，Provider `MsiInstaller`）：**1040**（事务开始，含 `.msi` 完整路径 + 客户端 PID）、
  **1033**（已安装产品 + 版本 + 状态 0）、**11707**（安装完成）、**1042**（事务结束，与 1040 配对）。
  `MSI*.log` **默认不落盘**（需 `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\Logging`），只有 `/l*v` 才产出指定路径日志；
  Prefetch 侧同 exe 不同参数是**不同指纹**（`MSIEXEC.EXE-BAE57A74.pf` vs `-7D20CFB0.pf`）（V-462）。
- **`hiberfil` 在本实验环境不可正向验证**：`powercfg /h on` 返回 `不支持该请求` / `系统固件不支持休眠`，
  `powercfg /a` 只有 `待机 (S1)` ⇒ **根因是资产能力（VMware guest 无 ACPI S4），不是授权**，不应再作为待办反复出现（V-461）。
  附：`hiberfil.sys` 确实不存在（真零），但 `pagefile.sys` / `swapfile.sys` **存在**（见 8ter.2 的路径型 API 假零）。

---

## 8quater. 端点三个「非文件」面：内存 / 命名管道 / WSL 子系统（✅ 实测 2026-10-17 · V-512~V-521）

> **为什么单列**：§8bis / §8ter 讲的是**落在磁盘上**的痕迹。但真实事件里最值钱的三块证据
> ——**lsass 的内存、命名管道的行为、WSL 子系统里的发行版**——**都不在常规文件系统里**，
> 于是最容易被写成「没有」。这一节的判据方向统一是：**先证明这条面「能不能读」，再谈「有没有」。**

### 8quater.1 lsass：能读不能读，有两个假信号会骗你（V-512）

**实测基线**：lsass PID 744 · WorkingSet 20.01 MB · **80 个模块**；凭据相关模块 `wdigest` / `kerberos` /
`KerbClientShared` / `netlogon` / `logoncli` / `SspiCli` / `ncrypt*` 全部在列；
`rundll32` / `comsvcs.dll` / `createdump.exe` **可用**，`procdump` / `WinPmem` / `dumpchk` **全 MISSING**；
WER `LocalDumps` 键与用户态 `CrashDumps` **均不存在**（⇒ 崩溃时不会有进程级 dump）。

**★★★ 假信号一：`GetLastError` 在成功路径上是【残留值】**

实测 `OpenProcess` 对 **5 种访问掩码全部成功**（`0x10` / `0x410` / `0x1010` / `0x1F0FFF` / `0x1FFFFF`，句柄均 2252），
而 **`GetLastError()` 恒为 `203`（`ERROR_ENVVAR_NOT_FOUND`）**。

⇒ ★★ **`GetLastError` 只在 API 返回失败时才有意义；成功时它是上一次失败调用的残留**。
⇒ ★★ **判「能否打开 lsass」只能看【返回值/句柄是否非零】，绝不能看 `GetLastError`** ——
按 `203` 判断会得出「打开失败」的**假阴性**。与「句柄枚举 0 命中是权限假阴性」同族。

**★★★ 假信号二：错误 LUID 会让 `AdjustTokenPrivileges` 【假成功】**

用**硬编码 LUID**（`Low=20`）调用 ⇒ 返回 False；改用 `LookupPrivilegeValueW(NULL,'SeDebugPrivilege',&luid)` 后行为正常。
但 ★★ **用错误/零 LUID 时它会返回 `True`**，随后 `GetTokenInformation(TokenPrivileges)` 回读到**垃圾值**
（实测 `Count=1631255946`、`Attributes=328`）。

⇒ ★★★ **判据：启用特权后必须回读 token 属性自证**（`Count` 应是个位数、`Attributes` 应为 **2 = ENABLED**）；
**回读值异常 ⇒ 说明 LUID 没生效，而不是「特权已启用」**。

**★★★ 决定性：`ReadProcessMemory(lsass)` 在本环境可用（阳性 + 阴性对照齐备）**

| 目标地址 | 结果 |
|---|---|
| `0x7FF600000000`（典型用户态基址） | False，0 字节 |
| **`0x7FFE0000`**（用户/共享边界） | ★★ **True，读到 64 字节**，前 16 = `00 00 00 00 00 00 a0 0f de 04 4f b8 03 00 00 00` |
| `0x7FFE00000000`（WOW64 共享区）/ `0x5A00000000` | False |
| **负面对照：自身进程 `@0x1000`** | **False**（不可读地址） |

⇒ ★★ **dump 只是便利手段，不是必需前置**。
⇒ ★ **判读纪律**：**随机试几个用户态地址会大量 False** —— 那只说明「那个地址没映射」，**不能据此判「读不了」**；
必须**至少有一个已知可读地址**（如 `0x7FFE0000` 共享区边界）才能下结论。
★ **前提是 PPL 未开**（见 `windows-eventlog-forensics.md` §11.1）；开 PPL 后本条整体失效。

### 8quater.2 内存转储：先看签名，别只看扩展名（V-513）

| 文件 | 大小 | 首 8 字节 | 结论 |
|---|---|---|---|
| `C:\Windows\MEMORY.DMP` | 8,589,315,743 B | **`PAGEDU64`** | **内核崩溃转储**（不是用户态 minidump） |
| `C:\Windows\Minidump\101526-7859-01.dmp` | 462,428 B | **`PAGEDU64`** | ★ **目录名叫 Minidump，文件却不是 `MDMP`** |

⇒ ★ **判别法**：`MDMP` = 用户态 minidump（可直接交给解析器）；`PAGEDU64` / `PAGEDUMP` = 内核转储（需专用解析链）。

**`DUMP_HEADER64` 关键字段**：`+0x00` Signature · `+0x08` `ValidDump` · `+0x0C` Major/Minor ·
`+0x10` `DirectoryTableBase` · `+0x20` `PsLoadedModuleList` · `+0x28` `PsActiveProcessHead`。

- ★ **`ValidDump = 15`**（Complete memory dump）⇒ **常见枚举表（1=Full / 2=Kernel / 5=Bitmap / 7=Small）在 Win10 上会漏判**；
- ★ **`Major = 18362` 是内核版本号，不是 Windows 补丁号 18363** ⇒ 别混为一谈；
- ★ 解析进程/模块清单**必须从 `PsLoadedModuleList` / `PsActiveProcessHead` 出发**，**不能扫全文件找字符串**。

**工具链三态**：

| 路径 | 结果 | 判据 |
|---|---|---|
| `rundll32 comsvcs.dll, MiniDump <pid> <file> 1 2 0` | ★★ **被 Defender 拦截**（`ScriptContainedMaliciousContent`） | ★★★ **「脚本内容扫描」会把这条经典转储命令行判为恶意** ⇒ **RTP 开启时这条最常用的免驱动路径直接不可用**（★ 但在 Server 2022 上相反，见事件日志篇 §10.6） |
| `createdump.exe`（PS7 自带） | 失败，`exit=-1`，**瞬时返回** | ★★ **对非特权进程（cmd）同样失败** ⇒ **不是权限问题**；**必须用「非特权进程也失败」做阴性对照** |
| 已有崩溃转储 | `MEMORY.DMP` 8.0 GB + 3 个 Minidump | ★★ **比现转更省、更全，且完全绕开 EDR 实时拦截** |

⇒ **处置顺序**：① **先查有没有现成转储**（`PAGEDU64` 头 + `ValidDump` + 文件大小）；
② 再查 `WER\LocalDumps` 与 `CrashDumps`（本环境均不存在 ⇒ 崩溃时无进程级 dump）；
③ 要现场转储时，**先用非特权进程做阴性对照**确认工具可用；
④ 工具链被 EDR 拦 ⇒ **改用进程内存直读**（8quater.1）。
★ **未闭环项**：8 GB 转储**不得整文件转字符串**（会爆内存）⇒ **必须分块字节比较**。

### 8quater.3 命名管道：三种「常用判据」全部会给出假结论（V-518）

> 命名管道是横向移动与 C2 的主干通道（PsExec `\psexesvc`、Impacket `\RemCom_*`、CS `msagent_*` / `postex_*`）。
> 本条的结论方向是**否定式**。

**① 枚举不完整（最危险）**

| 管道 | 出现在 `Get-ChildItem \\.\pipe\` | 客户端 `Connect(300)` |
|---|---|---|
| `lsarpc` / `samr` / `netlogon` | ★ **否** | ★★★ **CONNECTED** |
| `srvsvc` `lsass` `atsvc` `spoolss` `eventlog` `wkssvc` `InitShutdown` `ntsvcs` `scerpc` `epmapper` … | 是 | CONNECTED |
| `winreg` / `sqlauth` / `no_such_pipe_abc` | 否 | ERR |

枚举基线 **30 条**（两种独立枚举**同数同集**、`CHURN=0`）；阳性对照：自建 `ir_np_diag` ⇒ **30 → 31**，`Dispose()` 后**回 30**。
⇒ ★★★ **「枚举结果里没有某个管道」不能作为「该管道不存在」的判据**，必须用**客户端连接探测**交叉验证；
**两者不一致时以连接为准**。靠「枚举全部管道、挑可疑名」排查，**天然会漏掉 lsass 提供的那批 RPC 接口管道**。

**② `Test-Path` 不可作存在性判据**：对系统管道报 True；但对**刚创建、服务端尚未 `WaitForConnection()`** 的自建管道报
**False**（而同一时刻枚举可见、客户端可连）⇒ **False 有两种成因，无法区分**。
★ `Get-Acl '\\.\pipe\<name>'` 返回 **ItemNotFoundException**（即使管道存在）⇒ **读不到管道 DACL**，别当「不存在」。

**③ 管道名完全可伪造 ⇒ 「按名字判恶意」不成立**

`psexesvc` / `msagent_fake` / `RemCom_ir` **全部创建成功**；`srvsvc` 报「实例已满」（**只说明有服务在用，说明不了是谁**）；
`ir_np_multi` 两次创建都成功 ⇒ **同名管道可多实例并存，名字与进程不是一对一**。

⇒ ★★ **判据必须落在「谁持有该管道的句柄 + 何时创建 + 由谁连接」**；反之，**攻击者自建 `lsarpc` 时名字判据会把它当正常**。

**④ 无 Sysmon ⇒ 管道行为零记录**：`Sysmon*` 服务/驱动/provider 全 0；`Get-WinEvent -ListLog *pipe*` **0 条**；
近 2 小时 Security 抽样 200 条含 `pipe` ⇒ **0 条**。
⇒ **建管道/连管道不产生任何系统自带日志**；Sysmon `EID 17/18` **必须预先配置**（`PipeEvent` 未开时同样零记录）
⇒ ★★ **「日志里没有管道活动」不能反推「没有管道活动」**。

**⑤ 管道 → PID 归属：只有内核句柄表能给**

`NtQuerySystemInformation(SystemExtendedHandleInformation=64)` → 按 `ObjectTypeIndex` 过滤 **NamedPipe（本机=37）** →
`OpenProcess(PROCESS_DUP_HANDLE)` + `DuplicateHandle` → `NtQueryObject(ObjectNameInformation=1)` 取 `\Device\NamedPipe\<name>`。

- 实测 **28,669 句柄 / 66 ms**；typeIndex 37 共 **1,801** 个，成功取名 **56**，**DUP_FAIL 453**；
- 归属样例：`lsass(744)`×5、`spoolsv`、`SearchIndexer`、`powershell`（自查阳性）、多个 `svchost`；
- ★★ **DUP_FAIL / 总数 ≈ 25%** ⇒ 即使管理员**也有四分之一句柄拿不到名字** ⇒ **「句柄表里没看到」同样是假零**
  （开 `SeDebugPrivilege` 可降低但**不能消除** PPL/受保护进程那部分）；
- ★ **结构坑**：`SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX` 每条 **40 字节**，`ObjectTypeIndex` 是 **USHORT @ +30**
  —— **不是** `ULONG @ +24`（+24 是 `GrantedAccess`，按 +24 读会得到 `0x…00FF` 这种怪值）；
  `Object@+0` / `UniqueProcessId@+8` / `HandleValue@+16`；
- ★ **名字可能被截断**（实测 `lsarpc` 只回 `\Device\NamedPipe\l`）⇒ **截断只影响全名，不影响 PID 归属**；判「是不是管道」用前缀即可。

**⑥ 工程坑（判据自己造成的假零）**：`Split-Path -Leaf '\\.\pipe\lsass'` **返回空字符串**（`\\.\` 被当设备/UNC 前缀）
⇒ 用它做集合比对会得到 **DIFF=60、全部不匹配** 的**纯假象**；
`Get-ChildItem -Path '\\.\pipe\<name>'` 直查**恒 IOException**（即使存在）⇒ **单管道直查不可用，只能枚举目录**。

★ **现场用法（一句话）**：先**枚举**（拿基线、看新增）→ 再**连接探测**（补枚举漏项，只对已知名字有效）→
需要归属时**上句柄表**（带 `SeDebugPrivilege`，**记住 25% 盲区**）→ **名字只当线索**，判恶意必须回到**持有进程 + 创建时间 + 连接方**。

### 8quater.4 WSL：注册表 → 发行版 → vhdx 的三层映射（V-514）

`HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss\<GUID>` 实测字段：

| 字段 | 实测值 | 含义 |
|---|---|---|
| `BasePath` | `…\Packages\KaliLinux…\LocalState` | 发行版数据目录 |
| **`Version`** | **2** | ★ **1 = WSL1（文件视图）· 2 = WSL2（vhdx）** |
| **`State`** | **1** | ★ **1 = 已装 · 8 = 可安装但未装** |
| `Flags` | 15 | 位标志 |

⇒ ★★ **`Version` 是最关键的一格**：**WSL1 是 NTFS 下的文件视图**（可直接按目录取证）；
**WSL2 是单个 `ext4.vhdx`**（必须先做虚拟磁盘解析）⇒ **V-519~521 的离线链不能外推到 WSL1**。

**第 2 层**：`BasePath` 下**只有 1 个文件** `ext4.vhdx`（2,184,183,808 B，`SparseFile = False`）。
⇒ ★★★ **`SparseFile = False` 是高价值判据**：vhdx 里绝大部分是**未分配的 guest 空间（逻辑零）**，
整文件拷贝会**白拷 GB 级零数据** ⇒ 采集时先确认稀疏属性，或改用支持稀疏拷贝的方式。

**第 3 层**：首 16 字节 = `76 68 64 78 66 69 6c 65 …`，ASCII 前 8 字节 **`vhdxfile`**
⇒ ★ **这是 VHDX 规范的 magic，确认是标准 VHDX 而非加密容器**
（★ **订正预判**：「vhdx 是加密卷、需 BitLocker 凭据」**只对启用加密的情况成立**，本机未启用）。

★ **两层文件系统语义**：VHDX 层可作 raw 镜像交给 Sleuth Kit；**ext4 层直接适用本包 ext4 结论**
（`offline-ir-playbook.md` §9.1 / §9.2）。

### 8quater.5 WSL 离线挂载链（全通，含「只读是不是真的」判据 · V-519）

| 步 | 动作 | 实测 |
|---|---|---|
| 1 | 复制 `ext4.vhdx` | 1.45 s，长度一致 |
| 2 | `wsl --mount --vhd <copy> --bare` | ★ **RC=0，且当前会话非管理员** |
| 3 | `wsl -d <distro> -- lsblk` | 出现 `sde` 1T ext4，**UUID 与原件相同** |
| 4 | 普通用户跑 `debugfs -R` | ★ **Permission denied**（非 root 读不了块设备） |
| 5 | `wsl -d <distro> -u root -- …` | ★★ **免密拿到 root**（WSL 特性）⇒ `debugfs`/`dumpe2fs`/`mount` 全部可用 |
| 6 | `mount -o ro,noload /dev/sde /mnt/ir` | 成功，`findmnt` 显示 **`ro,relatime,norecovery`** |

- ★★★ **`mount -o ro,noload` 的只读是「真」的**：挂载前后 `Filesystem state: clean`、**`Mount count` 4→4**、
  **`Last mount time` 不变**；而**原件**正常运行会 **4→5** ⇒ **必须带 `noload`**，否则会 replay journal 改动副本。
- ★★ **`Filesystem state: clean` 不能证明副本一致**：运行态复制（撕裂快照）的 superblock **仍标 `clean`**
  ⇒ 一致性判据应为 **`e2fsck -fn` 过五阶段**。
- ★★ **副本与原件可同时存在**（一个已挂 + 一个未挂）⇒ **不需要停服也能做离线分析**；但**只有 shutdown 后的复制才是一致快照**。
- ★ **运行态也能复制**（`[IO.File]::Open(...,'Open','Read','ReadWrite')` 共享读成功），**但 mtime 随每次操作跳动**
  ⇒ 运行态副本 = **撕裂**，务必记「复制时刻 + 复制方式」。
- ★ **先查 `[boot] systemd=` 这一格**：`systemd=true` ⇒ PID 1 是 systemd、`journalctl --list-boots` 有真实会话
  （这是 WSL 里**唯一的启动时间线证据面**）；未开 systemd 时 `/var/log` 只有 `dpkg.log` / `apt/`，
  **没有 journal、没有 boot 记录** ⇒ 那是**另一种「日志少」的形态**，不是「没发生」。
- ★ **Kali-WSL 的 SSH host key 每次启动重生** ⇒ 不能当稳定标识；跨重启比指纹会得出「换了机器」的**假结论**
  ⇒ 改用 machine-id / 镜像 UUID。
- ★★ **`/mnt/c|d|e` 是 9p(drvfs) 且 `noatime`** ⇒ 从 WSL 读 Windows 文件**不会更新 Linux 侧 atime**，
  而 NTFS atime 默认关闭 ⇒ **两侧都可能「没有访问记录」**。
- ★ 跨侧时间线**不需要**大幅校正（实测偏差约 **0.2 s**，与本机时钟同源）；**但采样窗口要包住**，不能拿两个相隔很久的值相减。
- ★ 工具裁剪：**`blkid` 作普通用户返回空**（改用 `lsblk -o UUID` / `findmnt`）；**`dumpe2fs | grep` 会吃掉错误**
  （非 root 时无输出且被过滤 ⇒ 「完全静默」）⇒ **带管道的判据必须保留 stderr 或另判退出码**；
  **`debugfs -R "lsdel"` = 0**（ext4 上 inode 已回收，别指望 `lsdel`）；**`file` / `strings` 在 Kali-WSL 里缺失**。
- ★ **在线 `wsl -d` 本身会污染**：会话使 journal 新增、`Mount count` +1、vhdx mtime 跳动 ⇒ **取证顺序必须先复制后进入**。

### 8quater.6 副本一致性：返回码恒 0，**唯一判别器是警告文本**（V-520 / V-521）

**压力下运行态 ×3 vs 停机 ×1**（WSL 内 16 MiB 覆写循环 + `sync` 持续 280 s，期间连续 3 轮「复制 → `--bare` 挂载 → `e2fsck -fn`」）：

| 样本 | `e2fsck` RC | 警告文本 | 复制耗时 |
|---|---|---|---|
| 压力下运行态 ×3 | **0 / 0 / 0** | **`skipping journal recovery`** + **`orphan_present`**（3/3） | 933 / 981 / **4754** ms |
| `wsl --shutdown` 后 ×1 | **0** | **无**（Pass 1~5 干净） | 858 ms |

- ★★★ **两份 RC 都是 0** ⇒ **拿返回码判「副本可用」会漏掉「未清挂载」这一整类**；
  **唯一判别器是两条警告文本**；
- ★★ **复制耗时随写入压力波动 5 倍**（933 → 4754 ms）⇒ **采集脚本不能设「固定 2 秒」这类超时**，否则会把慢复制当失败；
- ⇒ **判据定稿**：**「运行态副本 = `skipping journal recovery` + `orphan_present`；停机副本两者皆无」**（3/3 vs 0/1）；
- ★ `--mount --vhd` **不带 `--bare`** ⇒ 自动挂到 **`/mnt/wsl/<去掉分隔符的路径>`** 且 **`rw`**
  ⇒ **取证场景绝不能用**，**一律 `--bare` + 自己 `mount -o ro,noload`**。

### 8quater.7 跨侧痕迹：**读零痕迹、写留时间不留人**（V-520 / V-521）

| 方向 | 动作 | 结果 |
|---|---|---|
| Windows → WSL | 经 `\\wsl$` 读文件 | ★ **Linux 侧 atime 纳秒级不变** |
| WSL → Windows | `cat /mnt/d/…/canary.txt` | ★ **NTFS atime 不变**（**此时 `disablelastaccess = 2`，即 atime 更新是开着的**） |
| WSL → Windows | `echo >> /mnt/d/…/canary2.txt` | **NTFS mtime 更新**，**atime 不变** |
| Windows → WSL | 经 `\\wsl$` 追加一行 | WSL 侧 **mtime/ctime 更新**，**atime 不变** |

- ★★ **不是「atime 策略关了所以没记」，而是 9p 客户端 `noatime` 使读取根本不发 setattr**
  ⇒ **即使系统策略为「启用」，跨侧读取也不更新 atime**
  ⇒ **不能用 atime 证明「某侧读过某文件」**；
- ★★ **写**：两侧文件系统都**只记「何时被改」，都不记「谁改的」**
  ⇒ 要定作者只能靠 auditd/inotify（Linux 默认无）、进程内存、流量、应用层日志。

### 8quater.8 三个假零陷阱（WSL 场景高频 · V-521）

**① `fsutil usn readjournal` 在非管理员下是「拒绝访问」，不是「没有记录」**
非管理员执行报 **`错误 5: 拒绝访问。`**（exit 1，输出仅 1 行）；若写成 `… | Select-String <关键词>`
⇒ **输出空、看起来像「USN 里没有该文件」**（典型**过滤式假零**）。
★ 反差点：**`fsutil usn queryjournal D:` 在同样会话下可以成功** ⇒ **两个命令的权限要求不同**，
不能因为「query 能跑」就以为「read 也能跑」。
⇒ **纪律：读 USN 必须显式判权限**（输出含「拒绝访问」或 exit≠0 ⇒ 先报「不可读」，**不得报「无记录」**）。

**② `fsutil usn readdata <file>` 不能判「谁写过」**
对**刚被写过**的文件执行 ⇒ **`原因: 0x0`、`时间戳: 0x0`（1601/1/1）**。
⇒ 它读的是**文件关联的那条记录**，**不保证反映最近操作** ⇒ 用它判「有没有被写」会得出**反向结论**
（与 `windows-eventlog-forensics.md` §9 的 USN 假零同族）。

**③ `[automount] root=` 可改，旧挂载点会留「空目录残留」—— `test -d` 恒真的陷阱**
改 `root = /mnt/ir` 并重启 ⇒ 挂载点变 `/mnt/ir/c` 等；恢复配置并重启 ⇒ `/mnt/c` 恢复为挂载点，
但 ★★ **`/mnt/ir/c` 目录仍存在、条目数为 0**。
实测三态：`/mnt/c` = `mountpoint` 真 + `test -d` 真 + 有内容；**`/mnt/ir/c` = NOT_MOUNT + `test -d` 仍为真 + 0 条目**。
⇒ ★★★ **`test -d /mnt/c` / `ls /mnt` 看起来完全正常，但可能根本没挂**
（反取证者改 `automount.root` 或 `enabled=false` 后，路径只是空壳）
⇒ **判据：判「有没有挂 Windows 盘」必须用 `mountpoint -q <path>` 或 `findmnt -rno TARGET`**；`ls /mnt` 说明不了挂没挂。

★ **`Get-WindowsOptionalFeature` 非管理员 ⇒「请求的操作需要提升」** ⇒ **WSL1 的启用状态读不到**，
只能用 `wsl --status` 的提示间接判 ⇒ **「读不到」不等于「没启用」**。

---

## 8quinquies. 本节补 §8ter / §8quater 没覆盖的判据（v2.9.25 接线 · V-401~V-411 / V-482~V-567）

> 定位：§8ter 讲**落盘时机与采集顺序**，§8quater 讲**非文件三面**。本节补的是
> 「同一个面，判据的**特异性**与**假阴性方向**」——即「采到了但判错了」这一类。
> 每条都给出**现场会看到的错结论**，因为这一层几乎全是被错结论坑出来的。

### A. 执行痕迹：增量、缺口与 API 假零

**Prefetch 的判据是「冷命令增量」，不是「文件存在」。** 只要程序跑过就有 `.pf`，
所以「有 Prefetch」证明不了「是攻击者跑的」。正确判据是**同一命令在两次冷启动之间的
执行计数增量**（V-401）。★ 前提是判「冷」：命中内存缓存或系统预热时计数不涨，
此时「没涨」是假零，不是「没运行」。

**AmCache 有缺口，USN 默认是开的。** AmCache 覆盖不到所有可执行入口，「AmCache 里没有」
不能推「没执行过」（V-406）；同一轮实测确认 **USN Journal 在 Win10 18363 默认启用**,
所以「没有 USN 记录」在现场是**异常信号**，值得追为什么没有。

**USN 的时间戳要用 journal 流读，不能用 `readdata` 的返回值。** `readdata` 返回 0 是
**API 层的假零**，journal 流里的时间戳完全可用（V-539）。这一条与 §三bis 的「离线 USN
时间戳是 UTC」配套用：**在线读 journal 流，离线才走 `icat`，两边都要做时区换算**。

**WSL 写宿主 NTFS 会进 USN。** 攻击者从 WSL 侧落地文件**不构成规避**（V-559）。
但注意权限面：**非管理员能读文件级 USN，读不到 journal 流** —— 用非管理员账号跑采集脚本，
拿到的是「部分可见」，不能当全量基线（同 V-559）。

**Thumbcache 的价值在「看过什么图」，且活体采集会撞文件锁。** 缩略图缓存按尺寸分库，
取证价值是还原「打开过哪些图片/文档预览」；活体采集时库文件被 Explorer 占用是**常态**,
不是「文件坏了」（V-482）。⇒ 采集顺序上它应该排在**卷影或离线**路径，而不是硬刚活体。

**`Windows.edb` 离线可读，但换工具。** `esedbexport` 在 record value 309 处失败是
**工具边界**，不是文件损坏；换 `dissect.esedb` 能正常读出文件名/路径/时间戳（V-560）。
★ 与 V-517「搜索索引表为空是工具导不出」是同一类：**导出失败先怀疑导出器**。

**Run Key 判据必须落到「键值级」。** `HKCU\...\Run` 本身几乎每台机器都非空，报「该键存在」
等于没报。真判据是**逐个值的名称 + 数据**归因：同一个 `Run` 下合法项与后门项混在一起，
只有值级比对才能分开（V-404）。⇒ 采集脚本输出必须是 `(键路径, 值名, 数据, 写入时间)` 四元组。

### B. 浏览器痕迹：三层判据与一个路径陷阱

**Edge 痕迹按「库 → 表 → 时间字段」三层判**（V-409）：只看文件存在 ⇒ 结论过粗；
只看浏览历史表 ⇒ 漏下载与表单面。**无痕模式不是「零痕迹」**（V-410）：进程与策略面仍有
可见残留，且**企业策略下 `urls=0` 可能只是采样时机不对**——库还没落盘就采了。
⇒ 「查到 0 条」先分清是**无痕**、**策略禁用**还是**采早了**。

**`$env:ProgramFiles(x86)` 在 PowerShell 里会被解析坏。** 这个变量名带括号，
直接拼路径会得到空值或截断 ⇒ 判据指向不存在的目录，然后得出「无该软件」的错结论（V-411）。
用 `${env:ProgramFiles(x86)}` 或者读注册表。★ V-411 本身就是一次**误诊纠错记录**：
先怀疑判据、再怀疑环境，最后才是「没有」。

### C. 防护面：三个「看似未启用」与一个「报错方向反了」

**Defender：`RT 关闭` ≠ `检测能力关闭`**（V-405）。按需扫描判据链在 RT 关闭环境下**仍成立**,
所以不能因为实时保护关着就宣布「这台机器没有检测能力」。补强一条：**RTP 开启时下行即拦截**,
落盘都拦掉了 ⇒ 事后查不到落盘痕迹是**正常的**，别判成「没投递」（V-485）。★ V-485 还订正了
开关参数名，参数写错会静默不生效。

**CFA（受控文件夹访问）拦截后报的是「找不到文件」，不是「拒绝访问」**（V-563）。
按错误码判拦截会漏判，必须按**目标是否落在受保护目录 + 进程是否在允许列表**判；
允许列表匹配的是**完整进程路径**，同名不同路径不生效。

**Credential Guard 先判 SKU**（V-567）。`SecurityServicesRunning=0` 在专业版上不是
「未启用」，而是**硬件/版本层面不可能启用** ⇒ 报「CG 未开」时必须带上 SKU 结论，
否则整改建议是错的。

### D. 句柄与文件锁：两个方向的假阴性

**「枚举不到持有者」多数是权限不足，不是没人持有。** 无 `SeDebugPrivilege` 时,
系统句柄枚举对高权限进程**结构性不可见** ⇒ 「找不到持有者」是**权限假阴性**（V-500）。
⇒ 判「文件没被占用」之前，先确认当前令牌有没有调试特权。

**「独占打开失败」也不能推「被占用」。** 共享模式兼容性会让一个**允许共享读**的持有者
导致独占请求失败 —— 这是 API 语义，不是占用（V-501）。两个方向一起记：
**枚举不到 ≠ 没人持有；独占失败 ≠ 被占用**。这一对是活体采集误判的主要来源。

### E. PowerShell 策略：键路径与配置向量的两处版本边界

**PS7 的策略键与 PS5.1 分离，`UseWindowsPowerShellPolicySetting` 有精确键位**（V-433）。
把它当「同一个键」判会得出相反的结论；V-433 同时**推翻了「7.2 起才变更键路径」**这一说法,
版本边界按它给的实测结论走。

**`PowerShellPolicies` 的 schema 有陷阱**：写进去不等于生效，要看**配置文件启用向量**（V-434）。
V-434 给的是**反证实验**设计——先构造一个「必须不生效」的配置，确认判据有区分力,
再去判生产机。★ 这与「判据不命中先怀疑判据」是同一条纪律的落地方式。

---

## 8sexies. 辅助功能替换型后门（sethc 类）：常规巡检必空，只能单独走一条链（✅ 实测 2026-10-23 · Server 2008 R2 真机靶场 · V-678 / V-680~V-683）

> **场景**：九类持久化面**全部为空**，但机器确实被留了后门。
> 这类后门不改配置、不加服务、不落 Run 键 —— 它只把 `System32` 里一个**微软签名的二进制换掉**。
> 用常规清单查，**结论一定是"干净"**；这节就是补那条唯一的链。

### 8sexies.1 为什么常规巡检看不见它（本例：12 类面全空，只有一处命中）

| 常规面 | 本例实测 | 判据 |
|---|---|---|
| 服务（7045） | System 日志无 7045 | V-415 |
| 计划任务 | `System32\Tasks` 2023 年后 **0 个文件** | V-499 |
| Run / RunOnce（5 处） | HKLM、HKLM-RunOnce、Wow6432Node、HKCU、HKCU-RunOnce **全空** | V-413 |
| 启动目录 | 全局与用户级仅 `desktop.ini` | V-419 |
| WMI 订阅 | 仅 4 条系统默认（SCM Event Log Filter/Consumer、BVTFilter/BVTConsumer） | V-414 |
| Winlogon `Shell` / `Userinit` | 原值 | V-413 |
| Session Manager | `BootExecute` 原值、无 `PendingFileRenameOperations`、无 `AppCertDlls` | —— |
| LSA 包 | `Security Packages` 6 项、`Authentication Packages=msv1_0` 均原值 | —— |
| IFEO 劫持 | 相关子键**不存在** | V-416 |
| 无障碍 ATs 注册 | 18 个 AT 项的 `Terminal` **全部为空** | 8sexies.5 |
| 隐藏 / 克隆账户 | 仅 `Administrator(500)` / `Guest(501)` | V-425 |
| 驱动 / sys | 无新增 | V-421 |
| **`System32\sethc.exe` 被替换** | **命中（唯一）** | **本节** |

★ 结论：**只要它不改任何注册表配置，上面 12 行就全是"干净"的**。这不是巡检做错了，是清单缺少这一面。

### 8sexies.2 判定链：四步，缺一步都可能得出反结论

| 步 | 动作 | 为什么不能省 |
|---|---|---|
| ① | **哈希 ＋ 签名 ＋ 大小** 与**同 build** 基线对照 | 快速筛；签名/大小异常是强信号，但正常也不能排除（攻击者可精确控制大小） |
| ② | **`sfc /verifyfile=<全路径>`** | ★ **权威判据**：与组件存储（`winsxs`）比对，攻击者改不动 `winsxs` 里的正本 |
| ③ | **时间戳组合**（`Created` vs `MTime`） | 低质量伪造会把 `MTime` 留在当天（V-680） |
| ④ | **双源交叉**（UserAssist / MUICache 的末次执行） | 文件时间可改，注册表里的执行记录通常不动（V-681 / V-682） |

**本例实测**：

```
① 5,859,930 B（原版 279,040 B）/ 无厂商信息 / 无签名 / MD5 58A3FF82A1AFF927809C529EB1385DA1
② sfc /verifyfile=C:\Windows\System32\sethc.exe
   → Windows 资源保护发现了完整性冲突。
③ Created 2010-11-21 11:24:10（= 2008R2 系统盘基线） / MTime 2024-05-06 15:33:41  ← 只克隆了 Created
④ UserAssist: Desktop\shift后门.exe  run=5  last=15:33:51   ← 与 ③ 差 10 秒，互相印证
```

### 8sexies.3 哈希比对的第一个陷阱：跨 build 假阳性

`sethc.exe` 在**不同 Service Pack / 不同 build** 上哈希本来就不同。**拿网上查到的"原版哈希"对照，必然误报。**

正确基线来源（按可靠性排序）：

1. **同版本、同补丁级别、同架构**的另一台健康机上 `C:\Windows\winsxs\` 里的副本（本例即从此恢复）；
2. 安装介质 `install.wim` / `sources\` 中的原始文件；
3. 组件存储里的 `winsxs\x86_microsoft-windows-…\sethc.exe`（**同一台机器上就有正本** —— 这是最方便的基线，
   因为攻击者通常只替换 `System32` 的活跃副本，`winsxs` 是硬链接仓库，但不一定被同步改）。

★ **不要**用"文件大小异常"当通用判据 —— 本例大小确实异常，但攻击者可以 padding 到原大小；**`sfc` 才是权威**。

### 8sexies.4 复原与验收：三条硬判据，缺一不算完成

```powershell
# 1) 先备证据（不是先删！后门样本本身就是证据）
New-Item -ItemType Directory -Path C:\Evidence_IR -Force | Out-Null
Copy-Item C:\Windows\System32\sethc.exe C:\Evidence_IR\sethc.exe.backdoor.bak

# 2) 从组件存储取正本覆盖（PS 2.0 兼容写法：无 -Directory）
$src = Get-ChildItem C:\Windows\winsxs -Recurse -Filter sethc.exe -ErrorAction SilentlyContinue |
       Where-Object { $_.FullName -like '*microsoft-windows-*' } | Select-Object -First 1
Copy-Item $src.FullName C:\Windows\System32\sethc.exe -Force

# 3) 验收（三条都要过）
sfc /verifyfile=C:\Windows\System32\sethc.exe      # 期望：未找到任何完整性冲突
(Get-AuthenticodeSignature C:\Windows\System32\sethc.exe).Status   # 期望：Valid
(Get-Item C:\Windows\System32\sethc.exe).Length    # 期望：与基线一致（本例 279,040）
```

★ **验收的第三条是实测**：在**登录界面**连按 5 次 Shift，确认**不再弹出命令行**。
只验文件不验行为，等于只验了一半 —— 后门的判据是"能在登录界面拿到 SYSTEM"，不是"文件像不像"。

**本例复原结果**：279,040 B / MD5 `3BCB70DA9B5A2011E01E35ED29A3F3F3` / Microsoft Corporation / 6.1.7601.17514 /
`sfc` 无冲突（处置前为"发现完整性冲突"）。

### 8sexies.5 同类面：别只查 `sethc`（一个都不能漏）

| 面 | 位置 | 说明 |
|---|---|---|
| **辅助功能可执行文件** | `System32\` 下 `sethc.exe`（连按 5 次 Shift）、`osk.exe`、`utilman.exe`（Win+U）、`magnify.exe`、`narrator.exe`、`displayswitch.exe`、`AtBroker.exe` | ★ 登录界面即可触发 ⇒ **无需凭据的"物理接触等价"后门** |
| **IFEO 劫持** | `HKLM\…\Image File Execution Options\<同名>` 的 `Debugger` | 不改文件也能劫持；★ **不要对真实 `sethc` 做 IFEO 测试**（见 §4.3 警告） |
| **ATs 注册** | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\<名称>\Terminal` | 值为空 = 原状；非空要逐个核对 |
| **替换范围不止这 7 个** | 建议整目录扫描：`System32` / `SysWOW64` / `drivers` 下**修改时间落在入侵窗口内**的 `exe/dll/sys` | 本例处置后扫描 **5 个目录全部 0 命中**（sethc 已复原、MTime 回到 2010） |

### 8sexies.6 采集片段（★ Server 2008 R2 默认 PowerShell 2.0：无 `Get-FileHash` / `-Raw` / `-Directory`）

```powershell
# PS 2.0 兼容：MD5 走 .NET，签名走 Get-AuthenticodeSignature（2.0 可用）
$names = @('sethc.exe','osk.exe','utilman.exe','magnify.exe','narrator.exe','displayswitch.exe','AtBroker.exe')
foreach ($n in $names) {
  $p = Join-Path $env:SystemRoot ('System32\' + $n)
  if (-not (Test-Path $p)) { '{0}`tMISSING' -f $n; continue }
  $fi  = Get-Item $p
  $fs  = [System.IO.File]::OpenRead($p)
  $md5 = New-Object System.Security.Cryptography.MD5CryptoServiceProvider
  $hex = (($md5.ComputeHash($fs)) | ForEach-Object { $_.ToString('x2') }) -join ''
  $fs.Close()
  '{0}`t{1}`t{2}`t{3}`t{4}' -f $n, $fi.Length, $hex.ToUpper(),
      (Get-AuthenticodeSignature $p).Status, $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
}
```

★ 三条写脚本纪律（PS 2.0 上真实踩过）：
1. **不用 `Get-FileHash`**（PS 3.0+ 才有）→ 走 `MD5CryptoServiceProvider`；
2. **不用 `-Raw`、`-Directory`、`Get-CimInstance`**（3.0+）→ 用 `Get-Content` 拼接、`Where-Object { $_.PSIsContainer }`、`Get-WmiObject`；
3. ★ **变量名大小写不敏感**：`$L` 与 `foreach ($l in …)` 会**互相覆盖**且不报错 ⇒ 采集脚本里给每个变量唯一名字。

### 8sexies.7 边界

1. **`sfc /verifyfile` 读的是本机组件的正本** —— 若攻击者连 `winsxs` 一起替换（罕见但可能），`sfc` 会"通过"；
   此时只能靠**同介质外部基线**比对；
2. **注册表执行记录可被离线改**（`reg load` + 直接编辑），双源交叉只提高成本，不构成免疫；
3. 修复 `sethc` 不等于清除入口 —— 攻击者用 Administrator 直接写 `System32`，说明**账户已被拿到**，
   必须同时改口令、查横向、查同网段其他主机（A247）；
4. 若审核策略未开（本例 4688 / 4104 全无），**命令序列不可还原**，报告须如实写"不可还原"而不是推测。

---

## 8septies. 单文件三合一挖矿载荷：四重持久化 ＋ 路径伪装 ＋ 第二层守护（✅ 实测 2026-10-23 · Win Server 2016 · V-691）

**场景**：常规巡检在 `HKCU\Run` 看到一条指向
`%APPDATA%\Microsoft\Windows\Update\sysguard.exe` 的启动项 —— 路径伪装成系统更新目录，
文件名听起来像杀毒/安全组件。这类载荷常常**一个 PE 干完所有事**：安装器 + 守护 + 矿机。

### 8septies.1 判「几重持久化」：本例四处，删一处不解决

| # | 面 | 键 / 名称 | 备注 |
|---|---|---|---|
| 1 | `HKLM\...\Run` | `WindowsUpdateHelper`（示例名） | 机器级，需管理员 |
| 2 | `HKCU\...\Run` | 同名 | ★ 与 1 常**同名不同 hive**，只删一个会复活 |
| 3 | 计划任务 | `\Microsoft\Windows\Update\UpdateTask` | 挂在**系统任务路径**下，肉眼扫任务列表容易漏 |
| 4 | 服务 | `WindowsUpdateHelperSvc` → 同上 exe | LocalSystem，未签名 |

★ 判据沿用 **V-647**：**成类扫**，发现一处不等于收工。本例若只删 Run 键，
服务启动后会把其余三处**重新写回**。

### 8septies.2 同哈希不同名：不是两个样本

`sysguard.exe` 与 `sysupdate.exe` **MD5 完全相同**、大小相同、均未签名。
这不是「两个载荷」，而是同一文件的冗余投放（一个当服务宿主，一个当计划任务目标）。
处置时按**一份载荷 + 多个引用点**处理：删文件前必须先摘掉所有引用点。

### 8septies.3 路径伪装的三个判据

1. ★ **目录存在但「不属于任何组件」**：`%APPDATA%\Microsoft\Windows\Update` 不是 Windows 的真实更新目录
   （真实的是 `C:\Windows\SoftwareDistribution`、`C:\Windows\WinSxS`）；
2. ★ **未签名 + 用户目录 + 自建服务** 三者同现 ⇒ 高危（单独任一项都不够）；
3. ★ **目录内文件构成**：`config.json`（矿池/钱包/扫描间隔）+ `*.log`（自身埋点）+ 两个同哈希 exe
   ⇒ 这是**独立运行的程序**，不是系统组件。

### 8septies.4 「已落地 / 已执行 / 已达成目的」三态必须分开

本例挖矿**从未成功**：日志里整年都是 `connect failed`（矿池地址解析不了），一条成功份额都没有。
但 `guard start (pid=...)` 周期行、`config.json`、服务与任务全在。

| 状态 | 本例 | 证据 |
|---|---|---|
| 已落地 | ✅ | 文件 + 哈希 + `Created` 时间 |
| 已执行 | ✅ | 埋点日志周期行、进程在跑、服务 Running |
| 已达成目的 | ❌ | 无成功份额、无出网连接 |

★ **把「没挖到币」写成「攻击未成功」是定性错误**；反过来把「有日志」当「有获利」也是。
报告按三态分栏写。

### 8septies.5 第二层守护：不起眼、无网络特征、更该看导入表

同批还有第二个服务 `SysDiagSvc` → `mdscore.exe`（同样未签名、同样在用户目录）。
它**无任何网络导入**（不含 `ws2_32`/`wininet`/`winhttp`），静态字符串几乎没有可读业务线索，
但导入表里有 **进程枚举（`CreateToolhelp32Snapshot`/`Process32First`）+ `CreateProcess` + 服务控制**。

⇒ 判据：**无网络能力的载荷，用「进程枚举 + 拉起进程 + 服务控制」三件套定性为守护/看门狗**，
不要因为「它不外联」就判低危甚至跳过。

### 8septies.6 处置顺序（本例实际执行的）

1. 存档：两个 exe + `config.json` + 日志 → 独立目录并算哈希；
2. **停服务 → 删服务**（`sc delete`，两个都要）；
3. 结束进程（守护与矿机是父子分离，**先停服务再杀**，否则重拉）；
4. 删计划任务（`\Microsoft\Windows\Update\` 下的那条）；
5. 删 HKLM + HKCU 两个 Run 键；
6. 删目录与 `mdscore.exe`；
7. **清空 Defender 排除项**（本例安装器第一动作是 `-ExclusionPath C:\`，见 `windows-ir-automation.md` §2bis.1）；
8. 延迟复核（≥ 3 分钟）：进程 0、`sc query` 返回 `1060`、目录/文件不存在、Run 键仅剩系统项、无矿池端口外联。

### 8septies.7 边界

1. 「`%APPDATA%\Microsoft\Windows\<任意名>`」是**高频伪装位**，但部分合法软件（如某些更新器）也用；
   判据是**签名 + 目录内文件构成 + 是否自建服务**，不是路径本身；
2. 矿池域名可能已失效（本例即如此）—— **域名解析失败不影响「已执行」的定性**；
3. 若矿工进程被 AV 杀掉而服务仍在，属 **V-658** 的「杀了等于没杀」，处置必须先停服务。

## 8octies. BYOVD 驱动服务 · 隐藏账户 · 扫描器与隧道（✅ 实测 2026-10-23 · Server 2019 · V-699~V-701）

本节补 §8sexies（辅助功能替换）与 §8septies（单文件矿机）之外的三个面：
**内核驱动提权留下的服务残骸**、**`$` 结尾隐藏账户**、**fscan ＋ frpc 的四个落点**。

### 8octies.1 BYOVD：痕迹在注册表，不在文件（V-699）

本例两枚随机名内核驱动服务 `reepidyp`、`aoxfflvv`，7045 分别落在 `11:24:30` 与 `11:47:23`：

```
HKLM\SYSTEM\CurrentControlSet\Services\aoxfflvv
    ImagePath = \??\C:\...\aoxfflvv.sys     ← 文件已不存在
    Type      = 1 (kernel driver)
```

- ★★★ **只查文件 100% 漏**（`.sys` 已删，目录无残留）；只查「非微软签名服务」也会漏（服务名随机、不在黑名单）；
- **判据组合**：服务名无意义（8 位小写随机）＋ `Type=1` ＋ `ImagePath` 指向用户可写目录 ＋ **文件缺失**；
- ★ 文件缺失反过来是**「已加载过」的旁证**（加载后才删），但**不能**据此认定提权成功 —— 需 7036/7045 与后续高权操作衔接；
- 处置：**删键不删文件等于没删**；已加载的驱动须重启后再验；样本缺失时走 `$MFT`/USN 恢复（见 §8quinquies 的磁盘面）。

### 8octies.2 隐藏账户三判据（V-700）

| 判据 | 本例值 | 为什么单看一项会错 |
|---|---|---|
| 名称形态 | `$system`（`$` 结尾） | 只用 `net user` 看不到；但正常服务账户也可能带 `$` |
| **创建者身份** | Subject = `<TARGET_HOST>$`（机器账户），Logon ID `0x3E7` | 人建账户 Subject 是人；**机器账户建号 ≈ 已有 SYSTEM 级代码执行** |
| **事件节奏** | 4720 @ `13:26:43` → 4732 @ `13:26:55` | 12 秒内「建号 + 入 Administrators」是脚本，人工做不到 |

- 后续：`13:32:16` RDP 登录（TS1149，源 = 操作机），HOME `C:\Users\$system`；
- ★★ 与 A213 配合：`net user` / `Get-LocalUser` / 注册表 `SAM\...\Users\Names` **三面互校**，
  任一面都可能因 `$` 命名或权限返回空（**单面为空不等于不存在**）。

### 8octies.3 fscan ＋ frpc 的四个落点（V-701）

| # | 落点 | 本例证据 | 漏掉的后果 |
|---|---|---|---|
| 1 | 工具本体 | `Downloads\fscan.exe`（`CF903E4A…`）、`frpc.exe`（`9CA6D349…`） | 无法取样/无法封 hash |
| 2 | **产物** | `result.txt`（扫 `<网段>/24`，点名 `x.x.x.2` 的 `22`/`8848`） | 不知道「扫到了什么」 |
| 3 | **配置** | `frpc.toml`：`serverAddr = x.x.x.3:7000`、`socks5` `1080` | 不知道隧道通往哪、怎么用 |
| 4 | **打开痕迹** | Recent ＋ JumpList 双证「`$system` 打开过 `frpc.toml`」 | 不知道**谁**在用隧道 |

- ★★★ 「**没有横向**」这个结论必须**四落点全空**才能下；只查进程/连接（早已结束）必然空；
- ★★ 第 4 落点是唯一能回答「操作者是隐藏账户还是正常账户」的落点，直接决定「外部人员 vs 本机计划任务」；
- ★ `frpc.toml` 是**下一跳地址簿**：拿到即得落地 IP ＋ 代理端口，比流量推断硬。

> 双机账本与 Windows→Linux 的衔接见 `multi-host-lateral-ledger.md` §二。

## 9. 处置顺序（持久化专项）

1. **先固定证据**：`ir_persist_collect.ps1` 输出 + `Export-ScheduledTask` 全量 XML + 相关注册表键导出。**在删除任何东西之前**
2. 对每个 `HIGH` 档项，取文件哈希 + Sysmon EID 11 的首次出现时间，作为**落地时间**
3. 用 EID 1 的命令行 + EID 3/22 的网络连接，还原**植入路径与 C2**
4. 清除顺序：**先切断触发条件（禁用任务/服务），再删对象，最后删落地文件** —— 反过来会让 EID 11/23 时间戳失去关联
5. **清理后必须复验**：重跑采集脚本比对基线 + 查孤儿任务 + 查 WMI 订阅对象数是否回到基线
6. 半清理会留下孤儿任务与"删除挂起"的服务键 —— 这正是第 4.1 节判据要抓的

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A2** → 全文 · **A39** → V-248 / V-254 / V-280 / V-281 / V-282 / V-286 · **A40** → V-281
- **A41** → V-401 / V-404 · **A42** → V-405 / V-406 · **A43** → V-409
- **A44** → V-409 / V-410 · **A45** → V-401 / V-409 / V-410 / V-411 · **A47** → V-413
- **A48** → V-414 · **A49** → V-415 · **A50** → V-416
- **A51** → V-417 · **A52** → V-418 · **A53** → V-419
- **A54** → V-420 · **A55** → V-421 · **A67** → V-433
- **A68** → V-434 · **A86** → V-452 / V-453 · **A87** → V-454
- **A88** → V-455 · **A89** → V-456 · **A90** → V-457
- **A92** → V-459 · **A93** → V-460 · **A94** → V-461
- **A95** → V-462 · **A96** → V-463 · **A97** → V-464
- **A99** → V-466 · **A100** → V-467 · **A115** → V-482
- **A118** → V-405 / V-485 · **A132** → V-499 · **A133** → V-500
- **A134** → V-501 · **A139** → V-401 / V-511 · **A140** → V-500 / V-512
- **A141** → V-512 / V-513 · **A142** → V-514 / V-519 · **A143** → V-515
- **A145** → V-560 · **A146** → V-518 · **A147** → V-519 / V-520
- **A148** → V-520 / V-521 · **A149** → V-520 / V-521 · **A150** → V-499 / V-512 / V-518 / V-525
- **A153** → V-525 · **A167** → V-539 · **A171** → V-559
- **A172** → V-560 · **A175** → V-563 · **A179** → V-567
- **A240** → V-251 / V-401
- **A250** → V-690 V-692 V-693 V-691

