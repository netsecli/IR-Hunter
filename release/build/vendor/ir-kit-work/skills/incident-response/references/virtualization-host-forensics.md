> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 虚拟化宿主侧取证（VMware Workstation · 真机实测）

### 分节引用（v2.6.0 补登）

| 本文小节 | 全局编号 | 依据 |
|---|---|---|
| §1 为什么宿主侧必须单列 · §2 宿主侧落点全景 | **V-74** | 「虚拟化宿主侧取证：把视角从客机内抬到宿主」—— 表 A A27 的判据列已引用 |
| §3 宿主↔客机通道 · §4 观测点与逃逸对照 · §5 快照滥用全链 | **未逐条并入** | 表 A 只引到 V-74 这条**域级**判据；本节细分结论尚无独立编号 |

⇒ 引用 §3~§5 的具体数值时，须注明"本文档内实测，未入基线"。


> **★★ 判据溯源（v2.4.0 审计补登）**
> - 能力收口：表 A **A27**（`capability-boundaries.md`）；
> - 全局判据编号：已并入全局基线的部分：**V-74**（见表 A A27 的判据列）；**其余结论未逐条并入**；
> - 本文含 **26** 处「实测」表述。⇒ **引用本文结论时不得自行编造 V 编号**；需要编号支撑时，先跑 `scripts/prework_gate.py` 查重，再补测入 `field-verified-baseline.md`。


> **适用与范围（先读）**
>
> | 项 | 状态 |
> |---|---|
> | **已实测** | **VMware Workstation**（Windows 宿主、本地 `.vmx`/`.vmdk`/`.vmsd` 文件式虚拟化） |
> | **未覆盖** | **ESXi / vCenter**（远程管理面、`hostd`/`vpxa`、VMFS）、**Hyper-V**（VHDX / WMI 管理面）、**KVM/QEMU**（libvirt、qcow2 链）、**Proxmox** |
> | **为什么值得单列** | 本能力包**全部 AD / Linux 攻击实测都在虚拟机上完成**，但此前**取证视角始终停留在客机内** ⇒ 对「宿主侧」结构性盲（见 §1） |
>
> ★★ **不得跨平台外推**：本文件的所有文件格式、日志字段、CLI 均**只在 VMware Workstation 上实测**过。
> ESXi 的 `.vmsd`/快照语义**不同**、Hyper-V 无 `.vmx`、KVM 用 `qcow2 backing file`。
> 引用本文件时必须同时给出平台限定。

---

## 1. ★★★ 为什么宿主侧必须单列：共内核 vs 跨边界

| | 容器逃逸（namespace/cgroup） | **VM 逃逸（hypervisor）** |
|---|---|---|
| 与宿主的关系 | **共内核** | **独立内核** |
| 逃逸判据的**观测位置** | ★ **客机（容器）内即可判**（如 CVE-2024-21626 的 `cwd` 相对向上穿越 + `.dockerenv` 标志） | ★★★ **客机内不可判** —— 客机与宿主不共内核，客机内没有任何 API 能观测 hypervisor 边界 |
| 本包既有覆盖 | 已覆盖（见 `kylin-kysec-and-cloudnative-forensics.md` §十一） | **本文件补齐** |

⇒ **「宿主侧从未覆盖」不是遗漏，是结构性缺口**：**容器逃逸能在客机内检出；VM 逃逸只能在宿主侧检出。**

---

## 2. 宿主侧落点全景（8 类）

| # | 落点 | 关键内容 | 时效 |
|---|---|---|---|
| 1 | **逐机 `vmware.log`** | ★★ **快照全生命周期**（见 §5）· VIX/PowerOn/Revert · `HGFSPublish` · `GuestRpc` vsock · 滚动 **4 代**（`vmware.log` + `-0/-1/-2`） | ★ **重启 5 次即挤出窗口** |
| 2 | **`.vmx`** | 客机名片：`displayName`（★ 实测 `Windows10-140` = **主机名+IP 尾号**的资产命名约定）· `createDate`（Unix 微秒）· 磁盘挂载层 · `checkpoint.vmState` · 通道开关（§3） | 持久 |
| 3 | **`.vmsd`** | 快照树：`displayName` · `createTimeHigh/Low` · `parent` 链 · **★ `lastUID`（删快照后唯一残留）** | 持久 |
| 4 | **`.vmdk` 描述符** | `CID` / `parentCID` / `parentFileNameHint` / `encoding`（★ 中文环境为 **GBK**） | 持久 |
| 5 | **`<uuid>.vmem`** | ★★ **运行中 VM 的完整内存镜像**（实测域控 17.2 GB / win10 8 GB） | ★★ **关机即失** |
| 6 | **`<快照名>.vmsn` / `<快照名>.vmem`** | 快照状态（★ **KB 级**）与快照内存（★ **GB 级，独立文件**） | 快照在即在 |
| 7 | **`%TEMP%\vmware-admin\`** | `vmware-vix-<pid>.log` = **vmrun 调用账本**（首行写死 `Log for Vix pid=…`、进程名 `vmrun.exe`）· `vmware-ui-*.log` = GUI | ★★ **实测仅约 2 天** |
| 8 | **`%APPDATA%\VMware\inventory.vmls`** · **`vmnetdhcp.leases`** | VM 清单 · 网段 IP/MAC/hostname 历史 | 持久 |

> ★ **1 与 5 是本层独有的"金矿"**：客机内无法自证内存；宿主侧 `<uuid>.vmem` 可直接做内存取证（**关机即失，须第一时间固定**）。

---

## 3. 宿主↔客机通道判据（D）

### 3.1 ★★★ 「驱动已装」≠「共享已开」（**成对实测：0 → 1 → 0**）

| 检查源 | 判什么 | 时效 |
|---|---|---|
| **`vmware.log` 的 `HGFSPublish: publishing N shares`** | ★★★ **共享数的运行态权威自证**（**N ≥ 1 = 实际启用**） | **每次 power on 打印一次** ⇒ 配置层改动**要重启才反映** |
| **`vmware.log` 的 `HgfsChannelActivateChannel: HGFS [backdoor] / [vmci] channel ACTIVATED`** | ★★ **通道激活**（**仅 N ≥ 1 时出现**；关机时对应 `DEACTIVATED`） | 启用时 |
| **`vmware.log` 的 `ConfigDB: Setting sharedFolderN.*`** | ★★★ **加/改共享的「时刻」与「内容」**（逐键：`hostPath` / `guestName` / `readAccess` / `writeAccess`） | **添加时立即**（**VM 运行中亦记**） |
| **`.vmx` 的 `sharedFolderN.*`** | 配置层（**`addSharedFolder` 会立即写入**） | 立即 |
| **`.vmxf` 的 `tools-manifest`**（`hgfsclient` / `hgfs_driver_*` = `installed="TRUE"`） | ⚠️ **仅表示驱动就位、通道随时可开** —— **不等于已开** | — |

**★★★ 成对实测（2026-09-30，win10 受控）**：

| 时刻 | `HGFSPublish` | 动作 |
|---|---|---|
| 03:56 / 04:15 | **0** / **0** | 基线（未配共享） |
| **04:16:28** | ★ **1** | `addSharedFolder` + **重启** ⇒ **阳性 ✓**（"该亮时能亮"） |
| **04:17:52** | ★ **0** | `removeSharedFolder` + **重启** ⇒ **回到阴性 ✓**（"该灭时能灭"） |

**阴性基线**：9 台 VM × 4 代日志 = **36/36 `publishing 0 shares`**（`preferences.ini` 亦无共享键）；
而 win10 / 域控的 `.vmxf` **确有 `hgfsclient installed="TRUE"`** ⇒ **能力具备、仅差一行配置**。
★ 加共享时实测 `ConfigDB: Setting sharedFolder0.hostPath = "D:\_hgfs_probe"` 等 **8 行逐键入库**，
并出现 `HgfsChannelActivateChannel: HGFS [backdoor] channel ACTIVATED` + `[vmci] channel ACTIVATED`，
重启后 `Guest: Driver=vmhgfs, Version=11.0.49.0` ⇒ **客机侧驱动实际挂载**。

**★★★ `removeSharedFolder` 不清 `.vmx`（实测）**：
调用后 `sharedFolder0.present / .enabled / .hostPath / .guestName` **全部保留**，
**唯一变化是 `sharedFolder.maxNum: "1" → "0"`**。
⇒ ★★★ **`sharedFolder.maxNum = "0"` 而 `sharedFolder0.hostPath` 仍在 ⇒ 「曾配过共享、后被禁用」的残留痕迹**
（与快照的 `.vmsd` `lastUID` **同理：单调式残留，删不干净**）。
★ 且**下次启动仍会打印 `DICT sharedFolder0.*` 8 行** ⇒ **配置层痕迹在运行日志里持续可见**。

**★★ 「配置层」与「运行态」是两个口径**：
`addSharedFolder` **立即写 `.vmx`**，而 `HGFSPublish` **要下次 power on 才反映**（实测 runtime 调用后事件数 **4→4 不变**）
⇒ 判"共享是否启用"必须**说清口径**；**二者不一致时以 `HGFSPublish`（运行态）为准**。

### 3.2 通道开关与隔离加固（`.vmx` 实测）

| 键 | 实测 | 含义 |
|---|---|---|
| `vmci0.present` | **`TRUE` × 9/9** | ★ **VMCI 通道全部启用**（宿主↔客机 IPC，**比 HGFS 更隐蔽**） |
| `vmci0.unrestricted` | 未出现（默认受限） | 默认仅受管端点 |
| **`isolation.tools.*`** | ★★ **全部未出现** | ★ **未做任何隔离加固** ⇒ 全部 guest→host 操作（`CopyFileFromGuestToHost` / `RunProgramInGuest` …）**均可被调用** |
| `mks.enableCopyPaste` / `enableDragAndDrop` | 未出现（取默认） | ⚠️ 默认值未确认（见 §8 遗留） |
| `serial0` / `parallel0` / `floppy0` | 未配置 / `FALSE` | 无串并口、无软驱 |

### 3.3 ★★ 交叉印证：`vmware.log` 的 vsock 连接数 = 该客机是否运行 VMware Tools

实测：**CentOS7 与 麒麟V10 的 4 代日志 vsock 连接数恒为 0**，其余机 1–12。
两者与「2026-09-29 实测 `vmrun stop soft` 失败：**VMware Tools are not running**」**完全一致**。

> **判据**：**宿主侧 `vmware.log` 中 vsock 连接数恒 0 ⇒ 该客机未运行 VMware Tools**（宿主侧独立判据，**客机内不可伪造**）。
> ★ **边界**：`vsock=0` **不等于**「未被攻陷」—— 它只说明**该通道**未通（SSH 等网络手段照样可用）。

### 3.4 ★ 判据：`checkToolsState` 的 `installed` **不可作为"Tools 就绪"**

实测：`vmrun checkToolsState` **1 秒**返回 `installed`（只读 `.vmxf` manifest）；
而真命令 `listProcessesInGuest` 要 **20 秒**才成功。
⇒ **判断"能否对客机下发命令"必须用真命令探测，不能用 `checkToolsState`。**

---

## 4. 宿主侧观测点与「逃逸」对照（C）

### 4.1 宿主侧独有（客机内**看不见**）

| 观测点 | 逃逸/滥用时的信号 |
|---|---|
| `vmware-vmx.exe` 进程（PID / **运行账户** / 内存 / 启动时刻） | ★ 逃逸代码即在**此进程上下文**中运行 |
| `vmware-authd.exe` 监听 `127.0.0.1:902`（**VIX 管理通道**） | 若绑非回环 ⇒ 管理面暴露 |
| `vmware-vix-*.log` | 管理面被使用（**内容盲**，见 §6） |
| `vmware.log` 的 `HGFSPublish` / `GuestRpc … RPCI vsocket` | 文件通道 / vsock 通道 |
| `%TEMP%\vmware-admin\` | ★ 仅约 2 天 |
| `inventory.vmls` · `<uuid>.vmem` | VM 增删 · 运行内存 |

### 4.2 ★★★ 判据：`vmware-vmx.exe` 的运行账户 = **逃逸所得权限的上限**

实测（2026-09-30）：`vmware-vmx.exe`（PID 9812，14.8 GB）Owner = **`<HOST>\admin`（非 SYSTEM）**，
其 **PPID = `vmware-authd.exe`（服务身份，能以请求者身份派生 vmx）**。

⇒ 即便发生 VM 逃逸，**收益是 `admin` 级而非 SYSTEM 级**。
**反过来说：若某主机上 `vmware-vmx.exe` 以 `SYSTEM` 运行，逃逸即 SYSTEM ⇒ 应列为风险评估必查项。**

### 4.3 ★★ VIX 通道（`vmrun`）= 客机侧完全不可见的管理面

`vmrun` 的 `runScriptInGuest` / `CopyFileFromHostToGuest` / `listProcessesInGuest` 等**绕开客机网络栈**
⇒ **客机侧任何网络/主机检测都看不到**（这也是本包 W-14/W-18 记录的"绕过远端执行面"的机理）。
**宿主侧唯一账本是 `vmware-vix-*.log`，且内容盲。**

---

## 5. ★★★ 快照滥用全链判据（A，win10 受控实测）

### 5.1 攻击链与落地（建 → 作案 → 回滚 → 删）

| 阶段 | `.vmsd` | `vmware.log` | 磁盘层 | 快照文件 |
|---|---|---|---|---|
| **建快照** | ★ `lastUID`++ · `current`→N · 新增 `snapshotN` 段（**含 `displayName` 明文**） | ★★★ `Vix: … VMAutomation_CreateSnapshot: … displayName = <名字>` · `SnapshotVMX_TakeSnapshot start: '<名字>'` · `…Complete: Done with snapshot '<名字>'` | ★ 新 delta 层；`.vmsd` 记**建快照那一刻的当前层** | ★ `.vmsn`（KB 级状态）+ ★★ **`<快照名>.vmem`（GB 级内存）** |
| **作案** | — | — | delta extent 增长 | — |
| **回滚** | `current` 保持 · `lastUID` 保持 | ★★ `going to revert to snapshot uid N` · `VMXRequestRevert` · `Reverting to snapshot UID: N` · **`Revert to snapshot N succeeded.`** · ★ `SNAPSHOT: SnapshotDeleteDisks '<作案层路径>'` · `Resuming virtual machine from <snap>.vmsn with <N> MB of memory` | ★★ **作案层被删** + ★ **新建"接管层"**（`CID == parentCID`，见 §7 假阳）· `.vmx` 换层 | `.vmsn`/`.vmem` mtime 更新 · ★★ **VM 被关机** · `<uuid>.vmem` 消失 |
| **删快照**（关机态） | ★★★ **只剩 `lastUID > numSnapshots`** | ⚠️ **不写**（关机态不经 vmx 进程） | 接管层删除 · 父层 CID 变化 | ★ `.vmsn` / `<快照名>.vmem` **删除** |

### 5.2 ★★★ 核心判据

| # | 判据 | 强度 |
|---|---|---|
| **A-1** | ★★★ **`.vmsd` 的 `snapshot.lastUID > snapshot.numSnapshots` ⇒ 曾有过快照被删除** | **「删快照」后唯一残留**（`lastUID` 是**单调计数器，不回退**）。实测：基线 `1/1` → 删后 **`2/1`**，全文 diff **只有这一行** |
| **A-2** | ★★★ **`vmware.log` 含 `VMAutomation_CreateSnapshot: … displayName = <X>` ⇒ 建过快照且名字为 X** | 含**明文名字** |
| **A-3** | ★★★ **`vmware.log` 含 `SNAPSHOT: SnapshotDeleteDisks '<路径>'` ⇒ 该层被删** | 含路径 |
| **A-4** | ★★ **`Resuming virtual machine from <snap>.vmsn with <N> MB of memory` ⇒ 发生过回滚**（N = 内存） | |
| **A-5** | ★★ **`.vmx` 含 `checkpoint.vmState = "<snap>.vmsn"` ⇒ VM 处于"回滚后未启动"态** | |
| **A-6** | ★★ **判「快照是否含内存」看 `<快照名>.vmem` 是否存在，不看 `.vmsn` 大小** | 见 §5.3 |
| **A-7** | ★★ **边界**：**关机态 `deleteSnapshot` 不写 `vmware.log`** | 只靠 `vmware.log` 会漏 |
| **A-8** | ★★ **边界**：**`vmware.log` 只留 4 代 ⇒ 重启 5 次挤出快照证据** | 痕迹衰减 |

### 5.3 ★★ 对「`.vmsn` 尺寸判据」的更正

**旧口径**（本包早期）：`.vmsn` 尺寸 KB = 不含内存 / GB = 含内存。
**实测更正**：**`.vmsn` 恒为小的状态文件**（运行态建快照也只有 **4.7 MB**）；
**内存单独落在 `<快照名>.vmem`**（实测 **8,589,934,592 B = 8 GB**）。
对照：既有 `Snapshot1.vmsn` = **295,640 B 且无对应 `.vmem`** ⇒ 它是**关机态快照**。

### 5.4 回滚的行为真实性（必做验证）

回滚后必须**验证客机内文件状态真的回到快照点**，不能只看命令 `rc=0`。
实测：回滚前删掉的 `before.txt` **回来了**、新建的 `after.txt` **消失** ⇒ 回滚**真实生效**。
★ 同时发现：`revertToSnapshot` **rc=0 且仅 3 秒返回**（动作异步），**且把 VM 关机了**。

---

## 6. 磁盘链篡改判据（B）

### 6.1 判据（7 条，实测检出）

| 编号 | 判据 | 检出形态 |
|---|---|---|
| **P1** | **CID 链闭合** + **`parentFileNameHint` 指向的文件存在** | 篡改 `parentFileNameHint`→不存在 ⇒ **检出**；篡改 `parentCID` 与父层 CID 不符 ⇒ **检出** |
| **P2** | `.vmx` 挂载的层存在 | |
| **P3** | `.vmsd` 引用的层存在 | |
| **P4** | ★ **孤儿层**（存在但不被 `.vmx`/`.vmsd`/任何层引用） | **`.vmx` 跳过 delta 直接挂 base** ⇒ delta 成孤儿 ⇒ **检出**（对应"回滚残留"形态） |
| **P5** | `.vmsd` 为 0 字节但存在 delta 层 | 快照树被清空 |
| **P6** | ⚠️ `CID == parentCID`（自指层） | ★★★ **假阳**，见 §6.2 |
| **P7** | `<快照名>.vmem` 与快照的对应 | 见 §5.3 |

**阴性对照**：干净状态 **命中 0**。**实测检出**：3 项篡改 **3/3 检出**。
**还原**：4 个文件**逐位 sha256 一致**，`sha256sum -c` 全 `OK`，判据回 0。

### 6.2 ★★★ 假阳警告（必须成对声明）

**`CID == parentCID`（P6）会误报**：A 实验**回滚后**，VMware **自己**新建的接管层就是
`CID = parentCID = 294a76c8`。⇒ **这是 VMware 的正常产物，不是篡改**。
**P6 不可单独使用**，须配合"该层是否由本层链推导得出"。

> **通用纪律**：**新判据必须在真实产物上跑一遍**。若只看机制推导，P6 会把正常回滚状态误报成"自指层篡改"。

### 6.3 判据边界

- ★★ **`CID` 会变**：同一层在"VM 启动"与"删快照合并"后**两次变化**（`bded2a78`→`294a76c8`→`36b8680f`）
  ⇒ **`CID` 不是"层身份"的稳定标识**，只能用于**同一次会话内的父子匹配**（**不得跨会话比对 CID 判断是否被改**）。
- ★ **`.vmdk` 描述符是 `GBK` 编码**（中文 VM 名）⇒ 解析不能按 UTF-8。
- ★ **`.vmsd` 记的是「该快照基于的父层」，`.vmx` 记「当前层」** ⇒ 二者代数不同**通常是正常的**，
  判"不一致"必须落到**链条能否解析**（P1/P4），不能只看代数差。


---

## 6bis. ★★★★★ 覆盖层形态：宿主层离线改 guest 磁盘 ⇒ **客机侧零记录**（KVM/qcow2 · 2026-11-05 实测）

> **本节补上 §8 第 1 条「KVM 未测」这个洞**，但**只覆盖 qcow2 覆盖层形态**。
> 实测环境：WSL2（宿主 Win11 跑 VBS/HVCI）内的 **qemu-system-x86_64 11.1.2 + KVM**
> （`KVM_GET_API_VERSION=12` · `KVM_CAP_USER_MEMORY=1` · `kvm_amd/parameters/nested=1`）
> · guest = **Alpine 3.21**（virt ISO，`Kernel 6.12.13-0-virt`）。

### 6bis.1 ★ 为什么这条值得单列

§6 的磁盘链篡改判据查的是「**VMware 自己的元数据**（`.vmx`/`.vmsd`/`.vmdk` 描述符）有没有被动过」。
但另一条完全不同的路径**不动任何元数据**：

> 宿主层把 guest 的虚拟磁盘**离线挂载**，直接改 guest 文件系统里的文件 ⇒
> **guest 里一条日志都没有**（guest 进程全程没参与，也就毫无审计记录）。

这是「**客户机干净 ≠ 没被改**」的唯一解释路径 —— 之前包内只有**相邻**覆盖
（§5 快照滥用全链、§6 磁盘链篡改 3/3、§4 逃逸对照），**没有这一条**。

### 6bis.2 ★★★ 核心判据（三条须同时成立）

| # | 判据 | 实测形态 |
|---|---|---|
| **K1** | 覆盖层（`guest.qcow2`）**mtime 变化** ⇒ 该磁盘被写过 | 真写入后 mtime 从 `15:42:20.779` → `15:43:18.821`；★ **只读连接/断开 mtime 不变**（对照组 C：连做 2 次只读 + 1 次「可写连接但只读」，mtime 全不变） |
| **K2** | `qemu-img info --backing-chain` 显示**覆盖层挂在 base 之上**（`backing file: disk.raw`）⇒ 改的是覆盖层 | ★ **base（`disk.raw`）的 mtime 全程不动** ⇒ **base 干净 ≠ 现状干净** |
| **K3** | guest 侧**读到了被改的内容**，但 guest 自己的日志里**没有任何一行提到这次改动** | guest 读到 `TAMPERED_BY_HOST`；guest 自己的 `/var/log/guest.log` 仍只有它自己写的那两行 |

**实验形态（可复现）**：`qemu-img create -f qcow2 -b disk.raw -F raw guest.qcow2` 建覆盖层 →
guest 挂载 `/dev/vda` 写自己的日志（**证明仪器在动**）→ 关机 →
宿主 `qemu-nbd --connect=/dev/nbd0 --persistent guest.qcow2` + `debugfs -w -R 'write <本地文件> /marker_tampered.txt' /dev/nbd0`
→ 再起 guest 读 `/mnt/marker_tampered.txt` 与自己的日志。

### 6bis.3 ★★★ 三组对照（缺对照组 = 假绿风险）

| 组 | 作用 | 结果 |
|---|---|---|
| **A 阳性** | 证明**仪器在动**（排除「客机根本没看到磁盘」的假零） | guest 确实写出了 `/var/log/guest.log` 两行 ⇒ **成立** |
| **B 实验** | 测目标行为 | 宿主层 `debugfs` 离线写入 ⇒ guest 读到 `TAMPERED_BY_HOST`，日志无相关记录 |
| **C 阴性** | 排除「挂载本身写盘」的副作用 | 只读连接 + 只读挂载 ⇒ **mtime 不变** ⇒ 挂载不留痕 |

★ **A 组是这条判据成立的前提**：若 guest 连自己的日志都没写，
「guest 侧零记录」就可能是**假零**（guest 根本没看到磁盘），而不是「离线改不可见」。

### 6bis.4 ★★★ 五条边界（**必须与判据同在，缺一条就会误用**）

1. ★★ **平台边界**：本条是 **qcow2 + KVM** 形态。**不得写成 ESXi / Hyper-V / vCenter 判据**
   —— `backing_file`、`qemu-img` 等字段名是 **KVM/qcow2 专属**（与 §8 第 1 条一致）。
   ESXi 的 `.vmdk` 快照链、Hyper-V 的 `.avhdx` 差分盘**未测**。
2. ★★ **mtime 只证明「被写过」，不证明「写入是恶意的」** —— guest 自己的正常写入、快照创建、
   `fsck` 都会改 mtime。⇒ 判据必须写成「**mtime 异常 + 内容/来源可疑**」，
   **不能**写成「mtime 变了 = 被篡改」。
3. ★★ **`qemu-img check` 报 `No errors were found` ≠ 未被改过** —— 改的是**文件系统层**，
   qcow2 自身结构完好无损。⇒ **不能拿镜像一致性检查当「未被篡改」的证明**。
4. ★★ **base 干净 ≠ 现状干净** —— 覆盖层形态下篡改只落在**覆盖层**，base 文件 mtime 全程不动
   ⇒ 查「谁被改了」必须看**覆盖层**（或整条 backing chain），不能只盯 base 镜像。
5. ★★ **本条只证明「客机侧不可见」，不提供完整检测方案** —— 宿主侧只能看到
   「**覆盖层被写过**」，而**写的是什么、谁写的、何时写的，qcow2 本身并不记录**
   ⇒ 真正的检测仍须依赖**宿主侧自身的审计**（hypervisor 管理面操作记录 / 宿主 shell 历史 /
   管理账号登录日志）。**不要把这条当成「能自动发现篡改」的能力。**

### 6bis.5 ★★★ 判据在真实事故里的读法（拿这条判据去做什么）

| 现场看到的 | 先查什么 | 能得出什么结论 / 不能得出什么 |
|:--|:--|:--|
| 客机里某个文件「被改过」，但**客机侧一条相关日志都没有** | 宿主侧：覆盖层 mtime + `qemu-img info --backing-chain` 全链 + base mtime | **能**：客机侧零记录**不足以**支撑「没被改」的结论 ⇒ 必须到宿主层继续查。**不能**：据此断定「一定是被人改的」（mtime 只说明被写过，见 §6bis.4 第 2 条） |
| 覆盖层 mtime **变了** | 内容层：覆盖层内文件清单与 base 快照的 diff | **能**：改动落在覆盖层 ⇒ **base 干净不代表现状干净**。**不能**：`qemu-img check` 通过就排除篡改（§6bis.4 第 3 条） |
| 覆盖层 mtime **没变**，但文件内容确实变了 | 检查 base 本身 + 是否绕过镜像直改宿主目录 | ★ 覆盖层形态下 mtime **可靠**（只读挂载不改它），但**前提是改动确实经过镜像**；直接改宿主目录上的真实文件不在本条覆盖范围 |
| 宿主侧完全查不到异常 | 转查宿主侧**自身**的审计面（管理面操作记录 / shell 历史 / 管理员登录日志） | ★ 本条只覆盖「**镜像层**被改」，**不覆盖**「攻击者在宿主上合法操作后不留痕」—— 后者要靠 §4.2（`vmware-vmx.exe` 运行账户 = 逃逸权限上限）那类判据 |

### 6bis.6 ★ 未覆盖（写明以免被当成已覆盖）

- **运行中**被离线改（写进去的文件正被进程缓存 ⇒ 可能读到旧值或崩溃）—— 本次是「关机态改 → 再开机」。
- **ESXi / Hyper-V / Proxmox** 的等价形态未测（Proxmox 也是 qcow2，形态相近但字段与日志不同）。
- **overlay 层数 > 1** 的多级快照链未测（本次只有 base + 单覆盖层）。
- **guest 文件系统**：本次为 ext4；UFS（FreeBSD/OPNsense）、NTFS 未测。

---

---

## 7. 与包内既有能力的关系

| 包内既有 | 关系 |
|---|---|
| `kylin-kysec-and-cloudnative-forensics.md` §十一（容器逃逸 T2-15） | ★ **互补**：容器逃逸**客机内可判**；VM 逃逸**只能宿主侧判**（§1） |
| `ad-forensics.md` · `windows-eventlog-forensics.md` | 本文件是**宿主侧**视角，与"域内/客机内"视角并行；时间线拼装时**宿主侧时间来自 `.vmx` `createDate` / `vmware.log`（UTC）**，须与客机侧时钟区分 |
| `capability-boundaries.md` 表 B-2（虚拟化平台取证） | 本文件把其中 **VMware Workstation 宿主侧**从"真缺失"移到表 A；**ESXi/Hyper-V/KVM 仍缺** |

---

## 8. 已知边界与遗留

1. **平台边界**：VMware Workstation（Windows 宿主）+ **§6bis 的 KVM/qcow2 覆盖层形态**（2026-11-05 实测）。**ESXi / Hyper-V / vCenter / Proxmox 未测**；§6bis 的字段名**不得外推**到这些平台。
2. **未测**：真 VM 逃逸（本次只做"宿主侧可观测点测绘"，**未实施任何 hypervisor 逃逸**）；
   `mks.enableCopyPaste` / `enableDragAndDrop` 默认生效值；`HGFSPublish` 的阳性对照（0→≥1）；
   `.vmdk` 篡改后"能否仍启动"（本次只做静态判据，未启动 VM）。
3. **物理恢复未做**：被删的 delta / `<快照名>.vmem` 在 NTFS 未分配空间中**可能仍可恢复**，
   需磁盘取证（$MFT / 未分配空间扫描），超出本文件范围。
4. **`vmware.log` 的时间戳是 UTC**，而 Windows 宿主文件 mtime 是本地时间 ⇒ **混用会产生"假漂移"**（同本包事件日志纪律）。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A27** → V-74
- **A530** → V-1106（§6bis · KVM/qcow2 覆盖层）
