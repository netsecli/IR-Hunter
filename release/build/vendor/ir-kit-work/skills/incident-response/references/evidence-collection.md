> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 证据固定与取证命令清单

> **★★ 判据溯源（v2.4.0 审计补登）**
> - 能力收口：表 A **A19**（`capability-boundaries.md`）；
> - 全局判据编号：**未并入全局基线** —— 表 A 该条目只引用本文档，未给到判据编号；
> - 本文含 **1** 处「实测」表述。⇒ **引用本文结论时不得自行编造 V 编号**；需要编号支撑时，先跑 `scripts/prework_gate.py` 查重，再补测入 `field-verified-baseline.md`。


> **铁律**：先保全易失性数据，再做持久化快照，最后做磁盘镜像。整个过程记录哈希、时间、采集人、存放位置。
> 命令需在**授权范围内**执行；采集前先确认时间基准（`date -u` / `w32tm`）并记录，避免后续时间线错乱。

---

## 一、证据链要求（Evidence Chain of Custody）

每份证据必须记录：

| 字段 | 说明 |
|------|------|
| 证据编号 | 如 `EVD-2026-001` |
| 采集时间 | UTC + 本地时间，精确到秒 |
| 采集人 | 姓名 / 工号 |
| 来源主机 | IP + 主机名 + 资产编号 |
| 原始路径 | 文件绝对路径 |
| 哈希值 | SHA256（大文件可加 MD5） |
| 存放位置 | 取证盘路径 / 只读介质编号 |
| 操作说明 | 使用了什么命令、是否影响系统 |

> 采集命令本身建议重定向到文件留存：`命令 2>&1 | tee /evidence/phase2/xxx.txt`

---

## 一bis、证据离机：什么时候才算「已固定」（v2.9.78 · V-741 / V-742）

> 定位：§一 讲的是**每份证据要记哪些字段**；本节讲**什么时候可以对外说「证据已经拿到了」**。
> 两者的差别就是「表格填完了」和「原始字节搬走了」。

### 1bis.1 一条判据

> **逐条问：「这条证据的原始字节现在在哪台机器上？」**
> 仍指向目标机 ⇒ **未固定**。

| 形态 | 是否算固定 | 说明 |
|---|---|---|
| 命令回显 / 截图 | ✗ | 只是影印件，证明「当时是这样」，不能复核 |
| 哈希清单（不带动本体） | ✗ | 能证明「我算过」，不能证明「我还能再算一次」 |
| 已取回且哈希一致的副本 | ✓ | 本体离开目标机 + 有哈希锚点 |
| 整盘镜像 + 镜像哈希 | ✓ | 覆盖「已删除 / 未分配空间」那部分（唯一不可补做的那层） |

**所以「报告里有一张 E-01~E-30」不等于「证据已固定」。** 只记录大小、命名、哈希而没把文件搬走，
仍然属于 ✗。

### 1bis.2 优先级：不可补做的先搬

按「重装后还能不能补」排序，而不是按「哪个好搬」：

1. **不可补做**：样本本体、`info.txt` / 勒索页、注册表 hive（含 `Run` 键原值）、`$MFT` 记录、
   未分配空间残留、内存镜像；
2. **会翻滚**：`evtx`、`$UsnJrnl`、应用日志、`Prefetch` 目录（会被维护任务改写，见 V-730）；
3. **可复现**：系统信息、账户列表、服务状态（拿不到原始字节也不影响结论，但**必须在同一时点采**）。

### 1bis.3 固定动作的最小集合

```
① 逐件 copy 到取证介质（不是重定向输出，是搬文件本体）
② 逐件算 SHA256，与**目标机上算的值**逐一比对（双向）
③ 写清单：编号 / 原始路径 / 大小 / SHA256 / 采集时间（含时区）/ 采集人 / 存放位置
④ 回读一次：从介质再算一遍哈希，确认「搬过去的东西没变」
```

第 ④ 步最容易漏。**「拷过去了」和「拷过去的东西是对的」是两件事**——
与 V-741 的「报告齐 ≠ 证据齐」是同一个毛病的两个位置。

### 1bis.4 与紧迫性判断的衔接（V-742）

机器**仍在开机运行**（维护任务 / `.pf` 的最新时间戳比案发时间新很多）⇒ 残留证据**在衰减**：
`$MFT` 记录被新文件覆写、未分配空间被新写入冲掉、日志窗口进一步缩短。

此时紧迫性的来源是「**保证据**」，不是「防扩散」（前提是载荷已死）。所以动作顺序是
「**先镜像 / 先搬不可补做项**」，而不是「先断网」——断网不产生任何证据收益，只会让远程通道失效。

---

## 二、Linux 主机取证

### 2.0 采集面自身的四个坑（★ 先读这节，再信任何「没发现异常」）

这四条不是「攻击者的手法」，而是**采集动作自己造成的假象**，每一条都让分析员得出过错误结论
（判据 **A731** / **V-1589~V-1594**，2026-11-13 在 `<LAB_HOST>` CentOS 7.9 真机复现）：

| 坑 | 现象 | 后果 | 怎么避 |
|:---|:---|:---|:---|
| **① 尾部截断** | `tail -40` 采 `/var/log/secure`，日志 611 行、爆破在 103~447 行 | 覆盖的 572~626 行里 **Failed password = 0**，91 条爆破证据 **100% 丢**，而报告会写「未发现暴力破解」 | 采认证日志一律**三段**：历史头（判起点/是否被清）+ 全文件关键字中段 + 当前尾；关键字扫描**不许在管道末端接 `tail -N`**，全量落独立文件，屏幕只给聚合 |
| **② 二进制毁 grep** | Redis `SAVE` 写入的 `authorized_keys`（661 B，头 `REDIS0007`）被 `cat` 直接打进 txt | 不止「公钥看不清」——NUL 让**整份文件被判为 binary**，此后 `grep -n 任意词 该文件` 只回「匹配到二进制文件」，**行号与内容一个字都不输出** ⇒ 后续所有检索静默失效，而人会把"没输出"读成"没有" | 二进制文件**原件与可读派生件双份**：原件算 sha256 进 manifest，派生件用 `strings -n 20`；判类型看 `file(1)` 不看肉眼 |
| **③ 变量没 export** | `_UID_NOW` / `OUT` 在主 shell 赋值，但采集段体在 `bash -c` 子 shell 里跑 | `_UID_NOW` 空 ⇒ root 运行也打「非 root，结果不可信」，让人误丢有效的 root 结果；`$OUT` 空 ⇒ `"$OUT/x"` 塌成 `/x`，证据写到**根目录**，`manifest` 覆盖不到 ⇒ 证据链断 | 段内要读的变量**必须 export**；身份判断在段内用 `$(id -u)` 自算；把「子 shell 能否看见这两个变量」做成 `00-meta` 里的**自证行**，每份采集都留痕 |
| **④ flag 不会自己出现** | 通用段只会在 `bash_history` 尾、`rc.local` 里**偶然**撞见 flag | 实测 3 个埋点只采到 2 个，`/etc/redis.conf` 第 1 行那个 **0 命中**；报告写「未发现 flag」 | 跑 `scripts/14-flag-scan.sh`（分目录限时 + 未扫声明）；结论口径只能是「**未扫到** flag」，**不许写「不存在」** |

**四条共同的元判据**：`没采到` ≠ `没有`。凡是「输出为空 / 无匹配 / 无异常」的结论，
先问一句：**这段采集的覆盖范围是什么？它有没有可能根本没覆盖到？**（V-1589 的教训就是
`tail -40` 也确实采到了 40 行"日志"，只是**不含任何攻击**。）


#### 2.0b Windows evtx 的多 ID 共享上限（V-1595 · 与 §2.0 同源）

`ir_collect_win.ps1` 旧实现把 14 个 `Security` ID 塞进一个 `-FilterHashtable` 再用
`-MaxEvents 25`：`Get-WinEvent` 按**时间倒序**返回，采集当天的 4624/4672 吃光上限，
攻击日的 **4720（账户创建）/ 4732（加入组）/ 4625（失败登录）一条都采不到**。
真机（Win Server 2022 · `<LAB_HOST>`）修前 95 条 / 关键事件 0 命中，
修后按 **(Id, 日期) 分桶**、每桶「最新 25 + 最早 25」→ 514 条 / 攻击日 4/7/2 全取回。

采集器新增 `evtx.query_mode='id-date-bucket'` 与 `evtx.coverage`（逐桶写
`truth / kept / truncated / oldest / newest`），硬上限 20000 触顶写 `hard_cap_hit`。
跑 `powershell -File ir_collect_win.ps1 -SelfTest` 可离线复现双臂（5/5 PASS，含反例臂）。

★ **报告引用了采集 JSON 里没有的事件时，先怀疑采集器取值域，别判「证据虚构」**：
本例 CIM 只读复核证明事件真实存在，时间线成立，根因是 `-MaxEvents` 截断。


#### 2.0c 交付门禁的挂点也属采集面闭环（V-1596）

`ir_analyze_win.py --md` 写完报告后原来只 `print("★ 交付前必跑…")`，
**真实调用数为 0** ⇒ Windows 案例目录连 `gate_result.json` 都没有。
v2.10.94 起默认真调 `delivery_gate.py`（PASS/FAIL 都留痕，FAIL 退非零拦交付），
`--no-gate` 仅作诊断且不得打印「通过 / 已留痕」。完整双臂与判据见
`delivery-chain-gate.md` §九。⇒ 与 §2.0 同源：**文档写了流程不等于动作会被执行**。

#### 2.0d 截断声明必须贯通到报告与门禁（V-1597~V-1599 · v2.10.95）

> 能力行 **A732**（表 A）；本段即该能力行的现场落点，判据正文见基线 V-1597 / V-1598 / V-1599。

v2.10.94 已把 Windows evtx 改成按 `(Id, 日期)` 分桶，并在采集 JSON 里写
`coverage[].truncated` 与触顶记录 —— **但那只是采集端的一半**。v2.10.95 本机合成 JSON
三臂实证（零开机、不碰靶机）：`ir_analyze_win.py::render_md` 只读 `meta` / `sys`
⇒ 报告零截断声明；`report_gate.py` G-01~G-14 无一条覆盖采集覆盖 ⇒ 门禁零词命中；
`ir_collect_win.ps1` 的 `$evtx.hard_cap_hit` 赋值次数 0 ⇒ 顶层字段恒空数组。
三者叠加的后果是：**单日大音量分桶头尾采样丢掉中段后，报告照出、门禁照放**，
与 §2.0b 的 `-MaxEvents` 淹没型假零同型，但发生在下游消费层。

修复必须是硬挂点，不是再写一段说明：

1. 报告：`render_md` 写 `<!-- IR-EVTX-COVERAGE truncated=N hard_cap_hit=N buckets=N -->`
   + 「## 采集覆盖与截断声明」段，逐桶列出真值 / 保留 / **中段未取回条数**，
   并在有截断时写「**证据不完整**：不能据此判定『未发生』」。
2. 门禁：`report_gate.py` **G-15 [HARD · 条件]** —— 缺声明、或 `truncated>0` 却无警示，一律 FAIL。
   ★ 触发条件「采集规模」表格行全包只由该分析器一处产出，非 evtx 报告判「不适用」放行，
   不许一刀切（§2.0 坑⑤ 的死结同型）。
3. 采集器：抽 `Get-CapHits` 供主流程与 `-SelfTest` 共用，把触顶记录同时写进顶层字段。

**验收**：包内五臂 5/5（正例 / 删警示 / 删标记 / 不适用 / 完整采集不误报）、
门禁自证四臂、delivery_gate 11 臂、`powershell.exe -File ... -SelfTest` **7/7 RC=0**。
**现场口径**：报告里出现「证据不完整」不是采集失败，而是明确告知「看到的事件不是全部」；
此时任何「未发现账户创建」类结论都必须改写为「在已保留的 N 条中未发现」，配套
`delivery-chain-gate.md` §十。
#### 2.0e 固定行数截断的「方向性错误」：最早那条才是证据（V-1600 · 能力项 A733 · v2.10.96）

`01-triage.sh` 的 F 段（`journalctl -k` 内核模块）与 13 段（audit `type=BPF`）原先都用 `| tail -40`。
这类日志的价值**在最早一条**（谁先加载的模块 / 谁先挂了 BPF），固定行数截断恰好把要的那条扔掉：

| 对象 | 命中行数 | 旧 `tail -40` | 新实现 |
|:--|--:|:--|:--|
| 内核模块事件 | 120（合成样本） | 保留 40 / **丢 80**，最早 `insmod`+`rmmod` 对被挤出视野 | 全量落 `08-kernel-module-*.txt` + 类型分布 + 首尾各 20 |
| audit `type=BPF` | 1686（合成样本） | 保留 40 / **丢 1646**，最早 `LOAD` 命中 **0** | 全量落 `13-ebpf-audit-*.txt` + 首尾各 20 |

★ 判读：**计数在 ≠ 明细可见**。BPF 段一直打印「总数 / LOAD / UNLOAD」，但 LOAD 明细被截掉了，
现场容易读成「有记录但没细节」，进而放弃追。看到总数远大于展示行数时，必须去落盘文件里翻。
★ 三段式（头 / 中 / 尾）只适用于「尾段代表现状」的认证日志，别套到「首段代表起点」的内核与 BPF 面。

### 2.1 系统与时间基准

```bash
date -u; date; cat /etc/timezone; uptime
uname -a; cat /etc/os-release; hostnamectl
ls -la /proc/1/exe; cat /proc/1/cmdline | tr '\0' ' '
```

### 2.2 易失性数据（内存、进程、网络）

```bash
# 进程树与完整命令行（找异常父进程、异常路径、编码执行）
ps -eo pid,ppid,user,lstart,etime,cmd --forest
ps auxf
ls -la /proc/*/exe 2>/dev/null          # 指向已删除文件的可执行体 = 高度可疑

# 网络连接（找反连、监听后门、异常外联）
ss -antup
netstat -antup                          # 备选
lsof -i -P -n
lsof -p <PID>                           # 单进程打开的文件与连接

# 登录与会话
w; who -a; last -20; lastb -20          # 注意隐藏账号与异常来源 IP
cat /var/run/utmp 2>/dev/null | strings | head

# 内核模块 / 预加载（Rootkit 检查）
lsmod; cat /proc/modules
cat /etc/ld.so.preload                   # 非空 = 高度可疑
ls -la /etc/ld.so.conf.d/

# 定时任务（持久化高发区）
crontab -l; ls -la /var/spool/cron/crontabs/ 2>/dev/null
cat /etc/crontab; ls -la /etc/cron.*/; ls -la /var/spool/cron/
systemctl list-timers --all

# 内存镜像（如环境允许，优先于重启）
# LiME: insmod lime.ko "path=/evidence/mem.lime format=lime"
# 或 dd 抓 /proc/kcore（不推荐，info 有限）
```

### 2.3 持久化与配置快照

```bash
# 服务与自启
systemctl list-units --type=service --state=running
systemctl list-unit-files --state=enabled
ls -la /etc/init.d/ /etc/systemd/system/ /etc/systemd/system/multi-user.target.wants/
cat /etc/rc.local 2>/dev/null

# 账号与权限
cat /etc/passwd; cat /etc/shadow
awk -F: '$3==0 {print $1}' /etc/passwd    # UID=0 非 root 账号 = 后门账号
grep -E ":[0-9]{4,}:" /etc/passwd         # 异常高 UID
cat /etc/sudoers; ls -la /etc/sudoers.d/
cat /etc/group
lastlog; ls -la /home/; ls -la /root/

# SSH 后门
cat /root/.ssh/authorized_keys; ls -la /root/.ssh/
find /home -name "authorized_keys" -exec echo "=== {} ===" \; -exec cat {} \;
cat /etc/ssh/sshd_config | grep -v "^#" | grep -v "^$"

# 环境变量与 profile 后门
cat /etc/profile /etc/bash.bashrc /root/.bashrc /root/.bash_profile 2>/dev/null

# 库劫持
find /etc/ld.so.conf.d/ -type f -exec echo "=== {} ===" \; -exec cat {} \;
```

### 2.4 Web 应用侧（如涉及 Web 入侵）

```bash
# Nginx / Apache 访问日志（找 WebShell 访问、扫描、上传）
ls -la /var/log/nginx/; ls -la /var/log/apache2/ /var/log/httpd/ 2>/dev/null
grep -iE "\.(php|jsp|asp|aspx)(\?|$)" /var/log/nginx/access.log | tail -200
grep -iE "(eval|base64|cmd=|exec=|shell|whoami|wget|curl|/etc/passwd)" /var/log/nginx/access.log

# Web 目录可疑文件（按时间排序找落地文件）
find /var/www /usr/share/nginx /opt -type f -newermt "-30 days" -printf "%T+ %p\n" 2>/dev/null | sort -r | head -100
find /var/www -type f \( -name "*.php" -o -name "*.jsp" \) -newermt "-7 days" -ls

# 一句话/大马特征串扫描
grep -rIlE "eval\(|assert\(|system\(|passthru\(|shell_exec\(|preg_replace\(.*/e|base64_decode\(" /var/www 2>/dev/null

# 文件权限与属主异常
find /var/www -type f -perm -o+w -ls 2>/dev/null | head
find /var/www -user www-data -name "*.php" -ls 2>/dev/null | head
```

### 2.5 系统日志

```bash
# 认证与提权
grep -iE "Failed password|Accepted|sudo:|su:|new user|useradd|passwd" /var/log/auth.log /var/log/secure 2>/dev/null | tail -200
last -Fai | head -50; lastb -Fai | head -50

# 内核与系统
dmesg -T | tail -100
journalctl -u ssh --since "7 days ago" --no-pager | tail -100
journalctl -p err --since "7 days ago" --no-pager | tail -100

# 历史命令（攻击者常清理，但 history 文件可能残留）
cat /root/.bash_history; cat /home/*/.bash_history
ls -la /root/.bash_history                   # 大小为 0 或指向 /dev/null = 被清理痕迹
```

### 2.6 磁盘镜像与归档

```bash
# 只读挂载取证盘，避免写坏原始证据
mount -o ro /dev/sdb1 /mnt/evidence

# 磁盘镜像（先哈希，再镜像，再哈希比对）
sha256sum /dev/sda > /evidence/sda.before.sha256
dc3dd if=/dev/sda of=/mnt/evidence/sda.dd hash=sha256 log=/evidence/dc3dd.log
# 或 dd if=/dev/sda of=/mnt/evidence/sda.dd bs=4M conv=noerror,sync status=progress
sha256sum /mnt/evidence/sda.dd > /evidence/sda.after.sha256
diff /evidence/sda.before.sha256 /evidence/sda.after.sha256   # 一致 = 镜像完整

# 关键目录打包（保持属性）
tar --xattrs --acls --selinux -czpf /mnt/evidence/etc.tar.gz /etc
```

---

## 三、Windows 主机取证

### 3.1 系统与时间基准

```powershell
Get-Date -Format "yyyy-MM-dd HH:mm:ss"; (Get-TimeZone).Id
systeminfo | Select-String "Host Name","OS Name","System Boot Time","Time Zone"
w32tm /query /status
Get-CimInstance Win32_OperatingSystem | Select LastBootUpTime
```

### 3.2 进程、网络与登录会话

```powershell
# 进程（含命令行、父进程、签名、路径）
Get-CimInstance Win32_Process |
  Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath,CreationDate |
  Sort-Object CreationDate | Format-Table -AutoSize

# 未签名/异常路径进程
Get-Process | ForEach-Object {
  $p = $_
  $sig = Get-AuthenticodeSignature $p.Path -ErrorAction SilentlyContinue
  [PSCustomObject]@{ PID=$p.Id; Name=$p.Name; Path=$p.Path; Status=$sig.Status }
} | Where-Object { $_.Status -ne "Valid" } | Format-Table -AutoSize

# 网络连接与监听
Get-NetTCPConnection -State Established,Listen |
  Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess
netstat -anob

# 登录会话
query user; qwinsta
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4634,4647,4672} -MaxEvents 200 |
  Format-Table TimeCreated,Id,Message -Wrap
```

### 3.3 持久化排查（Windows 高发区）

```powershell
# 注册表 Run 键
$keys = @(
 "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$keys | ForEach-Object { Write-Host "=== $_ ==="; Get-ItemProperty $_ -ErrorAction SilentlyContinue }

# 计划任务
Get-ScheduledTask | Where-Object {$_.State -ne "Disabled"} |
  Select-Object TaskName,TaskPath,State,Author |
  ForEach-Object { $a = $_; $act = ($a | Get-ScheduledTaskInfo); $_ }
schtasks /query /fo LIST /v | Select-String "TaskName","Task To Run","Run As User","Schedule"

# 服务
Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName |
  Format-Table -AutoSize
sc query state= all | Select-String "SERVICE_NAME"

# WMI 事件订阅（高级持久化）
Get-WmiObject -Namespace root\subscription -Class __EventFilter
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer

# 启动文件夹
Get-ChildItem "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
              "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -Force
```

### 3.4 账号与凭据

```powershell
Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet
Get-LocalGroupMember -Group Administrators
net user; net localgroup administrators
# 域环境
Get-ADUser -Filter * -Properties LastLogonDate,Created |
  Where-Object {$_.LastLogonDate -gt (Get-Date).AddDays(-30)} |
  Select Name,SamAccountName,Created,LastLogonDate

# 检查 LSA 凭据保护、WDigest 是否被改回明文
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name UseLogonCredential -ErrorAction SilentlyContinue
```

### 3.5 Web 与中间件（IIS）

```powershell
# IIS 日志（默认 C:\inetpub\logs\LogFiles\W3SVC*）
Get-ChildItem "C:\inetpub\logs\LogFiles" -Recurse -Filter *.log |
  Sort-Object LastWriteTime -Descending | Select-Object -First 5 FullName,Length,LastWriteTime

# Web 目录近期落地文件
Get-ChildItem "C:\inetpub\wwwroot" -Recurse -File |
  Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-30)} |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 100 FullName,Length,LastWriteTime
```

### 3.6 事件日志导出

```powershell
$logs = "Security","System","Application","Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational","Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
foreach ($l in $logs) {
  wevtutil epl $l "D:\evidence\$($l -replace '/','_').evtx"
}

# PowerShell 脚本块日志（攻击者常用 PS 落地，这是关键证据）
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 500 |
  Where-Object {$_.Id -in 4103,4104} |
  Select-Object TimeCreated,Id,Message | Format-List
```

### 3.7 内存与磁盘镜像

```powershell
# 内存（需第三方工具，如 WinPmem / DumpIt）
# winpmem_mini_x64.exe D:\evidence\mem.raw
# 采集前先记录系统时间与页面文件情况
Get-CimInstance Win32_PageFileUsage
# 磁盘镜像（FTK Imager / dd for windows）
# dd if=\\.\PhysicalDrive0 of=D:\evidence\disk0.dd bs=512 --size --progress
# 采集后计算哈希
Get-FileHash D:\evidence\disk0.dd -Algorithm SHA256
```

---

## 三bis、磁盘镜像离线：`$UsnJrnl:$J` 提取与解析（V-582）

> **什么时候用这一节**：拿到的是**磁盘镜像**（或已 detach 的 VHD / dd 产物），而**不是**活体主机。
> 活体主机走 V-539 的在线路径（卷句柄 + `FSCTL_READ_USN_JOURNAL`），不要用本节。

### 3bis.1 前置：样本必须是真 Windows 卷

`mkntfs` 生成的 NTFS **没有 `$Extend\$UsnJrnl`**（该流由 Windows 自己创建）。所以：

- 镜像来自真实 Windows 主机 ⇒ 可直接做；
- 想自造练习样本 ⇒ 只能**在 Windows 上建卷**（`diskpart create vdisk type=fixed` → `format fs=ntfs quick` → `fsutil usn createjournal`），不能用 Linux 的 `mkntfs`。

### 3bis.2 提取（TSK，★ 语法是坑）

```bash
mmls disk.dd                                   # 先看分区起始 sector（NTFS 记为 128 时 -o 传 128）
fls -f ntfs -o 128 -r disk.dd | grep UsnJrnl
#   + r/r 39-128-3:  $UsnJrnl:$J      ← inode=39, attr_type=128, attr_id=3
#   + r/r 39-128-4:  $UsnJrnl:$Max

icat -f ntfs -o 128 disk.dd 39-128-3 > usn_j.bin     # ★ 三段式
```

★★★ `$J` 是 **NTFS 备用数据流（ADS）**。`icat` 必须用 `fls` 打印出来的 **`inode-attrtype-attrid`** 三段式。
**只给 inode 号取到的是默认流，不是 `$J`**——表现为「解出 0 条记录」，**且不报错**。

### 3bis.3 解析要点

| 项 | 值 |
|---|---|
| 记录头 | `RecordLength`(4B) · `MajorVersion`(2B) · `MinorVersion`(2B) · `FileReference`(8B) · `ParentRef`(8B) · `Usn`(8B) · `TimeStamp`(8B) · `Reason`(4B) · `SourceInfo`(4B) · `SecurityId`(4B) · `FileAttributes`(4B) · `FileNameLength`(2B) + `FileNameLength`(2B) · 文件名（UTF-16LE） |
| V2 记录 | 固定头 60 B + 文件名 |
| **V3 记录** | `FileReference` 变 **16 B** ⇒ `Usn` @+40、`TimeStamp` @+48 |
| 稀疏区 | `RecordLength == 0` ⇒ **跳到下一个 4096 对齐**继续 |

★★★ **解出的时间戳是 UTC**。实测离线 `01:12:44` 对 `fsutil` 本地 `09:12:44`（CST 差 8 小时）。
⇒ **写时间线必须换算**，否则整体偏一个时区；与在线结果混编时会出现「同一事件两个时间」的假矛盾。

### 3bis.4 一次操作留几条（判断「有没有漏读」）

| 操作 | 记录数 | Reason 序列 |
|---|---|---|
| 创建文件 | **3** | `FILE_CREATE` → `DATA_EXTEND\|FILE_CREATE` → `…\|CLOSE` |
| 删除文件 | **1–2** | `FILE_DELETE\|CLOSE` |
| 改名 | **3** | `RENAME_OLD_NAME` → `RENAME_NEW_NAME` → `…\|CLOSE` |

若「建一个文件只解出 1 条」，先怀疑**解析器把多记录当一条**或**偏移算错**，不要先怀疑「记录丢了」。

### 3bis.5 为什么值得做（相对 `$MFT`）

样本里两个被删文件在 `fls` 里已标成 `-/r *`（MFT 记录释放、可重用），**`$J` 里仍留着完整文件名 + 删除时刻**。
⇒ **MFT 记录被重用后名字就没了，`$J` 还能顶着**——删除溯源的最后一层。

### 3bis.6 边界（不得外推）

- `FirstUsn != 0`（journal 回绕 / 被截断）**未验证**：真实机器 `$J` 常见 **32 MB 循环覆盖**（上限见 V-539），老记录会被顶掉。
- **稀疏区跳读未在大文件上验证**：验证样本的 `$J` 只有 1,968 B，**没有真正的稀疏空洞**。
- `$Max` 流未解析（只确认存在）。
- 未测 ReFS / 压缩 / EFS 卷。
- 只用 sleuthkit **4.14.0**；其他版本 `icat` 的 ADS 语法未验证。

---

## 四、网络流量侧

```bash
# 抓包（授权范围内）
tcpdump -i any -s 0 -w /evidence/capture.pcap -G 3600 -W 24 'not port 22'
# 已有 PCAP 的会话提取
tshark -r capture.pcap -q -z conv,tcp | head -50
# 提取 DNS 查询（找 C2 与 DNS 隧道）
tshark -r capture.pcap -Y "dns" -T fields -e frame.time -e ip.src -e dns.qry.name | sort | uniq -c | sort -rn | head -50
# 提取 HTTP Host / URI（找 WebShell 与 C2 回调）
tshark -r capture.pcap -Y "http.request" -T fields -e frame.time -e ip.src -e http.host -e http.request.uri | head -100
# JA3 指纹（找同一工具家族）
tshark -r capture.pcap -Y "tls.handshake.type==1" -T fields -e ip.src -e tls.handshake.ja3 | sort | uniq -c | sort -rn
```

**IOC 提取维度**：源/目的 IP、域名、URL 路径、User-Agent、JA3/JA3S 指纹、心跳周期、Payload 特征串、C2 端口规律。

---

## 四bis、★ 人工转录是高风险动作：IOC 一律取原始字节（V-750 / A273 · 实测 2026-10-24 · Win7 SP1）

**现场实例**：上一版报告把勒索邮箱 `sqlback@memeware.net` 抄成 `sqlqack@meeeware.net`（`q/b`、`ee/e` 各错一个字母），
命名式漏掉 `]` 与 `[` 之间的分隔点。成因相同：**从低分辨率回显截图人工转录**。

**为什么这类错特别贵**：IOC 是拿去别的机器上搜的。错一个字母 ⇒ 全单位排查 **零命中** ⇒
而这个「零命中」会被读成「其它机器安全」。**转录错误的输出形态，和「没有中招」完全一样。**

| 场景 | 正确做法 |
|---|---|
| 远程主机输出 | 命令输出**管道接 `clip`**（或落盘后取文件），主机侧读原始字节；**不经人眼** |
| 哈希 / 邮箱 / 后缀 / 长路径 | 一律 `Get-FileHash` / `sha256sum` / 直接复制，**不许手打** |
| 只能在界面看到（如勒索信正文） | 先想办法取原文（`type` 到 `clip`）；实在取不到，**必须标注「屏幕转录，未核」** |
| 已转录的内容 | 交付前**回数校验**：长度、字符集、与另一处出现是否一致 |

**★ 顺带收益**：命令输出接 `clip` 的通道（A262）本是为绕过 SendKeys 长度限制设计的 ——
它同时**消灭了转录误差**。取证通道与取证准确性在这里是同一件事。

**边界**：勒索信这类只有界面、没有文件的文本，若无法复制则只能转录；此时**必须标不确定度**，
且**不要把它当 IOC 分发的唯一来源** —— 优先去找文件形式的同名文本（如 `info.txt`）。

---

## 五、常见判读要点速查

| 现象 | 判读结论 |
|------|---------|
| `/proc/*/exe` 指向 `(deleted)` | 内存中运行的已删除二进制 = 高度可疑（常见于挖矿/后门） |
| `/etc/ld.so.preload` 非空 | 存在库劫持/用户态 Rootkit |
| `authorized_keys` 出现陌生公钥 | 攻击者已建立持久化免密登录 |
| `UID=0` 的非 root 账号 | 预留后门管理员账号 |
| `.bash_history` 为空或指向 `/dev/null` | 攻击者已清理痕迹 |
| Web 目录出现近期新增 `.php` 且权限宽松 | 疑似 WebShell 落地 |
| 计划任务指向 `bash -i` / `curl\|sh` / 编码命令 | 反弹 Shell 持久化 |
| 大量 `4625` 后紧跟 `4624`（同源） | 密码爆破成功 |
| `4104` 脚本块日志含 `IEX`、`DownloadString`、`-enc` | PowerShell 无文件攻击 |
| 异常时段的长连接 + 小包心跳 | 疑似 C2 信道 |

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A19** → 全文 · **A192** → V-582

## 虚拟机快照链取证（VMware Workstation 宿主侧 · v2.10.78 · V-1562）

> 现场：拿到一台虚拟机的目录（或宿主机镜像），要判「有没有快照 / 链断没断 / 快照是什么时候的」。
> **A704** → V-1562

```text
① 链闭合：读每个 .vmdk 描述符（跳过 -s0NN 分片）
   base  vm.vmdk          CID=d8361cff  parentCID=ffffffff   ← ffffffff 表示链根
   delta vm-000001.vmdk   CID=a0ef7c02  parentCID=d8361cff   ← 等于上一层 CID ⇒ 链闭合
   .vmx  scsi0:0.fileName = "vm-000001.vmdk"                 ← 当前 VM 跑在哪一层

② 快照台账在 .vmsd（★ .vmx 里没有 snapshotN.* 键，只看 vmx 会判「没有快照」）
   snapshot.numSnapshots = "1" ; snapshot.current = "1"
   snapshot0.displayName = "初始化安装"
   snapshot0.disk0.fileName = "vm.vmdk"      ← 快照点指向基盘
   snapshot0.createTimeHigh / createTimeLow  ← 64 位微秒时间戳

③ 时刻换算：(high<<32) + (low + 2^32) 微秒 since 1970
   417160 / -379838656 → 1791692472328000 µs → 2026-10-11 12:21:12 +08:00（与 .vmsn mtime 吻合）

④ vmware.log **不记快照事件**（只有 pref.snapshotManager.* 与 "Skipping disk backing for path(...vmsn)"）
   ⇒ 「何时做的快照」只能靠 .vmsd 的 createTime 与 .vmsn/.vmdk 的 mtime，不能靠日志
   ⇒ 「有没有回滚过」无法从 Workstation 日志判，只能靠 .vmsn 时间与增量文件增长曲线做弱推断
```

★ 不要把这些当快照：`-s0NN.vmdk` 是 extent 分片（本例 26 个），**分片数 ≠ 快照数**。
- **A268** → V-741 / V-742（§一bis 证据离机：何时才算「已固定」· 不可补做项优先）
