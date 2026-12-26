> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# Linux 应急响应现场排查清单（操作层）

> **来源与性质**：本清单的广度骨架来自 NOP Team《Linux 应急响应手册 v2.0.2》的 39 项常规安全检查；
> 其中 **6 项检测盲区由本能力包补齐**，**17 处命令写法已按勘误修正**（详见 `linux-cookbook-errata.md`）。
> 另经**真机实测**新增 **20 项（第 56–75 项）**：systemd 六种持久化形态、内存取证四条硬性前提、
> 排查动作的现场污染清单（第十/十一/十二节，V-18～V-23），以及**断网/离线应急专项**
> （第十三节，第 66–75 项，V-24～V-30，含离线取证工具包与离线内存分析闭环）。
> 全部有原始输出支撑，见 `field-verified-baseline.md`。
> 本清单**只解决"查什么、怎么查、怎么判读"**，不解决"先后顺序"——顺序一律服从 `SKILL.md` 的
> **顺序铁律：证据固定 → 分析 → 结论 → 处置**。
>
> **使用前提（三条，违反其一则本清单失效）**：
> 1. **禁止重启/关机**：重启将清空内存证据、重置 `/proc`、清空 tmpfs、改变 `atime`，并可能触发攻击者自毁或二次加密。
> 2. **排查工具不可信**：受害机上的 `ps`/`top`/`netstat`/`ls` 均可能被替换或劫持。**关键结论必须用随身介质中的 busybox 或静态编译工具复跑一遍**。
> 3. **先固定，后排查**：每一项检查在动手前，先记录"检查时的系统状态"（时间、账号、命令、原始输出），否则发现异常也说不清是什么时候的事。

---

## 零、基线登记（做任何检查之前，先做这一步）

没有基线，所有"异常"判断都只能靠直觉。以下命令的输出**先存证、再分析**：

```bash
# 采集时间与时间源（时间线可信度的前提）
date -u; timedatectl 2>/dev/null; cat /etc/timezone 2>/dev/null; chronyc tracking 2>/dev/null

# 内核与发行版
uname -a; cat /etc/os-release

# 系统运行时长（与进程启动时间互校）
uptime -s; cat /proc/uptime

# 完整进程树（一次抓全，避免多次快照之间状态漂移）
ps -www -eo pid,ppid,pgid,sid,uid,user,lstart,etime,stat,cmd > /evidence/ps_full.txt

# 网络连接与方法表
ss -pantu > /evidence/sockets.txt ; ss -pantup >> /evidence/sockets.txt
cat /proc/net/tcp /proc/net/udp > /evidence/proc_net_tcp_udp.txt

# 挂载
cat /proc/self/mountinfo > /evidence/mountinfo.txt; findmnt -R > /evidence/findmnt.txt

# 模块
lsmod > /evidence/lsmod.txt

# 用户与提权面
cat /etc/passwd /etc/shadow /etc/group /etc/sudoers > /evidence/accounts.txt
getent passwd; lastlog 2>/dev/null | head -50
```

> **时间线纪律**：多台主机取证时，**必须逐台登记时钟偏差**（与可信 NTP 源的差值）。有一台机器时间漂移，整条时间线就是错的，而且**看不出来**。

---

## 一、进程与隐藏手段

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 1 | PID ↔ 可执行文件 | `ls -l /proc/*/exe 2>/dev/null \| grep -i deleted` | `exe` 指向 `(deleted)` → 进程在运行但文件已删，**典型无文件/自删手法**，立即 dump 内存 |
| 2 | 进程内存映射 | `cat /proc/PID/maps` | 可写可执行段（`rwxp`）异常、来自 `/tmp`·`/dev/shm` 的映射、可疑匿名大段 |
| 3 | 启动目录与命令行 | `pwdx PID`；`tr '\0' ' ' < /proc/PID/cmdline` | `pwdx` 是**启动时**的工作目录，未必等于样本所在目录 |
| 4 | 进程环境变量 | `tr '\0' '\n' < /proc/PID/environ` | **这是 LD_PRELOAD 的唯一可信检查点**，不是 `echo $LD_PRELOAD`（见勘误 E-07） |
| 5 | cgroup 归属 | `cat /proc/PID/cgroup` | 由 PID 反查 systemd unit 的正确方式（`systemctl status PID` 是错的，见勘误 E-13） |
| 6 | 进程/线程关系 | `pstree -agplU PID`；`ps -w -T -p PID` | 线程级后门（注入正常进程）在此暴露。**注意 `ps -w H -T` 的写法可疑，见勘误 E-14** |
| 7 | **proc ↔ ps 双向比对** | 见下方专项 | **只查单向会漏掉内核级 rootkit**（手册原版只查单向） |
| 8 | **cgroup 交叉验证** | `find /sys/fs/cgroup -name cgroup.procs \| xargs -I{} sh -c 'echo "== {}"; cat {}'` | **本能力包补充**：rootkit 常 hook `getdents` 隐藏 `/proc`，却忘记改 cgroup。三方（`/proc`·`ps`·`cgroup`）任一不一致即为强信号 |

### 专项 7：proc ↔ ps 双向比对（修正手册单向缺陷）

```bash
# 方向一：/proc 有但 ps 没有 → ps 被替换/被劫持
# 方向二：ps 有但 /proc 没有 → 极端异常（正常内核不可能）
diff <(ls -1 /proc | grep -E '^[0-9]+$' | sort -n) \
     <(ps -ww -e -o pid= | tr -d ' ' | sort -n)

# 重要前提：ps 可能已被替换。必须用随身介质复跑：
/mnt/usb/busybox ps -e -o pid= | sort -n
```

**判读**：两个方向都为空**不等于安全**——rootkit 可以让两边同时不可见。此时要靠 cgroup 交叉验证 + 行为异常（CPU/网络/文件）来定位。

★★ **采集污染：`ls /proc` 的管道自己会占 3 个 PID（2026-10-27 实测 · V-808）**

上面那条 `diff <(ls /proc …) <(ps …)` **不能单轮跑**：`ls /proc | grep | sort` 这条管道**自身**
至少占 3 个 PID（`ls`/`grep`/`sort`），它们活在 `/proc` 里、却不在前一步的 `ps` 快照里
⇒ 正好落进「/proc 有而 ps 无」那一侧，**被判成隐藏进程**。

实测（WSL Kali 6.18）：原写法连跑 **10 次，10 次都冒出 3 个**，PID 连号、`comm`/`cmdline` 已读不出
—— 那是排查者**自己造的**「隐藏进程」。同一种病：**假阳性会让你去查本来对的东西**（查的是自己的采集器）。

⇒ 三条硬要求：

1. **两轮采样取交集**（间隔 ≥1 秒）：只报「**两轮都在** `/proc`、且 `ps` 快照无记录」的 PID
   —— 采集进程在两轮之间必然已退出，瞬态干扰被自动滤掉；
2. **排除脚本自身进程链**（`$$` 及沿 `ppid` 上溯的祖先）；
3. **反证要双向做**：真隐藏必须能报（用假 `ps` 过滤掉一个 `sleep` 的 PID 来验证）、
   假阳性必须归零 —— 只证一侧等于只改了一半。

本包 `scripts/01-triage.sh` 的 C 段已按此实现，报告里 `两轮都在的 PID : N` 一行即采样规模的自证。

★★ **边界（A-298）**：本判据只能证明「`ps` 与 `/proc` **不一致**」，**不能证明「存在隐藏进程」**。
内核态 rootkit 可以同时 hook 两边（或让两者一致）；单轮出现又消失的多为瞬态进程。
所以：**不一致 → 值得查；一致 → 不代表没有。**

> 原手册的 Python 脚本用 `subprocess.run(['ps','-aux'])` 解析 `parts[1]` 取 PID：命令过长时会折行，折行行的 `parts[1]` 不是 PID。改用 `ps -ww -e -o pid=` 只取 PID 列，无解析歧义。

---

## 二、持久化

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 9 | 计划任务 | `vim /etc/crontab`；`ls -la /etc/cron.d/ /etc/cron.{hourly,daily,weekly,monthly}/ /var/spool/cron/ /var/spool/at*` | **必须用 `vim` 而非 `cat`**：特殊字符（如 `\r`）可让 `cat` 显示不全而 cron 照常执行 |
| 10 | **systemd timer** | 见下方专项 | **手册完全缺失**。现代持久化首选，不走 `/var/spool/cron` |
| 11 | 服务单元 | `systemctl list-unit-files --state=enabled`；`grep -rn 'ExecStart' /etc/systemd/system/ /usr/lib/systemd/system/` | 重点看 `enabled` 但**未运行**的、以及自定义路径的 unit |
| 12 | **socket / path 单元** | `systemctl list-unit-files --type=socket --type=path` | **本能力包补充**：`.socket`（端口触发）与 `.path`（文件写入触发）同样是自动执行点，极少有人查 |
| 13 | 启动项与 profile | `ls -la /etc/profile.d/ /etc/rc*.d/ /etc/init.d/`；`cat /etc/rc.local`；`grep -rn 'curl\|wget\|base64\|/dev/tcp' /etc/profile /etc/bash.bashrc /etc/profile.d/ ~/.bashrc ~/.profile ~/.bash_profile` | 关注"取远端内容并执行"的模式 |
| 14 | BASH 函数与 trap | `trap -p`（**及登录 shell 的**）；检查 `BASH_FUNC_*%%` 环境变量：`env \| grep -i 'BASH_FUNC'` | 导出的 shell 函数可跨进程生效，是隐蔽度很高的一类 |
| 15 | BASH 内置命令劫持 | `type -a <可疑命令名>`；`enable -n`；检查 `alias` | bash 解析顺序：别名 → 关键字 → 函数 → 内置 → 外部命令。用**函数/别名**覆盖 `ps`·`ls`·`ss` 很常见 |
| 16 | 家目录模板 | `ls -la /etc/skel/` | 投毒后，**所有新建用户**的家目录都带后门 |
| 17 | 动态链接库 | `cat /etc/ld.so.preload`；`ls -la /etc/ld.so.conf.d/`；**`grep -l LD_PRELOAD /proc/*/environ`** | `/etc/ld.so.preload` 有内容即为强信号（正常系统为空）。**进程侧要用 `/proc/*/environ`** |
| 18 | Python 后门 | 见下方专项 | 手册只查 `.pth`，漏 `sitecustomize.py` / `usercustomize.py` |
| 19 | udev 规则 | 见下方专项 | |
| 20 | 内核模块 | `lsmod`；`ls -la /lib/modules/$(uname -r)/`；`grep -rn '<模块名>' /lib/modules/$(uname -r)/modules.dep` | 结合 `0x30/0x31` 的签名配置与签名不合法模块检查 |

### 专项 10：systemd timer（手册缺失，必查）

```bash
systemctl list-timers --all
systemctl list-unit-files --type=timer
# 逐个看触发单元的内容（OnCalendar / OnBootSec / ExecStart 指向什么）
grep -rn 'ExecStart' /etc/systemd/system/*.timer /etc/systemd/system/*.service \
     /usr/lib/systemd/system/*.timer 2>/dev/null
# 时间线交叉：timer 的创建时间是否落在攻击窗口内
stat -c '%n %y' /etc/systemd/system/*.timer
```

### 专项 18：Python 后门（扩展手册范围）

```bash
# ① .pth 文件：以 import 开头的行会被 site.py 立即 exec
find / -name '*.pth' 2>/dev/null | while read f; do
  grep -Hn '^import[[:space:]]' "$f"; done
# 注意：不要用 locate 作为基线——数据库可能缺失/过期/被操纵

# ② sitecustomize.py / usercustomize.py（本能力包补充，CPython 内置的自动执行机制）
python3 -c 'import site; print(site.getsitepackages()); print(site.getusersitepackages())'
find / -name 'sitecustomize.py' -o -name 'usercustomize.py' 2>/dev/null | while read f; do
  echo "== $f"; ls -l "$f"; head -30 "$f"; done

# ③ 运行中进程是否被注入了 PYTHONPATH（而非检查自己的 shell）
grep -aH 'PYTHONPATH=' /proc/*/environ 2>/dev/null | cut -c1-160
```

### 专项 19：udev 后门

```bash
# 路径统一为 /usr/lib（/lib 通常是指向 /usr/lib 的软链）
ls -la /etc/udev/rules.d/ /usr/lib/udev/rules.d/ /run/udev/rules.d/
# 只看"赋值给外部程序"的动作，排除发行版内建，否则输出淹没在噪音里
grep -rnE 'RUN(\{program\})?\+?=' /etc/udev/rules.d/ /usr/lib/udev/rules.d/ /run/udev/rules.d/ \
  | grep -v '{builtin}'
grep -rnE 'IMPORT\{program\}|PROGRAM\+?=' /etc/udev/rules.d/ /usr/lib/udev/rules.d/ /run/udev/rules.d/
# 结合文件时间与同版本对照：非发行版自带规则 + 时间落在攻击窗口 = 高度可疑
```

---

## 三、账户与提权

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 21 | 新增/异常账户 | `getent passwd`；`cat /etc/passwd`；**比对家目录是否真实存在**：`awk -F: '{print $1,$6}' /etc/passwd \| while read u h; do [ -d "$h" ] \|\| echo "无家目录: $u"; done` | `nologin` 账户也能用于 SFTP 传输 |
| 22 | UID 0 账户 | `awk -F: '$3==0 {print}' /etc/passwd` | 任何非 root 的 UID 0 账户都是后门 |
| 23 | 密码字段被写入 | `awk -F: '$2!="x"' /etc/passwd`；`awk -F: '$2==""' /etc/shadow` | passwd 第二列非 `x` = 口令可直接比对；shadow 第二列为空 = 空口令可登录 |
| 24 | sudo 配置 | `cat /etc/sudo.conf /etc/sudoers`；`ls -la /etc/sudoers.d/`；`grep -rn 'NOPASSWD\|ALL=(ALL)' /etc/sudoers /etc/sudoers.d/` | 关注 `NOPASSWD`、通配的命令路径（可被替换绕过） |
| 25 | SSH 密钥 | `cat ~/.ssh/authorized_keys`（**所有用户**）；`find / -name authorized_keys 2>/dev/null`；`ls -la ~/.ssh/` | 攻击者常往 `authorized_keys` 追加公钥；同时看 `known_hosts` 可反推跳板机 |
| 26 | SSH 客户端配置 | `cat ~/.ssh/config /etc/ssh/ssh_config`；`grep -rn 'ProxyCommand\|LocalCommand' ~/.ssh/config` | `ProxyCommand` 可被用作隐蔽通道 |
| 27 | PAM 后门 | `ls -la /lib*/security/`；`rpm -Va pam`/`debsums pam`；`grep -rn 'pam_exec\|pam_permit\|pam_rootok' /etc/pam.d/` | 三类：改库、改模块、改配置。**优先级：先用包管理器校验完整性** |
| 28 | 特殊权限文件 | `find / -xdev -type f -perm /4000 2>/dev/null`；`... /2000`；`... /6000` | **加 `-xdev` 避免遍历其他挂载点**。发现陌生 SUID 后必须用 `rpm -qf`/`dpkg -S` 反查属于哪个包 |
| 29 | capabilities | `getcap -r / 2>/dev/null` | `cap_setuid`/`cap_sys_admin`/`cap_dac_read_search` 授予普通程序 = 提权面 |
| 30 | 登录信息 | `last -Fai \| head -50`；`lastlog`；`lastb \| head -50`；`who -a`；`w` | `lastb` 的失败登录暴增 = 爆破；成功登录紧跟其后 = 爆破成功 |
| 31 | 提权时间点比对 | 将上表发现的异常文件 mtime/ctime 与 `last`/`journalctl` 的登录时间对齐 | 这是把"有可疑文件"变成"谁、什么时候放的"的关键一步 |

---

## 四、日志与审计

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 32 | 认证日志 | `journalctl -u sshd --since '7 days ago'`；`cat /var/log/auth.log`/`secure` | 爆破特征：单源 IP 大量 `Failed password` 后出现 `Accepted` |
| 33 | 计划任务日志 | `journalctl -u crond`；`grep CRON /var/log/syslog`；**`journalctl -u <可疑timer>.timer`** | 手册只查 crond，**必须把 timer 的日志一并看** |
| 34 | 审计日志 | `ausearch -ts recent`；`aureport --summary`；`tail -n 200 /var/log/audit/audit.log` | 若 **auditd 未运行**，本身就是发现（被攻击者停掉）——要明确写进结论 |
| 35 | 日志完整性 | `ls -la /var/log/`；重点查**断档**：`ls -la /var/log/auth.log*` 的大小/时间跳变、gzip 归档是否缺失 | 攻击者最常做的是"定向删除包含自己 IP 的行"，表现为**日志体积与时间区间不匹配** |
| 36 | 日志被篡改的迹象 | `stat` 各日志文件的 mtime；`grep -c '' /var/log/auth.log` | 日志文件 mtime 早于其内部最后一条记录的时间 = 被截断/回填 |
| 37 | 应用日志 | Web（`access.log`/`error.log`）、数据库、中间件的日志与错误日志 | 入侵入口常在此。关注 `POST` 到可疑脚本、异常 UA、非常大或非常小的 200 响应 |
| 38 | history | 见下方专项 | |
| 39 | 内核与启动日志 | `journalctl -k --since '7 days ago'`；`dmesg -T` | 内核模块加载、OOM（挖矿常伴随）、异常 oops |

### 专项 38：history 检查

```bash
# 每个用户的历史
for h in $(find /home /root -maxdepth 2 -name '.bash_history' 2>/dev/null); do
  echo "===== $h"; ls -la "$h"; tail -50 "$h"; done

# 结构性异常：只读属性 / 符号链接 / 大小异常 / 明显被截断
lsattr $(find /home /root -maxdepth 2 -name '.bash_history') 2>/dev/null
```

**history 不完整的四种情形**（缺失不等于没执行，反之也不成立）：
1. 被清空或设置不记录（`history -c`、`unset HISTFILE`、`HISTFILE=/dev/null`）
2. SSH 异常中断，缓冲区内命令未落盘
3. 命令前带空格（`HISTCONTROL=ignorespace`）
4. 通过 `ssh host "cmd"` 直接远程执行，不进 history

> **时间显示**：`export HISTTIMEFORMAT='%F %T '` 只对**设置之后**的命令生效。设置之前的历史**时间是推算出来的，不可信**——必须与 `auth.log` 的登录时间交叉验证。

---

## 五、网络与隧道

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 40 | 端口与进程映射 | `ss -pantu`；`ss -pantup`；`lsof -i:PORT`；`lsof -i:PORT -nP` | `ss` 显示进程名为空（权限不足或被隐藏）→ 用 `lsof` 或由 `/proc/*/net` 反查 |
| 41 | 由对端 IP 定位进程 | `ss -pantu \| grep <对端IP>`；`lsof -i @<对端IP>` | 找不到时进入隧道排查 |
| 42 | **防火墙（完整表）** | 见下方专项 | **只查 `iptables -L` 会漏 nat 表与 nft 规则** |
| 43 | 隧道识别 | `ss -tnp`（SSH 隧道特征：本地/远程转发端口）；`ss -tnp \| awk '$4 ~ /127\.0\.0\.1/ \|\| $4 ~ /\[::1\]/'` | 本地到本地的连接对（`127.0.0.1:x → 127.0.0.1:y`）是隧道典型特征 |
| 44 | eBPF 定位进程 | `bpftrace` 脚本按对端 IP 匹配 `__dev_queue_xmit`（手册 P88 提供，可用） | 适用于 ICMP/DNS 等无端口可查的隧道。**注意：bpftrace 需另行安装，且高层封装协议可能绕过该 hook** |
| 45 | DNS 隧道 | 检查 `ss -pantu \| grep ':53'` 与大量长域名查询；`journalctl -u systemd-resolved` | 特征：短时间、单一目标、频繁请求；域名长度异常（编码数据） |
| 46 | C&C 隐藏对抗 | 参考手册"知识点附录 0x05"：查看 DNS 缓存、改 hosts 固定解析、自建监听验证 | 思路可用：**把域名固定为 IP 后再用 eBPF/抓包定位进程** |

### 专项 42：防火墙完整检查（修正手册盲区）

```bash
# iptables 四表全查（-L 默认只看 filter）
iptables -t filter -L -n -v
iptables -t nat    -L -n -v      # ← 端口复用主战场（REDIRECT/DNAT）
iptables -t mangle -L -n -v
iptables -t raw    -L -n -v
iptables-save | tee /evidence/iptables-save.txt      # 一次导出，最可靠

# nftables（RHEL8+/Ubuntu20.04+ 默认后端，iptables -L 可能看不到直接 nft 添加的规则）
nft list ruleset | tee /evidence/nft-ruleset.txt
nft list tables

# firewalld（CentOS7/8 默认）——看配置视图与真实规则是否一致
firewall-cmd --list-all-zones
```

**判读**：重点关注 `nat/PREROUTING` 里的 `REDIRECT --to-port`、`DNAT`，以及 `mangle` 里的 `MARK`/`TEE`。

---

## 六、文件系统与完整性

| # | 检查项 | 命令 | 判读要点 |
|---|--------|------|---------|
| 47 | 软件包完整性 | RHEL 系 `rpm -Va`；Debian 系 `apt install debsums && debsums --all --changed` | **无基线的系统上输出巨大**，应优先按"被调用的关键命令"筛选：`ss ps ls netstat top find grep sudo` |
| 48 | 关键命令替换检测 | **用随身 busybox 复跑**；对 `ls`·`ps`·`ss`·`find` 做哈希比对：`sha256sum $(which ps) && rpm -qf $(which ps)` | 手册提到要用 busybox，但**没写进 `0x33` 排查步骤** —— 这里补上 |
| 49 | 敏感目录 | `ls -la /tmp /dev/shm /var/tmp`；`find /tmp /dev/shm /var/tmp -type f -newermt '-7 days' 2>/dev/null \| head -100`；`ls -la /root /home/*/.ssh` | `/dev/shm` 是内存文件系统，重启清空 → **必须在重启前查** |
| 50 | 时间窗口检索 | `find / -xdev -newermt 'YYYY-MM-DD HH:MM' ! -newermt 'YYYY-MM-DD HH:MM' -type f 2>/dev/null` | 用第 31 步确定的时间窗去捞文件，比全盘扫描精准得多 |
| 51 | btime（创建时间） | `find / -xdev -newerBt 'YYYY-MM-DD HH:MM' -type f 2>/dev/null`；`stat -c '%n %w %y' FILE` | `btime` 需文件系统支持（xfs/ext4 较新内核）——**不支持时 `%w` 显示 `-`，不要误判为"文件无创建时间"** |
| 52 | 特殊文件属性 | `lsattr -R / 2>/dev/null \| grep -E '^....-?[ai]'`；`chattr -i/-a FILE` 解除 | `+i` 不可改不可删、`+a` 只可追加 |
| 53 | 隐藏挂载 | `cat /proc/self/mountinfo`；`findmnt -R`；对比 `lsblk -a` | bind mount 常被用于隐藏 `/proc/PID` 或覆盖目录。**看挂载要用 `mountinfo`（含 bind），不要只看 `mount`** |
| 54 | 目录与 inode | `ls -li`；**文件名乱码时用 inode 删除**，见下方专项 | |
| 55 | 文件删除受阻 | `lsof FILE`（被占用）；`lsattr FILE`（`a`/`i`）；父目录 `SBIT`（t 位） | 三种原因，逐一排除 |

### 专项 54：用 inode 删除乱码文件名（**修正手册写法**）

```bash
# 取 inode
ls -li            # 或 stat -c '%i %n' <目录>/*

# 正确：用 . 而非 ./*，否则隐藏文件被 glob 排除（这正是手册"注意事项"警告过的问题）
find . -maxdepth 1 -inum <INODE> -print
find . -maxdepth 1 -inum <INODE> -exec rm -i {} +      # 交互式，推荐
find . -maxdepth 1 -inum <INODE> -delete               # 确认后再用
find . -maxdepth 1 -inum <INODE> -print0 | xargs -0 rm -f   # 文件名含空格/特殊字符也安全
```

> **手册原文用 `find ./* -inum`，与它自己"注意事项"里 `rm ./*` 不删隐藏文件的警告自相矛盾**——`./*` 展开时已排除点开头的条目。
> 恶意文件用 `.` 开头是常规操作，这会导致"删不掉"的问题依旧删不掉。

---

### 专项 55b：隐藏文件往往是**正常文件的副本** —— 先看**属主**，再做 `diff`（✅ 实测 2026-10-21 · V-631）

> **场景**：攻击者或"内鬼"把数据/后门藏起来。做法几乎总是**复制一个正常文件再改一行**，而不是从零造一个新文件。
> 因此**不必遍历内容**：先用「属主变化」一眼筛出可疑对象，再用 `diff` 定位那一行。

```bash
# ① 隐藏目录 / 隐藏文件（web 根下最常见）
find <webroot> -maxdepth 3 -name '.*' \( -type f -o -type d \)

# ② 属主变化（最强的一眼判据）：Web 进程只能写出 www 属主的文件，
#    出现 root 属主的 web 目录文件 ⇒ 一定发生过 root 级操作
find <webroot> -maxdepth 3 -type f ! -user www -ls

# ③ 与同名原版逐行比：通常只多一行
diff <原版路径> <可疑副本路径>
```

实测对照（同一份文件的两处副本）：

```
-rwxr-xr-x 1 www  www  1169 Sep 26  2023  api/alinotify.php
-rwxr-xr-x 1 root root 1224 Mar 20  2024  .api/alinotify.php     ← 属主变了，长度 +55
$ diff api/alinotify.php .api/alinotify.php
57a58
> $flag2 = "flag{...}";                                          ← 唯一增行
```

**判据（按成本从低到高，命中即停）**

1. **属主 ≠ 目录常规属主**：最便宜，且**早于任何内容比对**给出线索。
2. **同名文件存在于两个位置**：一个正常目录 + 一个隐藏目录（`.api/`、`.cache/`、`.user.ini` 之类）。
3. **`diff` 只有单向增行**：说明它是「原版 + 一行」，不是独立文件。

**边界**

- 副本的 **mtime 可被 `touch -r` 统一** ⇒ **mtime 相同不能排除**；属主与内容才是硬判据。
- 若原版也被改过，`diff` 会给双向差异 ⇒ 此时要拿**发行包 / 安装包里的原件**做基线（同 V-620 的「与包内原件逐字节一致」）。
- 载体不一定是 PHP/文本：注释里、`0`/`1` 命名的空文件、图片 EXIF、数据库字段都可能藏东西 ⇒ 目录级 `find` 之后仍要走日志交叉（V-630）。

---

## 七、加固基线偏离（**不是后门检查，是入侵线索**）

> **定位说明**：手册把以下三项放进"常规安全检查（找隐藏后门）"，容易让人误以为"值正常 = 没有后门"。
> 正确定位是：**这些是加固配置，值偏离默认基线是"有人动过系统"的线索**。
> 例如攻击者把 `ptrace_scope` 设为 0 是为了方便注入，把 ASLR 设为 0 是为了稳定利用——
> **偏离本身不是后门，但它是后门的好邻居**。

| 项 | 命令 | 正常基线 | 偏离意味着 |
|----|------|---------|-----------|
| ptrace_scope | `cat /proc/sys/kernel/yama/ptrace_scope` | Ubuntu 默认 `1`；**CentOS 7 可能无此文件（Yama 未启用），缺失≠异常** | `0` = 任意进程可 ptrace 任意进程，便于注入/窃取内存 |
| ASLR | `cat /proc/sys/kernel/randomize_va_space` | `2` | `0` = 关闭地址随机化，便于稳定利用漏洞 |
| capabilities | `getcap -r / 2>/dev/null` | 稀少 | 出现 `cap_setuid`/`cap_sys_admin` 等 |
| 模块签名 | `zgrep CONFIG_MODULE_SIG /boot/config-$(uname -r)` | 视发行版 | 与 `0x31 签名不合法模块` 联合判断 |
| 持久化 sysctl | `grep -rn 'ptrace_scope\|randomize_va_space' /etc/sysctl.conf /etc/sysctl.d/` | 通常无 | **运行时值被改 + 配置文件里也有 → 说明是刻意持久化的** |

> ⚠️ **`ptrace_scope` 的语义是"谁可以 ptrace 谁"（Yama LSM 授权范围），与 fork 无关。** 手册原文"禁止 ptrace 进行一些操作，比如 fork"是错误描述。

---

## 八、容器 / 虚拟化（补充，手册未覆盖）

| 检查项 | 命令 | 判读要点 |
|--------|------|---------|
| 容器逃逸面 | `docker ps -a --no-trunc`；`docker inspect --format '{{.HostConfig.Privileged}} {{.HostConfig.PidMode}} {{.Mounts}}' $(docker ps -q)` | `Privileged=true`、`PidMode=host`、挂载 `/var/run/docker.sock` 或宿主 `/` 都是逃逸面 |
| 容器内后门 | `docker exec` 进可疑容器查 crontab、`/proc`、启动脚本 | 容器重启即丢 → **重启前必须查** |
| K8s | `kubectl get pods -A -o wide`；`kubectl get clusterrolebinding -o wide`；检查 `privileged` 与 `hostPath` | 集群沦陷的横向价值远高于单机 |

---

## 九、每一项都要产出的三样东西

排查不是"跑命令",每一项检查都要留下：

1. **命令**（原文，可直接复核）
2. **原始输出**（不改写、不截断、存文件并登记哈希）
3. **判读结论**，且必须标注证据强度：
   - `【已证实】` —— 有原始日志/文件/内存直接支撑
   - `【高度可疑】` —— 符合已知 TTP，但缺少直接证据
   - `【待验证】` —— 仅凭现象推测，未闭环

> **禁止**把"未发现异常"写成"系统安全"。正确表述是：
> "在本次检查覆盖的 39 项范围内未发现异常；未覆盖项为 X、Y、Z，原因为……"

---

## 十、持久化专项补充：systemd 的六种落地形态（第 56–61 项，真机实测 · V-19）

> **为什么单列一节**：只跑 `systemctl list-timers` 就认为"查过 systemd 持久化了"，
> 会漏掉 **T2 / T5 / T6** 三种。六种形态已在授权主机（Ubuntu 26.04）全部实测落地，
> 并逐一验证了"功能是否真实生效"与"能否被检出"。

| # | 形态 | 落地位置 | 功能是否生效 | 检出命令与已知盲区 |
|---|---|---|---|---|
| 56 | timer + service（`enable --now`） | `/etc/systemd/system/*.timer` | ✅ 实测 3 秒触发 | `list-timers --all`、`list-unit-files` 均可见 |
| 57 | **timer 仅落盘、不 enable** | 同上 | 未启动（无人唤起） | ⚠️ **`list-timers --all` 与 `list-units --type=timer` 均看不到**（单元未被加载）；只有 `list-unit-files` 能看到 |
| 58 | socket 激活 | `*.socket`（`ListenStream=`） | ✅ 真实监听，连接即拉起服务 | `ss -lntp`；⚠️ **监听方显示为 `systemd` pid=1**，不代表无害（见 V-20） |
| 59 | path 监视 | `*.path`（`PathExists=`） | ✅，且**反复触发**（触发条件未被消费 → 紧循环） | `systemctl list-units --type=path` |
| 60 | **drop-in 覆盖** | `<unit>.service.d/override.conf` | ✅ 被 systemd 接受 | ⚠️ **不新增单元名**，`list-unit-files` 条数不变 → 按单元名盘点完全查不到，**必须做文件级比对** |
| 61 | **generator** | `/etc/systemd/system-generators/*.sh` | ✅ 产出 `generated` 状态单元 | ⚠️ **`/etc` 与 `/usr/lib` 中 0 个单元文件**，实体只在 `/run/systemd/generator/`（tmpfs，重启由 generator 重建）→ 必须查 generator 目录 |

**推荐直接抄的到位写法**：

```bash
# 1) 真实单元文件（Ubuntu 下 /etc/systemd/system 绝大多数是符号链接，真实文件很少）
find /etc/systemd/system -type f -printf '%TY-%Tm-%Td %TH:%TM  %s  %p\n' | sort
# 2) 只看"不属于发行版自带"的单元
systemctl list-unit-files --no-pager | grep -vE '/usr/lib|^UNIT'
# 3) drop-in 与 generator —— 最容易漏的两处
find /etc/systemd/system -maxdepth 3 \( -name '*.d' -o -name 'override.conf' \)
ls -la /etc/systemd/system-generators/ /run/systemd/generator/
# 4) 目录结构指纹（做变更比对用；注意目录 mtime 会因增删而变，本身就是线索）
find /etc/systemd/system -printf '%y|%p|%s\n' | LC_ALL=C sort | md5sum
```

**判读基线（Ubuntu 26.04 实测）**：`/etc/systemd/system` 下**真实文件仅 5 个、符号链接 118 个**；
`/etc/systemd/system-generators/` 下**仅 1 个**系统自带项（`systemd-gpt-auto-generator -> /dev/null`）。
→ **该目录出现任何新的真实文件、或 generator 目录出现第 2 个条目，均为强异常信号。**

> ⚠️ **配套事实**：本环境 **auditd 未安装、FIM 未开 realtime/whodata、扫描周期 12 小时**，
> 因此植入上述持久化后**告警为零**（机制性缺口，非偶然）。详见 `field-verified-baseline.md` V-18。

---

## 十一、内存取证：AVML 路线（第 62–65 项，实测可用且**无需加载内核模块**）

**结论先行**：本环境（Ubuntu 26.04 / 内核 7.0 / VMware）下，**不加载任何内核模块**即可完成
物理内存采集 —— 用 AVML 读 `/proc/kcore`。**不要把"内存取证"与"加载 LiME 模块"绑定**。

```bash
# ① 备工具并核对校验和（离线或经代理获取）
curl -L -o /var/tmp/avml GitHub 上 microsoft/avml 仓库 Releases 页的 v0.20.0 资产（网页链接）
sha256sum /var/tmp/avml     # v0.20.0 x86_64 静态：a67010b0…6dc9（建议双端独立下载比对）
chmod +x /var/tmp/avml

# ② 必须 root —— AVML 要读 /proc/iomem，普通用户直接报 need CAP_SYS_ADMIN
sudo /var/tmp/avml acquire --source /proc/kcore /var/tmp/mem.img

# ③ 独立校验，不要只看"跑完了"
ls -l /var/tmp/mem.img
od -An -c -N8 /var/tmp/mem.img      # 头部应出现 E M i L（LiME 兼容格式，可直接全文检索）
```

| # | 硬性事项 | 实测证据 |
|---|---|---|
| 62 | **镜像落点必须是真实磁盘，不能是 tmpfs** | 本环境 `/tmp` 是 tmpfs（7.6 G），内存 15 G 的主机会直接撑爆 → 改用 `/var/tmp` 或专用目录，并预留 ≥2 倍内存空间。★ **v1.31.21 已在 16 GiB 主机实测印证**（V-75：15 GB 镜像落 `/var/tmp` 成功；`/tmp` 若用必爆） |
| 63 | **镜像大小 ≠ 额定内存** | System RAM 恒为 8.00 GiB，两次采集得到 **5.65 GiB / 7.55 GiB**。报告写实际字节数并附 `/proc/iomem` 对照，**不得凭"应等于内存容量"断言** |
| 64 | **上一份镜像会污染下一次采集** | 5.65 GiB 镜像落盘后进入 page cache，下一次采集直接膨胀到 7.55 GiB → **连续采集前先移走/删除上一份** |
| 65 | **验证"镜像真有内容"须植入标记，且标记绝不能落盘** | 见下表；首轮实验因标记写进留存元数据文件而得出**相反结论**，后经双向复现纠正（V-22） |

**三类标记与实测命中**（`grep -abo` 取字节偏移，`LC_ALL=C` 防二进制被判 text）：

| 标记类型 | 模拟场景 | 实测结果 |
|---|---|---|
| 进程**环境变量** | 藏凭据/密钥 | ✅ 命中，上下文可见 `sleep.1200.IRVFY_A=…SHELL=/bin/bash…`（进程环境块） |
| 进程**堆内存** | 明文密钥/配置 | ✅ 命中，含 `_types` / `c_short` 等结构化上下文 |
| **已删除文件内容** | "文件删了也能捞回来" | ✅ 可恢复，但**通常不完整**（1 MiB 文件仅捞回约 1.8%） |

> ⚠️ **验证实验的第一原则：测试标记不得写进任何留存的元数据/日志文件。**
> 否则检索命中的是你自己的元数据，会得到假阳性或假阴性。

---

## 十二、排查动作的现场污染清单（给排查者自己看的）

排查会改变现场。以下路径均为**实测确认**，不是推测：

| 动作 | 改变了什么 | 实测证据 | 规避方式 |
|---|---|---|---|
| `ss` / `netstat` | **内核模块表**（按需加载 `inet_diag` + `tcp_diag`） | 卸载两者后计数 64；再跑一次 `ss` 回到 66，**双向复现** | 要留"模块表"作证据，**必须先于 `ss` 采集** |
| 读 `/proc/*/environ` | 无副作用，但**非 root 读不到**（实测 rc=1） | 采集环境变量必须提权 | 提前规划提权路径 |
| 写内存镜像 | page cache 膨胀，**污染下一次采集** | 见第十一节第 64 条 | 采集之间清理镜像文件 |
| `mount --bind` 测试 | 挂载表条目 | `mountinfo` 可检出（字段数稳定 11） | 测试后 `umount` 并做前后逐字节比对 |
| 植入 systemd 测试单元 | 目录 mtime 与 `*.wants` 符号链接 | 结构指纹可回基线，但 `timers.target.wants` 等**目录 mtime 变新** | 清理后**如实说明 mtime 变化**，不得声称"完全无痕" |
| **建证据目录时未设 umask**（V-809） | **目录权限 755** ⇒ 同机**任何用户**可读走登录 IP / 进程 cmdline（可能带口令参数）/ 账户清单 | 默认 `umask 0022` ⇒ `mkdir` 造出 **755**；设 `umask 077` ⇒ **700**（2026-10-27 实测） | **`umask` 必须先于 `mkdir`**（事后 chmod 有「短暂可读」窗口）；**已存在的目录只告警、不擅自 chmod**；收尾用 `stat -c '%a %U:%G'` **回读**打印 |

> **顺序铁律再强调**：`证据固定 → 分析 → 结论 → 处置`。
> 任何"先跑几条命令看看"的冲动，都会污染你正要用来下结论的那份证据。

---

## 十三、断网 / 离线应急专项（第 66–75 项，真机实测）

> **为什么单列一节**：前面十二节隐含一个前提——**网络还在**（能装工具、能下载、能上报、能对时）。
> 一旦主机**已拔网线 / 断网 / 隔离**，这条前提整体失效，必须换一套作业方式。
> 完整方法论见 `offline-ir-playbook.md`；本节只给**现场动作与判读**。

**断网后：能力归零的是「获取工具 / 远程接入 / 告警上报 / 时间同步」；**
**不受影响的是「读 `/proc` + `/sys` + `/proc/kcore` / 本地命令 / 磁盘与日志」。**

| # | 检查项 | 命令 / 动作 | 判读要点 |
|---|---|---|---|
| 66 | **断网能力缺口盘点** | 见下 | 先明确"哪些能力没了、哪些还在"，再决定取证路线；**断网不等于无法取证** |
| 67 | **告警缓冲是否只在内存** | 查 HIDS agent 的缓冲配置（Wazuh：`grep -A5 client_buffer /var/ossec/etc/ossec.conf`；ELK 系查 Filebeat 队列；其他 HIDS 查对应 agent 配置） | 实测 Wazuh `queue_size=5000`、`events_per_second=500`，**内存环形队列、不落盘**，agent 上无 alerts 目录 → **断电即永久丢失**。此为**各类 HIDS agent 的普遍行为**（上报受阻时缓冲在内存），非 Wazuh 独有 |
| 68 | **时钟漂移登记** | `date -u; timedatectl; chronyc tracking`；与可信外部时钟对一次 | 断网后 NTP 失效、时钟自由漂移 → **时间戳系统性偏移**，须显式标注"不可信"，时间线降级为近似区间 |
| 69 | **离线工具包自校验** | `00-kit-verify.sh`（哈希比对 + 静态性判定 + 无网可运行性） | 上机**第一件事**；实测 **13 通过 / 0 失败**、MANIFEST 覆盖 **771 文件**。**校验不过不得用于取证** |
| 70 | **只读取证快照（11 面）** | `01-triage.sh` | 一键抓全易失性数据并生成 `manifest.sha256`；**注意模块表须先于 `ss`/`netstat`**（V-23） |
| 71 | **离线内存采集** | `sudo 02-acquire-mem.sh`（内部为 `avml acquire --source /proc/kcore`） | **不需要加载内核模块**；脚本自动检查落点非 tmpfs、预留空间；`od -An -c -N4` 应见 `E M i L` |
| 72 | **离线内存分析** | `vol --offline -f <镜像> -s symbols linux.pslist` 等 | 纯 `PYTHONPATH` 加载，**不依赖 pip/venv**；`--offline` 必须加，否则会在符号表环节静默超时 |
| 73 | **离线符号表生成（准备阶段）** | `05-symbol-gen.sh`（由 dbgsym + dwarf2json 生成 ISF） | **必须联网阶段完成**；产出 `symbols/linux/<版本>.json.xz`（实测 360,829 符号 / 15,518 类型 / 3.2 MB） |
| 74 | **证据分卷打包与哈希链** | `04-package-evidence.sh <目录>` | 生成分卷 + `SHA256SUMS` + 链路监管说明；外送介质**只进不出** |
| 75 | **介质引入（摆渡）纪律** | `mount -o ro /dev/sdX1 /mnt` | 外部介质可能被投毒：**只读挂载**、先用独立副本、**不回带任何可写介质入内网** |

### 专项 66：断网能力缺口盘点

| 能力 | 断网前 | 断网后 | 应对 |
|---|---|---|---|
| SSH 远程接入 | ✅ | ❌ | 物理接触 / 串口 / 带外管理（IPMI / iDRAC / iLO） |
| `apt` / `pip` / `curl` | ✅ | ❌ | 走离线包（本环境**连 `pip` 都没有**，安装类路线直接作废） |
| 告警上报 | ✅ | ❌ | 见第 67 项——**告警退化为内存证据** |
| 时间同步 | ✅ | ❌ | 见第 68 项 |
| 读 `/proc`·`/sys`·`/proc/kcore` | ✅ | ✅ | **内存采集照常可行** |
| 本地命令 / 磁盘 / 日志 | ✅ | ✅ | 磁盘侧取证完全不受断网影响 |

### 专项 72：离线内存分析的加载方式（本环境实测的唯一可行路线）

本环境 Python **3.14** **无 `pip` / 无 `ensurepip` / 无 `python3-venv`** → 常规安装路线不可行。

```bash
# ✅ 正确：用离线包内的包装器（内部设 PYTHONPATH，加载 py/ 下的源码目录）
/opt/ir-kit/bin/vol --offline -f /var/tmp/mem.lime -s /opt/ir-kit/symbols linux.pslist

# ❌ 错误：python3 -m volatility3.cli   → No module named volatility3.cli.__main__
# ❌ 错误：pip install volatility3      → 本环境根本没有 pip
```

> 入口点是 `from volatility3.cli import main`（**不是** `__main__`）；
> 必需依赖**实际只有 `pefile`**（纯 Python）。

### 专项 73：符号表生成 + **ISF Schema 强约束**（本包踩过的坑）

```bash
# 准备阶段（需联网）：从 dbgsym 生成 ISF
05-symbol-gen.sh          # 输入：带 debug_info 的 vmlinux；输出：symbols/linux/<版本>.json.xz
```

> ⚠️ **切勿手动往 ISF 的 `metadata` 里加字段。** Volatility 3 自带的 JSON Schema 对 `metadata`
> 使用 `oneOf` 四分支且**每支 `additionalProperties: false`**，只允许
> `{format, producer}` / `+windows` / `+linux` / `+mac` 四种组合。**多一个键 → 四个分支全不满足
> → 报 `is not valid under any of the given schemas` → 整个符号表判定非法 → `linux.pslist`
> 报 `symbol_table_name not fulfilled`、一行进程都出不来。**
>
> 本包实测**正是因为自行添加了 `metadata.banner` 而整表失效**，删除后立即恢复。
> 符号匹配失败时的**正确排障顺序**：`banners` → `symbols.linux_banner.constant_data` →
> `metadata` 键是否合法 → 最后才怀疑版本不匹配、回炉重生成。
> **`metadata.banner` 从来不是合法字段，也不参与匹配。**

### 专项 75：怎么证明"离线真的可用"

```bash
# 构造真断网命名空间（不影响主机 SSH），在其中复跑核心链路
sudo unshare -n -- bash -c 'ip link; ip route; \
  /opt/ir-kit/bin/vol --offline -f mem.lime -s symbols linux.pslist'
```

实测：隔离内仅见 `lo`（DOWN）、无路由 → **真断网**；`vol` 仍成功，输出与联网时一致。
**"不联网"要靠 `unshare -n` 证，不能靠"我觉得它不联网"。**

> **实测闭环（Ubuntu 26.04 / 7.6 GB LiME 镜像）**：`linux.pslist` 输出含 `systemd` pid=1 的完整
> 进程表；`unshare -n` 下同样成功；三类植入标记（环境变量 / 堆 / 已删文件）**全部命中**。
> 技术细节：LiME 无 ELF note → Volatility 走 `LayerStacker` banner 匹配路径，**属正常行为**。


---

## 十四、处置侧：加固指令「写入 ≠ 生效」的四态（第 76–79 项，✅ 实测 2026-10-21 · V-624~V-627 / A234~A236）

> **为什么单列**：应急末尾的加固动作，最容易出的错不是「不知道改什么」，而是**改了、报成功了、其实没生效**。
> 下面四条都在真机上踩过，共同特征是——**命令 `rc=0`，配置文件里能看到那一行，但运行时行为没变**。
> 唯一可靠的验收方式是**回读运行时状态**，不是回读配置文件。

| # | 动作 | 假绿的形态 | 正确回读（唯一权威） |
|---|---|---|---|
| 76 | 改 `sshd_config` | 末尾追加 `X11Forwarding no`，`rc=0`、文件里有那行，但 `sshd -T` 仍是 `yes` | `sshd -T` 输出；改前先 `grep -nE '^[[:space:]]*<指令>' /etc/ssh/sshd_config` 看有没有**未注释的同类指令**在前 |
| 77 | 写 systemd drop-in | systemd **219** 不认识 `ReadWritePaths=`，只在 journal 里报 `Unknown lvalue`，**单元照常启动**、`is-active` 照样 `active` | `journalctl -u <unit> -n 50` 里搜 `Unknown lvalue`；219（CentOS 7）要用 `ReadWriteDirectories=`（V-625） |
| 78 | 给单元挂 `ExecStop=` 脚本 | 脚本放在 `700 root:root`，启动正常、停止报 `status=203/EXEC`（`Failed at step EXEC ... Permission denied`）——`Exec*` 以 `User=` 指定的身份执行，**不是 root** | `systemctl show -p User <unit>`；用 `su -s /bin/bash <User> -c '<脚本>'` 先验；脚本置 `755`（V-626） |
| 79 | 停服务做取证 | RPM 自带的 `redis-shutdown` 发的是**裸 `SHUTDOWN`（＝SAVE）**，每次 `systemctl stop` 都落一个 **77 B `dump.rdb`**，污染「攻击者是否 dump 过数据」的判断 | 停止前后 `ls -l <datadir>` 比对；主副本 mtime 与 size 是判据 |

**判据（可推翻式）**

1. **配置生效 = 运行时视图变化**，不是文件里出现那一行。凡是「追加一行」类的加固，一律用服务自己导出的有效配置回读（`sshd -T`、`nginx -T`、`postconf -n`、`redis-cli CONFIG GET`）。
2. **首次匹配生效的配置**（sshd 典型）：末尾追加**不会**覆盖前面的同类指令 ⇒ 先查冲突行，再追加，或者直接改那一行。
3. **systemd 的「写错不报错」是常态**：不认识的 lvalue 只进 journal，单元照常起来 ⇒ 写完必须去 journal 抓 `Unknown lvalue`，并按 `systemctl --version` 核对本版本可用哪些沙箱指令。
4. **`Exec*` 的执行身份 = `User=`**，不是 root。凡是要写日志、读密钥、创建 socket 的 wrapper，先按目标身份跑一遍。
5. **停服务本身可能改证据**：`ExecStop` 或服务退出钩子可能落盘、可能删临时文件。⇒ 停之前先记录数据目录清单与 mtime，停之后再比一次；能 `nosave` 停的（redis）就 `shutdown nosave`。
6. `systemctl is-active` 对**本次开机未加载**的单元返回 `unknown`（不是 `inactive`）⇒ 不能用它判断「服务没跑」（同 V-614）。

**负向验收（必做，否则是单向自证）**

加固后从**外部**再探一遍，确认是「挡住」而不是「服务没了」：

```bash
# 端口：分清 drop 与 refused —— drop 是超时，refused 是 RST，两者含义完全不同
nc -w 3 -vz <host> <port>     # 超时（无响应）＝ 被丢包规则挡住；Connection refused ＝ 没有监听
# 认证：用应被拒的身份实测（不要只读配置）
ssh <被拒用户>@<host> -o BatchMode=yes -o ConnectTimeout=5   # 期望 Permission denied
```

配套日志判据：`/var/log/secure` 出现 `User root from <ip> not allowed because not listed in AllowUsers` 才算真的拦了；
`ROOT LOGIN REFUSED` 计数**不增加**是正常的（`PermitRootLogin no` 在 `AllowUsers` 之前就拒了，走不到那一行）。

---

## 十五、授权靶机实战：redis 未授权 → root 文件写（第 80–84 项，✅ 实测 2026-10-21 · V-595~V-597 / V-622 / V-623）

> 场景：主机无 Web 服务，唯一暴露面 6379；`/root/.ssh/authorized_keys` 被写入了攻击者公钥。
> 这一节回答「**在没有任何流量证据的情况下，怎么把这件事定死，又怎么不把它定错**」。

### 80. 定级不需要 pcap：三个配置项 + 一条校验

```bash
grep -nE '^[[:space:]]*(bind|protected-mode)' /etc/redis.conf
grep -nE '^[[:space:]]*requirepass' /etc/redis.conf   # 期望：无输出（不是「弱口令」，是「无口令」）
rpm -V redis                                          # 期望：S.5....T.  c /etc/redis.conf
```

- **`bind 0.0.0.0` + 无 `requirepass` 行 + `protected-mode no` 三者同现** ⇒ 该实例对全网无认证开放，
  定级**不必等流量证据**（V-597）。配置项逐条回读，不要只看 `redis-cli CONFIG GET` —— 那读的是**当下**进程的值，
  进程已退出时等于什么都没证明。
- 前置条件要一并确认：`systemctl is-enabled firewalld` = `disabled`、`iptables -L INPUT -n` 首行 `policy ACCEPT`。
- `requirepass` 必须**锚行首**匹配：注释掉的行不算数；「文件里没有这一行」= 无口令，与「有口令但弱」是两件事。
- 时效性：包管理器升级会重写配置，`rpm -V` 的差异会消失 ⇒ 这条判据要求**取证趁早**。

### 81. 落盘物的格式与属主：两个最硬的判据

```bash
head -c 9 /root/.ssh/authorized_keys ; echo        # REDIS00xx ⇒ SAVE/BGSAVE 产物
stat -c '%U:%G %s %n' /root/.ssh/authorized_keys /var/lib/redis/dump.rdb
```

| 读数 | 结论 | 依据 |
|---|---|---|
| 目标文件头 9 字节 = `REDIS00xx` | 该文件由 redis `SAVE`/`BGSAVE` 生成，不是 `ssh-keygen` 或 `echo >>` 的产物 | V-595 |
| 同一 payload 出现在**两个路径**（默认 `dir` 与注入目标） | `dir` / `dbfilename` 被 `CONFIG SET` 改过 | V-595 |
| 目标文件体积 ≈ 空库 RDB 头（约 77 B）+ 注入串长度 | 可反推注入了几条 key | V-595 |
| 落盘物属主 `root:root` | **redis 以 root 身份运行**，此时「未授权 redis」等价于「未授权 root 文件写」 | V-596 |
| 落盘物属主 `redis:redis` | 走的是 systemd 单元，攻击面仅限 redis 用户可写路径 | V-596 |

三条硬边界：

1. **RDB 版本号随版本变**（3.2 = `REDIS0007`，7.x = `REDIS0011`）⇒ 判据写 `REDIS00` **前缀**，别硬编码 `0007`。
2. **`systemctl show redis -p User` / 单元文件里的 `User=redis` 是「声明」，推不出运行时身份** ——
   `/root` 权限 550/750，`redis` 用户根本写不进去，属主 `root:root` 就已经否掉了「走单元」这条路。
   与同一 mtime 窗口内的 sudo 日志（`COMMAND=/bin/redis-server /etc/redis.conf`）交叉，才能落到「人工前台启动」。
3. 纯文本公钥（无 RDB 头）只能说明「用别的方式写入」（如已有 shell），**不能套用本条**。

### 82. 「日志里没有连接记录」是假零 —— `Accepted` 是 verbose 级

- 默认 `loglevel notice` 下，redis **完全不记录客户端连接**：实测同机 `notice` 26 行日志、`Accepted` **0 行**；
  `verbose` 32 行、`Accepted` **3 行**（V-622）。而「启动」「ready to accept connections」两级都有。
  ⇒ **「有启动行、没有连接行」推不出「没人连过」**，不构成任何否定证据。
- 反过来：`redis.log` 里**出现** `Accepted <外网IP>` 是额外礼物，它只可能来自 `verbose`（或有人 `CONFIG SET loglevel verbose`）
  ⇒ 要同时记「为什么会有这么详细的日志」，本例的答案就是「配置被人从 notice 改成 verbose」，这本身是一条改动证据。
- **redis 3.2 不记录命令**：`MONITOR` 只有实时流、无历史，`redis.log` 只记连接与保存 ⇒
  **`CONFIG SET dir` 的具体参数读不出来**，只能由落盘物反推（V-595 / V-623）。别因为「日志里没有 CONFIG」就判「没被改过」。
- 「配置文件被改」≠「执行过 `CONFIG REWRITE`」：真正的 rewrite 会在文件尾部留 `# Generated by CONFIG REWRITE`；
  该标记不存在时，配置文件的所有者变化必须另找原因。

### 83. 「改配置并重载」的指纹：mtime + 30 秒内的 loopback shutdown

实测时间线（事件窗口 19:29:20–20:25:08，`redis.conf` mtime = 19:53:13）：

| 时间 | 事件 | 读法 |
|---|---|---|
| 19:27:57 | `Accepted <ATTACKER_IP>:54766` | 远程已连上 6379 |
| 19:44:53 | `Accepted 127.0.0.1:41594` → `User requested shutdown...` → 19:45:55 被 systemd 拉起 | 有人在机器上执行 `redis-cli shutdown` |
| **19:53:13** | **`redis.conf` mtime** | 配置被编辑 |
| 19:53:40 | `Accepted 127.0.0.1:41596` → shutdown → 19:53:41 重新 `Server started` | **30 秒内重载** |

- **`User requested shutdown...` 是 `SHUTDOWN` 命令的专属文案**（`systemctl stop` 走 SIGTERM，日志是另一句）
  ⇒ 出现它就等价于「本地有一个能连 6379 的 shell」。窗口内同型动作 5 次、全部来自 `127.0.0.1`。
- **「mtime 落在窗口内 + 紧随其后一次 loopback shutdown 与自动拉起」= 改配置并让它生效**，
  这是配置类后门/环境变更的标准指纹，比单看 mtime 强得多（V-623）。
- 能用**时间顺序排除**「改了什么」：19:27 远程已连上 ⇒ 影响「能否远程连」的那几项（`bind` / `protected-mode` / firewalld）
  在 19:53 **之前**就已生效，所以那次编辑改的**不是**它们。
- 「到底改了什么」在日志层面**不可知** ⇒ 如实写「未取证到」并给出排除项，比编一个归因好。要定死只能靠包内原件 diff（见 §十五·85）。

### 84. 配置自检的仪器：退出码不是判据

| 调用 | rc | stderr | 真实含义 |
|---|---|---|---|
| `redis-server /etc/redis.conf` + `timeout -s KILL 3` | 137 | 空 | 解析通过并成功监听（**这是我们想要的读数**） |
| 同上 + `--port 0` | **1** | **0 字节** | `# Configured to not listen anywhere, exiting.` 只写进 `logfile` |
| 同上 + 一个故意追加垃圾行的副本 | 1 | — | 阳性对照**也是 1** ⇒ 退出码没有区分力 |

- **`rc=1` 不能判「配置坏了」**（V-601 / V-615）。`port 0` 是隔离参数造成的主动 `exit(1)`，与配置内容无关。
- 正确仪器：**真实配置文件 + 零 argv + `timeout -s KILL 3`**；`rc=137`（被 KILL）即「解析通过」。
- **必须 `-s KILL` 而不是默认 `-s TERM`**：SIGTERM 会让 redis 退出前 `SAVE`，把刚清掉的 `dump.rdb` 又造出来。
- stderr 为空时**先去 `logfile` 指的位置找**，别因为 stderr 干净就判「没有报错」。
- `--test-memory` 是独立子命令，**不能与配置文件同给**；此时报的「第 N 行」会**越界**：
  实测文件 1053 行，报 `at line 1055`（1 个 argv 项）/ `1057`（3 个 argv 项）⇒ 可反推 `行号 − 总行数 − 1` = argv 第几项，
  `>>> '...'` 里出现引号包裹（`test-memory "1"`）也是 argv 指纹（V-616）。**行号越界 ⇒ 错在 argv，文件本身没过错。**

---

## 十五 bis、`rc.local` 持久化：真开关是可执行位（第 85 项，✅ 实测 2026-10-21 · V-598 / V-599 / V-600 / V-613 / V-614）

| 仪器 | `rc.local` = 755 | `rc.local` = 644 | 判据价值 |
|---|---|---|---|
| `systemctl is-enabled rc-local` | `static` | `static` | **零**（无 `[Install]` 段，与开关无关；`disable` 无从生效） |
| `/run/systemd/generator/multi-user.target.wants/rc-local.service` | EXISTS | absent | **硬判据 ①**（生成器 wants 链接是否被创建） |
| `journalctl -b -u rc-local` | `Started /etc/rc.d/rc.local Compatibility` | **`No entries`** | **硬判据 ②（最强）**：连「尝试启动」都没做 |
| `systemctl is-active rc-local` | `active (exited)` | `inactive` | 只说明「本次跑没跑」 |

- 单元的 `ConditionFileIsExecutable=/etc/rc.d/rc.local` 才是真开关；**改完 mode 必须 `systemctl daemon-reload`**，否则链接不重算、读数停在旧状态。
- 收口动作首选 `chmod 644`（回到包默认值）：它让条件每次开机都失败，**既不改单元文件、也不留「被 disable 过」的痕迹**。
  但只对 `ConditionFileIsExecutable` 有效 —— 若单元用 `ExecStart=/bin/bash /etc/rc.d/rc.local` 显式调用（绕过可执行位），chmod 无效，
  **收口前先看 `ExecStart`**。
- `sshd` 同理：**`#PermitRootLogin yes` 是注释行，但 CentOS/RHEL 7 的生效默认值就是 `yes`**
  （Debian/Ubuntu 才是 `prohibit-password`）⇒ 判「root 能否登录」**只能看 `sshd -T`**（V-598）。
  这解释了本案 91 次 root **口令**爆破为何成立 —— 若生效值是 `prohibit-password`，只会在认证前留下 `Failed publickey`。
- `is-active` 的 `unknown` 是**第三个状态**：`disabled` 且本次开机从未被 `start` 过的单元返回 `unknown`
  （既不是 `inactive`，也不是 `failed`）。判「服务没起来」用三件套：`status` 的 `Active:` 行 + `list-units --all` 是否
  `0 loaded units` + 直接证据（进程 / 监听端口 / `journalctl -b -u` 行数）（V-614）。

---

## 十五 ter、清理验收：预期值先写死，双向往返（第 86–88 项，✅ 实测 2026-10-21 · V-617~V-621）

### 86. 还原「真的干净」只有两个终局判据

| 验收方式 | 读数 | 真实状态 |
|---|---|---|
| 只看「关键指令改回去了」 | `bind 127.0.0.1` / `protected-mode yes` 都对 | **不干净**：文件仍多 24 B（首行 flag 与 `loglevel verbose` 都在） |
| 离线预测哈希 + 两轮收敛 | 两次清理都命中同一组哈希 | **仍不干净**：预测的变换本身漏了两项 |
| **`rpm -V redis`** | 第一次 `S.5....T.  c /etc/redis.conf` → 整文件覆盖后**零输出** | 唯一没有歧义的读数 |

- **终局判据只有两个**：与包内原件**整文件一致**（`rpm -V` 零输出），或无包时与「攻击前镜像」逐项哈希一致。
  二者都拿不到，就只能如实写「未还原到基线」（V-620）。
- 取包内原件的正确姿势：`rpm2cpio <pkg>.rpm | cpio -idm --quiet ./etc/xxx.conf`，**先用 `rpm -q --dump` 的 digest 证明原件自身**，再拿它当基准。
- 整文件覆盖会**连带回退运维改动**（本例把 `loglevel verbose` 一并退掉）。有业务改动时正确做法是「以原件为基线 + 逐项重新应用 + 每项留 diff 证据」。
- `rpm -V` 零输出要求 **mtime 也一致** ⇒ `cp -p` 或覆盖后 `touch -r`。

### 87. 预测算法必须先被反向证明

三段验收（V-618）：

1. **离线预测**：从原始副本算出应有的 size / md5 / sha256，并**先验证算法能还原发行版原件**
   （预测 sha256 = `683ff1e7…`，与 `rpm -q --dump` 的 digest 逐位相同 ⇒ 算法被反向证明，不是碰巧对）。
2. **上机比对**：脚本先落临时文件、**校验通过才覆盖**（不过就不覆盖，15/15 PASS）。校验不过还覆盖，会把现场改成第三种状态，比不改更糟。
3. **往返**：复位脚本跑一遍 → 与攻击态 5 个落点 12/12 逐字节一致（含 mode / owner）→ 再清理 → 回到同一组哈希。
   **两个方向都收敛，才排除单侧巧合。**
- 含人工判断的动作（是否设 `requirepass`、是否轮换 root 口令）**无法预测**，必须单列为「决策项」，不能混进自动验收。

### 88. 字节差是可加和的仪器；哈希算法不许混比

- 拿到包内原件后，**delta 必须逐行闭合到 0**：本例 `+21` = 首行 flag 行 `+23`、`bind` `−2`、`protected-mode` `−1`、`loglevel` `+1`，
  残差 0（V-621）。闭合不了 ⇒ 还有改动没找出来，**继续找，不要收口**。
- ★ **「镜像构建 / 厂家定制」不是一种解释，而是一个待验证的假设**。它一旦被用来消化字节差，就等于把「未知改动」洗成「已知无害」——
  本例代价是一次没清干净的清理被当成干净（21 字节里最大的 23 B flag 行从未被清）。
- **`rpm -q --dump` 的 digest 列是 sha256，不是 md5**（V-617）。把 `683ff1e7…` 当「打包 md5」再去比 md5，会得出「回不到打包值」的伪结论。
- `rpm -qlv <包>` 会连**软链接条目**一起命中（`rc.d/rc.local` 有两行：真文件 + `lrwxrwxrwx`），`awk '{print $1}'` 会拿到两个值
  ⇒ 取「应有权限 / 应有哈希」必须锚定 `$` 并改用 `--qf`（V-599）。
- `rpm -V` 对 `c`（config）文件报 `S.5....T.` 是**正常现象**：不能用「有差异」证明被篡改，也不能用「无差异」证明已还原。

### 89. 判据脚本自身的六类假绿（同一轮内全部踩到，V-619）

| 假绿形态 | 现象 | 正确写法 |
|---|---|---|
| `systemctl is-active` 的 `unknown` | 期望 `inactive` 却得 `unknown` ⇒ 误报 FAIL | 见 §十五 bis 三件套 |
| `sudo` 包裹的脚本里测 `sudo -n -l` | 打印的是 **root 的 sudoers** ⇒ 误判「低权用户已免密」 | `sudo -u <user> -l` |
| `sudo bash s.sh; echo ...; rm -f x` | 脚本语法错误时最终仍 **RC=0**（rc 来自最后那条 `rm`） | 末尾打 `RESULT=ALL_PASS` / `HAS_FAIL` 哨兵行，只看哨兵 |
| `case "$3" in $pat)` 而 `$pat` 带竖线 | 分支分隔符在展开前解析 ⇒ 永远走 `*` 分支 | 带竖线的多选匹配改用正则断言 `[[ ... =~ ]]`，不用 `case` |
| `pgrep -c X` 配 `echo 0` 兜底、`grep -c X` 配 `echo 0` 兜底 | 无匹配时先打印 `0` 再以 rc=1 退出 ⇒ 实测值变成两行 | `-c` 本来就会输出 0，别再配兜底 echo |
| `sed 's/^/前缀/后缀/'` | 未转义斜杠报错、**输出为空** | 换分隔符，或前缀不带斜杠 |

两条纪律：**每个断言必须同时打印期望值与实测值**（只打 `PASS` 等于没测）；
哨兵行也可能被脚本中途 `exit` 绕过 ⇒ 还要确认确实跑到了最后的 `DONE`。

---

## 十五 quater、恢复 `firewalld` 的前置闸门（第 90 项，✅ 实测 2026-10-21 · V-602）

```bash
grep -n 'service name' /etc/firewalld/zones/$(grep -E '^DefaultZone' /etc/firewalld/firewalld.conf | cut -d= -f2).xml
# 有 <service name="ssh"/> 才可以直接启；没有则先 --permanent --add-service=ssh
systemctl enable firewalld && systemctl start firewalld
systemctl is-enabled firewalld ; systemctl is-active firewalld ; firewall-cmd --state
```

- **启动前必须先回答「会不会把自己锁在门外」**：读 zone XML 确认放行 `ssh`。本例 zone 含 `ssh` + `dhcpv6-client`，
  且 `public.xml` 与 `public.xml.old` **sha256 相同** ⇒ 攻击者只停了服务，没改 zone。
- 「没锁死」的正面证据是**另建一条全新会话并成功执行命令**，不是「旧会话还活着」——旧连接已在 conntrack 里，不经过新规则。
- 恢复是 **`enable` + `start` 双动作**，且**分别回读**：只 stop 不 disable ⇒ 下次开机又起来；只 disable 不 stop ⇒ 当下仍生效。
- `--list-all` 的 `rich rules:` 之后会打印一行**只含制表符的空行**，是格式化产物（规则为空时也有），
  不能当「有未知规则」或「输出被截断」的证据。
- 本例**没有**实测「zone 不含 ssh 时启动会锁死」⇒ 前置检查是**必要但不充分**的保险；生产上应先挂一条带 `timeout` 的自回滚任务。

---

## 十六、采集仪器自身会骗人的六个面（第 91–96 项，✅ 实测 2026-09 · V-10~V-16）

> **为什么单列**：前面十五节讲「主机上有什么」；这一节讲**「你用的那条命令本身会不会给你假答案」**。
> 六条全部是**真机实测**，每条的共同形态是：**命令跑成功了，输出也合理，但结论是错的**。

| # | 项 | 一句话判据 | 证据 |
|---|---|---|---|
| 91 | `sitecustomize.py` 存在 ≠ 恶意 | 先 `dpkg -S` 查归属，再 `dpkg --verify` 查篡改 | V-10 |
| 92 | cgroup 路径反证进程归属 | 自称 `nginx` 却在 `/user.slice/…scope` ⇒ 几乎必是伪装 | V-11 |
| 93 | 线程视图必须 `-w` 与 `-T` **同时**给 | 缺 `-w` ⇒ 无 STAT 且路径截断 | V-12 |
| 94 | `mountinfo` + `mount` + `/proc/mounts` 三方比对 | 字段恒 11，可按位置解析 | V-13 |
| 95 | 双向比对必须**多轮交替采样**，且**判据有方向** | `/proc` 有 / `ps` 无 才是重点方向 | V-15 |
| 96 | 内存采集先过「前提九项」再谈可不可行 | 工具全 MISSING ≠ 不可行 | V-16 |

### 十六.1 `sitecustomize.py` 存在 ≠ 恶意（第 91 项 · V-10）

实测 `python3 -c "import sitecustomize"` **成功**，指向 `/usr/lib/python3.14/sitecustomize.py` ——
这是 **Ubuntu 发行版自带**的文件。⇒ 看到这个文件就报后门，是**把发行版基线当异常**。

**正确三步判据**：
1. **先查归属**：`dpkg -S /usr/lib/python3.14/sitecustomize.py`；
2. 属包管理则**查是否被篡改**：`dpkg --verify <pkg>` 或与源包比对哈希；
3. ★ **真正的可疑落点不是它**，而是 —— `/usr/local/lib/python3.*/`、`site-packages/`、
   用户目录下的 `usercustomize.py`，以及 **`PYTHONSTARTUP` 指向的脚本**。

### 十六.2 cgroup 路径可以反证进程归属（第 92 项 · V-11）

本机为 **cgroup v2 统一层级**：`/proc/self/cgroup` ⇒ `0::/user.slice/user-1000.slice/session-9.scope`；
`nginx` 主进程 ⇒ `0::/system.slice/nginx.service`。

⇒ ★ **判据**：cgroup 路径能反证进程**真实归属** —— 若一个自称 `nginx` 的进程其 cgroup 落在
`/user.slice/…` 或 `session-*.scope`，**几乎可断定是伪装进程**。**这比「看进程名」可靠得多**。

### 十六.3 线程视图：`-T` 与 `-w` 缺一不可（第 93 项 · V-12）

对某 HIDS manager 进程（`/proc/PID/task` 实测 **50 个线程**）：

| 命令 | 输出列 |
|---|---|
| `ps -T -p <pid>` | `PID SPID TTY TIME CMD` —— **无 STAT，COMMAND 被截断** |
| `ps -w H -T -p <pid>` | `PID SPID TTY STAT TIME COMMAND` —— **宽输出，含 STAT 与完整路径** |

★ **判读**：`Sl` / `D` / `Z` 对定性很关键（尤其 `Z` = 僵尸、`D` = 不可中断），
**缺 `STAT` 列等于放弃线程状态判据**；`-T` 与 `-w` **缺一不可**。

### 十六.4 `mountinfo` 是 bind 挂载的检出面（第 94 项 · V-13）

实测 `/proc/self/mountinfo` 与 `/proc/mounts` 同为 **30 条**，且**所有条目字段数均为 11**（本环境无可选字段）。
真实做一次 bind mount 后条目**立即出现**（带 `shared:94`），`umount` 后**归零**。

⇒ **字段固定 11 时可直接按位置解析**：
`mountID parentID major:minor root mountpoint options optional-fields - fstype source super-options`。
★ **判据**：**`mountinfo` + `mount(8)` + `/proc/mounts` 三方比对，任何一方缺项即为异常**
（这是检测「bind mount 覆盖 `/proc`、`/etc` 等关键路径」的有效手段）。

### 十六.5 双向比对：必须多轮交替采样，且判据**有方向**（第 95 项 · V-15）

连续 3 次采集，**每次都稳定出现 7 条差异**（`ps` 310 / `/proc` 309）——**这 7 条不是隐藏进程**：

- 「仅 `ps` 有、`/proc` 无」→ 逐条查证：`/proc/<pid>` 已不存在、`cmdline` 为空 ⇒ **采集窗口内退出的瞬态进程**；
- 「仅 `/proc` 有、`ps` 无」→ **0 条**；
- 5 次重复采样，差异 PID 集合**每次全不同** ⇒ 是进程生灭，**不是固定藏匿**。

**修正后的方法学（重要）**：
1. ★★ 两个命令**非原子**，中间必有进程生灭 ⇒ **直接比对必然产生假差异**（本机 ~7 条/次）
   ⇒ **必须交替多轮采样，只保留多轮中稳定出现的差异 PID**；
2. ★★ **判据方向不能对称**：`ps` 有 / `/proc` 无 ⇒ 多为瞬态退出，**低优先级**；
   **`/proc` 有 / `ps` 无 ⇒ 这才是隐藏进程该出现的方向，高优先级**；
3. 对候选 PID 必须**直接访问 `/proc/<pid>/{stat,exe,cgroup,cmdline}`** 交叉确认（见 V-14）；
4. `comm` 比较前统一 `LC_ALL=C sort`，否则报 `input is not in sorted order` **并给出错结果**。

### 十六.6 内存采集的「前提九项」清单（第 96 项 · V-16）

| 前提 | 实测（kernel 7.0 主机） |
|---|---|
| `/proc/kcore` | 存在，`-r-------- root root`，root 可读 ✅ |
| `/proc/kallsyms` | 首行含**真实地址**（未全屏蔽）✅ |
| `kptr_restrict` / `dmesg_restrict` | 均为 **1**（普通用户看不到内核指针 / dmesg） |
| 内核头文件 | `/lib/modules/$(uname -r)/build` **存在** ✅ |
| 编译器 | gcc 15.2.0 + make 齐备 ✅ |
| `insmod` | `/usr/sbin/insmod` ✅ |
| 模块签名强制 | `/proc/sys/kernel/module_sig_enforce` **不存在**（未启用）✅ |
| lockdown | **`[none]`** ✅ |
| 现成内存取证工具 | LiME / AVML / Volatility / gcore **全部 MISSING** |

⇒ ★★ **结论：工具全 MISSING ≠ 不可行** —— 上表九项齐备即**具备编译并加载 LiME 内核模块的完整条件**；
`/proc/kcore` 可作为**不加载模块**的替代读取通道。
★ 另一台同批主机**无 gcc** ⇒ 需**自带静态编译产物**（这条决定了现场是否要带预编译 `.ko`）。
★ **`kptr_restrict=1` 不影响 root 读 `/proc/kallsyms`**，但会影响**非 root 采集** ⇒ 采集务必以 root 执行。


---

## 十七、四条跨环境判据：同一命令在不同发行版/命名空间下的反转（第 97–100 项，v2.9.25 接线 · V-9 / V-57 / V-58 / V-290）

> §十六 讲「仪器本身会骗人」，本章讲**同一台仪器换一个环境就给出相反答案**。
> 四条都是「结论反转」型：不是判据不准，是**前提变了**。现场用之前先核前提。

### 97. `iptables` legacy 与 nft 后端：两条判据直接反转（V-57）

`iptables` 在 **legacy 后端**下，本包原有的 V-03 / V-04 两条判据**不成立（结论反转）**,
且 **`nft` 命令在 legacy 系根本不存在**。⇒ 排查前先定后端：

```
iptables --version          # 含 (legacy) 还是 (nf_tables)
ls -l $(which iptables)     # alternatives 指向
```

★ 这直接影响「规则是不是被清了」的判断：nft 系要看 `nft list ruleset`,
在 legacy 系用 `nft` 会报「命令不存在」，容易误判成「规则集为空」。

### 98. 跨 mount namespace 的挂载隐藏（V-58）

mount namespace 隔离下，**在宿主看不到的挂载，在被隔离的 namespace 里可能存在**。
三方比对（`/proc/mounts` / `/proc/<pid>/mountinfo` / `findmnt`）会给出**不一致的结果**,
这不是「某条命令错了」，而是**它们看的 namespace 不一样**（V-58）。
⇒ 判「有没有隐藏挂载」必须**在目标进程的 namespace 内**取一次
（`nsenter -t <pid> -m -- findmnt`），宿主侧的结果只能当对照。

### 99. `systemd` 的三个持久化面：timer / socket / path（V-9）

除了 `.service`，**`timer` / `socket` / `path` 是真实存在的持久化面**（V-9）。
判「有没有 systemd 持久化」只列 `*.service` 会漏三类：
- `.timer` —— 按时间触发，`list-timers` 才看得到
- `.socket` —— 按连接触发，`systemctl list-sockets`
- `.path` —— 按文件事件触发，**最隐蔽**，没有「正在运行」的直观状态

★ 这三类在 `systemctl list-units --type=service` 里**完全不可见**。

### 100. `efivars` 的权限型假零与命名差异（V-290）

读 `efivars` 时的「空结果」有两层原因（V-290）：
- **权限型假零** —— 非 root 读 `/sys/firmware/efi/efivars` 返回空或不报错地跳过；
- **命名体系差异** —— 不同厂商/内核版本给同一变量用**不同 GUID 前缀与大小写**,
  按固定名字 grep 会天然返回 0。

⇒ 判「有没有 UEFI 持久化」时，先 `ls` 目录本身（确认能读、确认有多少项），
再用**模式**匹配而不是固定名。★ 这条与 §十六 的「假零家族」是同一族：
**先证明能读到，再说没有。**

---

## 十八、Nacos 未授权 · 口令来源 · UID0 与公钥后门 · viminfo 时间戳（第 101–105 项，✅ 实测 2026-10-23 · Ubuntu 22.04 · V-702 / V-703 / V-704 / V-705）

### 第 101 项 · Nacos 未授权的判据是「三连 200」，杀伤在配置明文（V-702）

```
05:48:21  POST /nacos/v1/auth/users    → 200   创建用户
05:48:2x  GET  /nacos/v1/auth/users    → 200   枚举用户
05:48:3x  DELETE /nacos/v1/auth/users  → 200   删除用户
          User-Agent: Nacos-Server
```

- ★★★ **判据 = 伪造 `User-Agent: Nacos-Server` 绕过鉴权 ＋ 建号/枚举/删号同分钟三连 200**（自动化特征，非运维）；
- ★★★ **真正的杀伤是配置中心里的明文**：`GET /nacos/v1/cs/configs?dataId=…` 依次读到
  `config` / `log-level.yaml` / `alipay` / `redis_config`；derby 数据里检出统一口令与 `jdbc:mysql://<内网IP>:3306/<库>`；
- ★ **配置中心 = 横向放大器**：一台可未授权访问的 Nacos，等于把全网口令与数据库拓扑打包送出；
- 查法：`access_log` 找「谁读了什么」→ `data/derby-data` 找「读到了什么」→ 用口令去比对其他主机的登录日志。

### 第 102 项 · 口令来源用「时间空窗法」定性（V-703）

```
05:48 ~ 05:51  root  失败 69 次
05:53 ~ 05:54  admin 失败 139 次（最后一次 05:54:51）
       ┌──── 17 分钟无任何口令尝试 ────┐
06:11:31       root 登录成功（首次即成功）
```

- ★★★ 爆破工具不会「停 17 分钟再来一次成功」⇒ **口令来自外部获取**，不是爆破；
- ★★ 必须**同时**读 `btmp`（失败）与 `auth.log`（成功）；`btmp` 轮转后历史在 `btmp.1`
  ⇒ `lastb -f /var/log/btmp.1`，否则得出「无爆破」的错误结论；
- ★★★ **空窗里发生了什么才是答案**：本例空窗内（`06:09:58~06:10:44`）在读 Nacos 配置，配置里就有统一口令；
- ★★ **同口令跨系统复用**是横向主因 ⇒ 处置必须做**全环境同口令普查**。

### 第 103 项 · UID 0 隐藏账户 ＋ 公钥「自验」（V-704）

```
sys-update:x:0:0::/var/tmp/.sys:/bin/bash
```

| 项 | 本例值 | 判据 |
|---|---|---|
| UID/GID | `0:0` | ★★★ **UID=0 的非 root 账户一律视为后门**，名字像系统账户不构成免责 |
| HOME | `/var/tmp/.sys` | ★★ 易忽略目录（`/tmp`、`/var/tmp`、`/dev/shm`） |
| 创建时间 | `/etc/passwd` mtime `06:24:54`、`/etc/shadow` `06:31:49` | `passwd` 不存创建时间，**只能用文件 mtime 反推** |
| 公钥 | `/var/tmp/.sys/.ssh/authorized_keys`（`06:19:46`，注释 `sys@solar`） | 公钥**早于**账户创建 5 分钟 ⇒ 先铺路后建号 |
| **自验** | `06:31:54 Accepted publickey for sys-update … SHA256:gpcLRFx…` | ★★★ **攻击者自己登录成功过一次 ⇒ 后门确认可用** |

- ★★★ **「写进去了」≠「能用」**：公钥后门必须找到**成功登录记录**才算植入完成；
- 巡检：`awk -F: '$3==0' /etc/passwd` 必须是单行；
- 处置顺序：备份 `authorized_keys` → 锁账户 → 删公钥 → 改口令 → 重启后复验。

### 第 104 项 · `viminfo` 带 unix 时间戳，可逐条归属（V-705）

`/root/.viminfo` 每个条目后面跟一行带 epoch 的记录：

```
?/nacos.core.auth.enabled
|2,1,1766469489,47,"nacos.core.auth.enabled"      → 12-23 05:58:09
'1  124  54  /usr/local/nacos/conf/application.properties
|4,49,124,54,1766470453,"/usr/local/nacos/…"      → 12-23 06:14:13（= 文件 mtime）
'0  9  13  /usr/lib/systemd/system/sys-kernel-opt.service
|4,48,9,13,1766631108,"/usr/lib/systemd/…"         → 12-25 02:51:48（判题器部署）
```

- ★★★ **解码成时间线**：`date -u -d @<epoch>`，第 3/5 字段即操作时刻；
- ★★★ **与目标文件 mtime 对账**：秒级吻合 ⇒ 可信；对不上 ⇒ 该文件事后被别途径改过，该条失效；
- ★★★ **双操作者主机上按时间戳归属**：本例全部条目落在**建设期**与**判题期**，
  **攻击窗（12-24 06:11~06:31）零记录** ⇒ 正确定论是「攻击者未使用 vim」（不能排除 `-i NONE`），
  **不是**「攻击者搜 `accesslog.enabled` 准备关日志」——那三条检索属建设期改日志 pattern；
- ★★ 反取证结论另找支撑：`.bash_history` 只剩 `top`（70 B）才是「历史被清」的证据；
- 边界：`-i NONE` 不写、条目上限默认 100 ⇒「没搜过」只证明「最近 100 条里没有」。

### 第 105 项 · 判题器与构造痕迹（跨平台，见 `multi-host-lateral-ledger.md` §五 · V-706）

`/usr/sbin/sys-kernel-opt`（`Restart=always`，内嵌 4 个 `flag{}`、输出 `/var/flag/1..4`、探测 Nacos 用户）
**不是后门而是判题器**：部署源为建设机、时间晚于攻击结束、行为是「探测攻击是否完成」。
★ `/var/flag` 为空 ⇒ **不得把内嵌常量当已确认答案**。

## 十九、挖矿 + ELF 感染型病毒：三层复活源与处置顺序（第 106–110 项，✅ 实测 2026-10-24 · Ubuntu 24.04.3 · kernel 6.14 · V-734~V-736 / V-738 / V-739 · A265 / A267）

> **为什么单列**：本手册前十八节默认「恶意实体是**外挂**的」（一个进程、一个 cron、一个服务）——
> 删掉它就没了。这一节讲另一种形态：**恶意代码寄生在系统命令里**，于是「删掉恶意实体」这件事
> 从**一次性动作**变成了**必须按顺序做的三步**，顺序错了会得出「删不掉」的假结论。

| # | 项 | 一句话判据 | 判据号 |
|---|---|---|---|
| 106 | 三层复活源 | 停 cron、停服务之后**仍然复活** ⇒ 第三层是「被感染的命令本身」 | V-734 |
| 107 | `pkill -f` 自杀 | `-f` 匹配 cmdline，你的 shell 里就有那个字面量 | V-735 |
| 108 | 守护脚本零恶意代码 | 脚本干净不等于链路干净，看它调用谁 | V-736 |
| 109 | 感染面计数 | 双口径取交集，且先断「同 inode」 | V-739 |
| 110 | 断网主机的外联 | `SYN-SENT` ≠ 没有外联，报「在尝试、未建立」 | V-738 |

### 第 106 项 · 每切一层测一次，别套层数（V-734）

**现场形态**：`/tmp/kworkerds`（伪装内核线程 `kworker` 的名字），`kill -9` 后 **2 秒内**以新 PID、`PPID=1` 重起。

逐层切断并**每层都实测**：

| 层 | 载体 | 切断动作 | 切断后 |
|---|---|---|---|
| ① 计划任务 | `/etc/cron.d/0guardian` → `/usr/bin/.0guardian`（每分钟） | 移走 cron 文件 | **仍复活** |
| ② 服务守护 | `gkr-daemon.service`（`Restart=always`，2~4 秒一轮） | `stop` + `disable` | **仍复活** |
| ③ 被感染的命令 | 10 个系统命令被注入恶意代码 | 只有重装包才断 | 停 |

**根因**：ELF 感染型把「检查并拉起挖矿」的代码注入到 `ls` / `ps` / `cat` / `rm` / `ss` / `stat` / `top` / `wget` / `vim.tiny` / `sudo`。**任何进程**执行这些命令都会触发一次复活 —— 包括**你自己的排查命令**。这就是为什么「一边查一边活」：查的动作本身在喂它。

**★ 处置顺序（本条结论）**：**先修复程序 → 再清进程 → 最后清守护**。

反证：实测已删 cron、已停服务、已杀进程、连 `/tmp/kworkerds` 本体都 `rm` 了，**8 秒后仍在跑**。如果不按顺序，很容易得出「这个挖矿删不掉，得重装」的错误结论。

**配套确认**：`systemctl list-timers --all` 与 `/etc/cron.hourly|daily` 都查过，本例两者干净 ⇒ 才敢把结论收到「三层」。**「三层」是这个样本的形态，不是通用层数。**

### 第 107 项 · `pkill -f '<path>'` 会杀掉自己（V-735）

```bash
pkill -9 -f '/tmp/kworkerds'     # ✗ 通道立刻断开（rc=-1），本条命令后面的步骤全部没执行
```

**根因**：`-f` 匹配 `/proc/<pid>/cmdline` 全文，而**执行这条命令的 shell 自己就含这个字面量**。

**为什么比「命令失败」更危险**：同一批命令里**后面的步骤静默丢失**。实测 `pkill -f` 之后跟的 `rm -f /tmp/kworkerds` 实际没执行，下一轮复查才发现文件还在 —— 若后面跟的是「改配置 / 删计划任务」，会被误以为做完了。

**正解三选一**：

```bash
kill -9 <PID>                     # PID 已由 pgrep -x / ps 确定，最稳
pkill -x kworkerds                # -x 精确匹配「进程名」，不匹配 cmdline
pkill -f '/tmp/kworker[d]s'       # 必须用 -f 时，用字符类规避自匹配
```

### 第 108 项 · 守护脚本可以是干净的（V-736）

`/usr/bin/.0guardian` 全文（172 B）只有一行：`/usr/bin/stat /tmp > /dev/null 2>&1`。

「没有下载、没有 base64、没有反连 ⇒ 这脚本干净」—— **错**。它调用的 `stat` 被感染了，执行即触发复活。

**判据：脚本的恶意性看它调用链上的每个程序，不是看它自己。** bash 脚本里出现的每个绝对路径逐个过 `dpkg -V <path>` 或特征串 grep。

**反向也成立**：看起来纯功能的运维脚本可能是**干扰项**（本例 `restart_app.sh` 只有 `systemctl restart` 和一句吓人的 `kill -9`）。判据是**它在不在持久化链上**（被 cron / systemd / `rc.local` 引用），不是它长什么样。

### 第 109 项 · 感染面：双口径 + 同 inode（V-739）

```bash
dpkg -V 2>/dev/null | grep '^??5'                                  # 口径一：md5 不符
grep -rl --binary-files=binary '<特征串>' /usr/bin/ /usr/sbin/      # 口径二：特征串
```

两者**取交集**才敢写数：单靠前者会被**被篡改的 `md5sums`** 骗过；单靠后者会漏掉「注入了不同特征串」的变体。

**★★★ 先断同 inode**：Ubuntu 24.04 起 `/bin` 是 `/usr/bin` 的符号链接。`find /bin /usr/bin` 或对两个目录各 grep 一次，会把同一批文件**数两遍**（10 个变 20 个）。同理 `/sbin` ↔ `/usr/sbin`、`/lib` ↔ `/usr/lib`。

```bash
ls -lid /bin /usr/bin        # inode 相同 ⇒ 只扫一个
```

**与 V-731 同族**：分子/分母成对写，「子集不能大于全集」。`10 ≠ 20` 这种矛盾当场就能发现 —— 前提是你把**口径**写出来了，而不是只写一个数。

### 第 110 项 · 断网主机的外联要报三态（V-738）

靶机断网时 `ss -antp` 会是这个样子：

```
SYN-SENT  0 1  10.0.0.5:47312  →  104.21.6.99:10235  users:(("kworkerds",pid=NNN))
```

两种误读：①「不是 `ESTABLISHED` ⇒ 没外联」（**假零**）；②「有 `SYN-SENT` ⇒ 正在外联」（方向对，但漏了「未建立」）。

**正确表述：「外联在尝试、未建立」+ 目标 `IP:port` + 归属进程。** 这比 pcap 还直接，因为它自带进程归属。

**样本侧加强**：找**端口常量**。本例 `10235 = 0x27FB` 以网络字节序 `\x27\xfb` 出现 ⇒ 硬编码。**IP 常常不在样本明文里**（运行时解析或分片构造）⇒「样本里搜不到 IP」**不构成**「没有外联」。

**协议定性**：样本内 `{"id":1,"method":"login","params":{...}}` ⇒ **Stratum 矿池登录协议**，可直接定性为挖矿，不必等逆向结论。

## 二十、处置收尾：包管理器差异先归因，再决定动不动（第 111 项，✅ 实测 2026-10-24 · Ubuntu 24.04.3 · V-748 / A272）

### 第 111 项 · 最小改动原则：不动环境既有配置（V-748）

**现场形态**：清完挖矿后跑全量完整性校验，`dpkg -V` 报三处差异 ——
`/etc/nginx/sites-available/default`、`/etc/gdm3/custom.conf`、`/etc/pam.d/gdm-password`。
逐一比对内容后确认**与本次感染无关**（题目环境建成时就有的配置），**未回滚**，只在报告里列为「已核查未处置」。

**判据**：`dpkg -V` / `rpm -V` 证明的是「**与包管理器的记录不一致**」，**不是「被攻击者改过」**。
归因只有三类：① 包管理器记录陈旧（升级过）② 运维/环境有意修改 ③ 攻击者修改。
**处置动作只应作用于第 ③ 类。**

**四步**：

```bash
dpkg -V                                   # 列出全部差异项（rpm 用 rpm -Va）
grep -nE 'curl|wget|base64|/dev/tcp|chmod|authorized_keys|systemctl|bash -c' <差异文件>
stat -c '%y %n' <差异文件>                 # mtime 是否落在攻击窗口内 ← 最快的归因手段
# 归因不成立 ⇒ 记入报告「已核查未处置」清单，保持原样
```

**为什么不能「顺手回滚」**：① 回滚非攻击改动会破坏业务配置；② 会把一条**本来可用于定性的证据**（这台机器本来就被人改过）擦掉。

**边界**：无法归因（既无 mtime 线索、内容又可疑）⇒ **不能保持原样**，应隔离副本后升级给业务方决策，并在报告里标为未决项。

## 二十一、PATH 劫持与提权取证：先验机制，再谈判据（第 112–114 项，✅ 实测 2026-10-30 · Ubuntu 22.04.5 · sudo 1.9.9 · audit 1:3.0.7 · V-827~V-829）

> 这一节替换掉旧写法。旧写法是「非标准目录里有与系统命令**同名**的可执行文件、且 mtime 落在某次 `sudo` 窗口内 ⇒ 判劫持被利用」。
> **实测：`sudo` 会用 `secure_path` 覆盖调用者 `PATH`，这条最常见的劫持路径在 Ubuntu 默认配置下走不通** ——
> 同名 ✅、可执行位 ✅、时间贴近 ✅、`COMMAND=` 有记录 ✅，**四条全中而那个文件一次都没被执行**。
> ⇒ 与 V-812（未引号服务路径误报 162/229 → 0）同型：**判据写得像真的，但机制层面不成立。**

### 第 112 项 · 先读 `secure_path`，它决定「同名文件」能不能被执行（V-827）

```bash
grep -n 'secure_path' /etc/sudoers /etc/sudoers.d/* 2>/dev/null   # 有这一行 ⇒ sudo 会替换 PATH
```

| 执行方式 | 脚本内 `PATH` 首项 | 实际执行 | 劫持 |
|:---|:---|:---|:--:|
| 无 `sudo` + `PATH` 前置 | 可写目录 | 可写目录里的 `ls` | ✅ |
| `sudo` + `PATH` 前置 | **`secure_path`** | `/usr/bin/ls` | ❌ |
| `sudo -E` + `PATH` 前置 | **`secure_path`** | `/usr/bin/ls` | ❌ |
| `sudo` + **脚本内** `export PATH` | 可写目录 | 可写目录里的 `ls` | ✅ |

**判读**：`secure_path` 存在时，能被利用的只剩三种 ——
① **脚本自己改了 `PATH`**（判据落**脚本内容/哈希**，不是同名文件）；
② `secure_path` 被删/被改（**配置面判据**，比对 `/etc/sudoers` 与其基线）；
③ **不走 `sudo`** 的执行路径（**cron / systemd unit / 容器 entrypoint / 用户 shell 的 rc**，这些地方没有 `secure_path` 这层）。

**边界**：部分发行版或加固基线**不设** `secure_path`，此时 `sudo` 会继承调用者 `PATH` ⇒ 换机器必须重读这一行，不能照搬结论。

### 第 113 项 · 「有没有被执行」只能看 `execve` 的 `PATH[0]`（V-828）

```bash
grep -a 'type=EXECVE' /var/log/audit/audit.log | tail -50      # 先看原始记录形态
ausearch -k <key> < /dev/null | aureport -f -i | head -50      # ★ 必须重定向 stdin
```

单条事件里三个字段长这样（**同一个事件**）：

```
comm=ls   exe=/usr/bin/bash                    ← 按这个判会认为「执行的是 bash」
argv=/bin/bash /tmp/<可写目录>/ls --version
PATH[0]=/tmp/<可写目录>/ls                     ← 真正落点
```

**判读**：对 **shebang 脚本**，`exe` 是**解释器**；被执行的脚本在 `PATH` 记录的 `item=0.name` 与 `argv` / `PROCTITLE`。
按 `exe="<可写目录>/ls"` 检索得 **0 条**，会把「已经执行」判成「没执行」（本轮实测踩到）。

**解析三坑**：
① `PROCTITLE` 是十六进制、`\0` 分隔 —— `xxd -r -p | tr '\0' ' '` 直接还原；
② `EXECVE` 的 `a0/a1` **短参数是带引号字符串、长参数是裸十六进制**，解析器两种都要处理，否则长参数整段丢失；
③ `key=` **只在 `SYSCALL` 行**，`PATH`/`EXECVE`/`CWD` 要靠同一 audit id 关联。

**边界**：`exe` 只在**直接执行 ELF** 时等于落点；经解释器、经 `execveat`、走 `memfd` 的，落点一律另找。

### 第 114 项 · 归因看 `auid`，提权看 `uid|euid`，二级调用看 `execve`（V-829）

```bash
grep -a 'auid=' /var/log/audit/audit.log | tail -30 | grep -E 'comm=|uid=|euid='   # 同一 id 归组后再读
grep -a 'COMMAND=' /var/log/auth.log | tail -20                                    # sudo 侧：只到脚本
```

```
auid=1000 uid=1000 euid=0     comm=sudo   argv=sudo -n bash <脚本>
auid=1000 uid=0    euid=0     comm=bash   argv=bash <脚本>
auid=1000 uid=1000 euid=1000  comm=bash   ← 不经 sudo 的对照
```

**判读**：`auid` **恒为原始登录用户**（不随提权改变），`uid`/`euid` 变 0 才是提权发生。
`auth.log` 的 `COMMAND=` **只记脚本路径**（`USER=root ; COMMAND=/usr/bin/bash <脚本>`），脚本内部调了哪个二进制**完全无痕**。
⇒ 这是 Linux 侧与 Windows `LogonId` 跳变**同位置**的判据：Windows 靠「换令牌 ⇒ `LogonId` 变」，Linux 靠「换身份 ⇒ `euid` 变而 `auid` 不变」。

**三个「仪器没接对」的假零**（都实测复现，写在这里省一轮返工）：

| 坑 | 实测 |
|---|---|
| **`auditd active` ≠ 在采** | `auditctl -D` 清规则后服务仍 `active`、`auditctl -s` 仍 `enabled 1`，同一次动作**新增 0 行**（shell 输出证明动作真发生）。Ubuntu 装完 auditd 默认**规则实质为空**，形态完全相同。前置必须查 `auditctl -l` 里真有 `-S execve` |
| **`-w` 目录规则绑 inode** | `rm -rf` 后重建，规则被内核**直接摘除**（`auditctl -l` 里消失，不是「在但静默失效」），重建后写入 0 条。`execve` 这类 syscall 规则不受影响 |
| **远程 `ausearch` 卡 stdin** | stdin 是打开的管道（远程执行默认形态）⇒ **25 秒无输出 rc=124**；加 `< /dev/null` 或 `--input` 后 **0 秒**返回 9,809 行；同期 `grep` 一直 0 秒命中 1,227 条 |

附带：`auditctl -l | wc -l` 在无规则时返回 **1**（输出一行 `No rules`），规则数要用 `grep -cE '^-(a|w)'`。

**边界**：`auid` 在**同一登录会话内**恒定；`su` / `login` 开新会话后 `auid` 会变成新用户 ⇒ 判「谁触发」前先确认事件处在哪个会话。

## 二十二、PHP 站点的执行侧：无审计态与 audit 字段规则（第 115–120 项，✅ 实测 2026-10-31 · Ubuntu 22.04.5 · nginx 1.18 + php8.1-fpm + audit 1:3.0.7 · V-848~V-853）

> **能力编号：A302（Linux 无审计态执行侧）· 判据编号：V-848~V-853。**
>
> **场景**：Linux Web 站点被传一句话木马，要回答"它执行了什么"。本节只讲**看得见什么、看不见什么、字段怎么读**。

### 22.1 命令结束时已经没有痕迹了（第 115 项 · V-848）

通过 webshell 发 `sleep 12`：

```
命令还在跑：11393  8648 www-data  sh -c sleep 12      <- 父 = php-fpm worker 8648
            11394 11393 www-data     sleep 12
```

| 面 | 命令结束后 |
|:---|:---|
| `ps` | **0** 条 |
| `who` / `last` | 0 行 / 0 条 |
| `/root/.bash_history` | 未变化 |
| `auth.log` | 无 webshell 条目（只有操作者自己的 `sudo`） |
| `journald` | **0** |
| `audit` `execve` | **仍在**（历史事件不会被"命令结束"抹掉） |
| `access_log` | 1 条，含 `c=sleep+12` |

⇒ **可靠面只有两个**：`audit execve`（含 argv）与 Web `access_log`（含查询串）。
`ps` **只在命令还在跑时**有用 —— 应急第一分钟就要抓进程树。
**不许**因为 `ps`/`history`/`auth.log` 干净就说"没执行过命令"。

### 22.2 `exe="/bin/sh"` 恒 0（第 116 项 · V-849）

| 检索 | 命中 |
|:---|--:|
| `comm="sh"` | 22 |
| `exe="/bin/sh"` | **0** |
| `exe="/usr/bin/dash"` | 234 |
| `comm="php-fpm8.1"` | **0** |

- 符号链接被解析 ⇒ 真实路径是 `/usr/bin/dash`。查 `exe` 要先 `readlink -f "$(command -v sh)"`。
- `comm=sh` 与 `exe=dash` 差 **10 倍**（后者含"dash 被当作别的脚本解释器"，见 V-827）。
- `comm="php-fpm8.1"` 为 0 是**窗口问题**：父进程长期驻留，创建事件不在窗口里。
- RHEL 系 `sh` → `bash`，会与登录 shell 混在一起，必须叠加 `auid`/`uid`。

### 22.3 `auid` 才是"非登录会话"的判据（第 117 项 · V-850）

```
1108  auid=0 uid=0            登录会话
  55  auid=4294967295 uid=0   服务派生（systemd / sshd）
  17  auid=4294967295 uid=33  www-data 服务派生（含 webshell）
   2  auid=0 uid=33           ★ sudo -u www-data
```

| 判据 | 命中 |
|:---|--:|
| `auid=4294967295` | 74（65 条噪声） |
| `auid=unset ∧ uid=33` | 17（13 条 `sh` + 4 条其子进程） |
| **`comm=sh ∧ uid=33 ∧ auid=unset`** | **9 / 9** |

★★ **运维的 `sudo -u www-data` 是 `auid=0`** ⇒ 天然被排除。这比"看到 www-data 就报"强得多。
★ 判据会同时命中 `sh` 与它的子进程 ⇒ 加 `a0="sh"` 只留一层。

### 22.4 EXECVE 参数：含空格才转 hex（第 118 项 · V-851）

| 输入 | 长度 | 形态 |
|:---|--:|:---|
| `id` | 2 | 明文 |
| `id;hostname` | 11 | 明文 |
| 40 个 `a` | 40 | 明文 |
| 200 个 `b` | 200 | 明文 |
| `id -x` | 5 | **hex** |
| `echo "a b"` | 10 | **hex** |
| `printf %s AAAA` | 14 | **hex** |

⇒ 判定条件是**有没有空格**，不是长度。还原：`printf '%s' <hex> | xxd -r -p`。
`PROCTITLE` 恒 hex、`00`（NUL）分隔，可兜住被拆记的长参数。

### 22.5 `fpm` 日志的 `pid=` 与 audit 的 `ppid=` 是一回事（第 119 项 · V-853）

```
- -  31/Oct/2026:01:11:38 +0000 "GET /s.php?c=id%20-x" 200 /var/www/irlab/s.php 3.452 pid=8648
```

audit 里那条 `sh` 的 `ppid=8648` ⇒ **一跳对接**，比在 audit 里找父进程稳（不受窗口问题影响）。

### 22.6 检索命令会污染自己的分母（第 120 项 · V-852）

用 `grep -c 'a2=62626262'` 数 hex 形态，得到 1 条 —— 打开看是 `a0="grep" a1="a2=62626262"`，**自己的检索命令**。
⇒ 计数型检索先排除 `comm=grep|ausearch|sed|awk|xxd`；口径写明"命中数减去自身"。
与 Windows 侧 `vmtoolsd → cmd`（V-808）同型。

### 22.7 边界

1. 未装 auditd 且站点关了 `access_log` ⇒ **彻底无痕**（真实盲区，不是采集失误）。
2. 本机 `pm=dynamic`、`max_children=5`；`pm=static` 大池、多 worker 并发未测。
3. `id -x` 之类的 hex 判定只测了 `sh -c` 一层，`execve` 直接传 argv 未单测。
4. 只在 Ubuntu 22.04.5（dash）实测；RHEL 系（bash）行为不同，未测。

## 二十三、信创底座：麒麟 kysec 的取证面 + auditd 规则集落地（第 121–128 项，✅ 实测 2026-11-01/02 · Kylin V10 SP3 x86 · kysec 4.3 · Ubuntu 22.04/audit 3.0.7 · V-866 / V-867 / V-873）

### 23.1 麒麟 kysec：先看对地方，再看对字段

| 你以为 | 实际（实测） |
|:---|:---|
| 拦截记录在 `/var/log/kysec.log` | **不在**。那里全是 `type=CMD(kysec-sync-daemon) ... level=ERROR obj="init_kmodpro"` 之类的**守护进程错误日志** |
| 在 `audit.log`，但要看 `type=AVC`（SELinux 那套） | 是 audit，但类型是 **`type=KYSEC_MODIFY`**，不是 `AVC` |
| `status=2` 就代表「已拦截」 | **不代表**。本机全量 389 条 `res=` 值**全是 `warn`**（记了但放行） |

**记录长这样**（原文）：

```
type=KYSEC_MODIFY msg=audit(1793534988.932:462): { modify /etc/passwd } for pid=9857 comm='touch'   ssid=0x01 osid=0x00 loginuid=0 session=14 kysec_status=2 res=warn
```

能直接用的字段：`{操作 路径}` · `pid` · `comm` · **`loginuid`/`session`（能归因到登录会话）** · `kysec_status` · **`res`**。

**三条现场规则**：

1. **判「拦没拦」看两处**：`res=` 的值 **＋** 那次操作到底成功没有。本机 `touch /usr/bin/ls`、`touch /etc/passwd`
   都 `res=warn` 且**都成功** ⇒ 只告警不拦截。
2. **别把 root 下的"能执行"当成"kysec 失效"**：`/usr/local/bin` 落地 ELF 能跑、`modprobe dummy` 能加载，
   **且零记录**（`execctl=0`）。这是配置面（执行控制未开），不是防护失效。
3. **`auditd` 的 `backlog_limit=64`（本机默认）太小**，忙时容易 `lost`；排查看 `auditctl -s` 的 `lost` 计数。

### 23.2 auditd 规则集：可交付三件 + 五个坑

| 文件 | 作用 |
|:---|:---|
| `templates/ir-audit.rules` | 41 行 / 8 个 key：`ir_exec` · `ir_exec_tmp` · `ir_exec_interp` · `ir_persist` · `ir_module` · `ir_time` · `ir_audit_tamper` · `ir_keyring` |
| `templates/ir-audit-apply.sh` | 剪枝 → 备份 → 移开冲突文件 → `auditctl -D` → 加载 → **按 key 回读**；`--revert` / `--dry-run` |
| `templates/ir-audit-verify.sh` | 可逆触发 + 双通道计数（`ausearch -if` 与 `grep key=`） |

**五个坑（踩过才知道）**：

1. **一条不存在路径就让整段规则失效**：`augenrules` 遇到 `-w /etc/rc.local`（文件不存在）**在该行中止**，
   41 条只生效 24 条，日志只有一句 `error in line 31`。⇒ **加载前剪枝，加载后按 key 回读**。
2. **`rules.d` 里的旧文件会被拼接**：同一条 `-w` 出现两次 ⇒ 第二条 `Rule exists` ⇒ 再次中止（41→23）。
3. **重复 apply 不幂等**：必须先 `auditctl -D`，否则永远停在第一条已存在的规则上。
4. **`auditctl -l` 有两种 key 形态**：syscall 是 `-F key=ir_exec`，watch 是 `-k ir_persist` ——
   只认 `-k` 的校验器会**把已生效读成 0**（我第一版就这么骗了自己）。
5. **`ausearch -k` 可能返回 0**（该环境日志源不一致）：必须 `ausearch -if /var/log/audit/audit.log -k X`，
   或直接 `grep key="..."`。**别用裸 ausearch 下「没有记录」的结论。**

**附带判据**：规则变更本身被审计 —— `type=CONFIG_CHANGE ... op=add_rule key=...`
⇒ **攻击者删规则同样留痕**，不需要额外配置。

**噪声量级**（VM3 空载）：静默 30 秒 16 行；**全量 execve 每 10 分钟约 1 千条**。忙机默认用 lite（去掉 `-S execve` 全量那行）。

### 23.3 两种审计状态下的 kysec 取证面（先问 `audit=` 是几，再决定查哪 · **V-868**）

> **本条编号 V-868**：2026-09-13 实测，`audit=0` 时审计子系统不加载 ⇒ fpro/ppro/kmod 拒绝零留痕、脚本/库拒绝仍进 `kysec.log`、运行期不可补开。


| | `audit=1`（审计加载） | `audit=0`（审计子系统**不加载**） |
|:---|:---|:---|
| `KYSEC_MODIFY` | **有**（`{操作 路径}/pid/comm/loginuid/session/res`） | **全部消失** |
| fpro / ppro 拒绝 | **有**（`KYSEC_PROTECT` / `KYSEC_PPRO`，见 23.5 / **V-873**；`res` 恒 `warn`，不是判据） | **零留痕** |
| 脚本 / 库拒绝 | audit 可能有；`kysec.log` 也有 | **仍进 `kysec.log`**（`type=LIB(kysec) ... Permission denied by kysec!`） |
| 事后补开 | — | **不能**（`auditctl -e 1` → `audit support not in kernel`，只能改 grub 重启） |

**三条现场规则**：

1. **先看 `/proc/cmdline` 有没有 `audit=0`** —— 它决定你手上的证据是"没有"还是"根本没记"。
2. **两个日志都要查**：audit 给 fpro/ppro/kmod（`KYSEC_MODIFY`），`kysec.log` 给脚本/库（`LIB(kysec)`）。
   只查一个，就会得出**方向相反**的结论。
3. **`audit=0` 且无 `kysec.log` 拒绝记录时，不许写「无拦截行为」** —— 只能说"该环境下拒绝无痕，已按配置基线比对"。

### 23.4 有人在动 kysec 的开关吗（`KYSEC_STATUS` · V-869）

```
type=KYSEC_STATUS msg=audit(...:623): status=1 old_status=2  loginuid=0 uid=0 gid=0 session=20 res=warn UID="root"
```

**怎么读**：`status` 是切后、`old_status` 是切前；`uid`/`session`/`loginuid` 直接指向操作者与登录会话。
**三条现场规则**：

1. **判"当前态"读 `/sys/kernel/security/kysec/status`**（1=宽容 / 2=强制）；`/etc/kysec/kysec.conf` 可能不代表运行态——
   实测 `echo 1 > status` 会立即生效但**不改配置文件**，重启才回落。
2. **要改回正确写法**：`setstatus kysec -s enforcing|permissive`（**不是数字**，传数字只打印用法）。
3. **`KYSEC_STATUS` 也在 audit 里** ⇒ 若内核带 `audit=0`（见 §23.3 / V-868），**降级同样无痕**，此时只能靠配置基线比对。

### 23.5 真拦住的时候长什么样（`KYSEC_PROTECT` / `KYSEC_PPRO` / `KYSEC_NETCTL` / `KYSEC_KMODULE` · V-873 / V-875 / V-876）

**先造一次真拒绝**（只读保护，可逆）：

```bash
kysec_set fpro -f /tmp/x.txt -v readonly     # 开
kysec_get fpro -f /tmp/x.txt                 # 回读：fpro: /tmp/x.txt: readonly
echo y >> /tmp/x.txt                         # 权限不够（rc=1）
kysec_set fpro -f /tmp/x.txt -v none         # 关（走人前必须做）
```

**四种事件不要混**：

```
type=KYSEC_PROTECT ... denied { write } for pid=8232 comm='bash' name='/x.txt' ssid=0x0b osid=0x10 kysec_status=2 res=warn
type=KYSEC_PPRO    ... { kill } for msg="kpid=8423 kcomm='bash' killed pid=8441 comm=sleep kill_sig=9 result=denied reason='monitor list' kysec_status=2" res=warn
type=KYSEC_NETCTL  ... { denied } for msg="pid=10053 comm=curl path='/usr/bin/curl' result=denied reason='unauthorized'"  ← 联网控制
type=KYSEC_KMODULE ... { rmmod } for msg="pid=11176 comm=rmmod module_name=dummy result=denied reason='protect list'"  ← 模块防卸载
type=KYSEC_MODIFY  ... { modify /usr/bin/ls } for pid=...      ← 修改类，不是拒绝
```

**模块防卸载（`kmod`）怎么开** —— 注意它是**防卸载**，不是防加载：

```bash
kysec_set kmod -n dummy -v deny       # 开（-n 模块名；也可 -f <模块文件路径>）
kysec_get kmod -n dummy               # 模块名称: dummy, 防卸载保护: 开
rmmod dummy                           # Operation not permitted（rc=1）
kysec_set kmod -n dummy -v allow      # 关（走人前必须做）
```

```
type=KYSEC_KMODULE ... { rmmod } for msg="pid=11176 comm=rmmod module_name=dummy result=denied reason='protect list'" res=warn
type=SYSCALL      ... syscall=176 success=no exit=-1 ... comm="rmmod" key="ir_module"   ← auditd 侧独立记录
```

**`rmmod` 失败有三种，`rc` 全是 1 —— 不要用退出码判"是不是安全模块拦的"**（V-877）：

| 原因 | stderr |
|:---|:---|
| kysec 防卸载 | `Operation not permitted` |
| 内核引用计数 | `ERROR: Module xxx is in use` |
| 模块未加载 | `ERROR: Module xxx is not currently loaded` |

★ 本机**预置的 6 条防卸载保护全被引用计数占住**（`ip_tables` 被 `iptable_filter` 等 5 个模块引用），
`rmmod` 只会得到 `is in use`，**到不了 kysec** ⇒ 拿它们验证"保护生效"是假阳性。
要证保护真会拦，**必须找一个空闲可卸载的模块（`dummy`）自己设一次再试**。

★ **保护解除后记录不删**：策略在 `/etc/kysec/db/whlist.db` 的 `kmod_list_kdk`，`status` 置 0 而已
（`kmod_whlist` 是带 `INSTEAD OF INSERT` 触发器的视图）⇒ `status=0` 的条目 = **曾经设过又解除**。

**联网控制（`netctl`）怎么开**：`kysec_set netctl -f <程序路径>`（**不加 `-v` 就是 `deny`**），删除用 **`-d`**
（`-c` 对 netctl 无效）。实测阴阳对照：未设策略 `http=200 / rc=0` → 设后 `http=000 / rc=55` → `-d` 后恢复 `200`。

**三条现场规则**：

1. ★★ **别用 `res` 判「拦没拦」** —— 实测被真拦住的操作，`res` 仍是 `warn`。判据是 **`denied { … }`**（fpro）与
   **`result=denied`**（ppro）。用 `res=warn` 推"没拦"会**把方向写反**（V-866 原写法，本版已订正）。
2. ★★ **`name` 丢掉了挂载点前缀**：`/tmp/x` → `name='/x'`（tmpfs）、`/boot/x` → `name='/x'`（独立分区）、
   `/root/x` → `name='/root/x'`（在 `/` 上）。⇒ **按完整路径 grep 会假零**，先 `findmnt` 还原挂载点。
3. ★ **两种路径口径**：`KYSEC_PROTECT` 的 `name` 相对挂载点，**`KYSEC_NETCTL` 的 `path` 是完整的**
   （`/usr/bin/curl`）⇒ 按路径 join 时不能当同一种口径处理。
4. **ppro 是唯一带"施动者"的记录**：`kpid`/`kcomm` = 谁发的 kill，`pid`/`comm` = 谁被杀，`kill_sig` = 什么信号，
   `reason='monitor list'` = 命中 ppro 名单。⇒ 查"有没有人试图干掉安全组件"，`KYSEC_PPRO` 是第一落点。

> ★ 走人前务必 `kysec_set fpro -f <路径> -v none` 并删测试文件 —— 只读保护会留在 `whlist.db` 里，
> 下一次取证时**它自己就是一条"异常配置"**。

### 23.6 `netctl` 到底拦什么：连接不拦、发包才拦（V-878）

被要求「验证联网控制是否生效」时，**别用能不能连上来判断**。

| 你想验的 | 该看什么 | 实测 |
|:---|:---|:---|
| 能不能建连 | `connect` 返回码 | **永远成功**（扫描器照样扫） |
| 能不能发出去 | `send`/`sendmsg` 返回 `EPERM` | 被拒才说明生效 |
| UDP 有没有泄漏 | 对端有没有收到 | 未 `connect()` 的 `sendto` **照样送达** |
| 回环要不要管 | 127.0.0.1 发包 | 放行，且不记 |

一条能写进报告的判据：`curl -s -o /dev/null -w "%{http_code}" <url>` 得 **000** 且退出码 **55**（发送失败），才是有拦截；`connect` 失败只说明对端没开。

★ 统计拒绝次数时先排除自己：`grep -av 'a0="grep"' /var/log/audit/audit.log | grep -c "KYSEC_NETCTL msg="`。不联网的进程零记录，`+1` 往往是你自己的命令写进去的。

### 23.7 `kmod` 的三种「看起来生效」：空转、读库、写库（V-879）

| 现象 | 是真生效吗 | 怎么复核 |
|:---|:---|:---|
| `kysec_set kmod -n X -v deny` 返回 0 | **不一定**（模块未加载时什么都不写） | `kysec_get kmod -n X` + 查 `status` |
| `kysec_get kmod -n X` 显示「防卸载保护: 开」 | **不一定**（读库） | `rmmod X` 实测 |
| `rmmod` 报 `is in use` | **不是保护**（引用计数挡的） | 换空闲模块（`dummy`）复测 |
| `rmmod` 报 `Operation not permitted` + `KYSEC_KMODULE` | **是** | 双证据齐全 |

★ 同一条命令的三种「成功」里只有一种是真成功。**验证保护要用空闲模块，不能用系统预置的那几条**（它们恒被引用计数占住，永远到不了 kysec）。

★ 现场加固残留：`/etc/kysec/db/whlist.db` → `kmod_list_kdk`。`status=1` 且 `ctime` 与任何 `kysec_set` 操作对不上 ⇒ 有人手工写过库（写库 + `systemctl restart kysec-sync-early` 即生效，**不留 kysec 日志**）。

### 23.8 openEuler / SELinux 取证三件事：先证明「工具在工作」，再谈「有没有记录」

openEuler 24.03 与麒麟不是同一套东西：**它有 SELinux、没有 KySec**，而默认审计同样是「服务在跑、规则为空」。

**第一件：审计到底有没有规则（V-880）。** 别看 `systemctl is-active`，也别看 `auditctl -s` 的 `enabled`（那只说明内核审计开着）。

```bash
auditctl -l                      # 内容是 "No rules" 才算零规则（| wc -l 恒 >=1，行数不可信）
ls -l /etc/audit/rules.d/        # 0 字节的 audit.rules = 没有持久规则
```

阴性/阳性必须成对：跑一个**复制出来改名的探针**（`cp /bin/echo /tmp/oe_probe`）比跑 `id` 靠谱 ——
`id` 满屏都是，没法区分是不是自己那条。统计**只认 `a0="<探针路径>"`**：

```bash
grep 'type=EXECVE' /var/log/audit/audit.log | grep -c 'a0="/tmp/oe_probe"'
```

★ 用标记串 `grep -c 'MARKB_'` 会把**自己那条 grep** 数进去（它的 `a1=` 就是标记串），1 条能数成 8 条。
★ `grep -c 'type=AVC'` 同理会命中自己（`a1="type=AVC"`）⇒ 一律 `grep -c '^type=AVC'` 行首锚定。

**第二件：`ausearch` 会不会挂死（V-881）。** 非交互（SSH 批量、Ansible、脚本）下不给 `-if` 时，它**从 stdin 读并死等**，
表现是零输出 + 超时，非常像「没有记录」。

```bash
ausearch -m AVC < /dev/null                                  # 或
ausearch -if /var/log/audit/audit.log -m AVC                 # 显式给文件，最稳
```

**第三件：AVC 是「拦了」还是「只记了」（V-882）。** 看 `permissive=` 字段：

| 字段 | 含义 | 报告怎么写 |
|:---|:---|:---|
| `permissive=0` | 真拦住了 | 该动作未发生 |
| `permissive=1` | **只记不拦** | **该动作已发生**，只是留了记录 |

权限集也能反推进度：只有 `{ entrypoint }` ⇒ 进程没起来；出现 `{ read }`/`{ open }`/`{ getattr }` ⇒ 已触达目标文件。
★ 造 AVC 时 `runcon -t httpd_t …` 会报 `rc=125 无效的上下文`（缺 `-u`/`-r`），**零 AVC** ——
那是命令没跑，不是被拦住。要写全：`runcon system_u:system_r:httpd_t:s0 /bin/cat /etc/shadow`。

**关审计的双向证据（V-883）**：`auditctl -e 0` 留一条 `CONFIG_CHANGE audit_enabled=0 old=1`，`-e 1` 恢复**不留** ⇒
只见到「关」的记录而没有「开」的记录，就是「曾被关闭且之后未记录」；这段日志缺口按**黑洞**处理，不能按「空窗期无异常」写。

### 23.9 审计证据链的四个复核口：锁死 / 持久 / 落盘 / 统计

前面 §23.8 解决「有没有规则、工具会不会挂、AVC 拦没拦」；这一节解决**「拿到的日志能不能当证据」**。
四个口子任何一个不过，`audit.log` 就只能当线索，不能当结论。

**第一口：档位被锁死了吗（V-884）。** `auditctl -s` 的第一行不是 0/1 而是 **2**，就说明规则和档位都改不了：

```bash
auditctl -s | head -1          # enabled 2 = 审计开着，但规则/档位不可改
```

此时加规则 `rc=1`、删规则/改档位 `rc=255`、`systemctl restart auditd` `rc=4`（`RefuseManualStop`），
**三种拒绝三种退出码，只能读文案**。唯一解法是重启；重启后 `enabled` 回落 1，规则按 `rules.d` 重建。
★ 想证明「它还在记」，必须用**能触发规则权限位**的动作：规则是 `-p wa` 就用 `touch`，用 `cat` 会得到 0 条**假零**。

**第二口：规则是不是这一版（V-885）。** 三件事一起看：

```bash
auditctl -l                                  # 运行期规则（"No rules" 也是一行，别用行数判断）
ls -l /etc/audit/rules.d/                    # 持久规则（0 字节 = 没有）
grep 'op=add_rule' /var/log/audit/audit.log  # 每条规则都有出生记录
```

运行期 `auditctl` 加的规则**重启即消失**；开机加载的 `add_rule` 是 **`AUID="unset"`**，人工加的是 **`AUID="root"`** ——
「这条规则是谁加的」有字段可依。给 `rules.d` 补规则后 `systemctl restart auditd` 会被拒，用 **`augenrules --load`**。

**第三口：日志到底写在哪个文件上（V-886）。** 目录空了不等于没在记：

```bash
PID=$(pidof auditd)
ls -l /proc/$PID/fd | grep -i audit      # 真实落点；出现 (deleted) 就是"文件没了但还在写"
cat /proc/$PID/fdinfo/5 | head -2        # pos = 已写入字节数
cp /proc/$PID/fd/5 /tmp/recover.log      # 抢救（进程活着才有窗口）
```

| 破坏手法 | 现象 | 后果 |
|:---|:---|:---|
| `mv` | 没有 `audit.log`，fd 跟 inode 走 | 按路径采集的脚本**漏掉全部证据** |
| `: >` 截断 | 从 0 重长、**无 NUL 空洞**、**零留痕** | 只能靠「首条记录晚于 `DAEMON_START`」反推 |
| `rm` | 目录空、写 (deleted) inode、`kill -HUP` 不重建 | **重启即永久丢失**，抢救窗口 = 进程活着 |

`enabled 1` / `lost 0` / 服务 active **三绿也不代表在落盘**：`lost` 只统计内核侧排队丢包。

**第四口：数出来的条数靠不靠（V-887）。** enriched 格式用 `0x1D` 分隔字段，`file` 会报 `data`：

```bash
cp /var/log/audit/audit.log /tmp/snap.log          # 先定版，活文件每秒都在长
grep -ac 'type=SYSCALL' /tmp/snap.log              # 带 -a
ausearch -if /tmp/snap.log -m SYSCALL | wc -l      # 或走 ausearch
```

同一份快照上 `grep -c` **110** / `grep -ac` **118** / `awk` **110** / `ausearch` **110** ⇒ 不带 `-a` 少算 7.3%；
活动文件上同一口径 1 秒内能从 104 变 108。**结论必须来自快照。**

**附：完整性度量（IMA）别被接口骗（V-888）。** 见到 `/sys/kernel/security/ima/` 不等于在度量，三问缺一不可：

```bash
wc -l /sys/kernel/security/ima/policy                  # ① 必须 > 0
cp /bin/true /tmp/x && /tmp/x                          # ② 之后度量条目必须 +1
wc -l /sys/kernel/security/ima/ascii_runtime_measurements
ls /sys/class/tpm/                                     # ③ 非空，否则 boot_aggregate 全零
```

`policy` 为空时执行什么都不度量（实测 1 → 1），`violations=0` 的含义是**「没有策略所以没有违例」**，
把它写成「系统未被篡改」，是本轮最危险的一次误读。

### 23.10 把「取证装置」当被测对象：自监视、开机锁、完整性策略（v2.9.136 · 六条）

> 前面几节问的都是"现场有没有证据"。这一节问更难的一层：**我给取证装置加了保护之后，它自己还靠不靠得住。**

**① 给 `audit.log` 加 watch 之后，三种破坏都留痕——但落在三个地方（V-889）。**

```bash
auditctl -w /var/log/audit/audit.log -p wa -k self_watch   # 抓截断与改名
auditctl -w /var/log/audit          -p wa -k self_dir      # ★ 抓删除只能 watch 目录
```

| 破坏 | 留痕 | **落在哪** | 能不能拿到 |
|:---|:---|:---|:---|
| `: >` | `syscall=257` `a2=241` | 截断后的**新文件开头** | 能（成了新首条） |
| `mv` | `syscall=316` `DELETE`+`CREATE` | **改名后的路径** | 按旧路径采集 = 0 条 |
| `rm` | `syscall=263` `nametype=DELETE` | **已删除 inode** | 只有 `fd` |

`rm` 走 `unlinkat`，**不改 inode 内容也不改属性** ⇒ `w`/`a` 都不命中，**文件 watch 对 `rm` 恒 +0**。

```bash
PID=$(pidof auditd)
readlink /proc/$PID/fd/5                        # 有 " (deleted)" ⇒ 文件没了但还在写
ausearch -k self_watch -if /proc/$PID/fd/5      # ★ 必须 -if，否则读 stdin 死等
cp /proc/$PID/fd/5 /tmp/recover.log             # ★ 先拷再查
```

★ `PROCTITLE` 是十六进制命令行 ⇒ **不用猜是谁干的**。
★ `-W` 后不能带 `-w`（rc=255 且规则删不掉）；★ enriched 下 `key=` 只在 SYSCALL 行，`nametype` 要**按 msg id** 关联。

**② 删掉之后有没有旁路副本：这台机器一份都没有（V-890）。**

`plugins.d` 只有 `af_unix`（`active=no`）、**无 `syslog.conf`**；`journalctl _TRANSPORT=audit` **0 条**；
`messages` / `secure` 里 `msg=audit(` **0 条**。`space_left_action=SYSLOG` 只是**磁盘告急告警**，不是转发。

⇒ **"删日志"不是"少一部分证据"，是"证据只剩进程内存"**。判据只有两条：`fd` 有没有 `(deleted)`、`pos` 还涨不涨。

**③ `-e 2` 写进 `rules.d` 就是开机即锁，而且它记得住"你试过"（V-891）。**

```bash
printf -- '-a always,exit -F arch=b64 -S execve -k exec\n-e 2\n' > /etc/audit/rules.d/99-lock.rules
reboot      # uptime 20s 时 auditctl -s 已经是 enabled 2
```

锁后：加规则 **rc=1**、`-D` / `-e 1` / `-e 0` **rc=255**、`restart` **rc=4** —— **四种拒绝三种码，只能读文案**。
**审计照常记**（`enabled 2` ≠ 审计停了）。★★ **失败也会留痕**：`op=remove_rule … res=0` ⇒
**`res=0` = 试过没成功，`res=1` = 真改过**——这是 immutable 真正的价值。
★ 开机锁 `AUID="unset"` + `unconfined_service_t`，人工锁 `AUID="root"` + `unconfined_t`，来源可判。
★ 解锁唯一路径：删掉 `rules.d` 里的 `-e 2` 再重启。

**④ 同一个规则文件，两种加载器两种结果（V-892）。**

`augenrules` 会把 `-e` **抽出来挪到最后一行**（脚本第 90 行），所以 `-e 2` 写在**第一行**时后面规则**照样加载**；
而 `auditctl -R` **逐行立即生效** ⇒ rc=1、**零输出**、后续规则**静默丢弃**。
⇒ 规则集永远把 `-e 2` 放最后；排查"没生效"先问**走的哪条加载路径**；`-R` 之后必须 `auditctl -l` 核对。

**⑤ IMA 策略运行期就能注入，一次写死，重启不留，但记录留（V-893）。**

```bash
printf 'measure func=FILE_CHECK mask=MAY_READ\n' > /sys/kernel/security/ima/policy   # rc=0，不用重启
```

policy 0→2 行、度量 **1→12 立即补测**；**第二次写 `Device or resource busy`** ⇒ 只能重启清。
★ 写入 `func=FILE_MMAP` 回读成 **`func=MMAP_CHECK`** ⇒ 别拿自己写的串比。
★ 每条规则都有 `type=INTEGRITY_POLICY_RULE … res=1`；**语法错误静默**（rc=1 零输出），
只有审计 `UNKNOWN=path=… res=0` 与 dmesg `policy update failed` 能定位。
★ 重启后 `/sys` 里 0 行，**审计里的记录还在** ⇒ 查"谁动过"看审计，不看 `/sys`。

**⑥ appraise 真能拦，但 `violations=0` 证明不了什么（V-894）。**

```bash
printf 'appraise func=FILE_CHECK mask=MAY_READ fowner=65534 appraise_type=imasig\n' \
  > /sys/kernel/security/ima/policy      # ★ 用 fowner 限定，别用 path=（IMA 不支持，静默失败）
cat /tmp/t                               # Permission denied；/etc/hostname 与 /bin/true 不受影响
```

拦截证据：`type=INTEGRITY_DATA op=appraise_data cause=IMA-signature-required comm="cat" name=…`。
★★ **`violations` 不统计 appraise 拒绝**（仍是 0），它只统计 `invalid_pcr`/`collect_data`/`policy_update`。
★★ **`binary_runtime_measurements` 的 `stat` 是 0 B** 而 `ascii` 有几百条 ⇒ **`ls -l` 判"有没有度量"是假零**。
★ 策略一开就自激：静置 10 秒 `audit.log` **+39 行**、`INTEGRITY_PCR` **+4**、`cause=open_writers`。

## 二十四、信创底座选包：按 ABI 选，不按血统选（第 127–128 项，✅ 实测 2026-11-01 · Kylin V10 SP3 2403 · glibc 2.28-98.p02.ky10 · V-872）

> 现场形态：客户给一台麒麟，说「把这个国产软件装上」。同一份软件、只换构建目标，结果从**全部二进制不可用**
> 到**一次装通**。本节给的是**选包判据**，不是某软件的安装说明。

### 24.1 三行命令定生死（比翻安装文档快）

```bash
objdump -T <二进制> | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -1     # 程序要什么
objdump -T /lib64/libc.so.6 | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -1   # 系统给什么
ldd <二进制> | grep -i 'not found'
```

★ **`ldd` 的第一句报错常常不是死因**：openGauss 实测先报 `libopenblas.so.0` 找不到，
真正的死因是 `GLIBC_2.38`（缺 6 个版本）—— 加载器被 glibc 卡住时，其余依赖全都报 not found。

### 24.2 实测矩阵（openGauss 6.0.6 · 同一台麒麟 V10）

| 构建目标 | 该构建的 glibc | 本机 2.28 | 结果 |
|:---|:---|:---|:---|
| openEuler 24.03 LTS | 2.38 | ✗ | 需 `GLIBC_2.29/2.32/2.33/2.34/2.36/2.38` 六个版本，全缺 |
| openEuler 22.03 LTS | 2.34 | ✗ | 缺 2.32/2.33/2.34 |
| **openEuler 20.03 LTS** | **2.28** | ✓ | **装通** |

### 24.3 「麒麟是 openEuler 衍生版」——这句话不能当判据

本机实测（可直接写进报告）：

| 检查项 | 实测 | 指向 |
|:---|:---|:---|
| `rpm -qi glibc` 的 Vendor / Packager | **KylinSoft / Kylin Linux** | 麒麟自建自签 |
| 包版本后缀 | **`.ky10`**（894 个包） | 麒麟重编 |
| `openEuler-release` / `/etc/openEuler-release` | **未安装 / 不存在** | 无 euler 发行标识 |
| 仓库 baseurl | `update.cs2c.com.cn/NS/V10/V10SP3-2403/…` | 麒麟自有源 |
| 自研安全组件 | `kysec-daemon` / `kyseclib` 等 | openEuler 无此物 |

**准确表述**：麒麟 V10 SP3 是麒麟软件独立维护的商业发行版，与 openEuler 20.03 LTS **属同一技术基线**
（glibc 2.28 · kernel 4.19 · RPM/systemd 243 体系），内核与安全增强由麒麟独立研发维护，并融合 openEuler 社区特性。
**同基线 ≠ 同发行版** ⇒ 选包只能看 ABI。

### 24.4 两个「半可用」陷阱 + 一处正确解法

1. **管理工具能跑 / 数据库本体跑不了**：`gs_preinstall`、`gs_install` 是 `#!/usr/bin/env python3` 纯脚本，
   不受 glibc 限制 ⇒ 装到一半才在起主进程时崩，现场容易记成"装上了但起不来"（真相是"根本没装上"）。
2. **不许为跑一个软件升级系统 glibc** —— 这不是风险，是几乎必然搞坏整机；只能换包 / 换机 / 容器化。
3. **包内 `server/lib/` 救不了 glibc，但能救 libstdc++**：让 `LD_LIBRARY_PATH` 指向包内自带
   `lib/libstdc++.so.6`（`GLIBCXX_3.4.28`）；缺 `libreadline.so.7` 则建
   `$GAUSSHOME/lib/libreadline.so.7 -> /usr/lib64/libreadline.so.8.0`（`gsql` 只用 `readline`/`readline_name`
   两个符号，ABI 兼容）。★ **软链放应用 lib 目录、不动 `/usr/lib64`** —— 只影响这一个应用，随时可删。

## 二十五、审计留存窗口：「能回溯多久」要现场量（第 129 项，✅ 实测 2026-11-02 · Kylin V10 SP3 · auditd 默认 8 MB × 5 · V-874）

> 现场最常被问的一句是「日志能留多久」。文档里的 90 天 / 180 天是 **syslog / journald** 的口径，
> **和 audit 不是一套存储**。本节给的是 audit 侧的实测容量账。

### 25.1 实测数字

| 项 | 值 |
|:---|:---|
| `max_log_file` / `num_logs` | **8 MB / 5**（`max_log_file_action=ROTATE`） |
| 单文件行数 | 33,522 ~ 42,290 行 |
| 总量 | **161,479 行 / 40 MB** |
| 空闲速率（37 条规则，含 `key=ir_exec`） | **1.8 条/秒** ⇒ 40 MB ≈ **约 25 小时** |
| 开机突发 | 3 分钟 **10,032 行**（≈ 50 条/秒） |

### 25.2 一条实测后果（比数字更有说服力）

昨天统计过的 **389 条 `KYSEC_MODIFY`**，隔一夜（含 11 小时关机）后**全目录只剩 4 条真实记录**，**没有任何报错**。
⇒ 现场如果"先查两小时再想拷"，很可能**证据已经被自己的查询挤掉了**。

### 25.3 三条规则

1. ★★ **先整目录拷走再分析**：`cp -a /var/log/audit /evidence/audit-$(date +%s)`。
   你自己的每次 `grep` / `ausearch` 都会被 `ir_exec` 记下，把最老的记录顶出去。
2. **「能回溯多久」现场算**：`wc -l` 五个文件 → 平均行数 ÷ 实测速率；速率可用「20 秒内新增行数 / 20」粗测。
3. **规则集分档**：全量 37 条在**空闲机**就 1.8 条/秒；忙机上线前先算 `条/秒 × 86400` 与 40 MB 的比值。
   超了就是**日抛**，等于没有历史。

## 二十六、内核模块（LKM）现场排查：归属定性 → 反向扫 → 四重复核（第 130 项，✅ 实测 2026-11-14 · Ubuntu 22.04.5 · kernel 5.15.0-198 · V-1621~V-1624 / V-115）

**现象**：主机「有木马在跑」，但 `ps`、`ss`、`crontab` 全都干净 —— 这时要怀疑内核态。

**① 先看有没有外挂模块**：`lsmod` 与 `find /lib/modules/$(uname -r) -name '*.ko'` 做差集，
命中再读 `dmesg` 的加载行与加载参数（参数就是模块行为的自述）。

**② 归属定性（V-115 判据 C）**：读 `.ko` 的源码注释、`dmesg` 加载参数、源码里的 `module_param` 三项是否自洽。
自洽 = 自造实验资产（源码注释会写判据编号与 "lab-validated/reversible" 之类字样）；对不上才按可疑样本走。
★ **有疑先按入侵固定证据，再按证据降级** —— 反过来（先当实验资产）会漏处置。

**③ 反向扫伪装内核线程（V-1621）**：`ps ... | grep -vE '\[.*\]'` 会把伪装成 `[kworker]` 的**用户态**木马一起滤掉，
得到的是假零。必须反向扫：`cmdline` 形如 `[xxx]` 但 `/proc/<pid>/exe` 可读的即为伪装进程。

```bash
for d in /proc/[0-9]*; do c=$(tr '\0' ' ' < $d/cmdline 2>/dev/null); \
  case "$c" in \[*\]) [ -e $d/exe ] && echo "FAKE $d -> $(readlink $d/exe)";; esac; done
```

`/proc` PID 集合 ∖ `ps -e` 输出的差集**必须扣除本次排查命令自身**（自己的 `ls/ps/tr/sort` 也会出现在差集里）。

**④ 卸载验收四重复核（V-1622）**：`lsmod` / `/sys/kernel/debug/kprobes/list` / `/sys/module/<名>` /
`/proc/<自定义接口>` 四处逐一复核，缺一不算闭环。卸载**前**先看 `refcnt`（须为 0）与 `holders`（须空）；
`dmesg` 的 `loaded` / `unloaded` 两行属**审计证据，不许擦**。卸后补两步：`find / -xdev -name '<名>*'`
与 `grep -rl '<名>' /etc/`，确认没有 `modules-load.d` / `rc.local` / systemd unit 让它开机复活。

**⑤ 登录干扰项（V-1623）**：`ps` 里 `etime` 只有几秒的 `systemd --user` 容易误判为后门，实际是
`pam_systemd` 在每次 SSH 登录时拉起的 `user@<uid>.service` —— 与 `auth.log` 的 `Accepted password`
同秒级对应，`CGroup` 内只有 `systemd --user` 与 `(sd-pam)`。反过来，`/run/user/<uid>` 的 mtime 与
`Active since` 可当登录审计用，且不受 `last` / `wtmp` 被清影响。

**⑥ 取证取件（V-1624）**：SFTP 对**已确认存在**的文件报 `ENOENT`，先判是不是 sftp-server 子系统缺失
（`base64` 经 exec 能读到内容即是）；大文件走 `base64 | split` 分片 + 逐片取回 + **双向 sha256**，
不一致一律拒绝删源；读循环不许在 `exit_status_ready()` 时立刻 `break`（会让远端吃 SIGPIPE 返回 `rc=1`）；
Windows 侧 Git Bash 传远端绝对路径必须 `MSYS_NO_PATHCONV=1`。

**判据锚**：V-115（判据 C）· V-1621 · V-1622 · V-1623 · V-1624；能力项 A306（Linux 侧采集）/ A521（日志链）。

## 二十七、命令能不能还原：execve 规则是唯一变量（第 131 项，✅ 实测 2026-11-15 · VM3 Ubuntu 22.04.5 · kernel 5.15.0-202 · audit 3.0.7 · V-1625 / V-1626）

**现场问题**：只查到「谁 / 何时 / 从哪登录」，查不到「敲了什么」—— 别急着写「无法还原」。

**① 先判规则在不在**（决定报告口径，不是判有没有入侵）

```bash
auditctl -s | grep -E 'enabled|lost'        # enabled 1 = 系统调用审计开着；lost 0 = 没丢事件
auditctl -l | grep -c execve                # execve 规则条数
cat /proc/cmdline | grep -o 'audit=[0-9]'   # audit=0 ⇒ 规则加了也不记录（V-868）
```

**② 两种口径必须分开写（V-1625）**

| 情况 | 正确写法 | 错误写法 |
|:--|:--|:--|
| 规则不在 | 「主机未部署 execve 审计」= **能力缺失**，建议加固 | 「这机器天生查不到」→ 读者会放弃追查 |
| 规则在却查不到 | **真异常**：怀疑规则被删 / `audit=0` / 日志被清 | 「可能没执行过」 |

**③ 规则在时能拿到什么**（同机 A/B 实测，唯一变量 = 规则）

```bash
ausearch -m EXECVE -k <key> --start recent
# type=EXECVE  argc=4 a0="/bin/echo" a1="<标记>" a2="arg1" a3="arg2"
# type=SYSCALL ppid=2725 pid=2727 auid=0 uid=0 tty=(none) ses=9 exe="/usr/bin/echo" key="<key>"
```

| 维度 | 字段 | 用途 |
|:--|:--|:--|
| 完整命令行 | `EXECVE a0..aN` | **含全部参数**，不是只有命令名 |
| 父进程 | `ppid` | 还原进程树：谁拉起的 |
| 登录用户 | `auid` | 不受 `su`/`sudo` 影响（同 A350） |
| 会话号 | `ses` | **`tty=(none)` 时依然有值** |
| 真身 | `exe` | 不是 argv[0]，改 argv[0] 骗不过 |

★ **`tty=(none)` 不是盲区**：非交互 SSH / notty 会话照样有 `auid` + `ses`。
★ 反证同样重要：**删掉主规则后，同一条命令在 `ausearch` 里 0 条**（有回显、审计里一个字都没有）
⇒ 「查不到」的真因是规则不在，不是会话形态。

**④ 检索时先把自己剔掉（V-1626）**

`ausearch ... | grep <标记>` 这条**取证命令自己**也是一次 `execve`，而它的 argv 里就含那个标记，
规则又把 grep 记录了下来 ⇒ 命中数虚高（实测 1 次执行搜出 2 条）。

```bash
# 要么排除 grep 自己
ausearch -m EXECVE --start recent | grep <标记> | grep -v 'a0="grep"'
# 要么先落盘再离线搜，从源头避开
ausearch -m EXECVE --start recent > /tmp/exec_events.txt
```

**判据锚**：V-1625 · V-1626；能力项 A306（auditd 规则集）/ A350（`auid` 语义）。

## 二十八、审计与 hook 的仪器自检：三个会让你误判的「假零」（第 132 项，✅ 实测 2026-11-15 · VM2/VM3 Ubuntu 22.04 · kernel 5.15 · V-1627~V-1629）

**现场最贵的错误不是「没查到」，是「仪器坏了却当成了没有」。** 以下三种「没有」都实测证伪过。

### ① kprobe 计数为 0 —— 先怀疑 `.pre_handler` 漏写（V-1627）

```c
static struct kprobe kp = { .symbol_name = "filldir64" };   /* ← 漏了 .pre_handler = fn */
```

`register_kprobe()` 照样返回 0、`/sys/kernel/debug/kprobes/list` 照样有条目、`reg_ok=1` 照样为真，
**但回调一次都不会执行** —— 内核每次命中只是「路过」，计数永远是 0。

实测同一内核、同一符号，只补上 `.pre_handler` 一个字段：`filldir64` 计数 **0 → 1693**。

| 想证明 | 可靠口径 | 不可靠口径 |
|:--|:--|:--|
| hook **注册**了 | `kprobes/list` 有条目、`rc=0` | — |
| hook **生效**了 | **触发已知操作，看计数/日志涨没涨** | `rc=0`、`kprobes/list`、`/sys/module` 三者都证明不了 |

★ 顺带一个符号选择判据：`filldir64` 在 5.15 是热路径（1693 次），`filldir`（32 位遗留）**恒 0**
⇒ 挂错符号也会得到一个看起来很「干净」的 0。

### ② 「只配了 /tmp 目录规则，所以脚本查不到」—— 恰恰查得到（V-1628）

`-F dir=<目录>` 匹配的是**本次 execve 所打开文件的 `PATH` 记录目录**，不是 `exe` 的目录。
脚本作为解释器参数被打开时，内核同样产生 `PATH name="/tmp/x.sh"` ⇒ 目录命中。

实测：删掉全量 `-S execve` 主规则、只留 `-F dir=/tmp`，`/tmp` 下的 **ELF 与 shell 脚本都被抓到**。

⇒ 目录规则与解释器规则（`-F exe=/usr/bin/bash`）是**两个覆盖维度**，不能互相替代；
也不能因为「脚本的 `exe` 是解释器」就断言目录规则无效。

### ③ 「规则在、`enabled 1`，就是查不到」—— 第三种成因：日志已被轮转覆盖（V-1629 + V-874）

```bash
grep -E 'max_log_file|num_logs' /etc/audit/auditd.conf   # 容量
ls -l /var/log/audit/                                     # 最老一份 audit.log.N 的 mtime
```

实测**单条 execve 记录约 1.1 KB**（1000 次 `/bin/true` → 日志增 1,097,527 B），
而性能开销只有 64 μs/次（4.3%）⇒ **瓶颈是日志量不是 CPU**。
40 MB 容量（8 MB × 5）≈ **3.6 万次执行**；每分钟 200 次命令的机器 **不到 3 小时就滚完**。

⇒ 「查不到」必须依次过三问：**规则在不在 → `audit=` 是不是 0 → 留存窗口够不够**。
三问都过了，才敢写「这段时间确实没有执行记录」。

### ④ 计数口径：`grep -c` 数的是记录，不是次数（V-1629）

一次 `execve` 会产生 `PROCTITLE` / `PATH` / `EXECVE` / `SYSCALL` / `CWD` **多条 record**，
它们共享同一个 `msg=audit(<秒>.<毫秒>:<ID>)`。实测 **2 次执行 → `grep -c` 得 7 条**。

```bash
ausearch -k <key> --start recent | grep -o 'audit([0-9.]*:[0-9]*)' | sort -u | wc -l
```

★ 与 V-1626（`ausearch|grep <标记>` **自己也被记录**）叠加时，两个方向同时虚高：
一个是「一事件多记录」放大，一个是「取证命令自身」加一。报数必须写明口径（记录数 / 事件数 / 执行次数）。

**判据锚**：V-1627 · V-1628 · V-1629 · V-1626 · V-874（补强）；能力项 A306（auditd 规则集）/ A584（内核态 hook 面）。

## 二十九、改内核函数之前先问三件事：有没有副作用、锁在哪、退路在哪（第 133 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15 · V-1630~V-1635）

> 这一章的来历：一次**故意的失败实验**。为了验证「改 `filldir64` 返回值能不能隐藏目录项」，
> 我写了个 LKM 在 `pre_handler` 里返回 1 跳过命中项 —— 结果整个目录列不出来、内核 oops、
> `/tmp` 的 inode 写锁永久丢失，最后靠 VMware 快照回滚才恢复。**6 条判据全是这次事故换来的。**

### 29.1 三问（写代码之前问自己）

| 问 | 为什么 | 本例的答案 |
|:--|:--|:--|
| **这个函数有副作用吗** | 有副作用的函数不能"跳过"，跳过后调用者拿的是失效上下文 | `filldir64` 要推进 `ctx->pos`、更新输出 buffer 指针 ⇒ **有** |
| **oops 时可能持哪把锁** | 持锁时异常终止 ⇒ 锁永久不释放，用户态无解 | 目录 inode 写信号量 ⇒ `rwsem_down_write_slowpath` 死锁 |
| **退路是什么** | 内核态没有 try/catch，只有回滚 | VMware 快照（**运行态快照可连内存一起回滚**） |

### 29.2 「跳过内核函数」为什么危险（V-1630 / V-1631）

`pre_handler` 返回非 0 只是"不调用原函数"，**不等于"安全丢弃这次调用"**。原函数承担的状态推进
没人做，调用者继续按旧指针取数据：

```text
ls /tmp              → 7 项变 0 项（整个目录列不出来，不是少一项）
BUG: unable to handle page fault for address: ffff892bc63c9c00
Oops: 0011 [#1] SMP NOPTI
RIP: 0010:0xffff892bc63c9c00      ← RIP 落在堆地址，不在 ffffffff... 代码段
```

**oops 的判读方法**（V-1631）：

| `RIP` 落在 | 含义 |
|:--|:--|
| `ffffffff8...`~`ffffffffc...`（内核代码/模块段） | 指令本身有问题（越界写、写只读页等，见 V-1399） |
| 直接映射区 / 堆（如 `ffff892b...`） | **执行流被结构体里的指针带进数据区** = 调用者持失效上下文 |

`RIP == CR2` 且都在堆区，几乎必然是「取了结构体里的函数指针/偏移后直接跳」。

**正确路径**（未实测，登记 P131）：
1. 在 `getdents64` **返回后**处理用户态 buffer —— 删条目 + **重排 `d_off`**（不重排会让客户端 seek 错乱）；
   eBPF 侧改 `d_reclen` 已被证可行（V-1316 / V-1418）
2. 或替换 `file_operations.iterate_shared` / `ctx->actor`，让 VFS 调我们的 actor，**在原逻辑跑完之后**丢弃特定项

### 29.3 目录操作卡死 = 锁丢了，不是文件系统坏了（V-1632）

卸载模块后目录能列，但 `rm` 卡住不返回、`ls` 也开始挂：

```bash
ps -eo pid,stat,etime,cmd --no-headers | awk '$2 ~ /D/'
cat /proc/<pid>/wchan          # → rwsem_down_write_slowpath
```

- **判据**：`wchan` 为 `rwsem_*` / `mutex_*` ⇒ 死锁，不要去重装文件系统
- **`rmmod` 无效**：模块痕迹全清、锁仍不释放 —— 锁在内核通用层
- **没有用户态解法**：只能重启或快照回滚
- 影响面通常**只限被 oops 波及的那个 inode**（本例 `/tmp` 死、`/`、`/root`、`/var/log` 全正常）

### 29.4 恢复链：soft 关机卡住怎么办（V-1633 / V-1634 / V-1635）

```text
vmrun stop <vmx> soft          → 100 s 超时仍在 list（系统卡在 umount，不是请求没送到）
SSH: sync; systemctl poweroff -f  → 0.3 s 断电（跳过 umount）
vmrun revertToSnapshot <vmx> <name>  → 1.6 s，rc=0
vmrun start <vmx> nogui        → 9.4 s
```

| 判据 | 要点 |
|:--|:--|
| **先分层** | `checkToolsState` 非 `running` ⇒ 传输层（V-1530，直接 `--hard`）；`running` 而卡住 ⇒ 系统层（本例） |
| **revert 前必须断电** | `revertToSnapshot` 要求 VM 已关机；动手前 `vmrun list` 确认该 VM 已消失 |
| **运行态快照 revert 会连内存回滚** | `uptime` 倒退、`dmesg` 里的 oops 记录**一并消失** ⇒ 证据必须事先本地留证 |
| **snapshot 超时 ≠ 失败** | 唯一判据是 `listSnapshots`；按 rc 重试会生成多余链节点 |

⚠️ **最容易被忽略的一条**：回滚把事故现场也抹了。本轮 `dmesg | grep -c 'Oops:'` 回滚前 ≥1、
回滚后 **0** —— 所以「先留证、再回滚」不是流程洁癖，是唯一能保住证据的顺序。

### 29.5 边界

- 只测 5.15 + `filldir64`；`filldir`（32 位遗留）、`iterate_dir` 未按同法测
- 正确路径（`getdents64` 后处理 / 换 `iterate_shared`）**均未实测**
- 只观测到目录 inode 写信号量这一种锁丢失；NFS 挂死、大量脏页回写等其它卡死成因未测
- 关机态快照 revert 后是冷启动（`tainted` 应归零），未与本例对比实测

---

## 三十、想从枚举里藏东西：别跳过内核函数，改它返回后的 buffer（第 134 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1636~V-1639）

> 本章是 §二十九 的**正臂**。§二十九 记录的是「跳过 `filldir64` ⇒ oops + 丢锁」的失败；
> 本章是同一目标（让 `ls` 看不到某项）的**正确做法**，实测零 oops、零 soft lockup、卸载自愈。

### 30.1 一句话

**原函数照常跑完，只在它返回之后改用户态 buffer。** 只要不跳过任何内核函数，就没有 oops 的条件。

### 30.2 正反臂对照

| | 反臂（§二十九，V-1630） | 正臂（本章，V-1637） |
|:--|:--|:--|
| 挂点 | `filldir64` 的 `pre_handler` | `__x64_sys_getdents64` 的 **kretprobe** |
| 动作 | 返回 1 **跳过原函数** | 原函数正常执行，**返回后**改 buffer |
| 改什么 | 什么都不改（原函数没跑） | 命中项**前一项**的 `d_reclen` += 目标项 `d_reclen` |
| 结果 | `ls` 整目录 0 行 + oops + 目录锁永久丢失 | `ls` 少一项，其它项完好，卸载自愈 |
| 稳定性 | 只有重启/快照回滚能恢复 | 460 次调用 / 9252 项，`soft lockup`=0、`Oops`=0 |

### 30.3 三个必须知道的坑

**坑一：hook `__x64_sys_*` wrapper 取参必须解引用（V-1636）**

`__x64_sys_getdents64(const struct pt_regs *regs)` **只有一个参数**，真实系统调用参数在它指向的结构里：

```c
/* 错：本层 si 是垃圾 */
d->ubuf = regs->si;                       /* 实测拿到 0xd9（=217，不是地址） */

/* 对 */
struct pt_regs *ur = (struct pt_regs *)regs->di;
d->ubuf = ur->si;                         /* dirent */
```

**识别特征**：调用次数正常、每次返回值都 >0，但**解析全 0、copy 全失败**
（`entries=0 copyfail=3`）。看到这个组合先怀疑取参错层，别怀疑内核。

另：想直接挂 `ksys_getdents64` 拿三个参数是**不行**的 —— 5.15 上它已被内联，
`/proc/kallsyms` 里根本没有这个符号。

**坑二：枚举面隐藏 ≠ 路径不可达（V-1638）**

```text
ls /proc | grep -cx 1     → 0        （看不到）
kill -0 1                 → YES      （进程活得好好的）
stat /proc/1              → 可达
```

判「东西还在不在」必须用**旁路**：`kill -0`、直接路径 `stat`/`cat`、旁路枚举器。
报告里要分开写「枚举面不可见」和「路径不可达」——两者不是一回事。

**坑三：`first_skip` 边界要计数暴露（V-1639）**

命中项若恰是**本 buffer 第一项**，没有前一项可并 ⇒ 藏不住。
实测 460 次调用 `first_skip=0`（`.` 与 `..` 恒在前两项，天然兜住），
但这个计数必须放在统计接口里（本例 `/proc/ir_gd_stats`）——**不暴露就是静默失败**。

### 30.4 代码骨架

```c
static int gd_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
        struct pt_regs *ur = (struct pt_regs *)regs->di;
        d->ubuf = ur->si;                    /* 见坑一 */
        return 0;
}

/* 在 ret_handler 里，返回值 = 已写入用户 buffer 的字节数 */
kbuf = kmalloc(bytes, GFP_ATOMIC);
copy_from_user_nofault(kbuf, (void __user *)ubuf, bytes);   /* 不能睡眠 */
/* 遍历 linux_dirent64 链：u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[] */
if (名字命中 && prev >= 0) {
        unsigned short nlen = prev_de->d_reclen + de->d_reclen;
        copy_to_user_nofault((void __user *)(ubuf + prev + offsetof(struct linux_dirent64_min, d_reclen)),
                             &nlen, sizeof(nlen));           /* 只写 2 字节 */
}
```

三个要点：**nofault 拷贝**（kretprobe 上下文不能因缺页睡眠）、**只写 2 字节**、
**不动 `d_off`**（合并块天然覆盖两项空间，遍历者自然跳过）。

### 30.5 边界

- 只测 `getdents64` 一种手法；换 `iterate_shared` / `ctx->actor` 未做（P132）
- `first_skip`（目标在 buffer 第一项）**未构造实测**，只是 460 次里没触发
- 只测 `ls` 与 `ps`；`find` / `tree` / `busybox ls` / 直接 `readdir()` 未逐一测
- 6.x 内核未测；只测 root；模块**不落持久化**，卸载即失效

---

## 三十一、隐藏目录项的第二条路：换 `ctx->actor`（第 135 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1640 / V-1641）

> §三十 是「改用户 buffer」，本章是「换 VFS 回调」。两条路径都成立，选哪条取决于你想在哪一层做。

### 31.1 两条路径对比

| | §三十（V-1637）：改 buffer | 本章（V-1640）：换 actor |
|:--|:--|:--|
| 挂点 | `__x64_sys_getdents64` 的 kretprobe | `iterate_dir` 的 kretprobe |
| 层次 | 系统调用返回后、用户内存 | VFS 层、目录遍历回调 |
| 改什么 | 前一项 `d_reclen`（写 2 字节） | `ctx->actor` + 命中时 `ctx->pos` |
| 风险 | 用户内存写回失败 | **`ctx->pos` 不推进会死循环** |

`iterate_shared` 是 `file_operations` 里的函数指针，**kallsyms 里没有独立符号**；能挂的是 `iterate_dir`。

### 31.2 三个实现要点

```c
/* ① ctx 必须在 entry 保存：ret 侧的 regs 会被函数内部改写（与 V-1636 同型） */
struct dir_context *ctx = (struct dir_context *)regs->si;   /* iterate_dir(file, ctx) */

/* ② 命中时：不 emit，但必须推进 pos */
if (名字命中) {
        ctx->pos = offset;    /* ← 少这一行会重复或死循环 */
        return 0;
}

/* ③ 非命中项照常调原 actor */
return orig(ctx, name, namelen, offset, ino, d_type);
```

`offset` 是该目录项**之后**的位置 —— VFS 靠它推进遍历。

### 31.3 空操作臂（安全阀）

**先替换 actor 但不丢弃任何项**，验证链路且零行为改变：

```
actor=31 orig=31 filtered=0 slot_miss=0     项数：7 → 7（不变）
```

这一步证明「换 actor 本身无害」，再启用过滤。启用后：

```
ls /tmp 8 → 7 项、目标 1 → 0、filtered=2 pos_skip=2、其它项完好、直接路径可达
200×ls /tmp + 20×ls /proc ⇒ iter=460 actor=9206 orig=9003 filtered=203
load=0.10  D 状态=0  Oops/soft lockup=0
```

### 31.4 自检恒等式（V-1641）

**`actor 回调数 = 转原函数数 + 被过滤数`** —— 实测 **9206 = 9003 + 203**。

每条回调要么转给原函数、要么被计数过滤，**没有第三条路径**。配合 `slot_miss=0`（上下文映射无缺）才算完整自证。

只看「目标不见了」是不够的：如果 hook 有分支漏了原 actor，会**静默丢项**，而目标恰好也在其中。

### 31.5 边界

- 只测 `iterate_dir` 一条挂点（`proc_readdir` 在 kallsyms 里但未测）
- 32 槽表高并发可能 `slot_full`（本轮 200×`ls` 实测 0）
- 恒等式只覆盖本 hook 自身；若叠加其它 hook 需配外部旁路（cgroup，见 V-1318）

---

## 三十二、加固不能把自己锁在外面：选「收紧来源」而不是「关掉认证」（第 136 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · V-1642）

### 32.1 反例

```text
PermitRootLogin prohibit-password      # 没有密钥通道时 = 自己也进不去
PasswordAuthentication no              # 同上
```

现场主机往往是 `PermitRootLogin yes` + `PasswordAuthentication yes`（很多真实入侵就靠这条进来），
但**直接关掉等于切断自己的运维通道**。

### 32.2 正解：收紧来源，不动认证方式

```
追加：AllowUsers root@<运维源IP>
```

攻击面从「任意 IP 可 root 密码登录」缩到「单 IP」，而自己仍能进。

**操作顺序（五步，缺一步都可能自锁）**：

| # | 动作 | 要点 |
|:--|:--|:--|
| 1 | `echo $SSH_CLIENT` | **先确认自己的源 IP** —— 写错就再也进不来 |
| 2 | `sshd -t` | 改前预检 |
| 3 | `cp sshd_config sshd_config.bak_<日期>` | 备份 |
| 4 | 追加 `AllowUsers` + `sshd -t` | 改后再预检；不通过就 `cp` 回去，**不 reload** |
| 5 | `systemctl reload ssh` | **reload 不是 restart**：平滑，不断现有连接 |

### 32.3 两次验证，都要做

```
sshd -T | grep -i allowusers     → allowusers root@<LAB_HOST>     （生效值）
新开一个连接                      → NEW_CONNECTION_OK                 （没自锁）
```

判生效值**只看 `sshd -T`**，不看配置文件（注释行不代表生效值，见 V-598）。

### 32.4 一个容易漏的前提

`sshd_config` 是**首次匹配生效**（A234）：**末尾追加同类指令不会覆盖前面的值**。
本例原本没有 `AllowUsers`，所以追加有效；若原本已有，得改原行而不是追加。

### 32.5 边界

- 只收紧来源、**未关密码认证**（实验靶机需要）
- **未测**从其它 IP 的实际拒绝效果（lab 内只有宿主可达该机，无法构造真实外部源）
- `Match Address` 等更细粒度写法未测

---

## 三十三、怎么发现「被藏起来」：一张按方法算召回的检测清单（第 137 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1643~V-1645）

> §三十 / §三十一 讲的是「怎么藏」。本章反过来：**现场怎么证明某个东西被藏了**。
> 用自己造的隐藏态做对照，16 项方法逐条实测。

### 33.1 一句话

**readdir 系全不可信，直接路径 + cgroup 才是判据。**

### 33.2 召回矩阵（目标 PID 1，两种隐藏手法各测一遍）

| 段 | 方法 | 基线 | 改 buffer（V-1637） | 换 actor（V-1640） |
|:--|:--|--:|--:|--:|
| **R** | `ps -p` · `ps -eo pid=` · `ls /proc` · `pgrep -x` · `find /proc -maxdepth 1` | 1 | **0** | **0** |
| **D** | `ls -d /proc/<pid>` · `cat status` · `kill -0` · `stat` · `cat cmdline` | 1 | **1** | **1** |
| **X** | `cat /proc/<pid>/cgroup` · `cgroup.procs` 命中 | 1 | **1** | **1** |

两条结论：
1. readdir 系 **5 种全漏**，直接路径与交叉视图 **7 种全命中**
2. 该结论对两种手法**完全一致** ⇒ 是**手法无关**的通用做法，可以放心抄

### 33.3 现场三步

```bash
# 第 1 步：拿目标 pid（来自告警、日志、上级线索）
PID=<可疑 pid>

# 第 2 步：直接路径 —— 这一步才是判据
kill -0 "$PID" && echo "ALIVE"
cat "/proc/$PID/status" | head -3
stat "/proc/$PID"
cat "/proc/$PID/cmdline" | tr '\0' ' '

# 第 3 步：交叉视图（路径要从 cgroup 文件动态取，别硬编码）
CGP=$(sed -n 's/^0:://p' "/proc/$PID/cgroup")
grep -x "$PID" "/sys/fs/cgroup$CGP/cgroup.procs"
```

**判读**：第 2/3 步任一命中 ⇒ 进程存在；此时第 1 步的 `ps` 看不到才是「被隐藏」的正样本。
反过来，若第 2 步也全空，才是真的不存在（或路径被更底层拦截）。

### 33.4 三处仪器坑（都会让你误判「干净」）

**坑一：`ps` 与 `ls /proc` 不是两个独立视图**

两者都走 `getdents64`。隐藏生效时它们一起变 0，你比对出来的「一致」毫无意义。
必须有**不走 readdir** 的第三方视图（`kill -0` / `cgroup.procs`）。

**坑二：检测 kprobe 不能按符号名 grep（V-1644）**

```text
挂 __x64_sys_getdents64 → grep getdents = 1    完整列表 = 1
挂 iterate_dir          → grep getdents = 0    完整列表 = 1   ← 关键词漏了
```

完整列表里明明有一条 `iterate_dir+0x0 [FTRACE]`。**攻击者挂哪个符号你事先不知道**，
所以只能看**条数增量**（`wc -l`：0 → 1）和 **`dmesg` 模块名增量**（20 → 21 → 23）。

**坑三：`tainted` 只能看增量（V-1645）**

隐藏前 / 隐藏中 / 卸载后都是 **12288** —— taint 位一旦置上不清除。
同一个 12288 有两种含义：干净机器刚加载了模块（这就是证据）／本来脏的机器又加载一次（什么也说明不了）。
必须配 `dmesg` 模块名 + 时间戳，或事先有基线。

**另外**：`auditctl -l | grep execve` = 0 时，审计维度**整体为 0**。
「审计里查不到这个进程」不是隐藏成功的证据，是这台机器本来没记（口径见 V-1625）。

### 33.5 边界

- 只测 `getdents64` / `iterate_dir` 两个挂点；socket / 模块名 / 端口隐藏未测
- 只测 PID 1 一个目标；只测 `ps` / `pgrep` / `find` / `ls`；`busybox ps`、`htop`、直接 `readdir()` 未逐个测
- cgroup v1 与容器 namespace 内未测
- 未测「干净机器首次加载」的 `tainted` 0 → 12288 跃变（本轮机器已污染，无法构造）

---

## 三十四、补上三块检测面：读目录没有旁路、端口会丢归属、差集要按增量看（第 138 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1646~V-1651）

> 承接 §三十三：那一版给了 16 项召回矩阵，但留了三块空白 —— 换实现能不能绕开、
> 开了 execve 规则能不能发现、socket / 端口 / 模块名三个隐藏面怎么检。本版全补齐。

### 34.1 换工具没有旁路（V-1646）

| 新增实现 | 基线 | 隐藏态 |
|:--|--:|--:|
| `busybox ps` / `busybox ls /proc` | 1 / 1 | **0 / 0** |
| `top -b -n 1`（`htop` 本机版本无批处理，用它替代） | 1 | **0** |
| libc `readdir()` / `scandir()` / 裸 `SYS_getdents64` | 1 / 1 / 1 | **0 / 0 / 0** |

⇒ 六种实现**全走同一个 `getdents64` buffer**。现场别再试「换个工具看看」，
要检出必须**换数据源**。自证方法：先跑基线（必须全 1）再跑隐藏态。

### 34.2 端口还在，归属没了（V-1647）

```
ss -antp | grep 18080      → LISTEN ... 0.0.0.0:18080 ...   （无 users:((...))）
netstat -antp | grep 18080 → ... LISTEN  -
lsof -i :18080             → （空）
curl 127.0.0.1:18080       → 200
cat /proc/12738/cmdline    → /usr/bin/python3 -m http.server 18080
```

`ss -p` / `netstat -p` / `lsof` 的 pid 归属是**扫 `/proc/*/fd` 反查 socket inode**，
不是 netlink 直接给的 ⇒ 枚举面被改，owner 就空。
**现场三步**：① 按端口找 LISTEN（不看 owner）② `curl` 证服务真在
③ 用 `cgroup.procs` / 直接路径 `cmdline` / `ausearch -p` 补归属。
排除项：权限不足、容器 namespace 也会让 owner 为空。

### 34.3 开了 execve 规则就能发现（V-1648 / V-1651）

```
auditctl -l | grep -c execve              → 1   （先证规则在，V-1625）
ausearch -p <pid> -i -m EXECVE            → 7 行，含 argc=4 a0=/usr/bin/python3 a1=-m a2=http.server a3=18080
ps -p <pid>                              → 0   （同时枚举面是藏着的）
```

`auditd` 不读 `/proc` 枚举 ⇒ **独立检出通道**。
★ 别用 `ausearch --start recent | grep -c`：本机三次采样 6 / 4 / 15 自己会漂，
`grep pid=` 还会命中取证命令自身（V-1626）。用**内建过滤** `-p` / `-x`、
看「有没有记录 + argv 内容」，并放一个阳性对照。
全日志检索 3 万行在本机要 26~49 s，不是快速判据。

### 34.4 端口隐藏与模块名隐藏：都靠差集（V-1649 / V-1650）

**端口**：`LD_PRELOAD` 把 `netstat` 的 `/proc/net/tcp` 读重定向到过滤副本后，
`netstat` 1→**0**，而 `ss -antp`=1、`lsof -i`=2、直读 `/proc/net/tcp`=1、`curl`=200。
⇒ 「`ss` 有而 `netstat` 没有」就是判据；四个视图数据源互不相同。

**模块名**：摘 module 链表后 `lsmod` / `/proc/modules`=0/0，
但 `/sys/module/<名>` 仍在、`dmesg` 留模块名；
`comm -23 <(ls /sys/module) <(awk '{print $1}' /proc/modules)` 基线 **107** → 隐藏态 **108**。
⇒ **只看增量**：基线本来就有 107 条内建模块差集，「差集非空」等于没判（同 V-1645 纪律）。
★ **双摘（`list_del_init` + `kobject_del`）下 `/sys/module/<名>` 同步消失，差集回到基线、
判据静默失效**，不可据此写「未发现隐藏模块」（V-1665 / §三十七）。
收尾：摘链后 `rmmod` 按名找不到，须先经恢复通道把链表加回去再卸载，四处归零验收。

### 34.5 现场一页纸

1. `kill -0 <pid>` / `stat /proc/<pid>` / `cgroup.procs` —— 判对象还在不在（不走 readdir）
2. `ss -antp` 按**端口**列 LISTEN + `curl` 主动探测 —— 判服务在不在（不看 owner）
3. `ausearch -p <pid> -m EXECVE` —— 还原 argv（先证 `auditctl` 规则在）
4. `comm -23 /sys/module /proc/modules` 取**增量** + `dmesg` 模块名 —— 判有没有隐名模块；
   ★ **仅对单边摘链成立**：双摘时两源同时消失、差集回到基线 ⇒
   **此条不可用作阴性结论**（V-1665 / §三十七）
5. 千万别做：换 `busybox ps` / `htop` / 裸 `readdir()` 再试一遍（同一数据源，白费）

### 34.6 边界

- 端口隐藏只测用户态 `LD_PRELOAD` **单进程**过滤 `/proc/net/tcp`；★ **内核态 seq 文件过滤已于 v2.10.113 补测**（挂 `seq_read_iter` 返回后改用户态 buffer，见 §三十六 / V-1659~V-1661）。`tcp4_seq_show` 直接 hook / eBPF、`tcp6`、UDP 仍未测。★ 全局 `/etc/ld.so.preload` 已于 v2.10.112 补测并订正，见 §三十五 / V-1653
- 模块名隐藏：**单边**摘 module 链表（V-115）与**双摘**（`list_del_init` +
  `kobject_del`，V-636 / V-1393 L2 / V-1665）**均有实测**；★ v2.10.114 订正：
  本行原写「同时摘 sysfs 未测」属反向失真。双摘下两源同时消失 ⇒ §34.4 差集
  增量判据**静默失效**，详见 §三十七 / V-1666~V-1670
- auditd 只测 `-S execve` 全量规则；规则被清空 / 轮转覆盖 / `-F dir=` 过滤型未重测
- 只测 1 个 PID + 1 个 TCP4 端口；cgroup v1 / 容器 namespace 内未测
- **干净机器首次加载的 `tainted` 0 → 12288 跃变仍构造不出来**

---

## 三十五、全局 `/etc/ld.so.preload`（**仅用户态**）：静态工具是第二视图，恢复有滞后（第 141 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1652~V-1658）

> 承接 §三十四：那一版只测**单进程** `LD_PRELOAD`，边界里留了「全局 `/etc/ld.so.preload`
> 会同时影响 `ss`，需另做臂」这句推测。本版补测并**订正**：`ss -ltn` 不受影响。

### 35.1 先分清楚「谁被注入」

```
ldd /usr/bin/busybox            → not a dynamic executable   （静态，永不加载）
cat /etc/ld.so.preload          → 有内容即强 IOC（V-1370：文件在 ≠ 已加载）
/usr/bin/cat /proc/self/maps | grep libirhide   → 5   （动态命令自证被注入）
busybox cat /proc/self/maps | grep libirhide   → 0   （静态对照）
```

全局 preload **按 exec 生效、不追溯**：注入前已跑着的 sshd 主进程 `maps` 为 0，
新连接起来的 sshd 子进程为 1。写得正确的库不会锁死运维通道
（新会话 `SH_OK` / `PY_OK` / `systemctl=active` 全正常）。

### 35.2 全局场景的四视图要重排（订正 V-1649）

| 视图 | 单进程 LD_PRELOAD | **全局 preload** | 原因 |
|:--|--:|--:|:--|
| `netstat -antp` | 0 | **0** | 读被重定向的 `/proc/net/tcp` |
| `/usr/bin/cat /proc/net/tcp` | 1 | **0** | 同上（`open`/`fopen` 被 hook） |
| `busybox cat /proc/net/tcp` | 1 | **>0** | 静态，不读 preload |
| `ss -ltn` | 1 | **1** | netlink `sock_diag`，不读 seq 文件 |
| `ss -ltnp` 的 `pid=` | 1 | **0** | `ss -p` 扫 `/proc/*/fd`，目录项被过滤 |
| `lsof -i :18080` | 2 | **0** | 先查端口表，全局场景兜不住 |
| `curl` | 200 | **200** | 主动探测，与任何视图无关 |

⇒ 判据：**动态 `netstat`/`cat` 漏 + 静态 `busybox cat` 命中 + `ss -ltn` 命中**；
归属丢失按 §34.2 用 `cgroup.procs` / 直接 `cmdline` / `ausearch -p` 补。
★ `busybox netstat` 本机输出恒 0（选项/格式不同），**不要**拿它当静态对照。

### 35.3 恢复要三步，别只删文件

```
busybox rm -f /etc/ld.so.preload            # ① 删配置
grep -l <库名> /proc/*/maps                 # ② 找仍映射着库的老进程（实测仍 5 段）
kill / restart 那些 PID                     # ③ 老进程不重启，注入不消失
新起一个进程复查 maps = 0                    # ④ 验收
```

实测 `lag_old_before=5 → lag_old_after=5 → lag_new_after=0`。
★ 库内逃生口（标记文件/环境变量）能让视图**立刻回真值**，但 `maps` 仍是 5 ⇒
「视图恢复」≠「库已卸载」（V-1655）。

### 35.4 别把脚本写成「同一件东西量两遍」（V-1658）

由 `busybox sh` 执行脚本时，`cat`/`ls`/`ps`/`netstat`/`sleep` 会优先解析成**静态内建 applet**：
`command -v cat` 返回裸 `cat`。v1 实验因此 `cat_tcp` 与 `bb_cat_tcp` 五阶段恒等、
`ps_p` 恒 0、`lag` 全 0 —— 全是假零。
⇒ 被判定的那一层**一律用绝对路径** `/usr/bin/cat` 等；并加阳性对照
`dyn_cat_maps`（动态命令读自己 `maps`，应为 5）/ `bb_cat_maps`（静态，应为 0）。
计数只判 **0 vs >0**：本机 `:46A0` 行数随 curl 连接 1→2→3→4→5→6 自己漂（V-1651 同型）。

### 35.5 现场一页纸

1. `cat /etc/ld.so.preload` + `grep -l <库名> /proc/*/maps` —— 判注入范围
2. **随身静态 busybox** 复跑 `cat /proc/net/tcp` / `ls /proc` / `ps` —— 取真值
3. `ss -ltn` 按端口列 LISTEN + `curl` 主动探测 —— 判服务在不在（不看 owner）
4. `ausearch -p <pid> -m EXECVE` —— 还原 argv（用户态 hook 蒙不到 auditd）
5. 删文件 → 枚举 `maps` → 重启老进程 → 新进程复查，四步写进验收
6. 千万别做：在 `busybox sh` 脚本里用裸命令当「动态侧」再和 `busybox` 同名命令做对照

### 35.6 边界

- 只测自编无害库的 `fopen`/`open`/`readdir` 过滤；真实恶意库的线程 / 句柄 / 卸载自保护未测
- 只测 TCP4 单端口、单 PID；`tcp6` / UDP / `tcp4_seq_show` 直接 hook / eBPF 仍未测；★ 内核态 `seq_read_iter` 改写 seq 输出已于 v2.10.113 补测（§三十六）
- 未测 setuid 程序、其它发行版静态 coreutils、容器 init、干净机首次加载的 `tainted` 跃变
- 过滤副本是**快照**：`/proc/net/tcp` 行数会变，副本不会跟着变，长窗口实验须重生成
- 本轮**只做用户态 ③**；内核态端口隐藏（①）需快照授权，模块名+sysfs 双摘（②）排最后

---

## 三十六、内核态端口隐藏：静态工具不再是第二视图，`ss` 仍可信（第 142 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1659~V-1664）

> ★ **本章与 §三十五的适用范围必须分开读**：§三十五的「静态 `busybox` 是第二视图」
> 只对**用户态** `/etc/ld.so.preload` 成立；内核态改写 seq 输出时，动态与静态读者一起漏。

### 36.1 先判「过滤在哪一层」

| 判据 | 用户态 `LD_PRELOAD` / 全局 preload | 内核态 seq 文件过滤 |
|:--|:--|:--|
| 动态 `/usr/bin/cat /proc/net/tcp` | 漏 | **漏** |
| 静态 `busybox cat /proc/net/tcp` | **命中（第二视图）** | **也漏**（V-1659） |
| `/proc/self/maps` 里的可疑库 | 动态进程命中、静态 0 | 无库可查 |
| `ss -ltn` / netlink `sock_diag` | 命中 | **命中**（V-1660） |
| `lsof -i` | 漏（依赖 `/proc/net/tcp`） | **漏** |
| 恢复手段 | 删 preload + 重启老进程 | `rmmod` + 四处清零（V-1662） |

### 36.2 现场一页纸

1. `ss -ltn | grep ':18080'` —— netlink 通道，先证端口真在（十进制！）
2. `cat /proc/net/tcp | grep ':46A0'` —— seq 通道（hex！）；与第 1 步的差集就是隐藏证据
3. `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/` —— 主动探测，排除配置残留
4. 独立 netlink `sock_diag` 探针（不调用 `ss`、不读 `/proc/net/tcp`）—— 第二数据源
5. `busybox cat /proc/net/tcp` —— **只用于区分用户态/内核态**：命中 ⇒ 用户态注入；
   一起漏 ⇒ 内核态（此时不要再拿静态工具当绕过手段）
6. `lsmod` / `/proc/modules` 差集 / `/sys/kernel/debug/kprobes/list` / `dmesg` —— 找内核态痕迹，
   不靠 grep 具体符号名（V-1644）

### 36.3 判据口径（最容易把真值判成假零）

`ss` / `netstat` / `lsof` 打印**十进制** `:18080`，`/proc/net/tcp` 是**十六进制** `:46A0`。
混用会让 13 项门禁里 3 项假 FAIL（V-1663）。另外 `:46A0` 可能出现在 LISTEN 与
TIME_WAIT / ESTABLISHED 多行，`grep -c` 会随 `curl` 留下的连接漂移 ⇒ **只判 0 vs >0**，
不写 `==1`、不拿总行数做分母，并留一个反向 grep 作阴性对照。

### 36.4 卸载验收与护栏（本轮实测形态）

- 层 0：单端口门禁 `SINGLE_GATE=PASS`（四视图命中 + 探针 `selfcheck=PASS` + `curl=200` +
  `oops=0` + 模块/kprobe 未加载），不通过禁止 `insmod`；当前态快照 `listSnapshots` 机检
- 层 1：模块参数逃生口 `enable_patch=0`（视图回真值，但**模块仍在**）
- 层 2：静态 `busybox sh` 执行 `rmmod` + 停自建服务
- 层 3：宿主侧 paramiko SFTP 协议层删文件；出现 oops / 锁未释放才 `revertToSnapshot`（V-1632）
- 验收四处清零：`/proc/modules`、`/proc/<stats>`、`/sys/module/<name>`、`kprobes/list` + `dmesg`
  的 `unloaded` 行；另开 SSH 独立复核，不复用实验脚本输出

### 36.5 边界

只测 TCP4 单端口、单内核 5.15.0-198、`kretprobe` + `seq_read_iter` 返回后改用户态 buffer；
`tcp6` / UDP / `tcp4_seq_show` 直接 hook / eBPF / `ftrace` / ARM64 / 真实恶意模块的
摘链与 refcnt 自保护 / 同时过滤进程目录项时 `ss -p` 归属，均未测。

---


## 三十七、双摘型 LKM：四源全零之后靠内存取证，别想着 `rmmod`（第 144 项，✅ 实测 2026-11-15 · VM2 Ubuntu 22.04 · kernel 5.15.0-198 · V-1665~V-1670）

> 承接 §三十四 / §三十六：那一版写「同时摘 sysfs 未测」，本版订正 —— 双摘早已实测
> （V-636 / V-1393 L2），且把「双摘 + 四源全零之后还能不能查」这条真缺口打穿。

### 37.1 四源会一起消失，别做交叉验证

`list_del_init(&__this_module.list)` + `kobject_del(&__this_module.mkobj.kobj)` 之后：

| 视图 | 结果 | 原因 |
|:--|:--|:--|
| `/proc/modules` / `lsmod` | 0 | 遍历 modules 链表 |
| `/proc/kallsyms` | 0（总行回到基线） | 列模块符号同样遍历 modules 链表（V-1393 / V-1665） |
| `/sys/module/<名>` | 不存在 | kobject 从 sysfs 摘除 |
| `/proc/vmallocinfo` 按名 | 0 | 按名索引随之失效 |

⇒ ★ **V-115 的「符号-模块差值」判据 A 在 5.15 上不成立**；§34.4 / §34.5 的
`comm -23 /sys/module /proc/modules` 差集增量在双摘下**回到基线、静默失效**，
**不可用作阴性结论**。有效残留面只剩 **dmesg 加载行 + taint + 按名卸载失败 + 内存**。

### 37.2 现场一页纸（按顺序）

1. 先判是不是双摘：四源是否**同时**为零；`dmesg` 有无加载行；`tainted` 有无跃变
2. **别 `rmmod`**：双摘态按名必 `rc=1`；恢复链表后仍会 oops（V-1670）
3. 采内存：`avml acquire <落点>`（落点须为真实磁盘，`/tmp` 可能是 tmpfs）；
   记录段数、大小、sha256，并**先跑段表覆盖率统计**（V-1669）
4. 盲扫 `struct module`：布局取 `offsetof` 真值 → 自证好/坏样本 → 真实模块阳性对照
   → 再解释目标命中数（V-1668 / V-1666）
5. 报「结构候选数」而非「字符串命中数」；给出假阳规模（kcore 153、LiME 1583）
6. 结论落定后走**运行态快照回滚 / 重启**清理；oops 证据在回滚前导出（V-1634）

### 37.3 判据口径（防假零）

- 只判 `0 vs >0`，按目标模块名精确命中；不拿总行数做分母（V-1651 / V-1663）
- 字符串命中 ≠ 结构命中：`tls 48→1`、`ir_p137(LiME) 36→2`、`ir_p137(kcore) 1→1`
- 离线 LiME 是物理视图，**不能与内核虚拟地址真值比对** ⇒ 命中 2 不等于 2 个真模块
- 覆盖率必须报分母：本次 5.234 GiB / 低 4 GiB 仅 5.1 %

### 37.4 清理与护栏

- 模块内逃生口**不能依赖 `/sys/module/<名>/parameters`**（`kobject_del` 后目录消失）：
  用自定义 `/proc` 节点 + 自动恢复 timer；长耗时步骤之间写 `ctl=2` 续期并机检状态
- 恢复链表的正确写法：保存 `prev/next` → `list_del_init` → 恢复时把四个指针改回去；
  **不重建 sysfs**（`delete_module` 靠链表找模块，但 `free_module` 仍会碰 kernfs）
- 三层回滚：单模块门禁 `SINGLE_GATE=PASS` / 静态 `busybox rmmod` /
  宿主侧 SFTP 清理 + `revertToSnapshot`；快照须 `listSnapshots` 机检（V-1635）

### 37.5 边界

只测 5.15.0-198 x86_64 单模块、单形态；`tcp6`/UDP 无关项见 §36.6；
未测「先 `kobject_add` 再卸载」、ARM64、真实恶意模块自保护、低端 4 GiB 缺失根因。
## 三十八、CRL 自动发布与 OCSP 跟进的时刻/字段口径（v2.10.115 · P012）

> 现场问题只有一句：**过期的 CRL 会不会自己更新，我要不要手动刷？**
> 结论：`CRLPeriod` 周期配置正常时**不需要**（V-1671）；判断「跟没跟上」有固定口径，见下。

### 38.1 三个时刻，三个来源

| 时刻 | 取哪里 | 本次实测值 | 用途 |
|:--|:--|:--|:--|
| 实际发布时刻 | 发布文件 mtime / `CertLog\edb.log` 写入 | `2026-11-15 22:32:22`（北京） | 判「那一刻 CA 真的发布了」 |
| CRL 起始 | CRL 的 `Last Update` | `Nov 15 14:22:22 GMT` | 判代次、跨版本对比 |
| CRL 失效 | CRL 的 `Next Update` | `Nov 23 02:42:22 GMT` | 判是否已过期 |

★ 前两者**相差恰好 = `ClockSkewMinutes`**（本次 10 分钟，V-1672）。看到差 10 分钟不要校时。

### 38.2 跟没跟上：只看一个字段

1. 取当前 CRL 的 `Last Update`（CRL 级字段）
2. 取 OCSP 响应的 `This Update`
3. **相等 ⇒ 已跟上**（V-1671）；不等于 ⇒ 还在用旧 CRL（此时才谈缓存，V-1404 / V-1405）

★ **不要用 `Produced At` 判活性**：它是响应体的生成时刻，`-no_nonce` 查询会一直返回
缓存体、该字段冻结（V-1404 / V-1409）。要看实时签名就换查询键（未知序列号），
不要重启服务。

### 38.3 有效期对比别混字段

- CRL 级：`CRL Number` / `Last Update` / `Next Update`
- 响应级：`Produced At` / `This Update` / `Next Update`（**响应有效期，≠ CRL 的 nextUpdate**，V-1673）

本次两代 CRL：`Nov 8 14:22:22 → Nov 16 02:42:22` 与 `Nov 15 14:22:22 → Nov 23 02:42:22`，
起始相差整 7 天、长度同为 `7d12h20m` —— 这是「周期定时器」的形状证据。

### 38.4 「没人手工发布」这句话的前提

先验审计覆盖，再看有没有记录，否则「没有记录」什么都不说明：

1. Security 日志最早事件时间 ≤ 发布窗口起点（本次 `11-09 14:38:21` 覆盖 `11-15 22:22`）
2. 4688 最早记录同样要覆盖（本次 `11-09 14:49:27`）
3. 再数窗口内 / 近 7 天的 `certutil`（`-CRL` 发布必留 4688）与 `mmc`（GUI 发布）
4. 同时看服务连续性：`certsrv` 的 PID 与 `StartTime` 在发布前后不变

本次：`certutil` 仅探针自身 9 次、`mmc` 0 次、`certsrv` 同一 PID 连续 20.2 h。

### 38.5 文件层面两个坑

- **`%%3%%8%%9%%10%%11.crl`**：`%%` 是转义，落盘是单 `%`；证书 CDP 里也是单 `%`（V-1674）
- **目录里的规范名 `.crl` 可能是残留**：判「客户端拿到哪份」按证书 CDP 逐字取回，别按名字猜

### 38.6 边界

单实例 Enterprise Root CA / WS2019；未测从属 CA、Standalone CA、responder 与 CA 分机、
`CRLPeriod` 改长周期后的滞后、`ClockSkewMinutes` 非默认值。

## 三十九、OCSP responder 的 NONCE 开关与「判活性」手法（v2.10.116 · P138 臂② 复测）

> 现场问题只有两句：**这台 responder 支持 nonce 吗？开了之后我该怎么判它是实时的？**
> 结论：支持与否看 `SigningFlags` 的 `0x100`（V-1675，位值论证见 V-1413）；
> 改完**成对重启** `OcspSvc` + `W3SVC`（V-1676）；开了之后判实时要**同键重复**看 `Produced At` 是否前进（V-1677）。
> ★ 本节相对 V-1413 是**补强 + 订正**，不是重复：V-1413 记的「`Produced At` 仍冻结」本次不成立。

### 39.1 开关在哪

```
HKLM\SYSTEM\CurrentControlSet\Services\OcspSvc\Responder\<撤销配置名>\SigningFlags   (REG_DWORD)
   默认 605 (0x25D)        0x100 未置位 ⇒ nonce 关闭
   置位 861 (0x35D)        0x100 = OCSP_SF_ALLOW_NONCE_EXTENSION
```

- ★ **不是** `HKLM\SYSTEM\CurrentControlSet\Services\OcspService`（该键不存在，别按文档路径猜）
- ★ **按撤销配置存**，多套撤销配置要逐个改
- `HKLM\SOFTWARE\Microsoft\ADCS\OCSP\ConfigurationStatus` 是角色安装态，**不是**开关

### 39.2 改完必须重启两处

| 重启对象 | 够不够 | 说明 |
|:--|:--|:--|
| `OcspSvc` | **不够** | 实测只重启它，4 臂里 3 个仍 `unauthorized (6)` |
| `OcspSvc` + `W3SVC` | **够** | `ocspisapi.dll` 在 W3SVC 进程内缓存签名标志 |

★ `W3SVC` 可能卡 `StopPending`（V-1409），要轮询到 `Running`；起服务后等几秒再测。
★ 与 V-1409 的区别：V-1409 讲「清响应缓存、只动 `W3SVC` 就够」，本节讲「让签名标志生效、两个都得动」。

### 39.3 怎么判「缓存被绕过了」

**必须同键重复**（间隔几秒查同一条证书）：

| 序列 | nonce | `Produced At` 期望 |
|:--|:--|:--|
| A1 → A2 | 否 | **完全相同**（命中缓存） |
| B1 → B2 | 是 | **依次前进**，且都回显 `OCSP Nonce` |

★ 四个臂在同一秒查、时间戳全相同 —— 这个观测**不构成证据**，别拿它下结论。
★ 订正：V-1413 记的「`Produced At` 仍冻结」不是通用事实，本次实测会前进（V-1677）。

### 39.4 判活性 ≠ 判 CRL 代次

- **CRL 换没换代** → 响应 `This Update` 是否等于 CRL `Last Update`（V-1671 / V-1673）
- **响应是否实时签名** → `Produced At` 是否前进 + 是否回显 nonce（V-1678）

开 nonce **不会**让 `This Update` 变，它跟 CRL 走。

### 39.5 开机后 `/ocsp` 报 500 先看 `id=23`

`openssl` 报 `expected ASN.1 content but got http code 500 with Content-Type: text/html`
+ Application 里有 `id=23` / `0x8007054b`（`ERROR_NO_SUCH_DOMAIN`）
= `OcspSvc` 抢在 AD 域就绪前启动、加载不到签名证书（V-1679）。

处置：`nltest /dsgetdc:<域>` 确认域可达 → **重启 `OcspSvc`** → 复查无新 `id=23`。
**不自愈**，别干等；也**别动配置**。

★ 该状态下「带 nonce 返回 `unauthorized (6)`」**不能**用来判 nonce 开没开 —— 请求在 ISAPI 层就被拒了。

### 39.6 边界

单实例 Enterprise Root CA + responder 同机、WS2019、单套撤销配置（`lab1-ca-ocsp`）。
多套撤销配置并存、从属 CA / Standalone CA、responder 与 CA 分机、GUI 勾选路径均未测；
「`Produced At` 冻结 vs 前进」两轮差异的成因未定性。

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A1** → V-57 / V-58 · **A142** → V-19 / V-20 / V-23 · **A205** → V-595
- **A206** → V-596 · **A207** → V-597 · **A208** → V-598
- **A209** → V-599 · **A210** → V-600 · **A211** → V-601
- **A212** → V-602 · **A223** → V-613 · **A224** → V-614
- **A225** → V-615 · **A226** → V-616 · **A227** → V-617
- **A228** → V-618 · **A229** → V-619 · **A230** → V-620
- **A231** → V-621 · **A232** → V-622 · **A233** → V-623
- **A234** → V-624 · **A235** → V-625 · **A236** → V-626 / V-627
- **A238** → V-631
- **A265** → V-734 / V-735 / V-736（§十九 三层复活源与处置顺序）· **A309** → V-872（§二十四 信创选包 ABI）· **A310** → V-873（§二十三点五 真实拒绝）· **A311** → V-874（§二十五 留存窗口）· **A267** → V-738（§十九 第 110 项 外联三态）
- **A298** → V-808
- **A306** → V-869 V-868 V-866 V-867

