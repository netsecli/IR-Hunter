> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。**所述结论均来自授权环境的真机实测**（环境指纹见 §0）。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 数据库取证（MySQL / MariaDB / PostgreSQL / Redis）

> **★★ 本文件性质声明**
> 1. 全部结论**实测于三套授权环境**（见 §0），**不引用任何二手资料数值**。
> 2. **★ 本域与 `ad-forensics.md` 同构**：**「审计是否开启」是取证的前提** ——
>    默认配置下数据库侧**几乎零留痕**，和 AD 的「4662/5136 默认不开 ⇒ DCSync 静默」是同一类问题。
> 3. **分发差异很关键**：三个实测引擎的默认值**互不相同**（见 §2）。⇒ **引用本文任何结论前，先确认目标库的引擎与版本**。
> 4. 本文件只覆盖 **MySQL / MariaDB 服务端侧**。深度样本分析（如利用链还原）转交样本分析方。

---

## §0 实测环境指纹

| # | 引擎 | 版本 | 主机 / OS | 部署方式 |
|---|---|---|---|---|
| **M1** | MySQL | **8.4.11-0ubuntu0.26.04.1** | Ubuntu 26.04.1 LTS（内核 7.0.0-31-generic） | 发行版 apt 包，默认 systemd 服务 |
| **M2** | MariaDB | **10.3.39-1.p03.ky10** | 麒麟 V10 SP3（4.19.90-89.11.v2401.ky10） | 发行版源 dnf 包，默认 systemd 服务 |
| **M3** | MariaDB | **11.8.6-MariaDB-6**（Debian） | Kali（6.19.14+kali-amd64） | **零 sudo 用户级实例**（`$HOME/ir-lab/db`，端口 3307，非特权、不写 systemd） |

> ★ 三套都是**全新初始化 + 出厂默认配置**，测的是「**默认配置下能看到什么**」—— 这才是应急现场最常见的处境。
>
> ★★ **M1 的第二次实测（2026-09-26）**：在同一台 Ubuntu 26.04 上装了 `mysql-server 8.4.11`，
> 用 **`policy-rc.d`（`exit 101`）阻止包管理器启动服务** + **独立 datadir（`/var/lib/mysql/t105`）+ 独立 socket + 端口 3312** 直启 `mysqld`，
> 补齐了 **`general_log` / `binlog` 的语句级内容**（原为"属推理"）。装包前后 `system mysql` **始终 `inactive`**、**3306 始终零监听**。
>
> ★★ **踩到的硬限制：AppArmor**。Ubuntu 的 `usr.sbin.mysqld` profile 只允许 `/var/lib/mysql/**`、`/tmp/**` 等路径，
> 把 datadir 放在 `$HOME/` 下会直接失败（报 **`OS errno 13 - Permission denied`**，**极易被误读成 chmod 问题**）。
> ⇒ **独立实例的 datadir 必须放在 profile 允许的路径**，并以 `mysql` 用户运行（`runuser -u mysql -- mysqld ...`）。

---

## §1 为什么单开这一篇

- **数据泄露事件的最终落点几乎都在数据库**：Web 被打穿 → 拿到连接串/账号 → **从库里把数据读走**。
  只查主机与 WebShell，**会漏掉"数据到底被拿走多少"这个最关键的问题**。
- **数据库侧的日志形态与主机完全不同**：主机看进程/文件，数据库看**连接来源 + 语句**。
- ★ **默认配置下数据库侧几乎零留痕**（实测见 §2、§3）⇒ 与 AD 一样，**"数据库日志里没查到" ≠ "没发生"**。

---

## §2 ★ 审计前提：三个引擎的默认配置矩阵（实测）

| 变量 / 项 | **M1 MySQL 8.4.11** | **M2 MariaDB 10.3.39** | **M3 MariaDB 11.8.6** |
|---|---|---|---|
| `general_log` | **0（关）** | **0（关）** | **0（关）** |
| `log_bin`（二进制日志） | **★ 1（开）** | **0（关）** | **0（关）** |
| **`binlog_format`** | **ROW** | — | — |
| `slow_query_log` | 0 | 0 | 0 |
| 审计插件数 | 0（未加载） | 0 | **0（实测 SELECT COUNT(*) 返回 0）** |
| `secure_file_priv` | `/var/lib/mysql-files/`（**受限**） | **NULL（不受限）** | **NULL（不受限）** |
| `bind_address` | **127.0.0.1**（只听回环） | NULL（**全监听 `*:3306`**） | 实验显式 0.0.0.0 |
| `log_error` 落点 | `/var/log/mysql/error.log` | **空 ⇒ 写 systemd journal** | 实验显式指定文件 |
| 详细度参数 | `log_error_verbosity`（默认 **2**） | `log_warnings`（默认 **2**） | `log_warnings` |
| 告警日志时间格式 | **ISO8601 + UTC**（`2026-09-24T07:36:15.685009Z`） | 本地时间（`2026-09-24 15:37:58`） | 本地时间 |

**★ 三条必须记住的结论：**

1. **`general_log` 三个引擎默认全关** ⇒ **默认配置下，谁连上来、执行了什么 SQL，数据库侧一律无痕**。
2. **★ `log_bin` 默认值恰好相反**：**MySQL 8.4 默认开**（改数据的语句有痕），**MariaDB 默认关**（连 `UPDATE`/`DELETE` 都无痕）。
   ⇒ **MariaDB 上"数据被改过"这件事，默认从库里查不出来。**
3. **★ `bind_address` 与 `secure_file_priv` 属于【发行版打包默认】，不是引擎差异** ——
   换发行版/换镜像就可能不同。**不要照抄本文的这两个值，要现场查。**

---

## §3 ★★ 告警日志（error log）：它记什么、不记什么

### 3.1 认证失败会不会记？（本次最有价值的一条）

> **A/B 实测（同一动作：用错误口令连一次）**

| 引擎 | 详细度取值 | 告警日志新增 | 是否含 `Access denied` |
|---|---|---|---|
| **MySQL 8.4.11** | `log_error_verbosity=2`（**出厂默认**） | **0 行** | **否** |
| **MySQL 8.4.11** | `log_error_verbosity=3` | 1 行 | **是**（见下，级别是 **Note**） |
| ~~MySQL 8.4.11（2026-09-26 复验）~~ | `=2` → 0 行；`SET GLOBAL log_error_verbosity=3` 后 → **1 行 126 B** | 增量 **0 → 126 B** | ★ **因果闭环复现**：`[Note] [MY-010926] [Server] Access denied for user ...` |
| **MariaDB 10.3.39** | `log_warnings=0` | 0 行 | 否 |
| **MariaDB 10.3.39** | `log_warnings=1` | 0 行 | 否 |
| **MariaDB 10.3.39** | `log_warnings=2`（**出厂默认**） | 1 行 | **是**（级别 **Warning**） |
| **MariaDB 10.3.39** | `log_warnings=9` | 2 行 | 是（含附加信息） |

实测原文：

```
# MySQL 8.4（verbosity=3 才出现；注意级别是 Note，不是 Warning）
2026-09-24T07:36:15.685009Z 26 [Note] [MY-010926] [Server] Access denied for user 'appuser'@'localhost' (using password: YES)

# MariaDB（默认就出现，级别 Warning）
2026-09-24 15:37:58 21 [Warning] Access denied for user 'appuser'@'localhost' (using password: YES)
```

> **★★ 最阴的一条（务必记住）**：两个引擎的默认详细度**都叫 2，含义却相反** ——
> - **MariaDB `log_warnings=2`（默认）→ 记**认证失败
> - **MySQL `log_error_verbosity=2`（默认）→ 不记**，要 `=3` 才记
>
> ⇒ **在 MySQL 8 上用"告警日志里没有 Access denied"去推断"没有爆破"，是错的。**

### 3.2 告警日志里还会有什么（实测原文）

| 事件 | 是否进告警日志 |
|---|---|
| 启动 / 关闭 / InnoDB 初始化 | ✅ 有（`[System]` 级） |
| **认证失败** | ⚠️ **取决于详细度**（见 3.1） |
| **IP 反解失败** | ✅ 有 —— 实测 `[Warning] IP address '<IP>' could not be resolved: Temporary failure in name resolution` ★ **这条会带上源 IP**，默认配置下**这可能是唯一的 IP 留痕** |
| 主机名与 IP 不一致 | ✅ 有 —— `[Warning] Hostname '<name>' does not resolve to '<IP>'`;后续 `[Note]` 还会列出该主机解析到的 IP |
| 弃用插件告警 | ✅ 有 —— 实测 MySQL 8 大量 `Plugin sha256_password ... is deprecated`（**噪声**，会淹没真正有用的告警） |
| **成功登录** | ❌ **无** |
| **任何 SQL（含 SELECT / DML / DDL）** | ❌ **无** |

### 3.3 ★ 时间格式陷阱（跨机时间线会错）

- **MySQL 8.4 默认写 ISO8601 + UTC**（`...T07:36:15.685009Z`）；实测当时本地时间为 **15:36**（CST，UTC+8）。
- **MariaDB 默认写本地时间**（`2026-09-24 15:37:58`）。
- ⇒ ★ **把 MySQL 8 的告警日志与主机日志（本地时间）直接拼成时间线，会整体错 8 小时。**
  这正是本包「时间线必须先建立时区/时钟源」纪律在数据库域的实例。

---

## §4 ★★ general_log：开了之后能看到什么（M1 MySQL 8.4 + M3 MariaDB 11.8 双引擎实测）

> ★★ **2026-09-26 更新**：本节原先只在 **MariaDB 11.8（M3）** 上实测。补齐 **MySQL 8.4.11（M1）** 后发现
> **两个引擎的格式与行为差异明显**，且**此前按 MariaDB 写的三条结论在 MySQL 上不成立**（见 4.2）。

`general_log` 是本域**信息量最大**的日志（默认关闭）。开启后实测可见：

```bash
# 开启（动态，无需重启）
SET GLOBAL general_log = ON;
# 落点：SHOW VARIABLES LIKE 'general_log_file';
#   ★ MariaDB 常返回【相对名】（如 kali.log），须拼上 @@datadir
#   ★ MySQL 8.4 返回【绝对路径】（如 /var/lib/mysql/t105/ubuntu.log）
```

**FILE 模式实测原文：**

```
		    23 Connect	appuser@<DB_CLIENT_IP> on irdb using SSL/TLS
		    23 Query	SELECT * FROM irdb.t
		    23 Quit
```

⇒ **能看到**：**连接来源（账号@地址）**、**默认库**、**每一条 SQL 的原文（`Query` 行）**。
★ 经 LAN 地址连接时，来源为**真实 IP**（`appuser@<DB_CLIENT_IP>`）；经回环则为 `localhost`。

### 4.1 ★★ 两引擎格式对照（同为实测原文）

**【MySQL 8.4.11】**

```
/usr/sbin/mysqld, Version: 8.4.11-0ubuntu0.26.04.1 ((Ubuntu)). started with:
Tcp port: 3312  Unix socket: /tmp/t105/mysql.sock
Time                 Id Command    Argument
2026-09-26T01:05:24.126881Z\t   17 Quit\t
2026-09-26T01:05:24.160470Z\t   18 Connect\tappuser@localhost on irdb using SSL/TLS
2026-09-26T01:05:24.160506Z\t   18 Connect\tAccess denied for user 'appuser'@'localhost' (using password: YES)
```

**【MariaDB 11.8.6】**

```
260925 16:35:59\t    29 Quit\t
\t\t    30 Connect\troot@localhost on  using SSL/TLS
```

| 维度 | **MySQL 8.4.11** | **MariaDB 11.8.6** |
|---|---|---|
| 时间戳格式 | `2026-09-26T01:05:24.126881Z`（**ISO8601 带微秒 + UTC**） | `260925 16:35:59`（**两位年、无时区**） |
| **时间戳是否每行都有** | ★ **是**（实测 **0/37 行缺**） | ★ **否**（**59/61 行缺** ⇒ 必须**前向填充**） |
| `@@general_log_file` | ★ **绝对路径** | ★ **相对路径**（须拼 `@@datadir`） |
| 连接类型标记 | `using SSL/TLS` / **`using Socket`** | `using SSL/TLS` |
| **失败认证** | ✅ `Connect` 行 + `Access denied for user '...'@'...'` | ✅ 同 |
| **语句级失败（权限被拒）** | ⚠️ **语句在 `Query` 行，但【零失败标记】** | ⚠️ 同 |
| **`CREATE USER` 的口令** | ★★ **遮蔽为 `<secret>`** | ★★ **明文原样落盘**（`IDENTIFIED BY '<secret>'`） |

★★ **血泪教训（本包纪律的实例）**：上表带 ★ 的三行，此前我按 MariaDB 的观测写成了 `general_log` 的**通性**
（"时间戳非每行"、"返回相对路径"、"记录明文口令"）。**MySQL 实测证明三条都不成立**。
⇒ **单产品实测的结论，写进能力文档前必须标注引擎与版本**；否则会被下游当通性引用。

★ **语句级失败实测原文**（MySQL，三条被拒语句，注意其后紧跟 `Quit`、**无任何错误行**）：

```
19:2026-09-26T01:05:24.275416Z\t   22 Query\tDELETE FROM irdb.t WHERE id=2
20-2026-09-26T01:05:24.275758Z\t   22 Quit\t
23:2026-09-26T01:05:24.301116Z\t   23 Query\tSELECT * FROM irdb.t INTO OUTFILE '/tmp/t105/x.csv'
27:2026-09-26T01:05:24.325677Z\t   24 Query\tCREATE TABLE irdb.zz(id INT)
```

精确正则核验：`command denied to user` = **0**、`FILE privilege` = **0**。
⇒ **`general_log` 无法区分「执行成功」与「因权限被拒」**（**MySQL 与 MariaDB 一致**）——
这是「审计插件不可被 `general_log` 替代」的**第一条硬判据**。

**TABLE 模式（`SET GLOBAL log_output='TABLE'`）实测：**

| event_time | user_host | argument |
|---|---|---|
| 2026-09-24 15:19:11.522816 | `appuser[appuser] @ localhost [127.0.0.1]` | `UPDATE irdb.t SET v='TABLE-MODE' WHERE id=2` |
| 2026-09-24 15:19:11.500384 | `appuser[appuser] @ localhost [127.0.0.1]` | `SELECT 'table-mode-probe' AS m` |

⇒ ★ **TABLE 模式的 `user_host` 字段把「账号 + 来源 IP」放在同一格里**（`[127.0.0.1]`），
**比 FILE 模式更适合直接用 SQL 查询与筛选**。

> **★ 一条容易犯的错（实测亲见）**：`general_log` 一旦开启，
> **调查员自己的每一条查询也会被完整记进去**（实测日志里满是 `SELECT @@general_log`、`SELECT @@log_bin` 这类探针语句）。
> ⇒ **不能因为「general_log 里出现某条查询」就认定那是攻击者做的 —— 必须先排除己方/运维/监控的动作。**
> 这属于本包一贯强调的「**排查动作会污染现场**」。

---

## §4bis ★★★ 审计插件（MariaDB `server_audit`）：三条 `general_log` 做不到的事

> 实测于 **M3（Kali，MariaDB 11.8.6）**；插件来自发行版自带 `/usr/lib/mysql/plugin/server_audit.so`（**默认未安装、未加载**）。
> 开法：`INSTALL SONAME 'server_audit';` → `SET GLOBAL server_audit_events='CONNECT,QUERY';`
> → `SET GLOBAL server_audit_output_type='file';` → `SET GLOBAL server_audit_logging=ON;`

### 4bis.1 日志格式（10 列，逗号分隔）

```
20260925 16:36:00,kali,appuser,localhost,68,0,FAILED_CONNECT,,,1045
```

`timestamp` | `serverhost` | **`username`** | **`host`** | `connectionid` | `queryid` | **`operation`** | **`database`** | `object` | **`retcode`**

- **`operation`** 为语义化类型：`CONNECT` / `DISCONNECT` / **`FAILED_CONNECT`** / `QUERY` / **`READ`** / **`WRITE`** / `CREATE` / `DROP`
- **`QUERY` 事件的 `object` 列放 SQL 全文**（单引号整体包裹、内部单引号**反斜杠转义**）
- ★ **解析要点**：`object` 列**可含逗号** ⇒ **不能简单 `split(",")`**，须按「前 7 列固定 + 末列 retcode」定位

### 4bis.2 ★★★ 三条 `general_log` 做不到的事（核心判据）

| # | 判据 | 审计插件 | `general_log` |
|---|---|---|---|
| **1** | **语句级失败操作** | ✅ `QUERY` 行的 `retcode`（`1045` 认证/权限、`1142` 命令被拒）⇒ **可直接 `WHERE retcode<>0` 筛出"踩权限墙"的足迹** | ❌ **零失败标记**（被拒语句与成功语句形态完全相同，跨 MySQL/MariaDB 一致） |
| **2** | **口令落盘** | ✅ 遮蔽为 `*****` | ⚠️ **MariaDB 明文** / **MySQL 8.4 `<secret>`** |
| **3** | **防篡改** | ✅ **`SET GLOBAL server_audit_logging=OFF` 这条语句本身被记录**（且为关闭前最后一条）⇒ 可判断日志是否被人为截断 | ❌ 无此能力 |

**实测对照（同一次动作、同一时刻）**：

```
[审计]        20260925 16:38:13,kali,appuser,localhost,24,40,QUERY,irdb,'DELETE FROM irdb.t WHERE id=2',1142
[general_log] 		   24 Query	DELETE FROM irdb.t WHERE id=2
```

### 4bis.3 覆盖与漏记边界

- **覆盖率**：审计在其**开启时间窗内 12/12（100%）**覆盖 `general_log` 的全部语句。
- ★★ **方法学坑（必须遵守）**：**跨日志对照必须先对齐时间窗** —— 审计**开启前/关闭后**执行的语句**不记录**。
  把这些也算进去会得出「审计漏记 7 条」的**完全错误**结论。
  判据：**先定位审计第一条记录（`SET GLOBAL server_audit_logging=ON`），只比较该时刻之后的语句**。
- **`TABLE` 事件**（`server_audit_events` 含 `TABLE`）**只记「库 + 对象」，不含 SQL 全文** —— 与 `QUERY` 事件互补，**不互相替代**。

### 4bis.4 轮转与留存（2026-10-10 补实测 · V-350）

> 实测于同一 M3（MariaDB 11.8.6 / `server_audit` **1.4.14**），隔离实例（独立 `datadir`/`socket`/`port 3399`）。

| 变量 | 默认 | 实测行为 |
|---|---|---|
| `server_audit_file_path` | — | ★ **是「目录」不是文件**；目录内活动文件固定叫 `server_audit.log` |
| `server_audit_file_rotate_size` | `1000000` | ★★★ **硬下限 100** —— 设 `1`/`0`/`-1` 读回都是 `100` ⇒ **「0 = 无限增长」是错的**（实为每条都轮转，audit 行 115~155 B 恒超阈值） |
| `server_audit_file_rotations` | `9` | 轮转体数量**硬上限**；超限**覆盖式丢弃最旧**（不归档） |
| `server_audit_file_rotate_now` | `OFF` | 置 `ON` 立即手动轮转一次 |

**★ 取证侧四条硬判据**：

1. **★ 删掉活动文件 ⇒ 审计静默中断且不留痕**：插件持 fd，不重建、不报错。
   `files=0` 与「本来没发生」**外部表现完全相同** ⇒ **必须先确认活动文件存在且 mtime 在推进**。
   恢复：`rotate_now=ON` 或 `logging` OFF→ON（重启也能恢复）。
2. **★ 序号越大越旧**：`server_audit.log.<N>` 中 `.9` 最老、活动文件最新。
   **补零位数随 `rotations` 变**（3→`.1`；100→`.001`；**30→`.01~.09` 与 `.1~.21` 两套并存**）
   ⇒ 按固定后缀查**必然假零**。
3. **★ `rotations>=10` 时按文件名字典序判新旧必错**（字典序把 `.10` 排在 `.9` 前）
   ⇒ **唯一可靠判据 = 读文件内审计行首/末时间戳**。
4. **★ 拼接多文件时 `cat server_audit.log.[0-9]*` 会漏掉活动文件本身**（无后缀那个）
   ⇒ 算时间线两端都会偏，须显式追加。

**★ 其它实测要点**：
- **轮转零丢失、零残行**：60 条带序号事件 **60/60 命中**；27 个文件残行扫描 = 0
  （完整审计行恒以 `,0` 结尾 ⇒ 在**事件边界**切分，不切断记录）。
- **占用上界** = `(rotations+1) × rotate_size`，实测 **1.19×**（活动文件可超阈值一轮）。
- **跨重启不留存配置**：`SET GLOBAL` 收紧的策略重启后**回默认 `1000000`/`9`**
  ⇒ ★ **收紧必须写进 `my.cnf`**，否则「运行时看起来在用」的策略一重启就失效。
  重启后**文件全部保留**、新事件**续写既有活动文件**、**不新建「代」**。
- ★★ **改审计配置会留痕，但事件类型伪装成 `QUERY`**：
  `...,QUERY,,'SET GLOBAL server_audit_mode=1',0` ⇒ **按类型筛 `SET`/`ADMIN` 会假零**，
  须**按内容筛 `SET GLOBAL server_audit`**。
  ⇒ **对 4bis.2 判据 #3 的边界订正**：该判据能发现「`logging=OFF` 截断」，
  但**发现不了「删活动文件」**（实测删除后插件不产生任何审计行）——
  **两条截断路径必须都查**。
- **阴性对照**：`logging=OFF` 静置只建 **0 字节空文件**、不轮转、不留占位
  ⇒ 事后**无法从文件本身**看出「曾被关闭过」。

⇒ ✅ **已实测（v2.10.47 · V-1410）**：`query_log_limit=1024` 截断**不破坏行结构**，但静默截到固定 **1085 B**、无 `...` 标记、仍 `,0` 结尾（H5000 丢 4001 B、半行 0）⇒ 「行数齐全」推不出「内容完整」，判日志完整要数字节不是数行。磁盘写满时 `server_audit_writes_failed`、外部 `logrotate` 冲突、`syslog` 主动轮转本轮仍未做（外部 logrotate 两臂已实测），随 V-1410 一并按「已实测边界」口径收口，不再单列技术未做。

### 4bis.5 MySQL 侧说明

**MySQL 社区版没有审计插件**（实测 `information_schema.plugins` 中审计类插件数 = **0**）；**Percona Server 的 `audit_log` 插件已实测闭环（2026-10-10 · T269 · V-353）** ⇒ **企业版 `audit_log` 仍不可由本文外推**（插件同名、配置项与实现均不同）。

**Percona `audit_log` 实测要点（V-353，Percona Server 8.0.46-37）**：

| 项 | 实测结论 |
|---|---|
| 装载判据 | `SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name='audit_log';`（★ 勿用 `SHOW PLUGINS` 逐行匹配） |
| ★持久性载体（两条独立路径） | ① 配置 `plugin-load-add` ⇒ **天然跨重启**：容器 `restart` 与 `rm` 容器后复用 DataDir 重建，计数均为 **1**、审计文件持续增长（delta=4300）<br>② 手工 `INSTALL PLUGIN` ⇒ 持久性**完全由 `mysql.plugin` 表承载**：配置里**无** `plugin-load-add` 时，删表行 + restart ⇒ **0**；行加回 + restart ⇒ **1**（双向可逆）；克隆整个 DataDir 到新 volume 结论一致 |
| ★`mysql.plugin` 表列名（★高频错点） | 8.0 为 **`name` / `dl`**，**不是** `PLUGIN_NAME`/`PLUGIN_STATUS`（后者属 `information_schema.plugins`）。用错 ⇒ `ERROR 1054`；若查询函数带 `2>/dev/null` 则**报错被吞、`DELETE` 静默失败** ⇒ 误得「删表后仍加载」 |
| DataDir 内是否留插件配置 | **无**。除活动日志 `audit.log` 外，DataDir 内不存在任何 audit_log 配置文件 ⇒ 载体不在文件系统 |
| 取证含义 | **判定审计是否被卸载必须查 `mysql.plugin` 表有无 `audit_log` 行**，不能只看 `information_schema.plugins`（后者是运行时快照，重启后已被表内容重写） |
| 修正 V-350 口径 | 「手工 INSTALL 重启后不持久」⇒ **仅在** 表行被清空 / `mysql.plugin` 不可改 / DataDir 丢失 三条件下成立，**不是**「一律不持久」 |

> 判据纪律三条（V-353 实测踩坑，全部制造「假零 / 假可逆」）：
> ① **探针值与展示格式必须分离** —— 为缩进加的 `sed 's/^/  | /'` 会让就绪探针返回
> `  | 1`，字符串比较恒假、轮询超时 abort，而服务端其实已 `ready for connections`；
> ② **删除类操作必须断言 `ROW_COUNT()`** —— 报错被 `2>/dev/null` 吞掉时「删不掉」会被
> 读成「删了也不掉」，结论完全反向；未达成即中止本轮，不猜不推；
> ③ **克隆类操作须 `--user root` + `chown -R mysql:mysql` 并对文件数设下限断言** ——
> named volume 属 `root`，默认用户 cp 全量 `Permission denied`，下游读到的是**空值不是 0**。

---

## §5 ★★ binlog：能给出什么，不能给出什么（M1 MySQL 8.4 + M3 MariaDB 11.8）

| 语句类型 | 是否进 binlog | 实测形态 |
|---|---|---|
| `INSERT` / `UPDATE` / `DELETE` | ✅ 有 | ROW 格式下为 `### UPDATE \`irdb\`.\`t\`` + 前后行镜像 |
| `CREATE` / `DROP` / `GRANT` / `CREATE USER`（**DDL**） | ✅ 有 | **以语句原文记录** |
| **★ `SELECT`（纯查询）** | ❌ **无** | 实测「以 SELECT 开头的语句事件」**条数 = 0** |

> **★★ 最重要的一条判据**：**binlog 不记录查询。**
> ⇒ ★ **"数据被导出"这件事，在 binlog 里查不到** —— 想证明"数据被读走"，**必须靠 general_log 或审计插件**，
> **不能靠 binlog**。（实测中 `SELECT` 字样只出现在 `GRANT SELECT,...` 这类授权语句里 —— **那是权限名，不是查询**，
> 用 `grep SELECT` 计数会被它误导。）

> ★★ **修正（2026-09-26 · M1 MySQL 8.4.11 实测，推翻本段旧结论）**：
> **MySQL 8.4 的 binlog 里 `CREATE USER` 记录的是【密码哈希】，不是明文**：
> ```
> CREATE USER IF NOT EXISTS 'appuser'@'localhost' IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$QH`9Kol...'
> ```
> 实测：明文字符串命中 **0 次**；哈希前缀 `$A$` 命中 **2 次**。
> ⇒ **binlog 本身不泄露明文口令**（至少在 MySQL 8.4 + `caching_sha2_password` 下）。
>
> ⚠️ **旧结论的来源与订正**：本段此前写"DDL 以原文进 binlog ⇒ 口令明文"，那是在 **M3 MariaDB 11.8** 上得出的。
> **MariaDB 的 binlog 凭证形态本次未复核** ⇒ **引用前必须确认引擎**（与 §4.1 同一类错误）。

**M1（MySQL 8.4.11）binlog 补充实测：**

| 项 | 实测 |
|---|---|
| 默认状态 | **ON**（`log_bin=1`），datadir 下 `binlog.000001`（2,428 B） |
| 格式 | **`ROW`** —— 行事件形态 `### INSERT INTO \`irdb\`.\`t\``、`### UPDATE ...`（`mysqlbinlog -v` 可读到**实际数据值**） |
| **DDL / 账号语句** | ✅ 以 **Query event 明文**记录（`CREATE DATABASE`/`CREATE TABLE`/`FLUSH PRIVILEGES` 均可见） |
| **`SELECT`** | ❌ **不入**（`SELECT COUNT` 命中 **0**） |
| **失败语句 / 认证失败** | ❌ **不入**（命中 **0**） |
| **`LOAD_FILE`** | ❌ 不入（属 `SELECT`） |
| **`CREATE USER` 的凭证** | ★ **密码哈希**（`$A$005$...`），**无明文** |

★ **`binlog` 与 `general_log` 是互补的两半**：
- `general_log` = **全部语句文本**（含 SELECT），但**无行数据、无失败标记**
- `binlog` = **可重放的数据变更**（行级实际值），但**不含 SELECT、不含失败语句**，且 **MySQL 默认就开着**

⇒ **MySQL 主机上默认就有 binlog** —— 能重放攻击者的**数据篡改**（带实际值），但**看不到他的探测语句与失败尝试**。

---

## §6 文件侧：能找到什么

| 项 | 实测结论 |
|---|---|
| **`SELECT ... INTO OUTFILE`（数据库→文件系统的落地面）** | ★ 成功落地（M1 落在 `/var/lib/mysql-files/exfil_ok.csv`，属主 `mysql:mysql`、权限 0640，32 B；M3 落地同）。⇒ **这是"数据库被攻破后攻击者把数据写成文件"的直接证据**，务必查 |
| **`secure_file_priv` 的约束** | M1（MySQL 8.4）**受限**于 `/var/lib/mysql-files/`；写 `/tmp` 实测报 `ERROR 1290 ... --secure-file-priv option`。M2/M3 为 NULL ⇒ **不受限，可写到 mysqld 有权写的任意路径**（风险更高） |
| **`FILE` 权限是前提** | 实测缺 `FILE` 权限时 `INTO OUTFILE` 直接被拒 ⇒ **排查时先查 `SHOW GRANTS`，看账号有没有 FILE** |
| **datadir 时间线** | 实测 DML 之后**表文件（`.ibd`）的 mtime 不保证立刻变化**（InnoDB 走 buffer pool / redo）。⇒ **★ 不能用"表文件 mtime 没变"推断"数据没被改"** —— 这条最容易误判 |
| **客户端历史文件** | ★★ **2026-09-26 已实测复现，并推翻通行做法** —— 默认文件名、格式与生效条件见 **§6bis** |
| **error log / journal** | 见 §3。★ **MariaDB 在麒麟上 `@@log_error` 为空 ⇒ 日志进 systemd journal**，必须 `journalctl -u mariadb`，**直接找文件会扑空** |

---

### 6bis ★★★ 客户端语句历史：默认文件名**不是** `~/.mysql_history`（推翻通行做法）

> 实测于 **M3（Kali，MariaDB 11.8.6 客户端，`EditLine`/libedit wrapper）**；**`strace` 全程跟踪 `open`/`access`**（权威，不靠猜）。

**★ 结论：MariaDB 11.8 客户端默认写 `~/.mariadb_history`，不是 `~/.mysql_history`。**

```
access("$HOME/.mariadb_history", F_OK) = -1 ENOENT
access("$HOME/.mysql_history",   F_OK) = -1 ENOENT
openat("$HOME/.mariadb_history.TMP", O_WRONLY|O_CREAT|O_TRUNC, 0600) = 3   ← 实际写入目标
```

⇒ **在 MariaDB 主机上按"通行的 `~/.mysql_history`"去找，会什么都找不到。**

**默认路径的选择逻辑（三情形实测）**：

| 情形 | 预置文件 | 实际写入 |
|---|---|---|
| 1 | 只有 `.mysql_history` | **`.mysql_history`**（沿用旧名） |
| 2 | 只有 `.mariadb_history` | **`.mariadb_history`** |
| 3 | **两者都存在** | **`.mariadb_history`**（新名优先） |

⇒ 逻辑：**新名存在用它 → 否则旧名存在用它 → 否则新建新名**。
★ **一台主机上两个文件都要查**；曾用旧版客户端的主机，历史可能**分散在两个文件里**。

**★ 格式是 libedit 格式 —— 朴素 `grep` 必然失效**

```
_HiStOrY_V2_
SELECT\040a,\040b\040FROM\040t\040WHERE\040v='x\040y';
SELECT\0401\040\134\0402;
```

| 元素 | 编码 |
|---|---|
| 首行 | `_HiStOrY_V2_`（**libedit 版本魔数**；与 MySQL readline 的纯文本格式**不同**） |
| **空格** | **`\040`（八进制转义）** |
| **反斜杠** | **`\134`** |
| 制表符 | **被剥离**（输入含 TAB 会被吃掉） |
| 文件权限 | **`0600`** |

⇒ **`grep "FROM t" ~/.mariadb_history` 永远匹配不到**（实际是 `FROM\040t`）。
**读之前必须先做 `\040→空格`、`\134→\` 的转义还原**，再做关键词检索。

**写与不写的边界（6 组对照）**

| 触发路径 | 是否落盘 |
|---|---|
| **交互式（pty）** | ✅ **写** |
| 管道 stdin / `-e` / `-B --batch` / `< file.sql` | ❌ **全部不写** |
| `MYSQL_HISTFILE=/dev/null` | ❌ 写被禁用 |
| `MYSQL_HISTFILE=<路径>` | ✅ 写到指定路径（**显式 > 默认**） |

★ **攻防含义**：**脚本化攻击（`-e`、管道、SQL 文件）完全不留 history** ⇒ 现代自动化攻击在此**看不到**；
只有**人手工敲的**语句才落盘。但**人肉渗透**（手工试表名、手工 `INTO OUTFILE`）**会留** ——
且这些语句若不在业务脚本/应用代码中，就是**强 IOC**。

**history 文件「没有」的东西**：**无时间戳、无用户名、无来源、无返回码**（纯客户端本地痕迹）。
⇒ 拿到它**无法定位时间**，只能作"这台主机上有人手工执行过这些语句"的旁证。

★ **交叉印证的价值**：同一句 SQL 若**同时**出现在 `history`（客户端手工）与 `general_log`（服务端），
可证成「**该主机上确实有人交互式执行过**」，而不是来自远程应用的连接。

> ⚠️ **产品限定**：本节的默认文件名/回退逻辑/格式实测于 **MariaDB 11.8 客户端**。
> **Oracle MySQL 客户端（readline 格式、`~/.mysql_history`）本次未实测**。
>
> 🚫 ★★ **Windows 客户端：本功能不存在（2026-10-10 实测，V-351）** ——
> **Windows 版客户端根本不提供 history 功能**（编译期未包含 history 子系统，依赖的
> readline/libedit 在 Win32 构建中未链接）。实测 **MariaDB 10.6.18 winx64** 的 `mariadb.exe`：
>
> | 验证维度 | 结果 |
> |---|---|
> | 二进制内嵌符号（`strings` 全量） | `.mysql_history` **0**、`.mariadb_history` **0**、`MYSQL_HISTFILE` **0**、`MARIADB_HISTFILE` **0**、`HISTFILE` **0**；`history` 仅 3 处且**全是 `--help` 文本常量**；`readline` 2 处**仅报错文案** |
> | ★ 同判据在 Linux 侧的反向对照 | `/usr/bin/mariadb`：`.mysql_history` **1**、`.mariadb_history` **1**、`MYSQL_HISTFILE` **1**、`MARIADB_HISTFILE` **1**、`HISTFILE` **2**；`ldd` 链接 `libedit.so.2`，`--version` 自述 `using EditLine wrapper` |
> | 默认落点 / `%APPDATA%` 各变体 / `%USERPROFILE%` | 零生成 |
> | 显式 `MYSQL_HISTFILE=<path>` | 零生成（`--help` 中**无 `--history` 参数**可覆盖） |
> | 显式 `HOME=<其他目录>` | 零生成 |
> | 管道 stdin（非 tty）交互 | 零生成 |
> | ★ **ConPTY 真 tty 交互**（`pywinpty`，收到 `Welcome to the MariaDB monitor` banner，SQL 真实执行 rc=0） | **零生成** |
> | `mysql.exe`（改名版同二进制） | 零生成 |
>
> 上游文档口径（*mariadb Command-Line Client* → *The mysql_history File*）明写
> **"On Unix, the mariadb client writes a record of executed statements to a history file."**
> 社区技术分析进一步给出机制："the history-file concept … is indeed **'on Unix'** …
> There is a dependence on external libraries, **Readline or EditLine/libedit** …
> This explains why … **the facility doesn't work on Windows**."
>
> ★★ **双向对照（2026-10-10，Linux 侧阳性对照 · V-351）** —— 单侧零结果只能证明
> 「本环境观察不到」，**必须补上另一平台的正例**才能定性为「平台差异」。同判据、同真 tty 条件实测：
>
> | 维度 | Linux（Kali · mariadb 11.8.6 / client 15.2） | Windows（winx64 · 10.6.18） |
> |---|---|---|
> | 真 tty + SQL 真实执行 rc=0 | ✅ 生成 **54 B** history | ✅ 同样 rc=0、同样真 tty → **零生成** |
> | 管道非 tty + 显式 HISTFILE | **不生成**（⇒ 「非 tty 才不写」在 Linux 也不成立） | 零生成 |
> | 默认落点 | `~/.mariadb_history`（`.mysql_history` **不存在**） | 无落点可言 |
> | 文件首行 | `_HiStOrY_V2_` | — |
> | 空格编码 | 一律 `\040`（须转义还原后才能朴素 grep） | — |
> | 时间戳 | **无** ⇒ 只能作行为旁证 | — |
> | 落点权限 | `0600` | — |
>
> ⇒ **唯一变量只是平台** ⇒ 归因收敛为「编辑库（readline/libedit）在 Win32 构建中缺失」。
>
> ⚠️ ★ **判据自身的坑（本条已被实测推翻过一次）**：`_HiStOrY_` 在 **Linux 侧同样是 0 命中**
> （该常量在 `libedit.so.2` **库内**，不在客户端二进制内）⇒ **不能用「`_HiStOrY_` = 0」
> 单独判定「无 history 功能」**，必须改用 `.mysql_history` / `.mariadb_history` /
> `MYSQL_HISTFILE` / `MARIADB_HISTFILE` / `HISTFILE` 这一组，并在**另一平台跑同一判据**确认其可命中。
>
> ⇒ **取证判据（Windows）**：
> ① **禁止**把「Windows 上未找到 `.mysql_history`」当作「无手工 SQL 操作」的证据 —— 这是**恒真判据**；
> ② Windows 主机上要取手工交互痕迹，**只能转向服务端面**（`general_log` / `slow_query_log` /
>    `performance_schema.events_statements_history` / 审计表）；
> ③ 跨平台迁移判据时，**先查上游文档是否明写 "On Unix"**，再用二进制内嵌符号二次确认，
>    二者一致才敢下「功能缺失」结论。

---

## §7 排查清单（按此顺序，实测推导）

1. **先判审计前提**（这一步决定后面能不能查到）：
   ```sql
   SELECT @@version, @@general_log, @@log_bin, @@log_output,
          @@secure_file_priv, @@bind_address, @@datadir, @@general_log_file;
   -- MySQL 8 还要看：SELECT @@log_error_verbosity;
   -- MariaDB 还要看：SELECT @@log_warnings;
   -- 审计插件：SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name LIKE '%audit%';
   ```
   ★ 实测：三个引擎**审计插件数均为 0**，且 **general_log 默认全关**。
2. **找告警日志**：`@@log_error`；**为空则去 journal**（`journalctl -u mariadb`）。
   ★ 查 `Access denied`（**注意 MySQL 8 默认不记**）与 **IP 反解失败告警（这条带源 IP）**。
   ★ **先确认时间格式**（MySQL 8 默认 UTC）。
3. **若 general_log 开着**：按**源 IP / 账号 / 关键表名**检索；★ **剔除己方与运维的动作**（否则会把自己当成攻击者）。
4. **若 binlog 开着**：解析 DML/DDL（**查不到查询**）；★ 注意 binlog 内含明文口令，**按敏感载体处理**。
5. **文件侧**：查 `secure_file_priv` 目录内有无导出文件；查 `SHOW GRANTS` 看 FILE 权限；
   ★ **不要靠 `.ibd` mtime 判断数据是否被改**。
6. **客户端历史**（低优先级、但便宜）：本机所有用户的 **`~/.mariadb_history` 与 `~/.mysql_history` 都查**；
   ★ **不能朴素 `grep`**（空格是 `\040`，须先转义还原）；★ **无时间戳** ⇒ 只能作行为旁证；★ 只覆盖**人手工**执行（脚本化不留）。
   🚫 ★★ **仅限 Unix/Linux** —— **Windows 客户端无此功能**（V-351：二进制内嵌 `.mysql_history`/`.mariadb_history`/`MYSQL_HISTFILE`/`MARIADB_HISTFILE`/`HISTFILE` 全为 0 命中，**而同判据在 Linux 侧全部命中**；真 tty 交互亦零生成；上游文档明写 "On Unix"）。
   **Windows 主机跳过本步、直接转服务端面**（`general_log` / `slow_query_log` / `events_statements_history`），
   且**绝不可因「找不到 history 文件」就推断「无手工操作」**。
7. **账号侧**：查 `mysql.user` 有无新增/异常账号与来源限制（`@'%'` 是高风险配置）。
8. **PostgreSQL 侧**（见 §10）：默认 `log_statement=none`（SQL 零留痕），但**认证失败默认就记**；
   一旦开启日志，信息量远大于 MySQL（含 `application_name`、TLS 套件、pg_hba 行号、会话时长）；
   排查顺序：版本与集群名 → `log_statement` / `log_connections` / `logging_collector` → 日志落点确认 → 认证失败 FATAL 行。
9. **Redis 侧**（见 §11）：默认**零命令日志**；`enable-protected-configs=no` 下 `CONFIG SET dir` **被直接拦下**且** immutable**（攻击者无法运行时解除）；
   **被拒操作零留痕**（ACL LOG 与 redis.log 均不记录）；**客户端历史只在真交互式下产生**（管道/带参模式不写）；
   RDB 文件是强 IOC（魔数 `REDIS0012`）。

---

## §8 处置原则（三条）

1. **凭据必须显式轮换**：数据库账号与应用连接串里的口令一律视为已泄露
   （与本包"凭证跨重启不变、必须显式轮换"的实测结论一致）。
   ★ **补充（2026-09-26）**：**"binlog 里口令是明文"这条不成立**（MySQL 8.4 存哈希，见 §5）；
   但 **MariaDB 的 `general_log` 会记明文口令**（MySQL 8.4 遮蔽为 `<secret>`）
   ⇒ **要评估"哪些口令已经被写进日志"，必须按引擎去看**（§4.1 / §4bis.2）。
2. **止血优先于取证**：数据库被攻破通常伴随**持续外传**；先断连接/收敛来源 IP，再谈取证。
3. **★ 不要"顺手开 general_log 然后就当证据"**：① 开启后**后续所有人的动作都会记进去**（污染）；
   ② 它是**动态可开**的，但**开启时刻之前的历史拿不回来** —— 默认关闭期间发生的事**永久丢失**。

---

## §9 已知边界（如实声明）

| 项 | 状态 |
|---|---|
| ~~MySQL 8.4 的 general_log / binlog 内容形态~~ | ✅ **已实测（2026-09-26 · M1）** —— 见 §4.1 与 §5；★ 并因此**推翻了三处按 MariaDB 写的"通性"结论**（时间戳每行/绝对路径/口令明文） |
| ~~MariaDB `server_audit` 审计插件~~ | ✅ **已实测（2026-09-25 · M3）** —— 见 §4bis（三条 `general_log` 做不到的事） |
| ~~`~/.mysql_history`~~ | ✅ **已实测（2026-09-26 · M3）** —— 见 §6bis；★ **默认文件名实为 `~/.mariadb_history`**，格式为 libedit |
| ~~**Oracle MySQL 客户端的 history**~~ | ✅ **已实测（2026-11-10 · v2.10.62 · V-1466 · B2 挂账闭环）** —— 官方 5.7.44 Linux 客户端交互会话写 `~/.mysql_history`（0600）、魔数 `_HiStOrY_V2_`、空格 `\040` / 反斜杠 `\134` 转义；`-e` 与管道**非交互臂零写入**，`MYSQL_HISTFILE` 覆盖生效 ⇒ **「history 没写」必须分交互/非交互判读**。与 MariaDB 的 `~/.mariadb_history`（libedit）及 Windows 侧功能整体不存在（V-351）三套不可互推，详见 §七十 70.4 |
| ~~Windows MySQL / MariaDB 客户端 history 落点~~ | 🚫 **已实测：Windows 无此功能（2026-10-10 · V-351）** —— **不存在「落点」**。二进制内嵌 `_HiStOrY_`/`.mysql_history`/`MYSQL_HISTFILE`/`HISTFILE` **全 0 命中**；默认落点 / `%APPDATA%` / 显式 `MYSQL_HISTFILE` / 显式 `HOME` / 管道 / ★**ConPTY 真 tty** 全部零生成；上游文档明写 **"On Unix"**。⇒ **Windows 侧此证据面整体不存在，禁止用其零结果推「无手工操作」**（详见 §6bis 产品限定） |
| **MariaDB 的 binlog 凭证形态** | ⚠️ **未解析**（本次只解析了 MySQL 的 binlog）⇒ MariaDB 侧是否也存哈希**未验证** |
| ~~MySQL 企业版 `audit_log` / Percona `audit_log`~~ | ✅ **Percona 侧已实测（2026-10-10 · T269 · V-353 · Percona Server 8.0.46-37）** —— 见 §4bis.5；★★ **持久化载体已决定性定位**：`plugin-load-add` 走配置天然跨重启（restart 与 rm-重建双路径均计数=1）；手工 `INSTALL PLUGIN` **完全由 `mysql.plugin` 表承载**（删行+restart⇒0、加回+restart⇒1，双向可逆）；★ 该表 8.0 列名为 `name`/`dl`，用 `PLUGIN_NAME` 会报 1054 且被 `2>/dev/null` 吞掉 ⇒ 制造「删表后仍加载」假象；DataDir 内无任何插件配置文件。⚠️ **企业版 `audit_log` 仍未实测**（插件同名但实现不同，不可外推） |
| **MySQL 8.0 / MariaDB 5.5 等旧版本** | ✅ **MySQL 5.7.44 已实测（2026-11-10 · v2.10.62 · V-1463/V-1464 · B3 分支闭环）**：★ **旧猜测「`log_error_verbosity` 是 MySQL 8 引入」被推翻** —— 5.7.44 已有且默认 **3**；`log_timestamps=UTC`、`log_bin=OFF`、`general_log=OFF`、`master_info_repository=FILE`、`<secret>` 遮蔽在 5.7.44 已生效，详见 §七十 70.2/70.3。⚠️ **8.0 / MariaDB 5.5 仍待用户提供版本后逐版补测**（本轮未跑），按纪律 29 **不写「环境不具备」** |
| ~~**审计日志的轮转与留存策略**~~ | ✅ **已实测（2026-10-10 · T256 · V-350 · MariaDB 11.8.6 / server_audit 1.4.14）** —— ★★★ **旧口径「`rotate_size=0` = 无限增长」实测推翻**：`server_audit_file_rotate_size` 被钳制在**硬下限 100**，`0` 与 `-1` 读回都是 100 ⇒ **不是禁用而是「每条事件都轮转」**（audit 行 115~155 B 恒超阈值）。★★ **最高价值发现：删除活动审计文件 ⇒ 审计完全静默中断**（`files=0`、后续 4 条查询零命中、插件不重建不报错；`rotate_now=ON` 或 `logging` OFF→ON 可救活）⇒ **「文件不存在」与「没发生」外部表现完全相同，取证必须先确认活动文件存在且 mtime 在推进**。★ **命名**：`server_audit.log`（活动）+ `.log.<N>`，**序号越大越旧**；★ **补零位数随 `rotations` 变化**（3→`.1`；100→`.001`；★★ **30→`.01~.09` 与 `.1~.21` 两套并存**）⇒ **按固定后缀查必然假零**；★★ **`rotations>=10` 时按文件名字典序判新旧必错**（实测字典序把 `.10` 排在 `.9` 前），**唯一可靠判据是读文件内审计行时间戳**。★ `rotations` 是**硬上限、覆盖式丢弃最旧**（`rotations=3` + 60 条 ⇒ 仅存 9 条）；占用上界 `(rotations+1)×rotate_size`，实测 **1.19×**（活动文件可超阈值一轮）。★ **跨重启不留存配置**：`SET GLOBAL` 收紧的策略重启后**回默认 1000000/9** ⇒ 收紧**必须写进 `my.cnf`**；文件全部保留、新事件续写活动文件、**不新建「代」**。★ **轮转零丢失零残行**：60/60 命中、27 文件残行 0（完整行恒以 `,0` 结尾 ⇒ 在事件边界切分）；★★ 但 `cat server_audit.log.[0-9]*` **会漏掉活动文件本身**。★★ **改审计配置会留痕但伪装成 `QUERY`**（`...,QUERY,,'SET GLOBAL server_audit_mode=1',0`）⇒ **按事件类型筛 `SET`/`ADMIN` 会假零**，须按内容筛 `SET GLOBAL server_audit`。★ 阴性对照：`logging=OFF` 静置只建 **0 字节空文件、不轮转不留占位** ⇒ 事后无法从文件本身看出「曾关闭」。✅ 已实测（v2.10.47 · V-1410）：`query_log_limit` 截断不破坏行结构但截到 1085 B；磁盘写满 / `logrotate` 冲突 / 主动改小 `rotate_size` 的攻击链本轮仍未做 |
| ~~**AppArmor 拒绝是否留审计日志**~~ | ✅ **已实测（2026-10-10 · T254 · V-348）** —— ★★★ **显式 `deny` 规则命中时 AppArmor 默认静默、不发 audit**；隐式拒绝（allow 列表缺项）才产出 `DENIED operation="mknod" class="file"` ⇒ **按行为判会漏掉全部显式 deny 型、按日志判会把「已生效」误读成「没拦截」，必须成对取证**。★ 审计面：`auditd` **Unit not found**、`audit.log`/`audit_backlog_limit`/`/sys/kernel/debug/audit` 均不存在、`auth.log` 命中 0 ⇒ **主判据是 `journalctl -k` / `kern.log` / `syslog`**（本环境 `dmesg` ring buffer 会停滞，不可作增量面）。★ 附带：`apparmor="STATUS" operation="profile_load"` 是 **profile 生命周期的独立留痕面**。⚠️ **complain 档（`audit /path`）未跑通 —— parser 5.0.2 对 `audit`+exec perms 报语法错，该形态未闭环** |
| ~~**PG / Redis 等其它数据库**~~ | ✅ **已实测（2026-09-26 · T2-03）** —— 见新增 **§10 PostgreSQL** 与 **§11 Redis**；★ **PG 已补实测（2026-10-10 · V-346 · PG 16.15）**：写文件链（`COPY … TO PROGRAM` 落地属主 `postgres` 权限 **600**）、`pg_stat_statements`（**存参数归一化后的语句 ⇒ 原常量一个都没有，且可被 `pg_stat_statements_reset()` 清零 ⇒ 非持久、非可信面**）、`shared_preload_libraries`（**SIGHUP 不生效**；对照 `log_statement` 同为 GUC 但 reload 即生效）、`pg_read_file`/`pg_ls_dir`（可读容器任意文件，4 个 overload）、WAL（**不含明文内容**）、★ **Pod 重建后日志连 `kubectl logs --previous` 也取不到**（`emptyDir`）⇒ 取证必须先落证据文件再重启。★ **Redis 已补实测（2026-10-10 · V-347 · Redis 7）**：★★ **AOF 是三文件多部分结构**（`appendonlydir/`，按单文件 `appendonly.aof` 找**必然假零**）；★★ **`REPLICAOF` 同步来的数据不进 AOF 只进 RDB** ⇒ 只在 AOF 找它是**无效判据**；★★ **成为副本时旧数据被 FLUSHALL 覆盖**（后果是「原数据消失+被替换」而非「多数据」）；**断链后 `master_host` 变空**（该面只在复制进行中可见）；**Lua 执行结果进 AOF incr 但脚本本身不落盘**；★ 新发现取证面 **`INFO commandstats` 的 `rejected_calls`/`failed_calls` 是「被拒绝的操作」的唯一留痕面**（比 RDB/AOF 更难销毁）；`dbfilename`/`appendfilename`/`logfile` 是 protected config（经典落点链被阻）但 `requirepass`/`save` 可写。⚠️ 仍**未覆盖**：PG 主从流复制 / 旧版本差异；Redis 认证 / Cluster / Sentinel |
| **主从 / 集群 / 云托管 RDS** | ✅ **本地主从 / 集群已实测（2026-11-10 · v2.10.62 · V-1468~1470）** —— 一主两从（同机 + 跨机）状态位不等于数据面、`master.info` 是凭据泄露面、从库 general_log 只记事务边界、STOP SLAVE 后延迟 NULL，详见 §七十 70.5/70.6。⚠️ **云托管 RDS 的审计日志与参数体系未实测（本轮未跑）** |
| **版本敏感性** | ★ `log_bin`、`secure_file_priv`、`bind_address` 的默认值**受发行版打包影响**，实测值只代表本文三套环境；**现场必须自查** |

---

## §10 PostgreSQL 取证（T2-03 实测）

> **环境**：Kali 6.19.14 · PostgreSQL 18.4 · 独立集群 `18/t203`（:5440）。
> **全程未启用系统默认 `main` 集群**。

### 10.1 ★★ 默认 `log_statement=none` ⇒ SQL 完全不留痕

默认实测：`log_statement=none` · `log_connections=<空>` · `log_disconnections=off` · `log_min_duration_statement=-1` · `log_duration=off` · `logging_collector=off`。

跑 4 条 SQL（`CREATE TABLE` / `INSERT` / `SELECT` / `DROP TABLE`）后：**新增日志行数 = 0**。
⇒ **默认部署下的数据库活动，日志里查不到任何 SQL。**

### 10.2 ★★ 开启后信息量远大于 MySQL 的 `general_log`

`log_statement=all` + `log_connections=on` + `log_disconnections=on` 后，一次连接产生 **7 行**：

```
已接收到连接: 主机=127.0.0.1 端口=49712
connection authenticated: identity="appuser" method=scram-sha-256 (/etc/postgresql/18/t203/pg_hba.conf:125)
connection authorized: user=appuser database=appdb application_name=psql SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)
语句: CREATE TABLE t2(a int)
语句: INSERT INTO t2 VALUES (2)
语句: DROP TABLE t2
断开连接: 会话时间: 0:00:00.012 user=appuser database=appdb host=127.0.0.1 port=49712
```

★ 独有维度：`application_name`（客户端自称）、**TLS 协议版本与套件**、**pg_hba 命中的具体行号**、**会话时长**。
⇒ **PG 一旦开日志，可回溯性明显强于 MySQL**（后者只有 SQL 文本 + 少量标记）。

### 10.3 ★★ 认证失败默认就留痕（不需要开 `log_connections`）

在参数**全部回到默认**（`log_statement=none`、`log_connections=<空>`）的条件下：

```
致命错误:  用户 "appuser" Password 认证失败
详细信息:  Connection matched file "/etc/postgresql/18/t203/pg_hba.conf" line 125: "host all all 127.0.0.1/32 scram-sha-256"
致命错误:  用户 "nosuchrole" Password 认证失败
详细信息:  角色 "nosuchrole" 不存在。
```

⇒ 三条判据：
1. **认证失败（FATAL）默认记录** —— 与 **MySQL 8 默认 `log_error_verbosity=2` 不记认证失败**（§3.1 实测）**相反**；
2. 记录里带 **`pg_hba.conf` 命中的行号与规则原文** ⇒ 能直接看出「用的哪条认证规则、允许的来源网段」；
3. ★ **PG 区分「角色不存在」与「密码错」** ⇒ **可用于用户名枚举**（信息泄露面，值得写进加固清单）。

### 10.4 口令存储形态

`rolpassword = SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>`，`password_encryption = scram-sha-256`（默认）。
⇒ **不可逆**（不是 MariaDB `IDENTIFIED BY` 那种可被 general_log 抓明文的情形）。

### 10.5 日志落点

默认 `logging_collector=off` ⇒ PG 自身不写文件；由 `pg_ctlcluster` 把 stderr 重定向到 `/var/log/postgresql/postgresql-<版本>-<集群名>.log`。
⇒ **排查要先确认集群名**（本机默认 `main`，本次实验为 `t203`）—— 找错文件就等于「什么都没记」。

### 10.6 成对声明

| 方向 | 实测 |
|---|---|
| **零误报** | 默认配置下「正常连接 + 1 条 SQL」= **新增 0 行** ✓ |
| **召回** | 开启后一次连接 **7/7** 事件全部记录 ✓ |
| **认证失败召回** | 默认条件下 **2/2** 失败尝试均被记录 ✓ |

---

## §11 Redis 取证（T2-03 实测）

> **环境**：Kali 6.19.14 · Redis 8.0.6 · 独立实例（:6390 + 自有 dir/log）。
> **系统默认 `redis-server` 单元全程 inactive**。

### 11.1 ★★ 经典「未授权 → 写文件」链在 Redis 7+/8 默认配置下被直接拦下

```
CONFIG SET dir /srv/t203/www
  -> ERR CONFIG SET failed (possibly related to argument 'dir') - can't set protected config
CONFIG SET dbfilename pwn.rdb
  -> ERR CONFIG SET failed ... - can't set protected config
```

默认值实测：`enable-protected-configs = no`。
把实例改成 `--enable-protected-configs yes` 后，同一条链全部 `OK`，写出 125 B 的 `pwn.rdb`。

⇒ **「Redis 未授权访问 → CONFIG SET dir + SAVE 写 webshell / 写 SSH key / 写 crontab」这条最经典的链，在 Redis 8 默认部署下不成立。**

> ⚠️ **边界**：本条只证明 `CONFIG SET dir`/`dbfilename` 这条路被挡。
> 历史上还有其它写入路径（如 `REPLICAOF`/`SLAVEOF` 配合恶意 master 下发 RDB、AOF 相关路径）—— **本次未实测**，**不能据此宣称「Redis 写文件完全不可能」**。

### 11.2 ★★ `enable-protected-configs` 是 immutable —— 攻击者无法运行时解除

```
CONFIG SET enable-protected-configs yes  -> ERR ... - can't set immutable config
```

⇒ 只认**启动参数 / 配置文件**。**部署时设好就长期有效**，不存在「攻击者临时解开、用完再关」的窗口。

### 11.3 ★★ 被拒的 CONFIG SET 零留痕（取证盲区）

| 检查面 | 结果 |
|---|---|
| `ACL LOG` | ★ **空**（ACL LOG 只记 ACL/认证类拒绝，**不记 protected-config 拒绝**） |
| `redis.log` 中 `protected` | ★ **命中 0** |

⇒ **有人拿它当跳板尝试写 webshell、被拦了，主机上一条记录都没有。**
⇒ **「日志里没有异常」不能证明「没人试过」** —— 与 MySQL/MariaDB 审计插件 vs general_log 的差别是同一种差别的延伸。

### 11.4 ★★ Redis 默认不记任何命令

| 关键字 | `redis.log` 命中 |
|---|---|
| `CONFIG SET` | **0** |
| `SAVE` | **0** |
| `DB saved` | **1** ← ★ **唯一的间接线索** |

`DB saved on disk` 只说明**发生过一次落盘**，**不含谁执行、改了什么**。
⇒ 想知道「谁在什么时候执行了什么命令」，Redis 侧**默认无解**。

### 11.5 ★ `SLOWLOG` 默认捕不到

实测 `SLOWLOG LEN = 0`。默认阈值 `slowlog-log-slower-than = 10000`（10 ms），而攻击命令是**微秒级**。
⇒ 把 SLOWLOG 当命令审计用**不可靠**（只能靠调低阈值）。

### 11.6 ★ 落点判据：RDB 文件是可离线分析的强 IOC

启用保护前写入的 `pwn.rdb`：**125 B**，文件头 **`REDIS0012`**（魔数），`strings` 直接读出载荷。
⇒ **「webroot / 网站目录里出现 `REDIS0012` 魔数的文件」= 强 IOC**，且**载荷可完整恢复**（不需要 Redis 本体）。

### 11.7 ★ `redis-cli` 客户端历史：只在真交互式下产生

| 驱动方式 | `~/.rediscli_history` |
|---|---|
| **真 tty（pty 交互）** | ✅ **生成** |
| 管道（`echo ... \| redis-cli`） | ❌ 不写 |
| 带命令参数（`redis-cli SET k v`） | ❌ 不写 |

⇒ 与 MariaDB `~/.mariadb_history` 结论同构：**客户端历史只在交互式下留痕**；
攻击者一条条用 `redis-cli -h x SET ...` 打，**本机不留 history**。

### 11.8 成对声明

| 方向 | 实测 |
|---|---|
| **零误报** | 正常 `SET`/`SAVE` 不产生任何日志行（除 `DB saved` 副作用）✓ |
| **落点召回** | 写出的 `pwn.rdb` 中 payload **1/1 完整恢复** ✓ |

---

## §13 ★★ 主从 / 复制形态（2026-09-27 实测 · T2-05）

> 环境：**MariaDB 11.8.6**，用户级一主一从（`:3506` / `:3507`），零 sudo。
> ★ 口径：**复制的「来源可证性」与「凭据泄露面」在两引擎间相反，不可外推**。

### 13.1 ★★★ 判据 M-1 ~ M-9（**全局编号 V-550 ~ V-558**，v2.4.0 并入基线，原编号保留为别名）

| # | 判据 | 实测要点 |
|---|---|---|
| **M-1**<br>（V-550） | ★★★ **主库 binlog 记复制账号明文口令** | `CREATE USER 'repl'@'…' IDENTIFIED BY '<明文>'` 完整落在 **MariaDB 的 binlog**；同一口令在 `mysql.user` 里是 **41 字符哈希** ⇒ **权限表哈希 / binlog 明文** |
| **M-1′**<br>（V-550） | ★★★ **但 MySQL 系是哈希** | **MySQL 5.7/8.4 的 binlog 均为 `IDENTIFIED WITH … AS '*HASH'`** ⇒ **「binlog 泄明文口令」是 MariaDB 行为，跨引擎不可外推** |
| **M-2**<br>（V-551） | ★★★ **从库存复制账号明文口令** | MariaDB 默认 `master_info_repository=FILE` ⇒ **`master.info` 第 5 行即明文口令**（`0640`，但 `datadir` 为 `0700`）⇒ **从库沦陷 = 主库横向跳板**。★ **落点随引擎变：MySQL 8 默认是 TABLE（`mysql.slave_master_info`）** |
| **M-3**<br>（V-552） | ★★★ **failover 在 error log 上有完整前后状态** | `'CHANGE MASTER TO executed'. Previous state … New state master_host=… master_log_file=… master_log_pos=…` ⚠️ **落点是 `@@log_error` 指定处**（MariaDB 默认被 `log-basename` 改到 `<datadir>/<basename>.err`）⇒ **查错文件 = 假阴性** |
| **M-4**<br>（V-553） | ★★ **从库 `general_log` 能证明「有事务被重放」但不含语句** | 特征串 **`COMMIT /* implicit, from Xid_log_event */`**，且**无对应客户端连接** |
| **M-5**<br>（V-554） | ★★ **`log_slave_updates=0`（默认）⇒ 从库自有 binlog 不含主库数据** | ⇒ **「从库 binlog 干净」≠「没被写过」**（数据可能是复制来的） |
| **M-6**<br>（V-555） | ★★ **relay log 可复原敏感字段明文** | ROW 格式下须 **`mariadb-binlog -v`** 才能解出行镜像（实测还原出卡号明文） |
| **M-7**<br>（V-556） | ★★★ **`binlog_format=ROW` ≠ 不可读** | **MariaDB 默认 `binlog_annotate_row_events=ON`** ⇒ 保留 `Annotate_rows` 事件（**原始 SQL 全文**）；★ 关掉后才须 `-v`。2×2 受控矩阵已实测 |
| **M-8**<br>（V-557） | ★ 主库侧实时可见从库 | `SHOW PROCESSLIST` / `information_schema.processlist` 出现 `repl@<从库IP> \| Binlog Dump`（**实时态，非历史**） |
| **M-9**<br>（V-558） | ★ **MariaDB 无 `super_read_only`** | `read_only=ON` 不拦复制线程；`SELECT @@super_read_only` 报 `Unknown system variable` |

### 13.2 ⚠️ 三条实验无效记录

1. 复制起点取在**建表之后** ⇒ 从库缺表；★ **应从 binlog 起点 `pos=4` 复制**才能重放完整历史。
2. **error log 读错路径** ⇒ 一度误判「failover 零留痕」（**假阴性**）。
3. 误以为「非确定性函数在 STATEMENT 下静默降级为 ROW」⇒ 真因是 **`SET GLOBAL binlog_format` 只对下一个新连接生效**；**该假设已剔除**。

---

## §14 ★★ 旧版本差异（2026-09-27 实测 · T2-04，容器形态）

> 环境：Docker 28.5.2 + **`mysql:5.7` → 5.7.44** / **`mariadb:10.3` → 10.3.39**。
> ⚠️ **形态声明：容器内默认值 ≠ 裸机发行版打包默认**，以下全部标注为**容器形态**。

### 14.1 ★★★ 四引擎默认配置对照

| 变量 | MySQL 5.7.44 | MariaDB 10.3.39 | MySQL 8.4 | MariaDB 11.8 |
|---|---|---|---|---|
| `log_error_verbosity` | **3** | ★ **不存在** | 2 | ★ **不存在** |
| `log_bin` | **OFF** | OFF | **ON** | OFF |
| `log_timestamps` | **UTC** | ★ **不存在** | UTC | ★ **不存在** |
| `default_authentication_plugin` | `mysql_native_password` | ★ **不存在** | `caching_sha2_password` | ★ **不存在** |
| **认证失败默认记录** | ★★ **是** | ★★ **是** | ★ **否**（需 verbosity=3） | 是 |
| 认证失败**日志级别** | **`[Note]`** | ★ **`[Warning]`** | `[Note]` | `[Warning]` |
| `sql_mode` | 含 **`NO_AUTO_CREATE_USER`** | — | （8.0 已移除） | — |

### 14.2 ★★★ 判据 V-541 ~ V-549（原局部编号 **V-1 ~ V-9**，v2.4.0 并入全局基线）

- **V-541（原 V-1）★★★ `log_error_verbosity` 不是 8.0 才引入** —— **5.7.44 实测存在，默认 3** ⇒ **推翻原假设**。
- **V-542（原 V-2）★★★「认证失败不留痕」是 MySQL 8.0+ 的专属行为** —— **5.7 默认 verbosity=3 ⇒ 默认就记**
  （实测失败登录 2 次 → error log Δ=2，含 `Access denied …`）。⇒ **5.7 与 MariaDB 一致；只有 8.0+ 不记**。
  ⇒ ★ 现场口径：在 5.7 环境里「日志无 `Access denied`」**是有意义的阴性**；在 8.0+ 里**没有证明力**。
- **V-543（原 V-3）★★★ 级别不同**：MySQL 记 **`[Note]`**、MariaDB 记 **`[Warning]`** ⇒ 按级别过滤会**系统性漏掉 MySQL 的认证失败**。
- **V-544（原 V-4）★★★ `log_timestamps` 变量（非容器时区）决定时间戳且默认 UTC**：
  `TZ=Asia/Shanghai` + 默认 ⇒ `…T01:46:09Z`；改 `SYSTEM` ⇒ `…T09:46:12+08:00`。
  ⇒ ★ **识别特征：带 `Z` ⇒ 未设 SYSTEM**；★ **跨机拼时间线，MySQL 默认差 8 小时**（MariaDB 无此变量，恒本地）。
- **V-545（原 V-5）★★★ binlog 里的口令：MariaDB 明文 / MySQL 哈希**（见 M-1′）。
- **V-546（原 V-6）★★ `log_bin` 默认：5.7 OFF / 8.4 ON / MariaDB OFF** ⇒ **「默认开 binlog」是 MySQL 8.0 起的行为**。
- **V-547（原 V-7）★★ 5.7 无 `caching_sha2_password`**（41 字符 SHA1）。
- **V-548（原 V-8）★★ `mysql:5.7` 上游镜像不含 `mysqlbinlog`** ⇒ 必须用 **`SHOW BINLOG EVENTS`** 兜底；
  但 ★ **其 `Info` 列不含行数据** ⇒ **ROW 格式的敏感数据无法用此路线还原**。
- **V-549（原 V-9）★ `sql_mode` 含 `NO_AUTO_CREATE_USER`**（可作版本归因旁证）。


> **★ v2.4.0 口径说明**：§13.1（M-1~M-9）与 §14.2（V-1~V-9）共 **18 条**原为本文档局部编号，与全局 `V-xxx` 空间冲突（全局最小编号 `V-01`）。自 v2.4.0 起全部并入 `field-verified-baseline.md`：
> **V-550~V-558**（§13 复制面）/ **V-541~V-549**（§14 旧版本差异）。本文档保留原编号作别名，**引用时请用全局编号**（表 A A170 对应 §13，A22 对应 §14）。

### 14.3 ⚠️ 实验无效记录（3 条）

探针跑在容器初始化期间（`ERROR 2002`）· **在命令里预置 `2>/dev/null` 把 `mysqlbinlog: command not found` 吞掉**（差点误判「binlog 无该事件」）· **硬编码 `binlog.000001`**（实际在 `.000003`）。

---

## §12 与既有能力的衔接

- **主机侧**：数据库进程所在主机的排查走 `linux-ir-checklist.md`。
- **Web 侧**：导致数据库被攻破的入口（WebShell / 注入）走 `web-security-forensics.md`。
- **域/身份侧**：若连接走域账号或集成认证，走 `ad-forensics.md`。
- **样本侧**：若发现恶意存储过程 / UDF / 插件文件，走 `malware-handoff.md` 转交样本分析方。
- **边界总表**：本域之外的未覆盖能力见 `references/capability-boundaries.md`。

---

## §15 审计面收口：MySQL 与 MariaDB 不可互推的五处（v2.9.25 接线 · V-60~V-63 / V-343 / V-345 / V-390~V-391）

> 本章回答一个问题：**「照着 MariaDB 的经验去查 MySQL」会错在哪。**
> §11 / §13 / §14 讲各引擎的取证面，本章讲**跨引擎迁移经验时的判据陷阱**。

### 15.1 `general_log` 不是等价物（V-60 / V-343）

MySQL 8.4 的 `general_log` 与 MariaDB **差异明显**，三处「通性」被实测推翻（V-60）。
MariaDB 侧更狠：`server_audit` 的实测**推翻了既有三条结论**，并暴露**四个静默失效陷阱**（V-343）。
★ 典型的静默失效：插件「已加载」但**规则集为空**、或输出目标写了一个**不可写的路径**——
两种情况下查询照跑，审计表里一条没有，而状态查询显示 `ACTIVE`。
⇒ 判「审计开着」必须**造一条已知查询并确认它出现在日志里**，这是唯一可靠的自证。

### 15.2 审计插件不可替代（V-61）

`server_audit` 的三条不可替代性说明：**通用查询日志 / binlog / 性能视图都不能替代审计插件**。
差异在「记录了谁、从哪来、做了什么、失败没有」这四个维度的完整性上。
⇒ 事件响应中若目标库**没装审计插件**，要**明确声明能力缺口**，不能拿 binlog 顶替,
binlog 只有「改了什么」，没有「谁试图改但失败」。

### 15.3 客户端痕迹：默认文件名与落点（V-62 / V-345）

**MariaDB 客户端历史默认是 `~/.mariadb_history`**（V-62），**推翻了「默认是 `.mysql_history`」
的通行做法**。历史落点还受 `MYSQL_HISTFILE`、`--histignore`、以及**非交互式执行不写历史**影响。
V-345 记录了**三次 harness 假零**的溯源——都是「实验装置本身没让历史写下来」,
不是「历史没留痕」。⇒ 查客户端痕迹前，先确认**该次操作走的是交互式会话**。

### 15.4 binlog 记录完整性：6 条归因规则（V-63）

`RECORD` 完整性校验的 6 条归因规则解决的是「binlog 看起来缺了一段」——**是坏了、被截断、
还是正常的事件边界**。★ 判据要点：不要把「事件之间的间隙」当成篡改，
真正的篡改判据是**校验和与事件序列的连续性同时不成立**。

### 15.5 MySQL 8.0 CE 的能力边界与非 CLI 客户端（V-390 / V-391）

**MySQL 8.0 CE 的审计能力有五面实测**（V-390），与 MariaDB 对照后给出的是**能力边界**——
哪些面 CE 版本根本没有，不要承诺「能查到」。V-391 补的是**非 CLI 客户端**（.NET / MySqlConnector）
的取证面：走连接器的请求**在客户端侧不留 history**，只能从**服务端审计**或**连接器日志**取证。
⇒ 「查客户端历史找不到」在非 CLI 场景是**正常的**，不是证据被清理。

---

## §16 ★★★ 国产数据库 · OceanBase 的默认取证面（2026-11-01 实测 · V-870）

> 环境：麒麟 V10 SP3 · OceanBase CE **5.0.1**（`oceanbase-all-in-one` + `obd demo`）· 4C/6G · `memory_limit=4G`。
> 本节回答三个问题：**执行过什么 SQL、谁连过、证据能留多久**。

| 面 | 默认状态 | 取证价值 |
|:---|:---|:---|
| `enable_sql_audit` | **True（默认开）** | — |
| `GV$OB_SQL_AUDIT` | 有记录，含 `USER_NAME` / **`CLIENT_IP`** / `DB_NAME` / **`QUERY_SQL`** / `RET_CODE` / `REQUEST_TIME` | **能回答"谁从哪个 IP 执行了什么 SQL"** |
| 记录保留 | **环形淘汰**（实测 4509 → 457 → 816 → 1543） | **不能当历史库**，过期即失 |
| `audit_log_path` | **空**；`audit/*.aud` 存在但 **0 字节** | **要留证必须显式开启** |
| 失败登录 | `observer.log`：`password error(tenant_name=…, user_name=…, client_ip=…)` + `OB_PASSWORD_WRONG` | **能定位爆破来源 IP** |
| 成功登录 | `construct session` | 能看连接时间线 |
| `GV$OB_PROCESSLIST` | 只含当前连接 | 与内存态同理，**断开即无** |
| 日志体量 | 启动数分钟 observer.log **110 MB** / 125k 行 | **先看磁盘与轮转** |

**三条现场规则**：

1. **能连上就立刻导出 `GV$OB_SQL_AUDIT`**（`select * from oceanbase.GV$OB_SQL_AUDIT` 落文件），
   **不要先分析再导出** —— 它是环形缓冲，你分析的时候它正在被覆盖。
2. **查连接来源用 `observer.log`，不是 `GV$OB_PROCESSLIST`**：后者只反映当下，前者带 `client_ip` 且含失败尝试。
3. **`audit/` 目录有 `.aud` 文件不等于有审计**：默认 **0 字节**。现场要写"审计已开启"，必须先 `show parameters like 'audit_log_path'`。

> **与 MySQL/MariaDB 的差别（本包 §15 已收口）**：MySQL 的 general log 默认**关**、要手工开；
> OceanBase 的 SQL 审计默认**开**但**只进内存**。**两者都不能当长期审计**，但"默认有没有"正好相反——
> 这条差异如果不查，会得出"OB 有完整审计"的错误结论。

## §17 ★★★ 国产数据库 · openGauss 的默认取证面（2026-11-01 实测 · V-871）

> 环境：麒麟 V10 SP3 · openGauss **6.0.6**（`openEuler 20.03 LTS` 构建 · `simpleInstall` 单机 · `15400` · 用户 `omm`）。
> 本节回答：**默认记什么、默认不记什么、怎么读、怎么开**。

| 参数 | 默认 | 取证含义 |
|:---|:---|:---|
| `audit_enabled` | **on** | 审计子进程已起 |
| `audit_data_format` | **binary** | **落盘二进制**（见下「唯一正确读法」） |
| `audit_login_logout` | **7** | 登录成功 / 失败 / 登出全开 |
| `audit_dml_state` | **0** | insert/update/delete **不记** |
| `audit_dml_state_select` | **0** | select **不记** |
| `audit_system_object` | `67121159` | 系统对象 DDL；**普通表建删表实测不覆盖** |
| `audit_space_limit` / `audit_file_remain_time` | 1 GB / 90 天 | 先满先轮转 |

**默认能答什么**：谁登进来了（`login_success`）、谁在爆破（`login_failed`，**带尝试的账号名与来源地址**）、
谁登出（`user_logout`）、谁动了账号（`ddl_user`，**带完整 SQL**，口令自动脱敏）。
**默认答不了**：谁执行了 insert/update/delete、谁 select 了敏感表、谁建了/删了表。

**唯一正确读法（文本工具一律假零）**：

```sql
select * from pg_query_audit('2026-11-01 21:48:00', '2026-11-01 22:30:00');
```

> ★★ `$GAUSSHOME/data/single_node/pg_audit/0_adt` 是二进制：`file` 报 `data`、首 4 字节 `41 55 00 00`；
> 实测 `grep -c` 与 `strings | grep` 都是 **0**，而同一时刻 `pg_query_audit()` 有 **60+ 条**。
> **现场写「审计里没有」之前，先证明自己是用 SQL 接口读的。**

关键列：`type` / `result` / `username` / `database` / **`client_conninfo`**（`gsql@127.0.0.1` = TCP，
`gsql@[local]` = 本地 socket，两者可区分） / `object_name` / **`detail_info`（SQL 原文）** /
`node_name` / `thread_id` / `local_port` / `remote_port` / **`sha_code`** / **`verify_result`**。

**要开 DML 审计：动参数，不是建策略**（`sighup` 级，reload 即生效）：

```sql
alter system set audit_dml_state = 1;
alter system set audit_dml_state_select = 1;
select pg_reload_conf();
```

> ★ 我按 Oracle 式「建审计策略」试了 6 次（`privileges all` / `access select,insert,update,delete` /
> `resource label` + `on label(…)`）—— **全部建成功、也全部一条 DML 都审不到**。开关只在参数上。
> 看到「openGauss 不支持 DML 审计」这种说法，先问它是拿策略试的还是拿参数试的。

> ★★★★★ **2026-11-03 订正（V-941）**：上面这段"6 次全失败"的归因**不完整**。复测发现两件事：
> ① `\h create audit policy` 与本机解析器**有四处不符** —— `ACCESS DML`、`PRIVILEGES DDL`、
> `CREATE … ENABLED` 都不被接受，DML 组里实际认 `delete` 而不是帮助里写的 `DELETE_P`。
> 所以"6 次"里**多数根本没建成功**（语法错），把"我没配对"读成了"产品不支持"。
> ② 建成功的策略 `polenabled` **默认就是 `t`**，`ALTER … ENABLE` 是空操作 —— "忘了启用"也不成立。
> 补齐三层排除后（建成 / 已启用 / 有记录），再用**五组对照**才敢下结论：
> 参数 `0` 时 `access all`（10 类 access）+ 资源标签绑定 + 普通用户三种兜底**全 0 条**；
> 参数置 `1` 后**有策略与无策略逐字相同**（3 vs 3）⇒ **参数是闸门，策略既不扩大也不收窄**。
> 现场口径不变，但要说得更准：**「我已经配了审计策略」不能当作「DML 有审计」的证据。**

**口令脱敏的覆盖面（V-942）**：`ddl_user` 里 `identified by '********'` 是**定长 8 星** ——
12 字符与 20 字符口令打出来一样长，**不泄漏长度**。但脱敏**只到 DDL 的口令子句**：
同一开关下 DML 明细里的 `insert … 'pwd=Secr3t!2026'`、`update … 'token=abcd1234efgh'` **原文入审计**
⇒ **审计库本身就是敏感数据**，导出/跨域/第三方审阅前必须二次脱敏。
另注意：**执行失败的 DDL 不落 `ddl_user`**（`create user` 因口令短于 `password_min_length=8` 被拒 ⇒ 0 条），
"没记录"可能只是"语句没成功"。

**失败登录的计数陷阱（V-943）**：一次 `gsql` 失败登录落 **2 条**（同秒、`remote_port` 不同 ⇒
两次真实连接），交互式挂起等口令时见过 **6 条** ⇒ **按条数算爆破频率 2× 以上高估**。
正确口径：**同秒 + 同用户 + 同源 IP 聚成一组**，或按 `remote_port` 去重。
失败原因分两档（`failed with no password` / `authentication for user(x) failed`），
但**不区分用户是否存在**（`u_nosuch` 与存在用户口令错同一句）⇒ 不能由审计反推账号字典。

**防篡改**：每条记录自带 `sha_code` + `verify_result`；实测 100 条中 `t` 52 / `null` 48 / **`f` 0**，
`null` 只出现在 `internal_event` / `system_start` 这类无对象事件上 ⇒ **判"被改过"只能依据 `f`，不能把 `null` 计进异常**。
> **2026-11-03 复测把这段的说法收窄**：改**能**发现（该行翻 `f`）、但**必须有人看这一列**，且改回去就回 `t`（无篡改计数器）；**删一条则完全静默**。详见 **§18 / V-944 / V-945**。

**代价**：`gs_clean@::1` 每 60 秒一批 `pg_temp_%` 查询，开 `audit_dml_state_select` 后全部进审计（实测 40 分钟里约一半）。
默认空间上限 1 GB，忙机会很快轮转。

> **三家国产/开源库横向对照**见 §16 末尾表：MySQL general log **默认关**、OceanBase SQL 审计**默认开但只进内存**、
> openGauss 审计**默认开且落盘、但 DML 默认不记**。**三者都不能默认回答"上周谁删了表"**，差别在「为什么不能」。

## §18 ★★★★★ 审计记录的可信度：改、删、移、查（2026-11-03 实测 · V-944~V-947）

> 场景不是"打开审计"，而是**"审计已经开着，我还能信它吗"**。四组破坏实验，对象只有 `$PGDATA/pg_audit/0_adt`。
> 结论一句话：**改能发现（但要有人看那一列）、删完全无声、移走等于换了个世界、而"查不到"多半是你自己的时间窗。**

### 18.1 改：逐行自校验，改回去等于没改过（V-944）

等长改一个字符 ⇒ 该行 `verify_result=f`；改回去 ⇒ 回 `t`；**其余行始终 `t`** ⇒
**非链式、无篡改计数器**。853 条里只有 **476** 条有校验值，另 **377 条为空**（`user_logout` /
`internal_event` / `system_start`）—— **这些行改了连 `f` 都不出现**。

⇒ **"全 t"只能说明"当前字节与写入时一致"，不能说明"从未被接触"**。

### 18.2 删：完全静默，且不可恢复（V-945）

删中间一条完整记录（284 B）：**无报错、无缺号、其余记录全 `t`**；`index_table_new`（16.7 MB）
**不存记录正文**（`grep 'login db'` 0 命中）⇒ 产品自身**没有恢复路径**。

⇒ **"删记录"是唯一完全无声的破坏方式。** 发现它只能靠**离线核对文件条数与时间连续性**；
> **2026-11-03 轮转复测订正**：删**行**确实无声；删**整份文件**也无声（SQL 侧），但**有人查询时会在 `pg_log` 留一行 `could not open audit file "<绝对路径>"`**（1 次查询 1 行）⇒ 先 `grep` 这条串再谈"无声"。见 **§19.3 / V-950**。
另注意 `audit_file_remain_time=90`（天）到期清理会**正常**删记录，与"被删"在查询侧无法区分。

### 18.3 移：历史全灭 + 静默重建 + 移回去也不写（V-946）

`mv 0_adt` 走 → `count(*)=0`、**无报错**、服务不中断 → 系统**自动新建** `0_adt`，首条是
`internal_event:create a new audit file`。

**唯一可查的痕迹是配对关系**：

| 时刻 | `create a new audit file` | 附近 `system_start` | 判定 |
|:---|:---|:---|:---|
| 运行期替换 | 有 | **无** | **文件被换过** |
| 正常启动 | 有 | 有（同秒） | 正常 |

把文件 `mv` 回去**也不会恢复写入**：写端绑 inode，新记录继续写进**孤儿 inode**，
路径上的文件**停更**（且 10:01:08→10:02:01 出现**时间空洞**，空洞里的记录只有 `lsof` 找得到）。
⇒ **"最新记录时间停住"本身就是"文件被动过"的行为学证据**；必须重启才恢复。

> **2026-11-03 轮转复测把本节判据作废**：正常**时间/大小轮转**同样写 `create a new audit file`、同样没有配对的 `system_start`（本轮 24 次）⇒ 用该事件判"文件被重建"会**每天误报**；「最新记录时间停住」也是轮转与移走**共有**的。改判看**目录里旧文件是否还在、编号是否连续**，并 `grep pg_log` 的 `could not open audit file`。见 **§19.2 / V-949**。

### 18.4 查：`endTime` 填案发时刻 = 假零（V-947）

同一批记录（11-01 起 497 条）：`endTime` 填 `11-03 10:00` → **0 条**；填 `11-03 10:05` → **905 条**；
填 `now()` → 909 条。**两边都不报错。** 二分边界落在**文件最后一次写入时刻**（10:01:08）。

> **口径（写死）**：`endTime` 一律 `now()` 或当天 `23:59:59`；必须限窗时**先拉全量再 `between` 过滤**。
> 报"审计无记录"前，先换 `endTime` 复测一次；重启后 1–2 分钟内索引重建，**连采 3 次取并集**。

> **2026-11-03 复测：现象未复现**。多文件、重启前后 6 个采样点均正常单调（`end=10:00` → 841、`10:20` → 1055、`now()` → 7461/7468/7470/7472/7474/7480/7482）⇒ V-947 的"`endTime` 假零"**降级为"特定状态下的异常，机制未确认"**；「`endTime` 取 `now()`」作为**无代价的防御性口径**保留，但**不要再用"假零"解释现场查不到**。

### 18.5 一句话现场清单

| 问题 | 错答 | 对答 |
|:---|:---|:---|
| 审计被改过吗 | "`verify_result` 全 `t`，没改" | **只看有校验值的行；`t` 只代表"与写入时一致"** |
| 某条记录怎么没了 | "查询里没有＝没发生" | **离线核对文件条数与时间连续性** |
| 历史还在吗 | "查得到就有，查不到就没了" | **看目录：编号连不连续、旧文件还在不在**；`create a new audit file` **不能**当判据（正常轮转也有）；再 `grep pg_log` 的 `could not open audit file` |
| 案发时段查不到东西 | "没记录" | **`endTime` 换 `now()` 再查** |

## §19 ★★★★★ 审计文件的轮转与多文件取证面（2026-11-03 实测 · V-948~V-952 · 订正 V-945/V-946）

> 上一版所有结论都建立在**一个文件**上。这一轮把文件灌到轮转，问题是：
> **轮转之后，「删/改/查」还成不成立？`done/` 到底是干什么的？**
> 一句话：**轮转把"单文件"变成了"一串文件"，而产品对"少了一个文件"依然一声不吭 —— 唯一的痕迹在 `pg_log`。**

### 19.1 两条闸门与产物形态（V-948）

| 闸门 | 参数 | 行为 | 实测 |
|:---|:---|:---|:---|
| 时间 | `audit_rotation_interval`（min，最小 **1** 分钟） | 切点**严格对齐整分钟** | `1_adt`=10:14:00、`2_adt`=10:15:00 … |
| 大小 | `audit_rotation_size`（kB，最小 **1024**） | **写完超限才切** | `5_adt` 停在 **1,048,697 B**（阈值+121 B） |

两个都是 `sighup`，`gs_guc reload` **立即生效、不必重启**（改小后连**已存在的活动文件**都会在下一个整分被切走）。

产物：新文件在 `pg_audit/` **根目录**、`n_adt` 递增、**重启后延续**（`10_adt` → `11_adt`）；
**`done/` 全程为空**（15 文件 / 2 次重启 / 24 次切换）⇒ **封口文件不归档，就留在原地，「`done/` 空」不是异常**；
**旧文件没有封口记录**（末条仍是普通 `user_logout`）⇒ 单文件分不出「正常封口」与「写到这里被拿走」。

### 19.2 ★★★★★ 旧判据作废：正常轮转也写 `create a new audit file`（V-949）

本轮 **24 次**新文件创建，**每一次的首条都是** `internal_event: create a new audit file` ——
与"文件被 `mv` 走后自动重建"产生的记录**一模一样**，同样**没有配对的 `system_start`**。

⇒ **V-946/A382 的判据（"该事件附近无 `system_start` ⇒ 文件被重建过"）作废**：默认配置每天轮转一次，等于每天误报。
⇒ 改判看**目录**：

| 判据 | 正常轮转 | 被动过 |
|:---|:---|:---|
| 旧文件还在 `pg_audit/` | 在 | **不在** |
| 编号连续 | `0…n` | 缺号 / 重建后编号回退 |
| 旧文件继续增长 | 否 | 否（**一样冻结**，单独看分不开） |
| `pg_log` | 无异常 | `could not open audit file "<绝对路径>"` |

★ 「最新记录时间停住」是**两者共有**的，只有「冻结 **且** 目录里没有后继文件」才指向被动过。

### 19.3 删一份封口文件：SQL 静默，`pg_log` 留一行带路径的 LOG（V-950）

`mv 5_adt`（1,048,697 B / 3,876 条）→ 总数 **7,389 → 3,515**、该时段窗口 **0 条**、**SQL 无报错**、其余行仍全 `t`。

**受控复测**（移走 `3_adt`，9 条，只跑 1 次查询）：查询返回 **0**，**SQL 无报错**，
`pg_log` **新增 1 行**：

```
LOG:  could not open audit file "/opt/og/app/data/single_node/pg_audit/3_adt":
      No such file or directory
```

⇒ ★★★★★ **`pg_log` 的 `could not open audit file` 是删文件唯一的产品自带痕迹**，**1 次查询 1 行、带绝对路径**；
但**没人查就没有**，且它是普通 LOG（与业务日志同目录，可被同样手段清掉）。
⇒ **移回即恢复**：无需重启、`index_table_new` mtime 未变 ⇒ **查询是扫文件、不是查索引**。
⇒ 与 V-946 对照：**封口文件可逆（无写端）；活动文件不可逆（写端跟着 inode 走了）**。

### 19.4 封口文件被改：同规则（V-951）

在 `5_adt` 里等长改 1 字节（`success` → `succesT`）⇒ 该行 `f`；还原 ⇒ `t`。
⇒ 校验与是否封口无关；V-944 的边界可扩到历史文件，但**局限同样继承**（只有带校验值的行才翻 `f`、改回即回 `t`）。

### 19.5 编号撞车＝追加，单文件内出现时间洞（V-952）

把编号＝计数器下一个值的文件放回目录，轮转**直接在尾部续写**：5 条 → **14 条**、首条时间不变、**不告警不换名**。
⇒ 该文件里出现两段不相邻时间（10:17:00–10:17:11 与 10:26:00–10:26:58，空 9 分钟），**而校验全 `t`、无缺号**。
⇒ ★★★★ **离线判据**：单文件首末时间跨度若明显大于 `audit_rotation_interval`、且中间有洞，即可疑；**编号不是时间序**。

### 19.6 现场顺序（先目录，后 SQL）

1. `ls -l $PGDATA/pg_audit/`：**编号连续？** 每个文件首条是否都是 `create a new audit file`？**末条是否普通业务记录**？**单文件跨度 ≤ 轮转间隔？**
2. `grep 'could not open audit file' pg_log/*`：命中 ⇒ **有人查过的那段时间**对应的文件不在了。
3. 离线按长度字段逐条核：与 SQL `count(*)` 对不上 ⇒ 有文件缺失或未被索引。
4. 最后才信 SQL：`endTime` 一律 `now()`/当天末，先拉全量再 `between` 过滤。
5. **`done/` 为空是正常的**，别当异常报。

### 19.7 本轮两项负结果（不得当成"已支持"）

| 项 | 实测 | 结论 |
|:---|:---|:---|
| 留存到期自动清理 | `remain_time=1` + 把序列内 `0_adt` mtime 改成 10 天前 + 10 分钟活动 + 1 次重启 ⇒ **文件仍在**，`done/` 仍空 | **改小不立刻删、重启也不删**；「到期会正常删记录」仍是**未验证推断**，不要再当实测写 |
| `audit_data_format=csv` | 参数**已生效**（`pg_settings=csv`，需重启），但新文件仍是 `AU` 头 + 长度前缀字段 + **64 位校验值**，`pg_query_audit` 正常 | **参数与实际落盘格式脱节**（至少 `_adt` 这条路径）；csv 下"能否发现篡改"**未测** |

★ 附带：**会话级 `set audit_dml_state=1` 无效**（`ERROR: parameter "audit_dml_state" cannot be changed now`，同条也写进 `pg_log`）⇒
只能 `gs_guc`/`ALTER SYSTEM` + reload；**用会话级 `set` 做"开了审计"的对照会得到假零**。

## §20 ★★★★★ 审计校验值的边界：它保什么、不保什么（2026-11-03 实测 · V-953~V-957）

> §18/§19 证明「改、删、移」在文件层面都能做且基本无声。这一节回到最后一层防线——
> `sha_code` / `verify_result`：**它给哪些记录上了锁？锁住了哪些字节？只信它会漏什么？**
> 一句话：**校验值只覆盖 92% 的记录、且不覆盖记录头时间戳；`verify_result` 是"贴标签"，不是"拦截"。**

### 20.1 覆盖范围按记录格式分档，不是「全都有」（V-953）

> ★★★★★ **口径订正（v2.9.158）**：本节原写作"按记录头 `type id`（`tid`）统计"，实测与官方结构核对后确认，
> `+4` 两字节是 **`fields`（记录字段数）**，不是事件类型（详见 **§22.1 / V-968**）。下表数字与结论不变，
> **原表的 `tid=13/15` 一律改读作 `fields=13/15`**：13 个字段的记录没有 `sha_code` 字段，15 个的才有。

文件侧按记录头 `fields` 逐条统计（按长度字段跳，15 个文件 / 7,628 条）：

| `fields` | 条数 | 有校验值 | 内容 | 结论 |
|:---|:---|:---|:---|:---|
| **13** | **610** | **0** | `user_logout` / `session timeout, logout` / `system startup success` / `system stop fast success` | **完全无校验值** |
| 15 | 7,018 | 7,018 | `login_success` / `login … failed` / `ddl_*` / `dml_*` | 全有 |

**是 0% 与 100% 的干净切分**，不是随机缺失 ⇒ ★★★ **「改一行必被标 `f`」是错的，只对 `fields=15` 成立**。
SQL 侧同一结论：`fields=13` 的行 `sha_code` 显示为 `null`、`verify_result` 为空。

★ **`login … failed` 属于 `fields=15`、带校验值** —— 上一版「失败登录按条数算爆破会 2× 高估」的行级完整性可自证；
而 **`user_logout` 那 610 条不可自证**（详见 20.3）。
★ `fields=13` 的构成（594 条快照）：`gsql@[local]` 376 · `gs_clean@::1` 184 · `system startup` 9 · `gs_ctl@::1` 9 · `u_pol@127.0.0.1` 9 · `system stop fast` 6。

### 20.2 判空陷阱：`sha_code is null` 永远得 0 行（V-954）

无校验值的记录，其 `sha_code` 存的是**字符串 `'null'`**（4 字节文本），不是 SQL NULL；`verify_result` 才是真 NULL。

| 写法 | 命中（全库 7,612 条时刻） | 说明 |
|:---|:---|:---|
| `sha_code is null` | **0** | ★★ **假零**，会得出「所有记录都有校验值」 |
| `sha_code = 'null'` | 602 | 正确 |
| `verify_result is null` | 602 | 正确 |

⇒ ★★★ **错在判据侧，不在数据侧**：这是「零结果不可信」的又一实例，且比"数据缺失"更难察觉。

### 20.3 无校验值的行可任意等长改，全程无声（V-955）

对象：`user_logout`（`14_adt` 偏移 15,684、长 189 B、`remote_port=45984`），把端口改成 `45999`，
**等长 5 字节、文件总长不变**：

```
before: 00 00 31 35 34 30 30 00 06 00 00 00 34 35 39 38 34 00
after : 00 00 31 35 34 30 30 00 06 00 00 00 34 35 39 39 39 00
```

四点同时成立：

1. **SQL 照常返回改后值**（`remote_port=45999`）—— 不报错、不拒绝、不提示；
2. **`verify_result` 仍是空**，**不是 `f`** —— 这是**没有判据**，不是判成"合格"；
3. `pg_log` **零行**（对比 §19 「删封口文件每查 1 次 1 行」）；
4. **会话配对被打断**：登入行仍 `45984`、登出行变 `45999`，按 `(thread_id, remote_port)` 配对时
   这次会话**只剩登入、没有登出** —— 而这正是"会话何时结束"的唯一入库证据。

### 20.4 阳性对照：`f` 是标签，不是拦截（V-957）

同文件 `login_success`（`fields=15`）正文 `the current user is:omm` → `…:adm`（等长）：

```
type          | detail_info                                                | verify_result
login_success | login db(postgres) success,the current user is:adm, SSL=off | f
```

⇒ 改正文**会被标 `f`**，但 **`verify_result` 列不会被 SQL 过滤掉，内容照样返回**。
★★ **取证者只读 `detail_info` 不读 `verify_result`，读到的就是伪造值**；改回 `omm` 立刻恢复 `t`（可逆、无残留）。

### 20.5 ★★★ 校验值不覆盖记录头的时间戳（V-956）

只改记录头 8 字节 `ts`（正文一字不动，`1793674026` → `…027`）：

```
before: 41 55 00 00 0f 00 01 00 2a 4b e9 6a 00 00 00 00 22 01 00 00
after : 41 55 00 00 0f 00 01 00 2b 4b e9 6a 00 00 00 00 22 01 00 00
```

查询结果：`time=10:47:07`、**`verify_result = true`**。
附带现象：该会话的登出行仍在 `10:47:06`，**登出早于登入 1 秒**，系统不报任何异常。

再把它移出**所属文件的时间段**（`−3601 s` ⇒ 09:47:06）：

| 查询窗口 | 结果 |
|:---|:---|
| 原窗口 `10:47:00–10:47:20`（限定 `login_success` + `remote_port=45984`） | **0 条** |
| 新窗口 `09:47:00–09:47:20`（同条件） | **0 条** |
| 对照：新窗口**不限条件**的总条数 | **4 条**（窗口有数据、有文件覆盖） |

★★★★★ 机制：`pg_query_audit` **先按索引选文件（每个文件有归属时间段），再按记录内 `ts` 过滤**。
记录被移到「所属文件时间段之外」⇒ 选文件时被排除、选中文件里又被时间条件滤掉 ⇒
**对 SQL 彻底不可见，而它仍在文件里、字节完整、`sha_code` 也对得上**。改回 `+3601 s` 立即恢复。

⇒ ★★★ 两条判据成对出现：
**「SQL 查不到」≠「记录不存在」**；**「SQL 查得到且全 `t`」≠「时间线没被改过」**。

### 20.6 现场口径（这一步能救回判错）

1. **不要只跑** `where verify_result = false`：漏 8% 的无校验值行 + 全部时间平移。
2. **先量覆盖**：`sha_code='null'`（或 `verify_result is null`）占多少 —— 这部分**只能靠文件级时间线自洽**。
3. **文件级全量扫**：按 `p+16` 长度跳逐条取 `ts/type/正文`，再校验三件套：
   ① 单文件 `ts` 单调递增；② `login`/`logout` 按 `thread_id + remote_port` 成对；
   ③ 文件时间范围与 `index_table` 一致（不一致 ⇒ 有记录被移出）。
4. **无校验值行的独立补证**：`pg_log`（连接失败/口令错）、`pg_stat_activity` 历史、网络侧会话表；
   **`user_logout` 不能单独当"会话已结束"的证据**。

### 20.7 未测清的部分（不得当成"已支持"）

| 项 | 现状 |
|:---|:---|
| 校验值是否覆盖 `type`/`len` 等头部其余字段 | 只证了**不含 8 字节时间戳**；其余字段未单独改测，别外推 |
| 跨文件链式校验 | §18 已证**非链式、无计数器**；本节未推翻 |
| `audit_data_format=csv` 下的校验形态 | 仍为**未测**（参数生效但落盘仍 binary，见 §19.7） |

## §21 ★★★★★ 审计文件的自毁面：头部四个字段、超限清理与幽灵 inode（2026-11-03 实测 · V-958~V-967）

> 前四节证明「记录可改、可删、可移、可轮转」，且校验值只覆盖 `fields=15` 且不含时间戳。
> 这一节再往下一层：**记录头里除时间戳之外的字段改了会怎样**，以及**留存/空间参数是不是真的会删文件、删的时候留下什么**。
> 结论比前四节更硬：**两个字节就能让一条记录退出校验，或让一条记录查不到；一组参数就能让审计目录清空、并且写进一个已经不存在的文件**。

### 21.1 记录头 20 字节的布局（实测字节 + 官方结构）

```
41 55 | 00 00 | 0f 00 | 01 00 | bb 51 e9 6a 00 00 00 00 | 22 01 00 00 | 02 00 01 00
"AU"   version fields  flags   ts（8 B，小端，秒）        len（4 B）     varstr…
```

对应官方 `AuditMsgHdr`：`char signature[2]` / `uint16 version` / **`uint16 fields`（记录字段数）** /
`uint16 flags` / `pg_time_t time` / `uint32 size` —— 共 20 字节，**`len` 之后就是变长正文 `varstr`**。

> ★★★★★ **订正（v2.9.158）**：`+4` 两字节此前被记为"类型号 / `tid`"，**它是 `fields`（字段数）**。
> 三条独立证据：① 官方 `AuditMsgHdr` 的定义就是 `fields`；② **改它不影响 SQL 的 `type` 列**（V-958 实测，
> 事件名取自正文）；③ 本机 `fields` 只有 **13 与 15** 两个值，而 `len=189` 的记录比 `len=290` 的**整整少 65+4 字节**
> —— 少的正是一个 `sha_code` 字段。**机制是"解析器按 `fields` 决定读几个字段"，不是"类型号决定要不要校验"**；
> 上一版"类型号是闸门"的效果结论仍成立，但成因解释作废（详见 §22.1）。

字段作用**不是**从名字能猜出来的，只能靠逐个改、逐次查。五个字段、五种后果：

| 改什么 | 偏移/宽度 | 该行还查得到吗 | `verify_result` | `pg_log` | 见 |
|:---|:---|:---|:---|:---|:---|
| `fields` 15→13 | +4 / 2 B | **查得到，事件名不变** | **`true` → 空** | **0 行** | V-958 |
| `fields` 15→14（未定义） | +4 / 2 B | **从这条起全查不到**（20→2） | — | 1 行 `invalid data` | V-961 |
| `fields` 13→15 | +4 / 2 B | 查得到 | **仍是空** | 0 行 | V-970 |
| `flags` 1→0 | +6 / 2 B | **只这条查不到**（20→19） | — | **0 行** | V-960 |
| `len` 290→280 | +16 / 4 B | 封存文件：从这条起查不到；**活动文件：整文件被重建** | 重建后新记录 `t` | 1 行 / 3 行 | V-962 |
| `ts` ±任意 | +8 / 8 B | 移出文件时间段就查不到 | **仍是 `true`** | 0 行 | V-956 |

### 21.2 字段数是「校验闸门」：15→13 静默退出校验（V-958 / V-959）

把 `14_adt` 里一条 `login_success`（偏移 46,888、`len=290`、`verify_result=true`、`sha_code=6e7282f3…`）
的 `fields` 由 `0f 00`(15) 改成 `0d 00`(13)：

| 列 | 改前 | 改后 |
|:---|:---|:---|
| `type` | `login_success` | **`login_success`（没变）** |
| `username` / `result` | `omm` / `ok` | 不变 |
| `verify_result` | **`true`** | **空** |
| `sha_code` | `6e7282f3…` | **`null`** |

★★★★★ **事件名来自正文，不来自 `fields`** —— 所以"改了字段数"在 SQL 的任何一列上都看不出来，
唯一的痕迹是 `verify_result` 从 `true` 变成空，而"空"正是另外 600 多条正常记录的常态。
⇒ **一个懂格式的人可以让任意一条带校验值的记录退出校验，且不需要伪造校验值**；改回 15 立刻恢复 `true`，无残留。
反向不成立：把无校验值的 `fields=13`（`user_logout`）改成 15，`verify_result` **仍是空** ⇒ **不会补算**（V-959）。

### 21.3 单条隐身：`flag` 置 0（V-960）

`12_adt`（19 条）里把一条 `login_success` 的 `flag` 由 `1` 改成 `0`：
同一时间窗的返回从 **2 条变 1 条**，消失的正是那条 `login_success`，同年同秒的 `user_logout` 仍在；
整窗计数 **20→19**，**`pg_log` 零行**，`verify_result` 也不会变 `f`。

★★★★ **这是"让一条记录不存在"的最短路径**：4 个字节都不用，改 2 个字节；
而且**不影响后续记录解析**（长度字段没动），文件总长不变、md5 变 —— 只有做哈希巡检才发现文件被改过。

### 21.4 从某条起全隐身：字段数改成未定义值（V-961）

`fields` 改成 `14`（本库只出现 13/15 两种）⇒ 该时间窗返回 **20→2**：损坏点之前还能读，**从它开始一条都读不到**，
**客户端无任何提示**，`pg_log` 只有 **1 行** `invalid data in audit file "<绝对路径>"`；改回 15 立刻恢复 20 条。
⇒ **一条记录的 2 个字节，可以让它之后的整段历史对 SQL 消失**（文件仍在、字节仍在）。

### 21.5 长度字段：封存文件「截断可见性」，活动文件「自毁重建」（V-962）

`len` 由 290 改成 280（少 10 B）：

- **已封存文件**（`12_adt`）：该窗 20→2，`pg_log` 1 行 `invalid data`，**文件本身不被改**（3,577 B 原样），
  从损坏点起的记录**对 SQL 不可见**；把 `len` 改回、或从备份覆盖回去，可见性立刻恢复。
- **活动文件**（`14_adt`，正在写）：客户端直接收到 `WARNING: audit file num 14 is corrupted.`，
  `pg_log` 记 **3 行**（`LOG invalid data…` + `WARNING audit file num 14 is corrupted.` + `WARNING invalid data in audit file fnum 14`）；
  **更严重的是接着发生的事**：该文件被**就地重建** —— 10 条 / 2,339 B 变成 2 条 / 447 B，
  **重建后首条 `ts` = 发起查询的那一刻**（11:18:41），**之前 10 条全部永久消失**。

★★★★★ 两点判据：

1. **"损坏告警"和"证据消失"是同一次操作的两面** —— 谁去查这个文件，谁就把它清空；
   生成这条 WARNING 的不是攻击者，是取证动作本身。
2. `pg_log` 里**没有一行**说明"文件被重建/截断"，只有 `invalid data` 和 `corrupted` ⇒ 事后看日志，
   能知道"文件坏过"，**看不出"坏的过程中丢了 10 条"**。文件变小的唯一证据是**文件大小与首条 `ts` 一起跳变**。

### 21.6 参数真的会删文件：先看「留存时间」，再看「空间上限」（V-963 / V-964）

**留存时间单独不删**：`audit_file_remain_time=1`（分钟）、`audit_space_limit=1 GB` 时，
95 秒内文件数 15→17（正常轮转），**一个都没删**，`done/` 始终 0 个。
⇒ **`remain_time` 不是定时清理的定时器，是"允许删哪些"的准入条件**。

**超空间才动手**：`audit_space_limit=1024 KB`（最小值）后，`pg_log` 每 ~10 秒出现一对 WARNING：

```
WARNING:  audit file total space(10485760 B) exceed guc parameter(audit_space_limit: 1024 KB)
WARNING:  pg_audit/16_adt
```

**一次删一个文件**，删的对象包括 **`16_adt` —— 正在写入的那个**；3 轮之后目录**空**：

| 时刻 | 目录内容 | `done/` |
|:---|:---|:---|
| 11:23:14 | 17 个 `*_adt`（含活动文件 `16_adt`） | 空 |
| 11:23:37 | 删 `16_adt`（**活动文件**） | 空 |
| 11:24:00 | 删 `0_adt`、`1_adt`，目录空 | 空 |

★★★★ **`done/` 全程 0 个文件** ⇒ 「审计文件被归档到 `done/`」这个假设在 6.0.6 不成立；
删除就是 `unlink`，**没有中间站、没有压缩包、审计库内零记录**，唯一痕迹是 `pg_log` 的那两行。
★ 恢复后**文件编号从 `0` 重新开始**（原 `16_adt` → 新 `0_adt`）⇒ **"编号连续"这个判据会被编号回绕打乱**，
判断"删过"要看 **编号回绕 + 首条 `ts` 前跳 + `pg_log` 的 exceed 行**三者一起。

### 21.7 幽灵 inode：删完之后"还在写"，但查不到（V-965）

文件被删空后，**写入并没有停**：`gaussdb` 仍持有已删除文件的句柄 ——

```
$ lsof +L1 | grep _adt
gaussdb 49070 omm 28w REG 253,0 932 0 144788135 /opt/og/app/data/single_node/pg_audit/0_adt (deleted)
```

后果连锁：

1. 目录里**没有**对应文件（`ls` 只有 `done/` 与 `index_table_new`）；
2. `pg_query_audit(now()-5min, now())` 返回 **0 行**（不是报错，是空）；
3. 期间所有事件**写进这个已删除的 inode**，路径不存在 ⇒ **任何工具都读不回来**；
4. **重启后**恢复正常（`count` 0→9，新 `0_adt` 出现），**丢失的时段永久是空的**。

★★★★★ **这是「审计查不到」的第二种成因**（第一种是记录被删、V-944）：
不是"没发生"，也不是"没记录"，而是**记录写进了一个已经没有名字的文件**。
现场判据只有一条能直接看到：`lsof +L1 | grep _adt` 出现 `(deleted)`；
没有 `lsof` 时，看"目录空 / 文件数与 `pg_log` 的 exceed 行数 / 首条 `ts` 跳变"三条同时成立。

### 21.8 `audit_data_format=csv` 不改变落盘形态（V-966）

`audit_data_format` 是 `postmaster` 级参数，改成 `csv` 并**重启**后：`SHOW` 返回 **`csv`**，
但新建文件、重启后新建文件的字节**完全一样**：

```
00000000: 4155 0000 0f00 0100 ... 2200 0000 0100 0000   AU........".......
```

仍是 `AU` 帧 + 4 B 长度前缀 + 字段长度前缀 + 64 位校验值。
⇒ **「csv 格式没有校验值，所以改参数就能绕过校验」这个假设不成立：根本没有 csv 落盘**；
`audit_data_format` 在 6.0.6 只影响配置面，不影响 `pg_audit/*_adt` 的字节。

### 21.9 时间线：秒级截断、同秒不可排序、时移只能靠外部锚点（V-967）

同一次连接、两个源：

| 源 | 记录 |
|:---|:---|
| 审计 | `11:30:19  login_success  omm  remote_port=NULL  verify_result=true` |
| `pg_log`（`log_connections=on`） | `11:30:19.965 connection received` / `11:30:19.967 connection authorized` |

1. ★★★★ **精度只有秒，且是截断不是四舍五入**（19.965 → 19），**丢 965 ms**；
2. ★★★★★ **同秒内无法排序**：11:30:35 的两次连接在 `pg_log` 是 `.150` 与 `.324`，
   在审计里是**两条完全相同**的记录（`time`/`type`/`username`/`remote_port` 全同），
   **本地连接 `remote_port` 为 `NULL`** ⇒ V-955 里"按 `(thread_id, remote_port)` 配对"对本地套接字**不适用**；
   唯一能分先后的是**文件内的物理顺序**，而 `order by time` 给不出它。
3. ★★★★★ **时移只能被外部源抓住**：把这条记录的 `ts` 加 3,600 s ⇒ `verify_result` **仍是 `true`**、
   原窗口里它消失了、未来窗口（+1 h）里它出现在 `12:30:19`；**唯一对不上的是 `pg_log` 的 11:30:19.965**。
   而默认 `log_statement=none` ⇒ **DDL/DML 在 `pg_log` 里没有对应行**，只有连接、启停、错误有 ⇒
   **默认配置下，绝大多数审计事件没有第二个源可以校对时间**。

### 21.10 现场口径（五步，按顺序做）

1. **先看目录规模与编号**：`ls *_adt | wc -l`、首末条 `ts`、**编号是否回绕到 0**；`done/` 有没有东西（有反而是异常）。
2. **先 `lsof +L1 | grep _adt`**：出现 `(deleted)` ⇒ 审计写过幽灵文件，这段时间的"查不到"不是没发生。
3. **再 `grep -E 'exceed guc parameter|is corrupted|invalid data in audit file' pg_log`**：
   `exceed` 行数 ≈ 被删文件数；`is corrupted` 只在活动文件出现；**客户端 WARNING 与 pg_log 行数不等**。
4. **抽样核字段**：`verify_result` 为空的记录，先看 `sha_code` 是**字符串 `'null'`**（= 这条本来就没有校验值）
   还是**空串**（= `fields` 被改过）；再看它是不是 `fields=13`（登出/超时/启停，本就无校验值）——
   三者都不等于"被改过"，也都不等于"没被改过"（§22.4）。
5. **要判"记录被动过"，只能靠外部锚点**：`pg_log` 的连接/启停/错误行（毫秒）与审计同秒事件对齐；
   **没有锚点的时段，只能记"无法判定"，不能记"未发现异常"**。

### 22.1 `+4` 是字段数（`fields`），不是事件类型（V-968）

上一版把记录头 `+4` 的两字节记成"类型号"，效果对、成因错。改成 `fields` 后，三条独立证据互相对齐：

| 证据 | 内容 |
|:---|:---|
| 官方结构 | `AuditMsgHdr{ char signature[2]; uint16 version; uint16 fields; uint16 flags; pg_time_t time; uint32 size; }`，`+4` 就是 `fields` |
| 实测一 | 改 `+4` 后 SQL 的 **`type` 列一字不变** ⇒ 它不是事件类型（事件名取自正文） |
| 实测二 | 本机 `fields` 只有 **13 / 15**，两种记录的**末尾结构不同**：`fields=13` 的记录以 `06 00 00 00` + `15400\0` + `00 00 00 00`（空字段）结束、**无任何 64 位十六进制串**；`fields=15` 在同位置是 `07 00 00 00` + `(null)\0` + `41 00 00 00`（小端 65）+ 64 位 hex + `\0` ⇒ **多出的正是一个校验值字段（4 B 长度前缀 + 65 B 内容）** |

20 字节头里的其余值也吻合：`version=0`（`+2`）、`flags=1`（`+6`，全库无例外）。

★★★★ **判据**：讲"2 个字节就能免校验"时，**要说是改 `fields`，不是改"类型"**。
按"类型"去解释会得出错误推论（例如"某些事件类型天生不校验"），而真实机制是
**同一类事件在不同写路径下写出 13 或 15 个字段**，解析器只按 `fields` 读。

### 22.2 同一实例并存两种记录格式：13 字段与 15 字段（V-969）

`0_adt` 60 条记录里 `(version, fields, flags)` 只有两种组合：**`(0,13,1)` 30 条**与 **`(0,15,1)` 30 条**，
且**成对出现**——每次连接写一条 `fields=15`（`login_success`，带 `sha_code`），登出写一条 `fields=13`
（`user_logout`）。跨文件统计（上一版 15 文件 / 7,628 条）同样是这两个值：`fields=13` **610 条 0 个校验值**、
`fields=15` **7,018 条全有**。

把一条 `fields=13` 的 `user_logout` 改成 `15`（其余字节不动、文件总长不变）：

| 列 | 改前 | 改后 |
|:---|:---|:---|
| `sha_code` | **字符串 `null`** | **空（零长度）** |
| `verify_result` | 空 | **仍是空** |
| 其余 11 列 | — | 不变 |

★★★★ **判据**：`fields` 是**单向**的——15→13 能让记录"看起来没有校验值"，13→15 **不会**让它进入校验，
只会把 `sha_code` 从 `'null'` 变成空串。⇒ **两个方向的"空"含义不同**：`'null'` = 这条本来就没有校验值；
空串 = 声称有 15 个字段但没读到。**巡检脚本要按 `verify_result is null` 而不是按 `sha_code` 判断。**

### 22.3 校验值真的会被比对，但**无法离线复算**（V-970）

**一半是好消息**：把一条 `verify_result=true` 记录的 64 位校验值整体换成 `000…0`（等长，文件总长不变）⇒
`verify_result` **立刻变成 `false`**，`sha_code` 显示为全 0；改回原值立刻恢复 `true`。
⇒ **校验是实时比对，不是摆设**，也不知道正确校验值的改动一定会被抓到。

**另一半是边界**：按公开结构**算不出这个值**。用同一台机器的同一条记录（`fields=15`、
`len=290`、`sha=02ad4c80…`）穷举过：

| 维度 | 尝试过 |
|:---|:---|
| 字节区间 | 起点 8 种（0/2/4/8/16/20/24/28）× 终点从校验值起点向前 90 B 逐字节 |
| 算法 | SHA256 / SHA1 / MD5 / SHA512-256 |
| 输出编码 | 小写 hex、大写 hex、整体反转、4 字节组反转、8 字节组反转、base64 |
| 输入编码 | 原始字节、UTF-16LE |
| 字段拼接 | 全部内容拼接、`\0` 分隔、`|` 分隔、去掉尾 `\0` 拼接 |
| 文本拼接 | 13 列值 × 8 种时间格式 × 6 种分隔符 × 2 种编码 |
| 带密钥 | HMAC-SHA256/SHA1，密钥试 `""`/`openGauss`/`gaussdb`/`audit`/`omm`/`123456` |

**全部不命中**（未找到构造 ≠ 证明不存在，但已排除常见形态）。实务含义有两条，都要写进结论：

1. ★★★★★ **现场不能独立验证**：拿到一份 `_adt` 文件和一台**别的**机器，你无法自行判断它有没有被改过——
   只能回到**那台机器**上 `select verify_result from pg_query_audit(...)`。
   **验证者与被验证对象是同一个数据库进程**，读的还是同一批被改的字节。
2. ★★★★ **但也意味着"改正文再补校验值"这条路走不通**（除非攻击者掌握了算法）。
   于是现场出现一个很实际的分岔：**想改内容又不被抓，最省事的不是伪造校验值，而是改 `fields`（§22.1）**；
   反过来，**只要 `fields` 还是 15、正文被动过，`verify_result` 就会是 `f`**。
3. ★★★ **`f` 是标签不是拦截**（上一版 V-957）：`f` 的行照样被返回，只读 `detail_info` 不读 `verify_result` 的人读到的就是伪造值。

### 22.4 现场口径（三条，接在 §21.10 之后）

1. **先分辨"空"的三种成因**：`verify_result is null` 且 `sha_code='null'` ⇒ 这条本来就只有 13 个字段（登出等）；
   空串 ⇒ `fields` 被改过；`false` ⇒ 正文或校验值被动过。**三者不能混为一谈**。
2. **不要试图用脚本离线"重算"校验值来自证清白**：算不出来不代表数据有问题，算得出来才是异常（说明实现与预期一致）。
   要证明未被篡改，只能**回到原实例查询**，并同时接受"验证者与被验证对象同源"这一局限。
3. **判"审计是否被动过"，最稳的仍是目录与外部锚点**（§21.10 第 1、2、5 条）：
   文件编号是否连续、`lsof +L1` 有没有 `(deleted)`、`pg_log` 的连接/启停行对不对得上。
   `verify_result` 只能回答"这一条的正文有没有被改"，**回答不了"这条记录该不该存在"**。

## §23 ★★★★★ 记录头的越界面：改大就清空、改前缀 1 字节就免检（2026-11-03 实测 · V-971~V-973）

> 上一版（§22）定了 `+4` 是 `fields`、并证明校验值不能离线复算。这一节补两头：
> **`fields` 往大改会怎样**（上一版只测了往小改）、**校验值字段自己的长度前缀算不算数**。
> 结论比预期狠：**往大改 2 字节会把整个活动审计文件清空；改前缀 1 字节就能让任意一条记录静默退出校验。**

### 23.1 `fields` 改大：越界读 ⇒ 整个活动审计文件被清空（V-971）

同一实例、同一个活动文件 `0_adt`，三次独立实验（每次改前都重新攒记录）：

| 实验 | 改前 | 改什么 | 第 1 次查询 | **查询后文件** | 第 2 次查询 |
|:---|:---|:---|:---|:---|:---|
| A | 17,774 B / 76 条 | `fields` **15→17** | 19 行 → **2 行** | **0 B / 0 条** | 3 行（全是重建后的新记录） |
| B | 14,014 B / 60 条 | `fields` **13→17** | 51 行 → **47 行** | **0 B / 0 条** | 3 行 |
| C | 9,320 B / 40 条 | `fields` **15→16** | 35 行 → **24 行** | **0 B / 0 条** | 3 行 |

三次的日志完全同型，每次固定 4 行（`pg_log`），客户端另收 2 条 `WARNING`：

```
WARNING:  audit file num 0 is corrupted.
LOG:      invalid data in audit file "/opt/og/app/data/single_node/pg_audit/0_adt"
WARNING:  audit file num 0 is corrupted.
WARNING:  invalid data in audit file fnum 0
```

**边界是"实际字段数"这一条线**（同一实例、同一批记录的对照）：

| `fields` 值 | 相对实际（15） | 行为 | 文件字节 |
|:---|:---|:---|:---|
| 13 | 小 | 该条 `sha_code='null'`、`verify_result` 空，**该条仍在** | 不变 |
| 14 | 小 | **该条起全隐身**，仅 1 行 `invalid data`（§21.4） | 不变 |
| = 15 | 等 | 正常 | 不变 |
| **16 / 17** | **大** | **整个文件被清空**，2 对告警 | **0 B** |

⇒ ★★★★★ **"改大是越界"成立，"改小是跳读"不成立**：写大了，解析器去读根本不存在的位置，读到的
是下一条记录的头 ⇒ 长度校验失败 ⇒ **触发修复，而修复的方式是把文件清空**。
写小了则分三种：**13** = 少读 2 个字段、校验值被当成不存在（记录仍在、其余列对）；
**12** = 少读 3 个字段、**列内容整体左移一格**（条数不变，最隐蔽）；**14 / 11 及以下** = **解析失败**，
该条起不再读出（§24.3 实测；本文原先把它与 13 合称"跳读"，**错**）。

### 23.2 校验值字段的长度前缀是"读多少"的依据：改 1 字节即可让该条静默退出校验（V-972）

校验值字段在记录尾部的固定位置：**倒数第 69 字节起 4 字节**（`41 00 00 00`，小端 65 = 64 个 hex + `\0`），
其后是 64 个 hex 字符 + `\0`。把它改成不同值：

| 前缀值 | 解析器读到什么 | `sha_code` | `verify_result` | 条数 | 文件 | 告警 |
|:---|:---|:---|:---|:---|:---|:---|
| 65（原值） | 64 hex + `\0` | 64 位 hex | `true` | 不变 | 不变 | 无 |
| **64** | 64 hex（丢掉尾部 `\0`） | **与原值逐字相同** | **仍 `true`** | 不变 | 不变 | 无 |
| **0** | 空 | **`'null'`（4 字符字符串）** | **空** | **不变** | **不变** | **无** |
| **66** | 64 hex + `\0` + 下一条记录的 `A` | **`'null'`** | **空** | 不变 | 不变 | 无 |

- **可复现**：`0` 与 `64` 各做两次，结果逐字一致；把 `41` 写回，下一次查询立刻恢复 `true` 与原值。
- ⇒ **1 个字节（`41`→`00`）就能让一条带校验值的记录退出校验** —— 比改 `fields`（2 字节）更省，
  而且**不改字段数、不改长度、不改文件大小、不留任何日志**。
- ★★★★★ **它的隐蔽之处**：这样一条记录的 SQL 输出是 `sha_code='null'` + `verify_result` 空，
  **与"本来就没有校验值"的 13 字段记录一模一样**（§22.2）。⇒ **光看 `pg_query_audit` 分不出来**，
  必须回到文件里看两件事：`fields` 是 15 还是 13、以及校验值字段的 4 字节前缀是不是 `41 00 00 00`。

### 23.3 清空发生在"读完之后"：同一个窗口，连查三次得到三个数（V-973）

实验 C（`fields` 15→16）的全部读数，查询窗口从头到尾都是 `12:12:45 ~ 12:14:50`：

| 次序 | 条数 | `t_max` | 文件 |
|:---|:---|:---|:---|
| ① 改前基线 | **35** | 12:13:09 | 9,320 B |
| ③ 改后第 1 次 | **24** | 12:12:49 | **0 B** |
| ④ 第 2 次 | **3** | 12:13:10 | 914 B |
| ⑤ 第 3 次 | 5 | 12:13:10 | 1,381 B |

1. 第 1 次查询**已经把坏记录之后的都丢了**（`t_max` 从 12:13:09 退到 12:12:49），但**坏记录之前的 24 条照常返回**；
2. **查询返回的同时文件被清空** ⇒ 第 2 次再查只剩重建后的 3 条；
3. ⇒ ★★★★★ **"第一次查询看到的内容"不可复现**：报告里写"该时段 35 条"，五分钟后核对是 3 条，
   **而 `pg_log` 只有 4 行告警、不带条数**，没有任何东西能证明曾经有过 35 条。

⇒ ★★★★★ **现场口径：取证的第一个动作是复制文件，不是查询。**
`cp 0_adt /evidence/` 在前，`pg_query_audit` 在后；顺序反了，**查询本身可能就是销毁动作**。

### 23.4 现场口径（三条，接在 §22.4 之后）

1. **`is corrupted` + 文件 0 字节 ⇒ 不是"没写"，是"被清空"**：先 `grep -c 'invalid data in audit file' pg_log`，
   再 `ls -l --time-style=full-iso`（清空后文件会重新长大，尺寸会骗人）。**先 `cp` 再查**。
2. **`sha_code='null'` 有两种来源**：13 字段记录（本来没有）与 **`fields=15` 但校验值前缀被改成 0**（§23.2）。
   判据是**看 `fields` 与那 4 字节前缀**，不是看 SQL 的 `sha_code`。
3. **不要用"查一次"当取证**：同一个窗口连查三次会得到三个不同的条数（§23.3），差值是**已经被自己销毁的部分**。
   要在报告里写条数，就必须同时写**查询时刻**与**当时的文件字节数**。

## §24 ★★★★★ 封存件的读侧：同样 2 字节，活动件被销毁、封存件只被截断（2026-11-03 实测 · V-974~V-977）

> 环境同上（麒麟 V10 SP3 `.134` · openGauss 6.0.6 单机 · `audit_data_format=binary`）。
> 被测封存件 `0_adt` = **106 条 / 25,307 B**（`ts` 12:13:10 ~ 12:36:24），活动件同时存在 `1_adt`~`7_adt`。
>
> **怎么造封存件（本轮新解法）**：`ALTER SYSTEM SET audit_rotation_interval = 1` + `SELECT pg_reload_conf()`，
> 等 ~70 秒后台线程即轮转出一个新文件。**不必**写满 `audit_rotation_size`（最小 1024 kB，太慢）。
> `pg_proc` 里**没有 `pg_rotate_audit_file()`** —— 与审计相关的函数只有 `pg_delete_audit()` 与 `pg_query_audit()`
> 两个 ⇒ 想"手工轮转"只能改参数。

### 24.1 封存件改 `fields`：截断可见性，字节一个不改（V-974）

封存件 `0_adt` #50（`off=11919` · `len=290` · `fields=15` · `ts` 12:24:12），只改 `+4` 两个字节，
窗口固定 `12:13:00~12:36:59`（该窗口内只有封存件，不含活动件）：

| 改动 | ① 改前 | ③ 第 1 次 | ③ 第 2 次 | ③ 第 3 次 | **③ 后文件** | ④ 回写后 |
|:---|:---|:---|:---|:---|:---|:---|
| #50 `15→17` | 106 条 | **50** 条 | 50 | 50 | **25,307 B / 106 条（不变）** | **106** |
| #60 `15→17` | 106 条 | **60** 条 | 60 | 60 | 不变 | 106 |
| #50 `15→65535` | 106 条 | **50** 条 | 50 | 50 | 不变 | 106 |
| #50 `15→14` | 106 条 | **50** 条 | 50 | 50 | 不变 | 106 |
| #60 `15→11` | 106 条 | **60** 条 | 60 | 60 | 不变 | 106 |
| #50 `15→0` / `15→1` | 106 条 | **50** 条 | 50 | 50 | 不变 | 106 |

`t_max` 一律停在该条**前一条**（改 #50 ⇒ `t_max=12:23:12`；改 #60 ⇒ 停在 #59）。`pg_log` 每查 1 次
加 1 行 `invalid data in audit file ".../0_adt"`，与查询次数 **1:1**；没有活动件那种 `corrupted` 行。

**判据**：

1. ★★★★★ **同样 2 字节（`+4` 的 `fields`），两处两种后果**：活动件 **0 B / 0 条**（V-971），
   封存件**字节不变、只是从该条起不再被读出**。
2. ★★★★ **截断点 = "该条及其之后"**，前一条仍可见 ⇒ 现场能从"最后一条可见的时间"反推**哪一条被改坏**。
3. ★★★★ **改回即恢复**：写回 `0f 00` 后同窗口立刻回到 106 条，`md5sum` 与改前逐位相同
   （`5d46606129fe38c84ff98f0c4f521549`）⇒ **封存件被"看坏"，文件本身毫发无损**。
4. ★★★★ **封存件不会重建**：连查 3 次大小不变、条数不变；活动件连查 3 次是"每次都在变"（V-973）。

**边界**：只在本库单机、`binary` 格式验证；"截断"是否会在重启后被索引修正未测。

### 24.2 `fields` 改成 12：条数不变，事件被改写成另一件事（V-975）

同一封存件 #50 改成 **12**（其余字节不动），只查窄窗 `12:24:11~12:24:13`：

| 列 | `fields=15`（原） | `fields=12` |
|:---|:---|:---|
| `type` | `login_success` | `login_success`（**不变**） |
| `username` | `omm` | **`10`** |
| `object_name` | `postgres` | **`gs_clean@::1`** |
| `detail_info` | `login db(postgres) success,...` | **`postgres`** |
| `sha_code` | `a6554d7ddf74…` | **`null`** |
| `verify_result` | `true` | **空** |
| 窗口条数 / 文件 | 4 条 / 25,307 B | **4 条 / 25,307 B（都不变）** |

活动件 `7_adt` #2（`off=447` · `len=284` · `fields=15` · `ts` 12:43:27）改成 12，表现**完全相同**：

| 列 | 原 | `fields=12` |
|:---|:---|:---|
| `username` | `omm` | **`10`** |
| `object_name` | `postgres` | **`gsql@[local]`** |
| `detail_info` | `login db(postgres) success,...` | **`postgres`**（与封存件一致） |
| `sha_code` | `fc0f58c7e88c…` | **`null`** |
| 窗口条数 / 文件 | 2 条 / 活动件照常增长 | **2 条（不变）** |

**判据**：

1. ★★★★★ **这是比"截断"更隐蔽的一档**：条数、时间范围、文件大小、`pg_log` **全部不变**，
   只有列内容整体**左移一格** ⇒ 一份"某人登录了某个库"的记录，可以变成"另一个客户端连了另一个库"。
2. ★★★★ **左移方向固定**：`username` ← `client_conninfo` 的首段（本库是版本串 `10`）、
   `object_name` ← `client_conninfo`、`detail_info` ← `database`。可据此**从错位后的列反推原来是哪几个字段**。
3. ★★★★ **活动件与封存件表现一致** ⇒ 错位不是封存件特有，是解析器的通用行为。
4. ★★★★ **回写即恢复**，文件字节自始至终没变。

**边界**：只测 12；13 是"少读 2 个字段但其余列正确"（V-968/969），11 及以下重新变成截断 ⇒ 12 是**窄窗口**，不是区间判据。

### 24.3 分界线是"解析是否失败"，不是"改大还是改小"（V-976 · 订正 v2.9.159 的表述）

把 `fields` 从 15 改成各值，在**同一封存件**与**活动件**上各做一遍：

| 改成 | 解析结果 | 封存件（106 条） | 活动件（14/12 条） |
|:---|:---|:---|:---|
| **15**（原值） | 成功 | 正常 106 | 正常 |
| **13** | 成功（少读 2 字段） | **106，`sha→'null'`、`verify→空`，其余列正确** | 同（V-968/969） |
| **12** | 成功（少读 3 字段） | **106，字段左移一格（§24.2）** | **同（§24.2）** |
| **14** | **失败** | **截断 → 50** | **清空重建 → 0 条 / 1,381 B 新文件** |
| **16 / 17 / 65535** | **失败** | 截断 → 50 | 清空（V-971） |
| **11 / 1 / 0** | **失败** | 截断 → 该条之前（50 或 60） | 未测 |

**判据**：

1. ★★★★★ **`14` 是"改小"，但它解析失败** ⇒ v2.9.159 写的「13/14（小于）跳读、文件不变」
   **把 13 和 14 混成了一档，不成立**。真实分界是**解析成功/失败**，不是**改大/改小**。
2. ★★★★ **`13` 不是"跳读"**：该条仍然出现在结果里，只是 `sha_code` 变 `'null'`、`verify_result` 变空，
   **其余 11 列一字不差**。把它叫"跳读"会让人以为"该条不见了"，从而漏掉"校验值被抹掉"这个证据。
3. ★★★★★ **两态只在"失败"时出现**：失败 ⇒ 封存件**截断** / 活动件**清空重建**（0 B）。
   成功（12/13）⇒ 两态都一样，只是**内容降级**，不销毁。
4. ★★★★ **"改小更安全"是错的**：`14`/`11`/`1`/`0` 都是改小，四个值全部解析失败；
   真正安全的是**恰好等于该条实际字段数**（本库 13 或 15）。

**边界**：`12` 这一段只在本库的 15 字段记录上验证；13 字段记录（登出类）改成 10/11 的行为未测。

### 24.4 三参 `pg_query_audit(begin, end, directory)` 是离线取证通道（V-977）

`pg_query_audit` 在 `pg_proc` 里有**两个重载**：两参（只查活动审计目录）与三参（第三个参数是目录）。
把封存件复制到 `/tmp/audbak/0_adt` 后：

| 调用 | 结果 |
|:---|:---|
| `pg_query_audit('12:13:00','12:36:59','/tmp/audbak')` | **106 条**（副本内容，与原文件一致） |
| 同上，副本 #50 改成 `17` 后连查 3 次 | **50 条 ×3**，**副本仍 25,307 B / 106 条**，回写即恢复 106 |
| `'audbak'`（相对名） | `ERROR: Failed to canonicalization path of audit_directory` |
| `'/tmp/nope'`（不存在） | 同上报错 |

**判据**：

1. ★★★★★ **只认绝对路径**：相对名与不存在的路径报同一个错 ⇒ 现场写路径必须写全。
2. ★★★★★ **查副本不动副本**：副本里的"活动件"被改坏后，三参查询只**少读**，不重建、不清空
   ⇒ **绕开 V-973「查询本身就是销毁动作」**。
3. ★★★★ **索引仍是全局的**：副本目录只有 `0_adt`，查询却为 `4_adt`~`29_adt` 各刷一行
   `could not open audit file "<副本>/N_adt"` ⇒ **"该有哪些编号"取自原目录的 `index_table_new`，
   不取自副本** ⇒ 副本目录"看起来缺文件"是正常现象，不是拷贝不完整（呼应 §19 的"编号连续"判据）。
4. ★★★★ **现场顺序被改写**：`cp -a <audit_directory> /safe/` → 用三参查 `/safe` ⇒ **原始目录一次都不碰**。

**边界**：只测"目录里只有 `0_adt`"与"有多个文件"两种；三参是否支持跨机挂载的 NFS 目录未测。

### 24.5 现场口径（四条）

1. **"少了几条"和"被改了内容"是两种破坏**：截断掉条数，错位不掉条数。报告里只写"条数对得上"
   不足以证明完整 —— 必须抽查列内容，**至少 `username` / `object_name` / `detail_info` 三列**。
2. **`verify_result` 空不代表记录被删**：13 字段与 12 字段都能让校验值消失而记录仍在
   （§24.2 与 V-968）—— 判"记录是否被删"只能比**条数**与**时间连续性**。
3. **封存件是只读的**：改坏它只让读数变少，不会让它消失；**恢复的唯一方式是写回原字节**，重启无效。
4. **取证先复制目录**：`cp -a <audit_directory> /safe/` 后用三参查副本；对原始目录执行查询本身就是销毁动作（V-973）。

### 25.1 13 字段（登出）记录改 `fields`：小改会错位，大改会消失（V-978）

同一条 `user_logout`（13 字段 · `len` 183/189）逐值实测（封存件 `0_adt`，窗口只覆盖该条）：

| 改成 | 该条还在吗 | 内容 | 条数 / 文件 |
|:---|:---|:---|:---|
| **13**（原值） | 在 | `sha_code` = 字符串 `null`、`verify_result` 空 | — / — |
| **12** | 在 | **10 列错位**（§25.2） | 不变 / 25,307 B |
| **11 / 10 / 9 / 14 / 0** | **不在** | — | **减 1** / 25,307 B |
| **15** | 在 | **凭空长出校验值 + `verify_result=false`**（§25.3） | 不变 / 25,307 B |

**判据**：
1. ★★★★★ **同一类记录只容忍一个值**：13 字段记录只有 `13` 正常；`12` 错位、`11/10/9/14/0` 消失、`15` 伪造校验值。
   ⇒ **"改小更安全"再一次不成立**（11/10/9 全是改小，全部让该条消失）。
2. ★★★★ **"消失"不是"截断"**：中部记录消失后，**后面的记录照读**（#79 改成 15 后窗口 4→3，
   而 12:31:14 之后的 199 条一条不少）⇒ 与 15 字段记录改 17 的"就此打住"（V-974：106→50）不是一回事。
3. ★★★★ **封存件里"消失"不花一个字节**：文件始终 25,307 B / 106 条，写回即恢复 ⇒ **条数靠不住、文件大小也靠不住**。

### 25.2 错位到底是哪几列：值向右错一格，最左列空出（V-979 · 订正 V-975 的措辞）

同一条 15 字段 `login_success`（`0_adt` #104 · `len` 284）改成 **12**，15 列逐列对比：

| 列 | 原值 | 改后 | 实际拿到的是 |
|:---|:---|:---|:---|
| `time` / `type` / `result` | — | **不变** | — |
| `userid` | `10` | **`<NULL>`** | **空出** |
| `username` | `omm` | `10` | 原 `userid` |
| `database` | `postgres` | `omm` | 原 `username` |
| `client_conninfo` | `gsql@[local]` | `postgres` | 原 `database` |
| `object_name` | `postgres` | `gsql@[local]` | 原 `client_conninfo` |
| `detail_info` | `login db(postgres) success,...` | `postgres` | 原 `object_name` |
| `node_name` | `sgnode` | `login db(postgres) success,...` | 原 `detail_info` |
| `thread_id` | `139842395567872@…` | `sgnode` | 原 `node_name` |
| `local_port` | `15400` | `139842395567872@…` | 原 `thread_id` |
| `remote_port` | 空 | `15400` | 原 `local_port` |
| `sha_code` | `633cbceac200…` | **`null`** | 丢 |
| `verify_result` | `t` | **空** | 丢 |

13 字段记录改成 12 是同一张表少两行：**10 列变**（`sha_code`/`verify_result` 本来就是空，看不出变化）。

**判据**：
1. ★★★★★ **方向是"值向右错一格、最左列空出"**：`username` 拿到的是原 `userid` 的值（`10`）。
   ⇒ **订正 V-975 的"字段整体左移一格"** —— 措辞说反了；说"左移"会让人以为 `username` 跑到 `userid` 去，
   而实际是**内容往后挤、前面空一格**，**前面三列（时间/类型/结果）不动**，所以看上去"这条记录还是这条记录"。
2. ★★★★ **错位只影响第 4 列之后**：`time`/`type`/`result` 恒定 ⇒ **按类型统计的报表对得上**，
   而"谁、从哪、干了什么"全错 ⇒ **越像报表的复核方式越查不出来**。
3. ★★★★ **被挤掉的永远是末尾两列**（`sha_code` / `verify_result`）⇒ 错位与"校验值消失"同时出现，
   不能把"校验值没了"当成独立线索。

### 25.3 13 字段记录改成 15：伪造出一个"校验失败"（V-980）

把一条 `user_logout`（13 字段）的 `fields` 从 `13` 改成 **15**，**其余 13 列一字不变、条数不变、文件不变、零日志**，
只有两列变：

| 列 | 原值 | 改后 |
|:---|:---|:---|
| `sha_code` | 字符串 `null` | **`hread_id` / `2519436` / `251943636` / `0`**（实测各值，随记录与查询而变） |
| `verify_result` | 空 | **`false`** |

**判据**：
1. ★★★★★ **`verify_result=false` 不等于"文件被改过"**：本库**本来就是**让一条没有校验值的记录"长出"一个错误校验值，
   而这条记录的其余 13 列、时间、线程、端口**全部真实**。⇒ 看到 `false` 必须先看该条 `fields` 字节：
   **连接类 15、登出类 13**，多一个就是伪造的。
2. ★★★★★ **"校验值"不是摘要，是缓冲区残渣**：读到的 `hread_id` 正是列名 `thread_id` 的尾段，`2519436` 是线程号里的数字片段
   ⇒ **越界读返回的不是本记录的字节**，因此**不可复现**（同一记录不同时刻读到过 `0` / `2519436` / `hread_id`）。
3. ★★★★★ **取几列决定你看到什么**：同一时刻、同一条坏记录，只取 `time,sha_code,verify_result` 时 `sha_code` 是**空串**、
   `verify_result` **仍是空**；取全 15 列时才是 `hread_id` + **`false`**
   ⇒ **现场必须 `select *` 全列读**，只查需要的列会得出"没有异常"的结论。
4. ★★★★ **`null` 是字符串不是 SQL NULL**：13 字段记录的 `length(sha_code)=4`、内容 `6e756c6c`
   ⇒ 用 `sha_code is null` 判"没有校验值"**命中 0 条**（V-969 的"空串"与这里的"字符串 null"都是取列的产物）。

### 25.4 `len-69` 的前提是 `len` 没被动过（V-981）

`off + len - 69` 是取校验值字段的位置（4 字节长度 `41 00 00 00`）—— **这条算式只对 15 字段记录成立**：

| 记录 | `off+len-69` 处的字节 | 那是什么 |
|:---|:---|:---|
| 15 字段（`len` 284） | `41 00 00 00` | 校验值长度前缀（65） |
| 13 字段（`len` 183） | `73 75 63 63` | **`detail_info` 里的 `succ`**（`success` 的前 4 字符） |

对 13 字段记录按这个偏移写 `00 00 00 00`：`detail_info` 由 `logout db(postgres) success` 变成
`logout db(postgres) `，**校验值一字节没动、零告警、条数不变** ⇒ 名为"清校验值"，实为**改写证据文本**。

`len` 本身也是校验值的开关：把 15 字段记录的 `len` 由 284 改成 **244（−40）**，只有 `sha_code` 变 `null`、
`verify_result` 变空，**其余 13 列与条数纹丝不动**；写回即恢复。

**漂移陷阱**：`len` 改成 244 后，按**新** `len` 反推前缀位置得 `25015`，
那里是 `thread_id` 的正文（`139842395567872@…`）；写 4 个 0 之后 `thread_id` 变成 **`139842`**，
校验值仍然是 `null`。**回写整文件后 `md5sum` 与改前逐位相同**（`5d46606129fe38c84ff98f0c4f521549`）。

**判据**：
1. ★★★★★ **偏移算式的隐含前提是"头没被动过"**：`len` 一变，按它算出来的位置就落到相邻字段的正文里
   ⇒ **改的时候以为在清校验值，实际在改 `detail_info` / `thread_id`**，且两种都**不会报错**。
2. ★★★★★ **手工改之前先验证 `fields` 与 `len` 自洽**：`fields=15` 的记录尾部必有 69 字节校验值字段；
   没有 `41 00 00 00` 就说明**这不是 15 字段记录**，不能按 15 字段的偏移动它。
3. ★★★★ **`sha_code='null'` 有四种成因**：13 字段记录本来没有（字符串 `null`）/ 前缀被清零（V-972）/ `len` 被改小（本节）/
   `fields` 改成 13（§24.2）⇒ **"校验值没了"单独一条不能推出任何处置动作**。

### 25.5 现场口径（四条）

1. **`verify_result=false` 是"线索"不是"结论"**：先比对该条 `fields` 与格式常规值（连接 15 / 登出 13），
   再用**全列查询**复核 —— 只取 `sha_code` 一列时同一条记录可能显示"空"。
2. **查全列再下结论**：`select * from pg_query_audit(...)`；只取需要的列会掩盖越界读出来的伪造值。
3. **偏移只在头自洽时成立**：动 `len` 或 `fields` 之前先确认尾部有 `41 00 00 00`，否则算式会落到正文里。
4. **"条数对得上 / 文件大小没变"永远不是"内容没被改"**：错位（10~12 列）与伪造校验值都不动条数、不动文件。

### 26.1 伪造的校验值不是"摘要"，是**上一条查询留在内存里的输出**（V-982 · 订正 V-980 的推断）

把 13 字段记录的 `fields` 改成 15 后，`sha_code` 会冒出一段内容。上一版说它是"缓冲区残渣"，
那是**由值的内容推断**的；本轮做了可推翻检验，结论是**残渣，而且来源是"你自己上一次查询的输出"**。

规范取样（形状固定：`select time::text, sha_code, verify_result::text` 三列 + `json_agg` 包一层；
前序＝先用 15 列 JSON 查同一窗口），连做 3 轮，**三轮逐字节相同**：

```
sha 内容（75 字符）：postgres) success","node_name":"sgnode","thread_id":"1398422906DB/  + 0x7f
verify_result     ：false
其余 13 列 / 条数 / 文件大小 / pg_log：全部不变
```

那 75 个字符**就是前一条查询 JSON 输出里的一段**：前序输出是

```
[{"ts":"...","type":"login_success",...,"detail_info":"logout db(postgres) success",
  "node_name":"sgnode","thread_id":"1398422906..."}, ...]
```

伪造值正好从 `postgres) success` 起、到 `0x7f` 止 —— **指针落进了上一轮的 JSON 文本里**。

换前序，内容就跟着换：

| 前序（都先跑一次，再查坏记录） | 伪造出来的 `sha_code` |
|:---|:---|
| 15 列 JSON 查**本窗口**（4 条） | `postgres) success","node_name":"sgnode","thread_id":"1398422906DB/`＋`0x7f`（75 字符） |
| 15 列 JSON 查**大窗口**（12:13:00~12:36:59） | `name":"sgnode","thread_id":"139842395567872@846994390080105","lD`＋`0x05`＋`/`＋`0x7f` |
| 查一张带标记的大文本（`repeat('MRKMRK',…)`） | **不出现标记**（这一路不复用那块内存）⇒ 边界见下 |

**判据**：
1. ★★★★★ **内容来自"上一次查询的输出"** ⇒ 取证顺序决定你看到的"证据"：
   谁先查了什么、用什么列清单查，决定了后面这条记录的校验值长什么样。
   **这比 V-973（查询即销毁）更隐蔽：文件一个字节没变，变的只是它给你看的东西。**
2. ★★★★★ **合法形态只有三种**：64 位小写十六进制 / 字符串 `null`（13 字段记录）/ 空串（`len` 被改过时）。
   本库健康文件 12:00~12:40 共 **281 条**：`length=64` **142 条** + `= 'null'` **139 条**，
   `length=0` **0 条**、非十六进制 **0 条**。⇒ 出现第四种形态即"越界读"：
   ```sql
   select * from pg_query_audit($$2026-11-03 12:00:00$$,$$2026-11-03 12:40:00$$)
    where sha_code is not null and length(sha_code) not in (0,4,64);
   ```
3. ★★★★★ **伪造值里可能有非 UTF-8 字节**：另一轮取样里 `encode(convert_to(sha_code,'UTF8'),'hex')`
   直接报 `ERROR: invalid byte sequence for encoding "UTF8": 0x99` ⇒ **它根本不是字符串，是内存原始字节**。
   真校验值（十六进制）永远不可能触发这个错 ⇒ **这条报错本身就是一个判据**。
4. ★★★★ **`verify_result=false` 可以被"造"出来**，且造出来时其余 13 列全真、条数不变、文件不变、零日志。

**边界**：`repeat()` 那一路没有把标记带进伪造值（说明只复用特定分配路径的内存块）；
"落点由前一条查询决定"是本轮 4 种前序下的观测，不是全部前序空间的穷举。

### 26.2 `len` 的分档：**−1 字节**就让校验值失效（V-983）

同一条 15 字段 `login_success`（`0_adt` #104 · `len` 284 · 尾部 `41 00 00 00` 在位），逐档改 `len`：

| `len` | 变化量 | `length(sha_code)` | 内容 | 其余列 / 条数 / 文件 |
|:---|:---|:---|:---|:---|
| 284 | 0 | 64 | 原校验值 | 正常 |
| **283** | **−1** | **4** | **`null`** | 全部不变 |
| 282 | −2 | 4 | `null` | 全部不变 |
| **216** | **−68** | **0** | **空串** | 全部不变 |
| 215 | −69 | 4 | `null` | 全部不变 |
| 214 | −70 | 4 | `null` | 全部不变 |
| **285** | **+1（改大）** | 64 | **原校验值** | **正常，未受影响** |

**判据**：
1. ★★★★★ **−1 字节就够**：`len` 少 1，校验值立刻从"64 位十六进制 + `true`"变成"字符串 `null` + 空结论"
   ⇒ 与改 `fields`（2 字节）、改前缀（1 字节）同级的**最小改动**，且**不动任何正文**。
2. ★★★★ **−68 是唯一能造出"空串"的档**：`length=0` 在健康数据里一条都没有 ⇒
   **看到空串就能判定"这条记录的 `len` 被改过 68"**，是三种失效形态里唯一可归因的。
3. ★★★★ **+1 无害**：改大 1 字节不影响校验值 ⇒ **不是"改大就危险"**，`len` 与 `fields` 的危险方向相反。
4. ★★★★ **文件始终 25,307 B / 106 条、`pg_log` 零行** ⇒ 全靠 SQL 层看不出来，必须比 `length`。

### 26.3 三参查副本**不能**免疫：副本上的伪造一样出现（V-984 · 收窄 V-977）

`cp 0_adt /tmp/audbak/0_adt`，在副本上把 #51 的 `fields` 改 `13→15`，用三参查询：

| 做法 | 结果 |
|:---|:---|
| 前序 15 列 JSON（本窗口）→ 三列查，连做 3 轮 | **三轮都出现伪造值**，内容与该前序一致（`…"thread_id":"1398422906DB/`＋`0x7f`） |
| 不做前序，直接三列查 3 次 | **都是 `null`**，没有伪造 |
| 副本文件大小 / 记录数 | 25,307 B / 106 条，**未变**；回写后恢复 |

**判据**：
1. ★★★★★ **三参通道只解决"不碰原件"，不解决"看到的东西是残渣"**：
   副本上的越界读同样落到进程内存 ⇒ **离线取证也必须记录"查询顺序与前序"**，
   否则同一份副本、同一条记录，两个人拿到两个结果却都"有据可查"。
2. ★★★★ **"不做前序就没有伪造"不是安全，是巧合**：伪造的出现依赖查询形状与前序，
   **不能把"这次没看到"当成"没被改"**。
3. ★★★★ **V-977 的结论要收窄**：它证的只是"查副本不会销毁副本"，**不是"查副本得到的结果干净"**。

### 26.4 往返完全可逆：改回原字节就复原，不留痕（V-985）

同一条记录（#104 · 15 字段）做三次往返，每次只改 2 字节并写回：

| 往返 | 中间态观测 | 改回后 |
|:---|:---|:---|
| `15 → 13 → 15` | `sha` = 字符串 `null`、`verify` 空 | **64 位十六进制 + `true`，与基线逐格一致** |
| `15 → 17 → 15` | **该条 0 行**（越界 ⇒ 从此截断） | 同上，一致 |
| `15 → 12 → 15` | `sha` = `null`、`verify` 空（错位档） | 同上，一致 |

末态文件 **25,307 B / 106 条**，`md5` 与基线逐位相同。

**判据**：
1. ★★★★★ **"消失"与"篡改"都可逆，只要写回的是整文件**：封存件被看坏不影响文件本身
   ⇒ **实验可以做，但写回必须是整文件，不能只写回"改过的那几个字节"**（文件可能已被重建，见 V-971 的代价）。
2. ★★★★ **往返不产生残留**：`17` 档让该条在结果里彻底消失，改回后校验值、结论、其余列全部回来
   ⇒ 不存在"被索引固化"的现象（重启后是否同样未测，见边界）。

**边界**：三轮往返都在同一个实例、同一次会话内完成；**重启后是否仍可逆未测**。

### 26.5 现场口径（三条，替代 §25.5 的第 2 条）

1. **先定形态，再看内容**：`select length(sha_code), verify_result from …` ——
   合法只有 **64 / `null`(4) / 空(0)** 三种；出现第四种即越界读，**不要试图解释那段内容**。
2. **必须记录"谁先查了什么"**：伪造值＝上一条查询的输出残渣 ⇒ 取证报告里要写**查询顺序、列清单、前序语句**，
   否则同一份证据无法复核（这条比"查全列"更根本）。
3. **改回原字节即可复原**，但**写回单位是整文件**；改头之前先 `cp` 整个文件。

## §27 ★★★★★ 伪造值能不能被"设计"：落点被结构钉死，但单次查询会漏（2026-11-03 实测 · V-986~V-989）

上一版证明伪造的校验值来自内存。留的问题是：**能不能让它长得像一个合法校验值？**
（若能，"合法形态三种"这条判据就作废，§25/§26 的出口要全部重写。）

结论：**不能**。但有比"能"更麻烦的副作用。

### 27.1 唯一档位：`fields` 13→15 是个"点"，不是区间（V-986）

`len` 保持 189，只改一条 13 字段 `user_logout` 记录的 `fields`：

| fields | 窗口条数 | 第 2 条 `sha_code` |
|---:|---:|:---|
| **15** | **4** | `postgres) success","node_name":"sgnode","thread_id":"1398422906D#/` + `0x7f` |
| 16 / 17 / 18 / 20 / 22 / 25 / 30 / 40 | **1** | 该条已不存在 |

`fields=16` 后用 `select *` 看剩下的唯一一条，是 **#50（`login_success`）而不是 #51**：
#51 的解析长度溢出，把 #52、#53 一起吞掉，自己也没能出来。

⇒ **只有 15 这一档"越界刚好越到脏内存、又没吃掉后续记录"**。16 起彻底不可用。
**这条判据的用处**：现场看到"条数从 4 掉到 1 且剩下的不是同一条"，就知道是非 15 档的破坏；
看到"条数不变、校验值像 JSON"，才是 15 档。

### 27.2 `len` 只能改小 —— "把读指针滑到想要的位置"这条路不存在（V-987）

固定 `fields=15` 扫 `len`：

| len | 条数 | 第 2 条 `sha_code` |
|---:|---:|:---|
| **189（原值）** | **4** | 伪造（75 B） |
| 200 / 220 / 240 / 260 / 280 / 300 / 320 / 360 / 400 / 500 / 600 | **2** | `null` |

`len` 一改大，该条先被判定长度不符而**回落成 `null`**，同时吞掉后两条，伪造根本不出现。
（本版开工时的预设是"改大能让指针后移、滑到真实 `sha_code` 上"——**被自己的实验否掉**。）

⇒ 两个头字段都**只能往更短的方向走**。想控制落点，只能改"前序输出的内容"，改不了"读哪里"。

### 27.3 20 个窗口 0/20：伪造值从未长成合法校验值（V-988）

前序窗口从 `12:13:10~12:13:21` 每次扩 1 分钟，共 20 个（前序 JSON 4,180 → 36,175 B），
取样窗口固定 `12:24:11~12:24:13`：

| 指标 | 结果 |
|:---|:---|
| 出现伪造 | 18 / 20 |
| **伪造值 = 合法 64 hex** | **0 / 20** |
| 伪造值长度 | 74 ~ 76 B（随 `thread_id` 位数浮动） |
| 伪造值内容 | 恒为 `name":"sgnode","thread_id":"139842…` + `0x7f` |
| `verify_result` | **恒为 `false`** |

窗口长度从 4 KB 到 36 KB，伪造值**始终停在 `node_name` 字段后段**——落点不是随长度平移，
而是**被记录结构钉住**。

**距离量化**（`_og142_gap.py`，在前序 JSON 里量偏移）：

| 前序窗口 | JSON 长度 | 伪造起点 | 第一条 `sha_code` 键 | 距离 | 伪值长度 | 还差 |
|:---|---:|---:|---:|---:|---:|---:|
| `12:24:11~12:24:13` | 1,684 | 264 | 369 | 105 | 74~76 | **29~31 B** |
| `12:13:10~12:20:21` | 15,968 | 238 | 344 | 106 | 74~76 | **30~32 B** |

加上伪造值在 `thread_id` 中部被 `0x7f` 截断（`1398422906D#/` —— 第 14 位起就是垃圾），

⇒ **`sha_code` 是第 15 字段，其值起点在任何记录里都在第 9 字段之后约 150 字节；
落点稳定停在第 9~11 字段。这是结构问题，不是概率问题。**

**因此判据不变**，并可再加一条更强的（伪造值必然是 JSON 片段）：

```sql
SELECT time, length(sha_code), sha_code
  FROM pg_query_audit('…','…')
 WHERE sha_code IS NOT NULL AND sha_code <> 'null'
   AND (length(sha_code) <> 64 OR sha_code !~ '^[0-9a-f]{64}$');
```

### 27.4 ★★★★★ 同一条记录、同一查询，**结果会变** —— 单次查询会漏（V-989）

| 组 | 轮数 | 伪造出现 | 完全正常 |
|:---|---:|---:|---:|
| 固定前序 | 10 | 8 | **2**（第 2、7 轮） |
| 20 个递增窗口 | 20 | 18 | **2**（第 1、16 轮） |
| 固定前序 + 每轮先查 `pg_backend_pid()` | 30 | **30** | 0（全程 `pid=139842290644736`） |
| 固定前序、无 pid | 30 | **30** | 0 |

**"正常"的那几次，`sha_code` 是字符串 `'null'`、`verify_result` 是 NULL ——
与未经改动的 13 字段 `user_logout` 记录一字不差。**

⇒ **单次查询无法区分"被改过的登出记录"与"真的登出记录"。**

后两组 30 轮全中且 pid 恒定 ⇒ **推断**（非实测，因为记录 pid 本身会改变查询序列）：
这是后端线程（`gs_clean`）局部内存状态的差异，落到"脏线程"就出现、落到"干净线程"就回落。

### 27.5 现场口径（三条，取代 §26.5 的第 2 条）

1. **同一窗口连查 ≥3 次**，不要用一次结果下结论。
   只要有一次出现"非 `null` 且非 64 hex"⇒ 该记录被改过。
   一次全是 `null` **不能**证明没被改（27.4）。
2. **报告里写清"查询顺序 / 列清单 / 前序语句 / 是否重复取样"** —— 伪造值依赖前序，
   不写这些，同一份证据无法复核（§26.5 第 2 条的强化版）。
3. **看到 `verify_result=false` 且 `sha_code` 不像校验值，就是强信号**；
   反过来，`verify_result` **伪造不成 `true`**（20/20 + 30/30 全是 `false`）——
   "把改过的记录说成校验通过"这条路不通。

**三档破坏的识别面（本版 + §21/§24 汇总）**：

| 改法 | 结果 | 靠什么发现 |
|:---|:---|:---|
| `fields` 改未定义值 | 该条起全部隐身 | 条数 / 编号连续性 |
| `fields` 13→15 | 伪造一段 JSON 文本 | 形态判据一次即可 |
| `fields` ≥16 | 该条与后续记录一起消失 | 条数骤降、剩下的是前一条 |
| `len` 改小（−1 起） | 校验值失效 / 该条消失 | 同上 |

**边界**：全部实验在封存件上做、每次整文件写回；**重启后伪造是否留存未测**（§26 边界同）；
`fields` 只测了 16~40 的整数档，**未测非整数/超大值**；"线程局部"目前是推断。

## §28 ★★★★★ 最隐蔽的改法不是伪造，是「降级」：`len` 改小 1 字节就落进「合法形态」（2026-11-03 实测 · V-990~V-993）

**做法**：封存件 `0_adt` 的 #104（15 字段 `login_success`，`len=284`，校验值位于记录内 `len-65..len-2`），
**只改记录头里的 `len`**（不动 `fields`），窗口 `12:36:22~12:36:24`（该窗口只有这一条）；
固定形状（3 列 + `json_agg`）每档连查 3 轮，每档查完**整文件写回**并核对 `md5`。

### 28.1 V-990 · `len` 减 1 字节即「降级」：带校验值的登录记录变成「看起来本来就没有校验值」

| `len` | 档数 | `sha_code` | `verify_result` | 其余 13 列 | 文件 / 条数 |
|:---|:---|:---|:---|:---|:---|
| 284（原值） | 1 | 64 位十六进制 | `true` | — | 25,307 B / 106 |
| **283 ~ 219（−1 ~ −65）** | **65** | **字符串 `'null'`（长度 4）** | **NULL** | **一字未变** | **不变** |

这 65 档**完全等效**，而且降级后的样子与**真正的 `user_logout` 记录一模一样**（登出记录本来就是
`sha='null'` + `verify=NULL`）。⇒ **「长度不在 (0,4,64)」这条判据对它完全放行** —— `'null'` 正是三种「合法形态」之一。
这比伪造隐蔽得多：伪造会留下一段 JSON 片段，降级**什么都不留**。

### 28.2 V-991 · 空串只有三档（−66 ~ −68），`−68` 不是孤例（**订正 v2.9.162 的 V-983**）

9 列形状 · 分连接取样：

| `len` | `length(sha_code)` | 内容 | `verify_result` |
|:---|:---|:---|:---|
| −1 ~ −65 | 4 | `'null'` | NULL |
| **−66 ~ −68** | **0** | **空串** | NULL |
| −69 / −70 | 4 | `'null'` | NULL |

**机制（从记录字节量出来的，不再只是"观察"）**：这条记录的尾部 69 字节正是校验值字段 ——
`41 00 00 00`（4 字节长度前缀 = 65）+ 64 字节十六进制 + `00`（结尾 NUL），值落在记录内 `len-65` ~ `len-2`。
把声明 `len` 减到只给这个字段剩 0~2 字节时，**长度前缀被记录边界切断**：既读不成 64 字节，又算不上"字段完全缺失"
⇒ 退化成空串；再减（−69 / −70）连"字段存在"都不成立 ⇒ 回到 `'null'`。

> ★ v2.9.162 写「`−68` 是**唯一**造出空串的档」——那是只测 6 档的结论。全档扫完是 **3 档**。

### 28.3 V-992 · 同一条被改坏的记录，「同会话先预热」与「分两次连接」读到的是**两种东西**

同一档（`len −68`）、同一窗口：

| 取样方式 | 5 种列清单的结果 | 读数 |
|:---|:---|:---|
| **分连接**（预热与取样两次 gsql） | 全部 `空串 ×10` | 空串 |
| **同会话**（一条脚本里先 `select *` 预热、再取样） | 3 轮全一致 | 2 字节 `2f 7f`（`verify=false`） |

⇒ **取证记录必须写清「是不是在同一个连接里跑过预热」**，只写"跑了什么 SQL"不够
（与 V-982「残渣来自上一条查询」同源：残渣活在后端会话里）。

### 28.4 V-993 · 加一列不是让伪造「消失」，是让它**换形态**（订正 v2.9.162 的现象描述）

同一条篡改（#51 · 13 字段 `user_logout` · `fields=15`）· 5 种列清单 · 各 10 轮：

| 列清单 | 10 轮里看到的 `sha_code` |
|:---|:---|
| **`select *`（全列）** | **2 字节 `36 55`（字符 `"6U"`）×10** |
| 3 列（time / sha / verify） | 75 字节 JSON 片段 ×9 · 回落 `'null'` ×1 |
| 4 列（+ `type`） | 75 字节 ×10 |
| 9 列（+长度 / 用户名） | 75 字节 ×6 · **80 字节** ×3 · 回落 ×1 |
| 只 `sha` 一列 | **2 字节 `36 55`** ×9 · 回落 ×1 |

三点：
1. **`select *` 给的是最短的那一种**（`65`，正是 4 字节长度前缀的值），看起来像"字段天生的垃圾"；
   3 / 4 列给的 75 字节 JSON 片段一眼能看出是"别人的查询残留"。**同一篡改，证据价值差一个量级。**
2. 9 列出现 **75 与 80 两种长度**（同一形状、同一记录，不同轮次）⇒ 不只是"出不出现"不确定（V-989），**"多长"也不确定**。
3. v2.9.162 记的「加一列之后伪造不再出现」**是被短采样骗了**：加列后它变成 `65` / 变长，并没有消失。

### 28.5 现场判据：按「类型」核对，不按「值长得怪不怪」（零误报已验）

健康基线（`0_adt` 105 条）按类型统计：`login_success` 52 条**全部** 64 hex + `true`；
`user_logout` 52 条**全部** `'null'`（长度 4）+ NULL；`internal_event` 1 条 64 hex + `true`。

```sql
select type, count(*) from pg_query_audit($$begin$$,$$end$$)
 where (type <> 'user_logout'
        and (sha_code is null or length(sha_code) <> 64 or verify_result is not true))
    or (type =  'user_logout' and coalesce(length(sha_code), -1) <> 4)
 group by type;
```
健康库返回 **0 行**；`len` 减 1 的降级**必然命中**（`login_success` + `'null'`）。
配合 V-989：**同窗口连查 ≥3 次**再定性。

**边界**：全部在封存件上做、每次整文件写回、末态 `md5` 逐位复原；只测 #104（登录）与 #51（登出）两条记录；
`len` 只测到 −70；**活动件上同样操作未测**；会话形态只对比了"同会话 / 分连接"两种；
`select *` 的 2 字节值为什么恰好是它，**只有观测、没有机制解释**（下一节把它量到了字节级）。

## §29 ★★★★★ 脏值不是"别人的数据"：`select *` 恒给 2 字节 `36 55`，与哪条记录无关（2026-11-03 实测 · V-994~V-997）

**做法**：`_og147_origin.py` —— 改 `fields`/`len` 后取样，抓到 `sha_code` 的**原始字节**，
再在整份审计文件里搜这段字节落在哪里（能搜到＝文件内容，搜不到＝内存）。

### 29.1 V-994 · `select *` 的脏值恒为 2 字节 `36 55`（`"6U"`），换记录不变、换连接不变

| 对象 | 形状 | 观测 |
|:---|:---|:---|
| #51（13 字段 `user_logout`，`len=189`）| `select *` | **`36 55`（2 B）×5 轮** |
| #53（同格式，另一条）| `select *` | **`36 55`（2 B）×2 轮** |
| #51 | 3 列（time/sha/verify）| 75 字节 JSON 片段 |
| #51 | 4 列（+`type`）| 75 字节 JSON 片段 |

每轮都是**新连接**（预热与取样分两次调用）⇒ 跨连接稳定。
**在整份文件里搜不到 `36 55` 这 2 字节** ⇒ 它不是任何一条记录的内容，也不是邻记录的字节。

⇒ **同一条篡改，`select *` 与窄列读到的是两种完全不同的东西，而"值本身"根本不含数据信息**。
所以判据只能用**长度 / 形态**，不能用"看起来像什么"。

### 29.2 V-995 · 它跟"重量级预热"无关 —— 收窄 V-982 的适用范围

把预热从 `select *` + `json_agg`（大输出）换成 `select 1`：

| 形状 | 有预热 | 无预热（`select 1`） |
|:---|:---|:---|
| `select *` | `36 55` 5/5 | **`36 55` 2/3** |
| 3 列 | 75 字节 3/3 | 75 字节 **1/3**，其余 2 轮正常 |

⇒ **75 字节 JSON 片段确实是"上一条查询的输出"（V-982 成立）**；
但 **`select *` 的 2 字节不是** —— 它在该路径上自出现，与预热内容无关。
**两条路径要分开写，不能一句"伪造值＝上一条查询的残留"通吃。**

### 29.3 V-996 · 同一个 `len −68`，两种记录格式后果完全不同

| 记录格式 | 改法 | 后果 |
|:---|:---|:---|
| 15 字段（`login_success`，`len=284`）| `len −68` | **该条还在**，校验值变空串（V-991）|
| 13 字段（`user_logout`，`len=189`）| `len −68` | **该条起读不出来**：4 行窗口只剩 **2 行**（前两条）|

⇒ **"改法 → 后果"没有统一答案**，要看该记录尾部有没有那个 69 字节的校验值字段。
13 字段记录尾部是端口字段（`06 00 00 00 35 36 34 32 38 00`），减 68 直接把字段边界切断到无法解析。

### 29.4 V-997 · `fields` 改大在 `select *` 下也是两种结局：出脏值 / 整条没了

| 对象 | 改法 | `select *` 观测 |
|:---|:---|:---|
| #51（13 字段）| `fields=15` | 4 行，**每轮都有 1 个异常值**（10/10 + 5/5）|
| #104（15 字段）| `fields=17` | **0 行**（该条与其后记录一起消失）|

⇒ **"看不见脏值"有两种含义**：看到一段怪值（改大一档）/ 那条记录干脆不在了（改大两档以上）。
现场必须记录**窗口应有几行、实际几行**。

### 29.5 一条订正（订正自己）

v2.9.164 把 `select *` 的 2 字节写成「`65`（`36 35`）」——**十六进制抄错了**：
实际是 **`36 55`**（字符 `"6U"`），不是 `36 35`（那才是字符 `"65"`）。
`0x36`=`'6'`、`0x55`=`'U'`，肉眼把 `55` 读成了 `35`。
**结论不变**（`select *` 给的是 2 字节、证据价值最低），但**值写错了**，这一版按字节改正。

## §30 ★★★★★ 活动件上同一个改动，后果与封存件**相反**（2026-11-03 实测 · V-998~V-1001）

**背景**：v2.9.163~165 的结论全在**封存件**上得出（`0_adt` 已停止写入）。现场绝大多数是**活动件**，
而活动件有后台在写 —— 同一个改动在两者上的后果可能完全不同。本轮为此**新建一台可丢弃的实例**
（openEuler 24.03 + openGauss 6.0.6 极简安装，默认即 `audit_data_format=binary`），专门拿活动件做实验。

### 30.1 V-998 · `len −1` 与 `fields 13→16`：活动件都**清空重建**，记录从 17 条掉到 3 条

取样口径：一条 SQL 给五类计数（总数 / 64hex / 字符串 `null` / SQL NULL / 其它），连查 3 次，每步同时记文件字节数与 `md5`。

| 用例 | 基线 | 写入篡改后（未查询） | 第 1 次查询后 | 第 2 次 | 第 3 次 |
|:---|:---|:---|:---|:---|:---|
| `len −1`（15 字段登录，#14） | 3,699 B / 16 条 | **3,699 B（未变）** | **0 B（`d41d8cd9…`）** | 914 B | 1,381 B |
| `fields 13→16`（13 字段登出，#17） | 5,124 B / 22 条 | **5,124 B（未变）** | **0 B** | 914 B | 1,381 B |

两例的**记录数**：17 → **3**、25 → **3**。不是"值变了"，是**历史记录被丢弃、文件重建**。

⇒ **与封存件相反**：封存件上 `len −1` 是"静默降级"（`sha` 变 `'null'`、其余列一字未变、文件不变，V-990）；
活动件上同一个 `len −1` 是"**文件清空、记录丢失**"。
**V-990 的按类型核对判据只适用于封存件** —— 活动件上根本走不到"读值"那一步。

### 30.2 V-999 · 触发点是「读」，不是「写」

两例都在**写完篡改后文件大小不变**（3,699 B / 5,124 B），**第一次查询之后**才变 0 B。
这与 V-971（`fields` 改大 ⇒ 活动件 0 B、"清空在读完之后"）一致：本轮是**独立复现**，
并补上一条：**`len` 与 `fields` 在这一点上同效**，不是 `fields` 特有。

### 30.3 V-1000 · 对照组：写回**完全相同的字节**不会触发重建

| 阶段 | 文件 | 计数 |
|:---|:---|:---|
| 基线 | 6,525 B | 31 总 |
| 写入（内容一字未改） | 6,525 B | —— |
| 3 次查询后 | **6,992 → 7,459 → 7,926 B（一路增长）** | 29 / 31 / 33 |

没有 0 B、没有重建 ⇒ **清空不是"外部写过这个文件"造成的，而是"头部字段真的变了"造成的**。
⇒ 现场看到"活动件忽然 0 B / 记录骤降"，**这是被人改过头部字段的强信号**，不是备份、压缩或采集器的正常行为。

### 30.4 判据（活动件版）与现场顺序

| 现象 | 说明 |
|:---|:---|
| 文件 0 B，或骤降到几百字节 | 头部字段被改过，**且已经有人查过一次**（查询触发重建） |
| 记录数骤降（17 → 3） | 同上；重建只保留重建后新写入的记录 |
| **文件大小不变、内容读不出** | 更像**封存件**被改（活动件会自毁，不会只截断） |

**顺序**：怀疑活动件被动过时，**先 `cp -a` 整个 `pg_audit` 目录，再查询** —— 否则一次查询就把现场冲掉
（与 V-973「查询本身就是销毁动作」同源，本版给出的是"直接清空"这一更强形态）。

**边界**：本版只测 `len −1` 与 `fields 13→16` 两种改动、一条实例；重建后记录数的具体值随查询次数变化，
**不是固定值**（本版三次查询分别看到 17 / 3 / 5）；未测"重建是否留下 `pg_log` 痕迹"（下一版）。

## §31 ★★★★★ 活动件的分界是「解析成败」；而 `pg_log` 记着重启次数（2026-11-03 实测 · V-1002~V-1004）

上一版（§30）证明活动件被改会**清空重建**。这一版把**边界**量出来：不是所有头部改动都会毁文件。

### 31.1 V-1002 · 分界是"解析成败"，不是"改大改小"

| 用例 | 基线（大小/记录） | 3 次查询后 | `corrupted` 增量 | 判定 |
|:---|:---|:---|:---:|:---|
| `mtime`（只动时间） | 32,858 B / 138 | 34,259 B / 144 | **+0** | 正常增长 |
| `fields 13→12` | 34,726 B / 146 | 36,127 B / 152 | **+0** | 正常增长 |
| `fields 15→13` | 36,594 B / 154 | 37,995 B / 160 | **+0** | 正常增长 |
| `len −68` | 38,462 B / 162 | **1,381 B / 6** | **+1** | **清空重建** |
| `len −1` | 1,848 B / 8 | **1,381 B / 6** | **+1** | **清空重建** |

- **`fields` 改小 ⇒ 结构仍完整**：只是少读几个字段，后台继续正常追加（34.7K→36.1K、36.6K→38.0K）；
- **`len` 改小 ⇒ 边界与下一条错位 ⇒ 解析失败** ⇒ 整份文件判定损坏 ⇒ 清空重建（38.5K→1.4K）。

⇒ 与 v2.9.160 在**封存件**上的「分界是解析成败」一致；活动件是同一个分界，后果从"截断"升级为"清空重建"。

### 31.2 V-1003 · `pg_log` 的 `audit file num 0 is corrupted.` ＝ 重建次数（文件被清空后唯一的残留）

四行日志、四个时间点，与四次重建一一对应：

```
16:38:32 WARNING:  audit file num 0 is corrupted.   ← §30 用例1（len −1）
16:38:53 WARNING:  audit file num 0 is corrupted.   ← §30 用例2（fields 16）
17:06:04 WARNING:  audit file num 0 is corrupted.   ← 本轮 len −68
17:06:05 WARNING:  audit file num 0 is corrupted.   ← 本轮 len −1
```

每次重建还配套两行：`LOG: invalid data in audit file "<绝对路径>"` 与 `WARNING: invalid data in audit file fnum 0`。

**这条的三点价值**：
1. 活动件被改后**文件本身被清空**，现场看不到被改的痕迹 —— 这行是唯一还能回答"它原来被动过"的证据；
2. **带绝对路径与秒级时间**，可与文件 mtime、查询时间对齐；
3. 三档对照（`mtime` / `fields 13→12` / `fields 15→13`）增量全 **+0** ⇒ 它不是"文件被碰过"的泛化告警，
   而是**"结构真的坏了"**的判据。

⇒ 现场必须**把 `pg_log` 一起保全**（默认 `$GAUSSHOME/data/single_node/pg_log/`）。

### 31.3 V-1004 · 只改 `mtime` 不触发重建（与 §30 的 `tamper=none` 互补）

只 `os.utime()`：大小与 md5 **完全不变**，3 次查询后正常增长到 34,259 B / 144 条，`corrupted` **+0**。

与 §30.3（原样写回相同字节、也不重建）合起来，触发条件被收紧到：
**"内容里的头部字段变了"，而不是"文件被动过"**。
⇒ 现场用 `mtime` 变化当作"审计文件被改过"的判据是**不成立的**（备份、`cp -a`、`touch` 都会改它）。

### 31.4 判据（本版修订）

| 现象 | 含义 | 先查什么 |
|:---|:---|:---|
| 活动件 0 B / 骤降 / 记录骤降 | 头部被改**且解析失败** | ① `pg_log` 有无 `is corrupted` ② 能否对上时间 |
| 活动件大小正常、条数正常，但列错位/少字段 | 头部被改**但解析成功**（`fields` 改小） | 抽查 `username`/`object_name`/`detail_info` 三列 |
| 只有 `mtime` 变了 | **不能**判定被改 | 只能证明"被拷过/被碰过" |

**边界**：单实例五档；`fields` 只测 12/13/16；活动件 `len` 改大未测；重建后条数随查询次数变化（本版 6~8 条）。

## §32 ★★★★★ 「封存件的结论」在活动件上会翻车的清单（2026-11-03 实测 · V-1006~V-1008）

§28~§29 的判据全在封存件上得出。§30~§31 已经证明一处翻车（`len −1`：静默降级 vs 清空重建）。
这一版把剩下的补上，并给出**总表**。

### 32.1 V-1006 · `len` **改大**在活动件上也触发重建（封存件上 `+1` 无害）

| 档 | 文件（写入后） | 查询后 | `corrupted` |
|:---|:---|:---|:---:|
| 基线 | 135,010 B / 564 条 | —— | —— |
| `len +1` | 135,477 B / 565 条 | **914 B / 4 条** | **+1** |
| `len +10` | 914 B / 3 条 | 914 B / 4 条 | **+1** |
| `len +100` | 914 B / 3 条 | 914 B / 4 条 | **+1** |

封存件上 `len +1` 是"完全无害"（V-983，校验值仍是 64 hex + `true`）；活动件上**加 1 字节也整份重建**。
⇒ **"改大危险还是改小危险"这个问题在活动件上不成立** —— 只要声明长度与记录实际长度不符，
解析就会失败，后果一律是清空重建。

### 32.2 V-1007 · `pg_log` 是「三行一组、只到文件号」，能计数但不能定位记录

每次重建都成组出现（同一毫秒内）：

```
LOG:      invalid data in audit file "/opt/og2/server/data/single_node/pg_audit/0_adt"
WARNING:  audit file num 0 is corrupted.
WARNING:  invalid data in audit file fnum 0        ← 这一行来自后台线程（[unknown] 用户、无 pid）
```

三条判据：
1. **粒度只到"文件号"**（`num 0` / `fnum 0`），**不含记录号、不含偏移** ⇒ 能回答"哪个文件坏了、坏了几次"，
   **不能回答"哪一条被改"**；定位记录只能靠封存副本逐条比对。
2. **三行算一次**：按 `is corrupted` 计数不会重复，按"invaild data"计会**双倍**（LOG 一行 + 后台线程一行）。
3. 第三行是 `[unknown]` 用户、无 pid ⇒ 说明**重建动作发生在后台线程**，不是执行查询的那个后端。

### 32.3 V-1008 · 总表：哪些结论只在封存件成立

| 改法 | 封存件（§28~§29） | 活动件（§30~§32） | 一致？ |
|:---|:---|:---|:---:|
| `len −1`（降级 65 档） | 静默降级：`sha`→`'null'`、13 列不变、文件不变 | **0 B 重建**、记录 17→3 | ✗ |
| `len −68` | 空串（−66~−68 三档） | **0 B 重建** | ✗ |
| `len +1` | **完全无害**（64 hex + `true`） | **0 B 重建** | ✗ |
| `fields` 13→15 | 伪造 75 字节 JSON 片段 | **0 B 重建** | ✗ |
| `fields` 13→16 | 该条与后续一起消失 | **0 B 重建** | ✗（现象不同，都"没了"）|
| `fields` 15→13 / 13→12 | 少读/错位，文件不动 | **文件不动**（§31） | ✓ |
| 只改 `mtime` | 不适用 | **不触发**（§31） | —— |

⇒ **唯一的共同点**：**解析成功就不毁文件，解析失败就毁**。
⇒ 现场判据必须两套：**封存件看值形态，活动件看文件与 `pg_log`**。

**边界**：活动件部分来自单实例、`len` 三档（+1/+10/+100）+ §31 的 −1/−68；`fields` 改大只测 13→15/16。

## §33 ★★★★ 活动件上 `fields` 改小：**值右错一格**，而文件与条数一动不动（2026-11-03 实测 · V-1009~V-1010）

§31 说 `fields` 改小"解析成功、文件不动"，但没量到**列变成什么样**。这一版把它量出来了。

**做法**：把活动件里**全部 45 条 13 字段记录**一起改成 12（避免"改的那条不在窗口里"），
然后在**安静窗口**（现在-12 分钟起 30 秒，查询不会污染）里对比同一行的 9 列。

### 33.1 V-1009 · 逐列对照：值右错一格、最左列空出

| 列 | 改前 | 改后（`fields` 13→12） |
|:---|:---|:---|
| `type` | `user_logout` | `user_logout`（**不变**） |
| `username` | `omm` | **`10`**（← 原 `userid`） |
| `object_name` | `postgres` | **`gs_clean@::1`**（← 原 `client_conninfo`） |
| `detail_info` | `logout db(postgres) success` | **`postgres`**（← 原 `database`） |
| `thread_id` | `140599674533568@8470…` | **`sgnode`**（← 原 `node_name`） |
| `local_port` | `15400` | **`140599674533568@847020480803909`**（← 原 `thread_id`） |
| `remote_port` | `46056` | **`15400`**（← 原 `local_port`） |
| `len(sha)` | `4`（`'null'`） | `4`（**不变**） |
| `verify` | NULL | NULL（**不变**） |

⇒ **与封存件上的 V-979 完全一致**："值右错一格、最左列空出"，前 3 列（时间/类型/结果）不动。

### 33.2 V-1010 · 这种改法**不重建、条数不变**，只有列错位能证明它

| 指标 | 改前 | 改后 |
|:---|:---|:---|
| 文件大小 | 20,792 B | 21,259 B（**正常增长**） |
| 窗口行数 | 4 行 | **4 行（不变）** |
| `corrupted` 增量 | —— | **+0** |
| 记录类型 | `user_logout` | `user_logout`（不变） |

⇒ **"文件健康 + 条数对得上 + 类型没变"三样全过**，唯一线索是**列的内容对不上**。
这与 §30~§32 那些"一眼就看出文件没了"的改法相反：**它是最容易被当成"本来就长这样"的一档**。

**现场动作**：抽查 `username` / `object_name` / `detail_info` 三列 —— 正常值应是 `omm` / `postgres` / 一句动作描述；
出现 `10` / `gs_clean@::1` / `postgres` 这种"错位特征"即被改过。

**边界**：单实例；只测 13→12（15→13 只丢尾部两列，前面不动）；批量改动 45 条，未测"只改一条"是否同样表现（§31 已证不重建）。

## §34 ★★★★★ 中间档不是单调的，而主备上的审计**根本不在同一份文件里**（2026-11-03 实测 · V-1011~V-1015）

§30~§33 都在单机、单文件上做。这一节补两块：**同一条记录改不同档位**，以及**一主一备**。

### 34.1 `fields` 改小到 13 / 12：不重建，但校验值「降级」

把全部 15 字段记录一次改成 13 或 12（避免「改的那条不在窗口里」），安静窗口逐列对比：

| 改动 | 文件 | 窗口 | `corrupted` | `sha` 长度 | `verify` |
|:---|:---|:---|:---:|:---|:---|
| 15→13（108 条）| 51,549 B 不变 | 4 行不变 | +0 | 64 → **4** | `true` → **NULL** |
| 15→12（116 条）| 55,132 B 不变 | 1 行 | +0 | 64 → **4** | `true` → **NULL** |

七列（`type`/`username`/`object_name`/`detail_info`/`thread_id`/`local_port`/`remote_port`）**一字未变**。

⇒ **这是「降级」的第二个入口**（第一个是 §28.1 的 `len` 减 1 字节），终点一样：
`sha='null'` + `verify=NULL`，与真登出记录**一模一样**。
而且它**文件不变、条数不变、不重建、`pg_log` 无行** —— 比 §30~§32 那些「文件没了」的改法**更安静**。

**订正**：§33 的边界写「15→13 只丢尾部两列，前面不动」。丢列是对的，但**丢掉的正是校验值那两列**，
后果是「校验值消失」而不是「少两列显示」。

### 34.2 中间档**不是单调的**

| 改动 | 差几格 | 文件 | 窗口 | `corrupted` | 结论 |
|:---|:---:|:---|:---|:---:|:---|
| **15→14** | −1 | **447 B** | **0 行** | **+1** | 重建 |
| 15→13 | −2 | 51,549 B 不变 | 4 行 | +0 | 降级 |
| 15→12 | −3 | 55,132 B 不变 | 1 行 | +0 | 降级 |
| 13→12 | −1 | 20,792→21,259 B | 4 行 | +0 | 值右错一格 |
| **13→11** | −2 | **0 B** | **0 行** | **+1** | 重建 |

**「减一格」比「减两格」更致命**：15 字段记录减到 14 就整份重建，减到 13 反而只是降级。
两种记录格式的「坏档位」也不重合（15 格式坏在 14，13 格式坏在 11）。

⇒ **不能用「改了多少」预测后果**，只能实测「这一档还能不能解析」（§31 的分界结论在中间档上依然成立，
但档位分布**不是单调的**）。现场任何「改小一点没事」的判断都是猜的。

### 34.3 `pg_log` 的重建痕迹：轮转与重启都不丢

| 日志文件 | 大小 | `is corrupted` | `invalid data in audit file` |
|:---|---:|---:|---:|
| `postgresql-2026-11-03_163648.log`（重启前）| 290,681 B | **7** | **14** |
| `postgresql-2026-11-03_195919.log`（重启后）| 27,929 B | 0 | 0 |

- **轮转不清、重启不清**：旧文件原样保留，新文件从 0 开始 ⇒ 痕迹跟着「当时那个日志文件」走。
- **`invalid` 恒为 `corrupted` 的 2 倍**（14 = 2×7）⇒ 判重建次数**只认 `is corrupted`**。
- **寿命**：`log_truncate_on_rotation=off`（旧日志永不自动覆盖）、`log_rotation_age=1440`（1 天）、
  `log_rotation_size=20480`（20 MB）；而 `audit_file_remain_time=90`（**90 小时**后审计记录自删）
  ⇒ **审计记录先消失，重建痕迹留得更久**。
- **反过来用**：审计记录已过期（>90 h）而 `pg_log` 还在时，
  `is corrupted` 是**唯一还能证明「这台机器上曾有审计文件被清空」的东西**。

### 34.4 主备：审计**不走流复制**

`.178`（openEuler）主、`.134`（麒麟）备，`gs_basebackup` 建备库，`pg_stat_replication` 为 `Streaming | Sync`。
只改主库、用 `stat`（不产生审计）对照：

| 时刻 | 主库 `0_adt` | 备库 `0_adt` |
|:---|---:|---:|
| 基线 | 57,491 B | 55,600 B |
| 主库 3 次查询后 | **58,892 B** | **55,600 B** |
| 增量 | **+1,401 B** | **+0 B** |

数据复制是好的（`t170` 两行在备库查得到），**审计文件一个字节都没过去**。

### 34.5 备库的审计是「冻结快照」，而且**不报错**

| | 最早 | 最晚 | 条数 |
|:---|:---|:---|---:|
| 主库 | 19:25:57 | **20:10:07** | **256** |
| 备库 | 19:25:57 | **20:10:04** | **238** |

- **起点一致**：`gs_basebackup` 把主库的 `pg_audit` **整份拷过去了**（`0_adt` 52,954 B、
  `index_table_new` 16,777,456 B）⇒ 备库上「有历史、能查、看着完整」。
- **终点冻结**：之后主库新增的 18 条永远到不了备库。
- **最危险的地方**：`pg_query_audit` 照常返回、不告警 ⇒ 在备库上取证会得到
  **「前 238 条真、最近 18 条缺」**的结果，而调查者会以为「最近没有异常」。

**现场动作**：① 先问「你在哪台机器上查」；② 比「备库最晚时间 vs 主库最晚时间」，差值就是丢掉的那段；
③ 有主库访问权时**一律以主库为准**，备库结果只作旁证。

### 34.6 勘误（交付文档，包内无误）

v2.9.169 的**上传说明与发布记录**把「判据索引」写成 **1,439 条**，实际为 **1,441 条**
（＝V 1001 + A 440）。错因：按「上一版 1,437 + 新增 2 条 V」计算，**漏了同时新增的 2 条 A**。
`judgment-index.md` 的统计行由脚本生成、**包内一直是 1,441**，错的只是两份手写交付文档；
因 169 已打 tag（C10 要求 tag==HEAD、树干净），按 164→165 的做法**在新版勘误、不动旧 tag**。
纪律：**索引条数是 V+A 之和**，交付文档里的计数必须与包内统计行逐字对一遍再落笔。


## §35 ★★★★★ 坏档位不是周期；而 failover 之后**只有提升方知道自己被提升了**（2026-11-03 实测 · V-1016~V-1018）

§34 答了"改小也危险"和"审计不随复制走"。这一节把**坏档位扫全**，并把**切换到写不了**这一段补上。

### 35.1 15 字段记录的坏档位：只有 13 / 12 安全

| `fields` | 差几格 | 查询后文件 | 窗口 | `corrupted` | 结论 |
|:---|:---:|:---|:---|:---:|:---|
| **14** | −1 | **447 B** | **0 行** | +1 | 重建 |
| 13 | −2 | 51,549 B 不变 | 4 行 | +0 | 降级 |
| 12 | −3 | 55,132 B 不变 | 1 行 | +0 | 降级 |
| **11** | −4 | **0 B** | **0 行** | +1 | 重建 |
| **10** | −5 | **0 B** | **0 行** | +1 | 重建 |
| **9** | −6 | **447 B** | **0 行** | +1 | 重建 |

**不是周期**：如果是每 3 格一个坏档，13/12 之后 11 该是好的，但 11 毁、10 毁、9 毁。
能解析的只有 **13 与 12** —— 恰好把尾部那个 69 字节的校验值字段**整体剔除**的两档。

**现场不能试**：试错的那一次就把文件清零了（§30）。要判断档位，只能拿备份副本做。

### 35.2 failover 的审计足迹：只有提升方留痕

| | 新主库（原备库）| 原主库 |
|:---|:---|:---|
| `system_switch` | **1 条**：`the standby do failover success,now it is primary!`（20:20:17）| **0 条** |
| 总条数 | 274 | **314**（仍在增长）|
| 最晚 | 20:22:48 | 20:23:00 |

- **原主库完全不知道发生过切换**，而且**继续写审计** ⇒ **两份审计互不相交，只查一台必漏**。
- **切换前的历史一条不少**：新主库最早仍是 19:25:57（basebackup 那刻）⇒ **promote 不清空审计文件**。
- `system_switch` 的 `sha` 长度是 **4**（`'null'`）、`verify` 空 —— 与登出记录同形态，
  按类型核对（§28.1）时要知道它**本来就没有校验值**。

### 35.3 failover 之后能读不能写，而状态全绿

| 动作 | 结果 |
|:---|:---|
| `gs_ctl query` | `local_role: Primary` · `db_state: Normal` |
| `select 1` | 正常返回 |
| `insert` / `create table` | **挂住**（15 秒无响应）|

**根因**：`synchronous_standby_names='*'` 要等**所有**备库确认，而 failover 后没有备库连着。
**修法**：`alter system set synchronous_standby_names=''` ＋ **`gs_ctl restart -M primary`**
（`gs_guc reload` 不生效，`show` 仍是 `*`）；重启后 `insert` 立即成功（`count` 2→5）。

**现场含义**：切换后"最近没有新记录"**可能不是没人操作**，而是写被同步复制卡住了 ——
不能把它当成"活动结束"的证据。远程指导时，"改完 reload 一下"是不够的，**必须 restart**。


## §36 ★★★★★ 切换这件事有两层假象：命令说完成、状态说正常（2026-11-03 实测 · V-1019~V-1020）

§35 答了 failover 的痕迹与"切换后写不了"。这一节把**计划内切换**与**主库真挂**补上，
结果是两条连续的假象。

### 36.1 `switchover` 在主库侧执行：报 `completed`，什么都不做

| 执行位置 | 输出 | 角色变化 | 新增 `system_switch` |
|:---|:---|:---|:---|
| **主库侧** | `switchover completed (/home/omm/standby_s1)` | **无**（仍 Primary）| **0 条** |
| **备库侧** | `switchover completed (/opt/og2/standby_s2)` | **本机 Primary、对端 Standby** | **1 条** |

**两处都打 `completed`，只有一处真的切换** —— 而且主库侧那条**不报错**。

审计上的差别：

| | 新主库（原备库）| 原主库（已降备）|
|:---|:---|:---|
| `system_switch` | **2 条**（`…failover success…` 20:20:17 ＋ **`…switchover success…` 20:34:49**）| **1 条**（只有自己当初的 failover）|

- **降级方不留痕**：`system_switch` 只写在「变成主库」的那台 ⇒ **原主库上查不到「我被切换过」**。
- **`detail_info` 能区分 `failover` / `switchover`** ⇒ 能判断是计划内还是强制。
- **switchover 之后写正常**（不同于 §35.3 的 failover 写挂住）—— 因为新主库立刻有备库可等。

### 36.2 主库宕机：备库不自动提升

主库 `gs_ctl stop -m fast` 后等 30 秒：

| 对象 | 观测 |
|:---|:---|
| 备库 `local_role` | **`Standby`**（没变）|
| 备库 `db_state` | **`Need repair`**（从 `Normal` 变化）|
| 备库写 | `ERROR: cannot execute INSERT in a read-only transaction` |

**单主备（非 CM）没有自动故障转移**。业务侧看到的是"写全部失败"，报错还是只读事务，
很容易被读成权限/配置问题，实际是**还停在备库上**。

### 36.3 完整链路（现场按这三段核）

1. 主库宕机 ⇒ 备库 **`Need repair` + 只读**，**不会自己变主**；
2. 人工 `gs_ctl failover` ⇒ 新主库能读，但**写挂住**（`sync_standby_names` 等不到备库）；
3. 清 `sync_standby_names` + `restart` ⇒ 才真正可用。

**所以「我们切换过了」这句话，要按这三步逐段核**：
`db_state` 还是 `Need repair` 就说明**没切**；切过的那台一定有自己的 `system_switch`。


## §37 ★★★★★ 三条"修法与恢复"的实测：参数救不了、`Need repair` 会自己好、强杀不毁文件（2026-11-03 · V-1021~V-1023）

§35~§36 把"切换有多假"讲完了。这一节回答三个现场一定会问的操作问题。

### 37.1 `most_available_sync=on` 救不了"写挂住"

| 步骤 | `most_available_sync` | `sync_standby_names` | 写 |
|:---|:---|:---|:---|
| failover 后（配置文件是 `on`）| **运行时 `off`** | `*` | 挂住 |
| `alter system …=on` + `reload` | **`on`**（`show` 已确认）| `*` | **仍挂住** |

⇒ **只有清空 `synchronous_standby_names`（或 restart）管用**（V-1018 的修法成立）。

**顺带**：`most_available_sync` 在 failover 后运行时是 `off`，而配置文件写着 `on`
⇒ **改完必须 `show` 一遍，配置文件的值不算数**。

### 37.2 `Need repair` 会自己好

| 时刻 | 备库 `local_role` | `db_state` | 主库看到的复制 |
|:---|:---|:---|:---|
| 主库停掉 30 秒 | `Standby` | **`Need repair`** | 空 |
| 主库重启后约 8 秒 | `Standby` | **`Normal`** | **`Streaming`** |

- **不需要 `gs_ctl build`**：主库回来后备库自动重连。
- **`Need repair` 不等于数据不一致**，只表示"现在接不上主库"。
- 现场看到 `Need repair` 就 rebuild 是多余的 —— 先确认主库起来没、网络通没。

### 37.3 强杀不会毁审计文件（这条把"重建"判据洗干净了）

| 指标 | 关闭前 | `-m immediate` 后重启 |
|:---|:---|:---|
| `0_adt` | 96,837 B | **98,823 B** |
| `is corrupted` | **0** | **0** |
| 记录总数 | 409 | **418**（连续）|
| `pg_audit` 目录 | 0_adt / done / index_table_new | **相同** |

★★★★★ **「文件被 0 B 重建」与宕机无关** —— 强杀 + 重启后 `corrupted` 仍是 0、记录接着写。
⇒ **重建只对应「字节被人改过」**。现场若有人说"断电导致审计文件空了"，**与实测不符**。


## §38 ★★★★★ 两份审计怎么合起来看：先分「同源」与「并行」，再谈脑裂（2026-11-03 · V-1024~V-1025）

§34~§37 反复讲"审计不进复制、两台各有一份、只查一台必漏"，但一直没给**合起来看的方法**。
这一节补上，并把一个会误判的坑标出来。

### 38.1 「两侧都有记录」有两种，性质完全相反

| 时段 | 判定 | 两侧条数 | 说明 |
|:---|:---|:---|:---|
| 19:25 ~ 20:32 | **同源重叠** | 339 / 339（完全一致）| 备库由 `gs_basebackup` 生成，**天然带主库那段历史** |
| **20:33 ~ 20:35** | **并行重叠** | 28 / 33 | 两台各写各的 ⇒ **脑裂起点** |
| **20:47 ~ 21:01** | **并行重叠** | 93 / 63 | 脑裂持续 |

**判据**：同一分钟内两侧 `(time, type, username)` 集合**重合度 ≥ 90% ⇒ 同源**；偏低 ⇒ **并行**。

- 把"同源重叠"当脑裂，会把**正常部署**判成故障（备库本来就带着历史）。
- 只有"并行重叠"是硬证据：**同一时刻两台都在对外服务**。

### 38.2 空档要单独解释

实测两段空档：9 分钟与 11 分钟。其中 11 分钟那段正好对应"主库被停"的窗口。

⇒ 空档可能是「真没操作」，也可能是「**写被同步复制卡住**」（§35.3）。判据：
**同一空档内业务侧若有写请求失败，就不是"没人操作"**。

### 38.3 工具

`scripts/merge_standby_audit.py`：两侧 TSV 进 → 分段判定（同源/并行/仅一侧）+ 空档清单 + 重叠提示。纯只读。

用法：
```
\pset tuples_only on
\pset format unaligned
\pset fieldsep '|'
select time::text, type, coalesce(username,'-'), coalesce(left(detail_info,60),'-')
from pg_query_audit('<起>','<止>') order by time;
```
两侧各导一份，然后 `merge_standby_audit.py A.tsv B.tsv --label-a 主库 --label-b 备库`。

### 38.4 顺带：真 `kill -9` 也不毁审计文件

| 指标 | kill 前 | 重启后 |
|:---|:---|:---|
| `0_adt` | 111,229 B | **113,105 B** |
| `is corrupted` | 0 | **0** |
| 记录 | 470 | **478**（连续）|

与 §37.3 的 `-m immediate` 结论一致 ⇒ **无论怎么把进程弄死，审计文件都不会 0 B 重建**
⇒ **重建只能是人改字节**。


## §39 ★★★★ CM 能不能单台装；以及合并前必须对时（2026-11-03 · V-1026~V-1027）

§38 给了合并方法。这一节补两个边界：**CM 的部署约束**，和**时钟偏移会把结论反过来**。

### 39.1 CM 必须每节点一个 cm_server

官方全量包里带 `openGauss-CM-6.0.6`，解压后看模板与校验：

| 证据 | 内容 |
|:---|:---|
| `cluster_config_template.xml` | 每节点都要写 `cmServerListenIp1`（列**所有** cm_server IP）、`cmServerRelation`（列**所有**节点）；其余节点只有 `cmServerPortStandby` |
| `DbClusterInfo.py` | `cms_count != device_count` ⇒ 抛异常「The num of cmServerRelation's hostname is wrong」|

⇒ **CM 靠多节点仲裁**；且 OM 的集群模型是**一节点一实例**，
**同机双实例（主备）在 `cluster.xml` 里表达不出来** ⇒ **单台装不了「管主备」的 CM，要测至少两台**。

代价：CM 只能随集群部署（`gs_preinstall` + `gs_install -X`），**会重装实例并改系统级配置**，
不能在已有实例上"加装"。

**现场判据**：装了 CM 的集群，**每个节点都有 cm_server**；没有 cm_server 的节点就是没装 CM，
此时"主库宕机不会自动切换"（§36.2）成立。

> 本节是**源码与模板判据，未真装一套验证**。"CM 会自动选主"这个行为仍未实测。

### 39.2 合并前必须对时：差 30 秒就能把结论反过来

| 数据 | 判定结果 |
|:---|:---|
| 原始（无偏移）| **19:25~20:32 同源重叠 339 / 339** |
| 该侧**慢 30 秒** | **变成「并行重叠」220 / 224**（以及后续每段都翻）|

同一批数据、只差 30 秒，结论从「正常同源」翻成「全部脑裂」。

**修法（已进工具）**：合并前在 −600~+600 秒内按 5 秒步长扫，取 `(type,user)` 配准命中最大的偏移，
平移后再分段。实测慢 30 秒那份能被自动识别并校正，主体段落恢复为「同源重叠」。

**判读注意**：校正后仍会有**分钟边界碎片**（跨分钟落点的记录）⇒ **看主体段，不要盯单分钟**。

**现场动作**：合并前先对两台的 `date`；偏移量写进报告（它本身也是环境证据）。


## §40 ★★★★★ 装上 CM 之后：自动切换成立，但**被切下来的那台什么都不记**（2026-11-04 实测 · V-1028~V-1035）

> **这一节把 §35~§37 的"切换"结论搬到真正装了 CM 的两节点集群上重做一遍。**
> **★ 本节两条线要分开读**：
> - **取证判据**（1028 / 1030 / 1032 / 1033 / 1034 / 1035）——回答「证据在哪、会被读错成什么」，可直接用于现场结论；
> - **环境前提**（1029 的 16 秒、1031 的 CM 自愈）——回答「集群会怎么动作」，**只用来排除误判，不能当入侵证据**。
>   ★ 尤其 1029：自动 failover 让杀库**不产生可感知中断**，运维台账上**查不到**，别拿它定入侵时间。
> 环境：openEuler 24.03 + openGauss 6.0.6，`ogcm1` / `ogcm2`，
> 集群名 `ogcm2n`，安装目录 `/opt/ogcm`，**每节点一个 `cm_server`（15300）**，1 主 1 备，`audit_data_format=binary`。
> 审计目录按**实例名**分：`/var/log/ogcm/omm/pg_audit/dn_6001` 与 `dn_6002`。

### 40.1 V-1028 · 干净切换：**只有变成主库那台记一条**，降级那台一条都没有

两次对称实验（`cm_ctl switchover` 各耗时 **12 秒**）：

| 次序 | 命令 | 提升方留痕 | 降级方留痕 |
|:---|:---|:---|:---|
| A1 | `10:01:55 switchover -n 2` | ogcm2 `10:01:59 system_switch` · `switchover success,now it is primary!` | ogcm1 **无** |
| A2 | `10:08:33 switchover -n 1` | ogcm1 `10:08:38 system_switch` · `switchover success,now it is primary!` | ogcm2 **无** |
| A3 | `10:16:06 switchover -n 1`（恢复） | ogcm1 `10:16:11 system_switch` · 同上 | ogcm2 **无** |

**判据**：
1. ★★★★★ **和 §35 的单机结论完全一致**：`system_switch` 只写在**被提升**的实例的审计文件里，
   原主库降级**不记任何系统事件**。⇒ 想从审计确认"某次切换发生过"，**只需要看新主那一台**。
2. ★★★★★ **数条数就能重建切换史**：某台的 `system_switch` 条数 = 它历史上被提升的次数；
   全集群的 `system_switch` 条数 = 发生过的切换总次数（含安装期）。
3. ★★ **12 秒只是量级参考，不能当判据**：两次都是 12 秒、宕机一次 16 秒（40.2），但这个数取决于集群配置与负载，
   **换现场就会不同** ⇒ 只能用来判断「审计里那条 `system_switch` 与分析员说的时间点是否落在同一分钟」，
   **绝不能拿"不是 12 秒"去否定一次切换发生过**。

### 40.2 V-1029 · `kill -9` 数据库进程 ⇒ **16 秒自动 failover** ⇒ 杀库**不产生可感知中断**，别拿运维台账定入侵时间（装上 CM 就成立，推翻 V-1020 的适用范围）

```
10:09:08  kill -9 114103          （ogcm1 主库 postmaster.pid 首行）
10:09:24  ogcm2 记 system_switch  （detail_info: the standby do failover success,now it is primary!）
之后      ogcm1 以新 pid 132797 重新拉起，角色变成 Standby，状态 Normal
```

| 项 | 值 |
|:---|:---|
| kill → 新主留痕 | **16 秒** |
| ogcm1 终态 | `P Standby Normal`（新 pid 132797，原 114103） |
| ogcm2 终态 | `S Primary Normal` |
| `cluster_state` | `Normal` |

**判据**：
1. ★★★★★ **V-1020「宕机不自动切」只在"没有 CM 决策层"时成立**；两节点 CM 集群下**主库被强杀会自动 failover**。
   ⇒ 现场问"会不会自动切"，**必须先确认有没有 `cm_server`**（`ps -ef | grep cm_server`，每节点一个才算装了）。
2. ★★★★★ **这不是"原地重启成主库"，而是"备库接管、原主降为备"** —— 用 `cm_ctl query -Cvipd` 看角色互换算实。
3. ★★★★ **强杀后 pid 必变**（114103 → 132797）⇒ `postmaster.pid` 的 pid 变化是"重启过"的硬证据，
   与 `pg_log` 中的 `invalid` 行数互为旁证（§31）。

### 40.3 V-1030 · `detail_info` 是分「人为切换」和「宕机切换」的**唯一字段** ⇒ 只按 `type` 统计会把两者混成一个数

| `detail_info` | 含义 | 本版观测 |
|:---|:---|:---|
| `the standby do switchover success,now it is primary!` | **人为**（`cm_ctl switchover`） | ogcm1 3 次 / ogcm2 1 次 |
| `the standby do failover success,now it is primary!` | **宕机自动** | ogcm2 2 次（安装期 09:55:15 + 本版 10:09:24） |

**判据**：
1. ★★★★★ **`type` 都是 `system_switch`，靠 `detail_info` 区分** ⇒ 只按 `type` 统计会把两种切换混成一个数。
2. ★★★★★ **`failover` 出现即代表"发生过非计划宕机"**，且这条**一定在接管方**；
   ⇒ 现场看到 `failover` 就该去查对方为什么掉（`pg_log`、`dmesg`、CM 日志），而不是查本机。
3. ★★★★ **措辞是从备库视角写的**（"the standby do …"）⇒ 这句话出现在谁的审计里，谁就是当时**刚被提升**的那台。

### 40.4 V-1031 · `kill -9 cm_server` ⇒ **自己爬起来、dn 一动不动** ⇒ 别把「CM 重启过」误报成「主备切过」

```
kill -9 <cm_server pid>  →  进程被重新拉起（新 pid 136887）
                          →  cm_server 角色仍是 Primary
                          →  dn 主备关系不变（与 kill 前完全一致）
```

**判据**：
1. ★★★★★ **CM 的决策层宕机 ≠ 数据库切换**：`cm_agent` 会把 `cm_server` 拉起来，且恢复原角色，`dn` 不受影响。
2. ★★★★★ **两个"宕机"要分开问**：`kill gaussdb` ⇒ **会切**（40.2）；`kill cm_server` ⇒ **不切**。
   现场混淆这两者，会把"CM 进程重启过"误报成"数据库切过"。
3. ★★★★ **`cm_ctl query` 是唯一能同时看两层的命令**：`[CMServer State]` 段与 `[Datanode State]` 段要分别读。

### 40.5 V-1032 · 被杀的那台**连 `system_stop` 都没有** ⇒ 不能靠"有没有 system_stop"判宕机

`kill -9` 之后，ogcm1 侧的系统事件查询**完全为空**（时间窗口 10:08:50~10:14:00）：

| 期望出现的 | 实际 |
|:---|:---|
| `system_stop`（§36 里正常停止会记） | **0 条** |
| 任何 `system_*` | **0 条** |
| `internal_event create a new audit file` | **0 条** |

同时 `0_adt` **没有被截断**：40,787 B（10:02）→ 88,030 B（10:12），**同一个文件续写**，
171 条记录可正常解析（**记录总长＝`len` 字段本身、含 20 B 头** ⇒ `off += len` 即可连续；
★ 本文原写「每条记录后有 203 B 附加块」是**错的**，订正见 §41.1）。

**判据**：
1. ★★★★★ **`kill -9` 来不及写任何东西** ⇒ **"没有 `system_stop`"恰恰是强杀的旁证**，不是"没停过"。
   反过来说：**看到 `system_stop` 说明是正常停止**（`cm_ctl stop` / `gs_ctl stop`）。
   ★★★★★ **本条只在「无 CM」环境成立**（所以装 CM 之前的那批实验才对）。**装了 CM 之后**：
   `cm_ctl stop` / `gs_ctl stop -m fast` / `gs_ctl stop -m immediate` / `kill -9` **四种全部 0 条**，
   这个事件**根本不产生** ⇒ 有无 `system_stop` 在任何方向上都没有判别力。见 **§42 / V-1041**。
2. ★★★★★ **服务重启不重建审计文件**：续写、不截断、不产生 `create a new audit file`
   ⇒ **不能靠"文件新建时间"判断是否重启过**（要看 `postmaster.pid` 的 pid 与 `pg_log`）。
3. ★★★★ **解析器必须按 `len` 走**（`off += len`，`len` 含 20 B 头），否则会像我第一版那样
   按 `20 + len` 多跳 20 B、把 171 条读成 1 条 —— **又是「自检脚本造假零」**。
   ★★ 这里原先写的「按 203 B 附加块跳过」**本身是错的**：203 只是**记录体长度**，
   而且**不是常数**（实测 201 / 203 / 287 都有）⇒ 用固定值跳必然错位。订正见 §41.1。

### 40.6 V-1033 · 两节点审计**完全独立**：真实交集 **0 条**，登录只写被连的那台

**指纹交集**（全窗口 09:55~10:10，用 `时间+type+client_conninfo` 做 key）：

| | 条数 |
|:---|---:|
| ogcm1 / dn_6001 | 247 |
| ogcm2 / dn_6002 | 235 |
| 交集 | **4** ← 全是我自己同时跑两侧导出脚本留下的 `gsql@[local]` |
| **剔除探针后的真实交集** | **0** |

**定向验证**（在新主上打唯一标记）：

```sql
set application_name = 'PROBE_P4_NEWPRI';
```
| 侧 | 命中 |
|:---|---:|
| ogcm1（dn_6001，现为备） | **0 条** |
| ogcm2（dn_6002，现为主） | **1 条** `10:08:15 user_logout PROBE_P4_NEWPRI@[local]` |

**判据**：
1. ★★★★★ **审计文件不参与流复制、也不跨实例拷贝**：登录记录只落在**被连接那台**的本地文件里。
   ⇒ **现场必须两台都收**，少收一台就永久缺掉那台的连接记录，且**没有任何报错**。
2. ★★★★★ **"两份审计对不上"在两节点 CM 下是常态，不是脑裂**：两边本来就该不同。
   §38 的"同源/并行"判据**只适用于"同一实例的两个副本"**，不适用于"两个实例各自的本地文件"。
3. ★★★★ **定向标记（`application_name`）是判"写在哪"的最干净手段**：
   它的值会进 `client_conninfo`，比按时间猜可靠。

### 40.7 V-1034 · 用 `detail_info` 做合并指纹会造出**142 条假交集**（现场最容易犯的错）

第一次用 `时间+type+detail_info` 做 key，得到"交集 142 条，占 64.8% / 69.3%"，
按 §38 的 ≥90% 判据像是"部分同源"，实际**全是假的**：

```
detail_info 恒为：login db(postgres) success,the current user is:omm, SSL=off
```

两侧的 `cm_agent` 各自连**本机**（`.180` vs `.178`），**每秒级心跳**，每次连接/断开的 `detail_info`
一字不差 ⇒ 只要秒相同就撞成"同一条"。

**判据**：
1. ★★★★★ **`detail_info` 是模板文本，不是指纹**：登录/登出的 detail 对所有连接都一样。
   做合并必须带**来源**（`client_conninfo`）或 `thread_id`。
2. ★★★★★ **`cm_agent` 心跳占审计 60~65%**（本版全窗口：149/247 = 60.3%、153/235 = 65.1%）
   ⇒ **不剔除心跳，任何按时间的统计都会被平滑成"两台差不多"**。
3. ★★★★ **假交集的方向是"高估同源"** ⇒ 会把真正的并行/脑裂判成正常，**比假并行更危险**。

### 40.8 V-1035 · 备库**只写心跳、不写业务**（修正 V-1015「备库是冻结快照」的绝对化表述）

ogcm2 在 `09:56:30~10:01:55` 期间**是备库**，却有 64 条记录。来源构成：

| 侧 | 角色 | cm_agent | gs_clean | gsql（业务） | 合计 |
|:---|:---|---:|---:|---:|---:|
| ogcm1 | **主** | 64 | 24 | 12 | 100 |
| ogcm2 | **备** | **64** | **0** | **0** | **64** |

**判据**：
1. ★★★★★ **备库不是"不写审计"，是"没有业务可写"**：用户连接全部收在主库，备库只被 `cm_agent` 探测。
   ⇒ 与 §34 的"备库 +0 字节"不矛盾 —— 那次备库连心跳都没有。
2. ★★★★★ **心跳是常数项**（两侧各 32 登入 + 32 登出 / 5.4 分钟 ≈ 每 10 秒一次）
   ⇒ 做差/做交集时它会**等量抵消**，这也解释了为什么"看起来备库没长"。
3. ★★★★ **现场找"有人连过备库"**：备库审计里出现**非 `cm_agent` 的 `client_conninfo`** 就是一条线索
   （本版 ogcm2 上出现过 `gs_rewind@ogcm1` 6 条、`gs_ctl@ogcm1` 1 条，都是切换时从对端来的）。

**边界**：只测了 1 主 1 备、`switchover` 与 `kill -9 postmaster` 两种切换；
**未测**：`cm_ctl stop/start` 整集群、双 `cm_server` 同时杀、网络分区（`iptables` 断）、
三节点以上、`most_available_sync` 下的写挂住（§37 结论未在本集群复核）。


## §41 ★★★★★ 「断电」还是「被人杀」：审计文件**不区分**，只有机器层能区分（2026-11-04 实测 · V-1036~V-1040）

> **这一节回答一个现场常被跳过的追问**：运维说「机器断电了」，或者反过来，你想证明「这不是断电，是有人动了手」。
> 结论先说：**审计文件本身一字节都不会告诉你**；能区分的是**机器层证据**，而且最容易看的两个地方都是假的。

**实验设计**（两节点 CM 集群，同一份 `0_adt` 二进制审计）：

| 组 | 手段 | 是否重启机器 |
|:---|:---|:---|
| A | `kill -9` DN 主进程（PID 132797 → 194801 → 198829） | 否 |
| B | `echo b > /proc/sysrq-trigger`（**不 sync**，等价断电） | 是，2 次 |
| C（对照） | `reboot`（正常关机） | 是，1 次 |

### 41.1 V-1036 · 记录总长＝`len` 字段**本身**（含 20 B 头）——「203 B 附加块」是错的

**判据**：从文件头按 `off += len` 走，实测连续无断点：

```
383577 → 383800 → 384107 → 384330 → 384637 → 384860
         (len=223)  (len=307)  (len=223)  (len=307)  (len=223)
末条 end == size（384860）✅
```

**订正**：本文 §40.5 与 FV V-1032 原先写「每条记录后还有 203 B 附加块，解析器须按此跳过」——
**这个说法是错的**。`len` 已经包含 20 B 头，**203 只是记录体长度**（`223 − 20`），
而且**不是常数**（实测 **201 / 203 / 287** 都有）。

**为什么当年会看错**：按 `20 + len` 解析时每次多跳 20 B，第一跳之后就落不到下一条 `AU` 上；
当时的解析器靠「向后找下一个 `AU`」兜底救回来了，于是把兜底步长（恰好约 203）当成了固定附加块。

| 现场看到 | 会误判成 | 实际是 | 所以应该 |
|:---|:---|:---|:---|
| 按 `20 + len` 解析，第一条之后就断，条数远少于预期 | 文件损坏 / 被篡改 / 被截断 | 跳多了 20 B，结构没坏 | 改用 `off += len`，**不要用固定附加块长度** |

### 41.2 V-1037 · 断电**不在审计文件里留痕**：断电前后**一字节不差**

| 时点 | `dn_6002/0_adt` | 末条 |
|:---|---:|:---|
| 断电前 11:22:53 | **319,677 B**（mtime 11:22:52） | `off=319454, len=223, end==size` ✅ |
| 断电前 11:22:56（再确认） | **319,677 B**（mtime 未变） | 同上 ✅ |
| 断电后重启、DN 尚未拉起 | **319,677 B**（mtime 仍 11:22:52） | —— |

**对照组（`kill -9`）**：kill 后 +1s，size **386,900 B 不变**，末条 `end == size` ✅（DN 已死、文件静止）。

**判据**：
1. ★★★★★ **断电与强杀都不在审计文件里留任何形态**：大小不变、mtime 不变、末条完整、无零填充。
2. ★★★★★ **反过来同样重要**：看到「审计文件尾部完整、大小正常」**不能**证明
   「机器没断过电」，**也不能**证明「数据库是正常退出」。
   ⇒ 现场若有人拿「审计文件是好的」来反驳「断电」，这条反驳不成立。
3. ★★★★ 原因：审计写入是**同步落盘**的（每条写完即落盘），page cache 里没有待写数据可丢
   ⇒ 「断电会把最后几条冲掉」这个直觉在这里不成立。

### 41.3 V-1038 · 判断「断电」看**关机序列的有无**，不是看日志是否完整

`/var/log/messages` 全文对照：

| 事件 | 有没有关机序列 |
|:---|:---|
| 正常 `reboot`（11:26:07） | ✅ `reboot[4731]: [reboot] called by PID 1` → `systemd-logind: The system will reboot now!` → `System is rebooting.` → 逐个 `Stopped target …` |
| 断电 1（11:18） | ❌ **一条都没有** |
| 断电 2（11:23） | ❌ **一条都没有**；最后一条是 `11:22:44 sshd`（我们自己那个会话断开），下一条直接是 `11:23:27` 重启后的记录 |

**全文统计**：`The system will reboot now` / `System is rebooting` 在 38,000+ 行里**只出现 2 次**，都在 11:26:07。

| 现场看到 | 会误判成 | 实际是 | 所以应该 |
|:---|:---|:---|:---|
| 某次重启前没有任何关机日志 | 日志被人删了 / 被清过 / 留存被调小 | 断电时关机序列**根本没写进磁盘** | 先看**有没有**关机序列，再谈日志完整不完整 |

**★ 一个必须排除的假线索**：`Starting/Finished Crash recovery kernel arming` **三次重启都有**
（包括正常 `reboot`）—— 它是 kdump 服务每次启动都跑，**不是断电标志**。

### 41.4 V-1039 · `journalctl --list-boots` 只有一条是**假零**；`pg_log` 文件数只说明「数据库重启过」

**两个方向的误读，都在同一台机器上验证过：**

| 证据 | 实测 | 会误判成 | 实际含义 |
|:---|:---|:---|:---|
| `journalctl --list-boots` | **只有 1 条**（当前 boot） | 「这机器从没重启过」**假零** | `/var/log/journal` **不存在** ⇒ journal 不持久化（只在 `/run`），**重启即清空** |
| `pg_log` 文件数 | ogcm1 **9 个**（只 kill -9，机器**没**重启）；ogcm2 **4 个**（机器重启 3 次） | 「ogcm1 重启得更多」 | 文件数 = **数据库启动次数**，每次 `kill -9` 后拉起都新建一个，与机器重启无关 |

**正确的分工**：
- **机器层面**（断电 / 硬复位）→ `uptime -s`、`last -x reboot`（wtmp 持久化在磁盘，可靠）
- **数据库层面**（进程重启，不论原因）→ `pg_log` 文件名（启动时刻命名）、`postmaster.pid` 的 pid

**实测对照**：ogcm1 `uptime` 停在 `09:12:02`（从未重启）；ogcm2 `uptime` 为 `11:26:21`（重启 3 次），
wtmp 里多出 **11:18 / 11:23 / 11:26** 三条 boot 记录。

> ★★★★★ **现场判据**：journald 不持久化时，「查不到重启历史」= **记录被清空**，
> 不是「没发生」。**重启次数越多，看起来越干净** —— 这是最危险的一种假零。

### 41.5 V-1040 · `last` 里的 `still running` **不是**断电标志（我自己在这一条上判错过一次）

**我最初的判断**：`last -x reboot` 里 11:18 那次显示 `still running`、而历史上的正常关机有结束时间
⇒ 断定「`still running` = 断电没写 logout 记录」。

**对照实验推翻它**：正常 `reboot` 之后再看，之前所有 `still running` **全部被回填**了结束时间：

```
11:26  still running
11:23 - 11:26  (00:02)     ← 原本是 still running
11:18 - 11:26  (00:07)     ← 原本是 still running
09:12 - 11:26  (02:13)     ← 原本是 still running
```

⇒ **结束时间是在下一次启动时回填的**，`still running` 只表示「这是当前这次 boot」。

| 现场看到 | 会误判成 | 实际是 | 所以应该 |
|:---|:---|:---|:---|
| 上一条 boot 显示 `still running` | 上次是断电 / 非正常关机 | 只表示「当前这次」，结束时间下次启动会回填 | **不要用 `still running` 判断电**，要比对 §41.3 的关机序列 |

**边界**：只测 2 节点（1 主 1 备）、`audit_data_format=binary`、openEuler 24.03 + openGauss 6.0.6、
`/var/log/journal` **不存在**的情形；`sysrq-b` 为断电等价的**软件模拟**，未做真实拔电/宿主机 reset。
未测：`ext4`/`xfs` 的 fsck 级损坏、`/var/log/messages` 已轮转覆盖关机序列窗口的情况。


## §42 ★★★★★ 装了 CM 之后，「正常停机」与「被人停库」**审计上完全分不出**（2026-11-04 实测 · V-1041）

> **现场问题**：「我们有 `system_stop` 记录 / 我们停机是走运维流程的」——这句话在 CM 集群上值多少？
> **答案：零。** 因为**装了 CM 之后这个事件根本不产生**。

**四种停法，同一个观测点**（`dn_6001/0_adt`，全部为有序停止，非 `kill`）：

| 停法 | 性质 | `system_stop` | `system_start` |
|:---|:---|---:|---:|
| `cm_ctl stop`（整集群） | 合法运维停机 | **0** | **0** |
| `gs_ctl stop -m fast`（单库） | 合法、优雅 | **0** | **0** |
| `gs_ctl stop -m immediate`（单库） | 接近强杀 | **0** | **0** |
| `kill -9`（V-1032） | 强杀 | **0** | **0** |

四种停法在审计里的**唯一痕迹**，都是 `cm_agent` 的最后一条
`session timeout, logout db(postgres) success` ——**那是心跳会话结束，与停库原因无关**。

**判据**：
1. ★★★★★ **「有 `system_stop`」与「没有 `system_stop`」，在 CM 集群上都没有判别力** ——
   因为这个事件**不产生**。V-1032 判据 1 写的「没有 `system_stop` 恰恰是强杀的旁证」
   **只在无 CM 环境成立**（V-1023 就是在无 CM 的跨机主备上测到 `system_stop ×1 + system_start ×1`）。
2. ★★★★★ **合法运维停机与攻击者停库，审计上完全无法区分** ——
   攻击者用 `gs_ctl stop -m fast`（不需要 `kill -9`）就能得到一个**看起来完全正常**的停机，
   审计里连一条异常都没有。**这是本项最值钱的结论：不要指望审计能替你还原「谁停的库」。**
3. ★★★★ **能查的只有「停过」这件事本身**：`pg_log` 在重启时新建文件（按启动时刻命名）、
   `postmaster.pid` 的 pid 变化、`uptime` 不变（机器没重启）⇒ 结论只能到「数据库进程重启过」，
   到不了「谁让它重启的」。
4. ★★★★ **要区分，只能靠审计之外的东西**：`cm_ctl`/`gs_ctl` 的 shell 历史、`sudo`/`su` 日志、
   `sshd` 的登录来源、`bash_history`、进程审计（`auditd` 的 `execve`）——**这才是本项真正的落点**。

**边界**：只测 2 节点 CM 集群（`ogcm1`/`ogcm2`）· openGauss 6.0.6 · 每种停法各 1 次；
**未测**：`-m smart`（等会话退出）、CM 未接管时的直接停库、`auditd` 侧是否能看到 `gs_ctl` 的 `execve`（这是下一步）.


---

## §43 ★★★★★ 网络分区：**不是双主，是「备侧反复自封 + 主侧停服」，而丢数据审计一个字都不说**（2026-11-04 实测 · V-1042~V-1049）

> **现场问题**：「昨天网络抖了一下，两台都说自己是主库 / 我们切过了，数据应该没丢吧」——
> 这两句话在 2 节点 CM 集群上**都不成立**：不会双主，但会丢数据，而且**审计两件事都不说**。

**手段**：两机之间双向 `iptables -I INPUT/-I OUTPUT -j DROP`（**不动 SSH 通道**，带 600 秒自动删规则兜底）。
做了两轮：第一轮只分区不写数据（153 s），第二轮**两侧各跑 2 秒一次 `insert` 探测**（79 s）。

### 43.1 分区后两台都不服务（V-1042）

20 秒内两侧本地查：`local_role = Pending` · `db_state = Need repair` ·
连接一律 `FATAL: can not accept connection in pending mode.` · `cm_ctl query` 的 `cluster_state` 变成 `Unavailable`。

⇒ **「双主」在 2 节点无仲裁集群里没有出现过**。CM 判「自己不是多数派」就谁都不许服务——**产品保护**。
而备侧仍在 `pg_log` 里表演「提升 → 打回」的循环（14 秒一轮），`server mode(Primary)` 与
`server mode(Pending)` 交替出现。**最终谁当主由 LSN 决定**：有本地写入的一侧胜出（第二轮 `ogcm1`）。

### 43.2 `failover success` 刷 11 条，一次都没服务过（V-1043 / V-1044）

第一轮 `ogcm1` 侧的 `system_switch` **11 条**，`detail_info` 全是
`the standby do failover success,now it is primary!`，间隔 13~18 秒；同一窗口应用连接**全失败**。

同一故障第二轮只**6 条**（分区 79 s）。⇒ 条数 = 分区时长 ÷ 抖动周期，**不是切换次数**。
且两台记的不是同一件事：`ogcm1` 记「我提升 N 次」，`ogcm2` 第一轮记 1 条切换、第二轮记 **0 条切换 + 1 条停机**。

### 43.3 丢数据：3 行，两台库都查不到，审计零记录（V-1045）

| 侧 | 成功写入 | id 范围 |
|:---|--:|:---|
| `ogcm2`（原主） | 15 | **1 ~ 15** |
| `ogcm1`（自封后） | 37 | 34 ~ 224 |

恢复 + build 后两台内容**完全一致**：`N178` **12 行（1~12）** / `N180` **37 行（34~224）**
⇒ 原主在 `12:11:37 / :39 / :41` 写的 **id 13/14/15 永久消失**（异步复制没传出、对侧已开新时间线）。

**审计侧**：`login_success` / `user_logout` / `system_switch` / `system_stop` / `ddl_schema` / `copy_from`，
**没有一条与「丢数据」相关**。

两条现场判据：
- **丢了多少、丢了哪些，审计答不了**；只能靠「两侧应用日志 × 最终表」三方对比，缺日志即**不可证**（不是「没丢」）。
- **`id` 跳号会骗人**：`16~33` 共 **18 个空号**从未写入，真丢的只有 3 个 ⇒ 按「跳号 21 ⇒ 丢 21 行」判，
  **误判 7 倍**；反向按「表里能查到就说明没丢」同样漏。

### 43.4 停服侧的审计会静止（V-1046）

`ogcm2` 的 `0_adt` 在 `12:07:03` 与 `12:08:37` 两次读数**完全相同**（481,686 B / mtime 12:06:16），
而分区窗口是 12:06:24~12:08:51；同窗口 `ogcm1` 却在疯涨（546,117 → 573,512 B）。
⇒ **「这台审计不动」不等于「没人操作过这台」**，先看它的 `db_state`；反向更可靠：
**审计还在写 = 那台当时是活的**。

### 43.5 两件被这次实验推翻/收窄的事

- **`CREATE TABLE` 不留审计**（V-1047）：`audit_enabled=on`、`audit_system_object=67121159`，
  在 Primary 上建表 + 加注释，**两侧 0 条**；而同环境 `gs_rewind` 的 `CREATE SCHEMA` 有 4 条 `ddl_schema`。
  ⇒ **「审计开着」≠「DDL 有记录」**，位图按对象类型选择性记；「谁改了这个表」用审计**答不了**。
- **有 `system_stop` = CM 停的，不是人停的**（V-1049）：分区恢复后 CM 停 `ogcm2` 以便重建，
  留下 `system stop fast success` 1 条；而人工 `cm_ctl stop` / `gs_ctl stop -m fast/-m immediate` / `kill -9`
  全是 0 条（V-1041）⇒ **方向与直觉相反**，但「没有 `system_stop` 仍什么都不能推」原样成立。

另有一条正面结论：**分区 / build 重建不抹历史**（V-1048）——`create a new audit file` 只是重开文件，
重建前 12:09~12:12 的 41 条 `login_success` 仍在、可查；但 `index_table_new` 的 mtime 停在重建时刻，
**索引重建与数据保留是两件事**，只按索引时间判会读错。

**边界**：**仅 2 节点无仲裁**；3 节点/带 `az` 的行为**未测**。两轮各 1 次分区。
`most_available_sync` 对分区丢数据的影响**未测**。分区期间「备侧能否读到主侧写的表」**未测**。

## §44 CM 全灭：审计照写、`pg_log` 零记录、只有当场 `cm_ctl` 说得出

> 本节回答一个问题：**现场「审计是连续的」能不能说明集群管理面（CM）活着？**
> 答案是不能。CM 全灭 58 秒，主库一秒没停写、审计一条没少、`pg_log` 一行没提。
> 反过来，「审计断了」同样不能归因到 CM。

### 44.1 自愈链是三层，只杀一层不算「全灭」

```
omm 用户 crontab  (*/1 * * * *)         ← 60 秒一轮
      └── om_monitor                    ← 被 cron 检查，被杀后最多 60 秒回来
            └── cm_agent                ← 200 ms 探一次
                  └── cm_server         ← 被 cm_agent 用 system() 拉起，1 秒
```

`omm` 的 crontab 原文：

```
*/1 * * * * source /etc/profile;...;nohup /opt/ogcm/app/bin/om_monitor -L /var/log/ogcm/omm/cm/om_monitor >>/dev/null 2>&1 &
```

`cm_agent` 拉起 `cm_server` 的日志（`/var/log/ogcm/omm/cm/cm_agent/cm_agent-*-current.log`）：

```
12:36:45.490  connect to cm_server failed ... could not connect to server
12:36:46.098  process (cm_server) is not running, path is .../cm_server, haveFound is 0
12:36:46.105  CM_SERVER START system(command:/opt/ogcm/app/bin/cm_server >> ... &).
12:36:47.345  cm_agent connect to cm_server standy successfully
```

**只杀 `cm_server` ⇒ 1.0 秒补回**（`45.08`→`46.10`）。秒级探测脚本只抓到**一行** `cms=0`。

★ `cm_server` 的 `PPID` 是 **1**（被收养），**父进程关系看不出这层监护** ——
别用 `PPID` 推「谁负责这个进程」。

### 44.2 全灭期间：主库照写、备库照拒

两台同时 `kill -9` 三层（`om_monitor`+`cm_agent`+`cm_server`），`ogcm1` 侧 45 行探测全 `cms=0`：

```
12:40:15.220|adt=870130|cms=0|INSERT 0 1
12:40:16.356|adt=870609|cms=0|INSERT 0 1
...                        （中间 42 行同样 INSERT 0 1）
12:41:00.736|adt=890270|cms=0|INSERT 0 1
```

- `ogcm1`（Primary）：**`INSERT 0 1` 一次不落**，`adt` 每秒 **+479 B**、全程 +20,140 B。
- `ogcm2`（Standby）：45 行全是 `ERROR: cannot execute INSERT in a read-only transaction`，
  `adt` 同样每秒 +479 B。

⇒ **`insert` 成不成由「本机是不是 Primary」决定，不由 CM 在不在决定。**
**CM 是决策者，不是放行者。**

### 44.3 审计与 `pg_log`：一个字都不说

| 窗口 | 侧 | 审计总条数 | 非登录记录 | `pg_log` 窗口行数 | 提到 CM |
|:--|:--|--:|--:|--:|--:|
| 46 s 全灭 | `ogcm1` | 111（`login`55+`logout`56） | **0** | 34 | **0** |
| 46 s 全灭 | `ogcm2` | 107（53+54） | **0** | — | — |
| 58 s 全灭 | `ogcm1` | **10** | **0** | — | — |
| 58 s 全灭 | `ogcm2` | **8** | **0** | — | — |

58 秒那轮只 10/8 条，是因为**当时没跑探测脚本** ——
也就是说 **那 58 秒里集群自己一条都没写**，只有取证命令自己的登录记录。

`pg_log` 过滤 `cm_|agent|server|connect|heartbeat` 结果 **0 行**。

### 44.4 唯一能当场看到「CM 全灭」的地方

杀完 **0.2 秒后、同一脚本内**执行 `cm_ctl query -Cvipd`：

```
[  CMServer State   ]
1  ogcm1 ... 1  /opt/ogcm/data/cmserver/cm_server Down
2  ogcm2 ... 2  /opt/ogcm/data/cmserver/cm_server Down

cm_ctl: can't connect to cm_server.
Maybe cm_server is not running, or timeout expired. Please try again.
[cm_ctl rc=0]
```

同一时刻 `gs_ctl query`（本地，不经 CM）**完全正常**：`Primary/Normal` · `Standby/Normal`。

★★★ **`cm_ctl` 的退出码是 `0`** —— 报错文本在 stdout、`rc=0`。
用 `if cm_ctl ...; then` 判断**必然漏**（与 V-805 `wecutil qc` 假成功同类）。
判据是 **`CMServer State` 里有没有 `Down`**，不是退出码。

★★ 返回只用 **0.2 秒**，不是等超时 ⇒ `can't connect` 是**快速失败**，别当成「网络慢」。

### 44.5 「杀完再查」这个动作本身会骗人

三次全灭的实际窗口：

| # | 动手时刻 | CM 恢复 | 空窗 |
|:--|:--|:--|--:|
| 1 | `12:40:15.05` | `12:41:02` / `12:41:01` | **46 s / 45 s** |
| 2 | `12:42:50.09` | `12:43:01` | **11 s** |
| 3 | `12:44:03.09` | `12:45:01` | **58 s** |

第 2 次动手是 `:50`，11 秒后 cron 就到点，`12:43:08` 再查拿到的是**正常 `Normal`**。

⇒ **CM 全灭时长 = `60 − 当时的秒数`**，不是固定值、也不是「有人修好了」。
要抓空窗必须**在整分钟刚过的 `:03` 秒动手**，并把查询写进同一个脚本。

### 44.6 假阳性：`/var/log/cron` 每分钟都有记录，不代表重启过

`/var/log/cron` 里 `omm` 的 `om_monitor` 启动记录（`CMDEND`）：

```
12:39:01 · 12:40:01 · 12:41:02 · 12:42:01 · 12:43:01 · 12:44:01 · 12:45:01
```

**每分钟一条，没人动它也有。** 其中 `12:40:01`、`12:42:01`、`12:44:01` 三次执行了但
**没产生新 PID**（`om_monitor` 已在跑，新实例自己退出）。

真痕迹是 `om_monitor` 日志里的 **PID 序列**（`cm_agent start, pid is N`）：

| 时间 | PID | 含义 |
|:--|--:|:--|
| `09:54:57.878` | `113235` | 集群初始 |
| `11:36:16.226` | `214999` | 上一轮实验后 |
| `12:41:02.135` | `304683` | 第 1 次全灭恢复 |
| `12:43:01.513` | `313751` | 第 2 次全灭恢复 |
| `12:45:01.894` | `316022` | 第 3 次全灭恢复 |

⇒ **判「CM 重启过」只能看 PID 变没变**，不能看 cron 有没有记录。
cron 记录是**周期性事实**，不是**事件**（与 V-1039「`pg_log` 文件数只证库重启」同源）。

### 44.7 恢复后：自己回到 `Normal`，没有切换、没有 build

58 秒全灭期间 `ogcm2` 一直是 `Standby`（45 行探测全是 read-only），
恢复后 `cluster_state: Normal`、`ogcm1 P Primary` / `ogcm2 S Standby`，
**没有提升、没有 `build`、没有 `switchover`**。

⇒ **CM 不在时没人做决策，备库不会自己上位。**
「CM 会自动切」**只在 CM 活着时成立**；现场若是「主库挂了、备库一直没上」，
**先查 CM 是不是也不在**，比查复制状态更容易命中。

★ **边界**：本节只测了「CM 全灭 **且主库正常**」。
**未测**「CM 全灭 **且主库同时不可用**」⇒ **不能推**「CM 全灭时主库挂了也不会切」。
## §45 同步复制：写挂住、降级提交、丢 42 行

同一个分区动作，写的行为由 `synchronous_commit` 与 `most_available_sync` 两个参数决定，
而 **CM 在不在**决定应用看到的是「只读」还是「挂住」。三档实测（2026-11-04）：

| 档 | `synchronous_commit` | `most_available_sync` | CM | 分区后应用看到 | 数据 |
|:--|:--|:--|:--|:--|:--|
| B | `on` | `off` | **在** | `pending mode` / `read-only transaction`，11~14 秒内 | 写没进 WAL |
| B2 | `on` | `off` | **全灭** | **挂住 10 秒** → `connection to server was lost` | 事务回滚，不丢 |
| C | `on` | **`on`** | **全灭** | **挂 6 秒** → 警告后继续提交 | **80 次写只出去 38 次，丢 42 行** |

### §45.1 「写挂住」本身就是 CM 不在的旁证

CM 活着时，quorum 一丢它先把 dn 压成只读，写在 SQL 层被拒，**轮不到 WAL 同步等待**。
所以：

- 应用报 **「只读 / 连不上」** ⇒ 仲裁面正常，是 CM 在拒绝服务
- 应用报 **「写超时 / 连接断开」** ⇒ 仲裁面已经没了，主库在等一个不会回来的备库

两种现象在监控里都叫「数据库不可写」，处置方向完全相反（前者等网络，后者立刻查数据缺口）。

### §45.2 `pg_log` 里那一行是最硬的判据

`most_available_sync=on` 降级的那一刻，`pg_log` 留下：

```
LOG:  synchronous master is now standalone
WARNING: canceling wait for synchronous replication due to syncmaster standalone.
DETAIL: The transaction has already committed locally, but might not have been replicated to the standby.
```

**grep 到 `synchronous master is now standalone` ⇒ 这台主库从此刻起不再等备库，
之后每一次 `COMMIT` 都可能没传出去。** 立刻做两侧同表 `count(*)` 对比，别再查日志完整性。

反向不成立：没有这一行不等于没降级过（轮转 / `log_min_messages` / 降级发生在别的节点）。

### §45.3 降级的代价是静默丢数据：80 → 38

原主 13:38:21~13:39:56 共 **80 次 `INSERT 0 1`、0 次报错**；对端表内只有 **38 行**，
最后一条 `ts=13:39:03.504`，而分区开始于 **13:39:04**。

⇒ **丢 42 行，应用一次错都没报。**

算法固定为 `丢行数 = 原主窗口内提交数 − 对端窗口内行数`，两边都必须是
「应用侧计数」与「最终表计数」。**不能用 `id` 跳号推**（V-1045 已证跳号会放大 7 倍）。

一个时间窗：**那 42 行在被 `build` 覆盖前是真实存在的**。在 `build` 之前抓一次原主
`count(*)`，就有「曾经有、现在没有」的直接证据；晚一步只剩推断。

### §45.4 CM 恢复的瞬间反而更糟：能写的主库立刻 Pending

```
13:39:11~13:39:56  主库每秒写成功（46 秒）
13:40:01  crontab 拉起 CM（cm_agent start, pid is N）
13:40:0x  local_role=Pending / db_state=Need repair，写全停
```

`cluster_state` 仍是 `Degraded` —— **CM 在、但不够数**。这是 CM 的正确行为。
现场极易判成「CM 恢复失败 ⇒ 再重启一次」，**再重启只会把主库再停一次**。
正确处理是先恢复网络/对端让 quorum 满足。

### §45.5 「审计里没有 DML」先查 `audit_dml_state`

丢数据窗口内原主审计只有 `user_logout 47` + `login_success 46`，**一条 DML 都没有**。
参数是：

```
audit_enabled = on · audit_system_object = 67121159 · audit_dml_state = 0  ← 默认
```

`audit_dml_state` 默认 **0**，DML 审计整个关闭。实测对照：

- `=0` ⇒ `insert` **一个字不记**
- `=1` ⇒ `type=dml_action`，`username / database / client_conninfo / object_name / detail_info`
  五字段齐全，`detail_info` 是**完整 SQL 原文**

⇒ **「审计开着」不等于「所有动作都记」**。DML 由 `audit_dml_state` 总开关控制，
DDL 由 `audit_system_object` 位图控制，**两个开关互不相干**（V-1047 是后者）。

这条收窄 V-1045 的措辞：不是「记了但不说」，是「**默认配置下 DML 根本不进审计**」。

### §45.6 `gs_ctl query` 说 `Primary/Normal` 也可能已经只读

分区中、CM 活着，`gs_ctl query` 报 `local_role=Primary` / `db_state=Normal`，
同一刻写请求回执是 `cannot execute INSERT in a read-only transaction`。

`db_state` 描述的是**实例进程自己的状态**，不是「集群允不允许它服务」。
quorum 丢失导致的只读，在 `gs_ctl` 里完全看不出来。

⇒ **验证「能不能写」只有一个办法：在 SQL 层真写一次。** 任何状态命令的字符串都不能替代。

### §45.7 实验操作备忘（运维知识，不入判据）

- `cm_ctl build -n 1` 在 dn 处于 `Pending` 时**一直打印点、不返回**（三次分别卡 100 / 240 / 180 秒），
  但 build 本身在 `Double write initializing after build` 出现时就已完成。
  正确顺序是**先 `cm_ctl stop -n 1 -D <datadir>` 再 `build`**。
- `cm_ctl query` 的状态刷新滞后于 `gs_ctl query`：`gs_ctl` 已是 `Standby/Normal` 时，
  `cm_ctl` 仍显示 `P Down`，约 2 分钟后才对齐。
- 判「CM 是否在线」只能看 PID 与启动时刻（`cm_agent start, pid is N`）。
  本轮差点因为「行为上是 Pending」反推出「CM 不在」，实际 cron 已在 13:36:01 把 CM 拉回。

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A22** → V-60 / V-61 / V-62 / V-541 / V-549 · **A25** → V-63 · **A170** → V-550 / V-558
- **A172** → 全文 · **A308** → V-871（§17 openGauss）· **A377** → V-941 · **A378** → V-942 · **A379** → V-943（同节订正）
- **A380** → V-944 · **A381** → V-945 · **A382** → V-946 · **A383** → V-947（§18 审计可信度）
- **A384** → V-948 · **A385** → V-949 · **A386** → V-950 · **A387** → V-951 · **A388** → V-952（§19 轮转与多文件；**A381/A382 的订正也在这一节**）
- **A389** → V-953 · **A390** → V-954 · **A391** → V-955 · **A392** → V-956 · **A393** → V-957（§20 校验值的边界）
- **A394** → V-958 · **A395** → V-959 · **A396** → V-960 · **A397** → V-961 · **A398** → V-962（§21 头部字段：**字段数**是闸门、flag/fields/len 的隐身与自毁）
- **A399** → V-963 · **A400** → V-964 · **A401** → V-965 · **A402** → V-966 · **A403** → V-967（§21 清理与时间线：超限删除、幽灵 inode、csv 不落盘、秒级精度）
- **A404** → V-968 · **A405** → V-969 · **A406** → V-970（§22 记录格式与校验边界：`fields` 不是事件类型、13/15 两种格式并存、校验值参与比对但不可离线复算）
- **A407** → V-971 · **A408** → V-972 · **A409** → V-973（§23 记录头的越界面：`fields` 改大即清空整个文件 / 校验值前缀改 1 字节即静默免检 / 清空发生在读完之后，同一窗口连查三次三个数）
- **A410** → V-974 · **A411** → V-975 · **A412** → V-976 · **A413** → V-977（§24 封存件的读侧：同样 2 字节对封存件只截断不清空 / `fields=12` 让条数不变而字段左移一格 / 分界是解析成败而不是改大改小 / 三参 `pg_query_audit` 查副本不动现场）
- **A414** → V-978 · **A415** → V-979 · **A416** → V-980 · **A417** → V-981（§25 校验值的三个开关：13 字段记录只有 `13` 安全、改小会让该条消失 / 错位是「值右错一格、最左列空出」而非「左移」 / 13→15 会伪造出 `verify_result=false` / `len-69` 只在 `len` 未被动过时成立）
- **A418** → V-982 · **A419** → V-983 · **A420** → V-984 · **A421** → V-985（§26 伪造值的来源：伪造校验值＝上一条查询输出的内存残渣、合法形态只有三种 / `len` −1 即失效、−68 造出空串、+1 无害 / 三参查副本同样被污染 / 往返完全可逆）
- **A422** → V-986 · **A423** → V-987 · **A424** → V-988 · **A425** → V-989（§27 伪造值能否被设计：`fields` 只有 15 一档能造伪造、16 起吞记录 / `len` 只能改小、改大伪造消失 / 落点被结构钉在第 9~11 字段、够不到第 15 字段 `sha_code`（20 窗口 0/20） / **同一查询重复取样会偶发回落成 `null`**，单次查询会漏）
- **A426** → V-990 · **A427** → V-991 · **A428** → V-992 · **A429** → V-993（§28 最隐蔽的改法是「降级」：`len` 减 1 字节即把登录记录降成 `'null'`、65 档等效、现有「合法形态三种」判据完全放行 / 空串是 **−66 ~ −68 三档**（订正"唯一"），机制＝尾部 69 字节的字段被记录边界切断 / 同一档在**同会话预热**与**分连接**下读到两种东西 / 加列不是让伪造消失而是**换形态**，`select *` 只给 2 字节 `36 55`）
- **A430** → V-994 · **A431** → V-995 · **A432** → V-996 · **A433** → V-997（§29 脏值不是「别人的数据」：`select *` 恒给 2 字节 `36 55`、与记录无关且文件里搜不到（订正 164 的字节抄写） / 它与重量级预热无关，收窄 V-982 的适用范围 / 同一 `len −68` 在 15 字段与 13 字段记录上后果不同（空串 vs 该条起读不出来） / `fields` 改大在 `select *` 下也是两种结局：出脏值 vs 整条 0 行）
- **A434** → V-998 · **A435** → V-999 · **A436** → V-1000 · **A437** → V-1001（§30 活动件与封存件后果相反：`len −1` / `fields 13→16` 在活动件上都**清空重建**、记录 17→3（封存件是静默降级）/ 触发点是**读**不是写（写入后大小未变，第一次查询后才 0 B）/ **对照组**证明写回相同字节不会重建 ⇒ 清空是「头部真的变了」的信号 / 判据改为**先看文件大小与条数**，且现场必须**先 `cp -a` 再查**）
- **A438** → V-1002 · **A439** → V-1003 · **A440** → V-1004 · **A441** → V-1005（§31 活动件的分界：`fields` 改小（15→13 / 13→12）**解析成功** ⇒ 文件不动、继续增长；`len` 改小（−1 / −68）**解析失败** ⇒ 0 B 重建 ⇒ 分界是「解析成败」而不是「改大改小」 / `pg_log` 的 `audit file num 0 is corrupted.` **＝重建次数**（4 行对 4 次），文件被清空后这是唯一残留证据 / **只改 `mtime` 不触发**（+0），与「原样写回」合起来证明触发条件是「头部字段变了」而不是「文件被动过」 / 判据修订：**三档现象对应三种结论**（0 B 且解析失败 / 大小正常但列错位 / 只有 `mtime` 变 ⇒ 不能判定））
- **A442** → V-1006 · **A443** → V-1007 · **A444** → V-1008（§32 封存件结论在活动件上的翻车清单：`len +1` 在封存件「完全无害」、在活动件**同样 0 B 重建** ⇒ 「改大更危险还是改小更危险」在活动件上不成立 / `pg_log` **三行一组、粒度只到文件号**（无记录号/偏移），按 `is corrupted` 计数不重复、按 `invalid data` 计会双倍，第三行来自**后台线程** / 总表：`fields` 改小与 `mtime` 是仅有的两项「活动件不毁文件」，其余五种改动在活动件上都清空重建）
- **A445** → V-1009 · **A446** → V-1010（§33 活动件上 `fields` 改小的真面目：**值右错一格、最左列空出**（`username`←`10`、`object_name`←`gs_clean@::1`、`detail_info`←`postgres`、`thread_id`←`sgnode`、`local_port`←原 `thread_id`、`remote_port`←`15400`），前 3 列不动，与封存件 V-979 一致 / **文件正常增长、条数不变、`corrupted` +0、类型不变** ⇒ 三样全过，**唯一线索是列内容对不上**，是最容易被当成「本来就长这样」的一档）
- **A447** → V-1011 · **A448** → V-1012 · **A449** → V-1013 · **A450** → V-1014 · **A451** → V-1015（§34 中间档与主备：`fields` 改小是**降级**不是安全（15→13/12 文件不变、`corrupted` +0、`sha` 64hex→`'null'`、`verify`→NULL、七列一字未变） / **中间档不是单调的**（15→14 毁、15→13 不毁；13→11 毁、13→12 不毁） / `pg_log` 的 `is corrupted` **轮转与重启都不丢**、且因 `log_truncate_on_rotation=off` + 留存 90h 而**比审计记录长寿** / **审计不走流复制**（主库 +1,401 B、备库 +0 B） / **备库审计是冻结快照**（起点同、少最近 N 条、不报错） ⇒ 有主库访问权一律以主库为准）
- **A452** → V-1016 · **A453** → V-1017 · **A454** → V-1018（§35 坏档位全表与 failover 三条：15 字段**只有 13/12 两档安全**（14/11/10/9 全重建，不是周期而是「恰好剔除完整校验值字段」）/ `system_switch` **只写在被提升的那台**、原主库 0 条且继续写（两份审计互不相交）/ failover 后**能读不能写**而 `gs_ctl query` 全绿（`synchronous_standby_names='*'` 无备库 ⇒ 写挂住，须 `alter system` + **restart**））
- **A455** → V-1019 · **A456** → V-1020（§36 两层假象：`gs_ctl switchover` **在主库侧报 `completed` 却什么都不做**，只有备库侧生效；`system_switch` **只写在变成主库的那台**、降级方不留痕；`detail_info` 可区分 `failover`/`switchover` / 主库宕机后备库**不自动提升**（`Standby` + `Need repair` + 只读）⇒ 必须人工 `failover`，现场按「Need repair＝没切 / 有 `system_switch`＝真切过 / 切完写挂住＝sync 要清」三段核）
- **A457** → V-1021 · **A458** → V-1022 · **A459** → V-1023（§37 三条修法与恢复：`most_available_sync=on` **救不了写挂住**（只有清 `sync_standby_names`/restart 管用，且该参数 failover 后运行时是 `off` 而配置是 `on` ⇒ 必须 `show`）/ `Need repair` 的备库在主库回来后**自动恢复** `Normal`+`Streaming`、**不需要 build** / **非正常关闭不毁审计文件**（`corrupted` 仍 0、记录连续、不重建）⇒ **「0 B 重建」只对应人为改字节，不是宕机后遗症**）
- **A246** → V-673 V-674 V-675 V-676 V-677 V-671

## §46 ★★★★★ 国产数据库 · OceanBase：审计在内存里只活 2 分钟，落盘审计根本开不起来（2026-11-04 实测 · V-1062~V-1070）

> 环境：麒麟 V10 SP3 · OceanBase CE **5.0.1**（`oceanbase-all-in-one` + `obd demo` 单机；2881 直连、
> 2883 经 obproxy；`memory_limit=4G`）。本节回答四个问题：**审计默认开不开、能留多久、
> 来源记得准不准、谁能让它停下**。
>
> ★ 与 §16（V-870）的关系：V-870 记的是四个面的默认状态；本节把其中三条推到**可判定**，
> 并**订正一处** —— 落盘审计的真开关是 `audit_log_enable`，而 `audit_trail` / `audit_log_path`
> 在 CE 5.0.1 上不只是「默认空」，是**设不进去**。

### 46.1 六个面，一句话各一条

| 面 | 现场看到的 | 实际能答什么 |
|:---|:---|:---|
| `GV$OB_SQL_AUDIT` | 有 `CLIENT_IP`/`USER_CLIENT_IP`/`QUERY_SQL`/`RET_CODE` | **只看得到最近 2 分钟**，重启归零 |
| `audit/` 目录 `.aud` 文件 | 6 个文件 | **全是 0 字节**，一个文件对应一次启动 |
| `audit_log_enable` | 可以设成 `True` | **设了也不写盘**（见 46.2） |
| `audit_trail` / `audit_log_path` | 参数在、`info` 写着支持 `OS/DB/DB_EXTENDED` | **所有取值都 4147**，启动参数里也被忽略 |
| `__all_tenant_security_audit*` | 两张表、字段极全 | **关系表 0 行**：CE 无 Oracle 模式，MySQL 租户没有 `AUDIT` 语句 |
| `observer.log` | `password error(... client_ip_=…)` | **失败登录唯一的落点**，且记的是**真实来源** |

### 46.2 落盘审计：参数在、目录在、文件在，就是 0 字节

三层证据，缺一层都不能下结论（否则就是 V-941 那种「我没配对」被读成「产品不支持」）：

| 层 | 做了什么 | 结果 |
|:---|:---|:---|
| SQL 层 | `alter system set audit_log_enable=true` | **成功**（`isdefault` 由 1 变 0，值 `True`） |
| SQL 层 | `alter system set audit_trail='OS'/'DB'/'DB_EXTENDED'/'DB,EXTENDED'/'NONE'` | **全部 `ERROR 4147 Invalid config`** |
| SQL 层 | `alter system set audit_log_path='…'`（三个不同路径，含已存在的目录） | **全部 4147** |
| 启动参数层 | `observer -o audit_trail=OS -o audit_log_path=… -o audit_sys_operations=true` | `audit_sys_operations` **变 True**；`audit_trail` 仍 `None`、`audit_log_path` 仍空 |
| 落盘结果 | 建库/建表/insert/select/update/delete/drop + 失败登录全做一遍 | `.aud` **仍 0 字节**；`__all_tenant_security_audit_record` **0 行** |

1. ★★★★★ **判据**：**`audit_log_enable=true` 不等于在写。** 参数能设、`isdefault=0`（说明确实改过）、
   目录里也有 `.aud` 文件，**但文件大小恒 0**。现场写「审计已开启」必须附带**文件大小或行数**，
   不能只贴参数值。
2. ★★★★★ **`audit_trail` 是僵尸参数**：`show parameters` 里有它、`info` 详细列出五个合法取值、
   `edit_level` 写着 `DYNAMIC_EFFECTIVE`，**但连 `NONE` 都报 4147**。取值问题被排除 ⇒
   这个参数在本版本被硬拒。**启动参数 `-o` 同样被忽略**，而同批的 `audit_sys_operations=true` 生效
   ⇒ 通道没问题，是参数本身被拒。
3. ★★★★ **`.aud` 文件数 = 启动次数，不是审计段数**：11-01 两次启动 2 个文件、11-04 四次启动 4 个文件，
   6 个文件**全部 0 字节**。判「有没有审计」看的是**文件大小与内容**，不是 `ls | wc -l`。
4. ★★★★ **`obd` 的 `config.yaml` 改了不等于参数下发**：把 `audit_trail: OS` 写进 `config.yaml`
   再 `restart`，`etc/observer.config.bin` 里**只有 `audit_log_enable=True`**、没有 `audit_trail`。
   验证参数只有一个地方 —— `show parameters`（或 `observer.config.bin`），**不是部署 YAML**。
5. ★★★ **CE 版没有 Oracle 模式**：`create tenant … ob_compatibility_mode='oracle'` 报
   `ERROR 1235 Not support oracle mode`；MySQL 模式租户里 `audit select on t` 报
   `ERROR 1235 statement type not supported` ⇒ `__all_tenant_security_audit_record`（字段含
   `client_ip`/`user_client_ip`/`obj_name`/`return_code`/`trace_id`）**永远是 0 行**。
   **「表建好了」不等于「这条路能用」。**

### 46.3 内存审计：2 分钟窗口，被内部 SQL 冲掉

做法：连写 10 条带标记的 `insert /*+ DECAYMARKn */`，然后在四个时刻回查。

| 时刻 | 命中 `DECAYMARK` | 视图总条数 |
|:---|:---|:---|
| T+0 | **10** | 990 |
| T+10 s | 11（+1 是回查语句自己命中） | 1,326 |
| T+60 s | 13 | 6,493 |
| **T+120 s** | **0** | 1,892（**降了** ⇒ 已开始覆盖） |
| T+180 s | 1（仅回查自身） | 4,120 |

同期 `client_ip` 分布：`0.0.0.0` **3,056** / `127.0.0.1` 554 ⇒ **内部 SQL 占 85%**，速率约 **43 条/秒**。

1. ★★★★★ **判据**：空载 demo 下 **`GV$OB_SQL_AUDIT` 只保留约 2 分钟**。
   总量出现「涨到 6,493 再跌到 1,892」就是**环形覆盖正在发生**的直接信号。
2. ★★★★★ **重启归零**：`count` 从 3,385 掉到 **60**，且 `min(request_time)`
   **晚于** `DBA_OB_SERVERS.start_service_time` ⇒ 视图内容不跨实例。**先导出，再重启。**
3. ★★★★ **噪声先过滤**：`client_ip='0.0.0.0'` 是内部/后台语句，占八成以上。
   现场直接 `order by request_time desc limit 20` 看到的多半全是它，
   **会得出「这段时间没人操作」的结论**。先 `where client_ip<>'0.0.0.0'`。
4. ★★★ **`enable_sql_audit=false` 是静默的**：关闭期间执行的 SQL **0 条记录**，
   恢复后视图里**没有任何断档标记**。⇒ 这是最容易的灭迹手法（一条 `alter system`，无需重启）。
5. ★★★ 计数陷阱（**本包第三次**）：`select count(*) … where query_sql like '%DECAYMARK%'`
   的**自身 SQL 文本含标记**，每次回查都自我命中一条 ⇒ 命中数恒 ≥1。判「还剩几条」要减 1。

### 46.4 谁从哪来：经 obproxy 之后，`CLIENT_IP` 变成代理自己

同一台客户端、同一条 `insert`，只改连接端口：

| 连接方式 | `CLIENT_IP` | `USER_CLIENT_IP` | `SVR_IP` |
|:---|:---|:---|:---|
| 直连 2881 | 客户端地址 | **客户端地址** | 127.0.0.1 |
| 经 obproxy 2883 | **127.0.0.1**（代理） | **客户端地址** | 127.0.0.1 |

1. ★★★★★ **判据**：**`CLIENT_IP` 是「谁把这个会话送进来」，`USER_CLIENT_IP` 才是「谁在敲 SQL」。**
   经代理时前者是代理地址；跨机部署下就是 obproxy 那台机器的 IP ⇒
   **按 `CLIENT_IP` 统计攻击源，会把整批攻击归到代理机上**（本次实验里归到 `127.0.0.1`）。
2. ★★★★★ 现场口径：过滤/聚合一律用 **`USER_CLIENT_IP`**；要查「走没走代理」则对比两列是否相等。
3. ★★★★ 代理侧兜底：`obproxy.log` 里有 `client_ip={客户端地址:端口}, server_ip={observer 地址}`
   ⇒ **视图被覆盖之后，代理日志是唯一还能证明「请求从哪进来」的地方**。

### 46.5 失败登录只在 `observer.log`，而且它记的是真地址

| 事件 | `GV$OB_SQL_AUDIT` | `observer.log` |
|:---|:---|:---|
| 登录失败（错口令） | **0 条**（`ret_code=-1045` 计数为 0） | `password error(tenant_name=…, user_name=…, client_ip_=…, ret="OB_PASSWORD_WRONG")` |
| 查询失败（表不存在） | **有**：`ret_code=-5019` + 完整 SQL | — |
| 登录成功 | 有（`user_name` 可见） | `construct session` |

1. ★★★★★ **判据**：**认证失败不进 SQL 审计，SQL 失败才进。** 在视图里搜
   `ret_code=-1045` 得 0，**不能**说明「没人爆破」——那是查错了地方。
2. ★★★★★ **两个 `client_ip` 含义相反**：经 obproxy 登录失败时，`observer.log` 里
   `client_ip_=` **真实客户端地址**，而同一时刻 `GV$OB_SQL_AUDIT.client_ip` 是代理地址。
   ⇒ **同一个字段名，一处要信、一处不能信**：查爆破看日志的 `client_ip_`，
   查执行看视图的 `user_client_ip`。
3. ★★★ 爆破计数：这里一次失败登录落 **1 条**（不含重试），与 openGauss 的「一次落 2 条」不同
   （§17 / V-943），**跨库套用条数口径会翻倍**。

### 46.6 现场动作顺序（照这个来，别反）

1. **先确认库活着**：`ps -ef | grep [o]bserver` + `ss -lntp | grep 288`。
   `obd cluster list` 的 `Status (Cached)` **不可信**（关机重启后仍显示 `running`）。
2. **立刻导出内存视图**，别先分析：
   `select * from oceanbase.GV$OB_SQL_AUDIT where client_ip<>'0.0.0.0'` 落文件。
   **先导 `user_client_ip` 与 `query_sql` 两列，再导其它** —— 时间只够一轮。
3. **收 `observer.log` 与 `obproxy.log`**：前者管认证失败与真实来源，后者管「经没经代理」。
4. **收 `audit/` 目录**：先 `ls -l` 看大小。全是 0 字节就直接写「落盘审计未生效」，
   不要再花时间找 `.aud` 解析工具。
5. **问一句「有没有人动过 `enable_sql_audit`」**：它是 CLUSTER 级、动态生效、不留痕。
   有 `observer.log` 的 `enable_sql_audit` 变更行才算有证据。

### 46.7 三角对照：同样的问题，三家答案不同

| 问题 | openGauss 6.0.6 | MySQL/MariaDB | **OceanBase CE 5.0.1** |
|:---|:---|:---|:---|
| 默认有没有 SQL 审计 | 有，**落盘二进制** | general log **默认关** | 有，**只在内存** |
| 能回溯多久 | 留存 90 天 / 1 GB 先满先轮转 | 看是否开、开到哪 | **约 2 分钟**（重启归零） |
| DML 记不记 | `audit_dml_state=0` **默认不记** | 开了就记 | 记（含完整 SQL） |
| 失败登录在哪 | 审计 `login_failed`（带账号与来源） | 错误日志 | **只在 `observer.log`** |
| 来源地址准不准 | `client_conninfo` 带 socket/TCP 区分 | `Host` 列 | **`CLIENT_IP` 会被代理替换** |
| 能不能关掉且不留痕 | `audit_enabled=off` | 关 general log | `enable_sql_audit=false` |

**三家都不能默认回答「上周谁删了表」**，差别在为什么：openGauss 是**没记 DML**、
MySQL 是**根本没开**、OceanBase 是**记了但已经冲掉**。

### 46.8 边界（写清楚，别外推）

- **单机 demo**：本节所有结论来自 1 个 observer。**多 observer / 多副本下「审计是否只写本地」
  未测** —— 这也是 §16 留下的原始问题，本轮仍未能回答（环境只有 4C/6.6G，起不了第二个 observer）。
- **CE ≠ 企业版**：企业版有 Oracle 模式与完整 `AUDIT` 策略，本节「不可用」的结论**只对 CE 5.0.1**。
- **`obd demo` 部署**：`log_disk_size=3G` 时建不出第二个租户（`LOG_DISK_SIZE` 最小 2 GB），
  1 GB 的租户连得上但报 `No memory or reach tenant memory limit`，扩到 2 GB 才可用 ——
  这是**实验环境的建库成本**，不是判据。

## §47 ★★★★★ 国产数据库 · OceanBase 多 observer：审计记在「谁收到请求」那台，全局视图是**活的、不是仓库**（2026-11-04 实测 · V-1071~V-1080）

> 环境：openEuler 24.03 两台 · OceanBase CE **5.0.1.0** · `obd` 部署 2 zone 各 1 observer
> （`ob-node1` zone1 / `ob-node2` zone2，`memory_limit=4G`，sys 租户 2 副本
> `FULL{1}@zone1,FULL{1}@zone2`）· 客户端在**第三台**（`ob-client` 的 `obclient`）。
>
> 本节回答 §46 没答的问题：**多个 observer 时，一条 SQL 的审计到底记在哪一台、另一台看不看得见、
> 那台挂了呢。** 结论有一半是与 openGauss 相反的 —— 见 47.4 与 47.8 的对照。

### 47.1 2 副本不是「高可用」，停一台就是**整库停**（V-1071）

`kill -9` 掉 zone1 的 observer 之后，从 zone2（leader 侧）执行：

```
select svr_ip,zone,status from oceanbase.DBA_OB_SERVERS;      → ERROR 4012 (HY000): Timeout
insert into audt.t1 values (9,'TAG_AFTER_KILL');              → ERROR 4012 (HY000): Timeout
select count(*) from audt.t1;                                  → ERROR 4012 (HY000): Timeout
```

连**读**都超时（`ob_query_timeout` 10 秒打满），不是「降级可用」。

1. ★★★★★ **判据**：2 副本多数派 = 2，掉一个就凑不够 ⇒ **写停、读也停、系统表都读不了**。
   「还有一台活着」不等于「库还能用」。
2. ★★★★★ 现场用法：看到 `DBA_OB_SERVERS` 里 1 ACTIVE + 1 INACTIVE，**不要**按「可用」写报告。
   先跑一次 `select count(*) from 任意业务表`，超时就是**全停**。
3. ★★★★ 与 openGauss 2 节点 CM 对照（V-1055）：那边是「备库不提升」，这边是「谁都服务不了」。
   形态不同、**结果相同** —— 两个节点做不出可用性，只能做数据副本。

### 47.2 `GV$` 是**实时聚合**，对端一停，那台的记录当场从视图上消失（V-1072）

停服前后（从 zone2 查 `GV$OB_SQL_AUDIT`）：

| 时刻 | `.178` 的记录 | `.180` 的记录 |
|:---|:---|:---|
| 停之前 | 3,689 | 7,222 |
| **停之后** | **一行都没有** | 10,394 |

1. ★★★★★ **判据**：`GV$` 不是仓库，是把各机 `V$` **现拼**起来。对方进程一停，
   它的审计**从视图上消失**（数据还留在它自己的内存里，但没人读得到，且它一重启就永久没了）。
2. ★★★★★ 现场误判形态：事故后接管的人查到「GV$ 里只有本机记录」，写成
   **「攻击者只打了这一台」** —— 实际是另一台当时不在，它的记录**根本没进视图**。
3. ★★★ 取证含义：**GV$ 只能证明「现在活着的机器上有什么」，不能证明「发生过什么」。**

### 47.3 记录跟着「**接收请求**」那台走，不跟 leader 走（V-1073）

表 `audt.t1` 的副本角色（`DBA_OB_TABLE_LOCATIONS.ROLE`）：

```
zone1  ob-node1  FOLLOWER
zone2  ob-node2  LEADER
```

从 **zone1（follower）** 执行 `insert into audt.t1 values (1,'TAG_MARK178')`，GV$ 里这条：

```
svr_ip = ob-node1     ← follower
query_sql = insert into audt.t1 values (1,'TAG_MARK178')
```

1. ★★★★★ **判据**：`svr_ip` 是「**请求进到哪台**」（协调者），不是「数据落在哪台」（leader）。
   日志流 leader 另有出处：`DBA_OB_TABLE_LOCATIONS.ROLE` / `CDB_OB_LS_LOCATIONS`。
2. ★★★★★ 两个方向的误判：按 `svr_ip` 说「攻击者打的是主库」→ 错（可能打的是 follower）；
   按 `svr_ip` 说「数据被写进了那台」→ 错（写的是 leader）。
   **要靠 `svr_ip` 定位，必须先声明它是「接入点」而不是「落盘点」。**
3. ★★★★ 这也解释了为什么连 follower 也能写：协调者把请求转给 leader，日志同步回两副本，
   但**审计记在收请求的那台**。

### 47.4 同一条 SQL：`V$` 只有本机、`GV$` 两台都有，**不重复也不双写**（V-1074）

| 执行方式 | `.178` 的 `V$` | `.180` 的 `V$` | `.178` 的 `GV$` | `.180` 的 `GV$` |
|:---|:---|:---|:---|:---|
| 连 `.178` 插 `TAG_MARK178` | **有**（svr_ip=.178） | 无 | 有 | 有 |
| 连 `.180` 插 `TAG_MARK180` | 无 | **有**（svr_ip=.180） | 有 | 有 |

1. ★★★★★ **判据**：每条 SQL 在**一个** observer 的内存里记**一次**；
   `V$` 只出本机，`GV$` 跨机聚合。**没有双写、没有重复计数。**
2. ★★★★★ **与 openGauss 相反的一处**：openGauss 装 CM 后审计**只写被连那台**，
   查全量必须两台都收、交集为 0（V-1033）。OceanBase **有** `GV$` 一次收全 ——
   这是它在审计面上**唯一比 openGauss 强的地方**，但只强在「活着的时候」（47.2）。
3. ★★★★ 现场口径：查 SQL 审计用 `GV$OB_SQL_AUDIT` 一次拿全，**但要连着报一句
   「对端不在时这份结果不含它的记录」**，否则等于给了个假的全景。

### 47.5 重启后那台是**全新实例**，而且被恢复期内部 SQL 瞬间灌满（V-1075）

`.178` 重启后立刻查：

```
V$ 条数 = 14,370
min(request_time) = 1793776582705269  → 15:16:32.7，而 start_service_time = 15:16:36.8
1 分钟后再查 = 135 条（窗口只剩 10 秒）
```

1. ★★★★★ **判据**：**「重启后有 1 万多条」是假象。** 这些是恢复期的内部 SQL
   （补副本、刷元数据、心跳），业务 SQL 一条不在；一分钟后被自己冲成 135 条。
2. ★★★★★ 现场动作：重启后查 `GV$` 看到几千上万条，**不要**当成「这段时间有人操作」。
   先看 `min(request_time)` 与 `start_service_time` 的关系，再看 `user_client_ip` 分布。
3. ★★★ 与 V-1068（重启清零）的关系：单机上是「3,385 → 60」，多机上还会被内部 SQL
   **先灌满再覆盖**。两种都说明同一件事：**重启是不可逆的取证断点。**

### 47.6 没重启的那台，历史**一样会没**——原因是环形覆盖，不是重启（V-1076）

`.180` **全程没有重启**，但：

```
停服前 V$ = 10,394    恢复后 V$ = 4,415
TAG_MARK178 / TAG_FROM180 在 GV$ 里的命中 = 0
min(request_time) 到当前 = 119 秒
```

1. ★★★★★ **判据**：2 分钟窗口**每台独立生效**。另一台重启不重启，都留不住 2 分钟前的记录。
2. ★★★★★ **本条最容易误判**：两台同时做实验时，很容易写成
   「A 重启了所以 A 的记录没了，B 没重启所以 B 的还在」——**前半句对、后半句错**。
   判「是重启清的还是覆盖清的」只有一条：看该机的 `start_service_time` 变没变。
3. ★★★★ 现场动作：多 observer 下要保全，**必须两台同时导**（且用 `GV$` 一次拿全），
   不存在「先看这台再看那台」。

### 47.7 `observer.log` **不记普通 SQL 原文** —— 视图没了就是没了（V-1077）

带唯一标记的查询执行后，两台 `observer.log` 的命中：

```
TAG_LOG178 : .178 = 0,  .180 = 0
TAG_LOG180 : .178 = 0,  .180 = 0
select * from audt : 0
```

1. ★★★★★ **判据**：`observer.log` 里**没有**普通 select/insert 的正文。
   它只记告警、错误、参数变更、失败登录这类**事件**。
2. ★★★★★ **订正 V-1068 的表述**：单机那节写「只剩 `observer.log` 与 `obproxy.log`」，
   容易被读成「日志还能补上 SQL」。准确说法是：**只剩事件级痕迹，SQL 正文一条都没有。**
   ⇒ 「先导 `GV$` 再让人动库」这句话的分量比原文更重。
3. ★★★★ 现场用法：接手时如果库已经重启过，**别再花时间在 `observer.log` 里找 SQL**，
   直接转「表数据 + 应用日志 + 归档/binlog 侧」对账。

### 47.8 失败登录**不进 `GV$`**，只落在**被连的那一台**（V-1078）

连 `.178` 与连 `.180` 各用错口令一次（相隔 8 ms）：

```
.178 observer.log : password error(... client_ip_=ob-client, ret=-4043 ...)   1 条
.180 observer.log : password error(... client_ip_=ob-client, ret=-4043 ...)   1 条
GV$OB_SQL_AUDIT  where ret_code = -1045  →  0
```

1. ★★★★★ **判据**：**`GV$` 的「跨机」只对成功的 SQL 审计成立。**
   认证失败既不入 `V$` 也不入 `GV$`，只写**被连那台**的 `observer.log`。
2. ★★★★★ 现场动作：查爆破**必须逐台 grep**，不能查视图。两台只 grep 一台 ⇒ 漏一半，
   而且**不会报错**（另一台就是 0 条，看起来像「没人打过」）。
3. ★★★★ 与 openGauss 对照：那边一条失败落 **2 条**（V-943）、两台都要收；
   这边一条落 **1 条**、只有被连那台。**条数口径不能跨库套。**

### 47.9 日志里的错误码是 **-4043**，不是客户端看到的 **1045**（V-1079）

```
客户端：ERROR 1045 (42000): Access denied for user 'root'@'...' (using password: YES)
日志  ：[INFO] check_user_access ... password error(tenant_name=sys, user_name=root,
         client_ip_=ob-client, ret=-4043, ret="OB_PASSWORD_WRONG")
```

1. ★★★★★ **判据**：按 `-1045` grep `observer.log` 得 **0 条** ⇒ **假零**。
   要 grep 文本 `password error` 或 `OB_PASSWORD_WRONG`，数字用 **`-4043`**。
2. ★★★★★ 同类坑：OB 的失败登录日志是 **INFO 级**（`[INFO] check_user_access`），
   不是 `[ERROR]`。按级别过滤（只看 `-level ERROR`）也会漏。
3. ★★★★ 现场动作：给出「这段时间没有爆破」之前，先用**已知的一条失败登录**验证
   grep 模式确实能命中 —— 否则你验证的是「我的过滤器」，不是「有没有人打过」。

### 47.10 多机下落盘审计**仍然是 0 字节**，每台各建各的 `.aud`（V-1080）

```
.178/audit/observer_241361_202611041510141727933313.aud   0 B
.178/audit/observer_244798_20261104151548163425153.aud     0 B   ← 第二次启动
.180/audit/observer_477501_20261104151015-1787155583.aud   0 B
```

期间做过：建表、insert、select、失败登录。

1. ★★★★★ **判据**：§46 的「CE 5.0.1 落盘审计开不起来」**在多机上同样成立**，
   而且每台**各自建 `.aud`**，文件数 = **该机启动次数**（不是全局段数，也不是集群段数）。
2. ★★★★ 现场误判：两台各看到 1~2 个 `.aud`，写成「有 2~3 段落盘审计」——
   实际每段都是 0 字节。**先看大小列，再看个数。**
3. ★★★ 企业版不适用本条；CE 上落盘审计这条路直接放弃，转 `GV$` + 事件日志。

### 47.11 一条顺带的观察：`LBACSYS` / `ORAAUDITOR` 这两个库**在 MySQL 模式下也在**

`show databases` 在 MySQL 模式的 sys 租户里能列出：

```
information_schema, LBACSYS, mysql, oceanbase, ocs, ORAAUDITOR, SYS
```

但 `create tenant ... ob_compatibility_mode='oracle'` 仍是 `ERROR 1235 Not support oracle mode`（V-1066）。

1. ★★★★ **判据**：**库名在 ≠ 模式可用。** 看到 `ORAAUDITOR` 就判「Oracle 审计能用」，
   是 V-1066 那个坑的翻版（表在 ≠ 路通）。
2. ★★★ 现场用法：判「这个库支不支持 Oracle 审计」只有一个办法 —— **跑一次 `AUDIT` 语句**。

- **A460** → V-1024 · **A461** → V-1025（§38 两份审计的合并方法：**「两侧都有记录」要先分「同源重叠」（basebackup 带过去的历史，内容逐条相同、实测 339/339）与「并行重叠」（各写各的、实测 28/33 ⇒ **脑裂硬证据**）**，重合度 ≥90% 判同源；空档要单独解释（可能是写被卡住）；工具 `scripts/merge_standby_audit.py` / **真 `kill -9` 同样不毁审计文件**（corrupted 仍 0、记录 470→478 连续）⇒ 强化 §37.3：任何杀法都不重建、「断电导致文件空了」站不住）
- **A462** → V-1026 · **A463** → V-1027（§39 两个边界：**CM 的 `cmServerRelation` 必须列全所有节点**（源码校验 `cms_count != device_count` 抛异常）⇒ CM 靠多节点仲裁、**单台装不了「管主备」的 CM**（OM 一节点一实例，同机双实例表达不出来），且只能随集群部署、会重装实例 —— **源码判据，未实测部署** / **合并前必须对时**：一侧慢 30 秒就能把「同源重叠 339/339」翻成「并行重叠 220/224」⇒ 工具已加自动配准，校正后仍有分钟边界碎片、判读看主体段）
- **A464** → V-1028 · **A465** → V-1029 · **A466** → V-1030 · **A467** → V-1031 · **A468** → V-1032 · **A469** → V-1033 · **A470** → V-1034 · **A471** → V-1035（§40 CM 两节点集群实测：**干净切换只有提升方留痕**（三次各 12 秒、降级方零记录）⇒ 数条数重建切换史 / **装 CM 后 `kill -9` 主库 16 秒自动 failover**（备库接管、原主降备，pid 114103→132797）⇒ **V-1020「不自动切」只在无 CM 时成立** / **`detail_info` 分 `switchover`/`failover` 且两者 `type` 相同** / **`kill -9 cm_server` 自愈且 `dn` 不动** ⇒ 两个「宕机」分开问 / **被杀那台零留痕、连 `system_stop` 都没有**，服务重启不重建审计文件 / **两节点审计真实交集 0 条**、`application_name` 定向验证 ⇒ 两台都必收 / **`detail_info` 做 key 造 142 条假交集**（心跳占 60~65%）⇒ 必须带 `client_conninfo` / **备库只写心跳不写业务** ⇒ 修正 V-1015 的绝对化表述）
- **A472** → V-1036 · **A473** → V-1037 · **A474** → V-1038 · **A475** → V-1039 · **A476** → V-1040（§41 断电 vs 强杀：**`len` 含 20 B 头**（「203 B 附加块」是错的）/ **断电前后一字节不差**、尾部完整不能证明没断过电 / **关机序列的有无**才是判据（`Crash recovery kernel arming` 不算）/ **`journalctl --list-boots` 只有一条是假零**、`pg_log` 文件数只证数据库重启 / **`still running` 不是断电标志**，结束时间下次启动回填）
- **A477** → V-1041（§42 停库方式的可区分性：**四种停法 `system_stop`/`system_start` 全 0 条** ⇒ CM 环境下「合法运维停机」与「攻击者 `gs_ctl stop -m fast`」**审计上完全分不出**；V-1032 的「没有 `system_stop`＝强杀旁证」**只在无 CM 时成立**；审计最远只能到「停过」，**到不了「谁停的」**）
- **A478** → V-1042 · **A479** → V-1043 · **A480** → V-1044 · **A481** → V-1045 · **A482** → V-1046 · **A483** → V-1047 · **A484** → V-1048 · **A485** → V-1049（§43 网络分区：**两节点无仲裁时不是双主而是双方都 Pending 拒服务**、最终按 LSN 选主 / **`failover success` 可连刷 11 条却从未服务**、条数=时长÷14 s 抖动 / 同一故障两轮 11 条 vs 6 条、两台记的不是同一件事 / **原主最后 3 行永久丢失且审计零记录**，`id` 跳号 21 个里只有 3 个真丢（误判 7 倍）/ 停服侧审计 94 秒一字节不动 / **`CREATE TABLE` 不留审计**（`audit_enabled=on` 也不行）/ 重建不抹历史但索引停在重建时刻 / **有 `system_stop` 反而是 CM 停的**）
- **A486** → V-1050 · **A487** → V-1051 · **A488** → V-1052 · **A489** → V-1053 · **A490** → V-1054 · **A491** → V-1055（§44 CM 全灭：**杀一层 1 秒补回、三层才算全灭** · 主库照写、审计照写 ⇒ **「审计连续」证明不了 CM 活着** · 审计与 `pg_log` **零记录**，只有当场 `cm_ctl` 的 `CMServer State` 说得出**且退出码为 0** · 全灭时长 = `60 − 秒数`（46/11/58 s）· `/var/log/cron` 每分钟都有记录**≠ 重启过**（要看 PID）· CM 不在时**备库不提升**）
- **A492** → V-1056 · **A493** → V-1057 · **A494** → V-1058 · **A495** → V-1059 · **A496** → V-1060 · **A497** → V-1061（§45 同步复制三档：**`synchronous master is now standalone` ＝ 主库已放弃同步，之后的提交可能没复制** · **「写挂住」说明 CM 已经不在了**（CM 在只会看到只读/连不上）· **CM 恢复瞬间能写的主库立刻 Pending**，是正确拒绝不是故障 · **`most_available_sync=on` 降级提交 80 次只出去 38 次、丢 42 行且零报错** · **「审计里没有 DML」先查 `audit_dml_state`（默认 0）**，开成 1 后完整 SQL 都在 · **`gs_ctl` 的 `Primary/Normal` 不能证明能写**，必须在 SQL 层试写）

- **A498** → V-1062 · **A499** → V-1063 · **A500** → V-1064 · **A501** → V-1065 · **A502** → V-1066 · **A503** → V-1067 · **A504** → V-1068 · **A505** → V-1069 · **A506** → V-1070（§46 单机审计面：`obd` 缓存状态 / `.aud` 全 0 / `audit_trail` 五档全 4147 / `GV$` 2 分钟窗口 / 重启清零 / 代理 IP / 失败登录只进日志）
- **A507** → V-1071

 · **A508** → V-1072 · **A509** → V-1073 · **A510** → V-1074 · **A511** → V-1075 · **A512** → V-1076 · **A513** → V-1077 · **A514** → V-1078 · **A515** → V-1079 · **A516** → V-1080（§47 多 observer：2 副本停一台即全停 / `GV$` 实时聚合 / `svr_ip` 是接入点不是 leader / `V$` 本机 `GV$` 跨机 / 重启被内部 SQL 灌满 / 未重启那台也被覆盖 / `observer.log` 无 SQL 原文 / 失败登录只落被连那台 / 日志错误码 -4043 / 多机 `.aud` 仍 0 字节）

## §48 ★★★★★ openGauss CM 主备：**备库的审计是「两段结构」**，写尝试只在 `pg_log`（2026-11-05 实测 · V-1087~V-1089）

> 触发场景：现场只剩备库 / 只收到备库审计 / 要在备库上核「谁改了这个表」。

### 48.1 备库 `dml_action` 0 条 ≠ 没被改过（V-1087）

同一窗口、同一批 DML（主库本地 insert 3 行 / update 1 行 / delete 1 行，`audit_dml_state=1` 已生效）：

| 节点 | 角色 | `dml_action` | `dml_action_select` | 登录类 |
|:--|:--|--:|--:|--:|
| `ogcm2` | 主 | **3**（`detail_info` 是完整 SQL） | 705 | 28 / 28 |
| `ogcm1` | 备 | **0** | 787（含本机 5 条） | 23 / 23 |

1. ★★★★★ **判据**：**复制回放不经过 SQL 层**，DML 审计只写在**接收请求的那台**。
   ⇒「谁改了这个表」只在主库侧答得了；**不能拿备库的 0 条否认写入**。
2. ★★★★★ **修正 V-1035**：V-1035 的「备库只写心跳、不写业务」是**没人连备库**的场景（`gsql` 业务列 0）；
   一旦有人在备库上连接查询，**登录 / `select` 审计照写** ⇒ 准确说法是
   「不写**回放的业务变更**」，不是「备库不写审计」。
3. ★★★★ 与 V-1015 区分：`gs_basebackup` 建的备库是**冻结快照**（有历史、新增到不了）；
   CM 流复制备库**持续写自己的会话审计**。两个现象别互相套。

### 48.2 备库写尝试：审计静默、`pg_log` 有 `25006`（V-1088）

```text
ERROR:  cannot execute INSERT in a read-only transaction        ← 备库审计：0 条
2026-11-05 09:43:57 ... [BACKEND] ERROR:  cannot execute INSERT in a read-only transaction   ← pg_log：25006
```

1. ★★★★★ **判据**：审计里「没有 DML、也没有失败记录」**不能**推出「没人试图写备库」；
   写尝试只落 `pg_log`，按 SQLSTATE **`25006`** 或文本 `read-only transaction` 查。
2. ★★★★★ **备库可读 ≠ 被写**：本次备库读到的行是 `1:a` / `2:b2`（**已含主库 UPDATE 后的值**），
   DDL 也立刻可见 —— 这只证明「它跟着主库走」。判「被写」= 写尝试被拒 + 主库侧有无 `dml_action`。
3. ★★★★ 写尝试的会话在审计里只剩 `login_success` / `user_logout`（每次 `gsql` 一条）：
   只看到「有人登录过」，看不到他想干什么。

### 48.3 开 DML 审计：`set` 是断的，必须 `gs_guc reload`（V-1089）

```text
gsql> set audit_dml_state=1;
ERROR:  parameter "audit_dml_state" cannot be changed now       ← 55P02，但后续 SQL 照跑
```

1. ★★★★★ **判据**：会话级 `set` 无效且**不中断后续语句** ⇒ 照它跑完再查审计，
   得到的是「`dml_action` 0 条」的**完美假零**。必须
   `gs_guc reload -D /opt/ogcm/data/dn -c "audit_dml_state=1"` + `show` 复核。
2. ★★★★ **反查**：`pg_log` 里的 `55P02` ＝ 当时有人 SET 且失败 ⇒ 那一段「审计为空」不是「没发生」。
3. ★★★ 补强 V-1060：原文只说「开成 1 后完整 SQL 都在」，**没说怎么开**。

### 48.4 现场取数顺序（照这个走，别自创）

1. 先问「你在哪台机器上查」（V-1015 / V-1035）；
2. 备库上先看 `dml_action` 是否 0 —— **0 不代表没写**，把结论留给主库；
3. 主库侧查 `dml_action`（**先 `show audit_dml_state`，再看 `pg_log` 有无 `55P02`**）；
4. 判「有人在备库动过手」→ `pg_log` 查 `25006`；
5. 判「有没有人连过备库查数据」→ 备库审计里找非 `cm_agent` 的 `client_conninfo` + `dml_action_select`。

- **A519** → V-1087 · V-1088 · V-1089（§48 备库审计归属：**备库 dml 0 条 ≠ 没被改过**（回放不审计，修正 V-1035 绝对化读法、与 V-1015 冻结快照区分）· **备库写尝试审计静默、只有 `pg_log` 的 `25006`**，且**能读 ≠ 被写** · **`set audit_dml_state=1` 静默失败（`55P02`）、后续 SQL 照跑** ⇒ 必须 `gs_guc reload` + `show` 复核，`pg_log` 可反查真因）
## §49 ★★★★★ MySQL 提权面：从 SQL 权限到系统命令（2026-11-10 实测 · V-1473~V-1480）

> **环境**：MySQL 5.7.44 官方 Linux 二进制包隔离实例（openEuler 24.03 SP4，端口 3307，
> `mysqld --user=root --daemonize`，socket `/root/mysql5744_lab/mysql.sock`）；所有动作落在
> `/root/mysql5744_lab/` 内，每臂做完即撤销并复验归零。
> **UDF 样本**：现场用包内 `include/mysql.h` 自编译的 16,016 B 最小件，只导出 `sys_exec(cmd)`
> （`fork` + `execl("/bin/sh","sh","-c",cmd)`），**未引入任何外部二进制**。

<!-- DB-PRIVESC-COVERAGE:BEGIN -->
| 提权面 | 关键证据载体 | 判据 |
|:--|:--|:--|
| UDF 加载与执行 | mysql.func / plugin_dir / binlog 的 DDL | V-1473 |
| 文件读写白名单 | secure_file_priv / OUTFILE / LOAD_FILE | V-1474 |
| 导出目录的落地物 | INTO OUTFILE 产物权限与落点 | V-1475 |
| 日志写文件 | general_log_file 与头部三行 | V-1476 |
| 后门账户 | mysql.user / user.MYD / GRANT 语义 | V-1477 |
| 触发器与事件 | TRIGGERS / EVENTS / event.MYD | V-1478 |
| 事后回溯 | performance_schema.events_statements 消费者与保留期 | V-1479 |
| 属主前置 | ps -o user / plugin_dir 属主 | V-1480 |
<!-- DB-PRIVESC-COVERAGE:END -->

### 49.0 为什么必须单列：库内的四段链

数据库提权在现场不是一步，而是**四段**：拿到库账号 → 拿到文件写面 → 投放可执行件 → 由 `mysqld`
以**它的身份**执行。四段里前两段常被当成「只是数据库权限」，最后一段才是真正的 OS 权限提升。
本节的全部判据都围绕一件事：**每一段各留什么痕、哪些载体是默认沉默的**。

### 49.1 先做两行判定：这条链到底成不成立（V-1480）

```bash
ps -o user,pid,args -p $(pgrep -f '[m]ysqld' | head -1)   # ① mysqld 以谁的身份跑
ls -ld $(mysql -e 'SELECT @@plugin_dir' -N)                # ② plugin_dir 归谁、能不能写
```

实测本环境：① `USER=root`，启动参数含 `--user=root`；② `plugin_dir` 为 `root:root 755`。

1. ★★★★★ **判据**：`mysqld` 以 `root` 运行时，任何 UDF 执行即等于 **OS root**（本节实测
   `sys_exec('id')` 回读 `uid=0(root)`）。这一行比后面所有日志都重要 —— 它决定「数据库失陷」是否
   已经等于「主机失陷」。
2. ★★★★ **判据**：官方 tar.gz 的 `plugin_dir` 属主是 `root:root 755`。若 `mysqld` 以 `mysql`
   身份运行，则**纯 SQL 侧无法把 `.so` 投进 plugin_dir**，UDF 链需要额外的文件写前置
   （本地提权、目录属主错误、或有人把 `plugin_dir` 指到可写目录）。
   ⇒ 现场别急着下「SQL 注入能直接提权」的结论，先把这两行贴进报告。
3. ★★★ **反例**：把「UDF 存在」直接读成「攻击者执行过命令」也不成立 —— 见 49.2 的载体分布。

### 49.2 UDF：四个载体里三个是沉默的（V-1473）

```sql
-- 前置：把自编译的 udf_sys_exec.so 放进 plugin_dir（本臂用 root cp 模拟「已有文件写权限」）
CREATE FUNCTION sys_exec RETURNS INTEGER SONAME 'udf_sys_exec.so';   -- rc=0
SELECT sys_exec('id > /root/mysql5744_lab/udf_evidence.txt; echo UDF_RAN >> ...');  -- 返回 0
```

| 载体 | 实测结果 | 取证价值 |
|:--|:--|:--|
| `mysql.func` | `sys_exec / ret=2 / dl=udf_sys_exec.so / function` | ★★★★★ 最稳的事后证据 |
| `plugin_dir` | 新增 `udf_sys_exec.so`（16,016 B，属主 root） | ★★★★ 文件名 = SONAME，可直接比对 |
| `error.log` | 行数 **335 → 335**（**零增量**） | ✘ 完全不留痕 |
| binlog | **只记 `CREATE FUNCTION` 的 DDL**（命中 2 次）；`SELECT sys_exec(...)` 不写 | ★★★ 证明「注册过」，不证明「执行过」 |
| `general_log` | 默认 OFF；**打开后**才记 `Query SELECT sys_exec('id -u > /dev/null')` | ★★★ 取决于开没开 |

1. ★★★★★ **判据**：UDF 加载**成功与失败都不写 `error.log`**。对照臂用不存在的
   `no_such_udf.so`：客户端拿到 `ERROR 1126 ... cannot open shared object file`，而 `error.log`
   仍停在启动那几行 ⇒ **别用「错误日志干净」否定 UDF**。
2. ★★★★★ **判据（进程树）**：执行中的系统命令是 **`mysqld` 的子进程**。实测
   `ps -eo pid,ppid,user,args`：`sleep 6` 的 `PPID = 2349` = `mysqld` 的 PID。
   ⇒ 现场若还来得及，用 `ps --forest` / `auditd` / `psacct` 抓这一瞬间；命令结束即消失，
   **不能靠事后 `ps` 复盘**。
3. ★★★★ **判据（离线）**：`mysql.func` 是 MyISAM 表，停服后
   `tr -cd '\11\12\15\40-\176' < data/mysql/func.MYD` 直接读出 `sys_exec` 与 `udf_sys_exec.so`
   —— 连库都不用起。这条对「机器已被关机/镜像取证」最有用。
4. ★★★ **清除顺序**：`DROP FUNCTION` → 删 `plugin_dir` 里的 `.so` → 复核
   `SELECT COUNT(*) FROM mysql.func` 归零 + 目录无同名文件。只删文件不 DROP，重启后函数会报错；
   只 DROP 不删文件，等于把可执行件留在现场。

### 49.3 `secure_file_priv`：一个变量两副面孔（V-1474）

| 取值 | `INTO OUTFILE` | `LOAD_FILE('/etc/passwd')` |
|:--|:--|:--|
| `NULL`（默认） | `ERROR 1290`，客户端 rc=1 | **返回 `NULL`，不报错，rc=0** |
| 目录（`/root/mysql5744_lab/outf/`） | 目录内成功；目录外仍 `1290` | 目录内文件返回内容；目录外仍 `NULL` |

1. ★★★★ **判据**：`LOAD_FILE` 被拒时**静默返回 NULL**。实测客户端连 rc 都是 0，
   `error.log` 无新增 ⇒ 「查询成功但结果是 NULL」**不能**写成「文件不存在」或「没被读过」；
   反过来也不能写成「读到了」。
2. ★★★★ **判据**：`secure_file_priv` **同时约束读与写**，且是**白名单目录**而非开关：
   设为目录后，目录内 `LOAD_FILE` 能读回 `root:x:0:0:Super User:/r`，目录外依旧 `1290` / `NULL`。
3. ★★★★★ **现场 IOC**：`SELECT @@secure_file_priv` 本身就是一条高危指标。默认 `NULL`；
   若现场是非空目录（尤其指向 web 根、`/tmp`、上传目录），说明**有人为文件读写面开过口**，
   此时要把该目录当「攻击者工作区」整目录取证。

### 49.4 用 `general_log` 当投放器：webshell 的头三行长什么样（V-1475 / V-1476）

```sql
SET GLOBAL log_output='FILE';
SET GLOBAL general_log_file='/root/mysql5744_lab/www/ir_shell.php';
SET GLOBAL general_log=ON;
SELECT '<?php /* IR_PROBE */ echo 1; ?>';
SET GLOBAL general_log=OFF;
```

落地文件 **760 B / 11 行**，前三行是固定头：

```text
/root/mysql5744_lab/.../bin/mysqld, Version: 5.7.44-log (MySQL Community Server (GPL)). started with:
Tcp port: 3307  Unix socket: /root/mysql5744_lab/mysql.sock
Time                 Id Command    Argument
```

1. ★★★★ **判据（指纹）**：被日志写出来的 webshell **不是干净的 PHP 文件**，头部带 mysqld 版本横幅 +
   `Tcp port / Unix socket` + 列名。现场看到「web 目录里有个 `.php` 头三行是 SQL 日志」即可定性。
2. ★★★★ **判据（自写不对称，接 V-1465）**：`grep -c 'general_log' 文件` = **1** ——
   命中的是 `SET GLOBAL general_log=OFF`，**开启那条不记**。⇒ 「日志里没有开启动作」推不出「没开过」。
3. ★★★ **判据**：整个投放过程 `error.log` **零增量**；文件属主/权限随 `mysqld` 的运行身份
   （本环境 root，`640`）。
4. ★★★★ **判据（OUTFILE 产物，V-1475）**：`INTO OUTFILE` 在 `secure_file_priv` 为目录时能写，
   但**只能写该目录**，产物权限是 **`0666`（world-writable）**。web 目录里出现 `0666` 且属主为
   数据库运行身份的新文件，与「日志头三行」是同一族证据。

### 49.5 后门账户：`NO_AUTO_CREATE_USER` 不是保险丝（V-1477）

```sql
-- 对照臂 A（无口令的隐式建用户）
GRANT SELECT ON ir_probe.* TO 'irnopw'@'%';
ERROR 1133 (42000): Can't find any matching row in the user table      -- 被拦

-- 对照臂 B（带口令）
GRANT ALL PRIVILEGES ON *.* TO 'irgrant'@'%' IDENTIFIED BY '...';      -- rc=0，账户建成
```

1. ★★★★★ **判据**：5.7 默认 `sql_mode` 含 `NO_AUTO_CREATE_USER`，但它**只禁止「无口令的隐式建用户」**；
   带 `IDENTIFIED BY` 的 `GRANT` 照样建账户并授全权（实测 `Super_priv=Y`）。
   ⇒ **「有 NO_AUTO_CREATE_USER，所以不可能用 GRANT 建后门号」是错判据**，会漏掉一整类账户。
2. ★★★★ **判据（三处证据）**：① 服务端 `mysql.user`（`user/host/plugin/authentication_string`）；
   ② 离线 `user.MYD` 明文含账户名与 `*` 哈希；③ binlog 里是
   `IDENTIFIED WITH 'mysql_native_password' AS '*4759A7CC...'`（哈希，不是明文）。
   三处形态不同，**按单一模式 grep 必漏**（纪律 78）。
3. ★★★ **判据**：后门账户的价值是「可读 `mysql.user`、可再建号」；`WITH GRANT OPTION` 与
   `Super_priv=Y` 要在 `mysql.user` 里逐列看，不要只看 `user` 一行是否存在。

### 49.6 持久化两型：触发器与事件（V-1478）

```sql
CREATE TRIGGER ir_probe.trg AFTER INSERT ON ir_probe.t FOR EACH ROW
  INSERT INTO ir_probe.shadow VALUES (NEW.id);
CREATE EVENT ir_probe.ev ON SCHEDULE EVERY 1 MINUTE DO INSERT INTO ir_probe.t VALUES (9999);
```

1. ★★★★ **判据（事件）**：`information_schema.EVENTS` 里 `STATUS=ENABLED`，但
   `SELECT @@event_scheduler` = **OFF** ⇒ **状态位 ≠ 会执行**。现场别用「ENABLED」当「已生效」，
   也别用「调度器 OFF」当「没有事件后门」。
2. ★★★★ **判据（触发器）**：触发器的**副作用在 binlog 里可见**（本臂 `shadow` 命中 4 次），
   但 `general_log` 关闭时一条都没有；`mysql.general_log` 表在 `log_output=FILE` 下恒 0 行
   （接 V-1465）。
3. ★★★★ **判据（离线）**：停服后 `data/mysql/event.MYD` 用 `tr -cd` 直接读出
   `ir_probe / ev / INSERT INTO ir_probe.t VALUES (9999)` —— 事件体是明文。
4. ★★★ **一处坑**：触发器里写**自己这张表**会得到 `ERROR 1442`（`Can't update table ... already used`），
   这**不是**「触发器没生效」，换一张目标表即成立。

### 49.7 事后回溯：默认查不到 SQL 是常态（V-1479）

| 消费者 | 5.7.44 默认 | 行为 |
|:--|:--|:--|
| `events_statements_current` | YES | 仅当前语句 |
| `events_statements_history` | YES | **每线程 10 行，会话断开即释放** |
| `events_statements_history_long` | **NO** | 开启后全局环形（10,000 行），**跨会话保留** |

实测：会话存活时 `history` 命中 1；会话结束后 **0**。打开 `history_long` 后，同一型语句在会话
结束后仍为 1（第二轮 2/2，只增不减）。

1. ★★★★★ **判据**：默认配置下「事后在 `performance_schema` 里查不到那条 SQL」是**正常的**，
   不能据此说「没执行过」；`history` 随连接释放，只有 `history_long` 才是跨会话的。
2. ★★★★ **判据**：`history_long` 由 `NO` 改成 `YES` 的动作，**`error.log` 无记录、binlog 0 命中**
   ⇒ 这是一次**静默的取证能力变更**。现场若发现它是 `YES`，说明有人动过配置，
   应连同 `setup_consumers` 的变更时间一起问。
3. ★★★ **判据（探针设计）**：用 `SQL_TEXT LIKE 'X%'` 找语句会**整条漏掉**（语句以 `SELECT` 开头，
   必须写 `%X%`）；用字面量做探针还会**命中探针自己** ⇒ 用 `CONCAT` 拼模式 + 前导 `%`。

### 49.8 现场处置顺序（照这个走）

1. **先判身份**：`ps -o user ... mysqld` + `ls -ld plugin_dir` → 决定「是否已等于主机失陷」（49.1）。
2. **先快照再动手**：`mysql.func`、`plugin_dir` 清单与 mtime、`error.log`、binlog、`mysql.user`、
   `user.MYD`、`event.MYD`、`TRIGGERS`/`EVENTS` 导出。**别先重启库**（重启会重建日志，纪律 73）。
3. **查文件面**：`@@secure_file_priv`、web 根下新文件（头三行 + `0666`）、`/tmp` 下的 `.so`。
4. **查账户面**：`mysql.user` 全量 + `SHOW GRANTS` + 离线 `user.MYD` 交叉（49.5）。
5. **查执行面**：`auditd` / `psacct` / EDR 的 `ppid=mysqld` 短命进程；UDF 命令通常已无现场。
6. **清除**：`DROP FUNCTION` → 删 `.so` → `DROP TRIGGER/EVENT` → `DROP USER` → 复原
   `secure_file_priv` / `general_log_file` → 重启后复验四项归零。
7. **复核**：`mysql.func` 0 行、`plugin_dir` 无新增、`EVENTS` 0 条、`mysql.user` 无异常账户。

### 49.9 边界（如实声明）

- 只在 MySQL 5.7.44 + openEuler 24.03 SP4 + `--user=root` 的隔离实例上实测；MySQL 8.0 /
  MariaDB / 云托管 RDS 的对应形态**本轮未跑**，按纪律 29 不写「环境不支持」。
- UDF 样本是**自编译最小件**，只验证「加载 → 执行 → 留痕」这条主干；不覆盖具体利用工具的
  落地路径与免杀差异。
- 未做：`--skip-grant-tables` 启动参数型提权、`plugin_dir` 属主错误的真实利用链、
  半同步/GTID 下的 binlog 形态、审计插件（`server_audit`）对本节六类动作的覆盖差异。

### 49.10 8.4 与 5.7 的八处差异（2026-11-10 实测 · V-1481~V-1488）

> **环境**：MySQL **8.4.11** 官方 Linux tar.xz（glibc2.28 构建）在**同一台** openEuler 24.03 SP4 上，
> 隔离实例端口 **3309**（避开 5.7 的 3307/3308），目录 `/root/mysql8411_lab/`，`--user=root`，
> `--initialize-insecure`。8.4 的 UDF 样本另编一份（8.4 头文件里 `my_bool` 已移除，初始化用 `bool`），
> 同样是 16,016 B 最小件。
>
> ★ **本节存在的理由**：5.7 与 8.4 的默认面**在四个方向上相反**，把 5.7 的判据直接搬到 8.4 会得到
> **完全错误的结论**（下面每条都标了「5.7 怎么写 / 8.4 怎么改」）。

<!-- DB-PRIVESC-COVERAGE-84:BEGIN -->
| 提权面 | 关键证据载体 | 判据 |
|:--|:--|:--|
| 工具链可用性 | tar.xz / ldd / 客户端版本串 | V-1481 |
| 默认 binlog | @@log_bin / binlog.0000NN 文件名 | V-1482 |
| 认证失败留痕 | log_error_verbosity / Access denied / MY 码 | V-1483 |
| 事件执行面 | event_scheduler / EVENTS.STATUS / 实测行数 | V-1484 |
| 离线数据字典 | mysql.ibd / .MYD 缺失 / 明文残留 | V-1485 |
| 账户与认证插件 | GRANT 语法 / caching_sha2_password 哈希 | V-1486 |
| UDF 注册载体 | mysql.func 列变更 / plugin_dir / error.log | V-1487 |
| 客户端文件面 | local_infile / X Plugin 33060 | V-1488 |
<!-- DB-PRIVESC-COVERAGE-84:END -->

#### 49.10.1 工具链：8.4 在同一台机器上「直接可跑」（V-1481）

| 项 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| 客户端 | 缺 `libncurses.so.5`，装 `ncurses-compat-libs` 才跑 | **`Ver 8.4.11 for Linux on x86_64`，直接可跑** |
| `mysqld` | 直接可跑 | 直接可跑（`ldd` 无 not found） |
| 解包后体积 | 约 2.9 GB（tar.gz） | **1.5 GB**（tar.xz，832 MB 压缩包） |

★ **判据**：「5.7 客户端要补 ncurses5」不能外推到 8.4 —— 8.4 用的是 glibc2.28 基线构建，
本机 glibc 2.38 下**零依赖缺口**。现场别先急着装包，先跑 `--version`。

#### 49.10.2 默认 `log_bin=ON`：8.4 里「默认没有 binlog」是错判据（V-1482）

| 变量 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `log_bin` | **OFF** | **ON** |
| binlog 文件名 | `mysql-bin.000001`（自定义） | **`binlog.000001`（默认前缀，不含主机名）** |
| `binlog_format` | ROW（本环境为复制开启） | **ROW（默认）** |
| `general_log` | OFF | OFF（一致） |
| `secure_file_priv` | NULL | **NULL**（一致） |

★★★★ **判据**：在 8.4 现场，**默认就有 binlog**。5.7 时代「没开 binlog 所以查不到」这条经验
在 8.4 会直接导致漏证；反过来，8.4 的 binlog 文件名是 `binlog.000001` 这种**无主机名前缀**的形态，
按 `*mysql-bin*` 或主机名 glob 找不到文件时，先 `SHOW BINARY LOGS` 看真名。

#### 49.10.3 认证失败：`verbosity=2` 下只有插件警告，没有 `Access denied`（V-1483）

```text
-- 默认（log_error_verbosity=2），一次错误口令登录：error.log 14 → 15 行（+1）
[Warning] [MY-013360] [Server] Plugin sha256_password reported: '...' is deprecated ...
-- 改成 3 之后再试：15 → 17 行（+2）
[Note] [MY-010926] [Server] Access denied for user 'probe_wrong'@'localhost' (using password: YES)
```

★★★★ **判据**：8.4 默认 **`log_error_verbosity=2`**（5.7 默认 3）⇒ 认证失败**默认不写
`Access denied`**，只留一条 `sha256_password` 插件的 deprecation 警告。
⇒ 按 `Access denied` grep 得 0 条，**不能**判「没人试过口令」；要看 `[MY-010926]` 或把 verbosity 提到 3 复现。
⇒ 反过来，8.4 的日志行带 `[MY-xxxxx]` 码，`Access denied` 的码是 **`MY-010926`**，比文本更稳。

#### 49.10.4 `event_scheduler` 默认 ON：8.4 的事件**真的会跑**（V-1484）

| 项 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `@@event_scheduler` | **OFF** | **ON** |
| 建事件后 `EVENTS.STATUS` | ENABLED（但不执行） | ENABLED（**执行**） |
| 实测 | 建事件后等一段时间，目标表 **0 行** | 建事件后 **68 秒内目标表 2 行** |

★★★★★ **判据**：同一条「事件 ENABLED ≠ 会执行」，在 5.7 成立、**在 8.4 不成立**。
8.4 默认调度器开着，事件会真落地 ⇒ 现场在 8.4 上发现恶意事件，必须按「已在执行」处置；
在 5.7 上则要先看 `@@event_scheduler` 再决定。**这是两版结论相反的一条。**

#### 49.10.5 数据字典搬进 `mysql.ibd`：`.MYD` 那条路在 8.4 断了（V-1485）

| 项 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `data/mysql/user.MYD` | 存在，**明文**账户名 + `*` 哈希 | **不存在**（`ls *.MYD` → No such file） |
| 系统表落点 | MyISAM 文件（`mysql.func.MYD` / `event.MYD` / `user.MYD`） | `mysql.ibd`（单一 InnoDB 表空间，27 MB） |
| 离线可读性 | `tr -cd` 直接读明文 | 仍能在 `mysql.ibd` 里捞到**账户名与插件名明文**（`caching_sha2_password` 命中 8 次、`irb` 命中），但**没有按表切分的文件** |

★★★★ **判据**：5.7 的取证捷径「停服后用 `tr -cd` 读 `user.MYD`」**在 8.4 上不存在**。
8.4 必须起库查 `mysql.user`，或者对 `mysql.ibd` 做**页级/字符串级**提取（能捞到账户名与插件名，
但拿不到「哪一行属于哪张表」的结构）。⇒ 报告里不能写「无 .MYD ⇒ 没有账户证据」，
只能说「需起库或解析 ibd」。

#### 49.10.6 账户面：`GRANT ... IDENTIFIED BY` 已成语法错误，插件也换了（V-1486）

| 臂 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `GRANT ... TO 'x'@'%' IDENTIFIED BY '...'` | **rc=0，建号并授全权** | **`ERROR 1064` 语法错误** |
| `CREATE USER ... IDENTIFIED BY` | 可用（`mysql_native_password`） | 可用（默认 **`caching_sha2_password`**） |
| `IDENTIFIED WITH mysql_native_password` | 可用 | **`ERROR 1524` Plugin 'mysql_native_password' is not loaded** |
| 哈希形态 | `*0AFEBC3C...`（41 字符） | **`$A$005$...`**（caching_sha2 格式） |
| `authentication_policy` | 无此变量 | `*,,` |

★★★★ **判据**：5.7 那条「用 GRANT 一条语句建后门号」的路径在 8.4 **走不通**（语法错误），
但**不代表建不了号** —— `CREATE USER + GRANT` 两步照样成，只是哈希形态换成 `$A$005$`。
⇒ 账户排查的正则要同时覆盖 `*XXXX`（5.7）与 `$A$00N$`（8.0+）两种形态，按单一形态扫必漏（纪律 78）。
⇒ `mysql_native_password` 在 8.4 **默认未加载**，别把它写进「可用认证方式」。

#### 49.10.7 UDF 链在 8.4 仍成立，但注册表结构变了（V-1487）

```text
mysql> SHOW TABLES FROM mysql LIKE 'func';   → func
mysql> SELECT name, dl, type FROM mysql.func; → sys_exec | udf_sys_exec84.so | function
mysql> SELECT sys_exec('id > ...');           → 0，落地文件 uid=0(root)
```

| 项 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `mysql.func` 列 | `name / ret / dl / type` | **`name / dl / type`（`ret` 列已移除）** |
| `error.log` | 335 → 335（零增量） | **17 → 17（零增量）** |
| binlog | 只记 `CREATE FUNCTION` 的 DDL | 同样只记 DDL（`CREATE FUNCTION sys_exec ... SONAME 'udf_sys_exec84.so'`） |
| 编译差异 | `my_bool` 初始化 | **`bool`（`my_bool` 已移除）** |
| 执行身份 | `--user=root` ⇒ `uid=0` | 同（`uid=0`） |

★★★★ **判据**：UDF 提权链**跨版本成立**，但「查 `mysql.func` 的 `ret` 列」在 8.4 会报未知列；
按 5.7 的列名写死的巡检脚本会在 8.4 上直接失败（不是「没有 UDF」）。
⇒ 判据应写 `SELECT name, dl, type FROM mysql.func`，不要带 `ret`。

#### 49.10.8 客户端面：`local_infile` 默认关、多一个 33060（V-1488）

| 项 | 5.7.44 | 8.4.11 |
|:--|:--|:--|
| `local_infile` | **ON（1）** | **OFF（0）** |
| X Plugin | 无 | **默认监听 `*:33060`（`/tmp/mysqlx.sock`）** |
| `general_log` 头三行 | 版本横幅 + `Tcp port/Unix socket` + 列名 | **同型**（仅版本串变 `8.4.11`） |
| 日志写 webshell 产物 | 760 B / 11 行 | **751 B / 11 行**（头三行同构） |

★★★★ **判据**：8.4 默认**关掉** `local_infile`（5.7 默认开）⇒ 「客户端侧 `LOAD DATA LOCAL` 读文件」
这条链在 8.4 默认不成立，但**可以被人为打开**，现场要看 `@@local_infile` 的实际值。
★★★★ **判据**：8.4 **默认多监听 33060（X Protocol）**，账本与防火墙清单里常漏这一条；
`ss -lntp` 只看到 3306/3309 就下「只有一个数据库端口」的结论是错的。

#### 49.10.9 跨版本判据对照（照这张表改，别靠记忆）

| 主题 | 5.7.44 | 8.4.11 | 误用后果 |
|:--|:--|:--|:--|
| `log_bin` | OFF | **ON** | 5.7 经验会让你不去找 binlog |
| `log_error_verbosity` | 3 | **2** | 按 `Access denied` 扫会假零 |
| `event_scheduler` | OFF | **ON** | 把「ENABLED 不执行」套到 8.4，漏掉真在跑的后门 |
| `local_infile` | ON | **OFF** | 误判「客户端能读本地文件」 |
| 账户落点 | `user.MYD` 明文 | **`mysql.ibd`** | 找不到 .MYD 就写「没有账户证据」 |
| 建号语法 | `GRANT ... IDENTIFIED BY` 可用 | **1064 语法错误** | 漏判「已经用 CREATE USER 建了号」 |
| 认证插件 | `mysql_native_password` | **`caching_sha2_password`** | 哈希正则只写 `*XXXX` 会全漏 |
| `mysql.func` 列 | 含 `ret` | **无 `ret`** | 巡检脚本报错被当成「无 UDF」 |

### 49.11 MySQL 8.0.45：三版本对照与「混合态」（v2.10.65 · V-1489~V-1496）

> 实测：2026-11-10 · VM8 openEuler 24.03 SP4 · 官方 `mysql-8.0.45-linux-glibc2.28-x86_64.tar.xz`
> （891,437,968 B / sha256 `c09137539ab4…`，远端实校 MATCH）· 隔离实例 **3310** /
> `/root/mysql8045_lab/` · `--initialize-insecure --user=root` · 5.7 的 3307/3308 与 8.4 的 3309 未动。
> ★ 本节回答 v2.10.64 留下的挂账：**「8.0 不能拿 8.4 推」到底是真差异还是猜测**。

<!-- DB-PRIVESC-COVERAGE-80:BEGIN -->
| 提权面 | 关键证据载体 | 判据 |
|:--|:--|:--|
| 三版本混合态 | 默认面 / 认证插件 / mysql.func 三列交叉 | V-1489 |
| 认证插件三态 | mysql_native_password ACTIVE / 1524 | V-1490 |
| 函数表列结构 | mysql.func / ret / SHOW CREATE TABLE | V-1491 |
| 认证失败留痕 | MY-010926 / verbosity / error.log 增量 | V-1492 |
| 默认变量面 | log_bin / event_scheduler / local_infile | V-1493 |
| UDF 与日志指纹 | udf_sys_exec80.so / general_log 头三行 | V-1494 |
| 数据字典与账户 | mysql.ibd / GRANT 1064 / 哈希双形态 | V-1495 |
| 工具链与端口 | ldd / X Plugin 33060 / default_authentication_plugin | V-1496 |
<!-- DB-PRIVESC-COVERAGE-80:END -->

#### 49.11.1 ★★★★★ V-1489：8.0 是「混合态」，按大版本号推必错

**同一台机器上三个版本、同一套判据实测**：8.0.45 的**默认取证面与 8.4.11 一致**（`log_bin=ON`、
`verbosity=2`、`event_scheduler=ON`、`local_infile=0`、`secure_file_priv=NULL`、数据字典进 `mysql.ibd`），
但**认证插件与 `mysql.func` 列结构却与 5.7.44 一致**（`mysql_native_password` 可用、`func.ret` 列还在）。

⇒ 「8.x 都一样」与「8.0 更接近 5.7」**两种直觉都错**。取证时必须先读 `@@version` 全串，
再按本节 49.11.9 的对照表选判据；**不要按 `8` 这个大版本号套 8.4 的结论**。
这条同时是纪律 29（「本轮未跑」不写「环境不支持」）与纪律 78（同一事实两种载体形态相反）的同族扩展：
**版本假设造成的假零，比仪器故障更难发现**。

#### 49.11.2 ★★★★★ V-1490：`mysql_native_password` 三态

| 版本 | 状态 | 实测 |
|:--|:--|:--|
| 5.7.44 | **默认插件** | 账户哈希 `*XXXX` |
| **8.0.45** | **`information_schema.PLUGINS` = ACTIVE，能建号** | `CREATE USER ... IDENTIFIED WITH mysql_native_password BY 'x'` rc=0，哈希 `*233724FCD…`；默认插件仍是 `caching_sha2_password`（`$A$005$`）⇒ **两种哈希形态在同一实例共存** |
| 8.4.11 | **1524 未加载** | 同一语句报 `Plugin 'mysql_native_password' is not loaded` |

⇒ 排查正则**必须同时覆盖 `*[0-9A-F]{40}` 与 `$A$005$` 两种形态**；只按 8.4 写「native 不可用」，
在 8.0 现场会漏掉攻击者刻意降级认证插件建的后门账户。

#### 49.11.3 ★★★★ V-1491：`func.ret` 列是 **8.4 才消失**，不是 8.0

`SHOW CREATE TABLE mysql.func`（8.0.45）原文含 `ret tinyint NOT NULL DEFAULT '0'`，
列序 `name / ret / dl / type`；5.7.44 同；8.4.11 只剩 `name / dl / type`。

⇒ **按固定列名写巡检 SQL 的做法，在 8.0 能跑、在 8.4 报未知列**；报「未知列」不等于「没有 UDF」（V-1487）。
正确写法先 `SHOW CREATE TABLE` 或查 `information_schema.COLUMNS` 再拼列，别硬编码。

#### 49.11.4 ★★★★ V-1492：认证失败在 error.log 上是**三态**，且 8.0 最沉默

| 版本 | 默认 verbosity | 认证失败后 error.log 增量 | 可靠信号 |
|:--|:--|:--|:--|
| 5.7.44 | 3 | 记 `Access denied` | 文本 |
| **8.0.45** | **2** | **11 → 11（+0 行）** | 提到 3 后才 +1 行 `[Note] [MY-010926] Access denied` |
| 8.4.11 | 2 | +1 行（插件 deprecated Warning `MY-013360`） | `MY-010926`（提到 3 后 +2 行） |

⇒ 「日志没写」在 8.0 是**默认行为**而不是「没有失败认证」；判据改用 `MY-010926` 或
`performance_schema` / 连接审计，**不要 grep `Access denied` 字面量**。

#### 49.11.5 V-1493：8.0 默认变量面（与 8.4 同、与 5.7 反）

```
version=8.0.45  secure_file_priv=NULL  log_bin=1  log_bin_basename=.../data/binlog
event_scheduler=ON  verbosity=2  local_infile=0  default_auth=caching_sha2_password
general_log=0  binlog_format=ROW  binlog.000001（无主机名前缀）  X Plugin 33060
```

`LOAD_FILE` 静默 NULL、`INTO OUTFILE` 1290 —— **三个版本的默认文件面一致**（V-1474 / V-1475 仍成立）。
事件臂：`event_scheduler=ON` + `EVENTS.STATUS=ENABLED`，**68 秒后目标表 2 行** ⇒ 与 8.4 同，
V-1478 的「ENABLED ≠ 会执行」**只对 5.7 成立**（V-1484 的适用范围扩到 8.0）。

#### 49.11.6 V-1494：UDF 链与日志指纹跨三版本同构

自编译最小 UDF（8.0 头文件、`bool` 初始化、16,016 B、只导 `sys_exec`）：
`CREATE FUNCTION` rc=0 → `SELECT sys_exec('id > …')` → 回读 `uid=0(root) 组id=0(root)`；
`SELECT sys_exec('sleep 6')` 期间抓到 `sleep 6` 的 **PPID=3019 = mysqld PID**。

| 载体 | 8.0.45 实测 | 结论 |
|:--|:--|:--|
| `mysql.func` / `plugin_dir` | 有行 / 有 `.so` | 有痕 |
| `error.log` | **13 → 13（+0 行）** | 沉默 |
| binlog | `mysqlbinlog` 命中 `udf_sys_exec80` **1** 次 | 只记 DDL |
| `general_log` | 默认 OFF，开时才有 Query 行 | 默认沉默 |

`general_log` 写文件产物 **752 B / 11 行**，头三行仍是
`mysqld, Version: 8.0.45 … started with:` / `Tcp port: 3310 Unix socket: …` / `Time Id Command Argument`
⇒ 与 5.7（760 B）和 8.4（751 B）**同构，只有版本串与字节数变**；这是跨三版本可复用的 IOC。

#### 49.11.7 V-1495：数据字典、建号语法与哈希

`data/mysql/*.MYD` 不存在（与 8.4 同）；字典在 `mysql.ibd`（**25 MB**，8.4 为 27 MB）；
`tr -cd` 仍能捞到账户名 `ir80b` 与 `caching_sha2_password` ×14 ⇒ **字符串级读取仍有效，页级未解**。
`GRANT ... IDENTIFIED BY` 报 **1064**（与 8.4 同），两步 `CREATE USER` + `GRANT ALL` 成功且 `Super_priv=Y`。

#### 49.11.8 V-1496：变量面与工具链

8.0.45 同时存在 `default_authentication_plugin=caching_sha2_password` **和** `authentication_policy=*,,`；
8.4.11 只剩 `authentication_policy` ⇒ **按 8.0 的变量名查 8.4 会报未知变量**。
`ldd mysqld` 无 `not found`：8.0 与 8.4 的 glibc2.28 构建在同一台机直接可跑（5.7 需补 ncurses5）。
X Plugin 仍额外监听 **33060**（与 8.4 同），端口清单别只写 3310。

#### 49.11.9 ★ 三版本对照表（现场先读 `@@version` 再查这张表）

| 主题 | 5.7.44 | 8.0.45 | 8.4.11 |
|:--|:--|:--|:--|
| `log_bin` / 文件名 | OFF | **ON** / `binlog.000001` | ON / `binlog.000001` |
| `log_error_verbosity` | 3 | **2** | 2 |
| 认证失败默认留痕 | 记 `Access denied` | **0 行** | +1 行 `MY-013360` |
| `event_scheduler` | OFF | **ON**（68 s 内 2 行） | ON（68 s 内 2 行） |
| `local_infile` | 1 | **0** | 0 |
| `secure_file_priv` | NULL | NULL | NULL |
| 默认认证插件 | `mysql_native_password` | `caching_sha2_password` | `caching_sha2_password` |
| `mysql_native_password` | 可用（默认） | **ACTIVE 可用** | **1524 未加载** |
| 账户哈希 | `*XXXX` | **`*XXXX` 与 `$A$005$` 共存** | `$A$005$` |
| `GRANT ... IDENTIFIED BY` | 可建号 | **1064** | 1064 |
| `mysql.func` 列 | 含 `ret` | **含 `ret`** | 无 `ret` |
| 数据字典 | `*.MYD` | `mysql.ibd` 25 MB | `mysql.ibd` 27 MB |
| 额外监听 | 无 | 33060 | 33060 |
| UDF `error.log` | 零增量 | **零增量** | 零增量 |
| `general_log` 写文件 | 760 B / 11 行 | **752 B / 11 行** | 751 B / 11 行 |

- **边界**：只测 8.0.45 这一个补丁版；8.0.x 其它小版本、MariaDB、云托管 RDS 的对应形态本轮未跑。
- **未做**：8.0 页级 `mysql.ibd` 解析、8.0 企业版审计组件覆盖差异、`--skip-grant-tables` 在 8.0 的行为。


### 49.12 B-4 纵深补测（v2.10.66 · V-1497~V-1501）

> 实测：2026-11-10 · VM8 · MySQL **8.0.45 @3310** · `/root/mysql8045_lab/`。
> 本节回答 11-10 推进清单 B-4 的四项可判读缺口：`history_long` 溢出淘汰、`mysql.ibd` 页级定位、
> `plugin_dir` 属主错误利用链、`--skip-grant-tables` 型提权。每项**先做正样本 / 对照臂**再下结论。

#### 49.12.1 V-1497 —— `history_long` 环形 FIFO + 重启清空

同一会话连跑 15 条 `SELECT 'B5_NN' AS m`，在**会话存活期**查 `events_statements_history`：

```text
B5_01 … B5_15                        ← 15 条都执行了
KEPT  SELECT 'B5_06' AS m
      …
KEPT  SELECT 'B5_15' AS m            ← 只剩最后 10 条，前 5 条被淘汰
HISTORY_LONG_COUNT 16                 ← 含探针自身
BEFORE_RESTART 17  →  AFTER_RESTART 0
events_statements_history_long: YES → NO（重启后自动回默认）
```

★ 方法要点（v2.10.63 踩过）：探针必须放在**同一会话的最后一条**；会话一结束，
`events_statements_history` 的行就释放，事后查必然是假零。模式用 `CONCAT('%B5','_%')` 防自匹配。

#### 49.12.2 V-1498 —— `mysql.ibd` 页级定位（未做记录级解析）

按 16 KB 页步长读 FIL_HEADER（`>II` 取 `page_no` / `page_type`），在 25 MB 的 `mysql.ibd` 中定位到
**9 个含账户名 / 插件名的页**：

| 页号 | FIL page_no | type | off(账户名) | off(插件名) |
|--:|--:|--:|--:|--:|
| 427 | 427 | 4294967295 | 3288 | 478 |
| 454 | 454 | 452 | -1 | 3190 |
| 1055 | 1055 | 4294967295 | 807 | -1 |
| 1069 | 1069 | 4294967295 | 8287 | -1 |
| 1117 | 1117 | 0 | -1 | 10059 |
| 1118 | 1118 | 0 | -1 | 12826 |

`type=4294967295`（`0xFFFFFFFF`）不是标准 `FIL_PAGE_TYPE` ⇒ **字符串级扫描可定位页，
页级结构化解析必须先判页类型**；本轮只做到定位，未还原记录字段。

#### 49.12.3 V-1499 —— 属主错误利用链的前置是整条父路径

| 臂 | 目标目录 | 父路径 | `nobody` 写入 |
|:--|:--|:--|:--|
| 现状 | `plugin_dir` `drwxr-xr-x` | `/root`（550） | **Permission denied** |
| 误判对照 | 实验目录 `chmod 777` | `/root`（**550**） | **仍 Permission denied** |
| 正样本 | `/tmp/b4_dir` `chmod 777` | `/tmp`（1777） | **RC=0**，文件属主 `nobody:nobody` |

⇒ 只看 `ls -ld` 末级会把「777」误判成可投放；巡检用 `namei -l` 逐级查 **x 权限**。
SELinux / AppArmor / 容器 mount ns 的额外约束本轮未跑。

#### 49.12.4 V-1500 —— `--skip-grant-tables` 的四载体

```text
error.log 31 → 38（+7 行，全是常规启动行，无「跳过授权表」告警）
CURRENT_USER() = skip-grants user@skip-grants host       ← 最硬指纹
FLUSH PRIVILEGES; ALTER USER 'root'@'localhost' IDENTIFIED BY …   → rc=0
新口令登录：error.log 38 → 38（零增量）
mysqlbinlog | grep -c 'ALTER USER' = 1                  ← 账户变更只进 binlog
```

#### 49.12.5 V-1501 —— 复原必须带新凭据

改过凭据后按「无口令」复原会连不上（`Access denied (using password: NO)`），
进而误判成「实例没起来」。带 `-p'<新口令>'` 后一次成功，六项归零复验全通过
（`root` 空口令 / `ir80%` 0 / `mysql.func` 0 / `general_log=0` / `verbosity=2` / `history_long=NO`）。

- **本轮未做**：GTID / 半同步 / 多源 / MGR（需多实例与插件，U-B15）·
  `REPAIR TABLE ... USE_FRM`（V-1472 已证「表损坏」前提不成立，**不执行破坏性动作**，U-B16）·
  Kali 客户端兜底（无该环境，U-B17）· 8.0 企业版审计组件 · `mysql.ibd` 记录级字段还原。
- **A643~A647** → V-1497~V-1501（§49.12 B-4 纵深补测：**history_long 环形 FIFO 且重启清空** ·
  `mysql.ibd` 页级定位 · **父路径 x 权限才是属主利用链前置** · `skip-grants` 指纹与 binlog 留痕 ·
  破坏性臂复原必须带新凭据）


### 49.13 多靶机批次：TongWeb / RabbitMQ / K8S（v2.10.67 · V-1502~V-1510）

> 实测：2026-11-10 18:0x~18:2x · 依次重开**麒麟 V10 + MQ 三节点**、再换 **K8S 三节点**；
> 全部按白名单开关机，VM1 未碰。每批先做正样本 / 对照臂，破坏性动作前做磁盘快照。
> 本节闭环推进清单 **U-B1~B3 / U-B7~B9** 中可判读的 9 项。

#### 49.13.1 TongWeb（V-1502 / V-1507 / V-1508）

```text
真实时间冷启动：License check failed: The license has expired → NO_9060 / NO_JAVA
回拨 2019-06-01 → LISTEN@5（9060+8088），login_http=200 / captcha_flag=0 / pubkey_present=2
复原 2026-11-10 18:10:42 → 9060 仍 LISTEN / java=2（授权只在启动时校验）
验证码：try1 MSG_FLAG=page.login.invalid → try2..6 page.login.cap，pubkey 始终存在
审计日志：388 B/4 行 → 194 B/2 行（首次写入重建）→ 291 B/3 行；静置 30 s 零变化
```

★ 收尾：停服后把 `console.xml` 恢复为本轮前备份（sha `3e586b81…` 一致、`trustedIP=""`），
`java=0` / `9060=0` / `8088=0` / 时间真实。

#### 49.13.2 RabbitMQ quorum（V-1503~V-1506）

| 判据 | 原文 |
|:--|:--|
| V-1503 | 停 leader `ubuntu-vm3`（断言 `inactive + NO_5672`）→ 2/3 仍 `messages=10` → 恢复后 `Term 1→2`、新 leader `ogcm1`、原主 `leader→follower` |
| V-1504 | 在线 `delete_member ... rabbit@ogcm1` → `Removing a replica ... RC=0`；`shrink` 亦 RC=0（与 A7 离线 `cannot be shrunk` 相反） |
| V-1505 | 5×100 条立即读 `94/队列`、单队列 20 条立即读 `0`；静置 12 s 收敛 `100 / 20`；静置对照 30 s 不变 |
| V-1506 | `vm3` 有 `/usr/sbin/rabbitmq-queues`，`vm8`/`vm9` 无；`rabbitmqctl list_queues` 三机均可用 |

★ 收尾：6 个实验队列 + `b3_single` 全部删除，`list_queues` 空，三机 `active`、3/3 Running。

#### 49.13.3 K8S / Calico（V-1509 / V-1510）

```text
Calico 在 calico-system（kube-system grep 假零），calico-node 3/3 Ready
冷启动 3~4 分钟：RESTARTS 1~30，事件 Readiness probe failed → Started → 收敛
conntrack 总 467 条；按 ClusterIP 过滤 0（主动 curl 403 / TCP 正样本后仍 0）
按后端 pod 网段 198.51.100.14[67] 过滤 120 条 ⇒ 记录的是 DNAT 之后的 pod IP
Endpoints API 在 v1.33+ deprecated，应改 EndpointSlice
```

★ 只读观测，**未注入切换故障**：B-2 的「typha/controllers 精确重建时序」与「大规模集群」
本轮未跑（3 节点无法外推）；conntrack 「切换期残留」按 ClusterIP 判据已证明不可用。

- **A648~A656** → V-1502~V-1510（§49.13 多靶机批次：**授权冷启动被拒** · **quorum leader 重选 Term 1→2** ·
  **在线成员收缩** · **消息计数延迟** · **rabbitmq-queues 跨发行版缺失** · **验证码 MSG_FLAG 才是信号** ·
  **审计文件重启后首次写入重建** · **conntrack 要按 pod IP 查** · **Calico 在 calico-system**）


### 49.14 GTID / 审计配置 / 多 Service 并发（v2.10.68 · V-1511~V-1516）

> 实测：2026-11-10 19:0x · VM8（MySQL 8.0.45 双实例 3320/3321）· 麒麟 V10（TongWeb 8.0.6.2）·
> K8S 三节点。每批独立开机、独立目录、可回滚；全部按白名单开关机，VM1 未碰。

#### 49.14.1 GTID 与半同步（V-1511~V-1513）

```text
gtid_mode=ON + enforce_gtid_consistency=ON + MASTER_AUTO_POSITION=1
主/从 @@gtid_executed 同为 c5bea8fa-…:1-6，IO/SQL=Yes，binlog 含 GTID_NEXT
mysql.slave_master_info 仍记 Master_log_pos=157（33 列）—— 两种载体并存
对照臂 MASTER_AUTO_POSITION=0 + FILE/POS ⇒ Auto_Position:0、Retrieved_Gtid_Set 空，
  但 Executed_Gtid_Set 仍 :1-6（不清空）
半同步：semisync_master/slave 插件装上 → clients=1、yes_tx 0→1、tx_avg_wait_time=315 µs
MGR：group_replication.so INSTALL 后 ACTIVE，但 group_replication_group_name 为空
  ⇒ 组件具备、集群未组建（需 ≥3 实例 + group_name）
```

#### 49.14.2 TongWeb 审计配置面（V-1514 / V-1515）

| 账户 | `auditconfig/show` | `auditlog/list` |
|:--|:--|:--|
| thanos（超管） | **HTTP 200 + 66 B「对不起，您无权访问该资源」** | 同左 |
| security | 同左 | 同左 |
| **auditor** | **8715 B 页面** | 12396 B 页面 |

`auditconfig/show` 页：`infoKeys` textarea `disabled + display:none`、**无 save/submit/update 按钮**、
按钮只有 `goback`、JSON 端点只有 `auditconfig/monitor/` ⇒ **控制台无配置保存端点**。
⇒ 「调整审计配置后测粒度」在本形态下不可执行（环境不具备，按纪律 29 不写「技术未做」）。

`auditlog/list` 的 `result` 三臂筛选：**空 11 行 / `false` 2 行 / `true` 11 行**
⇒ 失败操作记为 `result=false` 且可直接筛出，无需离线解密（闭环 B-1 的正样本挂账）。

#### 49.14.3 K8S 多 Service 并发（V-1516）

| 阶段 | svc 总数 | EndpointSlice | conntrack | calico-node UID |
|:--|--:|--:|--:|:--|
| 基线 | 17 | 17 | 470 | 3 个固定 |
| 串行建 20 个（**2 s**） | 37 | 37 | 497 | **不变** |
| 并发删 10 + 建 10（**2 s**，事件 0） | 37 | 37 | 528 | **不变** |
| 删 namespace 归零 | **17** | **17** | 474 | **不变** |

★ 对照 V-1448：**只有数据面切换（BPF↔Iptables）才重建 calico-node，Service 数量变化不会**。
conntrack 波动来自既有连接，不随 Service 数线性增长。3 节点有限放大，不外推 >50 节点。

- **本轮未做**：GTID 故障切换 / `gtid_purged` · 半同步跨机 RTT 与从宕机退化 ·
  MGR 三实例组建 · `tongweb.xml` 层审计开关（需停服改配置）· 审计筛选分页与跨重启窗口 ·
  有 endpoint 的大规模 Service 并发 / conntrack 表打满 / >50 节点滚更。
- **反向假零订正**：清单里的「K8S 切换故障注入未跑」是错的 —— 已由 **V-1448**
  （v2.10.57）闭环（切换 4.7~5.8 s、conntrack 残留按方向判、calico-node 重建 / typha 不重建）；
  本轮补的是它边界里真正未测的「多 Service 并发」。
- **A657~A662** → V-1511~V-1516（§49.14：**GTID AUTO_POSITION 与位点仓库两态并存** ·
  **半同步 yes_tx 可量化** · **MGR 组件具备 ≠ 集群已组建** · **审计配置页只读且 200+success:false 是拒绝** ·
  **`result=false` 可直接筛出** · **多 Service 并发 2 s 收敛且 CNI 不重建**）


- **A608~A618** → V-1462~1472 · 见 `audit-coverage-and-evidence-loss.md` §七十（MySQL 5.7.44 官方 Linux 二进制包取证面 + B2/B3 挂账闭环 + 一主两从集群）
- **A619~A626** → V-1473~V-1480（§49 MySQL 提权面：**UDF 四载体里三个沉默**（error.log 零增量 / binlog 只记 DDL / general_log 默认关）· **`LOAD_FILE` 被拒静默返回 NULL** 且 `secure_file_priv` 同时管读写 · **OUTFILE 产物 0666** 与日志写 webshell 的头三行指纹 · **`NO_AUTO_CREATE_USER` 不拦带口令的 GRANT** · 事件 `ENABLED ≠ 会执行` · **`history_long` 默认 NO、开启后跨会话保留且开启动作静默** · **`mysqld` 以 root 跑 ⇒ UDF 即 OS root**）
- **A627~A634** → V-1481~V-1488（§49.10 8.4 差异面：**默认 binlog 开**（5.7 关）· **认证失败无 Access denied 文本**（verbosity=2）· **事件默认真执行**（两版结论相反）· **数据字典进 mysql.ibd**（`.MYD` 全无）· **GRANT 带口令成语法错误 + caching_sha2** · **`mysql.func` 少 `ret` 列** · **`local_infile` 默认关 + 33060**）
- **A635~A642** → V-1489~V-1496（§49.11 8.0.45 三版本对照：**8.0 是混合态**（默认面像 8.4、认证插件与 `mysql.func` 列像 5.7）· `mysql_native_password` 三态（5.7 默认 / 8.0 ACTIVE / 8.4 1524）· **认证失败 error.log 三态**（8.0 零行）· `func.ret` 8.4 才消失 · UDF 与日志头三行跨三版本同构）

### 49.15 GTID 切换 / 半同步退化 / 多源与 MGR / `.ibd` 记录级还原（v2.10.69 · V-1517~V-1524）

> 实测：2026-11-10 21:1x~21:4x · VM8（MySQL 8.0.45，单机多实例 3320/3321/3322 + 3330~3332）·
> 受控标定表 `rf`/`rf2` · 全部独立目录、可整体删除回滚；VM1 未碰。

#### 49.15.1 `.ibd` 页头与记录级还原（V-1517 / V-1518）

```text
页头真实偏移（16 KB 页）: page_no=u32(4) prev=u32(8) next=u32(12) TYPE=u16(24) space=u32(34)
mysql.ibd 1600 页: INDEX 770 / ALLOCATED 552 / LOB_DATA 195 / LOB_FIRST 56 / LOB_INDEX 12 /
                   SDI 9 / INODE 4 / FSP_HDR 1 / IBUF_BITMAP 1
innochecksum --page-type-summary 对照: 770/9/4/552/1/1/263  ← 逐项相等
V-1498 的 type=4294967295/452/0 实为 FIL_PAGE_PREV（FIL_NULL=0xFFFFFFFF 是正常链表端点）

记录（COMPACT/DYNAMIC）: [var 数组(倒序)] [NULL 位图(按定义序, LSB→)] [5B 头: info|n_owned, heap_no13|type3, next]
  next = 相对本条记录数据起点的**有符号 2 字节位移**（受控页: infimum 99 +36→135；+41→170；−58→112）
  字段序 = [PK 列][DB_TRX_ID(6)][DB_ROLL_PTR(7)][其余列按定义序]；有符号整型 PK 带 0x80 符号位
  受控标定: (1,'aa','bb','x') / (2,'cc',NULL,'yy')；NULL 位图 0x02 = 三可空列里第 2 列(c)为 NULL
全库校验: 770/770 INDEX 页从 infimum 起跳全部终止于 supremum，跳数恒 = n_recs+1
```

★ 方法：判「页类型异常」前先用 `innochecksum --page-type-summary` 交叉核对；
走链自洽性看「跳数 = n_recs+1」与「终点 = supremum」两条同时成立。

#### 49.15.2 GTID 故障切换与 `gtid_purged`（V-1519）

```text
晋升: STOP REPLICA; RESET REPLICA ALL; read_only=0 → 新主可写
第三台 AUTO_POSITION 挂新主（新主已 PURGE BINARY LOGS TO 'binlog.000004'）:
  Last_IO_Errno=13114  Got fatal error 1236 … 'the source purged required binary logs …
  The GTID set sent by the replica is '', and the missing transactions are '<uuid>:1-10,…>'
注入臂: SET GLOBAL gtid_purged='<新主 gtid_purged>' → IO/SQL 双 Yes、errno=0、gtid_executed 一致
        但数据面: 新主 8 行 / 从库 6 行（被删的 2 行永不补回）
RESET MASTER: 清 binlog + GTID 集合，**不清数据**（执行后仍持 8 行却声称 GTID 为空）
```

#### 49.15.3 半同步退化与「加载时机」（V-1520 / V-1521）

| 臂 | 单笔耗时 | status | yes_tx | no_tx / no_times |
|:--|--:|:--|--:|:--|
| 正常（启动即加载） | 2.988 / 2.916 ms | ON | 2 | — |
| 破坏（停从 IO） | **3.005098 s** | ON→**OFF** | 2 | 6 / +1 |
| 破坏第 2 笔 | 2.898 ms（已异步） | OFF | 2 | — |
| 恢复 IO 后第 1 笔 | 3.57 ms | **回 ON** | 2→3 | — |
| 运行中 INSTALL PLUGIN | **每笔均 3.003 s** | 立刻 OFF | **恒 0** | 逐笔 +1 |

```text
正常臂 tx_avg_wait_time=318 µs（V-1512 为 315 µs，同量级）
运行中开半同步时从端 m.err: [MY-010442] Unsupported non-ignorable event fed into the event stream
                              [MY-010590] An unexpected event sequence was detected by the IO thread … position 4/128/157
⇒ 半同步必须在启动配置里 plugin_load_add + loose-rpl_semi_sync_*_enabled=1，运行中补装会脱同步
从端超时留痕: [MY-011153] Timeout waiting for reply of binlog (file: binlog.000002, pos: 435)
```

#### 49.15.4 位点仓库与多源（V-1522）

```text
8.0 默认: master_info_repository=TABLE / relay_log_info_repository=TABLE
          数据目录 NO master.info；建通道前 mysql.slave_master_info 0 行
          sync_master_info=10000 ⇒ 表内 Master_log_pos 相对内存位点天然滞后
多源: CHANGE REPLICATION SOURCE TO … FOR CHANNEL 'ch2'
      mysql.slave_master_info 两行: Channel_name='' 与 'ch2'，Enabled_auto_position=1
      第二源缺账户时: 默认通道 SERVICE_STATE=ON（全绿），只有
        SHOW REPLICA STATUS FOR CHANNEL 'ch2' 才见 Last_IO_Errno=1045 Access denied for user 'repl'@'localhost'
      补齐后两通道同 ON，gtid_executed 出现三个 server_uuid
```

#### 49.15.5 MGR 组建前置与故障转移时序（V-1523 / V-1524）

```text
加入前未清本地 GTID（建恢复账户产生的 <uuid>:1-3）:
  [MY-011526] This member has more executed transactions than those present in the group
  [MY-011522] The member contains transactions not present in the group. The member will now exit the group.
  ⇒ b/c 相继被踢，a 失去 quorum ⇒ 三台全 OFFLINE
修法: 每台建完账户后 RESET MASTER（清 GTID 但**不清数据**，mgr 账户仍在）⇒ 3×ONLINE

故障转移（kill -9 主 a）:
  t+0~6 s 三成员仍报 ONLINE（旧视图）
  t+7 s   a 变 UNREACHABLE（b/c 仍 ONLINE）
  t+22 s  a 仍在表中
  t+23 s  a 消失、b(3331) 变 PRIMARY、c 仍 SECONDARY；新主 super_read_only 1→0，可写
  从库写: ERROR 1290 … --super-read-only
```

- **A663~A670** → V-1517~V-1524（A672 属麒麟关机面，见 `audit-coverage-and-evidence-loss.md` §七十一）

### 49.16 跨机半同步与 MGR 网络分区（v2.10.70 · V-1531 / V-1532）

> 实测：2026-11-10 22:5x~23:1x · VM8 `.178`（主 3320 + 本机从 3321 + MGR a/b）× VM9 `.180`（跨机从 3322 + MGR c）·
> 两台均为 openEuler，MySQL 8.0.45 同一二进制包；分区用 iptables 双向 DROP，**不动进程**。

#### 49.16.1 跨机半同步（V-1531）

| 臂 | 配置 | 单笔耗时 | `tx_avg_wait_time` | 状态 |
|:--|:--|--:|--:|:--|
| A1 | `wait_for_slave_count=1`（仅本机从） | 3.70350 ms | **671 µs** | ON |
| A2 | `wait_for_slave_count=2`（本机 + 跨机） | 4.43575 ms | **1138 µs** | ON |
| A3 | `count=2` 但跨机从停 IO | **3.00367825 s** | — | OFF（no_times 1→2） |
| A4 | 恢复跨机从后第 1 笔 | 3.65075 ms | — | ON（clients=2） |

```text
ping RTT: min/avg/max = 0.353/0.430/0.521 ms
多等一台跨机从的净代价 +467 µs ≈ 2×RTT 同量级；总耗时只多 0.73 ms
```

#### 49.16.2 MGR 纯网络分区（V-1532）

```text
三成员：198.51.100.18:3330 PRIMARY / 198.51.100.18:3331 SECONDARY / 198.51.100.20:3332 SECONDARY（均 ONLINE）
分区：在 c(VM9) 上 iptables -I INPUT -s .178 DROP + -I OUTPUT -d .178 DROP（进程不动）
  c 视角: 3330/3331 UNREACHABLE、3332 自身 ONLINE
  a 视角: 'Members removed from the group: 198.51.100.20:3332' @15:00:58.856Z ⇒ 约 18 s 判出并踢出
  多数派: 仍 PRIMARY，INSERT mdb.t VALUES(2,'after_split') 成功
解除隔离: c 自动回 ONLINE（未执行 START GROUP_REPLICATION），mdb.t 补齐 id=1/2
★ 与 V-1524(kill -9) 的差异：进程死的必须重启+START；纯网络分区的恢复后自加入
```

- **A673 / A674** → V-1531 / V-1532

### 49.17 跨 AZ 语义与 MGR 踢出精确时序（v2.10.71 · V-1535 / V-1536）

> 实测：2026-11-11 07:1x~07:3x · VM8 `.178`（主 3320 + 本机从 3321 + MGR a/b）× VM9 `.180`（跨机从 3322 + MGR c）。
> 延迟用 `tc netem` 加在 VM9 **出方向**（网卡 `ens160`）；分区仍是双向 `iptables DROP`，进程不动。

#### 49.17.1 半同步在延迟下的代价（V-1535）

| 单向延迟 | ping RTT avg | `count=1` | `count=2` | 差值 | 退化臂 |
|:--|--:|--:|--:|--:|--:|
| 0 ms | 0.330 ms | 3.341 ms | 3.472 ms | +0.13 ms | 3.0037 s |
| 10 ms | 10.756 ms | 3.233 ms | 14.907 ms | +11.68 ms | 3.0057 s |
| 40 ms | 40.823 ms | 3.099 ms | 43.990 ms | +40.89 ms | 3.0034 s |

```text
⇒ count=2 的提交耗时 ≈ RTT（40.89 vs 40.82 ms），不是 RTT/2
⇒ count=1 由本机从满足，跨机延迟对它零影响
⇒ 退化恒为 rpl_semi_sync_master_timeout=3000（3.00 s），与 RTT 无关
⚠ 注入前必须探网卡名：ip route | awk '/default/{print $5}'（openEuler 是 ens160，写 eth0 会静默失败）
```

#### 49.17.2 MGR 踢出时序拆解（V-1536）

```text
时钟差（先测）: VM9 - VM8 = +0.398 s
t0 = 07:15:22.144(VM9) ⇒ 07:15:21.746(VM8)
UNREACHABLE           07:15:27.732804  ⇒ +5.99 s
Members removed       07:15:43.732594  ⇒ +21.99 s（间隔 16.000 s）
group_replication_member_expel_timeout = 5
⇒ 16.000 = 10 s 怀疑传播 + 5 s expel_timeout + ~1 s 机制
⇒ 端到端 22.0 s；c 侧同时报 MY-011495 'not able to reach a majority'
```

- **A677 / A678** → V-1535 / V-1536

### 49.18 双向延迟：半同步代价 = 实测 RTT（v2.10.73 · V-1539）

```text
两侧各加 tc netem delay（VM8 / VM9 出方向），三臂：
单向 10 ms → ping RTT 21.445 ms | count=1 4.397 ms | count=2 25.349 ms | 差值 +20.95
单向 40 ms → ping RTT 81.341 ms | count=1 4.051 ms | count=2 85.235 ms | 差值 +81.18
退化臂恒 3.0036 / 3.0038 s（= rpl_semi_sync_master_timeout 3000），恢复后自动 ON
⇒ 差值 ≈ 实测 RTT；count=1 由本机从满足，不受跨机延迟影响
```

### 49.19 丢包下的 MGR：判据会被 TCP 重传撑住（v2.10.73 · V-1540）

```text
30% 整卡丢包，70 s：3×ONLINE 全程，m.err 无 unreachable/removed  ⇒ 不判
60%（实测 ping 75%）：c 01:22:08.69 UNREACHABLE → 01:22:34.007 移除 ⇒ 26 s（全丢为 22.0 s）
80% 且误配两侧：b 与 c 同时 UNREACHABLE、a 仍 PRIMARY；解除后 c 自愈、b 25 s 未自愈（3092）
unreachable_majority_timeout=10（只让 c 发不出去）：
  01:33:06.46 MY-011496 够不到多数派 → 01:33:16.46 MY-011711/011712 自动 super_read_only=ON（+10.0 s）
  a 侧 16 s 后移出 c；解除后 c 自动回 ONLINE
★ 注入按端口作用域（专用链 + --dports 33301:33303）；整卡 netem 会把管理面 SSH 一起丢
```

- **A681 / A682** → V-1539 / V-1540

### 49.20 丢包注入：判出 UNREACHABLE ≠ 会被移出（v2.10.74 · V-1544）

```text
端口级随机丢弃（P64DROP 链 / --dports 33301:33303 / 双侧注入 / 60 s 窗口）：
pct        40   45   50   55   60   65   70   75   80  100
判出(s)    19   19   43   18    7    6    5    4    5    4
移出(s)     -    -    -    -    -    -    -    -    -    -
阳性对照（只隔离 c 一侧，a/b 保留多数派）：5 s 判出 → 21 s 移出
⇒ 双侧注入把 a↔b 也打了，没有多数派能执行 expel；UNREACHABLE 不是移出倒计时
注入有效性断言（40 次 TCP connect）：0.40→0.750 / 0.60→0.825 / 0.80→0.950
★ 学费：setsid nohup 采样器让 SSH channel 阻塞到采样结束 ⇒ 注入落在采样窗口之后，
  首轮九档「全不判」是假零；改 Popen daemon + 窗口重叠断言 + 按臂隔离输出文件
```

- **A686** → V-1544

### 49.21 分区后要不要 RESET MASTER：先判「被移出」还是「仅 UNREACHABLE」（v2.10.74 · V-1545）

```text
双侧 80% 丢包 60 s → 解除 25 s：a/b gtid_executed 同为 …:1-11，3×ONLINE 全自愈
no_reset 臂：STOP → START（不 RESET MASTER）⇒ 3×ONLINE，无报错
reset    臂：STOP → RESET MASTER → START ⇒ 3×ONLINE（同样成功）
m.err：3092 / 011526 / 011522 零命中；只有 MY-011735（GCS poll 超时）、MY-011495（够不到多数派）
⇒ H1「本地 GTID 分叉须 RESET」不成立；V-1523 只适用于「组建前本地有多余 GTID」
```

- **A687** → V-1545

### 49.22 MariaDB 双版本：默认取证面差异与 i686 可执行性（v2.10.74 · V-1547 / V-1548）

```text
两侧均为「不加载 my.cnf 的默认实例」（MariaDB 10.11.18 @3410 / MySQL 8.0.45 @3420）：
  log_bin            OFF            vs ON
  binlog_format      MIXED          vs ROW
  performance_schema OFF            vs ON
  have_ssl           DISABLED       vs YES（自动生成 8 个 pem）
  默认认证           无该变量       vs caching_sha2_password
  mysql.user         保留 Password / is_role / default_role；无 account_locked 等 8.0 列
  mysql 库表数       31             vs 38
  数据字典           aria_log.* + ib_logfile0 + mysql/ 目录 vs mysql.ibd + #innodb_redo
  复制变量族         gtid_strict_mode / wsrep_on vs gtid_mode
  general_log / slow_query_log：两者默认都 OFF（不要写成差异）
★ 对照臂曾误用带显式 my.cnf 的 MGR 实例，读数不是默认面 ⇒ 另起默认实例重采（纪律：配置造成的差异不算产品差异）

Galera 5.5.63 i686：ELF 32-bit / interpreter /lib/ld-linux.so.2 缺失
  ldd = not a dynamic executable；--version = 无法执行：找不到需要的文件
  dnf provides / dnf list *i686 / dnf install glibc.i686 全部 No match
  官方发行说明只列 aarch64 / x86_64 ⇒ 缺 32 位运行环境，不是包坏了
```

- **A689 / A690** → V-1547 / V-1548

### 49.23 MySQL 8.0 系列 EoL 终版：8.0.46 与 8.0.45 零差异（v2.10.75 · V-1549）

```text
官方：As of April 2026, with version 8.0.46, MySQL 8.0 reaches End of Life (EoL)
      8.0.46 (2026-04-21) 纯 bugfix；唯一取证相关 = audit log .gz 头校验放宽(Bug 38980223)
      MySQL Enterprise Audit 是企业版商业扩展 ⇒ 社区版无 audit_log 组件，不可验证
同口径默认实例（均不加载 my.cnf）：
  log_bin ON / ROW · general_log OFF · slow_query_log OFF · log_output FILE
  performance_schema ON · have_ssl YES · gtid_mode OFF · lower_case_table_names 0
  default_authentication_plugin caching_sha2_password
  mysql.user 51 列逐项一致 · mysql 库 38 表 · root 账户定义逐字一致 · ERROR 1045 同文案
  数据目录 mysql.ibd + 8 个 pem + #innodb_redo 一致
⇒ 8.0.46 沿用 8.0.45 判据；包内早有 8.0.46 其他环境实测(V-390/391/541/542/546/1490)，本轮属补强
```

- **A691** → V-1549

### 49.24 MariaDB Galera 5.5.63 x86_64 老版本取证面（v2.10.75 · V-1550）

```text
5.5.63-MariaDB-wsrep / wsrep_25.25.r9949137 · wsrep 插件 ACTIVE 但 wsrep_on=OFF
binlog_format STATEMENT (10.11 MIXED / 8.0 ROW) · log_bin OFF
performance_schema OFF · have_ssl DISABLED · general_log/slow_query_log OFF
mysql.user 42 列(有 Password，无 password_expired/is_role/default_role/account_locked)
mysql 库 24 表 · 老系统表 mysql.host / mysql.general_log / mysql.slow_log
SHOW CREATE USER → ERROR 1064 (42000) ⇒ 老版本需用 SELECT ... FROM mysql.user
数据目录 aria_log.* + ib_logfile0|1 + test 库；无 mysql.ibd、无 pem
错误口令 ERROR 1045 (28000) 同文案，但无命令行口令警告
```

- **A692** → V-1550

### 49.25 MySQL 8.4.13 LTS 四段版本号（v2.10.76 · V-1551）

```text
官方 8.4.13 (2026-10-20) Important Change: MAJOR.MINOR.PATCH.UPDATE
VERSION()=8.4.13 / @@version=8.4.13        （三段兼容）
VERSION_WITH_UPDATE()=8.4.13.0 / @@version_with_update=8.4.13.0
mysqld --version=Ver 8.4.13 / --version-with-update=Ver 8.4.13.0
数据目录 mysql_upgrade_history (208 B JSON)：version=8.4.13, maturity=LTS,
  initialize=true, update_history=[{version_with_update:8.4.13.0}]  ← 免连库
默认面：mysql_native_password DISABLED(8.0.46 ACTIVE) · sha2_cache_cleaner ACTIVE
  与 8.0.46 一致：log_bin ON/ROW · general_log OFF · performance_schema ON ·
  mysql.user 51 列 · 38 表 · caching_sha2_password · ERROR 1045 · mysql.ibd+8 pem
processlist 可见 system user(7, Daemon Suspending)；threads.PROCESSLIST_USER 仍 NULL
```

- **A693** → V-1551

### 49.26 myisamchk error:140 跨发行版对照（v2.10.76 · V-1552）

```text
同一个 5.7.44 官方包 myisamchk Ver 2.7 + 同一批 .frm/.MYD/.MYI，只换环境：
  openEuler 24.03 SP4 / glibc 2.38 (V-1472)：正样本 140 / 系统表 140，CHECK TABLE 均 OK
  麒麟 V10 Halberd / glibc 2.28（本轮）：正样本 RC=1 报 140 / 系统表 RC=1 报 140
  ldd 无 not found · .MYI 头正常 · .MYD 可读出 POSITIVE_CONTROL/TOOL_IS_OK
  perror 140 = Wrong create options · --character-sets-dir 不改变
⇒ 工具整体不可用与发行版/glibc 无关；两种信创环境都须走替代取证路径
```

- **A694** → V-1552

### 49.27 Galera 5.5 双节点组网未成立的根因指纹（v2.10.76 · V-1553）

```text
前置：rsync 已装 · 4567 空闲 · 防火墙 inactive · wsrep_sst_* 脚本齐全
ldd libgalera_smm.so: libssl.so.1.0.0 / libcrypto.so.1.0.0 = not found
系统 1.1/3.x；源只有 compat-openssl11；包内无 1.0；麒麟也只有 1.1
mysqld --help --wsrep-provider=... → 只报 binlog_format 检查（dlopen 之前）
bootstrap node1 (空 gcomm://) → error.log:
  WSREP: wsrep_load(): dlopen(): libssl.so.1.0.0: cannot open shared object file
  WSREP: Reverting to no provider. / WSREP: Aborting
⇒ 需 OpenSSL 1.0 环境或链接 1.1+ 的 provider；不做到 1.1 的 ABI 软链
```

- **A695** → V-1553

### 49.28 Galera 5.5 真实两节点 SST / IST 与「无痕失败」（v2.10.77 · V-1554~V-1557）

```text
环境：Ubuntu 26.04 双节点；MariaDB-Galera 5.5.63；provider 25.3.25(r3836)
端口：3432 mysql / 4568 wsrep / 4569 IST receiver（仅传输期）/ 4444 rsync daemon（仅 SST 期）

① 真 1.0 库（不装系统包、不做 ABI 软链）
   dpkg -x libssl1.0.0_1.0.2g-1ubuntu4.20_amd64.deb /opt/p081/openssl10
   → libssl.so.1.0.0 (426,624 B) / libcrypto.so.1.0.0 (2,366,112 B)
   客户端另需 libncurses5 6.3 + libtinfo5 6.4（Ubuntu 26.04 只有 6.x）
   ldd provider → 两行都解析到 /opt/p081/... ⇒ wsrep_load() loaded successfully

② SST 前两次失败（都只回一行，日志无细节）
   PATH 缺 mysql：wsrep_sst_common 的 `which mysql` 返回 1 + shebang -e ⇒ 脚本立即退出
                  → provider 只翻成 failed: -1 / -255（bash -x 才看得到 MYSQL_CLIENT= 为空）
   mysqld 以 root 跑：rsync_sst.conf 无 uid 行 ⇒ 守护降权 nobody ⇒
                  mkdir "irdb" Permission denied (13) / open "ibdata1" Invalid argument (22)
                  → rsync error ... (code 23) → WSREP_SST: rsync returned code 23

③ SST 成立
   Prepared SST request: rsync|<joiner>:4444/rsync_sst → Flushing tables → Tables flushed
   SST received: <uuid>:6 ；State transfer from 0.0 (n1) complete ；cluster_size=2 / Synced

④ IST 成立（优雅停 → 窗口内写 → 重启）
   donor : IST request: <uuid>:9-10|tcp://<joiner>:4569 ；--bypass ；async IST sender ... sending 10-10
   joiner: Prepared IST receiver, listening at tcp://<joiner>:4569
           Receiving IST: 1 writesets, seqnos 9-10 ；IST received: <uuid>:10

⑤ 磁盘取证面
   grastate.dat  seqno=-1 运行中或异常宕（≠没数据）；seqno=9 = 上次干净停在此位置
                 safe_to_bootstrap：单节点 bootstrap=1，其余=0
   gvwstate.dat  view_id / bootstrap / 逐条 member: <uuid> ⇒ 上次视图里有几个成员
   galera.cache  134,219,048 B（gcache.size=128M）⇒ 曾入集群
   rsync_sst_complete 残留在 donor 侧 ⇒ 这台做过 donor（joiner 侧用完即删）
```

- **A696** → V-1554 · **A697** → V-1555 · **A698** → V-1556 · **A699** → V-1557

### 49.29 Galera 5.5 第二组：bootstrap 闸门 / gcache 退化 / 裂脑 / mysqldump SST（v2.10.78 · V-1558~V-1561）

```text
环境：K8S 双节点 Ubuntu 26.04；MariaDB-Galera 5.5.63；provider 25.3.25(r3836)；端口 3432 / 4568

① bootstrap 被拒（全停后第一个节点起不来）
   [ERROR] WSREP: It may not be safe to bootstrap the cluster from this node. It was not the last one
           to leave the cluster and may not contain all the updates. To force cluster bootstrap with
           this node, edit the grastate.dat file manually and set safe_to_bootstrap to 1 .
   [ERROR] WSREP: wsrep::connect(gcomm://) failed: 7  /  [ERROR] Aborting
   ⇒ 两节点干净停机后都是 seqno:-1 + safe_to_bootstrap:0（只有最后离开的那个是 1）

② gcache 不足 → 退化 SST（gcache.size=1M，窗口写入约 2.2 MB，committed 6→12）
   [Warning] Gap in state sequence. Need state transfer.
   IST receiver addr using tcp://<joiner>:4569          ← 仍然打印，不能当 IST 证据
   Prepared IST receiver, listening at: tcp://<joiner>:4569  ← 同上
   SST received: <uuid>:12 ；全程无 "Receiving IST: N writesets, seqnos a-b"

③ pc.ignore_sb=true 裂脑（只封 4568 双向，不碰 22）
   两侧 cluster_size=1 / Primary / Synced，各自写入成功
   两侧 wsrep_last_committed 都是 15；cert_failures=0；bf_aborts=0
   gvwstate.dat 的 my_uuid 两侧不同 ⇒ 曾各自成簇
   解封：短暂 view#2 members=2/2 → 25 s 后双方 suspecting node 各回 nodes=1；数据始终未合并

④ mysqldump SST 不可用
   wsrep_sst_mysqldump --host … --port … --local-port … --socket … --datadir … --defaults-file … --gtid …
   → 1 (Operation not permitted) ×3 → Will never receive state（命令行无 --auth）
   臂② 预建 sstuser 仍 exit 1 ；对照臂 rsync 成功
   TCP 身份：root→1045 / mysql→1045 / sstuser→通
```

- **A700** → V-1558 · **A701** → V-1559 · **A702** → V-1560 · **A703** → V-1561 · **A705** → V-1563

### 49.30 MariaDB 10.11 + galera-4 与 5.5 的同矩阵对照（v2.10.79 · V-1564~V-1567）

```text
环境：同一套 Ubuntu 26.04 双节点；mariadb-10.11.18 官方 linux-systemd tarball（376,249,181 B）
      provider = galera-4 26.4.27(rf032a46)；端口 3532/5568（与 5.5 的 3432/4568 并行，互不干扰）

① 依赖（最反直觉）：10.11 自带 galera-4 仍绑 1.0
   ldd lib/galera/libgalera_smm.so → libssl.so.1.0.0 / libcrypto.so.1.0.0 = not found
   复用 /opt/p081 的真 1.0 库后 → wsrep_load(): Galera 26.4.27 loaded successfully
   ⇒ tarball（老工具链）= 1.0；RPM/DEB（发行版构建）= 1.1/3.x

② IST 措辞（判据必须按 provider 版本分族）
   10.11/26.4 : IST preload starting at 4 / Lowest cert index boundary for CC from ist: 4
                Receiving IST... 100.0% (5/5 events) / Draining apply monitors after IST up to 7
                IST received: <uuid>:7        ← ★ 无 "N writesets, seqnos a-b"
    5.5/25.3  : Receiving IST: 1 writesets, seqnos 15-16 / --bypass / Bypassing state dump

③ SST 措辞
   10.11 : SST received → Recovered view from SST → SST received: <uuid>:2
           → SST succeeded for position <uuid>:2 → Installed new state from SST: <uuid>:2
    5.5  : SST complete, seqno: 12 → SST received: <uuid>:12
   ⇒ 版本无关的成功组合 = "SST received: <uuid>:N" + "State transfer from x.y complete"

④ 默认参数差异（SHOW VARIABLES LIKE 'wsrep_provider_options'）
   10.11: gcache.recover=yes · gcache.keep_plaintext_size=128M · evs.version=1 · repl.proto_max=11
          gcs.check_appl_proto=1 · gcs.fc_single_primary=no · pc.recovery=true
    5.5 : gcache.recover=no  · 无 keep_plaintext_size · evs.version=0 · repl.proto_max=9 · pc.recovery=true

⑤ 全停后 bootstrap：两代**都拒**，错误文本逐字相同
   [ERROR] It may not be safe to bootstrap the cluster from this node. …
   [ERROR] wsrep::connect(gcomm://) failed: 7  /  [ERROR] Aborting
   改 safe_to_bootstrap=1 后起得来；10.x 额外有
   "Recovering GCache ring buffer: found gapless sequence 1-7"（gcache 重放，可作最后已知位置旁证）
```

- **A706** → V-1564 · **A707** → V-1565 · **A708** → V-1566 · **A709** → V-1567 · **A705** → V-1563

```text
⑤ 三节点（3/3 Synced, seqno 15）
   停 n3 → 余 2 台 cluster_size=2 / Synced，仍可写（15→16）
   重启 n3 → Selected 0.0 (n1)(SYNCED) as donor；SST complete seqno:15（本地状态确认）
             Receiving IST: 1 writesets, seqnos 15-16 ；IST received <uuid>:16
```
