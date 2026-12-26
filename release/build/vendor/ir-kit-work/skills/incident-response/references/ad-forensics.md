> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 域控 / Active Directory 取证（ad-forensics）

> **本文件解决什么**：本包此前的主机、网络、Web、勒索四面已闭环，**域环境（AD）取证是最后一块空白**——
> 而域是入侵者的"皇冠明珠"：拿下域控等于拿下全网。域取证与单机取证**思路不同**：单机看进程/文件/持久化，
> 域要看 **Kerberos 票据、目录复制、域控安全日志**，且**很多攻击在默认审计下是静默的**。
> 本文件补齐 AD 取证：域环境侦察、审计前提、票据攻击判据、DCSync 取证难点、账户操作判据。
>
> **定位**：**防守侧取证与检测**文档 —— 只含审计基线、事件判据、排查步骤与实测日志形态；
> 攻击工具的用法与操作命令不在本文档范围（演练触发手法一律不展开）。
>
> **实测前提**：以下判据均来自 **2026-09-24 授权域环境实测** ——
> Windows Server 2019 域控（`<DOMAIN>`，域功能级别 Windows2016）＋ Win10 1909 成员机 ＋ Kali 测试机，
> 在演练中按 ATT&CK 相关技法逐项触发（触发手法不在本文档展开），在域控读 Security 日志逐项验证留痕。**未实测项如实标注，不得当结论用。**
>
> **第二轮补测（2026-09-24，v1.15.0）**：在同一域环境追加实测 **白银票据 / 约束委派(S4U2Self+S4U2Proxy) / RBCD**，
> 并**临时开启 4662 + 5136 审计**复测 **DCSync(4662)** 与 **GPO 篡改(5136)**；测后已恢复审计与清理全部测试对象。
> 本轮触发源为 Windows 主机（源 IP 与首轮不同，文中如实标注）。
>
> **第三轮复测（2026-09-24，v1.16.0）**：**测试通道改回 Kali**（`<ATTACKER_IP>`），
> 闭环验证 **白银票据「票据被服务端接受」** 这一前一轮未完成的环节；
> 同时**推翻**前一轮误记的「客户端与域控组合限制」结论（证据与教训见 2.4）。
>
> **第四轮补测（2026-09-24，v1.17.0）**：补齐 **非约束委派**（判据见 2.6，含「票据日志完全不可见」实证）；
> **闭环 5136/4662「对象 SACL 门控」的因果**（同对象 A/B，见 4.2）；
> 并发现与实测 **「临时 `auditpol` 设置会被组策略刷新回退」**（见 1.3）。

---

## 0. 域环境快速侦察（只读，先建基线）

### 0.1 域控端口指纹

域控会暴露一组**特征端口**，是识别"这台是不是 DC"的最快方式：

| 端口 | 服务 | 说明 |
|---|---|---|
| 53 | DNS | 域控通常兼任 DNS（**加域的前提**） |
| **88** | **Kerberos** | **域控标志端口**（成员机不监听） |
| 135 / 139 / 445 | RPC / NetBIOS / SMB | 域内通信 |
| 389 / 636 | LDAP / LDAPS | 目录查询 |
| 464 | kpasswd | Kerberos 改密 |
| **3268** | **Global Catalog** | **GC 标志端口** |

> **实测**：域控 53/88/135/139/389/445/464/636/3268/5985 全开；成员机 Win10 仅 135/3389/5985 开，**445/139 关闭**。
> ⇒ **88（Kerberos）与 3268（GC）是区分域控与成员机的硬判据。**

### 0.2 域信息枚举（域控本机 / 有凭据时）

```powershell
Get-ADDomain          # DNSRoot / NetBIOSName / DomainMode / PDCEmulator / DistinguishedName
Get-ADForest          # ForestMode / RootDomain / GlobalCatalogs
Get-ADDomainController -Filter *   # 域控清单
Get-ADUser -Filter * -Properties PasswordLastSet,LastLogonDate
Get-ADComputer -Filter *           # 已入域计算机
Get-ADGroupMember -Identity "Domain Admins"
```

> ★ **`DomainMode` = 域功能级别**，决定能测哪些 AD 高级特性。实测环境为 `Windows2016Domain`
> （2016 级才完整支持 Kerberos AES、受保护用户组、krbtgt 轮换等）。

> ★★ **枚举姿势自带陷阱，必须带阳性对照（V-502 · 2026-10-17 新登记）**：实测读 `classSchemaObject` 时
> **四种姿势只有一种可行** —— `ldap3` 按 `objectClass=classSchemaObject` **枚举 0**、分片过滤器**被判非法**、
> `dsquery` **连 `top` 都查不到**，**只有 `Get-ADObject` 全量枚举 + 客户端过滤可行**。
> ⇒ **任何 schema / 目录类查询都要用同一姿势查一个「必定存在」的对象（`top` / `container` / `computer`）做阳性对照**；
> **对照失败 ⇒ 本次查询无效**，**不得**据此下「不存在」的结论（姿势①④ 正是这样把「查不到」写成「没有这个类」的）。
> ⇒ 大枚举还**必须报告总数**（本例 1770，未撞 1000 上限），否则分不清「全量到位」与「被服务端截断」。

### 0.3 关于外部枚举面

外部对域的枚举/侦察手法不在本文档展开（防守侧建基线用 0.2 的只读枚举即可）；
日志侧对应可见面见 §2 的 4768/4769 判据。

---

## 1. ★★★ 审计策略是 AD 取证的前提（默认策略下很多攻击静默）

> **这是本文件最重要的一节。** 域控的**默认审计策略覆盖面很不均衡**——
> 登录/票据类事件默认记录，而**目录访问/目录更改/进程创建默认不记录**。
> 不看审计配置就去查日志，会把"没开审计"误判成"没发生"。

### 1.1 实测：Windows Server 2019 域控默认审计策略

| 子类别（GUID） | 状态 | 支撑事件 |
|---|---|---|
| 登录 `{0CCE9215}` | ✅ Success+Failure | 4624 / 4625 |
| 注销 `{0CCE9216}` | ✅ | 4634 |
| 特殊登录 `{0CCE921B}` | ✅ | 4672 |
| 其他登录/注销 `{0CCE921C}` | ✅ | 4647 / **4648** |
| 凭据验证 `{0CCE923F}` | ✅ | 4776（NTLM） |
| **Kerberos 身份验证服务 `{0CCE9242}`** | ✅ | **4768 / 4771** |
| **Kerberos 服务票证操作 `{0CCE9240}`** | ✅ | **4769 / 4770** |
| 帐户管理 `{0CCE9235}` | ✅ | 4720 / 4724 |
| 安全组管理 `{0CCE9237}` | ✅ | 4728 / 4732 |
| 进程创建 `{0CCE922B}` | ❌ **No Auditing** | 4688 |
| 审核策略更改 `{0CCE922F}` | ❌ | 4719 |
| **目录服务访问 `{0CCE923B}`** | ❌ **No Auditing** | **4662（DCSync 判据）** |
| **目录服务更改 `{0CCE923C}`** | ❌ | **5136（对象/GPO 修改判据）** |
| 文件共享 `{0CCE9224}` / 详细 `{0CCE9244}` | ❌ | 5140 / 5145 |

> ★ **结论**：**票据攻击（4768/4769）默认可测；但 DCSync（4662）与 AD 对象修改（5136）默认静默。**
> ⇒ 取证时**首先要报出"当前审计覆盖缺哪些"**，否则会漏判整个"目录复制/对象篡改"面。

### 1.2 按 GUID 查审计状态（绕开中文本地化）

`auditpol /get /category:* /r` 的子类别名**随系统语言变化**（中文域控输出中文名，`grep` 英文关键词会全漏）。
⇒ **用 GUID 精确查询**（语言无关）：

```powershell
auditpol /get /subcategory:"{0CCE923B-69AE-11D9-BED3-505054503030}" /r
```

常用子类别 GUID（实测核对）：

| 子类别 | GUID | 支撑事件 |
|---|---|---|
| 登录 | `{0CCE9215-69AE-11D9-BED3-505054503030}` | 4624/4625 |
| 特殊登录 | `{0CCE921B-…}` | 4672 |
| 其他登录/注销 | `{0CCE921C-…}` | 4648 |
| 凭据验证 | `{0CCE923F-…}` | 4776 |
| **Kerberos 身份验证服务** | `{0CCE9242-…}` | **4768/4771** |
| **Kerberos 服务票证操作** | `{0CCE9240-…}` | **4769/4770** |
| 帐户管理 | `{0CCE9235-…}` | 4720/4724 |
| 安全组管理 | `{0CCE9237-…}` | 4728/4732 |
| **目录服务访问** | `{0CCE923B-…}` | **4662** |
| **目录服务更改** | `{0CCE923C-…}` | **5136** |
| 进程创建 | `{0CCE922B-…}` | 4688 |

> 开启示例（域控默认域策略 / 本地策略）：
> `auditpol /set /subcategory:"{0CCE923B-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable`

### 1.3 ★★ 临时 `auditpol` 设置**会被组策略刷新回退**（实测）

**在域控用本地 `auditpol` 临时打开 4662/5136 做实验，会被域组策略刷新覆盖回 `No Auditing`。**
实测：执行 `auditpol /set /subcategory:"{0CCE923C…}" /success:enable /failure:enable` 后回读为
`Success and Failure`；数分钟后复读变为 **`No Auditing`**，同刻 `gpresult /r` 显示
`Last time Group Policy was applied: <日期> at <时刻>` —— 与审计被回退的时刻吻合。

⇒ **两条实操结论**：
1. **实验侧**：临时开审计后，**每次实验前必须复读审计状态**，并把「取水位 → 触发 → 读日志」压缩在两次刷新之间；
   否则会出现「操作做了、日志 0 条」的**假盲区**（本轮曾据此误判过一整轮）。
2. **生产侧**：要在域内**持久**开启 4662/5136，**必须改域组策略**
   （Default Domain Controller Policy → 计算机配置 → Windows 设置 → 安全设置 → 高级审核策略配置 →
   目录服务更改 / 目录服务访问），**不能只改域控本地 `auditpol`** —— 本地改动会被刷新冲掉。

---

## 2. ★★★ Kerberos 票据攻击的日志判据（实测闭环）

Kerberos 域内认证有三类事件值得盯：**4768（TGT 请求）/ 4769（TGS 请求）/ 4771（预认证失败）**。
它们的字段差异，恰好是识别不同票据攻击的钥匙。

### 2.1 AS-REP Roasting —— 判据：**4768 + `PreAuthType=0`**

**威胁模型**：对**关闭"需要预认证"（DONT_REQ_PREAUTH）**的账号，**无需任何凭据**即可请求 TGT，
返回的 AS-REP 材料**可被离线破解**。

**★ 实测证据**（测试机 <ATTACKER_IP> → 域控）：

```
4768 [09:46:22] TargetUserName=asrep_user | ServiceName=krbtgt | PreAuthType=0
              | TicketEncryptionType=0x17 | IpAddress=::ffff:<ATTACKER_IP> | Status=0x0
```

**判读要点**：
- **`PreAuthType=0`** = 该 TGT 请求**未做预认证** ⇒ **AS-REP Roasting 的确定性特征**
  （正常账号预认证为 `PreAuthType=2`）
- `IpAddress` 直接给出**攻击源**
- 对照组：同一波里 `administrator` 的 4768 是 `PreAuthType=2`（正常），**对比即出**

### 2.2 Kerberoasting —— 判据：**4769 + `ServiceName=非krbtgt` + `TicketEncryptionType=0x17`**

**威胁模型**：域内任意用户可请求**任意带 SPN 的账号**的服务票据（TGS），
票据用**服务账号密码哈希**加密、材料可被离线破解；检测特征是**主动请求 RC4 加密**。

**★ 实测证据**：

```
4769 [09:46:25] TargetUserName=administrator@<DOMAIN> | ServiceName=svc_sql
              | TicketEncryptionType=0x17 | IpAddress=::ffff:<ATTACKER_IP> | Status=0x0
```

**判读要点**：
- `ServiceName` 是**目标 SPN 账号**（实测 `svc_sql`，本不存在于正常业务，是测试植入的）
- **`TicketEncryptionType=0x17`（RC4-HMAC）**：在支持 AES 的域里，**正常 TGS 用 `0x12`（AES256）**；
  入侵者强制 RC4 是 Kerberoasting 的强特征（对照组：`getTGT` 取 TGT 用 `0x12`）
- `IpAddress` = 攻击源

### 2.3 黄金票据（Golden Ticket）—— 判据：**有 4769、无对应 4768**

**原理**：拿到 **krbtgt 的哈希**后，**离线伪造任意用户的 TGT**（含 PAC），
从此可请求任意服务票据 —— **完全绕过 KDC 的认证**。

**★ 实测证据**：演练中注入离线伪造的 administrator TGT 并访问域控 SMB（成功列出 `ADMIN$/C$/NETLOGON/SYSVOL`；伪造手法不在本文档展开）：

```
4769 [09:50:12] TargetUserName=administrator@<DOMAIN> | ServiceName=<DC_HOSTNAME>$
              | TicketEncryptionType=0x12 | IpAddress=::ffff:<ATTACKER_IP> | Status=0x0
4624 [09:50:12] TargetUserName=administrator | IpAddress=<ATTACKER_IP>
4768  → 同一时刻【无】administrator 的 TGT 请求
```

**★★ 判读要点（黄金票据检测的核心逻辑）**：
- 黄金票据是**离线伪造**的 ⇒ **不经过 AS-REQ/AS-REP**，因此**没有 4768**
- 但它正常请求 TGS ⇒ **有 4769**
- ⇒ **判据：`4769 存在` 而 `同一用户近期无 4768`（TGT 来源不明）= 黄金票据嫌疑**
- 辅助：`4624` 的登录源 IP 与该账号正常登录模式不符（实测 administrator 从测试机登录）

### 2.4 白银票据（Silver Ticket）—— 判据对：**目标 SPN 无对应 4769** ＋ **服务端 4624/Kerberos**

**原理**：拿到**服务账号（含机器账号）的密钥**后，**离线伪造该服务的 TGS**，直接提交给服务 ——
**全程不访问 KDC**。因此**不会产生 4769**。

**★ 实测（2026-09-24 复测，Kali 测试机，A/B 对照，双端闭环）**：

| 分组 | 票据来源 | 域控 4768 | 域控 4769 | 服务端 4624（域控自身） | 访问结果 |
|---|---|---|---|---|---|
| 对照（合法票据） | 凭据取 TGT，服务票证由 KDC 签发 | 1 条（`PreAuthType=2`、`0x50800000`、etype `0x12`） | 1 条（`ServiceName=<DC_HOSTNAME>$`、`0x40810010`、`TransmittedServices=-`） | 1 条（`LogonType=3`／Kerberos／`<ATTACKER_IP>`） | `C$` 列出**成功** |
| 实验（白银票据） | 机器账号 NT hash **离线伪造** `cifs/<DC>` TGS | **0** | **0** | **1 条**（`LogonType=3`／Kerberos／`<ATTACKER_IP>`、`LogonProcessName=Kerberos`） | `C$` 列出**成功** |

**★★ 判据（服务侧与 KDC 侧双端验证）**：
- **判据对 =「服务被成功访问」（服务端 4624 网络登录 + Kerberos 认证，来源为测试机 IP）**
  **＋「同一 SPN 零 4769」**。两条**同时成立**才是伪造服务票据的确定性指纹 ——
  只看一半会漏判（正常访问同样有 4624）或误判（仅"零 4769"也可能只是没访问到服务）。
- 与黄金票据的区别在**票据层级**：黄金票据伪造 **TGT**（**有 4769、无 4768**）；
  白银票据伪造 **TGS**（**连 4769 都没有**，KDC 全程被绕过）。
- 白银票据的日志面**比黄金票据更"轻"**：域控自身只留下"一次来源可疑的 Kerberos 网络登录"，
  必须靠**服务侧**（目标主机 4624 / 服务自身日志）与**网络侧**（直连服务端口、无 KDC 88 流量）联动 ——
  典型的主机 / HIDS / 流量联合排查场景。
- **旁证（谨慎使用）**：伪造的服务票据默认有效期可达 **10 年**，远超域策略的票据生命周期上限；
  但**服务端 Security 日志不记录票据有效期**，须从客户端票据或网络流量解析，故不能单靠它定性。

> ★ **前一轮的「环境限制」结论已推翻（勿再引用）**：早前曾把"本机终端无法与域控建立 Kerberos 会话"
> 记为**客户端实现与域控的组合限制**（SMB `STATUS_MORE_PROCESSING_REQUIRED`；LDAP `invalidCredentials 52e`）。
> **复测证明该结论错误** —— 同一台终端、同一版本工具，在权威用法（Kerberos 凭据缓存复用 + 自带 CLI）下，
> **SMB 与 LDAP 的 Kerberos 会话建立均正常**。
> 真实诱因是**排查环境本身**：终端安全软件把演练工具按 HackTool 特征实时隔离（清单略），
> 叠加当时客户端用法不当。
> ⇒ **教训**：把失败归因于"客户端缺陷 / 版本不兼容"之前，**必须先在干净环境用权威用法复现**，
> 否则会把环境干扰写成技术结论，并长期误导后续排查。

### 2.5 Kerberos 委派滥用（约束委派 S4U2Self + S4U2Proxy）—— 判据：**4769 的 `TransmittedServices`**

**原理**：服务账号若被授予**约束委派**（`msDS-AllowedToDelegateTo`），入侵者可借它
**冒充任意用户**去访问被委派的目标服务（S4U2Self 取"冒充票" + S4U2Proxy 换取目标服务票证）。

**★ 实测（2026-09-24，测试账号 svc_web → 委派到 `cifs/<DC>`，冒充 user_victim）**：

```
# 对照（svc_web 直接申请目标服务票证，无委派语义）
4769 [10:28:49] TargetUserName=svc_web@<DOMAIN> | ServiceName=<DC_HOSTNAME>$
              | TicketOptions=0x40810010 | TicketEncryptionType=0x12 | TransmittedServices=-

# 实验（S4U2Self + S4U2Proxy）—— 同一 LogonGuid 下的【两条】4769
4769 [10:28:53.552] TargetUserName=svc_web@<DOMAIN> | ServiceName=svc_web          <- S4U2Self
              | TicketOptions=0x40810000 | TicketEncryptionType=0x17 | TransmittedServices=-
4769 [10:28:53.556] TargetUserName=svc_web@<DOMAIN> | ServiceName=<DC_HOSTNAME>$   <- S4U2Proxy
              | TicketOptions=0x40830000 | TicketEncryptionType=0x12
              | TransmittedServices=svc_web@<DOMAIN>
```

**★★ 判读要点（按判别强度排序）**：
1. **`TransmittedServices` 非空**（实测 `svc_web@<DOMAIN>`）—— **约束委派的确定性判据**。
   ⚠️ 字段名是 **`TransmittedServices`**（Transmitted，**不是** Transited）；
   Windows 事件 XML 里**该字段在普通票证时可能整体缺席**，或以 `-` 表示空。
2. **`TicketOptions` 含 `0x20000`（cname-in-addl-tkt）**：S4U2Proxy 实测 `0x40830000`，
   普通 TGS 请求实测 `0x40810010` —— **差值正是 `0x20000`**。
3. **S4U2Self 的形状**：`ServiceName` = **服务账号自身**（`svc_web`），
   `TicketEncryptionType` = **服务账号密钥类型**（RC4 账号即 `0x17`），
   且**被冒充的用户（`user_victim`）在整段日志里从未出现过 4768** ——
   ⇒「**4769 引用了从未做过 AS 认证的身份**」是委派链的旁证。
4. 两条 4769 **同一 `LogonGuid`、时间差毫秒级**，是"一次委派链"的强关联特征。

> ★ **报错形态（旁证）**：S4U2Self 的目标**服务账号没有任何 SPN** 时，KDC 直接回 `KDC_ERR_S_PRINCIPAL_UNKNOWN`，
> 该失败请求留痕为 `4769 ServiceName=<服务账号> TicketEncryptionType=0xffffffff`（KDC 报错形态，
> 可作为「委派配置不完整」的配置审计旁证）。

---

### 2.6 非约束委派（Unconstrained Delegation）—— 判据：**只能靠 AD 属性，票据日志完全不可见**

**原理**：账号/机器被授予**非约束委派**（`userAccountControl` 位 `TRUSTED_FOR_DELEGATION = 0x80000`）后，
任何向它认证的用户都会把 **TGT 副本**留在该主机内存中，可被窃取后用于冒充任意用户（含域管）—— **危害最高的委派类型**。

**★ AD 属性侧判据（唯一可靠）**：

```powershell
# 单对象
(Get-ADComputer '<HOST>$' -Properties userAccountControl).userAccountControl -band 0x80000
# 全域批量排查（命中即为非约束委派）
Get-ADComputer -Filter * -Properties userAccountControl |
  Where-Object { $_.userAccountControl -band 0x80000 } | Select-Object SamAccountName
```

**★ 实测（2026-09-24 第四轮，A/B/真实样本三组）**：

| 组 | 目标 SPN | 对象委派状态 | `4769` 关键字段 |
|---|---|---|---|
| B1 对照 | `HOST/<WK_HOSTNAME>` | **非委派**（`uac=0x1000`） | `ServiceName=<WK_HOSTNAME>$`、`TicketOptions=0x40810010`、`TransmittedServices=-`、`etype=0x12` |
| B2 实验 | `HOST/<WK_HOSTNAME>` | **已设非约束委派**（`uac=0x81000`） | **与 B1 逐字段完全相同** |
| C 真实样本 | `cifs/<DC_HOSTNAME>` | **域控天然非约束委派**（`uac=0x82000`） | **与前两组逐字段完全相同** |

⇒ **结论：非约束委派在 4768/4769 上完全不可见** —— 普通 TGS 请求与"对非约束委派服务的请求"，
`TicketOptions`（均 `0x40810010`）、`TransmittedServices`（均 `-`）、`TicketEncryptionType`（均 `0x12`）**完全一致**。
**不能靠票据日志发现非约束委派**；检测与取证**必须查 `userAccountControl` 的 `0x80000` 位**。

> ★ **域控本身默认就是非约束委派**：实测域控机器账号 `userAccountControl=0x82000`
> （`SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION`）⇒ **任何域里按 `0x80000` 全扫，必然命中域控自身**
> （这是**默认值**，不是异常，排查时要先扣除）。

> ★ **检测要点**：
> 1. 扫**机器账号**（被攻陷的服务器是最常见载体）＋ **服务账号**（`Set-ADUser` 同样可置该位）；
> 2. 关注**组合位** `0x80000`（非约束）与 `0x1000000`（`TRUSTED_TO_AUTH_FOR_DELEGATION`，协议转换）；
> 3. 非约束委派的**下游取证**（DCSync 取 krbtgt 之外的）是「**该主机上出现了本不该来的高权限账号登录**」
>    （4624）+「**LSASS 被访问**」（需 4656/4663 对象访问审计，**默认不开**）；
> 4. **清理动作**：`Set-ADComputer -Identity X -TrustedForDelegation $false`（`Set-ADUser` 同理），
>    改完**复读 `uac` 确认位已清**（实测 `0x81000 → 0x1000`）。

---

## 3. ★★ DCSync 的取证难点（实测：默认静默）

**原理**：入侵者（需 Domain Admin 或"复制目录更改"权限）**冒充域控**，用 **DRSUAPI（MS-DRSR）**
向真域控请求**复制目录数据**，从而提取任意账号（尤其是 **krbtgt**）的哈希 —— 是黄金票据的前置。

**★ 实测证据**：

```
DCSync 实施时间：09:49:16
4662（目录服务访问）count = 0   ← 【本次关键实测结论】
5136（目录服务更改）count = 0
```

**判读要点**：
- **4662 未开审计 ⇒ DCSync 的"目录复制"动作本身零日志**（实测坐实）
- **唯一旁证**：`4624`（dadm 从测试机的网络登录）+ `4776`（dadm 的 NTLM 凭据验证）
  —— 但这**只能证明"有人从某 IP 登录"，看不出"复制了目录"**：
  ```
  4624 [09:49:16] TargetUserName=dadm | IpAddress=<ATTACKER_IP>   ← 攻击源可见
  4776 [09:49:16] TargetUserName=dadm | Status=0x0
  ```
- ⇒ **域取证必须主动开启 4662**，并对"复制目录更改"权限（`DS-Replication-Get-Changes-All`）设**ACL 审计**；
  否则 DCSync 只能靠"某高权限账号从异常 IP 登录"这种间接线索发现

### 3.2 ★ 开启 4662 后 DCSync 的真实日志形态（2026-09-24 第二轮实测）

临时开启「目录服务访问」`{0CCE923B}` 审计后重放 DCSync，**4662 立刻可见**（实测两次干净重放分别产生 21 条 / 18 条，条数随域内可转储账号数变化，约每账号 3 条）：

```
4662 SubjectUserName=Administrator
     ObjectType=%{19195a5b-6da0-11d0-afd3-00c04fd930c9}(域NC对象类)
     ObjectName=%{543e6a65-ee90-4aa8-bbf5-7ea82b48dab3}(域NC的objectGUID)
     AccessMask=0x100 | AccessList=%%7688
     Properties=%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}
                       {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}
```

**★★ 判读要点（DCSync 的确定性判据）**：
- **`AccessMask=0x100`** = **Control Access（控制访问 / 扩展权限）**
- **`Properties` 中必须出现下面两个复制扩展权限 GUID**：
  - **`{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` = DS-Replication-Get-Changes**
  - **`{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}` = DS-Replication-Get-Changes-All**
  这两条**同时出现在同一 SubjectUserName、短时间聚集**的 4662 上 ⇒ **就是 DCSync**。
- 访问对象是**"域 NC 头对象"**（`ObjectName` = 域的 objectGUID），**不是**单个用户对象。
- ⚠️ **4662 由对象 SACL 门控**：本次实测**只有域 NC 头对象**产生了 4662
  （其默认 SACL 覆盖"控制访问"），**普通用户/计算机对象的属性改动没有产生 4662**（见 4.2）。

---

## 4. 账户与组操作判据（实测）

| 事件 | 含义 | 实测证据 |
|---|---|---|
| **4720** | 创建用户 | `[09:48:33] TargetUserName=dadm SubjectUserName=Administrator` |
| **4724** | 重置密码 | dadm ×3；svc_sql / asrep_user 各 1 |
| **4728** | 加入全局组 | `[09:48:35] TargetUserName=Domain Admins SubjectUserName=Administrator` ← **提权判据** |
| 4722 | 启用账号 | （本次用 Set-ADAccountPassword+Enable，未单独触发，理论判据） |
| ~~4732~~ | ~~加入本地组~~ | ★ **已实测（v1.78 后闭环）**：**V-431**（Win10 `4732` = added to local group ×2，对齐权威文档）+ **V-443 / 表 A77**（组作用域→EID 三元组；成员事件 `Account Name` 为**完整 DN** ⇒ 按名过滤会漏） |

> ★ **`SubjectUserName=Administrator`**：所有测试对象的创建/改密/加组都记录为**由 Administrator 执行**——
> 这是"入侵者已控制 Administrator"的强证据链（**注意到这些操作的时间集中在数分钟内、且操作对象是临时账号**，
> 就是典型的"入侵者建后门账号并提权"行为模式）。

---

## 4bis. 目录服务更改（5136）实测与「对象 SACL 门控」（因果已闭环）

### 4.1 GPO 新建/修改的 5136（实测）

开启「目录服务更改」`{0CCE923C}` 后，新建 GPO 并修改其属性，5136 属性级可见：

```
5136 ObjectDN=CN={GPO-GUID},CN=Policies,CN=System,DC=<DOMAIN> | OperationType=%%14674
     AttributeLDAPDisplayName=displayName  | AttributeValue=IRTEST_GPO
5136 ... | OperationType=%%14674 | AttributeLDAPDisplayName=gPCFileSysPath
     AttributeValue=\<DOMAIN>\SysVol\<DOMAIN>\Policies\{GPO-GUID}
5136 ... | OperationType=%%14674 | AttributeLDAPDisplayName=description
     AttributeValue=modified by IR-forensics-test
```

- **`OperationType=%%14674` = 值已添加（Value Added）**；**`%%14675` = 值已删除（Value Deleted）**
  （修改属性时成对出现：先删旧值、再加新值）
- **`ObjectDN`** 直接给出被改对象（GPO 对象 DN 内含 GUID）
- **`AttributeLDAPDisplayName` + `AttributeValue`** 给出**改了哪个属性、改成什么**
  ⇒ **GPO 篡改（改启动脚本路径、改注册表项、改权限）在 5136 里属性级可见**，是最实用的 AD 篡改判据。

### 4.2 ★★ 5136 / 4662 受**对象 SACL** 门控 —— **因果已闭环**（2026-09-24 第四轮）

**现象（可复现）**：同一时段、审计（5136/4662）已全域开启的前提下，实测出现明显反差：

| 操作对象 | 是否产生 5136 |
|---|---|
| `CN=Policies,CN=System,…` 下的 GPO 对象（新建 / 改属性） | **产生**（多条） |
| `CN=<WK_HOSTNAME>,CN=Computers,…` 计算机对象的 `msDS-AllowedToActOnBehalfOfOtherIdentity`（RBCD 写入，**写入成功并已回读确认**） | **未产生** |

**★ 因果实验（第四轮闭环）**：给 `<WK_HOSTNAME>$` **显式加一条审核 ACE**
（`Everyone` / `WriteProperty` / `ObjectType=00000000-0000-0000-0000-000000000000`＝**全部属性** / `Success`）后，
**同一对象、同一操作**（改 `description`）**立刻产生 5136**（`%%14674` 加值 + `%%14675` 删值 +
`AttributeLDAPDisplayName=description`）；**未加该 ACE 时同一操作 0 条**。
⇒ **SACL 门控成立** —— 此前只是「观测反差」，现已升级为「**同对象、同操作**的 A/B」。

**★★ 根因：Windows 默认 SACL 只审核 GPO 链接相关属性**（读审核 ACE 原文实测）：

| 对象 | 默认审核 ACE（主体均为 `Everyone` / `Success`） |
|---|---|
| `CN=Computers` / `CN=Users`（**继承**给其下所有对象，含 `<WK_HOSTNAME>$`） | `WriteProperty` on **`gPLink`**（`f30e3bbe-9ff0-11d1-b603-0000f80367c1`）<br>`WriteProperty` on **`gPOptions`**（`f30e3bbf-9ff0-11d1-b603-0000f80367c1`） |
| `CN=Policies,CN=System` | 上述两条（继承）＋ `CreateChild/DeleteChild/DeleteTree/Delete/WriteDacl/WriteOwner` on **`groupPolicyContainer`**（`f30e3bc2-9ff0-11d1-b603-0000f80367c1`）＋ `WriteProperty,WriteDacl` on **全部属性**（`00000000-…`） |

⇒ **`gPLink` / `gPOptions` 正是「GPO 挂到哪个 OU / 域」这两个属性** —— 即
**Windows 默认只审核「GPO 链接变更」**；对普通对象（用户 / 计算机 / 组）的其它属性修改
（**RBCD、SPN、委派标志、`userAccountControl`、组成员**）**默认一律不审核**。
这正是域内多项 AD 篡改「日志静默」的**根因**。

**★★ 取证方法学（本轮踩坑，务必遵守）**：

| 方法 | 实测结果 |
|---|---|
| `Get-Acl -Path "AD:<DN>" -**Audit**`（AD 提供程序） | ✅ **能读到 SACL**（实测 `Policies` 4 条、`CN=Computers` 2 条、`<WK_HOSTNAME>$` 2 条） |
| `Get-ADObject -Properties nTSecurityDescriptor` 的 `.SystemAcl` | ❌ **恒为 0（剥离 SACL）** ⇒ 用它判断会得到「无 SACL」的**假阴性** |
| `Set-Acl -Path "AD:<DN>" -AclObject $acl`（`ActiveDirectoryAuditRule`） | ✅ **写入有效**（读回可见 **且** 行为随之改变） |
| `Set-ADObject -Replace @{nTSecurityDescriptor=$bytes}` | ⚠️ **报成功但不生效**（读回仍 0、且无 5136） |

> **现场含义**：
> 1. 排查 AD 对象篡改**不能只依赖 5136** —— 对**普通对象默认根本不会有 5136**；
>    必须先确认**目标对象是否配了覆盖目标属性的审核 ACE**。
> 2. 要**看得见**关键对象（域管组、`krbtgt`、域控计算机对象、`AdminSDHolder`）的改动，
>    必须**显式加审核 ACE**（`Set-Acl` + `ActiveDirectoryAuditRule`），且 ACE 的 `ObjectType`
>    要**覆盖目标属性**（用 `00000000-…`＝全部属性最省事）。
> 3. **读 SACL 一律用 `Get-Acl -Audit`**；用 `nTSecurityDescriptor` 会**静默**给出空结果。

**★ 独立复现（2026-10-22 · VM7（Server 2022 build 20348 · <LAB_DOMAIN> 单 DC/PDC））**：本节三条结论在 2022 PDC 上逐条成立 ——
`{0CCE923C}` 由「无审核」改为「成功和失败」+ 用 `Get-Acl -Audit`/`Set-Acl` 给测试用户挂 WriteProperty ACE（RULES 0→1），改 2 次 `description` ⇒ **5136 × 4**；把该 ACE 精确移除（RULES→0）后再改 1 次 ⇒ **5136 × 0**。
★ 踩坑记录：`[ADSI].ObjectSecurity` 直接 `AddAuditRule` 会报「无法修改系统访问控制列表，因为它不是从后端存储区检索到的」（`psbase` 写法同样失败；`DirectoryEntry.Options.SecurityMasks` 在本机直接报找不到属性）——**只有 `Get-Acl -Audit` + `Set-Acl` 可行**。

**★ `5136` 的字段顺序（实测 15 个属性，按索引取，别按直觉取）**：

| 索引 | 含义 | 索引 | 含义 |
|---|---|---|---|
| `[2]` | SubjectUserSid（**不是属性名**） | `[8]` | ObjectDN |
| `[3]` / `[4]` | 主体用户名 / 域名 | `[10]` | ObjectClass |
| `[5]` | SubjectLogonId | **`[11]`** | **AttributeLDAPDisplayName（属性名）** |
| `[6]` | DSName（域） | `[13]` | **AttributeValue** |
| `[7]` | DSType | **`[14]`** | **OperationType（`%%14674` 加值 / `%%14675` 删值）** |

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5136; StartTime=(Get-Date).AddHours(-1)} |
  ForEach-Object { $p=$_.Properties; [pscustomobject]@{
      Time=$_.TimeCreated; DN=$p[8].Value; Attr=$p[11].Value; Value=$p[13].Value;
      Op=$p[14].Value; By=$p[3].Value } } |
  Where-Object { $_.Attr -eq 'description' } | Format-Table -AutoSize
```

★ 另记：**改 1 个属性会产生 2 条 5136**（删旧值 `%%14675` + 加新值 `%%14674`）⇒ 改 2 次看到 4 条是正常的。
★ 还有一条时序坑：**5136 写入有约 10 秒延迟** —— 用它做 A/B 对照时，窗口给 10 秒会把上一段的事件算到下一段里（本次实测踩到，改成每段等 30 秒并打时间戳才对上）。

## 4ter. ★★★ SID History 注入（T1134.005）—— 写入被**属性级硬保护** + B2 检出矩阵（2026-09-29 实测）

**技术**：把高权限 SID（如 `Domain Admins` `…-512`）写入低权限账户的 `sIDHistory`，
使其在访问检查时被当作域管（跨域迁移遗留属性的滥用）。

### 4ter.1 ★★★ 核心结论：`sIDHistory` 写入被 AD 内核**属性级硬保护**，与 DACL / 扩展权**无关**

| 尝试路径 | 主体 | 结果 |
|---|---|---|
| LDAP 直写（`Set-ADUser`） | **域管**（未授扩展权） | ❌ `System.UnauthorizedAccessException: Access is denied` |
| LDAP 直写（`Set-ADUser`） | **域管 + 显式授予 `Migrate SID History` 扩展权**（`BA33815A-4F93-4c76-87F3-57574BFF8109`，ACE 落盘可回读） | ❌ **仍 `Access is denied`** |
| LDAP 直写（.NET / LDIFDE / 第三方 LDAP 库） | 域管 / **SYSTEM** | ❌ 一律被拒（既往轮次实证） |

⇒ **`sIDHistory` 属 `systemFlags` 受保护属性，DS 内核层（ntdsa）拒绝任何直写**，
**不是 DACL / 扩展权 / 调用者身份问题**。

★ **纠正业界通行说法**：常被引作前提的「授予 `Migrate SID History` 扩展权即可写」
**只适用于迁移 API 路径（ADMT / `DsAddSidHistory` + 源域信任，服务端代为写入）**，
**不等于「拿到该扩展权就能用 LDAP 直写」** —— 本次 A/B 已直接推翻。

~~★ **Windows Server 2016+ 域控的已知可行路径只有一条**：离线数据库编辑（须**先停 NTDS 服务**），属**高风险门禁动作**，本包**未执行**~~ ⇒ 「唯一」二字**已被 v1.31.29 推翻**（见下）。

★★ ★ **v1.31.29 更新（成对实测 + 更正）**：
① **LDAP 直写全路径确认不可行**（结论不变）；
② **离线库编辑路径已实测**：AD 数据库在**服务运行中**被独占锁定（写操作报 `file is locked or in use`），**服务停止后可写、重启服务后改动在线生效**；
③ **更正**：除离线路径外**还存在在线路径** —— **迁移 API**（MS-DRSR 的 SID 历史添加调用，典型用于**跨域**迁移、须源域信任）；本次**域内**调用返回「参数错误」，跨域场景需**第二个域**（本包未覆盖）。
⇒ **检出含义**：非正常写入只能走「离线改库」⇒ **必然伴随一次 AD 域服务停止窗口**，这是与 LDAP 审计相互独立的一条判据线（**System 日志 7036**，AD DS / KDC / Netlogon 状态变更）。

### 4ter.2 ★★ 更正误归因：`4738` **不是** SID History 注入的特征

逐动作隔离实测（每次只改一个变量、`StartTime` 分窗计数）：

| 动作 | 生成 `4738`？ | 生成 `5136`？ |
|---|---|---|
| **失败**写 `sIDHistory`（`Access is denied`） | **0** | 0 |
| **良性属性改**（`Set-ADUser -Description`） | **1** | 0 |
| **改 ACL**（`dsacls /G`） | **2** | 0 |

⇒ **`4738` 是「目录对象被修改」的通用事件，失败的属性写根本不产生它**。
★ 纪律：**别把「一次尝试之后出现的事件」当成「这次尝试的痕迹」** —— 必须先做**归属隔离**。

### 4ter.3 ★★ B2 检出矩阵（本域控实测）

| 事件 | 计数 | 判读 |
|---|---|---|
| **5136** | **0** | **对象 SACL 门控** —— 实测 Guest / 域根 / `Domain Admins` 三者 **SACL 条目 = 0**，即便写入成功也不出 5136（再次印证 §4.2） |
| **4738** | 仅「成功改属性 / ACL」时出 | **非**注入特征（见 4ter.2） |
| **4662** | **0** | **假阴性陷阱**：`Directory Service Access` = **No Auditing** ⇒ 0 是「没开审计」而非「无访问」 |
| **4624**（网络登录 type3） | 稳定可见 | 测试机源 IP 的 NTLM 登录（LDAP/WinRM 通道可追源） |
| Directory Service 日志 | 0 | 拒绝在 LDAP 层即返回，未落 DS 日志 |

★ **审计状态须现场复读**：本域控实测 `Directory Service Changes` = **Success and Failure**
（与 v1.14.0 记录的「默认未开」不同，可能为历次实验 / GPO 遗留）——
**结论：审计状态随环境漂移，排查时一律以现场 `auditpol /get /subcategory:"{GUID}"` 为准**。

> **现场含义**：SID History 注入若走 **LDAP 路径**（当前唯一「无需停服务」的尝试路径）**必失败且几乎无痕**；
> 真正能留下可见痕迹的只有**网络登录（4624）**。⇒ 该技术的**检出价值不在事件 ID，而在
> AD 属性基线比对**（定期枚举 `Get-ADUser -Filter * -Properties sidHistory`，
> 任何非空即异常 —— 除非确有跨域迁移业务）。

---

---

## 4quater. AD CS 证书服务攻击面（ESC1 / ESC8 / PKINIT）—— 四条链、一个审计面

> **为什么单列**：证书服务是**唯一能把「低权凭据」直接换成「域管身份」的合法基础设施**。
> 前面的 Kerberos / 目录复制都要求先有凭据或权限，而 ESC 系列**只需要一张证书**。
> **完整实证与原始输出见基线 V-296~V-301、V-303~V-304、V-306~V-310。**

### 4quater.1 部署前提：「CA 已就绪」要分三层验

| 层 | 验什么 | 判据 |
| --- | --- | --- |
| ① CA 服务 | `certutil -ping` | 成功**只证明服务在跑**，不代表能签 |
| ② AD 绑定 | 域里有没有 `CN=Public Key Services` / `CN=NTDS Settings` 容器树 | ★ **这才是 PKINIT 的第一道门**：容器树缺失 ⇒ CA 建不出 AD 绑定，装 CA 也白装 |
| ③ 模板可用 | 模板是否可请求、权限是否放开 | 见 4quater.3 |

⇒ ★★★★★ 实测：`certutil -ping` 成功但 PKINIT 仍不通，根因在第 ② 层（V-296 / V-297）。

### 4quater.2 PKINIT 必须拆成「两侧独立判据」

- **CA 侧**：能不能签出**任意 SAN** 的证书（这是 ESC1 的前提侧）。
- **KDC 侧**：KDC 是否校验证书与账户的映射。
- 两侧都成立才能下「可提权」结论；只验一侧就下结论，是本领域最常见的误判（V-299）。
- ★ 「PKINIT 认证成功 ⇒ 能拿到 NT hash」成立，但**拿到的是哪个账户的 hash** 由证书身份决定（V-300）。
- ★★★★★ **证书身份取自 requester，而 requester 由【认证通道】决定**：实测在域控上连续三次签发，`Subject` 全是 `CN=Administrator`，**即使命令里显式指定了低权用户**（V-301）。⇒ 取证时不能拿「请求参数里的用户名」当身份。

### 4quater.3 ESC1 / ESC8 两条链的取证特征

| 链 | 一句话 | 取证特征 |
| --- | --- | --- |
| **ESC1** | 模板允许请求者在 SAN 里写任意 UPN ⇒ 签出「别人」的证书 | ★ **CA 数据库看不到被冒充的 UPN，只有证书本体里的 SAN 有** ⇒ 只查 CA 库会得出「未发生」 |
| **ESC8** | NTLM 中继到 Web Enrollment ⇒ 拿域管证书 ⇒ PKINIT ⇒ NT hash | 中继流量 + Web Enrollment 的 IIS 日志 + 随后同一来源的 4768（PKINIT） |

⇒ **ESC1 全链实证（V-306）**；**ESC8 全链（V-309**，含工具链先自证「工具能跑」**）**。

### 4quater.4 三个「用不了」的误判（先排除，再判定不存在）

- **Web Enrollment**：`providers` 显示为空 ≠ 没配；**401 ≠ 服务不可用**（可能是认证方式不对）。三层逐层实测（V-304）。
- **LDAPS 不通**：多半是**客户端没信任 CA**，不是服务没起（V-303）。
- **`certutil -view` 查不到列**：不等于没有这列 —— 列名要用对；且 **PowerShell 给原生命令传参时引号会被一起传进去**（V-310）。

### 4quater.5 唯一的审计面：4886 / 4887 / 4888（默认完全没有）

- ★★★ **AD CS 的证书颁发日志默认一条都没有**，且要开**两道以上**开关；只开一道仍然 0 条（V-307）。
- ★ **根因是子类别 GUID 用错**（`0CCE921E…` 一类），改正后才真正打通 4886/4887/4888（V-308 订正 V-307）。
- ⇒ 现场纪律：**「CA 日志里没有」在默认配置下毫无证明力**，必须先回读审计子类别是否真开，再谈「没有」。

### 4quater.6 第二道开关的具体位置：CA 自己的 `AuditFilter`（V-819）

★★★ 实测补全了「两道开关」的第二道具**体位置**——它**不在 auditpol 里**，
而在 CA 自身的注册表配置下，且**默认根本不存在这个值**：

| 层 | 检查 | 实测 |
|---|---|---|
| ① auditpol | `auditpol /get /subcategory:'{0CCE9221-…}' /r`（认证服务 / 证书服务） | **已是「成功和失败」** |
| ② CA 配置 | `certutil -getreg CA\AuditFilter` | ★ **报 `0x80070002`（值不存在）** |
| 结果 | 签发一张证书后查 4886/4887 | **仍是 0 / 0** |

**单变量因果验证**：只做一件事——设 `CA\AuditFilter`（实测取 `127`）并重启 `CertSvc`，
**同一签发动作立刻产生**：

- **4886**：`RequestId` / `Requester`（形如 `<DOMAIN>\<Account>`）/ `CertificateTemplate`
- **4887**：含 `Subject`（形如 `CN=<Account>,CN=Users,DC=…`）

⇒ **判据**：「4886/4887 为 0」在任何取证结论里都**必须先回答第二层有没有配**；
`certutil -getreg CA\AuditFilter` 报「值不存在」时，**0 条是仪器没开，不是没发生**。
⇒ 与 V-307 / V-308 的关系：V-307 给出「要开两道以上」这个**数量**结论、V-308 订正了子类别 GUID
（那是第一道的坑）；本条补的是**第二道的具体位置与单变量验证方法**，三者互补，不互相替代。
⇒ **边界**：`AuditFilter` 是位掩码，本条实测值只证明「置为 127 时可产生 4886/4887」，
不证明每一位的确切语义；生产环境改它属**变更类操作**，须先 `certutil -getreg` 留底再动。

### 4quater.7 「读」SYSVOL 有审计、可定位到文件（V-818）

与 V-111（**写** SYSVOL 零审计）正好互补，两个方向都要有结论才闭环：

| 字段（5145） | 实测值形态 | 取证含义 |
|---|---|---|
| `SubjectUserName` / `SubjectDomainName` | `<读取者账号>` / `<域>` | **谁读的** |
| **`IpAddress`** | `<源主机 IP>` | **从哪读的**（可回溯到跳板） |
| **`RelativeTargetName`** | `…/Policies/{GUID}/Machine/Preferences/Groups/Groups.xml` | ★ **精确到文件名** ⇒ 直接判定读的是不是 GPP 凭据文件 |
| `ShareName` / `ShareLocalPath` | `\*\SYSVOL` / `\??\C:\Windows\SYSVOL\sysvol` | 共享面定位 |
| `AccessMask` | 含 `FILE_READ_DATA`（实测 `0x120089`） | **区分「读」与「写」** |

⇒ **一次文件级读取 = 1 条 5145，字段无裁剪**。
⇒ **判据**：`5145` ∧ `RelativeTargetName` 命中 GPP 目录 ∧ `AccessMask` 含读
⇒ 有人在枚举组策略首选项，取 `SubjectUserName` + `IpAddress` 直接定人定机。
⇒ **两个必须注意的边界**：
① `ShareName` 形如 `\*\SYSVOL`（带通配），匹配时不要写成裸 `SYSVOL`；
② **5145 只在真正发生文件级共享访问时产生，单纯认证（`4624`）不产生**——
「有 4624 没 5145」是正常的，不能据此说「没读过」。
⇒ **验证路径的坑（方法学）**：不要用 WinRM 会话去验证「跨 SMB 读取」类判据——
WinRM 属网络登录，再访问 SMB 即**双跳**，无凭据委派一律被拒，
且**在目标机自身上用 UNC 访问自己的共享同样失败**，会让人误判成权限配错。

---

## 4quinquies. AD CS 与 Kerberos 认证面：签发侧无痕、认证侧有痕（✅ 实测 · V-85 / V-87 / V-89 / V-97 / V-102 / V-103 / V-111 / V-118~V-123 / V-412 / V-435~V-450 / V-469~V-481）

> 本节口径：**只回答「在哪查、看到什么算命中、什么情况会把人带偏」**。
> 每条结论的落点都是事件 ID + 字段组合，不涉及具体操作过程。

### 4q.1 黄金证书：签发侧完全无痕，唯一入口是 `4768`

| 观测面 | 实测 |
|---|---|
| **证书签发侧** | ★★★ `4886 = 0` / `4887 = 0`；**CA 自有数据库里不存在该证书序列号** ⇒ 离线伪造在签发侧**零痕迹** |
| ★★★ **认证侧（唯一可查点）** | `4768` 报文自带证书信息：`Pre-Authentication Type: 16`（证书预认证）+ `Certificate Issuer Name` + `Certificate Serial Number` + `Certificate Thumbprint` |

⇒ **判据 = 「`4768` 有 `PreAuthType=16` 且带 `CertSerialNumber`」∧「该序列号在 CA 签发记录（CA 库 / `4886`-`4887`）中查不到」**
⇒ 即为**伪造证书**（V-102）。
⇒ 前置条件：**Kerberos 认证审计（4768）必须开着**，否则连这个唯一入口都没有。
⇒ 防守含义：**CA 私钥的保护等级 = 域管凭据**；私钥外泄后**轮换 CA 是唯一根治手段**，CRL 对已离线伪造的证书作用有限。
⇒ 转发场景不丢字段：WEF 转回的 `4768` 里 `PreAuthType` / `CertIssuerName` / `CertSerialNumber` **与源侧一致**（V-104 字段保真度实测）。

★★★★★ **判据写法订正：证书三字段「恒在」，必须判「非空」而不是「存在」**（V-820）

用签出的证书做认证（**全程未使用口令**，成功取到 TGT）后，域控记录一条 `4768`：

```
PreAuthType      = 16        （证书/PKINIT；同一时间窗内其余 22 条均为 2 = 口令）
CertIssuerName   = <本域 CA 名>
CertSerialNumber = <序列号>
CertThumbprint   = <指纹>
ServiceName      = krbtgt        Status = 0x0
```

★ **陷阱（与 Sysmon 的 `ImageLoaded` 那个坑同类）**：`CertIssuerName` / `CertSerialNumber` /
`CertThumbprint` **每一条 4768 都带这三个字段**，只是**口令登录时为空**。

⇒ 把 4q.1 的判据写成「`4768` **带**证书字段」会得到两种错误结果：
要么把全部口令登录误判成证书认证（假阳性），要么反过来筛出 0 条（稳定假零）。
⇒ **正确写法**：`4768` ∧ **`PreAuthType=16`** ∧ **`CertSerialNumber` 非空**
⇒ 再取该序列号去对 CA 的 `4886`/`4887`（见 4quater.6）⇒ **对不上即高风险**：
该证书不是本域 CA 签发，属绕过口令的持久访问路径。
⇒ **前置条件两条都要满足**：auditpol「证书服务」开 **＋** CA `AuditFilter` 已配置；
缺后者则 4886/4887 恒为 0，「对不上」这个结论根本不成立。

**PKINIT 的硬前提：域控必须有 KDC 证书**

- 新建 CA 后若域控 `LocalMachine\My` 只有 CA 自身证书、**缺 KDC 证书** ⇒ PKINIT 直接报 `KDC_ERR_PADATA_TYPE_NOSUPP`
  —— 与「证书是否可信」无关，是**能力缺失**（V-119）。
- 取证含义：域控证书存储里**没有 `KerberosAuthentication` 模板签出的证书**时，`KDC_ERR_PADATA_TYPE_NOSUPP`
  这条错误码**不具备攻击判据价值**，它只反映环境能力。
- ★ **口径**：**ESC 系列与黄金证书类现象全部以「域控有 KDC 证书」为前置**。
  环境重建后同类告警突然全消失时，**先查 `LocalMachine\My` 有没有 KDC 证书**，不要先怀疑漏检。

### 4q.2 DCShadow：推送**不产生 5136**，指纹是 `4742` + DRS SPN 残留

- ★★★ **前置更正**：该手法**不需要第二台域控**，只要「域内任意机器 + SYSTEM 权限 + 域管等价凭据」（V-103）。
- ★★★ **推送零 `5136`（严格 A/B 已证）**：同一属性、同一 SACL（`Inherit=None`、`{0CCE923C}` ON）下，
  普通 LDAP 写产生 **2 条 5136**（`Value Added` + `Value Deleted`），**该手法产生 0 条**。
- ★ **配套测量（否则结论不成立）**：本环境 `auditpol` 会**周期性回退**（实测 140 秒），
  必须核对「目标事件的发生时刻落在审计 ON 窗口内」，才能排除「审计当时是关的」这一假阴性。
- **真正的指纹（按可用性排序）**：

| # | 判据 | 细节 |
|---|---|---|
| 1 | ★★★ `4742`（计算机账号被改）+ SPN 中出现 DRS 复制 SPN | `E3514235-4B06-11D1-AB04-00C04FC2DCD2/<GUID>/<小写域>` 出现在**非 DC** 上即为伪 DC 注册铁证 |
| 2 | ★★★ 该 DRS SPN **注销后仍残留** | 事后仍可查，价值高于只在窗口内可见的现象 |
| 3 | ★★ `nTDSDSA` 对象在注册窗口内短暂出现 | 窗口仅数秒 ⇒ 需实时监控，周期扫描抓不到 |
| 4 | ★ `4662`（DS 访问） | 注册需读 AD，必有 |
| 5 | ❌ **`5690` 不是判据** | 全程 5690 = 0，**不得**当检测点 |

### 4q.3 ESC5：写入侧有痕，但有两个会把人带偏的坑

- 该路径的写入侧留痕是**完整 5136**：
  `Object DN: CN=NTAuthCertificates` / `Class: certificationAuthority` / `Attribute LDAP Display Name: cACertificate`
  / `Operation Type: Value Added`（V-118）。前置仍是**对象级 SACL 加在对象本身且 `Inherit=None`**。
- ★★ **「PEM ≠ DER」判据**：`cACertificate` 若被写入 PEM 文本字节，**LDAP 层计数照样 +1**，
  读回 `len=1115` ⇒ 证书解析无效、KDC 不认。有效值必须是 **DER**（`len=781/799`）。
  **判别法**：读回条目长度 `>1000` 且以 `-----BEGIN` 开头 = PEM 误写。
- ★★ **NTAuth 持久化残留**：`NTAuthCertificates` 里实测躺着**前几轮 9 个实验 CA**，`CertEnroll\` 下也有对应 9 组 CRL
  ⇒ **卸载 CA 角色 / 回滚本地 CA 都不清理它们**（它们在 **AD 配置分区**与 `CertEnroll` 目录）。
  ⇒ **盘点「环境是否干净」必须单查 `cACertificate` 多值属性与 `CertEnroll\` 目录。**
- ⚠️ 该路径的**下游闭环未成立**：写入与审计均已闭环，但由此写入的 CA 证书做 PKINIT 仍报
  `KDC_ERROR_CLIENT_NOT_TRUSTED`（KDC 事件 21：「链处理正确，但其中一个 CA 证书不受策略提供程序信任」）。
  ⇒ **看到"5136 已命中"不等于该链可用**，两者必须分开记录。

### 4q.4 ESC7：唯一有效落点是「CA 服务 SDDL」

- 落点：`HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\Security`。
- ★★★ **两条判据（都是「读」出来的，不需要改配置）**：
  ① 该值类型是 **`REG_BINARY`（自相对安全描述符，本机 `len=320`）**，**不是 SDDL 字符串**
  ⇒ 任何「这里存的是 SDDL」的判断都是误判；
  ② **该安全描述符只在 `certsvc` 启动时被读取**（V-120）
  ⇒ 「配置已改但行为未变」不必怀疑审计，先核对服务启动时间是否晚于该值修改时间。
- 权限位含义（用于读 ACE，不做任何写入）：**`0x1` = ManageCA(CC) · `0x2` = ManageCertificates(DC) · `0x200` = Enroll**。
- ★★★ **A/B 判据**：仅「AD 中 CA 对象权限」变更**不足以**让 CA 侧放行
  ⇒ 现场看到「AD 对象上给了 GenericAll、CA 仍拒绝」是**正常现象**，不是漏检、也不是审计没开。
- ⚠️ **副作用判据**：重设该值时若**丢掉 `S:` 段**，CA 原有 SACL 会被**静默清掉**
  （本机 320 → 272 字节，已复原）⇒ **该值的字节数属于记录项，改动前后必须留档**，
  否则无法证明审计面没被削弱 —— 这是「事后取证时发现没有事件」的常见真因。

### 4q.5 吊销与证书映射：失败码不区分原因

- `certutil -revoke <serial> 1` + `certutil -CRL` 后，被吊销证书做 PKINIT **立即失败** ⇒ **KDC 实时执行吊销检查**；
  但 ★★ **失败码与被吊销前完全相同**（都是 `KDC_ERROR_CLIENT_NOT_TRUSTED`）
  ⇒ **不能从 4768 的 Result Code 区分「证书被吊销」与「CA 不受信任」**，须结合吊销清单 / CA 数据库（V-121）。
  CRL 落点：`C:\Windows\System32\CertSrv\CertEnroll\<CA>.crl` + `<CA>+.crl`（增量）。
- ★★ **`altSecurityIdentities` 不是抢占式映射**：设为 `X509:<I><CA DN><S><序列号>` 后，用该低权证书做 PKINIT
  ⇒ **得到的仍是证书 SAN 对应的账户**。**证书自带 SAN UPN 且可解析时，KDC 优先走 SAN**，显式映射只在 SAN 无法解析时兜底。
  ⚠️ 未闭环项：完整证明需一张 **SAN 不可映射**的证书。
  ⇒ 取证含义：**看到 `altSecurityIdentities` 被改写，不能直接判定"账户已被冒充"**，须回看该证书 SAN 是否可解析。

### 4q.6 OCSP：一次「三重独立观测共用同一个错名」的假阴性

- ★ 正确服务名 = **`OcspSvc`**（显示名 `Online Responder Service`），注册表键 `HKLM\SYSTEM\CurrentControlSet\Services\OcspSvc`
  （子键 `Performance` / `Responder` / `Security`）；与 `CertSvc`（AD CS）是**两个独立服务**，可并存（V-123）。
- ★★★ **曾被判「静默假成功」的真相**：安装实际**成功**，验证时把服务名写成 **`ocsvc`**（漏 `p`），
  注册表键、数据目录**三处全用同一错名** ⇒ 三处齐刷刷报「不存在」，看起来「可复现 3 轮」（V-122）。
  ⇒ **新增纪律：验证「是否已安装 / 已启动」时，服务名 / 注册表键 / 路径的拼写本身就是判据的一部分**；
  多个独立观测同时「不存在」却都不报错时，**先怀疑「我查的名字错了」**。
- ★★★ **两条硬判据**：① `OCSPResponseSigning` 模板的 Enroll **必须授给组（`Authenticated Users`）或机器账户 SID**，
  授「具体用户 `Administrator`」**仍被拒** —— 因为证书装进 `Cert:\LocalMachine\My` 后权限检查走**计算机令牌**，
  机器令牌只含组 SID；② 模板必须先在 CA 发布
  ⇒ 发布前申请同样报 `CERTSRV_E_TEMPLATE_DENIED`。
  ⇒ 取证含义：`CERTSRV_E_TEMPLATE_DENIED` **不区分「模板未发布」与「仅用户被授权」两种成因**。
- ★ WS2019 的 `ADCSAdministration` 模块**不含 `Add-RevocationConfiguration`**（全系统无 `*RevocationConfiguration*`）
  ⇒ 吊销配置只能走 `ocsp.msc` 或手工注册表。
- ⇒ **v2.10.41 补测（VM5 WS2019 · V-1379~V-1383）**：★★ 本机**连一个 OCSP 管理 cmdlet 都没有**（`Get-Command *Ocsp*` 只返回 `ocsp.msc` / `ocspsvc.exe` 两个**文件**）⇒ 吊销配置**确实没有命令行入口**；★★★ **端点 `HTTP 200` + `application/ocsp-response` 只证明 ISAPI 活着**：签名证书已装、`Responder` 子树为空（未配吊销）时，任意请求体都恒返回 `30 03 0A 01 01`（`responseStatus = malformedRequest`）—— 这条**排除了「缺签名证书」**这个因；★★ **CA 未配 AIA ⇒ 证书里没有 OCSP URL**，`certutil -verify -urlfetch` 全走 CDP/CRL ⇒「验证通过」不是 OCSP 生效的证据；★★★ **服务端零留痕**：五个 OCSP/CA 事件通道全 MISSING（**重装角色后仍缺**）、`W3SVC` 日志目录不存在、Application 里 0 条 ⇒「OCSP 侧没有记录」推不出「没人查过」。
⇒ **v2.10.45 订正**：吊销配置已由 GUI 落地（`lab1-ca-ocsp`），真实 OCSP 请求返回 `successful (0x0)` / `Cert Status: good`（Good 态闭环）；nonce 语义（默认 `unauthorized (6)`）与 OCSP 响应缓存（IIS ISAPI 内存 / CRL 有效期）亦已实测 ⇒ V-1402~V-1408。本行为 v2.10.41 时点边界，结论以 `_实验_P5_OCSP吊销配置与两态_20261108.md` 为准。
- ⇒ **v2.10.43 补证（V-1397）**：远程确实做不到，而且不是「少个 cmdlet」——**三条通道逐一排除**：`root/cimv2` 下只有 `Win32_Perf*Data_OcspSvc_OCSPServer*` / `OCSPISAPICounters`（**性能计数器，无配置类**）；`certutil -?` 里与 OCSP 相关只有 `-downloadOcsp`（下载响应）与 `-vocsproot`（建/删 OCSP Web Proxy 根）；`…\Services\OcspSvc\Responder` 子键下**只有 `OCSPSecurity` 一个值**。★ 更关键：本机 **`quser` → `No User exists for *`**（无交互式会话）⇒ GUI 也没有桌面可点。⇒ 结论：**必须控制台登录后手工配置**，排期前先查 `quser`。

### 4q.7 ESC 全景：每条链一行判据（V-85 / V-87 / V-89 / V-97 / V-412 / V-435~V-441 / V-444 / V-445）

下表每行只写「该现象在哪个观测面上留下什么」，不写触发方式。

| 编号 | 结论（认这行就够现场判） |
|---|---|
| V-85 / V-87 | ESC1 类现象的判定链：`4887` 报文含请求方自带 SAN、且签发模板 `EnrolleeSuppliesSubject` 为真；KDC 证书是前置；ESC1–ESC8 画像与 CA 审计复现同轮完成 |
| V-89 | ESC2 / ESC3 的判定差异：`Any Purpose` / `Certificate Request Agent` 两类模板在审计面上的表现不同 |
| V-97 | ESC8 类现象的判定链：`IIS` 日志出现指向证书注册端点的 NTLM 认证，且同窗口有 `4768 PreAuthType=16` |
| V-412 | ESC 判据链闭环：**CA 审计双开关缺一不可**（`AuditFilter=127` + 策略 `{0CCE9221}`）；ESC1 靠 **4887 报文 SAN 字段**，ESC8 靠 IIS 日志 |
| V-435 | **Certifried（CVE-2022-26923）**：`dNSHostName` 无唯一性约束 ⇒ 机器模板可签出「与既有 DC 同名」的证书，审计面看 `4887` 的 SAN/dNSName 是否与已存在 DC 重名 |
| V-436 | 用户 UPN 证书**跨账户映射成立**（推翻上一轮「KDC 挡跨账户」的假阴性）；`User` 模板 + 显式 SAN UPN ⇒ `Certificate has no object SID` 但 principal 仍是目标账户 |
| V-437 / V-441 / V-445 | **ESC11 三段判据**：`InterfaceFlags` 的 `0x200` = `IF_ENFORCEENCRYPTICERTREQUEST`（置位 ⇒ 拒绝不加密的 ICPR(RPC)）→ 双向单变量对照 → 端到端中继链闭环 |
| V-438 / V-439 / V-440 | **ESC9**：`NO_SECURITY_EXTENSION` 模板 + 受害者仅 `GenericWrite` ⇒ 域管接管；**分界判据**是「模板禁自定 SAN 时 CA **静默丢弃**请求里的 SAN」；克隆条件模板的工程判据（不改既有模板、不重启 CA，回读模板总数 33 / 发布数 12） |

**★ 回读口径（模板计数）**：本 CA 出厂**已发布 11 个**模板，
`certutil -CATemplates` 末行「命令成功完成」会被朴素计数算成一条 ⇒ **别用行数当模板数**。
凡涉及「环境里多了模板」的判断，必须先按末行剔除再计数。

| 编号 | 判据（速查，详见对应条目正文） |
| --- | --- |
| V-444 | `StrongCertificateBindingEnforcement` 是**死开关**（补丁依赖，反证实验不可达）⇒ 别用它做「已缓解」的证据 |
| V-472 | **ESC10 弱映射**，且方法订正：**ESC10 ≠ `altSecurityIdentities`** |

### 4q.8 中继与强制认证：工具回显 ≠ 认证到达

- ★★★★ **NTLM 反射保护（认证发起方 == 中继目标机器）是中继成败的决定性判别器**：同一 CA、同一模板、同一时间窗，
  **唯一变量 = 强制认证的发起机器**，「由 DC 自身发起」的中继**全部失败**，且 `0x200` 位 ON/OFF **都失败**
  ⇒ 失败与 `0x200` 无关（V-446）。抓包级独立确证见 V-450。
- ★★★★★ **强制认证原语必须做 L1/L2/L3 三层判据矩阵**（五种原语、**逐原语重置中继端**）：
  **工具回显的「成功」只是调用返回**，不等于**认证真的到达中继端**（V-449）。
  ⇒ 取证含义：**只看到 4624 而没有对应 4776 的认证路径，不能判定中继成立**。
- ★★★ **某 ESC11 RPC 客户端存在 arity 缺陷**：中继侧打印 `Authenticating … SUCCEED` 后再无输出，
  静默走到退出，**无 traceback、无证书产物** ⇒ 现场极易误判成「中继成功但无事发生」（V-447）。
- ★★ **反中继阻断要分层判**：**SMB 服务端签名**（单变量对照）+「**认证到达 ≠ 中继可用**」（V-473）；
  **LDAP 通道绑定**可阻断 LDAPS 中继（V-481）；**EPA（IIS 扩展保护）必须配 HTTPS 才有效**——
  纯 HTTP 上 `Require` 仍可被 ESC8 中继（V-480）。

### 4q.9 跨林：结构性边界，不是配置问题

| 编号 | 一句话判据 |
|---|---|
| V-90 | 跨林 S4U（RBCD）可走到「转介票据」，但**转介票据被资源域 KDC 拒绝** ⇒ 边界在 KDC，不在工具 |
| V-469 | 跨「林」组事件有 **AD 结构性边界**；跨林成员的形态是 **FSP 完整 DN** |
| V-470 | 跨林 RBCD 的「转介票据」识别特征 + 跨 realm 路由的已知缺陷（同一张票会被读成两个对象） |
| V-471 / V-476 | `sIDHistory` 写入面与 `IDL_DRSAddSidHistory` 语义：**可用性前置已推翻**「语义不匹配」旧结论，本环境两次独立验证均成立 |
| V-477 / V-478 / V-479 | 跨林 SID 过滤：未控变量 = 认证方式；**「方向错位」根因 + `EnableSIDHistory` 的反向语义**；**过滤与协议无关**（推翻 NTLM vs Kerberos 假设），`4675` 全字段是判据 |
| V-474 | 强映射缓解的**真正机制**：补丁后 **CA 强制为证书打 object SID 扩展**（跨机单变量：UBR 1339 未打 vs UBR 9245 已打） |
| V-475 | Windows Update 打 LCU 的判据与坑（补丁后 DC 的 DNS / IPv6 陷阱） |

### 4q.10 一条会毁掉结论的配置验证纪律（V-103 附带，适用全部"配了审计再看有没有事件"的场景）

配 SACL 时若对象**已有继承来的审计 ACE**，脚本的「仅当为空才添加」分支会**跳过添加**，
结果该对象的审计 ACE 全是 `Inherit=Descendents`（**只对子对象生效**）⇒ 对照组也不产生事件。
⇒ **必须先在对象本身确认存在审计 ACE（`ObjectType=Empty`、`InheritanceType=None`），并用一次无害写入证明事件真的会出现**，
再谈「某手法无痕」。否则会把「审计没生效」读成「攻击无痕」。

---

## 5. 实测证据汇总（时间线，域控 Security 日志）

| 时间 | 演练动作 | 域控日志留痕 | 判据价值 |
|---|---|---|---|
| 09:46:06 / 08 | 创建 svc_sql / asrep_user | 4720 / 4724 | 账户操作 |
| 09:46:22 | **AS-REP Roasting** | **4768 `PreAuthType=0`** | ★ 确定性 |
| 09:46:25 | **Kerberoasting** | **4769 `svc_sql` `etype=0x17`** | ★ 确定性 |
| 09:48:33-35 | 创建 dadm + 加入 Domain Admins | 4720 / 4724 / **4728** | 提权 |
| 09:49:16 | **DCSync（提取 krbtgt）** | **4662=0（静默）**；仅 4624+4776 | ★ 静默实证 |
| 09:50:12 | **黄金票据访问域控** | **4769（有）/ 4768（无）** + 4624 | ★ 检测逻辑 |
| 10:26:47 | 普通 TGS（svc_web，对照） | 4769 `TransmittedServices=-`、`TicketOptions=0x40810010` | 对照 |
| 10:27:45 | **约束委派 S4U2Self+S4U2Proxy** | **4769 ×2：`ServiceName=svc_web`(S4U2Self) + `TransmittedServices=svc_web@…`(S4U2Proxy)** | ★ 确定性 |
| ≈10:30 | **DCSync（4662 已开）** | **4662 `AccessMask=0x100` + `Properties` 含 `{1131f6aa…}`/`{1131f6ad…}`** | ★ 确定性 |
| ≈10:30:5x | GPO 新建 | 5136（`Policies` 容器，多条） | ★ 确定性 |
| 10:31:31 | GPO 属性修改 | **5136 `OperationType=%%14674` + `AttributeLDAPDisplayName=description`** | ★ 确定性 |
| ≈10:32 | RBCD 写入成员机计算机对象 | **无 5136**（对象无审核 SACL，见 4.2） | 盲区实证 |
| ≈10:34 | **白银票据（LDAP 通道）** | **4768/4769 均为 0**（客户端未触 KDC） | 判据 |
| ≈10:33-10:35 | SID History 写入尝试 | 域管与 SYSTEM 经 LDAP 均 `Access is denied`（~~需 Migrate SID History~~ ⇒ ★ **v1.31.9 已推翻：授扩展权后仍被拒**，见 §4ter） | ~~未闭环~~ ⇒ **v1.31.9 已闭合（§4ter）** |
| 2026-09-29 11:37 | **B2 阴性**：域管写 Guest.`sidHistory`（无扩展权） | `Access is denied`；**4738=0** / 5136=0 / 4662=0（**失败写不留痕**） | ★ 检出盲区 |
| 2026-09-29 11:38 | **B2 阳性对照**：先授 `Migrate SID History`（`BA33815A-…`）再写 | **仍 `Access is denied`**（ACE 已落盘可回读）⇒ **属性级硬保护，与 DACL 无关** | ★★★ 推翻旧假设 |
| 2026-09-29 11:41 | **B2 归属隔离**：「失败写 sIDHistory / 改 `description` / 改 ACL」三动作 | `4738` = **0 / 1 / 2** ⇒ **`4738` 非注入特征** | ★★ 更正误归因 |
| 11:19 | 普通 TGS（`HOST/<WK_HOSTNAME>`，**非委派**对照） | 4769 `ServiceName=<WK_HOSTNAME>$`、`TicketOptions=0x40810010`、`TransmittedServices=-` | 对照 |
| 11:21 | **设非约束委派后**再取同一 SPN | **与对照逐字段相同** | ★ 不可见实证 |
| 11:22 | 普通 TGS（`cifs/<DC_HOSTNAME>`，域控**天然**非约束委派） | **与前两组逐字段相同** | ★ 不可见实证 |
| 11:25:01 | （对照）`gpresult` 组策略刷新时刻 | 临时开的 5136 审计随即回 `No Auditing` | ★ 回退实证 |
| 11:26 | 开 5136 后改 `<WK_HOSTNAME>$` 的 `description`（**未加审核 ACE**） | **无 5136** | 盲区实证 |
| 11:31 | 给 `<WK_HOSTNAME>$` **加审核 ACE**（全属性）后改同一属性 | **5136 `%%14674/%%14675` + `AttributeLDAPDisplayName=description`** | ★ 因果闭环 |

---

## 6. AD 入侵排查清单（现场按此顺序）

1. **先看审计覆盖**：用 GUID 查 4662/5136/4688 是否开启 —— 未开则相关面**无日志可查**，先声明盲区
2. **查票据攻击**：`4768`（尤其 `PreAuthType=0`）、`4769`（尤其 `etype=0x17` 与非业务 `ServiceName`）
3. **查黄金票据**：`4769` 与 `4768` 的**配对**是否反常（有 TGS 无 TGT）
4. **查 DCSync**：开 4662 后查**复制目录**；否则查"高权限账号从异常 IP 登录（4624/4776）"
5. **查账户篡改**：`4720/4722/4724/4728/4732` 的**时间聚集性**与**操作者**
6. **查 krbtgt**：若怀疑黄金票据，**krbtgt 必须（且需两次）重置**才能使其失效
7. **固定证据**：`Get-WinEvent` 导出、记录 Security 日志 RecordCount 与时钟源
8. **查委派滥用**：4769 的 **`TransmittedServices` 非空** 或 **`TicketOptions` 含 `0x20000`** ⇒ 约束委派被滥用；
   若同时出现 `ServiceName=<服务账号>` 的 4769 且被冒充者**无 4768** ⇒ S4U2Self/S4U2Proxy 链
9. **查对象 SACL 覆盖**：确认关键对象（域管组 / `krbtgt` / 域控计算机对象 / `AdminSDHolder`）**是否配了审核 ACE**；
   未配则 5136/4662 看不到其改动，需先加 ACE 再依赖日志
10. **查委派配置**：非约束委派**票据日志完全不可见**，必须按 `userAccountControl -band 0x80000` 与
    `msDS-AllowedToDelegateTo` 直接扫 AD 属性（扣除域控自身的默认 `0x82000`）；约束委派则看 4769 的
    `TransmittedServices` / `TicketOptions`（见 2.5、2.6）

---

## 7. 能力边界（★ 2026-10-15 订正：**已实测项与未实测项分列**，未实测者不得当结论用）

> ★ **v1.31.34 补测**：**ESC6**（CA 侧 `EDITF_ATTRIBUTESUBJECTALTNAME2`）与 **ESC4**（非特权主体可改模板）已完成**阳性对照 + 端到端实测**，
> 并**推翻**了 v1.31.33 关于 `CA\AuditFilter` 非必需的结论 ⇒ 见 FV **V-91 / V-92 / V-93**。
> ★★ **检测要点**：ESC1/ESC2/ESC3/ESC4/ESC6 在证书侧**同形**，一等判据都是 `4887` 报文的 **`Requester ≠ SAN`**；
> 区分成因须分别查**模板 `msPKI-Certificate-Name-Flag` / 模板 ACL（谁能写）/ CA 的 `policy\EditFlags`** 三处。
> ★★ **v1.31.35 追加**：① **5136 其实可复现**（上轮记为「未复现」是**查询太早**导致的假阴性）⇒ 写入后**等 ≥15 秒**即可读到
> `Attribute: msPKI-Certificate-Name-Flag` 的改动，见 **V-94**；② **ESC5**：NTAuth 存储等 PKI 对象若被授予非授权写权限**即可被改**（5136 可见）（**V-95**）；
> ③ ★★★ **ESC8 的防守硬判据**：证书 Web 注册端点只要同时满足「**NTLM 启用 ∧ `extendedProtection` = None ∧ 不强制 SSL**」，
> **攻击面即客观成立**（与是否有攻击者无关）⇒ 应作为配置基线例行核查，见 **V-96**。

| 项 | 状态 |
|---|---|
| **白银票据（Silver Ticket）** | **已完整实测（2026-09-24 复测闭环）** —— 日志侧（同 SPN 零 4769）与服务端（4624 Kerberos 网络登录）**双端验证**，伪造票据被接受并成功访问 `C$`，见 2.4 |
| **Kerberos 委派滥用** | **三类均已实测** —— 约束委派（S4U2Self+S4U2Proxy）判据见 2.5；**非约束委派判据见 2.6**（含「票据日志完全不可见」的三组实证）；RBCD 的 AD 写入已实测，其「5136 不留痕」的**因果已闭环**（见 4.2） |
| **DCSync 的 4662 开启后长什么样** | **已实测** —— 见 3.2（`AccessMask=0x100` + 两个复制扩展权限 GUID） |
| **GPO 篡改的 5136 判据** | **已实测** —— 见 4.1（属性级可见） |
| **SID History 注入** | **已实测（2026-09-29 B2）** —— ★ **LDAP 全路径不可行**：`sIDHistory` 是 system-controlled 属性，**DS 内核属性级硬保护**，域管 + 显式授 `Migrate SID History` 扩展权**仍被拒**（**推翻「授扩展权即可写」**）；~~唯一可行路径是**离线数据库编辑（须停 NTDS）**，属**高风险门禁动作、未执行**~~ ⇒ ★ **离线库编辑路径已于 v1.31.29 实测**（**服务运行中必失败 / 停止后可写并在重启后生效**）+ **另有在线迁移 API 路径**（跨域，未覆盖）；**检出矩阵见 §4ter**（5136=0 因对象 SACL=0、4662=0 属假阴性、**4738 非注入特征**、仅 4624 可追源），★ **新增独立判据线：AD 域服务停止窗口（System 7036）** —— 见 V-81 |
| **krbtgt 双密码轮换（Golden Ticket 缓解）** | **未实测** |
| **PKINIT / 证书攻击（AD CS）** | ★ **已实测（2026-10-01，防守判据侧）** —— CA 审计门控（**`CA\AuditFilter` 与审计子类别「对象访问→认证服务」`{0CCE9221}` 双开关缺一不可**；★ 该结论曾于 v1.31.33 误判为「AF 非必需」，**v1.31.34 已复核定论**，见 FV **V-88 / V-92**）、**CA 自有数据库独立留痕**、**证书模板 ESC 风险画像**（`Name-Flag & 0x1` ∧ 客户端认证 EKU）⇒ 见 **V-80** |
| **域信任跨域攻击** | ★ **已实测（2026-10-01）** —— 独立林 + **双向林信任** 已建并核验；★★★ **跨林 SID 注入被「林感知 SID 过滤」剥离**，**铁证 = Security 事件 4675**（含被剥离 SID 明文）；★★ **`netdom /quarantine` 报「未启用」但实际仍剥离** ⇒ 必须查 `TrustAttributes`（`0x40` 位，见 **V-82**）；★★★ **v1.31.31 修正归因**：剥离**不由 `quarantine`/`0x40` 单独决定**（关到 0 并重启 KDC 仍剥离、森林信任 `0x40` 位不可改）⇒ 见 **V-83**；★ **跨林委派面**（TGT 委派默认关、RBCD 可配但链路未通）见 **V-84** |
| 其他 HIDS 对 AD 攻击的检测（如 Sysmon） | ✅ **已实测（2026-10-01 · V-100）** —— ★ Sysmon 与原生 Security 是**互补而非替代**：远程发起的 AD 攻击在域控上**不产生攻击进程** ⇒ Sysmon EID 1 进程链**完全失效**（EID 仅 `1/3/5/10/11`，**不含任何 Kerberos / 目录服务语义**）；而**域控本地执行**时 Sysmon 的命令行 / 父子链 / `encodedcommand` 不可替代。⚠️ **只部署 Sysmon 的组织，对 AS-REP Roasting / Kerberoasting / DCSync 等于零覆盖** |

> **补测前提**：需在授权域环境内逐项构造（同上文方法），**先实测再写判据**，不得凭常识补。

---

## 8. 权限面、证书链与多域：五组「合规基线 ≠ 安全」的判据（v2.9.25 接线 · V-98 / V-99 / V-114 / V-394 / V-494 / V-495 / V-497 / V-565）

> 本章补的是**「看起来配好了」与「实际能被滥用」之间的差**。§4~§4quinquies 讲攻击链与
> 认证面痕迹，本章讲**同一批对象在「运维视角」与「攻击视角」下的判据差异**。

### 8.1 运维面基线：控制有效性要单独核（V-98）

AD 的「运维面基线」与「攻击面判据」是两套东西：口令策略、委派、复制权限这些**配了不等于有效**。
V-98 给的是**控制有效性核查**路径——判「这条策略真的在生效」而不是「策略对象存在」。
⇒ 现场常见的错结论是「组策略里配了 ⇒ 已加固」，正确做法是**取一个受控账户做 A/B**,
看策略是否真的作用到它。


#### 8.1bis 口令复杂度与「半创建」账户：两个会把结论带偏的细节（V-448）

**「口令复杂度」里有一条默认开启的规则是「不得包含账户名」（V-448）** ⇒ 用一个
`zhangsan` 账户去试 `Zhang@2024` 会被拒，而同样的口令换个账户名就能设上 ——
所以「这条策略没生效」的判断经常是错的：**先确认试口令里有没有账户名片段**。

**`New-ADUser` 可能只建成一半**：对象已进目录（能查到、有 DN），但 `Enabled=false`、
没有口令、也没有 `userAccountControl` 的正常位 ⇒ 报表里看不到它、登录也登不上，
但**它确实在目录里**，属于攻击者可以先埋后用的形态。
⇒ 排查「有没有多余账户」时，口径要包含**未启用且从未登录**的对象，不能只看启用账户。

### 8.2 后门两处：AdminSDHolder 与 DCSync 授权（V-99）

`AdminSDHolder` 的 ACL 会**周期性重新套用**到受保护对象上——所以往那里写权限是「永久后门」,
且**清理单个用户的 ACL 会被自动改回**。DCSync 授权则是在域对象上给 `Replicating Directory
Changes` 类权限。两条判据都完整闭环，判的时候要**同时看 ACL 继承来源**,
不然会把自己清理的动作当成「攻击者又写回来了」。

★ **DCSync / Kerberoast 的实攻与留痕：默认审计就够**（V-529）。这条容易被忽略——
现场常以为「要开高级审计才看得出 DCSync」，实测结论是**默认审计已有足够留痕**,
所以「没看到相关事件」不能推「没发生过」，要先确认域控日志被完整采集。
它与上面那条的关系是：**V-99 讲「权限被授予」，V-529 讲「权限被使用」**，两面都要看。

### 8.3 口令强度：两个维度不能合成一个数（V-114）

判口令强度要分**哈希形态**（能否离线快速破解）与**口令空间**（字典/规则能否覆盖）两个维度。
把两者压成一个「强度分」会丢掉可行动信息：同一分数下，「NTLM 快速哈希 + 小空间」和
「慢哈希 + 大空间」的处置优先级完全不同。

### 8.4 证书链：吊销与 OCSP 的实测边界（V-394）

证书吊销全链、AltSID、KDC 证书、OCSP 端点四条一起实测过。要点：
- **OCSP 端点的存在 ≠ 吊销检查真的生效**（与 §4quinquies 的 `OcspSvc` 假阴性配套看）；
- **AltSID** 与 KDC 证书是两条独立路径，判「黄金证书」时不能只看其中一条。

### 8.5 多域与跨林：一条分水岭（V-494 / V-495）

**同林多域 vs 跨林的分水岭是「Universal 组能否承载外来成员」**（V-495）。
这决定了「跨域访问」在你的环境里是**结构上可行**还是**结构上不可能**——判「横向移动是否
到达另一个域」之前，先确认这条边界，否则会把「不可能发生」当成「没发生」。

**建子域的可复现 SOP + 三个必踩坑**（V-494）是这条判据的**实验前提**：
复现环境时必须按它来，否则会得到「子域里行为不一致」的假结论。

### 8.6 krbtgt 轮换：可验证三件套与间隔约束（V-497）

轮换 krbtgt 常被当成「一键止血」，实际要**三件同时可验证**：密钥真的换了、旧票据真的失效、
复制真的完成了。且**两次轮换之间有强制间隔**（复制收敛需要时间），
违反间隔会让第二次轮换**看似成功但旧密钥仍可用**。⇒ 报「krbtgt 已轮换」必须附这三项证据。

### 8.7 墓碑容器：`CN=Deleted Objects` 自己就是删除态（V-565）

`CN=Deleted Objects` 本身是 `isDeleted=TRUE` 的容器，**普通 bind 一律 `noSuchObject`** ——
这不是权限不足，是对象状态。要读写必须 **SYSTEM + ShowDeleted 控件**。
★ 与「AD 还原」判据配套：`5138` 的触发点是**还原落点容器的 Create Child**,
所以查「谁还原了对象」要看容器的 ACL 变更，而不是看被还原对象本身。

---

## 9. PKI 吊销面：离线根 + 二层从属 CA + Online Responder（✅ 实测 2026-11-11 · VM6 WS2019 离线根 / VM7 WS2022 从属 CA）

> 拓扑：VM6 保留 Standalone Root CA，签发从属证书后**停服务**（= 离线根）；VM7 卸载原根改建
> `p018-SubCA`（Standalone Subordinate）；OCSP responder 承载在 VM6（WS2019，`ocsp.msc` 在）。
> 全部臂与原始输出 → `field-verified-baseline.md` 的 V-1577~V-1585。

### 9.1 从属 CA 装完起不来 = 父 CRL 不可达（V-1577）

症状：`Install-AdcsCertificationAuthority ... -CAType StandaloneSubordinateCA` 成功，`CertSvc` 起不来。
事件日志 100/48 给 `CRYPT_E_REVOCATION_OFFLINE 0x80092013`。两条同时做：

1. 把父（根）CRL 装进本机 `Root` **与** `CA` 存储；
2. `certutil -setreg CA\CRLFlags +CRLF_REVCHECK_IGNORE_OFFLINE`（0x2→0xA）后 `Restart-Service CertSvc`。

判据：只做第 1 条不够，必须回读 `CertSvc=Running` **并**再 `certutil -CRL` 成功。

### 9.2 根离线后从属 CA 照常工作，客户端落到「吊销未知」（V-1578）

根服务停掉后：从属 CA `Running`、`certutil -CRL` 成功 ⇒ 签发与发布链**不依赖父在线**。
客户端链能建，但带 `CERT_TRUST_IS_OFFLINE_REVOCATION (0x1000000)` + `REVOCATION_STATUS_UNKNOWN (0x40)`。
⇒ **「吊销未知」≠「链断」≠「已吊销」**，三者写进报告不能混。

### 9.3 WS2022 没有 Online Responder 管理面（V-1581 / V-1580）

`system32` 只有 `ocspisapi.dll / ocsprevp.dll / ocspsvc.exe`，**没有 `ocsp.msc`**；
`Install-AdcsOnlineResponder` 先报 already installed，卸载再装返回成功但 IIS 应用集合一字未变；
`CertAdm.OCSPAdmin` 能 `GetConfiguration` 不能 `CreateCACertificateConfiguration`（`DISP_E_UNKNOWNNAME`）。
⇒ responder 承载在 **WS2019**。★ 端点存在与能用是两件事：发畸形体返回 200 只证明 ISAPI 活着，
真实 OCSP 请求才是判据。

### 9.4 两态闭环的四件前置（V-1582 / V-1583）

缺任一条就报「数组控制器上的签名证书不正确」，或恒返回 `good`：

1. 签名证书私钥文件必须给 `NETWORK SERVICE` 读权限 —— `CspKeyContainerInfo.UniqueKeyContainerName`
   可能返回**空值**（此处踩过：ACL 打在目录上无效），要按真实文件 `icacls <file> /grant "NETWORK SERVICE:R"`；
2. 签名证书的 CDP 必须含客户端可达的 **HTTP** 地址（LDAP CDP 跨域不可达 ⇒ 链验证
   `OFFLINE_REVOCATION`）⇒ 给 CA 加 `2:http://<host>/CertEnroll/%3%8%9.crl` 发布点并**重签**证书；
3. `ocsp.msc` 里 **「分配签名证书」是独立动作**（数组配置 → 本机节点 → 右键该配置），
   新建向导里的「手动选择签名证书」只是初值；
4. 吊销后要「刷新吊销数据」（右键**数组配置**）**再 Stop/Start W3SVC** ——
   响应缓存活在 ISAPI 进程里，只重启 `OcspSvc` 不生效。

### 9.5 判新鲜度看 `Produced At`，不是 `This Update`（V-1584）

拿到 `revoked` 时 `This Update` 仍可能停在旧 CRL 的时间，只有 `Produced At` 前进。
⇒ 可靠判据 = `Produced At` 前进 **且** 响应里的 `Revocation Time` 与当前 CRL 条目一致。

### 9.6 客户端三态必须分开判（V-1585）

`0x40 / 0x1000000`（吊销未知，默认策略**不阻断**）与 `0x4 CERT_TRUST_IS_REVOKED`（已吊销，**必阻断**）
是两种结论。链里任一层 CRL 不可达会污染整链 ⇒ 要定位是哪张证书，必须看
`CertContext[0][i].Element.dwErrorStatus`，不能只看 `ChainContext`。

### 9.7 边界

- 只测 WS2019 / WS2022 两台、单层离线根 + 一层从属；**三层深、跨林、企业 CA 拓扑未测**。
- CA 的 AIA 写 `http://…/ocsp` 未生效（证书 AIA 仍只有 ldap）⇒ 客户端本轮全走 **CRL 路径**；
  OCSP 不可达的软失败与 `unknown` 臂**未测**。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A8** → V-83 / V-84 / V-85 / V-87 · **A33** → V-111 · **A35** → V-118 / V-122 / V-123
- **A36** → V-114 · **A46** → V-412 · **A65** → V-431
- **A69** → V-435 · **A70** → V-436 · **A71** → V-437
- **A72** → V-438 · **A73** → V-439 · **A74** → V-440
- **A75** → V-441 · **A77** → V-443 · **A78** → V-444
- **A79** → V-445 · **A80** → V-446 · **A81** → V-447
- **A82** → V-448 · **A83** → V-449 · **A84** → V-446 / V-450
- **A102** → V-469 · **A103** → V-470 · **A104** → V-81 / V-471 / V-476
- **A105** → V-444 / V-472 · **A106** → V-445 / V-473 · **A107** → V-474
- **A108** → V-475 · **A109** → V-476 · **A110** → V-477
- **A111** → V-478 · **A112** → V-479 · **A113** → V-480
- **A114** → V-481 · **A127** → V-494 · **A128** → V-495
- **A130** → V-497 · **A135** → V-502 · **A144** → V-502
- **A157** → V-529 · **A177** → V-565
- **A719~A722** → V-1577~V-1580（离线根 / 二层从属 / 签名证书，见 §9.1~§9.3）
- **A723~A727** → V-1581~V-1585（WS2022 管理面 / 四件前置 / 新鲜度 / 客户端三态，见 §9.3~§9.6）
