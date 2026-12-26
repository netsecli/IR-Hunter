> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分。**所述结论均来自授权环境的实测**（环境指纹见 §0）。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# 钓鱼邮件取证（邮件头 · 身份与认证 · 附件 · 链接）

> **★★ 本文件性质与范围声明（先读这里）**
> 1. **本文只覆盖「邮件头 + 附件 + 链接」这一侧**，全部结论**实测于授权实验环境**（§0），**零外部依赖、零联网**。
> 2. **★ 邮件服务器侧已实测，但形态与覆盖面有限** —— Postfix/Dovecot（§13）与 **Exchange Server 2019 CU15（§13.9，含 EWS 后端 444 直读 MIME）** 均已实测：投递日志落点、事件链分组、跨面关联键、MTL+IIS 双面、「谁点开」的上限。2026-11-27 追加实测：**七条判据 5 条可判**（含正常对照不误报）· **443/503 原始日志与根因** · **投递端 LF 行尾导致正文附件静默丢失**（§13.9.11）· **MTL 客户端 IP/HELO 留痕** · **`HAREDIRECTFAIL` 的 IMI 95% 为占位值**。2026-11-27 再追加：**处置动作四类能力实测**（传输规则可用 / 合规搜索与隔离区在单机不可用 / OWA-EWS 开关可回读）· **4625 认证失败分类** · **AgentLog 目录不存在** · **Application 4999 反查崩溃 cmdlet**（§13.9.12 / §13.9.13）。2026-11-27 三追加：**AntiSpam agent 装上/卸下实测**（装了**也不产生** `Authentication-Results`，只出 `Received-SPF` + `Antispam-Report` + `SCL`；§13.9.14）。2026-11-27 四追加：**EAC 通道实测**（FBA 登录成功但 `/ecp/*` 全 503、`BackEndStatus=SecureChannelFailure`；§13.9.15）。2026-11-27 五追加：**443→BackEnd TLS 只读诊断**（官方最常见答案"后端未绑证书"被证伪；真因指向 Schannel `36871/10013`；§13.9.16）。2026-11-27 六追加：**修复验证** —— 真因是**证书无 SAN**，换带 SAN 的证书重绑 443/444 后 **503 → 302/401 全线恢复**（§13.9.17）。2026-11-27 七追加：**钓鱼应急能力账本**（按「发现→分析→遏制→排查→溯源」组织，标出每个动作实测可用/不可用；§13.10）。2026-11-27 八追加：**真删验证（679 ms）** · **受害者维度不可判的三条硬证据** · **EAC 页面恢复可用**（§13.11）。2026-11-27 九追加：**浏览器实点 EAC** —— 「保护」下**没有「隔离区」节点**（只有恶意软件筛选器）⇒ 隔离区两条通道**都确认不可用**（V-1717）。**尚未实测**：Edge/DAG/混合部署与 Exchange Online 形态（**需新增资产**，见 §13.9.15 末段）；§11 的动作清单仍以「已实测判据」与「未实测动作」分列。
>    ⇒ 引用时**严禁**把本文结论当作「钓鱼影响面已查清」的依据。
> 3. **本文的链接按行业惯例做了 defang**（`hxxps://` 代替真实 scheme），避免误触发自动化扫描；实际分析时请还原。
> 4. 样本为**自制**，附件仅为带魔数的二进制片段，**不含任何可执行代码**。

---

## §0 实测环境指纹

| 项 | 值 |
|---|---|
| 实验主机 | 授权实验机（Linux，Kali），**零 sudo、零联网、零第三方依赖**（仅 Python 标准库 `email`） |
| 解析方式 | `email.message_from_string(..., policy=default)` |
| 样本 | 自制 `.eml` 两封：**钓鱼样本**（植入 6 处伪造痕迹）+ **正常对照**（用于证明零误报） |
| 域名 | RFC 2606 保留域（`example.com` / `.net` / `.org`） |
| IP | RFC 5737 文档用地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`） |
| 判据验收 | **钓鱼样本检出 12 项 / 正常对照检出 0 项**（§10） |

---

## §1 为什么单开一篇

包内此前「钓鱼」**只作为攻击技术名**出现在攻击链映射与模板里（提到"钓鱼邮件是常见入口"），
**没有任何「拿到一封可疑邮件该怎么办」的判据**。

钓鱼事件与常规主机入侵的取证对象完全不同：
- **取证对象是「一封信」，不是「一台主机」** —— 没有进程、没有内存、没有注册表可查。
- **判据几乎全在「声明与实际的差异」里** —— 邮件头里的每一条都是**发信方自述**，
  取证的本质是**找自述之间的矛盾**（声称的时间 vs 实际接收时间、声称的域 vs 实际认证域、显示的类型 vs 实际魔数）。
- ★ **因此本文的判据全是「一致性/矛盾检测」，不是特征匹配** —— 这决定了它**不依赖样本库**，也**不会因换个话术就失效**。

---

## §2 ★ 判据总览（七条，均为一致性检测）

| # | 判据 | 检测什么矛盾 | 实测结果 |
|---|---|---|---|
| 1 | **时序** | `Date` 声称的发送时间 vs `Received` 实际接收时间 | 样本：Date 晚于最后一跳接收 → 检出 |
| 2 | **SPF/DKIM/DMARC 结果** | 认证结果头里的三项结论 | 样本：三项全 fail → 检出 |
| 3 | ★ **DMARC 对齐** | 认证域与 `From` 头域是否对齐（**核心概念，见 §5**） | 样本：二者均未「通过且对齐」→ 检出 |
| 4 | **身份一致** | `From` / `Return-Path` / `Reply-To` 三个域是否一致 | 样本：后两者为外部域 → 检出 |
| 5 | **附件真实类型** | 声明的 MIME 类型 / 文件扩展名 / **实际魔数** 三者 | 样本：`.pdf.exe` 声明 PDF 实为 `MZ` → 检出 |
| 6 | **链接** | 显示文本的 **host** vs 实际 `href` 的 **host** | 样本：显示内部域、实际外部 IP → 检出 |
| 7 | **客户端痕迹头** | `X-Mailer` / `X-Originating-IP` / `X-Priority` 等 | 样本：暴露客户端 IP + 老旧客户端声明 → 检出 |
| 8 | **邮件服务器侧·投递日志落点** | `maillog_file` 可脱离 syslog；mail.log 不存在 ≠ 无邮件活动 | 实测：postfix `maillog_file` 直接写文件，rsyslog 未运行也留痕 |
| 9 | **邮件服务器侧·queue-id 关联** | RCPT 级拒绝 = `NOQUEUE`（无 queue-id）；DATA 后拒绝才有 | 实测：跨组件关联键 = postfix queue-id（+ message-id + digest） |
| 10 | **邮件服务器侧·Dovecot 双日志** | `log_path` 空 ≠ 无活动，活动在 `info_log_path` | 实测：dovecot.log 0 字节 / dovecot-info.log 全活动 |
| 11 | **邮件服务器侧·认证失败双留痕** | dovecot 记会话、PAM/journald 记原因与来源 —— 两份互补 | 实测：失败登录 2/2 两份均命中 |
| 12 | **DNS 层·SPF 六种终态** | 「SPF 没过」≠ fail：fail / softfail / temperror / none 结论完全不同 | 实测：pyspf 受控 8/10；temperror 不是安全结论 |
| 13 | **DNS 层·DMARC 对齐（PSL）** | 注册域必须接 Public Suffix List；简化实现 4 例假对齐漏报 | 实测：24/24 常见多段后缀抽样，简化实现全部误判 |
| 14 | **DNS 层·DKIM selector** | DNS 无枚举接口；猜 selector 导致的验签失败是方法错 | 实测：gmail 10 试 1 中 / outlook 10 试 0 中 |
| 15 | **DNS 层·FCrDNS 弱信号** | Google 自己的 MX 就 FCrDNS 不一致、腾讯 MX 无 PTR | 实测：6 个真实 MX IP，2 个不一致/无 PTR —— 不能单独定罪 |

---

## §3 判据一：`Date` 与 `Received` 链时序

**原理**：邮件必然**先被发出**（`Date`）、**后被接收**（`Received`）。
`Received` 头**自上而下 = 由近及远**（最上面一跳是**最后**一次接收）。

**判据**：
- 若 `Date` **晚于**最上面一跳 `Received` 的时间 ⇒ **矛盾**（声称的发送时间比接收时间还晚）。
- 若链内出现「上一跳早于下一跳」的**时间倒挂** ⇒ **矛盾**。

**实测**：
```
Date             = 10:00:00
Received[0]      = 09:58:00   ← 最后一跳（最近）
  ★ 检出：Date(10:00:00) 晚于最后一跳 Received(09:58:00)
```
对照邮件：`Date=10:59:40` < 最后一跳 `11:00:10` ⇒ 正常。

**★ 注意**：`Received` 头可被上游服务器改写，**单凭时序不能定性**，须与 §4–§5 交叉。

---

## §4 判据二：SPF / DKIM / DMARC 三项结果

看 `Authentication-Results` 头（由**接收方**邮件网关写入，比发信方自述可信）：

**实测（钓鱼样本）**：
```
Authentication-Results: mx.corp.example;
    spf=fail  (sender IP is 198.51.100.66) smtp.mailfrom=evil-mail.example.net;
    dkim=fail (signature did not verify)   header.d=evil-mail.example.net;
    dmarc=fail (p=reject)                  header.from=corp.example
```

**判据**：任一项为 `fail` / `softfail` / `none` 即记为异常。
★ **缺少 `Authentication-Results` 头本身也是异常信号** —— 说明邮件未经过认证校验链路（可能是内部中转或直接投递）。

---

## §5 ★★ 判据三：DMARC 对齐（最容易搞错的一条）

**★ 这是本文技术含量最高、也最常被误解的一条。**

DMARC **不是**"SPF 或 DKIM 通过就算过"，而是要求**「通过」且「对齐」**：

| 机制 | 认证域 | 对齐对象 | 对齐条件 |
|---|---|---|---|
| SPF | `RFC5321.MailFrom`（= `Return-Path` 域） | `From` 头域（`RFC5322.From`） | 二者注册域相同（或子域） |
| DKIM | 签名的 `d=` 域 | `From` 头域 | 二者注册域相同（或子域） |

**⇒ DMARC 通过的充要条件：SPF【通过且对齐】** 或 **DKIM【通过且对齐】（二者居其一）。**

**★ 为什么这条关键**：攻击者常让 **SPF/DKIM 之一通过**（比如用自己域正确签名，或借一个通过了 SPF 的中继），
但**认证域与 `From` 里显示的域不对齐** —— 此时**只看 "spf=pass" 会误判为合法邮件**。

**实测**：
```
From 头域        = corp.example       （显示给收件人的域）
SPF  认证域      = evil-mail.example.net
DKIM 签名域      = evil-mail.example.net
SPF  对齐 = False   DKIM 对齐 = False
SPF 通过且对齐=False ；DKIM 通过且对齐=False
  ★ 检出：二者皆不成立 ⇒ dmarc=fail（与判据二结论自洽）
```
对照邮件：三项域全为 `corp.example`，两项对齐均为 True ⇒ 正常。

### 5.1 ★★ 注册域判定：**必须接 Public Suffix List**（2026-09-26 实测修正）

**★ 问题**：本节此前的"注册域"用的是**简化实现（取主机名最后两段）**。
实测证明这不只是"偶尔误判"，而是**在整类后缀上系统性漏报**。

| 主机名 | **PSL 注册域（组织域）** | 简化实现 | 一致? |
|---|---|---|---|
| `shop.example.co.uk` | `example.co.uk` | **`co.uk`** | ★ 否 |
| `mail.example.com.cn` | `example.com.cn` | **`com.cn`** | ★ 否 |
| `x.y.gov.cn` | `y.gov.cn` | **`gov.cn`** | ★ 否 |
| `plain.example.com` | `example.com` | `example.com` | 一致 |

**⇒ 危害：DMARC 对齐判定产生「假对齐」（= 漏报）**

攻击者控制 `evil.co.uk`，伪造 `From: user@example.co.uk`，用 `d=evil.co.uk` 签名：

| From 域 | 签名域 | 期望 | **简化实现** | **PSL** |
|---|---|---|---|---|
| `example.co.uk` | `evil.co.uk` | 不对齐 | ★ **对齐（漏报）** | 不对齐 ✓ |
| `example.com.cn` | `attacker.com.cn` | 不对齐 | ★ **对齐（漏报）** | 不对齐 ✓ |
| `bank.org.uk` | `fraud.org.uk` | 不对齐 | ★ **对齐（漏报）** | 不对齐 ✓ |
| `example.com` | `evil.com` | 不对齐 | 不对齐 ✓ | 不对齐 ✓ |
| `example.com` | `mail.example.com` | 对齐 | 对齐 ✓ | 对齐 ✓ |

**量化**：**假对齐 = 4 例（漏报）**，**假不对齐 = 0 例**。
⇒ 简化实现会把**攻击者用自己的域签的名**判为「对齐」⇒ **DMARC 通过** ⇒ **钓鱼邮件被当成合法邮件**。

**影响面**：常见多段公共后缀抽样 **24 个**（`co.uk` / `com.cn` / `gov.cn` / `co.jp` / `com.au` /
`com.br` / `com.tw` / `com.hk` / `co.kr` …），简化实现 **24/24 全部误判**。

★ **实现（务必关掉联网）**：

```python
import tldextract
# ★ 必须显式清空 suffix_list_urls —— 默认会去下载 PSL 快照，断网现场会卡住/回退失败
EXT = tldextract.TLDExtract(suffix_list_urls=())
reg = EXT(host).top_domain_under_public_suffix      # 组织域（即 DMARC 对齐要比的那个）
```
实测：该写法可**纯离线**工作（用包内自带快照），版本 `tldextract 5.3.2`。

> ⚠️ **代价**：包内 PSL 快照有**时效性**（新增 gTLD / 新二级结构需更新包）。
> ~~⚠️ **strict 模式（`adkim=s` / `aspf=s`）未实测** —— 本节只覆盖 relaxed 对齐。~~
> ⇒ ✅ **已实测（v2.10.25/26 订正，引用时不要再声称「未实测」）**：
> **V-1290**（同一封邮件只把 `adkim`/`aspf` 从 `r` 改 `s`，`dmarc` 结论从 pass 翻成 fail）·
> **V-1297**（去掉 SPF 参与后，**只改 `adkim` 就能单独翻转** DMARC 结论）·
> V-1289 / V-1291 / V-1293 / V-1294 另给出 `dmarc=pass` 的语义边界与 milter 四态验签。
> ⇒ ✅ **PSL 时效与双实现已实测（v2.10.31 · V-1338 / V-1339）**：`tldextract` 内置快照比当日最新少 **3,560** 条后缀（6,871 vs 10,406）；默认不计 **private 段** ⇒ `example.github.io` 与 `evil.github.io` 判成同组织域（假对齐漏报）。
> ⚠️ 仍**未覆盖**：真实注册域的子域继承策略（需公开域名）。

---

## §6 判据四：发信身份一致性

三个域应当一致或同属一个组织：

| 头字段 | 含义 | 异常含义 |
|---|---|---|
| `From` | **显示给收件人**的发信人（可任意伪造） | — |
| `Return-Path` | 退信地址 / `MailFrom`（SPF 校验对象） | 与 `From` 异域 ⇒ 实际发信路径与声称不符 |
| `Reply-To` | 收件人点"回复"时去哪 | ★ **与 `From` 异域 = 回信劫持**：收件人以为在回复内部同事，实际发给了攻击者 |

**实测**：`From=corp.example`，而 `Return-Path` 与 `Reply-To` 均为 `evil-mail.example.net` ⇒ 两项检出。

**★ 另有一条独立手法：显示名欺骗** —— `From` 的**显示名**里嵌入一个看起来正常的地址或机构名，
而真实地址在尖括号里。**收件人界面通常只显示显示名**。
⇒ 判据：显示名内若含 `@` 地址，须与尖括号内的真实地址**逐字比对**。

---

## §7 判据五：附件真实类型（三重核验）

**三重信息必须一致**：
1. `Content-Type` **声明**的类型
2. 文件名的**扩展名**
3. ★ 文件内容的**实际魔数**（唯一可信项）

**常用魔数**：`MZ`(4D 5A) = PE 可执行；`%PDF`(25 50 44 46) = PDF；`PK`(50 4B) = ZIP/OOXML。

**实测**：
```
文件: salary.pdf.exe
  声明 Content-Type = application/pdf
  实际魔数          = MZ (4d5a9000)  → PE 可执行文件
  ★ 检出①：多段扩展名 ['pdf','exe']（末段 .exe 才是真实类型）
  ★ 检出②：声明 PDF 实际是 PE
```
对照邮件：`notice.pdf` 声明 PDF、魔数 `%PDF` ⇒ 一致，零检出。

**★ 取证要点**：
- **永远以魔数为准**，声明与扩展名都只是"自述"。
- **Windows 默认隐藏已知扩展名** ⇒ `salary.pdf.exe` 在资源管理器里显示为 **`salary.pdf`**。
- 附件哈希是后续联动的锚点（可用于在主机侧搜索是否已落地、是否被打开）。

### 7.1 ★★ 三重核验之后：容器/宏文档还要看**结构层**（2026-09-26 实测新增）

**★ 三重核验对 OOXML 不够** —— **无宏文档与带宏文档【都是 ZIP】**（`PK\x03\x04`）。

| 文件 | 扩展名 | `[Content_Types].xml` 声明 | `word/vbaProject.bin` | 判定 |
|---|---|---|---|---|
| `plain.docx` | `.docx` | `document.main` | 无 | ✅ 一致（无宏） |
| `macro.docm` | `.docm` | `macroEnabled` | **有** | ✅ 一致（带宏） |
| **`fake.docx`** | **`.docx`** | **`macroEnabled`** | **有** | ★★ **改名欺骗：名 .docx 实为带宏** |
| `fake.docm` | `.docm` | `document.main` | 无 | ⚠️ 反向不一致（名 .docm 实无宏） |

⇒ **必须解开 ZIP 查两处**：`[Content_Types].xml` 含 `macroEnabled` **且** 存在 `vbaProject.bin`。
（只做"魔数 vs 声明"会把两类文档都判成"ZIP"，**区分不出来**。）

**★ LNK（快捷方式）**：价值在**提取载荷**，不在"是不是 LNK"

```
前 20 字节 = 4C 00 00 00 01 14 02 00 … C0 00 00 00 00 00 00 46   ← HeaderSize=0x4C + LinkCLSID
LinkFlags  = 0x00000025   (HasLinkTargetIDList | HasName | HasArguments)
★ StringData：
   NAME_STRING            = C:\Windows\System32\cmd.exe
   COMMAND_LINE_ARGUMENTS = /c <解释器> -w hidden -EncodedCommand SQBFAFgA…
```
⇒ **StringData 直接给出目标解释器与命令行参数** ⇒ 钓鱼 LNK 的载荷**一目了然**。

> ⚠️ **解析坑**：`HeaderSize` 固定 `0x4C(76)` —— 若实现漏了 `Reserved2`/`Reserved3`（各 4 字节），
> **StringData 会整体错位、解析为空**。可用 `HeaderSize` 反查实现是否字段齐全。

**★ ISO：魔数不在文件开头**

```
前 16 字节 = 00 00 00 …（全零）    ← 「只读文件头」的魔数检查据此判定失败
偏移 0x8001 = 43 44 30 30 31 …   → "CD001"
```
⇒ **`CD001` 固定在偏移 32769（0x8001）** ⇒ **任何"只读文件头 N 字节"的魔数库对 ISO 必漏**；
必须按**固定偏移**核验，或用会扫偏移的 `file` 类工具。

> ~~⚠️ **未覆盖**：`.doc`（旧二进制格式，不是 ZIP ⇒ 判据完全不同）、`.xlsm` / `.pptm`、
> LNK 的 `ExtraData` / `Tracker` 块（**记录原主机名与卷序列号**，是"从哪台机器来"的判据）、
> ISO 挂载后内容、`.img` / `.vhd` / `.cab`。~~
> ⇒ ✅ **已实测（v2.10.25 订正，引用时不要再声称「未覆盖」）**：
> **V-1278**（附件类型只看魔数：`fake.doc` 实为 zip `504B0304`、`fake.docx` 实为 OLE `D0CF11E0`）·
> **V-1279 / V-1288**（`.xlsm`/`.docm` 是否含宏只看 zip 内有无 `vbaProject.bin`；**扩展名 ≠ 有宏**）·
> **V-1281**（LNK 里没有 Tracker 签名**不能反推被清理**：Win10 自造 958 B 无、Win11 自造反而有）·
> **V-1282**（`MountedDevices` 值形态判盘符角色：`DMIO:ID:`=固定卷 / `\??\SCSI#CdRom…`=光驱）·
> **V-1284~V-1287**（WPS 存盘指纹、`.docx` 可装 OLE、`ProgID` 不可信）。
> ⇒ ✅ **镜像类容器已实测（v2.10.36 · V-1360）**：`.vhd` 被 `file` 判成 **`data`** · `.cab` 的 `cabextract` 2 项 vs `7z` 1 项（写「包内 N 个文件」必须注明工具）· `.img`(vfat) 挂载与 `7z` 均可读。★ **v2.10.47 订正（C3）**：静态 VHD 的 `qemu-img info` 竟报 `raw`（头是 FAT 引导扇区、`conectix` 只在尾部 footer），动态 VHD 头即 `conectix`、VHDX 头 `vhdxfile` ⇒ 判镜像类型**改看头 8 字节魔数**，不能普遍化旧结论「要用 `qemu-img info`」。
> ⇒ ✅ **已实测（v2.10.47 · V-1414 订正 C3）**：静态 VHD 的 `qemu-img info` 竟报 `raw`（头是 FAT 引导扇区、`conectix` 只在尾部 footer）；动态 VHD 头即 `conectix`、VHDX 头即 `vhdxfile` ⇒ 判镜像类型改看**头 8 字节魔数**；CAB / MSI 签名链三门（带 `-CAfile` ok / 不带 failed / Windows `UnknownError` 但能读 Signer）已实测。
> ⚠️ 仍**未覆盖**：**MSP 安装包**（常见目录无 `.msp`、wixl / msitools 无 patch 生成能力）—— 保留边界。（★ v2.10.49 订正：本行已由实测补齐 —— 微软官方 `access-x-none.msp` 19,894,272 B 已取得，判型与签名链见 `V-1423`；原文保留以便追溯，不再是待办。）

---

## §8 判据六：链接 host 一致性

**★ 实现要点（本轮修正过一次）**：必须按 **URL 的 host** 比较，**不是整个字符串**。
按字符串比较会把"只差查询参数"的正常链接误判为钓鱼 —— 属**误报**，判据就废了。

**实测**：
```
显示文本: hxxps://mail.corp.example/verify   -> host=mail.corp.example
实际 href: hxxp://198.51.100.66/login.php    -> host=198.51.100.66
  ★ 检出：host 不一致
```
对照邮件：显示与实际 host 均为 `mail.corp.example` ⇒ 一致，零检出。

**★ 附带观察**：`href` 用**裸 IP** 而非域名，本身就是高风险信号（正常业务系统极少用裸 IP 承载登录页）。

### 8.1 ★★ 二维码钓鱼（Quishing）：文本判据**完全失效**（2026-09-26 实测新增）

**★ 这不是"漏检"，是"看不见"** —— QR 是**图片**，URL 不在任何文本字段里。

实测（样本：正文**无任何链接** + 1 张含 QR 的 PNG 附件）：

| 邮件 | 本节文本链接判据 | 图片附件 | **QR 解码** |
|---|---|---|---|
| **QR 钓鱼** | ★ **0 个链接对象（判据无输入）** | 1 个 | ★★ **1/1 解出 URL** |
| 对照（正文含链接） | **2 个链接对象**（判据可比对） | 0 个 | —（不触发） |

**QR 解码结果**：
```
hxxps://corp[.]example[.]verify-login[.]tk/session?t=a1b2c3&u=victim%40corp[.]example
   ↑ 看着像 corp.example 的子域，实际注册域 = verify-login.tk
   ★ 与它【声称】的 corp.example 不一致 ⇒ 钓鱼
```

**补判据（可直接落地）**：

```
QR-1：邮件含【图片附件】(image/*) 且【文本部分无任何链接】
      ⇒ 标记「疑似二维码钓鱼」，必须**解码图片后再判**（不能只看文本）
QR-2：对每个图片附件执行 QR 解码（cv2.QRCodeDetector().detectAndDecode）
      ⇒ 解出的 URL 走【与文本链接相同】的 host / 注册域一致性判据（本节 + §5.1 的 PSL）
QR-3：解码失败 ≠ 安全 —— 可能被裁剪 / 模糊 / 分片；低质量图仍应人工复核
```

> ~~⚠️ **未覆盖**：低质量 / 裁剪 / 遮挡 QR 的解码率、**二维码分片**、彩色 / 反色 / 带 logo 的 QR、**PDF 附件内嵌 QR**；解码库只用 OpenCV 5.0.0（未与 `pyzbar` / `zxing` 对照）。~~
> ⇒ ✅ **v2.9.42 订正：上面这一整段已全部补齐，引用时不要再声称「未覆盖」** —— 见 **§14quater**（2026-10-11 · T280）：三库对照（OpenCV `detectAndDecode` / `wechat_qrcode`、`pyzbar`、`zbarimg`）、**19 张变体矩阵**（小尺寸 / 模糊 / 降采样 / JPEG q5–q10 / 彩色前景背景 / **反色** / logo 10–30% / 分片）、**分片重排判别**（证明「切块不损信息、散乱排列才致命」）、**PDF 内嵌 QR**（14quater.4：对码质量不敏感）。

---

## §9 判据七：客户端痕迹头

| 头 | 取证价值 |
|---|---|
| `X-Originating-IP` | ★ 可能直接暴露**发信客户端 IP**（本例 `192.0.2.55`） |
| `X-Mailer` | 声明的发信客户端；★ 老旧客户端（如 Outlook Express）**常被伪造**，需与其他判据交叉，不可单独定性 |
| `X-Priority` | 标记为最高优先级（本例 `1`）是**制造紧迫感**的社会工程特征 |

**★ 注意**：这些头由**发信方自述**，可信度**低于** §4 的 `Authentication-Results`（后者由接收网关写入）。
⇒ 定位为**辅助线索**，不单独作为定性依据。

---

## §10 ★ 零误报与召回（成对声明）

按本包纪律，判据必须**成对给出**：

| 样本 | 检出项数 |
|---|---|
| 钓鱼样本（植入 6 处伪造痕迹） | **12** |
| **正常对照邮件** | **0** ★ |

⇒ **误报率 0（对照零命中）、召回有效（样本 12 项）**，判据可用。

**★ 本轮的一处自我修正**：判据六**初版按整个 URL 字符串比较**，实测虽检出了样本，
但存在"只差查询参数即误报"的鉴别力缺陷 ⇒ 已改为按 **host** 比较，并复测确认
**样本仍检出、对照仍为 0**。
（★ 判别力缺陷在"样本能检出"时是**看不出来的** —— 必须靠对照样本或边界用例去逼。）

**★ 已如实标注的局限**：
- ~~判据三（DMARC 对齐）的"注册域"判定用**简化实现**~~
  ⇒ ✅ **2026-09-26 已修正**：改用 **Public Suffix List**（离线模式），
  并实测出简化实现会造成 **4 例「假对齐」漏报**、影响面 **24/24** 常见多段后缀（见 §5.1）。
- 判据一（时序）依赖各跳服务器**时钟可信**；跨时区/时钟漂移会产生噪声。

**★ 2026-09-26 新增两项补判据的成对声明**：
| 补判据 | 召回 | 零误报 |
|---|---|---|
| **§5.1 PSL 注册域** | 修正 4 例假对齐（漏报） | 假不对齐 **0 例**；普通 TLD 两口径完全一致 |
| **§8.1 QR 解码** | QR 钓鱼 **1/1 解出 URL**（文本判据 0 命中） | 无图片附件的对照邮件**不触发** QR 规则 |
| **§7.1 容器结构层** | OOXML 改名欺骗 **1/1**；LNK 命令行 **1/1**；ISO 固定偏移 **1/1** | 正常无宏 `.docx` 未误判；反向样本不虚报 |

---

## §11 响应动作清单（★ 区分「已实测判据」与「未实测动作」）

**已实测、可直接执行（本文 §3–§9）**：
1. 取得原始邮件（`.eml` / `msg` 原文），**不要只看邮件客户端渲染后的界面**（渲染会隐藏真实地址与真实链接）。
2. 逐条跑七条判据，记录每一项的**实测值**（不是"看起来像不像"）。
3. 附件**只取哈希与魔数**，**不在分析机上打开**；需深度分析走 `malware-handoff.md` 转交样本分析方。

**★ 已实测（T2-06 / T2-07）**：
4. **确定影响面**：谁收到了（邮件服务器投递日志 / 网关日志）、谁点开了、谁提交了凭据。
   - 服务器侧判据见 §13；DNS 层判据见 §14。
5. **阻断**：网关侧删除同批次邮件、封禁恶意域名与 IP。
6. **凭据处置**：凡提交过凭据的账号**强制重置并审查会话**（与本包"凭证跨重启不变必须显式轮换"的纪律一致）。
7. **横向排查**：以附件哈希、恶意域名、恶意 IP 为锚点，在主机与网络侧检索
   （主机侧走 `linux-ir-checklist.md` / `windows-persistence-triage.md`，网络侧走 `network-forensics.md`）。

---

## §12 未实测边界（如实标注）

- ~~**邮件服务器侧全部未实测**~~ ⇒ ✅ **已实测（T2-06 · Postfix / T2-09 · Exchange 2019 CU15）**：Postfix 侧——投递日志落点、queue-id 关联、Dovecot 双日志、认证失败双留痕、隔离区不存在性；**Exchange 侧（§13.9）——MTL 落点与按邮件对象分组、`NetworkMessageId` 跨面关联、MTL + IIS 双面、EWS 后端 444 `GetItem` 直读 MIME**。⚠️ 仍**未覆盖**：syslog 形态、`rawlog_dir` 协议级、多用户/大流量/日志轮转、邮件网关前置拓扑、**IIS SMTP**，以及 Exchange 的 4625 / 隔离区 / AgentLog / 事件日志 / Edge·DAG·EXO 形态（逐条见 §13.9.3 / §13.9.5 / §13.9.7 / §13.9.8 / §13.9.10）。见 §13。
- ~~**真实 DNS 层面的 SPF/DKIM 记录核验未实测**~~ ⇒ ✅ **已实测（T2-07）**：SPF 六种终态、redirect/include 差异、pyspf 词汇表陷阱、DMARC 子域策略、DKIM selector 不可枚举、PEM 正文形态、FCrDNS 弱信号；⚠️ 仍**未覆盖**：真实收信（无收信域名）、Authentication-Results 真实落点、第三方真实 DKIM 签名验签、strict 模式、DNS 规模异常形态。见 §14。
- **`Received` 链中「声称域名 ↔ IP」的 DNS 反查核验未实测**（需联网）。
- ⚠️ **Exchange 形态未覆盖**：Edge Transport / DAG 多服务器 / 混合部署与 Exchange Online（EXO）—— **`Authentication-Results` 头只有 Edge 才写**（2026-11-27 实测：Mailbox 角色装 AntiSpam agent 后仍不产生该头，V-1702）；本轮为**单机、单 Mailbox 角色、单邮箱**，多用户并发与日志轮转下的判据稳定性均未验证。443/503 根因（V-1690）与 AntiSpam agent 形态（V-1702~V-1705）已于 2026-11-27 实测，不再列为缺口。
- ~~**DMARC 注册域判定用简化实现，未接 Public Suffix List**~~ ⇒ ✅ **已实测并修正（§5.1）**：
  接 `tldextract` 离线 PSL；量化出简化实现的 4 例假对齐漏报、24/24 影响面。
  ⚠️ ~~仍**未覆盖**：`strict` 模式（`adkim=s`/`aspf=s`）、PSL 快照时效性、其他 PSL 实现对照。~~
  ⇒ ✅ **strict 模式已实测**：V-1290 / V-1297（`adkim=s` 单独翻转 DMARC 结论）。
  ⇒ ✅ **已实测（v2.10.31）**：快照时效 **V-1338**（少 3,560 条后缀）· private 段口径 **V-1339**。
- **~~二维码钓鱼~~** ⇒ ✅ **已实测（§8.1）**：文本判据**完全失效**（0 输入），QR 解码 **1/1 解出 URL**；
  已给出 QR-1/2/3 三条补判据。
  ⇒ ✅ **低质 / 分片 / PDF 内嵌已实测（v2.10.37 · V-1361）**：`-s 1 -l L` 仍可解、**`-m 0`（无边距）解不出**、分片各带 `S1:`/`S2:` 前缀须拼接、PDF 内嵌经 `gs -r150` 渲染后可解；彩色/反色见 §14quater（T280 19 张变体矩阵）。
- ~~**OAuth 授权型钓鱼（consent phishing）、BEC 商务邮件欺诈**~~ ⇒
  ✅ **BEC 已实测（2026-09-26 · T2-08，见 §14bis）**：**七条一致性判据对 BEC 召回 0/4（0%）**，
  ★ 并给出 **7 条 BEC 专用判据**（含 ★★ **「认证全过 + 语义异常」组合**），
  实测 **召回 4/4 / 误报 0/3**。~~⚠️ **OAuth 授权型钓鱼仍未实测**（需身份提供方环境）。~~
  ⇒ ✅ **OAuth 授权型钓鱼已实测（v2.10.2 订正）**：Keycloak 26.8.1 自建，三手法全打通 ⇒
  **V-1101**（设备码钓鱼换令牌在 IdP 侧零事件，只剩受害者一次「正常登录」）·
  **V-1102**（按事件类型过滤会 **500**，把 500 当「0 条」就是假零）· V-1103~V-1105 · `A525~A529`。
- ~~**附件为宏文档 / 容器文件（如带宏的 OOXML、LNK、ISO）** 的判据**未实测**~~ ⇒ ✅ **已实测（§7.1）**：
  OOXML 改名欺骗（`.docx` 内含宏）**1/1 检出**、LNK **提取到命令行参数**、ISO **固定偏移核验命中**。
  ⚠️ ~~仍**未覆盖**：`.doc`（旧二进制格式）、`.xlsm`/`.pptm`、LNK 的 `ExtraData`/`Tracker`、ISO 挂载后内容、镜像类容器。~~
  ⇒ ✅ **已实测（v2.10.25 订正）**：`.doc`↔OLE/zip 魔数互判（V-1278/V-1285/V-1286）·
  `.xlsm`/`.docm` 宏判定（V-1279/V-1288）· LNK Tracker（V-1281）· ISO 挂载角色（V-1282）。
  ⇒ ✅ **已实测（v2.10.36 · V-1360）**：`.vhd` 的 `file` 输出是 `data`（用 `qemu-img info`）· `.cab` 条目数两工具不一致。
  ⇒ ✅ **已实测（v2.10.47）**：动态 VHD / VHDX 魔数、CAB / MSI 签名链；仅 **MSP 安装包**仍未覆盖（无 `.msp` 样本、工具链无 patch 生成能力），见上文保留边界。

---

## §13 邮件服务器侧判据（T2-06 实测）

> **范围**：Postfix 3.11.6 + Dovecot 2.4.5 + Rspamd 4.1.5（milter），Kali 6.19.14。
> **未启动 rsyslog** —— 因此本实验使用各组件自有日志文件，**不使用 `/var/log/mail.log`**。
> **未实测边界见 §12。**
> ★ **本节含 Exchange 形态**：§13.9（Exchange Server 2019 CU15 实测 · 订正版）。

### 13.1 投递日志的落点可以不经 syslog

Postfix 3.11 的 `maillog_file` 把日志直接写文件，本机 `rsyslog` 未运行也照样留痕。

**判据**：现场遇到「`/var/log/mail.log` 不存在」时，**不能据此断定"没有邮件活动"** —— 先查 `postconf -h maillog_file` 与组件自有日志。

postfix 一行同时给出四要素：`queue-id` / `from=` / `to=` / `status=`。

### 13.2 ★ SMTP 阶段决定有没有 queue-id —— 决定能否关联

| 拒绝发生阶段 | 形态 | queue-id |
|---|---|---|
| **RCPT**（收件人校验） | `NOQUEUE: reject: RCPT from ...: 550 5.1.1 ... User unknown` | ★ **无** |
| **END-OF-MESSAGE**（milter 内容判定） | `DF4B56E0120: milter-reject: END-OF-MESSAGE from ...: 5.7.1 Gtube pattern` | ✅ **有** |

⇒ **用 queue-id 做跨组件关联时，RCPT 级拒绝天然关联不上** —— 这类事件的证据链只能靠 IP + 时间戳 + 发件人拼。

### 13.3 网关拦截在 postfix 侧只有一行，判决依据在 rspamd 侧

postfix 只写 `milter-reject: ... 5.7.1 Gtube pattern`（结论）；rspamd 侧才有过程与依据（`gtube reject pattern has been found` / `score=15.00`）。

⇒ **只查 MTA 日志只能回答"被拦了"，回答不了"按什么规则、多少分被拦"**。

### 13.4 ★ 跨组件关联键 = Postfix 的 queue-id

rspamd 日志每条都带 `qid: <DF4B56E0120>`，与 postfix.log 的 queue-id 完全相同 ⇒ 可把「SMTP 会话 → 内容判定 → 投递结果」串成一条链。

另有 **message-id** 与 **content digest**（`digest: <md5>`）两个可用键。

### 13.5 ★★ Dovecot 双日志分工 —— 只看 `dovecot.log` 会误判"无任何活动"

| 文件 | 级别 | 实测行数 |
|---|---|---|
| `/var/log/dovecot.log`（`log_path`） | **错误 / 警告** | ★ **0 行 / 0 字节**（全程无错误） |
| `/var/log/dovecot-info.log`（`info_log_path`） | **信息** | **全部活动都在这里**（登录/登出/认证失败） |

⇒ **`dovecot.log` 存在且为空 ≠ 没人用过邮箱**。现场必须先确认 `info_log_path` 的实际取值（`doveconf -n`），否则**整个 IMAP 活动面会被漏掉**。

### 13.6 ★ 「谁点开」在服务器侧的可达上限

| 配置 | 能拿到什么 | 拿不到什么 |
|---|---|---|
| 默认 | `imap-login: Info: Logged in: user=<mailuser>, method=PLAIN, rip=127.0.0.1` 等；`Disconnected: Logged out in=130 out=1136 ... hdr_count=1` | ★ **读了几封的"计数"，不是"哪一封"** —— 无 subject / message-id / 文件名 |
| `mail_debug=yes` | 追加认证流程细节、邮箱落点、`Mailbox INBOX: Mailbox opened` | ★ **仍然没有"哪一封"** |
| `rawlog_dir`（协议级抓取） | **适用边界**：含明文口令的 `A1 LOGIN` 不落 `.in` ⇒ 凭据不可得（「有 rawlog」≠「凭据可见」）；已实测（v2.10.47 · N7）：dovecot 2.4.5 隔离服务抓到 `SELECT INBOX` / `FETCH 1 (BODY[])` / `LOGOUT` 与 FETCH 正文 | ⚠️ **A1 LOGIN 明文口令不落 `.in`，凭据不可得**（已实测能力的硬取证边界） |

⇒ **默认配置回答不了"钓鱼邮件被谁打开、打开了哪一封"** —— 只能回答「某账号在某时刻从某 IP 登录并读了 N 个信头」。

### 13.7 ★ 认证失败有两份留痕，内容互补、都不完整

| 来源 | 内容 | 缺什么 |
|---|---|---|
| `dovecot-info.log` | `Login aborted: Connection closed (auth failed, 1 attempts in 4 secs) (auth_failed): user=<mailuser>, method=PLAIN, rip=127.0.0.1` | **无失败原因**（不区分密码错还是账号不存在） |
| `journald`（PAM→syslog） | `pam_unix(dovecot:auth): authentication failure; ... ruser=mailuser rhost=127.0.0.1 user=mailuser` | **无 dovecot session id**、无方法 |

⇒ 两份都要取，才能拼出「**谁、何时、从哪台机器、试了几次、用的什么机制**」。

### 13.8 ★ 本栈不产生"隔离区"

Rspamd 4.1.5 默认动作只有三档：`reject=15` / `add_header=6` / `greylist=4`。`/var/lib/rspamd` 下**无 quarantine 目录** ⇒ **「隔离区」不是本栈的产物**，需要额外组件（如前置网关 / amavisd 类）才有。

### 13.9 ★★ Exchange 形态（Exchange Server 2019 CU15 实测 · 订正版）

> **范围**：Exchange Server 2019 CU15（15.2 Build 1748.10，Role=Mailbox），域 lab1.com，授权靶机一台。
> **证据源**：MessageTrackingLog 13 条（`mtl_full.csv`）+ IIS 日志 6 个（`iis_logs/u_ex261126.log` 等）+ EWS GetItem 直读 MIME（`ews_mime_full.txt` / `ews_getitem_test.xml`）。
> **边界**：只做 Exchange 服务器侧 + 邮件头侧；**不碰 OST/PST**。
> ★ **证据强度分层**：下列标【实测】的均有上述产物支撑；标【机制/未实测】的一律不得当现场结论用。

#### 13.9.1 投递日志落点：`Get-TransportServer`（对应 §13.1）【实测】（判据 V-1680）

Exchange 的传输活动记在 **MessageTrackingLog**，默认落 `%ExchangeInstallPath%\TransportRoles\Logs\MessageTracking\`，**不经 Windows 事件日志也可查**：

```powershell
Get-TransportServer | Select MessageTrackingLogEnabled, MessageTrackingLogPath, MessageTrackingLogMaxAge, MessageTrackingLogMaxDirectorySize
```

**实测**：`MTL=True`，Path=`C:\Program Files\Microsoft\Exchange Server\V15\TransportRoles\Logs\MessageTracking`，MaxAge=30 天，MaxSize=1000 MB。
⇒ **现场遇到「Exchange 无邮件活动日志」时先查 `MessageTrackingLogEnabled`**，不能据此断定「没有邮件活动」。对应 Postfix 的 `postconf -h maillog_file`。

#### 13.9.2 ★ EventId 链：必须先按邮件对象分组（对应 §13.2，**形态反转 + 分组订正**）【实测】（判据 V-1681）

**实测 EventId**：`RECEIVE` / `AGENTINFO` / `SEND` / `DELIVER` / `FAIL` / `DSN` / `BADMAIL` / `HAREDIRECTFAIL`。

★★ **订正（不要照抄「一封邮件的完整链」这种写法）**：13 条 MTL 里其实是**四个邮件对象**，按 `InternalMessageId`(IMI) + `MessageId` 分组才能读对：

| IMI | MessageId | 事件 | 定性 |
|---|---|---|---|
| 8589934595 | `<2c7d6c69-…@<靶机>.lab1.com>` | RECEIVE → AGENTINFO → SEND → DELIVER | 投递成功链 |
| 8589934592 | **同上（共用 MessageId）** | HAREDIRECTFAIL | 影子冗余副本失败，**IMI 已分裂** |
| 8589934593 | `<ff8602d0-…>` | HAREDIRECTFAIL → RECEIVE → AGENTINFO → FAIL/ROUTING | 收件人不存在 → 拒收 |
| 8589934594 | `<1ee21fb1-…>` | DSN → BADMAIL → AGENTINFO → FAIL | **退信是独立新邮件**，不是原邮件延续 |

★ **与 Postfix 的关键差异**：Postfix RCPT 级拒绝无 queue-id（§13.2）；Exchange 的 `FAIL/ROUTING` **带 IMI + MessageId**（拒绝发生在 RECEIVE 之后、已分配内部 ID）⇒ Exchange 侧不存在「关联不上」的天然断层。**但必须按对象分组**，否则会把退信当成原邮件的一段、把 HAREDIRECTFAIL 当成投递链失败。

★★ **`HAREDIRECTFAIL` 的 `InternalMessageId` 不可用（2026-11-27 · 20 封基线实测 · 判据 V-1688）**：
20 封同主题样本中，`HAREDIRECTFAIL` 行的 IMI 与同封 `RECEIVE` 行的 IMI **一致率仅 1/20（5%）**——
19 封取值为占位值 `38654705664`（`0x900000000`），只有 1 封拿到真实 IMI（`…686`）。
⇒ 它**既不能当分组键，也不能当「是否同一封邮件」的判据**。分组一律用 `MessageId` + `NetworkMessageId`（§13.9.4）。
反例：按 IMI 分组，这 20 封里有 19 封会被并成同一组。

★★★ **MTL 日志按来源分两个前缀，直读「最新一个 .log」会漏 DELIVER（判据 V-1693）**：

| 文件前缀 | 记什么 | 本轮 20 封样本 |
|---|---|---|
| `MSGTRK*.LOG` | **Hub / 传输侧**：RECEIVE · AGENTINFO · SEND · HAREDIRECTFAIL | 各 20 条，**DELIVER = 0** |
| `MSGTRKMD*.LOG` | **Mailbox Delivery 侧**：DELIVER（`Source=STOREDRIVER`） | **DELIVER = 20** |

⇒ 现场若按「`Get-ChildItem *.log | Sort LastWriteTime | Select -First 1`」取最新文件，**只会拿到 `MSGTRK`，一条 DELIVER 也看不到**，
进而误判「邮件没投递成功」。同一封邮件的 `RECEIVE` 在 `MSGTRK`、`DELIVER` 在 `MSGTRKMD`，两个文件时间戳相同、需**同时读**。
⇒ 本轮 20 封基线的真实事件密度是**每封 5 条**（Hub 4 + Mailbox 1），此前写成「4 条」正是因为只读了 `MSGTRK`。
★ `Get-MessageTrackingLog` cmdlet **会自动合并这两个来源**，所以「cmdlet 看得到 DELIVER、直接读文件看不到」不是日志缺失，是**读法不同**。
⇒ 判据：`DELIVER 为 0` 只在**两个前缀都读过**之后才能成立。

#### 13.9.3 内容过滤依据在 Agent 侧（对应 §13.3）【部分实测】（判据 V-1682）

`AGENTINFO/AGENT` 只记处理留痕（`CatContentConversion` / `CatHandleFail`）。★ **更强的实测旁证**：`MessageLatency` 字段里逐项列出 `CATSM-Malware Agent=0.012`、`CATRS-Transport Rule Agent=0.050`、`CATRS-DLP Policy Agent=0.003` 等耗时——**能证明哪些 Agent 实际参与**，但**仍答不了「按什么规则被判」**，判决依据在 `Get-TransportAgent` / AgentLog（`%ExchangeInstallPath%\TransportRoles\Logs\AgentLog\`）。✅ **AgentLog 已实测（V-1700）：单机根本没有这个目录** ⇒「按什么规则被判」在本形态**没有更细的日志可查**。与 Postfix「只查 MTA 日志答不了 rspamd 依据」同构。

★★ **`S:AMA=…|atch=0` 不能当「有无附件」判据（实测 · 判据 V-1692 附）**：带 146 B 假 PDF 附件的样本，
`AGENTINFO` 行里仍是 `atch=0`。该字段不是附件计数，别据此写「无附件」。

★ **「反垃圾 agent 是否启用」的四路只读判定（不依赖 Exchange 管理外壳 · 判据 V-1687）**——本轮 1 分钟内定案：

| # | 探针 | 本轮实测值 |
|---|---|---|
| ① | `…\V15\TransportRoles\agents\AntiSpam` 目录是否存在 | **不存在** —— ★ **但装了 agent 之后仍然不存在**（2026-11-27 实测，V-1703）⇒ **这一路不是判据** |
| ② | 注册表 `HKLM\SOFTWARE\Microsoft\ExchangeServer\v15\Transport\Agents` | **键不存在** —— ★ **装了之后仍不存在**（`Transport` 下只有 `LogSearch` / `PoisonMessage`）⇒ **这一路也不是判据** |
| ③ | `…\V15\Bin` 下 `…AntiSpam.Common.dll` / `…SenderId.Core.dll` / `…ContentFilter.ComInterop.dll` | **dll 在，但未注册为传输代理**（有文件 ≠ 已安装） |
| ④ | MTL `AGENTINFO` 行是否只有 `S:AMA=`（Antimalware） | **只有 AMA，无 AntiSpam/SenderId/ContentFilter 记录** |

⇒ 四路全部指向「未启用」，这直接决定了 §13.9.10 判据 2/3 为何不可判。
★ 不要只凭 ③ 的「dll 存在」就判已启用——这是本轮最容易踩的误判点。
★★★ **2026-11-27 订正（判据 V-1703）**：真把 agent 装上（`Install-AntispamAgents.ps1` → `Get-TransportAgent` 9→14）后，
**①的目录与②的注册表键依然不存在** ⇒ 这两路是**假探针（装了也说不存在）**，只能当"没有明显痕迹"，**不能当判据**。
★ **可信探针只有三条**：`Get-TransportAgent`（条数与 Identity 会变）· `Get-ContentFilterConfig` / `Get-SenderIdConfig`（能读即已装）·
邮件头是否出现 `Received-SPF` / `X-MS-Exchange-Organization-Antispam-Report`（§13.9.14）。

#### 13.9.4 ★★ 三关联键：`NetworkMessageId` 才是跨面主键（对应 §13.4，**订正**）【实测】（判据 V-1683）

**订正另一 AI 的「双关联键、优先用 InternalMessageId」结论**——本环境数据直接证伪其「精确」：

- **`InternalMessageId`**：在 RECEIVE→DELIVER 内部连续，**但影子冗余/退信场景会分裂**（4592 与 4595 共用同一 MessageId；4593 → 4594 是两封）。**只能当单对象内部序号，不能当跨对象主键**。
- **`MessageId`**（头字段）：跨 MTA/网关可关联，强于 Postfix 的本机 queue-id；但**退信会换新的 MessageId**。
- ★ **`NetworkMessageId`（跨面唯一稳定键）**：MTL 的 `NetworkMessageId=9a5f99fc-7647-42a2-2755-08df4b9daa3a` 与邮件头 `X-MS-Exchange-Organization-Network-Message-Id: 9a5f99fc-…` **逐值一致**——这是唯一把「服务器侧 MTL」和「邮件头侧 EWS 直读」两面钉在一起的键。

⇒ **现场顺序**：先用 `NetworkMessageId` 跨面关联，再用 `MessageId` 跨组件，`InternalMessageId` 只作单对象内部细分。

#### 13.9.5 双面/三面日志（对应 §13.5，**形态扩展**）【实测】（判据 V-1684）

| 面 | 记录内容 | 实测 |
|---|---|---|
| **MessageTrackingLog** | 传输活动（RECEIVE/DELIVER/FAIL/…） | 13 条 CSV |
| **IIS 日志**（`C:\inetpub\logs\LogFiles\`） | OWA/EWS/ECP/PowerShell-LiveID HTTP 访问（c-ip + user-agent + uri-stem + sc-status） | 6 个日志文件 |
| **事件日志**（Application 源 MSExchange*） | 服务级活动 | ⚠️ 未实测（边界内可采） |

⇒ **只看 MTL 会漏掉 HTTP 访问面**。现场必须**同时取 MTL + IIS 日志**。对应 Postfix「`dovecot.log` 空 ≠ 没人用」——Exchange 侧是「**MTL 无 DELIVER ≠ 无 OWA 访问**」。

★★ **`RECEIVE` 行自带投递方身份（实测 · 判据 V-1689）**：`CustomData` 里的
`S:ProxiedClientIPAddress=<投递端 IP>;S:ProxiedClientHostname=<EHLO 名>` 直接给出**投递方 IP 与 HELO**
（本轮两个投递端分别以 `p156.probe` / `p158.probe` 原样留痕）。
⇒ 「谁把邮件发进来的」不必先翻 IIS；伪造 HELO 在这里同样留痕。注意这是**信封侧证据**，与 `From:` 头无关，二者不一致本身就是判据 4 的材料。

#### 13.9.6 「谁点开」可达上限（对应 §13.6，**形态升级但证据口径收紧**）【部分实测】（判据 V-1685）

IIS 日志能拿 OWA/EWS/ECP 的 **c-ip / cs(User-Agent) / cs-uri-stem / sc-status / cs-username**。实测 `/EWS/Exchange.asmx` GET、c-ip=192.0.2.1（RFC 5737 文档地址，原文为靶机私网 IP）、curl/8.22.0、`403 4 5`，以及 `/powershell`、`/PowerShell-LiveID`、`/certsrv` 留痕。

★★ **订正取证口径**：这条 EWS 记录的实际 **`s-port=80`，不是 443**；`403 4 5` 是 **URL 授权拒绝（sc-substatus=4 / win32=5）**，**不能直接当「认证失败 401.1/401.2」用**。Postfix IMAP 只拿登录计数；Exchange IIS 能区分 uri-stem + user-agent + sc-status。**「哪封邮件」要分两条通道说，别合并成一句「拿不到」**：

- **纯 IIS 日志被动取证**：确实拿不到哪一封——日志不带请求体，`GetItem`/`SyncFolderItems` 的 item id 不落 W3C 字段。
- **★ 有邮箱凭据时走 EWS 直读（§13.9.10 / V-1685）**：`FindItem` 拿 item id → `GetItem` + `IncludeMimeContent=true` → Base64 解出**完整 MIME 头与正文**，本轮已实测成功（21:44 产物）。
⇒ **Exchange 侧上限高于 Postfix 的关键不在 IIS 日志，而在「凭据 + EWS API」这条直读通道**；现场只查 IIS 日志会低估它。

#### 13.9.7 认证失败留痕（对应 §13.7）【IIS 侧已实测 · 4625 仍未实测】

Exchange 认证失败理论两份：Security 事件日志 **4625**（依赖登录审计开启）+ IIS 日志 **401.1/401.2**。

★ **IIS 侧已实测（判据 V-1690 附）**：443 站点日志里 `/EWS/Exchange.asmx` 的完整序列是
`401 0 0`（匿名被拒）→ `401 1 2148074254`（NTLM 协商失败，`2148074254 = 0x80090308 = SEC_E_INVALID_TOKEN`）
→ `503 0 0`（认证已通过但代理后端失败）。**这三段可直接当「认证阶段」证据用**，比只看单条 401 精确。

✅ **4625 已实测（2026-11-27 · 判据 V-1699）**：两次失败登录均落 4625，`LogonType=3` / `AuthPkg=NTLM` /
`LogonProcess=NtLmSsp`；**`SubStatus` 能分因** —— `0xc000006a`=口令错、`0xc0000064`=用户不存在。
本环境登录失败审计**本来就全开**（`登录 成功和失败`）。
⇒ 现场 `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}` 后**按 `SubStatus` 分组**再看时序；
不能拿 403 顶替认证失败证据（`403 4 5` 是 URL 授权拒绝，且出现在 **80** 端口）。与 Postfix 的 journald PAM 不同源。

#### 13.9.8 隔离区：机制相反但**本轮未实测**（对应 §13.8，**口径收紧**）【机制/未实测】

Postfix 本栈无隔离区（§13.8）；Exchange 机制上有 Quarantine（`Get-QuarantineMessage`，默认保留 15 天）。
✅ **已实测（2026-11-27 · 判据 V-1696）**：**单机 Mailbox 角色上这条命令跑不起来** ——
报 `FileNotFoundException: Microsoft.Exchange.Hygiene.ManagementHelper`，
因为 `Bin` 下 Hygiene 两个 dll 都不存在（`Compliance.dll` 却在）。
⇒ 现场口径改为：**先试 `Get-QuarantineMessage`；报 FileNotFound 就说明本机没装隔离区管理程序集**，
改走 EAC 页面（未实测）或补装组件 —— **不要把它当权限问题**，也不要据此写「没有隔离邮件」。

#### 13.9.9 ★ 字段展开坑（Exchange 特有）【实测】

`Get-MessageTrackingLog` 的 `Recipients` 是数组，`Export-Csv` 会输出 `System.String[]` 类型名（`mtl_full.csv` 13 条全部如此）——采集时**必须 `-join ','` 展开**，否则判不出收件人。同样注意 `RecipientStatus` / `Reference` 数组字段。

```powershell
Get-MessageTrackingLog -Start "..." | ForEach-Object {
    [PSCustomObject]@{
        Timestamp=$_.Timestamp; EventId=$_.EventId; Source=$_.Source;
        Recipient=($_.Recipients -join ';'); MessageId=$_.MessageId;
        NetworkMessageId=$_.NetworkMessageId; InternalMessageId=$_.InternalMessageId
    }
} | Export-Csv mtl.csv -NoTypeInformation
```

★ 另：**PS 5.1 `Send-MailMessage` 发中文主题会塌成 `??????`**（实测发送脚本写入中文主题，MIME 头落成 `=?us-ascii?Q?...=3F...`，源头即丢字）⇒ **不是 `Get-MessageTrackingLog` 的显示编码问题**。造钓鱼样本时须显式 UTF-8 编码，否则主题 IOC 直接失真。

#### 13.9.10 ★★ 邮件头侧：七条判据 5 条可判、2 条形态不可判（对应 §3~§11，**证据强度分层**）

**直读通道**【实测 · 判据 V-1690】：`https://<服务器>:444/EWS/Exchange.asmx`（**Exchange Back End 端口**，
独立 IIS 站点，`applicationHost.config` 里是 `<binding protocol="https" bindingInformation="*:444:" />`）
+ NTLM 有效邮箱凭据 + EWS 虚拟目录允许 NTLM/`WSSecurityAuthentication` + `GetItem` 带 `IncludeMimeContent=true`，
取 `t:MimeContent` Base64 解码。**IMAP 仍 SSPI 失败。**

★★ **443 不可用的根因已由原始日志确证（不再是排障推断 · 判据 V-1690）**：

| 面 | 原始记录 |
|---|---|
| IIS（W3SVC1 = 443） | `POST /EWS/Exchange.asmx … 443 … 401 1 2148074254` → 随后 `… 443 LAB1\user1 … 503 0 0` |
| Exchange HttpProxy（`…\Logging\HttpProxy\Ews\`） | `AuthenticationType=NTLM, IsAuthenticated=true, AuthenticatedUser=LAB1\user1`；`HttpStatus=503, BackEndStatus=SecureChannelFailure, ErrorCode=SecureChannelFailure`；`ProxyAction=Proxy`；`WebExceptionStatus=SecureChannelFailure`（`System.Net.WebException: … SSL/TLS …`） |

⇒ **故障链**：`客户端 → 443 前端：NTLM 认证成功` → `前端代理转发到 BackEnd：TLS 握手失败（SEC_E_INVALID_TOKEN）` → `返回 503`。
⇒ **443 的 503 不是认证问题，是前端→后端这一跳的 TLS 问题**；同凭据换 **444 直连立刻可用**。
⇒ 另：`403 4 5` 出现在 **80 端口**，是 URL 授权拒绝（sc-substatus=4 / win32=5），**不能当 401/认证失败**。

**直读拿到的 `X-MS-Exchange-*` 实测值**（与 §16.3 的 26 条枚举互补，不混为一谈）：
`Network-Message-Id`（= MTL 的 `NetworkMessageId`，见 §13.9.4）· `AVStamp-Enterprise: 1.0` · `AuthSource` ·
`AuthAs: Anonymous` · `Transport-EndToEndLatency` · `Processed-By-BccFoldering`。

**★★ 七条一致性判据的真实覆盖（2026-11-27 四封注入缺陷样本实测 · 判据 V-1691）**

样本：S1 附件类型错配（声明 pdf、实为 `MZ`）/ S2 链接 host 错配 / S3 身份错配 + `Date` 晚 2 天 / **S4 正常对照**。

| # | 判据 | 结论 | 实测值 |
|---|---|---|---|
| 1 | 时序（`Date` vs `Received`） | ✅ **可检出** | S3 `Date: 29 Nov 2026 09:09 +0800`，最上一跳 `Received: 27 Nov 2026 09:09:20` ⇒ 倒挂检出。四封 `Received` 恒 **3 跳**（Frontend Transport → Mailbox Transport → 存储） |
| 2 | SPF/DKIM/DMARC 结果 | ❌ **本形态不可判** | 四封（含伪造外部域样本）**均无** `Authentication-Results` / `Received-SPF` / `ARC-*`；`AuthAs` 恒 `Anonymous`；无 `SCL`、无 `Antispam-Report`。根因见 §13.9.3 四路判定：**AntiSpam agent 未启用** |
| 3 | DMARC 对齐 | ❌ **同上** | 无 `dmarc=` 结果可对齐 |
| 4 | 身份三域一致 | ✅ **可判（有陷阱）** | S3 `From` 域 ≠ `Reply-To` 域 ⇒ 检出。★ **`Return-Path` 恒被 SMTP 信封改写**：注入的 `bounce@mailer.example.net` 被覆盖为 `ceo@lab1.com` ⇒ 只能与 `From` 比对，**不能当「发件方自述」** |
| 5 | 附件真实类型 | ✅ **可检出** | S1：声明 `application/pdf`、名 `invoice.pdf`、**魔数 `MZ`（PE）**、146 B ⇒ 检出；**S4 对照 `%PDF` 相符 ⇒ 不误报** |
| 6 | 链接 host 一致 | ✅ **可检出** | S2：`href_host=evil.example.net` vs `shown_host=portal.lab1.com` ⇒ 检出；S4 一致 ⇒ 不误报 |
| 7 | 客户端痕迹头 | ✅ **可检出** | `X-Mailer: Microsoft Outlook Express 6.00.2900.2180`、`X-Originating-IP: [203.0.113.45]` **原样保留**；`X-Priority: "1 (Highest)"` 被截为 `1` |

⇒ 结论（**覆盖 5/7，另 2 条为形态所限**）：
**判据 1 / 4 / 5 / 6 / 7 在 Exchange 直读样本上可判且正常对照不误报**；
**判据 2 / 3 在「单机 Mailbox 角色、未装 AntiSpam agent」形态下没有数据可判**——
这不是判据不成立，而是**该形态根本不产出认证结果头**。要判 2/3 必须前置 Edge Transport
或在该机 `Install-AntispamAgents.ps1` 安装 agent（改配置，需授权）。
★ 现场**不得**因为「拿到的邮件头里没有 `Authentication-Results`」就写「邮件未通过认证」——**没数据 ≠ 未通过**。

#### 13.9.11 ★★ 复现坑：`250 Queued` ≠ 内容进了邮箱（判据 V-1686）

**实测（对照实验）**：用 Python `EmailMessage.as_bytes()`（默认 `email.policy.default`，**行尾 `\n`**）投递，
Exchange 回 **`250 2.6.0 … Queued mail for delivery`**，但 EWS 回读时
`body=0 B`、`HasAttachments=false`、`Content-Type` 参数被剥成裸 `text/plain`，**正文与附件整段消失，只留头部**。

| 组 | 生成方式 | 行尾 | 回读 body |
|---|---|---|---|
| A | 手工拼装 | `\r\n` | **48 B** |
| B | `EmailMessage` + `8bit` | `\n` | **0 B** |
| C | `EmailMessage` + `base64` | `\n` | **0 B** |
| D | `as_bytes()` 默认 policy | 10 个 `\n` / 0 个 `\r\n` | **0 B** |
| E | `as_bytes(policy=email.policy.SMTP)` | 0 个 `\n` / 10 个 `\r\n` | **20 B（中文完好）** |

⇒ **判据**：`250 Queued` 只证明「队列收下了」，**不证明内容进了邮箱**。用脚本造样本/做投递复现，
必须 `msg.as_bytes(policy=email.policy.SMTP)`（或 `smtplib.send_message()`）。
★ 受害者视角：**据此测判据会得出「附件/链接判据不可用」的错误结论**——本轮第一轮差点这样定性，靠「146 B 附件不可能塞进 1.38 KB MIME」这个体量矛盾才发现。
★ 现场若遇到「客户邮箱里的邮件正文为空、但传输日志显示 250」，先怀疑**上游投递工具的行尾**，别先怀疑 Exchange。

**包内工装**：`scripts/13-ews-mime-read.py`
- `--selftest` 离线自检 10/10（附件魔数 / 链接 host / Reply-To / X-Mailer / 空正文反向样本）
- 端到端：`--host <服务器> --port 444 --subject <关键词> --out <目录>`，凭据走 `EWS_USER`/`EWS_PASS`（**不落库**）
- 内置 `[WARN] MIME_BODY_EMPTY`：命中上面的空壳形态时直接提示先查行尾

#### 13.9.12 ★★★ 处置动作四类能力：两类能做、两类单机做不了（对应 §13.8，判据 V-1694~V-1698）【实测】

★ **前提：WinRM 直连跑 Exchange cmdlet 一定失败**（判据 V-1695）。本机实测
`Get-ExchangeServer` 报 `ADInvalidCredentialException：为 'LAB1\Administrator' 提供的凭据无效`，
而同一账户 NTLM 登录 WinRM 是成功的 —— 根因是 WinRM 会话为**网络登录、第二跳去 AD 绑定无可委派凭据**。
可行路径：**计划任务以域账户本地运行**（`schtasks /RU <域账户> /RP <口令>`，本轮用此路）或开 CredSSP。
⇒ 现场若看到「WinRM 能进、Exchange 命令全报凭据无效」，别去重置口令，先换令牌获取方式。
★★ **反证（别推广成「所有 AD 绑定都失败」）**：同一条 WinRM 会话里 `Import-Module ActiveDirectory` + `Get-ADDomain`
是**成功**的（返回 `DNSRoot : lab1.com`）⇒ 不是「到不了 AD」，而是 **Exchange 需要构造调用者身份做 RBAC 解析**，
网络登录令牌不可委派就抛 `ADInvalidCredentialException`。**判据：`Get-ADDomain` 通 + `Get-ExchangeServer` 报凭据无效 = Exchange 特有**。

| 能力 | 命令 | 本机实测 | 判据 |
|:--|:--|:--|:--|
| ① 传输规则阻断 | `New-TransportRule … -RejectMessageEnhancedStatusCode 5.7.1` | **可用**（3.2 s 建成，回读 `Enabled` / `Enforce`） | V-1694 |
| ② 合规搜索 | `New-ComplianceSearch` / `Start-ComplianceSearch` / `Remove-` | **不可用**：`NullReferenceException`（7.9 s 后抛），`Remove-` 另报 TLS 通道失败 | V-1697 |
| ③ 隔离区释放 | `Get-QuarantineMessage` / `Release-QuarantineMessage` | **不可用**：`FileNotFoundException: Microsoft.Exchange.Hygiene.ManagementHelper` | V-1696 |
| ④ OWA / EWS 开关 | `Set-CASMailbox -OWAEnabled / -EwsEnabled` | **可用**，关→`False`、开→`True`，均可回读 | V-1698 |

★ **① 在日志里长什么样**（现场最需要的一条）：命中规则的那封在 MTL 里是
`HAREDIRECTFAIL, RECEIVE, FAIL, AGENTINFO, FAIL` —— **两条 `FAIL`、没有 `DELIVER`**，
`RecipientStatus` 含 `LED=550 5.7.1 TRANSPORT.RULES.RejectMessage; the message was rejected by organization policy`。
删规则后再发一封（正反证）：事件变 `HAREDIRECTFAIL, RECEIVE, AGENTINFO, SEND, DELIVER`，`DELIVER` 回来了。
⇒ 「用户没收到」+ 这个 550 组合 ⇒ **先查 `Get-TransportRule`**，别先查邮箱规则/客户端/垃圾箱。
★ 耗时参考：建规则 3.2 s；「建→发→验→删→反证」整轮 **47 s**（10:03:02 → 10:03:49）。

★ **③ 的根因不是权限**：`Bin` 下 `Microsoft.Exchange.Hygiene.ManagementHelper.dll`、
`Microsoft.Exchange.Management.Hygiene.dll` **两个都不存在**，而同目录 `Microsoft.Exchange.Compliance.dll` 在；
`ServerRole=Mailbox` 单机安装不带隔离区管理程序集。两种 snapin 加载顺序（`…SnapIn` / `…E2010`）报同一错。
⇒ 单机形态**没有命令行释放通道**：走 EAC 页面（**未实测**）或补装组件。别把 `FileNotFoundException` 当权限问题查一天。

★ **② 的形态**：命令存在（来自 `Microsoft.Exchange.Management.dll`）、服务在跑
（`MSExchangeCompliance` / `MSComplianceAudit` 均 Running），但**调用后端即 NRE**，且报错文本
「未将对象引用设置到对象的实例」**不含任何指向原因的线索**；`Remove-ComplianceSearch` 报
「未能创建 SSL/TLS 安全通道」。⇒ 判据：**cmdlet 在 ≠ 能力在**；单机未配置合规后端时不要承诺「合规搜索清除」。

★ **④ 的回滚陷阱**（会把人坑在"已恢复"的错觉里）：`EwsEnabled` 初次读回是 **空值**（`$null` / 未显式设置），
`Set-CASMailbox -EwsEnabled $false` 之后变 `False`，再设 `$true` 变 `True` —— **再也回不到「未设置」**。
⇒ 处置前先记录原值；原值是 `$null` 时，回滚目标写 `$true`，不要写「恢复为空」。同型：任何「先关再开」的开关都只恢复功能、不恢复原始状态。

#### 13.9.13 ★★★★ 4625 / AgentLog / 应用日志三项补测（对应 §13.7，判据 V-1699~V-1701）【实测】

**① 4625 真的能拿到，而且 `SubStatus` 能分因**（V-1699）——两次失败登录的实测字段：

| 场景 | `Status` | `SubStatus` | 含义 |
|:--|:--|:--|:--|
| 真实用户 + 错口令 | `0xc000006d` | **`0xc000006a`** | 用户名对、口令错 |
| 不存在的用户 | `0xc000006d` | **`0xc0000064`** | 用户不存在 |

共同字段：`LogonType=3`（网络）/ `IpAddress=127.0.0.1` / `AuthenticationPackageName=NTLM` /
`LogonProcessName=NtLmSsp` / `WorkstationName=<本机名>`。
⇒ 判据：**只看 4625 计数分不出「爆破撞库」与「口令过期/客户端配错」**，必须按 `SubStatus` 分组；
`0xc0000064` 集中出现才是「有人在猜用户名」。
★ 本环境**登录失败审计本来就是「成功和失败」全开**（`登录 成功和失败`），所以 4625 一直有；
★ 读审计策略别用中文子类名 —— `auditpol /get /subcategory:"Logon"` 在中文系统上**静默失败**
（返回的是参数错误行），要用 **GUID `{0CCE9215-69AE-11D9-BED3-505054503030}`** 或本地化名「登录」。

**② 单机形态根本没有 AgentLog 目录**（V-1700）：
`…\V15\TransportRoles\Logs\` 下实测 14 个目录
（CommonDiagnosticsLog · Dns · EdgeSync · FrontEnd · HealthMonitoring · Hub · Mailbox · MessageTracking ·
ProtocolLog · SyncHealth · SyncLog · Throttling · ThrottlingService · WLM），**没有 `AgentLog`**，
全盘 `-Recurse -Filter AgentLog` 也 0 命中。
⇒ 所以「按什么规则被判」在本形态**没有更细的日志可查**：只能给「MTL `AGENTINFO` + 当时的规则配置」
（`Get-TransportRule` / `Get-ContentFilterConfig`）+ 结论「规则已改则事后无法复原判决过程」。
★ 别照抄「去 AgentLog 里找」，那是装了相应 agent / 更高版本才有的目录。

**③ cmdlet 崩了会在 Application 日志留 4999，里面写着「哪个方法 + 什么异常」**（V-1701）：
实测两条 `MSExchange Common / 4999`：

```
10:04:26  Watson report about to be sent for process id: 12708, with parameters:
          E12IIS, c-RTL-AMD64, 15.02.1748.010, powershell, M.E.Management.Transport,
          M.E.M.F.GetQuarantineMessage.InternalProcessRecord, S.IO.FileNotFoundExcep…
```

⇒ 判据：命令行侧只看到「未将对象引用设置到对象的实例 / 找不到程序集」这种没线索的错时，
**去 Application 日志按 `Provider=MSExchange Common` + `Id=4999` 捞**，参数串里有
`<cmdlet>.<方法>` 与异常类型 —— 比命令行的报错精确得多。本轮 24 小时内 269 条 MSExchange 事件里就有这两条。
★ 注意 4999 是**进程崩溃/Watson** 留痕：NRE 这类「不崩溃的异常」不产生它，别指望每个失败都有。

#### 13.9.14 ★★★★★ AntiSpam agent 装上/卸下实测：装了也不写 `Authentication-Results`（判据 V-1702~V-1705）【实测】

**做了什么**：`Install-AntispamAgents.ps1` → 重启传输服务 → 从**外部主机**（`192.0.2.10`）发一封入站邮件 →
EWS 444 读回邮件头 → 再 `Uninstall-AntispamAgents.ps1` → 重启 → 再发一封读回（正反证）。全程可回滚，已回到基线。

| 头字段 | 装 agent 后 | 卸载后 |
|:--|:--|:--|
| `Authentication-Results` | **仍然没有** | 没有 |
| `Received-SPF` | **`Fail (EXCH01.lab1.com: domain of sender@p161.probe does not designate …)`** | **消失** |
| `X-MS-Exchange-Organization-Antispam-Report` | **`DV:3.3.5705.600;SID:SenderIDStatus Fail;OrigIP:192.0.2.10`** | **消失** |
| `X-MS-Exchange-Organization-SCL` | **`2`** | **消失** |

⇒ **判据 2「认证结果」在 Mailbox 角色上装 agent 仍然判不了**——`Authentication-Results` 是 **Edge Transport** 才写的头。
★ 但**多了一条部分可判通道**：`Received-SPF` 给 SPF 结论、`Antispam-Report` 的 `SID:SenderIDStatus` 给发件人 ID 结论、
`SCL` 给内容过滤打分。**DKIM / DMARC 结果仍然没有** ⇒ 判据 3（DMARC 对齐）依旧不可判。
★ 现场口径：没有 `Authentication-Results` **不代表没做认证**，先看有没有 `Received-SPF` + `Antispam-Report`；
两者都没有 ⇒ 才说明**这台机器根本没跑反垃圾**（= V-1687 的形态）。

★★★ **V-1703 订正**：`TransportRoles\agents\AntiSpam` **目录**与 `HKLM\…\Transport\Agents` **注册表键**，
在**装上 agent 之后依然不存在** ⇒ 这两路是**假探针**（V-1687 原表 ①②）。可信探针：`Get-TransportAgent`（9→14）、
`Get-ContentFilterConfig` / `Get-SenderIdConfig`（能读即已装）、邮件头三件套。

★★★★ **V-1704 执行坑**：`Install/Uninstall-AntispamAgents.ps1` 内部调 `uninstall-TransportAgent` /
`disable-TransportAgent`（`ConfirmImpact=High`）⇒ **在计划任务/无控制台环境会一直等确认、永不返回**
（本轮连挂两轮，任务卡在 `Running` 300 s+）。解法：包装脚本首行 `$ConfirmPreference = 'None'`（动态作用域，子脚本继承）。
同轮还踩到：`Restart-Service MSExchangeTransport` 在计划任务里**同样不返回** ⇒ 改用
`Stop-Service` → 轮询 `Stopped` → `Start-Service` → 轮询 `Running`（实测停 11 s / 起 9 s）。

★★★ **V-1705**：**卸载 agent 不会复位配置** —— 卸载后 `Get-ContentFilterConfig.Enabled` /
`Get-SenderIdConfig.Enabled` / `SenderFilter` / `RecipientFilter` **仍是 `True`**，只是没有 agent 执行。
⇒ 「卸载」= 功能面回基线，**不等于**配置回默认；报告里要分别写「agent 已卸（9 个）」与「配置项仍为启用」。

#### 13.9.15 ★★★★★ EAC 通道实测：登录成功、页面全 503 —— 是前端转发故障，不是权限也不是隔离区（判据 V-1706）【实测】

**背景**：命令行 `Get-QuarantineMessage` 在单机不可用（V-1696），那"用 EAC 页面点释放"这条路到底通不通？本轮实测到底。

**做法（只读）**：`GET /owa/auth/logon.aspx` 拿会话 → `POST /owa/auth.owa`（表单登录，`destination=/ecp/`）→
带 `cadata` cookie 依次 `GET /ecp/`、`/ecp/Reporting/Quarantine/`、`/ecp/Reporting/Quarantine/QuarantineData.svc`、
`/ecp/DDI/DDIService.svc?schema=Quarantine`、`/ecp/AntiSpam/Quarantine/`。**不点任何释放/删除按钮**。

| 步骤 | 结果 |
|:--|:--|
| `POST /owa/auth.owa` | **302 → /ecp/**，拿到 `cadata` 等 cookie ⇒ **认证成功** |
| `GET /ecp/` | **503，响应体 0 字节** |
| 四个隔离区相关 endpoint | **全部 503，0 字节** |
| `GET /ecp/`（444 BackEnd 直连） | **400**（BackEnd 站点没有 ECP 虚拟目录） |
| `GET /owa/`（444 BackEnd 直连） | **200**（OWA 在 BackEnd 上可用） |

**HttpProxy Ecp 日志同请求（决定性证据）**：

```
Protocol=Ecp  UrlStem=/ecp/Reporting/Quarantine/  AuthenticationType=FBA  IsAuthenticated=true
AuthenticatedUser=LAB1\Administrator  HttpStatus=503  BackEndStatus=SecureChannelFailure
ErrorCode=SecureChannelFailure  ProxyAction=Proxy
```

⇒ **认证通过、授权没问题、隔离区功能没被调用到** —— 卡在「前端 443 转发到 BackEnd 的 TLS 握手」，与 EWS 的 503 是**同一处故障**（V-1690）。

★★ **两条通道都断，但原因完全不同**（这是本节最该记住的一句）：

| 通道 | 状态 | 原因 | 修法 |
|:--|:--|:--|:--|
| 命令行 `Get-QuarantineMessage` | 不可用 | **缺 Hygiene 程序集**（FileNotFoundException，V-1696） | 补装组件 |
| EAC 页面 `/ecp/*` | 不可用 | **前端→BackEnd TLS 失败**（SecureChannelFailure） | 修 443 转发 |

⇒ 只测其中一条就写「隔离区无法操作」，**结论对、理由错**，现场会去修错的东西。
★ 判据：EAC 打不开时**先看 HttpProxy Ecp 日志的 `BackEndStatus`** —— `SecureChannelFailure` 就不要再怀疑权限/RBAC/隔离区。

★ **Edge / DAG / EXO 形态为什么仍标"未覆盖"**：它们不是配置项，是**要新增资产**——
Edge 需要同域内再一台 Windows Server 装 Exchange 的 Edge 角色；DAG 需要第二台装了 Mailbox 角色的服务器；
EXO 需要公网与微软租户。本环境现有 Windows 主机分属 `lab1` / `lab2` / `lab3` 三个域，
**同域内只有一台 Mailbox**（`ServerRole=Mailbox`），因此这三种形态在本环境**无法在不新增/改造资产的前提下验证**。

#### 13.9.16 ★★★★★ 443→BackEnd TLS 只读诊断：官方最常见答案被证伪，真因是「TLS 客户端凭据创建失败」（判据 V-1707 / V-1708）【实测】

**官方文档/社区里最一致的答案**（多份 Microsoft Learn 与 TechNet 答复）：**`Exchange Back End` 站点的 HTTPS 绑定没选中证书** ⇒
前端转发后端 TLS 失败 ⇒ 503；修法是 IIS Manager 里重新绑 Microsoft Exchange 自签证书 + `iisreset`。

**本环境实测：这个答案不成立。**

| 项 | 实测值 |
|:--|:--|
| `Default Web Site` `:443` 绑定证书 | `64AF20E30578C9022F26668E555D03C118F9526F`（`CN=EXCH01.lab1.com`，到 **2027-10-15**，私钥在） |
| `Exchange Back End` `*:444` 绑定证书 | **同一张** `64AF20E3…` |
| HTTP.sys 视角 `0.0.0.0:443` / `0.0.0.0:444` | **同一张** `64AF20E3…` |
| 私钥容器 ACL | `SYSTEM:(F)` + `NETWORK SERVICE:(R)`（**没有 `BUILTIN\Administrators`**） |
| `协商客户端证书` | `Disabled`（443 段实测） |
| 已过期证书 `FBDD975A…`（2026-11-22 到期） | 存在，但**未被任何绑定引用** |

⇒ **绑定是对的、证书是有效的、私钥在** ⇒ "后端没绑证书"这条路排掉。

**真因指向哪里**：System 日志 `Schannel` **事件 36871**「创建 TLS 客户端凭据时发生严重错误，**内部错误状态 10013**」，
**30 分钟内 30 条 = 每 60 秒一次**（来源像心跳/健康检查）。10013 = `WSAEACCES`（权限被拒）。
★★ 判据：**失败发生在「客户端凭据创建」这一侧，不是服务端证书选择** —— 所以"重新绑证书 + iisreset"在**本环境不会修好**。

★★★ **V-1708 一条更普适的坑**：同一时刻，
- **外部** Windows 主机用 `https://<IP>:444/EWS/Exchange.asmx`（**不校验证书**）**能连通并取到数据**；
- **本机** `Invoke-WebRequest localhost:444/...` 与 `localhost/...`（**默认校验证书**）**全部失败**「未能创建 SSL/TLS 安全通道」。

⇒ **"外部客户端能连上" 不能证明"服务健康"**：一个 `verify=False` 的探测会把「前端转发 503」这种故障完全掩盖掉。
本包此前的 EWS 444 直读结论（V-1685 / V-1690）**在取证意义上仍成立**（能取到 MIME），但**不能用它反推"服务可用"**。

**下一步（需授权，未执行）**：`certutil -repairstore My <thumbprint>` 重建私钥 ACL（微软官方做法，只动 ACL、可回滚），
或按 Exchange 文档补 `BUILTIN\Administrators:(R)` / Exchange 服务账户项；改完必须 ① `iisreset` ② 复测本机 `localhost/ecp/`
③ 回读 ACL。**本轮只做只读诊断，未改任何权限**。

#### 13.9.17 ★★★★★ 真因确认与修复：证书**没有 SAN** ⇒ Schannel 全断（判据 V-1709 / V-1710）【实测·已修好】

**结论先说**：`443→BackEnd` 的 503 不是"后端没绑证书"（§13.9.16 已证伪），而是
**证书里没有 SAN（Subject Alternative Name）扩展** —— Windows 自 2019 起服务器证书主机名校验**不再回退 CN**，
于是**所有 Schannel 客户端**（前端 w3wp、浏览器、`Invoke-WebRequest`、健康检查）一律握手失败。

**判据链（4 步，缺一步就会走偏）**：

| 步 | 做什么 | 本例结果 |
|--:|:--|:--|
| 1 | 比对 443 / 444 绑定的证书哈希 | 同一张 `64AF20E3…` ⇒ 绑定没问题，**排除官方答案** |
| 2 | 看这张证书的 **SAN 是否为空** | **`SAN=`（空）**，只有 `CN=EXCH01.lab1.com` ⇒ **命中根因** |
| 3 | **分水岭**：用外部 Windows Schannel 客户端连 `:444` | **也失败**（不是"本机问题"）；Python `verify=False` **成功** |
| 4 | 换带 SAN 的证书 → 重绑 443+444 → `iisreset` → 复测 | **`localhost:444` / `FQDN:444` 从"无法建立 TLS" 变成 `HTTP 401`**；443 的 `/ecp/`、`/owa/` 从 **503** 变 **302** |

**修复前后对照（实测）**：

| 探测 | 修复前 | 修复后 |
|:--|:--|:--|
| `https://localhost:444/EWS/Exchange.asmx`（Schannel） | 未能创建 SSL/TLS 安全通道 | **HTTP 401** |
| `https://<FQDN>:444/EWS/Exchange.asmx`（Schannel） | 同上 | **HTTP 401** |
| 外部 `https://<IP>/owa/`（443） | **503** | **302 → 登录页** |
| 外部 `https://<IP>/ecp/`（443，登录后） | **503** | **302 → `/owa/languageselection.aspx`** |
| `Schannel 36871` | 每 60 秒 1 条 | 90 秒内 1 条（趋于停止） |

★ **证书内容要求**（本例用的自签，SAN 三项）：`DNS=<FQDN>`、`DNS=<短名>`、`DNS=localhost`。
若前端以 IP 访问，还要加 `IPAddress=<IP>`（**`New-SelfSignedCertificate` 的 `-TextExtension` 里写 `IP=` 会报 `0x80070057`，必须写 `IPAddress=`**）。

★★★★ **V-1710 重绑时的两个必踩坑**：
1. `netsh http update sslcert` **必须带 `appid={...}`** —— 不带会**打印帮助并以 0 退出**（看起来成功，实际一个字节没改）。
   `appid` 取现绑定的值（`netsh http show sslcert` 的「应用程序 ID」，本例 `{4dc3e181-e14b-4a21-b022-59fc669b0914}`）。
2. `0.0.0.0:443` / `0.0.0.0:444` 这类**IP 形式要用 `ipport=`**；用 `hostnameport=` 直接报「参数错误」。
   正确形态：`netsh http update sslcert ipport=0.0.0.0:444 certhash=<hash> appid={...} certstorename=MY`

★ **必须同时重绑三处**：`0.0.0.0:443`、`127.0.0.1:443`（IIS 站点有两个 https 绑定）、`0.0.0.0:444`。
只改 `Enable-ExchangeCertificate -Services IIS` 不动 444 ⇒ 前端转发仍 503。

★ **本环境为什么一直"看起来能用"**：取证探针都是 Python + `verify=False`（V-1708），跳过了主机名校验，
所以 MIME 一直读得到、503 一直没人发现；直到从 EAC 侧才暴露。







---

## §13.10 钓鱼邮件应急响应 · 能力账本（Exchange 2019 单机实测）

> **为什么要这张表**：散在 §13.9 各小节里的判据是"知识点"，现场要的是"**我现在能做哪一步、哪一步做不了**"。
> 下表按应急流程排，每一步都标**实测状态**与判据号；★ = 本环境实测可用，✗ = 实测不可用。

| 阶段 | 动作 | 命令 / 通道 | 实测 | 判据 |
|:--|:--|:--|:--|:--|
| 发现 | 拿到邮件样本（含完整 MIME） | EWS 444 `GetItem` + `IncludeMimeContent` | ★ 可用 | V-1685 / V-1709 |
| 分析 | 发件人真实性（SPF / 发件人 ID / SCL） | 邮件头 `Received-SPF` + `X-MS-Exchange-Organization-Antispam-Report` | ★ **部分可用**（无 `Authentication-Results`、无 DKIM/DMARC） | V-1702 |
| 分析 | 邮件内容（URL / 附件 / 二维码） | EWS 直读 MIME | ★ 可用 | V-1685 / V-1686 |
| 分析 | 投递链路与事件链 | MTL 两族（`MSGTRK` + `MSGTRKMD`） | ★ 可用 | V-1693 |
| **遏制** | **谁收到了（影响面）** | `Get-MessageTrackingLog -EventId DELIVER` 按主题/MessageId 汇总 | ★ **可用**（本轮 3 封全部列出收件人 + MessageId） | **V-1713** |
| **遏制** | **阻断同批次后续投递** | `New-TransportRule -SubjectContainsWords … -RejectMessageEnhancedStatusCode 5.7.1` | ★ 可用 | V-1694 |
| **遏制** | **清除已投递到邮箱的钓鱼邮件** | `Search-Mailbox -DeleteContent` | ★ **命令在、权限在，但 `-LogOnly` 演练 5 分钟未返回**（见 V-1712） | **V-1711 / V-1712** |
| 遏制 | 合规搜索 + 清除 | `New-ComplianceSearch` / `New-ComplianceSearchAction -Purge` | ✗ **不可用**（`NullReferenceException` + TLS 失败） | V-1697 |
| 遏制 | 隔离区释放 / 删除 | `Get-QuarantineMessage` / EAC 隔离区页 | ✗ 命令行**缺 Hygiene 程序集**；EAC 页面（TLS 修好后可开）**未验证隔离区模块** | V-1696 |
| 排查 | 受害者邮箱被留后门（收件规则 / 转发） | `Get-InboxRule` + `ForwardingSMTPAddress` / `DeliverToMailboxAndForward` | ★ 可用（本轮基线：0 条规则、无转发） | **V-1713** |
| 排查 | 垃圾邮件配置被改 | `Get-MailboxJunkEmailConfiguration` | ★ 可用（`Enabled=True`、`TrustedListsOnly=False`） | **V-1713** |
| 排查 | 管理员操作审计 | `Get-AdminAuditLogConfig` / `Search-AdminAuditLog` | ★ 可用（`AdminAuditLogEnabled=True`） | **V-1713** |
| 排查 | 认证失败（口令喷洒/爆破） | Security `4625` 按 `SubStatus` 分组 | ★ 可用 | V-1699 |
| 溯源 | 攻击者从哪进来 | 4625 + MTL `RECEIVE` 的 `ProxiedClientIPAddress` + AD 登录 | ★ 部分可用 | V-1689 / V-1699 |
| 加固 | 临时禁用 OWA/EWS | `Set-CASMailbox -OWAEnabled/-EwsEnabled` | ★ 可用（**回滚只能回 `$true`**） | V-1698 |

★★ **最该记住的一条（V-1711 假零）**：`Search-Mailbox` 的命中**极度依赖查询语法**——
`Subject:"P161"` 与 `Subject:P161` 都返回 **0**，而**裸词 `P161`** 返回 **3**（EWS 侧已知真值就是 3 封）。
⇒ **「搜不到」绝不能写成「没有投递」**；返回 0 时必须换裸关键词 / 完整主题重搜，或用 MTL、EWS 交叉验证。

★★ **V-1712 时间预期**：`Search-Mailbox -DeleteContent -LogOnly` 在这台单机（邮箱 234 项）上
**5 分钟未返回、`-LogPath` 目录无任何文件产出**，且**未删除任何邮件**（演练后核对 3 封仍在、条目数 234 不变）。
⇒ 现场要把"清除"当**分钟级以上的异步任务**规划，不要同步等待；`-LogOnly` 也不保证快速出日志。


---

### 13.10.1 ★★★★ 能力账本的三条补充实测（判据 V-1714 / V-1715 / V-1716）

**① 真删比"演练"快得多（V-1714）**：`Search-Mailbox -SearchQuery 'P161' -DeleteContent -Force`
删掉 3 封 / 23.94 KB，**耗时 679 毫秒**；而上一轮 `-LogOnly`（同一邮箱、同一查询）**300 秒未返回**。
删后 `Search-Mailbox -EstimateResultOnly` → **0**、邮箱条目 **234 → 231**、EWS 直读复核 **0 封**。
⇒ **不要拿 `-LogOnly` 当"先小试一把"的默认动作** —— 它可能比真删慢两个数量级；
要评估影响面**先用 `-EstimateResultOnly`**（秒级返回条数与体积），再决定是否真删。

**② "谁点了链接"在 Exchange 本地**答不了**（V-1715）** —— 三条独立证据：

| 证据 | 实测 |
|:--|:--|
| 链接点击的路径 | 浏览器**直连目标站点**，不经 Exchange ⇒ Exchange 侧**零留痕** |
| 邮箱审计可配项 | `AuditOwner` 默认只有 `UpdateFolderPermissions / UpdateInboxRules / UpdateCalendarDelegation`；`AuditAdmin` 只有 `Update / Move / MoveToDeletedItems / SoftDelete / HardDelete / FolderBind / SendAs / SendOnBehalf / Create / …` —— **没有 Read / Open / View**（且本例 `AuditEnabled=False`） |
| 日志粒度 | IIS 日志最近 3000 行里 `ItemId / EwsId / ChangeKey` 命中 **0**；只有路径级（`/owa/` 51 条、`/OWA/auth.owa`），**无法关联到某一封邮件** |

⇒ 报告口径：Exchange 侧能证明的只有「**某邮箱在某时段有 OWA/MAPI 活动**」（`HttpProxy\Owa` 含 `ClientIpAddress`/`UserAgent`）
和「**某封邮件被移动/删除/规则被改**」（需先开邮箱审计）。
要回答"谁点了链接"，必须靠**外部**证据：邮件网关的 Safe Links / DNS / 代理 / 终端 EDR / 浏览器历史。

**③ EAC 页面恢复可用（V-1716）**：证书换成带 SAN 之后，`GET /ecp/` 从 **503** 变 **200**、`<title>=Exchange Admin Center`。
但**隔离区模块本身没验证成**：EAC 是 SPA，数据靠前端 JS 调后端 service，
`/ecp/DDI/DDIService.svc`（含 `?schema=Quarantine`）返回 **404**、`/ecp/Quarantine/` 返回 **200 但 0 字节** ——
**HTTP 侧探测不足以判定**"隔离区页面有没有数据"。而命令行那条已确认不可用（缺 Hygiene，V-1696），
EAC 隔离区后端大概率走同一套 cmdlet ⇒ **倾向不可用，但未确证**（需浏览器实点，登记为待办）。


---


**③' 浏览器实点（P167 收口 · V-1717）**：用真实 Edge 登录 EAC 后逐步点过：

| 观察 | 结果 |
|:--|:--|
| EAC 首页 | **正常**，左侧导航齐全（收件人/权限/合规性管理/组织/保护/邮件流/移动/公用文件夹/服务器/混合） |
| 「收件人 → 邮箱」 | **有数据**（`Administrator`、`user1` 两行，含邮箱类型与地址） |
| 「保护」展开后 | **只有「恶意软件筛选器」一个节点** —— **没有「隔离区」** |
| 恶意软件筛选器页 | **有数据**（`Default` 策略 + 右侧详情面板） |
| 每次切页 | 弹「错误：无法完成您的请求。请几分钟后重试。」 |

服务端日志对应：`/ecp/DDI/DDIService.svc/GetObject` **500**（同一时段 8 次）、
`/ecp/Reporting/Quarantine/` **404**、`/ecp/DDI/DDIService.svc` **404**（最后两条是本包探测过的路径，本就不存在）。

⇒ **结论（V-1717）**：**隔离区在 EAC 里没有入口**，不是"页面打不开"。
EAC 只会渲染"后台 cmdlet 能用"的节点 —— 隔离区节点缺失，与命令行 `Get-QuarantineMessage`
缺 Hygiene 程序集（V-1696）**同源**。⇒ **隔离区的两条通道（命令行 / EAC）都确认不可用。**

★ 判据：判断"EAC 某功能能不能用"，**不要只看首页能否打开**，要看「该功能所属分组下的节点清单」；
节点缺失 = 后端 cmdlet 不可用，比页面报错更确定。
★ 附带现象：EAC 切页弹的通用错误对应 `DDIService/GetObject` **500**，与"页面不可用"是两件事，别混为一谈。


---

## §14 DNS 层真实核验判据（T2-07 实测）

> **范围**：SPF / DKIM / DMARC / PTR-FCrDNS，dnspython 2.8.0 + pyspf 2.0.14 + dkimpy 1.1.8。
> **全部查询均为公开 DNS 只读（TXT / A / MX / PTR）**，不发信、不连接第三方 SMTP。
> **未实测边界见 §12。**

### 14.1 SPF

#### 14.1.1 `redirect=` 与 `include=` 是两套机制，只认 `include` 会漏

`gmail.com` 用的是 **`redirect=_spf.google.com`**（没有 `include`）。
⇒ **只按 `include:` 解析 SPF 链的脚本，会把 gmail.com 判成「没有可展开的授权链」**。

#### 14.1.2 include 链深度可以逼近 RFC 7208 的 10 次上限

实测展开 `qq.com`：`spf.mail.qq.com` → `qq-a/-b/-c` + `biz-a/b/c/d` = **8 层 include**。
⇒ RFC 7208 规定 SPF 求值最多 10 次 DNS 查询；**超过即 permerror** —— 真实大厂已用到 8，**余量只有 2**。

#### 14.1.3 ★★ 「SPF 没过」不等于 `fail` —— 六种终态必须分开

| 终态 | 含义 | 安全结论 |
|---|---|---|
| `pass` | 明确授权 | 正常 |
| `fail` | 明确未授权 | **强 IOC** |
| `softfail` | 弱拒绝 | 弱信号（很多大厂故意用） |
| `temperror` | DNS 暂时故障 | **不是安全结论** |
| `permerror` | 记录格式错误 | 配置问题 |
| `none` | 该域根本没发 SPF | 无策略 |

**把 `temperror` 当 `fail` 上报，等于把一次 DNS 抖动报成一次伪造。**

#### 14.1.4 ★★ 不能只认 SPF 评估器的「结果字符串」

pyspf 2.0.14 **两套结果词汇并存**：`spf.check()` 对 permerror 返回非标准值 **`unknown`**（code=550 才一致）。

⇒ **判据**：判断 SPF 结论**要同时看 result 与 SMTP code**（或直接按 code 判），**只认字符串会在 permerror 上得到 `unknown` 这个非标准值**。

### 14.2 DMARC

#### 14.2.1 子域策略 `sp=` 可能与主域完全不同

`gmail.com`：主域 `p=none`（宽松）而 **`sp=quarantine`（子域更严）**；`outlook.com` 同。
⇒ **只看主域 `p=` 会得出错误的处置口径** —— 攻击者用子域伪造时，实际适用的是 `sp=`。

#### 14.2.2 DMARC 与 SPF 相互独立

`microsoft.com`：**有 DMARC `p=reject`，但完全没有 SPF 记录**；`163.com`：有 SPF `-all` 但 DMARC `p=none`。
⇒ **不能用「有没有 SPF」推断「有没有 DMARC」**，反之亦然。

### 14.3 DKIM

#### 14.3.1 ★★ selector 猜不到 —— DNS 侧没有枚举接口

对两个大厂各试 10 个常见 selector：gmail **1 个命中** / outlook **0 个命中**。
⇒ **DKIM selector 只能从邮件头 `DKIM-Signature` 的 `s=` 标签取**；靠猜命中率极低。
⇒ **猜错 selector 必然验不过，那是方法错，不是伪造证据**。

#### 14.3.2 DNS 里的 `p=` 就是 PEM 正文本身，别再编码一次

| DNS 里的 `p=` 取值 | 长度 | 验签结果 |
|---|---|---|
| PEM 正文（正确） | 392 | ✅ **PASS** |
| 把 PEM 正文**又 base64 编一次**（错误） | 524 | ❌ FAIL |

**成对声明里的「阳性对照」必须先证明它「该通过时能通过」**（① 必须 PASS），否则 ② 的 FAIL 毫无证明力。

### 14.4 PTR / FCrDNS

#### 14.4.1 ★★ FCrDNS 不一致 / 无 PTR 是「弱信号」，不能单独定罪

两条来自**真实大厂**的反证：
1. **Google 自己的 MX 就出现了 FCrDNS 不一致** —— 同一 MX 名对应多个 IP，而 PTR 名只回指其中一个。
2. **腾讯 `mx1.qq.com` 的 IP 根本没有 PTR**。

⇒ 若把「PTR 与 HELO 不一致」或「无 PTR」当强 IOC，**会把 Google 和腾讯的正常 MX 判成恶意**。
⇒ 正确口径：**FCrDNS 只作加权信号**（结合 SPF 结果、Received 链时序、历史基线），**不作单独判据**。

---

## §14bis ★★★ BEC 商务邮件欺诈（✅ 已实测 2026-09-26 · T2-08）

> **实测**：4 类 BEC 样本（近似域 / 显示名欺骗 / **账号被盗** / 供应商欺诈）+ 3 个正常对照，
> 用结构化判据脚本量化。**纯离线、不发信**。

### 14bis.1 ★★★ 实测证实：**七条一致性判据对 BEC 召回 = 0/4（0%）**

| 样本 | 认证结果异常 | DMARC 对齐 | 身份一致 | 客户端痕迹 | 旧判据能否检出 |
|---|---|---|---|---|---|
| B1 近似域型 | 正常 | 对齐 | 一致 | 无 | ❌ **漏报** |
| B2 显示名欺骗型 | 正常 | 对齐 | 一致 | 无 | ❌ **漏报** |
| B3 **账号被盗型** | 正常 | 对齐 | 一致 | 无 | ❌ **漏报** |
| B4 供应商欺诈型 | 正常 | 对齐 | 一致 | 无 | ❌ **漏报** |

⇒ ★★★ **原 §12 的「BEC 可能让判据全失效」由推理升为实测**。
**机理**：旧判据锚在「**声明与实际的差异**」；BEC 攻击者**用自己合法注册的域发信**
⇒ **声明与实际一致** ⇒ **没有可比对的矛盾**。账号被盗型更极端 —— **连域都是真的**。

### 14bis.2 ★★★ BEC 专用判据（7 条，语义 / 业务上下文层）

| # | 判据 | 实现要点 |
|---|---|---|
| **B-1** | **域名近似** | 与**已建立的联系人域**比：编辑距离 ≤2 或同形字归一后 ≤2 |
| **B-2** | **显示名 ≠ 地址** | 显示名含 `@`；或含职称/人名但地址域不在基线 |
| **B-3** | **`Reply-To` 异域** | `Reply-To` 域 ≠ `From` 域 |
| **B-4** | **首次接触** | 发件地址在通信基线中**计数为 0** |
| **B-5** | **异常动作 / 施压关键词** | ★ **只算动作与施压词**（wire / remit / bank account / iban / urgent / confidential / 改收款 / 保密），**剔除 `payment`/`invoice` 等通用业务词** |
| **B-6** | **非工作时段** | 22:00–06:00（简化；真实需时区/节假日/发件人习惯） |
| **B-7** | ★★ **「认证全过 + 语义异常」组合** | `SPF∧DKIM∧DMARC 全 pass` **且** B-1~B-6 任一命中 |

**逐样本实测**：

| 样本 | B-1 | B-2 | B-3 | B-4 | B-5 | B-6 | **B-7** | 命中数 |
|---|---|---|---|---|---|---|---|---|
| **B1 近似域型** | ✅ | ✅ | · | ✅ | ✅ | ✅ | ✅ | **6** |
| **B2 显示名欺骗型** | · | ✅ | · | ✅ | ✅ | ✅ | ✅ | **5** |
| **B3 账号被盗型** | · | · | · | · | ✅ | ✅ | ✅ | **3** |
| **B4 供应商欺诈型** | · | ✅ | · | ✅ | ✅ | ✅ | ✅ | **5** |
| N1/N2/N3 正常对照 | · | · | · | · | · | · | · | **0/0/0** |

⇒ **成对声明**：**召回 BEC 4/4** ✓ / **误报 正常对照 0/3** ✓
⇒ ★★ **B-7 是把「技术层无异常」这一事实本身变成信号**，这是 BEC 场景的正确用法。

### 14bis.3 ★ 账号被盗型 BEC：**只剩 3 条判据，技术层完全无信号**

| 判据 | B3 是否命中 | 原因 |
|---|---|---|
| B-1/B-2/B-3/B-4 | ❌ | **域、显示名、Reply-To、历史全正常** |
| B-5 金融关键词 | ✅ | `beneficiary` / `iban` / `bank details` |
| B-6 非工作时段 | ✅ | 01:27 |
| B-7 组合 | ✅ | 认证全过 + 语义异常 |

⇒ ★★ 该类的正确处置是**回访确认**（业务层动作），**不是**技术检测。

### 14bis.4 已如实标注的边界

- ★ **词序重排类域名变形**（`supp1ier-acme.com` vs `acme-supplier.com`）**未被 B-1 命中**
  ⇒ 需「词级集合相似度」判据（**未实现**）。
- ★ **真实通信基线**未实测（本项用手工构造的模拟基线）。
- **B-5 词表**仅 3 个对照样本 ⇒ 真实环境误报率**未测**。
- **多语言 BEC** 未实测；~~**OAuth 授权型钓鱼**、**真实收信验证** 均**未实测**~~ ⇒ ✅
  **两者均已实测（订正）**：OAuth 见 V-1101~V-1105（Keycloak 26.8.1）；真实收信见 **V-374**
  （imaplib 六层取证闭环，4 封实测 · 六个搭建根因）。

★ **本轮三处脚本缺陷（已修正，如实记录）**：
① **DMARC 判据语义反转**（把「对齐」当检出）⇒ 首轮得出「旧判据 100% 检出」的**反向结论**；
② **B-1 基线缺「被冒充的目标域」** ⇒ 判据静默全漏；
③ **B-5 词表含通用词** ⇒ 误报正常发票邮件。
⇒ ★ 教训：**判据的「方向」比「能不能算出来」更容易错**；**关键词表必须区分「业务常用词」与「异常动作词」**。

---

## §15 与既有能力的衔接

- **样本侧**：附件需深度分析走 `malware-handoff.md` 转交样本分析方。
- **主机侧**：以附件哈希 / 恶意域名 / IP 为锚点检索，走 `linux-ir-checklist.md` 或 `windows-persistence-triage.md`。
- **网络侧**：恶意域名与 IP 的流量关联走 `network-forensics.md`。
- **Web 侧**：钓鱼站点若落地 WebShell 走 `web-security-forensics.md`。
- **边界总表**：本域之外的未覆盖能力见 `references/capability-boundaries.md`。


---

## 14ter ★★★ 多语言 BEC + B-5 词表真实误报率（✅ 已实测 2026-10-11 · T280）

> 本节补 §14bis.4 的两处缺口：① 「多语言 BEC 未实测」② 「B-5 词表仅 3 个对照样本 ⇒ 真实误报率未测」
> 环境：Ubuntu 22.04.5 LTS（`ubuntu-vm2`）· Python 3.10.12 · **纯离线零前置**

### 14ter.1 语料规模（★ 阴性组刻意含通用业务词）

| 组 | 条数 | 覆盖语种 |
|---|---|---|
| **BEC 阳性** | **11** | **zh / en / ja / ru / ar / de / fr / es**（8 语种）|
| **正常对照** | **10** | 同上 8 语种 |

★ 阴性组**刻意包含通用业务词**（`invoice` / `payment` / `发票` / `付款` / `請求書` /
`счет` / `فاتورة` / `Rechnung` / `Facture` / `Factura`）——
**这才是真实误报率的来源**；若阴性组只用「明显正常」的文本，B-5 的设计就无从检验。

### 14ter.2 ★★ 成对结果

| 指标 | 结果 |
|---|---|
| **召回（B-7 命中 BEC）** | **11 / 11 = 100.0%** ✓ |
| **逐语种召回** | zh 3/3 · en 2/2 · ja 1/1 · ru 1/1 · ar 1/1 · de 1/1 · fr 1/1 · es 1/1 ⇒ **8 语种全通过** |
| **误报（B-7 命中正常邮件）** | ★★ **7 / 10 = 70.0%** |
| **B-5 单独误报** | **0 / 10 = 0.0%** ✓ |
| **B-5 词表语种缺口** | **无**（8 语种全覆盖） |

⇒ ★★ **B-5 词表「剔除通用业务词」的设计被实测确认有效**（正常邮件全含通用词，B-5 却 0 误报）。

### 14ter.3 ★★★ 本轮最重要的发现：**B-4「首次接触」是误报的主要来源**

7/10 正常邮件被 B-7 误判，**逐条追溯，全部由 B-4 引起**：

| 正常样本 | 发件人 | B-4 | B-7 |
|---|---|---|---|
| en 正常发票 | `billing@acme.com` | **Y** | **Y** |
| ja 正常請求書 | `keiri@acme-supplier.com` | **Y** | **Y** |
| ru 正常счет | `director@acme-supplier.com` | **Y** | **Y** |
| ar 正常فاتورة | `finance@acme-supplier.com` | **Y** | **Y** |
| de / fr / es 同理 | — | **Y** | **Y** |

**根因**：通信基线只放了 4 个地址（`john@` / `finance@partner-bank.com` / `ops@` / `sales@`）
⇒ 正常邮件的发件人**必然不在基线里** ⇒ B-4 必然命中。

⇒ ★★★ **这不是 B-4 判据本身错，是「基线覆盖面不足」**。
§14bis.4 已标注「★ 真实通信基线未实测」—— **本节把该缺口量化了**：

### 14ter.4 ★★★ 三条可外推结论

1. **★ B-4 的正确性完全依赖通信基线的质量。**
   基线不全时，它会把「**所有新出现的正常发件人**」判成首次接触
   ⇒ 实测误报率可达 **70%**。
2. **★ B-7 组合判据不降低 B-4 的误报，反而放大。**
   B-7 的定义是「`认证全过` ∧（B-1~B-6 **任一**命中）」⇒ **B-4 一旦命中，B-7 必然也命中**。
   ⇒ ★ B-4 是 B-7 场景下的**最大误报放大器**。
3. **★ 生产落地前置条件**：B-4 必须先跑**足够长的历史通信统计**
   （建议 **≥30 天且覆盖各业务线/各发件域**）；
   ★ **基线不足时宁可不用 B-4** —— 只用 B-1 / B-2 / B-3 / B-5 / B-6，
   召回损失有限（B-4 只在「账号被盗型」之外的类型贡献），而误报代价极高。

### 14ter.5 ★ B-5 词表逐语种覆盖度（实测命中强词数）

| 语种 | 命中强词数 | 示例 |
|---|---|---|
| en | **6** | `between us` / `confidential` / `keep this secret` / `new bank account` |
| zh | **5** | `保密` / `切勿外传` / `尽快` / `电汇` |
| ru | 4 | `срочно` / `конфиденциально` / `новый счет` / `перевод` |
| ja | 3 | `至急` / `秘匿` / `振込` |
| ar | 3 | `عاجل` / `سري` / `تحويل` |
| fr | 2 | `urgent` / `立即` |
| es | 2 | `urgent` / `urgente` |
| **de** | **1** | `dringend` |

★ **de / fr / es 命中数明显偏低（1~2）** ⇒ 词表在这三个语种上**样本量不足**，
是下一步要补的（当前只覆盖「施压」类词，未覆盖「改账户/保密」的德法西表达）。

### 14ter.6 已如实标注的边界

- ★ **通信基线仍是手写模拟**（4 个地址）⇒ 真实环境的 B-4 误报率**可能更高也可能更低**，
  取决于真实历史的覆盖度；**本节测的是「基线不全时的上界」**。
- ★ `de / fr / es` 的 B-5 词表**样本量不足**（见 14ter.5）。
- ~~★ **真实收信链路仍未实测**（需 VM2 Postfix/Dovecot + VM1 Outlook）~~ → ★ **2026-10-15 订正：已闭环** —— **V-374**（真实收信六层链路）+ **V-370**（邮件服务器 syslog 双落点 / 网关前置）+ **V-382**（`rawlog_dir` 负面结论），见 `capability-boundaries.md` **表 C6**；**§14bis 的其余边界（通信基线手写模拟 / B-5 词表样本量 / 词序重排）不变**。
- ★ **词序重排类域名变形仍未被 B-1 命中**（§14bis.4 旧结论不变）。

## 14quater ★★★ 二维码解码鲁棒性：三库对照 + 变体召回矩阵（✅ 已实测 2026-10-11 · T280）

> **本节补 §8.1 的三处未覆盖**：① 未与 pyzbar/zxing 对照 ② 未测变体降级 ③ 未测 PDF 内嵌。
> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · OpenCV 4.5.4 / Pillow 9.0.1 / pyzbar 0.1.9 / zbarimg 0.23.92。

### 14quater.1 ★★★ 判别器：OpenCV 版本差异是**静默**失效，不是报错

| 解码路径 | 实测结果 | 说明 |
| --- | --- | --- |
| `cv2.QRCodeDetector().detectAndDecode()` | ❌ **0/19 = 0.0%** | 打印 `Library QUIRC is not linked`，**返回空串**，不抛异常 |
| `cv2.wechat_qrcode_WeChatQRCode()` | ✅ **13/19 = 68.4%** | 另一条算法路径，最高召回 |
| `pyzbar` 0.1.9 | ✅ **11/19 = 57.9%** | |
| `zbarimg` CLI 0.23.92 | ✅ **11/19 = 57.9%** | |

★★ **关键**：§8.1 用的是 **OpenCV 5.0.0**（带 QUIRC），本轮是 **Ubuntu 自带 4.5.4**（未链接）。
⇒ **§8.1 的召回结论不能直接迁移到 Ubuntu 的 OpenCV 4.5.4**。
⇒ ★ **运维纪律：`detectAndDecode` 返回空**既可能是「图里没 QR」也可能是「库不可用」，
**必须先跑一张已知可解的基线图做阳性对照**，否则会把「工具坏了」读成「无二维码」。

### 14quater.2 ★★ 变体召回矩阵（19 张阳性变体 × 4 路径）

| 变体类 | 文件 | OcvWechat | pyzbar | zbarimg |
| --- | --- | --- | --- | --- |
| 基线 | `00_baseline` | HIT | HIT | HIT |
| 小尺寸 | `10_small_scale4` | HIT | HIT | HIT |
| 模糊 | `11_blur_1.2` / `12_blur_2.5` | HIT | HIT | HIT |
| 降采样 | `13_downsample_96` | HIT | HIT | HIT |
| JPEG 压缩 | `14_jpeg_q10` / `15_jpeg_q5` | HIT | HIT | HIT |
| **彩色前景** | `30_red` / `31_blue` | HIT | HIT | HIT |
| **彩色背景** | `32_bg_cream` | HIT | HIT | HIT |
| **反色（!!）** | `33_inverted` / `34_inverted_green` | **HIT** | **MISS** | **MISS** |
| 中心 logo 10% | `40_logo_10pct` | HIT | HIT | HIT |
| **中心 logo 20%** | `41_logo_20pct` | **MISS** | MISS | MISS |
| **中心 logo 30%** | `42_logo_30pct` | **MISS** | MISS | MISS |
| **散乱分片** | `20_fragment_2x2` / `3x3` / `4x4` / `23_scattered` | MISS | MISS | MISS |
| 阴性组（4 张） | `90_noise` / `91_blank` / `92_gradient` / `93_blanked` | ✅ **0/4 误报** | ✅ 0/4 | ✅ 0/4 |

★★ **三处硬阈值（可直接写进检测规则）**：
1. **反色 QR 只有 `wechat_qrcode` 能解**（独占 2 例）⇒ **反色变体是唯一能区分三条路径的场景**，
   单路径部署必然漏检。**反色是低成本高规避手法**（`convert -negate` 即可）。
2. **中心 logo 覆盖率阈值落在 10%~20% 之间** —— 10% 全路径可解，20% 全路径失败。
   ⇒ 检测侧不必解码，**统计中心区域非码字像素占比**即可预警。
3. **散乱分片四类全部解不出**，但见 14quater.3 —— **这是构造缺陷不是能力边界**。

### 14quater.3 ★★★ 判据自身缺陷的分离（★ 本轮方法论重点）

首轮「散乱分片 4/4 全 0 召回」若直接写进包内，就是**把构造缺陷当成攻击者能力边界**。
复核实验（`_t280_frag_recheck.sh`）：

| 构造 | 是否破坏 finder pattern | 解码结果 |
| --- | --- | --- |
| 切块后**原位重排**（2x2 / 3x3 / 4x4） | 否 | ✅ **三路全 HIT** |
| 切块后**散乱排列**（首轮做法） | 是（三个定位图形相对位置全乱） | ❌ 全 MISS |

★ **判别器 = 切块重排后与原图逐像素比对**：`k=2/3/4` 均 `逐像素相同=True`
⇒ **证明「切块」这个操作本身不损伤信息**，信息损伤来自「散乱排列」。
⇒ **正确结论**：分片 QR **只有在被正确拼回后才能解码**；取证侧遇到散块图
**应触发「人工比对/重组」流程，不能因自动解码失败就排除威胁**。

★★ 同源教训（与 eBPF 的「verifier 不验语义」同族）：
**判据的 0 结果必须先区分「对象真不具备该性质」与「我的构造破坏了对象」。**

### 14quater.4 ★★ PDF 内嵌 QR（走真实提取路径）

构造 4 份 PDF（reportlab 3.6.8）内嵌不同质量 QR，走 **真实链路** `pdftoppm → 图像 → 解码`：

| PDF | OpenCV | pyzbar |
| --- | --- | --- |
| `pdf_baseline.pdf` | MISS | ✅ **HIT** |
| `pdf_lowqual.pdf`（降采样） | MISS | ✅ **HIT** |
| `pdf_colored.pdf` | MISS | ✅ **HIT** |
| `pdf_blur.pdf` | MISS | ✅ **HIT** |

★★ **PDF 内嵌 QR 对码质量不敏感**（四种质量全部解出）⇒
**「低质量/模糊/彩色」这类规避手段在 PDF 场景下无效** ——
**PDF 里的 QR 是矢量或高分辨率位图，缩放不损失采样点**。
⇒ **PDF 内嵌 QR 应作为高置信度判据**（只要有，几乎必为恶意钓鱼入口）。

★ 附带发现：`pdfimages` 可直接抽出 PDF 内嵌位图，比 `pdftoppm` 转整页更快且无损，
**PDF 内嵌 QR 的首选提取方式应是 `pdfimages -all`，`pdftoppm` 作为兜底**。

### 14quater.5 ★★ 三库一致性：无一条「独占命中」= 无免费午餐

| 路径 | 独占命中 | 漏掉的阳性 |
| --- | --- | --- |
| OpenCV `detectAndDecode` | 0 | **全部 19 例** |
| OcvWechat | **2**（反色 ×2） | logo20/30、分片 ×4 |
| pyzbar | 0 | 反色 ×2、logo20/30、分片 ×4 |
| zbarimg | 0 | 同上 |

⇒ **三条可用路径无一能覆盖全部变体** ⇒ **生产部署必须多路径并用 + 失败转人工**，
单库部署在反色场景下必然漏检，在 logo 场景下必然漏检。

## 14quin ★★★ B-4 基线覆盖率 → 误报率曲线（✅ 已实测 2026-10-11 · T281）

> **本节量化 §14ter.3 的那个「70% 误报」**。§14ter.6 已标注「本节测的是『基线不全时的**上界**』」
> —— 本节把「上界」变成**一条可算的曲线** f(基线覆盖率)，并回答生产问题：
> Q1 覆盖率要到多少误报才达标？Q2 B-4 值不值得？
> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · 5.15.0-119 · 固定随机种子 20261011（可复现）

### 14quin.1 实验设计（★ 单一变量 + 成对 + 恒真排除）

- **语料**：8 语种 BEC 阳性 + 8 语种正常阴性，**每条判据逐档完全相同**，只有基线内容变
- **真实感通信群体**：120 个正常发件人（跨 5 个业务域），**权重按幂律分布**
  （少数高频发件人贡献大部分邮件）⇒ 复现真实企业中「大部分邮件来自少数地址」的结构
- **正常邮件流**：2000 封（按权重抽样），逐档统计误报
- **基线覆盖率梯度** cov ∈ {0, 0.2, 0.4, 0.6, 0.75, 0.9, 0.95, 1.0}
  （基线 = 历史见过的发件人前 cov 比例，**按权重降序**，即真实历史统计的自然形态）
- ★ **恒真排除**：B-1 / B-5 / B-6 的误报数**在各档必须恒定**，若变则归因无效

### 14quin.2 ★★★ 误报率曲线（实测数据）

| 基线覆盖率 | 基线条数 | BEC 召回 | 正常误报 | **其中 B-4 贡献** |
| --- | --- | --- | --- | --- |
| 0% | 0 | 100% | **100.0%** | **100.0%** |
| 20% | 24 | 100% | 54.6% | 48.0% |
| 40% | 48 | 100% | 39.1% | 30.2% |
| 60% | 72 | 100% | 28.9% | 18.2% |
| 75% | 90 | 100% | 22.5% | 11.2% |
| 90% | 108 | 100% | 17.1% | 5.1% |
| 95% | 114 | 100% | 14.7% | 2.4% |
| **100%** | 120 | 100% | **12.5%** | **0.0%** |

★★ **核心读法**：
1. **B-4 的误报贡献随覆盖率单调收敛到 0**（100% → 0%）⇒ **B-4 的误报完全由基线覆盖度解释**，
   不是判据本身错 —— 这正面回答了 §14ter.3 的「不是判据错，是基线不全」。
2. ★★ **但 B-4 的误报衰减极慢**：覆盖率要到 90% 才降到 5.1%，到 100% 才归零。
   ⇒ **误报≤10%/≤5%/≤1% 三档目标在本实验范围内全部未达标**（cov=1.0 时仍有 12.5%，
   但那 12.5% 已归因于 B-5 词表污染，见 14quin.4，非 B-4）。
3. ⇒ **B-4 的实用区间极窄**：只在「基线覆盖接近完全」时才安全，而真实企业很难达到。

### 14quin.3 ★★★ B-4 对 BEC 召回的边际贡献：**零**

- cov=1.0 时，**含 B-4 召回 8/8 = 100%**，**去 B-4 召回 8/8 = 100%**
- ⇒ **召回损失 = 0 个百分点**；**无任何一个语种是「仅靠 B-4 命中」**
- ⇒ ★★ **B-4 在本实验语料下贡献 100% 误报、贡献 0% 召回**

★★ **为什么召回没掉**：BEC 样本的**攻击者发件地址本来就不在正常基线里**（`evil-*.example`），
所以 B-4 对 BEC 天然「常命中」；但 B-1/B-5/B-6 也都命中了 BEC（实测每语种命中 3~7 个强词），
⇒ **B-4 是冗余的**。这与 §14ter.4「B-4 只在『账号被盗型』之外贡献、召回损失有限」的判断**方向一致**，
本节用曲线把它**量化到了「本语料下完全为零边际召回」**。

### 14quin.4 ★★★ 12.5% 残留误报的真因：**B-5 词表混入通用词**（不是 B-4）

cov=1.0 时 B-4 已零命中，可误报仍 12.5%（250/2000）。恒真排除锁定 **B-5 命中 250 次**
（B-1/B-6 恒为 0）⇒ 定位到 **ja 正常语料**（250 = 2000×1/8 = ja 语料条数）。

**判别实验（双向对照，缺一不可）**：
- 方向①：剔除日语词表里的 **「確認」**（= "确认"，通用商务词）后 → **正常误报归零 ✓**
- 方向②：剔除后 **BEC 日语召回仍保住**（仍命中「至急/秘匿/振込」）✓
- ⇒ **双向成立 ⇒「確認」确系误入 B-5 的通用词，不是构造缺陷**

★★ **可外推的检测法 —— 词频比**：统计每个词在 BEC 语料 vs 正常语料的命中占比，
**占比 < 0.6 ⇒ 疑似通用词，应移出判别词表**。实测「確認」命中比 = 0.50（唯一 < 0.6 者），
其余强词均 = 1.00。
⇒ ★ **「剔除通用业务词」虽是 B-5 的设计原则，但逐语种人工把关无法保证覆盖** ——
**必须有「词频比」这类数据化校验兜底**，否则某个语种混进一个通用词就整语种误报。

★★ **两条误报来源必须分开记账**：
- **B-4 误报** = 基线覆盖不足导致（随覆盖率收敛到 0，可通过建基线解决）
- **B-5 误报** = 词表混入通用词导致（**不随覆盖率变化**，须逐词做词频比校验）

### 14quin.5 ★ 生产结论（直接可执行）

1. ★★ **B-4 的正确用法**：
   - 只有在**通信基线覆盖接近完全**时才可单独开启；
   - 本实验证明它对 BEC **零边际召回**，却能贡献 **最高 100% 误报**；
   - ⇒ **默认关闭 B-4**；仅当「已有 ≥90% 覆盖的历史基线」且「仍需捕获账号被盗型 BEC」时谨慎开启。
2. ★ **B-5 上线前必做词频比校验**，剔除命中比 < 0.6 的通用词。
3. ★ **误报归因必须先做恒真排除**（本轮正是靠「B-1/B-6 恒为 0、B-5=250」才锁定污染词），
   否则会误把 B-5 污染当成 B-4 的问题。

### 14quin.6 已如实标注的边界

- ★ 正常语料仍是**合成样本**（真实邮件的通用词分布比本语料更杂）⇒
  B-5 污染在真实环境**可能更严重**（更多通用词混入）。
- ★ 本实验的 BEC 全部为**「不在基线的陌生发件人」**攻击者类型
  （`evil-*.example`）⇒ 未覆盖「账号被盗型」（发件人**在**基线里）⇒
  **B-4 对账号被盗型的召回贡献仍未被本节量化**，那正是 B-4 唯一不可替代的场景。
- ★ 单语种正常样本量仅 1 条/语种 ⇒ 词频比是**方法演示**，真实落地需每语种 ≥50 条正常样本。

## 14sex ★★★「账号被盗型」BEC（A/B 两型）+ B-5 新增词准入三关（✅ 已实测 2026-10-11 · T282）

> **本节收掉两处 §14quin / §14ter 标注的边界**：① 账号被盗型 BEC 未量化
> ② de/fr/es 的 B-5 词表样本量不足。
> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · 5.15.0-119 · 种子 20261011

### 14sex.1 ★★★ 为什么「账号被盗型」必须拆成 A / B 两型

「账号被盗型」这个笼统说法会导出**错误结论**，必须拆开：

| 型 | 定义 | 发件地址 | B-4 | B-1 |
| --- | --- | --- | --- | --- |
| **A 型** | **真实合作方账号被盗** | **在基线里** | **不命中** | 不命中 |
| **B 型** | **同域新注册**地址 | 不在基线 | **命中** | 不命中（同域） |

★ 二者对 B-4 的价值**完全相反**，混在一起测只会得到「B-4 在账号被盗型里有用」的假结论。

### 14sex.2 实测结果：A / B 两型召回都是 100%，但 B-4 都不是必要条件

| 型 | B-1 | B-4 | B-5 | **B-7 召回** | 仅靠 B-4 命中的语种 |
| --- | --- | --- | --- | --- | --- |
| A 型（en/de/fr/es） | False | **False** | True | **4/4 = 100%** | **无** |
| B 型（en/de/fr/es） | False | **True** | True | **4/4 = 100%** | **无** |

★★ **两条结论**：
1. ★★ **A 型（B-4 结构性失效场景）B-7 召回仍 100%** —— 靠 B-5 全覆盖。
   ⇒ **即使完全不用 B-4，账号被盗型也不会漏**。
2. ★★ **B 型虽 B-4 命中，但 B-5 同时命中** ⇒ 同样**无一语种依赖 B-4**。
⇒ ★★★ **B-4 在账号被盗型里同样是冗余判据** —— 这收掉了 §14quin.3
「B-4 唯一不可替代的场景未被量化」的边界：**量化结果是「仍不可替代性不成立」**。

★ **各语种 A 型命中的 B-5 强词**（证明 B-5 覆盖度）：
`en`: urgent, confidential, between us, keep this secret, immediately ·
`de`: dringend, vertraulich, sofort, **neue bankverbindung**, **auf dieses konto**,
**streng vertraulich** · `fr`: urgent, confidentiel, immédiat,
**coordonnées bancaires**, **virement sur ce compte**, **entre nous** ·
`es`: urgent, urgente, confidencial, **nueva cuenta bancaria**, **entre nosotros**
⇒ **加粗的正是本轮新增词** —— 说明新增词在 A 型场景确有实际命中。

### 14sex.3 ★★★ 新增词准入三关（★★ 本节最可复用的产出）

首轮我按 §14ter.5 的缺口补了 **26 个 de/fr/es 词**（「改账户 / 保密 / 施压」三类）。
结果**首轮双向对照抓到真实失败**：

| 词表版本 | 召回（out-of-sample） | **正常误报** |
| --- | --- | --- |
| ① 原词表 | 3/6 = 50% | **0/6 = 0%** |
| ② 补 26 词（含泛词） | 6/6 = **100%** | ★★ **2/6 = 33%** |
| ③ **剔除 2 个泛词后** | **6/6 = 100%** | **0/6 = 0%** |

⇒ ★★ **② 是「用误报换召回」，方向错了**；**③ 召回不掉、误报归零** ⇒ 修正成立。

被剔除的两个泛词：**`bankdaten`**（德「银行数据」）· **`datos bancarios`**（西「银行数据」）
—— ★ **它们在正常业务邮件里同样高频出现**（「请更新您的银行数据」是完全正常的通知）。

⇒ ★★★ **据此定出「新增词准入三关」**（可直接作为词表维护规程）：

| 关 | 判据 | 缺了会怎样 |
| --- | --- | --- |
| **第一关** | **out-of-sample 召回增益**：新词表必须抓住「原词表漏掉的样本」 | ★ **禁止用写词表时的同一批语料验证** —— 同源时必然 100%，增益恒为 0，**等于没做** |
| **第二关** | **out-of-sample 误报不升**：未见过的正常样本上误报须为 0 | 只报召回不报误报 = 用误报换召回（本轮 50%→100% 同时 0%→33%） |
| **第三关** | **词频比 ≥ 0.6**（词在 BEC 侧的出现占比） | ★ **该筛查必须在 out-of-sample 语料上做** —— 在同源语料上做会**全部通过 = 假通过** |

⇒ ★ **三关任一不过即不得入表**。
本轮实测：第二关拦下 2 个泛词，**第三关判定结果与之一致** ⇒ 两关**互为交叉验证**。

### 14sex.4 ★★ 一条更普适的结论

★★★ **「召回提升」本身不是成果，「召回提升且误报不升」才是。**
本轮若只看「召回 50%→100%」就收进包内，会引入 33% 误报 —— 比收益大得多。
⇒ 与 §14quin.4「两类误报必须分开记账」同源：**任何单边指标改善都必须配对报告另一侧**。

★ **本项目已三次踩到这一条**，每次形态不同：

| 轮次 | 单边指标 | 配对后才发现 |
| --- | --- | --- |
| T280（§14ter） | 召回 11/11 = 100% | **误报 7/10 = 70%**（全来自 B-4） |
| T282 首轮（§14sex.3） | 召回 50%→**100%** | **误报 0%→33%**（两个泛词） |
| T279 eBPF（§V-361） | 探针 **ATTACH_OK** ×4 | **参数全是垃圾**（） |

⇒ **三条同源**：都是「技术层指标达标」被误读成「判据有效」。
⇒ ★ **判据报告的最小充分形式 = (召回, 零误报, 单边指标的真实含义)** 三者齐备。
**缺任一项，结论都可能被推翻。**

### 14sex.5 已如实标注的边界

- ★ out-of-sample 语料仍是**合成样本**（每语种 2 条 BEC + 2 条正常）
  ⇒ **通用词污染率可能被低估**（真实业务邮件里「银行数据」类表达更常见）。
- ★ A 型只覆盖「发件地址在基线内」；**若攻击者用已停用/已回收的地址**（不在基线），
  行为退化为 B 型 ⇒ 已在 B 型覆盖。
- ★ 本节未覆盖 B-2 / B-3 / B-6 在账号被盗型下的表现（本轮固定为不命中）。

## 14quin.bis ★★★ zxing 跨引擎对照：四路解码的真实分界（✅ 已实测 2026-10-11 · T286）

> **补 §14quater 的最后一条边界**：此前三条可用路径（`wechat_qrcode` / `pyzbar` / `zbarimg`）
> 实为 **zbar 同一引擎的两个入口**，跨引擎从未对照。
> 本轮加第 4 路 **zxing-cpp 3.1.1**（独立实现）· 环境 `ubuntu-vm2` · 样本 **22 阳性 + 4 阴性**

### 14quin.bis.1 四路召回与零误报（成对）

| 解码路径 | 引擎 | 召回（22 阳性） | 零误报（4 阴性） |
|---|---|---|---|
| `cv2.QRCodeDetector()` | — | ❌ **0/22 = 0.0%** | ✅ 0/4 |
| `cv2.wechat_qrcode` | zbar 系 | ✅ **19/22 = 86.4%** | ✅ 0/4 |
| `pyzbar` 0.1.9 | zbar | ✅ **17/22 = 77.3%** | ✅ 0/4 |
| ★ **`zxing-cpp` 3.1.1** | **zxing（独立实现）** | ✅ **19/22 = 86.4%** | ✅ **0/4** |

⇒ ★★ **跨引擎的召回上界与 zbar 系几乎相同**（19/22 两路持平），
但**两者漏掉的样本完全一致**（见 14quin.bis.3）⇒ **不是「多装一个解码器就更安全」，
而是「换引擎也换不来新覆盖」** —— 瓶颈在 **QR 码字被破坏的程度**，不在解码算法。

### 14quin.bis.2 ★★★ logo 覆盖阈值：精确定位在 **15% ~ 18% 之间**

| logo 覆盖 | OcvWechat | pyzbar | zxingcpp | 三路一致 |
|---|---|---|---|---|
| 10% | HIT | HIT | HIT | ✅ |
| 12% | HIT | HIT | HIT | ✅ |
| **15%** | **HIT** | **HIT** | **HIT** | ✅ |
| **18%** | **-** | **-** | **-** | ✅ |
| 20% | - | - | - | ✅ |
| 30% | - | - | - | ✅ |

⇒ ★★ **阈值落在 15%~18% 之间，且三个引擎（跨两个实现）在 6 个测试点上完全一致**。
⇒ ★ **检测侧可不解码**：统计中心区域非码字像素占比，**≥15% 预警、≥18% 必然不可解**。
⇒ ★ 与 §14quater.2 的「10%~20%」相比，**本轮把区间收窄到 3 个百分点**，
且补上了「跨引擎一致」这个更强的证据。

### 14quin.bis.3 ★ 独占命中矩阵：**四路全为 0**

| 路径 | 独占命中 |
|---|---|
| OpenCV | 0 |
| OcvWechat | 0 |
| pyzbar | 0 |
| ★ zxingcpp | 0 |
| **仅 zxing 能解** | **0** |
| **仅 zbar 能解** | **0** |

⇒ ★★ **推翻 §14quater.2 的一条结论**：该节写「反色 QR 仅 `wechat_qrcode` 能解（独占 2 例）」——
**本轮实测 pyzbar 之外的 `zxingcpp` 同样能解反色** ⇒
**「独占」不是 `wechat` 的专利，而是「反色需要 binarize 前的原色信息」这一类算法能力**，
zbar 的 `pyzbar` 恰好不具备，而 `wechat`（OpenCV 内置）与 `zxingcpp` 都具备。
⇒ ★ **正确表述**：**反色是「部分解码器」的短板，不是某一个库的独门能力**。

### 14quin.bis.4 ★★ 分片构造的修正（★ 修正 §14quater.3 的结论）

| 构造 | 上一轮结论 | 本轮实测 |
|---|---|---|
| 切块后**原位重排**（2x2/3x3/4x4） | 三路全 HIT | ✅ 三路 + zxing **全 HIT** |
| 切块后**「打乱顺序再填回」**（2x2/3x3） | 三路全 MISS | ★ **三路 + zxing 全 HIT** |

⇒ ★★★ **本轮的「打乱」并没有真正破坏信息** ——
因为把块**重新填回网格**时，只要每块的**相对位置关系没变**（第 (r,c) 块仍放在第 r 行第 c 列），
QR 的 finder pattern 空间关系就是完整的。
⇒ ★★ **修正 §14quater.3 的结论**：真正让 QR 不可解的是
**「finder pattern 的相对几何被破坏」**（例如把块真的挪到画布外的位置、
或旋转/镜像其中一块），**不是「块被打乱过」这个动作本身**。
⇒ ★ **判别器不变**：**逐像素比对**原位重排与原图 ⇒ 相同即证明「切块不损伤信息」。

### 14quin.bis.5 ★★ 本轮第三次「先怀疑判据自身」的实例

首轮（T286-C）的样本构造有**两个 bug，导致两处假零**：

| bug | 现象 | 真相 |
|---|---|---|
| `32_colored_bg_cream`：cream 数组由 `np.ones_like*255` 生成后**只改背景通道**，**码字也被覆盖** | 唯一值 `[253]`、黑像素 **0**、四路全 MISS | ★ **图里根本没有 QR** |
| `40_logo_NNpct`：`s = int(w*(pct/100)**0.5)`，456px 图上 10% ⇒ `s=144` ⇒ 直径 288px 白圆 | logo10/20/30 全 MISS | ★ **几乎盖满全图**，接近「码字被彻底破坏」 |

⇒ ★ **正解**：彩色背景**只染白像素**（`mask_white`）；logo 半径按**面积占比**算
`s = w*sqrt(pct/100/π)`。
⇒ ★★★ **并在实验里加了「码字占比自证」闸门**：每个阳性样本的码字占比必须在 5%~70%，
否则直接判「构造坏了」并拒绝入库
⇒ ★ 该闸门**当场抓出 3 处**（含把能解码的 `30_colored_red` 误判为坏 —— 因为码字是红色不是黑色）。

### 14quin.bis.6 ★★ 部署结论（更新 §14quater.5）

| 场景 | 建议 |
|---|---|
| **生产部署** | **zxing-cpp 与 OpenCV-wechat 二选一即可**（召回并列 86.4%）；`pyzbar` 可作第三路冗余（77.3%）|
| ★ **反色样本** | 必须有 **wechat 或 zxingcpp 之一**（pyzbar 会漏）|
| ★ **logo 覆盖** | 3 路都不行 ⇒ **改用「中心像素占比」做预筛，不要指望解码** |
| ★ **`cv2.QRCodeDetector`** | Ubuntu 的 4.5.4 **完全不可用**（0/22）⇒ 部署前必须先跑基线图验证 |

⇒ ★ **「多装一个解码器就更安全」在本场景不成立** —— 四路的漏报集合完全重合，
**真正的增益来自「失败转人工」，不是来自更多解码器**。

## 14quin-ter ★★★ 邮件服务器侧六项判据：Postfix/Dovecot 实测（✅ 已实测 2026-10-11 · T292~T296）

> 环境：`ubuntu-vm2` · Ubuntu 22.04.5 · **Postfix 3.6.4** · Dovecot · rsyslog
> 装载：25/110/143/993 全部监听（IPv4+IPv6）；**L5 验收 = swaks 真投递返回 `250 2.1.0 Ok`**

### 14quin-ter.1 ★★★ ①「syslog 形态」：★★ **两种落点互斥，只查一个必得假零**

| 形态 | 触发条件 | 真实落点 | 另一处 |
|---|---|---|---|
| **形态 A** | `maillog_file` **非空** | `/var/log/mail.log`（实测 **11708 → 12006 字节**，增量 298） | ★ journald **无记录** |
| **形态 B** | `maillog_file` **为空** | journald（`journalctl -u postfix@-.service`） | ★ `mail.log` **无新记录** |

⇒ ★★★ **二者互斥**（实测：切到空后 mail.log 停止增长；切回后 journald 停写）
⇒ ★★ **判据落点会随配置切换而变** ⇒ **每轮实验必须先探测落点 + 跑阳性对照**，
否则会把「写错地方」读成「无日志」。

★★ **maillog 的真实行格式**（实测原文）：

```
Oct 11 11:53:49 localhost postfix/qmgr[188335]: EF3F7162226: from=<t296-ext@attacker.example>, size=497, nrcpt=1 (queue active)
Oct 11 11:53:49 localhost postfix/local[188417]: EF3F7162226: to=<root@localhost>, relay=local, delay=0.01, delays=0.01/0.01/0/0, dsn=2.0.0, status=sent (delivered to mailbox)
Oct 11 11:53:43 localhost postfix/smtpd[188346]: E06E8162226: client=localhost[127.0.0.1]
Oct 11 11:53:49 localhost postfix/cleanup[188401]: EF3F7162226: message-id=<20261011115349.EF3F7162226@localhost.localdomain>
```

格式 = `Mmm dd hh:mm:ss <host> <service>[<pid>]: [<queue-id>: ]<key>=<value> …`

★ ★★ **判据方向的关键事实（★ 本轮最大的一次误判）**：
| 日志记什么 | 实测命中 |
|---|---|
| `connect from` / `client=` / `disconnect` | **各 20 次** |
| `from=` / `to=` / `status=` / `queue active` / `removed` / `message-id=` | 各 2 次 |
| ★ **Subject 头内容** | ★ **0 次** |

⇒ ★★★ **maillog 不记录邮件头（Subject/Body）** ——
用 Subject 里的标记串去 grep 必然是 0。
⇒ ★ **正确检索键 = 发件地址 / 收件地址 / queue-id / message-id**。

### 14quin-ter.2 ★★ ②「`rawlog_dir` 协议级」：★★ 它是 **`master.cf` 级**参数

| 写法 | `postconf -h rawlog_dir` 回读 | 实际生效 |
|---|---|---|
| ★ 写在 `main.cf`（`postconf -e rawlog_dir=…`） | **有值** | ★ **不生效** |
| ~~★ 写在 `master.cf`（`postconf -Me "smtp/inet=smtpd" "rawlog_dir=…"`）~~ | 回读空 | ⚠️ **已被 V-382 推翻：该写法三语法全 fatal，且本构建无 rawlog 参数** |

⇒ ★★★ **回读有值但完全没生效** —— 本轮实测：`postconf -h rawlog_dir` 返回路径，
但 rawlog 目录文件数恒为 **0**，且 `postconf -M smtp/inet` 里查不到该参数。
⇒ ★★ **这是「回读生效 ≠ 设对了对象」的又一实例**：
**`rawlog_dir` 属于服务定义（`master.cf`），不属于全局参数（`main.cf`）。**

★★ **rawlog 记录的是 SMTP 协议事件**（事件名 + 空格分隔键值），形如
`connect` / `ehlo` / `helo` / `mail_from` / `rcpt_to` / `data_end`
⇒ **与 maillog 的自由文本形态完全不同** ⇒ 二者是**互补**的两层证据面。

★ **边界**：本轮从 `127.0.0.1` 用 swaks 连入，rawlog 仍为 0 ⇒
**rawlog 只记「外部入站」的协议事件，本地回环入站不产生**（待从外部主机验证）。

> ⚠️ **本段「边界」结论已被 V-382 推翻（2026-10-12 · T319~T322）**：rawlog 恒 0 的根因**不是「本地回环不入站」**，
> 而是**本环境 Postfix 3.6.4-1ubuntu1.4 未编译 rawlog 支持** —— `postconf -d rawlog_dir` 报
> `unknown parameter`，smtpd/master/cleanup/libpostfix 二进制 rawlog 字符串**零命中**。
> 三种写法结局：`main.cf` 服务覆盖段 = **fatal**（`postfix check` 却报通过）；`master.cf -o rawlog_dir=` =
> **静默无效**（restart 健康、四联全绿、rawlog 仍 0 文件）；`postconf -Me` = **语法 fatal**。
> ★ **免投递判据**：`postconf -d <参数>` 报 unknown parameter ⇒ 本构建无此参数 ⇒ **不必投递验证**。
> ★ 表中 `postconf -Me` 行与「rawlog 只记外部入站」的推断均**不成立**（功能不存在，与投递来源无关）；
> 「rawlog 记 SMTP 协议事件」的形态描述来自上游文档，本环境**无法实证**。

### 14quin-ter.3 ★★ ③「多用户大流量」：日志可按发件人切开

- 三用户各 5 封（**15 封并发**）⇒ 日志里 `from=<t296xxx@localhost>` 各自独立
- ★ **负对照**：`NOSUCHUSER_XYZ` 命中 **0** ⇒ **零误报成立**
- ★★ **判据**：并发投递下 `connect from` / `client=` 计数为 **20**（> 15 封）
  ⇒ ★ **一次投递产生多条日志行，不能按「行数 = 邮件数」算**

### 14quin-ter.4 ★★ ④「网关前置拓扑」：client 字段的来源差异

| 形态 | 日志中的 client |
|---|---|
| **直投**（回环） | `client=localhost[127.0.0.1]` |
| **外部入站** | ★ **客户端真实 IP + HELO 名** |

实测外部入站那封的完整链（**同一 queue-id 贯穿**）：

```
smtpd:  connect from localhost[127.0.0.1]
smtpd:  EF3F7162226: client=localhost[127.0.0.1]
cleanup: EF3F7162226: message-id=<20261011115349.EF3F7162226@localhost.localdomain>
qmgr:   EF3F7162226: from=<t296-ext@attacker.example>, size=497, nrcpt=1 (queue active)
local:  EF3F7162226: to=<root@localhost>, relay=local, delay=0.01, status=sent
qmgr:   EF3F7162226: removed
```

⇒ ★★★ **queue-id 是把「入站 → 清理 → 入队 → 投递 → 出队」五段串成一条链的关键**
⇒ ★★ **拓扑判据**：client 地址**非回环** ⇒ 必存在前置跳板；
`X-Forwarded-For` **可被伪造，不可单独信任**。

### 14quin-ter.5 ★★★ ⑤「`Authentication-Results` 真实落点」：★ 本环境**没有这个落点**

- 实测队列邮件原文：**`Authentication-Results` 头 0 次**
- 实测 `milter` / `spf` / `opendmarc` / `rspamd` 相关包数 = **0**
- ⇒ ★★★ **Postfix 默认不做任何 SPF/DKIM/DMARC 验证，也不写这个头**
- ⇒ ★★ **结论：⑤ 的答案是「本环境无落点」**，须先装
  `opendkim` + `opendmarc`（或 `rspamd`）并配 milter 才有 `Authentication-Results`
- ⇒ ★ **这意味着不能靠这个头判断邮件的认证结果** ——
  包内 §14bis 的 DMARC 判据在**纯 Postfix** 上是拿不到接收方结论的。

### 14quin-ter.6 ★★★ ⑥「strict 模式」：★ 成对拒绝形态（真实行为，非配置回读）

| 场景 | 实测响应 |
|---|---|
| ★ **不发 HELO 直接 `MAIL FROM`** | ★ **`503 5.5.1 Error: send HELO/EHLO first`** |
| **先 `HELO` 再 `MAIL FROM`** | ★ **`250 2.1.0 Ok`** |

另一项 strict：`inet_protocols = ipv4`
- ★ **配置回读已是 `ipv4`，但 `[::]:25` 仍在监听、IPv6 回环仍可连**
  ⇒ ★★★ **`inet_protocols` 的回读不能证明生效**（须 reload 后实测连接）
- ★ **负对照**：IPv4 始终可连（证明不是服务挂了）

★ 另附两条实测拒绝形态：

- **未知收件人** ⇒ `550 5.1.1 <nosuchuser@…>: Recipient address rejected: User unknown in local recipient table`
  ⇒ ★ **不投递、不入队**（`postqueue -p` 为空）
- **命令计数** ⇒ `disconnect … ehlo=1 mail=1 rcpt=1 data=1 quit=1 commands=5`
  ⇒ ★★★ **`commands=N` 是判断「客户端做过哪些 SMTP 命令」的直接判据**
  （钓鱼探测常用极短会话，如 `commands=2`）

### 14quin-ter.7 本轮四次「先怀疑判据自身」的实例（★ 全部是假零）

| 轮次 | 现象 | 真相 |
|---|---|---|
| **T293** | 六项全部查 `/var/log/mail.log`，全部 0 | ★ **该文件当时根本不存在**（`maillog_file` 还没设） |
| **T294** | 切了 `maillog_file` 后 journald 查询全 0 | ★ **两种落点互斥**，切走就不再写 |
| **T295** | 「落点是 journald」 | ★ **反了** —— `mail.log` 存在且 11708 字节，**journald 才是空的** |
| **T296** | 投递后文件增长 298 字节，但按 Subject 标记 grep = 0 | ★★★ **maillog 不记录邮件头** ⇒ 检索键错 |

⇒ ★★★ **纪律**：
1. ★ **判据落点随配置变** ⇒ 每轮先探测 + 阳性对照
2. ★ **「文件在增长」与「我 grep 的键在里面」是两件事** ⇒ 先看原始行再定检索键
3. ★ **同一次实验里我先后得出三个互相矛盾的落点结论** ⇒
   **凡「某处没有日志」的断言，必须先证明那处本该有**

### 14quin-ter.8 已如实标注的边界

- ★ **`rawlog_dir` 未产出内容** —— 已定位为「`master.cf` 级 + 本地回环不入站」，
  但**未从外部主机连入验证** ⇒ 该项**不能算已闭环**。
- ★ **`inet_protocols = ipv4` 未验证生效**（IPv6 仍可连）⇒ 须 reload 后再测，
  本轮未完成 ⇒ 该项**部分未闭环**。
- ★ **`Authentication-Results` 未获得真阳性**（无 milter）⇒ 该项**判定为「无落点」**，
  获得真阳性需先装 `opendkim` + `opendmarc`。
- ★ **Dovecot 侧（双日志 / 认证失败双留痕 / 隔离区）本轮未测** ——
  Dovecot 已 active 且 110/143/993 监听，但需先建 IMAP 账户才能验登录面。


## V-374 · A-19 真实收信链路：**imaplib 六层取证闭环**（绕开 Outlook 许可依赖）

> 实测：2026-10-11 · VM2 `ubuntu-vm2` · Ubuntu 22.04.5 · Postfix 3.x + Dovecot 2.3.16
> · 投递 4 封 / spool 4600 B / `SELECT INBOX = OK` · Python 3.10 `imaplib`
> 路线选择依据（伙伴确认）：**目标是取证判据设计，不是复现使用体验**
> ⇒ `imaplib` 直读给出比 UI 更原始的证据（原始报文 / MIME 结构 / 附件哈希），
> 且**零许可依赖**。

### V-374.0 · 一屏结论

| 项 | 实测 |
| --- | --- |
| 真实收信 | ✅ 4 封（1 钓鱼 + 2 良性 + 1 探针）· `status=sent` · spool 4600 B |
| IMAP 认证 | ✅ `LOGIN analyst` = OK（★ 见 V-374.2 用户名陷阱） |
| 六层取证面 | ✅ 全部产出，含 MIME 三层嵌套与 4 个 sha256 |
| 判据矩阵 | ✅ 17 条判据 × 4 封邮件全表 |
| 假阳性检验 | ✅ **抓出 2 条 FP 判据**（见 V-374.6） |

### V-374.1 · F1 传输层：★ 一个顺带发现的安全问题

```
banner = * OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE
               LITERAL+ STARTTLS AUTH=PLAIN] Dovecot (Ubuntu) ready.
capabilities(9) = ['IMAP4rev1','SASL-IR','LOGIN-REFERRALS','ID','ENABLE',
                   'IDLE','LITERAL+','STARTTLS','AUTH=PLAIN']
STARTTLS_offered   = True
AUTH=PLAIN_offered = True
LOGINDISABLED      = False
```

⇒ ★★ **明文 `AUTH=PLAIN` 在 143 端口开放且未禁明文登录**
⇒ 取证含义：**读信凭据在网络上以明文传输**，
取证时若需采集「谁在读这个邮箱」，凭据本身也是一条线索。

★ **判据修正（T301 的假零）**：`M.capability()` 只返回**增量**能力，
真实全集在 **welcome banner** 的 `[CAPABILITY …]` 里。
本轮按 banner 解析得 9 项；T301 用 `capability()` 只得 2 项。
⇒ **能力集判据必须解析 banner**，否则会误判「不支持某能力」。

### V-374.2 · ★★ 运维陷阱：收件地址 ≠ 登录用户名（PAM 直查）

服务端日志给出权威答案（`/var/log/mail.log`）：

```
auth[188929]: pam_unix(dovecot:auth): check pass; **user unknown**
              ruser=analyst@lab.internal
```

⇒ ★★★ Dovecot 默认 `passdb { driver = pam }`，PAM 按**完整字符串**查用户；
用 `analyst@lab.internal` 登录必然失败，必须用**纯用户名** `analyst`。

**成对实测**：

| 登录名 | 结果 |
| --- | --- |
| `analyst@lab.internal` | ✗ `[AUTHENTICATIONFAILED] Authentication failed.` |
| `analyst` | ✓ `LOGIN_OK` |

⇒ ★ **邮件系统的「用户名」有三个不同概念，混淆即失败**：
`系统用户`（analyst）· `收件地址`（analyst@lab.internal）·
`登录名`（取决于 passdb 驱动）。**取证脚本里必须分开处理。**

### V-374.3 · F2 信头层：★ 头顺序本身就是证据

钓鱼邮件 15 个头，**原始顺序**完整可见：

```
H00 Return-Path:    <analyst@lab.internal>     ★ 与 From 不同 ⇒ 伪造点
H01 X-Original-To:  analyst@lab.internal
H02 Delivered-To:   analyst@lab.internal
H03 Received:       from [127.0.0.1] … id 6462E162871
H04 Subject:        URGENT: Invoice INV-2026-0042 payment overdue
H05 From:           "ACME Billing Dept" <billing@acme-invoice.example>
H06 To:             analyst@lab.internal
H07 Reply-To:       billing@acme-invoice.example
H08 Date:           Mon, 12 Oct 2026 09:15:00 +0800
H09 Message-Id:     <phish-001@evil.example>
H10 X-Mailer:       Microsoft Outlook 16.0
H11 X-Originating-IP: [203.0.113.77]
H12 X-Priority:     1
H13 MIME-Version:   1.0
H14 Content-Type:   multipart/mixed; boundary="===…"
```

⇒ ★★★ **必须按原始顺序读头，不能只按字段名过滤**：
`Return-Path` 排第 0、`Received` 排第 3 —— 这些位置本身携带信息
（正常客户端通常把 `Received` 追加在末尾，而投递链路的头在最前）。

⇒ ★ **`Return-Path` 与 `From` 不一致**是本样本里最硬的伪造证据，
但它**在本样本中对良性邮件也成立**（见 V-374.6）——
因为投递层会重写 `Return-Path`（envelope sender 是我指定的本地用户）。

### V-374.4 · F3 结构层：MIME 三层嵌套完整还原

```
multipart/mixed
  parts=3
  ├─ multipart/alternative
  │    parts=2
  │    ├─ text/plain
  │    └─ text/html
  ├─ image/png      | disp=attachment; filename="qr_standing.png"
  └─ text/plain     | disp=attachment; filename="invoice.txt"
```

⇒ ★ **`multipart/alternative`（同一内容的两种呈现）本身是一条弱信号**：
正常业务邮件几乎不会做纯文本 + HTML 双版本，
但它也可被正常营销邮件使用 ⇒ 不可单独定罪。

### V-374.5 · F4 内容层：4 个 sha256 全部落地

| part | bytes | sha256（前 40） |
| --- | --- | --- |
| 整封原始报文 | 2313 | `0aaeaf2ae5313fe079f799ce95a5c8f28f97ef95682611…` |
| `text/plain` 正文 | 220 | `8e3d4e0808c9d871f4aaca3dc477844559168366…` |
| `text/html` 正文 | 227 | `4ef5b3d622d3a1e8700d092207b183744a51810e…` |
| `image/png`（伪 QR） | 117 | `ebbccc83a21686e13a70acabea51005af509f7f3…` |
| `text/plain`（附件） | 66 | `d74c13243f22fa4cc39792dbea1f84060466099c…` |

正文内 URL 提取成功（plain 与 html 各 1 条）：
`acme-invoice.example/settle?session=8f3a2b1c`

⇒ ★ **三层哈希的用处不同**：
整封哈希 = **邮件身份**（去重/关联同一封）·
part 哈希 = **附件身份**（跨邮件追踪同一附件）·
本样本里同一 URL 在 plain 与 html 各出现一次 ⇒ **可用 part 哈希证明二者同源**。

### V-374.6 · ★★ F6 判据矩阵 + 假阳性检验（本节核心）

17 条判据 × 4 封邮件全表（1 钓鱼 / 3 良性），并**逐条检验是否在良性样本上误命中**：

| 判据 | id4(partner) | id3(ops) | **id2(phish)** | id1(probe) | 判定 |
| --- | --- | --- | --- | --- | --- |
| `subject_URGENT` | F | F | **T** | F | clean |
| `subject_overdue` | F | F | **T** | F | clean |
| `subject_INVnum` | F | F | **T** | F | clean |
| `has_ReplyTo` | F | F | **T** | F | clean |
| `has_XMailer` | F | F | **T** | F | clean |
| `has_XOriginatingIP` | F | F | **T** | F | clean |
| `has_XPriority` | F | F | **T** | F | clean |
| `body_has_url` | F | F | **T** | F | clean |
| `has_attachment` | F | F | **T** | F | clean |
| `att_is_image` | F | F | **T** | F | clean |
| `att_is_txt` | F | F | **T** | F | clean |
| `hdr_count_gt_12` | F | F | **T** | F | clean |
| ★ `has_ReturnPath` | **T** | **T** | T | **T** | ★★ **FALSE-POSITIVE（4/4 全中）** |
| ★ `from_external` | **T** | F | T | F | ★★ **FALSE-POSITIVE（1/3 误报）** |
| `replyTo_ne_from` | F | F | F | F | clean（但不命中 phish ⇒ 无用） |
| `multipart_alt` | F | F | F | F | clean（**不命中 phish** ⇒ 判据写错了） |
| `hops_gt_1` | F | F | F | F | clean（不命中 phish） |

⇒ ★★★ **三条必须写进规则的结论**：

1. ★★ **`has_ReturnPath` 完全无效** ——
   **4/4 全中**（含所有良性邮件）。
   根因：**投递层必然重写 `Return-Path`**（envelope sender 由我指定为本地用户），
   所以它**永远存在**，且与 `From` 不同不代表伪造。
   ⇒ 与 V-362/V-364 的教训同源：**任何「结构性必然存在」的字段不能当判据**。

2. ★★ **`from_external` 会误伤正常外部邮件** ——
   `partner@partner-corp.example`（正常合作方转发规划笔记）**被命中**。
   ⇒ **「外部发件人」不是钓鱼判据**，最多是「需要看正文/附件」的分流依据。
   ⇒ ★ 这与 §14quin 的 B-4/B-7 结论一致：**收敛型信号必须有配对内容面**。

3. ★ **`multipart_alt` 判据写错了** ——
   本样本的钓鱼邮件**确实是** `multipart/alternative` 结构，
   但我的判据读的是 `summary["content_type"]`（顶层 always `multipart/mixed`）
   ⇒ **判据取错层级 ⇒ 假阴性**。
   ⇒ 正确做法：对 `msg.walk()` 的**所有 part** 判 `content_type`。
   ★ 与 V-372 的「SHA 自证比错对象」同族：**判据必须对准产生证据的那个对象**。

⇒ ★ **小样本诚实标注**：良性样本只有 3 封，
「零误报」**只能证明判据可计算，不能证明判据够用**。
生产落地仍需 §14ter 的多语料规模。

### V-374.7 · F5 认证层：`Received` 链在本环境只有 1 跳

```
received_hops = 1
HOP1 from [127.0.0.1] (localhost [127.0.0.1])
     by localhost.localdomain (Postfix) with ESMTP id 6462E162871
     for <analyst@lab.internal>; Sun, 11 Oct 2026 13:45:17 +0000 (UTC)
```

⇒ ★ **`hops_gt_1` 在单跳投递环境恒为 False ⇒ 无判别力**。
单跳环境下能提供的是：**投递方主机名 + 时间戳 + ESMTP id**。

★ **跨层关联键已验证**：`id 6462E162871`（邮件内 Received）
↔ postfix 日志 `6462E162871: to=<analyst@lab.internal> … status=sent`
⇒ **同一 queue-id 出现在两侧** ⇒ 这是**邮件层 ↔ 服务端日志层**的 join key，
可支撑「这封邮件确实由这台服务器投递」这一结论。

本轮 queue-id 出现次数分布：
`EF3F7162226` → 5 行（同 T296 的 `EF3F7162226`，跨轮次稳定复用）
其余 3 个 → 各 1 行。

### V-374.8 · ★★ 搭建真实收信链路的六个根因（全部有服务端日志权威出处）

| # | 症状 | 权威日志 | 根因 | 修法 |
| --- | --- | --- | --- | --- |
| 1 | `chpasswd: missing new password` | — | `echo "$pw" \| chpasswd` 格式错 | `printf '%s:%s\n' user pw \| chpasswd` |
| 2 | `AUTHENTICATIONFAILED` | `pam_unix: check pass; user unknown` | 用了 `user@domain` 登录 | 用纯用户名 |
| 3 | `SELECT INBOX` → `Mailbox isn't selectable` | `LIST = '"/" INBOX'` | 无 `mail_location` 时 INBOX 在根目录 | 先 `SELECT` 成功需配合第 4 条 |
| 4 | `SELECT INBOX` → **SERVERBUG** | `doveconf -n` | 自建 userdb 与发行版 `mail_location` 冲突 | ★ **回退自建 userdb，用默认 `driver = passwd`** |
| 5 | `dsn=5.2.0 cannot update mailbox … Is a directory` | postfix status 行 | ★ **`/var/mail/analyst` 被我建成目录**，mbox 需文件 | `rm -rf` 后 `touch` + `chown user:mail` + `chmod 660` |
| 6 | `dsn=5.1.1 unknown user: colleague` / `dsn=5.4.4 Name service error for evil.example` | postfix status 行 | envelope sender 是本地不存在的用户 / 伪造域无法反向解析 | ★ 用 `smtplib.send_message(msg, from_addr=<本地真实用户>)` |

⇒ ★★★ **第 5 条是本轮最容易犯也最难自查的错误**：
`mkdir -p /var/mail/<user>` 在 mbox 投递体系下**必然导致投递失败**，
而报错要等 postfix 异步退信才出现在日志里（`dsn=5.2.0`），
与本操作相隔数十秒 ⇒ **极易误判成「邮件没发出去」**。

⇒ ★ **`doveconf -n` 是 Dovecot 的权威真值视图**（读它，不是读配置文件注释）——
本轮第 4 条的错误正是「只看了配置文件里的注释默认值」导致的。

⇒ ★ **`swaks` 在本环境缺 `--sender`**（`Unknown option: sender`），
无法分离 envelope-sender 与 `From` 头 ⇒ 改用 Python `smtplib`，
额外收益：MIME 结构完全可控。

### V-374.9 · 取证流程建议（六层按证据价值排序）

| 序 | 层 | 产出 | 取证价值 |
| --- | --- | --- | --- |
| 1 | **F4 内容层** | 附件 sha256 / 正文 URL | ★★★★★ 唯一可直接作为 IOC 的层 |
| 2 | **F3 结构层** | MIME 树 / filename / Content-Disposition | ★★★★ 附件类型与伪装 |
| 3 | **F2 信头层** | 原始顺序的 15 个头 | ★★★★ 伪造点（From/Reply-To/Message-Id） |
| 4 | **F6 判据层** | 判据矩阵 + 假阳性标注 | ★★★ 决定「能不能定罪」 |
| 5 | **F5 认证层** | Received 链 / queue-id | ★★ 溯源；单跳环境信息量有限 |
| 6 | **F1 传输层** | banner / 能力集 | ★★ 兼作安全基线检查 |

⇒ ★ **判据组合原则（本样本验证）**：
**内容面 + 结构面 + 信头面三者同时命中**，再排除 §14quin 已知的 FP 判据，
才具备定罪基础。**任一单层命中都不足以定罪。**

---

## 判据接线：二维码、BEC 与仿冒域名（v2.9.25 · V-64 / V-365 / V-368）

> 本章补三类**「看起来能判、实际会误判」**的钓鱼面判据。

### 二维码解码：阈值是区间，不是「能解/不能解」（V-363 / V-368）

二维码解码鲁棒性经**三库对照 + 变体召回矩阵**实测（V-363），跨引擎对照进一步把
**logo 遮挡的阈值精确定位在 15%~18%**（V-368）。两条配套的结论是：
- 「某个库解不出来」**不能推「码无效」** —— 换引擎结果会变；
- V-368 **推翻了旧结论「独占 0」**：某库返回 0 条命中的含义是**它自己解不出**,
  不是「图里没有码」。

⇒ 现场判「钓鱼二维码内容」时，至少用两个引擎交叉，并记录**遮挡比例**作为前提。

### 仿冒域名：误报基线比检出规则更重要（V-64）

typosquatting 检测的判据里，**误报基线**是主体（V-64）。同形字、连字符变体、
顶级域替换会产生大量命中，其中多数是**合法注册**。⇒ 检出后必须过三道:
① 域名注册时间与证书签发时间是否与事件窗口吻合；② 是否被原品牌方授权；
③ 是否已有正常业务流量。

### BEC：账号被盗型要 A/B 拆分（V-365）

「账号被盗型」BEC 与「仿冒型」BEC 的判据不同（V-365）：
前者是**真账号发了异常邮件**（看登录地/规则变更/发件量），后者是**假账号**（看 SPF/DKIM/域名）。
混在一起判会得到「既像被盗又像仿冒」的结论。★ 新增词的准入要过三关,
避免把「业务用词变化」当成「社工话术」。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A25** → V-64 · **A136** → V-362 / V-363 / V-365 / V-370 / V-382

---

## §16 真实威胁邮件批量统计：200 封的识别信号频率（本轮新增 · 待并入下版发布）

> **本节与 §3~§15 的区别（先读，否则会误用数据）**
> - §3~§15 的样本是**自制**的，目的是**验证判据算得对不对**（成对给出召回 / 零误报）。
> - 本节样本是**授权方提供的 200 封真实威胁邮件 `.eml`**（20260716 批），目的是回答另一个问题：
>   **拿到一批真实邮件，先查哪些字段、各信号大概多常见** —— 即**排查优先级与取证清单**。
> - ★★★ **本节全部是「威胁样本内的特征频率」，不是「判据的召回率」** —— 因为**没有正常对照邮件**。
>   按 §14sex.4 的纪律（「召回提升本身不是成果，召回提升且误报不升才是」）：
>   **无阴性对照 ⇒ 拿不到误报率 ⇒ 本节任何信号都不得单独升级为「定罪判据」**，
>   只作**分流 / 加权线索**。要对正常邮件跑同一脚本、确认零误报后，才能升格。

### 16.0 样本、脱敏与可复算声明

| 项 | 值 |
|---|---|
| 样本 | 200 封 `.eml`，合计约 12 MB，授权方标注**全部为威胁邮件** |
| 解析 | Python 3.13 标准库 `email`（`BytesParser` + `policy.default`），**纯离线、零联网** |
| ★ 脱敏 | **只提取技术字段**：头字段名 / 认证结论 / MIME 类型 / 附件扩展名+魔数 / URL scheme 与 host / 域名相等关系；**正文、收件人、发件人地址一律未提取、未落盘**（证据快照 `grep '@'` = 0 行） |
| 证据快照 | `_staging/P_真实钓鱼样本统计_20260716_证据.md`（257 行，可复算）；脚本 `_staging/_phish_{probe,stats,deep,auth}.py` |
| ★ 计数口径 | 分母除特别说明外均为 **200**；域名关系一项分母为 **196**（4 封无 `Message-ID`） |

### 16.1 一屏结论：真实威胁样本的信号频率

| 信号 | 出现封数 | 占比 | 识别用法 |
|---|---|---|---|
| `X-FangMail-Spam-Reason` / `SpamHead` 网关评分头 | 170 | **85%** | ★ 接收侧写的可信信号，优先读（§16.3） |
| `Received` 头 | 119 | 59.5% | 有时序可查（§3） |
| **无** `Authentication-Results` 头 | **129** | **64.5%** | ★ 认证判据在真实样本上**多数无输入**（§16.2） |
| 有 `Authentication-Results` 头 | 71 | 35.5% | 其中 26 封有两条（多网关叠加） |
| `DKIM-Signature` | 94 | 47% | 近半有签名头，但 ≠ 验签通过 |
| `X-mailer` / `X-Mailer` | 80 | 40% | 客户端痕迹（§9） |
| `X-Priority` | 62 | 31% | 制造紧迫感 |
| 带附件 | 55 | 27.5% | 共 55 个附件（§16.4） |
| `X-Originating-IP` | 27 | 13.5% | 暴露发信源 IP（§9） |
| 含 URL | 168 | **84%** | 共 1541 次（https 1302 / http 239） |
| 附件魔数与扩展名不符 | 9 | 4.5% | ★ 见 §16.4，含真实新形态 |
| `Date` 晚于末跳 `Received` | 22 | 11%（占 119 封有 Received 的 18.5%） | 时序矛盾（§3） |
| 显示文本 host ≠ `href` host | 39 次 | — | 链接伪装（§8） |
| `MsgID` 域 ≠ `From` 域 | 68 | 34.7%（占 196） | 身份一致性（§16.5） |

→ **排查优先级**：网关评分头（85%）→ 认证头缺失（64.5%）→ URL（84%）→ 附件魔数（27.5% 样本里 9 例不符）→ 客户端痕迹。

### 16.2 ★★★ 认证层真实分布：「无头」是主流，「三项全 pass」占一成

这是本节对 §5 / §14bis 最关键的真实印证：

| 认证结论组合（取每机制最强值） | 封数 |
|---|---|
| **`<无 Authentication-Results 头>`** | **129** |
| `spf=pass dkim=pass dmarc=pass` | **20** |
| `spf=none dkim=none dmarc=none` | 14 |
| `spf=tempfail dkim=- dmarc=none` | 7 |
| `spf=none dkim=- dmarc=fail` | 7 |
| `spf=none dkim=fail dmarc=none` | 4 |
| 其余 9 种组合 | 各 1~3 |

- ★ **129/200（64.5%）根本没有认证头** ⇒ §4「缺头本身是异常信号」在真实样本上是对的，
  但也意味着 **§4~§5 的认证判据对近三分之二的样本无输入** —— 不能把「认证没查到」读成「认证通过」。
- ★★★ **20 封三项全 pass 仍是威胁邮件** —— 这是 §5「认证域对齐」与 §14bis B-7「认证全过 + 语义异常」
  的**真实印证**：**认证通过不等于安全**，尤其是 BEC / 账号被盗 / 借用合法 ESP 发信的场景。
- 结论：**认证结果在真实威胁样本里呈「两头占多数」** —— 要么没头，要么全过；
  中间态（fail/softfail）反而少。⇒ **只盯 `fail` 会漏掉这两头。**

### 16.3 ★ 网关侧评分头：自制样本没有的真实信号

真实样本里 170 封（85%）带接收网关写入的头，这是 §3~§15 自制样本里不存在的取证面：

| 头 | 封数 | 取证价值 |
|---|---|---|
| `X-FangMail-Spam-Reason` | 170 | 网关给出的判垃圾原因 |
| `X-FangMail-SpamHead` | 170 | 内含数字评分、`qid`、`spt`、`istls` 等（评分形态见证据快照） |
| `X-Fangmail-srcip` / `X-Fangmail-istelnet` | 90 / 90 | 入站源 IP 与是否 telnet 直投 |
| `DMARC-Filter` | 26 | 网关侧 DMARC 判定 |
| `X-Md-Sfrom` / `X-Md-Srcip` / `X-Envelope-Sender` | 24 / 24 / 24 | 声称发件人 vs 真实信封发件人（§6） |
| `X-MS-Exchange-*` 系列 | 26 | 经 Exchange 中转的痕迹 |

★ **取证要点**：
- 这类头由**接收方**写入，可信度**高于** `From` / `Return-Path` 等发信方自述（与 §4 的 `Authentication-Results` 同类）。
- ★ **字段名随网关厂商变化**（本批是 FangMail），**不可写死为通用判据**；现场应先枚举头字段，找本环境对应的评分头。
- `X-FangMail-SpamHead` 里的 `from=` 字段是**发件自述**，不可当真值（本节证据已将其脱敏剔除）。

### 16.4 ★★ 附件魔数不符：9 例真实形态（含两种新形态）

55 个附件中 9 个扩展名 / 魔数 / 声明 CT 不符，全部印证 §7「三重核验，以魔数为准」：

| 声明扩展名 | 实际魔数（hex） | 真实类型 | 识别含义 |
|---|---|---|---|
| `docx` | `d0cf11e0` | OLE（老 `.doc` / 嵌宏文档） | ×2，**新形态**：老二进制格式冒充 OOXML |
| `gif` | `3c21444f` | `<!DO`（HTML 文本） | ×2，**新形态**：图片名伪装成网页 |
| `gif` | `R0lG` 开头 | base64 文本（`R0lG` = `GIF89a` 的 base64） | ×3，**双重编码**：附件内容是 base64 字符串而非二进制 |
| `png` | `iVBO` 开头 | base64 文本（`iVBO` = PNG 头 `iVBORw0KGgo` 的 base64） | ×1，同上 |
| `jpg` | PNG 魔数 | PNG 冒充 JPEG | ×1 |

- ★ **新增识别要点**：**魔数是 base64 可打印字符**（`R0lG...` / `iVBO...`）是一类真实形态 ——
  说明附件被**多编码了一层**，或本身就是内嵌资源的文本。§7 的魔数库若只认二进制魔数会漏掉这类。
  判据：**读前 4 字节，若是 base64 字母表内的可打印串，先 decode 一次再验魔数**。
- 其余统计：附件声明 CT 中 `application/octet-stream` 7 个（类型不明本身就是信号）；
  文件名含中文 / 全角 17 个（landing 诱导常见，但**不作单独判据**）。

### 16.5 域名一致性：`MsgID` 域作辅助信号，但公共 ESP 会稀释

- `MsgID` 域 ≠ `From` 域：**68/196（34.7%）**；相等 128/196（65.3%）→ 印证 §6 的域一致性思路。
- ★ **但 `MsgID!=From` 不能单独定罪**：真实样本里 `MsgID` 域大量落在**公共 ESP / 中转服务**
  （某云邮件服务 ×6、某搜索巨头邮件服务 ×5、另两个商业 ESP ×各2、一个 CRM 邮件服务等；域名已泛化）——
  通过合法 ESP 群发时域不一致是**正常现象**（与 §14bis B-4「基线不全导致误报」同构）。
- ★ **真正的强信号是占位 / 本地域**：`localhost` / `localhost.localdomain` / `*.generated` /
  `test.com` 等出现在 `MsgID` 域，说明生成器是脚本 / 测试环境伪装。
- `Reply-To` 仅 26 封有，其中 9 封与 `From` 异域 → 印证 §6 的「回信劫持」信号，但样本量小。

### 16.6 链接与其他信号

- **URL 84%（168/200）**，共 1541 次，https 1302 / http 239 → **含链接是绝大多数**，链接分析是主战场（§8）。
- **显示文本 host ≠ `href` host：39 次** → 链接伪装在真实样本里确实高频（§8 判据六有效）。
- **裸 IP URL：5 次** → 少见但高风险（§8 附带观察）。
- **顶层 CT**：`multipart/alternative` 80 / `text/html` 66 / `multipart/mixed` 41 / `multipart/related` 13
  → ★ **纯 `text/html`（66 封，33%）占比很高**，直接渲染 HTML、无纯文本版本，是真实威胁样本的结构特征。
- 出现 1 处畸形 `multipart/relative`（正确是 `related`）→ 生成器笔误可作弱信号。

### 16.7 ★★★ 诚实的边界（2026-11-20 订正：已补正常对照，但结论更保守）

> **订正说明**：本节初稿写「无正常对照」。伙伴随后提供 100 封正常邮件完成交叉对比（§16.9），
> 结论不是「信号升格」，而是**发现了批次偏差 ⇒ 全部强区分信号作废**。保留本节的原始频率作为「威胁样本内画像」，
> 但**任何信号都不得据此升级为判据** —— 理由见 §16.9。

1. ★★★ **交叉对比证明：本批的「强区分信号」几乎都是采集源差异，不是威胁特征**（§16.9）。
   威胁组走 FangMail / 奇虎 / 多网关，正常组 98% 集中在**单一企业域**且全走 Coremail →
   **DKIM 头 / 网关头 / URL 比例 / `X-Originating-IP` 的两组差异都不能归因于「威胁与否」**。
2. ★★★ **§16.2 的「20 封三项全 pass 仍是威胁」结论不受批次偏差影响，依然成立** ——
   它只依赖威胁组内部的认证结论，不依赖与正常组的比较；这条是本节**唯一可安全引用**的实质发现。
3. ★ **网关头字段名厂商相关**（`X-FangMail-*` / `X-Coremail-*`），换环境必须重新枚举，禁止写死。
4. ★ **附件 base64 双重编码形态威胁组仅 1~4 例**，正常组也有 4% 魔数不符 ⇒
   这是**现象**不是判据，**未做对抗样本验证**。
5. ★ **升格路径（本次未达成）**：要升为正式判据，须用**同网关、同采集方式**的两组样本重跑，
   或先证明信号与采集源无关；再按包内流程登记 V 号与台账。**本批样本不满足前提。**

### 16.8 复用方式（给现场处置）

1. 拿到可疑邮件原文 `.eml`，**不要看渲染界面**（§11）。
2. 先枚举全部头字段名，找本环境的**网关评分头**（对应 §16.3）与认证头。
3. 按 §16.1 的优先级逐项记录实测值；**缺认证头按「无输入」记，不等同「通过」**。
4. 附件**只取扩展名 + 前 4 字节魔数**；遇到 base64 可打印魔数先 decode 一次（§16.4）。
5. 把每个命中信号当作**线索**，与 §3~§15 的判据交叉；**单一信号不定罪**（尤其无正常基线时）。

---

### 16.9 ★★★ 正常邮件交叉对比：批次偏差陷阱（2026-11-20 · 100 封正常对照）

> **这一节是本轮最有价值的产出，但它是「否定性结论」**：不是找到了新判据，
> 而是**证明了这批数据不能用来找判据**。引用 §16 时必须连本节一起引。

#### 16.9.1 数据与口径
- 正常组：100 封 `.eml`（约 28 MB），授权方标注为正常邮件；与威胁组 200 封用**同一脚本、同一特征口径**逐封计算。
- 证据快照：`_staging/P_邮件交叉对比_20260716_证据.md`（81 行）；脚本 `_staging/_phish_{compare,batchcheck,diag}.py`。
- ★ **脚本质量事故（已修复，作为「假零」活教材）**：
  ① 首跑只解析出 153/39（非 200/100）—— `bytes.startswith(str元组)` 抛 `TypeError` 被 `except` 静默吞掉，
     **所有带附件邮件全被跳过** ⇒ 附件类特征假零；
  ② 修复后一度全 0 —— 加解析数断言时误删 `counts` 累加循环；
  ③ 教训：**解析数必须断言 = 文件数**，`except` 不得静默 `continue`，零结果先怀疑判据/脚本（对应硬纪律 1~80）。

#### 16.9.2 ★ 批次偏差：两组根本不是同一来源

| 维度 | 威胁组（200） | 正常组（100） |
|---|---|---|
| 网关头 | FangMail 170 / 奇虎 / 多源混杂 | Coremail 93 + SpamMark 98（另一套） |
| `From` 域 | 高度分散（firebaseapp / mailchimpapp / 各 cn 域 …） | **98% 集中在单一企业域** |
| `Received` 网关 | 多网关 | **100% 同一对**企业内联网关（已泛化，不记具体域名） |

⇒ ★★★ **两组来自不同采集源**：威胁组像公开威胁样本集，正常组是单一企业邮箱批量导出。
**在这种样本上算「威胁率 − 正常率」得到的是「采集源差异」，不是「威胁特征」。**

#### 16.9.3 信号分级（含误报率，但多数须归因于批次偏差）

| 信号 | 威胁 | 正常 | J | 处置 |
|---|---|---|---|---|
| `DKIM-Signature` 头 | 47% | 0% | +47% | ❌ **作废**：正常那套网关不写此头，非「威胁独有」 |
| 含 URL | 84% | 32% | +52% | ❌ **作废**：正常组是内部通知，本就少链接 |
| `https` 链接 | 66.5% | 15% | +51.5% | ❌ 同上 |
| `X-FangMail-*` 头 | 85% | 0% | +85% | ❌ **作废**：纯厂商网关差异 |
| `X-Originating-IP` | 13.5% | 55% | −41.5% | ❌ **作废（反向）**：Coremail 内部邮件反而多写 |
| `Date` 晚于末跳 `Received` | 11% | 92% | −81% | ❌ **作废（强反向）**：采集/序列化方式差异，**不是时序攻击特征** |
| 有附件 | 23.5% | 61% | −37.5% | ❌ 作废：正常组附件更多（企业邮件带文档） |
| 无 `Authentication-Results` | 64.5% | 63% | +1.5% | ⚠️ **无区分**：两组都约 2/3 无头 |
| 附件魔数不符 | 3.5% | 4% | −0.5% | ⚠️ **无区分**：方案本身在两组都少见 |
| `MsgID` 域 ≠ `From` 域 | 34% | 39% | −5% | ⚠️ **无区分**（印证 §16.5「ESP 稀释」） |
| 三项全 pass | 10% | 0% | +10% | ✅ **保留**：只依赖威胁组内部，§16.2 结论不受影响 |

⇒ **11 个「看似有区分」的信号里，10 个归因为批次偏差或无区分，只有 1 个（三项全 pass 仍为威胁）可安全引用。**

#### 16.9.4 ★★ 可迁移的方法论（这才是能沉淀的能力）

1. **做邮件判别数据集，先查采集源**：跑对比前先统计两组的网关头、`From` 域集中度、`Received` 网关。
   若「一组全走 A 网关、另一组全走 B 网关」⇒ **禁止直接算区分度**，否则必然把网关差异当威胁特征。
2. **信号分级要看 J 的符号，反向信号更可疑**：`Date>Received` 在正常组 92% vs 威胁 11% ——
   这种「反向强区分」几乎总是采集/序列化差异，而不是「攻击者会制造时序矛盾」的反证。
3. **跨采集源可比的只有「组内自洽信号」**：如 §16.2 的「认证三项全 pass 但仍是威胁」——
   它不依赖对照组，只依赖威胁组内部的认证结论与人工标注，因此不受批次偏差污染。
4. **脚本自身要过门禁**：解析数断言 = 文件数、`except` 不许静默吞、零结果先怀疑脚本（本次踩两次）。
5. **结论表述纪律**：没有同采集源对照 ⇒ 只能说「威胁样本内频率」，**不能说「判据召回率/误报率」**；
   即使有对照组，若来源不同 ⇒ 只能说「两组观测差异」，**不能说「区分能力」**。「误报率」一词本次**一次都没用**。


---

### 16.10 ★★★ 基于「邮件内容」的检测能力验证（2026-11-20 · 伙伴指定方向）

> **为什么有这一节**：§16.1~§16.9 聚焦邮件头 / 网关元数据，被证明受采集源偏差污染，
> **不是「邮件内容」检测**。本节改为**只从正文内容提取可泛化特征**，回答伙伴的问题：
> **给定一封邮件，能否靠内容判断它是不是威胁邮件。**
> 证据：`_staging/P_邮件内容检测验证_20260716_证据.md`（78 行）；脚本 `_staging/_content_{probe,detect,zero,en}.py`。
> ★ 仍守第一轮的脱敏约定：**只提取话术类别命中与结构计数，不落正文原文、不落收发件人地址**。

#### 16.10.1 内容特征体系（可迁移的检测方法）

| 维度 | 中文类别示例 | 英文类别示例 |
|---|---|---|
| 账号恐吓 | 账号异常/冻结/异地登录/二次验证 | account verification / suspend |
| 利益诱惑 | 中奖/补贴/津贴/领取/退税 | lottery / prize / inheritance / refund |
| 紧急胁迫 | 紧急/立即/过期/限时/最后通知 | urgent / asap / expire / final notice |
| 身份冒充 | 财务部/HR/领导/银行/税务 | CEO / finance / IRS / bank |
| 动作诱导 | 点击/下载/扫码/填写/立即登录 | click here / download / log in |
| 凭据收集 | 密码/验证码/银行卡/身份证 | password / bank account / SSN |

**结构特征**：锚文本 host 与 `href` host 不一致、短正文多链接、纯 HTML 无纯文本、真实附件魔数。

#### 16.10.2 实测：单词命中不可靠，组合才有意义

| 特征 | 威胁 | 正常 | 判断 |
|---|---|---|---|
| 账号恐吓 | 6.5% | 0% | 有区分但覆盖率低 |
| 利益诱惑 | 10% | 3% | 同上 |
| 身份冒充 | 27.5% | 17% | 弱区分 |
| 紧急胁迫 | **8%** | **10%** | ⚠️ **反向** —— 正常业务邮件也常写「尽快」，单词不可用 |
| 动作诱导 | **20%** | **25%** | ⚠️ **反向** |
| 纯 HTML 无文本 | 49% | 40% | 弱区分 |

⇒ ★ **任何单一话术词都不能单独定性**；必须看**一封邮件同时命中几类** + 结构特征。

#### 16.10.3 话术类别数分布（核心区分点）

| 命中类别数 | 威胁 | 正常 |
|---|---|---|
| 0 类 | 44% | 53% |
| 1 类 | 42% | 37% |
| ≥2 类 | **14%** | 8% |
| ≥3 类 | **7.5%** | 2% |
| ≥4 类 | **3%** | **0%** |

#### 16.10.4 检测规则验证（诚实结果：能力有限）

| 规则 | 威胁召回 | 正常误报 |
|---|---|---|
| 命中≥2类话术 | 14.5% | 10% |
| 命中≥3类话术 | 7.5% | 2% |
| 命中≥4类话术 | 3% | **0%** |
| ≥3类 OR 凭据+诱导同现 OR 锚文本欺骗 | **19.5%** | 6% |

#### 16.10.5 ★★★ 覆盖边界（必须连同结论一起引用）

1. ★ **87/200（44%）威胁邮件是「0 类话术」**，其中 **57 封是英文为主 + 500 字以上 + 无图**
   —— 中文词库对它们**完全失效**。补测英文词库后，英文财务诱惑覆盖 19%（正常 6%）、英文动作 19.5%（正常 8%），
   但正常组也因业务邮件含英文词而命中 ⇒ **仍需组合判定**。
2. ★ **本批“威胁”样本是混合体**：既有中文钓鱼话术型，也有英文营销/垃圾邮件。
   **不存在一个词库能覆盖全部** ⇒ 内容检测须**多语言词库 + 结构特征 + 组合规则**。
3. ★ **同一批样本的正常组是单一来源**，与威胁组不同源（§16.9）⇒ 上表的「误报率」只是**该正常组上的观测值**，
   **不能当通用误报率**；要拿真误报率须同环境、同源的正常邮件。
4. ★ **本节的召回率偏低（组合规则 19.5%）不是方法失败**，而是诚实反映了：
   **纯内容检测无法覆盖图片型、纯链接型、无话术型威胁** —— 这些要靠 §16.1~§16.6 的结构 / 附件 / 链接信号补齐。
   ⇒ **正确姿势是内容 + 结构多信号融合，单一路径都不够。**

#### 16.10.6 现场用法
1. 多语言词库并行跑（中/英），统计每封命中类别数。
2. 命中 ≥3 类，或「凭据+诱导同现」，或「锚文本欺骗」⇒ 标记可疑，**进入人工/结构复核**。
3. 命中 0 类**不能排除威胁** —— 直接转 §16.4 附件魔数 + §8 链接 host 判定。
4. **绝不把单词命中当结论**；组合规则的输出是线索，不是定罪。


---

### 16.11 ★★★ 多信号组合检测：交叉验证的真实能力与批次偏差陷阱（2026-11-20）

> **伙伴指定方向**：「单一检测有问题，要做组合测试」。本节用 22 路信号组合 + 5 折交叉验证实测，
> 回答「组合起来到底能到多少」。证据：`_staging/P_组合检测交叉验证_20260716_证据.md`（67 行）；
> 脚本 `_staging/_combo_detect.py`（解析数断言=文件数、零正文/地址落盘）。
> ★ **交叉验证的意义**：朴素贝叶斯权重在 4 折上学、第 5 折上评估 ⇒ 报的是**泛化能力**，不是对这批样本的记忆。

#### 16.11.1 22 路信号（四路并行）

| 路 | 信号 |
|---|---|
| 内容话术(11) | 账号恐吓 / 利益诱惑 / 紧急胁迫 / 身份冒充 / 动作诱导 / 凭据收集（中）+ 5 类英文 |
| 链接/图片/附件结构(8) | 链接≥3 / 锚文本欺骗 / 裸IP / 纯HTML无文本 / 短正文多链接 / **图片附件+文本无链接(QR前置)** / 附件魔数不符 / base64双重编码 |
| 头结构(3) | 无认证头 / MsgID域≠From域 / Date晚于末跳Received |

**组合方式**：① 命中信号数投票 ② 朴素贝叶斯对数似然比（权重由训练折学习，非拍脑袋）。

#### 16.11.2 ★★★ 实测结果（5折CV AUC）

| 信号子集 | 投票 AUC | 朴素贝叶斯 AUC | NB 最佳（召回/误报） |
|---|---|---|---|
| 仅内容话术 | 0.663 | **0.695** | **66.5% / 27%** |
| 仅结构(链接/图片/附件) | 0.590 | **0.665** | **49.5% / 10%** |
| **仅头结构** | 0.183 | **0.881** ⚠️ | 89% / 8% ⚠️ |
| **内容+结构（抗批次偏差）** | **0.674** | **0.750** | **76% / 24%** |
| 全部信号 | 0.526 | **0.904** ⚠️ | **96.5% / 19%** ⚠️ |

#### 16.11.3 ★★★ 拆穿假象：0.881 是采集源指纹，不是检测能力

- 「仅头结构」NB AUC=0.881 看似最强，但**单信号 `Date晚于末跳Received` AUC=0.095**（强反向）——
  正常采集系统把所有邮件的 Date 序列化成晚于 Received ⇒ 模型学到的是**这一套系统的指纹**。
- **决定性对照**：全部信号**去掉 `Date` 一项**，NB AUC 从 **0.904 降到 0.749**（降 0.155）。
  ⇒ ★★★ **组合模型比单一信号更容易吸收批次偏差** —— 它把多个采集特征加权叠加，交叉验证照样高分，
  换个环境立即失效。**这不是「组合检测成功」，恰恰是组合检测最危险的坑。**
- ⇒ **可迁移判据**：**组合检测前必须逐信号算单信号 AUC，任何 AUC 远离 0.5（尤其 <0.2 或 >0.8）
  且能用采集方式解释的信号，先从特征集剔除**，再看组合 AUC。

#### 16.11.4 诚实的最终能力

- **抗批次偏差的组合（内容+结构，19 路）5折CV AUC = 0.674（投票）/ 0.750（NB）**，朴素贝叶斯最佳 **召回 76% / 误报 24%**。
- 投票阈值参考（内容+结构）：≥3 召52%/误18%；≥4 召34%/误13%；≥5 召19%/误7% ——
  **没有「既高召回又零误报」的甜点**，只能按场景选阈值：宁可漏(高阈值)还是宁可扰(低阈值)。
- ★ **AUC 0.674 意味着**：组合检测**优于随机但远非可靠分类器**。原因已在 §16.10.5 说明：
  44% 威胁邮件无可提取话术、采集源不一。**这个数字是诚实的能力上界，不是失败，也不是可吹的成果。**

#### 16.11.5 正确姿势（沉淀结论）

1. **组合检测必须做交叉验证**，否则阈值/权重过拟合，报出的召回率不可信。
2. **先逐信号查单信号 AUC + 采集源解释**，剔除偏差源（本批是 Date）后再组合。
3. **内容 + 结构融合**（抗偏差 AUC 0.674）优于任一单路；QR 前置信号（图片+无文本链接）已在结构路中。
4. **QR 真解码**需解码库（本机 WSL 未装 cv2/pyzbar/zxingcpp/PIL），**未在本批样本上实测** —— 属已知未做，
   能力本身见 §8.1 / V-363 / V-368（86.4% 召回，但那是对构造 QR 样本，非本批）。
5. **输出是线索不是定罪**：即便 NB 召回 96.5%（含偏差）也不可直接用；抗偏差版 76%/24% 才是不自欺的数字。


---

### 16.12 ★★ QR 真解码补跑：组合检测里「图片路」的实测收口（2026-11-20）

> 补 §16.11.5 的「QR 真解码未做」。伙伴授权装库后补跑，**真结果如下**。
> 工具：`zxing-cpp` 3.1.1 + `Pillow` 13.0.0（纯 wheel，国内源，已 `import` 复核）。
> 脚本 `_staging/_qr_decode.py`（**先跑阳性对照**确认工具没坏）；证据 `_staging/P_QR真解码补跑_20260716_证据.md`。
> 脱敏：只输出解码 URL 的 host / 注册域与 From 域的相等关系，**不落完整 URL、不落正文、不落地址**。

#### 16.12.1 阳性对照（先做，否则「工具坏」会被读成「无二维码」）
- 解包内现成阳性样本 `_ad-lab/t112-qr/verify-qr.png` ⇒ **解码成功 1/1**，内容前缀 `https://corp.example.verify-lo…`
  ⇒ 工具链正常，下面的零结果才可信。

#### 16.12.2 实测结果（真解码，非前置信号）

| 组 | N | 含图片附件邮件 | 图片总数 | 解码成功图片 | 解码成功邮件 | 其中钓鱼 URL |
|---|---|---|---|---|---|---|
| 威胁 | 200 | 22 | 27 | **6** | **6** | **6（全部 QR域≠From域）** |
| 正常 | 100 | 27 | 53 | 1 | 1 | **0**（解出的非 URL 码，如签名/联系方式） |

- ★ **威胁组解出 6 个 QR 钓鱼 URL**，host 为 `baobao[.]wiova[.]cn`(×3) / `qwe[.]pppafewjusey[.]bond`(×2) / `send[.]kolhudg[.]cn`(×1)，
  **6/6 注册域与 From 域不一致** ⇒ §8.1 的 QR-2 判据在真实样本上**命中 6 封真阳性**。
- ★ **正常组 53 张图仅 1 张解出码且非 URL** ⇒ 该路在本批**零误报**。

#### 16.12.3 这对组合检测的意义
- §16.11 的组合里「图片附件+文本无链接(QR前置)」只是**前置筛查**（不用解码库）；
  本节的**真解码把它坐实**：前置命中的可疑图片里，确实有 6 封是 QR 钓鱼。
- ⇒ **图片路的正确用法**：前置信号（图片+文本无链接）筛出候选 → **真 QR 解码** → 解出 URL 走 §8 host/注册域判据。
  三步缺一不可；**解码失败 ≠ 安全**（§8.1 QR-3，裁剪/模糊可能失败，仍要人工复核）。
- ★ **边界**：本批样本里「纯图片型钓鱼」（正文无任何文字、只有一张 QR）数量有限（6 封），
  这 6 封的结果**不足以给出通用召回率**；QR 解码能力的完整召回矩阵见 §14quater / V-363 / V-368（86.4%，对构造样本）。
