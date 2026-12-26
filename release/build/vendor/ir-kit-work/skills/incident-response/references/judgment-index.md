# 判据总索引（自动生成 · 请勿手改 · v2.10.130）

> 本文件属「专家包（v2.10.130）」的**自动生成物**，请勿手改；改源数据后重新生成。
> **做什么用的**：SKILL.md 是入口，但入口只引用了极少数编号；**真正的判据在这里**。
> **任何「要做某个验证」的念头，先检索一次**（脚本在包内，纯标准库、离线可用）：
> `python scripts/judgment_search.py "<关键词>"` · 按主题浏览 `--topics` · 按编号直取 `"V-927"`

> **统计**：共 **2437** 条（V 1708 · A 729），分 17 个主题。

> **每条只有一句话** —— 详细结论、证据、诚实边界看原文档。**「实测环境」为空 = 未记录环境**，不代表没做过。

---

## 主题目录

- [AD / ADCS / Kerberos](#ad--adcs--kerberos)（196 条）
- [WEF / 事件转发](#wef--事件转发)（14 条）
- [麒麟 / KYSEC / SELinux](#麒麟--kysec--selinux)（62 条）
- [数据库](#数据库)（454 条）
- [勒索与响应](#勒索与响应)（47 条）
- [Web / 应用](#web--应用)（146 条）
- [容器与 K8s](#容器与-k8s)（210 条）
- [供应链](#供应链)（27 条）
- [邮件 / 钓鱼](#邮件--钓鱼)（57 条）
- [网络流量](#网络流量)（58 条）
- [消息队列 / MQ](#消息队列--mq)（130 条）
- [Linux 主机](#linux-主机)（244 条）
- [Windows 持久化与执行痕迹](#windows-持久化与执行痕迹)（98 条）
- [Windows 日志与审计](#windows-日志与审计)（135 条）
- [Windows 端点与文件](#windows-端点与文件)（178 条）
- [内存与进程](#内存与进程)（64 条）
- [取证工具链与元判据](#取证工具链与元判据)（317 条）

---

## AD / ADCS / Kerberos

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-66** | 结论被推翻 TLS 1.3 下证书在流量侧**完全不可见** | — | `field-verified-baseline.md` |
| **V-69** | 推翻通行说法 + 更正误归因 SID History 注入：属性级硬保护 + `4738` 非注入特征 | — | `field-verified-baseline.md` |
| **V-74** | 新增能力域虚拟化宿主侧取证（VMware Workstation）：把取证视角从「客机内」抬到「宿主」 | — | `field-verified-baseline.md` |
| **V-80** | P1 AD CS / 证书服务取证（防守判据侧 CA 审计由 **`CA\AuditFilter` + 审计子类别 `{0CCE9221}` 双开关**门控… | — | `field-verified-baseline.md` |
| **V-82** | P1 G-2 收口跨林信任取证：跨林 SID 被「林感知 SID 过滤」剥离 · 事件 **4675** · `netdom /quarantine` 具有误导性 | — | `field-verified-baseline.md` |
| **V-83** | P3-1 收口跨信任 SID 过滤的**因果链被证伪** —— 剥离不由已文档化开关单独决定 | — | `field-verified-baseline.md` |
| **V-84** | P3-2 收口跨林提权面：委派枚举 · 跨林 TGT 委派开关 · 跨林 RBCD | — | `field-verified-baseline.md` |
| **V-85** | P3-3 收口 AD CS **ESC1** 实操（本地层）：低权用户换到冒充域管的证书 | — | `field-verified-baseline.md` |
| **V-87** | P2/P3 收口 AD CS：**ESC1 全链闭合**（含 PKINIT）· KDC 证书前置 · ESC1–ESC8 画像 · CA 审计复现 | — | `field-verified-baseline.md` |
| **V-88** | 更正 V-80 ·  **该更正已于 v1.31.34 被推翻，见 V-92**CA 证书审计：~~`AuditFilter` **非必需**~~（**已推翻**）· 本地 auditpol… | — | `field-verified-baseline.md` |
| **V-89** | P3AD CS **ESC2 / ESC3** 动态实操（本地层） | — | `field-verified-baseline.md` |
| **V-90** | 边界精确定位跨林 S4U（RBCD）：可走到「转介票据」，**转介票据被资源域 KDC 拒绝** | — | `field-verified-baseline.md` |
| **V-91** | A 类补测 AD CS **ESC6**（`EDITF_ATTRIBUTESUBJECTALTNAME2`）**阳性对照**：同一命令只因一个标志位，从「SAN 被改写」到… | — | `field-verified-baseline.md` |
| **V-92** | **推翻 V-88**`CA\AuditFilter` **是必需门控**；V-88 误判的根因 = **CA 卸载残留使「AF 缺失」这一格从未真正达成** | — | `field-verified-baseline.md` |
| **V-93** | A 类补测 AD CS **ESC4 端到端**（低权用户改模板）+ 5136 检测盲区 + **ESC7 判别器**（授权侧未达成） | — | `field-verified-baseline.md` |
| **V-94** | **更正 V-93 ②**证书模板对象上的 **5136 可以复现** —— 上轮「未复现」是**观测延迟**造成的假阴性 | — | `field-verified-baseline.md` |
| **V-95** | 升级**ESC5 端到端**：注入侧**已实证**（字节级），提权侧**受环境前提阻断** | — | `field-verified-baseline.md` |
| **V-96** | A 类补测**ESC8 前提核查**（已证）· **ESC7 权限落点**（已定位但仍未达成） | — | `field-verified-baseline.md` |
| **V-97** | A 类补测 AD CS **ESC8 全链闭环**：NTLM 中继到证书 Web 注册端点 → 拿到域管证书 → PKINIT 取得 TGT 与 NT hash | — | `field-verified-baseline.md` |
| **V-98** | E7 收口 AD **运维面基线判据**（控制有效性核查，非攻击面） | — | `field-verified-baseline.md` |
| **V-99** | E3 收口 `AdminSDHolder` 后门与 **DCSync 权限授予**的判据（两条都完整闭环） | — | `field-verified-baseline.md` |
| **V-101** | E4 收口域控 **evtx 抗篡改**判据（含一个易误读的报错） | — | `field-verified-baseline.md` |
| **V-102** | E2 收口**黄金证书**（CA 私钥窃取 → 伪造证书 → 域管登录）：**证书签发侧零痕迹**，唯一判据在 `4768` | — | `field-verified-baseline.md` |
| **V-103** | E1 收口**DCShadow 全链闭环** —— 更正「需 2 台 DC」的误判 · **推送零 `5136`** · 真正的指纹是 **`4742` + DRS SPN 残留** | — | `field-verified-baseline.md` |
| **V-118** | ESC5 写入侧与审计闭环 + 「PEM≠DER」坑 + NTAuth 持久化残留 | — | `field-verified-baseline.md` |
| **V-119** | PKINIT 的硬前提：域控必须有 KDC 证书 | — | `field-verified-baseline.md` |
| **V-120** | ESC7 路径判定：唯一有效路径是「CA 服务 SDDL」（含前轮失败真因 | — | `field-verified-baseline.md` |
| **V-121** | 吊销与证书映射判据（E2 | — | `field-verified-baseline.md` |
| **V-123** | OCSP / Online Responder 的正确验证面与两条硬判据 | — | `field-verified-baseline.md` |
| **V-203** | apiserver 证书 SAN 不含 loopback ⇒ `<HTTP_CLI> hxxps://127.0.0.1:6443` 恒失败（rc 60 / HTTP 000） | — | `field-verified-baseline.md` |
| **V-257** | `admin.conf` 不是 PEM 串联；10250 客户端证书须 cert + key **同给** | — | `field-verified-baseline.md` |
| **V-297** | **「域支持 PKINIT」的第一道门不是「装没装 CA」，而是「AD 有没有 `CN=NTDS Settings` 与 `CN=Public Key Services` 容器树」**… | — | `field-verified-baseline.md` |
| **V-299** | **PKINIT 提权必须拆成两侧独立判据才能下结论：CA 能否签任意 SAN（ESC1 侧）＋ KDC 是否校验「证书身份 vs 请求身份」一致性（ESC5 侧）** ——  Windows… | — | `field-verified-baseline.md` |
| **V-300** | **「PKINIT 认证成功 ⇒ 能拿到 NT hash」成立，但「拿到的是该账户的 hash」—— 不等于跨账户提权**（U2U 机制级判据）——  同上环境实测 | — | `field-verified-baseline.md` |
| **V-301** | **CA 签发的证书身份取自 requester（请求者，而 requester 由认证通道决定，不是命令参数** —— 远程会话下无法伪造低权 requester ——  Windows S… | — | `field-verified-baseline.md` |
| **V-305** | **建域/林信任：`netdom` 在 WinRM 会话与 SYSTEM 任务下都会被拒，只有 CredSSP 传输入能成；建成后 4706/4716 是信任侧唯一可靠取证面** ——  <D… | — | `field-verified-baseline.md` |
| **V-306** | **ESC1 全链实证与它的「隐形」取证面：CA 数据库看不到被冒充的 UPN，只有证书本身和 4768 里才有** ——  <DOMAIN_A>… | — | `field-verified-baseline.md` |
| **V-307** | **AD CS 的证书颁发日志（4886/4887）默认完全没有，且要开两道以上开关——只开 `AuditFilter` 不够** ——  <DOMAIN_A> 实测（未完全打通，留判据） | — | `field-verified-baseline.md` |
| **V-308** | **AD CS 证书颁发审计（4886/4887/4888）真正打通：根因是子类别 GUID 用错（`0CCE921E` 是「注册表」不是「证书服务」），并用「关→不出 / 开→出」可逆对照锁… | — | `field-verified-baseline.md` |
| **V-309** | **ESC8（NTLM 中继到 Web Enrollment）全链实证：拿到域管证书→PKINIT→NT hash；但 `ccm` 只暴露「走了 Web」、掩盖了受害者机器** ——  <DO… | — | `field-verified-baseline.md` |
| **V-312** | **「流量里能不能拿到服务端证书」是分 TLS 版本的：TLS 1.2 能（11/11），TLS 1.3 不能（0/11）** ——  四档对照实测 | — | `field-verified-baseline.md` |
| **V-385** | C2 域前置判据（~~本环境缺失 · 判据挂「未验证」~~ **  订正：该限制不成立 ⇒ 已由 V-490 闭环**） | — | `field-verified-baseline.md` |
| **V-394** | **证书吊销全链实证 + AltSID + KDC 证书 + OCSP 端点实测** ——  VM1 Windows Server 2019 DC + Enterprise Root CA 实… | — | `field-verified-baseline.md` |
| **V-412** | Windows 端点 AD CS ESC1/2/3/8 判据链闭环 | VM1 Server 2019 DC · <DOMAIN> | `field-verified-baseline.md` |
| **V-425** | Windows 端点用户生命周期事件基线（4720/4724/4726 阳性对照）局部订正：4733 系「从本地组移除」非「建组」，见 **V-431** | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-430** | Windows Server 2019 DC 用户/组事件完整映射（AD 域环境对照 · 13 事件 1:1 对齐权威文档）——  实测 · VM1 Windows Server 2019 D… | — | `field-verified-baseline.md` |
| **V-435** | AD CS Certifried（CVE-2022-26923）机器账户 `dNSHostName` 伪造全链 —— 低权用户 → DC 机器账户接管 | VM1 Server 2019 DC <DOMAIN> | `field-verified-baseline.md` |
| **V-436** | AD CS 用户 UPN 证书跨账户映射成立 + 订正上一轮「KDC 挡跨账户」假阴性（判据陷阱） | VM1 Server 2019 DC <DOMAIN> | `field-verified-baseline.md` |
| **V-437** | AD CS ESC11 阻断判据（CA 强制加密证书请求） | VM1 Server 2019 DC <DOMAIN> | `field-verified-baseline.md` |
| **V-438** | AD CS **ESC9 严格路径全链闭环**（`NO_SECURITY_EXTENSION` 模板 + 受害者仅 `GenericWrite` ⇒ 域 Administrator 接管）… | — | `field-verified-baseline.md` |
| **V-439** | AD CS **ESC9 与 ESC1 的分界判据**：模板禁自定 SAN 时 CA **静默丢弃**请求中的 SAN ——  实测 · VM1 Server 2019 DC… | — | `field-verified-baseline.md` |
| **V-440** | AD CS **ESC9 条件模板的克隆工程判据**（自建 / 发布 / 清理，不改既有模板、不重启 CA） | — | `field-verified-baseline.md` |
| **V-441** | AD CS **ESC11 判据双向实证**（CA `InterfaceFlags` 的 `IF_ENFORCEENCRYPTICERTREQUEST = 0x200`）——  实测 · VM… | — | `field-verified-baseline.md` |
| **V-442** | 域账户密码事件 **4723 / 4724 判别因子重定位 + Subject 归属陷阱**（反证实验闭环）——  实测 · VM1 Server 2019 DC（<DOMAIN>） | — | `field-verified-baseline.md` |
| **V-443** | 组**作用域** → 组事件 **EID 三元组** 映射（通用/全局/本地 A/B 对照）——  实测 · VM1 Server 2019 DC（<DOMAIN>） | — | `field-verified-baseline.md` |
| **V-444** | AD CS **强证书映射开关 `StrongCertificateBindingEnforcement` 的死开关判据**（补丁依赖，反证实验不可达）——  实测 · VM1 Server… | — | `field-verified-baseline.md` |
| **V-445** | AD CS **ESC11 端到端 NTLM 中继链**双向闭环（`0x200` 位 ON/OFF 单变量对照）——  实测 · VM1 Server 2019 DC（<DOMAIN>） | — | `field-verified-baseline.md` |
| **V-447** | **certipy ESC11 RPC 攻击客户端 arity 缺陷 + 5.0.4 静默吞异常 + 非侵入式运行时补丁** ——  实测 · 工具链… | — | `field-verified-baseline.md` |
| **V-448** | AD **口令复杂度「不得包含账户名」陷阱 + `New-ADUser` 半创建残留** ——  实测 · VM1 Server 2019 DC（<DOMAIN>） | — | `field-verified-baseline.md` |
| **V-449** | **coercion 强制认证原语的 L1/L2/L3 三层判据矩阵（`coerce_plus` 5 方法 · 逐方法重置中继器）+「`Exploit Success` ≠ 认证到达」**… | — | `field-verified-baseline.md` |
| **V-468** | **证书签发 `0x8007052e` 的根因判据（先验 `nltest /sc_verify`，别查模板）+ `Resolve-DnsName` 读 hosts 陷阱** ——  实测… | — | `field-verified-baseline.md` |
| **V-469** | **跨「林」组事件的 AD 结构性边界 + 跨林成员事件形态（FSP 完整 DN）** | — | `field-verified-baseline.md` |
| **V-470** | **跨林 RBCD 的「转介票据」识别特征 + impacket 跨 realm 路由缺陷** | — | `field-verified-baseline.md` |
| **V-471** | **`sIDHistory` 写入面 + `IDL_DRSAddSidHistory` 语义判据（含后续订正指引）** | — | `field-verified-baseline.md` |
| **V-472** | **ESC10 弱证书映射（含方法订正：ESC10 ≠ `altSecurityIdentities`）** ——  实测 · `<DOMAIN_A>` 企业根 CA（未打补丁） | — | `field-verified-baseline.md` |
| **V-473** | **反中继阻断：SMB 服务端签名（单变量对照）+ 「认证到达 ≠ 中继可用」分层判据** ——  实测 · 未加域 Win10 客户端 → Kali（`<KALI_IP>`）→ <DOMA… | — | `field-verified-baseline.md` |
| **V-474** | **强映射缓解的「真正机制」：补丁后 CA 强制为证书打 object SID 扩展（跨机单变量）** ——  实测 · `<DOMAIN_A>`（UBR 1339 未打补丁）vs <DOM… | — | `field-verified-baseline.md` |
| **V-476** | **`IDL_DRSAddSidHistory` 可用性完整前置（推翻「语义不匹配」旧结论；本环境两次独立注入成功）** | — | `field-verified-baseline.md` |
| **V-477** | **跨林 SID 过滤的 A / B 未决项（未控变量 = 认证方式）+「改 TDO 需重启 KDC」** | — | `field-verified-baseline.md` |
| **V-478** | **跨林 SID 过滤「方向错位」根因 + `EnableSIDHistory` 的反向语义** | — | `field-verified-baseline.md` |
| **V-479** | **跨林 SID 过滤「协议无关性」（推翻 NTLM vs Kerberos 假设）+ `4675` 全字段判据** ——  实测 · Kali（`<KALI_IP>`，MIT krb5）+… | — | `field-verified-baseline.md` |
| **V-480** | **EPA（IIS 扩展保护）必须配 HTTPS 才有效（纯 HTTP 上 `Require` 仍可被 ESC8 中继）** | — | `field-verified-baseline.md` |
| **V-481** | **LDAP 通道绑定阻断 LDAPS 中继（单变量）+ SMB→LDAP 中继工具边界** | — | `field-verified-baseline.md` |
| **V-493** | **大文件/长脚本的出域通道：`vmrun` 无 copyFile ⇒ 宿主 HTTP PUT + guest `curl -T`** | — | `field-verified-baseline.md` |
| **V-494** | **建子域（child domain）可复现 SOP + 三个必踩坑** ——  实测 · 父域 `<LAB_DOMAIN>`(.100) + 独立根 CA 主机（vm1） | — | `field-verified-baseline.md` |
| **V-495** | **同林多域 vs 跨林：Universal 组能否承载「外来成员」是分水岭（补强 A102）** ——  实测 · `child.<LAB_DOMAIN>`（子域 DC） | — | `field-verified-baseline.md` |
| **V-497** | **krbtgt 轮换的「可验证三件套」+ 间隔约束（补强 V-442）** | — | `field-verified-baseline.md` |
| **V-523** | Server 2022 域控面实测：5136 默认为零、组作用域映射成立（ · <LAB_DOMAIN> 唯一 PDC） | — | `field-verified-baseline.md` |
| **V-524** | `5136` 为什么没有：两个 DS 子类别 + 三层排查 | Server 2022 单 DC | `field-verified-baseline.md` |
| **V-529** | DCSync / Kerberoast 实攻与留痕：默认审计就够（ · <LAB_DOMAIN> 单 DC · 授权靶场） | — | `field-verified-baseline.md` |
| **V-530** | `5136` 打通：错在子类别 GUID，不在 SACL | — | `field-verified-baseline.md` |
| **V-531** | 剩下的四件：`5137/5139/5141` 打通 · AS-REP 实攻 · DCSync-VSS 留痕 · WEF 现状（ · 同一台 2022 单 DC） | — | `field-verified-baseline.md` |
| **V-581** | 证书轮换证据面：SVID 24h 滚动 + SPIFFE SAN + 根 CA 稳定 + **CSR 签发日志盲点**（ · Istio 1.31.1 · 已清理） | Istio 1.31.1 · 已清理 | `field-verified-baseline.md` |
| **V-586** | 跨机 WEF source-initiated 推送**打通**（同域 Kerberos + 5985，**不需要证书**）； `wecutil qc` **假成功**… | 源机 Win10 18363 加域 → 收集器 Server 2022 · 实验保留供复测 | `field-verified-baseline.md` |
| **V-592** | Istio 证书**原地替换 6 秒热生效、零重启** ⇒ **证书替换攻击不留重启痕迹**； **删掉证书 Secret 业务不中断**（Envoy 沿用内存旧证书）⇒ **「服务正常」推不… | Istio 1.31.1 · 实验保留 | `field-verified-baseline.md` |
| **V-603** | 「`$` 后缀隐藏账户」的判据是**三个枚举器交叉**，不是查 `SpecialAccounts`；`net user` 看不到 ≠ 账户不存在… | Windows Server 2022 20348 · 授权应急靶机 <LAB_HOST> | `field-verified-baseline.md` |
| **V-604** | 同名账户被**反复创建 / 删除**会产生 SID 递增（1000→1001→1002）；4726 的删除记录不会随账户消失（ · 同 V-603 环境） | — | `field-verified-baseline.md` |
| **V-606** | 重启过的机器 **DNS 缓存必为空** ⇒「没有外连域名」是假零；矿池 / 回连域名要从**样本常量**取；PyInstaller 解包有三处硬坑（ · 同 V-603 环境） | — | `field-verified-baseline.md` |
| **V-643** | **`& $scriptblock` 的子作用域会吞掉块内赋值，产物「结构完整但条目为 0」**（ · 同上） | — | `field-verified-baseline.md` |
| **V-773** | **位图内容只能靠「同源」SVG 图源验证；「同目录任取一张 svg」是取值域错**（ · 同上） | — | `field-verified-baseline.md` |
| **V-818** | **GPP 文件被远端读取时，5145 能精确给出"谁、从哪、读了哪个文件"**（） | — | `field-verified-baseline.md` |
| **V-819** | **证书服务审计是「两层开关」：只开 auditpol 等于没开，还必须配 CA 的 `AuditFilter`**（） | — | `field-verified-baseline.md` |
| **V-820** | **PassTheCert 的认证侧判据：4768 + `PreAuthType=16`，且证书字段必须判「非空」而非「存在」**（） | — | `field-verified-baseline.md` |
| **V-840** | **`User LIKE 'IIS APPPOOL\*'` 是假零源：应用池配自定义账号时，webshell 的 `User` 变成域/本地账号** | — | `field-verified-baseline.md` |
| **V-1140** | **装签名 `.msix` 的门槛是「证书进 TrustedPeople」，不是开发者模式 —— 后者只对 loose 注册必需** | — | `field-verified-baseline.md` |
| **V-1141** | **`SignatureKind = Enterprise` 不代表「企业正规部署」—— 自签证书同样是 `Enterprise`** | — | `field-verified-baseline.md` |
| **V-1142** | **打包安装的卸载会删 `WindowsApps` 目录，但证书 / Prefetch / 日志 / 原始 `.msix` 全留** | — | `field-verified-baseline.md` |
| **V-1143** | **`Add-AppxPackage` 的两个错误码指向两件不同的事：`0x800B0109` 是证书不受信任，`0x80073D19` 是没人登录** | — | `field-verified-baseline.md` |
| **V-1379** | OCSP 角色已装时 `Install-AdcsOnlineResponder` **必失败**、`Restart-Service OcspSvc` **不申领**签名证书 ⇒ 只能显式 G… | — | `field-verified-baseline.md` |
| **V-1381** | 端点 `HTTP 200` **≠ 能应答**：签名证书齐备、但未配吊销时，任意请求体恒返回 `30 03 0A 01 01`（`malformedRequest`） | — | `field-verified-baseline.md` |
| **V-1382** | CA 未配 AIA ⇒ 证书里**没有 OCSP URL**：`certutil -verify -urlfetch` 全走 CDP/CRL ⇒ **「验证通过」不是 OCSP 生效的证据** | — | `field-verified-baseline.md` |
| **V-1402** | 5 字节垃圾请求体回 `malformedRequest` 是**应然**，不能当「端点不能应答」的判据（订正 v2.10.41 §2.3） | — | `field-verified-baseline.md` |
| **V-1403** | 吊销配置落地（GUI `lab1-ca-ocsp`）后真实请求返回 `successful (0x0)` / Basic OCSP Response / `Cert Status: good`… | — | `field-verified-baseline.md` |
| **V-1404** | 吊销 + 发新 CRL 后 OCSP 仍报 `good`：`Produced At` 冻结、响应 `This Update` 对应旧 CRL ⇒ 「OCSP 报 good」推不出「未吊销」 | — | `field-verified-baseline.md` |
| **V-1406** | 带 nonce 默认被拒 `unauthorized (6)`：NONCE 支持默认关闭，开启才「忽略缓存响应、重新生成」；微软自家 OCSP 客户端不支持 nonce | — | `field-verified-baseline.md` |
| **V-1407** | `certutil -getconfig` 的多行带标签输出喂给 `certreq -config` 会弹交互式 CA 选择框挂死 180 s（rc=124 / 输出 0 字节）⇒ 写死 CA… | — | `field-verified-baseline.md` |
| **V-1412** | OCSP 缓存窗口由 CRL 有效期定，`MaxAge` / `RefreshRate` 都缩不了 | — | `field-verified-baseline.md` |
| **V-1413** | `SigningFlags` 位 `0x100` 启用 NONCE 是实测可行的绕缓存手段；`unauthorized (6)` 多因归一（补强 V-1406） | — | `field-verified-baseline.md` |
| **V-1424** | OCSP 事件留痕由 AuditFilter 位掩码控制，5125 落 Security 日志（新变量 · 订正 C1 推论） | — | `field-verified-baseline.md` |
| **V-1522** | 8.0 默认就是 TABLE 位点仓库；多源复制**第二个源缺账户时默认通道仍全绿** | — | `field-verified-baseline.md` |
| **V-1577** | 离线根下的二层从属 CA 起不来：`CRYPT_E_REVOCATION_OFFLINE 0x80092013`，修法是根 CRL 入存储 + CRLF_REVCHECK_IGNORE_OF… | — | `field-verified-baseline.md` |
| **V-1578** | 根离线不影响从属 CA 签发/发布 CRL，但客户端链验证落到「吊销状态未知」 | — | `field-verified-baseline.md` |
| **V-1579** | Standalone CA 上签不出 OCSP 签名证书（`0x8009480f`）的真正修法：`EDITF_ATTRIBUTESUBJECTALTNAME2` | — | `field-verified-baseline.md` |
| **V-1580** | `CertAdm.OCSPAdmin` 能读不能写：`CreateCACertificateConfiguration` 晚绑定不可见（`DISP_E_UNKNOWNNAME`） | — | `field-verified-baseline.md` |
| **V-1582** | 二层 PKI 下把 OCSP responder 跑通的四件前置（缺一条就报「签名证书不正确」或一直 good） | — | `field-verified-baseline.md` |
| **V-1583** | 「签名证书不正确」的两个真因：私钥 ACL 与「分配签名证书」是独立动作 | — | `field-verified-baseline.md` |
| **V-1584** | 订正：`This Update` 不前进也可能已返回 revoked，判断看 `Produced At` + 条目 | — | `field-verified-baseline.md` |
| **V-1585** | 客户端侧「吊销未知(0x40/0x1000000)」与「已吊销(0x4)」是两件事；且链中任一层 CRL 不可达会污染整链 | — | `field-verified-baseline.md` |
| **V-1598** | 条件判据的**取值域**比判据有无更致命：G-15 靠「采集规模」行识别 evtx 报告，四臂反证缺一不可（ · v2.10.95） | v2.10.95 | `field-verified-baseline.md` |
| **V-1601** | 文档点名 7 个组作用域 EID，采集器一个都没接：「文档写了、调用点 0」第九例（ · 离线一致性 · v2.10.96） | 离线一致性 · v2.10.96 | `field-verified-baseline.md` |
| **V-1604** | 域控组作用域事件逐 ID 对真值：4727/4728/4729/4756/4757 全采到，4733 在成员机补齐（ 22:2x 真机 · v2.10.97） | 22:2x 真机 · v2.10.97 | `field-verified-baseline.md` |
| **V-1615** | 魔数长度是判据取值域：批量场景必须算「候选数 × 文件数」的累积假阳性（ · 零开机离线 · v2.10.102） | 零开机离线 · v2.10.102 | `field-verified-baseline.md` |
| **V-1616** | 只看文件头是判据取值域陷阱：中后段冗余需滑动窗口与跨窗口相等（ · 零开机离线 · v2.10.103） | 零开机离线 · v2.10.103 | `field-verified-baseline.md` |
| **V-1663** | 端口判据的**取值域**比判据有无更致命：`ss`/`netstat` 是十进制、`/proc/net/tcp` 是 hex，且计数会随连接状态漂移 | — | `field-verified-baseline.md` |
| **V-1671** | **零操作下 CA 按 `CRLPeriod` 定时器自动发布新 CRL，OCSP responder 在新 CRL 发布后即跟上、过旧 CRL `NextUpdate` 后不回退** ⇒ 现… | — | `field-verified-baseline.md` |
| **V-1673** | **订正：OCSP 响应的 `Next Update` 不是 CRL 的 `nextUpdate`** —— 前者是响应有效期、后者是 CRL 有效期，本次相差 12h42m | — | `field-verified-baseline.md` |
| **V-1674** | **`CRLPublicationURLs` 的 `%%` 转义会落成单 `%` 字面文件名，并正确编码进证书 CDP**；同目录里规范命名的 `.crl` 是残留，不能用来判… | — | `field-verified-baseline.md` |
| **V-1675** | **补强 V-1413：NONCE 开关的完整落点是 `OcspSvc\Responder\<撤销配置名>\SigningFlags`（REG_DWORD），按撤销配置存、不是全局；文档路径里… | — | `field-verified-baseline.md` |
| **V-1676** | **改完 `SigningFlags` 必须成对重启 `OcspSvc` 与 `W3SVC`：只重启 `OcspSvc` 仍返回 `unauthorized (6)`** | — | `field-verified-baseline.md` |
| **V-1678** | **开 nonce 不改变 `This Update`：判「响应是否实时签名」与判「CRL 换没换代」是两件正交的事** | — | `field-verified-baseline.md` |
| **V-1679** | **开机竞态：`OcspSvc` 抢在 AD 域就绪前启动 ⇒ 加载不到签名证书（Application `id=23` / `0x8007054b`），`/ocsp` 签名路径 500，而带… | — | `field-verified-baseline.md` |
| **V-1707** | **Exchange 前端→后端 503 的官方最常见根因（Back End 未绑证书）在本环境不成立；真因是 Schannel `36871` 内部状态 `10013`… | — | `field-verified-baseline.md` |
| **V-1708** | **「外部客户端能连上 444」不能证明服务健康：不校验证书的探测会把前端 503 完全掩盖** | — | `field-verified-baseline.md` |
| **V-1709** | **TLS 服务器证书缺 SAN ⇒ 所有 Windows Schannel 客户端握手失败；Python `verify=False` 照常可用** | — | `field-verified-baseline.md` |
| **V-1716** | **证书修好后 EAC 页面恢复（503→200），但隔离区模块在 HTTP 侧无法判定** | — | `field-verified-baseline.md` |
| **A3** | **Windows 事件日志离线取证**（`wevtutil epl` 采集 → 离线解析 → Sysmon/Kerberos/登录判据 → 留存窗口）… | — | `capability-boundaries.md` |
| **A8** | **域控 / AD 取证**，离线库编辑路径 v1.31.29 已实测（服务运行必失败 / 停止后可写并生效）、**&#x53E6;有在线迁移 API 路&#x5F84;**（跨域，未覆盖）… | — | `capability-boundaries.md` |
| **A12** | **攻击链端到端验证**（L1–L6 分层，含**干净对照机证明不误报**； ** 扩至 Windows 成员机 + 域控**； **v1.31.0 复核纠错：更正 2 条判据 + 新增 5… | — | `capability-boundaries.md` |
| **A33** | **SYSVOL/GPO 后门取证**（GPO 对象 5136×9 有审计；SYSVOL 文件内容写入零审计——盲区实证 + 三条排查面） ／ 授权域环境域控… | — | `capability-boundaries.md` |
| **A35** | **AD CS 攻击面判定与吊销 / 证书映射判据**（ **ESC7 唯一有效路径 = CA 服务 SDDL** —— `Security` 是 **REG_BINARY** 自相对 SD… | — | `capability-boundaries.md` |
| **A46** | Windows 端点 AD CS ESC1/2/3/8 判据链闭环… | — | `capability-boundaries.md` |
| **A59** | Windows 端点用户生命周期事件基线（4720 用户创建 / 4724 密码设置 / 4726 用户删除 · Security 通道默认启用 · 反证实验验证） ／ VM4 Windows… | — | `capability-boundaries.md` |
| **A69** | AD CS Certifried（CVE-2022-26923）机器账户 `dNSHostName` 伪造全链… | — | `capability-boundaries.md` |
| **A70** | AD CS **用户 UPN 证书跨账户映射**成立 + 判据陷阱订正… | — | `capability-boundaries.md` |
| **A71** | AD CS **ESC11 阻断判据**（CA `InterfaceFlags` 含 `IF_ENFORCEENCRYPTICERTREQUEST(0x200)` ⇒ 不加密 RPC 证书请求… | — | `capability-boundaries.md` |
| **A72** | AD CS **ESC9 严格路径全链闭环**（受害者仅被授予 `GenericWrite` ⇒ **域 Administrator 接管**）：攻击者持对 A 的 GenericWrite… | — | `capability-boundaries.md` |
| **A73** | AD CS **ESC9 与 ESC1 的分界判据 —— 模板禁自定 SAN 时 CA 静默丢弃所供 SAN**：`msPKI-Certificate-Name-Flag` 清掉 `0x1`… | — | `capability-boundaries.md` |
| **A74** | AD CS **ESC9 条件模板的克隆工程判据（自建 / 发布 / 清理；不改既有模板、不重启 CA）**：New-ADObject -Type pKICertificateTemplat… | — | `capability-boundaries.md` |
| **A75** | AD CS **ESC11 判据双向实证（CA `InterfaceFlags` 的 `IF_ENFORCEENCRYPTICERTREQUEST(0x200)`）**：置位 ⇒ CA 拒绝不… | — | `capability-boundaries.md` |
| **A76** | **域账户密码事件 4723 / 4724 判别因子重定位 + Subject 归属陷阱**（反证实验闭环）：**区别不在「谁做的」而在「是否提供旧口令」**——ChangePassword… | — | `capability-boundaries.md` |
| **A77** | **组作用域 → 组事件 EID 三元组映射（通用/全局/本地 A/B 对照）**：创建 `4754/4727/4731` · 组变更 `4755/4737/4735` · **加成员 47… | — | `capability-boundaries.md` |
| **A78** | **强证书映射开关 `StrongCertificateBindingEnforcement` 的死开关判据（补丁依赖）**：置 `=2` 且**不重启**后，同一张… | — | `capability-boundaries.md` |
| **A79** | AD CS **ESC11 端到端 NTLM 中继链双向闭环**（`coerce_plus`(PrinterBug) 强制认证 + 第二台主机触发绕开 **NTLM 反射保护** + 中继到… | — | `capability-boundaries.md` |
| **A81** | **certipy ESC11 RPC 攻击客户端 arity 缺陷 + 5.0.4 静默吞线程异常 + 运行时补丁**：中继侧记 `Authenticating … SUCCEED` 后**… | — | `capability-boundaries.md` |
| **A83** | **coercion 强制认证原语的 L1/L2/L3 三层判据矩阵（`coerce_plus` 5 方法 · 逐方法重置中继器）+「`Exploit Success` ≠ 认证到达」**：P… | — | `capability-boundaries.md` |
| **A101** | **证书签发 `0x8007052e` 的根因判据 + `Resolve-DnsName` 读 hosts 陷阱**：向 AD CS 申请证书被拒 **`0x8007052e`… | — | `capability-boundaries.md` |
| **A102** | **跨「林」组事件的 AD 结构性边界 + 跨林成员事件形态**：跨林成员**只有 Domain Local 组能承载**… | — | `capability-boundaries.md` |
| **A103** | **跨林 RBCD 的「转介票据」识别特征 + impacket 跨 realm 路由缺陷**：跨林 S4U2Proxy 不返回服务票据而是 `krbtgt/<资源域>@<攻击域>` **转介… | — | `capability-boundaries.md` |
| **A104** | **`sIDHistory` 写入面 + `IDL_DRSAddSidHistory` 语义判据**：`sIDHistory` **不能经普通 LDAP 写入**… | — | `capability-boundaries.md` |
| **A105** | **ESC10 弱证书映射（含方法订正：ESC10 ≠ `altSecurityIdentities`）**：`altSecurityIdentities` 的 `X509:<I><S>` 属… | — | `capability-boundaries.md` |
| **A107** | **强映射缓解的真正机制：补丁后 CA 强制为证书打 object SID 扩展（跨机单变量）**：**缓解不在注册表值，而在 CA 侧** —— 未打补丁 DC 签出同一模板证书**无 ob… | — | `capability-boundaries.md` |
| **A109** | **`IDL_DRSAddSidHistory`（Add-ADReplSidHistory）可用性完整前置（推翻「语义不匹配」旧结论）**：该 API **在本环境可用**… | — | `capability-boundaries.md` |
| **A110** | **跨林 SID 过滤的 A/B 未决项（未控变量 = 认证方式）+「改 TDO 需重启 KDC」**：A 侧实测 —— 把资源域 SID 注入对端用户 `sIDHistory` ⇒ **跨林… | — | `capability-boundaries.md` |
| **A111** | **跨林 SID 过滤「方向错位」根因 + `EnableSIDHistory` 的反向语义**：真因 = netdom trust <DOMAIN_B> /domain:<DOMAIN_A… | — | `capability-boundaries.md` |
| **A112** | **跨林 SID 过滤「协议无关性」（推翻 NTLM vs Kerberos 假设）+ `4675` 全字段判据**：同一信任状态下 **Kerberos**… | — | `capability-boundaries.md` |
| **A114** | **LDAP 通道绑定阻断 LDAPS 中继（单变量）+ SMB→LDAP 中继工具边界**：`NTDS\Parameters\LdapEnforceChannelBinding` 缺席(0)… | — | `capability-boundaries.md` |
| **A126** | **大文件出域通道（零凭据）**：`vmrun` **无** `copyFileFromGuestToHost` ⇒ 宿主 HTTP PUT 接收端 + guest **curl.exe… | — | `capability-boundaries.md` |
| **A127** | **建子域（child domain）SOP**：成员服务器先装 **`AD-Domain-Services`** 角色 · **必须显式允许 DNS 委派**… | — | `capability-boundaries.md` |
| **A128** | **同林多域 vs 跨林的分水岭 = Universal 能否承载跨域成员**（同林 ✅ / 跨林 ⛔）· 共同限制 = **Global 不能有跨域成员**；同林跨域成员**必须走原生路径*… | — | `capability-boundaries.md` |
| **A130** | **krbtgt 轮换可验证三件套**：`msDS-KeyVersionNumber` 递增 + `PasswordLastSet` + 事件 **4724** · 第二次须与首次间隔 **≥… | — | `capability-boundaries.md` |
| **A157** | **DCSync / Kerberoast 实攻与留痕：默认审计就够（ · <LAB_DOMAIN> 单 DC · 授权靶场 · 未配任何 SACL）** ——  **DCSync 成功且默认… | — | `capability-boundaries.md` |
| **A158** | **`5136` 打通：根因是子类别 GUID 用错** ——  **`Directory Service Changes` 真实 GUID = `{0CCE923C}`**；我一直误用 {… | — | `capability-boundaries.md` |
| **A159** | **剩下的四件：`5137/5139/5141` 打通 · AS-REP 实攻 · DCSync-VSS 留痕 · WEF 现状（ · 同一台 2022 单 DC）** ——  **513x… | — | `capability-boundaries.md` |
| **A191** | **证书轮换证据面 + CSR 签发日志盲点**（ · Istio 1.31.1 · 已清理）——  **SVID 结构**：`subject=`空、issuer=O=cluster.loc… | Istio 1.31.1 · 已清理 | `capability-boundaries.md` |
| **A196** | **跨机 WEF source-initiated 推送打通（同域 Kerberos + 5985，不需要证书）+ 两个必修前置**… | 源机 Win10 18363 加域 → 收集器 Server 2022 · 实验保留供复测 | `capability-boundaries.md` |
| **A198** | **Istio 南北向 TLS / SDS / SNI 三模式闭环 + 证书加载失败的四个坑**（ · Istio 1.31.1 minimal · 自签 CA · 实验保留供复测）——  *… | Istio 1.31.1 minimal · 自签 CA · 实验保留供复测 | `capability-boundaries.md` |
| **A202** | **Istio 证书原地替换 6 秒热生效零重启；删掉证书 Secret 业务不中断（Envoy 沿用内存旧证书）**（ · Istio 1.31.1 · 实验保留）——  **原地替换 Se… | Istio 1.31.1 · 实验保留 | `capability-boundaries.md` |
| **A213** | **`$` 后缀隐藏账户的三枚举器交叉判据：`net user` 会把它过滤掉，只有 `Get-LocalUser` / `Win32_UserAccount` / 直接读 SAM 才看得见*… | Windows Server 2022 挖矿事件 | `capability-boundaries.md` |
| **A214** | **SID 尾号递增 = 账户被「删掉又重建」，判据是 SID 连续性而不是账户名**（ · 同上）——  本轮同一攻击窗口内 `4720` 连出三条，落点 SID 依次为 `…-1000`… | — | `capability-boundaries.md` |
| **A373** | **用户只描述现象时，关键词检索必然失准** —— 实测 5 个纯现象提问里 **4 个首位无关**（「磁盘满了」→ AD CS 证书日志、「服务器变卡」→ 建子域 SOP），原因不是排序差而… | — | `capability-boundaries.md` |
| **A542** | **打包签名 MSIX 的安装门槛与签名语义：要证书不进开发者模式，`Enterprise` 不等于正规**—— ① **两种形态门槛完全不同**：loose 注册要 AllowDevelo… | v2.10.12 · Win10 1909  V-1140 ~ V-1141 | `capability-boundaries.md` |
| **A543** | **卸载的部位要分开说：`WindowsApps` 删干净了，但证书还在 —— 随时能装回来**—— ① 打包安装的卸载**确实删掉 `WindowsApps` 下的整个包目录**… | v2.10.12 · Win10 1909  V-1142 ~ V-1143 | `capability-boundaries.md` |
| **A580** | **AD CS 的 OCSP 面：签名证书 / 管理入口 / 端点行为 / AIA / 留痕**… | v2.10.41 · VM5 Windows Server 2019 · lab1.com  | `capability-boundaries.md` |
| **A585** | **AD CS OCSP 吊销配置落地后的 Good 态 / 缓存假阴性 / nonce 语义 / 工具坑**… | v2.10.45 · VM5 WS2019 · lab1.com 主域控 · V-1402~ | `capability-boundaries.md` |
| **A603** | **P6 收官 · 四账户权限矩阵**（ · v2.10.61）： V-1457 —— 81 条端点并集 / 324 行矩阵，thanos 71 · monitor 70 · auditor… | v2.10.61 | `capability-boundaries.md` |
| **A668** | **8.0 默认 TABLE 仓库 + 多源第二个源缺账户时默认通道仍全绿**（v2.10.69 · §49.15）： V-1522 —— 两行通道 / 1045 只在通道级可见 / 三 uu… | — | `capability-boundaries.md` |
| **A715** | **Standalone CA 的 OCSP 签名证书申领被策略模块拒**（v2.10.80 · `ad-forensics.md`）： V-1573 —— `0x8009480f` 在 SA… | — | `capability-boundaries.md` |
| **A719** | **离线根下从属 CA 起不来（0x80092013）**（v2.10.80 · `ad-forensics.md` §2.3①）： V-1577 —— 根 CRL 入 Root/CA 存储… | — | `capability-boundaries.md` |
| **A720** | **根离线后从属 CA 仍工作，客户端「吊销未知」**（同上 §三）： V-1578 —— `certutil -CRL` 成功；客户端 CERT_TRUST_IS_OFFLINE_REVO… | — | `capability-boundaries.md` |
| **A721** | **Standalone CA 签 OCSP 签名证书的正解**（同上 §2.3③④）： V-1579 —— policy\EditFlags +EDITF_ATTRIBUTESUBJECT… | — | `capability-boundaries.md` |
| **A723** | **WS2022 的 Online Responder 管理面全无**（v2.10.80 · `ad-forensics.md` §七）： V-1581 —— `ocsp.msc` 不存在… | — | `capability-boundaries.md` |
| **A724** | **二层 PKI 跑通 OCSP 的四件前置**（v2.10.80 · `ad-forensics.md` §八）： V-1582 —— 私钥 ACL→NETWORK SERVICE / CD… | — | `capability-boundaries.md` |
| **A725** | **「数组控制器上的签名证书不正确」的两真因**（同上 §8.1）： V-1583 —— `MachineKeys` 私钥文件 ACL 缺失 + 未做「分配签名证书」… | — | `capability-boundaries.md` |
| **A726** | **OCSP 响应新鲜度判据订正**（同上 §8.3）： V-1584 —— `This Update` 停在旧 CRL 仍可返回 revoked；看 `Produced At` 前进 + … | — | `capability-boundaries.md` |
| **A727** | **客户端吊销三态必须分开判**（v2.10.80 · `ad-forensics.md` §九）： V-1585 —— 停站→0x40+0x1000000（不阻断）；已吊销→0x4；根层=0… | — | `capability-boundaries.md` |
| **A732** | **采集覆盖声明必须贯通到报告与门禁，且条件判据先核取值域**（v2.10.95 · `evidence-collection.md` §2.0d / delivery-chain-gate… | — | `capability-boundaries.md` |

## WEF / 事件转发

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-104** | E5 收口 WEF 日志转发**全链闭环**：5 处根因 + 字段保真 + **跨机读 Security 的真实权限层次** | — | `field-verified-baseline.md` |
| **V-395** | **WEF 图形路径 Win2019 DC 端到端闭环 —— 推翻三处旧认知（#18 从「阻塞」升「完全闭环」）** ——  VM1 <DOMAIN> Windows Server 2019… | — | `field-verified-baseline.md` |
| **V-533** | WEF 端到端未闭环，但「远程读安全日志」的身份上下文判据成立（ · 2022 单 DC + Win10 收集器 · 全程可回滚） | 2022 单 DC + Win10 收集器 · 全程可回滚 | `field-verified-baseline.md` |
| **V-566** | WEF 端到端失败的定位：故障在**收集器服务自身**（ **归因不完整，已被 V-568 订正/收窄 —— 引用本条必须同读 V-568**），且 EventCollector/Opera… | 2022 单 DC + Win10 Pro 源 · 收窄 V-533 | `field-verified-baseline.md` |
| **V-568** | WEF 的「访问被拒」要**先分层**：`WSManFault=5` 与「事件通道 ACL」是两个完全不同的层 —— 并订正 V-566 的归因层 | — | `field-verified-baseline.md` |
| **V-569** | WEF 的「访问被拒」有**三道门**，`RootSDDL` 不是唯一那道 —— 真正的门是 `Event Forwarding Plugin` 的**资源级 SDDL**，且**错误码变化本… | — | `field-verified-baseline.md` |
| **V-570** | `wevtfwd.dll` **不导出 `WSManEnumerate`** ⇒ collector-initiated 在本环境**结构性不可用**，与权限无关 | — | `field-verified-baseline.md` |
| **V-571** | source-initiated（源机推送）在本环境**可闭合**：`ForwardedEvents` 实测 0→7 条、事件源 `Active` 且心跳推进 —— **collector-i… | — | `field-verified-baseline.md` |
| **V-587** | 跨机 WEF **增量**转发的真实延迟：默认 `DeliveryMaxLatencyTime=900000`（**15 分钟**）⇒ **30–60 秒看不到事件不能判「不推」**； Ba… | — | `field-verified-baseline.md` |
| **V-653** | **WMI 永久订阅要按 consumer 能否执行代码分档，系统默认 SCM 订阅必须放行** | Win11 | `field-verified-baseline.md` |
| **A181** | **WEF 拒绝有「三道门」，`RootSDDL` 不是唯一那道：真正的门是 `Event Forwarding Plugin` 的**资源级 SDDL**，且「错误码是否前进」才是分层证据… | Server 2022 域控 + Win10 工作组源 · **订正 A180 / V-56 | `capability-boundaries.md` |
| **A182** | **`wevtfwd.dll` 不导出 `WSManEnumerate` ⇒ collector-initiated 在本环境**结构性不可用**，与权限无关… | 2022 域控 + Win10 双机同证 | `capability-boundaries.md` |
| **A183** | **source-initiated（源机推送）在本环境**可闭合**：`ForwardedEvents` 实测 0→7 条、事件源 `Active` 且心跳推进… | Server 2022 域控本机自转发 | `capability-boundaries.md` |
| **A197** | **跨机 WEF 增量转发的真实延迟 + 两个静默陷阱**（ · 同 A196 环境）——  **默认延迟 15 分钟**：未配 Batching 时 DeliveryMaxLatencyT… | — | `capability-boundaries.md` |

## 麒麟 / KYSEC / SELinux

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-35** | 坑·RHEL 适配麒麟仓库路径里 "2403" 不能省 | — | `field-verified-baseline.md` |
| **V-39** | 关键 CentOS 7 SELinux Enforcing 不影响取证链路 | — | `field-verified-baseline.md` |
| **V-50** | 已推翻麒麟 V10 跨内核 ISF ~~不可行~~ | — | `field-verified-baseline.md` |
| **V-288** | **S4 规则麒麟 V10 / kernel 4.19 回测（T2-14，）：召回 3/3、误报 0，并实测坐实一条判据字段口径缺陷** | — | `field-verified-baseline.md` |
| **V-289** | S4 规则内存镜像复算（vol3 `proc.Maps` 侧）——  麒麟 V10 / kernel 4.19 | — | `field-verified-baseline.md` |
| **V-393** | AArch64 Volatility 3 端到端复跑（ · T357 · 麒麟 aarch64 Kylin V10 Halberd 4.19.90-89.11.v2401）—— **更正 V… | T357 · 麒麟 aarch64 Kylin V10 Halberd 4.19.90-89 | `field-verified-baseline.md` |
| **V-866** | **麒麟 kysec 的拦截记录在 audit（`type=KYSEC_MODIFY`），不在 `/var/log/kysec.log`；`res` 不能判「拦没拦」**… | — | `field-verified-baseline.md` |
| **V-868** | **麒麟 `audit=0` 下 KYSEC 拒绝的留痕边界：fpro/ppro/kmod 零留痕，脚本/库拒绝仍进 `kysec.log`，且运行期无法补开** | — | `field-verified-baseline.md` |
| **V-869** | **麒麟 kysec 的状态切换本身留痕（`type=KYSEC_STATUS`，含 `old_status`/`uid`/`session`），但只存在于 audit；且配置文件与运行态会分… | — | `field-verified-baseline.md` |
| **V-872** | **「国产软件装上了但起不来」先量 ABI，别按血统选包：麒麟 V10 上是麒麟自建发行版、glibc 2.28，同一份 openGauss 换 openEuler 24.03 构建后 6 个… | — | `field-verified-baseline.md` |
| **V-873** | **麒麟 kysec「真拦住」长什么样：四型事件分开记、判据是 `denied` 不是 `res`、`name` 按挂载点相对 —— 并订正 V-866 / V-868 的 `res` 判读*… | — | `field-verified-baseline.md` |
| **V-875** | **kysec 联网控制（`netctl`）的拒绝有记录：`KYSEC_NETCTL`，带完整 `path` 与 `reason='unauthorized'` —— 四型事件至此齐了**… | — | `field-verified-baseline.md` |
| **V-876** | **kysec 的 `kmod` 是「模块防卸载」，不是「防加载」—— 所以 `modprobe` 永远成功且零记录，`rmmod` 才被拦**… | — | `field-verified-baseline.md` |
| **V-877** | **`rmmod` 失败的三种原因，退出码全是 1 —— 只有 stderr 文案能区分；而系统预置的"防卸载保护"根本不能用 `rmmod` 去验证**… | — | `field-verified-baseline.md` |
| **V-878** | netctl 拦的是「已连接 socket 的发包」，不是建连 | — | `field-verified-baseline.md` |
| **V-882** | SELinux `permissive=1` 的 AVC = **看见了，没拦住**；Enforcing 下只拦到 `entrypoint` | 10:31 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-894** | IMA appraise 真能拦（`EACCES` + `appraise_data` 记录），但 **`violations=0` 不能证明没拦**；binary_runtime_meas… | 11:14 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-897** | 运行期 `auditctl -e 0` **不等于**引导参数 `audit=0`：关档位挡不住 kysec 的拒绝记录 | 12:02~12:06 · 麒麟 V10 SP3 · 两轮 | `field-verified-baseline.md` |
| **V-898** | `auditd` 停掉 ≠ 灭迹：麒麟上 **journald 自己持有 audit netlink socket**，`messages` 还有一份 | 12:03~12:05 · 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-899** | kysec `kmod` 拒绝还有**第二个通道**：`dmesg` 的 printk（V-876 只记了审计侧）；`-n` 报错的真因是「模块还没加载」 | 12:04~12:05 · 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-900** | KYSEC 类型号清单：`1168` + `1450~1458`（9 个）；包内从未写过数字号，且 `VERIFY`/`PBLK`/`AVC` 三型一次都没提过 | 麒麟 V10 SP3 · 头文件 + | `field-verified-baseline.md` |
| **V-901** | `kysec_set` 的**假成功**：`rc=0` 但值没变 —— 判成败只能读回 `kysec_get` | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-911** | 麒麟的 `journal` 默认是 **volatile**（`/run/log` tmpfs）—— 一个 `mkdir` 就能翻转，反向 `rm` 不可逆 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-919** | IMA 的 `measure` 策略 **一条 audit 记录都不产生**，且 measurement 是「**每文件一次**」不是每事件一次 | 麒麟 V10 SP3 · kernel 4.19.90 | `field-verified-baseline.md` |
| **V-1371** | 麒麟 `kysec` 的 `kmod` 防卸载：`deny` 与全局开关 `=1` 时 `rmmod`/`rmmod -f` 都被拒（EPERM），而**全局切 0（permissive）或按… | — | `field-verified-baseline.md` |
| **V-1372** | 拦截留痕**只在 `dmesg`**：`KYSEC: <模块> is protected by kysec, rmmod not allowed`；`ausearch` 里 **0 条** | — | `field-verified-baseline.md` |
| **V-1373** | `kysec_get kmod -n <模块>` 对**不存在的模块**返回 **rc=0**，错误文案只在 stderr（`<名>: 模块名称错误 `） | — | `field-verified-baseline.md` |
| **V-1374** | `kmod` **只防卸载不防加载**（未签名自编模块 `insmod` 直接成功），且保护状态**不按模块名持久**——但 `/etc/kysec/db/whlist.db` 会留下模块名 | — | `field-verified-baseline.md` |
| **V-1530** | 麒麟 `vmrun stop soft` 不响应：Tools 状态 `unknown`，请求根本送不到（对照 6 s / 3 s 一次成功） | — | `field-verified-baseline.md` |
| **V-1605** | 内存镜像里能捞出勒索的 AES-256 密钥并解出文件 —— 但只对「调度连续」的实现成立（ · 麒麟 V10 真机 · v2.10.98） | 麒麟 V10 真机 · v2.10.98 | `field-verified-baseline.md` |
| **V-1606** | 内存镜像能捞出 ChaCha20 密钥并解出文件（ · 麒麟 V10 真机 · v2.10.99） | 麒麟 V10 真机 · v2.10.99 | `field-verified-baseline.md` |
| **V-1607** | Salsa20 的常量是「跨步」的 —— 用 ChaCha 的连续锚去扫，必然是 0 命中（假零）（ · 麒麟 V10 真机 · v2.10.99） | 麒麟 V10 真机 · v2.10.99 | `field-verified-baseline.md` |
| **V-1608** | 「用后即焚」不能按家族拍脑袋 —— 每块重建 state 并清零，仍被捞到（ · 麒麟 V10 真机 · v2.10.99） | 麒麟 V10 真机 · v2.10.99 | `field-verified-baseline.md` |
| **V-1609** | 24 字节 nonce 的变体能捞，但捞到的是「每文件一份子密钥」（ · 麒麟 V10 真机 · v2.10.100） | 麒麟 V10 真机 · v2.10.100 | `field-verified-baseline.md` |
| **V-1610** | AEAD（本实现形态）一份密钥都捞不到 —— 决定因素是「有没有稳定 state」，不是「用不用 AEAD」（ · 麒麟 V10 真机 · v2.10.100） | 麒麟 V10 真机 · v2.10.100 | `field-verified-baseline.md` |
| **V-1661** | 「不跳过内核函数」这条实现路径迁移到 `seq_read_iter` 挂点成立：两次实跑零 oops、可正常 `rmmod` | — | `field-verified-baseline.md` |
| **V-1670** | **`kobject_del` 之后即使把链表加回去，按名 `rmmod` 仍会 oops**：`free_module → kernfs_remove_by_name_ns` 空指针，唯一可… | — | `field-verified-baseline.md` |
| **A9** | **国产化麒麟 KYSEC 专项**（`audit=0` 零留痕盲区、标签机制、permissive 语义两态对照）；**标签机制已在 kylin-kysec-and-cloudnative… | — | `capability-boundaries.md` |
| **A309** | **信创底座选包：按 ABI 选，不按血统选**（ · v2.9.128）：① **同一软件只换构建目标，结果从"全部不可用"到"装通"** —— openGauss 24.03 构建在麒麟… | v2.9.128 | `capability-boundaries.md` |
| **A310** | **麒麟 kysec 真实拒绝的取证面（四型事件 + 归因字段 + 两种路径口径）**（ · v2.9.129/v2.9.130）：① **造拒绝的办法**：kysec_set fpro… | v2.9.129/v2.9.130 | `capability-boundaries.md` |
| **A312** | **麒麟 kysec 模块防卸载的取证面（`KYSEC_KMODULE` · 与"防加载"不是一回事）**（ · v2.9.131）：① **语义订正**：`kmod` 只管 delete_… | v2.9.131 | `capability-boundaries.md` |
| **A314** | **kysec 联网控制的真实边界（`connect` 不拦、`send` 才拦）**（ · v2.9.133 · V-878）：① 判据只能看**发包是否被拒**… | v2.9.133 · V-878 | `capability-boundaries.md` |
| **A315** | **kysec 模块防卸载「是否真生效」的复核口**（ · v2.9.133 · V-879）：① `kysec_set kmod` 对**未加载模块返回 0 却不写入**… | v2.9.133 · V-879 | `capability-boundaries.md` |
| **A318** | **SELinux `permissive=1` 的 AVC 是「看见了没拦住」**（ · v2.9.134 · V-882）：① 同一命令 Enforcing 下只产生 1 条 { ent… | v2.9.134 · V-882 | `capability-boundaries.md` |
| **A324** | **IMA 的四层假绿**（ · v2.9.135 · V-888）：① 接口在 + `violations=0` + 有条目 + 文件可随意改，**四件都不能证明度量在工作**；② pol… | v2.9.135 · V-888 | `capability-boundaries.md` |
| **A330** | **IMA appraise 真能拦，但 `violations=0` 证明不了没拦**（ · v2.9.136 · V-894）：appraise func=FILE_CHECK mask… | v2.9.136 · V-894 | `capability-boundaries.md` |
| **A333** | **运行期 `auditctl -e 0` 不等于引导参数 `audit=0`：关档位挡不住 kysec 拒绝记录，判「有没有记录」只认行数不认档位**… | v2.9.138 · V-897 | `capability-boundaries.md` |
| **A334** | **`auditd` 停掉 ≠ 灭迹：麒麟上 journald 自持 audit netlink socket，`messages` 由 `imjournal` 再复制一份；但 audit.… | v2.9.138 · V-898 | `capability-boundaries.md` |
| **A335** | **kysec `kmod` 拒绝还有第二个通道：`dmesg` 的 printk（V-876 只记了审计侧）；`-n` 报「模块名称错误」的真因是设置时模块还没加载，不是「必须用 `-f`」… | v2.9.138 · V-899 | `capability-boundaries.md` |
| **A336** | **KYSEC 类型号清单 `1168` + `1450~1458`（9 个）；包内从未写过数字号，`VERIFY`/`PBLK`/`AVC` 三型一次都没提过，`pblk` 有号无入口**… | v2.9.138 · V-900 | `capability-boundaries.md` |
| **A337** | **`kysec_set` 的假成功：`rc=0` 但值没变，判成败只能读回 `kysec_get`**（ · v2.9.138 · V-901）：两例独立复现 —— kysec_set k… | v2.9.138 · V-901 | `capability-boundaries.md` |
| **A347** | **麒麟的 journal 默认是 volatile（`/run/log` tmpfs），一个 `mkdir` 就能翻转，反向 `rm` 不可逆**：`journald.conf` 只有空 … | — | `capability-boundaries.md` |
| **A362** | **IMA `appraise` 的「拦截面」与「留痕面」是分离的**：`fowner` 限定单文件后，同一 `cat` 在四种状态下**都被拒（rc=1）**，但留痕不同 —— 37 条规则… | — | `capability-boundaries.md` |
| **A450** | **审计文件不走流复制：主库 3 次查询 +1,401 B，备库 +0 B** —— `.178`（openEuler）主、`.134`（麒麟）备，`gs_basebackup` 建备库，p… | — | `capability-boundaries.md` |
| **A578** | **麒麟 `kysec` 的 `kmod`（模块防卸载）面**（ · v2.10.39 · 麒麟 V10 / 内核 4.19.90）：①  **`deny` 下 `rmmod` 与 rmmo… | v2.10.39 · 麒麟 V10 / 内核 4.19.90 | `capability-boundaries.md` |
| **A593** | **P4 批次 · 基于现有虚拟机环境推进**（ · v2.10.54 · VM3 / K8S 三节点 / 麒麟 V10）：①  V-1439 logrotate 在父目录 775 下静默跳过… | v2.10.54 · VM3 / K8S 三节点 / 麒麟 V10 | `capability-boundaries.md` |
| **A594** | **P5 批次 · 全量推进**（ · v2.10.55 · VM3 / 麒麟 V10 / 纯本机）：①  V-1442 rsyslog $FileCreateMode 只改 mode 不改属… | v2.10.55 · VM3 / 麒麟 V10 / 纯本机 | `capability-boundaries.md` |
| **A596** | **P6 批次 · A4/A6/A7 推进**（ · v2.10.57 · 麒麟 V10 / K8S 三节点 / MQ 三节点）：①  V-1447 TongWeb 管理台审计＝… | v2.10.57 · 麒麟 V10 / K8S 三节点 / MQ 三节点 | `capability-boundaries.md` |
| **A597** | **P6 收尾 · 审计归因订正**（ · v2.10.58 · 麒麟 V10）： V-1450 —— v2.10.57 的 V-1447 把「失败登录后停服 +1 行」当成「登录进了审计」… | v2.10.58 · 麒麟 V10 | `capability-boundaries.md` |
| **A598** | **P6 续 · 审计粒度与致远日志布局**（ · v2.10.59 · 麒麟 V10）： V-1451 —— 有凭据后实测 TongWeb 8 审计粒度：**成功操作各 2 行**… | v2.10.59 · 麒麟 V10 | `capability-boundaries.md` |
| **A672** | **麒麟 `stop soft` 不响应根因是 Tools 状态 `unknown`，不是 `softPowerOff` 配置**（v2.10.69 · §49.16）： V-1530… | — | `capability-boundaries.md` |
| **A694** | **myisamchk `error: 140` 跨发行版成立**（v2.10.76 · §49.26）： V-1552 —— 同工具同表在 openEuler/glibc 2.38 与麒麟… | — | `capability-boundaries.md` |

## 数据库

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-60** | 三处"通性"被推翻 MySQL 8.4 的 `general_log` 与 MariaDB **差异明显** | — | `field-verified-baseline.md` |
| **V-62** | 推翻通行做法客户端历史默认文件名是 `~/.mariadb_history` | — | `field-verified-baseline.md` |
| **V-81** | P1 AD 数据库离线取证 与 SID History 伪造的检出判据 | — | `field-verified-baseline.md` |
| **V-343** | MariaDB `server_audit` | — | `field-verified-baseline.md` |
| **V-345** | 数据库客户端 history 落点实测（A-6/A-7，附三次 harness 假零溯源） | — | `field-verified-baseline.md` |
| **V-346** | PostgreSQL 残留面八项实测（A-11，含三条判据陷阱与两条部署坑） | — | `field-verified-baseline.md` |
| **V-347** | Redis 残留面六项实测（A-12，REPLICAOF 全链闭环 + 一条反直觉结论） | — | `field-verified-baseline.md` |
| **V-350** | MariaDB `server_audit` 轮转与留存策略（A-9 闭环 · 「删活动文件 ⇒ 审计静默中断」） | — | `field-verified-baseline.md` |
| **V-351** | Windows MariaDB/MySQL 客户端 **无 history 功能**（A-7 闭环 · 🚫 该证据面在 Windows 上恒为零） | — | `field-verified-baseline.md` |
| **V-390** | MySQL 8.0 CE 审计能力边界与五面实测（对照 MariaDB V-350 · T351 已闭环） | — | `field-verified-baseline.md` |
| **V-391** | MySQL 8.0 CE「非 CLI 客户端」取证面判据 | — | `field-verified-baseline.md` |
| **V-466** | **Edge InPrivate（无痕）不落盘判据（History + Cookie 双维）+ 被独占锁 SQLite 的采集法** ——  实测 · VM4 Win10 18363… | — | `field-verified-baseline.md` |
| **V-541** | `log_error_verbosity` 不是 8.0 才引入 —— 5.7.44 实测存在且默认 3，MariaDB 根本无此变量… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-542** | 「认证失败不留痕」是 MySQL 8.0+ 的专属行为 —— 5.7 默认 verbosity=3 就记，MariaDB 也记… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-543** | 认证失败的日志级别不同：MySQL 记 `[Note]`、MariaDB 记 `[Warning]`… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-544** | `log_timestamps` 决定时间戳且默认 UTC —— 跨机拼时间线默认差 8 小时… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-545** | binlog 里的口令形态两引擎相反：MariaDB 明文 / MySQL 哈希… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-546** | `log_bin` 默认值：5.7 OFF / 8.4 ON / MariaDB OFF —— 「默认开 binlog」是 8.0 起… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-548** | `mysql:5.7` 上游镜像不含 `mysqlbinlog` —— 且 `SHOW BINLOG EVENTS` 不能还原 ROW 数据… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-550** | 主库 binlog 记复制账号明文口令（MariaDB）—— MySQL 系是哈希… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-551** | 从库存复制账号明文口令（MariaDB `master.info`）—— MySQL 8 默认改存表… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-552** | failover 在 error log 上有完整前后状态 —— 但落点随 `log_error` 与 `log-basename` 变… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-553** | 从库 `general_log` 能证明「有事务被重放」但不含语句… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-554** | `log_slave_updates=0`（默认）⇒「从库 binlog 干净」≠「没被写过」… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-555** | relay log 可复原敏感字段明文 —— ROW 格式须 `mariadb-binlog -v`… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-556** | `binlog_format=ROW` ≠ 不可读 —— MariaDB 默认保留原始 SQL 全文… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-557** | 主库侧实时可见从库连接（`Binlog Dump`）—— 仅实时态，非历史… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-558** | MariaDB 无 `super_read_only` —— `read_only=ON` 不拦复制线程… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-595** | Redis 未授权写文件的**格式判据**：目标文件里出现 `REDIS0007` 魔数 = `SAVE` 铁证； 但 **redis 3.2 不记录命令** ⇒ `CONFIG SET` 的… | CentOS 7.9 + redis 3.2.12 · 授权应急响应靶机 <LAB_HOS | `field-verified-baseline.md` |
| **V-596** | 落盘物的**属主**是判定「redis 以什么身份运行」的唯一可靠判据； 单元文件 `User=redis` **推不出**实际运行身份（ · 同 V-595 环境） | — | `field-verified-baseline.md` |
| **V-597** | `rpm -V redis` 的 `S.5....T. c /etc/redis.conf` 是「暴露面已落地」的第一手证据； `bind 0.0.0.0` + 缺 `requirepass`… | — | `field-verified-baseline.md` |
| **V-601** | 用**退出码**判 redis 配置能否解析**不成立**（好配置与坏配置同为 `rc=1`）；`--test-memory` 与配置文件混用时 redis 报的「第 N 行」会**超出文件实… | — | `field-verified-baseline.md` |
| **V-615** | redis 的 `--port 0` 会让**完全正常的配置**也 `exit(1)`，而且报错只进 `logfile`、不进 stderr… | 同 V-613 环境 · redis 3.2.12 | `field-verified-baseline.md` |
| **V-616** | redis 报的「第 N 行」是**可算的**：文件行数 + 1 + argv 第几行（ · 同 V-615） | — | `field-verified-baseline.md` |
| **V-622** | `Accepted` 是 **verbose** 级日志：默认 `loglevel notice` 下 redis **完全不记录客户端连接** ⇒「redis.log 里没有连接记录」是假零 | redis 3.2.12 | `field-verified-baseline.md` |
| **V-627** | RPM 自带的 `redis-shutdown` 发的是**裸 `SHUTDOWN`（＝SAVE）**：每次 `systemctl stop` 都会落一个 **77 B 的 dump.rdb… | EPEL 7 `redis-3.2.12-2.el7` | `field-verified-baseline.md` |
| **V-668** | **数据库服务不可用时，MyISAM 表可直接读 `.MYD` 取证** | — | `field-verified-baseline.md` |
| **V-669** | **「Web 访问日志没有」≠「查不到入口」：第一顺位查应用数据库的账户表**（ · 教训） | — | `field-verified-baseline.md` |
| **V-673** | **skip-grant 重置是「制造暴露窗口」的操作：入口必须自检、动作必须 try/finally、配置必须字节级可回滚**（ · 上一次中断留下的现场） | — | `field-verified-baseline.md` |
| **V-674** | **判「是否免认证」只能看 `CURRENT_USER()`；免认证下 `ALTER USER` 必失败，5.7 只能 `UPDATE` + `FLUSH PRIVILEGES`** | — | `field-verified-baseline.md` |
| **V-677** | **phpStudy 类一体环境下 mysqld 由面板守护进程拉起，不是 Windows 服务；不停守护，停库/改配置/起库全线失效** | — | `field-verified-baseline.md` |
| **V-783** | **写操作结论要两条独立证据：抓包与数据库对账，「页面提示成功」不算落库**（ · SITE-09） | — | `field-verified-baseline.md` |
| **V-793** | **Redis 写文件痕迹的三个反直觉陷阱：取证方自己的命令会污染计数**（ · v2.9.93） | — | `field-verified-baseline.md` |
| **V-870** | **OceanBase CE 默认取证面：SQL 审计开着且带 `CLIENT_IP` 与 SQL 原文，但只是内存环形缓冲；落盘审计默认不写**… | — | `field-verified-baseline.md` |
| **V-871** | **openGauss 默认审计面：登录与用户级 DDL 默认就记，DML/SELECT 默认不记；审计落盘是二进制文件，`grep`/`strings`/`tail` 读它一律是假零**… | — | `field-verified-baseline.md` |
| **V-918** | 配置键是 **`log_format`** 不是 `format` —— 写错键 ⇒ `status=6/NOTCONFIGURED` ⇒ 起不来，但 **`enabled=1` 与 aud… | 麒麟 V10 SP3 · auditd 3.0 | `field-verified-baseline.md` |
| **V-920** | `0x1D` 是 **ENRICHED 的专属分隔符**，RAW 一条都没有 —— 上版「RAW 也含 `0x1D`」是混格式造成的假象 | 麒麟 V10 SP3 · auditd 3.0 | `field-verified-baseline.md` |
| **V-942** | `ddl_user` 的口令脱敏是**定长 8 星**，但 **DML 明细完全不脱敏** | — | `field-verified-baseline.md` |
| **V-946** | **整份移走 `0_adt` = 历史全灭 + 静默重建**；移回去也不会自动恢复写入 | — | `field-verified-baseline.md` |
| **V-949** | 正常轮转与「文件被移走」留下**同一条**记录 ⇒ 旧判据作废 | — | `field-verified-baseline.md` |
| **V-950** | 删掉一份**已封口**文件：SQL 侧静默、`pg_log` 留一行**带绝对路径**的 LOG、移回即恢复 | — | `field-verified-baseline.md` |
| **V-951** | **已封口**文件被改：与活动文件**同一规则**（逐行重算、改则 `f`、还原则 `t`） | — | `field-verified-baseline.md` |
| **V-952** | 编号撞车＝**追加**不是覆盖：同一文件里出现两段不相邻的时间 | — | `field-verified-baseline.md` |
| **V-954** | `sha_code is null` 永远 0 行：无值存的是字符串 `'null'` | — | `field-verified-baseline.md` |
| **V-960** | `flag` 置 0 = 单条隐身：20→19、`pg_log` 零行 | — | `field-verified-baseline.md` |
| **V-961** | 字段数改成未定义值：从该条起后续全部查不到，客户端无提示 | — | `field-verified-baseline.md` |
| **V-962** | `len` 改小：封存文件「截断可见性」，活动文件「自毁重建」且历史全丢 | — | `field-verified-baseline.md` |
| **V-963** | `audit_file_remain_time` 单独不删文件：它是"准入条件"不是"定时器" | — | `field-verified-baseline.md` |
| **V-964** | 超 `audit_space_limit` 就逐条删、**连正在写的文件一起删**、`done/` 全程为空 | — | `field-verified-baseline.md` |
| **V-965** | 幽灵 inode：文件被删后仍在写，`pg_query_audit` 返回 0 行，重启才恢复 | — | `field-verified-baseline.md` |
| **V-966** | `audit_data_format=csv` 可设、`SHOW` 返回 csv，但落盘**仍是二进制** | — | `field-verified-baseline.md` |
| **V-967** | 时间线只有秒、同秒不可排序、时移只能靠外部锚点 | — | `field-verified-baseline.md` |
| **V-968** | `+4` 两字节是 `fields`（字段数），不是事件类型 —— 订正 V-958 的成因 | 麒麟 V10 `.134` · openGauss 6.0.6 单机 · + 官方结构 | `field-verified-baseline.md` |
| **V-970** | 校验值真的会被比对，但**无法离线复算** ⇒ 现场只能依赖数据库自报 | — | `field-verified-baseline.md` |
| **V-973** | **清空发生在"读完之后"**：同一窗口连查三次，三个条数 | — | `field-verified-baseline.md` |
| **V-974** | 封存件改 `fields`：不重建不清空，只从该条起"不再读出" | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-975** | `fields=12`：条数不变、文件不变、零日志，但**字段整体左移一格** | — | `field-verified-baseline.md` |
| **V-976** | 分界线是"解析是否失败"，不是"改大还是改小" —— 订正 v2.9.159 的表述 | — | `field-verified-baseline.md` |
| **V-977** | 三参 `pg_query_audit(begin, end, directory)` 是离线取证通道：查副本不动副本 | — | `field-verified-baseline.md` |
| **V-978** | 13 字段（登出）记录改 `fields`：只有 `13` 安全，改小同样会让该条消失 | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-979** | 错位的完整映射：值向右错一格、最左列空出 | — | `field-verified-baseline.md` |
| **V-981** | `off+len-69` 只在 `len` 未被动过、且记录是 15 字段时成立 | — | `field-verified-baseline.md` |
| **V-984** | 三参查副本**不能免疫**：副本上的伪造一样出现 | — | `field-verified-baseline.md` |
| **V-985** | 往返完全可逆：改回原字节即复原，不留痕 | — | `field-verified-baseline.md` |
| **V-986** | `fields` 只有 **15** 这一档能造伪造，16 起**吞掉后续记录** | 麒麟 V10 SP3 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-987** | `len` 只能改小 —— 改大伪造**直接消失** | — | `field-verified-baseline.md` |
| **V-989** | 同一条记录、同一查询，**重复取样会偶发回落成 `null`** | — | `field-verified-baseline.md` |
| **V-991** | 空串是 **−66 ~ −68 三档**，不是 `−68` 孤例；机制是尾部 69 字节被记录边界切断 | — | `field-verified-baseline.md` |
| **V-992** | 同一档篡改：**同会话先预热**与**分两次连接**读到的是两种东西 | — | `field-verified-baseline.md` |
| **V-993** | 加一列不是让伪造「消失」，是让它**换形态**：`select *` 只给 2 字节 `36 55` | — | `field-verified-baseline.md` |
| **V-994** | `select *` 的脏值恒为 2 字节 `36 55`（字符 `"6U"`），与哪条记录无关、在文件里搜不到 | 麒麟 V10 SP3 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-995** | `select *` 的 2 字节与"重量级预热"无关 —— 收窄 V-982 的适用范围 | — | `field-verified-baseline.md` |
| **V-996** | 同一个 `len −68`，两种记录格式后果完全不同 | — | `field-verified-baseline.md` |
| **V-997** | `fields` 改大在 `select *` 下也是两种结局：出脏值 / 整条没了 | — | `field-verified-baseline.md` |
| **V-998** | 活动件上 `len −1` 与 `fields 13→16` 都**清空重建**，记录从 17 条掉到 3 条 | openEuler 24.03 + openGauss 6.0.6 极简安装 | `field-verified-baseline.md` |
| **V-999** | 触发点是「读」而不是「写」：写入后文件大小不变，第一次查询之后才 0 B | — | `field-verified-baseline.md` |
| **V-1000** | 对照组：写回**完全相同的字节**不会触发重建 | — | `field-verified-baseline.md` |
| **V-1001** | 判据按文件状态分叉：**先看大小与条数，再谈值** | — | `field-verified-baseline.md` |
| **V-1002** | 活动件的分界是「解析成败」：`fields` 改小不重建、`len` 改小才重建 | openEuler 24.03 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-1003** | `pg_log` 的 `audit file num 0 is corrupted.` ＝ 重建次数（文件被清空后唯一的残留证据） | — | `field-verified-baseline.md` |
| **V-1004** | 只改 `mtime` 不触发重建 —— 触发条件是「头部字段变了」而不是「文件被动过」 | — | `field-verified-baseline.md` |
| **V-1005** | 判据修订：三档现象对应三种结论，`mtime` 不算 | — | `field-verified-baseline.md` |
| **V-1006** | `len` **改大**在活动件上也触发重建（封存件上 `+1` 无害） | openEuler 24.03 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-1007** | `pg_log` 三行一组、粒度只到「文件号」：能计数不能定位记录 | — | `field-verified-baseline.md` |
| **V-1008** | 总表：哪些结论只在封存件成立 | — | `field-verified-baseline.md` |
| **V-1009** | 活动件上 `fields` 13→12：**值右错一格、最左列空出**（与封存件的 V-979 一致） | openEuler 24.03 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-1010** | 这种改法不重建、条数不变：三样"健康指标"全过，只有列内容能证明 | — | `field-verified-baseline.md` |
| **V-1012** | 中间档**不是单调的**：15→14 毁文件，15→13 不毁；13→11 毁，13→12 不毁 | — | `field-verified-baseline.md` |
| **V-1013** | `pg_log` 的重建痕迹：轮转与重启**都不丢**，且比审计记录本身长寿 | openEuler 24.03 | `field-verified-baseline.md` |
| **V-1014** | 审计文件**不走流复制**：主库 3 次查询 +1,401 B，备库 +0 B | — | `field-verified-baseline.md` |
| **V-1015** | 备库的审计是「**冻结快照**」：起点相同、少 18 条、**无任何报错** | — | `field-verified-baseline.md` |
| **V-1016** | 15 字段记录的坏档位不是周期 ⇒ **只有 13 / 12 两档安全，现场绝不能试**（试错那次就把文件清零） | openEuler 24.03 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-1017** | failover 的审计足迹：**只有提升方留一条 `system_switch`，原主库一条都没有** | — | `field-verified-baseline.md` |
| **V-1018** | failover 之后新主库**能读不能写**，而 `gs_ctl query` 说一切正常 | — | `field-verified-baseline.md` |
| **V-1019** | `gs_ctl switchover` 在主库侧执行会报 `completed` 却**什么都不做** | — | `field-verified-baseline.md` |
| **V-1020** | 主库宕机后备库不会自动提升 ⇒ **`Need repair` 就是「没切过」**，别信「我们切换过了」 | — | `field-verified-baseline.md` |
| **V-1021** | 环境前提 `most_available_sync=on` **不能**替代清空 `synchronous_standby_names`；配置文件写 `on` ≠ 运行时是 `on` | — | `field-verified-baseline.md` |
| **V-1022** | 主库重启后 `Need repair` 的备库**自动恢复** ⇒ **别急着 `gs_ctl build`**，先确认主库起没起 | — | `field-verified-baseline.md` |
| **V-1025** | 真 `kill -9`（不经 `gs_ctl`）同样不毁审计文件 —— 强化 V-1023 | — | `field-verified-baseline.md` |
| **V-1028** | 两节点 CM 集群上的干净切换：**只有变成主库那台记一条**，降级方一条都没有 | openEuler 24.03 + openGauss 6.0.6 + CM 两节点 | `field-verified-baseline.md` |
| **V-1029** | 装上 CM 之后 `kill -9` 主库**会自动 failover（16 秒）** ⇒ **杀库不产生可感知中断，别拿运维故障台账定入侵时间**（推翻 V-1020 的适用范围） | — | `field-verified-baseline.md` |
| **V-1030** | `detail_info` 是分「人为切换」与「宕机切换」的**唯一字段** ⇒ **只按 `type` 统计会把两种切换混成一个数**… | — | `field-verified-baseline.md` |
| **V-1031** | `kill -9 cm_server` ⇒ **自己爬起来、`dn` 一动不动** ⇒ **别把「CM 重启过」误报成「主备切过」**（两者是两层） | — | `field-verified-baseline.md` |
| **V-1034** | 用 `detail_info` 做合并指纹会造出 **142 条假交集**（现场最容易犯的错） | — | `field-verified-baseline.md` |
| **V-1035** | 备库**只写心跳、不写业务**（修正 V-1015「备库是冻结快照」的绝对化表述） | — | `field-verified-baseline.md` |
| **V-1036** | 记录总长＝`len` **字段本身**（含 20 B 头）——「203 B 附加块」的说法是错的 | — | `field-verified-baseline.md` |
| **V-1037** | 断电**不在审计文件里留痕**：断电前后**一字节不差** ⇒ 尾部完整不能证明「没断过电」 | — | `field-verified-baseline.md` |
| **V-1038** | 判断「断电」看**关机序列的有无**，不是看日志是否完整 | — | `field-verified-baseline.md` |
| **V-1039** | `journalctl --list-boots` 只有一条是**假零**；`pg_log` 文件数只说明「数据库重启过」，与机器重启无关 | — | `field-verified-baseline.md` |
| **V-1040** | `last` 里的 `still running` **不是**断电标志：结束时间在**下次启动时回填** | — | `field-verified-baseline.md` |
| **V-1041** | 装了 CM 之后，「合法运维停机」与「攻击者停库」**审计上完全分不出** | — | `field-verified-baseline.md` |
| **V-1042** | 两节点 CM 集群网络分区：**不是双主，是「备侧反复自封 + 主侧停服」** | 6.0.6 两节点 CM | `field-verified-baseline.md` |
| **V-1043** | `failover success` 可以 14 秒一条连刷 11 条，**全程一次都没服务过** | — | `field-verified-baseline.md` |
| **V-1044** | 同一故障，两轮记录条数 **11 vs 6** ⇒ 条数不可当次数 | — | `field-verified-baseline.md` |
| **V-1045** | 分区造成的数据丢失，**审计一个字都不说**；`id` 跳号还会把 3 行误判成 21 行 | — | `field-verified-baseline.md` |
| **V-1046** | 停服的那台，审计会「静止」94 秒一字节不动 | — | `field-verified-baseline.md` |
| **V-1047** | `CREATE TABLE` **不留审计**；「审计开着」≠「DDL 有记录」 | 同上 ·  1.4 项 | `field-verified-baseline.md` |
| **V-1048** | 分区 / build 重建**不抹历史**，但索引会停在重建时刻 | — | `field-verified-baseline.md` |
| **V-1049** | 有 `system_stop` ⇒ 是 **CM 停的**，不是人停的 | — | `field-verified-baseline.md` |
| **V-1050** | 只杀一台 `cm_server` 是「1 秒」的事，不是「CM 挂了」 | — | `field-verified-baseline.md` |
| **V-1051** | CM 全灭 58 秒：主库一秒没停写、审计一条没少 | — | `field-verified-baseline.md` |
| **V-1052** | CM 全灭在审计和 `pg_log` 里零记录，只有当场 `cm_ctl` 说得出 | — | `field-verified-baseline.md` |
| **V-1053** | CM 全灭能持续多久 = `60 − 当时的秒数 ` | — | `field-verified-baseline.md` |
| **V-1054** | `/var/log/cron` 每分钟都有 `om_monitor` 记录 ≠ 重启过 | — | `field-verified-baseline.md` |
| **V-1055** | CM 全灭期间备库不会被提升 —— 但只在「主库正常」时验证过 | — | `field-verified-baseline.md` |
| **V-1056** | `pg_log` 里 `synchronous master is now standalone` ＝ 主库已放弃同步，此后的提交可能没复制 | — | `field-verified-baseline.md` |
| **V-1057** | 「写挂住」出现，说明 CM **已经不在了**；CM 在的时候只会看到「只读/连不上」 | — | `field-verified-baseline.md` |
| **V-1058** | CM 恢复的瞬间，能写的主库**立刻变 Pending** —— 这是正确拒绝，不是故障 | — | `field-verified-baseline.md` |
| **V-1059** | `most_available_sync=on` 时降级提交：**80 次写只出去 38 次，丢 42 行，零告警** | — | `field-verified-baseline.md` |
| **V-1060** | 「审计里没有 DML」先查 `audit_dml_state`（**默认 0**）；开成 1 后完整 SQL 都在 | — | `field-verified-baseline.md` |
| **V-1061** | `gs_ctl query` 的 `Primary/Normal` **不能证明能写**——CM 在也一样 | — | `field-verified-baseline.md` |
| **V-1062** | `obd cluster list` 显示 `running` 时不代表库在跑——那是缓存 | OceanBase CE 5.0.1 单机 | `field-verified-baseline.md` |
| **V-1063** | `audit/` 下 `.aud` 文件数 = 启动次数，不是审计段数；6 个文件全是 0 字节 | — | `field-verified-baseline.md` |
| **V-1064** | `audit_log_enable=true` 能设上，`.aud` 仍是 0 字节；`audit_trail` 连 `NONE` 都报 4147 | — | `field-verified-baseline.md` |
| **V-1065** | 改了 obd 的 `config.yaml` 不等于改了参数——只有进了 `observer.config.bin` 的才算 | — | `field-verified-baseline.md` |
| **V-1066** | CE 5.0.1 没有 Oracle 模式，MySQL 租户也没有 `AUDIT` 语句——安全审计表永远是 0 行 | — | `field-verified-baseline.md` |
| **V-1067** | 内存审计只保留约 2 分钟：10 条标记 SQL 在 T+120 s 归零 | — | `field-verified-baseline.md` |
| **V-1068** | 重启把内存审计清零，且没有断档标记 | — | `field-verified-baseline.md` |
| **V-1069** | 经 obproxy 之后 `CLIENT_IP` 是代理地址，真实来源在 `USER_CLIENT_IP` | — | `field-verified-baseline.md` |
| **V-1070** | 失败登录不进 SQL 审计、只进 `observer.log`，而日志里的 `client_ip_` 才是真地址 | — | `field-verified-baseline.md` |
| **V-1071** | 2 副本集群停一台 = **整库停**，不是「降级可用」 | OceanBase CE 5.0.1 两节点 | `field-verified-baseline.md` |
| **V-1072** | `GV$OB_SQL_AUDIT` 是**实时聚合**：对端一停，那台的记录当场消失 | — | `field-verified-baseline.md` |
| **V-1073** | 审计跟着「**接收请求**」那台走，不跟 leader 走 | — | `field-verified-baseline.md` |
| **V-1074** | 同一条 SQL：`V$` 只本机、`GV$` 两台都有，**不重复不双写** | — | `field-verified-baseline.md` |
| **V-1075** | 重启后是全新实例，且被恢复期内部 SQL **瞬间灌满** | — | `field-verified-baseline.md` |
| **V-1076** | 没重启的那台，历史**一样会没**：环形覆盖，不是重启 | — | `field-verified-baseline.md` |
| **V-1077** | `observer.log` **不记普通 SQL 原文**：视图没了就是没了 | — | `field-verified-baseline.md` |
| **V-1078** | 失败登录**不进 `GV$`**，只落**被连的那一台** | — | `field-verified-baseline.md` |
| **V-1079** | 日志里的错误码是 **-4043**，不是客户端看到的 **1045** | — | `field-verified-baseline.md` |
| **V-1080** | 多机下落盘审计**仍 0 字节**，每台各建各的 `.aud` | — | `field-verified-baseline.md` |
| **V-1087** | **备库审计是「两段结构」：自己接的会话照写、回放的 DML 一条不写** | — | `field-verified-baseline.md` |
| **V-1088** | **备库上的写尝试在审计里完全静默 —— 只有 `pg_log` 的 `25006`** | — | `field-verified-baseline.md` |
| **V-1089** | **`set audit_dml_state=1` 会静默失败（`55P02`）—— 必须 `gs_guc reload` + `show` 复核** | — | `field-verified-baseline.md` |
| **V-1154** | **真 admin 重启后调度记录还在（MySQL 落库），与「最小 HTTP 桩内存清零」相反 —— 桩结论不可外推** | — | `field-verified-baseline.md` |
| **V-1163** | **回调慢响应会让「调度中心成功」与「执行器本地失败」同时为真 —— 两面记录错位** | — | `field-verified-baseline.md` |
| **V-1308** | `dnf history clear` 不是有效子命令：真实清理动作是删除 `history.sqlite*`（含 WAL） | — | `field-verified-baseline.md` |
| **V-1351** | MySQL `log_sink_syseventlog` **切成功但零输出** ⇒ 「配置生效」≠「日志进了 syslog」 | — | `field-verified-baseline.md` |
| **V-1352** | MySQL 8 的 `general_log` / `slow_log` 对 5,000 字符语句**不截断**（MariaDB 的 1,024 截断不可外推） | — | `field-verified-baseline.md` |
| **V-1354** | `dnf` 删 `history.sqlite` 会**自动重建空库**（文件存在性判据失效）；`/var/log/dnf.log` 才是独立留痕面 | — | `field-verified-baseline.md` |
| **V-1410** | 数据库 `query_log_limit` 截断不破坏行结构 ⇒「行数齐全」推不出「内容完整」 | — | `field-verified-baseline.md` |
| **V-1462** | MySQL 5.7.44 官方 Linux 二进制包在信创 Linux 上的工具集分层：同包不等于都能跑 | — | `field-verified-baseline.md` |
| **V-1463** | MySQL 5.7.44 默认取证面：binlog 与 general_log 默认全关，但错误日志默认记认证失败 | — | `field-verified-baseline.md` |
| **V-1464** | 同一口令动作在 general_log 与 binlog 里形态相反：一个遮蔽、一个留哈希 | — | `field-verified-baseline.md` |
| **V-1465** | general_log 自写不对称：开启动作不记、关闭动作会记 | — | `field-verified-baseline.md` |
| **V-1466** | Oracle MySQL 客户端 history（B2 挂账闭环）：只有交互会话写，非交互臂零写入 | — | `field-verified-baseline.md` |
| **V-1467** | MySQL 隔离部署的 `--defaults-file` 客户端假零：ping 失败不等于服务没起 | — | `field-verified-baseline.md` |
| **V-1468** | MySQL 一主两从同机/跨机对照：复制状态位不等于数据面，`master.info` 是凭据泄露面 | — | `field-verified-baseline.md` |
| **V-1469** | 从库 general_log 只记事务边界不记 SQL：按 INSERT 找复制重放必然假零 | — | `field-verified-baseline.md` |
| **V-1470** | MySQL 复制 STOP SLAVE 后延迟是 NULL 不是 0；恢复读数归零不等于数据补齐 | — | `field-verified-baseline.md` |
| **V-1471** | MySQL 离线工具锁与外层 RC 假零：innochecksum 不停服必失败，但 rc 可能是 0 | — | `field-verified-baseline.md` |
| **V-1472** | MySQL myisamchk error:140 边界：正样本也报错 ⇒ 是工具整体不可用，不是 5.7 系统表特殊 | — | `field-verified-baseline.md` |
| **V-1473** | MySQL UDF 提权：四个载体里三个是沉默的（error.log 零增量、binlog 只记 DDL、general_log 默认关） | — | `field-verified-baseline.md` |
| **V-1475** | MySQL `INTO OUTFILE` 的产物是 0666 world-writable，且只能落在白名单目录内 | — | `field-verified-baseline.md` |
| **V-1476** | 用 `general_log` 写 webshell：产物头三行是固定指纹，且「开启」这条不记 | — | `field-verified-baseline.md` |
| **V-1477** | MySQL `NO_AUTO_CREATE_USER` 只拦「无口令隐式建用户」，带 `IDENTIFIED BY` 的 GRANT 照样建后门号 | — | `field-verified-baseline.md` |
| **V-1478** | 事件 `STATUS=ENABLED` 不等于会执行；触发器副作用只在 binlog 里可见 | — | `field-verified-baseline.md` |
| **V-1480** | 两行判定：mysqld 以 root 跑 ⇒ UDF 即 OS root；plugin_dir 属主决定纯 SQL 侧能否投放 | — | `field-verified-baseline.md` |
| **V-1481** | MySQL 8.4 的 glibc2.28 构建在同一台机器上直接可跑：5.7 的 ncurses5 缺口不适用 | — | `field-verified-baseline.md` |
| **V-1482** | MySQL 8.4 默认 `log_bin=ON`，且 binlog 文件名是 `binlog.000001`（无主机名前缀） | — | `field-verified-baseline.md` |
| **V-1483** | MySQL 8.4 默认 `log_error_verbosity=2`：认证失败只留插件警告，没有 `Access denied` 文本 | — | `field-verified-baseline.md` |
| **V-1484** | MySQL 事件：同一条「ENABLED ≠ 会执行」，在 5.7 成立、在 8.4 不成立（默认调度器 ON） | — | `field-verified-baseline.md` |
| **V-1485** | MySQL 8.4 的数据字典在 `mysql.ibd`：`user.MYD` 那条离线取证路径不存在 | — | `field-verified-baseline.md` |
| **V-1486** | MySQL 8.4 的账户面：`GRANT ... IDENTIFIED BY` 成语法错误（1064），`mysql_native_password` 未加载（1524） | — | `field-verified-baseline.md` |
| **V-1487** | UDF 链在 8.4 仍成立，但 `mysql.func` 少了 `ret` 列：按 5.7 列名写死的巡检会直接报错 | — | `field-verified-baseline.md` |
| **V-1488** | MySQL 8.4 默认 `local_infile=0` 且额外监听 33060（X Plugin） | — | `field-verified-baseline.md` |
| **V-1489** | MySQL 8.0.45 是「混合态」：不能按大版本号推 8.4 的结论 | — | `field-verified-baseline.md` |
| **V-1490** | MySQL `mysql_native_password` 是三态，8.0 仍 ACTIVE | — | `field-verified-baseline.md` |
| **V-1491** | MySQL `mysql.func` 的 `ret` 列是 8.4 才消失，不是 8.0 | — | `field-verified-baseline.md` |
| **V-1492** | MySQL 认证失败在 error.log 是三态，8.0 默认最沉默（0 行） | — | `field-verified-baseline.md` |
| **V-1493** | MySQL 8.0 默认变量面与 8.4 同、与 5.7 反 | — | `field-verified-baseline.md` |
| **V-1494** | MySQL 8.0 UDF 链仍成立，四载体三个沉默，日志头文件跨三版本同构 | — | `field-verified-baseline.md` |
| **V-1495** | MySQL 8.0 数据字典进 `mysql.ibd`，建号语法与 8.4 同族 | — | `field-verified-baseline.md` |
| **V-1496** | MySQL 8.0 的变量面与工具链：两个认证变量并存、glibc2.28 直接可跑 | — | `field-verified-baseline.md` |
| **V-1497** | MySQL `history_long` 是环形 FIFO，且重启即清空 | — | `field-verified-baseline.md` |
| **V-1498** | MySQL `mysql.ibd` 可页级定位，但页头有非标准类型 | — | `field-verified-baseline.md` |
| **V-1499** | MySQL `plugin_dir` 属主错误利用链：判定条件是整条父路径，不是目标目录 | — | `field-verified-baseline.md` |
| **V-1500** | MySQL `--skip-grant-tables` 免密提权：启动行有痕，账户变更只进 binlog | — | `field-verified-baseline.md` |
| **V-1501** | MySQL 破坏性臂的「复原」必须带新凭据，否则复原本身制造第二个故障 | — | `field-verified-baseline.md` |
| **V-1511** | MySQL 8.0 GTID 复制：`AUTO_POSITION` 与位点仓库两态并存 | — | `field-verified-baseline.md` |
| **V-1512** | MySQL 8.0 半同步插件装上即生效，等待可量化 | — | `field-verified-baseline.md` |
| **V-1513** | MySQL 8.0 MGR：组件具备 ≠ 集群已组建 | — | `field-verified-baseline.md` |
| **V-1517** | `mysql.ibd` 页头口径订正：`FIL_PAGE_TYPE` 在偏移 24，V-1498 的「非标准类型」其实是 PREV 指针 | — | `field-verified-baseline.md` |
| **V-1518** | InnoDB 记录链的 `next_record` 是**相对位移**，不是绝对页偏移；clustered 字段序是「PK→trx→roll→其余」 | — | `field-verified-baseline.md` |
| **V-1519** | GTID 故障切换后 `PURGE` 会让第三个节点撞 1236；注入 `gtid_purged` 能「修好」复制但数据面仍在分叉 | — | `field-verified-baseline.md` |
| **V-1520** | 半同步从端失联：正常 2.9 ms，退化臂**等满 3.005 s** 才降级，且此后自动转异步、恢复后自动回同步 | — | `field-verified-baseline.md` |
| **V-1521** | 运行中 `INSTALL PLUGIN` 开半同步会与在途连接**脱同步**：`yes_tx` 恒 0、每笔等满 3 s | — | `field-verified-baseline.md` |
| **V-1523** | MGR 加入前必须清本地 GTID：否则 This member has more executed transactions than those present in the group… | — | `field-verified-baseline.md` |
| **V-1524** | MGR 故障转移时序：`kill -9` 主 → 7 s 判 `UNREACHABLE` → 23 s 新主可用 | — | `field-verified-baseline.md` |
| **V-1531** | MySQL 跨机半同步：RTT 0.43 ms 时平均等待 671→1138 µs，`wait_for_slave_count=2` 的代价就是 RTT | — | `field-verified-baseline.md` |
| **V-1532** | MySQL MGR 网络分区（进程未死）：约 18 s 被踢出，多数派照写，**恢复后自动回组**（不需人工 START） | — | `field-verified-baseline.md` |
| **V-1535** | 跨 AZ 语义（netem 单向 10/40 ms）：半同步代价 ≈ **RTT**，且只体现在 `wait_for_slave_count=2` 时 | — | `field-verified-baseline.md` |
| **V-1536** | MGR 分区踢出的精确时序：**5.99 s 标 UNREACHABLE → 再 16.0 s 移出组 = 22.0 s**，`expel_timeout=5` 只占其中 5 s | — | `field-verified-baseline.md` |
| **V-1539** | 双向延迟下更清楚：半同步的跨 AZ 代价 =「实测 RTT」，不是单程、也不是 RTT/2 | — | `field-verified-baseline.md` |
| **V-1540** | 丢包 ≠ 分区：30% 丢包 70 s 内**完全不判**，60%判出后 **26 s** 才移出；`unreachable_majority_timeout` 让少数派 **10 s 自杀式… | — | `field-verified-baseline.md` |
| **V-1545** | 「分区后必须 `RESET MASTER`」不是通用解法：只判 UNREACHABLE 而未被移出时，解除后 25 s 全部自愈，不做 RESET 直接 START 也回组（H1 被推翻） | — | `field-verified-baseline.md` |
| **V-1547** | MariaDB 10.11.18 与 MySQL 8.0.45 的**默认取证面**差异（10 项，取证脚本不能照搬字段名） | — | `field-verified-baseline.md` |
| **V-1549** | MySQL 8.0 系列 **EoL 终版**：8.0.46 与 8.0.45 默认取证面**零差异**，现场直接复用旧判据，别为「最新版本」重做基线 | — | `field-verified-baseline.md` |
| **V-1550** | MariaDB Galera 5.5.63 x86_64：老版本现场的 **6 个识别特征**与取证脚本的老语法分派 | — | `field-verified-baseline.md` |
| **V-1551** | MySQL 8.4.13 LTS 把版本号改成**四段**：现场版本识别必须换接口，`mysql_upgrade_history` 是免连库的版本史 | — | `field-verified-baseline.md` |
| **V-1552** | myisamchk `error: 140` **跨发行版成立**：不是 openEuler/glibc 2.38 特有，是工具与表组合的通病 | — | `field-verified-baseline.md` |
| **V-1553** | Galera 5.5 老构建在 OpenSSL 3 发行版：**mysqld 能起 + wsrep 插件在册 ≠ 集群能组**，wsrep_load(): dlopen(): libssl.… | — | `field-verified-baseline.md` |
| **V-1554** | 真 1.0 库（不是 1.1 软链）解除 Galera 5.5 的 `dlopen` 死结，**两节点 SST 真实成立** | — | `field-verified-baseline.md` |
| **V-1555** | Galera IST 的两个硬指纹与「IST 端口 = wsrep 端口 +1」且**只在传输期监听** | — | `field-verified-baseline.md` |
| **V-1557** | `grastate.dat` 的 `seqno: -1` **不代表没数据**：三态语义 + `gvwstate.dat` 才是成员真相 | — | `field-verified-baseline.md` |
| **V-1558** | Galera 全停后 bootstrap 被拒：`safe_to_bootstrap: 0` 是「能不能起」的硬闸门，日志只有 `Aborting` | — | `field-verified-baseline.md` |
| **V-1560** | Galera `pc.ignore_sb=true` 裂脑：两侧 `Primary`+`Synced`+**同 seqno**，但数据永久分叉，`cert_failures` 恒 0 | — | `field-verified-baseline.md` |
| **V-1561** | `mysqldump` SST 在 5.5.63 + provider 25.3.25 上**不可用**：provider 不传 `--auth`，客户端以 OS 用户连接被 1045 拒 | — | `field-verified-baseline.md` |
| **V-1564** | MariaDB **10.11 官方 bintar 自带的 galera-4（26.4.27）仍绑 `libssl.so.1.0.0`**：老库不只是 5.5 的问题 | — | `field-verified-baseline.md` |
| **V-1565** | galera-4 的 **IST 日志判据与 5.5 完全不同**：没有 `Receiving IST: N writesets, seqnos a-b` | — | `field-verified-baseline.md` |
| **V-1566** | MariaDB 10.x 判「SST 成功」多出四行：`SST received` → `Recovered view from SST` → SST succeeded for posit… | — | `field-verified-baseline.md` |
| **V-1567** | MariaDB 10.x 的 `gcache.recover=yes` 会重放 gcache… | — | `field-verified-baseline.md` |
| **V-1573** | Standalone CA 上用 `certreq` 申领 `OCSPResponseSigning`：模板已发布 + 合法 DNS SAN，仍被策略模块拒（`0x8009480f`） | — | `field-verified-baseline.md` |
| **A22** | **数据库取证（MySQL / MariaDB / PostgreSQL / Redis）**… | — | `capability-boundaries.md` |
| **A88** | **SRUM 与 Amcache 离线解析判据闭环** —— ** 格式判别（混用必失败 · 先看文件头再选工具）**：`SRUDB.dat` 头 `EF BB BF` = **ESE 数据库… | V-455 ·   Kali · ESE vs 注册表 hive 的工具分派 | `capability-boundaries.md` |
| **A99** | **Edge InPrivate 不落盘判据（History + Cookie 双维）+ 被独占锁 SQLite 的采集法**：**真实交互会话**下普通窗口访问 → History.url… | — | `capability-boundaries.md` |
| **A100** | **非 Edge 浏览器（Firefox）判据链：Cookie / 历史为明文（与 Chromium 系对照）**：`cookies.sqlite → moz_cookies.value` *… | — | `capability-boundaries.md` |
| **A170** | **数据库主从 / 复制形态取证：来源可证性与凭据泄露面在两引擎间相反** ——  **主库 binlog 记复制账号明文口令**… | MariaDB 11.8.6 用户级一主一从 | `capability-boundaries.md` |
| **A205** | **Redis 未授权写文件的「格式判据」：目标文件里出现 `REDIS00xx` 魔数 = `SAVE` 铁证**… | CentOS 7.9 + redis 3.2.12 · 靶机 `<LAB_HOST>` | `capability-boundaries.md` |
| **A206** | **落盘物属主是判定「redis 以什么身份运行」的唯一可靠判据；单元 `User=redis` 推不出实际身份**（ · 同上）——  单元文件写 `User=redis`，但 /var… | — | `capability-boundaries.md` |
| **A207** | **`rpm -V redis` 的配置差异 + `bind 0.0.0.0` + 缺 `requirepass` 三者同现 ⇒ 未授权访问已是事实，不必等流量证据**（ · 同上）——  实… | — | `capability-boundaries.md` |
| **A211** | **用退出码判 redis 配置可解析性不成立（好配置与坏配置同为 rc=1）；`--test-memory` 与配置文件混用时「第 N 行」会越界，说明错误来自 argv 不是文件**… | — | `capability-boundaries.md` |
| **A225** | **redis 的 `--port 0` 会让完全正常的配置也 `exit(1)`，且报错只写 `logfile` 不进 stderr**。配置自检正确仪器＝真实配置 加 零 argv 加 … | — | `capability-boundaries.md` |
| **A226** | **redis 报的「第 N 行」＝文件行数 加 1 加 argv 第几行**。行号越界即证明错误来自 argv，并可反推混入了几个参数项；`>>> '...'` 里的引号包裹是 argv 指… | — | `capability-boundaries.md` |
| **A232** | **redis 的 `Accepted` 连接行是 `verbose` 级日志，默认 `loglevel notice` 下完全不记录**⇒「redis.log 无连接记录」是假零。判有没有人… | — | `capability-boundaries.md` |
| **A245** | **Web 入口溯源（补齐攻击链第一环）**：① 判据 **V-668**（MyISAM 表可直接读 `data/<库>/<表>.MYD` 取证，不必起 mysqld）+ **V-669**… | — | `capability-boundaries.md` |
| **A246** | **MySQL 管理口令（root）自动化重置与免认证现场恢复（ 实战 · Server 2019 + phpStudy / MySQL 5.7.26 真机）**：① 脚本 scripts… | 实战 · Server 2019 + phpStudy / MySQL 5.7.26 真机 | `capability-boundaries.md` |
| **A307** | **国产数据库 · OceanBase CE 默认取证面**（ · v2.9.127）：① **SQL 审计默认开**（`enable_sql_audit=True`），GV$OB_SQL_… | v2.9.127 | `capability-boundaries.md` |
| **A308** | **国产数据库 · openGauss 默认取证面**（ · v2.9.128）：① **默认就记的**：登录成功 / **登录失败（带尝试账号与来源地址）** / 登出 / 用户级 DDL… | v2.9.128 | `capability-boundaries.md` |
| **A354** | **配置键是 `log_format` 不是 `format`**：写错键 ⇒ `status=6/NOTCONFIGURED` ⇒ 起不来，而 **`enabled=1` + auditc… | — | `capability-boundaries.md` |
| **A356** | **`0x1D`（GS）是 `log_format=ENRICHED` 的专属分隔符，RAW 里一条都没有**：同一动作成对对照 —— 同一 `type=PATH` 记录，RAW 以 cap… | — | `capability-boundaries.md` |
| **A377** | **统一审计策略不是 DML 审计的闸门，报「策略无效」前先排除自己的语法错** —— 本机 openGauss 6.0.6 的 `\h create audit policy` 有 **4… | — | `capability-boundaries.md` |
| **A378** | **`ddl_user` 的口令脱敏是定长 8 星，但 DML 明细不脱敏** —— 12 字符与 20 字符口令在 `identified by` 后**都是 8 个星**… | — | `capability-boundaries.md` |
| **A382** | **整份移走审计文件 = 历史全灭 + 静默重建** —— `mv 0_adt` 后 `count(*)=0` 且**无报错**、服务不中断；系统**自动新建** `0_adt`，首条 in… | — | `capability-boundaries.md` |
| **A385** | **正常轮转与「文件被移走」同痕 ⇒ 不能用 `create a new audit file` 判文件被动过** —— 该事件本轮出现 **24 次**，每次都是新文件首条；时间轮转/大小轮… | — | `capability-boundaries.md` |
| **A386** | **删一份已封口审计文件：SQL 静默、`pg_log` 留一行带绝对路径的 LOG** —— `mv 5_adt`（3,876 条）后总数 7,389→3,515、**SQL 无报错**、其… | — | `capability-boundaries.md` |
| **A388** | **编号撞车＝追加不是覆盖：单文件内出现两段时间洞** —— 把编号＝计数器下一个值的文件放回目录，轮转**直接在其尾部续写**（5 条→14 条、首条时间不变、不告警不换名）⇒ 归档文件放回… | — | `capability-boundaries.md` |
| **A390** | **`sha_code is null` 永远 0 行：无值存的是字符串 `'null'`** —— 全库 7,612 条时刻：`sha_code is null` 命中 **0**… | — | `capability-boundaries.md` |
| **A393** | **`f` 是"贴标签"不是"拦截"** —— 改 `login_success` 正文（`…:omm`→`…:adm`）⇒ `verify_result=f`，**该行照样被返回**… | — | `capability-boundaries.md` |
| **A396** | **`flag` 置 0 = 单条隐身：20→19、`pg_log` 零行** —— 一条带校验值的 `login_success` 记录头 `+6` 由 `01 00` 改 `00 00`… | — | `capability-boundaries.md` |
| **A397** | **字段数改成未定义值（15→14）：从该条起后续全部查不到** —— 同窗 **20→2**，损坏点之后全消失，文件大小与字节都不变，**客户端无任何提示**，`pg_log` 仅 1 行… | — | `capability-boundaries.md` |
| **A398** | **`len` 改小：封存文件"截断可见性"、活动文件"自毁重建"** —— 封存 `12_adt`：同窗 **20→2**、`pg_log` 1 行、文件本身不变、改回即恢复；活动 14_… | — | `capability-boundaries.md` |
| **A399** | **`audit_file_remain_time` 单独不删文件：它是"准入条件"不是"定时器"** —— 设 1 分钟（最小值）+ 默认 1 GB 空间上限：95 秒内文件 15→17、*… | — | `capability-boundaries.md` |
| **A400** | **超 `audit_space_limit` 就逐条删、连正在写的文件一起删、`done/` 全程为空** —— 设 1024 KB 后 `pg_log` 每 ~10 秒一对 WARNIN… | — | `capability-boundaries.md` |
| **A401** | **幽灵 inode：文件删了仍在写，查询 0 行，重启才恢复** —— 目录空后 `lsof +L1 \／ grep _adt` 见 gaussdb … 28w … 0_adt… | — | `capability-boundaries.md` |
| **A402** | **`audit_data_format=csv` 可设、`SHOW` 为 csv，落盘仍是二进制** —— 重启后新建文件头仍是 `41 55 00 00 …`（`AU` 帧）、字段仍是 4… | — | `capability-boundaries.md` |
| **A403** | **时间线只有秒、同秒不可排序、时移只能靠外部锚点** —— 同一连接：审计 `11:30:19`（`remote_port=NULL`）vs `pg_log` `11:30:19.965`… | — | `capability-boundaries.md` |
| **A404** | **`+4` 两字节是 `fields`（字段数），不是事件类型——订正「类型号是闸门」的成因** —— 三条独立证据：① 官方 AuditMsgHdr{signature[2], vers… | — | `capability-boundaries.md` |
| **A405** | **同一实例并存两种记录格式：13 字段无校验值、15 字段有** —— `0_adt` 60 条只有 `(0,13,1)` 30 条与 `(0,15,1)` 30 条，**成对出现**… | — | `capability-boundaries.md` |
| **A406** | **校验值真的会被比对，但无法离线复算 ⇒ 现场只能依赖数据库自报** —— 正向：把 `verify_result=true` 记录的 64 位校验值整体换 `000…0`（等长）⇒ **立… | — | `capability-boundaries.md` |
| **A409** | **清空发生在「读完之后」：同一窗口连查三次三个数** —— 查询窗口固定 `12:12:45~12:14:50`，改前 35 条 / 第 1 次 24 条（文件变 0 B）/ 第 2 次 3… | — | `capability-boundaries.md` |
| **A410** | **封存件改 `fields`：不重建不清空，只从该条起"不再读出"** —— 封存 `0_adt`（106 条 / 25,307 B）改 #50 `15→17`：同窗 **106→50**… | — | `capability-boundaries.md` |
| **A411** | **`fields=12`：条数不变、文件不变、零日志，但字段整体左移一格** —— 封存件 #50 改 12：`username` `omm→10`… | — | `capability-boundaries.md` |
| **A413** | **三参 `pg_query_audit(begin,end,directory)` = 离线取证通道：查副本不动副本** —— 副本 `/tmp/audbak/0_adt`：三参查询 **1… | — | `capability-boundaries.md` |
| **A414** | **13 字段（登出）记录改 `fields`：只有 `13` 安全，改小同样让该条消失** —— 封存 `0_adt` 的 `user_logout`（`len` 183/189）逐值实测… | — | `capability-boundaries.md` |
| **A415** | **错位的完整映射：值向右错一格、最左列空出（订正 V-975「左移」）** —— 15 字段记录改 `12`，15 列逐列：`userid` `10→<NULL>`（空出）、usernam… | — | `capability-boundaries.md` |
| **A416** | **13 字段记录改成 15：伪造出一个「校验失败」，而内容全真** —— 改后其余 13 列、时间、线程、端口**一字不变**、条数不变、文件不变、`pg_log` 零行，只有 sha_c… | — | `capability-boundaries.md` |
| **A417** | **`off+len-69` 只在 `len` 未被动过、且记录是 15 字段时成立** —— 15 字段记录该处是 `41 00 00 00`（长度前缀 65）；13 字段记录该处是 73… | — | `capability-boundaries.md` |
| **A419** | **`len` 分档：−1 字节即失效、−68 造出空串、+1 无害** —— 15 字段记录（`len` 284，尾部 `41 00 00 00` 在位）逐档：−1/−2/−69/−70 ⇒… | — | `capability-boundaries.md` |
| **A420** | **三参查副本不能免疫：副本上的伪造一样出现（收窄 V-977）** —— `cp 0_adt /tmp/audbak/`，在副本上把 #51 `fields` 改 `13→15`，三参查询… | — | `capability-boundaries.md` |
| **A421** | **往返完全可逆：改回原字节即复原，不留痕** —— 同一条 15 字段记录三次往返：`15→13→15`（中间 `sha`=`null`）、`15→17→15`（中间**该条 0 行**）… | — | `capability-boundaries.md` |
| **A422** | **只有 `fields`=15 这一档能造伪造，16 起吞掉后续记录** —— 13 字段 `user_logout`（`len`=189）保持 `len` 不变逐档写 `fields`：*… | — | `capability-boundaries.md` |
| **A423** | **`len` 只能改小：改大伪造直接消失（否掉「滑指针」预设）** —— 固定 `fields`=15，`len` 由原值 189 改到 200 / 220 / … / 600：**每档都回… | — | `capability-boundaries.md` |
| **A425** | **同一查询重复取样会偶发回落成 `null`——单次查询会漏** —— 同一条坏记录、同一形状重复取样：**固定前序 10 轮 ⇒ 伪造 8 / 正常 2**（第 2、7 轮）；**20 个… | — | `capability-boundaries.md` |
| **A426** | **最隐蔽的改法不是伪造而是「降级」：`len` 减 1 字节即落进「合法形态」** —— 15 字段 `login_success`（`len`=284）只改 `len`：**−1 ~ −6… | — | `capability-boundaries.md` |
| **A427** | **空串是 −66 ~ −68 三档，不是 `−68` 孤例；机制可算** —— 逐档扫 `len`（−1 ~ −70）：**−1~−65 ⇒ `'null'`**；**−66 ~ −68 ⇒… | — | `capability-boundaries.md` |
| **A428** | **同一档篡改：同会话先预热 vs 分两次连接，读到的是两种东西** —— `len −68`、同一窗口、5 种列清单各 10 轮：**分连接 ⇒ 全部空串 ×10**；**同会话… | — | `capability-boundaries.md` |
| **A429** | **加一列不是让伪造消失，是让它换形态：`select *` 只给 2 字节 `36 55`** —— #51 改 `fields=15`，5 种列清单各 10 轮：**`select *`… | — | `capability-boundaries.md` |
| **A430** | **`select *` 的脏值恒为 2 字节 `36 55`（字符 `"6U"`），与哪条记录无关、在文件里搜不到** —— 改 `fields=15` 后取样：**#51 得 36 55… | — | `capability-boundaries.md` |
| **A431** | **`select *` 的 2 字节与重量级预热无关（收窄 V-982）** —— 把预热从 `select *`+`json_agg` 换成 `select 1`：**`select *`… | — | `capability-boundaries.md` |
| **A433** | **`fields` 改大在 `select *` 下也是两种结局：出脏值 / 整条没了** —— #51（13 字段）改 `fields=15` ⇒ 4 行、**每轮 1 个异常值**… | — | `capability-boundaries.md` |
| **A434** | **活动件上 `len −1` 与 `fields 13→16` 都清空重建，记录 17→3** —— 在正在写入的 `0_adt` 上改一档头部字段：`len −1`… | — | `capability-boundaries.md` |
| **A435** | **触发点是「读」不是「写」** —— 写入篡改后立即取文件大小：3,699 B / 5,124 B **与基线相同**；**第一次查询之后**才变 0 B。 **与 V-971… | — | `capability-boundaries.md` |
| **A436** | **对照组：写回完全相同的字节不会重建** —— `tamper=none`（原样写回）后 3 次查询，文件 6,525→6,992→7,459→7,926 B **一路增长**，无 0 B。… | — | `capability-boundaries.md` |
| **A437** | **判据按文件状态分叉：先看大小与条数，再谈值** —— 活动件 0 B / 骤降 / 条数骤降 ⇒ 头部被改且**已有人查过**；封存件大小不变但某条读不出或值变 ⇒ 该条头部被改… | — | `capability-boundaries.md` |
| **A438** | **活动件的分界是「解析成败」，不是「改大改小」** —— 活动件上逐档改：**`fields 13→12` 与 `fields 15→13` 后文件继续正常增长**… | — | `capability-boundaries.md` |
| **A439** | **`pg_log` 的 `audit file num 0 is corrupted.` ＝ 重建次数** —— 四行日志… | — | `capability-boundaries.md` |
| **A440** | **只改 `mtime` 不触发重建** —— `os.utime()` 后大小与 md5 **完全不变**，3 次查询正常增长到 34,259 B / 144 条，`corrupted` *… | — | `capability-boundaries.md` |
| **A441** | **判据修订：三档现象对应三种结论，`mtime` 不算** —— 活动件 0 B/骤降/条数骤降 ⇒ 头部被改且**解析失败**（查 `pg_log` 有无 `is corrupted`）… | — | `capability-boundaries.md` |
| **A442** | **`len` 改大在活动件上也重建** —— 活动件上 `+1 / +10 / +100` 三档：**写入后文件还在（135,477 B），查询后一律 914 B / 4 条**，corr… | — | `capability-boundaries.md` |
| **A443** | **`pg_log` 三行一组、粒度只到文件号** —— 每次重建同毫秒出现 `LOG: invalid data in audit file 「<绝对路径>」` + WARNING: au… | — | `capability-boundaries.md` |
| **A444** | **总表：七种改法只有一种在两种文件上一致** —— `len −1`（静默降级 vs 0 B 重建）、`len −68`（空串 vs 重建）、`len +1`（无害 vs 重建）、fiel… | — | `capability-boundaries.md` |
| **A445** | **活动件上 `fields` 13→12：值右错一格、最左列空出** —— 把全部 45 条 13 字段记录改成 12 后对比同一登出行：`username` `omm`→**`10`**… | — | `capability-boundaries.md` |
| **A446** | **这种改法不重建、条数不变：三样健康指标全过** —— 文件 20,792→21,259 B（正常增长）、窗口 4→4 行、`corrupted` **+0**、类型不变。 **… | — | `capability-boundaries.md` |
| **A448** | **中间档不是单调的：15→14 毁文件，15→13 不毁；13→11 毁，13→12 不毁** —— 同一批记录逐档改 `fields`：**15→14 ⇒ 447 B、窗口 0 行、co… | — | `capability-boundaries.md` |
| **A449** | **`pg_log` 的重建痕迹：轮转与重启都不丢，且比审计记录长寿** —— 重启触发日志轮转后，旧文件 290,681 B **原样保留**、`is corrupted` **7 条一条不… | — | `capability-boundaries.md` |
| **A451** | **备库的审计是「冻结快照」：起点相同、少 18 条、无任何报错** —— 建备库两小时后同时查全天窗口：主库 **19:25:57 ~ 20:10:07 / 256 条**，备库 **19… | — | `capability-boundaries.md` |
| **A452** | **15 字段记录的坏档位不是周期：只有 13 / 12 安全** —— 逐档改 `fields`：**14 ⇒ 447 B（重建）**、13 ⇒ 不重建（降级）、12 ⇒ 不重建、**11… | — | `capability-boundaries.md` |
| **A453** | **failover 的审计足迹：只有提升方留一条 `system_switch`，原主库一条都没有** —— 对比两台：新主库 **1 条**… | — | `capability-boundaries.md` |
| **A454** | **failover 之后新主库能读不能写，而 `gs_ctl query` 说一切正常** —— `local_role: Primary` · `db_state: Normal` · … | — | `capability-boundaries.md` |
| **A455** | **`gs_ctl switchover` 在主库侧执行报 `completed` 却什么都不做** —— 同一对健康主备：**主库侧执行 ⇒ switchover completed… | — | `capability-boundaries.md` |
| **A456** | **主库宕机后备库不会自动提升 ⇒ `Need repair` 就是「没切过」，别信「我们切换过了」** —— 主库 `gs_ctl stop -m fast` 后等 30 秒：备库 **l… | — | `capability-boundaries.md` |
| **A457** | **`most_available_sync=on` 不能替代清空 `synchronous_standby_names`** —— failover 后无备库、写挂住：配置文件里 most… | — | `capability-boundaries.md` |
| **A458** | **主库重启后 `Need repair` 的备库自动恢复，不需要 `gs_ctl build`** —— 主库停掉 30 秒备库变 `Need repair`；主库 `start` 后约 8… | — | `capability-boundaries.md` |
| **A459** | **非正常关闭（`-m immediate`≈强杀）不会损坏审计文件** —— 关闭前 `0_adt` 96,837 B / `corrupted` **0** / 记录 **409**；… | — | `capability-boundaries.md` |
| **A461** | **真 `kill -9` 同样不毁审计文件（强化 V-1023）** —— 直接 kill `gaussdb` 主进程（比 `-m immediate` 更暴力）后重启：`0_adt` **… | — | `capability-boundaries.md` |
| **A462** | **环境前提 CM 是独立子包，`cmServerRelation` 须列全节点 ⇒ 单台装不了 ⇒ 问「有没有 CM」只能看 `cm_server` 进程、不能看装了什么包** —— 官方全… | — | `capability-boundaries.md` |
| **A464** | **两节点 CM 集群上的干净切换：只有变成主库那台记一条，降级方一条都没有** —— `ogcm1 .180` / `ogcm2 .178`… | — | `capability-boundaries.md` |
| **A465** | **装上 CM 之后 `kill -9` 主库会自动 failover（16 秒）⇒ 杀库不产生可感知中断，别拿运维台账定入侵时间**（推翻 V-1020 的适用范围） —— 10:09:0… | — | `capability-boundaries.md` |
| **A466** | **`detail_info` 是分「人为切换」与「宕机切换」的唯一字段，两种措辞固定** —— the standby do switchover success,now it is pr… | — | `capability-boundaries.md` |
| **A467** | **`kill -9 cm_server` ⇒ 自己爬起来、dn 一动不动 ⇒ 别把「CM 重启过」误报成「主备切过」** —— 强杀本机 `cm_server` 后：进程被重新拉起… | — | `capability-boundaries.md` |
| **A468** | **被杀的那台连 `system_stop` 都没有；而服务重启不重建审计文件** —— `kill -9` 后 ogcm1 侧 `10:08:50~10:14:00` 的系统事件**完全为空… | — | `capability-boundaries.md` |
| **A469** | **两节点审计完全独立：真实交集 0 条，登录只写被连的那台** —— 全窗口（09:55~10:10）用 `时间+type+client_conninfo` 做 key：ogcm1/dn_6… | — | `capability-boundaries.md` |
| **A470** | **用 `detail_info` 做合并指纹会造出 142 条假交集（现场最容易犯的错）** —— 按 `时间+type+detail_info` 做 key 得… | — | `capability-boundaries.md` |
| **A471** | **备库只写心跳、不写业务（修正 V-1015「备库是冻结快照」的绝对化表述）** —— ogcm2 在 `09:56:30~10:01:55` 期间**是备库**却有 64 条：来源构成 o… | — | `capability-boundaries.md` |
| **A472** | **记录总长＝`len` 字段本身（含 20 B 头），「203 B 附加块」的说法是错的** —— 按 `off += len` 从文件头走连续无断点：383577→383800→38410… | — | `capability-boundaries.md` |
| **A473** | **断电不在审计文件里留痕：断电前后一字节不差** —— `dn_6002/0_adt` 三次读数全为 **319,677 B**… | — | `capability-boundaries.md` |
| **A474** | **判断「断电」看关机序列的有无，不是看日志是否完整** —— 正常 `reboot` 的 `/var/log/messages` 有 The system will reboot now!… | — | `capability-boundaries.md` |
| **A475** | **`journalctl --list-boots` 只有一条是假零；`pg_log` 文件数只说明「数据库重启过」** —— `/var/log/journal` **不存在** ⇒ jo… | — | `capability-boundaries.md` |
| **A476** | **`last` 里的 `still running` 不是断电标志：结束时间在下次启动时回填** —— 本版曾判错：见 11:18 显示 `still running`、历史正常关机有结束时… | — | `capability-boundaries.md` |
| **A477** | **装了 CM 之后，「合法运维停机」与「攻击者停库」审计上完全分不出** —— 四种停法同一观测点：`cm_ctl stop`（整集群）/ `gs_ctl stop -m fast` / … | — | `capability-boundaries.md` |
| **A478** | **网络分区不是双主，是「两边都不服务」** —— 两机之间双向 `iptables DROP` 后 20 秒内，`ogcm1` 与 `ogcm2` **同时** local_role=Pe… | — | `capability-boundaries.md` |
| **A479** | **`failover success` 连刷 11 条，一次都没服务过** —— 分区 153 秒内 `ogcm1` 的 `system_switch` **11 条**，detail_i… | — | `capability-boundaries.md` |
| **A480** | **同一故障两轮条数 11 vs 6：条数不是次数** —— 第一轮分区 153 s 得 11 条，第二轮 79 s 得 **6 条**；且 `ogcm2` 侧从「1 条切换」变成… | — | `capability-boundaries.md` |
| **A481** | **分区造成的数据丢失，审计一个字都不说；`id` 跳号会把 3 行误判成 21 行** —— 原主 `ogcm2` 写 id 1~15、自封侧 `ogcm1` 写 34~224；恢复 + b… | — | `capability-boundaries.md` |
| **A482** | **停服的那台，审计会静止 94 秒一字节不动** —— `ogcm2` 的 `0_adt` 在 12:07:03 与 12:08:37 两次读数**完全相同**… | — | `capability-boundaries.md` |
| **A483** | **`CREATE TABLE` 不留审计：「审计开着」≠「DDL 有记录」** —— `audit_enabled=on`、`audit_system_object=67121159`，在… | — | `capability-boundaries.md` |
| **A484** | **分区 / build 重建不抹历史，但索引会停在重建时刻** —— `ogcm2` 在 12:13:05 整机重建… | — | `capability-boundaries.md` |
| **A485** | **有 `system_stop` 反而是「CM 停的」，不是人停的** —— 分区恢复后 CM 停 `ogcm2` 以便重建，审计留下 `system stop fast success`… | — | `capability-boundaries.md` |
| **A486** | **只杀一台 `cm_server` 是「1 秒」的事，不是「CM 挂了」** —— `cm_agent` 每 200 ms 探一次，发现不在就 `system()` 拉起：12:36:45… | — | `capability-boundaries.md` |
| **A487** | **CM 三层全灭 58 秒：主库一秒没停写、审计一条没少** —— `ogcm1` 侧 45 行探测全 `cms=0`，**每行都是 `INSERT 0 1`**，`adt` 每秒 +479… | — | `capability-boundaries.md` |
| **A488** | **CM 全灭在审计与 `pg_log` 里零记录，只有当场 `cm_ctl` 说得出** —— 46 s 窗口 `ogcm1` 111 条（`login`55+`logout`56）、og… | — | `capability-boundaries.md` |
| **A489** | **CM 全灭能持续多久 = `60 − 当时的秒数 `** —— `omm` 的 crontab 是 `*/1 * * * *` 拉 `om_monitor`。三次实测：`12:40:15`… | — | `capability-boundaries.md` |
| **A490** | **`/var/log/cron` 每分钟都有 `om_monitor` 记录 ≠ 重启过** —— 12:39:01 · 12:40:01 · 12:41:02 · 12:42:01… | — | `capability-boundaries.md` |
| **A491** | **CM 不在时备库不会被提升（只在主库正常时验证过）** —— 58 s 全灭期间 `ogcm2` 45 行探测每行都是 cannot execute INSERT in a read-o… | — | `capability-boundaries.md` |
| **A492** | **`pg_log` 里 `synchronous master is now standalone` ＝ 主库已放弃同步** —— 出现这一刻起，之后每次 `COMMIT` 都可能没传出去… | — | `capability-boundaries.md` |
| **A493** | **「写挂住」说明 CM 已经不在了** —— CM 在场时 quorum 一丢就把 dn 压成只读，写在 SQL 层被拒… | — | `capability-boundaries.md` |
| **A494** | **CM 恢复的瞬间能写的主库立刻变 Pending——这是正确拒绝** —— `13:39:11~13:39:56` 每秒写成功，`13:40:01` cron 拉起 CM，13:40:0… | — | `capability-boundaries.md` |
| **A495** | **`most_available_sync=on` 降级提交：80 次写只出去 38 次、丢 42 行、零报错** —— 原主 `13:38:21~13:39:56` 共 80 次 INS… | — | `capability-boundaries.md` |
| **A496** | **「审计里没有 DML」先查 `audit_dml_state`（默认 0）** —— `audit_enabled=on`、`audit_system_object=67121159` 都… | — | `capability-boundaries.md` |
| **A497** | **`gs_ctl query` 的 `Primary/Normal` 不能证明能写** —— 分区中同一刻 `local_role=Primary` / `db_state=Normal`… | — | `capability-boundaries.md` |
| **A498** | **`obd cluster list` 显示 `running` 不代表库在跑，那是缓存状态** —— 机器关机一晚后开机，`Status (Cached)` 仍是 `running`，同一… | — | `capability-boundaries.md` |
| **A499** | **`audit/` 下 `.aud` 文件数 = 启动次数，不是审计段数** —— 六次启动六个文件、**全部 0 字节**，期间做过建库/建表/增删改查/drop/失败登录；文件名里的 P… | — | `capability-boundaries.md` |
| **A500** | **`audit_log_enable=true` 能设上，`.aud` 仍是 0 字节；`audit_trail` 连 `NONE` 都报 4147** —— 三层排除：五个合法取值全 41… | — | `capability-boundaries.md` |
| **A501** | **改了 obd 的 `config.yaml` 不等于改了参数，只有进了 `observer.config.bin` 的才算** —— 加 `audit_trail: OS` / audi… | — | `capability-boundaries.md` |
| **A502** | **CE 5.0.1 没有 Oracle 模式，MySQL 租户也没有 `AUDIT` 语句，安全审计表永远 0 行** —— `ob_compatibility_mode='oracle'`… | — | `capability-boundaries.md` |
| **A503** | **内存审计只保留约 2 分钟：10 条标记 SQL 在 T+120 s 归零** —— T+0/10/60/120/180 s 命中 10/11/13/**0**/1，视图总量 990→1… | — | `capability-boundaries.md` |
| **A504** | **重启把内存审计清零且无断档标记** —— 重启前 `count=3385`、重启后 `60`，`min(request_time)` 晚于 `start_service_time` ⇒ 视… | — | `capability-boundaries.md` |
| **A505** | **经 obproxy 后 `CLIENT_IP` 是代理地址，真实来源在 `USER_CLIENT_IP`** —— 同一条 insert：直连 2881 两列相同；经 2883 时 CL… | — | `capability-boundaries.md` |
| **A506** | **失败登录不进 SQL 审计、只进 `observer.log`，且日志里的 `client_ip_` 才是真地址** —— 错口令登录 `ret_code=-1045` 计数 **0**… | — | `capability-boundaries.md` |
| **A507** | **2 副本集群停一台 = 整库停，不是降级** —— `kill -9` 掉 zone1 后从 zone2 执行 `select`/`insert`/`DBA_OB_SERVERS` 全部… | — | `capability-boundaries.md` |
| **A508** | **`GV$OB_SQL_AUDIT` 是实时聚合：对端一停，那台的记录当场消失** —— 停服前 `.178` 3,689 / `.180` 7,222；停后 `.178` **整台 0 行… | — | `capability-boundaries.md` |
| **A509** | **审计跟着「接收请求」那台走，不跟 leader 走** —— `t1` 副本 zone1=follower / zone2=leader，从 **follower** 执行 insert… | — | `capability-boundaries.md` |
| **A510** | **`V$` 只本机、`GV$` 两台都有：不重复不双写** —— 连 `.178` 插的记录只在 `.178` 的 `V$`、连 `.180` 的只在 `.180` 的 `V$`，两边 G… | — | `capability-boundaries.md` |
| **A511** | **重启后「有 1 万多条」是假象：全是恢复期内部 SQL** —— `.178` 重启后 `V$`=14,370 条，`min(request_time)` 比 start_service… | — | `capability-boundaries.md` |
| **A512** | **没重启的那台历史一样会没：环形覆盖，不是重启** —— `.180` 全程未重启，`V$` 10,394→4,415、老标记命中 0、窗口 119 秒… | — | `capability-boundaries.md` |
| **A513** | **`observer.log` 不记普通 SQL 原文：视图没了就是没了** —— 带唯一标记的 select 在两台日志里命中 0/0；日志只有告警、错误、参数变更、失败登录 ⇒ 订正 V… | — | `capability-boundaries.md` |
| **A514** | **失败登录不进 `GV$`，只落被连的那一台** —— 连 `.178`/`.180` 各错口令一次（相隔 8 ms），两台日志各 1 条、`GV$` 里 `ret_code=-1045`… | — | `capability-boundaries.md` |
| **A515** | **日志错误码是 `-4043` 不是客户端看到的 `1045`** —— 按 `-1045` grep 得 0 条 ⇒ 假零；要 grep 文本 `password error` / OB… | — | `capability-boundaries.md` |
| **A516** | **多机下落盘审计仍 0 字节，每台各建各的 `.aud`** —— `.178` 两个、`.180` 一个 `.aud` 全 0 B（期间有建表/insert/select/失败登录）；文件… | — | `capability-boundaries.md` |
| **A519** | **openGauss CM 主备的「审计归属面」（备库侧）**：① **备库审计是两段结构** —— 自己接的会话照写… | v2.9.200 · 两节点 CM | `capability-boundaries.md` |
| **A546** | **定时任务调度中心侧（真 `xxl-job-admin` + MySQL）：「运行中」「0 条日志」「多条记录」三种状态都不等于执行状态**—— ① **`trigger_code=500`… | v2.10.14 · XXL-JOB 2.4.0 / MySQL 8.0.46  V-115 | `capability-boundaries.md` |
| **A573** | **数据库日志面 · MySQL syslog 输出与长语句截断**（ · v2.10.34 · MySQL 8.0.46 / Ubuntu 22.04）：①  **log_sink_sys… | v2.10.34 · MySQL 8.0.46 / Ubuntu 22.04 | `capability-boundaries.md` |
| **A574** | **包管理器历史清理面 · `dnf` 删 `history.sqlite` 与 `autoheal` 分区恢复**… | v2.10.34 · openEuler 6.6 dnf 4.16.2 + 三节点 RMQ | `capability-boundaries.md` |
| **A608** | **MySQL 5.7.44 · 官方 Linux 包工具分层**（ · v2.10.62）： V-1462 —— mysqlbinlog/mysqld/perror 直接可跑，mysql 客… | v2.10.62 | `capability-boundaries.md` |
| **A609** | **MySQL 5.7.44 · 默认取证面**（v2.10.62）： V-1463 —— log_bin/general_log 默认 OFF，log_error_verbosity=3 且… | — | `capability-boundaries.md` |
| **A610** | **MySQL 5.7.44 · 口令形态**（v2.10.62）： V-1464 —— general_log 遮蔽成 `<secret>`，ROW binlog 却记 41 字符口令哈希… | — | `capability-boundaries.md` |
| **A611** | **MySQL 5.7.44 · general_log 自写**（v2.10.62）： V-1465 —— ON 不记、后续语句与 OFF 都记；log_output=FILE 时 gene… | — | `capability-boundaries.md` |
| **A612** | **Oracle MySQL 客户端 history · B2 闭环**（v2.10.62）： V-1466 —— `~/.mysql_history` / `_HiStOrY_V2_`… | — | `capability-boundaries.md` |
| **A613** | **MySQL --defaults-file 客户端假零**（v2.10.62）： V-1467 —— 只写 `[mysqld]` 时 ping 仍走 `/tmp/mysql.sock`；3… | — | `capability-boundaries.md` |
| **A614** | **MySQL 一主两从复制数据面**（v2.10.62）： V-1468 —— 状态位不等于数据面；master.info 25 行、第 6 行复制口令明文、第 4 行 host 长度 9… | — | `capability-boundaries.md` |
| **A615** | **MySQL 从库重放形态**（v2.10.62）： V-1469 —— general_log 记 BEGIN / Xid_log_event / Connect Out，不记 INSER… | — | `capability-boundaries.md` |
| **A616** | **MySQL 复制 STOP/START SLAVE**（v2.10.62）： V-1470 —— 暂停态 Seconds_Behind_Master=NULL 不可判，恢复后延迟回 0 仍… | — | `capability-boundaries.md` |
| **A617** | **MySQL 离线工具锁与外层 RC**（v2.10.62）： V-1471 —— 运行中 innochecksum 被锁且外层 RC=0 是管道假零；停服后 INNO_RC=0，状态须用… | — | `capability-boundaries.md` |
| **A618** | **MySQL myisamchk error 140 边界**（v2.10.62）： V-1472 —— 自建 MyISAM 正样本也报 140、CHECK TABLE 两表 OK、ldd… | — | `capability-boundaries.md` |
| **A619** | **MySQL UDF 提权：四载体里三个沉默**（v2.10.63 · §49 提权面）：V-1473 —— `mysql.func` 有行 + `plugin_dir` 新增同名 .so… | — | `capability-boundaries.md` |
| **A621** | **MySQL `INTO OUTFILE` 产物 0666 且只落白名单目录**（v2.10.63 · §49 提权面）：V-1475 —— 目录内写入成功、产物 `-rw-rw-rw-`… | — | `capability-boundaries.md` |
| **A622** | **`general_log` 写 webshell 的头三行指纹**（v2.10.63 · §49 提权面）：V-1476 —— 产物 760 B / 11 行，前 3 行是 mysqld… | — | `capability-boundaries.md` |
| **A623** | **MySQL `NO_AUTO_CREATE_USER` 不拦带口令的 GRANT**（v2.10.63 · §49 提权面）：V-1477 —— 无口令 GRANT → ERROR 11… | — | `capability-boundaries.md` |
| **A624** | **MySQL 事件 `STATUS=ENABLED` ≠ 会执行**（v2.10.63 · §49 提权面）：V-1478 —— `event_scheduler=OFF` 下事件仍 EN… | — | `capability-boundaries.md` |
| **A626** | **两行判定：属主与 plugin_dir**（v2.10.63 · §49 提权面）：V-1480 —— `mysqld --user=root` 时 `sys_exec('id')` 回读… | — | `capability-boundaries.md` |
| **A627** | **V-1481 —— MySQL 8.4 的 glibc2.28 构建直接可跑**（v2.10.64 · §49.10 8.4 差异面）： V-1481 —— mysql Ver 8.4.… | — | `capability-boundaries.md` |
| **A628** | **V-1482 —— MySQL 8.4 默认 log_bin=ON**（v2.10.64 · §49.10 8.4 差异面）： V-1482 —— `@@log_bin=1`、binlo… | — | `capability-boundaries.md` |
| **A629** | **V-1483 —— MySQL 8.4 认证失败默认无 Access denied 文本**（v2.10.64 · §49.10 8.4 差异面）： V-1483 —— 默认 log_e… | — | `capability-boundaries.md` |
| **A630** | **V-1484 —— MySQL 8.4 事件默认真执行**（v2.10.64 · §49.10 8.4 差异面）： V-1484 —— 8.4 `event_scheduler=ON`，建… | — | `capability-boundaries.md` |
| **A631** | **V-1485 —— MySQL 8.4 数据字典在 mysql.ibd**（v2.10.64 · §49.10 8.4 差异面）： V-1485 —— `data/mysql/*.MYD`… | — | `capability-boundaries.md` |
| **A632** | **V-1486 —— MySQL 8.4 账户面语法与插件变化**（v2.10.64 · §49.10 8.4 差异面）： V-1486 —— GRANT ... IDENTIFIED B… | — | `capability-boundaries.md` |
| **A633** | **V-1487 —— MySQL 8.4 的 UDF 链与 mysql.func 列变化**（v2.10.64 · §49.10 8.4 差异面）： V-1487 —— mysql.fun… | — | `capability-boundaries.md` |
| **A634** | **V-1488 —— MySQL 8.4 的 local_infile 与 33060**（v2.10.64 · §49.10 8.4 差异面）： V-1488 —— 默认 local_i… | — | `capability-boundaries.md` |
| **A635** | **MySQL 8.0.45 是混合态，不能按大版本推 8.4**（v2.10.65 · §49.11 8.0 三版本对照）： V-1489 —— 默认面… | — | `capability-boundaries.md` |
| **A636** | **MySQL mysql_native_password 三态：8.0 仍 ACTIVE**（v2.10.65 · §49.11 8.0 三版本对照）： V-1490 —— 5.7 是默认插… | — | `capability-boundaries.md` |
| **A637** | **MySQL mysql.func 的 ret 列是 8.4 才消失**（v2.10.65 · §49.11 8.0 三版本对照）： V-1491 —— SHOW CREATE TABLE… | — | `capability-boundaries.md` |
| **A638** | **MySQL 认证失败在 error.log 是三态，8.0 默认零行**（v2.10.65 · §49.11 8.0 三版本对照）： V-1492 —— 5.7 记 Access den… | — | `capability-boundaries.md` |
| **A639** | **MySQL 8.0 默认变量面与 8.4 同、与 5.7 反**（v2.10.65 · §49.11 8.0 三版本对照）： V-1493 —— `log_bin=1`… | — | `capability-boundaries.md` |
| **A640** | **MySQL 8.0 UDF 链与日志头三行跨三版本同构**（v2.10.65 · §49.11 8.0 三版本对照）： V-1494 —— 自编译最小 UDF 执行 `id` 回读 ui… | — | `capability-boundaries.md` |
| **A641** | **MySQL 8.0 数据字典进 mysql.ibd、建号语法同 8.4**（v2.10.65 · §49.11 8.0 三版本对照）： V-1495 —— `*.MYD` 无、字典在 m… | — | `capability-boundaries.md` |
| **A642** | **MySQL 8.0 两个认证变量并存、glibc2.28 直接可跑**（v2.10.65 · §49.11 8.0 三版本对照）： V-1496 —— 8.0 同时有 default_a… | — | `capability-boundaries.md` |
| **A643** | **MySQL history_long 环形 FIFO 且重启清空**（v2.10.66 · §49.12 B-4）： V-1497 —— 15 条标记语句只保留最后 10 条… | — | `capability-boundaries.md` |
| **A644** | **MySQL mysql.ibd 可页级定位但页头有非标准类型**（v2.10.66 · §49.12 B-4）： V-1498 —— 25 MB 文件中 9 个页含账户名/插件名… | — | `capability-boundaries.md` |
| **A645** | **MySQL plugin_dir 属主利用链的前置是整条父路径 x 权限**（v2.10.66 · §49.12 B-4）： V-1499 —— 目录 chmod 777 仍拒写… | — | `capability-boundaries.md` |
| **A646** | **MySQL --skip-grant-tables 免密提权与四载体留痕**（v2.10.66 · §49.12 B-4）： V-1500 —— CURRENT_USER()=skip-g… | — | `capability-boundaries.md` |
| **A647** | **MySQL 破坏性臂复原必须带新凭据**（v2.10.66 · §49.12 B-4）： V-1501 —— 改过口令后无口令复原连不上，被误判成实例没起；带口令后一次成功并六项归零复验… | — | `capability-boundaries.md` |
| **A657** | **MySQL GTID AUTO_POSITION 与位点仓库两态并存**（v2.10.68 · §49.14）： V-1511 —— 主从 gtid_executed 同为 :1-6；sl… | — | `capability-boundaries.md` |
| **A658** | **MySQL 半同步插件装上即生效且等待可量化**（v2.10.68 · §49.14）： V-1512 —— clients=1、yes_tx 0→1、tx_avg_wait_time=3… | — | `capability-boundaries.md` |
| **A659** | **MySQL MGR 组件具备不等于集群已组建**（v2.10.68 · §49.14）： V-1513 —— group_replication.so INSTALL 后 ACTIVE，但… | — | `capability-boundaries.md` |
| **A663** | **`FIL_PAGE_TYPE` 在偏移 24，V-1498 的「非标准页类型」是 PREV 指针**（v2.10.69 · §49.15）： V-1517 —— 1600 页九类分布与 … | — | `capability-boundaries.md` |
| **A664** | **InnoDB 记录链 `next_record` 是相对位移、clustered 字段序为 PK→trx→roll→其余**（v2.10.69 · §49.15）： V-1518 —— 受… | — | `capability-boundaries.md` |
| **A665** | **GTID 切换后注入 `gtid_purged` 会「修好复制但不修数据」**（v2.10.69 · §49.15）： V-1519 —— 1236 全文、注入后双 Yes + errno… | — | `capability-boundaries.md` |
| **A666** | **半同步退化与恢复可量化：3.005 s 降级、恢复后自动回同步**（v2.10.69 · §49.15）： V-1520 —— 2.9 ms / 3.005 s / status ON→O… | — | `capability-boundaries.md` |
| **A667** | **运行中开半同步会与在途连接脱同步（yes_tx 恒 0、每笔等满 timeout）**（v2.10.69 · §49.15）： V-1521 —— 必须启动时 plugin_load_a… | — | `capability-boundaries.md` |
| **A669** | **MGR 加入前必须 `RESET MASTER` 清本地 GTID（且它不清数据）**（v2.10.69 · §49.15）： V-1523 —— 011526/011522 被踢原文 +… | — | `capability-boundaries.md` |
| **A670** | **MGR 故障转移时序：7 s 判 UNREACHABLE、23 s 新主可写**（v2.10.69 · §49.15）： V-1524 —— super_read_only 1→0、从库… | — | `capability-boundaries.md` |
| **A673** | **MySQL 跨机半同步：多等一台跨机从 ≈ +467 µs（2×RTT）**（v2.10.70 · §49.16）： V-1531 —— RTT 0.430 ms、`count=1` 67… | — | `capability-boundaries.md` |
| **A674** | **MySQL MGR 纯网络分区：约 18 s 踢出（精确 22.0 s，见 A678）、多数派照写、解除后自动回组**（v2.10.70 · §49.16）： V-1532 —— 与 k… | — | `capability-boundaries.md` |
| **A677** | **跨 AZ 半同步代价 ≈ RTT，且只在 `wait_for_slave_count≥2` 时体现**（v2.10.71 · §49.17）： V-1535 —— netem 单向 10… | — | `capability-boundaries.md` |
| **A678** | **MySQL MGR 踢出端到端 22.0 s = 5.99 s 怀疑 + 16.0 s（10 传播 + 5 expel_timeout + 机制）**（v2.10.71 · §49.17）… | — | `capability-boundaries.md` |
| **A681** | **半同步跨 AZ 代价 = 实测 RTT（双向注入下差值 +20.95/+81.18 ms vs RTT 21.445/81.341）**（v2.10.73 · §49.18）： V-153… | — | `capability-boundaries.md` |
| **A682** | **丢包≠分区：30% 丢包 70 s 不判、60%26 s 移出；`unreachable_majority_timeout=10` 让少数派 10.0 s 自动只读**… | — | `capability-boundaries.md` |
| **A687** | **`RESET MASTER` 不是分区恢复通用解法：未被移出时解除后自愈，不做 RESET 直接 START 也回组**（v2.10.74 · §49.21）： V-1545 —— 309… | — | `capability-boundaries.md` |
| **A689** | **MariaDB 10.11.18 与 MySQL 8.0.45 默认取证面 10 项差异**（v2.10.74 · §49.22）： V-1547 —— log_bin/binlog_fo… | — | `capability-boundaries.md` |
| **A691** | **MySQL 8.0 系列 EoL 终版 8.0.46：与 8.0.45 默认取证面零差异，现场直接复用旧判据**（v2.10.75 · §49.23）： V-1549 —— 唯一 .gz… | — | `capability-boundaries.md` |
| **A692** | **MariaDB Galera 5.5.63 x86_64 老版本 6 个识别特征与老语法分派**（v2.10.75 · §49.24）： V-1550 —— `mysql.host`… | — | `capability-boundaries.md` |
| **A693** | **MySQL 8.4.13 LTS 四段版本号与 `mysql_upgrade_history` 离线版本史**（v2.10.76 · §49.25）： V-1551 —— VERSION… | — | `capability-boundaries.md` |
| **A695** | **Galera 5.5 老 provider 在 OpenSSL 3 发行版上的 dlopen 根因指纹**（v2.10.76 · §49.27）： V-1553 —— libssl.so… | — | `capability-boundaries.md` |
| **A696** | **真 1.0 库（非软链）可救活 Galera 5.5，两节点 SST 成立**（v2.10.77 · §49.28）： V-1554 —— xenial `libssl1.0.0` dp… | — | `capability-boundaries.md` |
| **A697** | **Galera IST 的两个日志指纹与 4569 端口只在传输期**（v2.10.77 · §49.28）： V-1555 —— Receiving IST: N writesets… | — | `capability-boundaries.md` |
| **A698** | **SST 恒失败只回 `failed: -1/-255` 时的两个本机根因**（v2.10.77 · §49.28）： V-1556 —— PATH 缺 `mysql`… | — | `capability-boundaries.md` |
| **A699** | **`grastate.dat` 的 `seqno: -1` 语义与成员真相**（v2.10.77 · §49.28）： V-1557 —— `-1` = 运行中或异常宕（不代表没数据）；非… | — | `capability-boundaries.md` |
| **A700** | **全停后 bootstrap 被拒的 `safe_to_bootstrap` 闸门**（v2.10.78 · §49.29）： V-1558 —— 该值为 0 时 wsrep::conne… | — | `capability-boundaries.md` |
| **A702** | **Galera `pc.ignore_sb=true` 裂脑：状态位全绿但数据永久分叉、`cert_failures` 恒 0**（v2.10.78 · §49.29）： V-1560… | — | `capability-boundaries.md` |
| **A703** | **`mysqldump` SST 在本构建不可用（provider 不传 `--auth`）**（v2.10.78 · §49.29）： V-1561 —— 客户端以 OS 用户连接得 10… | — | `capability-boundaries.md` |
| **A706** | **MariaDB 10.11 tarball 的 galera-4 仍绑 `libssl.so.1.0.0`**（v2.10.79 · §49.30）： V-1564 —— 依赖问题是构建工… | — | `capability-boundaries.md` |
| **A707** | **galera-4 的 IST 判据与 5.5 不同**（v2.10.79 · §49.30）： V-1565 —— 无 `Receiving IST: N writesets`，改看 I… | — | `capability-boundaries.md` |
| **A708** | **MariaDB 10.x「SST 成功」的日志组合**（v2.10.79 · §49.30）： V-1566 —— `SST received: <uuid>:N` + State tr… | — | `capability-boundaries.md` |
| **A709** | **MariaDB 10.x `gcache.recover=yes` 重放日志 + `safe_to_bootstrap` 闸门不变**（v2.10.79 · §49.30）： V-1567… | — | `capability-boundaries.md` |

## 勒索与响应

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-108** | 加密 DNS（DoT/DoH）外泄可见性含明文阳性对照 | — | `field-verified-baseline.md` |
| **V-137** | etcd 未启用静态加密：db 文件明文可解出 JWT 与私钥 | — | `field-verified-baseline.md` |
| **V-239** | 差集推导必须标注**依据类型**，且两类差集处置**方向相反** | — | `field-verified-baseline.md` |
| **V-311** | **HTTPS 下 Web 攻击流量取证：未解密态 `http.*` 判据全部归零，且这个「零」是判据失效而不是真零** ——  Kali 6.19.14 + nginx 1.30.1 + t… | — | `field-verified-baseline.md` |
| **V-313** | **Wireshark 4.6 已移除「用服务端 RSA 私钥解密 TLS」的通道（`tls.keys_list` 成 obsolete 且不生效）；但密码学上私钥仍能解开 premaster… | — | `field-verified-baseline.md` |
| **V-314** | **解密态检索的两个假零陷阱：`frame contains` 恒 0、`http.request.uri` 计数翻倍** ——  tshark 4.6.6 实测 | — | `field-verified-baseline.md` |
| **V-316** | **HTTP/2 档：未解密态同样 0 可见；解密后必须换用 `http2.headers.*`，`http.request.*` 完全不适用** ——  nginx `http2 on` +… | — | `field-verified-baseline.md` |
| **V-562** | Windows 侧勒索全链留痕；`vssadmin create shadow` 在 Win10 已不存在（ · Win10 18363 · 自写模拟器零恶意代码） | Win10 18363 · 自写模拟器零恶意代码 | `field-verified-baseline.md` |
| **V-628** | 蚁剑 / 菜刀族的**参数名就是连接密码**：`@eval($_POST['X'])` 里的 `X` 即口令 —— 比解密流量快一个数量级… | CentOS 7.9 · PHPEMS + PHP 5.6.40 · 靶机 <LAB_HO | `field-verified-baseline.md` |
| **V-698** | **冰蝎/哥斯拉可用「默认 key/pass」秒判家族，不必等流量解密** | — | `field-verified-baseline.md` |
| **V-706** | **靶场里的「内嵌 flag 的可执行文件」是判题器，不是后门；三判据可分开「构造痕迹」与「攻击痕迹」——混判会污染时间线与处置结论** | — | `field-verified-baseline.md` |
| **V-726** | 勒索加密会把自己的日志起点挤出留存窗口——「日志里没有加密起点」是加密造成的（ · Win7 SP1 · Security 20MB） | Win7 SP1 · Security 20MB | `field-verified-baseline.md` |
| **V-741** | 「应急取证完成」不等于「可以处置」：四档准入，证据离机是硬前置（ · Win7 SP1 勒索现场 · 业务方现场提问） | Win7 SP1 勒索现场 · 业务方现场提问 | `field-verified-baseline.md` |
| **V-745** | **两个口径打架时不要二选一，去加第三个口径**（ · Win7 SP1 勒索现场 · 同一现场翻了两次的复盘） | — | `field-verified-baseline.md` |
| **V-747** | **清零类与缺失类判据的前置动作：先读留存配置和最老一条时间戳**（ · Win7 SP1 · 通用化自「加密把日志起点挤出窗口」） | — | `field-verified-baseline.md` |
| **V-750** | **人工转录是高风险动作：IOC、邮箱、哈希、命名式一律取原始字节，禁止读屏抄**（ · Win7 SP1 · 勒索现场两处订正） | — | `field-verified-baseline.md` |
| **V-752** | **加密器的配置结构会以明文自泄：扩展名白名单、排除目录、时间窗都在二进制里，先找它再谈"为什么这个没加密"**（ · SITE-06 · Win2016 自研勒索 v1.0） | — | `field-verified-baseline.md` |
| **V-755** | **「零加密」不等于「加密失败」：先找排除规则，再谈异常**（ · SITE-06 · phpstudy_pro 184 封勒索信 / 0 加密） | — | `field-verified-baseline.md` |
| **V-757** | **加密文件尾的固定标记：可用于批量巡检与完整性判定，但没有解密价值**（ · SITE-06 · .LIVE 变种） | — | `field-verified-baseline.md` |
| **V-779** | **处置者自己造成的变更必须独立登记：GET ≠ 只读，「验证一下」会改数据**（ · SITE-09） | — | `field-verified-baseline.md` |
| **V-798** | **按扩展名批量清理 ≠ 安全清理：清理依据是「原始安装包差集」，不是扩展名**（ · v2.9.94） | — | `field-verified-baseline.md` |
| **V-799** | **变更的前置必须机检：没基线 / 没必选回滚就拒绝执行**（/27 · v2.9.96） | — | `field-verified-baseline.md` |
| **V-802** | **「恢复自己误删的文件」必须写明版本与字节差，不许说「原样恢复」**（ · v2.9.98） | — | `field-verified-baseline.md` |
| **V-1105** | **「已重置口令」不等于处置完成：改密码踢不掉已签发的 refresh token** | — | `field-verified-baseline.md` |
| **V-1156** | **调度中心 0 条日志 ≠ 没执行 —— 官方清理接口清得掉 admin 侧，清不掉执行器本地** | — | `field-verified-baseline.md` |
| **V-1273** | 私服凭据上线形态：`Authorization: Basic` 是 Base64 不是加密，解开即 `用户名:口令 ` | — | `field-verified-baseline.md` |
| **V-1586** | 从内存镜像静态定勒索家族：必须多类强特征交叉 + ASCII/UTF-16LE 双编码；单串命中会假阳性、单编码会假零 | — | `field-verified-baseline.md` |
| **V-1587** | 家族名 ≠ 能解密：WannaCry 的解密靠「内存里未被清理的素数」，重启即永久失去机会；No More Ransom 官方工具列表没有 WannaCry | — | `field-verified-baseline.md` |
| **V-1588** | 解密建议必须写成「家族 → 工具 → 硬前置 → 失败退路」四列，无解家族不编造解密方法 | — | `field-verified-baseline.md` |
| **V-1612** | 「扫到密钥」≠「能解密」：Windows 整镜像必须做候选筛选（ · 同 V-1611 镜像 · v2.10.101） | 同 V-1611 镜像 · v2.10.101 | `field-verified-baseline.md` |
| **V-1619** | Windows 连续 context 判据：state 可捞并解密，补 V-1610 未测分支… | `<LAB_HOST>` Windows Server 2022 真机 · v2.10.10 | `field-verified-baseline.md` |
| **A7** | **勒索软件应急**（行为三要素、止损优先、恢复四档、伪勒索 vs 真加密）… | — | `capability-boundaries.md` |
| **A30** | **加密 DNS（DoT/DoH）外泄可见性**（明文/DoT/DoH 三态对照：QNAME 明文仅存于明文 DNS） ／ 同机同抓包位三态对照（dumpcap + tshark）：明文 UD… | — | `capability-boundaries.md` |
| **A174** | **Windows 侧勒索全链留痕（ · Win10 18363 · 自写模拟器零恶意代码）** ——  **`vssadmin create shadow` 在 Win10 已不存在**… | Win10 18363 · 自写模拟器零恶意代码 | `capability-boundaries.md` |
| **A244** | **攻击链溯源可视化（处置后必出的交付物）**：① 规范 `templates/attack-chain-diagram.md` —— 五要素… | — | `capability-boundaries.md` |
| **A259** | **勒索事后「恢复路径可用性」四步判定**：① `vssadmin list shadows` 报「没有注册类」**不等于**没有卷影 —— 它是 VSS 的 COM 组件加载失败，查询根本没… | Win7 SP1 · SOLAR-PC | `capability-boundaries.md` |
| **A260** | **勒索事后取证的三条假零**：① **加密会撑爆日志窗口** —— `retention=false` + `maxSize=20MB` 时，加密产生的海量 4688/4656/5156 会… | Win7 SP1 · Security 20MB | `capability-boundaries.md` |
| **A268** | **处置准入判定：「应急取证完成」≠「可以处置」，证据离机是硬前置（ · Win7 SP1 勒索现场 · 业务方现场提问）**：① 客户问「现在可以处置了吗」时**不能只答「可以」**… | Win7 SP1 勒索现场 · 业务方现场提问 | `capability-boundaries.md` |
| **A273** | **报告自检的两个高危形态**：①  **「只有归因、没有实证」的句子必须逐条回查；更危险的是用自己的推测去解释自己的漏项** —— 现场：首轮清理漏改配置里的 flag 行与 loglev… | — | `capability-boundaries.md` |
| **A275** | **勒索器配置结构取证：白名单、排除表、时间窗都在二进制明文里**（ · SITE-06 · Win2016 自研加密器 v1.0）：① 现场三个反常用一份配置一次解释完 —— E:\php… | SITE-06 · Win2016 自研加密器 v1.0 | `capability-boundaries.md` |
| **A292** | **变更型处置的能力边界：能证明「变更生效 + 可回滚 + 无我方痕迹」，证明不了「没有误伤业务」**（ · v2.9.94）：① **能证明** —— 变更已生效… | v2.9.94 | `capability-boundaries.md` |
| **A529** | **「已重置口令」不等于处置完成：改密码踢不掉已签发的 refresh token**：`PUT /users/{id}/reset-password` 后会话数 **1→1**、攻击者 re… | v2.10.2 · Keycloak 26.8.1  V-1105 | `capability-boundaries.md` |
| **A599** | **P6 续 2 · 审计增量归因订正**（ · v2.10.60）： V-1453 —— 把昨天 +2/+4 行离线解密，全是 `TongWeb start／stop`；重启后四臂实测**每… | v2.10.60 | `capability-boundaries.md` |
| **A728** | **内存镜像定勒索家族要双编码 + 多特征交叉**（v2.10.88 · `ransomware-response.md` §9.1）： V-1586 —— ASCII 单扫会漏 UTF-16… | — | `capability-boundaries.md` |
| **A729** | **家族名不等于能解密，解密靠内存素数且重启即失效**（同上 §9.2）： V-1587 —— WannaKey/WanaKiwi 捞 `CryptReleaseContext()` 未清理的… | — | `capability-boundaries.md` |
| **A730** | **解密建议必须带硬前置与失败退路**（同上 §9.3）： V-1588 —— 写成「家族 → 工具 → 前置 → 退路」四列；无公开解密器就如实写并转离线备份/快照/卷影，不写「付赎金」 ／ | — | `capability-boundaries.md` |
| **A734** | **内存镜像提取勒索加密密钥（限「调度/state 连续且常驻」形态）**… | — | `capability-boundaries.md` |

## Web / 应用

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-71** | Web 中间件判据（nginx + Tomcat）：7 类篡改成对检出，并暴露 3 个假阳 | — | `field-verified-baseline.md` |
| **V-107** | .NET HttpModule 内存马 IIS 10 + .NET Framework 4.8 | — | `field-verified-baseline.md` |
| **V-143** | admission webhook 后门（MutatingWebhookConfiguration）：审计能同时看到「提交态」与「改写态」 | — | `field-verified-baseline.md` |
| **V-258** | **推翻 V-167 的核心断言：401/403/200 三档全部留痕** | — | `field-verified-baseline.md` |
| **V-298** | **.NET/IIS 内存马取证：查日志与看进程命令行「全都无效」，唯一稳定判据是三处文件同时存在** ——  IIS 10.0 / ASP.NET 4.x 集成管道实测注入 + 回滚 | — | `field-verified-baseline.md` |
| **V-304** | **Web Enrollment「用不了」的三层误判：`providers` 显示为空 ≠ 没配、401 不等于服务缺失、且 NTLM 用户名写错会伪装成「服务拒绝」** ——  <DOMAI… | — | `field-verified-baseline.md` |
| **V-317** | **服务端真相基准的两个坑：nginx `$request_body` 恒空；百分号编码让明文检索恒 0** ——  nginx 1.30.1 实测 | — | `field-verified-baseline.md` |
| **V-318** | 图片马「真被执行」的四档阶梯与取证面（A-13 收口 · nginx 1.30.1 + php-fpm 8.4.24（Kali，用户级双池） | — | `field-verified-baseline.md` |
| **V-319** | 「图片马可执行」在 nginx+php-fpm 上多一道门，与 Apache mod_php 不可互推 | — | `field-verified-baseline.md` |
| **V-320** | 「不拼接」的下一代 WebShell 让 §6.1 推荐的 A∨G 组合从 9/9 掉到 2/6；补 H1/H2 后回到 6/6 且误报 0/3（A-14 收口 | — | `field-verified-baseline.md` |
| **V-341** | `SecResponseBodyAccess` 的**出站检测效果**：五档可逆对照下"关=全零 / 开=全中" | — | `field-verified-baseline.md` |
| **V-344** | WebSocket 抓包判据六档实测（附一处「抓包丢包」假零的完整溯源） | — | `field-verified-baseline.md` |
| **V-349** | JSP/ASPX 栈混淆马四档阶梯（A-15 闭环 · 「看哪一面」决定判据成败） | — | `field-verified-baseline.md` |
| **V-354** | 内存马「清除后复验」第 5 项（JSP/Tomcat 三态对照 · T271） | — | `field-verified-baseline.md` |
| **V-371** | .NET 侧内存马：`Global.asax` 可行 + 清除后复验五态 + `web.config` 一行毁整站 | — | `field-verified-baseline.md` |
| **V-373** | .3 ·  P3 实证：`DomainUnload` 在回收瞬间执行（清除过程本身可被观测） | — | `web-security-forensics.md` |
| **V-375** | IIS ISAPI filter 收口：ABI 是三函数组，2214 的错误码本身就是答案 | — | `field-verified-baseline.md` |
| **V-379** | ISAPI filter 四层判据 + IIS 10 上「改不动响应」的实测边界 | — | `field-verified-baseline.md` |
| **V-380** | .NET/IIS dll 三注册形态与「全站 500」根因：`preCondition` 值决定成败 | — | `field-verified-baseline.md` |
| **V-381** | ASPX 侧封堵三形态（V-354 剩余）：只读 / 鉴权 / 上传端点全部 A/B 闭环 | — | `field-verified-baseline.md` |
| **V-387** | JSP 混淆马 · Kali Tomcat 11 判据扩展（V-349 判据体系补强 · **推翻 V-349④「`ex+ec` 编译期折叠为 `exec`」结论**） | — | `field-verified-baseline.md` |
| **V-396** | **B3-3 Item 6「凭据已轮换并留痕」+ Item 7「重建介质可信」IIS 降级实证** ——  VM1 Windows Server 2019 + IIS Default Web… | — | `field-verified-baseline.md` |
| **V-397** | **B3-3 Item 8「攻击机视角的处置痕迹留存」IIS 场景闭环** ——  Kali → VM1 IIS 跨机实证 | — | `field-verified-baseline.md` |
| **V-398** | **B3-3 Item 6/7/8「Java/Tomcat 场景」闭环 —— JDK 17 + Tomcat 9 + Derby 内嵌实测** ——  VM1 Windows Server 2… | — | `field-verified-baseline.md` |
| **V-407** | Windows 端点 IIS W3C 日志判据完全闭环 | P3c ·   VM1 Windows Server 2019 DC | `field-verified-baseline.md` |
| **V-456** | **Windows 用户/应用活动时间线载体判据：`WebCacheV01.dat`（M8 闭环）** | — | `field-verified-baseline.md` |
| **V-483** | **C2「C1 明文 HTTP」真载荷端到端闭环 —— 补强 V-388（仿真 beacon → 真 meterpreter + 跨主机）** ——  实测 · Kali… | — | `field-verified-baseline.md` |
| **V-496** | **IIS 内存马「清除后复验」五面框架 + 时序铁律（补强 V-298）** | — | `field-verified-baseline.md` |
| **V-549** | `sql_mode` 含 `NO_AUTO_CREATE_USER` 可作版本归因旁证… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-607** | 插件上传型 webshell：`access.log` 里 **`?<密码>=<随机数>` 的参数名就是一句话的连接密码**；六位数 POST 量级是「已长期操控」的判据… | — | `field-verified-baseline.md` |
| **V-629** | 冰蝎的默认密钥 `e45e329feb5d925b`（＝`md5("rebeyond")[:16]`）**不是连接密码**：看到它只说明攻击者用了默认配置… | 同 V-628 · 冰蝎 3.0 · `version2.php` | `field-verified-baseline.md` |
| **V-630** | 只有日志、没有响应体时，**响应字节数可以用来验证 flag 长度**：`GET /flag1 200 25` 直接排除了长度不符的候选（ · 同 V-628） | — | `field-verified-baseline.md` |
| **V-665** | **宽正则扫 webshell 误报率极高，必须「体积 + 危险函数 + 外部输入」三条件收紧** | — | `field-verified-baseline.md` |
| **V-666** | **Web 后门处置：删任务必须早于删文件，否则木马随下次触发复活** | — | `field-verified-baseline.md` |
| **V-672** | **管理面板类应用的凭据：先看面板本身，再翻配置文件**（ · 走了弯路） | — | `field-verified-baseline.md` |
| **V-679** | **「日志里没有攻击」先查「日志通道是否启用」：缺失有三种来源，只有「被清理」才是攻击行为**（ · Apache 2.4.23 + PHP 5.4.45 真机） | Apache 2.4.23 + PHP 5.4.45 真机 | `field-verified-baseline.md` |
| **V-683** | **「名字/位置像 webshell」不成立：判 webshell 用「危险函数命中数 ＋ 落地时间」双证**（ · 同靶场） | — | `field-verified-baseline.md` |
| **V-697** | **UEditor `catchimage` getshell 的取证要害是「上传源 ≠ 使用源」：按秒配对上传与首次访问，才能分出「工具机」和「操作机」** | IIS 10 ＋ UEditor 1.4.3 | `field-verified-baseline.md` |
| **V-702** | **Nacos 未授权的判据是「UA: `Nacos-Server` + 建号/枚举/删号三连 200」；而它真正的杀伤是配置中心里的明文口令** | Nacos 1.4.x | `field-verified-baseline.md` |
| **V-711** | **Nacos 用户表只能靠 API 枚举 —— 在 `derby-data` 二进制里 `grep` 用户名必然产生假阴性，会直接判反「后门是否留存」** | — | `field-verified-baseline.md` |
| **V-712** | **Nacos「建号成功」的判据是「用户列表响应体的字节增量」，不是 HTTP 200 —— 200 只表示请求被受理** | — | `field-verified-baseline.md` |
| **V-713** | **Nacos 的「未授权访问」与「登录成功」是两条不同的路，必须在时间线上分账 —— 判据是「有没有 accessToken」** | — | `field-verified-baseline.md` |
| **V-762** | **上传与注入的高危判据：三条独立证据不一致 / 载荷里已有执行动作**（ · SITE-07 训练集） | — | `field-verified-baseline.md` |
| **V-763** | **「200」不是判据：成败藏在响应体的「少数派」里 —— 响应体去重法**（ · SITE-07 训练集复检） | — | `field-verified-baseline.md` |
| **V-766** | **「文件在盘上」≠「马能用」：模板型 getshell 必须双验「路径可达 + 语法可解析」**（ · SITE-08 日志分析题） | — | `field-verified-baseline.md` |
| **V-769** | **403 的含义随环境而变：phpstudy/php-cgi 把「不存在的 `.php`」也返回 403，不能读成「存在但无权限」**（ · SITE-08） | — | `field-verified-baseline.md` |
| **V-776** | **`302` 不是判据，结论在 `Location` 里：「登录成功」「拿到权限」「被弹回」是三种事**（ · SITE-09 医院脱库） | — | `field-verified-baseline.md` |
| **V-777** | **多源攻击者分类是「四维」，不是请求总量；唯一得手的那个往往请求最少、最慢**（ · SITE-09） | — | `field-verified-baseline.md` |
| **V-790** | **Web 根的文件判定要用「原始安装包做清单差集」，不要用 grep 特征函数**（ · v2.9.93） | — | `field-verified-baseline.md` |
| **V-791** | **webshell 有没有在执行：看「响应体长度分布」，不看状态码**（ · v2.9.93） | — | `field-verified-baseline.md` |
| **V-792** | **配置中心未授权 ⇒ 凭据链：先去配置表里捞口令**（ · v2.9.93） | — | `field-verified-baseline.md` |
| **V-821** | **服务宿主进程的身份不在 `SYSTEM` 名下：`w3wp.exe` 的 `User` 是 `IIS APPPOOL\<池名>`** | — | `field-verified-baseline.md` |
| **V-833** | **webshell 执行侧的正确判据：池身份 + System32 + 父进程（双形态）；`csc/cvtres` 是天然误报源** | — | `field-verified-baseline.md` |
| **V-834** | **IIS access log 的 `cs-uri-query` 就是命令原文 —— 默认开启，优先于一切进程日志** | — | `field-verified-baseline.md` |
| **V-837** | **POST 型 webshell：命令原文全丢，默认 W3C 字段里连 `sc-bytes` 都没有，只剩 `time-taken`** | — | `field-verified-baseline.md` |
| **V-838** | **IIS access log 有写盘延迟 —— 刚发生的攻击可能还不在文件里** | — | `field-verified-baseline.md` |
| **V-842** | **判据只写 `w3wp.exe`，在 PHP 站点上 100% 假零 —— 父锚点必须是「容器工作进程集合」** | — | `field-verified-baseline.md` |
| **V-843** | **IIS + PHP 是「两跳」：`cmd ← php-cgi ← w3wp`，池名只在第二跳的命令行里** | — | `field-verified-baseline.md` |
| **V-844** | **`php.exe`（CLI）派生 `cmd` 与 webshell 完全同形 —— 拿它当锚点必误报** | — | `field-verified-baseline.md` |
| **V-847** | **IIS W3C 日志是 UTC，Windows 事件日志是本地时间 —— 同一动作差 8 小时** | — | `field-verified-baseline.md` |
| **V-848** | **Linux webshell 的执行侧：命令一结束就没有痕迹，只剩 audit 与 access log** | — | `field-verified-baseline.md` |
| **V-853** | **php-fpm 的 access log 直接给出 `pid=`（worker），与 audit 的 `ppid=` 一跳对接** | — | `field-verified-baseline.md` |
| **V-855** | **`Image` 条件不能锁死 `cmd.exe` —— JSP 的 `Runtime.exec` 不经 shell，实测漏 56%** | — | `field-verified-baseline.md` |
| **V-856** | **Tomcat 的归因锚点是 `-Dcatalina.base`；同机多 `java.exe` 时只能靠它** | — | `field-verified-baseline.md` |
| **V-857** | **IIS/ASPX 也有不经 shell 的派生 —— "锁死 `cmd.exe`" 是判据的错，不是某类容器的问题** | — | `field-verified-baseline.md` |
| **V-858** | **PHP 的 `proc_open` 数组形态不经 shell —— 三类容器全部存在"绕 shell"的写法** | — | `field-verified-baseline.md` |
| **V-863** | **PHP 七种起子进程方式 | — | `field-verified-baseline.md` |
| **V-864** | **先问数据源，再宣布能查什么：webshell「跑过什么命令」的四条路** | — | `field-verified-baseline.md` |
| **V-958** | 记录头的字段数（`fields`）是「校验闸门」：15→13 静默退出校验，SQL 里事件名一字不变 | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-1405** | 重启 `OcspSvc` 不刷缓存：响应缓存位于 **IIS ISAPI 扩展内存**（不在 OcspSvc 进程）、有效期 = 生成它的 CRL 有效期 | — | `field-verified-baseline.md` |
| **V-1425** | MaxNumOfRequestEntries 是否生效取决于 W3SVC 重启；双条目被拒是 HTTP 200 + 5 B（新变量） | — | `field-verified-baseline.md` |
| **V-1433** | TongWeb 授权只校验到期日，且只在启动时校验一次：启动后把时间改回过期区间仍继续服务 | — | `field-verified-baseline.md` |
| **V-1434** | TongWeb 落地形态与进程指纹：HTTP 默认 8088、管理台 9060 强制 HTTPS、命令行四个专属参数 | — | `field-verified-baseline.md` |
| **V-1435** | TongWeb 应用层三层假零：server.log 不记请求、access log 默认关、audit.log 是密文；只有内核 execve 兜底 | — | `field-verified-baseline.md` |
| **V-1436** | TongWeb 的 server.log 是当日日期文件的硬链接别名：删掉主名后副本与写入都不受影响 | — | `field-verified-baseline.md` |
| **V-1441** | TongWeb 配置不在安装根 conf：管理台凭据是密文不可读，三层假零有明确配置根因 | — | `field-verified-baseline.md` |
| **V-1443** | 订正 V-1433：TongWeb 改回真实时间后应用重新初始化会报 License error，但主进程仍在服务 | — | `field-verified-baseline.md` |
| **V-1447** | TongWeb 管理台审计是「64 KB 缓冲 + 定长密文」：运行期不落盘，停服才 flush 出 1 行 | — | `field-verified-baseline.md` |
| **V-1450** | 判审计增量必须做「不操作」对照臂；TongWeb 管理台登录是前端 RSA，明文重放不可用 | — | `field-verified-baseline.md` |
| **V-1451** | 判「某类操作是否被审计」必须先证明探针真的到达被判定的那一层（**订正 V-1450**）；TongWeb 8 审计粒度＝成功操作各 2 行、失败登录 0 行 | — | `field-verified-baseline.md` |
| **V-1452** | 致远 V5（A8-N + TongWeb）现场只有两处日志出口、console.xml 必须停服改（**补强 V-1435 / V-1434**，非新机制） | — | `field-verified-baseline.md` |
| **V-1453** | 审计增量归因必须把启停事件逐行剥离；TongWeb 8 每个动作 1 行、启停各 1 行（**订正 V-1451**） | — | `field-verified-baseline.md` |
| **V-1454** | TongWeb 审计明文有在线/离线两条路；四权分立下系统管理员无权看审计；磁盘密文变长且可全量离线解 | — | `field-verified-baseline.md` |
| **V-1457** | TongWeb 8 四权分立权限矩阵：monitor 与系统管理员几乎同权，审计页只有 auditor 可读 | — | `field-verified-baseline.md` |
| **V-1458** | TongWeb 审计文件重启重建（非追加）：跨重启不能用字节/行偏移增量，missing_lines 是重建指纹 | — | `field-verified-baseline.md` |
| **V-1479** | 事后查不到 SQL 是默认形态：`history` 随连接释放，`history_long` 默认 NO 且开启动作静默 | — | `field-verified-baseline.md` |
| **V-1502** | TongWeb 授权过期后冷启动被拒；回拨起服再复原时间可继续服务 | — | `field-verified-baseline.md` |
| **V-1507** | TongWeb 验证码阈值：第 1 次失败 `invalid`、第 2 次起 `cap`，pubkey 不消失 | — | `field-verified-baseline.md` |
| **V-1508** | TongWeb 审计文件在重启后的第一次写入时整体重建，跨重启禁行/字节偏移 | — | `field-verified-baseline.md` |
| **V-1514** | TongWeb 审计配置页是只读的：HTTP 200 + `success:false` 才是拒绝 | — | `field-verified-baseline.md` |
| **V-1515** | TongWeb `result=false` 正样本：失败操作可按字段直接筛出 | — | `field-verified-baseline.md` |
| **V-1525** | TongWeb 授权是**按请求**校验的：回拨启动成功 ≠ 复原时钟后还能用 | — | `field-verified-baseline.md` |
| **V-1526** | TongWeb 验证码：**1 次失败即触发**、进程内**不会自行清零**、只有重启能清 | — | `field-verified-baseline.md` |
| **V-1527** | TongWeb 审计文件跨重启语义：同日期**同一文件追加**，`audit.log` 与最新 `_N` 是**同一 inode** | — | `field-verified-baseline.md` |
| **V-1534** | TongWeb `rotationBySize` 单位是 MB 且**启动即按大小轮转**；跨天不新建文件 | — | `field-verified-baseline.md` |
| **V-1538** | TongWeb 审计 `rotationBySize` 在**运行期逐条**判大小：写到 1,048,544 B 后当场切出，不是只在启动时 | — | `field-verified-baseline.md` |
| **V-1543** | `buffered=true` + 3 并发写者：仍在 **1 MiB** 处运行期切出（切点 1,048,484 B），可见性不是 64 KB 批量 | — | `field-verified-baseline.md` |
| **V-1570** | `X-Forwarded-For` 等未检视载体：载荷 200 + 应用原样回显 + WAF 零日志 | — | `field-verified-baseline.md` |
| **V-1575** | `SecRuleEngine=DetectionOnly` 的现场形态：日志有攻击 + 页面 200 = 攻击已落地 | — | `field-verified-baseline.md` |
| **V-1576** | JSON 请求体默认不被 CRS 检视（200 + 零日志）；超 `SecRequestBodyNoFilesLimit` 的体在规则之前就被 413 | — | `field-verified-baseline.md` |
| **V-1683** | **IIS 日志的 EWS `403 4 5` 是 `s-port=80` 的 URL 授权拒绝，不等于认证失败 401；443/503 故障形态无原始记录** | — | `field-verified-baseline.md` |
| **A5** | **网络取证（流量侧）**（横向移动指纹、C2 心跳、数据外泄、TLS/SNI； **含 Web 攻击跨机抓包：HTTP 明文下凭证与上传内容可直接提取**； **DNS 外泄定量判据… | — | `capability-boundaries.md` |
| **A6** | **Web 安全取证（文件侧 + 日志侧 + WAF 侧）**（WebShell 三判据、`access.log` 攻击路径还原、扫描器指纹； **含混淆/图片马判据矩阵**、 **WAF 三… | — | `capability-boundaries.md` |
| **A21** | **内存马（无文件 WebShell）检测**（Java filter/servlet/listener/Valve 型 + **PHP `auto_prepend_file` / .use… | — | `capability-boundaries.md` |
| **A26** | **Web 中间件 / 应用服务器取证判据**（nginx 有效配置指纹与潜伏 include、后门 `location`… | — | `capability-boundaries.md` |
| **A28** | **Java Agent 型内存马取证** ／ Tomcat 10.1.60 + OpenJDK 25.0.4（Linux，用户级部署、免 sudo） ／ V-105 ／ | — | `capability-boundaries.md` |
| **A29** | **.NET HttpModule 内存马取证**（IIS 10 + .NET 4.8：文件型阳性 + 「三重冻结」阻断纯内存注入的守卫面证据） ／ IIS 10 + .NET Framewo… | — | `capability-boundaries.md` |
| **A34** | **商业内存马「客户端包装态」取证**（用真实生成器产出 JSP 包装、双变体端到端注入成功； **`class X extends ClassLoader` 是模板里写死的 ⇒ org.a… | — | `capability-boundaries.md` |
| **A38** | **K8s 工作负载攻击面与容器运行时取证**； **admission webhook 后门面**… | 隔离集群，kubeadm v1.37.1 / containerd 2.2.2 / runc | `capability-boundaries.md` |
| **A89** | **Windows 用户/应用活动时间线载体 `WebCacheV01.dat`（M8 闭环）**：本机**无 `ActivitiesCache.db`** ⇒ 原判「无落盘载体」；实测 W… | — | `capability-boundaries.md` |
| **A113** | **EPA（IIS 扩展保护）必须配 HTTPS 才有效**：`/certsrv` 仅 `http *:80` 绑定，`tokenChecking None→Require`… | — | `capability-boundaries.md` |
| **A116** | **C2「C1 明文 HTTP」真载荷端到端**（补强 V-388：仿真 beacon → 真 meterpreter）：stageless meterpreter_reverse_http… | — | `capability-boundaries.md` |
| **A129** | **IIS 内存马「清除后复验」五面框架**（配置/磁盘/编译缓存/**配置历史**/进程行为）+ **时序铁律**（删文件→必须回收应用池→再复验）；两类 shell… | — | `capability-boundaries.md` |
| **A217** | **插件型 webshell 的「口令」判据：参数名才是口令，参数值每次都变说明它只是连通性探针**（ · 同上）——  本轮 `access.log` 里同一条路径出现 5 次：/cont… | — | `capability-boundaries.md` |
| **A237** | **WebShell 口令的两条定位路线**：① **蚁剑/菜刀族「参数名即连接密码」**——`@eval($_POST['X'])` 的 `X` 就是口令，用 `grep -rn` 检索… | — | `capability-boundaries.md` |
| **A238** | **只有日志没有响应体时的两个低成本判据**：① **响应字节数验证 flag 长度**——`GET /flag1 200 25` 对应 24 字符加换行，长度不符即排除… | — | `capability-boundaries.md` |
| **A243** | **Windows Web 后门事件「攻击链还原 → 处置 → 重启复查」全链（ 实战 · phpStudy + Z-Blog（Windows Web 后门场景））**：① 脚本 scrip… | 实战 · phpStudy + Z-Blog（Windows Web 后门场景 | `capability-boundaries.md` |
| **A253** | **Nacos 应用层入口定性：默认口令与未授权必须分账 ＋ 用户表只能 API 枚举 ＋ 建号三重证据（ 实战 · Nacos 2.x 单机）**：① **V-711** 用户表**不能用… | — | `capability-boundaries.md` |
| **A283** | **「路径/权限」类结论的适用范围：`nfilename` 相对站点根、403 语义随环境变、`ws=` 可伪造**（ · SITE-08 复检 · 三项边界修正）：① **nfilenam… | — | `capability-boundaries.md` |
| **A288** | **Web 站点自查 13 项清单：能覆盖七类，不能替代流量与历史**（ · SITE-09 医院脱库）：① **能覆盖** —— 凭据治理（明文口令 / 与后台同口令 / 无盐 MD5）… | — | `capability-boundaries.md` |
| **A291** | **Web 入侵现场的取证可达性边界：能查结构与凭据链，查不了命令内容与外传**（ · v2.9.93）：① **能查** —— 落地文件（用原始安装包做清单差集，见 V-790）· 执行证据… | v2.9.93 | `capability-boundaries.md` |
| **A299** | **webshell 执行侧：能证明「执行了什么命令」，证明不了「谁敲的、什么时候植入的」**（ · v2.9.111； 凌晨 **v2.9.112 订正 ③~⑥**）：① **能证明**… | v2.9.111； 凌晨 **v2.9.112 订正 ③~⑥** | `capability-boundaries.md` |
| **A300** | **webshell 执行侧判据的两类假零：限定过度与身份硬编码**（ · v2.9.113）：① **限定过度** —— 为「严谨」在判据里加 $wpid =… | v2.9.113 | `capability-boundaries.md` |
| **A301** | **非 IIS Web 容器（PHP/FastCGI）的 webshell 进程判据 —— 只写 `w3wp.exe` 会 100% 假零**（ · v2.9.114）：① **问题**… | v2.9.114 | `capability-boundaries.md` |
| **A302** | **Linux Web 站点的执行侧可见面：命令一结束就没有痕迹**… | v2.9.114 · Ubuntu 22.04.5 + nginx 1.18 + php8. | `capability-boundaries.md` |
| **A303** | **容器锚点的三种形态 与「不得锁死 `cmd.exe`」**（ · v2.9.115）：① **枚举容器走不通** —— 同一台机上第三个容器（Tomcat 9 + JSP）上，v2.9.1… | v2.9.115 | `capability-boundaries.md` |
| **A305** | **先问数据源，再宣布能查什么：webshell「跑过什么命令」的四条路**（ · v2.9.122）：① **明文 GET** → `cs-uri-query` 即命令原文… | v2.9.122 | `capability-boundaries.md` |
| **A379** | **失败登录条数 ≠ 尝试次数** —— 一次 `gsql` 失败登录落 **2 条**（同秒、`remote_port` 不同＝两次真实连接），交互式挂起等口令时观察到 **6 条** ⇒… | — | `capability-boundaries.md` |
| **A394** | **记录头的字段数（`fields`）是「校验闸门」** —— 把 `login_success` 的 `+4` 两字节由 `0f 00`(15) 改成 `0d 00`(13)：SQL 里 … | — | `capability-boundaries.md` |
| **A591** | **P3 批次（三）· 信创中间件 TongWeb 授权绕过与取证**… | v2.10.52 · 麒麟 V10 + TongWeb 8.0.6.2 企业版 trial  | `capability-boundaries.md` |
| **A625** | **事后回溯 SQL 的默认边界**（v2.10.63 · §49 提权面）：V-1479 —— `history` 每线程 10 行、断开即释放（1→0）；`history_long` **… | — | `capability-boundaries.md` |
| **A648** | **TongWeb 授权过期冷启动被拒**（v2.10.67 · §49.13 多靶机）： V-1502 —— `License check failed`、NO_9060/NO_JAVA；回… | — | `capability-boundaries.md` |
| **A653** | **TongWeb 验证码阈值与 MSG_FLAG 信号**（v2.10.67 · §49.13 多靶机）： V-1507 —— try1 `invalid`、try2 起 `cap`；pub… | — | `capability-boundaries.md` |
| **A654** | **TongWeb 审计文件重启后首次写入重建**（v2.10.67 · §49.13 多靶机）： V-1508 —— 388 B/4 行→194 B/2 行；静置对照零变化 ⇒ 跨重启禁行… | — | `capability-boundaries.md` |
| **A660** | **TongWeb 审计配置页只读且 200+success:false 是拒绝**（v2.10.68 · §49.14）： V-1514 —— disabled=2、无 save 按钮、只有… | — | `capability-boundaries.md` |
| **A661** | **TongWeb result=false 可直接按字段筛出**（v2.10.68 · §49.14）： V-1515 —— 空 11 行 / false 2 行 / true 11 行 ⇒… | — | `capability-boundaries.md` |
| **A671** | **TongWeb 授权按请求校验 / 验证码只有 1 次容错且仅重启清零 / 审计跨重启追加且与轮转文件同 inode**（v2.10.69 · §49.16）： V-1525 —— 复原时… | — | `capability-boundaries.md` |
| **A676** | **TongWeb `rotationBySize` 单位 MB 且启动即轮转（运行期也逐条判，见 A680）；跨天不新建文件**（v2.10.70 · §七十二）： V-1534 —— 1.… | — | `capability-boundaries.md` |
| **A680** | **TongWeb 审计轮转在运行期逐条触发（阈值 1 MiB），非仅启动**（v2.10.71 · §七十三）： V-1538 —— 1,048,544 B 当场切出、新 audit.lo… | — | `capability-boundaries.md` |
| **A685** | **`buffered=true` 仍在 1 MiB 处运行期切出（1,048,484 B），可见性非 64 KB 批量**（v2.10.73 · §七十四）： V-1543 —— 3 并发无… | — | `capability-boundaries.md` |
| **A710** | **WAF 误报指纹：中文 + `>` ⇒ `941310`**（v2.10.80 · web-security-forensics §V-1568）： V-1568 —— 6 臂二分：价格… | — | `capability-boundaries.md` |
| **A711** | **官方 WordPress 排除规则只覆盖后台**（v2.10.80 · §V-1569）： V-1569 —— 排除集移走/恢复两臂，前台评论 4 条结果逐条相同… | — | `capability-boundaries.md` |
| **A712** | **未检视载体绕过：`X-Forwarded-For`**（v2.10.80 · §V-1570）： V-1570 —— 同一载荷 UA 403+日志 / XFF 200+回显+零日志 ／ | — | `capability-boundaries.md` |
| **A713** | **`ruleId` 只能判攻击大类**（v2.10.80 · §V-1571）： V-1571 —— 7 个 SQLi 编码变体同集 `942100`；`942500` 只对注释混淆，93… | — | `capability-boundaries.md` |
| **A717** | **DetectionOnly 的现场形态**（v2.10.80 · §V-1575）： V-1575 —— 17/17 200 + 日志齐备 + 评论被接受 ⇒ 判「是否被打」看应用侧落地… | — | `capability-boundaries.md` |
| **A718** | **JSON 体是 WAF 盲区 + 413 早于规则**（v2.10.80 · web-security-forensics §V-1576）： V-1576 —— JSON 体 200 零… | — | `capability-boundaries.md` |

## 容器与 K8s

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-11** | cgroup v2 单层级可用于进程归属交叉验证 | — | `field-verified-baseline.md` |
| **V-32** | 容器级协议一致性 Volatility 插件矩阵在 RHEL 系全跑通 | — | `field-verified-baseline.md` |
| **V-58** | 三方比对假阴性跨 mount namespace 的挂载隐藏 | — | `field-verified-baseline.md` |
| **V-124** | K8s apiserver 审计四档矩阵（namespace × user 双维度，唯一变量=档位 | — | `field-verified-baseline.md` |
| **V-125** | `exec` 命令在 `Metadata` 档就能拿到 —— 升档换不来额外信息 | — | `field-verified-baseline.md` |
| **V-126** | `sourceIPs` 可区分三层来源（节点 / 容器内身份 / 外部 | — | `field-verified-baseline.md` |
| **V-127** | 攻击路径 × 证据源分段：前链（含一次成功逃逸）在 apiserver 审计中零痕迹 | — | `field-verified-baseline.md` |
| **V-128** | Static Pod 并非「零痕迹」：真判据是「基线外新增 mirror pod」 | — | `field-verified-baseline.md` |
| **V-130** | 端口 open ≠ 可利用：kubelet 匿名面与 etcd mTLS 的阳性对照 | — | `field-verified-baseline.md` |
| **V-131** | 内核 overlayfs 的 whiteout 是 `char 0:0`，不是 `.wh.` 文件名 | — | `field-verified-baseline.md` |
| **V-132** | 删除的「来源」决定有无痕迹：whiteout 只对镜像下层文件生效 | — | `field-verified-baseline.md` |
| **V-134** | 推翻：kubelet journal 不是 exec 的可靠证据面（`ExecInContainer` 实测 = 0 | — | `field-verified-baseline.md` |
| **V-135** | 特权 Pod 读宿主 `admin.conf`：逃逸链上最关键的一跳，且审计零痕迹 | — | `field-verified-baseline.md` |
| **V-136** | RBAC 后门两条判据：`Request` 档才拿得到，且 SA token 在 v1.37 走 TokenRequest | — | `field-verified-baseline.md` |
| **V-138** | v1.37 的 TokenRequest 时代：「查 SA 的 `secrets` 列表」恒 0，不能推断「SA 无凭据」 | — | `field-verified-baseline.md` |
| **V-139** | 容器日志 `json-file`：不轮转、无历史，且审计里的「stdout 命中」是假象 | — | `field-verified-baseline.md` |
| **V-140** | worker 节点无 apiserver 审计目录 + kubelet 匿名面默认已关 | — | `field-verified-baseline.md` |
| **V-144** | K8s 容器日志 driver：`none` / `journald` 在 v1.37+containerd 2.x **结构上不可达** | K8s v1.37.1 / containerd 2.2.2 / Ubuntu 26.04  | `field-verified-baseline.md` |
| **V-145** | `hostNetwork` Pod 的四个判据面与「调度落点 ≠ 声明落点」陷阱 | K8s v1.37.1 / containerd 2.2.2 / Ubuntu 26.04 | `field-verified-baseline.md` |
| **V-146** | capability 三档对照：**「已授予」≠「能生效」，AppArmor 是第二道门控** | — | `field-verified-baseline.md` |
| **V-147** | `hostPath` 三类形态的挂载语义差异 + **`hostPath.type` 写错会覆盖运行时 socket** | — | `field-verified-baseline.md` |
| **V-148** | 挂载运行时 socket = 取得宿主 runtime 控制权 | — | `field-verified-baseline.md` |
| **V-149** | RBAC 通配符的**能力面**必须实测，`can-i` 结论不可当取证结论 | — | `field-verified-baseline.md` |
| **V-150** | 通配符的三种等价写法必须都能认（取证枚举清单的完备性） | — | `field-verified-baseline.md` |
| **V-151** | RBAC 取证的「排除未发生」必须区分**读得到空**与**被拒绝** | — | `field-verified-baseline.md` |
| **V-154** | `seccompProfile: RuntimeDefault` 在 `privileged` 容器上**声明了也不生效** | — | `field-verified-baseline.md` |
| **V-155** | 逃逸链的真正起点是 `hostPID`，不是单独的 `privileged` | — | `field-verified-baseline.md` |
| **V-156** | 逃逸后四类持久化落点全部真实落地 + 必须做行为验证 | — | `field-verified-baseline.md` |
| **V-157** | 审计记「命令」，不记「后果」—— 判定逃逸后果必须落到节点侧 | — | `field-verified-baseline.md` |
| **V-158** | `kubeadm` 把客户端 cert 与 EC 私钥合并进**同一个 PEM**（节点身份的读法陷阱） | — | `field-verified-baseline.md` |
| **V-159** | 镜像 `USER` 指令会让 `privileged: true` 失效（`CapEff=0`） | — | `field-verified-baseline.md` |
| **V-160** | 挂载运行时 socket + `runAsUser: 0` ⇒ 可 `ctr run` 起新容器并读宿主 | — | `field-verified-baseline.md` |
| **V-161** | `SelfSubjectAccessReview` 只过 authorization 层，**不能单独当「能否创建」的判据** | — | `field-verified-baseline.md` |
| **V-162** | CRI 路径与 native 路径在 containerd 日志里形态**完全不重叠** | — | `field-verified-baseline.md` |
| **V-163** | apiserver 审计对 native runtime 路径**完全失明**（+ 审计归因纪律） | — | `field-verified-baseline.md` |
| **V-164** | `bpftrace` 能观测容器逃逸的 syscall，且是 apiserver 审计之外**唯一能抓到「已执行」而非「命令文本」**&#x7684;面 | — | `field-verified-baseline.md` |
| **V-165** | `comm` 维度是判别器 —— 同一 syscall 既是逃逸信号也是噪声底 | — | `field-verified-baseline.md` |
| **V-166** | apiserver 审计里的 `nsenter` 命中全部来自 `requestURI` 命令文本，与 syscall 面**无对应关系** | — | `field-verified-baseline.md` |
| **V-167** | kubelet `v=2`（kubeadm 默认）下，10250 端口访问在 `journalctl -u kubelet` **只记 TLS 握手层失败**；握手成功后 401/403/20… | — | `field-verified-baseline.md` |
| **V-170** | 提高 kubelet 日志级别是唯一已知补救手段，但**必须重启 kubelet**（`simple` 类型） | — | `field-verified-baseline.md` |
| **V-172** | V-154 的「declared-and-not-in-effect」结论三节点全部成立，且跨节点只需比配置侧 | — | `field-verified-baseline.md` |
| **V-173** | 判别器**不是** Pod spec 的 `privileged` 标签，而是 OCI spec 里 `linux.seccomp` 段是否存在 | — | `field-verified-baseline.md` |
| **V-174** | 「privileged 容器缺少 Linux 约束」是**整段缺失**，不止 seccomp | — | `field-verified-baseline.md` |
| **V-175** | spec 文件体积与约束强度**负相关** —— 靠文件大小判保护强度会判反 | — | `field-verified-baseline.md` |
| **V-177** | `seccompProfile` 有两个声明位置，只查容器级会漏 | — | `field-verified-baseline.md` |
| **V-179** | `kubelet 10250` 不是「零审计 + 零应用日志」双盲面 —— V-167 的「零应用日志」结论据此更正 | — | `field-verified-baseline.md` |
| **V-180** | `logging.verbosity` 完全可调，且配置生效 | — | `field-verified-baseline.md` |
| **V-182** | kubeadm 默认**不给 kubelet 建 systemd drop-in** | — | `field-verified-baseline.md` |
| **V-188** | `privileged: true` 会让显式声明的 `seccompProfile`完全失效 —— 「spec 里写了」≠「容器有约束」 | — | `field-verified-baseline.md` |
| **V-191** | `ctr containers info` 的顶层键是 `Spec`（首字母大写）—— 小写硬取恒为 `None` ⇒ 整列静默失效 | — | `field-verified-baseline.md` |
| **V-193** | 「kubeconfig 不可读」若不硬门禁化，后续所有 kubectl 判据静默失效且被误读成「对象不存在」 | — | `field-verified-baseline.md` |
| **V-195** | `/etc/kubernetes/manifests` 目录存在 ≠ 控制面节点 —— kubeadm 在所有节点都建它 | — | `field-verified-baseline.md` |
| **V-197** | 悬空规则的真实风险是**同名复用**，不是当下的记录缺失 | — | `field-verified-baseline.md` |
| **V-198** | 与「有意降噪」同族：策略把某身份 `get,list,watch` 静音 ⇒ 该身份读操作整类不可见 | — | `field-verified-baseline.md` |
| **V-199** | 「命中某已删除对象」**绝大多数不是入侵痕迹，而是「谁在查它」** —— 四要素归因 | — | `field-verified-baseline.md` |
| **V-204** | 配置已改 + 健康全绿 ≠ 行为已生效 ——  静态 Pod 的三种「伪重启」都不会换掉既有进程 | — | `field-verified-baseline.md` |
| **V-205** | 精确终止 apiserver 进程 = 唯一可靠的「加载新策略」手段（静态 Pod 面） | — | `field-verified-baseline.md` |
| **V-209** | V-202 的反向正面印证：A 段「写了 verbs」与 V-202「未写 verbs」语义完全一致 | — | `field-verified-baseline.md` |
| **V-210** | `system:anonymous` 15.7 万条留痕是**本机健康检查**，不是未授权访问 | — | `field-verified-baseline.md` |
| **V-211** | 容器级 `seccompProfile` **只作用于业务容器，不作用于 sandbox** | — | `field-verified-baseline.md` |
| **V-213** | sandbox 与业务容器的 seccomp 值可以不一致，是配置层级不同的正常现象 | — | `field-verified-baseline.md` |
| **V-216** | 「Pod 被调度到某节点」与「该 Pod 拿到什么权限」是两个独立面 | — | `field-verified-baseline.md` |
| **V-217** | kubelet `seccompDefault: true` **已生效**：未声明 `seccompProfile` 的 Pod 运行时也有过滤器 | — | `field-verified-baseline.md` |
| **V-218** | kubelet v1.37.1 **已无自带审计能力**：10250 的请求面无法用 kubelet 侧配置覆盖 | — | `field-verified-baseline.md` |
| **V-219** | containerd 2.x 的 `ctr containers info` 顶层 key **首字母大写**（小写取法静默返回空） | — | `field-verified-baseline.md` |
| **V-222** | 静态 Pod 的三个计数口径不可混用，且 manifest 里 `spec.nodeName` 恒为空 | — | `field-verified-baseline.md` |
| **V-224** | 审计降噪盲区的量化不可测性：`apiserver_audit_event_total` 无 `policy` 标签 | — | `field-verified-baseline.md` |
| **V-225** | `nonResourceURLs` 是白名单语义：缺省 = **不匹配**（与 `resources`/`verbs` 方向相反） | — | `field-verified-baseline.md` |
| **V-229** | 审计策略**不热加载**：改完必须重启 apiserver，且 `touch` 不可靠 | — | `field-verified-baseline.md` |
| **V-232** | apiserver 重启后的短窗口速率**必然偏高** —— 不是降噪失败 | — | `field-verified-baseline.md` |
| **V-236** | `Metadata` 级别下 403 留痕完整 ⇒ D 段收窄不制造新盲区（ D 段实施前提判据） | — | `field-verified-baseline.md` |
| **V-237** | 敏感资源读取**全部限定命名空间**；但上游文档对 `system:node` 的定义是「all secrets」 | — | `field-verified-baseline.md` |
| **V-238** | 「凭实测反推应然」最典型的误伤场景：控制环并集 ≠ 观测到的资源数 | — | `field-verified-baseline.md` |
| **V-240** | GAP-1 闭环：`--authorization-mode=Node,RBAC` + NodeRestriction 已启用，secret按 ns 收窄安全 | — | `field-verified-baseline.md` |
| **V-241** | GAP-2 闭环并**反转**：`--use-service-account-credentials` 已启用 ⇒ 白名单策略须由「并集」改为「逐角色」 | — | `field-verified-baseline.md` |
| **V-242** | GAP-3 闭环并**纠名**：CA 私钥 secret 真名是 `tigera-ca-private` | — | `field-verified-baseline.md` |
| **V-246** | D 段静音的真实覆盖率实测 45.5%，且静音面压在敏感资源上（v1.31.76 新增） | — | `field-verified-baseline.md` |
| **V-247** | 改审计策略的「生效验证链」：static Pod 必须换 PID，systemd 重启 kubelet | — | `field-verified-baseline.md` |
| **V-249** | 两类 JumpList 的容器格式**完全不同**，判据必须按容器类型分档 | — | `field-verified-baseline.md` |
| **V-255** | kubelet verbosity A/B 现场执行：V-179 主命题证实 + **推翻 V-182 的两处依据** | — | `field-verified-baseline.md` |
| **V-259** | worker 的 `kubelet.conf` 用**文件路径引用**且 cert 与 key **同路径**（V-155 形态复现） | — | `field-verified-baseline.md` |
| **V-260** | 「加 `-v`」这件事本身在 worker 上零风险（ V-255 结论的跨节点复现） | — | `field-verified-baseline.md` |
| **V-261** | kubelet 高 verbosity 的日志产出**几乎全是健康探针**，取证价值近零 | — | `field-verified-baseline.md` |
| **V-265** | **`RoleBinding` 可以引用 `ClusterRole`**，读 rules 推断权限会漏 | — | `field-verified-baseline.md` |
| **V-266** | **「41 个 ClusterRole 反向缺口 79 项」是拿错基线算出的**（ 更正旧结论） | — | `field-verified-baseline.md` |
| **V-267** | 三候选不下发模拟结论（ 纯离线，未下发） | — | `field-verified-baseline.md` |
| **V-269** | `verb` 集合相同的资源**必须合并成一条规则**（YAML 层直接约束） | — | `field-verified-baseline.md` |
| **V-270** | **候选 A（逐身份 · 按 verb 分组）真实下发成功，零过度静音** | — | `field-verified-baseline.md` |
| **V-274** | 白名单**只对 `objectRef.resource` 非空的请求生效**；非资源请求必然落兜底段 | — | `field-verified-baseline.md` |
| **V-275** | 「候选 A 能降噪」**只在 D 段内成立**；总产出的噪音主体是**不在白名单里的控制环组件** | — | `field-verified-baseline.md` |
| **V-284** | **verbosity 提高到 `-v=6` 对 10250 可见性零增益** | — | `field-verified-baseline.md` |
| **V-285** | **推翻 V-255④「worker 上10250 仍是盲区」——三节点实测全部可见**（ 本条**零写操作**，纯只读复验） | — | `field-verified-baseline.md` |
| **V-327** | K8s v1.37：SA token 的 JWT **自带节点 / Pod 归属**（B-3「证据驻留节点判定」的破局点） | — | `field-verified-baseline.md` |
| **V-328** | 同一 SA 在多 Pod 下 token 各异但 `sub` 相同；`ca.crt` 跨节点同哈希 | — | `field-verified-baseline.md` |
| **V-330** | 审计里的「Pod 落点」：`nodeName` 在 create 里，调度器分配只在 **binding 子资源** | — | `field-verified-baseline.md` |
| **V-332** | kubeadm 下「凭证四取样面」与 k3s **形态相反**（k3s 结论不可外推到 kubeadm） | — | `field-verified-baseline.md` |
| **V-333** | Docker 单机线：逃逸后四落点**全部真实落地**（宿主侧验证 + 行为验证） | — | `field-verified-baseline.md` |
| **V-334** | 单机线横向三路径（容器内一次完成） | — | `field-verified-baseline.md` |
| **V-335** | （**推翻预期**）Docker 单机线的 `exec` 只在 `docker events` 留痕，且**只有顶层 argv** | — | `field-verified-baseline.md` |
| **V-336** | containerd native 路径（`ctr run`）对 docker 面**完全隐形** + 两个工装坑 | — | `field-verified-baseline.md` |
| **V-337** | cgroup driver 决定「PID → 容器」反查路径：硬编码路径在非匹配 driver 下**恒零命中** | — | `field-verified-baseline.md` |
| **V-338** | K8s（systemd-cgroup）下 Pod UID 在 cgroup 路径里**连字符被替换成下划线** | — | `field-verified-baseline.md` |
| **V-339** | runtime 形态判据：crun 的 cgroup 路径比 runc 多一层；containerd 日志**不区分** runtime | — | `field-verified-baseline.md` |
| **V-340** | **容器运行时 runsc（gVisor）已打通**（ptrace 平台 · v2.10.40 订正）；⚠️ **rootless 形态仍未实测** | — | `field-verified-baseline.md` |
| **V-357** | CVE-2019-5736 族的**判据有效性验证**（方案 C ·  · T274） | — | `field-verified-baseline.md` |
| **V-386** | CVE-2019-5736 **真阳性复现** + 逃逸判据修正（原判据过强，须降级为配置错误类） | — | `field-verified-baseline.md` |
| **V-507** | E01 / AFF 容器对上层工具完全透明 | Kali .137 · ewf-tools 20140816 / afflib-tools  | `field-verified-baseline.md` |
| **V-508** | 容器内 `grep` 能不能命中，取决于**压缩档位**而不是格式 | — | `field-verified-baseline.md` |
| **V-514** | WSL 面：注册表 → 发行版 → vhdx 的三层映射 | 本机 Windows 10 · WSL2 / Kali-Linux | `field-verified-baseline.md` |
| **V-519** | WSL 面（二）：发行版内取证 + 离线挂载链全通 —— 补 A142 的两条边界 | 本机 WSL2 / Kali | `field-verified-baseline.md` |
| **V-520** | WSL 面（三）：副本一致性判据 + 跨侧痕迹双向零痕 | 本机 WSL2/Kali | `field-verified-baseline.md` |
| **V-532** | `5138` 在本环境不可得：三条路全堵，且「容器读不到」本身就是判据（ · 2022 单 DC） | — | `field-verified-baseline.md` |
| **V-540** | Docker 镜像层完整性：`docker save` 的 hash 一致是假象，逐文件 diff 才是判据（ · Kali · Docker 29.x · 已还原） | Kali · Docker 29.x · 已还原 | `field-verified-baseline.md` |
| **V-564** | `5138` 的真实触发条件是「还原目标容器的 Create 审计」，不是容器上的 Reanimate Tombstones（ · 2022 单 DC · 推翻 V-532） | — | `field-verified-baseline.md` |
| **V-565** | `CN=Deleted Objects` 本身是 `isDeleted=TRUE` 的墓碑容器：普通 bind 一律 `noSuchObject`，SYSTEM + ShowDeleted 控… | — | `field-verified-baseline.md` |
| **V-572** | etcd 快照的三条取数路径：**热拷会漏最近写入**，而 `snapshot status` 对热拷照样 `rc=0` —— 工具退出码在这里是假阴性… | kubeadm v1.37.1 三节点 · etcd **3.7.0** · 已清理 | `field-verified-baseline.md` |
| **V-573** | etcd 快照可以**纯 Python 零依赖**离线解析，且与 live `etcdctl` 逐 key 一致（723/723）； **tombstone 的删除 revision 只能从… | etcd 3.7.0 · 已清理 | `field-verified-baseline.md` |
| **V-574** | etcd 与 apiserver 审计之间**没有 revision 锚点** ⇒ 只能「双锚点 + 时间窗」做差集 | — | `field-verified-baseline.md` |
| **V-575** | NetworkPolicy 是否**真的在核内生效**可自证：Calico 物化成 **`cali-pi-knp/<ns>/<policy>`** 具名链； 被拦流量**只剩累计计数器**，开… | Calico v3.33.0 · tigera-operator 模式 · 已清理 | `field-verified-baseline.md` |
| **V-576** | 云元数据（IMDS）：容器内**可达**且能拿到凭证；而**节点侧零可读留痕** —— 唯一例外是 kubelet `httplog` 记下了 `kubectl exec` 的命令行… | — | `field-verified-baseline.md` |
| **V-577** | etcd 删除证据的**保质期**是 `compact` 决定的，且压缩本身**留痕可读**；NetworkPolicy 被删**核内零残留**、开源 Calico 流量日志**可配**、策略… | Calico v3.33.0 / etcd 3.7.0 · tigera-operator  | `field-verified-baseline.md` |
| **V-578** | 服务网格（Envoy sidecar）补上了 Calico 缺的「谁访问谁」这一层：access log / stats / config_dump / certs 四类证据面**默认就在**… | envoyproxy/envoy v1.29.1 独立 sidecar · 单机 node0 | `field-verified-baseline.md` |
| **V-579** | Istio 完整控制面（istiod）落位判据 + 自动 sidecar 注入的**注入机制变了**（`istio-proxy` 是 initContainer 不是普通容器）… | Istio 1.31.1 · minimal profile · kubeadm v1.37 | `field-verified-baseline.md` |
| **V-583** | 真实云 IMDS：**容器默认网络即可直连**、实例可为 **v1 无鉴权**； **6.8 内核已移除 `/proc/net/nf_conntrack` ⇒ 不装 conntrack-to… | x86 云 ECS · Ubuntu 24.04 / kernel 6.8 · 已脱敏 | `field-verified-baseline.md` |
| **V-584** | Istio **南北向**（Gateway + AuthorizationPolicy + JWT）三态闭环； 「Pod Ready」推不出「Gateway 可用」… | Istio 1.31.1 minimal · 实验保留供复测 | `field-verified-baseline.md` |
| **V-585** | Calico **eBPF 数据面**下 `iptables` 里 `cali-*` 链为 **0**（iptables 模式 179）⇒ 用 iptables 判策略**必然误判为「没有」*… | Calico 3.33.0 · kernel 7.0.0-38 · 已切换保留供复测 | `field-verified-baseline.md` |
| **V-589** | Calico `flowLogs` 聚合面（Goldmane / Whisker）打通：**策略名 + 规则索引 + 包数 + 时间**都能查； 但 **flow API 默认无鉴权**； *… | Calico 3.33.0 · eBPF · 实验保留供复测 | `field-verified-baseline.md` |
| **V-590** | eBPF 下的 conntrack：**三个「经典判据」全部失效** —— `cali_ctlb_conn` 是 `prog_array` 不是连接表；**pod↔pod 不进内核 connt… | Calico 3.33.0 · kernel 7.0.0-38 · 环境已完全还原 | `field-verified-baseline.md` |
| **V-591** | `flowLogs` 的**保留窗口 = 60 分钟**、滑动淘汰； `startTimeGte` **只收 Unix 秒**（毫秒/纳秒直接 500）； **没有 retention 参数可… | Calico 3.33.0 · Goldmane / Whisker · 实验保留 | `field-verified-baseline.md` |
| **V-594** | 跨层时间线关联：四层证据**精度差 3 个数量级**，**不能按时间戳排序**； **不能用串行 SSH 采本地时间测时钟偏差**（ · kubeadm v1.37.1 三节点 · 实验保留） | kubeadm v1.37.1 三节点 · 实验保留 | `field-verified-baseline.md` |
| **V-638** | CentOS 7 + 容器 ⇒ `tainted ≠ 0` 是**必然**（`0x20000000` = bit29 `TAINT_TECH_PREVIEW`，overlay 加载即置位）；且… | 128 CentOS 7.9 · 内核头文件 + `/sys` 旁证 | `field-verified-baseline.md` |
| **V-854** | **父锚点"按容器枚举"这条路走不通 —— 集合版在第三个容器上照样是 0** | — | `field-verified-baseline.md` |
| **V-859** | **容器子进程基线：空转一条不派，正常运维只派三种 —— 判据要细化到"白名单外"** | — | `field-verified-baseline.md` |
| **V-860** | **判据一旦以"父进程 = 容器"为主体，取证通道自污染就被结构性排除** | — | `field-verified-baseline.md` |
| **V-1133** | **「AppContainer 已创建」≠「进程被隔离」：「桌面 AppX 容器」不是 AppContainer** | — | `field-verified-baseline.md` |
| **V-1168** | **alarm_status=-1 锁定态是永久黑洞：持锁 admin 被强杀后另一个节点也不接手** | — | `field-verified-baseline.md` |
| **V-1311** | 跨发行版 / 跨 patch / 跨 OTP 大版本混部能组成三节点集群：版本差不是要先抹平的障碍 | — | `field-verified-baseline.md` |
| **V-1318** | cgroup 交叉是隐藏进程的最强旁证：readdir 被 hook，cgroup 常被忘 | — | `field-verified-baseline.md` |
| **V-1322** | `core_pattern` 的 `／/` handler 以 **root** 执行、在**宿主 init namespace** 里跑 | — | `field-verified-baseline.md` |
| **V-1327** | `pause_if_all_down` 的节点列表是**映射**，两种 cuttlefish 写法都会 BOOT FAILED | — | `field-verified-baseline.md` |
| **V-1344** | 容器内**子进程**崩溃 ⇒ `core_pattern` handler 在**宿主 init ns 以 root** 执行；**PID 1 崩溃不产生 core** | — | `field-verified-baseline.md` |
| **V-1345** | `%P ≠ %p` ⇒ 崩溃进程**不在宿主初始 pid ns**（core 侧判「崩溃发生在容器里」） | — | `field-verified-baseline.md` |
| **V-1346** | `/proc/sys` 是**内核全局**、namespace 不隔离：容器内可写即等于能改宿主 `core_pattern`，**唯一拦阻是只读挂载** | — | `field-verified-baseline.md` |
| **V-1377** | gVisor 隔离的是**系统调用面**，不是**数据面**：默认配置下沙箱内可直接读宿主 `/etc/shadow`、`/root`、`/var/log` | — | `field-verified-baseline.md` |
| **V-1378** | 沙箱退出后**宿主侧无残留**：`/tmp/runsc-*` 归零、`dmesg` 里 **0 条** gVisor 记录 ⇒ 现场只剩 shell history / audit / 二进制… | — | `field-verified-baseline.md` |
| **V-1384** | `FelixConfiguration.spec.flowLogs*` **写了 ≠ 生效**：felix 启动时三个字段仍是默认值 | — | `field-verified-baseline.md` |
| **V-1385** | **该行是节点侧唯一可读的 felix 生效配置快照**（hostPath `/var/log/calico/felix/@*.u`），env 来源字段带 … | — | `field-verified-baseline.md` |
| **V-1386** | operator 安装下 **DS 的 env 不可手改**：`set env` 报 updated、`rollout` 秒回 successfully，实际被秒级回滚且 Pod 未重建 | — | `field-verified-baseline.md` |
| **V-1387** | CRD 枚举实测 `None`/`Continuous`（**不是** `Policy`/`Continuous`）；本版**无任何 `flowLogsFile*` 字段** ⇒ 文件输出是… | — | `field-verified-baseline.md` |
| **V-1388** | `policies.pending` **不是** `enforced` 的副本：流活跃期间策略变更时两者**分叉**，这是「新策略已被重新评估」的签名 | — | `field-verified-baseline.md` |
| **V-1389** | flow API 无鉴权**与 `calico-apiserver` 无关**：apiserver 两副本 Running 时仍是 200 + 完整记录，根因在 whisker-backen… | — | `field-verified-baseline.md` |
| **V-1390** | iptables 数据面下 flowLogs **不产数据且不报错**：同一负载 0 条记录，切回 BPF 后 75 秒内出 4 条 | — | `field-verified-baseline.md` |
| **V-1391** | `flowLogsPolicyEvaluationMode` 写 CR 不生效 **与数据面无关**：iptables 臂的 felix 启动配置仍是 `Continuous` | — | `field-verified-baseline.md` |
| **V-1411** | 真 rootless 容器数据不在 `/var/lib/containers` ⇒ 按 rootful 路径找必假零（订正 V-340） | — | `field-verified-baseline.md` |
| **V-1419** | `FlowLogsEnabled` 生效证据在 felix 的 `attach` 行而非 config 行；「HTTP 200 ≠ 有数据」 | — | `field-verified-baseline.md` |
| **V-1422** | operator「双假成功」形态取决于是否真重建 Pod：本轮部分重建（订正 v2.10.42「Pod 全未重建」） | — | `field-verified-baseline.md` |
| **V-1430** | Calico 数据面「切换」不能改 felixconfiguration：真开关在 Installation，且 kube-proxy 被禁用时会黑洞 | — | `field-verified-baseline.md` |
| **V-1440** | 先启用 kube-proxy 再切 Calico Iptables 数据面，ClusterIP 全程可用：黑洞的根因是没人建规则 | — | `field-verified-baseline.md` |
| **V-1448** | Calico 数据面切换 | — | `field-verified-baseline.md` |
| **V-1449** | 仲裁队列 leader 重选 11 s 窗口；forget_cluster_node --offline 只在「全集群离线」用 | — | `field-verified-baseline.md` |
| **V-1459** | forget_cluster_node --offline 的正确前置是全集群离线；成功后会 Impersonating node 并拒绝收缩仲裁队列 | — | `field-verified-baseline.md` |
| **V-1509** | K8S conntrack 查 Service 残留必须按后端 pod IP，按 ClusterIP 连正样本都是 0 | — | `field-verified-baseline.md` |
| **V-1510** | K8S Calico 在 `calico-system`，冷启动 3~4 分钟组件集体震荡 | — | `field-verified-baseline.md` |
| **V-1516** | K8S 多 Service 并发：2 秒收敛、CNI 不重建、conntrack 不随 Service 数涨 | — | `field-verified-baseline.md` |
| **V-1529** | K8S 有真实 endpoint 的 40 个 Service：提交 1.3 s、端到端 1.5 s、数据面 40/40 通 | — | `field-verified-baseline.md` |
| **V-1533** | 本集群 kube-proxy 被关闭（DS desired=0）而 Service 仍端到端可达 ⇒「KUBE-SERVICES 规则数」不是可用判据 | — | `field-verified-baseline.md` |
| **V-1537** | 本集群 Service VIP→pod 由 **Calico eBPF**（cgroup/connect 钩子 + NAT map）实现；FelixConfiguration.bpfEnab… | — | `field-verified-baseline.md` |
| **V-1541** | 动态取证：VIP→pod 的改写发生在 **connect() 之内**（strace 见 ClusterIP、内核 `tcp_v4_connect` 见 pod IP） | — | `field-verified-baseline.md` |
| **V-1542** | eBPF 数据面的开关在 **`Installation.spec.calicoNetwork.linuxDataplane`**，FelixConfiguration.spec.bpfEn… | — | `field-verified-baseline.md` |
| **V-1635** | `vmrun snapshot` 前台超时 ≠ 失败：须 `listSnapshots` 复核，否则重试会生成多余链节点 | — | `field-verified-baseline.md` |
| **V-1717** | **EAC「保护」下没有「隔离区」节点：节点缺失 = 后端 cmdlet 不可用；且切页的通用错误对应 `DDIService/GetObject` 500** | — | `field-verified-baseline.md` |
| **A10** | **云原生运行时取证**（K8s / k3s / Docker：证据驻留节点判定、容器 UID 不可跨重启比、集群凭证四取样面）… | — | `capability-boundaries.md` |
| **A37** | **Kubernetes 控制面审计与攻击路径取证**——  **四档矩阵实测**… | 隔离集群，kubeadm **v1.37.1** / containerd **2.2.2* | `capability-boundaries.md` |
| **A40** | **控制环心跳降噪白名单**（`system:kube-controller-manager` / `system:kube-scheduler` 的 coordination.k8s.io… | — | `capability-boundaries.md` |
| **A138** | **E01 / AFF 容器层读写与校验** —— **① 可自造**： **`ewfacquire` 的输入可以是普通文件而不必物理设备** ⇒ E01/AFF **不需要任何外部样本**即… | 镜像容器格式 ·   Kali .137 · ewf-tools 20140816 / af | `capability-boundaries.md` |
| **A142** | **WSL 面：三层映射（注册表 → 发行版 → ext4.vhdx）—— 从「环境不可达」升级为「结构已实测」** —— **① 第 1 层 注册表**（主机侧唯一权威入口）：HKCU\…… | 本机 WSL2 / Kali-Linux | `capability-boundaries.md` |
| **A147** | **WSL 面（二）：发行版内取证 + 离线挂载链全通 —— 补 A142 的两条边界** ——  **离线挂载已闭环**：复制 `ext4.vhdx`… | 本机 WSL2/Kali | `capability-boundaries.md` |
| **A148** | **WSL 面（三）：副本一致性判据 + 跨侧痕迹双向零痕** ——  **`e2fsck -fn` 的 RC=0 会骗人**：运行态副本与停机副本**RC 都是 0**，但运行态那份带 s… | 本机 WSL2/Kali | `capability-boundaries.md` |
| **A168** | **Docker 单机栈：命令级证据面缺失，事后只能靠文件侧（ 汇编 · 判据本体 V-334/335/336/340/369 · gVisor 沙箱面 V-1375~V-1378）**… | — | `capability-boundaries.md` |
| **A169** | **Docker 镜像层完整性：`docker save` 的 hash 一致是假象，逐文件 diff 才是判据（ · Kali · Docker 29.x · 已还原）** ——  **四路… | Kali · Docker 29.x · 已还原 | `capability-boundaries.md` |
| **A176** | **`5138` 的真实触发条件是「还原目标容器的 Create 审计」（ · 2022 单 DC · 推翻 A160）** ——  文档定义：*"only generates if the… | — | `capability-boundaries.md` |
| **A177** | **`CN=Deleted Objects` 是 `isDeleted=TRUE` 的墓碑容器：读不到 SD 是读法错误，不是权限不足（ · 2022 单 DC · 订正 A160）**… | — | `capability-boundaries.md` |
| **A184** | **etcd 快照离线取证（三条取数路径 + 纯 Python 零依赖解析）**（ · kubeadm v1.37.1 三节点 · etcd 3.7.0 · 已清理）——  **热拷 mem… | kubeadm v1.37.1 三节点 · etcd 3.7.0 · 已清理 | `capability-boundaries.md` |
| **A185** | **NetworkPolicy「是否真的在核内生效」自证 + 网络面留痕边界**（ · Calico v3.33.0 · tigera-operator · 已清理）——  **判据本体**… | Calico v3.33.0 · tigera-operator · 已清理 | `capability-boundaries.md` |
| **A186** | **云元数据（IMDS）可达性与节点侧留痕边界**（ · 本地模拟 · 已清理）——  **容器内四步**：取 `/latest/meta-data/` = 200；敏感路径不带 token… | — | `capability-boundaries.md` |
| **A187** | **etcd 删除证据保质期 + NetworkPolicy 删除零残留 + 开源 Calico 流量日志「默认无、可配」+ 策略 API 双组陷阱**… | Calico v3.33.0 / etcd 3.7.0 · tigera-operator  | `capability-boundaries.md` |
| **A193** | **真实云 IMDS：容器默认网络即可直连 + 默认「零痕迹」是假零**（ · 华为云 ECS · Ubuntu 24.04 / kernel 6.8 · 已脱敏）——  **推翻 A186… | 华为云 ECS · Ubuntu 24.04 / kernel 6.8 · 已脱敏 | `capability-boundaries.md` |
| **A194** | **Istio 南北向：Gateway + AuthorizationPolicy + RequestAuthentication(JWT) 三态闭环 + 留痕面**… | Istio 1.31.1 minimal · 实验保留供复测 | `capability-boundaries.md` |
| **A195** | **Calico eBPF 数据面：`iptables` 里一条 `cali-*` 链都没有 + 拒绝是静默 drop + 策略名只在 felix 日志**… | Calico 3.33.0 · kernel 7.0.0-38 · 已切换保留供复测 | `capability-boundaries.md` |
| **A199** | **Calico `flowLogs` 聚合面（Goldmane / Whisker）打通，但 flow API 默认无鉴权、goldmane 纯内存**… | Calico 3.33.0 · eBPF 数据面 · 实验保留供复测 | `capability-boundaries.md` |
| **A200** | **eBPF 数据面下 conntrack 的三个「经典判据」全部失效**（ · Calico 3.33.0 · kernel 7.0.0-38 · 环境已还原）——  **cali_ctl… | Calico 3.33.0 · kernel 7.0.0-38 · 环境已还原 | `capability-boundaries.md` |
| **A201** | **`flowLogs` 的保留窗口 = 60 分钟、滑动淘汰；`startTimeGte` 只收 Unix 秒；没有 retention 参数可调**… | Calico 3.33.0 · Goldmane / Whisker · 实验保留 | `capability-boundaries.md` |
| **A203** | **南北向 TLS 终止 + 东西向 mTLS 是两跳；STRICT 的反向实证必须用非网格 Pod 直连 Pod IP**（ · Istio 1.31.1 · 实验保留）——  **链路结构… | Istio 1.31.1 · 实验保留 | `capability-boundaries.md` |
| **A204** | **跨层时间线关联：四层证据精度差 3 个数量级，不能按时间戳排序；串行 SSH 测时钟偏差得到的是假值**（ · kubeadm v1.37.1 三节点 · 实验保留）——  **四层精度实… | kubeadm v1.37.1 三节点 · 实验保留 | `capability-boundaries.md` |
| **A304** | **容器子进程基线：空转 0 派生，正常运维只派生三种 —— 异常度判据（白名单法）**（ · v2.9.118）：① **空转基线** —— 三类容器同时在线 12 分钟，`w3wp`… | v2.9.118 | `capability-boundaries.md` |
| **A530** | **覆盖层形态的宿主层取证：「宿主层离线改 guest 磁盘 ⇒ 客机侧零记录」**：**A27 的相邻覆盖补洞** —— A27 已有「磁盘链篡改 3/3」「快照滥用全链」「逃逸对照」… | v2.10.3 · WSL2 + KVM/qemu 11.1.2 · Alpine 3.21 | `capability-boundaries.md` |
| **A539** | **MSIX 应用的执行痕迹与卸载残留：进程树看不出启动了什么，容器日志不等于隔离，卸载 0.5 秒可复活**—— ① 同一 exe 严格 A/B：裸跑父进程 `cmd.exe` **命令行完… | v2.10.10 · Win10 1909  V-1131 ~ V-1135 | `capability-boundaries.md` |
| **A548** | **admin 集群与真实告警投递：状态字段不等于投递，锁定态是永久黑洞**—— ① 双节点共享 DB：从 B 触发、A 页面也看得到，而 `xxl_job_log` **无来源字段** ⇒… | v2.10.15 · XXL-JOB 2.4.0 双 admin / MySQL 8.0.4 | `capability-boundaries.md` |
| **A571** | **容器逃逸全链 · `core_pattern` handler 从容器内落地到宿主**… | v2.10.33 · VM3 Ubuntu 22.04.5 / 5.15.0-202 · 命 | `capability-boundaries.md` |
| **A579** | **gVisor（runsc）沙箱的取证面**（ · v2.10.40 · VM3 Ubuntu 22.04.5 / 宿主 5.15.0-202 / runsc release-202611… | v2.10.40 · VM3 Ubuntu 22.04.5 / 宿主 5.15.0-202  | `capability-boundaries.md` |
| **A581** | **Calico `flowLogs` 的配置生效面与 flow API 鉴权复核**… | v2.10.42 · Calico v3.33.0 · eBPF/TCX · kubeadm | `capability-boundaries.md` |
| **A582** | **Calico 数据面 BPF ↔ iptables 对照：flowLogs 在 iptables 下是「假零」**… | v2.10.43 · Calico v3.33.0 · kubeadm v1.37.1 三节 | `capability-boundaries.md` |
| **A590** | **P3 批次（二）· 数据面切换 / syslog 轮转 / MQ 拓扑变更**… | v2.10.51 · K8S 1.37.1 + Calico v3.33 / VM3 / V | `capability-boundaries.md` |
| **A655** | **K8S conntrack 要按后端 pod IP 查**（v2.10.67 · §49.13 多靶机）： V-1509 —— 按 ClusterIP 连正样本都是 0，按 pod IP… | — | `capability-boundaries.md` |
| **A656** | **K8S Calico 在 calico-system 且冷启动震荡**（v2.10.67 · §49.13 多靶机）： V-1510 —— kube-system grep 假零；3~4… | — | `capability-boundaries.md` |
| **A662** | **K8S 多 Service 并发 2 秒收敛且 CNI 不重建**（v2.10.68 · §49.14）： V-1516 —— 20 个串行/并发增删均 2 s、事件 0、calico-n… | — | `capability-boundaries.md` |
| **A675** | **本集群 kube-proxy 被 nodeSelector 关闭，Service 仍可达**（v2.10.70 · K8S 附）： V-1533 —— DS desired=0 / 无进程… | — | `capability-boundaries.md` |
| **A679** | **本集群 Service 数据面 = Calico eBPF；`FelixConfiguration.bpfEnabled=false` 与实际相反**（v2.10.71 · K8S 附三）… | — | `capability-boundaries.md` |
| **A683** | **VIP→pod 改写发生在 connect() 内：strace 见 ClusterIP、内核 `tcp_v4_connect` 见 pod IP**（v2.10.73 · K8S 附四）… | — | `capability-boundaries.md` |
| **A684** | **eBPF 开关是 `Installation.spec.calicoNetwork.linuxDataplane`，`FelixConfiguration.bpfEnabled` 只是覆盖… | — | `capability-boundaries.md` |

## 供应链

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-25** | Volatility 3 可在**无 pip / 无 venv** 的机器上以纯 `PYTHONPATH` 运行 | — | `field-verified-baseline.md` |
| **V-72** | 已核实·补 V-68 的「为什么」与唯一路径 · ⚠️ 「唯一路径」已被 V-73 走通 aarch64 分析不可用：不是打包问题，是上游未合并的框架缺口 | — | `field-verified-baseline.md` |
| **V-287** | **PR #1088 复核（）：仍未合并，且新增「已被上游判为死结」这一新事实** —— 包内「未合并」结论**成立**，但**理由与风险等级需更新** | — | `field-verified-baseline.md` |
| **V-360** | 供应链 checksum 篡改检出 · Go / Cargo 双语言实测（ · T277 · B-6） | — | `field-verified-baseline.md` |
| **V-367** | deb 仓库签名残留：四类篡改判别 + 「gpgv 退出码骗人」 | — | `field-verified-baseline.md` |
| **V-369** | cosign / OCI 签名残留：验签成对形态 + 取证三现场 | — | `field-verified-baseline.md` |
| **V-377** | 私有源 token 落点判据：单一正则只抓到 7 种样本中的 3 种 | — | `field-verified-baseline.md` |
| **V-378** | NuGet：作者签名 + 仓库签名双层，任何重新打包都会被拒 | — | `field-verified-baseline.md` |
| **V-392** | NuGet nupkg C1/C2 完美分离定性（对照 V-378 · VM2 dotnet 8.0.425 SDK 上游 pack vs Python zipfile 复现） | — | `field-verified-baseline.md` |
| **V-489** | **Rekor `index/retrieve` 索引键编码 —— 推翻旧归因（422 真因＝hash 长度）** ——  在线实测 | — | `field-verified-baseline.md` |
| **V-671** | **改凭据类配置必须「先改被依赖方，再改引用方」**（ · 自己踩的坑） | — | `field-verified-baseline.md` |
| **V-748** | **处置的最小改动原则：包管理器报的差异先归因，环境既有配置不擅自回滚**（ · Ubuntu 24.04.3 · ELF 感染现场收尾） | — | `field-verified-baseline.md` |
| **V-1274** | pip / Maven / npm 私服凭据落点按形态分四类：明文 URL userinfo / 明文键值 / 令牌 / Base64 伪装 | — | `field-verified-baseline.md` |
| **V-1275** | 私服配置文件默认 644：`pip.conf` 与 `settings.xml` 的明文口令可被同机其它用户读走 | — | `field-verified-baseline.md` |
| **V-1309** | 删掉 history 库不等于抹掉安装痕迹：日志与 rpmdb 全在，dnf 还会重建空库留下新时间戳 | — | `field-verified-baseline.md` |
| **V-1358** | npm 的 token 走 **Bearer**、pip 的走 **Basic**（base64 可解）；`pip config list` **明文回显**而 npm config get… | — | `field-verified-baseline.md` |
| **V-1359** | token 落盘 `600 root:root` 跨用户读不到，但 `PIP_INDEX_URL` 进 `/proc/<pid>/environ`（root 可读、nobody 不可读） | — | `field-verified-baseline.md` |
| **V-1426** | 包管理器认证头四类形态：Bearer / Basic-preemptive / Basic-挑战型 / 裸 token（补强 V-1358） | — | `field-verified-baseline.md` |
| **V-1611** | Windows 内存镜像（winpmem raw）跨平台捞回 AES-256 密钥（ · `<LAB_HOST>` Windows Server 2022 真机 · v2.10.101） | `<LAB_HOST>` Windows Server 2022 真机 · v2.10.10 | `field-verified-baseline.md` |
| **A11** | **断网 / 离线作业**（ir-kit 工具包本地自举、AVML 读 `/proc/kcore`、Volatility 3 免 pip 加载； **随包脚本**：`bin/linir` +… | — | `capability-boundaries.md` |
| **A25** | **供应链攻击响应取证（8 类生态 · 来源可证性对照）**；② **私有源 / 镜像源投毒取证**… | — | `capability-boundaries.md` |
| **A91** | **反向失真「交叉守卫」工具化（双源 + IDF + 结构化 token）**：原 `scan_reverse_distortion.py` 依赖**人工登记白名单**（12 条）⇒ **抓不… | — | `capability-boundaries.md` |
| **A122** | **Rekor `index/retrieve` 索引键编码（推翻旧归因）**：422 真因＝hash **长度不合规**（非前缀写法）· 前缀可选 · 缺 Content-Type ⇒ 41… | — | `capability-boundaries.md` |
| **A146** | **命名管道面：枚举盲区 / 名字可伪造 / 无日志面** ——  **`Get-ChildItem \\.\pipe\` 枚举不完整**：`lsarpc`/`samr`/`netlogon`… | Win10 18363 | `capability-boundaries.md` |
| **A562** | **P2/P3 · Kafka 事务消息 + 供应链私有源凭据落点**… | v2.10.24 · Kafka 3.7.0 / pip 22.x / Maven 3.6. | `capability-boundaries.md` |
| **A576** | **供应链 token 落点与镜像/QR 样本**（ · v2.10.36 · VM3 Ubuntu 22.04.5 · npm 8.5.1 / pip 22.x / qemu-img / g… | v2.10.36 · VM3 Ubuntu 22.04.5 · npm 8.5.1 / pi | `capability-boundaries.md` |
| **A588** | **P2 批次（二）· OCSP 事件留痕 / 条目上限 / 附件判型 / 供应链认证头 / 审计日志三态假零**… | v2.10.49 · VM5 / VM3 · 证据源自 11-09 实验文档、零实验成本 · | `capability-boundaries.md` |

## 邮件 / 钓鱼

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-363** | 二维码解码鲁棒性：三库对照 + 变体召回矩阵 | — | `field-verified-baseline.md` |
| **V-365** | 「账号被盗型」BEC A/B 拆分 + B-5 新增词准入三关 | — | `field-verified-baseline.md` |
| **V-368** | zxing 跨引擎对照：logo 阈值精确定位 15%~18% + 「独占 0」推翻旧结论 | — | `field-verified-baseline.md` |
| **V-370** | 邮件服务器侧六项判据实测：Postfix/Dovecot（A-20 六项残留） | — | `field-verified-baseline.md` |
| **V-374** | .7 · F5 认证层：`Received` 链在本环境只有 1 跳 | — | `phishing-email-forensics.md` |
| **V-382** | Postfix rawlog **负面结论**：本构建未编译 rawlog 支持，三种写法分别「致命 / 静默无效 / 语法 fatal」 | — | `field-verified-baseline.md` |
| **V-1101** | **设备码钓鱼：换令牌那一步在 IdP 侧零事件，只剩受害者一次「正常登录」** | — | `field-verified-baseline.md` |
| **V-1103** | **IdP 的事件记录默认是关的：查到 0 条，最常见的原因是没开** | — | `field-verified-baseline.md` |
| **V-1104** | **管理事件即使打开也不记来源 IP；默认关闭时改 `redirectUris` 完全无痕** | — | `field-verified-baseline.md` |
| **V-1165** | **alarm_status=2「告警成功」不等于邮件已投递（alarmEmail 为空时零邮件）** | — | `field-verified-baseline.md` |
| **V-1169** | **告警邮件正文只有 Alarm Job LogId，执行参数与结果要回 DB 对齐** | — | `field-verified-baseline.md` |
| **V-1278** | 邮件附件类型只看魔数：`fake.doc` 实为 zip（`504B0304`）、`fake.docx` 实为 OLE（`D0CF11E0`） | — | `field-verified-baseline.md` |
| **V-1289** | `dmarc=pass` 不等于 From 域被授权：它只表示某条链与 `header.from` 对齐 | — | `field-verified-baseline.md` |
| **V-1290** | 同一封邮件只改 `adkim/aspf` 从 r 到 s，`dmarc` 结论从 pass 翻成 fail | — | `field-verified-baseline.md` |
| **V-1291** | `dmarc=none (p=none dis=none)` 表示没查到记录，不是通过 | — | `field-verified-baseline.md` |
| **V-1292** | `Authentication-Results` 是逐条追加的：没有 `dkim=` 不等于邮件没签名 | — | `field-verified-baseline.md` |
| **V-1293** | `dmarc=fail` 不等于邮件被拒：同一封 strict 邮件在 `RejectFailures=no` 时 250 投递、`yes` 时 550 | — | `field-verified-baseline.md` |
| **V-1295** | 邮件链的每个 milter 都可能「静默不工作」：重启不等端口就 bind 失败、邮件照样 250 | — | `field-verified-baseline.md` |
| **V-1296** | 自建 DMARC 实验里 opendmarc 的两个默认值会让人白做：`IgnoreHosts` 忽略回环、`IgnoreHosts` 接的是文件路径 | — | `field-verified-baseline.md` |
| **V-1297** | DMARC 结论可以完全由 DKIM 严格对齐单独决定：去掉 SPF 参与后只改 `adkim` 就翻转 | — | `field-verified-baseline.md` |
| **V-1298** | `milter_default_action` 三值的失败形态不同：`tempfail` 在 MAIL FROM 阶段 451、`reject` 在 CONNECT 阶段 554 | — | `field-verified-baseline.md` |
| **V-1299** | AR 里有没有 `dkim=` 由 `InternalHosts` 判 internal/external 决定，`Mode` 只是开关 | — | `field-verified-baseline.md` |
| **V-1301** | `SPFSelfValidate yes` 对回环来源无条件报 `spf=pass`，连 `v=spf1 -all` 都不查 | — | `field-verified-baseline.md` |
| **V-1305** | `SPFSelfValidate yes` 的 `spf=pass` 只对回环成立：跨机真实来源会真查 SPF 并得 `spf=fail` | — | `field-verified-baseline.md` |
| **V-1306** | DMARC 真拒收与 milter 三值失败形态可以外推到跨机，但接入控制类不行 | — | `field-verified-baseline.md` |
| **V-1307** | `250` 只表示「收下并排队」：随后 `dsn=5.4.4` 立刻双 bounce、队列清空，投递从未发生 | — | `field-verified-baseline.md` |
| **V-1338** | `tldextract` 内置 PSL 快照比当日最新少 **3,560 条**后缀（6,871 vs 10,406） | — | `field-verified-baseline.md` |
| **V-1339** | PSL **private 段是否计入**会改变 DMARC 对齐结论：`tldextract` 默认口径造成假对齐 | — | `field-verified-baseline.md` |
| **V-1361** | QR：`-s 1 -l L` 仍可解，**`-m 0`（无边距）解不出**；分片需拼接；PDF 内嵌 `gs` 渲染后可解 | — | `field-verified-baseline.md` |
| **V-1414** | 附件 CAB / MSI「有签名」≠「校验通过」：签名链三门 | — | `field-verified-baseline.md` |
| **V-1420** | `rawlog_dir` 抓到逐条 IMAP，但 `A1 LOGIN`（含明文口令）不落 `.in` ⇒「有 rawlog」≠「凭据可见」 | — | `field-verified-baseline.md` |
| **V-1680** | **Exchange 2019 MTL 的 13 条事件其实是 4 个邮件对象：必须先按 IMI+MessageId 分组再判投递/拒收，否则把退信当原邮件、把影子冗余失败当投递失败** | — | `field-verified-baseline.md` |
| **V-1681** | **Exchange 跨面关联键订正：`InternalMessageId` 在影子冗余/退信场景会分裂；`NetworkMessageId` 才是 MTL ↔ 邮件头唯一稳定键** | — | `field-verified-baseline.md` |
| **V-1682** | **Exchange 邮件头七条一致性判据不可整体宣称「成立」：本样本只 3 条可判，SPF/DKIM/DMARC 与附件/链接 4 条无证据** | — | `field-verified-baseline.md` |
| **V-1684** | **Exchange 邮件隔离区只写「机制反转、本轮未实测」；PS 5.1 `Send-MailMessage` 中文邮件主题源头塌成 `??????`，不是显示编码问题** | — | `field-verified-baseline.md` |
| **V-1685** | **EWS 后端 444 + NTLM + `IncludeMimeContent=true` 是 Exchange 2019 直读邮件头的可行通道（前端 443 受阻时的替代）** | — | `field-verified-baseline.md` |
| **V-1686** | **投递端用 LF 行尾 → Exchange 回 `250 Queued` 但正文与附件整段丢失，只留头部** | — | `field-verified-baseline.md` |
| **V-1687** | **单机 Exchange 2019 默认不产生 `Authentication-Results`，判据 2/3 在該形态不可判（四路互证）** | — | `field-verified-baseline.md` |
| **V-1688** | **`HAREDIRECTFAIL` 的 `InternalMessageId` 与真实 IMI 一致率仅 1/20，绝不可当分组键** | — | `field-verified-baseline.md` |
| **V-1692** | **`Return-Path` 恒被 SMTP 信封改写；`X-Mailer`/`X-Originating-IP`/`X-Priority` 原样保留** | — | `field-verified-baseline.md` |
| **V-1693** | **MTL 日志按来源分 `MSGTRK` / `MSGTRKMD` 两个前缀；只读「最新一个 .log」会漏 DELIVER，误判「邮件没投递」** | — | `field-verified-baseline.md` |
| **V-1694** | **传输规则阻断在 MTL 里是「两条 FAIL + 550 5.7.1 TRANSPORT.RULES.RejectMessage、无 DELIVER」** | — | `field-verified-baseline.md` |
| **V-1696** | **单机 Mailbox 角色没有隔离区管理程序集 ⇒ `Get-QuarantineMessage` 直接 `FileNotFoundException`** | — | `field-verified-baseline.md` |
| **V-1698** | **`Set-CASMailbox` 的 OWA/EWS 开关可关可开且可回读；但「关一次」就永久把 `$null` 变成显式布尔** | — | `field-verified-baseline.md` |
| **V-1700** | **单机 Mailbox 角色没有 `AgentLog` 目录 ⇒「按什么规则被判」没有更细的日志可查** | — | `field-verified-baseline.md` |
| **V-1702** | **Mailbox 角色装 AntiSpam agent 后仍不产生 `Authentication-Results`，只产出 `Received-SPF` + Antispam-Repor… | — | `field-verified-baseline.md` |
| **V-1705** | **卸载 AntiSpam agent 不会复位配置：四个 `*-FilterConfig` 卸载后仍 `Enabled=True`** | — | `field-verified-baseline.md` |
| **V-1712** | **`Search-Mailbox -DeleteContent -LogOnly` 在单机小邮箱上 5 分钟未返回、`-LogPath` 无文件；但确实没删邮件** | — | `field-verified-baseline.md` |
| **V-1713** | **钓鱼应急四件套在单机可用：影响面（MTL）、收件规则、转发属性、管理员审计** | — | `field-verified-baseline.md` |
| **V-1715** | **"谁点了钓鱼链接"在 Exchange 本地答不了：链接不经服务器 + 审计无 Read 项 + 日志无 ItemId** | — | `field-verified-baseline.md` |
| **A136** | **邮件与钓鱼取证**（**六面**：邮件头 / 附件与宏文档 / 二维码 / 链接 / 邮件服务器侧 / DNS 层）—— **邮件头侧七条一致性判据**… | — | `capability-boundaries.md` |
| **A525** | **设备码钓鱼：换令牌零事件，只剩受害者一次「正常登录」**：① 同一 realm 对照 —— 授权码流程 `CODE_TO_TOKEN` **3 条**，设备码跑 4 轮… | v2.10.2 · Keycloak 26.8.1  V-1101 | `capability-boundaries.md` |
| **A527** | **IdP 事件默认全关；「0 条」最常见的原因不是没发生**：新建 realm 的 `eventsEnabled` 与 `adminEventsEnabled` **默认都是 `False`… | v2.10.2 · Keycloak 26.8.1  V-1103 | `capability-boundaries.md` |
| **A528** | **管理事件默认关闭；即使打开也不记来源 IP**：三次「建一个 `redirectUris=http://evil.example/...` 的 client」对照 —— adminEve… | v2.10.2 · Keycloak 26.8.1  V-1104 | `capability-boundaries.md` |
| **A563** | **P3 · Windows 附件/挂载痕迹与邮件 DMARC 严格对齐**… | v2.10.25 · Win10 18363 + WPS 12.0 / postfix 3. | `capability-boundaries.md` |
| **A564** | **P3 · 结论订正与分离验证**（ · v2.10.26 · VM3 postfix/opendkim/opendmarc · Win11 26100 · Maven 3.6.3 · V… | v2.10.26 · VM3 postfix/opendkim/opendmarc · Wi | `capability-boundaries.md` |
| **A565** | **P2 · 双机真实网络与历史清除**（ · v2.10.27 · 伙伴授权选机：Kali / VM3 / VM8 openEuler）—— ①  **回环会掩盖按来源放行的接入控制**：p… | v2.10.27 · 伙伴授权选机：Kali / VM3 / VM8 openEuler | `capability-boundaries.md` |

## 网络流量

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-65** | DNS 外泄通道的定量判据 | — | `field-verified-baseline.md` |
| **V-67** | 非标端口出网 + 抓包工具权限 | — | `field-verified-baseline.md` |
| **V-109** | TLS 可见性：SNI 明文可取证 + ECH 判据方向（ECH 端到端环境不可达 | — | `field-verified-baseline.md` |
| **V-168** | 判别分界在 **TLS 握手层**，不在认证/授权层 | — | `field-verified-baseline.md` |
| **V-315** | **侧信道（每会话上行字节）在 HTTPS 下被固定开销稀释：明文 3.37× → TLS1.2 1.39× → TLS1.3 1.13×** ——  四档实测 | — | `field-verified-baseline.md` |
| **V-321** | snaplen 截断不是「只看到开头」，而是「每帧各留前 N 字节」⇒ 全流马赛克采样 A-4 收口 ·  · Kali 6.19.14 + tcpdump 4.99.6 + tshark 4… | — | `field-verified-baseline.md` |
| **V-322** | snaplen 的无损阈值是「完整帧长 1514」，不是 MTU 1500；且 snaplen≤68 时 HTTP 层完全不可解析 | — | `field-verified-baseline.md` |
| **V-323** | 抓包实验环境必须关 offload；另记本轮三个踩坑 | — | `field-verified-baseline.md` |
| **V-325** | NAT 下唯一复原通道 = 设备侧 conntrack，且有硬时间窗；超时即永久丢失 | — | `field-verified-baseline.md` |
| **V-326** | 默认 MASQUERADE 零逐流日志；可复原但必须**事前**开启 LOG（事后补不了 | — | `field-verified-baseline.md` |
| **V-383** | C2 TLS 通道判据（**真实 <METERPRET>** · 六面召回真值 + SNI 归因） | — | `field-verified-baseline.md` |
| **V-384** | C2 DNS 通道判据（**字段精确解析** · 判据自身缺陷对照） | — | `field-verified-baseline.md` |
| **V-388** | C2 载荷 C1 明文 HTTP 通道检测面实测（对照 V-383 TLS 通道） | — | `field-verified-baseline.md` |
| **V-475** | **Windows Update 打 LCU 的判据与踩坑（补丁后 DC 的 DNS / IPv6 陷阱）** | — | `field-verified-baseline.md` |
| **V-490** | **TLS 1.3 的 SNI 明文可解析 —— 旧结论证伪 + 「判据不命中先怀疑判据」** ——  实测 | — | `field-verified-baseline.md` |
| **V-580** | `PeerAuthentication` STRICT 强制 mTLS 的**可被推翻的硬判据**（PERMISSIVE/STRICT 切换正反面闭环）… | Istio 1.31.1 · 已清理 | `field-verified-baseline.md` |
| **V-588** | Istio 南北向 **TLS / SDS / SNI** 三模式闭环：一个 443 端口同时承载 SIMPLE 与 MUTUAL； **`curl` 退出码即分层仪器**… | Istio 1.31.1 minimal · 实验保留供复测 | `field-verified-baseline.md` |
| **V-593** | 南北向 TLS 终止 + 东西向 mTLS 是**两跳**：判据看 sidecar 的 `connection_security_policy="mutual_tls"`； STRICT 的*… | Istio 1.31.1 · 实验保留 | `field-verified-baseline.md` |
| **V-608** | 三个「默认关闭」的审计面凑在一起时，取证路线必须换：**4688 未开 + Prefetch 关闭（Server）+ DNS 缓存易失**（ · 同 V-603 环境） | — | `field-verified-baseline.md` |
| **V-649** | **单次网络快照分不清「连不上」与「没有连接」**（ · 同上） | — | `field-verified-baseline.md` |
| **V-652** | **8080/1080 不是矿池端口；端口只能是弱线索** | Win11 阴性对照 | `field-verified-baseline.md` |
| **V-738** | `ss` 的 `SYN-SENT` **不是**「没有外联」：断网主机的外联必须报三态 | — | `field-verified-baseline.md` |
| **V-760** | **抓包位置决定证据边界：同一场攻击，三个位置是三个世界**（ · SITE-07 训练集 · 25 个 pcap） | — | `field-verified-baseline.md` |
| **V-761** | **扫描器指纹在「UA 与 URI 的错配」里，单看 UA 一定漏** | — | `field-verified-baseline.md` |
| **V-765** | **单向抓包只能判「谁在打、打什么」，永远不能判「打成没」**（ · SITE-07 训练集） | — | `field-verified-baseline.md` |
| **V-768** | **同一端口多个 IP 都"成功"时，用 `ws=` + 连接次数分「爆破者」与「接管者」**（ · SITE-08） | — | `field-verified-baseline.md` |
| **V-778** | **「配置项在整包里 0 次出现」⇒ 口令来源只能写「条件具备 ＋ 推断」，不能写「流量证实」**（ · SITE-09） | — | `field-verified-baseline.md` |
| **V-1108** | **「设备时间戳和主机 PCAP 对不上 ⇒ 不是同一次会话」：先换算 UTC，差归零才是时区、差不变才是真偏移**（ · OPNsense 26.7… | — | `field-verified-baseline.md` |
| **V-1112** | **「防火墙规则在生效，但配置里查不到」：它可能只活在运行态，重启即消失——不是记录被删了** | — | `field-verified-baseline.md` |
| **V-1115** | **`user (root) changed configuration to /conf/backup/config-<epoch>.xml in <路径>`：结尾那个路径是… | — | `field-verified-baseline.md` |
| **V-1116** | **「设备侧看到的源端口就是发起方的端口」：出向 NAT 会把源端口整体重写，而且偏移不固定——不能用算术还原** | — | `field-verified-baseline.md` |
| **V-1117** | **「外发侧两条连接源地址相同 ⇒ 同一台主机发起的」：可能来自两台不同内网主机，外发侧只能靠端口区分** | — | `field-verified-baseline.md` |
| **V-1118** | **「防火墙日志里查不到内网地址 ⇒ 内网没发起过」：出向 NAT 场景下日志只记转换后的五元组，内网地址一个字都没有** | — | `field-verified-baseline.md` |
| **V-1119** | **「有会话表就能随时反查」：状态表可被清空、会过期，而且按内网地址清不掉它** | — | `field-verified-baseline.md` |
| **V-1120** | **会话表括号的方向会骗人：出向括号里是「原始源」，入向括号里是「原始目的」——按出向的读法读入向，正好读反** | — | `field-verified-baseline.md` |
| **V-1121** | **「日志显示外网访问了 8888 ⇒ 对外开放了 8888」：日志记的是转换后的端口，真正对外的那个端口在日志里一次都不出现** | — | `field-verified-baseline.md` |
| **V-1124** | **「UDP 端口转发和 TCP 一样，能连上就说明通了」：UDP 没有握手，只能看到「改写发生 + 单边 state」，通不通要另外验** | — | `field-verified-baseline.md` |
| **V-1137** | **防火墙「规则是 Enabled=True」≠「规则在生效」：判「端口为什么通」要看 profile 的 Enabled** | — | `field-verified-baseline.md` |
| **V-1277** | 抓包里没有 `Authorization` 不等于客户端没配凭据：Maven 是挑战式发送，缺 401 挑战才会 0 凭据 | — | `field-verified-baseline.md` |
| **V-1300** | `printf > /etc/resolv.conf` 会写穿 symlink：被 systemd-resolved 改回 `127.0.0.53`，而 `dig @DNS` 会掩盖它 | — | `field-verified-baseline.md` |
| **V-1350** | `autoheal` 的三台同挂与 `ignore` **同型**：撤分区不全员自愈，且有「端口在听 + mgmt 000 + running=0」中间态 | — | `field-verified-baseline.md` |
| **V-1356** | 区分真死与假死只看**故障机自身三件套**：`T` 状态 + 端口在听 + established 僵尸连接 | — | `field-verified-baseline.md` |
| **V-1660** | **内核态改写 seq 文件后 `ss -ltn` 与独立 netlink `sock_diag` 探针仍命中**：这就收掉「内核态端口隐藏未测」这条边界 | — | `field-verified-baseline.md` |
| **V-1690** | **Exchange 443 的 `503` 是「前端认证已过、转发后端 TLS 握手失败」，不是认证失败** | — | `field-verified-baseline.md` |
| **V-1706** | **EAC 的 `/ecp/*` 全 503 是「前端→BackEnd TLS 失败」，不是权限也不是隔离区问题；且 444 不能替代 EAC** | — | `field-verified-baseline.md` |
| **A31** | **TLS SNI 取证 + ECH 判据方向**（SNI 明文提取复证；65037 扩展 = ECH 启用；ECH 端到端环境不可达） ／ Kali 6.19（tshark 提 SNI）；E… | — | `capability-boundaries.md` |
| **A108** | **Windows Update 打 LCU 的判据与踩坑（补丁后 DC 的 DNS / IPv6 陷阱）**：补丁后 DC 的 DNS 注册 **IPv6 链路本地 AAAA… | — | `capability-boundaries.md` |
| **A123** | **TLS 1.3 的 SNI 明文可解析（旧结论证伪）**：TShark 4.6.8 实测 TLS1.3 ClientHello 的 SNI 可解（含 ALPN）； 旧「不支持」真因 = *… | — | `capability-boundaries.md` |
| **A190** | **`PeerAuthentication` STRICT 强制 mTLS 的可被推翻的硬判据**（ · Istio 1.31.1 · 已清理）——  **先纠正认知**：Istio 里即使… | Istio 1.31.1 · 已清理 | `capability-boundaries.md` |
| **A216** | **DNS 缓存为空是假零；PyInstaller 解包三个必踩的坑（cookie 88 字节 / PYZ TOC 是 list / 主脚本是旧版字节码）**（ · 同上）——  **假零**… | — | `capability-boundaries.md` |
| **A267** | **断网主机的外联判定：`SYN-SENT` ≠「没有外联」，必须报三态**：① 靶机断网时 `ss -antp` 显示 SYN-SENT … → <IP>:10235 users… | — | `capability-boundaries.md` |
| **A280** | **PCAP 流量研判能做什么、不能做什么（ · SITE-07 · 25 个 pcap 训练集）**：① **能做**：攻击**类型识别**… | — | `capability-boundaries.md` |
| **A281** | **三类「抓包里永远判不了」的事（无论抓得多完整）**（ · SITE-07 复检 · 边界修正）：① **单向抓包** —— 实测 `防火墙内网口.cap` **4,160 个请求、0 个响… | — | `capability-boundaries.md` |
| **A286** | **报告结论只能落在三档证据类型里：已证实 / 条件具备 / 推断**（ · SITE-09 医院脱库）：① **已证实** = 抓包或主机侧直接看到的行为… | — | `capability-boundaries.md` |
| **A535** | **入向端口转发的归因：括号的方向会骗人，日志里的目的端口不是对外端口**：**A534 的入向对偶** —— A534 讲「出网的那条记录是谁发的」，本条讲… | v2.10.7 · OPNsense 26.7  V-1120 ~ V-1121 | `capability-boundaries.md` |
| **A536** | **端口转发的三个边界：反射默认没开 · 源伪装会毁掉溯源 · UDP 不能用「通没通」判**：**A535 的三个边界补洞**。①  **内网访问自己的外网地址默认打不开** —— 默认**… | v2.10.8 · OPNsense 26.7  V-1122 ~ V-1124 | `capability-boundaries.md` |
| **A550** | **真跨主机网络分区与手动录入地址：中心 0 条结果 ≠ 没执行，两面时间线差 8 小时**—— ① 只拦回调端口时 admin handle_code=0 / handle_time=NU… | v2.10.15 · VM3 admin ↔ 宿主执行器 · iptables  V-117 | `capability-boundaries.md` |
| **A577** | **清理面自伤 / 机内零通道 / 端口判活 / 独立副本来源**（ · v2.10.37 · Ubuntu 22.04.5 + openEuler 24.03 双发行版）：①  **pki… | v2.10.37 · Ubuntu 22.04.5 + openEuler 24.03 双发 | `capability-boundaries.md` |

## 消息队列 / MQ

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-1144** | **`basic_publish` 无异常 + broker 日志 0 条，消息也可能根本没进队列 —— 路由不到就静默丢弃** | — | `field-verified-baseline.md` |
| **V-1146** | **「broker 日志 0 条」≠「没发」；「`messages_ready=0`」≠「都消费完了」—— 还有 `messages_unacknowledged` 这一层** | — | `field-verified-baseline.md` |
| **V-1147** | **管理面板的队列深度是采样快照，不是此刻值 —— 会偏高也会偏低，四面交叉验证才能定权威**（ · v2.10.13 · RabbitMQ 3.9.27 · 本轮新发现） | — | `field-verified-baseline.md` |
| **V-1178** | **Kafka acks=0 的「发送成功」只等于写进本机 TCP 发送缓冲** | — | `field-verified-baseline.md` |
| **V-1179** | **Kafka 消费完成后消息仍在段文件里（与 RabbitMQ 队列语义相反）** | — | `field-verified-baseline.md` |
| **V-1180** | **Kafka 一次 poll 整批提交：位点前进了不等于消息处理成功** | — | `field-verified-baseline.md` |
| **V-1181** | **Kafka / RocketMQ 的 broker 日志都不记录消息体，只记事件** | — | `field-verified-baseline.md` |
| **V-1182** | **Kafka 默认 auto.create.topics.enable=true：打错 topic 名也返回发送成功** | — | `field-verified-baseline.md` |
| **V-1183** | **Kafka 超过保留期后段文件被截成 0 字节但文件仍在** | — | `field-verified-baseline.md` |
| **V-1184** | **Kafka 重启后历史消息仍全量可捞（与 Quartz RAMJobStore 清零相反）** | — | `field-verified-baseline.md` |
| **V-1185** | **RocketMQ SEND_OK 带 msgId 与 queue，是 broker 侧凭证（与 Kafka acks=0 相反）** | — | `field-verified-baseline.md` |
| **V-1186** | **RocketMQ 消费完成后消息仍在 commitlog 里，换新 group 可全量重读** | — | `field-verified-baseline.md` |
| **V-1187** | **RocketMQ 消费失败重投 reconsume=1，消息体原文保留且 %RETRY% 主题可检索** | — | `field-verified-baseline.md` |
| **V-1188** | **RocketMQ consumerProgress 的 Diff Total=0 只表示 offset 追上，不表示处理成功** | — | `field-verified-baseline.md` |
| **V-1189** | **RocketMQ commitlog 1 GiB 预分配，实际只占 8 KiB（稀疏文件）** | — | `field-verified-baseline.md` |
| **V-1190** | **Kafka 合并模式下 ISR 可以是冻结的旧值：杀 2 个 broker 打掉的是 controller quorum** | — | `field-verified-baseline.md` |
| **V-1191** | **Kafka 的 `min.insync.replicas` 不足时不拒绝、只挂起，45 秒内不会有 `NotEnoughReplicas`** | — | `field-verified-baseline.md` |
| **V-1192** | **Kafka `acks=all` 的强度等于 `min.insync.replicas`，不等于副本数** | — | `field-verified-baseline.md` |
| **V-1193** | **Kafka 的 ISR 收缩有窗口：进程死了不会立刻变，本例 10~12 秒** | — | `field-verified-baseline.md` |
| **V-1194** | **Kafka `unclean.leader.election.enable=true` 在 KRaft 下不生效** | — | `field-verified-baseline.md` |
| **V-1195** | **Kafka 分区 `leader=-1` 只表示暂时没有可写 leader，不表示数据丢了** | — | `field-verified-baseline.md` |
| **V-1196** | **Kafka 多副本不改变「消费不删」：三份副本都还在** | — | `field-verified-baseline.md` |
| **V-1197** | **Kafka 三份副本 `du` 差几十字节是索引文件，不是副本不一致** | — | `field-verified-baseline.md` |
| **V-1198** | **Kafka 重启后「ISR 回到 3」与「字节追平」是两个指标** | — | `field-verified-baseline.md` |
| **V-1199** | **Kafka 3.7 的 130 个 jar 里没有 `LeaderElectionCommand`，手动触发选举这条路不通** | — | `field-verified-baseline.md` |
| **V-1200** | **RocketMQ `SYNC_MASTER` 下 `SEND_OK` 也不代表有副本：副本冻结时仍 3~5 ms 返回成功** | — | `field-verified-baseline.md` |
| **V-1201** | **RocketMQ 副本冻结后 HA 连接 21.7 秒才掉：「副本还连着」只有约 22 秒有效期** | — | `field-verified-baseline.md` |
| **V-1202** | **RocketMQ 缺副本时不会出现 `FLUSH_SLAVE_TIMEOUT` / `SLAVE_NOT_AVAILABLE`，别等这两个状态** | — | `field-verified-baseline.md` |
| **V-1203** | **RocketMQ master 被 SIGKILL 后有 FIN，namesrv 三秒内就剔除路由** | — | `field-verified-baseline.md` |
| **V-1204** | **RocketMQ master 假死（无 FIN）时路由保留到 130 秒才被空闲扫描剔除** | — | `field-verified-baseline.md` |
| **V-1205** | **RocketMQ 写失败报文是故障形态的指纹：`No route info` 与 `call timeout` 指两件事** | — | `field-verified-baseline.md` |
| **V-1206** | **RocketMQ master 被剔除后，读和 admin 都静默退到从节点，只有写失败** | — | `field-verified-baseline.md` |
| **V-1207** | **RocketMQ master 假死但仍在路由里时，消费卡在 0 条、progress 报 15 秒超时** | — | `field-verified-baseline.md` |
| **V-1208** | **RocketMQ 的重投间隔是 `reconsumeTimes + 3` 级阶梯，不是固定间隔** | — | `field-verified-baseline.md` |
| **V-1209** | **RocketMQ `%DLQ%` 的闸门在客户端 `maxReconsumeTimes`，改 broker 的 `retryMaxTimes` 无效** | — | `field-verified-baseline.md` |
| **V-1210** | RocketMQ controller mode 的选主是秒级：SIGKILL master 后 1.2 秒新客户端即可写入 | — | `field-verified-baseline.md` |
| **V-1211** | 「自动切换成功」不等于「业务恢复」：停机时长由客户端路由刷新周期决定 | — | `field-verified-baseline.md` |
| **V-1212** | 同是「主挂了」，`SIGKILL` 与 `SIGSTOP` 的客户端报错形态完全不同，报错文字就是故障形态的指纹 | — | `field-verified-baseline.md` |
| **V-1213** | RocketMQ `SIGSTOP` 假死时选主要等心跳超时 11.1 秒，不是进程一停就切 | — | `field-verified-baseline.md` |
| **V-1214** | 旧 master 回归与 `SIGCONT` 都会自动降为 SLAVE，没有出现双主 | — | `field-verified-baseline.md` |
| **V-1215** | DLedger（`enableDLegerCommitLog`）的 leader 被 kill 后 7.1 秒选出新 leader，term 加一 | — | `field-verified-baseline.md` |
| **V-1216** | DLedger 切换零丢数据：消费总数严格等于「预置 + 切换期间成功 + 后置」 | — | `field-verified-baseline.md` |
| **V-1217** | DLedger 的失败指纹是 `No route info of this topic`，与 controller mode 的 `connect failed` 可区分 | — | `field-verified-baseline.md` |
| **V-1218** | RabbitMQ quorum queue 失去多数派时不报错、不 NACK、不快失败，而是把发布挂住（本例 49 142 ms） | — | `field-verified-baseline.md` |
| **V-1219** | quorum 少数派下发布挂起的时长 ≈ 多数派恢复时刻，不是固定超时 | — | `field-verified-baseline.md` |
| **V-1220** | quorum 少数派期间 mgmt API 与 `rabbitmqctl list_queues` 都不出数，面板读数是空的 | — | `field-verified-baseline.md` |
| **V-1221** | 同一故障（3 副本杀到剩 1 台）下 classic 镜像照常服务，quorum 却挂起 —— 两族最本质的分界是有无多数派概念 | — | `field-verified-baseline.md` |
| **V-1222** | 判 quorum 走 Raft 三件套（Raft State / log+commit index / term），判 classic 走镜像三字段… | — | `field-verified-baseline.md` |
| **V-1223** | 客户端连的是不是 leader/master 本机，决定故障时「完全无感」还是「418 次重连失败」 | — | `field-verified-baseline.md` |
| **V-1224** | `AMQPConnectionError` 的 `str()` 是空字符串，真正原因在 `args[0]`，只记 `str()` 等于把指纹删掉 | — | `field-verified-baseline.md` |
| **V-1234** | 「拒绝提升未同步 mirror」时队列直接不可用（404 timeout），与「丢数据」是两种完全不同的形态 | — | `field-verified-baseline.md` |
| **V-1235** | 决定「提升与否」的是「死法 × 两个 promote 参数」的 2×2 组合，不是「有没有 mirror」 | — | `field-verified-baseline.md` |
| **V-1236** | 造「未同步 mirror」必须先有存量数据再加 policy —— 空队列加 mirror 会瞬间同步 | — | `field-verified-baseline.md` |
| **V-1237** | 已同步 mirror 被提升时切换约 2.5 秒且零丢失 | — | `field-verified-baseline.md` |
| **V-1238** | RabbitMQ prefetch 只约束 `basic_consume`，对轮询式 `basic_get` 完全无效 | — | `field-verified-baseline.md` |
| **V-1239** | 连接关闭 = 隐式全量重投；`messages` 常数在 unacked 期间不下降 | — | `field-verified-baseline.md` |
| **V-1240** | 3.9.27 上 `basic_reject` 与 `basic_nack` 都递增 `x-delivery-count`，4.x 文档结论不可套用 | — | `field-verified-baseline.md` |
| **V-1241** | RabbitMQ `x-death` 是死信唯一溯源证据链，DLQ 突增先按 `reason` 分型 | — | `field-verified-baseline.md` |
| **V-1242** | pika 1.4.4 `confirm_delivery()` 后 `basic_publish` 仍返回 `None`，判成功只能靠异常 | — | `field-verified-baseline.md` |
| **V-1243** | RabbitMQ mirror 重新加入集群时丢弃本地过期副本，leader **全量重传队列全长**而非宕机期间增量 | — | `field-verified-baseline.md` |
| **V-1244** | 5 节点集群不设 `x-quorum-initial-group-size` 仍只有 3 副本，「节点数」≠「副本数」 | — | `field-verified-baseline.md` |
| **V-1245** | RabbitMQ 同一故障「杀 2 台」在 3 副本与 5 副本上是两种相反结局：静默挂起 49 142 ms vs 0.34 s 可用 | — | `field-verified-baseline.md` |
| **V-1246** | `enableElectUncleanMaster=false` 时 controller 拒绝从 SyncStateSet 外选主，master 死后**无主** | — | `field-verified-baseline.md` |
| **V-1247** | `enableElectUncleanMaster=true` 会选到数据落后的副本为主：**能写 ≠ 数据完整**，且丢失量不能用单次消费定量 | — | `field-verified-baseline.md` |
| **V-1248** | RocketMQ `enableElectUncleanMaster=true` 且 slave 已移出 SyncStateSet 时，master 独写 30 条在选主稳定后**全量不可读*… | — | `field-verified-baseline.md` |
| **V-1249** | RocketMQ 定量丢失量的标定链：`examineTopicStats` 位点真值 + 空载对照 + 连续 3 次收敛 + 三组独立消费守恒 | — | `field-verified-baseline.md` |
| **V-1250** | RocketMQ 恢复窗口**单次消费**读数会漂移 2→19，位点收敛后归零；中间态机制未测 | — | `field-verified-baseline.md` |
| **V-1251** | RocketMQ `enableElectUncleanMaster=false` 的「无主」只锁写入：`tstat=20`、三组仍读到基线 20 条，`got=0` 是窗口内假零 | — | `field-verified-baseline.md` |
| **V-1252** | RocketMQ 5.1.4 读队列位点用 `examineTopicStats` → `TopicStatsTable`，**没有** `fetchPublishMessageQueues` | — | `field-verified-baseline.md` |
| **V-1253** | RocketMQ 装配检查器：`sh().strip()` 吃尾空格 ⇒ 端口断言漏掉字典序最后一个端口（假 FAIL） | — | `field-verified-baseline.md` |
| **V-1254** | RocketMQ 检查器汇总口径：对照组「无主读不到」不得计入 `loss` | — | `field-verified-baseline.md` |
| **V-1255** | RocketMQ 路线 B 同机三 controller HA：Raft 多数派决定**切换能力**，不决定**路由获取** | — | `field-verified-baseline.md` |
| **V-1257** | RabbitMQ 实验仓库凭据口径：`git grep` 0 命中只覆盖 tracked，264 个未跟踪文件仍在；发布包 0 命中才是判据 | — | `field-verified-baseline.md` |
| **V-1258** | RocketMQ `%DLQ%` 死信生成链路：`retryMaxTimes=1` 下 10.1 s 重投一次，死信主题 `queues=1 perm=6` | — | `field-verified-baseline.md` |
| **V-1259** | RocketMQ 死信回灌 5/5 `SEND_OK` 且 body 集合守恒，但新组读到 10 条：回灌产生重复 | — | `field-verified-baseline.md` |
| **V-1261** | RabbitMQ classic 队列不能原地转 quorum：同名声明返回 `inequivalent arg 'x-queue-type'` | — | `field-verified-baseline.md` |
| **V-1262** | RabbitMQ 就地迁移 | — | `field-verified-baseline.md` |
| **V-1263** | RabbitMQ 真实网络分区：`ignore` 模式下 `net_tick_timeout` ×6、Mnesia `inconsistent_database`、恢复后仍留 Network… | — | `field-verified-baseline.md` |
| **V-1264** | Kafka compression：段文件 `none 24,140 B` vs `gzip 5,388 B`（0.2232），两臂 `SENT/GOT/UNIQ` 均 50/50/50 | — | `field-verified-baseline.md` |
| **V-1266** | Kafka 事务消息：同一批 20 条记录，提交前 `read_uncommitted` 见 20 / `read_committed` 见 0，提交后两边都 20 | — | `field-verified-baseline.md` |
| **V-1267** | Kafka `abortTransaction` 后记录仍占 1648 B 段文件，`read_uncommitted` 能读 20 条而 `read_committed` 永久 0 | — | `field-verified-baseline.md` |
| **V-1269** | Kafka 跨 topic 事务要么全有要么全无：commit 两 topic 各 10、abort 两 topic 都不增 | — | `field-verified-baseline.md` |
| **V-1270** | Kafka 事务的物理指纹：段文件 dump 出 `isControl: true` 与 `endTxnMarker: COMMIT／ABORT` | — | `field-verified-baseline.md` |
| **V-1271** | Kafka `listTransactions()` 看不到刚创建的事务：同一时刻 `describeTransactions` 明确返回 `Ongoing` | — | `field-verified-baseline.md` |
| **V-1272** | Kafka `transaction.timeout.ms` 小于业务等待时长 ⇒ 提交时报 `ProducerFencedException`，消息已被 broker 自动中止 | — | `field-verified-baseline.md` |
| **V-1304** | 同机回环会掩盖一切「按来源放行」的接入控制：postfix `mynetworks` 与 RabbitMQ `loopback_users` 同型 | — | `field-verified-baseline.md` |
| **V-1312** | 2v1 机架分区 ≠ 同机完全分区：`pause_minority` 下少数派停、多数派继续服务 | — | `field-verified-baseline.md` |
| **V-1313** | 多数派视角的 `running=True` 会掩盖少数派仍不可用：`partitions=None` 与自动恢复的不确定性 | — | `field-verified-baseline.md` |
| **V-1325** | 分区期「多数派」的 `rabbitmqctl cluster_status` 会挂住 —— 与 `pause_minority` 现象正好反向 | — | `field-verified-baseline.md` |
| **V-1329** | 「`cluster_status` 挂住（rc=124）」**不是**分区的通用症状 | — | `field-verified-baseline.md` |
| **V-1331** | Kafka 事务：ISR 收缩到**恰好等于** `min.insync.replicas` 时仍可提交 | — | `field-verified-baseline.md` |
| **V-1332** | 剩 1 个 broker 时事务卡在 `InitProducerId`，**不是** `NotEnoughReplicas` | — | `field-verified-baseline.md` |
| **V-1336** | RabbitMQ `ha-sync-batch-size` 在 3.9 是 **policy key**，且对全量同步耗时**无可测影响** | — | `field-verified-baseline.md` |
| **V-1337** | `mirroring_sync_max_throughput` 在 3.9.27 **已被移除**（不是环境不具备） | — | `field-verified-baseline.md` |
| **V-1347** | `pause_if_all_down` **三台同挂** ⇒ 全员停服：`act=active` 但 5672/15672 归零、`cluster_status` rc=64 | — | `field-verified-baseline.md` |
| **V-1348** | 撤掉分区**不保证全员自动恢复**；多数派 `running=3` 会**掩盖**某台仍在停服 | — | `field-verified-baseline.md` |
| **V-1349** | `recover=ignore` 下 `rabbitmqctl start_app` 是**假成功**，要 `systemctl restart` 才回得来 | — | `field-verified-baseline.md` |
| **V-1355** | Kafka 的 `kill -9` / `SIGSTOP` / 网络断 三种故障在**集群层面完全同型** | — | `field-verified-baseline.md` |
| **V-1357** | 假死期**元数据请求会长时间挂住**（`--describe` 曾 > 60 s）⇒ 「命令卡住」本身是假死指纹 | — | `field-verified-baseline.md` |
| **V-1421** | M7 rejoin 丢弃量化：旧 `0/30` 全丢弃、新 `10/10` 保留，面板 `messages=0/30` 两次假象 | — | `field-verified-baseline.md` |
| **V-1432** | RabbitMQ forget_cluster_node 的前提与可逆路径：stop_app → forget → reset → join_cluster | — | `field-verified-baseline.md` |
| **V-1460** | offline 后只起最后节点（1/3）仲裁队列读不到消息是假零；起到 2/3 多数派后 10/10 零丢失 | — | `field-verified-baseline.md` |
| **V-1503** | RabbitMQ quorum leader 重选：Term 递增、原主降为 follower、2/3 零丢失 | — | `field-verified-baseline.md` |
| **V-1504** | RabbitMQ 在线 `delete_member` 成功，与离线 `cannot be shrunk` 相反 | — | `field-verified-baseline.md` |
| **V-1505** | RabbitMQ quorum 队列消息计数延迟：投后立即读会少报，静置才收敛 | — | `field-verified-baseline.md` |
| **V-1506** | RabbitMQ `rabbitmq-queues` 只在 Ubuntu 的 `/usr/sbin`，跨发行版巡检会假零 | — | `field-verified-baseline.md` |
| **V-1544** | 丢包注入的「窗口」与「方式」决定结论：端口级随机丢包 40~100% 全都在 4~43 s 判 UNREACHABLE，但 60 s 内**一次都不移出**；只有保留多数派的干净分区才 5 s… | — | `field-verified-baseline.md` |
| **V-1563** | 三节点：踢掉 1 台仍保 quorum，回队走 IST；donor 固定在「SYNCED 且序号最小」的那台 | — | `field-verified-baseline.md` |
| **A544** | **独立消息队列的两个「查不到」+ 一个「对不上」：publish 成功 ≠ 进队列、confirm ack ≠ 进队列、面板深度 ≠ 此刻深度**—— ① **默认 mandatory=f… | v2.10.13 · RabbitMQ 3.9.27 / Ubuntu 22.04.5  V | `capability-boundaries.md` |
| **A551** | **Kafka 3.7.0（KRaft 单节点）：`acks=0` 的「成功」只到 TCP 缓冲，消费不删、位点不等于处理、日志不记消息体**—— ① `acks=0` 返回 offset=… | v2.10.16 · Ubuntu 22.04.5 / JDK 11 / Maven art | `capability-boundaries.md` |
| **A552** | **RocketMQ 5.1.4（namesrv+broker）：`SEND_OK` 带 msgId、消费不删、失败重投留原文、`Diff Total=0` 只表示 offset 追上**… | v2.10.16 · 同环境 · V-1185 ~ V-1189 | `capability-boundaries.md` |
| **A553** | **Kafka 3.7.0 多副本（KRaft）：ISR 会冻结、`acks=all` 只保证 `min.insync` 份、`unclean` 在 KRaft 不生效**… | v2.10.17 · Ubuntu 22.04.5 / JDK 11 / 3 节点合并模式  | `capability-boundaries.md` |
| **A554** | **RocketMQ 5.1.4 主从：`SEND_OK` 不代表有副本、两种死法两套现场、读与 admin 会静默退到从节点、`%DLQ%` 闸门在客户端**… | v2.10.17 · 同环境 · `SYNC_MASTER` + `SLAVE` · V-1 | `capability-boundaries.md` |
| **A555** | **RocketMQ 5.1.4 自动主备切换（controller mode + DLedger）：切换是秒级、业务恢复由客户端路由周期决定、两种死法两套指纹**… | v2.10.18 · Ubuntu 22.04.5 / JDK 11 / 同机 3 节点 · | `capability-boundaries.md` |
| **A556** | **RabbitMQ 3.9.27 quorum queue vs classic 镜像：少数派下 quorum 不报错只挂起、classic 照常服务**… | v2.10.18 · 同环境 · 同机 3 节点 · V-1218 ~ V-1224 | `capability-boundaries.md` |
| **A558** | **RabbitMQ classic 镜像：未同步 mirror 被提升会静默丢数据，拒绝提升则队列不可用——同一配置两种形态由「死法 × promote 参数」决定**… | v2.10.20 · Ubuntu 22.04.5 / RabbitMQ 3.9.27 /  | `capability-boundaries.md` |
| **A559** | **P5 第八线：消费者侧全链 + 副本一致性三题**（ · v2.10.21 · Ubuntu 22.04.5 / RabbitMQ 3.9.27 + RocketMQ 5.1.4 · 同机… | v2.10.21 · Ubuntu 22.04.5 / RabbitMQ 3.9.27 +  | `capability-boundaries.md` |
| **A560** | **P5 第九线：定量补测与 controller 自身 HA**（ · v2.10.22 · RocketMQ 5.1.4 · 同机多节点 · V-1248 ~ V-1255）—— ①  *… | v2.10.22 · RocketMQ 5.1.4 · 同机多节点 · V-1248 ~ V | `capability-boundaries.md` |
| **A561** | **P5 第十线（RabbitMQ / RocketMQ / Kafka）：发布包零明文 + DLQ 回灌 + 真实网络分区 + 迁移 + 压缩**… | v2.10.23 · RabbitMQ 3.9.27 / RocketMQ 5.1.4 /  | `capability-boundaries.md` |
| **A568** | **P5 补测线 · `pause_if_all_down` 两臂 / Kafka 事务多副本 / ghostscan 假阳性基线 / 声明过期机检**… | v2.10.30 · 三节点 RMQ 3.9.27+3.9.23 混部 + 单机三进程 Ka | `capability-boundaries.md` |
| **A572** | **P5 补测线 · `pause_if_all_down` 三台同挂 + `recover=ignore`**… | v2.10.33 · 三节点 3.9.27+3.9.23 混部 · iptables 全互断 | `capability-boundaries.md` |
| **A575** | **Kafka 跨机假死 · 三臂对照与现场指纹**（ · v2.10.35 · Kafka 3.9.0 真跨机三节点 KRaft / RF=3 / min.insync.replicas=2… | — | `capability-boundaries.md` |
| **A605** | **P6 收官 · RabbitMQ A7 全停机 --offline**（v2.10.61）： V-1459 —— 在线 rc=64 对照，三机全停断言 3/3 后 rc=0，回显 Impe… | — | `capability-boundaries.md` |
| **A606** | **P6 收官 · 仲裁队列 1/3 假零**（v2.10.61）： V-1460 —— 只起最后节点读不到消息，起到 2/3 多数派后 10/10 零丢失；外层 rc 不等于读到数据。 ／ | — | `capability-boundaries.md` |
| **A649** | **RabbitMQ quorum leader 重选**（v2.10.67 · §49.13 多靶机）： V-1503 —— 停 leader 后 `Term 1→2`、新 leader o… | — | `capability-boundaries.md` |
| **A650** | **RabbitMQ 在线成员收缩成功**（v2.10.67 · §49.13 多靶机）： V-1504 —— `delete_member` RC=0，与 A7 离线 cannot be… | — | `capability-boundaries.md` |
| **A651** | **RabbitMQ quorum 消息计数延迟**（v2.10.67 · §49.13 多靶机）： V-1505 —— 立即读 94/100、0/20；静置 12 s 收敛 100/20，静… | — | `capability-boundaries.md` |
| **A652** | **RabbitMQ rabbitmq-queues 跨发行版缺失**（v2.10.67 · §49.13 多靶机）： V-1506 —— 只有 Ubuntu `/usr/sbin` 有，op… | — | `capability-boundaries.md` |
| **A686** | **丢包注入方式与多数派决定 MGR 会不会「少一台」：端口级随机丢包 40~100% 都在 4~43 s 判 UNREACHABLE 却 60 s 内从不移出，单侧干净分区才 5 s / 2… | — | `capability-boundaries.md` |
| **A705** | **三节点丢 1 台仍保 quorum、回队走 IST、donor 固定**（v2.10.78 · §49.29）： V-1563 —— 2/3 仍 Synced 可写；Selected 0… | — | `capability-boundaries.md` |

## Linux 主机

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-01** | `find ./* -inum` 确实漏删隐藏文件 —— P0 勘误坐实 | — | `field-verified-baseline.md` |
| **V-02** | `iptables -L` 看不到 nat 表 —— P0 勘误坐实 | — | `field-verified-baseline.md` |
| **V-03** | iptables-nft 后端下，`nft list ruleset` 可交叉验证 | — | `field-verified-baseline.md` |
| **V-04** | 新发现 iptables-nft 加删规则会留下"表壳"痕迹 | — | `field-verified-baseline.md` |
| **V-05** | 事实修正 ufw 不写 nat 表 | — | `field-verified-baseline.md` |
| **V-06** | `yama/ptrace_scope = 1` | — | `field-verified-baseline.md` |
| **V-07** | `locate` 在目标环境**完全不可用** | — | `field-verified-baseline.md` |
| **V-08** | `/proc/*/environ` 的读取边界 | — | `field-verified-baseline.md` |
| **V-09** | systemd timer / socket / path 是真实存在的持久化面 | — | `field-verified-baseline.md` |
| **V-13** | `mountinfo` 能发现 bind 挂载，字段数稳定为 11 | — | `field-verified-baseline.md` |
| **V-17** | busybox 在两台主机均可用 | — | `field-verified-baseline.md` |
| **V-18** | 重大检测缺口目标环境没有 auditd，FIM 也不实时 —— 植入持久化"零告警" | — | `field-verified-baseline.md` |
| **V-19** | systemd 持久化的 6 种落地形态 × 检出差异（真机矩阵） | — | `field-verified-baseline.md` |
| **V-21** | 端到端内存采集成功 —— **AVML 路线无需加载内核模块** | — | `field-verified-baseline.md` |
| **V-23** | 现场污染执行 `ss` 会改变内核模块表 | — | `field-verified-baseline.md` |
| **V-27** | 离线符号表可从 dbgsym 用 dwarf2json 生成，并能精确匹配 LiME 镜像 | — | `field-verified-baseline.md` |
| **V-28** | `unshare -n` 可构造**真断网**环境验证离线能力，且不影响主机 SSH | — | `field-verified-baseline.md` |
| **V-33** | 坑·P0`translation layer requirement not fulfilled` 的真因 | — | `field-verified-baseline.md` |
| **V-34** | 坑 `linux.banners` 不是合法插件名（容易复制粘贴坑到） | — | `field-verified-baseline.md` |
| **V-36** | 坑·镜像源选择 CentOS debuginfo 慢盘走错就死路一条 | — | `field-verified-baseline.md` |
| **V-38** | 隐藏 BUG原 `01-triage.sh` 自带语法错误 | — | `field-verified-baseline.md` |
| **V-47** | P0 上游缺陷 `dwarf2json 0.9` 未实现匿名 struct flatten | — | `field-verified-baseline.md` |
| **V-49** | 安全默认检测器门禁必须折算内核线程 | — | `field-verified-baseline.md` |
| **V-55** | 候选增强规则 S4：命名异常可执行段 | — | `field-verified-baseline.md` |
| **V-56** | 载荷落地与采集的三个环境坑 | — | `field-verified-baseline.md` |
| **V-57** | 跨发行版结论反转 `iptables` legacy 后端下，V-03 / V-04 **不成立** | — | `field-verified-baseline.md` |
| **V-59** | 开关换位置了内核模块签名强制下的加载 | — | `field-verified-baseline.md` |
| **V-70** | 把两条「推理」升为「实测」HIDS 能力档 ②（仅采集无规则）与 ③（裸 syslog+auditd） | — | `field-verified-baseline.md` |
| **V-73** | 更正 V-68/V-72aarch64 Linux 内存结构化分析：套用未合并的 PR #1088 后**跑通** | — | `field-verified-baseline.md` |
| **V-76** | B-9 收口 aarch64 细项：`linux.bash` 静默失效（阳性对照确证）· `linux.lsof` 可用 · 目标机本机分析存在 Python 3.8 门槛 | — | `field-verified-baseline.md` |
| **V-77** | B-10 收口 HIDS ① 档补测：OSSEC 3.8.0（「其它 HIDS」代表）在 Ubuntu 26.04 的形态与落差 | — | `field-verified-baseline.md` |
| **V-110** | 内核模块签名强制（Ubuntu 26.04.1 / 内核 7.0.0-34-generic，运行时等价路径 | — | `field-verified-baseline.md` |
| **V-115** | 内核态 rootkit（LKM）真阳性 + 判据修正（E13 收口 | — | `field-verified-baseline.md` |
| **V-133** | `fs/` 与 `work/` 都存在且数目相同，但 inode 不同 —— 「活跃层只有 fs」是错的 | — | `field-verified-baseline.md` |
| **V-153** | `privileged: true` 会让 AppArmor profile完全不加载（授权判据的权威口径是 `/proc/<pid>/attr/current`） | — | `field-verified-baseline.md` |
| **V-176** | 本环境**无 `crictl`** ⇒ CRI 观察面只能走 `ctr` + `/proc` 扫描 | — | `field-verified-baseline.md` |
| **V-183** | `klog` 标记里的 `1003` = `1000 + verbosity`，**不是文件行号** | — | `field-verified-baseline.md` |
| **V-184** | 单行命令模式下 `SUDO cp` 保留 root 属主 ⇒ 后续本地 `sha256sum` 读不了 | — | `field-verified-baseline.md` |
| **V-185** | `ctr containers info` 里没有 `pid` 字段⇒ 「取 pid 再读 `/proc/<pid>/status`」结构上走不通 | — | `field-verified-baseline.md` |
| **V-190** | `sudo tr '\x00' '\n' < /proc/PID/cmdline` 的重定向不继承 sudo | — | `field-verified-baseline.md` |
| **V-200** | 七次实跑才暴露的 7 个脚本自身缺陷 —— `bash -n` 全部查不出 | — | `field-verified-baseline.md` |
| **V-263** | journald 限流配置：**用 drop-in 不改主配置**，且必须验「配置真被读取」 | — | `field-verified-baseline.md` |
| **V-291** | **内核模块签名三坑：`sbsign` 不支持 `.ko`、算法须读内核配置、`Invalid parameters` 不是签名失败** ——  Ubuntu 26.04 / kernel 7… | — | `field-verified-baseline.md` |
| **V-292** | **「同一 stdin 被两个交互方争抢」⇒ 口令明明正确却报「长度非法」；正解是 expect 语义** ——  Ubuntu 26.04 | — | `field-verified-baseline.md` |
| **V-293** | **`vmrun captureScreen` 零交互抓屏：区分「系统 hang」与「已重启」；以及 kdump 后 `dmesg` 为空是真实现象** ——  VMware Workstat… | — | `field-verified-baseline.md` |
| **V-302** | **远端 SSH 默认 shell 是 zsh：命令失败信息全走 stderr，且 `cd X; …` 会被 zsh 当成 `cd` 的参数 ⇒「读不到输出」常是「读错了流」** ——  Ka… | — | `field-verified-baseline.md` |
| **V-324** | 「跨网段」与「经 NAT」是两个命题，只有后者丢源 IPA-2 收口 ·  · Kali 6.19.14 + 两 netns + iptables(nf_tables) 1.8.13 | — | `field-verified-baseline.md` |
| **V-359** | A-26 子项 4 · eBPF 实时采集前置就位（ · T277） | — | `field-verified-baseline.md` |
| **V-361** | eBPF 实时采集真阳性（A-26 子项 4 收口 · T279） | — | `field-verified-baseline.md` |
| **V-406** | Windows 端点 AmCache 判据缺口 + USN Journal 默认启用实证 | P3d ·   VM1 + VM4 | `field-verified-baseline.md` |
| **V-498** | **内存镜像 `linux.proc.Maps` 的「静默截断」与 LiME 段表空洞（补强 V-289）** | — | `field-verified-baseline.md` |
| **V-503** | **「删除后能否恢复」的分水岭 = 文件系统类型（NTFS 保留文件名与内容 / ext4 只剩 orphan inode + 删除时间）** ——  Kali 自造镜像实测 | — | `field-verified-baseline.md` |
| **V-506** | **ext4 journal 不是删除溯源的有效面；carving 只对有文件头魔数的类型有效** ——  实测（两条负面结论） | — | `field-verified-baseline.md` |
| **V-539** | USN Journal 记录的时间戳完全可用：`readdata` 的 0 是 API 假零，journal 流才是真的（ · Win10 18363 · VM4） | Win10 18363 · VM4 | `field-verified-baseline.md` |
| **V-559** | WSL 写入宿主 NTFS **会被 USN 记录**；非管理员能读文件级 USN 但不能读 journal 流… | 宿主 Win11 10.0.26300 · WSL2 kali-linux | `field-verified-baseline.md` |
| **V-598** | `sshd -T` 才是**生效值**：CentOS 7 的 `sshd_config` 里 `#PermitRootLogin yes` 注释行，实测生效值就是 `yes`； rc-loc… | — | `field-verified-baseline.md` |
| **V-599** | 清理 `rc.local` 的「完美还原」判据是**打包 md5 相等**，不是 `rpm -V` 无差异；`rpm -qlv` 取「应有权限」会被软链接污染（ · 同 V-595 环境） | — | `field-verified-baseline.md` |
| **V-600** | `rc-local` 是 **static 单元，`disable` 无从生效**；判「已关掉开机自启」的唯一可测判据是 `chmod 644` 后 `restart` → is-activ… | — | `field-verified-baseline.md` |
| **V-602** | 恢复 `firewalld` 的前置闸门：先读 zone XML 确认放行 `ssh` 再启动；`--list-all` 在 `rich rules:` 之后会打印**只含制表符的空行**，不… | — | `field-verified-baseline.md` |
| **V-613** | `rc.local` 的真开关是 `ConditionFileIsExecutable` + `systemd-rc-local-generator`；`is-enabled` 恒为 sta… | CentOS 7.9 · systemd 219 · 单机靶机 `<LAB_HOST>` | `field-verified-baseline.md` |
| **V-614** | `systemctl is-active` 对「本次开机从未被加载」的单元返回 `unknown`，既不是 `inactive` 也不是 `failed`（ · 同 V-613 环境） | — | `field-verified-baseline.md` |
| **V-617** | `rpm -q --dump` 的 digest 列是 **sha256**，不是 md5；跨算法比较会造出假的「不匹配」（ · 同 V-613 环境） | — | `field-verified-baseline.md` |
| **V-620** | 还原是否「真的干净」只有两个终局判据：与包内原件**整文件一致**、或 `rpm -V` **零输出**… | CentOS 7.9 · redis 3.2.12 / EPEL 7 · 单机靶机 <LA | `field-verified-baseline.md` |
| **V-624** | `sshd_config` 是**首次匹配生效**：末尾追加同类指令**不会**覆盖前面的值，只有 `sshd -T` 能告诉你真相… | CentOS 7.9 · sshd 7.4p1 · 加固机 `<LAB_HOST>` | `field-verified-baseline.md` |
| **V-625** | systemd **219** 没有 `ReadWritePaths=`（231 起才有）：写错时只报 `Unknown lvalue`，**单元照样正常启动** ⇒ 加固项静默失效… | CentOS 7.9 · systemd 219 · redis 2.9.x 单元 | `field-verified-baseline.md` |
| **V-626** | `ExecStop=` / `ExecStart=` 以 `User=` 指定的身份执行，**不是 root**：`700 root:root` 的 wrapper 直接 status=20… | — | `field-verified-baseline.md` |
| **V-636** | 双源可见性比对对**自摘链 LKM 原理性失效**：`list_del` + `kobject_del` 让 `/proc/modules` 与 `/sys/module` **同时消失**… | LinIR v0.2.0 · 模块 `lkm_hidden` | `field-verified-baseline.md` |
| **V-704** | **Linux 隐藏后门账户的判据是「UID=0 ＋ HOME 在易忽略目录」；公钥后门必须确认「自验登录成功」才算植入完成** | Ubuntu 22.04 | `field-verified-baseline.md` |
| **V-705** | **`viminfo` 的每条记录自带 unix 时间戳 —— 可直接还原「谁在什么时候搜了什么、改了什么」；但它是累积文件、不按操作者分组，双操作者主机上必须逐条解码再归属… | Ubuntu 22.04 ·  现场复核订正 | `field-verified-baseline.md` |
| **V-734** | Linux 挖矿的**三层复活源**：停 cron、停服务之后**仍然复活**，第三层是「被感染的系统命令本身」 | — | `field-verified-baseline.md` |
| **V-735** | `pkill -f '<path>'` **会杀掉自己**：`-f` 匹配完整 cmdline，而你的 shell 里就含这个字面量 | — | `field-verified-baseline.md` |
| **V-749** | **报告里「只有归因、没有实证」的句子必须逐条回查；更危险的是用自己的推测去解释自己的漏项**（ · CentOS 7.9 · 删机前最后一轮复盘） | — | `field-verified-baseline.md` |
| **V-808** | **`/proc` vs `ps` 比对必须先滤掉采集器自己：两轮采样 + 排除自身进程链**（ · v2.9.103） | — | `field-verified-baseline.md` |
| **V-827** | **`sudo` 的 `secure_path` 是 PATH 劫持类判据的第一道分界** | — | `field-verified-baseline.md` |
| **V-828** | **audit `execve` 的落点是 `PATH[0]` 与 `argv`，`exe` 对脚本不可用** | — | `field-verified-baseline.md` |
| **V-829** | **`auid` 不变、`uid／euid` 变 0 = 提权；`auth.log` 的 `COMMAND=` 只到脚本**（ · Ubuntu 22.04.5） | — | `field-verified-baseline.md` |
| **V-849** | **`exe="/bin/sh"` 恒为 0 —— 符号链接被解析成 `/usr/bin/dash`** | — | `field-verified-baseline.md` |
| **V-850** | **`auid=4294967295` 才是「非登录会话」；运维的 `sudo -u www-data` 是 `auid=0 uid=33`** | — | `field-verified-baseline.md` |
| **V-851** | **EXECVE 参数：含空格才转 hex，与长度无关** | — | `field-verified-baseline.md` |
| **V-867** | **auditd 规则集的五个致命细节：路径不存在即整段中止、rules.d 拼接冲突、必须显式 `-D`、key 有两种形态、`ausearch` 必须 `-if`**… | — | `field-verified-baseline.md` |
| **V-879** | kmod 的三种「看起来生效」：`-f` 只是解析名、`rc=0` 可能空转、读库不等于内核 | — | `field-verified-baseline.md` |
| **V-880** | openEuler 默认 auditd：服务「active/enabled」、`enabled 1`，但**零规则 ⇒ 命令执行零留痕** | 10:27 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-881** | `ausearch` / `aureport` 在非交互执行下**静默挂死**：stdin 是管道就死等，与日志大小、活动追加全无关 | 10:31 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-883** | `auditctl -e 0` 关审计：**动作本身留痕、关闭期间全黑洞、恢复不留痕** | 10:33 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-884** | `auditctl -e 2`（immutable）**只锁规则与档位，不锁审计**；三个动作三种退出码，解锁只有重启一条路 | 11:05 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-885** | 运行期加的规则**重启即消失**，`rules.d` 里的才会自动加载；「谁加的规则」能靠 `auid` 分辨 | 11:08 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-886** | `audit.log` 被改名 / 截断 / 删除：**文件不在 ≠ 没在记**，`fd` 指向才是真相，已删 inode 还能抢救出来 | 11:12 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-887** | `format=enriched` 的 `0x1D` 让 `audit.log` 被判 binary：`grep -c` 少算 **7.3%**，活文件上同一口径两次也不同 | 11:16 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-889** | 给 `audit.log` **自己**加 watch：截断/改名/删除**三种都留痕**，但**落在哪**决定取证时拿不拿得到；且**文件 watch 抓不到 `rm`** | 11:12 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-890** | 删掉 `audit.log` 之后，**旁路通道一个都没有**：唯一副本就在已删除 inode 里 | 11:13 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-891** | `-e 2` 写进 `rules.d` 就是**开机即锁**；而且**锁不住"试"，但记得住"试过"** | 11:11 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-892** | 同一个规则文件，**`augenrules` 会把 `-e` 挪到最后、`auditctl -R` 不会** ⇒ 两种加载器两种结果 | 11:12 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-902** | `auditd` 的三种停止方式在 `audit.log` 上的指纹不同 —— `kill -9` **不写** `DAEMON_END` | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-903** | `Restart=on-failure` 让「杀 auditd」几乎无效：实测真空 **0.153 s** | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-904** | 数 `DAEMON_*` 时宽匹配把自己的 `EXECVE` 数了进去 —— `DAEMON_END` 5 数成 8 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-905** | 留存窗口不能用恒定速率代表：同机三次测出 **116 / 348 / 181 B/s** | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-906** | 取证会话自己就是审计噪音：`user@0` 的成对 START/STOP = 一次 SSH 登录 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-908** | `kill -TERM` 让 `auditd` **永久停摆**，`kill -9` 反而 0.325 s 自愈 —— 「杀审计」用 SIGTERM 比 SIGKILL 更彻底 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-909** | `augenrules --load` 不幂等：撞第一条重复规则就在**第 6 行**中止，其后 37 条全跳过 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-910** | `auditctl -D` 逐条留 `CONFIG_CHANGE op=remove_rule`；但**先停服再清规则**则 `audit.log` 与 `dmesg` 双零 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-912** | `auditctl -l ／ wc -l` 在零规则时返回 **1**（`No rules` 是一行）+ kauditd_printk_skb: N callbacks suppressed… | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-913** | 一次交互式 SSH 登录落 **10 条** `USER_*` 记录，而 `USER_START` 是**两条链相加** —— 用它数登录会翻倍 | 麒麟 V10 SP3 · auditd 3.0 | `field-verified-baseline.md` |
| **V-914** | `su` / `sudo` **不新开 `ses`** —— `ses` 是「登录会话」不是「身份切换」；`sudo` 的命令在 `USER_CMD` 里是 **hex** | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-915** | `journalctl --vacuum-*` 对 **active** journal **freed 0B**，必须先 `--rotate`；`Storage` 的显式值**压过** … | 麒麟 V10 SP3 · systemd 243 | `field-verified-baseline.md` |
| **V-916** | `messages` 是 `journal` 的**完整**副本：停 `rsyslog` 期间的事件**启动后 100% 回填**；而它 **89.6% 的内容本身就是 audit 事件** | 麒麟 V10 SP3 · rsyslog 8.2006 | `field-verified-baseline.md` |
| **V-917** | `immutable`（`-e 2`）下 `-D` 失败的留痕是 **`CONFIG_CHANGE … res=0` 且不带任何 `op=`** —— 只数 `op=remove_rule`… | 麒麟 V10 SP3 · auditd 3.0 | `field-verified-baseline.md` |
| **V-921** | `$imjournalRatelimitInterval` 非 0 时，突发是**整批全丢**，不是丢一部分 | 麒麟 V10 SP3 · rsyslog 8.2006 | `field-verified-baseline.md` |
| **V-922** | `imuxsock` 与 `imjournal` 并行 load **不产生双写** | 麒麟 V10 SP3 · rsyslog 8.2006 | `field-verified-baseline.md` |
| **V-923** | 一个 TCP 连接开多会话：`USER_LOGIN` 记多次而 `ses` 全同，`USER_ACCT` 为零 | 麒麟 V10 SP3 · `MaxSessions 10` | `field-verified-baseline.md` |
| **V-924** | `-e 2` 下 `auditctl -R` **三方全静默**：rc=0、无任何输出、无 audit 留痕 | 麒麟 V10 SP3 · audit 3.0 | `field-verified-baseline.md` |
| **V-925** | `su -` 之后执行的命令是 **`auid≠0` + `euid=0`**；`sudo -n` 报「需要密码」不能证明有 sudo 权限 | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-926** | IMA `appraise` 的「拦截面」与「留痕面」**是分离的**：清规则挡不住它写日志，停 auditd 才断 | 麒麟 V10 SP3 · kernel 4.19.90 | `field-verified-baseline.md` |
| **V-930** | 文件「已删除」与「数据仍可读」可以同时为真：`/proc/pid/fd` 的 `(deleted)` + `lsof +L1` | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-931** | Windows 默认**删不掉**被持有的文件（sharing violation），只有句柄带 `Share.Delete` 才等价于 Linux 的「删了还能读」 | Server 2019 17763 | `field-verified-baseline.md` |
| **V-935** | 逐门对因要**分层**：规则链 > 8 条时只对「新增/改动」全量对因 | — | `field-verified-baseline.md` |
| **V-943** | 失败登录**条数不等于尝试次数**：一次命令落 2~6 条，`remote_port` 才是连接数 | — | `field-verified-baseline.md` |
| **V-1093** | **`/dev/log` 由 journald 持有，rsyslog 在它下游：journal 与 syslog 不是两份独立记录** | — | `field-verified-baseline.md` |
| **V-1094** | **`systemctl stop rsyslog` 会静默无效：`syslog.socket` 立刻把它拉回来** | — | `field-verified-baseline.md` |
| **V-1095** | **业务应用写自有文件时，`journalctl -u X` 只有生命周期行、业务内容 0 行** | — | `field-verified-baseline.md` |
| **V-1096** | **cron 的记录在 journal 里要按 unit 查：`journalctl ／ grep "cron.*CMD"` 恒为 0** | — | `field-verified-baseline.md` |
| **V-1097** | **日志转发队列：「接收端没收到」≠「源机没产生」** | — | `field-verified-baseline.md` |
| **V-1314** | 把 `erlang` 元包当最小依赖会把 21 包撑成 170 包：`rpm -q erlang` 未装但 `erl` 回报 OTP 25 | — | `field-verified-baseline.md` |
| **V-1316** | eBPF `getdents64` 隐藏进程可复现：改前一项 `d_reclen` 吞掉目标项 | — | `field-verified-baseline.md` |
| **V-1317** | `ps` 与 `ls /proc` 全漏 ≠ 隐藏成功：`/proc/<pid>` 直接路径仍可见 | — | `field-verified-baseline.md` |
| **V-1319** | eBPF 自身审计是最硬的证据：`tracepoint` 程序数 0→2、`link` 0→2、dmesg 高危 helper 告警 | — | `field-verified-baseline.md` |
| **V-1323** | 内核会主动告警「不安全 core_pattern」，且告警在**写入那一刻**触发 | — | `field-verified-baseline.md` |
| **V-1324** | 崩溃本身在 `dmesg`/`syslog` 里可能是 **0 条**：痕迹只在 `/var/crash/` | — | `field-verified-baseline.md` |
| **V-1330** | iptables 按端口挑方向造分区 ⇒ **只断一半 ⇒ 整套结论作废** | — | `field-verified-baseline.md` |
| **V-1341** | ghostscan 对 eBPF 目录项隐藏的召回是 **1/1**（两路独立命中），但**区分度是 0** | — | `field-verified-baseline.md` |
| **V-1362** | `pkill -u <影子账户>` 按 **euid** 匹配：账户 UID=0 时等价 `pkill -u 0`，把整机 root 进程（含 sshd 与脚本自身 shell）全杀 | — | `field-verified-baseline.md` |
| **V-1364** | root 进程全灭后**机内零通道**：sshd / vmtoolsd / getty 同在 root 层，唯一入口是宿主侧复位 | — | `field-verified-baseline.md` |
| **V-1366** | 活动日志重写在 rsyslog `O_APPEND` 下不产生 NUL 空洞，但仍应优先按**字节偏移**截回 | — | `field-verified-baseline.md` |
| **V-1367** | pid 文件常无结尾换行 ⇒ `cat` 与下一行拼成 `24852485`，kill 落到不存在的 PID 且**不报错** | — | `field-verified-baseline.md` |
| **V-1368** | `/proc/net/{tcp,tcp6}` 的端口是**十六进制**（31337=`7A69`）：十进制 grep 恒 0 命中；且 `ss` 与 `/proc/net` 的 LISTEN… | — | `field-verified-baseline.md` |
| **V-1369** | 「包内独立副本」必须写出**来源**（pack / system / missing）：发行版自带的 busybox 与系统 ps 同源，不能证明工具未被替换 | — | `field-verified-baseline.md` |
| **V-1375** | gVisor 沙箱内 `uname` 与 `/proc/version` 一致地报 **`4.19.0-gvisor`**（宿主 5.15）⇒ 一切「按内核版本」的判据在沙箱内失真 | — | `field-verified-baseline.md` |
| **V-1393** | LKM 摘链让 **四源同时消失**：`/proc/modules`、`lsmod`、`/proc/kallsyms`、`/sys/module` 全无… | — | `field-verified-baseline.md` |
| **V-1394** | ghostscan 对 LKM 隐藏 **召回 0 / 区分度 0**：四次输出 md5 全同，`[Module list linkage tamper]` 判 OK | — | `field-verified-baseline.md` |
| **V-1396** | 摘链模块的清理面：`rmmod` rc=1、`/proc/vmallocinfo` 按名 0 命中 ⇒ 唯一可靠清理是重启 | — | `field-verified-baseline.md` |
| **V-1400** | 粗暴 `detach_pid` 隐藏成功但目标**立刻软锁**，dmesg 反把 pid 点名；ghostscan 只报「读不到」 | — | `field-verified-baseline.md` |
| **V-1415** | Linux 5.15 内核 BPF LSM：检测面可见 ≠ 行为面生效（状态 NOTE / 检测面 PASS · 纪律 64 同族） | — | `field-verified-baseline.md` |
| **V-1417** | Linux kprobe 改参数造成行为分叉：`pre_handler` 写 `regs->di` 让原函数照常执行（补强 A584 / V-1401） | — | `field-verified-baseline.md` |
| **V-1418** | eBPF `getdents64` pid 稳定隐藏成立：只改 proc 枚举输出面 `d_reclen`，不动 pid 结构… | — | `field-verified-baseline.md` |
| **V-1437** | 系统时间被回拨的五条痕迹：audit 轮转会把证据挤进备份文件，只读当前 audit.log 会得出「时间连续」 | — | `field-verified-baseline.md` |
| **V-1442** | rsyslog $FileCreateMode 只改权限位不改属主；imfile 能跟随「改名+新建同名」轮转 | — | `field-verified-baseline.md` |
| **V-1548** | 资产到位 ≠ 能起：i686 二进制因缺 `/lib/ld-linux.so.2` 直接「找不到需要的文件」，官方源无 i686 包 | — | `field-verified-baseline.md` |
| **V-1589** | 采集脚本的覆盖率必须按**行号区间**核对：`tail -40` 在 611 行日志上覆盖到的爆破证据是 **0/91**（ · CentOS 7.9 · `<LAB_HOST>`） | CentOS 7.9 · `<LAB_HOST>` | `field-verified-baseline.md` |
| **V-1594** | 未 `export` 的 `$OUT` 让取证证据写到自己都找不到的地方：`"$OUT/x"` 在子 shell 里塌成 `/x`（ · `<LAB_HOST>`） | — | `field-verified-baseline.md` |
| **V-1600** | 采集面还剩两处固定行数截断：内核模块与 BPF 明细「最早那条」被挤掉（ · 本机合成样本 · v2.10.96） | 本机合成样本 · v2.10.96 | `field-verified-baseline.md` |
| **V-1621** | 排查命令自身的过滤条件会把「要找的东西」一起滤掉——伪装内核线程必须反向扫 | — | `field-verified-baseline.md` |
| **V-1622** | 内核模块卸载的验收必须「四重复核 + dmesg 双向留痕」，`lsmod` 空不等于清干净 | — | `field-verified-baseline.md` |
| **V-1623** | 秒级 `etime` 的 `systemd --user` 是登录的产物，不是木马——但可反向当登录审计用 | — | `field-verified-baseline.md` |
| **V-1625** | 「命令不可还原」是 execve 规则缺失的必然，不是 notty 的宿命；同机 A/B 给出还原粒度清单 | — | `field-verified-baseline.md` |
| **V-1626** | auditd 审计检索侧的取证污染：`ausearch ／ grep <标记>` 会把自己也记录进去，命中数虚高 | — | `field-verified-baseline.md` |
| **V-1627** | Linux kprobe 就绪 ≠ 回调生效：漏写 `.pre_handler` 得到一个「活着但什么都不做」的 hook | — | `field-verified-baseline.md` |
| **V-1628** | auditd 的 `-F dir=<目录>` 对「脚本执行」同样有效：匹配的是 PATH 记录，不是 exe 的目录 | — | `field-verified-baseline.md` |
| **V-1629** | auditd 事件数别用 `grep -c`：一次执行产生多条 record，与 V-1626 叠加会双向虚高 | — | `field-verified-baseline.md` |
| **V-1630** | 内核模块 `pre_handler` 返回 1 跳过 `filldir64` 必 oops：它**有内部副作用**，改返回值不是隐藏目录项的正确路径 | — | `field-verified-baseline.md` |
| **V-1631** | oops 的 `RIP` 落在**堆地址**（不在内核模块代码段）= 调用者持失效上下文跳飞，与 V-1399 的「`CR2`=表项地址、`RIP` 在代码段」是两种形态 | — | `field-verified-baseline.md` |
| **V-1632** | 进程持**目录 inode 写信号量**时 oops ⇒ 锁永久不释放，`/proc/<pid>/wchan` 卡 `rwsem_down_write_slowpath`，`rmmod` 无效… | — | `field-verified-baseline.md` |
| **V-1636** | 内核模块用 kretprobe 挂 `__x64_sys_*` 这类 wrapper 取参：参数在 `regs->di` **指向的 `pt_regs`** 里，不在本层寄存器 | — | `field-verified-baseline.md` |
| **V-1637** | 内核模块隐藏目录项**成立且安全**：`getdents64` 返回后把命中项**前一项**的 `d_reclen` 改成两项之和（只写 2 字节） | — | `field-verified-baseline.md` |
| **V-1638** | 内核模块隐藏后 `ls` 与 `/proc` 枚举为 0，但 `stat`/`cat`/`kill -0` 对同一对象全部正常 —— 枚举面 ≠ 路径可达，判「藏没藏」必须用旁路 | — | `field-verified-baseline.md` |
| **V-1639** | 内核模块隐藏目录项的 `first_skip` 边界：`getdents64` 命中项若恰是本 buffer 第一项则**无法**并到前一项 | — | `field-verified-baseline.md` |
| **V-1640** | 内核模块换 `ctx->actor` 隐藏目录项也成立：`iterate_dir` 入口替换，命中项不 emit 但**必须把 `ctx->pos` 推到该项之后** | — | `field-verified-baseline.md` |
| **V-1641** | 内核模块 hook 的**自检恒等式**：`actor 回调数 = 转原函数数 + 被过滤数 `；配合 `slot_miss` 才是完整自证 | — | `field-verified-baseline.md` |
| **V-1642** | sshd 加固要选**不自锁**的维度：收紧来源（`AllowUsers root@<运维源 IP>`）而不是关密码认证 | — | `field-verified-baseline.md` |
| **V-1644** | 内核模块 hook 的检测**不能用具体符号名 grep**：挂 `iterate_dir` 时 `grep getdents` = 0，但完整列表仍有 1 条 | — | `field-verified-baseline.md` |
| **V-1645** | 内核模块 `tainted` 只能看**增量**不能看绝对值：历史污染下 `tainted=12288` 什么也说明不了 | — | `field-verified-baseline.md` |
| **V-1646** | `/proc` 枚举隐藏下**换工具没有旁路**：`busybox ps` / `busybox ls /proc` / `top -b` / libc `readdir()` / scan… | — | `field-verified-baseline.md` |
| **V-1647** | 进程隐藏后 `ss -antp` **端口还在但 pid 归属断裂**：`lsof` 全空、`curl` 仍 200，归属靠扫 `/proc/*/fd` 反查 | — | `field-verified-baseline.md` |
| **V-1648** | 开了 execve 规则时 `auditd` 是枚举面隐藏的**独立检出通道**：`ausearch -p` 仍能还原 `argv` | — | `field-verified-baseline.md` |
| **V-1649** | 端口隐藏的四视图差集：`netstat` 被 `LD_PRELOAD` 蒙住时，`ss -antp` / `lsof` / 直读 `/proc/net/tcp` 仍命中 | — | `field-verified-baseline.md` |
| **V-1650** | 内核模块名隐藏：`lsmod` 全漏但 `/sys/module` 差集 **+1** 命中，且差集必须看增量 | — | `field-verified-baseline.md` |
| **V-1652** | 全局 `/etc/ld.so.preload` 只对**之后的 exec** 生效：静态二进制完全不加载，`busybox` 同时是第二视图与回滚通道 | — | `field-verified-baseline.md` |
| **V-1657** | `auditd` 独立于用户态全局 preload：进程视图全蒙时 `ausearch -p <pid> -m EXECVE` 仍还原完整 `argv` | — | `field-verified-baseline.md` |
| **V-1658** | `busybox sh` 里裸命令全是**静态 applet**：动态/静态对照会变成「同一件东西量两遍」的假零 | — | `field-verified-baseline.md` |
| **V-1659** | **订正「静态 `busybox` 是第二视图」的适用层**：内核态 seq 文件过滤下，动态与静态读者一起漏 | — | `field-verified-baseline.md` |
| **V-1662** | 内核模块的逃生口让视图立刻回真值，但**模块仍在**：视图恢复 ≠ 卸载 | — | `field-verified-baseline.md` |
| **V-1665** | **订正 V-115「符号-模块差值」判据 A 的适用范围**：5.15 双摘后 `/proc/kallsyms` 同步归零，判据静默失效 | — | `field-verified-baseline.md` |
| **V-1666** | **双摘 + 四源全零之后，离线 LiME 镜像与在线 `/proc/kcore` 盲扫都能捞回 `struct module`**：把 V-636 的「必须转离线内存取证」从建议升级为实测 | — | `field-verified-baseline.md` |
| **V-1667** | **字符串残留 ≠ 结构体命中**：只 grep 模块名会把 dmesg / 代码段常量当模块 | — | `field-verified-baseline.md` |
| **A1** | **Linux 主机现场取证**（易失性数据优先、反取证对抗、systemd 持久化六形态、现场污染清单； **含 iptables legacy vs nf_tables 后端差异**、 *… | — | `capability-boundaries.md` |
| **A4** | **内存取证与符号表工程**（Linux DWARF→ISF、Windows PDB→ISF、符号表硬门禁； **含内核模块签名强制下 LiME 加载被拒的两条判据** ⇒ 该类主机须走 AV… | — | `capability-boundaries.md` |
| **A15** | **真阳性召回矩阵**（五类载荷 × 检测器可见性； ** 扩至 kernel 3.10 / CentOS 7.9 回测**）… | 五类载荷 × 检测器可见性；★ ** 扩至 kernel 3.10 / CentOS 7.9 | `capability-boundaries.md` |
| **A32** | **内核模块签名强制取证**（sig_enforce 与 lockdown=integrity 双路径 × 3 变体拒绝 + 内核 7.0.0 措辞差异 + 还原后阳性恢复） ／ 内核 7.0… | — | `capability-boundaries.md` |
| **A131** | **内存镜像 `linux.proc.Maps` 的「静默截断」**：`_get_mmap_iter` 在**第 3 个 `vm_next` 不可读**时**静默 `break`**… | — | `capability-boundaries.md` |
| **A137** | **磁盘 / 文件系统层「分析」取证** —— **① 分区表**：`mmls` 正确识别 **MBR**（`DOS Partition Table` / `Linux 0x83`）与 **G… | — | `capability-boundaries.md` |
| **A167** | **USN Journal 的时间戳完全可用：`readdata` 是 API 假零（ · Win10 18363 · VM4）** ——  **`fsutil usn readdata` 的… | Win10 18363 · VM4 | `capability-boundaries.md` |
| **A171** | **WSL 写入宿主 NTFS 会被 USN 记录（ · 宿主 Win11 26300 · WSL2）** ——  **三种读取权限不同**：`queryjournal` 普通用户可（元信息）… | 宿主 Win11 26300 · WSL2 | `capability-boundaries.md` |
| **A208** | **`sshd -T` 才是生效值（CentOS 7 注释行 `#PermitRootLogin yes` 的生效值就是 `yes`）；`rc-local.service` 是 static… | — | `capability-boundaries.md` |
| **A209** | **`rc.local` 清理的「完美还原」判据是打包 md5 相等，不是 `rpm -V` 无差异；取「应有权限」时 `rpm -qlv` 会被软链接污染**… | CentOS 7.9 单机靶机 `<LAB_HOST>` | `capability-boundaries.md` |
| **A210** | **`rc-local` 是 static 单元、`disable` 无从生效；判「已关掉开机自启」的唯一可测判据是 `chmod 644` 后 `restart` → `is-active`… | — | `capability-boundaries.md` |
| **A212** | **恢复 firewalld 的前置闸门：先读 zone XML 确认放行 ssh 再启动；`--list-all` 的 rich rules 区会打印只含制表符的空行**（ · 同上）… | — | `capability-boundaries.md` |
| **A223** | **`rc-local` 的真开关是 `ConditionFileIsExecutable` 加 `systemd-rc-local-generator`；`is-enabled` 恒为 s… | — | `capability-boundaries.md` |
| **A227** | **`rpm -q --dump` 的 digest 列是 sha256 不是 md5**；跨算法比较会造出假的「不匹配」。判「是否等于发行版原件」只用 `rpm -V` 标志位或同一算法哈希… | — | `capability-boundaries.md` |
| **A229** | **判据脚本自身的六类假绿**：`is-active` 的 `unknown` · sudo 自问自答 · 外层 rc 被末条命令覆盖 · `case` 变量里的竖线不生效 · `-c` 类命… | — | `capability-boundaries.md` |
| **A230** | **还原是否真干净只有两个终局判据**：与包内原件逐字节一致，或 `rpm -V` **零输出**。「关键指令改回去了」只是必要条件（本例仍残留 24 B）；「离线预测两轮收敛」也不是充分条件… | — | `capability-boundaries.md` |
| **A234** | **`sshd_config` 首次匹配生效**：末尾追加同类指令**不覆盖**前面的值。加固脚本必须先注释既有活动行再追加；验收唯一读数是 `sshd -T`，配置文件文本不构成证据。同文件… | — | `capability-boundaries.md` |
| **A235** | **systemd 219 没有 `ReadWritePaths=`（231 起才有），须用 `ReadWriteDirectories=`**；写错时 `daemon-reload` 与 … | — | `capability-boundaries.md` |
| **A251** | **双机（Windows DMZ1 ＋ Linux DMZ2）联动应急响应全链（ 实战 · Server 2019 双网卡 ＋ Ubuntu 双机靶场）**：① **先建「横向账本」再写报告*… | 实战 · Server 2019 双网卡 ＋ Ubuntu 双机靶场 | `capability-boundaries.md` |
| **A265** | **Linux 挖矿的三层复活源与「先修程序、再清进程」的处置顺序**：① 现场 `kill -9` 挖矿进程后 **2 秒内**以新 PID、`PPID=1` 重起；② **逐层切断并每层实… | Ubuntu 24.04.3 · kernel 6.14 | `capability-boundaries.md` |
| **A298** | **「/proc 与 ps 不一致」≠「存在隐藏进程」**（ · v2.9.103）：该判据只能证明**两个视图不一致**；内核态 rootkit 可以同时 hook 两边、或让两者给出相同结… | v2.9.103 | `capability-boundaries.md` |
| **A306** | **Linux 侧采集与信创底座**（ · v2.9.124）：① **auditd 可交付规则集**… | v2.9.124 | `capability-boundaries.md` |
| **A316** | **openEuler 默认审计的真实档位（服务在跑 ≠ 有审计）**（ · v2.9.134 · V-880）：① 默认 `auditd` **active/enabled**、audit… | v2.9.134 · V-880 | `capability-boundaries.md` |
| **A317** | **`ausearch`/`aureport` 在脚本化/远程执行下会静默挂死**（ · v2.9.134 · V-881）：① 不给 `-if` 且 stdin 是管道时，工具**改为从 s… | v2.9.134 · V-881 | `capability-boundaries.md` |
| **A319** | **关审计这个动作留痕、关闭期间不留痕、恢复更不留痕**（ · v2.9.134 · V-883）：① `auditctl -e 0` 必写一条 CONFIG_CHANGE op=set a… | v2.9.134 · V-883 | `capability-boundaries.md` |
| **A320** | **`auditctl -e 2`（immutable）锁的是规则与档位，不是审计**（ · v2.9.135 · V-884）：① 置位留痕… | v2.9.135 · V-884 | `capability-boundaries.md` |
| **A321** | **规则持久性二分 + 规则来源可判**（ · v2.9.135 · V-885）：① `rules.d` 落盘**不等于**生效（运行期仍 `No rules`），augenrules… | v2.9.135 · V-885 | `capability-boundaries.md` |
| **A322** | **日志文件被改名/截断/删除三种破坏的落点与抢救**（ · v2.9.135 · V-886）：① `mv` ⇒ fd **跟 inode**，不新建 `audit.log`；`rm` ⇒… | v2.9.135 · V-886 | `capability-boundaries.md` |
| **A323** | **enriched 格式让 `audit.log` 成 binary，`grep -c` 系统性少算**（ · v2.9.135 · V-887）：① `format=enriched` 用… | v2.9.135 · V-887 | `capability-boundaries.md` |
| **A325** | **给 `audit.log` 自己加 watch 之后，三种破坏各留 1 条但落在三处**（ · v2.9.136 · V-889）：① `: >` 截断 ⇒ `syscall=257` … | v2.9.136 · V-889 | `capability-boundaries.md` |
| **A326** | **删掉 `audit.log` 之后没有任何旁路副本，唯一副本在已删除 inode 里**（ · v2.9.136 · V-890）：`plugins.d` 只有 `af_unix`… | v2.9.136 · V-890 | `capability-boundaries.md` |
| **A327** | **`-e 2` 写进 `rules.d` = 开机即锁；锁不住的「尝试」会被记成 `res=0`**（ · v2.9.136 · V-891）：`uptime 20s` 时 enabled… | v2.9.136 · V-891 | `capability-boundaries.md` |
| **A328** | **同一份规则文件，`augenrules` 重排 `-e`、`auditctl -R` 不重排**（ · v2.9.136 · V-892）：`augenrules` 第 90 行 if… | v2.9.136 · V-892 | `capability-boundaries.md` |
| **A338** | **`auditd` 停止方式的指纹**：`systemctl stop` 必写 `DAEMON_END op=terminate`，`kill -9` **不写**（SIGKILL 无收尾）… | — | `capability-boundaries.md` |
| **A339** | **自动重启让「杀 auditd」几乎无效**：`Restart=on-failure` + `RestartUSec=100ms` ⇒ `kill -9` 真空实测 **0.153 s**… | — | `capability-boundaries.md` |
| **A340** | **数记录时的自指污染（第二次命中）**：`grep -ac 'type=DAEMON_END'` 把自己那条 `EXECVE` 的 argv 也数进去 ⇒ `DAEMON_END` 5→8… | — | `capability-boundaries.md` |
| **A341** | **留存窗口不能用恒定速率代表**：同一台静置机三次测出 116 / 348 / 181 B/s（**测量自己在写被测介质**）；180 s 窗口 28 事件中 19 个是自身… | — | `capability-boundaries.md` |
| **A342** | **取证会话本身是审计噪音**：每次 SSH 登录在 `audit.log` 留一对 `user@0` / `user-runtime-dir@0` 的 `SERVICE_START`/SE… | — | `capability-boundaries.md` |
| **A344** | **`kill -TERM` 让 auditd 永久停摆，`kill -9` 反而 0.325 s 自愈**：SIGTERM 走正常退出 ⇒ **exit 0 = `Succeeded`**… | — | `capability-boundaries.md` |
| **A345** | **`augenrules --load` 不幂等：「重启 auditd 让规则生效」是无效且静默的动作**：生成的 `/etc/audit/audit.rules`（43 行）**不含 … | — | `capability-boundaries.md` |
| **A346** | **「停服 + 清规则」= 完整抹除**：auditd 运行中 `auditctl -D` 留 **37 条 `CONFIG_CHANGE op=remove_rule`**… | — | `capability-boundaries.md` |
| **A348** | **`auditctl -l \／ wc -l` 在零规则时返回 1（`No rules` 是一行）**：`-D` 后 `auditctl -l` 输出字面 `No rules` ⇒ 用 w… | — | `capability-boundaries.md` |
| **A349** | **一次交互式 SSH 登录落 10 条 `USER_*`，而 `USER_START` 是两条链相加**：`PAM:session_open` 47 + `op=login` 25 = **… | — | `capability-boundaries.md` |
| **A350** | **`su`/`sudo` 不新开 `ses`**：全程沿用父会话 `ses=236` ⇒ `ses` 是**登录会话**不是身份切换，区分身份只能看 `acct=`（当前身份）/ auid… | — | `capability-boundaries.md` |
| **A351** | **`journalctl --vacuum-*` 对 active journal 报 `freed 0B`**（三种全试）：只删 **archived** 段 ⇒ 现场清 journal… | — | `capability-boundaries.md` |
| **A352** | **`messages` 是 `journal` 的完整副本，停服期间事件 100% 回填**：`imjournal` 按 `imjournal.state`… | — | `capability-boundaries.md` |
| **A353** | **immutable 下命令失败也留痕，但形态是 `CONFIG_CHANGE … res=0` 且不带任何 `op=`**：`-e 2` 成功 = audit_enabled=2 old… | — | `capability-boundaries.md` |
| **A357** | **`$imjournalRatelimitInterval` 非 0 时突发是「整批全丢」**：`systemd-cat` 一次灌 300 条 —— `Interval 0` 时 journ… | — | `capability-boundaries.md` |
| **A358** | **`imuxsock` 与 `imjournal` 并行 load 不产生双写**：`systemd-cat` 发 20 条 ⇒ journal **20** / /var/log/mes… | — | `capability-boundaries.md` |
| **A359** | **同一 TCP 连接开多会话：`USER_LOGIN` 记多次而 `ses` 全同、`USER_ACCT` 为零**：paramiko 在一个 Transport 上开 3 个 sessio… | — | `capability-boundaries.md` |
| **A360** | **`-e 2` 下 `auditctl -R` 三方全静默**：rc=**0**、stdout/stderr **皆空**、`CONFIG_CHANGE` **一条都没有**，而规则数 3… | — | `capability-boundaries.md` |
| **A361** | **`su -` 之后执行的命令是 `auid≠0` + `euid=0`**：`omm`(uid 1000) 执行 `su -` 拿 root shell 后跑 `id`，记录的 SYSCA… | — | `capability-boundaries.md` |
| **A364** | **「找东西没找到」是另一套零结果**：①**位置**（`/var/log/journal` 不存在而 journal **40.0M** 在 `/run/log/journal`）②**名字… | — | `capability-boundaries.md` |
| **A366** | **文件「已删除」与「数据仍可读」可以同时为真**：进程持有句柄时删文件 —— `ls` 报 **ENOENT**、`/proc/<pid>/fd/3` 显示 -> /tmp/target… | — | `capability-boundaries.md` |
| **A367** | **Windows 默认「删不掉」被持有的文件，Linux 默认「删了还能读」** —— 两者相反：句柄 `FileShare.Read`（默认写法）时 `Remove-Item` **FAI… | — | `capability-boundaries.md` |
| **A371** | **逐门对因要分层**：规则链 > 8 条时**只对「新增/改动」全量对因**（一条构造样本 + 原因字段精确匹配），存量保持总判定但**每 5 版抽一轮全量重校准**； 任一… | — | `capability-boundaries.md` |
| **A521** | **Linux 日志链归属：journal 是入口、syslog 是下游、队列会补投**：① **拓扑**：`/dev/log` 软链到 /run/systemd/journal/dev-l… | v2.9.202 · Ubuntu 22.04.5 | `capability-boundaries.md` |
| **A567** | **P5 新增线 · eBPF 隐藏进程检测 / core_pattern 后门 / MQ 策略矩阵 autoheal**… | v2.10.29 · VM3 Ubuntu 22.04.5 kernel 5.15.0-20 | `capability-boundaries.md` |
| **A583** | **LKM 摘链隐藏 vs ghostscan：四源同时消失，扫描器召回 0**（ · v2.10.43 · Ubuntu 22.04 · 内核 5.15.0-202 · 自编三级样本）：①… | v2.10.43 · Ubuntu 22.04 · 内核 5.15.0-202 · 自编三级 | `capability-boundaries.md` |
| **A584** | **内核态 hook 面在 5.15 上的真实可行性与痕迹**（ · v2.10.44 · Ubuntu 22.04 · 5.15.0-202/212 · 自编 LKM 四件套）：①  **改… | v2.10.44 · Ubuntu 22.04 · 5.15.0-202/212 · 自编  | `capability-boundaries.md` |
| **A690** | **i686 二进制缺 `/lib/ld-linux.so.2` ⇒ 「找不到需要的文件」，官方源无 i686 包**（v2.10.74 · §49.22）： V-1548 —— 先 fil… | — | `capability-boundaries.md` |
| **A731** | **取证采集器自身缺陷 + 交付门禁挂点缺失**（v2.10.94 · `evidence-collection.md` §二 · `<LAB_HOST>` CentOS 7.9）： V-15… | — | `capability-boundaries.md` |

## Windows 持久化与执行痕迹

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-79** | A-2/A-3 收口 AVML `--compress` 压缩格式 与 文件型 swap 取证 | — | `field-verified-baseline.md` |
| **V-122** | 已推翻·OCSP 响应器「静默假成功」 —— 实为验证时用错服务名 | — | `field-verified-baseline.md` |
| **V-187** | seccomp 有两个互相独立的数据源，单源无法区分「判据整体偏」与「真实差异」 | — | `field-verified-baseline.md` |
| **V-212** | `privileged: true` 使 Localhost seccomp 档位**失效**（单因子实证） | — | `field-verified-baseline.md` |
| **V-303** | **LDAPS「不通」多半是客户端没信任 CA，不是服务没起：DER/PEM 与主机名解析两个坑叠加，且 `openssl verify=0` 与「真能 bind」是两件事** ——  <DO… | — | `field-verified-baseline.md` |
| **V-353** | Percona `audit_log` 插件加载的持久化载体（ 补 A-8 唯一未闭环点「持久化」） | — | `field-verified-baseline.md` |
| **V-372** | .1 ·  最高价值发现：`[xml]$x.Save()` 写 applicationHost.config = 服务不可用 | — | `web-security-forensics.md` |
| **V-403** | 计划任务 4698/4702 审计缺口实证（D2 · **Win10 默认策略不记录**） | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-404** | Windows 端点 HKCU Run Key 持久化判据完全闭环（E2 · 注册表键值级归因） | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-413** | Windows 端点 HKLM Run/Winlogon/AppInit_DLLs 持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-414** | Windows 端点 WMI 持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-415** | Windows 端点服务持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-417** | Windows 端点 HKCU Run Key 持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-418** | Windows 端点计划任务持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-419** | Windows 端点 Startup 文件夹持久化判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-421** | Windows 端点驱动持久化静态判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-499** | **计划任务「已注册」的权威判据 = `TaskScheduler/Operational` 事件 106 —— 返回码与对象存在性都不足以自证在册（补强 V-403 / A41 / A52）… | — | `field-verified-baseline.md` |
| **V-609** | **`0x124` 的 `Arg1` 是「错误源类型」；minidump 里按 CPER 结构能直接读出「谁上报的」，不装 WinDbg 也能定位到驱动**… | Windows Server 2022 20348 · VMware 虚机 | `field-verified-baseline.md` |
| **V-646** | **日志缺失时用 PPID 链判启动方式，比找 7045 更可靠** | Server2022 未开审核策略 | `field-verified-baseline.md` |
| **V-647** | **持久化必须成类扫，发现一处就收工会导致删了又被拉起**（ · 同上） | — | `field-verified-baseline.md` |
| **V-654** | **Defender 默认安装路径在 `ProgramData` 下，不能当「可疑目录服务」**（ · 同上） | — | `field-verified-baseline.md` |
| **V-658** | **杀进程会被服务包装器立刻重启 ⇒ 必须「先停服务」；判据是两个不同 PID + 多次威胁检测** | Server2022 | `field-verified-baseline.md` |
| **V-664** | **`Start-Service` 返回成功 ≠ 服务起来了；策略层禁用时配置层命令无权改** | — | `field-verified-baseline.md` |
| **V-678** | **入口判定必须先做「时间可行性检验」：晚于首持久化点的服务，不可能是首次入口**（ · Server 2008 R2 真机靶场 · 伙伴质疑后补采 21 份证据） | Server 2008 R2 真机靶场 · 伙伴质疑后补采 21 份证据 | `field-verified-baseline.md` |
| **V-686** | **老系统远程采集通道（SMB ＋ DCOM ＋ PowerShell 2.0）的四个坑：引号截断 · 共享名首参 · 无 `Get-FileHash` · 变量名大小写不敏感** | Server 2008 R2 ＋ impacket DCOM | `field-verified-baseline.md` |
| **V-691** | **单文件「安装器 ＋ 守护 ＋ 矿机」三合一载荷：判「已执行」看埋点日志，不看挖矿是否成功** | — | `field-verified-baseline.md` |
| **V-693** | **处置完成后的「新增 7045」先分辨来源，AV 恢复工作会自己装驱动服务 —— 不是重生** | — | `field-verified-baseline.md` |
| **V-695** | **WinRM(5985) 优先于 DCOM：DCOM 的 `Win32_Process.Create` 在不同 impacket 版本 API 不兼容，且仍会吞引号** | Server 2016 ＋ impacket | `field-verified-baseline.md` |
| **V-699** | **BYOVD 提权的落地痕迹是「随机名内核驱动服务 ＋ 文件删除但注册表保留」；只查文件会全部漏掉** | Server 2019 | `field-verified-baseline.md` |
| **V-707** | **445/135 双断时的通道降级链：WinRM(5985) 只够发命令，搬文件必须另找路 —— `-EncodedCommand` 有 32767 字符命令行上限** | Server 2019，445/135 均 timeout | `field-verified-baseline.md` |
| **V-715** | **Windows 默认审计只保「账户 + 登录 + 特权」，不保「进程 + 服务 + 任务」—— 「没有 4688」不是日志被清，是从来没开** | Server 2019 默认策略 | `field-verified-baseline.md` |
| **V-728** | `wmic ... get A,B,C` 的 table 输出会列错位——多字段取数必须 `/format:list`（ · Win7 SP1） | Win7 SP1 | `field-verified-baseline.md` |
| **V-743** | 观测时点 ≠ 事件时点：`net use` 为空只证明「现在没有映射」 | Win7 SP1 | `field-verified-baseline.md` |
| **V-795** | **「停服务」不等于「组件停了」：下线要两段式，且以「端口 + 进程」双证据判**（ · v2.9.94） | — | `field-verified-baseline.md` |
| **V-812** | **未引号服务路径：判据必须切到 `.exe` 之前，否则朴素写法 100% 误报**（） | — | `field-verified-baseline.md` |
| **V-816** | **`spool\drivers` 的 DLL 加载可由 Sysmon EID 7 精确捕获，但必须叠加签名判定**（） | — | `field-verified-baseline.md` |
| **V-835** | **三条「以为有、其实没有」的通道：4688 整类没开 · 4104 不记 `-Command` · auditpol 类别名必用 GUID** | — | `field-verified-baseline.md` |
| **V-836** | **`ParentImage` 缺失的强相关变量：同一 PID 在秒级内被复用 —— 不是「服务宿主的固有属性」** | — | `field-verified-baseline.md` |
| **V-841** | **`ParentCommandLine` 的 `-ap "<池名>"` 是不随身份变化的归因锚点** | — | `field-verified-baseline.md` |
| **V-1032** | 被杀的那台**连 `system_stop` 都没有**；服务重启**不重建**审计文件 | — | `field-verified-baseline.md` |
| **V-1084** | **以 SYSTEM 身份成功加载驱动 DLL 也不写 `PrintService/Admin` —— 只查 869 / 348 会把整类成功利用判成「没有攻击」** | — | `field-verified-baseline.md` |
| **V-1085** | **`809 / 810 / 811 / 812` 不是打印故障噪声 —— 事件正文直接给出恶意 DLL 的完整路径** | — | `field-verified-baseline.md` |
| **V-1099** | **装了「配置位指向 UNC」的驱动后，任何枚举驱动的命令都会挂死** | — | `field-verified-baseline.md` |
| **V-1100** | **`Admin 808`「未能加载插件模块 …\3\<x>.dll」不等于利用失败；清场顺序错了会把 spooler 带崩** | — | `field-verified-baseline.md` |
| **V-1111** | **时钟跳变会连带两件事：服务自重启（像是被攻击）与 `latest.log` 不跟随跨日（取证会漏一整段）** | — | `field-verified-baseline.md` |
| **V-1122** | **「内网访问自己的外网地址打不开 ⇒ 服务挂了 / 防火墙拦了」：默认根本没做 NAT 反射，包打在设备自己身上** | — | `field-verified-baseline.md` |
| **V-1123** | **「内网服务日志里的源就是发起方」：只要设备开了源地址伪装，内网看到的源变成网关，溯源能力直接归零** | — | `field-verified-baseline.md` |
| **V-1138** | **spool 的落地目录有四个，而且里面本来就有系统 DLL —— 「找奇怪 DLL」会被合法文件淹没** | — | `field-verified-baseline.md` |
| **V-1139** | **内置打印驱动的 `ConfigurationFile` 与 `DataFile` 都是空的 —— 「`pConfigFile` 指向 UNC」这个攻击面对它们天然不成立** | — | `field-verified-baseline.md` |
| **V-1225** | `comsvcs.dll MiniDump` 出的是 triage dump（176 KB），「dump 成功」不等于「dump 完整」 | — | `field-verified-baseline.md` |
| **V-1268** | 悬挂事务把 LSO 顶住：`read_committed` 连事务之后写入的普通消息都读不到 | — | `field-verified-baseline.md` |
| **V-1326** | `autoheal` 下分区期两侧都继续服务，撤规则后自动回到三节点且**不重启进程** | — | `field-verified-baseline.md` |
| **V-1328** | `pause_if_all_down`：列出的节点**部分可见就照常服务**，全部不可见才停服 | — | `field-verified-baseline.md` |
| **V-1333** | 悬挂事务让 `read_committed` **静默截断**，不报错、不卡死 | — | `field-verified-baseline.md` |
| **V-1365** | 端口通 ≠ 服务在跑：守护进程（root）被杀后，子进程仍持有监听 fd，`connect` 成功但无 banner | — | `field-verified-baseline.md` |
| **V-1380** | 该版本**一个 OCSP 管理 cmdlet 都没有**：`Get-Command *Ocsp*` 只返回 `ocsp.msc` / `ocspsvc.exe` 两个**文件** ⇒ 吊销配置… | — | `field-verified-baseline.md` |
| **V-1383** | OCSP 服务端**零留痕**：五个 OCSP/CA 事件通道全 MISSING（**重装角色后仍缺**）+ 无 `W3SVC` 日志 + Application 0 条 | — | `field-verified-baseline.md` |
| **V-1392** | 数据面切换的判据：`cali-*` 规则 0→339、`/sys/fs/bpf` 38→0，但 **bpftool 仍余 61 条**、驱动名两臂相同 | — | `field-verified-baseline.md` |
| **V-1397** | OCSP 吊销配置 **无程序化通道**：WMI 只有性能计数器、`certutil` 只有 `-downloadOcsp`/`-vocsproot`、`Responder` 子树只有 OC… | — | `field-verified-baseline.md` |
| **V-1408** | `User` 模板按 AD 重建 Subject：请求写 `CN=ocsp-test-01`，实际签发 CN=Administrator, CN=Users, DC=lab1, DC=com… | — | `field-verified-baseline.md` |
| **V-1409** | Good / Revoked 两态闭环：清 ISAPI 缓存（重启 W3SVC）后 OCSP 返回 `revoked` / `keyCompromise`；判「响应是否已刷新」看 Produ… | — | `field-verified-baseline.md` |
| **V-1574** | `CertAdm.OCSPAdmin` COM 在 WS2022 可实例化 —— 「吊销配置无程序化通道」只对 cmdlet 成立 | — | `field-verified-baseline.md` |
| **V-1581** | WS2022 上没有 Online Responder 的管理面：`ocsp.msc` 不存在、`Install-AdcsOnlineResponder` 空转、COM 不可写 | — | `field-verified-baseline.md` |
| **V-1672** | **`ClockSkewMinutes` 让 CRL `thisUpdate` 比实际发布时刻早 10 分钟：文件 `mtime 22:32:22` 与 Last Update 22:22… | — | `field-verified-baseline.md` |
| **V-1695** | **WinRM 直连跑 Exchange cmdlet 必报 `ADInvalidCredentialException`（双跳无可委派凭据）；须计划任务本地令牌或 CredSSP** | — | `field-verified-baseline.md` |
| **V-1697** | **`New-ComplianceSearch` 在单机形态抛 `NullReferenceException`；cmdlet 在 ≠ 能力在** | — | `field-verified-baseline.md` |
| **V-1701** | **命令行 cmdlet 崩溃会在 Application 日志留下 `MSExchange Common 4999`，参数串里写明「哪个 cmdlet 的哪个方法 + 什么异常」** | — | `field-verified-baseline.md` |
| **A2** | **Windows 持久化面排查**（九类面 × 事件源覆盖矩阵、三级分级、路径归一化四步）… | — | `capability-boundaries.md` |
| **A14** | **持久化检出能力的写入式验证**（造对象 → 采集 → 断言 → 回滚 → 逐字节复验）… | — | `capability-boundaries.md` |
| **A41** | **Windows 端点执行与持久化判据（Phase 2 实战闭环）** —— ** VM4 Windows 10 18363 独立工作站实测**，四项判据覆盖… | — | `capability-boundaries.md` |
| **A47** | Windows 端点 HKLM Run/Winlogon/AppInit_DLLs 持久化判据闭环（注册表注入 + 读取 + 清理三段式验证） ／ VM4 Windows 10 18363… | — | `capability-boundaries.md` |
| **A48** | Windows 端点 WMI 持久化判据闭环（Filter/Consumer/Binding 三段式创建验证清理 + 注册表痕迹 + 事件 4688） ／ VM4 Windows 10 183… | — | `capability-boundaries.md` |
| **A49** | Windows 端点服务持久化判据闭环（sc create → 7045 → 注册表 → delete 全链验证） ／ VM4 Windows 10 18363 ／ V-415 ／ | — | `capability-boundaries.md` |
| **A51** | Windows 端点 HKCU Run Key 持久化判据闭环（用户级注册表 Run 注入 + 读取 + 清理三段式） ／ VM4 Windows 10 18363 ／ V-417 ／ | — | `capability-boundaries.md` |
| **A52** | Windows 端点计划任务持久化判据闭环（schtasks /sd + /st 分开写 / 注册表树状索引 / 4698 需 GPO） ／ VM4 Windows 10 18363 ／ V… | — | `capability-boundaries.md` |
| **A53** | Windows 端点 Startup 文件夹持久化判据闭环（用户/系统双路径 + SHA256 指纹 + 清理） ／ VM4 Windows 10 18363 ／ V-419 ／ | — | `capability-boundaries.md` |
| **A54** | Windows 端点 USB 4641 阳性对照判据闭环（硬件层 + 7045 事件层；4641 需 GPO） ／ VM4 Windows 10 18363 + 物理 U 盘 ／ V-420… | — | `capability-boundaries.md` |
| **A55** | Windows 端点驱动持久化静态判据闭环（Type=1 KERNEL_DRIVER + Start=4 DISABLED + ImagePath=.sys + 7045 事件） ／ VM4… | — | `capability-boundaries.md` |
| **A82** | **AD 口令复杂度「不得包含账户名」陷阱 + `New-ADUser` 半创建残留**：字符类全满足仍报 ADPasswordComplexityException… | — | `capability-boundaries.md` |
| **A106** | **反中继阻断：SMB 服务端签名（单变量）+「认证到达 ≠ 中继可用」分层判据**：DC `RequireSecuritySignature=True` ⇒ Signing is requ… | — | `capability-boundaries.md` |
| **A118** | **Defender 相位补强：RTP 开启时「下行即拦截」**（`HackTool:Win64/Meterpreter.A!dll` · ActionSuccess）·  **订正 V-40… | — | `capability-boundaries.md` |
| **A120** | **vol3 Windows 插件实操判据**：服务插件名 = **`windows.svcscan`**（写 `windows.services` ⇒ `rc=2`）· `malfind`… | — | `capability-boundaries.md` |
| **A132** | **计划任务「已注册」的权威判据 = `TaskScheduler/Operational` 事件 106**（补强 V-403 / A41 / A52）：Register-Schedule… | — | `capability-boundaries.md` |
| **A144** | **Windows 搜索索引面：获取链已闭环 + 库结构已读出** —— **补上复盘判定的最后一个大缺口**。 **唯一前置 = 停 `WSearch` 服务**（须授权），停后 **在线三… | VM4 → Kali 离线解析 · 闭合 A143 的挂账 | `capability-boundaries.md` |
| **A188** | **服务网格（Envoy sidecar）四类证据面 + HCM 缺 `router` filter 的「假绿」陷阱**… | envoyproxy/envoy v1.29.1 独立 sidecar · busybox  | `capability-boundaries.md` |
| **A219** | **`0x124` 的 `Arg1` 是错误源类型（`0x10` = 设备驱动），minidump 里按 CPER 解出的 Section 体直接写着上报者名字，不装 WinDbg 也能定位到… | — | `capability-boundaries.md` |
| **A224** | **`systemctl is-active` 对「本次开机从未被加载」的单元返回 `unknown`**（既非 `inactive` 也非 `failed`）。判服务未起用三件套：stat… | — | `capability-boundaries.md` |
| **A236** | **服务单元的 `Exec*` 以 `User=` 身份执行，不是 root**：`700 root:root` 的 wrapper ⇒ `status=203/EXEC` 加 Permis… | — | `capability-boundaries.md` |
| **A247** | **Windows「入口 → 持久化」闭环判定（时间可行性 ＋ 日志可达性 ＋ 双时间源交叉）… | 实战 · Server 2008 R2 真机靶场，伙伴质疑「phpinfo 当入口没闭环」后 | `capability-boundaries.md` |
| **A250** | **杀软对抗面速查：盘根排除 / 本地副本被秒删 / 处置后新服务的来源分辨（ 实战）**：① **V-690** `Add-MpPreference -ExclusionPath C:\`… | — | `capability-boundaries.md` |
| **A313** | **合规映射的编排面：等保 2.0 三级控制项 → 取证判据（`compliance-mapping-dengbao.md`）**（ · v2.9.132）：① **锚点纪律**：GB/T 2… | v2.9.132 | `capability-boundaries.md` |
| **A331** | **「空转 / 空闲基线」先查采集器自己会不会动手：周期性预热会让「零活动」口径失效，但**不污染**以父进程为锚点的子进程计数**（ · v2.9.137 · V-895）：计划任务 En… | v2.9.137 · V-895 | `capability-boundaries.md` |
| **A518** | **打印后台加载侧（SYSTEM 代码执行）的留痕面**：① **成功执行零 Admin**：以 `nt authority\system` 加载 DLL 的同秒只写 PrintServic… | v2.9.194 · Win10 18363.592 | `capability-boundaries.md` |
| **A523** | **配置位指向 UNC 时，枚举驱动的命令会挂死**—— 两次取证 `rc=124`，只跑 `whoami` 的最小探针秒回；去掉 `Get-PrinterDriver` 即恢复 ⇒ 取证脚本… | v2.10.1 · Win10 18363.162  V-1099 | `capability-boundaries.md` |
| **A524** | **`Admin 808`「未能加载插件模块 …\3\x.dll」≠ 利用失败；清场要先删驱动再删文件**—— 本轮两条 `808`（`0x7E`）紧跟在删掉 `3\evil.dll` 之后… | v2.10.1 · Win10 18363.162  V-1100 | `capability-boundaries.md` |
| **A541** | **spool 落地目录的四个位置与「内置驱动没有加载点」：找可疑 DLL 前先有基线**—— ① **落点有四个**：`drivers\x64\3`（42 文件 / 23 个 DLL）· … | v2.10.11 · Win10 1909  V-1138 ~ V-1139 | `capability-boundaries.md` |
| **A716** | **`CertAdm.OCSPAdmin` COM 可用（WS2022）**（v2.10.80 · 同上）： V-1574 —— `Get-Command *Ocsp*` 无 cmdlet，但… | — | `capability-boundaries.md` |
| **A722** | **OCSP 吊销配置不能靠 COM 写**（同上 §四）： V-1580 —— 晚绑定 `DISP_E_UNKNOWNNAME`，仍需 `ocsp.msc` 或企业 CA ／ | — | `capability-boundaries.md` |

## Windows 日志与审计

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-61** | 核心判据审计插件 `server_audit` 的三条不可替代性 | — | `field-verified-baseline.md` |
| **V-100** | E6 收口 Sysmon 与原生 Security 日志对 AD 攻击是**互补而非替代** | — | `field-verified-baseline.md` |
| **V-111** | SYSVOL/GPO 后门的取证盲区「配置分发有审计、载荷落盘无审计」 | — | `field-verified-baseline.md` |
| **V-169** | 10250 是「零审计 + 零应用日志」**双盲面** | — | `field-verified-baseline.md` |
| **V-171** | 审计日志里 `10250` 字样的历史命中**全是噪声底**，不是「有人直打」的证据 | — | `field-verified-baseline.md` |
| **V-181** | 认证失败与认证成功是**两个独立记录面**，只查一面会漏 | — | `field-verified-baseline.md` |
| **V-196** | 审计策略引用「已删除对象」的规则**不报错也不自动失效** —— 静默匹配不到任何请求 | — | `field-verified-baseline.md` |
| **V-206** | 批量删除审计策略里的规则，两个陷阱会静默改变审计语义 | — | `field-verified-baseline.md` |
| **V-207** | 审计规则的 `users` 按**完整用户名**精确匹配，**同名 SA 跨 ns 不会被误伤**（零风险实证） | — | `field-verified-baseline.md` |
| **V-221** | 审计规则的 `resources` 缺失 =匹配**全部资源**（D 段降噪盲区的真伪已被严格 A/B 证实） | — | `field-verified-baseline.md` |
| **V-226** | 零信息量探针可占审计量 23%：`/readyz` + `/livez` 全量降噪（零取证损失） | — | `field-verified-baseline.md` |
| **V-227** | 判定降噪安全**必须实测响应体**：`/version` 与 `/readyz` 在审计里几乎同形 | — | `field-verified-baseline.md` |
| **V-230** | 改审计策略**不许手工拼 YAML 字符串** | — | `field-verified-baseline.md` |
| **V-264** | **审计策略（白名单）不做鉴权** —— 「下发白名单会导致 403」这条因果链不成立 | — | `field-verified-baseline.md` |
| **V-273** | 审计策略的 `rules` 是**顺序匹配、第一条命中即终止** ⇒ 白名单段必须排在兜底段**之前** | — | `field-verified-baseline.md` |
| **V-281** | USB 痕迹的权威面是注册表，**采集器必须能看见 PowerShell 的 stderr** | — | `field-verified-baseline.md` |
| **V-310** | **`certutil -view` 的列名与「PowerShell 传引号」两个坑：查不到列不等于没这列，报错往往是引号被一起传进去了** ——  <DOMAIN_A> 实测 | — | `field-verified-baseline.md` |
| **V-329** | 节点侧证据驻留「三面严格对角」；审计目录只在 master | — | `field-verified-baseline.md` |
| **V-348** | AppArmor 审计面闭环（A-10 · 「行为被拒但零日志」的根因 = 显式 deny 静默） | — | `field-verified-baseline.md` |
| **V-389** | .NET IHttpModule 内存马 · VM1 双实验点 + 事件日志零痕迹（补强 V-373） | — | `field-verified-baseline.md` |
| **V-402** | PowerShell ScriptBlock 4104 判据完全闭环（B2 · 脚本体完整抓取） | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-411** | Windows 端点 Edge 取证测试误诊纠错 + PowerShell `$env:ProgramFiles(x86)` 路径空格陷阱 + 测试前置验证纪律 | VM1 Server 2019 DC + VM4 Windows 10 18363 · Ed | `field-verified-baseline.md` |
| **V-422** | Windows 端点 PowerShell 4104 ScriptBlock 判据补强配置订正：canonical 键位须在 `ScriptBlockLogging` **子键**下，见 **… | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-423** | Windows 端点 PowerShell 4103 Module 判据缺口实证⚠️ **本条『Win10 判据缺口』结论已被 V-428 推翻**：真因是非标准配置，canonical 配置… | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-424** | Windows 端点 PowerShell 4100 Engine 判据缺口实证⚠️ **本条前提已被 V-429 推翻**：4100 是**错误事件**、不是引擎启动，本条测的方向本身不成立 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-428** | Windows 端点 PowerShell 4103 Module 跨平台阳性对照（canonical 配置 · 推翻 V-423 判据缺口结论） | — | `field-verified-baseline.md` |
| **V-429** | Windows 端点 PowerShell 4100 语义订正 + 4104 键位纪律（推翻 V-424 前提 + 订正 V-422 配置） | — | `field-verified-baseline.md` |
| **V-432** | Windows 端点 PowerShell 7 事件源基线 + 三重静默失效实证（ZIP 侧载 · 清单注册前置） | — | `field-verified-baseline.md` |
| **V-433** | PS7 策略键路径分离 + `UseWindowsPowerShellPolicySetting` 精确键位 + 版本边界订正（推翻「7.2 起才变更键路径」） | — | `field-verified-baseline.md` |
| **V-434** | PS7 配置文件启用向量 + `PowerShellPolicies` schema 陷阱 + 反证实验 | — | `field-verified-baseline.md` |
| **V-446** | NTLM **反射保护（认证发起方 == 中继目标机器）** 是中继成败的**决定性判别器** ——  实测 · VM1 Server 2019 DC（<DOMAIN>） | — | `field-verified-baseline.md` |
| **V-450** | **NTLM 反射保护的抓包级独立确证**（补 V-446 诚实边界④）——  实测 · VM1 Server 2019 DC（<DOMAIN>）× Kali 中继器 | — | `field-verified-baseline.md` |
| **V-451** | **本环境中继工具链判据：`impacket-ntlmrelayx` 的 SMB relay server 不处理入站连接 + 后台进程必须 `screen -dmS` 驻留** ——  实测… | — | `field-verified-baseline.md` |
| **V-453** | **Session 0 非交互会话下删除不留回收站痕迹（根因四轮假设逐条推翻后锁定）** ——  实测 · VM4 Windows 10 18363（WinRM NTLM） | — | `field-verified-baseline.md` |
| **V-462** | **MSI 安装痕迹四元组 + PowerShell 7.2.0 `-SettingsFile` 参数边界** | — | `field-verified-baseline.md` |
| **V-465** | **RDP 会话取证判据链（失败 = `4625` Type3；成功 = `4624` Type10 + `RcmOp 1149` + `LsmOp 24/25`）** ——  实测 · VM… | — | `field-verified-baseline.md` |
| **V-522** | Server 2022 平台差异实测（首次）：4104 不需要策略、4688 默认开但无命令行 | — | `field-verified-baseline.md` |
| **V-525** | Server 2022 加固后复测：审计口子决定可见性、Defender 检出 ≠ 清除 | — | `field-verified-baseline.md` |
| **V-535** | ScriptBlockLogging：开关与记录严格对应，4104 不能反推「有人跑脚本」（ · Server 2022 单 DC · 可回滚） | Server 2022 单 DC · 可回滚 | `field-verified-baseline.md` |
| **V-536** | WDAC 审计模式实测：能加载能留痕，但三道陷阱会让它静默失效（ · Server 2022 Datacenter 单 DC · 无 SecureBoot · 已复原） | Server 2022 Datacenter 单 DC · 无 SecureBoot · 已 | `field-verified-baseline.md` |
| **V-561** | 「重启后对象访问审计静默」是**假零**；`4656` 恒 0 的真因是没开 Handle Manipulation（ · Win10 18363 · VM4） | Win10 18363 · VM4 | `field-verified-baseline.md` |
| **V-641** | **PowerShell 5.1 不支持 `if` 表达式作哈希表值，5 处连带 8 个语法错** | Win11 23H2 + Server2022 PS5.1 | `field-verified-baseline.md` |
| **V-642** | **`Get-WinEvent -ListLog * ／ Select-Object -First N` 会让整个 PowerShell 进程退出** | Win11 23H2 PS5.1 | `field-verified-baseline.md` |
| **V-655** | **evtx 导出必须四态标注（OK / NO-EVENTS / MISSING / FAILED），MISSING 不能并入 FAILED** | Win10 18363 +  Win11 23H2 | `field-verified-baseline.md` |
| **V-656** | **文件字节数完全不能判断 evtx 通道里有没有事件** | — | `field-verified-baseline.md` |
| **V-657** | **运行中的 evtx 被系统独占锁定，直接拷必然 Permission denied，只能 `wevtutil epl`** | Win10 18363 | `field-verified-baseline.md` |
| **V-663** | **采集器自己调用 Defender cmdlet 会产生 4104，会被误读成「攻击者的 PowerShell」** | — | `field-verified-baseline.md` |
| **V-684** | **「日志只有今天」≠「日志被清」：克隆/新建环境的日志起点必须单独标定**（ · 同靶场） | — | `field-verified-baseline.md` |
| **V-687** | **「跨年两段」日志有三种成因，只有一种是被篡改：镜像预置 / 时钟回拨 / 跨年真实运行；判别器是 RecordId 单调性 ＋ 载荷自身日志同步跳变** | 五项问答型靶场，Win Server 2016 | `field-verified-baseline.md` |
| **V-694** | **PowerShell 函数名单字母会撞内置别名：`H`（`Get-History`）让整段分节标题消失；`$r`/`$R` 又是同一个变量** | Win Server 2016 PS5.1 | `field-verified-baseline.md` |
| **V-703** | **「口令是爆破来的还是拿来的」用「时间空窗法」判：失败尝试结束 →（空窗）→ 一次成功 = 已知口令** | Ubuntu `btmp` ＋ `auth.log` | `field-verified-baseline.md` |
| **V-709** | **4688「有记录」不等于「进程审核已开」：只记引导进程、命令行为空，就不能用它还原攻击者命令** | Server 2019 | `field-verified-baseline.md` |
| **V-714** | **「默认口令」必须现场复验 —— 一旦把入口贴上「未授权」标签，最容易漏掉的恰恰是「口令根本没改」** | — | `field-verified-baseline.md` |
| **V-716** | **采集动作本身会挤爆小容量日志 —— 本次把攻击期的 PowerShell 记录永久覆盖掉了（取证自污染实例）** | Server 2019 | `field-verified-baseline.md` |
| **V-758** | **反取证盲区：只清 Security 与 System 的，一定漏掉 Defender Operational 与 PowerShell 日志**… | — | `field-verified-baseline.md` |
| **V-770** | **`4624 type=10 = 0` 不等于「没人远程登录过」：重连已有会话记 `type=7`，不记 `type=10`**（ · SITE-08） | — | `field-verified-baseline.md` |
| **V-810** | **成员机默认审计：关的是「命令与文件」，开的是「身份与票据」——且经典审核与高级审核是两套**（） | — | `field-verified-baseline.md` |
| **V-811** | **「日志里有这个事件」≠「当前正在审计」——必须做当前策略 + 时间窗双查，并用造动作验证**（） | — | `field-verified-baseline.md` |
| **V-815** | **系统目录被写入在默认审计下同样无日志 —— 判定只能走"完整性 × 更新日志"交叉**（） | — | `field-verified-baseline.md` |
| **V-831** | **分组键必须用 `ParentProcessGuid`：`ParentProcessId` 会因 PID 复用合出假组**（ · 同一环境） | — | `field-verified-baseline.md` |
| **V-865** | **无主机审计态（Sysmon 卸载 + 4688 关闭）实测：GET 命令还能还原，POST 命令彻底无痕**… | — | `field-verified-baseline.md` |
| **V-874** | **审计留存窗口是「几十分钟到一天」，不是「几个月」：8 MB × 5 只装得下 16 万行，而取证动作本身就在把证据挤出去**… | — | `field-verified-baseline.md` |
| **V-893** | IMA 策略**运行期就能注入**（不用重启）、**只能写一次**、**重启不留** —— 但**每条规则都有审计记录** | 11:13 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-940** | 「操作没发生」与「审计没记录」**长得一模一样**：都是 `0` 条 | VM1 Server 2019 · E2E | `field-verified-baseline.md` |
| **V-941** | **统一审计策略不是 DML 审计的闸门**，而且 `\h` 的语法有四处与解析器不符 | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-944** | 审计记录的 `verify_result` 是**逐行内容自校验**：改则 `f`、还原则 `t`，**不是链式** | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-945** | **删一条审计记录是完全静默的**：其余行全 `t`、无缺号、不可恢复 | — | `field-verified-baseline.md` |
| **V-948** | 审计文件的两条轮转闸门：时间按**整分钟**切、大小**超限后才切**；封口文件**不进 `done/`** | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-971** | 记录头 `fields` **改大** ⇒ 越界读 ⇒ **整个活动审计文件被清空** | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-1023** | 非正常关闭（`-m immediate`）**不会**损坏审计文件：`corrupted` 仍 0、记录连续 | — | `field-verified-baseline.md` |
| **V-1024** | 主备两份审计合并时，「两侧都有记录」**必须先分同源与并行**，否则会把备份历史误判成脑裂 | — | `field-verified-baseline.md` |
| **V-1027** | 两份审计合并前**必须对时**：时钟差 30 秒就能把「同源历史」误判成「脑裂」 | — | `field-verified-baseline.md` |
| **V-1033** | 两节点审计**完全独立**：真实交集 **0 条**，登录只写被连的那台 | — | `field-verified-baseline.md` |
| **V-1082** | **成功投递零 869：869 只记失败，成功写 Operational 316 —— 而两条通道默认都关** | — | `field-verified-baseline.md` |
| **V-1090** | **文件访问审计是「策略 + SACL」两层门：策略开了、没有 SACL，`4663` 依然是 0** | — | `field-verified-baseline.md` |
| **V-1091** | **`4656` 归 `Handle Manipulation` 管，不会跟着 `4663` 一起出现** | — | `field-verified-baseline.md` |
| **V-1092** | **PowerShell `Add-Content` 追加前会先读原文件 ⇒ 只开读审计时，「写」留下的是 `ReadData`** | — | `field-verified-baseline.md` |
| **V-1114** | **「配置变更审计里没有记录 ⇒ 没被改过」是错的：只读与改运行态本来就不进审计** | — | `field-verified-baseline.md` |
| **V-1135** | **「Security 日志里有 4688」不能证明「进程创建审计开着」** | — | `field-verified-baseline.md` |
| **V-1294** | 「签过名」要看签名方自己的日志：验签结果是**四态**，`NO_SIG` 多半是 milter 没在跑 | — | `field-verified-baseline.md` |
| **V-1416** | 断言器假 PASS 的新形态：审计日志「证据自引用污染」（自证 / 纪律 18） | — | `field-verified-baseline.md` |
| **V-1427** | 审计日志三种假零：写满静默、限长截断、轮转后活动文件不归零（新变量） | — | `field-verified-baseline.md` |
| **V-1455** | 取证动作本身会写审计：翻页读审计列表持续推高总数，必须先做磁盘快照再分析 | — | `field-verified-baseline.md` |
| **V-1528** | `buffered=true/false` 不改变审计落盘时延；真正改变结果的是 `keepMaxFiles`，**改它等于删历史证据** | — | `field-verified-baseline.md` |
| **V-1571** | 审计日志 `ruleId` 只能判攻击大类，判不出编码变体 | — | `field-verified-baseline.md` |
| **V-1572** | `--xxxxxxxx-A--` 是块号不是事务号：按块计数会漏；4xx 零命中同样入审计日志 | — | `field-verified-baseline.md` |
| **V-1595** | Windows evtx 多 ID 共用 `-MaxEvents` 是**淹没型假零**：`Get-WinEvent` 按时间倒序，25 条上限被 4624/4672 吃光，攻击日 4720… | Win Server 2022 · `<LAB_HOST>` | `field-verified-baseline.md` |
| **V-1599** | `$evtx.hard_cap_hit` 恒为空数组：触顶记录只进 `coverage`，顶层字段永远读不到（ · PowerShell 5.1 真跑 7/7 · v2.10.95） | PowerShell 5.1 真跑 7/7 · v2.10.95 | `field-verified-baseline.md` |
| **V-1602** | 默认审计表「漏列」被读成「默认关闭」：判据表只记实测项，不等于默认值清单（ · 口径订正 · v2.10.96） | 口径订正 · v2.10.96 | `field-verified-baseline.md` |
| **V-1620** | 扫不到不等于没有密钥的判据：解释型展开破坏 state 连续性（ · `<LAB_HOST>` 真机 + 本机 PowerShell · v2.10.103） | `<LAB_HOST>` 真机 + 本机 PowerShell · v2.10.103 | `field-verified-baseline.md` |
| **V-1699** | **4625 的 `SubStatus` 能分「口令错(6a)」与「用户不存在(64)」；审计策略中文子类名要用 GUID 读** | — | `field-verified-baseline.md` |
| **A19** | **证据固定与证据链完整性**（含 `wevtutil epl`、哈希清单、镜像采集）… | — | `capability-boundaries.md` |
| **A36** | **口令强度 / 破解难度评估**（两维判据：**哈希形态 × 口令空间**； 同机速率基线 **NTLM ≈1.02 亿次/s vs sha512crypt ≈6,488 次/s… | — | `capability-boundaries.md` |
| **A56** | Windows 端点 PowerShell 4104 ScriptBlock 判据补强… | — | `capability-boundaries.md` |
| **A57** | Windows 端点 PowerShell 4103 Module 判据缺口实证（Import-Module 非首次不生成 4103 · Module 日志文件目录 MISSING） ／ VM… | — | `capability-boundaries.md` |
| **A58** | Windows 端点 PowerShell 4100 Engine 判据缺口实证… | — | `capability-boundaries.md` |
| **A62** | Windows 端点 PowerShell 4103 Module 跨平台阳性对照… | — | `capability-boundaries.md` |
| **A63** | Windows 端点 PowerShell 4100 语义订正 + 4104 键位纪律… | — | `capability-boundaries.md` |
| **A66** | Windows 端点 PowerShell 7 事件源基线 + 三重静默失效… | — | `capability-boundaries.md` |
| **A67** | PS7 策略键路径分离 + `UseWindowsPowerShellPolicySetting` 精确键位 + 版本边界订正… | — | `capability-boundaries.md` |
| **A68** | PS7 配置文件启用向量 + `PowerShellPolicies` schema 陷阱 + 反证实验… | — | `capability-boundaries.md` |
| **A80** | **NTLM 反射保护（认证发起方 == 中继目标机器）是中继成败的决定性判别器**：DC 自身发起 ⇒ `Authenticating … FAILED`；非 DC 主机发起 ⇒ SUCC… | — | `capability-boundaries.md` |
| **A84** | **NTLM 反射保护的抓包级独立确证**（补 V-446 诚实边界④）：反射场景下 **完整 NTLM 三次握手在网络上真实发生**… | — | `capability-boundaries.md` |
| **A85** | **本环境中继工具链判据**：`impacket-ntlmrelayx`（`impacket 0.14.0.dev0`）**SMB relay server 接收连接后不进入 SMB 会话**… | — | `capability-boundaries.md` |
| **A95** | **MSI 安装痕迹四元组 + PowerShell 7.2.0 `-SettingsFile` 参数边界**：`MsiInstaller` **1040**… | — | `capability-boundaries.md` |
| **A98** | **RDP 会话取证判据链（失败/成功对照）**：**成功** = Security **`4624` LogonType `10`**（源 IP）+ **`RcmOp 1149`**… | — | `capability-boundaries.md` |
| **A150** | **Server 2022 平台差异实测（首次 · build 20348 UBR 2227 Datacenter · ）** ——  **`4104` 在 ScriptBlockLoggi… | — | `capability-boundaries.md` |
| **A153** | **Server 2022 加固后复测：审计口子决定可见性 · Defender 检出 ≠ 清除** ——  **先订正上一版**：`4688` **不是平台默认开** —— 全日志首条 4… | — | `capability-boundaries.md` |
| **A163** | **ScriptBlockLogging 判定：开关与记录严格对应，4104 不能反推「有人跑脚本」（ · Server 2022 单 DC · 可回滚）** ——  **四处策略键全 ABS… | Server 2022 单 DC · 可回滚 | `capability-boundaries.md` |
| **A164** | **WDAC 审计模式实测：能加载、能留痕，但三道陷阱会让它静默失效（ · Server 2022 Datacenter 单 DC · 无 SecureBoot · 已复原）** ——  **… | Server 2022 Datacenter 单 DC · 无 SecureBoot · 已 | `capability-boundaries.md` |
| **A173** | **「重启后对象访问审计静默」是假零（ · Win10 18363 · VM4）** ——  **策略跨重启有效**：14:06:01 `4719` 启用 `{0CCE921D}` 成功+失败… | Win10 18363 · VM4 | `capability-boundaries.md` |
| **A218** | **三个默认关闭的审计面同时断掉时，必须「换路线」而不是写「本机无日志」**（ · 同上）——  本轮体检结论：`4688`（进程创建）= **No Auditing**、**无 Sysmon… | — | `capability-boundaries.md` |
| **A252** | **「无命令行」条件下的取证换面：通道降级链 ＋ 三盲区 ＋ 靶场判题器识别（ 实战 · 双机靶场：445/135 全断 ＋ 4688 空 ＋ Prefetch/Amcache 关）**：①… | — | `capability-boundaries.md` |
| **A254** | **审计覆盖度评估与「取证自污染」防护：进场先导出，再采集（ 实战 · Server 2019 默认审计策略）**：① **V-715** Windows 默认审计**只保账户… | 实战 · Server 2019 默认审计策略 | `capability-boundaries.md` |
| **A278** | **反取证盲区：「代码里有」不等于「发生过」＋ 只清 Security/System 必漏两份日志**（ · SITE-06 · 11:18:28 清日志事件）：①  同一份证据能推出三种强度… | — | `capability-boundaries.md` |
| **A311** | **审计留存窗口的容量账：「能回溯多久」是几十分钟到一天，且取证动作会把证据挤掉**（ · v2.9.129）：① 实测 `max_log_file=8` / `num_logs=5` ⇒ *… | v2.9.129 | `capability-boundaries.md` |
| **A329** | **IMA 策略运行期可注入、只能写一次、重启不留，但每条规则都有审计记录**（ · v2.9.136 · V-893）：写 `/sys/kernel/security/ima/policy`… | v2.9.136 · V-893 | `capability-boundaries.md` |
| **A365** | **Windows 侧同一套查找型门，但「错法」不同**：`Get-ChildItem -ErrorAction SilentlyContinue` **就是 PowerShell 的 2>… | — | `capability-boundaries.md` |
| **A370** | **起算点必须锚定「实际加载的那份配置」**：「我写的那份」可能只是旧原件 —— `C:\IR\sysmon_lab.xml`… | — | `capability-boundaries.md` |
| **A375** | **远程执行通道下 `HKCU:` 指向不定**：写入与读取可能是两个注册表根 —— 经 `runProgramInGuest → cmd → powershell` 写 HKCU Run 键… | — | `capability-boundaries.md` |
| **A376** | **「操作没发生」与「审计没记录」长得一模一样**：都是 `0` 条 —— 把隐藏账号加入管理员组时用了 `-ErrorAction SilentlyContinue`，随后查 Securi… | — | `capability-boundaries.md` |
| **A380** | **审计记录的 `verify_result` 是逐行内容自校验，但"全 t"不等于"没被改过"** —— 等长改一个字符 ⇒ 该行 `f`、还原则回 `t`；其余行始终 `t` ⇒ **非链… | — | `capability-boundaries.md` |
| **A381** | **删一条审计记录完全静默** —— 删中间一条完整记录（284 B）后：无报错、无缺号、其余 853 条**全 `t`**；`index_table_new` 不存正文… | — | `capability-boundaries.md` |
| **A383** | **查审计的时间窗假零：`endTime` 必须取 `now()`** —— 同一批记录，`endTime` 填案发时刻 ⇒ **0 条**，填 `now()`/当天末 ⇒ **905 条**… | — | `capability-boundaries.md` |
| **A384** | **审计轮转的两条闸门与产物形态** —— `audit_rotation_interval`（min 1 分钟）切点**严格对齐整分钟**、改小后对已有活动文件**立即生效**；audit… | — | `capability-boundaries.md` |
| **A407** | **记录头 `fields` 写大 ⇒ 越界读 ⇒ 整个活动审计文件被清空** —— 三次独立实测（15→17 / 13→17 / 15→16），每次改前 76 / 60 / 40 条的 0… | — | `capability-boundaries.md` |
| **A460** | **主备两份审计合并：「两侧都有记录」必须先分同源与并行，否则会把备份历史误判成脑裂** —— 两台各导全量（464/435 条）按分钟分段，对重叠段比对 `(time,type,user)`… | — | `capability-boundaries.md` |
| **A463** | **两份审计合并前必须对时：时钟差 30 秒就能把「同源历史」误判成「脑裂」** —— 把一侧时间整体减 30 秒后重跑合并：原本 **19:25~20:32 同源重叠 339/339** 变… | — | `capability-boundaries.md` |
| **A520** | **Windows 文件访问审计的可见性矩阵（两层门 × 子类别）**：① **两层门**：`Audit File System` `{0CCE921D}` 设为 Success、但目标文件*… | v2.9.202 · Win10 18363.550 | `capability-boundaries.md` |
| **A533** | **配置变更留痕四态：查过 / 改了运行态 / 改了配置 / 改了没生效**：「规则被改了但查不到」里的「查不到」有四种含义，对应四种完全不同的处置。①  **四态实测** —— **①查过*… | v2.10.5 · OPNsense 26.7  V-1112 ~ V-1115 | `capability-boundaries.md` |
| **A600** | **P6 续 2 · 审计明文双路径**（v2.10.60）： V-1454 —— `auditor` 可读审计明文表（系统管理员无权），`ServerUtil.decrypt` 可把 au… | — | `capability-boundaries.md` |
| **A601** | **P6 续 2 · 取证自污染**（v2.10.60）： V-1455 —— 翻 11 页审计列表 `rec-total` 98→109、磁盘 97→110 行，每页自写 1 条；取证须先做… | — | `capability-boundaries.md` |
| **A604** | **P6 收官 · 审计增量判据订正**（v2.10.61）： V-1458 —— 审计文件重启重建而非追加，missing_lines=127 是重建指纹；跨重启不能用字节/行偏移增量；DE… | — | `capability-boundaries.md` |
| **A607** | **P6 收官 · 租约漂移**（v2.10.61）： V-1461 —— 台账 IP 连不上不等于机器没起，租约表 + guest 内地址 + 审计地址字段三证互证。 ／ | — | `capability-boundaries.md` |
| **A714** | **审计日志计数口径**（v2.10.80 · §V-1572）： V-1572 —— `--xxxxxxxx-A--` 块号复用（18 事务 vs 23 块），统计取 A 行 unique… | — | `capability-boundaries.md` |

## Windows 端点与文件

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-37** | 打包 Windows 上打包 kit 失 exec 位的根因与修法 | — | `field-verified-baseline.md` |
| **V-78** | B-12 收口删快照后的 NTFS 物理恢复：$MFT 元数据已清 —— **常规恢复路径不存在** | — | `field-verified-baseline.md` |
| **V-250** | `Recent` 目录是**扁平混合结构**，跳转列表**文件本身**就在 Recent 下 | — | `field-verified-baseline.md` |
| **V-251** | custom 类存在 **12 B / 24 B 极小文件**，是**空跳转列表**不是损坏 | — | `field-verified-baseline.md` |
| **V-252** | USB 痕迹的**权威面是注册表**，文件面可完全不存在 | — | `field-verified-baseline.md` |
| **V-253** | ShellBag 权威面在 `HKCU` 三处路径；值数据含真实路径 ⇒ 只采结构 | — | `field-verified-baseline.md` |
| **V-254** | 「采集点没观测到」≠「该机没有」—— 浏览器面尤其危险 | — | `field-verified-baseline.md` |
| **V-278** | JumpList 的价值主要在**时间维度**，不在计数 | — | `field-verified-baseline.md` |
| **V-279** | `AppData\Local\Application Data` 是指向 `..` 的 **junction**，遍历会无限递归 | — | `field-verified-baseline.md` |
| **V-280** | **USB 面「零落库」的正确做法是「设计上不采集」，不是「脱敏后输出」** | — | `field-verified-baseline.md` |
| **V-282** | USB 面「零落库」的正确做法是**设计上不采集**，不是「脱敏后输出」 | — | `field-verified-baseline.md` |
| **V-286** | **推翻「Recent(.lnk) 属造痕迹手段受限」——真因是该平台痕迹载体已迁移到 JumpList**（ 本条把 E11 五类面里最后一个未闭环项闭环） | — | `field-verified-baseline.md` |
| **V-296** | **企业 CA「已就绪」必须分三层验：`certutil -ping` 成功只证明第 1 层，不代表它是企业 CA** ——  Windows Server 2019 / <DOMAIN_B> | — | `field-verified-baseline.md` |
| **V-401** | Windows 端点 Prefetch 冷命令增量判据完全闭环（A2 · 判据特异性验证） | VM4 Windows 10 18363 独立工作站 | `field-verified-baseline.md` |
| **V-405** | Windows 端点 Defender 按需扫描判据链闭环（RT 关闭环境）+ 「RT 关闭 ≠ 检测能力关闭」判据纪律 | P3a ·   VM1 Server 2019 + VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-408** | Windows 端点横向移动判据链闭环 | P3e ·   VM1 → VM4 | `field-verified-baseline.md` |
| **V-409** | Windows 端点 Edge 浏览器痕迹判据链闭环 | P3b ·   VM1 Server 2019 DC + VM4 Windows 10 18 | `field-verified-baseline.md` |
| **V-410** | Windows 端点 Edge 无痕模式判据缺口 + 企业策略判据 + VM1 urls=0 采样时机定位 | VM1 Server 2019 DC + VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-416** | Windows 端点 IFEO 劫持判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-420** | Windows 端点 USB 4641 阳性对照判据闭环 | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-426** | Windows 端点用户组成员变更事件 EID-Message 映射错位实证⚠️ **本条『映射错位』结论已被 V-431 推翻**：重采集与权威文档完全一致，原「应代表含义」一列引用本身是错… | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-427** | Windows 端点 4730/4731 平台缺口实证（Win10 18363 不生成）⚠️ **本条语义与结论均已被 V-431 推翻**：4730=**全局组删除**、4731=**本地组… | VM4 Windows 10 18363 | `field-verified-baseline.md` |
| **V-431** | Windows 端点用户/组 EID-Message 映射订正 + 内置组角色盲区（推翻 V-426/V-427） | — | `field-verified-baseline.md` |
| **V-452** | **Windows 端点执行痕迹载体的落盘时机实测矩阵（Prefetch / ShimCache / Amcache / 回收站 / SRUDB）** ——  实测 · VM4 Windows… | — | `field-verified-baseline.md` |
| **V-454** | **VSS 卷影副本采集判据闭环 + 快照与实时的天然时间线切分** ——  实测 · VM4 Windows 10 18363 + Kali（<KALI_IP>） | — | `field-verified-baseline.md` |
| **V-455** | **SRUM 与 Amcache 离线解析判据闭环（ESE vs 注册表 hive的工具分派 + 判据方向）** ——  实测 · Kali（<KALI_IP>，aliyun 源） | — | `field-verified-baseline.md` |
| **V-459** | **BitLocker 卷判据（VHD 样本法 · 不触碰系统盘）** | — | `field-verified-baseline.md` |
| **V-461** | **hiberfil 正向验证 = 环境阻塞（VMware guest 无 ACPI S4）** | — | `field-verified-baseline.md` |
| **V-463** | **Edge 127+ `v20`(App-Bound Encryption) Cookie 的离线全解链（ABE = 双层 DPAPI）** ——  实测 · VM4 Windows 10… | — | `field-verified-baseline.md` |
| **V-464** | **无头（headless）Chromium **忽略** `--incognito` / `--inprivate` —— 无痕实验的假阳性源** ——  实测 · VM4 Windows… | — | `field-verified-baseline.md` |
| **V-467** | **非 Edge 浏览器（Firefox）判据链：Cookie / 历史**明文**，与 Chromium 系形成对照** ——  实测 · VM4 Win10 18363… | — | `field-verified-baseline.md` |
| **V-482** | **Windows 缩略图缓存（Thumbcache）判据链 + 活体采集「文件锁」缺口（M4 闭环 · P8）** ——  实测 · VM4 Windows 10 18363… | — | `field-verified-baseline.md` |
| **V-484** | **WinRM 远程执行的「子进程随会话回收」陷阱 —— 需驻留的载荷／工具不可用 `Start-Process`** ——  实测 · VM4 Windows 10 18363… | — | `field-verified-baseline.md` |
| **V-485** | **Defender「RTP 开启时下行即拦截」+ 开关参数订正 + 检测日志的跨实验回溯（补强 V-405）** | — | `field-verified-baseline.md` |
| **V-487** | **vol3 Windows 插件实操判据：插件名 · 已知误报 · 差集法** | — | `field-verified-baseline.md` |
| **V-491** | **vol3 崩溃转储准入判据链：`DumpType` 映射 · 头部偏移 · 「配置值 ≠ 产物类型」** ——  实测 · Windows 10 18363（8 GiB） | — | `field-verified-baseline.md` |
| **V-492** | **受控崩溃「免落盘二进制」实现 + 崩溃后的两个反直觉行为** ——  实测 · Windows 10 18363（VMware 客机） | — | `field-verified-baseline.md` |
| **V-500** | **「枚举系统句柄找不到持有者」在无 `SeDebugPrivilege` 时是权限不足导致的假阴性** ——  本机 Windows 反证实测（唯一变量对照，四段式齐全） | — | `field-verified-baseline.md` |
| **V-504** | **「未分配空间里找不到」≠「内容没了」—— NTFS 的 resident 数据在 MFT 内，而 MFT 属已分配区** ——  实测 | — | `field-verified-baseline.md` |
| **V-505** | **文件名编码决定 grep 有效性：NTFS 是 UTF-16LE，磁盘 `grep -a` 必 0 命中** ——  实测 | — | `field-verified-baseline.md` |
| **V-511** | UserAssist：GUI 程序使用痕迹面 | VM4 Windows 10 专业版 18363.10.0.18363 | `field-verified-baseline.md` |
| **V-512** | lsass 内存面：可读性的两个假信号 | VM4 Windows 10 18362.10 / lsass PID 744 | `field-verified-baseline.md` |
| **V-515** | Windows 搜索索引面（`Windows.edb`）：获取链三重阻断； 且「库不是一个文件」是首要事实 | VM4 Windows 10 18362 · WSearch Running | `field-verified-baseline.md` |
| **V-516** | Windows 搜索索引面：获取链已闭环 + 库结构已读出 + 词项不在 `Gthr` 表 | VM4 → Kali 离线解析 | `field-verified-baseline.md` |
| **V-517** | Windows 搜索索引面：**推翻 V-516 的「表为空」—— 那是工具导不出，不是数据为空** | — | `field-verified-baseline.md` |
| **V-518** | 命名管道面：枚举盲区 · 名字可伪造 · 无日志面 | VM4 / Win10 18363.10 | `field-verified-baseline.md` |
| **V-526** | Server 2022 LSA 保护（PPL）实测：开得起来、关不回去、留痕未证（ · `<DC_HOST>` · 三次重启） | — | `field-verified-baseline.md` |
| **V-527** | LSA 保护（PPL）的真正开关在 UEFI 变量：`Kernel_Lsa_Ppl_Config` | — | `field-verified-baseline.md` |
| **V-528** | ASR「Block credential stealing from lsass」开着也不拦（ · 同一台 2022 单 DC · PPL 已关） | — | `field-verified-baseline.md` |
| **V-534** | AppLocker 实测：策略写入不生效、事件 ID 与网传相反、AuditOnly 改不动（ · Server 2022 Datacenter 单 DC · 可回滚） | Server 2022 Datacenter 单 DC · 可回滚 | `field-verified-baseline.md` |
| **V-537** | 注册表落盘延迟实测：5 秒内断电改动丢失，删除同样丢，"镜像里有"也可能是删了没落盘（ · Win10 18363 · VM4 · 快照兜底） | Win10 18363 · VM4 · 快照兜底 | `field-verified-baseline.md` |
| **V-538** | timestomp 判据：`$SI` 与 `$FN` 双时间源比对，`$SI.MFTChanged` 是漏网之鱼（ · Win10 18363 · VM4） | Win10 18363 · VM4 | `field-verified-baseline.md` |
| **V-560** | `Windows.edb` 离线可读：`esedbexport` 在 record value 309 失败，换 `dissect.esedb` 可读出文件名/路径/时间戳… | — | `field-verified-baseline.md` |
| **V-567** | Credential Guard 状态判读：**先判 SKU**，`SecurityServicesRunning=0` 在专业版上不是「未启用」而是「不可能启用」… | Win10 Pro + Server 2022 DC · 收窄 WIN.CREDGUARD | `field-verified-baseline.md` |
| **V-582** | NTFS `$UsnJrnl:$J` 可从**磁盘镜像离线**提取并解析，与在线读取逐条一致（22/22、字段零差异）； 取 ADS 必须用 `inode-attrtype-attrid` 三… | Win10 18363 造卷 + sleuthkit 4.14.0 · 样本留存 | `field-verified-baseline.md` |
| **V-605** | **Defender 实时保护会「边取证边销毁证据」**；隔离区恢复必须「先另存、后删原件」，否则证据永久丢失（ · 同 V-603 环境） | — | `field-verified-baseline.md` |
| **V-610** | VMware 宿主日志 `vmware.log` 是 guest 蓝屏的**跨层时间基准**和**停顿自计时器**（ · 同一台靶机） | — | `field-verified-baseline.md` |
| **V-611** | `6008` 的时间是「最后一次成功落盘」，不是崩溃时刻；`41` 的 BugcheckCode 是**十进制**（ · 同上） | — | `field-verified-baseline.md` |
| **V-612** | `StorPort/Operational` 与 `Disk/Operational` 是**分析型日志、默认不采集**，且事后开不了（ · 同上） | — | `field-verified-baseline.md` |
| **V-621** | 字节差是**可加和**的：它是「还有几行没找到」的仪器；用「镜像构建差异」解释字节差，等于宣布自己没查（ · 同 V-620） | — | `field-verified-baseline.md` |
| **V-623** | 「配置 mtime 落在事件窗口 + 紧随其后的一次 loopback `shutdown` 与自动拉起」＝「改配置并重载」的指纹；能改什么可以用时间顺序**排除**（ · 同 V-620） | — | `field-verified-baseline.md` |
| **V-631** | 隐藏 flag 通常就是**正常文件的副本**：先按**属主变化**筛，再做 `diff` —— 属主比 diff 更早给出线索（ · 同 V-628） | — | `field-verified-baseline.md` |
| **V-644** | **无 BOM 的 `.ps1` 在 PS5.1 下按 ANSI 解码，中文乱码后吞掉引号边界**（ · 同上） | — | `field-verified-baseline.md` |
| **V-648** | **文件 mtime 与 `install_date` 同期时，先怀疑「镜像预置」再怀疑「时间戳伪造」**（ · 同上） | — | `field-verified-baseline.md` |
| **V-650** | 权限不足会把「没采到」伪装成「空」，必须显式标记可读性 | — | `windows-ir-automation.md` |
| **V-659** | **`rtp_enabled=false` 不能直接判「无防护」：要结合签名年龄与威胁记录** | — | `field-verified-baseline.md` |
| **V-661** | **impacket `readFile(tid, fid, max_size)` 传了 max_size 会返回空且不报错** | — | `field-verified-baseline.md` |
| **V-681** | **UserAssist「有没有时间」取决于值长度：16 B 有 FILETIME，72 B 没有 —— 订正 V-511 的适用范围** | Server 2008 R2 | `field-verified-baseline.md` |
| **V-682** | **落地工具删得掉文件，删不掉注册表：改名与删除的历史都留在 UserAssist / MUICache 里**（ · 同靶场） | — | `field-verified-baseline.md` |
| **V-689** | **RDP 成功登录只持续 2~3 秒 = 凭据验证（工具化），不是人工操作；「验证」与「动手」之间那段空档才是人工接手的判据** | — | `field-verified-baseline.md` |
| **V-690** | **`Add-MpPreference -ExclusionPath C:\` 整盘排除后，界面仍显示「实时保护开启」——判防护状态只能读排除项与实际查杀记录，不能读开关** | — | `field-verified-baseline.md` |
| **V-700** | **Windows 隐藏账户三判据：`$` 结尾名 / Subject 是机器账户（SYSTEM）/ 4720→4732 秒级连发** | Server 2019 | `field-verified-baseline.md` |
| **V-701** | **fscan ＋ frpc 的痕迹有四个固定落点，缺一个都可能得出「没有横向」的错误结论** | Windows 跳板 | `field-verified-baseline.md` |
| **V-710** | **Prefetch=0 / Amcache=0 / 防火墙日志关闭 会同时失效，形成「三盲区」；此时证据只能从「跨主机 + 应用层日志」取** | Server 2019 | `field-verified-baseline.md` |
| **V-724** | `vssadmin list shadows` 报「没有注册类」不是「没有卷影」——工具被删导致的假零（ · Win7 SP1 7601 · SOLAR-PC） | Win7 SP1 7601 · SOLAR-PC | `field-verified-baseline.md` |
| **V-725** | 启动项存在 ≠ 载荷存在；`2>nul&2\xxx.exe` 是路径解析陷阱，不是重定向（ · Win7 SP1 · SOLAR-PC） | Win7 SP1 · SOLAR-PC | `field-verified-baseline.md` |
| **V-727** | 「bind 成功」≠「有权限调用」；管理员组 ≠ 远程能做管理员的事（ · Win7 SP1 · UAC 远程过滤） | Win7 SP1 · UAC 远程过滤 | `field-verified-baseline.md` |
| **V-729** | `Prefetch` 是日志被撑爆后唯一还能定位入口的时间线源 | Win7 SP1 · 发票.pdf.exe | `field-verified-baseline.md` |
| **V-730** | `.pf` 的时间戳会被维护任务触碰 —— 「文件新」≠「刚执行过」（ · Win7 SP1 · VSSVC 反例） | Win7 SP1 · VSSVC 反例 | `field-verified-baseline.md` |
| **V-746** | **取证通道优先级：换入口 > 改配置**（ · Win7 SP1 · UAC 远程过滤现场） | — | `field-verified-baseline.md` |
| **V-767** | **RDP 的「成功」有三档，1149 只等于「密码对」**（ · SITE-08） | — | `field-verified-baseline.md` |
| **V-813** | **令牌特权判据不能看"特权是否存在"，要看"谁持有"与"由谁派生"**（） | — | `field-verified-baseline.md` |
| **V-817** | **Sysmon 三个「配置回显正常但判据失效」的坑：默认 And 组合 / 字段名 / 正常 lsass 访问**（） | — | `field-verified-baseline.md` |
| **V-822** | **卸载类变更：`RestartNeeded=True` 时「卸载成功」既不是「已生效」，也不是「失败」** | — | `field-verified-baseline.md` |
| **V-823** | **UAC 提权的结构判据是 `LogonId` 变化，不是 `IntegrityLevel`** | — | `field-verified-baseline.md` |
| **V-824** | **`consent.exe` 的有无 / 存活时长 / 会话号，三个维度全不可用**（ · 同一台机四次对照） | — | `field-verified-baseline.md` |
| **V-825** | **从 session 0 做不出 UAC 提权对照：「只有 Medium」是环境所致，不是「没提权」**（） | — | `field-verified-baseline.md` |
| **V-826** | **免提示提权的铁证是派生链：MS 签名 auto-elevate 组件 → 命令解释器**（ · 全过程 409 ms） | — | `field-verified-baseline.md` |
| **V-896** | `LastRunTime` 是「调度器处理这一拍的时刻」，不是「任务启动的时刻」 | 11:40 · VM1 | `field-verified-baseline.md` |
| **V-929** | Windows 侧同一套门，但「错法」不同：`SilentlyContinue` = `2>/dev/null`；`dir` 同码而 `where.exe` 可区分；`ProcessName`… | Server 2019 17763 · PowerShell 5.1 | `field-verified-baseline.md` |
| **V-932** | `openfiles` 默认查不到本地打开文件（**rc=0 + 空**），且 `-ErrorVariable` 会被 `-ErrorAction SilentlyContinue` 一起吞掉 | Server 2019 | `field-verified-baseline.md` |
| **V-939** | 远程执行通道下 `HKCU:` 指向**不定**：写入与读取可能是两个注册表根 | VM1 · E2E | `field-verified-baseline.md` |
| **V-1081** | **远程可让 spooler 把任意 UNC 文件写进 `spool\drivers\x64\3\`，`AddPrinterDrivers=0` 不阻断** | — | `field-verified-baseline.md` |
| **V-1098** | **打印后台「纯远程一次完成」成立：加载点是 `pConfigFile`，不是 `pDataFile`** | — | `field-verified-baseline.md` |
| **V-1113** | **「配置里有这条规则」≠「它在生效」：不 apply 就不进 pf；而且不能用规则总数判有没有生效** | — | `field-verified-baseline.md` |
| **V-1125** | **「任务管理器里有 `LsaIso.exe` ⇒ 开了 Credential Guard」：四个「看起来像 CG」的东西，一个都不是 CG** | — | `field-verified-baseline.md` |
| **V-1126** | **「Pro 版绝对不可能有 Credential Guard」：许可表确实说 Pro 不支持，但「曾经开过 CG 再降级到 Pro」的机器会保留** | — | `field-verified-baseline.md` |
| **V-1127** | **「`Get-AppxPackage` 返回 0 条 / 报 `0x80070002`」：不是「没装应用」，是「当前没有用户会话」** | — | `field-verified-baseline.md` |
| **V-1129** | **「`C:\Program Files\WindowsApps` 没有新目录」：不能证明没装过 MSIX 应用**（ · 实装验证） | — | `field-verified-baseline.md` |
| **V-1130** | **「默认根本装不进去」：能装上 MSIX，就说明旁加载/开发者模式被人开过** | — | `field-verified-baseline.md` |
| **V-1134** | **「卸载就清干净了」是错的：卸载只清注册，文件/Prefetch/日志全留，0.5 秒就能复活** | — | `field-verified-baseline.md` |
| **V-1136** | **「八个缓解键全是 ABSENT」不能判「没做 PrintNightmare 缓解」—— 全新 Win11 26H2 也是全 ABSENT** | — | `field-verified-baseline.md` |
| **V-1230** | VSM 引导项缺 TPM ⇒ bootmgr 报 `0xc0000189`，而报错里的「blocked until reboot」是误导 | — | `field-verified-baseline.md` |
| **V-1231** | Credential Guard 的硬件门：VMware 全系拿不到，QEMU/KVM（`-cpu host`）才拿得到 | — | `field-verified-baseline.md` |
| **V-1232** | 「NVRAM 里没有 Boot 条目」≠「起不来」：Windows 的 ESP 上另有一份规范回退路径 | — | `field-verified-baseline.md` |
| **V-1279** | `.xlsm`/`.docm` 是否含宏：只看 zip 内有无 `*vbaProject.bin` 条目，不需要 Office | — | `field-verified-baseline.md` |
| **V-1280** | zip 条目名分隔符不是通用指纹：PS 5.1 出反斜杠、PS 7 出正斜杠 | — | `field-verified-baseline.md` |
| **V-1281** | LNK 里没有 Tracker 签名不能反推被清理：Win10 自造 958 B 无，Win11 自造反而有 | — | `field-verified-baseline.md` |
| **V-1282** | `MountedDevices` 的值形态可判盘符历史角色：`DMIO:ID:`=固定卷 / `\??\SCSI#CdRom…`=光驱 | — | `field-verified-baseline.md` |
| **V-1283** | 判「文件从网上下载」先读 ADS，但没有 `Zone.Identifier` 不等于不是下载的 | — | `field-verified-baseline.md` |
| **V-1284** | WPS 存盘指纹：OLE 里有 `WpsCustomData`（Writer）/ `ETExtData`（表格） | — | `field-verified-baseline.md` |
| **V-1285** | `.docx` 扩展名可以装 OLE：WPS `SaveAs2(path,16)` 产出的就是 OLE，与 `.doc` 六个 stream 完全一致 | — | `field-verified-baseline.md` |
| **V-1286** | `zipfile.is_zipfile()` 对 OLE 文件会误判为 True：`.xls` 里嵌了 OOXML 部件 | — | `field-verified-baseline.md` |
| **V-1287** | ProgID 不可信：`Word.Application` 存在、`Name` 报 `Microsoft Word`、`Version` 报 12.0，实际是 WPS | — | `field-verified-baseline.md` |
| **V-1288** | `.xlsm` 扩展名 ≠ 有宏：WPS 正常存出的 `.xlsm` 8,506 B、17 条目、无 `vbaProject.bin` | — | `field-verified-baseline.md` |
| **V-1302** | LNK 的 `TrackerDataBlock` 有无线索由生成器+OS+结构完整度决定：Win10 自造没有、Win11 自造反而有 | — | `field-verified-baseline.md` |
| **V-1303** | 「下载即留 MOTW」是错的：8 条裸 API 下载全不写 `Zone.Identifier`，无 ADS 不能推出非下载 | — | `field-verified-baseline.md` |
| **V-1360** | `.vhd` 的 `file` 输出是 `data`（不能靠 file 分诊）；`.cab` 的 `cabextract` 与 `7z` **条目数不同**；`7z` 造不出 cab | — | `field-verified-baseline.md` |
| **V-1423** | MSP 与 MSI 不能靠魔数或 file 的 Title/Revision 判型（补强 V-1414） | — | `field-verified-baseline.md` |
| **V-1562** | VMware Workstation 快照链取证：台账在 `.vmsd` **不在** `.vmx`，`vmware.log` 不记快照事件 | — | `field-verified-baseline.md` |
| **V-1703** | **`TransportRoles\agents\AntiSpam` 目录与 `HKLM\…\Transport\Agents` 注册表键不是「是否启用」判据（装了也不存在）** | — | `field-verified-baseline.md` |
| **V-1704** | **`Install/Uninstall-AntispamAgents.ps1` 在无控制台环境会卡在确认提示；`Restart-Service` 同样不返回** | — | `field-verified-baseline.md` |
| **A27** | **虚拟化宿主侧取证（VMware Workstation）**（宿主侧 8 类落点：逐机 `vmware.log`… | — | `capability-boundaries.md` |
| **A39** | **终端用户痕迹面**（JumpList / ShellBag / USB 使用记录 / 最近访问 / 浏览器历史）—— ** Windows 实测； 已补齐召回侧**（V-277~~280）… | — | `capability-boundaries.md` |
| **A42** | **Windows 端点取证实战判据（Phase 3 收官）** —— ** VM1 Windows Server 2019 DC + VM4 Windows 10 18363 独立工作站实测… | — | `capability-boundaries.md` |
| **A43** | **Windows 端点浏览器痕迹判据（Phase 3 增补 · P3b 补齐）** —— ** VM1 Windows Server 2019 DC + VM4 Windows 10 183… | — | `capability-boundaries.md` |
| **A44** | **Windows 端点 Edge 无痕模式判据缺口 + 企业策略判据 + VM1 urls=0 采样时机定位** —— **V-409 判据缺口闭环 + 新增判据缺口警示**：① **V-4… | V-410 ·   VM1 Server 2019 DC + VM4 Windows 10  | `capability-boundaries.md` |
| **A45** | **Windows 端点 Edge 判据方法论级升级 —— 判据纪律四段式 + 判据矩阵分层 + 测试前置验证纪律** —— 本轮**不是新增判据**，而是**判据纪律升级**：从 v1.65… | V-411 ·   VM1 Server 2019 DC + VM4 Windows 10  | `capability-boundaries.md` |
| **A50** | Windows 端点 IFEO 劫持判据闭环（Debugger 值注入 + 基线对比 + 清理三段式） ／ VM4 Windows 10 18363 ／ V-416 ／ | — | `capability-boundaries.md` |
| **A60** | Windows 端点用户组成员变更事件 EID-Message 映射错位实证… | — | `capability-boundaries.md` |
| **A61** | Windows 端点 4730/4731 平台缺口实证（Win10 18363 不生成 4730 添加到本地组 / 4731 从全局组移除 · 被 4732/4729 替代但 EID 错位）… | — | `capability-boundaries.md` |
| **A64** | Windows Server 2019 DC 用户/组事件完整映射… | — | `capability-boundaries.md` |
| **A65** | Windows 端点用户/组 EID-Message 映射订正 + 内置组角色盲区… | — | `capability-boundaries.md` |
| **A86** | **Windows 端点执行痕迹载体的落盘时机矩阵 + Session 0 回收站无痕根因** —— 本轮**不是新增载体，而是纠正四个高频误判**。** 落盘时机矩阵**：**Prefetc… | V-452 / V-453 ·   VM4 Windows 10 18363 · WinRM | `capability-boundaries.md` |
| **A87** | **VSS 卷影副本采集判据闭环 + 快照/实时天然时间线切分** —— ** 纠正一个高频误判**：`Get-Service VSS` 显示 VSS=Stopped, swprv=Stop… | V-454 ·   VM4 Windows 10 18363 + Kali | `capability-boundaries.md` |
| **A92** | **BitLocker 卷判据（VHD 样本法 · 不触碰系统盘）+ Kali 独立互证**：`diskpart create vdisk` 造 500 MB VHD → Enable-Bi… | — | `capability-boundaries.md` |
| **A94** | **hiberfil 正向验证 = 环境阻塞（VMware guest 无 ACPI S4）**：`powercfg /h on` → **rc=1**「**系统固件不支持休眠**」；pow… | — | `capability-boundaries.md` |
| **A96** | **Edge 127+ `v20`(App-Bound Encryption) Cookie 的离线全解链**： **ABE = 双层 DPAPI** —— app_bound_encryp… | — | `capability-boundaries.md` |
| **A115** | **Windows 缩略图缓存（Thumbcache）判据链 + 活体采集「文件锁」缺口**：`thumbcache_*.db`（**`CMMM` 头 + 条目偏移表**）； **真落盘路径… | — | `capability-boundaries.md` |
| **A125** | **受控崩溃（免落盘二进制）**：`RtlAdjustPrivilege(19)`+`NtRaiseHardError(0xC0000005,Response=6)` ·  崩溃后 **VM… | — | `capability-boundaries.md` |
| **A133** | **Windows：句柄枚举的「0 命中」是**权限不足导致的假阴性**** —— NtQuerySystemInformation… | — | `capability-boundaries.md` |
| **A134** | **Windows：共享模式兼容性会让「独占打开失败」冒充「文件被占用」（V-501 · API 语义级判据）** —— CreateFileW… | — | `capability-boundaries.md` |
| **A139** | **UserAssist GUI 程序使用痕迹面** ——  **补上本包最大结构性空白**。**① 证据源**：`HKCU\…\UserAssist\<GUID>\Count`，实测 **9… | 使用侧开张 ·   VM4 Windows 10 18363 | `capability-boundaries.md` |
| **A140** | **lsass 内存面：可读性判据与两个假信号** ——  **补本包最高频凭据面**。**① 两个假信号**： **`GetLastError` 在成功路径上是残留值** —— 实测 Op… | VM4 Windows 10 18362 | `capability-boundaries.md` |
| **A141** | **内存转储格式与工具链三态** —— **① 格式先看签名**：`MEMORY.DMP`（**8,589,315,743 B**）与 `C:\Windows\Minidump\*.dmp`… | — | `capability-boundaries.md` |
| **A143** | **Windows 搜索索引面（`Windows.edb`）：获取链三重阻断 +「库是文件集合」这一首要事实** —— 复盘判定的两大真缺口之一… | VM4 Windows 10 18362 | `capability-boundaries.md` |
| **A145** | **Windows 搜索索引面：「结构可取证、内容不可离线检索」—— 假零的教科书案例** ——  **本表推翻 A144 的核心措辞**：**「`Gthr` 表导出为空」的真因是 esed… | — | `capability-boundaries.md` |
| **A154** | **Server 2022 LSA 保护（PPL）实测：开得起来 · 关不回去 · 留痕未证… | — | `capability-boundaries.md` |
| **A155** | **LSA 保护的真正开关在 UEFI 变量 `Kernel_Lsa_Ppl_Config`** ——  **现象**：`RunAsPPL` 置 0 → 加 `RunAsPPLBoot=0`… | — | `capability-boundaries.md` |
| **A156** | **ASR「Block credential stealing from lsass」开着也不拦（ · 同一台 2022 单 DC · PPL 已关）** ——  **前置**：RTP=Tr… | — | `capability-boundaries.md` |
| **A162** | **AppLocker 实测：策略写入不生效、事件 ID 与网传相反、AuditOnly 改不动（ · Server 2022 Datacenter 单 DC）** ——  **策略写进去不等… | Server 2022 Datacenter 单 DC | `capability-boundaries.md` |
| **A165** | **注册表落盘延迟实测：5 秒内断电改动丢失、删除同样丢、「镜像里有」也可能是删了没落盘（ · Win10 18363 · VM4）** ——  **落盘窗口 5～30 秒**：`<1 s`… | Win10 18363 · VM4 | `capability-boundaries.md` |
| **A166** | **timestomp 判据：`$SI` vs `$FN` 双时间源，`$SI.MFTChanged` 是漏网之鱼（ · Win10 18363 · VM4）** ——  **双时间源差 24… | Win10 18363 · VM4 | `capability-boundaries.md` |
| **A172** | **`Windows.edb` 离线解析：`esedbexport` 读不出≠EDB 读不出（ · 24 MiB 样本）** ——  **A/B 推翻表名假设**：esedbexport… | — | `capability-boundaries.md` |
| **A175** | **CFA 拦截留痕与允许列表（ · Win10 18363 · RTP=On）** ——  **拦截报的是「找不到文件」不是「拒绝访问」**：CFA 关写入 OK；CFA 开启后 Set… | — | `capability-boundaries.md` |
| **A179** | **Credential Guard 状态判读：先判 SKU；专业版上 `SecurityServicesRunning=0` 是「不可能启用」不是「未启用」… | Win10 Pro + 2022 DC · 收窄 WIN.CREDGUARD | `capability-boundaries.md` |
| **A192** | **`$UsnJrnl:$J` 的磁盘镜像离线提取与解析**（ · Win10 18363 造卷 + sleuthkit 4.14.0 · 样本留存）——  **离线与在线逐条一致 22/22… | Win10 18363 造卷 + sleuthkit 4.14.0 · 样本留存 | `capability-boundaries.md` |
| **A220** | **VMware 宿主 `vmware.log` 是 guest 蓝屏的跨层时间基准与停顿自计时器，且不需要 guest 凭据**（ · 同上）——  WinBSOD: Synthetic… | — | `capability-boundaries.md` |
| **A221** | **`6008` 的时间是「最后一次成功落盘」而非崩溃时刻，`41` 的 BugcheckCode 是十进制**（ · 同上）——  本例 `6008` 说 13:28:13，宿主日志说 13… | — | `capability-boundaries.md` |
| **A222** | **`StorPort/Operational` 与 `Disk/Operational` 是分析型日志、默认不采集，事后开不了**（ · 同上）——  直接读会报… | — | `capability-boundaries.md` |
| **A231** | **字节差可加和，是「还有几行没找到」的仪器**：逐项加减必须闭合到 0，残差非零即证明仍有未知改动。反证：只改两行仍差 24 B 且 sha256 不符。**「镜像构建差异」不是解释而是一个… | — | `capability-boundaries.md` |
| **A233** | **「配置 mtime 落在事件窗口 与 紧随其后 30 秒内的一次 loopback shutdown 和秒级重启」＝改配置并重载的指纹**。User requested shutdown… | — | `capability-boundaries.md` |
| **A242** | **Windows 挖矿事件「采集 → 分析 → 处置 → 闭环」全链自动化（ 实战 · Server 2022 Datacenter 真机）**：① 工具链 scripts/ir_coll… | 实战 · Server 2022 Datacenter 真机 | `capability-boundaries.md` |
| **A261** | **Windows 远程取证通道的权限画像判定**：① **「bind 成功」≠「有权限调用」** —— DCE/RPC 绑定不校验对象 ACL，只在调用时校验，`tsch` bind=OK… | Win7 SP1 · UAC 远程过滤 | `capability-boundaries.md` |
| **A262** | **远程取证取不到输出时的「剪贴板回传」通道**：① **把命令的输出经管道送入 `clip`**，内容写进远程剪贴板，RDP 的剪贴板重定向把它同步到主机，主机 Get-Clipboard… | Win7 SP1 · RDP | `capability-boundaries.md` |
| **A263** | **Windows 7 控制台的粘贴通道全线不可用，只能逐字符 SendKeys**：① **Win7 的 cmd.exe 没有 Ctrl+V**（那是 Win10 才有的行为）——发了完全没… | Win7 SP1 | `capability-boundaries.md` |
| **A264** | **模态对话框抢前台会吞掉全部按键 —— 用 `BM_CLICK` 绕开焦点**：① 现场出现「SendKeys 完全无效」，前后试了 `Ctrl+V`、`Alt+Space→编辑→粘贴 `… | Win7 SP1 | `capability-boundaries.md` |
| **A277** | **动态分析准入与恢复路径穷举：运行前先算清「跑一次会失去什么」**（ · SITE-06）：①  运行前必须先做破坏性命令扫描 —— 把 vssadmin / bcdedit / wevtu… | — | `capability-boundaries.md` |
| **A282** | **Windows 主机日志分析的取证边界：能答「从哪进来」，答不了「进来后干了什么」**（ · SITE-08 日志分析题）：① **能答**：**入口**… | — | `capability-boundaries.md` |
| **A332** | **`LastRunTime` 是「调度器处理这一拍的时刻」，不是「任务启动的时刻」；`0x800710E0` 常见含义是「错过计划」不是「执行失败」**… | v2.9.137 · V-896 | `capability-boundaries.md` |
| **A517** | **打印后台被远程投递（PrintNightmare 拷贝半侧）的取证面**：① 远程调用打印 RPC… | v2.9.193 · Win10 18363.592 | `capability-boundaries.md` |
| **A522** | **打印后台「纯远程一次完成」：加载点是 `pConfigFile`，不是 `pDataFile`**：① `pDataFile` 与 `pConfigFile` **同指 UNC** 时，*… | v2.10.1 · Win10 18363.162  V-1098 | `capability-boundaries.md` |
| **A537** | **Credential Guard 状态判读双向：四个「像 CG」都不是 CG，而「Pro 不可能有」也有例外**：①  **四个看起来像 CG 的东西，一个都不是** —— **LsaI… | v2.10.9 · Win11 26H2 Pro 只读+ 官方文档 · V-1125 ~ V | `capability-boundaries.md` |
| **A538** | **MSIX/AppX 的存在性判读：0 条可能是「没有用户会话」，四个口径四个数，装在 WindowsApps 之外**—— ① `Get-AppxPackage` 在无人登录时返回 **0… | v2.10.10 · Win10 1909  V-1127 ~ V-1130 | `capability-boundaries.md` |
| **A540** | **打印缓解状态与远程可达性的判读：缓解键全 ABSENT 说明不了什么，防火墙规则 Enabled 也不等于生效**—— ① **八个 PrintNightmare 缓解键在… | v2.10.11 · Win10 1909 + Win11 26H2 双机 V-1136 ~ | `capability-boundaries.md` |
| **A704** | **VMware Workstation 快照链取证（台账在 `.vmsd`、链看 `CID/parentCID`、`vmware.log` 不记快照）**… | — | `capability-boundaries.md` |
| **A733** | **采集面完整性与「文档↔实现」接线一致性**（v2.10.96 · `windows-eventlog-forensics.md` §10.4/§15.1 · 合成样本 + 离线一致性 +… | — | `capability-boundaries.md` |
| **A735** | **内存镜像提取流密码（ChaCha20 / Salsa20 / 24 字节 nonce 变体）密钥**… | — | `capability-boundaries.md` |

## 内存与进程

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-14** | 隐藏进程的可检出性 —— 分层结论 | — | `field-verified-baseline.md` |
| **V-16** | 内存采集在本环境的可行性 —— **前提齐备** | — | `field-verified-baseline.md` |
| **V-20** | 取证陷阱 socket 激活的"监听方"是 pid 1，不是恶意进程 | — | `field-verified-baseline.md` |
| **V-22** | 含一次自我纠错删除文件的内存残留 —— **可恢复，但通常不完整** | — | `field-verified-baseline.md` |
| **V-24** | 断网后 HIDS agent 的告警缓冲是**内存队列，不落盘**—— 断电即永久丢失 | — | `field-verified-baseline.md` |
| **V-29** | AVML 采出的 LiME 镜像在 Volatility 3 下走 **banner 匹配**路径（属正常） | — | `field-verified-baseline.md` |
| **V-31** | Volatility 3 对 Python 的硬门禁（不止是文档声明，是 import 期 raise RuntimeError） | — | `field-verified-baseline.md` |
| **V-40** | 5 字段强约束的边界 Volatility 3.2.28 ISF schema 当前允许的 metadata 键 | — | `field-verified-baseline.md` |
| **V-68** | 分环节结论 · ⚠️ 结论已被 V-73 部分推翻 aarch64 内存取证：采集与符号表可用，分析——**上游发布版不可用** | — | `field-verified-baseline.md` |
| **V-75** | 15 GiB 级大内存主机采集与分析 avml 在 16 GiB 主机端到端：63 秒 / 13.25 GiB / 850 段 / vol3 解析 284 进程 | — | `field-verified-baseline.md` |
| **V-105** | Java Agent 型内存马全链 premain/Attach 运行时注入 + 重启对照 | — | `field-verified-baseline.md` |
| **V-106** | 商业内存马工具本体的类名伪装机制类名白名单规避面（端到端复现未完成，如实分记） | — | `field-verified-baseline.md` |
| **V-112** | 商业内存马工具「真实载荷」端到端伪装类名复现 + 两条判据的胜负 | — | `field-verified-baseline.md` |
| **V-117** | 商业内存马「客户端包装态」全链（补 V-112 未测面 | — | `field-verified-baseline.md` |
| **V-231** | 降噪 A/B 的分界点必须取「当前进程」启动时刻；且必须有**反向对照** | — | `field-verified-baseline.md` |
| **V-272** | 策略改完**必须实测重建耗时**，`sleep` 不足会误判「进程未更换」 | — | `field-verified-baseline.md` |
| **V-352** | A-15 ASPX（.NET）侧 HttpModule 型内存马全链闭环（） | — | `field-verified-baseline.md` |
| **V-358** | 真阳性召回 · A-26 子项 2「跨进程维度」由推断转实测（ · T277） | — | `field-verified-baseline.md` |
| **V-486** | **VMware 快照内存的 vol3 叠层：元数据硬判据 + 符号落点 + 「半截缓存」陷阱** ——  实测 · 宿主（VMware Workstation）+ 8 GiB 客机内存 | — | `field-verified-baseline.md` |
| **V-488** | **内存镜像的「取证者污染」判据 —— 镜像不能当洁净基线** ——  实测 | — | `field-verified-baseline.md` |
| **V-513** | 内存转储的格式与工具链：三个必须先查的面 | VM4 Windows 10 18362 | `field-verified-baseline.md` |
| **V-563** | CFA 拦截后写入报的是「找不到文件」而非「拒绝访问」；允许列表按**完整进程路径**生效（ · Win10 18363 · RTP=On） | — | `field-verified-baseline.md` |
| **V-662** | **Defender 1116 的「进程名」决定这是「被利用」还是「仅扫描发现」** | — | `field-verified-baseline.md` |
| **V-676** | **停库判据是「端口监听数归零」，不是进程数** | — | `field-verified-baseline.md` |
| **V-688** | **登录源全为 `127.0.0.1` 时，日志侧无法定位入口：必须转本地进程/文件面，且不得反推外部来源** | — | `field-verified-baseline.md` |
| **V-737** | 二进制里「清单的顺序」只能从 `.data.rel.ro` **指针数组**取，`.rodata` 的物理偏移会被编译器重排 | — | `field-verified-baseline.md` |
| **V-753** | **loader 与主载荷分离的静态判据：`.text` 极小 + `.data` 极高熵 + 只有内存执行 API ⇒ 在外壳上找算法是白费**… | — | `field-verified-baseline.md` |
| **V-830** | **UAC 提权判据少一个条件就 75% 假阳性：判别器是「父进程 `IntegrityLevel` = `Medium`」**（ · Server 2019 成员机） | — | `field-verified-baseline.md` |
| **V-832** | **w3wp 派生的子进程，父字段**可能全空、也可能完整** —— 判据只认一种就是漏报** | — | `field-verified-baseline.md` |
| **V-845** | **FastCGI 进程回收**不**产生「父字段缺失」形态 —— 回收只换 GUID** | — | `field-verified-baseline.md` |
| **V-846** | **两跳归因的窗口陷阱：父进程创建事件早于窗口 ⇒ join 全断（1/5）** | — | `field-verified-baseline.md` |
| **V-907** | `DAEMON_END` 的 `pid=` 是**发起 terminate 的进程**，不是常量 1 —— 而 `kill` 是 shell 内建，不留 `EXECVE` | 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-982** | 伪造的校验值＝**上一条查询留在内存里的输出**，不是摘要 | 麒麟 V10 `.134` · openGauss 6.0.6 单机 ·  订正 V-980 | `field-verified-baseline.md` |
| **V-1026** | 环境前提 CM 是**独立子包**，`cmServerRelation` 须列全节点 ⇒ 单台装不了，**问「有没有 CM」只能看进程、不能看装了什么包** | — | `field-verified-baseline.md` |
| **V-1110** | **「设备上 ntpd 在跑 ⇒ 时间准的」：进程在跑与时钟已同步是两件事，看 `stratum` / `refid` / `reftime`** | — | `field-verified-baseline.md` |
| **V-1131** | **MSIX 应用被激活时，进程树里「谁启动了它」这一层信息是空的**（ · 同 exe 严格 A/B） | — | `field-verified-baseline.md` |
| **V-1132** | **「管理员装的 MSIX 应用就有高权限」是错的：激活路径固定给它 Medium** | — | `field-verified-baseline.md` |
| **V-1162** | **调度中心（内存桩）重启后执行器会重新注册，但重启前的回调记录不会自己回来** | — | `field-verified-baseline.md` |
| **V-1226** | 「dump 里没有凭据」的分母是「有没有人交互登录」，不是「dump 成没成功」 | — | `field-verified-baseline.md` |
| **V-1228** | 内存搜索器必须先自检：`[Array]::IndexOf` 对 148 MB 数组静默返回 0，与「搜不到证据」完全同形 | — | `field-verified-baseline.md` |
| **V-1276** | 「配置文件里没有」不等于「没配过」：命令行参数会落 shell history，环境变量不落 history 但在进程环境里 | — | `field-verified-baseline.md` |
| **V-1353** | 在 pid namespace 里跑差集型扫描器 ⇒ **自报「隐藏进程」假阳性**（把扫描器自己报成 bpf-only） | — | `field-verified-baseline.md` |
| **V-1363** | UID 0 影子账户的第二个表现面：`userdel` 报「正被进程使用」而拒绝删除，必须 `-f` | — | `field-verified-baseline.md` |
| **V-1376** | 一个沙箱在宿主侧只有 **4 个进程**（`runsc` / `runsc-gofer` / `runsc-sandbox` / `runsc-fd-parking`），**沙箱内的进程在宿主… | — | `field-verified-baseline.md` |
| **V-1428** | `lsm=...,bpf` 激活后 BPF LSM 行为面成立；判「生效」要静态 trigger + 按 id dump（补强 V-1415） | — | `field-verified-baseline.md` |
| **V-1614** | 无已知明文时内存密钥候选筛选的判据：可行性取决于明文冗余度，不取决于密钥（ · 零开机离线 · v2.10.102） | 零开机离线 · v2.10.102 | `field-verified-baseline.md` |
| **V-1634** | 运行态快照的 `revertToSnapshot` 会**连内存一起回滚**：`uptime` 倒退、`dmesg` 里的事故记录一并消失 —— 取证必须事先本地留证 | — | `field-verified-baseline.md` |
| **V-1643** | 进程被隐藏时的检测矩阵：readdir 系 **5 种全漏**，直接路径 **5 种全命中**，交叉视图 **2 种全命中** | — | `field-verified-baseline.md` |
| **V-1653** | **订正 V-1649 边界**：全局 preload 并不影响 `ss -ltn` 的 netlink 端口枚举，只抹掉 `ss -p` 的进程归属；`lsof -i` 也会漏 | — | `field-verified-baseline.md` |
| **V-1654** | 删掉 `/etc/ld.so.preload` **不等于**立刻恢复：已运行进程仍加载着库，恢复有滞后 | — | `field-verified-baseline.md` |
| **V-1655** | 库内逃生口能让**视图立刻回真值**，但库仍在进程里：`disable` 生效 ≠ 库已卸载 | — | `field-verified-baseline.md` |
| **V-1656** | 全局 preload 实验的**自锁边界**：先单进程门禁，再三层不依赖动态链接器的回滚 | — | `field-verified-baseline.md` |
| **V-1669** | **avml 内存镜像采集覆盖率严重偏斜：低 4 GiB 仅 5.1 %** ⇒「采到镜像」不等于「覆盖到模块物理页」，报结论必须带分母 | — | `field-verified-baseline.md` |
| **A117** | **WinRM 远程执行的子进程回收陷阱**：`Start-Process` 的子进程属 `wsmprovhost` 作业对象 ⇒ 随会话回收（只留一次 checkin + RST）； 修复… | — | `capability-boundaries.md` |
| **A119** | **VMware 快照内存的 vol3 叠层**：同名元数据硬判据（`vmware.py` 需 `<base>.vmsn`／`.vmss`）· 运行中 CLI 快照默认含内存… | — | `capability-boundaries.md` |
| **A121** | **内存镜像「取证者污染」判据**：镜像中残留取证者自身动作（探活进程 + 自身 WinRM 连接）⇒ 结论须先扣除、镜像不可作洁净基线 ／ 同 A120 ／ V-488 ／ | — | `capability-boundaries.md` |
| **A124** | **vol3 崩溃转储准入判据链**：`CrashDumpEnabled` 7→产物 `DumpType=6` **拒收** / 1→`5` **可解析**（ **配置值 ≠ 产物类型**）… | — | `capability-boundaries.md` |
| **A189** | **Istio 完整控制面（istiod）落位判据 + 自动 sidecar 注入机制变了**… | Istio 1.31.1 · minimal profile · kubeadm v1.37 | `capability-boundaries.md` |
| **A266** | **ELF 感染型样本的「声明清单」只能从 `.data.rel.ro` 指针数组取**：① `strings` 的输出顺序**不是**数组顺序 —— 编译器按复用/内容重排 .rodata… | — | `capability-boundaries.md` |
| **A276** | **loader 与主载荷分离：在外壳上找算法必然是白费**（ · SITE-06 · Wq12D.exe 295,936 B）：① 四条判据同时成立即判 loader —— 代码段极小… | — | `capability-boundaries.md` |
| **A343** | **`DAEMON_END` 的 `pid=` 是「发起 terminate 的进程」，不是常量 1**：`systemctl stop` 得 `pid=1`… | — | `capability-boundaries.md` |
| **A355** | **IMA 的 `measure` 策略一条 audit 记录都不产生**（`type=1800~1806` 全零），输出只进内存里的 `ascii_runtime_measurements`… | — | `capability-boundaries.md` |
| **A418** | **伪造的校验值＝上一条查询留在内存里的输出（订正 V-980 的推断）** —— 13 字段记录改 `fields=15` 后，固定形状（三列 + `json_agg`）取样连做 3 轮**… | — | `capability-boundaries.md` |
| **A557** | **凭据内存取证的两条分母 + 中间虚拟化层的 CG 硬件门与引导链**… | v2.10.19 · Win11+WSL2 嵌套 KVM / QEMU 11.1.2 / W | `capability-boundaries.md` |

## 取证工具链与元判据

| 编号 | 一句话结论 | 实测环境 | 文档 |
|---|---|---|---|
| **V-10** | 按此修正判据 `sitecustomize.py` 存在 ≠ 恶意 | — | `field-verified-baseline.md` |
| **V-12** | `ps -w H -T -p` 可用性与字段差异 | — | `field-verified-baseline.md` |
| **V-15** | 方法学修正双向比对必须同一时刻快照，且判据有方向 | — | `field-verified-baseline.md` |
| **V-26** | 自造严重错误 ISF 符号表的 JSON Schema 是**强约束** —— 自加一个字段会让整表失效 | — | `field-verified-baseline.md` |
| **V-30** | 断网下 `采集 → 解析 `端到端闭环成立（三类标记全部命中） | — | `field-verified-baseline.md` |
| **V-41** | 现场方法端到端四步法（在 RHEL 系上） | — | `field-verified-baseline.md` |
| **V-48** | 符号表落点只能对不能猜 | — | `field-verified-baseline.md` |
| **V-51** | v10 工具链端到端基线（kernel 7.0） | — | `field-verified-baseline.md` |
| **V-52** | 纪律"静默 ≠ 没有"与"先找反例" | — | `field-verified-baseline.md` |
| **V-53** | 7.0 六路载荷召回矩阵 | — | `field-verified-baseline.md` |
| **V-54** | 判读纪律 v3.2 的 0 命中**不是漏检** | — | `field-verified-baseline.md` |
| **V-63** | RECORD 完整性校验的 6 条归因规则 | — | `field-verified-baseline.md` |
| **V-64** | typosquatting 检测判据与误报基线 | — | `field-verified-baseline.md` |
| **V-86** | P2 收口表 C 三项：平台/业务日志关联 · 业务连续性 RTO·RPO · 司法可采性规范 | — | `field-verified-baseline.md` |
| **V-113** | 时间线工具链（sleuthkit免挂载管线可用 + 三条实测坑 | — | `field-verified-baseline.md` |
| **V-114** | 口令强度评估（C5 收口两维判据：哈希形态 × 口令空间 | — | `field-verified-baseline.md` |
| **V-116** | 反向失真检查机制化（元能力 | — | `field-verified-baseline.md` |
| **V-129** | 降噪的两面性：`None` 档 = 为攻击者预留盲区 | — | `field-verified-baseline.md` |
| **V-141** | 判据方向错的代价：runc 1.4.0 被判成「< 1.1.2 ⇒ 受 CVE 影响」 | — | `field-verified-baseline.md` |
| **V-142** | 判据自身缺陷台账（本批次 8 处，全部是「假 0 / 假阳性 / 方向反」 | — | `field-verified-baseline.md` |
| **V-178** | 否定结论（「0」/ `<none>` / 空）必须附三项，缺一不得上报 | — | `field-verified-baseline.md` |
| **V-186** | 「`n/a`」与「查错了对象」在报告里长得几乎一样 —— 短 cid 让 `info` 取不到 | — | `field-verified-baseline.md` |
| **V-189** | jsonpath 的 `uid` 过滤必须自证有效—— 「过滤后为空」有两种含义，不可区分 | — | `field-verified-baseline.md` |
| **V-192** | `／／ printf` 兜底会把「成功」与「失败」并进同一分支 | — | `field-verified-baseline.md` |
| **V-194** | `${x##sep}` 在 `x` 不含 `sep` 时静默返回原串且不报错⇒ 4 个真实 SA 被报成「悬空规则」 | — | `field-verified-baseline.md` |
| **V-201** | 核查脚本的阳性对照：造一个「必然不存在的对象」验证判据有区分力 | — | `field-verified-baseline.md` |
| **V-202** | 「零留痕」不限于读动作： `level: None` 且未写 `verbs` ⇒ **该身份的写操作也全程静音** | — | `field-verified-baseline.md` |
| **V-208** | 「写了 4 万条却零留痕」是**查法问题**，不是规则问题 —— 噪声源定性必须按 `(SA × verb × level)` 交叉 | — | `field-verified-baseline.md` |
| **V-220** | 采集链上三个「静默返回空」的坑叠在一起，形态完全一样、须靠阳性对照逐个排除 | — | `field-verified-baseline.md` |
| **V-223** | 验证类实验：先跑「通道自证三连」，否则会把「实验无效」读成「结论为否」 | — | `field-verified-baseline.md` |
| **V-228** | 「用已落盘记录推论被过滤记录」= 恒真的假数（三次自我纠错之一） | — | `field-verified-baseline.md` |
| **V-233** | 报「降幅 X%」前必须先证**基线纯度**，否则降幅是**假偏小** | — | `field-verified-baseline.md` |
| **V-234** | 降幅必须能拆成「该消的 + 不该动的」两个**方向相反**的量 | — | `field-verified-baseline.md` |
| **V-235** | 复核数不一致时做「**同窗对照**」，不要用推断结案 | — | `field-verified-baseline.md` |
| **V-243** | 三类假阴性形态（v1.31.73 新增，来自本轮三次踩坑） | — | `field-verified-baseline.md` |
| **V-244** | 「降噪规则自身的降噪效果为零」必须靠实测证明，且实测读集会被自家降噪污染（v1.31.74 新增） | — | `field-verified-baseline.md` |
| **V-245** | 两类「把局部当全量」的口径错：日志轮转与「资源名≠身份名」（v1.31.75 新增） | — | `field-verified-baseline.md` |
| **V-248** | 判据自身曾被真实数据证伪：合成自证 4/4 全过，真机 41/41 全判错 | — | `field-verified-baseline.md` |
| **V-256** | **重定向必须在提权内部** —— 本轮真实发生凭据回显（纪律 213 的又一次实例） | — | `field-verified-baseline.md` |
| **V-262** | 「日志产出速率」有三种测法，**两种结构性失效**（ 别给失真数字） | — | `field-verified-baseline.md` |
| **V-268** | 白名单候选的「模拟形态」必须与「可下发形态」同构，否则模拟结论无效 | — | `field-verified-baseline.md` |
| **V-271** | 「敏感面归零」可能是**窗口内恰好无访问** —— 必须先制造阳性对照 | — | `field-verified-baseline.md` |
| **V-276** | **前后对比必须同源：可比性三要件 = 同一数据源 + 同字段口径 + 覆盖时长已知** | — | `field-verified-baseline.md` |
| **V-277** | 路径拼错造成的假阴性，比数据缺失更危险——**两者输出完全一样** | — | `field-verified-baseline.md` |
| **V-283** | 幂等判据必须与待下发内容**同一粒度**，否则会静默跳过真实待办 | — | `field-verified-baseline.md` |
| **V-290** | **`efivars` 权限型假零与「命名体系差异导致检索天然返回 0」** ——  Ubuntu 26.04 / kernel 7.0.0-30 | — | `field-verified-baseline.md` |
| **V-294** | **「锚点校验通过」≠「已生效」—— 校验函数只做计数、返回 bool，调用方却以为它已改写文本** —— 回流脚本真 bug | — | `field-verified-baseline.md` |
| **V-295** | **「有条无文」：空标题小节能骗过「条数守卫」，只有「逐条量正文长度」能抓** ——  复盘 | — | `field-verified-baseline.md` |
| **V-331** | 证据残留窗口实测：**约 1 分钟量级**（既非「删除即消失」，也非「长期留存」） | — | `field-verified-baseline.md` |
| **V-342** | 判据 G在**真实业务代码库**上的误报率：**0.0103%**（3/29146），比判据 A 精确约 **340 倍** | — | `field-verified-baseline.md` |
| **V-355** | C2 beacon 双模型检测面召回实测（T271） | — | `field-verified-baseline.md` |
| **V-356** | 真阳性召回未覆盖面（A-26 四子项 · T271） | — | `field-verified-baseline.md` |
| **V-362** | 多语言 BEC 召回与真实误报率（A-19 · T280） | — | `field-verified-baseline.md` |
| **V-364** | B-4 基线覆盖率→误报曲线 + B-5 通用词污染判别 | — | `field-verified-baseline.md` |
| **V-366** | 「存在性 ≠ 可用性」五级实证阶梯 + VM1 装件三重误判 | — | `field-verified-baseline.md` |
| **V-376** | 五生态 lockfile 篡改对照：全部是「自洽校验」，不是「信任链校验」 | — | `field-verified-baseline.md` |
| **V-400** | 发布态漂移校验自动化扩容 6/7 + 反向失真扫描器升级为打包前 HARD_GATE（ · v1.61.0 元能力） | v1.61.0 元能力 | `field-verified-baseline.md` |
| **V-457** | **ESE 魔数 / `IdBlob` / `IdType` 三处判据纠错（推翻旧记）** | — | `field-verified-baseline.md` |
| **V-458** | **反向失真「交叉守卫」工具化（双源 + IDF 过滤 + 结构化 token）** ——  实测 | — | `field-verified-baseline.md` |
| **V-460** | **路径型 API 对「独占系统文件」的**假零**（判别系统文件存在性）** | — | `field-verified-baseline.md` |
| **V-501** | **共享模式兼容性会让「独占打开失败」冒充「文件被占用」** —— API 语义级判据（机制确定，可现场自证） | — | `field-verified-baseline.md` |
| **V-502** | **AD schema 类查询：四种姿势只有一种可行 —— 且每种姿势都必须带阳性对照，对照失败即结论作废** —— VM1 Server 2019 DC 实测 | — | `field-verified-baseline.md` |
| **V-509** | E01 / AFF 工具链的三个静默失败 | — | `field-verified-baseline.md` |
| **V-510** | 「工具缺失」不等于「环境不可达」——AFF4 可行性的三层排查判据 | Kali .137 | `field-verified-baseline.md` |
| **V-521** | WSL 面（四）：压力下的复制指纹 + 三个假零陷阱 | 本机 WSL2/Kali | `field-verified-baseline.md` |
| **V-547** | 5.7 无 `caching_sha2_password` —— 哈希长度可作版本归因… | Docker 28.5.2 · `mysql:5.7`→5.7.44 / mariadb: | `field-verified-baseline.md` |
| **V-618** | 清理验收用「离线预测 → 上机比对 → 往返」，且**预测算法必须先被反向证明**（ · 同 V-613 环境） | — | `field-verified-baseline.md` |
| **V-619** | 判据脚本自身的**六类假绿**：断言通过不等于事实成立（ · 同一轮内全部踩到） | — | `field-verified-baseline.md` |
| **V-632** | 环境自带「判分器」是最强的判据仪器，但 oracle 只能**验证**假设、不能**生成**假设（ · 同 V-628） | — | `field-verified-baseline.md` |
| **V-633** | 「索引自指」是最隐蔽的假接线形态：37% 的无 L2 条目只在**目录索引行**里被枚举，读者顺着索引查到的是结论库本身（ 全包复查） | — | `field-verified-baseline.md` |
| **V-634** | 三态分诊工具的分数是「线索密度」不是「风险等级」：**同一条事实会被 5 条证据重复计分（+48）**，且**封顶 100 摧毁区分度**… | LinIR v0.2.0 · 128 CentOS 7.9 / 136 Ubuntu 26. | `field-verified-baseline.md` |
| **V-635** | `rootkit_suspected` 是**纯数量阈值**，权重 100% 来自**发行版打包基线**，且真正超阈的字段**不进证据详情** ⇒ 该标志一律不采信 | LinIR v0.2.0 · 源码 internal/integrity/checker. | `field-verified-baseline.md` |
| **V-637** | 分诊报告里**三个字段的语义与读者直觉相反**：`YARA Hits: 0` = 没规则可打、`confidence` = 采集置信度、`severity` 与分值解耦 | LinIR v0.2.0 · 源码 + | `field-verified-baseline.md` |
| **V-639** | 「零回溯文档」的真实危害不是「少写了编号」，而是 **L2 里挂着「待实测」的条目从不回读 L1**：同一批工作早已在结论库闭环，现场文档却长期停在「未能实测」（ · 全包复查 · 双实证） | — | `field-verified-baseline.md` |
| **V-640** | **零回溯告警可以被「一句说明」当场消掉** —— 在文档里补「详见 V-xxx」即改变度量结果；而「引用他篇判据」根本≠「本篇接线」… | — | `field-verified-baseline.md` |
| **V-645** | **外部命令 stdout 编码随控制台代码页变，不能直接写进证据** | — | `field-verified-baseline.md` |
| **V-651** | **大文件跳过哈希会恰好漏掉最关键的入口证据**（ · 同上） | — | `field-verified-baseline.md` |
| **V-660** | **应急工具自身会杀软误报：关键词表必须"去特征"，IOC 必须外置** | Win11 + 火绒 | `windows-ir-automation.md` |
| **V-667** | **攻击链图必须四要素齐全，否则是「示意图」不是「溯源图」**（ · 两次实战后总结） | — | `field-verified-baseline.md` |
| **V-670** | **入口未定位 = 未闭环：报告必须回答「从哪进来、靠什么进来」**（ · 伙伴明确要求） | — | `field-verified-baseline.md` |
| **V-675** | **「能连上」≠「口令正确」：免认证下任何口令都能连，认证结论必须靠哈希比对** | — | `field-verified-baseline.md` |
| **V-680** | **文件时间戳伪造分两档质量：只克隆 Created 是低质量；两个时间都改才是难判的**（ · 同靶场） | — | `field-verified-baseline.md` |
| **V-685** | **无主机痕迹的指标必须标「来源等级」：外部给定 ≠ 取证确认**（ · 同靶场 · 五项问答场景） | — | `field-verified-baseline.md` |
| **V-692** | **落到分析机上的样本会被本机杀软秒删，且无声无息 —— 取证副本必须「落盘即哈希 ＋ 改名存放」，或干脆不落盘** | — | `field-verified-baseline.md` |
| **V-696** | **多机事件必须先建「横向账本」再写报告：每台机只回答两个问题 —— 「谁从哪来」「我去了哪」；单机视角必然漏跳板** | Windows DMZ1 ＋ Ubuntu DMZ2 双机靶场 | `field-verified-baseline.md` |
| **V-708** | **`Hidden+System` 属性的文件用 `Get-Item` 不带 `-Force` 会返回 `Length=0` —— 由此算出的哈希是「另一个文件」的，会直接推翻正确结论** | Server 2019 | `field-verified-baseline.md` |
| **V-717** | **20 条「系统时间被更改」全是时间同步 —— 判据是「主体是不是交互用户」；同时「停机 302 天」可以解释运行态证据为何全无** | Server 2019 | `field-verified-baseline.md` |
| **V-718** | **靶场/生产拓扑会变 —— 事后「探测不通」只能判「不可证」，不能判「未发生」** | — | `field-verified-baseline.md` |
| **V-719** | **跨机联动第一步不是查日志，是对齐时钟：同一张表里混时区会造出「下游早于上游」的假断裂** | — | `field-verified-baseline.md` |
| **V-720** | **验收「工具产物」时指标必须与实现同构 —— 用错度量会把正确产物判成丢失（「假失败」，是「假零」的反面）** | — | `field-verified-baseline.md` |
| **V-721** | **布局推断的可信度必须门控：`ρ` 低就弃权，「工具跑通」不等于「工具给出结论」** | — | `field-verified-baseline.md` |
| **V-722** | **守卫必须压在会崩的那一步之前 —— 放在崩溃点之后的断言等于没有，且比没有更坏** | — | `field-verified-baseline.md` |
| **V-723** | **「比坏的好」必须给出「坏的到底多差」—— 没有坏对照的「0 异常」不构成证据** | — | `field-verified-baseline.md` |
| **V-731** | 计数结论必须给出「分子/分母」，且要有「子集 < 全集」校验（ · 同一现场翻了两次） | — | `field-verified-baseline.md` |
| **V-732** | `report_gate` 只认「代码块图」，`![](x.svg)` 图片引用判「无图块」 | — | `field-verified-baseline.md` |
| **V-733** | `attack_path_diagram._wrap` 的三个缺陷：静默截断最危险（ · 修复） | — | `field-verified-baseline.md` |
| **V-736** | 「守护脚本」可以**不含任何恶意代码**：它执行的是**被感染的程序** | — | `field-verified-baseline.md` |
| **V-739** | 感染面计数必须先断「同 inode」，再走**双口径** | — | `field-verified-baseline.md` |
| **V-740** | 「分析病毒文件」类结论，要落在**病毒声明的范围**内，不能用文件系统的既成事实替换 | — | `field-verified-baseline.md` |
| **V-742** | 证据在衰减：用「机器还在不在跑」推「残留证据还剩多少」（ · 同一现场 · 近一年后仍在开机） | — | `field-verified-baseline.md` |
| **V-744** | 判据回流：报告结论必须能沿「结论 → 判据 → 能力 → 落点」走回去（ 首次落地） | — | `field-verified-baseline.md` |
| **V-751** | **工作面台账：每做完一件现场工作就登记「工作单元 → 判据号」，否则换一个模型就会重做一遍**（ · 5 台靶机跨模型复盘 · 元判据） | — | `field-verified-baseline.md` |
| **V-754** | **动态分析准入：先提取破坏性命令清单，只要有一条就不许在业务机/未快照环境运行**（ · SITE-06 · systime.exe） | — | `field-verified-baseline.md` |
| **V-756** | **「代码里有某函数」不等于「该动作发生过」：字符串 / 配置 / 实测三者必须分开表述**… | — | `field-verified-baseline.md` |
| **V-759** | **「门禁写了」≠「门禁生效」：判一个门禁是否真的在拦，只需问三句**（ · v2.9.82 · 元判据） | — | `field-verified-baseline.md` |
| **V-764** | **扫描器自证标记法：payload 里埋的"回显证明"是最硬的成败判据 —— 前提是双向抓包完整**（ · SITE-07 训练集） | — | `field-verified-baseline.md` |
| **V-771** | **爆破窗口必须「分段计数」：首条时间戳可能是无关的孤立事件，能把整条时间线带偏两小时**（ · SITE-08） | — | `field-verified-baseline.md` |
| **V-772** | **给交付物做门禁，第一问是「它量的字节是不是交付物的字节」——docx 必须量 OOXML；空分母不许退 0**（ · 医院报告（SITE-09） · 用户第三次问同类问题） | — | `field-verified-baseline.md` |
| **V-774** | **图上 ASCII 连写不得跨行劈开 —— 劈开等于改写证据数值**（ · 医院报告 图 2-1 首版） | — | `field-verified-baseline.md` |
| **V-775** | **折行宽度必须 ≤ 可用宽度；大图落位前先量剩余空间**（ · 同上） | — | `field-verified-baseline.md` |
| **V-780** | **docx 交付的四条排版铁律：`wordWrap` 反而断词、`cantSplit` 会被忽略、前缀名不能传 Clark 记法、人工分页是负优化**（ · 客户汇报报告 5 轮迭代） | — | `field-verified-baseline.md` |
| **V-781** | **巡检的分母按「交付物」定，不按「文件名里有没有『报告』」；排除项必须打印出来** | — | `field-verified-baseline.md` |
| **V-782** | **影响面必须分四层，且每层的「反证方式」不同；L1 要核对份数差**（ · SITE-09 · 医院脱库） | — | `field-verified-baseline.md` |
| **V-784** | **修复验证要成组对比：只验「堵上了」会堵掉业务，只验「还能用」等于没修**（ · SITE-09） | — | `field-verified-baseline.md` |
| **V-785** | **复盘／回灌的分母取自交付物，不取自记忆；编号表当分母必然全绿**（ · v2.9.89 复盘） | — | `field-verified-baseline.md` |
| **V-786** | **版本行里的「表 A 单号」必须被显式分支接住：退回计数反推 = 检查了错的编号** | — | `field-verified-baseline.md` |
| **V-787** | **结构损坏必须可机检：「改完回读接缝」写在记忆里照样复发，只有进脚本才算数**（ · v2.9.90） | — | `field-verified-baseline.md` |
| **V-788** | **编号与内容的对应关系必须可断言，且断言要写在条目外面**（ · v2.9.91） | — | `field-verified-baseline.md` |
| **V-789** | **生成式断言只防「漂移」，不防「原本就错」；计频口径必须与门禁同一套**（ · v2.9.92） | — | `field-verified-baseline.md` |
| **V-794** | **两台机「同时被用」是强相关，不是横向的直接证据**（ · v2.9.93） | — | `field-verified-baseline.md` |
| **V-796** | **成功回执 ≠ 生效：变更后必须回读校验**（ · v2.9.94） | — | `field-verified-baseline.md` |
| **V-797** | **凭据类变更要过三道陷阱：参数名、编码、缓存**（ · v2.9.94） | — | `field-verified-baseline.md` |
| **V-800** | **「只读全绿」不等于工具在真变更上是对的：三个当场暴露的问题**（ · v2.9.97） | — | `field-verified-baseline.md` |
| **V-801** | **上游补丁的验收只能靠「哈希对补丁条目」，版本号不作为证据**（ · v2.9.98） | — | `field-verified-baseline.md` |
| **V-803** | **变更的终态一致性：修复动作会临时打开已收的口，结束必须复位并回读**（ · v2.9.99） | — | `field-verified-baseline.md` |
| **V-804** | **交付物状态会自己漂移：状态块与台账必须双向核对**（ · v2.9.99） | — | `field-verified-baseline.md` |
| **V-805** | **终端 AV 各异 ⇒ 交付「事实清单」，不交付「白名单」；白名单条数不是 KPI**（ · v2.9.100） | — | `field-verified-baseline.md` |
| **V-806** | **分档必须真的产出多个包；L1 不能是「阉割版专家包」；校验只能有一套**（ · v2.9.101） | — | `field-verified-baseline.md` |
| **V-807** | **跨档改写必须白名单式：全局路径替换会误伤系统路径与其他项目的同名目录**（ · v2.9.102） | — | `field-verified-baseline.md` |
| **V-809** | **证据落盘目录的权限必须「在创建前」收紧：`umask` 先于 `mkdir`，已存在目录只告警不擅改**（ · v2.9.104） | — | `field-verified-baseline.md` |
| **V-814** | **改文件所有权（SeTakeOwnership）在运行时零安全事件 —— 只能靠 owner 属性与完整性基线**（） | — | `field-verified-baseline.md` |
| **V-839** | **判据里不许用「现在去问系统」得到的值 —— 依赖当前 PID 一定假零（三种场景全中）** | — | `field-verified-baseline.md` |
| **V-852** | **检索命令会污染自己的分母 —— 每个"hex 命中"里都有 1 条是你自己的 `grep`** | — | `field-verified-baseline.md` |
| **V-861** | **「基线要采多久」没有通用答案：三类依据 + 零事件上界 3/T —— 12 分钟零事件只等于「< 15 次/小时」** | — | `field-verified-baseline.md` |
| **V-862** | **「同一个块被写两遍」是补丁脚本重跑的第二形态 —— 87 项门禁无一发现，已补 `BLOCK_DUP`** | — | `field-verified-baseline.md` |
| **V-888** | IMA 的四层「看起来在保护」：接口在、`violations=0`、有条目、文件能随便改 —— **四件都不证明完整性在工作** | 11:20 · openEuler 24.03 LTS-SP4 | `field-verified-baseline.md` |
| **V-895** | 「空转基线」先查**采集器自己**会不会动手：每 10 分钟一次预热，42 个窗口没有一个真正空转 | 11:22~11:43 · VM1 Server 2019 17763 | `field-verified-baseline.md` |
| **V-927** | 「零结果」必须先过**四道门**：观测对象 / 判据自身 / 仪器覆盖 / 留痕面 —— 任一门未过，`0` 只能写「未监控」不能写「未发现」 | Server 2019 + Sysmon 15.22 / 麒麟 V10 SP3 · 双环境 | `field-verified-baseline.md` |
| **V-928** | 「找东西没找到」是另一套零结果：位置 / 名字 / 视角 / 形态四道门；`2>/dev/null` 会把「没权限」洗成「干净的空」 | 麒麟 V10 SP3 · kernel 4.19.90 | `field-verified-baseline.md` |
| **V-933** | 自证的「全 PASS」可能只是**某一条门的功劳**：被别的门顺带满足的规则，等于从没被验证 | — | `field-verified-baseline.md` |
| **V-934** | 起算点必须锚定**实际加载的那份配置**：「我写的那份」可能只是一份旧原件 | Server 2019 17763 + Sysmon 15.22 | `field-verified-baseline.md` |
| **V-936** | 交付物里的「可执行指引」必须**实跑一次**，表格产物必须按**语义**校验 | Server 2019 + Sysmon / 麒麟 V10 SP3 | `field-verified-baseline.md` |
| **V-937** | 用户只会描述**现象**时，关键词检索必然失准 —— 现象词典要单独建 | — | `field-verified-baseline.md` |
| **V-938** | 「淹没型假零」：事件总量很大时，"没看到"是**排序问题**不是"没记录" | VM1 Server 2019 + Sysmon 15.22 · E2E | `field-verified-baseline.md` |
| **V-947** | **查询侧假零**：`endTime` 取案发时刻 → 整窗 0 条，`endTime` 取 `now()` → 905 条 | — | `field-verified-baseline.md` |
| **V-953** | 校验值按记录**类型**分档：登出/会话超时/系统启停 **0/610 全无** | 麒麟 V10 `.134` · openGauss 6.0.6 单机 | `field-verified-baseline.md` |
| **V-955** | 无校验值的行可任意等长改：端口被换、会话配对断掉、全程无声 | — | `field-verified-baseline.md` |
| **V-956** | 校验值**不覆盖记录头时间戳**：改完仍是 `t`，且移出文件时间段后两个窗口都查不到 | — | `field-verified-baseline.md` |
| **V-957** | 阳性对照：`f` 是"贴标签"不是"拦截" | — | `field-verified-baseline.md` |
| **V-959** | 反向不成立：无校验值的记录改成 `fields=15` 也不会补算 | — | `field-verified-baseline.md` |
| **V-969** | 同一实例并存两种记录格式：13 字段无校验、15 字段有校验 | — | `field-verified-baseline.md` |
| **V-972** | 校验值字段的**长度前缀**才是"读多少"的依据：改 1 字节即可让该条**静默退出校验** | — | `field-verified-baseline.md` |
| **V-980** | 13 字段记录改成 15：伪造出一个"校验失败"，而内容全真 | — | `field-verified-baseline.md` |
| **V-983** | `len` 分档：**−1 字节**就让校验值失效，−68 造出空串，**+1 无害** | — | `field-verified-baseline.md` |
| **V-988** | 伪造值**结构性够不到** `sha_code`：20 个窗口 **0/20** 长成合法校验值 | — | `field-verified-baseline.md` |
| **V-990** | `len` 减 1 字节即把登录记录「降级」成「本来就没有校验值」，65 档完全等效 | 麒麟 V10 SP3 + openGauss 6.0.6 | `field-verified-baseline.md` |
| **V-1011** | 活动件 `fields` 15→13 与 15→12：**不重建**，但校验值被「降级」成 `'null'` | 麒麟 V10 SP3 + openEuler 24.03 | `field-verified-baseline.md` |
| **V-1083** | **投递落地文件的 `mtime` 与 `ctime` 都等于源文件时间 —— 时间线被整体平移** | — | `field-verified-baseline.md` |
| **V-1086** | **`Old\` 目录在不在不能当判据（清理是异步的）· 没装 Sysmon 时 EID 7 的 0 是假零** | — | `field-verified-baseline.md` |
| **V-1102** | **按事件类型过滤会 500；把 500 当「0 条」就是假零** | — | `field-verified-baseline.md` |
| **V-1106** | **「宿主层离线改 guest 磁盘 ⇒ 客机里一条日志都没有」：客户机干净 ≠ 没被改** | — | `field-verified-baseline.md` |
| **V-1107** | **「收集端一条日志都没收到 ⇒ 事件没发生」：0 条有三种成因，且都与「发生没发生」无关**（ · OPNsense 26.7… | — | `field-verified-baseline.md` |
| **V-1109** | **「改时间零留痕」是错的：`date set from A to B by …` 直接给出偏移量，但这条记录自己的时间戳就是改后时间** | — | `field-verified-baseline.md` |
| **V-1128** | **「这台机器装了多少应用」—— 四个口径四个数，报数必须带口径名** | — | `field-verified-baseline.md` |
| **V-1145** | **publisher confirm 回了 ack，也不代表消息进了队列 —— confirm 只证明 exchange 收到** | — | `field-verified-baseline.md` |
| **V-1148** | **调度平台的触发回执 `code=200` 只证明「执行器收下了任务」，不证明任务已执行完** | — | `field-verified-baseline.md` |
| **V-1149** | **调度中心 0 条结果 ≠ 任务没执行 —— 结果是异步回调送出去的，断了会落盘 `callbacklog`，恢复后还会补报** | — | `field-verified-baseline.md` |
| **V-1150** | **执行器有 `logId.log`、里面还有业务日志，也不能判任务成功 —— 失败任务写同样完整的日志** | — | `field-verified-baseline.md` |
| **V-1151** | **调度中心改了 GLUE 脚本，执行器磁盘上留着一份源码副本 `gluesource/` —— 这才是「这台机器上实际执行过什么」的物证** | — | `field-verified-baseline.md` |
| **V-1152** | **调度中心一条 `trigger_code=500` 的触发记录，不等于执行器挂了 —— 可能只是 `address_list` 还没回填** | — | `field-verified-baseline.md` |
| **V-1153** | **调度中心显示「运行中」（`handle_code=0`）时，任务可能早就执行完了 —— 只说明回调没回来** | — | `field-verified-baseline.md` |
| **V-1155** | **一次人工触发产生多条调度日志，不一定是「被人点了两次」 —— 先看失败重试配置** | — | `field-verified-baseline.md` |
| **V-1157** | **执行器本地有日志但 admin 里连这个 logId 都不存在时，等补报永远等不来** | — | `field-verified-baseline.md` |
| **V-1158** | **`gluesource` 里有源码 ≠ 脚本执行成功 —— 后缀由 `GlueTypeEnum` 定，成败由本机 `cmd` 运行时定** | — | `field-verified-baseline.md` |
| **V-1159** | **订正 V-1151 / K4：「GLUE 有源码落盘副本」只对脚本型成立，`GLUE_GROOVY` 不落盘** | — | `field-verified-baseline.md` |
| **V-1160** | **BEAN 模式 `gluesource` 不新增文件，但任务确实执行了 —— 找不到脚本源码 ≠ 没执行** | — | `field-verified-baseline.md` |
| **V-1161** | **真实网络分区下「调度中心 0 条回调」与「任务执行完」同时成立 —— 断链从应用层扩到网络层仍同族** | — | `field-verified-baseline.md` |
| **V-1164** | **双 admin 共享 DB 时「谁触发的」不可从 xxl_job_log 归因** | — | `field-verified-baseline.md` |
| **V-1166** | **两个 admin 同时在线，一次失败告警只投递一封（CAS 锁）** | — | `field-verified-baseline.md` |
| **V-1167** | **SMTP 断链时 alarm_status=3，恢复后不会补发** | — | `field-verified-baseline.md` |
| **V-1170** | **Quartz RAMJobStore 重启清零，但上一轮 marker 仍在（与真 admin 落库相反）** | — | `field-verified-baseline.md` |
| **V-1171** | **Quartz 默认零历史：没有 JobListener、没有 history 文件，0 条记录 ≠ 没跑** | — | `field-verified-baseline.md` |
| **V-1172** | **Quartz misfire 补发是一串时间戳阶梯：fireTime 与 scheduledFireTime 必须分开排** | — | `field-verified-baseline.md` |
| **V-1173** | **调度器元数据 EXECUTED 只给本实例总数，不含被跳过次数与补发来源** | — | `field-verified-baseline.md` |
| **V-1174** | **真跨主机分区下 admin handle_code=0，但另一台主机的执行器已经执行完** | — | `field-verified-baseline.md` |
| **V-1175** | **跨主机恢复后同一 logId 补报 200、日志条数不增（补报 ≠ 重跑）** | — | `field-verified-baseline.md` |
| **V-1176** | **手动录入地址时 xxl_job_registry 0 条，但执行器照常可用** | — | `field-verified-baseline.md` |
| **V-1177** | **跨主机两面本地时间差 8 小时，未归一化会把同一事件读成两次** | — | `field-verified-baseline.md` |
| **V-1227** | 「搜不到明文密码」不能当任何保护生效的证据（WDigest 默认关闭造成的反向假阴性） | — | `field-verified-baseline.md` |
| **V-1229** | 端口转发下的「端口通」是假阳性：转发器先 accept 再去连后端，后端没起也「连得上」 | — | `field-verified-baseline.md` |
| **V-1233** | classic 镜像的未同步 mirror 被提升后，消息**静默消失**，而发布侧 confirm 全成功 | — | `field-verified-baseline.md` |
| **V-1256** | MQ 实验工装：发布包全形态凭据独立复核，5 类高置信规则 0 命中；首版宽形态 61 处 FAIL 全是检查器假阳性 | — | `field-verified-baseline.md` |
| **V-1260** | MQ 实验工具链：DLQ 两轮工装假零（消费者提前退出 / HA 端口 TIME_WAIT）不能写成「环境不支持」 | — | `field-verified-baseline.md` |
| **V-1265** | MQ 实验工具链：本轮检查器自造假数据四型 + 高风险操作的最小影响面设计 | — | `field-verified-baseline.md` |
| **V-1310** | 「虚拟机不存在」是扫描目录边界造成的假零：台账声明目录 ≠ 实体全集 | — | `field-verified-baseline.md` |
| **V-1315** | 跨机集群工装假零七型：`bash -s` 吃脚本、hosts 回环别名、GET 当 PUT、JSON 截断、客户端跑错主机 | — | `field-verified-baseline.md` |
| **V-1320** | `d_reclen` 自洽校验：字节级、不需要知道 PID，且正常系统零误报（0/5629） | — | `field-verified-baseline.md` |
| **V-1321** | 「程序加载成功」可能是假成功：`arg#0 reference type('UNKNOWN ')` 只拒一半程序 | — | `field-verified-baseline.md` |
| **V-1334** | ghostscan 在干净系统上 53 个 scanner 有 9 类输出，其中 **6 类是环境常态** | — | `field-verified-baseline.md` |
| **V-1335** | 「已做却仍写未实测」是系统性漂移 ⇒ 要有机检，而且机检不能做语义判断 | — | `field-verified-baseline.md` |
| **V-1340** | 投递类实验的两个「假数据」：confirm 不读确认帧会静默丢消息；发完立刻回读会误判少发 | — | `field-verified-baseline.md` |
| **V-1342** | 「`owner_pids=∅` / ownerless」**对真后门与常规程序同时成立** ⇒ 不能当存在性判据 | — | `field-verified-baseline.md` |
| **V-1343** | 判「配置键是否合法」要**三层 + 两对照**；「被拒」不能区分「键不存在」与「写错名」 | — | `field-verified-baseline.md` |
| **V-1370** | `/etc/ld.so.preload` 指向空/无效库时只 `ignored` 不致命，但**每次 exec 都打 ERROR**，会污染整份证据；真木马则在拦截范围内 | — | `field-verified-baseline.md` |
| **V-1395** | ghostscan 输出 **跨重启不稳定**（同机复跑差 42 行）⇒ 判据只能「同一次开机内前后对比」 | — | `field-verified-baseline.md` |
| **V-1398** | 改 `sys_call_table` 在 Ubuntu 5.15 上**静默失效**：表项确实被换、但派发走 `x64_sys_call`，hook 从不被调用 | — | `field-verified-baseline.md` |
| **V-1399** | 用 `set_memory_rw` 改表项会直接 oops：`CR2` = 表项地址、`insmod` 被 SIGKILL(137)、refcnt 卡 1 | — | `field-verified-baseline.md` |
| **V-1401** | 同机对照：**kprobe 能挂上**且命中原函数 20 次 ⇒ 「改表无效」是派发路径问题，不是权限问题 | — | `field-verified-baseline.md` |
| **V-1429** | bpf_override_return 改 syscall 返回值：白名单真值在 error_injection/list（新变量） | — | `field-verified-baseline.md` |
| **V-1431** | syslog 输出模式下轮转 /var/log/syslog：新文件按需创建，logrotate 在本机会静默跳过 | — | `field-verified-baseline.md` |
| **V-1438** | 「同一份文本换种行尾就报结构错误」先怀疑转换脚本：包内 1568 处 CRCRLF 会凭空造空行 | — | `field-verified-baseline.md` |
| **V-1439** | logrotate 在父目录 775 下静默跳过时，su 指令能让轮转真正执行；skipping 有两种同词不同义 | — | `field-verified-baseline.md` |
| **V-1444** | 时间回拨取证补强：date -s 走 clock_settime(227)，adjtimex 是 159，小幅回拨不触发轮转 | — | `field-verified-baseline.md` |
| **V-1445** | seam_check 编号/重复块三态一致；孤立反引号会让列数判定误报 | — | `field-verified-baseline.md` |
| **V-1446** | 待办清单会产生「反向假零」：已完成项被重新列为待办（**补强 §五 bis**，给出四级回查） | — | `field-verified-baseline.md` |
| **V-1456** | 一次认证失败会全局开启验证码，让后续所有自动化探针返回全零（假零新形态） | — | `field-verified-baseline.md` |
| **V-1461** | 靶机重开后 DHCP 租约漂移：按台账 IP 连不上 ≠ 机器没起，租约表是独立证据源 | — | `field-verified-baseline.md` |
| **V-1474** | `LOAD_FILE` 被 `secure_file_priv` 拒绝时静默返回 NULL：rc=0、无报错、无日志 | — | `field-verified-baseline.md` |
| **V-1546** | `bufferedSize` 从 64 KB 调到 1 MB **不改变落盘粒度**；「1 MB 臂只涨 388 B」是多写者同账号并发登录互斥造成的假零 | — | `field-verified-baseline.md` |
| **V-1556** | SST 恒失败时 provider 只回一行 `failed: -1/-255`，**真因在脚本的退出码里，不在网络** | — | `field-verified-baseline.md` |
| **V-1559** | gcache 不足退化为 SST 的判别：`Prepared IST receiver` **不是** IST 的证据 | — | `field-verified-baseline.md` |
| **V-1568** | 中文 + `>` 同现即触发 CRS `941310`（`<` 不触发）：中文站点「价格>50」类筛选被 403 的误报指纹 | — | `field-verified-baseline.md` |
| **V-1569** | 官方 `903.9002-WORDPRESS-EXCLUSION-RULES` 只覆盖 wp-admin/wp-login，救不了前台搜索与评论的误报 | — | `field-verified-baseline.md` |
| **V-1590** | 二进制写进 `authorized_keys` 的杀伤不止"公钥看不清"：它让**整份取证 txt 被 grep 判为 binary**，此后所有检索静默失效（ · `<LAB_HOST>`） | — | `field-verified-baseline.md` |
| **V-1591** | 未 `export` 的变量在 `bash -c` 段体里是**空串**：`[ "" != "0" ]` 恒真 ⇒ root 运行也打「非 root」；且**自证写错位置比没自证更糟**… | — | `field-verified-baseline.md` |
| **V-1592** | "没扫到 flag" 与 "没有 flag" 是两件事：**结论口径只能写「未扫到」**；加采集点后命中 2/3 → 3/3，且 base64 前缀不能写成 `ZmxhZ3s`… | — | `field-verified-baseline.md` |
| **V-1593** | 状态块门禁的死结：不写块只 WARN、写了块必 FAIL，因为台账核对读的是**包内**台账 | — | `field-verified-baseline.md` |
| **V-1596** | 「交付前必跑」写成提示文字 = **0 调用点**：md 报告链路连 `gate_result.json` 都没有；且跳过门禁不许打印「通过 / 已留痕」 | — | `field-verified-baseline.md` |
| **V-1597** | 采集端写了 `truncated=True`，报告与门禁**都不读**：单日大音量中段丢证据后整条下游静默放行（ · 合成采集 JSON 三臂实证 + 包内五臂验收 · v2.10.95） | 合成采集 JSON 三臂实证 + 包内五臂验收 · v2.10.95 | `field-verified-baseline.md` |
| **V-1603** | 「当前进阶版」计数行漂了一版没人发现：增量对照校验器只查编号可回查，不查计数（ · v2.10.96） | v2.10.96 | `field-verified-baseline.md` |
| **V-1613** | SM-12 门禁报错口径：「安装树混版本」的一键对齐必须带方向护栏与自证（ · 离线复现 · v2.10.101） | 离线复现 · v2.10.101 | `field-verified-baseline.md` |
| **V-1617** | 跨文件公共前缀自动发现私有格式：覆盖不足不等于无冗余（阈值分母与反例）（ · 零开机离线 · v2.10.103） | 零开机离线 · v2.10.103 | `field-verified-baseline.md` |
| **V-1618** | 多解态用跨文件投票收敛：0 命中不得造胜者（分母与反例）（ · 零开机离线 · v2.10.103） | 零开机离线 · v2.10.103 | `field-verified-baseline.md` |
| **V-1624** | 远程取证取件通道：SFTP 子通道可能整体不可用，大输出会因读端提前断流而 rc=1，取回件的哈希核对不可省 | — | `field-verified-baseline.md` |
| **V-1633** | 目录死锁会让 `vmrun stop soft` 卡在 umount（超时 100 s+）：虚机恢复工具链走 `poweroff -f` + `revertToSnapshot`，与 V-15… | — | `field-verified-baseline.md` |
| **V-1651** | `ausearch --start recent ／ grep -c` 的计数会漂：滚动窗口 + **取证命令自身污染**，正解是内建过滤与阳性对照 | — | `field-verified-baseline.md` |
| **V-1664** | 观测臂是「零结果不可信」的落地形态：用**阳性对照**先证判据能命中，再开写（防假零） | — | `field-verified-baseline.md` |
| **V-1668** | **不依赖 ISF 的 `struct module` 结构盲扫可行**：布局用 `offsetof` 编译期真值自证，现场缺 dbgsym 也能开工 | — | `field-verified-baseline.md` |
| **V-1677** | **订正 V-1413：开启 nonce 后 `Produced At` 会逐次前进** —— 「实时」既看 nonce 回带、也看该字段；取证必须**同键重复**，四臂同刻时间戳相同不算证据 | — | `field-verified-baseline.md` |
| **V-1689** | **MTL 的 `RECEIVE` 行自带投递方 IP 与 HELO 名，是「谁发进来的」最快证据** | — | `field-verified-baseline.md` |
| **V-1691** | **Exchange 直读样本上七条判据 5 条可判，且正常对照不误报** | — | `field-verified-baseline.md` |
| **V-1710** | **`netsh http update sslcert` 必须带 `appid`，且 IP 形式要用 `ipport=`（否则静默不改）** | — | `field-verified-baseline.md` |
| **V-1711** | **`Search-Mailbox` 的假零：`Subject:"X"` / `Subject:X` 返回 0，裸词才命中；「搜不到」≠「没投递」** | — | `field-verified-baseline.md` |
| **V-1714** | **`Search-Mailbox -DeleteContent` 真删 679 ms，而 `-LogOnly` 300 s 未返回：演练可能比真删慢两个数量级** | — | `field-verified-baseline.md` |
| **A13** | **自动化分诊工具采信边界**（先读源码再采信、逐条开证据复核）… | — | `capability-boundaries.md` |
| **A16** | **组织面与交付面流程骨架**（定级/时限/KPI/模板/议程/闭环； **结构已演练验证，数值为参考值**）… | — | `capability-boundaries.md` |
| **A17** | **中国法定事件报送与分级**… | — | `capability-boundaries.md` |
| **A18** | **时间线重建与 ATT\&CK / Kill Chain 映射**… | — | `capability-boundaries.md` |
| **A20** | **外部资料采信纪律**（四步登记协议、危险性筛查、分形态裁决）… | — | `capability-boundaries.md` |
| **A23** | **跨组织 / 多方协同取证**（流程与接口层：授权链、证据跨组织交接、口径冲突、信息分级）… | — | `capability-boundaries.md` |
| **A24** | **可用性（DDoS）事件与入侵事件的分流判据**… | — | `capability-boundaries.md` |
| **A90** | **ESE / `IdBlob` / `IdType` 三处判据纠错（推翻旧记）**：① **ESE 魔数在 offset 4**… | — | `capability-boundaries.md` |
| **A93** | **路径型 API 对「独占系统文件」的**假零**（判别系统文件存在性）**：`Test-Path`/`GetFileAttributes` 对 `pagefile.sys`/swapfi… | — | `capability-boundaries.md` |
| **A97** | **无头（headless）Chromium 忽略 `--incognito` / `--inprivate`（无痕实验假阳性源）**：三配置… | — | `capability-boundaries.md` |
| **A135** | **AD：schema 类查询四姿势只有一种可行 + 阳性对照纪律** —— 查「DC 对象 schema 里有没有某类」时：① `ldap3` 按 objectClass=classSch… | — | `capability-boundaries.md` |
| **A149** | **WSL 面（四）：压力下复制指纹 + 三个假零陷阱** ——  **运行态副本指纹 3/3 复现**：16 MiB 覆写循环 + `sync` 持续 280 s，3 轮全部 e2fsck… | 本机 WSL2/Kali | `capability-boundaries.md` |
| **A215** | **Defender 会「边取证边销毁」：`1116` 检出到 `1117` 隔离只隔 11 秒，而触发器正是取证者自己的递归列目录；恢复顺序反了就是永久丢失**（ · 同上）——  本轮 w… | — | `capability-boundaries.md` |
| **A228** | **清理验收＝离线预测 加 上机比对 加 往返可逆**，且预测算法必须先被反向证明（能还原出发行版原件的字节）。脚本内「校验不过不覆盖」；含人工判断的动作单列为决策项，不进自动验收 ／ 同上… | — | `capability-boundaries.md` |
| **A239** | **环境自带「判分器」当 oracle 的正确用法与边界**：① 拆成可独立判定的最小单元、每轮只改一个变量 ⇒ 一次运行一位信息；② oracle 是**单比特**的，连错 N 次应判… | — | `capability-boundaries.md` |
| **A240** | **沉淀欠账的判定单位是「簇」不是「条」**：① 实测未接线分布极不均匀 —— V-201~250 档 6%、V-251~300 档 **98%**、V-401~450 档 74%、V-451… | — | `capability-boundaries.md` |
| **A241** | **非实测层文档的「零回溯」豁免机制**：① 框架 / 法规 / 登记簿 / 管理流程四类文档按设计不产生可测判据，「没有 V 编号」是**层级属性而非欠账** ⇒ 永久报红会让该指标失去信号… | — | `capability-boundaries.md` |
| **A248** | **演练/靶场痕迹分层与指标来源分级（报告诚信纪律）（ 实战 · 五项问答型靶场）**：① 判据 **V-684**… | — | `capability-boundaries.md` |
| **A249** | **跨年时间线校正 ＋ 本机回环入口定位（ 实战 · 五项问答型靶场，Win Server 2016）**：① **V-687** 跨年两段日志有**三种成因**… | 实战 · 五项问答型靶场，Win Server 2016 | `capability-boundaries.md` |
| **A255** | **跨机远程采集通道选型与时间口径（ 双机实战 · Server 2019 ＋ Server 2016 · impacket / WinRM）**：① **通道优先级 WinRM(5985)… | 双机实战 · Server 2019 ＋ Server 2016 · impacket /  | `capability-boundaries.md` |
| **A256** | **出图类产物的验收纪律：度量指标必须与产物的实际形态同构，否则会把正确产物判成丢失**：① **典型误判**：`.drawio` 里图标是 image=data:image/svg+xml… | — | `capability-boundaries.md` |
| **A257** | **客户拓扑的「读结构」能力链：布局语义推断 + 可信度门控**：① **为什么必须从布局推断**：真实生产图 **63/63 条连线 `endArrow=none`、62/63 条灰色**… | — | `capability-boundaries.md` |
| **A258** | **拓扑重路由与原样重现：正交避障 + 同源双输出**：① **连线为什么要避障**：应急报告要把攻击路径叠在客户拓扑上，**直线穿设备框**是拓扑图最常见的「看不清」，而改图的人往往以为… | — | `capability-boundaries.md` |
| **A269** | **时间维度假零：观测时点 ≠ 事件时点，所有「现状为空」都必须加时间限定词**：① 横向扩散核查得到 `net use` 无输出 · `HKCU\Network` 无子键 · net sh… | Win7 SP1 | `capability-boundaries.md` |
| **A270** | **判据回流：报告结论 ↔ 判据库的双向锚定（ · Ubuntu 24.04.3 报告首次落地）**：① 问题形态：报告里 30 条结论、包内 700+ 条判据，**两边没有任何一条线连着**… | Ubuntu 24.04.3 报告首次落地 | `capability-boundaries.md` |
| **A271** | **验收侧的两类「看起来查过」（ · 跨模型回溯盘 · 5 台靶机）**：①  **口径打架时不要二选一，去加第三个口径** —— 现场两条判据同时为真而结论相反… | — | `capability-boundaries.md` |
| **A272** | **取证动作对目标机状态的侵入性分级（ · Win7 SP1 UAC 远程过滤现场）**：①  **通道选择顺序固定为「换入口 > 只读远取 > 改配置」** —— 管理员组账号 SMB 凭据… | Win7 SP1 UAC 远程过滤现场 | `capability-boundaries.md` |
| **A274** | **工作面台账：沉淀的分母必须是「现场做过的事」而不是「已产出的编号」（ · 5 台靶机跨模型回溯盘 · 元判据）**：① 现象（用户现场指出）：先后做过 5 台靶机应急，多轮实验、换过不同模… | — | `capability-boundaries.md` |
| **A279** | **门禁存在性 ≠ 生效性：判一个门禁在不在拦，只问三句**（ · v2.9.82 · 元判据）：① 现象：`report_gate.py` 早已在包内、退码 4 = 缺图、铁律 16 明写… | v2.9.82 · 元判据 | `capability-boundaries.md` |
| **A284** | **「模板没有图注占位」≠「不需要图」：关系型内容必须出图**（ · 医院报告（SITE-09））：判据是**内容是否关系型** —— 时序（谁先谁后）/ 拓扑（谁连谁）/ 因果 / 分层，这… | — | `capability-boundaries.md` |
| **A285** | **版式类缺陷不能用「算宽度」验收，必须真渲染**（ · 同一份报告的 5 轮迭代 + SVG/PDF 双渲染复核）：① **SVG**：文字是否压框、数字是否被劈开，`viewBox` 与字… | — | `capability-boundaries.md` |
| **A287** | **交付物形态与校验边界：docx 保版式但版式不可机器验，md/图源可验但没版式**（ · 客户汇报报告）：① `.docx`（套客户模板）→ 字体 / 页边距 / 表格框线 / 页码… | — | `capability-boundaries.md` |
| **A289** | **文档结构自检的能力边界：能检结构，检不了语义**（ · v2.9.90）：① **能检** —— 表内空行（断表，且能区分「新表表头＋分隔行」这种合法排版）/ 编号倒序与重复… | v2.9.90 | `capability-boundaries.md` |
| **A290** | **「编号↔内容」断言的能力边界：断言关键词归属，不断言结论正确**（ · v2.9.91）：① **能断言** —— 「V-<n> 的正文里应当出现哪几个只属于它的词」：正文被换掉/搬走/覆… | v2.9.91 | `capability-boundaries.md` |
| **A293** | **`remediation_run.py` 的 `snapshot/diff` 只能作用于「执行器所在机器」**（ · v2.9.98）：工具用 `os.walk` 本地遍历做基线与差集 ⇒… | v2.9.98 | `capability-boundaries.md` |
| **A294** | **G-13/G-14（状态块 ↔ 台账双向核对）只对 `.md` 生效**（ · v2.9.99）：`_check_docx()` 走的是另一条分支，不调用状态块核对 ⇒ ① 正常链路… | v2.9.99 | `capability-boundaries.md` |
| **A295** | **分发准入只能证明「我们这侧」，不能替客户保证过审**（ · v2.9.100）：`av_surface_check.py` 能证明 ① 端点层代码区无远程加载/编码执行链 ② 事实清单的哈… | v2.9.100 | `capability-boundaries.md` |
| **A296** | **L1 审批档不能当「轻量版可用包」**（ · v2.9.101）：三档里的 L1 是**独立说明包**（4 份 md，通道层热度必须为 0），**不含判据库、不含模板、不含脚本**… | v2.9.101 | `capability-boundaries.md` |
| **A297** | **L2 文档档与 L3 不再逐字一致（它是 L3 的「改写版」）**（ · v2.9.102）：为让 L2 里的命令不再是死指令，生成器把「指向本包」的 `scripts/`、bin/li… | v2.9.102 | `capability-boundaries.md` |
| **A363** | **「零结果」必须先过四道门**：①**观测对象**（动作真的产生可观测对象吗 —— `touch /tmp/x` 不触发 `-w`）②**判据自身**… | — | `capability-boundaries.md` |
| **A368** | **`openfiles` 默认是假零**：未开 `maintain objects list` 全局标志时 `openfiles /query` 报 **`rc=0` + 一行 INFO**… | — | `capability-boundaries.md` |
| **A369** | **自证的「全 PASS」可能只是某一条门的功劳**：核算器四道门里，`15:36` 窗口本该被 「`container_children=15`」剔除，实际因窗口起点早于起算点被 **① 对… | — | `capability-boundaries.md` |
| **A372** | **交付物里的「可执行指引」必须实跑一次**（三查：① 脚本在**发布包内** ② **子命令/参数真实存在** ③ 路径**相对包根可达**）—— 实测反例：判据总索引头部写 python… | — | `capability-boundaries.md` |
| **A374** | **「淹没型假零」：事件量大时「没看到」是排序问题** —— 造文件删除现场后取最近 1 小时 `EID23` **124 条**，前 6 条全是 __PSScriptPolicyTest_… | — | `capability-boundaries.md` |
| **A387** | **已封口文件被改与活动文件同规则** —— 在 1 MB 封口文件里等长改 1 字节 ⇒ 该行 `f`、还原 ⇒ `t`；校验与是否封口无关，**V-944 的边界可扩到历史文件**；但仍受… | — | `capability-boundaries.md` |
| **A389** | **校验值按记录类型分档：登出/会话超时/系统启停 0/610 全无** —— 15 文件/7,628 条按 `fields` 统计：`fields=13`… | — | `capability-boundaries.md` |
| **A391** | **无校验值的行可任意等长改：换端口、断会话配对、全程无声** —— `user_logout` 的 `remote_port` `45984`→`45999`（等长 5 B、文件总长不变）⇒… | — | `capability-boundaries.md` |
| **A392** | **校验值不覆盖记录头时间戳：改完仍 `t`，移出文件时间段后两个窗口都查不到** —— 只改 8 字节 `ts`（`+1 s`）⇒ `verify_result` 仍 **`true`**… | — | `capability-boundaries.md` |
| **A395** | **反向不补算：无校验值的记录改成 `fields=15` 也不会被校验** —— `user_logout`（`fields=13`、`sha_code='null'`）改成 15 后，同窗… | — | `capability-boundaries.md` |
| **A408** | **校验值字段的长度前缀是「读多少」的依据：改 1 字节即静默退出校验** —— 前缀在记录尾部倒数第 69 字节起 4 字节（`41 00 00 00`，小端 65）。实测：**64** ⇒… | — | `capability-boundaries.md` |
| **A412** | **分界线是"解析是否失败"，不是"改大还是改小"（订正 v2.9.159）** —— 15=正常；**13** 少读 2 字段（校验值消失、其余列对）；**12** 少读 3 字段… | — | `capability-boundaries.md` |
| **A424** | **伪造值结构性够不到 `sha_code`：20 个窗口 0/20 长成合法校验值** —— 前序窗口每次扩 1 分钟共 20 个（前序 JSON 4,180→36,175 B），坏记录固定… | — | `capability-boundaries.md` |
| **A432** | **同一个 `len −68`，两种记录格式后果完全不同** —— 15 字段 `login_success`（`len=284`）减 68 ⇒ **该条还在、校验值变空串**；13 字段 … | — | `capability-boundaries.md` |
| **A447** | **活动件 `fields` 15→13 / 15→12：不重建，但校验值被「降级」成 `'null'`** —— 把全部 15 字段记录（108/116 条）一次改小：**文件大小不变、窗口… | — | `capability-boundaries.md` |
| **A526** | **按事件类型过滤会 500，把 500 当「0 条」就是假零**：`?type=CONSENT` / `DEVICE_CODE` / `DEVICE_CODE_ERROR` / CONSE… | v2.10.2 · Keycloak 26.8.1  V-1102 | `capability-boundaries.md` |
| **A531** | **「收集端 0 条」的三种成因排查：外送配置 / 级别过滤 / 设施无落地**：**A521「日志链归属」的相邻补洞** —— A521 解决… | v2.10.4 · OPNsense 26.7 + syslog-ng 4.12  V-11 | `capability-boundaries.md` |
| **A532** | **设备时钟偏移与时间轴取证：换算 UTC 才能分清「时区」与「真偏移」**：**A521「日志链归属」与 A531「收集端 0 条」的相邻补洞** —— 前两条解决… | v2.10.5 · OPNsense 26.7  V-1108 ~ V-1111 | `capability-boundaries.md` |
| **A534** | **出向 NAT 的五元组归因：外发侧那一半对内网没有任何区分力**：**A521「日志链归属」/ A531「收集端 0 条」/ A533「配置变更留痕」的相邻补洞** —— 前三条解决… | v2.10.6 · OPNsense 26.7  V-1116 ~ V-1119 | `capability-boundaries.md` |
| **A545** | **定时任务平台的「有记录」与「没记录」都会骗人：触发回执、执行器日志、调度中心结果是三条独立的链**—— ① **`/run` 回执 `code=200` 只证明执行器收下任务**：实测回执… | v2.10.13 · XXL-JOB 2.4.0 frameless 执行器 / Ubunt | `capability-boundaries.md` |
| **A547** | **GLUE 家族与真实断链形态：源码落盘 ≠ 执行成功，两面记录可以同时为真**—— ① **真实枚举里没有 `GLUE_JAVA`**：`BEAN` / `GLUE_GROOVY`… | v2.10.14 · XXL-JOB 2.4.0 执行器 / Ubuntu 22.04.5  | `capability-boundaries.md` |
| **A549** | **其它调度平台 Quartz 2.3.2（RAMJobStore）：重启清零、默认零历史、misfire 是时间戳阶梯**—— ① 重启后 `JOBS_AFTER=0` / EXECUTE… | v2.10.15 · Ubuntu 22.04.5 / Java 11  V-1170 ~  | `capability-boundaries.md` |
| **A566** | **P2 · 三节点跨主机 MQ、2v1 机架分区与台账边界订正**（ · v2.10.28 · 伙伴授权选机并补开 VM2）—— ①  **「VM2 不存在」是扫描目录边界造成的假零**，实… | v2.10.28 · 伙伴授权选机并补开 VM2 | `capability-boundaries.md` |
| **A569** | **P5 补测线 · M8 同步调参 / PSL 时效与 private 段 / 投递假数据 / 声明过期硬门禁**… | v2.10.31 · RabbitMQ 3.9.27 三节点 + tldextract 5. | `capability-boundaries.md` |
| **A570** | **P5 补测线 · 扫描器召回三臂实测 / ownerless 判词 / 配置键三层取证**… | v2.10.32 · VM3 Ubuntu 22.04.5 / 5.15.0-202 + g | `capability-boundaries.md` |
| **A586** | **P1 批次 · 行为面 / 稳定形态 / 配置面补强与四条结论订正**… | v2.10.47 · VM3 / VM5 Ubuntu 22.04 · WS2019 · V | `capability-boundaries.md` |
| **A587** | **P2 批次 · 三条证据已落盘的判据（补强 / 订正 / 新变量）+ C5 边界口径订正**… | v2.10.48 · 证据源自 11-09 实验文档、零实验成本 · V-1420~V-14 | `capability-boundaries.md` |
| **A589** | **P3 批次 · BPF 行为面：LSM 拦截与 override 白名单**… | v2.10.50 · VM3 Ubuntu 22.04 / 5.15.0-202 · 证据源 | `capability-boundaries.md` |
| **A592** | **P3 批次（四）· 行尾双 CR 与结构假零判别**（ · v2.10.53 · 纯本机零靶机 · 证据源自维护侧 11-09 行尾诊断实验）： V-1438 推翻 v2.10.51 记的… | v2.10.53 · 纯本机零靶机 · 证据源自维护侧 11-09 行尾诊断实验 | `capability-boundaries.md` |
| **A595** | **P5 收尾 · 复盘反向假零与查重四级回查**（ · v2.10.56 · 纯本机文档复核）： V-1446 —— 阶段性复盘 / 待办清单会把**已闭环**条目重新列为待办；根因是清单只… | v2.10.56 · 纯本机文档复核 | `capability-boundaries.md` |
| **A602** | **P6 续 2 · 验证码假零**（v2.10.60）： V-1456 —— 失败臂排在最前会全局开启验证码，后续登录全被 `captchaError` 挡住造成四臂全零；失败臂放最后 +… | — | `capability-boundaries.md` |
| **A620** | **`LOAD_FILE` 被白名单拒绝时静默返回 NULL**（v2.10.63 · §49 提权面）：V-1474 —— `rc=0`、无报错文本、`error.log` 无新增；sec… | — | `capability-boundaries.md` |
| **A688** | **`bufferedSize` 64 KB→1 MB 不改变落盘粒度；「1 MB 档只涨 388 B」是并发登录互斥的假零**（v2.10.74 · §七十五）： V-1546 —— 单写者… | — | `capability-boundaries.md` |
| **A701** | **gcache 不足退化为 SST 的判别（`Prepared IST receiver` 不算 IST 证据）**（v2.10.78 · §49.29）： V-1559 —— 判 IST… | — | `capability-boundaries.md` |

