# 身份侧钓鱼取证：OAuth 授权码 / 同意型 / 设备码

> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。

> 适用：怀疑「账号没被破解但被人用了」——登录成功、MFA 也过、主机侧干净。
> 实测环境：Keycloak **26.8.1**（jar / `start-dev` / H2）· Ubuntu 22.04.5 · 2026-11-05。
> ★ 本文件只对 **Keycloak 26.8.1** 负实证责任，其它 IdP 的字段与开关**名字都不一样**，不得外推。

## 一、为什么单独立一篇

三种 OAuth 钓鱼的共同点：**认证是真的、密码是对的、MFA 也过了**。
主机侧（EDR/Sysmon/文件）什么都没有，唯一可能留下痕迹的是 IdP —— 而 IdP 的几个关键面**默认是关的**。

所以本文件的第一条不是「怎么查」，而是「**先确认有没有在记**」。

## 二、观测面：七个开关决定「你能不能查到」

| 配置项（Keycloak Admin REST `/admin/realms/{realm}`） | 新建 realm 实测默认值 | 不打开的后果 |
|:--|:--|:--|
| `eventsEnabled` | **`False`** | 用户事件一条不记 |
| `adminEventsEnabled` | **`False`** | 改 client / 改 `redirectUris` / 建用户 全部无记录 |
| `adminEventsDetailsEnabled` | `False` | 管理事件只有操作类型，无明细 |
| `eventsExpiration` | `None` | 不主动过期；**一旦客户设了值，事件会被定时清掉** |
| `enabledEventTypes` | 含 `DEVICE_CODE` 等 | ★ 这里能勾选 ≠ 查询接口认得 |
| `eventsListeners` | `['jboss-logging']` | 默认只进库与本地日志，**不外送** |
| `eventsEnabled` 的检索窗口 | — | 早于保留期的事件查不到，**与「没发生」不可区分** |

三条实测：

1. **新建 realm 的 `eventsEnabled` 与 `adminEventsEnabled` 都是 `False`**（建 `probe` realm 后读回验证）。
   ⇒ 客户说「我们查过登录日志，没问题」，先问这两个开关。
2. **按类型过滤会 500**：`GET /admin/realms/{realm}/events?type=CONSENT`（及 `DEVICE_CODE`、`DEVICE_CODE_ERROR`、`CONSENT_DENIED`）
   直接 **HTTP 500**，服务端日志为
   `java.lang.IllegalArgumentException: No enum constant org.keycloak.events.EventType.CONSENT`。
   ⇒ **把 500 当成「0 条」就是把「有」写成「无」**。正解：全量拉取后在本地过滤。
3. **保留期实测**：`eventsExpiration=60` 的 realm 里造 3 条 `LOGIN_ERROR`，70 秒后只剩 1 条。
   ⇒ 「查不到」有一条常见解释是**过期清理**，不是没发生。

## 三、三种手法的取证特征对照

| 手法 | IdP 侧到底留下什么 | 最容易漏的地方 |
|:--|:--|:--|
| **仿冒登录页** | 投递阶段**零事件**；只有攻击者事后拿偷来的凭据登录的那次 `LOGIN`（源 IP 是攻击者） | 凭据被钓走这件事**本身不可见**；能查到的只是"第二次登录" |
| **同意型（illicit consent）** | `LOGIN` 的 `details.consent = "consent_granted"`；之后 `REFRESH_TOKEN` 来自攻击者 IP | **没有独立的 `CONSENT` 事件**；按 `type=CONSENT` 查会 500 |
| **设备码（device code）** | **只有受害者一次 `LOGIN`**（IP 是受害者自己的）；换令牌那一步**零事件** | 攻击者 IP **只在后续 `REFRESH_TOKEN` 才出现**；拿一次就用则完全无痕 |

设备码的对照实验（同一 realm、同一版本）：

| 流程 | `CODE_TO_TOKEN` |
|:--|:--|
| 授权码（`webapp` / `evilapp`） | **3 条**（有记录） |
| 设备码（`devtool`，跑 4 轮、含 TOTP） | **0 条** |

⇒ 这个不对称是可复现的：**设备码换令牌不进事件表**。

设备码流程里受害者的真实路径（供比对，不是凭猜测）：

```
GET /realms/<realm>/device?user_code=XXXX   -> 302 到登录页
（POST /realms/<realm>/device 不带 client_id 会直接 401，这是错误入口，别照着抓）
密码 -> OTP -> required-action -> /device/status（"可以关闭窗口"）
```

## 四、五条判据（正文见 `field-verified-baseline.md`）

| 编号 | 一句话 |
|:--|:--|
| **V-1101** | 设备码换令牌**零事件**，只有受害者一次正常登录；攻击者 IP 只出现在后续 `REFRESH_TOKEN` |
| **V-1102** | `?type=CONSENT/DEVICE_CODE` 直接 500（`No enum constant`）；把 500 当 0 条＝假零，同意动作在 `LOGIN.details.consent` |
| **V-1103** | 新建 realm `eventsEnabled`/`adminEventsEnabled` **默认都是 False**；「0 条」最常见原因是没开 |
| **V-1104** | 管理事件即使打开也**不记来源 IP**（实测 `ipAddress=None`）⇒ 改 `redirectUris` 只能靠配置基线 diff |
| **V-1105** | **改密码踢不掉已签发的 refresh token**；`POST /admin/realms/{realm}/users/{id}/logout` 才 `invalid_grant` |

对应的能力行（能力总表）：**A525**（设备码换令牌零事件）· **A526**（按类型过滤 500＝假零）·
**A527**（IdP 事件与保留期默认关）· **A528**（管理事件默认关且无来源 IP）· **A529**（改密码不撤令牌）。

## 五、处置：三件事，少一件都不算完

| 动作 | 端点（Keycloak 26.8） | 实测效果 |
|:--|:--|:--|
| 注销会话 | `POST /admin/realms/{realm}/users/{id}/logout` | 会话 1→0，refresh → **400 `invalid_grant`** |
| 撤销用户授权（consent） | 删/改该 client 的 consent，或直接禁用 client | 阻断下次授权；**已签发的令牌仍需上面那步** |
| 禁用可疑 client | `PUT /admin/realms/{realm}/clients/{cid}` `enabled=false` | 阻断后续刷新 |

★ **`reset-password` 不算处置**：实测会话数 1→1、refresh 仍 200。
★ `DELETE /admin/realms/{realm}/users/{id}/sessions` 在 **26.8 返回 404**（端点已改），
拿 404 当「已注销」会误判处置成功。

## 六、边界（不许外推）

- 只测 **Keycloak 26.8.1**。Entra ID / Okta / 飞书 / 钉钉的事件名与字段完全不同；
  「设备码无事件」在别的 IdP 上**未验证**。
- 只用 `start-dev` + H2。生产多为集群 + 外部库，事件写入路径与时序可能不同（尤其异步 listener）。
- 未测：`eventsListeners` 加 syslog/文件时的落盘延迟与丢失；未测 SAML。
- 未测：条件访问 / 风险策略（Keycloak 无等价物）⇒「风控能不能拦住」不在本节结论内。
- MFA 只测 TOTP；FIDO2/WebAuthn 未测（预期相同，但**未验证**）。
- 「仿冒页投递阶段零事件」是**必然结论**（请求根本没到 IdP），不是实测偏差。
