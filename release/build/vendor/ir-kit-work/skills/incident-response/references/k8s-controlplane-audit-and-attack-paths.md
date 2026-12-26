> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# K8s 控制面审计与攻击路径取证

> 依据：2026-10-02 隔离实验集群实测（kubeadm **v1.37.1** / containerd **2.2.2** / Calico **v3.33.0**，1 control-plane + 2 worker）。
> 本文**只写防守侧判据**：能看到什么、看不到什么、看不到时去哪找。

---

## 零、一句话结论

**apiserver 审计日志是「API 面」的一等证据源，但它只覆盖 API 面。**
实测把一条完整链路走通后发现：**从 Web 入口到攻击者拿到宿主高权凭据的全过程，在审计日志里没有任何痕迹**；
直到攻击者**开始使用**凭据，审计才开始有记录。
⇒ **只看审计日志会漏掉整条前链；只看宿主会看不懂"拿到凭据后干了什么"。**

---

## 一、硬前提：先确认审计真的开着（等价于 AD 侧的"审计是前提"）

| 检查项 | 方法 | 判据 |
|---|---|---|
| 策略挂载 | apiserver Pod 的 `spec.containers[0].command` 含 `--audit-policy-file` | 无此项 ⇒ **默认不审计** |
| 落盘路径 | 同上含 `--audit-log-path` | — |
| 轮转 | `--audit-log-maxage` / `-maxbackup` / `-maxsize` | 判"日志被删"必须结合这三项 |
| **策略内容** | `/etc/kubernetes/audit-policy.yaml` 的 `rules[].level` | ★ **`level: None` 的规则匹配到的请求完全不记录** |

★ **`level: None` 会制造"完全不可见"**：实测某命名空间被设为 `None` 后，**该 ns 内 12 个写/读动作全部执行成功，审计事件数 = 0**。
⇒ 报「没有日志」前，**必须先看策略里该对象是否落在 `None` 档**——这与"没发生"是两回事。

---

## 二、审计策略四档：配错档位会丢什么（实测对照）

### 2.1 实验设计（唯一变量）

在同一份策略里**同时**用两个维度分档，保证"同一身份、同名对象、同一动作组，唯一变量 = 档位"：

| 维度 | 分档方式 | 覆盖 |
|---|---|---|
| `namespaces` | 四个 ns 各配一档 | namespaced 资源 |
| `users` | 四个 ServiceAccount 各配一档 | ★ cluster-scoped 资源（`namespaces` 字段匹配不到，必须靠 user 维度） |

### 2.2 实测结果

**命名空间维度**（12 个动作 × 4 个同名对象，四个 ns 各跑一遍）：

| 档位 | 事件数 | 级别分布 |
|---|---|---|
| `None` | **0** | `{}` |
| `Metadata` | 92 | `{Metadata: 92}` |
| `Request` | 92 | `{Request: 92}` |
| `RequestResponse` | 92 | `{RequestResponse: 92}` |

★ **0 与 92 的分野、且后三者事件数完全相等** ⇒ 动作确实都执行了（资源清点另证），**档位只改变"记什么、记多细"，不改变"记不记"**。

**user 维度**（cluster-scoped：namespace / clusterrole / clusterrolebinding / node）：

| 档位 | requestObject | responseObject |
|---|---|---|
| `None` | **零事件（完全未出现）** | — |
| `Metadata` | 无 | 无 |
| `Request` | **有** | 无 |
| `RequestResponse` | **有** | **有** |

### 2.3 各档"丢什么"（用于评估现有策略够不够）

| 档位 | 记录 | 丢失 |
|---|---|---|
| `None` | 无 | **全部**（连"发生过"都不知道） |
| `Metadata` | 人 / 时 / 对象（ns+resource+name+subresource）/ verb / 来源 IP / 结果码 / **`requestURI`** | 请求体、响应体 |
| `Request` | + 请求体 `requestObject` | 响应体 |
| `RequestResponse` | + 响应体 `responseObject` | — |

★ **`requestURI` 在任何档位（含 `Metadata`）都存在** —— 这直接决定下一条结论。

---

## 三、★ 判据可用性（本节含一条最容易配错档位的结论）

### 3.1 ★★★ `exec` 的命令在 `Metadata` 档就能拿到

实测（`Metadata` 档事件）：
```
verb = create,  resource = pods, subresource = exec
requestURI = /api/v1/namespaces/<ns>/pods/<pod>/exec?command=sh&command=-c&command=<...>
```

**机理**：`kubectl exec` 把命令放在 **URL query string**，不在请求体 ⇒ **`requestURI` 在 `Metadata` 档即被记录**。

⇒ **把审计档位从 `RequestResponse` 降到 `Metadata`，不会丢失 `exec` 的命令**；
升高档位**换不来** `exec` 的额外信息，只换来体积与敏感度。

⚠️ 常见误解：以为 `exec` 命令来自请求体（`requestObject`）—— **实测 `requestObject` 中不含命令**。

### 3.2 其它字段可用性

| 字段 | 取证价值 |
|---|---|
| `user.username` | 区分人 / SA（`system:serviceaccount:<ns>:<name>`）/ 节点（`system:node:<node>`） |
| `sourceIPs` | ★ **能分三层**（见 §四） |
| `objectRef.{namespace,resource,name,subresource}` | 对象定位；`subresource ∈ {exec,attach,portforward,status}` 是关键区分 |
| `verb` / `responseStatus.code` | 动作与成败（★ 失败也会记录，403 同样落盘） |
| `requestReceivedTimestamp` | **UTC（带 `Z`）** |
| `annotations.authorization.k8s.io/*` | 鉴权裁决（用于区分"拒绝"与"放行后失败"） |

---

## 四、★★ `sourceIPs` 的三层区分能力（实测分布）

| 来源 | 实测条数占比 | 含义 |
|---|---|---|
| 控制面节点 IP | 最多 | kubelet / controller / scheduler 自治行为 |
| `::1` | 次之 | 本机回环（节点内组件为主） |
| 工作节点 IP | 中 | 各 kubelet |
| **外部攻击机 IP** | 显著 | ★ **人肉/工具发起的操作** |
| **Pod 网段 IP** | 少量 | ★ **容器内身份（SA token）发起** |

**判据**：把 `sourceIPs` 与「节点 IP 清单 + Pod CIDR」做比对，即可把三类来源分开：
- 落在**节点 IP 清单** ⇒ 先按自治行为看
- 落在 **Pod CIDR** ⇒ ★ 是**容器内凭据**在调用（重点：哪个 SA、哪个 Pod）
- **两者都不是** ⇒ ★ 外部来源，优先关注

---

## 五、★★★ 攻击路径 × 证据源分段（本文核心）

K8s 入侵的证据**分散在四层，层与层之间不重叠**：

```
① 边界 / Web 层     → 网关、WAF、应用访问日志
② 容器运行时层      → 容器内进程（/proc）、运行时日志
③ 宿主层            → auditd、文件完整性、containerd/kubelet 日志
④ K8s API 层        → ★ apiserver 审计日志
```

**实测：一条从 Web 入口到集群被控的链路，各步落在哪一层**

| 攻击阶段 | 典型 technique | ① Web | ② 运行时 | ③ 宿主 | ④ 审计 |
|---|---|---|---|---|---|
| Web 面扫描 / 利用（public-facing app） | T1595 / T1190 | **✓ 唯一来源** | （容器内 webserver 日志） | — | **✗** |
| 容器内命令执行 | T1059 | （请求体含命令） | **✓** | — | **✗** |
| 读 Pod 内投射凭据 | T1552.007 | — | **✓** | — | **✗** |
| **容器逃逸（触达宿主）** | **T1611** | — | （容器内视角） | **✓** | **✗** |
| **窃取宿主上的集群凭据文件** | **T1552.001** | — | — | **✓** | **✗** |
| **开始使用窃得的凭据调 API** | **T1550.001** | — | — | — | **✓ 分界线** |
| 创建特权 Pod / DaemonSet / CronJob | T1610 / T1543 | — | — | — | **✓ requestObject 含完整 spec** |
| `exec` 进入容器 | T1609 | — | — | — | **✓ 命令在 `requestURI`（Metadata 档即可）** |
| Static Pod 型持久化 | T1543 | — | — | ✓ manifest 文件变更 | **✓ 以 mirror pod 形式上报**（见 §六 J6） |
| 删 events / 改 node（反取证） | T1070 | — | — | — | **✓ 含被删对象名单** |
| kubelet 10250 / etcd 2379 直读 | T1552.007 | — | — | ✓ 节点进程与连接 | **✗ 完全不经 apiserver** |

★★★ **取证含义**：上表**前五行（含一次成功的容器逃逸与宿主凭据窃取）在 ④ 是空白**。
⇒ 应急处置**必须把 ③ 宿主层与 ④ API 层拼起来**，缺哪层都还原不出完整链。

---

## 六、可落地判据（按证据源分组，★ 召回与误报成对给出）

### 6.1 审计侧（④）

| # | 判据 | 误报控制 |
|---|---|---|
| J1 | `user.username` 为**人类可读名**（非 `system:*`）**且** `sourceIPs` 不属于节点 IP / Pod CIDR | 与节点清单、Pod CIDR 做白名单比对 |
| J2 | `verb ∈ {get,list}` ∧ `resource=secrets` ∧ **批量/高频** | 排除 `system:*` 与已知控制器 SA |
| J3 | `resource=pods` ∧ `subresource ∈ {exec,attach,portforward}` | ★ **命令在 `requestURI`**；按 `user` 白名单降噪（CI/运维账号） |
| J4 | `verb=create` ∧ `resource=pods` ∧ `requestObject` 含 `privileged:true` / `hostPID:true` / `hostPath` | 与**基线**比对（部分 CNI/监控组件合法使用 hostPath） |
| J5 | `verb=create` ∧ `resource ∈ {clusterrolebindings,rolebindings}` ∧ 绑定 cluster-admin / 通配符权限 | 排除 `system:*` 前缀与集群初始化动作 |
| J6 | **`user=system:node:<node>` ∧ `verb=create` ∧ `resource=pods` ∧ `requestObject.metadata.annotations["kubernetes.io/config.mirror"]` 存在** | ★★ **必须叠加"基线之外新增"白名单** —— 见下方专述 |
| J7 | `verb=delete` ∧ `resource=events`（尤其批量） | 排除 GC/控制器的常规清理 |
| J8 | `verb=patch` ∧ `resource=nodes` | 节点打标签属运维常态 ⇒ 需内容比对 |
| J9 | ★ `user` 属于**被降噪的身份**（如平台组件 SA）**∧ 出现未被降噪的 verb** | 见 §八 |

**J6 专述（Static Pod 型持久化的真实判据）**：
- **不是零痕迹**：kubelet 会为 Static Pod 创建 **mirror pod**，该动作**由节点身份上报**，进审计
- 实测：某节点 `system:node:* create pods` 共 **25 条，全部带 `kubernetes.io/config.mirror` 注解** —— 其中 4 个是系统组件（etcd / apiserver / controller-manager / scheduler），**攻击者植入的那个与系统组件"同形"**
- ⇒ ★ **"有 mirror pod 就告警"必然误报爆炸**；正确做法是**基线比对**：只对**基线之外新增**的 mirror pod 告警
- 叠加面：`staticPodPath` 目录（默认 `/etc/kubernetes/manifests/`）的**文件完整性监控**

### 6.2 宿主 / 运行时侧（②③）—— 审计无覆盖时唯一的来源

| # | 判据 |
|---|---|
| K1 | 容器内出现**宿主机路径的读写**（宿主根被挂载进容器后访问 `<挂载点>/etc/`、`<挂载点>/proc/1/root` 等） |
| K2 | 高危配置组合：**`privileged` + `hostPID` + `hostPath: /`** —— 属配置基线偏差，可静态扫描 |
| K3 | 宿主 `/etc/kubernetes/` 下凭据文件（`admin.conf`、`pki/*`、`kubelet.conf`、`/var/lib/kubelet/pki/*`）的**访问审计** |
| K4 | `/etc/kubernetes/manifests/` 的**文件变更**（inotify / 完整性校验） |
| K5 | **Web 服务进程派生出 shell**（如 `httpd → sh → id`）—— 容器内进程树异常 |

### 6.3 边界 / Web 层（①）

| # | 判据 |
|---|---|
| W1 | 请求内容被**原样执行**（诊断类端点直接拼接执行）—— 本次靶场即此形态 |
| W2 | 单源对**诊断类端点**（`/cgi-bin/*`、`/debug`、`/actuator`、`/metrics`）的高频探测 |

---

## 七、★★ 盲区清单（应急处置必须显式声明"拿不到什么"）

| 盲区 | 实测依据 | 补法 |
|---|---|---|
| **Web 层利用本身** | 审计零记录 | Web/网关日志 + 容器内 webserver 日志 |
| **容器逃逸动作** | 审计零记录 | 宿主 auditd / 运行时事件 |
| **宿主文件窃取** | 审计零记录 | 宿主文件访问审计（监视 `/etc/kubernetes/`、`/var/lib/kubelet/`） |
| **kubelet API 直读** | 审计零记录（不经 apiserver） | kubelet journal + 节点连接日志 |
| **etcd 直读** | 审计零记录 | etcd 自身日志 + 节点连接日志 |
| **`None` 档覆盖的对象** | 实测 **0 事件**而动作确实发生 | 只能靠其它层 —— 印证 **"没有日志 ≠ 没发生"** |
| **被降噪身份的读操作** | 实测某组件 SA 的读操作**请求成功（HTTP 200）但无审计** | 降噪不得覆盖"关键身份"；或对降噪身份改配 `Metadata` 档 |

---

## 八、★★ 降噪的两面性（实测出的真问题）

为消除平台组件轮询噪声，常见做法是给组件 SA 配 `level: None`。实测核验：

| 观察 | 结果 |
|---|---|
| **已枚举**的 4 个组件 SA | 降噪 verb 命中 **0** ✓ 静音有效 |
| **未枚举**的同类 SA（同命名空间、不同组件） | 仍产生 **268 / 89 条** ⇒ ★★ **清单必须穷尽** |
| 降噪覆盖的 verb | `get/list/watch/patch/update` |
| **未被覆盖的 verb**（如 `create`） | 仍记录 |
| ★ 副作用 | **被降噪身份的读操作整类静默** —— 实测用该身份做读操作**成功返回 200 却零审计** |

**结论（两条）**：
1. **降噪清单必须按"实际出现的全部身份"穷尽**（不同组件常各自持有独立 SA），
   否则"以为降噪了"与"实际还有一片噪声"会同时成立
2. ★ **降噪 = 为攻击者预留盲区**：一旦攻击者取得同身份凭据，其读操作同样不可见
   ⇒ **关键身份不得进入降噪清单**；或降噪档位从 `None` 降为 `Metadata`（保留"谁读了什么"，只丢体积）

**核验方法**：按 `user.username` 分组统计事件数 ⇒ 若某身份**完全没有 `get/list` 记录**，
不能直接判定"它不活动"，必须先确认**它是否在降噪清单里**（否则会得出反向结论）。

---

## 九、时间口径与轮转

| 项 | 实测 |
|---|---|
| `requestReceivedTimestamp` | **UTC（`Z` 后缀）** |
| 节点本机时区 | 与本环境一致（UTC）；★ **不得外推** —— 跨平台（如 Windows 侧 +08）关联时必须换算 |
| 默认路径 | `/var/log/kubernetes/audit/audit.log` |
| 轮转 | `--audit-log-maxage=30` / `--maxbackup=10` / `--maxsize=100`（默认值，以现场为准） |
| 体积参考 | 未降噪时 **10 分钟 → 72 MB**；加降噪后同窗口约 **8.6 MB** |

★ **判「日志被删」**：不能只看文件在不在，须结合**轮转参数 + 记录连续性**（与 AD 侧 evtx 判据同构）。

---

## 十、处置顺序（基于实测依赖关系）

1. **先切断边界入口（①）** —— 该层是审计看不到的入口，只有关掉才有确定性收益
2. **再处置宿主侧凭据（③）** —— 一旦宿主上的集群凭据文件被读取，**攻击者使用的身份是"合法的"**，
   仅靠 API 层无法区分攻击者与管理员 ⇒ **必须轮换**：`admin.conf`、kubelet client 证书、SA token
3. **清理 API 层对象（④）**：特权 Pod → 后门 SA/RoleBinding → DaemonSet/CronJob → MutatingWebhook
4. ★ **Static Pod 型后门最后清、且必须查文件**：删 Pod 无效（kubelet 会重建），
   必须删 `staticPodPath` 下的 manifest 文件 ⇒ **"文件口径 ≠ 服务口径"** 在 K8s 的等价形态
5. **复核降噪清单**（§八）：确认是否被用于掩盖痕迹

---

## 十一、环境与版本敏感性（★ 不得外推的部分）

| 项 | 说明 |
|---|---|
| 实测版本 | kubeadm **v1.37.1** / containerd **2.2.2** / Calico **v3.33.0** |
| `omitStages` | 本环境为 `[RequestReceived]` ⇒ **每请求 1 条**（`ResponseComplete`）。**若不 omit，事件数会翻倍**，判据需重测 |
| 审计策略语法 | `audit.k8s.io/v1`；`level: None/Metadata/Request/RequestResponse` |
| kubelet 端口面 | 实测 **10250 open / 10255 closed**（只读端口在新版已废弃）、**10248 仅本机** |
| kubelet 授权 | 配置项为 `authentication.anonymous.enabled` 与 `authorization.mode` —— **判"是否可能未授权"就查这两个值** |
| etcd | 实测 **2379/2380 open 但强制 mTLS**（无客户端证书在 TLS 层即被拒）⇒ **端口 open ≠ 可利用** |
| 托管控制面（EKS/AKS/ACK 等） | **拿不到控制面审计与 etcd** ⇒ 本方法**不适用**（已声明不做） |
| 运行时 CVE 族 | 本文不涉及（另见逃逸专项） |

---

## 十二、本次实测中「判据自身出错」的记录（★ 用于校准怀疑顺序）

| 现象 | 我的错误 | 正确做法 |
|---|---|---|
| 某命令"未找到容器" | 依赖的工具**根本没安装**，`$(cmd \| head -1)` 返回空被判成"结果为空" | ★ **"命令不存在"与"结果为空"必须分开判**（先 `command -v`） |
| 某服务"未安装" | 查的是**拼错的服务名**（差一个字母），而注册表/目录也用了同一错误名 ⇒ **三处观测共享同一错误前提** | ★ 名字/路径的**拼写本身是判据的一部分**；多处同时"不存在"却不报错时，**先怀疑自己查错了名字** |
| 某文件"内容为空" | `wc -c < file` 在**文件不存在**时也给出 `0`，掩盖了真实失败 | 用工具自带计量（如 `curl -w '%{size_download}'`）或先确认文件存在 |
| 某路径"读不到" | 宿主上的**绝对路径符号链接**在容器挂载视图下断链（指向容器内路径） | 先 `readlink` 再按实际路径取 |
| "连不上"被判为服务不可用 | 端口 open 但 **TLS 要求客户端证书** / 或规则尚未下发（配置生效有延迟） | 区分**传输层拒绝**与**应用层拒绝**；配置类变更需**等生效后再测** |
| **`ctr` info 全表 seccomp 段为空** | 顶层键是大写 `Spec`，我写了小写 `d["spec"]` 硬取 ⇒ 恒 `None` | 大小写都取 + 逐级 `or` 兜底（V-191）；★ 全量复核 29/29 与 `grep -q '"seccomp"'` 一致 ⇒ **grep 判据是对的，别急着改旧判据** |
| **4 个真实 SA 全报「悬空规则」** | `${sa##*/}` 取斜杠后段，而 SA 标识符是**冒号分隔、没有斜杠** ⇒ bash **静默返回原串** | 用 `${sa##*:}`（V-194）；★ 凡从复合标识符取末段，先确认分隔符与串里实际出现的一致 |
| **`jsonpath` 按 `uid` 过滤返回空** | 过滤语法没生效与「对象真的不存在」在输出上**完全一样** | 先跑**阳性对照**（已知存在的 uid 必须查到）+ **阴性对照**（构造的假 uid 必须为空），再判空（V-189） |
| **`sudo tr '\0' '\n' < /proc/PID/cmdline` 读不出内容** | **重定向由调用方 shell 打开**，`sudo` 只给 `tr` 提权 ⇒ 仍以普通身份打开 root-only 文件 | `sudo sh -c "tr '\0' '\n' < /proc/$PID/cmdline"`；反向对照：不存在的 pid 报 `No such file`，证明这条路径本身有效（V-190） |
| **「后续将 SKIP」但后续仍继续跑 kubectl** | `[ -r "$KCFG" ]` 以当前身份判断，而所有 kubectl 跑在 `sudo` 子进程里（`admin.conf` 是 `600 root`） | 按 **sudo 视角**判（`SUDO test -r`）产出硬门禁；判据失效时输出**「判据无法工作」而非「不存在」** |
| 报出「命名空间 `namespaces` 不存在」这种荒谬结果 | 正则把 YAML **键名** `namespaces:` 也提取成了候选值 | 只取方括号内值 + 显式排除键名；★ 同族：用「或（OR）」兜底会把「命令失败」并进「查不到对象」分支 |
| **worker 节点上kubectl 报`localhost:8080` 连接被拒** | **`sudo` 下 `HOME=/root`**，而 worker 上 `/root/.kube/config` **根本不存在** ⇒ kubectl 回落默认 `localhost:8080`，**rc=1 且 stdout 为空** | ★ **这是 V-193 的同族新形态**：V-193 是「kubeconfig 存在但当前身份读不到」，本条是**「文件压根不存在」⇒回落默认端点**。⇒ 判据须分三态：**可读 / 存在但不可读 / 不存在**，后者必须硬门禁为「判据无法工作」 |

---

## 十三、复现入口

| 位置 | 内容 |
|---|---|
| `<维护侧实验记录>` | 集群部署脚本（`_phase1`~`_phase5`）、批次 1 实验脚本（`_p6_*`）、审计策略模板 `_audit-policy-v2.yaml` |
| `<维护侧实验记录>` | 本批完整实测记录（含四档矩阵、四条路径执行证据） |
| `_review/2026-10-02-K8s-ATTACK路径复盘.md` | 攻击路径复盘方法（证据源分段 + 判据表 + 盲区 + 处置顺序） |
| `<维护侧实验记录>` | **B4-12 控制面只读画像**完整实测记录（V-188~V-195、2×2 因子对照、etcd/PKI/审计四面、8 处判据缺陷学费） |
| `_toolkit-work/v23-stage/scripts/14-k8s-controlplane-profile.sh` | 控制面只读画像脚本（7 节；三节点实跑通过，**待并入 ir-kit**） |
---

## 十四、★★★ 控制面只读画像面（B4-12 · 2026-10-03 实测）

前面各节讲**审计面**。本节讲**控制面节点自身的落盘面与容器约束面** ——
应急时这两面决定了「控制面被拿下后能落到哪、能读到什么」。

### 14.1 ★★★ 判容器有没有 seccomp：`privileged` 会吃掉显式声明（V-188）

四格齐全的 2×2 因子对照（master）：

| 容器级 `seccompProfile` | `privileged` | OCI `Spec` 有 seccomp 段 | `Seccomp_filters` | 样本 |
|---|---|---|---|---|
| `RuntimeDefault` | `false` | **Y** | **1** | 4 |
| `RuntimeDefault` | **true** | **N** | **0** | 2 |
|（无声明）| `true` | N | 0 | 1 |
|（无声明）| `false` | N | 0 | 3 |

⇒ **前两行只差 `privileged` 一个因子**，结果从「有约束」翻成「零约束」。
⇒ **唯一权威判据 = `/proc/<pid>/status` 的 `Seccomp_filters`**（运行时投影），不是 Pod spec、不是 `/configz`。

★★ **必须逐容器判，不能按 Pod、不能按镜像** —— sandbox（pause）单列一档实测 8 个 `=1` / 3 个 `=0`；
同一 `coredns` Pod 内业务容器 `filters=0` 而其 pause 容器 `filters=1`
⇒ **「这个 Pod 有没有 seccomp」这个问法本身不成立。**

★ 判据设计铁律：**spec 侧声明 / OCI spec / 运行时投影三列各自独立取，绝不允许从任一列推另一列**
（实战踩过：把 `Seccomp_filters` 当 OCI 列报出，且取的是同 podUID 的第一个匹配 ⇒ 拿到 pause 而非目标容器）。

### 14.2 ★★ etcd 落盘面：只看 db 会漏最近变更

```
/var/lib/etcd          root:root 700     257M
  member/snap/db       16,801,792 B   ← 后端完整数据库，含全部 key 历史版本
  member/wal/*.wal     64,000,360 B ×3    ← 含尚未合并进 db 的最近写入
  member/snap/*.snap   7,144 B ×5          ← 已完成 raft 快照，时间锚点
```

★ 三类文件取证意义完全不同：**只看 db 会漏掉还在 WAL 里未合并的最近变更**。
★ `etcdctl` 在宿主机上**不存在，但这不是 etcd 不可取的证据** —— 本环境在静态 Pod 容器内。

### 14.3 ★★ PKI 私钥面：目录 755 泄漏的是文件名，不是密钥

`/etc/kubernetes/pki` = `root:root 755`，**11 个 `.key` 全部 `-rw------- root:root`（非 600 的私钥数 = 0）**。
必须把两个问题分开回答：

| 问题 | 实测 | 由什么决定 |
|---|---|---|
| 非 root 能否**列出文件名**？ | **能**（15 个条目全可见） | 目录 `755` |
| 非 root 能否**读到私钥内容**？ | **不能**（4 个抽样全拒绝） | 文件 `600` |

⇒ 目录 `755` 泄漏的是**文件名与数量**，不是密钥内容。

### 14.4 ★★ 静态 Pod 与 hostPath：hostPath 本身不是漏洞

**kubeadm 默认静态 Pod = 4 个**（`etcd` / `kube-apiserver` / `kube-controller-manager` / `kube-scheduler`），
**全部 `hostNetwork: true`**、manifest `600 root:root`；hostPath 去重 11 条路径
（含 `/etc/kubernetes/pki`、`/var/lib/etcd`、`/var/log/kubernetes/audit`、三个 CA bundle 目录等）。
★ **hostPath 本身不是漏洞**；它的取证价值是：**控制面容器一旦被拿下，这些路径就是宿主机落点**。

⚠ **`/etc/kubernetes/manifests` 目录存在 ≠ 控制面节点**（V-195）—— kubeadm 在**所有**节点都建它，
worker 上只有一个 `.kubelet-keep` 占位文件。⇒ 判角色要数 `*.yaml`（**实测 master = 4，node01/02 = 0**）。

★★ **三个计数口径不可混用（2026-10-04 实测补正）**：

| 口径 | master 实测 | 说明 |
|---|---|---|
| `*.yaml` **文件数** | **4** | V-195 的角色判据用这个 |
| manifest 内 `containers` 之和 | **4**（每文件恰好 1 个容器） | kubeadm 默认每文件单容器 |
| mirror Pod 数（`kubectl` 视角） | **4**（`etcd-master` 等） | 落点靠它，见下 |

★ **别把「文件数 = 容器数 = Pod 数」当通则** —— 它只是**本环境 kubeadm 默认**的结果；
一旦有人把多容器塞进同一 manifest（或自定义静态 Pod），三者立刻分离。
**判角色用文件数，清单用容器数，落点用 mirror Pod 数，三者分别取。**

★★ **静态 Pod manifest 里 `spec.nodeName` 恒为 `None`（实测四个文件全部 `None`）**
⇒ **不能用 manifest 里的 nodeName 判落点**。
落点信息只存在于 apiserver 侧的 mirror Pod：`spec.nodeName=master` +
注解 `kubernetes.io/config.source=file` + `kubernetes.io/config.mirror=<uid>`（实测四个均有）。
★ 这与批次 4 的结论同源：**mirror Pod 与普通 Pod 同形**，必须靠注解区分，否则会把系统组件看成「可疑新建对象」。

### 14.5 ★★ 悬空审计规则 = 变更窗口的可取证痕迹

用审计策略里的 SA / 命名空间引用反查对象是否存在，可定位**谁在什么时候改过审计范围**。
本集群实测（root 档）：8 个 SA 引用中 **4 个悬空** + 4 个 `ir-audit-*` 命名空间全部不存在
⇒ 均为**审计 level A/B 实验的残留**（`ir-probe:sa-meta/sa-none/sa-req/sa-rr`）。
★ 判据自身两个前提：① kubeconfig 要以 **sudo 视角**可读（否则全报「不存在」，见 §十二）；
② SA 名要按**冒号**切分（见 §十二）。

---

## 十五、★ 审计策略「悬空规则」面（B4-13 实测，V-196 ~ V-201）

### 15.1 问题

审计策略按**名字**匹配身份/命名空间。若策略里引用的对象**已被删除**，
规则**不报错、不自动失效**，而是静默地匹配不到任何请求。

| 阶段 | 现象 | 可观测性 |
|---|---|---|
| 写入时 | 接受任意身份字符串，不校验对象存在 | — |
| 运行时 | 匹配不到 ⇒ 静默无效果 | ★ **完全无观测** |
| **同名重建后** | 新对象**自动继承**该规则档位 | ★ 依旧无提示 |

### 15.2 本环境实测悬空清单（8 条）

| 悬空对象 | 声明档位 | 同名重建后 |
|---|---|---|
| `ir-probe/sa-none` | **`None`** | ★★ **完全静音，零留痕** |
| `ir-audit-none`（ns） | **`None`** | ★★ **同上** |
| `sa-meta` / `sa-req` / `sa-rr` | `Metadata` / `Request` / `RequestResponse` | 降档 |
| `ir-audit-meta` / `req` / `rr`（ns） | 同上 | 降档 |

对照：仍存在的 4 个身份（`calico-system` ×3、`tigera-operator` ×1）判定 `[ OK ]` ⇒ **判据不是「一律报悬空」**。

### 15.3 ★ 与「有意降噪」同族（V-198）

策略 D 段把 calico / tigera-operator 的 `get,list,watch,patch,update` 全部置 `None`：
**读操作整类不可见**，写操作走兜底仍可见。
★ 与批次 1 的 `ir-audit-none` 同族，但成因不同（D 段是有意的性能取舍，悬空是实验遗留）。

### 15.4 ★★★ 判据自身失效的学费（V-200，七次实跑）

新写的只读核查脚本 `bash -n` 一次通过，**真机实跑连做七轮才收敛**：

| # | 现象 | 根因 |
|---|---|---|
| A | 阴性对照得到 `"0\n0"` | `grep -c` 无匹配时自身已输出 0 且 rc=1，`\|\| echo 0` 又补一行（★ 同 V-192） |
| B | namespace 解析恒为 0 | 单行内联数组 `namespaces: ["x"]` 被跨行正则漏掉 |
| C | 归因段形同虚设 | 只「提示该看哪字段」，没真解析 |
| D | `NameError: name 'admin'` | `SUDO python3 - <<HEREDOC` ⇒ sudo 密码 stdin 与 heredoc 争用 |
| E | `PermissionError` | python3 以 root 跑写不进 root 属主临时文件 |
| F | ★★ **崩溃却报「全部 PASS」** | 退出码未检查 ⇒ **缺陷被吞比崩溃更坏** |
| G | `IndexError` | `system:serviceaccount:ns:name` 切得 **4 段**，误取 `[3]/[4]` |

★★★★★ **第 F 项是最危险的一类**：某段崩溃而末尾照常打印 PASS，使用者会以为核查已完成。
⇒ **判据脚本必须把自身失败传导到退出码**，否则「全绿」本身就是假的。

### 15.5 ★ 命中归因：一次高危误读（V-199）

审计里命中 9 条 `ir-probe` 记录而对象早已删除，**初次判读被读成「攻击者复用 SA 名」—— 是误读**：

| 问 | 实测 | 推论 |
|---|---|---|
| ① 谁动的？ | `{'kubernetes-admin': 9}` | 不是它自己 ⇒ 是别人在查它 |
| ② 什么动作？ | `{'get': 9}` | 全只读 ⇒ 排查前确认 |
| ③ 结果码？ | `{'404': 9}` | **「查空了」不是「操作成功」** |
| ④ 时间戳 | `10:16:59Z`（本地 18:16:59） | ★ 与排查脚本执行时刻分秒吻合 |

★★★★★ **`404` 恰是「对象不存在」的证据，排除「操作成功」。**
★★★★★ **连自己的排查都会留痕 ⇒ 在自己环境里查入侵，审计最大噪声源就是你自己。**

### 15.6 复现入口

```bash
# ★ 须 root；纯只读；不创建/删除对象、不改策略、不重启服务
sudo bash scripts/15-k8s-audit-dangling-check.sh
# 退出码：0=通过  1=有 FAIL 项  2=判据无法工作
# ★ 内置阳性/阴性对照 + 归因四问；退出码 2 是刻意区分的：
#   「判据无法工作」与「没有问题」是两件事，绝不可混同
```

---

## 十六、★ 策略改动「是否真的生效」面（B4-14 · 2026-10-03 实测，V-202 ~ V-206）

### 16.1 ★★★ `level: None` 且未写 `verbs` ⇒ 读写动作**全部**静音

| 身份 | `list` | `create` |
|---|---|---|
| 同名重建 SA（`level: None`，**无 `verbs`**） | **0 条** | ★★ **0 条** |
| 全新名 SA（走 E 段兜底） | 1 条 `Metadata` | 1 条 `RequestResponse` |

⇒ 审计策略的默认假设应是「**写操作永不静音**」；任何 `level: None` 规则**必须显式收窄到只读动词**。
详见 V-202（★ 相对 V-197 的加强：不再是「读动作零留痕」，而是「读写都零留痕」）。

### 16.2 ★★★ 静态 Pod「伪重启」：三种手段都不换进程，**只有 PID 是可靠判据**

改完策略后 `readyz`/`livez` 全绿、Pod 对象正常，但行为完全没变。逐项实测：

| 手段 | 现象 | 是否换进程 |
|---|---|---|
| `kubectl delete pod`（静态 Pod） | 删完又被 kubelet 建回 | ★ **否** |
| `touch manifests/kube-apiserver.yaml` | manifest mtime 更新 | ★ **否** |
| `systemctl restart kubelet` | Pod `startTime` **变了** | ★ **否** |
| `kill -TERM <精确 PID>` | PID `13322` → `1183842` | ★ **是** |

★ **`startTime` / `restartCount` / `readyz` / `livez` 全部不能证明进程重启** —— 它们取自 API 对象（V-204），
而 API 对象可以被 kubelet 重建。唯一可靠证据链：

```bash
sudo pgrep -x kube-apiserver | head -1        # 精确 PID，勿用 pkill -f
ps -o lstart,etime -p <PID>                   # 进程真实启动时间
ls -l /proc/<PID>/fd | grep audit             # 该进程真正打开的日志 fd
```

⇒ **时间序判据**：进程新生时间 **>** 配置修改时间 **>** 实验时间，三者顺序正确才算「已生效」（V-205）。

### 16.3 ★★ 连 apiserver 都连不上时，先分层再怀疑环境

apiserver 证书 SAN **不含 `127.0.0.1`/`localhost`**（实测只有 `kubernetes*` DNS 名 + `<SERVICE-CLUSTER-IP>` + 控制面节点 IP）
⇒ `curl --cacert ... hxxps://127.0.0.1:6443/healthz` 恒为 **rc 60 / HTTP 000**。
★ 该形态与「apiserver 挂了 / 端口不通」难以区分，极易误入无谓排障 ⇒ 用证书 SAN 内的真实节点 IP，
或显式 `-k` 并**在报告里记录已跳过主机名校验**（V-203）。

### 16.4 ★★ 批量删规则的必做校验（两个陷阱）

① 规则范围 `[本规则起点, 下规则起点)` **会吞掉下一段段标注释** ⇒ 必须区分段标与规则说明注释；
② 行内数组（`users: ["a:b:c"]`）若只按多行形态删，会留下**孤立的 `- level:`** ——
而没有 `users`/`namespaces`/`verbs`/`resources` 的规则**匹配一切请求**。
⇒ 五步必做：离线生成 → 注释分类 → 断言删除数 → 断言保留数 → **PyYAML 结构级校验 + 孤立 `- level:` 行检查**（V-206）。

### 16.5 复现入口

```bash
# 1) 悬空规则核查（纯只读，须 root；退出码 2 = 判据无法工作）
bash scripts/15-k8s-audit-dangling-check.sh

# 2) 策略改动的生效验证（先改 → 精确杀 PID → 回归同一实验）
sudo pgrep -x kube-apiserver | head -1     # 记录旧 PID
# ... 修改 audit-policy.yaml ...
sudo kill -TERM <旧PID>
ps -o lstart,etime -p $(sudo pgrep -x kube-apiserver | head -1)   # PID 与启动时间都变 = 真重启
```

★ 回归实验必须**复用与改动前完全同构的对照**（同名对象 vs 全新名对象），否则无法区分「生效」与「一直如此」。


## 十七、审计规则匹配粒度与噪声源定性（V-207~V-210，2026-10-04 实测）

### 17.1 ★ `users` 按完整用户名精确匹配 —— 同名 SA 跨 ns 不被误伤（零风险实证法）

审计规则的 `users` 字段是**完整用户名** `system:serviceaccount:<ns>:<name>`，
**不是** SA 名。⇒ 在别的 ns 里造同名 SA **不会**被本ns 的降噪规则静默降噪。

**★ 零风险实验设计（推荐复用，不必改策略、不必重启 apiserver）**：
1. 找一条已存在的 `level: None` 规则，记下其完整用户名（例 `system:serviceaccount:calico-system:calico-node`）；
2. 在**另一个 ns** 建一个**同名** SA（`kubectl -n <新ns> create sa calico-node`）；
3. 用该身份发**读**请求（`kubectl -n <新ns> create token` + `curl --cacert` 读自身 SA）；
4. 等 ≥20 s 后查审计日志：
   -该 SA 读操作**有留痕** ⇒ 匹配粒度是完整用户名（正常，无误伤面）
   - 该 SA 读操作**零留痕** ⇒ 匹配粒度只按 SA 名 ⇒ ★★ 降噪规则存在跨 ns 误伤

**判别器要求**：必须同时报告**同 ns 对照组**（预期读零留痕）与**阳性对照**
（如 `kubernetes-admin` 在该 ns 内有留痕），否则「零留痕」无法区分「规则匹配」与「审计通道坏了」。

**附带**：403 被拒请求**同样留痕**（`level=Metadata`）—— 取证时不要把「被拒绝」读成「没发生」。

### 17.2 ★ 噪声源定性必须按 `(身份 × verb × level)` 交叉 —— 否则会把「写操作留痕」误读成「规则失效」

**实测反例**：A 段声明 4 个 calico/tigera SA 为 `level: None`，
但全窗口（672,966 条）里这些 SA 合计 65,632 条留痕 ⇒ 极易误判「规则没生效」。

**实测交叉表**（结论：读全零、写全留）：

| SA | A 段 | 读留痕 | 写留痕 |
|---|---|---|---|
| calico-kube-controllers | ✅ | **0** | 42,937（create） |
| calico-node | ✅ | **0** | 216 |
| calico-typha | ✅ | **0** | 6 |
| tigera-operator | ✅ | **0** | 46 |
| calico-apiserver | ❌ | **17,033** | 4,789 |
| calico-cni-plugin | ❌ | **576** | 110 |
| calico-webhooks | ❌ | **3** | 3 |

★ `calico-apiserver` 是**天然阳性对照**（同类组件、同样在跑、17,020 条 watch 全部留痕）
⇒ 证明零留痕不是采集器坏了。

**通则**：`verbs` 是降噪规则的作用范围开关（V-209）。
- 写了 `verbs` ⇒ 只挡列出的动词（读零留痕 / 写留痕）
- **漏写 `verbs` ⇒ 全动词静默**（读写都零留痕，即 V-202）

### 17.3 ★ 异常流量定性必须落到四元组 —— 15.7 万条匿名留痕的真实身份

`system:anonymous` 在 40 小时窗口内留痕 **157,692 条**（占 23%）。
**只看总量会误报为「大量未授权访问」**。实测四元组：

| 维度 | 观测 |
|---|---|
| requestURI | `/readyz` 143,615 · `/livez` 14,362 · `/version` 16 · `/healthz` 5 |
| code | 200 共 157,964；403 共 21 |
| 源 IP | `<CONTROL-PLANE-IP>` 157,981（**本机**）· `<WORKER-IP>` 38 · `127.0.0.1` 1 |
| 是否有响应体 | **空**（`responseObject` 未回填） |

⇒ **全部是本机 kubelet/monitor 健康检查，零安全含义**。
★ **「量大利好」与「零安全含义」可以并存** —— 判定必须落到
`(URI/对象 × code × 源 IP × 是否有响应体)`，**总量本身不是判据**。

### 17.4 ★ 取证时的三条硬纪律（本轮新增）

1. **读 root-only 证据文件用 `sudo`，不改权限** —— 审计日志是 `-rw------- root root`；
   改权限本身就是取证污染（V-210 实测踩到 `PermissionError: [Errno 13]`）。
2. **★ 别猜路径**：审计策略真实位置是 `/etc/kubernetes/audit-policy.yaml`，
   权威来源是 **apiserver 启动参数** `tr '\0' '\n' < /proc/$(pgrep -x kube-apiserver|head -1)/cmdline | grep '^--audit'`，
   而不是「凭惯例猜 `/etc/kubernetes/policies/`」（猜错会得到「目录不存在」的假象）。
3. **「同一时刻全部节点同样症状」先查共同原因**（凭据/网络/服务），
   不要逐节点深挖各自的故障 —— 本轮三节点同时 `Authentication failed` 的真因是
   执行器从环境变量读密码、当前 shell 未注入（**空密码**，非环境故障）。

### V-216 ★★★ 「Pod 落在哪个节点」与「该 Pod 拿到什么权限」是两个独立面

**实测**（实验 Pod 容忍 `control-plane:NoSchedule` taint 后落在 master）：

| 面 | master 上的 Pod | node01 上的普通 Pod | 是否存在差异 |
|---|---|---|---|
| 业务容器 `CapBnd` | `00000000a80425fb` | `00000000a80425fb` | **无差异** |
| 业务容器 `Seccomp` | 0 | 0 | **无差异** |
| SA token | 默认自动挂载（`ca.crt`/`namespace`/`token`）| 同 | ★ 语义差异：<br>落在控制面 = 天然持有集群凭据入口 |

**★ 结论**：控制面节点的危险性**不在容器能力位**，而在**该 Pod 持有的 SA 凭据与 API 权限**。

★ 取证判据：判断「攻击者是否拿到集群控制面」时，
**不能只看 Pod 落在哪个节点，要看该 Pod 拿的是哪个 SA、能调哪些 API**
（与 V-207「`level: None` 规则命中即零留痕」的面同族：都要穿透到「实际权限」这一层）。

**★ 附带**：master 带 `control-plane:NoSchedule` taint 但 `unschedulable` 为空（未 cordon）
⇒ Pod 级 `tolerations` 即可豁免，**不必改集群或节点配置**；
放置期间三节点始终 Ready、非 Running 0、未挤掉系统组件。


---

## 十八、★ 容器 seccomp 默认档位与 kubelet 审计能力边界（V-217 ~ V-220，2026-10-04 实测）

### 18.1 `kubelet seccompDefault: true` 会给「未声明」的 Pod 装上过滤器

**实测**（node01 单节点试点，config 追加 `seccompDefault: true` + 重启 kubelet，MainPID `1853` → `596377`）：

| Pod | spec 声明（实测复核） | 业务容器 `Seccomp` | `Seccomp_filters` |
|---|---|---|---|
| `a2` | **空（真的没写）** | **2** | **1** |
| `b2` | `RuntimeDefault` | 2 | 1 |

⇒ **审计 seccomp 不能只看 Pod spec 有没有声明**；「未声明」≠「运行时无约束」。

★ 派生：默认档位下**「有 seccomp」不再具区分度**，
判别须落到 **`Seccomp_filters` 与 `CapEff` 的组合**。

**★ 回滚验证范式（可复用）**：回滚 config（md5 逐位回到备份）后起**同构** Pod 实测 ——
业务容器由 `2/1` **回到 `0/0`**，同节点 kube-proxy 阳性对照同为 `0/0`
⇒ 构成严格 A/B，证明改的是**运行时行为**而非仅文本。
★ 铁律：**对照实验的默认产物是「恢复基线」，不是「保留改造」**。

### 18.2 ★ kubelet v1.37.1 已无自带审计能力 —— 「审计覆盖 10250」在本版本不可实施

**先纠正两处易错口径**：

| 常见说法 | 实测 |
|---|---|
| 10250 是 kubelet read-only 端口 | **已经是 HTTPS + 认证**（`curl -sk hxxps://127.0.0.1:10250/pods` → `Unauthorized`） |
| read-only 端口开着 | `:10255` **未监听** ⇒ 早已禁用 |

⇒ 「审计覆盖 10250」=覆盖 kubelet **认证后**的请求面。

**实测**：config 追加 5 个标准 audit 字段并重启 ⇒ kubelet 启动日志报
`strict decoding error: unknown field "auditPolicyFile"` 等 **5 个 unknown field**，审计目录**未创建**。

**三项互相独立的铁证**：

| # | 证据 | 结果 |
|---|---|---|
| 1 | `kubelet --help` flag 全量枚举 | 共 **129** 个，**零个** 含 `audit` |
| 2 | 二进制字符串 `grep -cE "auditPolicyFile\|auditLogPath"` | **0** |
| 3 | 运行时启动日志 `unknown field` |命中 **5** 个 |

⇒ **不可实施**（不是配置写法问题，也不是 policy 内容问题）（V-218）。

★★★ **强否定结论范式（可迁移到任何「某能力是否存在」的判定）**：
「存在」比「不存在」易证；证「不存在」须**三路夹击且方向一致** ——
**穷举 flag + 二进制字符串 + 运行时日志**，三路都出、都指向同一结论。

**替代落点**（仅列，未做）：① 前置代理/网关层日志 ② eBPF/kprobe 采集 ③ 只依赖 apiserver audit。

### 18.3 ★ 采集链上三个「静默返回空」的坑叠加（形态一样，根因不同）

| # | 缺陷 | 表现 | 正解 |
|---|---|---|---|
| 1 | `ctr containers ls -q` 的 **`-q` 无效** | `\| wc -l` 得 16（表头+ 空行），但 `\| head -1` 为空、python `IDS=0` | **全表 + 按表头名取列**，不写死列号 |
| 2 | 采样以`python3 -`（**无 sudo**）执行 | `ctr` 读不到 root-only socket ⇒ tasks 表空 | `SUDO python3 <file>` |
| 3 | **`sudo -S` 与管道 stdin 争抢** | `echo <b64> \| base64 -d \| SUDO python3 -` **零输出且不报错** | **SFTP 传文件 → `SUDO python3 /tmp/x.py`** → 用完删 |

★ 追加：`sudo python3` 下读不到自定义环境变量（`env_reset` 会清 `T_NS`/`T_POD`）
⇒ **过滤参数编译进脚本常量**。
★ 追加：containerd **2.x** 的 `ctr containers info` 顶层 key **首字母大写**（V-219）
（`Labels`/`Spec`/`ID`/…）⇒ 小写 `j.get("labels")` **恒为 `{}` 且不报错**；
正解 `j.get("Labels") or j.get("labels") or {}`。
★ **别误伤**：`kubectl get pod -o json` 的 Pod JSON 侧 `spec` **确实小写**。
★ 追加：`ctr containers info` **只认完整 64 位 cid**，给 12 位短 cid 直接 `not found` ⇒
映射表若存显示用的短 cid，`POD` 列全空、`Seccomp` 列退化成 `n/a` —— ★★ **`n/a` 与「查错了对象」
在报告里长得几乎一样**（V-186）；修法是映射表存完整 cid，短 cid 只用于显示。

★★★ **合并纪律：任何「结果为空」的采集，必须先跑阳性对照证明这条通道能出值**
（本轮阳性对照 = 对同节点一定存在的 `kube-system/kube-proxy-c6f8n` 采样，出 4 条）。
「查了但没查到」与「不存在」必须分开（纪律 21 同族）。

### 18.4 shell 统计层也应被排除

`kubectl get pods -A` 的 phase 统计若走 **shell 管道 + awk**，转义失效会返回**看似合理但错误**的值
（本轮曾把「非 Running: 23」当成真实结果，而总数才 23）。
⇒ 正解：**整段逻辑 base64 后投到远端 python 执行**，去掉 shell 解析层，
输出 `PHASE_DIST={"Running": 23} NOT_RUNNING=0`。

---

## 十九、★ D 段降噪盲区与验证类实验纪律（V-221 ~ V-223，2026-10-04 只读评估）

### 19.1 ★★★ D 段降噪盲区已被严格 A/B 证实（V-221，只读验证）

**规则侧根因**：D 段 `level: None` 只写了 `users`（4 身份）+ `verbs`，**漏写 `resources`**
⇒ 按匹配语义**覆盖全部资源**（不是「配置面」）。

**验证（零风险，只发读请求）**：四身份 token 对同一敏感资源
（`calico-system/secrets`，实测 5 个）发纯 `GET`，对照组 = 不在 D 段的两个身份：

| 身份 | 段 | HTTP | 审计留痕 |
|---|---|---|---|
| `calico-node` / `calico-kube-controllers` / `calico-typha` | D 段 | **403** | **零留痕** |
| `calico-apiserver` / `calico-cni-plugin` | 对照 | 403 | **★有留痕** |

★ **决定性细节**：D 段 `http=403` **证明请求确实到达 apiserver 并被 RBAC 拒绝**，
不是「请求没发出去」⇒ **「零留痕」是「没记录」不是「没发生」**。
★ 附带：`403` 同样留痕（`level=Metadata`）⇒ 验证「是否访问过」时 `403` 不能读成「没访问」。

**★★ 收益/风险比极差**：窗口内（255,027 条）D 段身份**实际 verb 只有 `create`**（16,243 次），
而 `create` 不在 D 段 verbs 内 ⇒ 写操作是被**兜底段**留下的。
**降噪几乎没生效，盲区却已造成。**

**★ 收窄必须逐身份拆规则**（实测四者实际读的资源完全不同）：

| 身份 | 窗口内留痕 | 实际资源 / verb |
|---|---|---|
| `tigera-operator` / `calico-typha` | **0** | — |
| `calico-kube-controllers` | 16,185 | `create crd.projectcalico.org/tiers` |
| `calico-node` | 58 | `create core/serviceaccounts` |

**★★★ 与 V-202 同族的通则**：审计规则的每个匹配维度
（`users` / `verbs` / `resources` / `nonResourceURLs`）**都可以「缺省」而静默扩大范围**
⇒ **每个维度都必须显式写全**，缺一个即等于「全部」。

### 19.2 ★★ 静态 Pod 三个计数口径不可混用（V-222）

| 口径 | master 实测 | 用途 |
|---|---|---|
| `*.yaml` 文件数 | **4** | ★ 判角色（V-195）|
| manifest 内 `containers` 之和 | **4**（每文件 1 个容器）| 列容器 |
| mirror Pod 数（kubectl 视角） | **4** | ★ 判落点 |

★ **「文件数 = 容器数 = Pod 数」只是 kubeadm 默认的结果，不是通则**。

★★ **`spec.nodeName` 在静态 Pod manifest 里恒为 `None`**（实测四个文件全 `None`）
⇒ **不能用 manifest 的 nodeName 判落点**；
落点只在 mirror Pod 上（`spec.nodeName` + 注解 `config.source=file` + `config.mirror=<uid>`）。
★ 与批次 4 同源：**mirror Pod 与普通 Pod 同形**，必须靠注解区分。

### 19.3 ★★★ 验证类实验：通道自证三连（V-223）

**本轮同一验证连失败三次，形态全是「结果为空」，根因各不相同**：
① URL **漏 `:6443`**（curl 默认连 443）⇒ `rc=7` + `code=000`，**与「审计没记录」形态完全一样**；
② 远端脚本语法错误；③ Python `%` 格式化与实参不匹配。

**自证三连（任一不过就停，并报「本次验证无效」）**：
1. **凭据能签发**（非空、长度合理）；
2. **连通性逐层分离** —— `%{http_code}` + `%{time_connect}` + `rc` 三个信号
   把 DNS/TCP/TLS/鉴权分开，**证明请求真的到了服务端**；
3. **阳性对照能出值**。

★ 第 3 项不成立时，**「实验组零留痕」毫无证明力**（无法区分「没发生」与「没测到」）。
★ 另：`127.0.0.1:6443` 会因 **SAN 不含 loopback**（V-203）报 `rc=60`，**也不是审计问题**。
★ 配套：**远端脚本发出前先本地 `py_compile`**（成本≈0，省一个远端往返）。

## 二十、审计降噪的「可测性」与「安全边界」（V-224 ~ V-228 实测）

> 本节回答两个此前未答的问题：
> ① **「降噪省了多少」能不能只读量化？** ⇒ **不能**（V-224），且**不可用日志反推**（V-228）
> ② **哪些请求可以安全降噪？** ⇒ 有一条**零取证损失**的路径（V-226/V-227）

### 20.1 「降噪收益」在纯只读条件下不可测（V-224）

`level:None` 压掉的事件**在日志里不可见**（定义使然）；`apiserver_audit_event_total`
**无 `policy` label**（实测只有一个总数 394003），**不可分格**。

| 想回答的问题 | 只读可行？ | 原因 |
|---|---|---|
| 删掉某条 `level:None` 规则后审计量涨多少 | ★ **不可测** | 增量部分当前**根本不存在于任何可观测量** |
| 某身份实际读哪些资源 | ★ **不可测** | 同上（读侧全被压掉）；只能取**并集上界** |
| 现有规则的降噪有没有生效 | ★ 不可直接测 | 只能看「**该留的没留**」的反证（V-221 严格 A/B） |

★ 唯一能给出精确数字的办法是**改 `level` 后实测**（属门禁）。
★ 工程含义：**审计降噪的收益评估必须纳入变更流程**，不能声称「先评估再决定」——
**评估本身就需要变更**。

### 20.2 六条降噪/兜底规则的全貌（V-225，`omitStages=[RequestReceived]`）

见 V-225 表格。要点三条：
1. `level:None` **3 条**（kube-proxy / ctrl-mgr+scheduler / calico+tigera），**兜底 3 条**
2. **只有第 3 条漏写 `resources`** ⇒ 它的盲区是**个案疏漏**，不是机制通则
3. ★ **三条 `level:None` 全部漏写 `nonResourceURLs`** ⇒ 对无对象请求（探针）**零效果**

### 20.3 ★★ 安全降噪路径：`system:anonymous` 的 `/readyz` `/livez`（V-226 / V-227）

**收益**：实测占审计量 **23.33%**（60,365 / 258,713），其中 99.99% 是 `kube-probe/1.37`
打来的 `/readyz`+`/livez`，来源 `<LAB_NET>.x`（集群内网）⇒ **kubelet 探针，非外部扫描**。

**规则形态（草案，本地未实施）**
```yaml
- level: None
  users: ["system:anonymous"]
  verbs: ["get"]
  nonResourceURLs: ["/readyz", "/livez", "/healthz"]   # ★ 显式列举，不用 /readyz* 通配
```

**为什么安全**：`curl` 直连实测三者响应体均为 `ok`（**2 字节**）⇒ 零信息量；
且**不带 `objectRef`** ⇒ 不触达任何对象 ⇒ **对象级取证判据 100% 不受影响**。

**★ 三条不可省的反检查**
| 反检查 | 实测结果 | 若不做的后果 |
|---|---|---|
| 该端点返回什么？ | `ok` / 2 B | ★ **必须做**：`/version` 同样 200 但返回 379 B 真实版本信息（V-227） |
| 来源身份是否在现有规则 `users` 里？ | ★**不在** ⇒「给现有规则补 `nonResourceURLs`」收益为 **0** | 白改一轮，收益为零 |
| 是否触达对象？ | 无 `objectRef` | 若有，则属对象面探测，**必须留** |

### 20.4 ★ 与 D 段收窄的关系：目标不同，不可互相替代

| 动作 | 消除的问题 | 状态 |
|---|---|---|
| **D 段收窄**（补 `resources`） | **已认证组件身份读敏感资源无痕**（V-221 严格 A/B已证） | 待门禁授权 |
| **匿名探针降噪**（见 §二十一） | 审计量被零信息量事件稀释 23% | ✅ **已实施并双向验证** |

★ 实施顺序：**先降噪、再收窄** ——
降噪后才可能「量出 D 段身份的真实读集」，而这是逐身份写 `resources` 白名单的**必要输入**（V-226 同族问题）。
★ 二者都属**改集群配置 + 改审计 `level`** ⇒ **门禁**。

## 二十一、匿名探针降噪的**实施**与验证（V-229 ~ V-232，2026-10-04 实施）

### 21.1 生效策略（`rules[0]`，必须在兜底段之前）

```yaml
- level: None
  users:
  - system:anonymous
  verbs:
  - get
  nonResourceURLs:
  - /readyz
  - /livez
  - /healthz
```

| 设计决策 | 依据 |
|---|---|
| 插入 `rules[0]` | 审计策略**首条命中即生效**，放兜底段后会被先行规则截走 |
| **不写 `resources`** | `nonResourceURLs` 白名单只匹配非资源路径，带 `objectRef` 的请求天然不匹配（V-225） |
| 只写 `verbs: [get]` | kubelet 探针只用 GET；写全动词会连带静音该身份其它非资源请求 |
| 排除 `/version` | 返回 379 B 真实版本信息（V-227） |
| 排除 `/metrics` | 其 403 本身是**探测行为的证据** |

终态指纹：

```
策略= /etc/kubernetes/audit-policy.yaml   1,420 B
策略 md5   = e2050350d0103acef2186c46a98c23e7
规则总数   = 7（level:None 由 3 条增至 4 条）
manifest md5 = 56732cd4c427d5ed848585aead9bd424   （= 原始，已复原）
回滚包= audit-policy.yaml.pre-noise-20261004-113033
         md5 = 177e2d4dc81e7bbf191e4083281a4d27
```

### 21.2 ★ 严格 A/B 双向验证（分界点 `2026-10-04T11:37:41`）

| 主动实验 | 次数 | HTTP | 留痕 | 判定 |
|---|---|---|---|---|
| `/readyz` | 40 | 全 200 | **0** | 该降的降了 |
| **`/version`（反向对照）** | 8 | 全 200 | **有** | ★★ 该留的没被误伤 |

同窗口旁证：`objectRef` 1,506 条、认证身份非资源 118 条、匿名其它非资源 5 条（**全为 `/version`**）。

### 21.3 ★★★ 稳态降幅 **-23.56%**（探针归零、业务面零误伤）

**当时为什么给不出百分比**——两个真实障碍（如实记录，非绕过）：

| 障碍 | 实测 | 处置 |
|---|---|---|
| 尚无「降噪后**已轮转**的完整文件」 | 4 个已轮转文件探针留痕均1.2~1.4 万条 ⇒ **全是降噪前**的 | 轮转周期约 3.5~4 小时，改走稳态采样器（V-232） |
| 活跃文件**跨越重启前后** | 292.7 条/分 **> 基线** 278.5 | ★ 是**重启瞬态**（controller 重新 list/watch），非降噪失败（V-232） |

★ 审计留存参数：`--audit-log-maxage=30 --audit-log-maxbackup=10 --audit-log-maxsize=100`
⇒ 单文件 100 MB、轮转周期 3.5~4 小时，**这个参数直接决定「什么时候才能拿到同口径对比」**。

**稳态窗口实测**（45 分钟 / 45 轮全成功；四条判据见 V-232）：

```
分界点   = 2026-10-04T11:37:41（pid 1461146 的 lstart）
瞬态窗口 = 14.95 min / 4,027 条（不进统计）
稳态窗口 = 39.47 min / 8,402 条（objref 7,612 + auth_nr 790）
稳态速率 = 212.9 条/分  vs 基线 278.5  ⇒ ★ 降幅 -23.56%
探针速率 = 0.0（稳态内 probe 计数 = 0）；轮转 0；解析失败 0
```

**三重交叉验证**（缺一不采信，对应 V-233/V-234）：

| # | 项 | 结果 | 意义 |
|---|---|---|---|
| 1 | 理论降幅 vs 实测 | 23.70% vs **23.56%**（差 0.14pp） | 降幅**全部**由探针归零解释 |
| 2 | **非探针分量**（反向对照） | 212.5 → **212.9**（不降反升） | ★ 业务面**零误伤** |
| 3 | **基线纯度** | 239 分钟桶 `max/median = 1.16` | ★ 基线无重启尖峰，降幅非污染所致 |

**误伤核查**（配套必做）：稳态 `auth_nr` 902 条全为基础设施
（`/openapi/v3` 542、`/api` 180、`/apis` 180；`kube-apiserver` / `resourcequota-controller` /
`generic-garbage-collector`），**零人类业务客户端**。

**同窗对照**（复核数902 vs 采样器 790，差 112）：用相同边界 `[11:52:41, 12:32:08]` 重数
得 `auth_nr = 790` **逐条一致** ⇒ 差异 100% 来自窗口长度（V-235）。

### 21.4 降噪与 D 段收窄的关系（已从「都待授权」推进到「降噪已完成」）

| 动作 | 消除的问题 | 状态 |
|---|---|---|
| **匿名探针降噪**（本节） | 审计量被零信息量事件稀释 23% | ✅ **已实施并双向验证** |
| **D 段收窄**（补 `resources`） | 已认证组件身份读敏感资源无痕（V-221 严格 A/B 已证） | ⏳ 待门禁授权 |

★ 原定顺序「先降噪、再收窄」**已兑现前半段**：
降噪完成后，量取 D 段身份**真实读集**的前置障碍（V-226：被降噪的量不可见）已解除，
可进入逐身份写 `resources` 白名单的**测量阶段**。
★ 注意：量得到「现在读了什么」≠ 量得到「本该读什么」——
`resources` 白名单仍须按组件**设计语义**给出，不能只按观测到的读集照抄。

### 21.5 D 段白名单：设计语义 vs 实测读集的差集推导（V-236 ~ V-239）

**★ 本节只做推导，不给出可下发白名单。** 推导脚本：`scripts/ir_k8s_dseg_semantics.py`。

#### 21.5.1 为什么不能凭实测读集反推（V-238，最锋利实例）

实测 scheduler 侧 watch 了 **18 种**资源。但上游 RBAC 文档对 controller-manager
只写「所需资源在 `system:controller:*` 角色中详述」，共 **28 个**内置控制环角色。
本集群**未启用** `--use-service-account-credentials`
⇒ controller-manager 以自己身份跑全部控制环 ⇒ 应读集 = **28 个并集 ∪ scheduler 调度面**。

照抄 18 种 ⇒ 漏掉 `ttl-controller` / `cronjob-controller` / `route-controller`
这类「当前无对象、暂不触发」的控制环 ⇒ **它们此刻安静不是因为不需要权限**。

#### 21.5.2 三组身份的应读集（依据类型逐条标注）

| 组 | 身份 | 上游依据强度 |
|---|---|---|
| 1 | `kube-system:kube-proxy`（`system:node-proxier`） | services / endpointslices = `UPSTREAM`；nodes / servicecidrs = `INFER` |
| 2 | `system:kube-controller-manager` + `system:kube-scheduler` | 全部 `INFER`（职责面可推导，资源清单无明文） |
| 3 | calico-node / apiserver / kube-controllers / tigera-operator | token 签发、endpointslices、configmaps、nodes/status、mTLS 证书 = `UPSTREAM`（Tigera 上游规则原文）；其余 `INFER` |

★ `serviceaccounts/token[create]` 带 `resourceNames: calico-node`
是 `resourceNames` 收窄的**教科书案例**（Tigera 上游注释原文：
「Used for creating service account tokens to be used by the CNI plugin」）。

#### 21.5.3 四个 GAP 与两类差集（V-239）

| GAP | 差集方向 | 处置 |
|---|---|---|
| GAP-1 `system:node` secret 读范围 | 文档全集 ⊃ 实测子集 | ★ 先读 apiserver `--authorization-mode` 实际值 |
| GAP-2 控制环应读边界 | 实测 ⊂ 应然 | 须**只读导出** 28 个 ClusterRole 取并集 |
| GAP-3 `calico-ca-private` | ★ **设计可能需要、实测没发生** | **查原因**，不得判为正常 |
| GAP-4 `kube-proxy` configmap 403 | 设计不需要、实测发生 | 已定性：RBAC 正常拒绝 |

★ **两类差集处置方向相反**：「设计不需要而实测发生」可判正常；
「设计可能需要而实测没发生」必须查原因。
依据类型标注（`UPSTREAM` / `INFER` / `NONE`）是闸门，`NONE` 一律留空待补。

#### 21.5.4 实施前必须先答掉的 GAP-1（V-237）

上游 RBAC 文档对 `system:node` 的定义明文是「including read access to **all** secrets」，
同页建议改用 **Node authorizer + NodeRestriction** 替代，并说明该角色
「仅为兼容 v1.8 之前版本而存在」。

★ 因此「按命名空间收窄」的正确依据是 **Node authorizer 的设计语义**，
**不是**「实测只读了 calico-system」——
后者只是恰好与前者一致，换个集群（未启用 Node authorizer）就会误伤 kubelet。

★ **v1.31.71 的表述已由本条补齐依据**：当时写「设计内的读」但未给上游出处；
结论方向不变，论证链从「实测」升级为「上游文档 + NodeRestriction 语义」。

### 21.6 实施侧三条：查法、生成方式、A/B 分界点（V-208 / V-230 / V-231）

**「写了 4 万条却零留痕」是查法问题，不是规则问题**（V-208）。4 个 calico/tigera SA
声明为 `level: None` 之后，40 小时窗口（672,966 条记录）里它们合计仍留下 **65,632 条** ——
但按 `(SA × verb × level)` 交叉后，三种原因可以分开：**写操作在 `verbs` 范围外**（部分生效）/
**读操作仍在**（未生效）/ **SA 名写错少写**（部分漏网）。
⇒ 噪声源定性必须走三元组交叉；只说「没生效」或「生效了」都不成立。

**改审计策略不许手工拼 YAML 字符串**（V-230）。首次手工插入破坏了列表缩进，直接报
`expected <block end>, but found '-'`。正解是结构化改写：`yaml.safe_load` → `rules.insert(0, NEW_RULE)`
→ **内存自证**（`rules[1:] == old_rules` 且 `omitStages` 未变）→ `safe_dump` 落盘 → **回读**。

**A/B 分界点必须取「当前进程」的启动时刻，且必须有反向对照**（V-231）。
直接扫 `audit.log` 会把重启前后两段混在一起（假 FAIL）；`ps -eo lstart,args | grep … | head -1`
抓到的又是**全部历史重启行**。正解：`pgrep -f 'kube-apiserver --advertise-address' | head -1`
再 `ps -p <pid> -o lstart=`，本集群分界点为 `2026-10-04T11:37:41`；分界点之后才做双向统计。


## 二十二、★ D 段白名单的三项 GAP 闭环（V-240 ~ V-243，2026-10-04 只读实测）

### 22.1 为什么「先答GAP」是硬门槛

v1.31.72 已按上游设计语义推导出三组身份的应读集，但**明确不给可下发白名单**，理由是三项 GAP
必须先用集群实况回答。本轮三项全部闭环，且**其中两项推翻了推导前提**。

| GAP | 问题 | v1.31.72 状态 | v1.31.73 实测 | 是否反转 |
|---|---|---|---|---|
| GAP-1 | secret 能否按 ns 收窄 | 阻塞（需读 authorization-mode） | `Node,RBAC` + NodeRestriction |风险解除 |
| GAP-2 | 控制面应读集边界 | 前提「未启用独立 SA」 | **已启用** | ★ **前提反转** |
| GAP-3 | CA 私钥差集原因 | 待查 | secret 名纠正 + 路径定位 | ★ **对象名纠错** |
| GAP-4 | kube-proxy configmaps 403 | 已定性 | 无需新动作 | — |

### 22.2 GAP-1：`system:node` 的 all-secrets 是否生效

实测 `--authorization-mode=Node,RBAC`、`--enable-admission-plugins=NodeRestriction`
（阳性对照：cmdline 33 个参数、`--advertise-address` 命中 1）⇒ **Node authorizer 在链上**，
`system:node` 的 all-secrets 语义未参与授权。

★ **必须同时记录一个与上游不一致的事实**：本集群 `system:node` ClusterRole **对象仍存在**
（v1.8+ 上游称应为空），其 26 条 rules 里确实含 `configmaps,secrets: get,list,watch`。

⇒ 判据落点：**「对象存在」≠「权限生效」**。判断依据是 `--authorization-mode`，
不是「角色在不在」。★ 该角色应纳入基线巡检（误绑定即风险成立）。

### 22.3 GAP-2：★ 前提反转 —— 并集法是错的

实测 `--use-service-account-credentials` **命中 1（已启用）**，
`system:controller:*` 实为 **41 个**（上游文档时代为 28 个），去重后 96 种 (apiGroup,resource)。

★ 此前推导「应读集 = 28 个控制环并集 ∪ scheduler 调度面」建立在
「未启用独立 SA ⇒ 以自己身份跑全部控制环」之上，**该前提不成立**（V-241）。

| 方案 | 优点 | 缺点 | 适用 | 风险 |
|---|---|---|---|---|
| **A 逐角色给**（推荐） | 最小权限；与SA 凭据设计一致 | rules 条数多（41 份） | 已启用独立 SA 的集群 | 漏写某控制环 ⇒ 该环 403 |
| B 取并集 | 一次写完，不会漏 | **每个控制环权限被放大到全量** | 未启用独立 SA 的集群 | ★ **与最小权限目标相反** |
| C 按 apiGroup 归并 | 条数少 | 归并粒度粗，仍有放大 | 追求可读性 | 中等放大 |

★ 无论选哪个，**「照抄实测 18 种资源」都是错的**——
会漏掉「当前无对象、暂不触发」的控制环（ttl / cronjob / route-controller），
它们此刻安静不是因为不需要权限。

### 22.4 GAP-3：★ 对象名纠错 —— 差集定位到了不存在的对象

上游Tigera 证书表未列该 CA 私钥 secret；此前推导用的 `calico-ca-private` **在本集群并不存在**，
真名为 **`tigera-ca-private`**（V-242）。

实测：tigera-operator 下 6 个 secret 全为 `Opaque`、**signer 标签全为 `<none>`**；
近 60 分钟该 ns 下 secrets 的唯一读取方是 `kubernetes-admin` 的 3 次 `list`（采集动作自身），
**组件身份 0 次**；`calico-node` DaemonSet 只挂载 1 个 secret volume（`node-certs`）。

⇒ 差集原因：**组件不直接读 CA 私钥 secret**，由 operator 签发后投喂 `node-certs`。

### 22.5 ★★★ 三类假阴性形态（V-243）：本轮最可复用的收获

本轮投递只读脚本时连续踩到三种**静默失败**形态——不报错、只输出 0 或空，
若不配阳性对照会被直接写成「集群没有」。

| # | 形态 | 症状 | 真因 | 正解 |
|---|---|---|---|---|
| 1 | `SUDO()` 抢占 stdin | 管道右侧 `SUDO python3 -` ⇒ JSON `Expecting value: line 1 column 1` | `SUDO()` = `printf 密码 \\| sudo -S`，管道 stdin 被密码吃掉 | **只在需要提权的一侧用 `SUDO`** |
| 2 | heredoc 覆盖管道 stdin | `... \| python3 - <<'EOF'` ⇒ **0 行** | heredoc 重定向优先于管道 | 改 `python3 -c`，或先落临时文件 |
| 3 | shell 重定向由非 root 执行 | `SUDO cmd 2>file` ⇒ `[ -s file ]` 恒假 | 重定向由外层 shell 做，root-only 目录写不进去 | 用**命令回显**判存在性 |

★ 判别实验（本次实测，可复现）：
同一管道 `SUDO cat LOG | python3`，用 `-c` 得 **40,827 行**、用 `<<EOF` 得 **0 行**。

★ **通用判据**：凡输出 0/空，先证明「查询方式本身能查到」，再谈「没有」。
★ 与 V-227（文件变大 ≠ 有记录）、V-226（探针占比分母不同）同族。

### 22.6 口径对照：独立复算与采样器逐条一致

用独立实现（不复用当时采样脚本的任何逻辑）复算同一固定窗口 `[11:52:41, 12:32:08]`：

| 项 | 采样器 | 独立复算 | 差|
|---|---|---|---|
| `objref` | 7,612 | 7,610 | −2（边界秒舍入） |
| `auth_nr` | 790 | **790** | **0（逐条一致）** |
| `tiers 409`（近 10 min） | 180 | **180** | **0（逐条一致）** |

⇒ 两套实现口径一致；`objref` 的 −2 与历史记录同窗复核（7,605 vs 7,612）同类。

★ 顺带固化一个口径纪律：**`auth_nr` 必须用「无 `objectRef`」定义**，
不能用「有 `requestURI`」——后者会把部分事件重复计入，历史上曾因此差 112 条。

## 二十三、D 段收窄的实测读集与「自证循环」陷阱（v1.31.74）

### 23.1 D 段的降噪收益实测为 0

窗口 >= `2026-10-04T11:37:41`，master，全程只读（V-244）：

| 身份 | D 段五 verb 命中 | 窗口内实际 verb |
|---|---|---|
| `tigera-operator` | **0** | `create` 34 / `delete` 6 |
| `calico-typha` | **0** | **零事件** |
| `calico-kube-controllers` | **0** | `create` 2,931 |
| `calico-node` | **0** | `create` 13 |

**合计被静音 = 0**⇒ 降噪收益精确为 0，而盲区已成立（V-221 A/B 证实）。
★ 阳性对照：注入 3 条必然命中事件 → **3/3 命中**，证明判据有效、那个 0 是真实结论。

### 23.2 ★★★ 自证循环：用实测读集反推白名单会得到「刚好够用」的错答案

D 段的作用**就是**静音四身份的 `get/list/watch/patch/update`
⇒ 量到的读集是**残影**，「五 verb = 0」是D 段的**结果**而非**需求**。
⇒ 据此下发，`calico-kube-controllers` 只得 `create tiers`，
而它实际仍 `watch tiers` ⇒ **一 watch 就持续 403**。

**正解顺序**：① `level: None` → `Metadata`（写操作，需门禁）→ ② 等 >= 25 秒
→ ③ 重跑读集采集 → ④ 定白名单 → ⑤ 严格 A/B 复验。

★★★ **通则（比本例更普遍）**：
**任何「降噪/静音规则的收益」都不能靠读日志估算** ——
规则生效时被静音的那部分日志本来就不存在，
拿「剩下的日志」推「压掉了多少」在方法上不成立。
唯一可靠证法是 **A/B**（有规则 vs 无规则，比对**被拒请求**的留痕差异）。

### 23.3 「不在降噪名单里的真噪声源」

`calico-apiserver` 实测 1,555 条、五 verb 占 13，是窗口内第 5 大噪声源，
却**不在** D 段。⇒ **不可为降噪而扩它**：它是审计准入链一环，
静音它= 放弃准入类动作的取证面。

### 23.4 采集侧：Top-N 截断会伪装成「不存在」

读集脚本原用 `most_common(25)`，致`kube-controller-manager` 25 行取 22、
**声明总数 11,345 / 行和仅 7,297（缺 4,048）**
⇒ 下游把 Top-N 当全量 ⇒ 未打印的组合被读成「该身份不做这件事」。

**正解**：输出端不做 Top-N 截断，或显式标注三元组条数；
**解析端必须做「标题声明总数 vs 解析总数」逐项自检，不一致即中止推导。**
★ 本轮自检真实拦下了一次错误推导（若不自检，会把截断残影当全量、产出 4 条空规则）。

## 二十四、GAP-2 白名单三形式的量化与选择（v1.31.75）

### 24.1 先修两个口径错（V-245）

第一版量化产出的数字**完全错误**，两错同族：

1. **只读 `audit.log` 单段，而日志已轮转 10 次** ⇒ 单段 48,149 行 vs 全量 **676,419 行**（差 14 倍）。
2. **用 `system:controller:*`（ClusterRole 名）grep 日志，必然 0 命中** ⇒
   日志里的真实身份是 `system:kube-controller-manager` / `system:kube-scheduler` /
   `system:serviceaccount:kube-system:<控制环>` ⇒ 控制面主体整体漏掉（只剩 3 个身份）。

★★★ **轮转类日志的「全量」是 `audit*.log` 而不是 `audit.log`**；
判定动作 = 先 `ls -la` + `wc -l audit*.log` 看段数，段数 > 1 时统计只能叫「最近一段」。
★★★ **RBAC 的角色名 / 绑定名 / 主体名 / `user.username` 是四个东西**；
正确顺序 = ClusterRole rules → ClusterRoleBinding.subjects → username → 查日志。

### 24.2 三形式的真实数字（跨 11 段 · 676,419 行 · 17 个有事件身份）

| 形式 | 规则条目数 | 权限放大倍数 | 结论 |
|---|---|---|---|
| **A 逐身份给** | **236**（17 条规则） | **1.0×（基准）** | ★ **采纳** |
| B 全量并集 | 127 | 中位 **42.3×** / 最高 **127×** | ✗否决 |
| C 按 apiGroup 归并 | 127（24 group） | 同并集（粒度更粗） | ✗ 否决 |

放大倍数最极端者：6 个身份自身**只读 1 项**（`endpoint-controller` /
`endpointslice-controller` / `disruption-controller` /
`service-account-controller` / `root-ca-cert-publisher` /
`legacy-service-account-token-cleaner` / `clustertrustbundle-publisher`），
并集却给 127 项 ⇒ **127×**。

### 24.3 ★ 否决并集的两条硬依据（不是「不优雅」，是「有害」）

1. **`core/secrets` 在并集内被 3 个身份持有**（`kube-controller-manager` /
   `namespace-controller` / `generic-garbage-collector`）
   ⇒ 取并集 = 让**每个**控制环都能读全集群 secret。
2. ★★ **`core/serviceaccounts/token` 由 `kube-controller-manager` 独占**，
   并集后**每个控制环都能读 SA token** ⇒ 等于把「拿凭据」的能力发给所有控制环，
   **与最小权限完全相反**，且一旦任一控制环被攻破即横向到全部身份。
⇒ **形式 A 是唯一可接受项**；代价仅是规则条目从 127 增到 236（多 109 行 YAML）。

### 24.4 形式 A 仍有的两个前置（承接 V-244）

① **自证循环**：控制面读集同样受 A 段影响（已静音
   `kube-controller-manager`/`kube-scheduler` 的 `endpoints: get|update`）
⇒ 白名单定稿前须先解除对应静音再重测。
② 实测读集只覆盖**当前窗口触发过**的 17 个身份，
而集群有 **41 个 `system:controller:*` ClusterRole**
⇒ **未被触发的 24 个控制环拿不到规则 ⇒ 会持续 403**。
★ 正解：**以各控制环自己的 ClusterRole rules 为基线**（41 个全量），
   用实测读集只做**收窄上限**，不做**完整性来源**。

## 二十五、★ D 段静音覆盖率的实测反证与白名单候选裁定（v1.31.76，V-246 / V-247）

承接第二十四章的两个前置，本轮**把它们做完了**（含一次写操作：解除 D 段静音）。

### 25.1 ★★★ 「降噪收益 = 0」被推翻：真实覆盖率 45.5%

第二十四章的 A/B 复验 **经伙伴裁定不执行**（不制造 Calico 静默失效风险），
但**否定式的结论不需要 A/B 也能拿到** —— 只要把静音解除、重测未过滤读集即可。

| 项 | 值 |
|---|---|
| 窗口 | `2026-10-05T04:24:30` ~ `04:30:52`（约 6 分钟） |
| 扫描 / JSON 解析成功 | **624,839 / 624,839** |
| 阳性对照 `get+list+watch` | **2,426** ⇒ 提取姿势有效 |
| 窗口内事件总数 | **3,945** |
| **D 段会静音的事件数** | **1,795（45.5%）** |

⇒ 第二十三章那个「五 verb = 0」不是收益，是**量不到**（第二类自证循环闭环）。
★★ **保留 `level: None` 本身就是一个已实测的取证盲区**，不是无害降噪。

### 25.2 ★★ 静音面压在敏感资源上（这是「盲区」而非「噪声」的硬依据）

| 资源 | 被静音事件数 |
|---|---|
| `core/nodes` | 54 |
| `apiextensions.k8s.io/customresourcedefinitions` | 38 |
| `rbac.authorization.k8s.io/clusterrolebindings` | 13 |
| **`core/secrets`** | **11** |
| **`core/configmaps`** | **9** |
| **`core/serviceaccounts/token`** | **3** |
| `admissionregistration.k8s.io/mutatingwebhookconfigurations` | 1 |

可归因到身份：`tigera-operator -> core/configmaps`、`tigera-operator -> core/secrets`。
★★★ 降噪只省掉不到一半日志，却让**凭据类对象的读取**和**RBAC 绑定对象的修改**失去留痕
⇒ **降噪收益与取证损失不成比例**。

### 25.3 ★ 41 个控制环基线已补齐 + 反向缺口 79 项

ClusterRole **41** 个 / rules **187** 条 / 三元组 **681** 个 / 去重 (apiGroup,resource) 对 **96** 个。
★ 映射必须走四层（角色名 → `ClusterRoleBinding.subjects` → `user.username` → 查日志）。

★ **反向缺口 79 项**（基线有权但本窗口未触发）
⇒ 节点扩缩容 / IPAM 耗尽 / 集群升级 / 故障重建时必 403 ⇒ **Calico 静默失效**。
★ 另一侧：`calico-node` 等的**自有 CRD**（`crd.projectcalico.org/*`，实测 47 项）
**不在控制环基线内** ⇒ 正确形态是**并集**：**控制环基线 ∪ 自有 CRD 权限**。

### 25.4 三候选裁定

| 候选 | 规模 | 裁定 |
|---|---|---|
| A 逐身份精确 | 41 group / 19 规则 | ✗ 反向缺口 79 项 ⇒ 直接下发必持续 403 |
| B 全量并集 | 17 group / 1 规则 | ✗ 把 `core/secrets`、`clusterrolebindings.update` 扩散给全部四身份；放大比中位 **42.3×**、最高 **127×** |
| C 仅非敏感面 | 31 group / 17 规则 | ✗ 放弃 `secrets`/`configmaps`/`sa-token`/`clusterrolebindings` 的取证面（可作对照基线） |

★★★ **表达能力边界**：审计策略 `verbs` 是**规则级扁平列表**、`resources` 只能是资源名，
**无法表达「某资源只静音某几个 verb」** ⇒ 按「该资源实测到的 verb 集合」分组；
**安全方向：宁可欠静音，不可过静音**。

### 25.5 ★★ 改策略的生效验证链（V-247）

| # | 复验项 | 实测 |
|---|---|---|
| ① | 进程真换（`systemctl restart kubelet` **不算**，必须 `kill -TERM $(pgrep -x kube-apiserver)`） | 1461146 → 1649165 ✓ |
| ② | 新进程启动时间晚于策略 mtime | 04:24:30 > 04:22:50 ✓ |
| ③ | 三节点回 Ready | 3/3 ✓ |
| ④ | ★ **正向判据：四个被静音身份在新审计中重新出现** | 1088 / 132 / 93 / 48 ✓ |

★★★ **只有 ④ 能证明「新策略生效」**：①②③ 在「重启了但策略没换」时同样会通过。
★ 机制：manifest 里 audit policy 是 `hostPath` + `type: File`，**绑 inode 不绑路径名**
⇒ 写入必须**原地改**（实测 inode 393318 未变），「写临时文件再 rename」会**静默不生效**。

★★ **策略里有 4 条 `level: None`** ⇒ 定位判据必须**四个身份全部命中**；
本轮第一版误用 `or`，**反向阳性对照形同虚设**（只改一个身份仍返回成功，期望退出码 9）。

★ **采集侧两个「静默读成 0」**：`sudo sh -c "cmd $VAR"` **不继承父变量**
（`cat` 空参 ⇒ 0 行不报错；正解：让 glob 在父 shell 展开）；
**重定向必须在 sudo 内部**（`SUDO tr < /proc/…` 的 `<` 由非 root 执行 ⇒ 失败后回退去读
stdin 的**密码管道** ⇒ ★ **凭据进工具输出**，本轮实际发生过一次）。
★ **本地干跑 ≠ 远端**：Windows `open(r+)` 默认 `\n -> \r\n`，62 行被污染；读写须显式 `newline=""`。

### 25.6 ★ 伙伴裁定与「未做的实验」声明

- D 段 **保持 `level: Metadata` 不动**，先回流结论 ⇒ **收窄后的白名单未下发**。
- A/B 复验（第二十四章形式 A 的严格 A/B）**经伙伴裁定不执行**，理由是会制造
  Calico 静默失效风险且收益不匹配。
⇒ ★★ **本包不含任何 A/B 数据**；凡引用本节，只能引用「静音覆盖 45.5%」等**已实测否定结论**，
**不得**把「未做的实验」表述为「已验证结论」。

---

## 二十六、D 段白名单从模拟到真下发：一份可复核的落地记录（V-255~V-285，2026-10-06/08 实测）

> 第二十四 / 二十五章停在「未下发」。本章是**真下发**那一轮的全部判据：
> 改了什么、怎么验、差点误判成什么。**所有数字都是三节点现场读数**，不是推演。

### 26.1 先校正三个前提（这三条校正比结论本身更值钱）

| 项 | 原先的说法 | 实测 |
|---|---|---|
| kubeadm 的 drop-in 在哪 | 「`/etc/systemd/system/kubelet.service.d` 不存在 ⇒ kubeadm 没给 drop-in」 | ★ 安装在 **`/usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf`**；只查 `/etc/` 会得出「没有」 |
| 加 `-v` 是否必须覆盖 `ExecStart` | 「必须整体覆盖，否则 kubelet 起不来」 | ★ **本环境不需要**：`10-kubeadm.conf` 里 `KUBELET_EXTRA_ARGS` 出现 **2 次**，`ExecStart` 已引用该变量 |
| worker 是否仍是盲区 | 「本批只改了 master ⇒ worker 的 verbosity 还是 0」 | ★ **三节点 `/etc/default/kubelet` 同为 `-v=4`**，`/etc/default/kubelet` 是**集群级一致写入点**，不是 per-node 状态 |

- **权威读法**：`systemctl show kubelet -p DropInPaths -p FragmentPath -p Type` —— 直接给真实路径，别猜 `/etc/` 或 `/lib/`
  （V-182：**kubeadm 默认不在 `/etc/systemd/system/` 建 drop-in**，配置落在发行版目录里 ⇒
  「`/etc/.../kubelet.service.d` 不存在」证明不了「kubeadm 没给 drop-in」）。
- 正确做法是**只改 `EnvironmentFile`（`/etc/default/kubelet` 的 `KUBELET_EXTRA_ARGS`）**，不碰 `ExecStart`
  （V-180：`verbosity` 完全可调且**配置生效**，三节点同为 `-v=4` ⇒ 「某个节点没调」要以该节点实查为准）；
  前提是**逐节点确认** `ExecStart` 已含 `$KUBELET_EXTRA_ARGS`（V-255 / V-260）。
- ★★★ **「实验范围」≠「配置状态」**：把「我这批只改了 master」这个**动作记录**，外推成「worker 还是原配置」这个**未验证状态**，
  是凭空结论的典型来源。凡写「某节点是某状态」而未在该节点实查过，一律标**未验证**（V-285）。
- 改前 sha256 三节点同为 `2737f011…`、改后同为 `020d7eda…`，PID 均更换、`is-active=active`、集群 3/3 Ready、23 pod 全 Running。

### 26.2 提高 verbosity 买到了什么：探针日志，不是取证面

| 项 | 实测 |
|---|---|
| `-v=4` 后近 3 分钟按来源分档 | `prober.go` **1,500** 条（`/readyz` `/livez` 探针）、`http.go` 732、`kubelet.go` 312、**`httplog.go` 0** |
| `-v=4` vs `-v=6` | ★ **「握手失败可见 / 认证请求 8 字段可见」两点完全一致 ⇒ `-v=6` 零增益**（V-284） |
| 等级变化体现 | 在**输出量**上，不在标记形态上（`-v=6` 下最高仍是 `I1008`，`T` 级 0 条） |

⇒ **取证面（`httplog.go:135`）的记录量与 verbosity 无关**：它只在**真有 10250 访问时**才产生
⇒ **日志里 `httplog` 稀少不代表判据失效，必须先制造一次 10250 访问再判**（V-261 / V-271 同族）。

**`I1003` 不是行号，是「1000 + 档位」的固定标记**：实测 `-v=1` 与 `-v=6` 都产生同一形态的 `I1003`，
标记**不随档位变化**（V-183）。⇒ 判「日志级别改没改」只能看**输出量**（同一次 10250 访问在 `-v=4` 与
`-v=6` 下的条数），不能靠「标记看起来变了没有」；把它当「文件名:行号」去源码里对号入座，一定对不上。
★ 这与 `jsonpath | tr | grep -c` 把空行当次数是同一族错误：**形态相似 ≠ 语义相同**。

**两条把「工具用法错」读成「判据失效」的陷阱**

| 写法 | HTTP 码 | journal 留痕 | 真因 |
|---|---|---|---|
| `curl hxxps://127.0.0.1:10250/pods` | **000** | 0 条 | kubelet **自签证书**，客户端不信任 CA ⇒ TLS 握手失败（不是 401，也不是「不记录」） |
| `curl -sk hxxps://127.0.0.1:10250/pods` | **401** | 6 条（8 字段齐全） | `-k` 跳过校验 ⇒ 请求真正到达应用层 |
| `admin.conf` 只取 `--cert` 不给 `--key` | **000** | — | `admin.conf` 是 **kubeconfig YAML**，证书是 base64 字段，不是 PEM 文件；`--cert` 与 `--key` **必须同给**（V-257） |

⇒ **`HTTP=000` 有两种完全不同的成因**（TLS 握手失败 / 连接被拒），都不留痕但**结论方向相反**
⇒ 必须读 stderr 区分：`curl -v … 2>&1 | grep -iE 'SSL|TLS|error|refused'`。
⇒ **凡对 10250 做探测，`-k` 是必选项**，否则测的是证书信任而不是留痕能力（V-284）。
⇒ worker 的 `kubelet.conf` 与 master **形态不同**：worker 是 **文件路径引用**且 cert 与 key **同路径**
（`client-certificate` 与 `client-key` 都指向 `kubelet-client-current.pem`，该文件含两个 PEM 块）
⇒ 写脚本前先 `grep` 确认字段名是 `client-certificate-data`（base64 内嵌）还是 `client-certificate`（路径）（V-259）。

### 26.3 401 / 403 / 200 三档**全部留痕**（推翻「10250 零应用日志盲区」）

| 档位 | 留痕 | 测点 |
|---|---|---|
| **401**（匿名） | ✅ 8 字段齐全 | master + node01 + node02 |
| **403**（kubelet 身份，`Node,RBAC` + `NodeRestriction` 下的**设计行为**） | ✅ | **node01 + node02** |
| **200**（`cluster-admin` 证书） | ✅ | master |

- 判据自证：按 `resp` 分档统计 401×1 + 403×2 · 反向对照 `resp=888` = **0**（不是恒真）（V-258）· 阳性对照 journal 同窗口千行级。
- **验证成功档必须用 `cluster-admin` 证书**，用 kubelet 身份永远只能拿到 403 ⇒ 别把 403 读成「配置坏了」。
- ★ 配对校验的坑：`openssl` 对**空输入**返回常量 `d41d8cd98f00b204e9800998ecf8427e`
  ⇒ **pubkey MD5 两行相同既可能是正常配对，也可能是两边都空**，必须先确认 `BEGIN` 块计数。

### 26.4 白名单不改鉴权：三类风险里没有一类是 403

| 谁 | 决定什么 |
|---|---|
| **审计策略（白名单）** | ★ **只决定「记不记」** |
| **RBAC** | ★ **决定「能不能访问」** |

白名单只有三类风险：**(a) 语法错**（降噪完全失效，等于没降噪）· **(b) 过度静音**（★ 唯一真风险，制造取证盲区）·
**(c) 覆盖不全**（部分降噪，不是故障）。**没有一类会导致 403** ⇒ 不必因为「怕 403」而不敢下发（V-264）。

**读权限必须走 SSAR，且必须 `--as`**

- `RoleBinding.roleRef.kind` 既可能是 `Role` 也可能是 `ClusterRole`，后者**同样受 RoleBinding 所在 namespace 限定**
  ⇒ 按 `kind` 分流采集权限会**整类漏掉「RoleBinding 引 ClusterRole」**（本例 `tigera-operator` 与 `tigera-operator-secrets`
  同名不同职责：前者 `list/get/watch secrets`，后者 `create/update/delete secrets`）（V-265）。
- `kubectl create -f ssar.json --as=system:serviceaccount:<ns>:<sa>`，读 `status.allowed` 与 **`status.reason`（直接给出授权来源）**。
  **不加 `--as` 会问「我自己」**：执行者是 cluster-admin 时任何查询都返回 `allowed=True`、reason 是 `kubeadm:cluster-admins` ⇒ **结果毫无意义**。
- 旧结论「41 个 ClusterRole 反向缺口 79 项 ⇒ 按实测下发必持续 403」是**拿错基线**算的：D 段四身份一个都不在那 41 个里，
  实测读集 ⊆ 各自 RBAC 权限全集（权限规模 455/232/231/203 vs 读集 75/28/10/50 = 覆盖 16% / 12% / 4% / 25%）（V-266）。

### 26.5 生成器与模拟器**必须同构**，否则模拟结论不能背书

| | 模拟器的候选 A | 生成器的候选 A（真实形态） |
|---|---|---|
| 构造 | 五 verb 全给 + 该身份资源全集 | ★ 按 `frozenset(verb)` **分组**，同组共用一条规则 |
| 规则数 | 4 条 | **19 条**（7/3/4/5），资源 42/27/16/8 = 93 |
| 语义 | 「凡实测过的资源，五个 verb 全静音」 | ★ 「**只静音该资源上实际发生过的 verb**」 |

- 粗粒度版会把「该身份在某资源上**从未用过**的 verb」一并静音 ⇒ **本身就是过度静音**，而模拟器却判「无过度静音」
  ⇒ **近似形态的验证结论不能外推到精确形态**（V-268）。
- ★ **「规则数」是最廉价的同构性检查**：两个脚本对同一输入给出不同规则数，几乎必然是构造逻辑分叉。
- 审计策略的 `verbs` 是**规则级扁平列表**，与 `resources` 是笛卡尔积 ⇒ **无法表达「资源 A 只静音 get、资源 B 只静音 watch」**
  ⇒ 下发时必须**按该资源上实测到的 verb 集合分组**；违反这条的后果不是「不精确」，而是**过度静音**（V-269）。
- **安全方向**：★ **宁可欠静音（多留可见记录），不可过静音（遮掉取证面）**。
- 三候选裁定：A（逐身份 · 按 verb 分组）规则 4 条 / 覆盖 157/157 / 零过度静音 / 零越权 ⇒ **可下发**；
  B（并集）有 **8 项越权授予**（`secrets` / `clusterrolebindings` / `clusterroles` / `configmaps` /
  `customresourcedefinitions` / `mutatingwebhookconfigurations` / `nodes/status` / `namespaces`）⇒ 不可下发（V-267）。
- **幂等判据必须与待下发内容同一粒度**：写成「`users` 含控制环身份即视为已下发」时，一条历史遗留规则
  （两身份 + `endpoints` 的 `get/update`）会把真实待办**静默跳过**；且同一个宽口径在落盘断言里又会把那条历史规则数进来（得「3 ≠ 2」）。
  ⇒ **幂等检查与落盘断言必须共用同一个函数**（两处各写一套口径时，漂移会互相掩盖）（V-283）。

### 26.6 下发与生效：顺序决定成败，重建耗时必须实测

- 生效方式：**`kill -TERM <apiserver PID>`**（`systemctl restart kubelet` 不换 apiserver 进程）；
  PID **2177 → 7087**，重建耗时**约 60 秒**（V-270）。
- ★★★ **`sleep 12` 后 PID 未变不能判「策略未生效」** —— 那只是重建还没完成；必须**轮询 6443 端口**直到通再看 PID。
  这段时间 `kubectl` 全部 `connection refused`，是**重启窗口，不是打坏集群**（V-272）。
- ★★★ **`rules` 是顺序匹配、第一条命中即终止**，白名单段必须排在兜底段**之前**：
  实测 25 条 rules，`[0]` 匿名降噪 / `[1][2]` 历史降噪 / `[3]~[21]` D 段白名单 19 条 / `[22]~[24]` 兜底
  ⇒ 首条索引 3 < 22 才成立。若白名单被追加到兜底之后，**降噪 100% 失效且语法完全合法、无任何报错**
  ⇒ 下发前必须把它做成断言（`level: None` 与 `level: Metadata` 都「看起来对」，**只有相对顺序决定成败**）（V-273）。
- ★★ **白名单只对 `objectRef.resource` 非空的请求生效**：非资源请求（`/api`、`/healthz`、`/version`）匹配不上任何规则，
  一路落到兜底段 ⇒ **必然留痕，这是正确行为**。判定「白名单是否生效」**必须先按 `resource` 非空过滤**，
  否则会把非资源请求算成漏静音（首次统计正是栽在这里：误报 3064 条残留，拆开后真值为 0；同窗口 5258 条有 `objectRef`
  的事件里 `resource` **100% 非空**）（V-274）。
- 落盘前四项验证：① YAML 可解析 ② 候选 A 规则数 == 19 ③ 兜底段仍 ≥ 2 条 ④ 匿名探针降噪段仍在。

### 26.7 验证：先造阳性对照，再谈降噪有没有效

| 阶段 | 做法 | 结果 |
|---|---|---|
| 首次验证 | 下发后等 150 秒直接统计敏感面 | **8 个敏感面全部 0** ⇒ 脚本判「过度静音，须回滚」 |
| **阳性对照** | ★ 主动 `kubectl get` 八个敏感面各一次再统计 | ★ **8 个全部 = 1 条，全部留痕** |

- 50~110 条事件的窗口里，敏感面访问本就稀少（基线约 1.41 MB/分钟，敏感面占比 < 2%）⇒ **「0 条」极可能是样本不足**
  ⇒ 不做这一步就回滚，会把一次**成功的下发误判为失败**（V-271）。
- **降噪精度的直接实证**：残留 CRD 记录逐条归因 —— `profiles` × 9 来自 `system:kube-controller-manager`（不在白名单 ⇒ 正确留痕）、
  `felixconfigurations` × 1 来自我自己的 `kubernetes-admin`、`tiers` × 9 是 `calico-kube-controllers` 的 **`create`**（不在 D 段五 verb 内 ⇒ 正确留痕）。
- **同源对比（三个数不能混用）**：

| 指标 | 下发前 | 下发后 |
|---|---|---|
| D 段身份事件占比 | **52.5%** | **15.6%**（−36.9pp） |
| D 段 × 五 verb × `resource` 非空 | 2937 | **0** |
| 总产出 | 0.47 MB/分钟 | 0.51 MB/分钟（**+8%，未降**） |

⇒ ★★★★ **「候选 A 已把降噪做完」是错的表述**。准确说法是：**D 段四身份的读类噪声从 52.5% 压到 15.6%，
但集群总产出由不在白名单内的控制环心跳主导**（`kube-controller-manager` / `kube-scheduler` 的 `update leases`，
两项合计约占新增事件 22%），本候选不覆盖（V-275）。
- ★★★★ **可比性三要件**：① 同一数据源（同一份日志切分，不是两次独立采集）② 同字段口径 ③ 覆盖时长已知。
  违反任一条，差异就**不可归因到被测变更**：本例同一指标两种测法差 **3 倍**（60 秒独立窗口 1.41 MB/分钟 vs 同源 0.47 MB/分钟），
  差异里混了「负载变化」与「降噪效果」⇒ 拿它相减得出「降噪 66%」是错的（V-276）。**本条域无关，适用任何变更前后对比。**

### 26.8 journald 限流：用 drop-in，且必须验「配置真被读取」

- 写 `/etc/systemd/journald.conf.d/10-kubelet-verbosity.conf`（`SystemMaxUse=2G` + `SystemKeepFree=1G`），
  **不改** `/etc/systemd/journald.conf`（其 `SystemMaxUse` 是**注释态**第 27 行，改厂商配置不利于回滚）；回滚 = 删文件 + 重启 journald。
- 四项验证缺一不可：① 文件已写入 ② ★ **配置真被读取**（`systemd-analyze cat-config systemd/journald.conf` 输出含 `SystemMaxUse=2G`）
  ③ journald 重启后仍可写（`logger -t <tag>` 后 `journalctl -t <tag>` 命中 1 条）④ ★ kubelet 未受影响（`active` + `cmdline` 含 `-v` + journal 仍留痕）。
  **第 ② 项最容易漏**：写完文件 + 重启成功**不能证明配置生效**（V-263）。
- **留存窗口代价**：2G 上限约 **2 小时**触顶轮转；要更长留存必须**降 verbosity 档位**，journald 限流不能替代降档。
- **日志产出速率的三种测法**：① 短窗口行数换算 —— 同一环境两次取样差 **60 倍**，不可靠；
  ② `du -sb /var/log/journal` 前后差 —— **结构性失效**（journal 文件预分配）；③ `journalctl --disk-usage` 前后对比 —— **唯一可用**，只给量级。
  ⚠ **禁止写「每天精确 N GB」**（V-262）。

### 26.9 这一章最该记住的三条

1. ★★★ **重定向必须在提权内部**：`SUDO tr '\0' ' ' < /proc/$PID/cmdline` 的 `<` 由**非 root 的 shell** 执行，
   打开失败后 `tr` **回退去读 stdin**，而 `SUDO` 包装器**正在从 stdin 读密码** ⇒ **凭据被回显进工具输出**。
   正解：`SUDO sh -c "tr '\0' ' ' < /proc/$PID/cmdline"`（V-256）。
2. ★★★★ **「用错路径查」与「真不存在」输出完全一样**：Edge 的 profile 目录是 `User Data`（有空格）、Chrome 是 `UserData`，
   采集器写成后者 ⇒ `exists=False`，而文件真实存在且 12.8 MB。**路径本身必须是断言对象**，不能假设拼对了（V-277）。
3. ★★★ **静置基线与实验窗口都只统计「目标相关条目」**，不能用窗口总行数当留痕判据（kubelet 本就在持续输出 housekeeping）。

---

## 二十七、审计「看得见什么」的四条边界与三个方向性错误（V-124~V-143，v2.9.25 接线）

> 本章与前面各章的分工：§十五~§二十六 讲**怎么调策略、怎么降噪、怎么验证生效**；
> 本章讲**审计本身的信息天花板**——哪些东西无论怎么配档都拿不到，以及哪些判据的方向是反的。
> 现场顺序建议：先读 27.1 定位「这次要的证据在不在档内」，再读 27.2 找替代证据源。

### 27.1 档位不是「越高越好」，而是「决定你能拿到哪个字段」

四档矩阵（namespace × user 双维度，唯一变量=档位）的结论：**信息量随档位不是线性增长**（V-124）。
最反直觉的一条：**`exec` 命令在 `Metadata` 档就能拿到**，升到 `Request`/`RequestResponse`
换不来额外信息（V-125）⇒ 为了查「谁在容器里执行了什么」，**不必先要求升档**，
升档的代价（噪声与存储）是白付的。

`sourceIPs` 能区分**三层来源**（节点 / 容器内身份 / 外部），这是判「操作来自哪里」的主字段（V-126）。
★ 判读时注意：来自节点的请求**不代表是节点上的人在操作**——kubelet 代理的 exec 也会显节点 IP。

**降噪有另一面**：`None` 档等于给攻击者预留盲区（V-129）。把某个噪声源整体降到 `None`,
在噪声归零的同时也把该 namespace 下的**所有操作**从审计里删掉了 ⇒ 降噪方案必须逐个 namespace
核「降噪对象是否与其他高价值对象共处一档」。

### 27.2 审计有四类「结构性看不见」，必须换证据源

**① 前链零痕迹。** 攻击路径 × 证据源分段实测：**前链（含一次成功逃逸）在 apiserver 审计里零痕迹**（V-127）。
⇒ 找不到「怎么进来的」不是审计配错了，是**这一段不经过 apiserver**；前链要回主机侧
（`windows-persistence-triage` / `linux-ir-checklist`）与容器运行时侧（`k8s-workload-and-container-runtime-forensics`）找。

**② kubelet journal 不是 exec 的可靠证据面**——`ExecInContainer` 实测计数为 0（V-134）。
★ 这一条**推翻了**「exec 一定在 kubelet 日志留痕」的常见预期，别再拿 journal 当 exec 的证据源。

**③ 特权 Pod 读宿主 `admin.conf`：逃逸链最关键的一跳，且审计零痕迹**（V-135）。
⇒ 「审计里没有异常」+「集群被完全接管」可以同时成立。判逃逸要看 **Pod spec 的挂载面**
与宿主 `/etc/kubernetes/` 的访问，而不是审计。

**④ worker 节点没有 apiserver 审计目录，且 kubelet 匿名面默认已关**（V-140）。
⇒ 在 worker 上找 `audit.log` 找不到是**正常的**；反过来，「kubelet 匿名访问被拒」是默认态，
不能当成「加固过」的证据。

### 27.3 对象与凭据：三处「看起来干净」的假象

**Static Pod 不是「零痕迹」，真判据是「基线外新增 mirror pod」**（V-128）。
控制面节点的 `manifests` 目录天然有多个 static pod，判恶意要**与基线对比取差集**,
而不是「该目录有文件」。

**RBAC 后门要 `Request` 档才拿得到**，且 **SA token 在 v1.37 走 `TokenRequest`**（V-136）。
配套的一条更关键：**「查 SA 的 `secrets` 列表」恒为 0，不能据此推「该 SA 无凭据」**（V-138）——
这是 v1.37 时代最典型的假零，与 V-517「表为空是导不出」同属「空结果先怀疑机制」。

**admission webhook 后门（`MutatingWebhookConfiguration`）**：审计能**同时看到「提交态」与「改写态」**（V-143）。
⇒ 这是少数「审计天然给了你对照」的场景：如果提交的 Pod spec 与实际落地的 spec 不一致,
中间就是 webhook 改的。看到对象被改写就去查 webhook 配置，别只在 Pod 上找。

### 27.4 两个方向性错误：判据的符号搞反了

**「端口 open ≠ 可利用」**：kubelet 匿名面与 etcd mTLS 的阳性对照实测（V-130）。
open 只是必要条件；判「可利用」必须补**一次成功的无凭据操作**。

**runc 版本判据方向错的代价**：1.4.0 被判成「低于 1.1.2 ⇒ 受该 CVE 影响」（V-141）。
版本比较的**边界条件**（预发布标记、发行版回移补丁）会让「小于」这个判断失效。
⇒ 报「受某 CVE 影响」前，先写清「我的比较函数在什么输入下会给出相反答案」——
这与 `acceptance-criteria-selfcheck.md` 的验收纪律是同一件事。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A37** → V-124 / V-130 · **A39** → V-277 · **A40** → V-273 / V-283
- **A240** → V-201

## 附：有真实 endpoint 的 40 个 Service 并发（v2.10.69 · V-1529）

```text
环境: v1.37.1 三节点，kube-proxy iptables 模式，calico 3/3 Ready
后端: nginx:1.27-alpine ×3 副本，跨 2 节点，EndpointSlice 3/3 ready=true
批量: kubectl apply 一次提交 40 个 ClusterIP Service（同 selector）
  apply 提交耗时 1272 ms（created=40）
  40 slices / 120 ready endpoints 端到端 1546 ms（以提交时刻为 0 点）
  逐服务抽查 40/40 返回 'Welcome to nginx'（OK=40 NG=0）
  svc=41 / endpointslice=41；删 ns 后回基线
边界: 3 节点不可外推 >50 节点；宿主机 iptables/nft 规则增量未取到（sudo 需交互口令）
```

★ 判「数据面通」的硬条件是 `EndpointSlice.conditions.ready=true` 且条数 = 副本数，
不是「Service 存在」；V-1516 的「无 selector Service」只覆盖控制面，**不能外推**到有真实后端的场景。

## 附二：kube-proxy 被关闭时的 Service 数据面（v2.10.70 · V-1533）

```text
kube-system/kube-proxy DS: DESIRED=0 READY=0, NODE SELECTOR = kube-proxy=disabled,kubernetes.io/os=linux
节点: 无 kube-proxy 进程；systemctl is-active kube-proxy = inactive
规则面: iptables -t nat -S 全表 6 行（无 KUBE-SERVICES / KUBE-SEP-*）
        nft list table ip nat 只有 198.51.100.10:443（Service VIP，示例地址） → :6443 redirect + 空 KUBE-KUBELET-CANARY
        nft ... | grep -c kube = 0；ipvsadm -Ln = 0 行
数据面: 41 个 Service 的 EndpointSlice ready；pod 内 wget 抽检 3/3（上一版 40/40）
⇒ 规则数不能当 Service 生效判据；本集群 VIP→pod 的实现未定位（已登记为边界）
```

- **A675** → V-1533

## 附三：Service VIP→pod 的实现路径（v2.10.71 · V-1537）

```text
kube-proxy DS: DESIRED=0（nodeSelector kube-proxy=disabled），无进程
iptables -t nat -S: 6 行；nft 含 kube 11 行（均为 kubelet 自身 6443 redirect）
★ bpftool cgroup tree:
   321 cgroup_inet4_connect → calico_connect_v4
   325 cgroup_inet6_connect → calico_connect_v46
bpftool prog list: name 含 cali 的程序 95 个（sched_cls cali_tc_preamble 等）
bpftool map dump name cali_v4_nat_fe3: 35 条前端（prefixlen/addr/port/protocol/saddr）
抽样一个真实 ClusterIP（小端换算后）在 nat_fe3 命中 1 次；地址不外带
FelixConfiguration.spec.bpfEnabled = false  ← 与实际数据面相反，不能当判据
⇒ Calico eBPF 在 connect() 时改写目的地址（cgroup 钩子 + tc + cali_v4_nat_*）
```

- **A679** → V-1537

## 附四：VIP→pod 改写的动态取证（v2.10.73 · V-1541）

```text
同一笔连接两处取样：
  用户态 strace -e trace=connect curl http://<ClusterIP>/
    connect(4, {AF_INET, sin_port=htons(80), sin_addr=inet_addr("<ClusterIP>")})
  内核 bpftrace kprobe:tcp_v4_connect /comm=="curl"/
    KERNEL comm=curl dst=<pod IP>
⇒ 差值区间只含 cgroup/connect4（calico_connect_v4）⇒ 改写发生在 syscall 内、tcp_v4_connect 之前
```

## 附五：eBPF 数据面的开关在哪（v2.10.73 · V-1542）

```text
Installation default .spec.calicoNetwork.linuxDataplane = BPF   ← 真开关
tigera-operator deploy env：无 BPF 字样（参数走 CR）
calico-node env：FELIX_* 常规项，无 BPF 开关
FelixConfiguration default .spec.bpfEnabled = false              ← 覆盖位，不代表数据面
旁证：bpftool cgroup tree | grep -c calico_connect = 2；bpftool prog list | grep -c 'name cali' = 95
版本：calico/node v3.33.0 · tigera-operator v1.44.0
```

- **A683 / A684** → V-1541 / V-1542
