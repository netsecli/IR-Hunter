> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# K8s 四层取证：etcd 离线 / NetworkPolicy 生效 / 服务网格 / 云元数据

> 本文件对应专家包（v2.10.130）。**面向「审计日志覆盖不到的四层」**：存储层（etcd 快照离线）、
> 网络层（策略是否真的落核）、服务网格层（Envoy sidecar 的流量证据面）、云层（元数据面是否可达）。
>
> 实测环境：kubeadm **v1.37.1** 三节点（master / node01 / node02）｜containerd **2.2.2**｜Calico（tigera-operator 模式）**v3.33.0**｜etcd **3.7.0**｜runc 1.4.0｜内核 `7.0.0-38-generic`
> 实测日期：2026-10-18｜全部操作在授权隔离实验网段内完成，实验对象已逐项回读清理
> ★ 分工：控制面审计见 `k8s-controlplane-audit-and-attack-paths.md`；工作负载与运行时见 `k8s-workload-and-container-runtime-forensics.md`。**本篇讲审计日志天然覆盖不到的三层。**

## 占位符还原表

| 占位符 | 实际取值 |
|---|---|
| `<IMDS-BASE>` | `169.254.169.254` 的 **80** 端口，协议为**明文 HTTP（非 TLS）** |
| `<POD-IP>` / `<NODE-IP>` | 现场实际 Pod / 节点地址 |
| `<ETCD-CA>` `<ETCD-CERT>` `<ETCD-KEY>` | kubeadm 默认在 `/etc/kubernetes/pki/etcd/` 下的 `ca.crt` / `server.crt` / `server.key` |

---

## 零、一句话结论

**审计日志（apiserver audit）不覆盖这四层，而它们恰好是攻击者留在「系统之外」的四类足迹。**

| 层 | 审计为什么不覆盖 | 这一层能给什么 | 这一层给不了什么 |
|---|---|---|---|
| **存储层 · etcd** | 直读 etcd 不经 apiserver | **对象的最终状态 + 每个对象最后一次变化的 revision**；被删对象的名字与删除 revision（压缩前） | **谁**改的（etcd 没有身份概念） |
| **网络层 · CNI** | Pod 间流量不过 apiserver | 策略**是否真的在核内生效**（`cali-po-*` 链 + 注释串自证）；被拦流量的**包计数**；**开了 `action: Log` 才有逐包五元组** | 默认配置下**读不出**谁访问谁、什么时间 |
| **服务网格 · Envoy** | 数据面 sidecar 与 apiserver 无关 | **谁在何时访问了哪个路径**（access log 逐条：源 IP + 响应码 + UA + 请求 ID）+ 连接/请求统计 + 生效配置快照 + 证书状态 | 历史留痕**易失**（容器日志轮转即丢，无集中日志后端不构成审计）；`X-Forwarded-For` 可伪造 |
| **云元数据 · IMDS** | 元数据服务是节点/云的本地服务 | 容器**能否**拿到云凭证（这决定事件性质） | 节点侧**任何**可读留痕（实测） |

★★★ **三条共同判据**：**「审计里没有」不等于「没发生」**。反过来也成立 —— **etcd 里有对象也不等于有人用 API 建过它**（可能是控制器自建）。

★★★ **另有三条「保质期」必须先问**（本版全部实测）：① etcd 的删除证据**只保到 `finishedCompactRev`**，压缩后连名字都查不到（§2.5）；
② 网络侧计数器**只要策略重下发就归零**，不是历史总量（§4.3）；③ 「曾有拒绝策略」**核内零残留**，只有 Felix 日志记得（§4.4）。

---

## 一、etcd 快照：三条取数路径，只有一条是一致快照

### 1.1 路径对比（同一台 master 实测）

| 路径 | 命令 | 产物 | 一致性 | 现场可用性 |
|---|---|---|---|---|
| **① 快照导出**（首选） | `etcdctl snapshot save <file>` | 13.4 MB | ✅ **一致**（服务端流式导出，带 revision 与 hash） | 需集群**活着**、需 etcd 证书 |
| **② 热拷数据文件**（兜底） | `cp /var/lib/etcd/member/snap/db <file>` | 16.8 MB | ❌ **会漏最近写入**（见 1.2） | 集群**死了也能拿** |
| ③ 只拿 WAL | `cp -r /var/lib/etcd/member/wal` | — | 需 replay，**不作为取证交付物** | 仅在研究场景 |

★ 快照比数据文件**小**（13.4 vs 16.8 MB）不是数据缺失 —— 导出过程会压实空闲页。

### 1.2 ★★★ 热拷会漏最近写入：8 次里漏 6 次

**实验设计**：每轮先 `etcdctl put` 一个唯一 key，再立刻 `cp` 数据文件，然后用离线解析器读该 key 是否在拷贝里。

| 条件 | 「刚写的 key 已在热拷里」 |
|---|---|
| **写完立刻 cp** | **2 / 8**（漏 6 次，75%） |
| **写完等 1 秒再 cp** | **8 / 8** |

漏的那些轮次，拷贝的 `max_rev` **恰好等于写入 revision − 1**：

```
iter=1 put_rev=844465 copy_maxrev=844464 thiskey=MISS
iter=4 put_rev=844470 copy_maxrev=844469 thiskey=MISS
```

⇒ **etcd 的后端提交是批量的（毫秒级窗口），热拷拿到的落盘状态会比内存状态落后；落后量恰好是「未刷盘的最后一个 revision」。**

★★★ **现场含义（这条最要命）**：攻击者**刚建的**后门 ClusterRoleBinding / webhook / Secret，用 `cp` 抓下来的库里**可能根本不存在**，而你会把它读成「查无此物」。

**正确做法**：`cp` 之前先记下当前 revision，`cp` 之后再取一次；两者不等就说明**这一份不是终态**，只能当「下界」用。

### 1.3 ★★★ `etcdutl snapshot status` 对热拷照样 rc=0 —— 这是假阴性

| 对象 | `snapshot status` 结果 |
|---|---|
| 正常快照 | `rc=0`，`HASH=9567c458`，`REVISION=843949`，`TOTAL KEYS=724` |
| **热拷的 member/snap/db** | **`rc=0`**，`HASH=44db37fb`，`REVISION=843950`，`TOTAL KEYS=724` |

两者都能算出 hash、都能报出 key 数。

⇒ ★★★ **「status 能跑通」不能证明「这份快照是一致快照」**。工具在这里只验证 bbolt 结构可读，不验证「是否漏写」。
**判据必须换成「revision 与采集时刻是否对得上」**，不能靠工具退出码。

### 1.4 ★ 静态加密：先判「有没有开」，再决定要不要解

拿到 `snap/db` 之后，第一个要判的不是「怎么解」，而是**这个库是不是明文的**。

**etcd 默认未启用静态加密 ⇒ db 文件明文可解出 JWT 与私钥**（V-137）。
实测样本里，`16.8 MB` 的 `member/snap/db` 直接含**集群全部键值**，其中就有
ServiceAccount 的 JWT 与私钥材料。⇒ 这条判据有两个方向的用法：

- **取证方向**：不用去 apiserver 找 token，直接从 db 里取，且**取到的是当时快照那一刻的**；
- **加固核查方向**：`secret` 在 db 里能读出明文，就说明 `--encryption-provider-config`
  **没生效**（配了但没传给 apiserver、或 provider 顺序写错，都会静默不加密）。

★ 与 §三 的差集配合：既然 db 是明文的，很多「审计里查不到」的对象，
在 db 里其实**有完整记录**——不要因为审计缺条目就判「对象不存在」。

---

## 二、离线解析：不必装 bbolt / go / etcdctl

现场常见约束：**分析机在内网、装不了 go、也没有 bbolt**。实测用**纯 Python（零第三方依赖）**即可完整读取快照。

### 2.1 布局（etcd 3.7 实测，3.4~3.7 同族）

```
bbolt 文件
├─ page 0 / page 1 : 两个 meta 页（magic 0xED0CDAED, version=2, 取 txid 大者）
└─ 顶层 bucket: alarm / auth / authRoles / authUsers / cluster / key / lease / members / meta
   └─ bucket "key"（扁平，约 3000+ 条 = 历史版本 + tombstone）
        bbolt key = 主rev(8B 大端) + '_' + 子rev(8B 大端)      ← 17 字节
        bbolt val = protobuf mvccpb.KeyValue
                    {1:key, 2:create_rev, 3:mod_rev, 4:version, 5:value, 6:lease}
```

★ 与「按路径分桶」的旧资料不同：**etcd 3.7 的 `key` 桶是扁平的**，全部对象在同一桶里靠 bbolt key 的 revision 排序。照老资料找子桶会一无所获。

### 2.2 阳性对照：与 live `etcdctl` 逐 key 一致

同一时刻取快照 + live 列举，逐 key 对账：

| 项 | 数 |
|---|---|
| live `/registry/` key 数 | 723 |
| 快照解析出的存活 key 数 | 733 |
| **共同** | **723（live 全部命中，0 缺失）** |
| 仅 live | **0** |
| 仅快照 | 10（全部是 `crd.projectcalico.org/ipamhandles/...`，取快照后被 Calico IPAM 回收） |

稳定资源面逐类完全一致（差 = 0）：`clusterroles` 87 · `clusterrolebindings` 74 · `secrets` 11 · `namespaces` 6 · `serviceaccounts` 56 · `pods` 23 · `validatingwebhookconfigurations` 1。

⇒ 解析器不是「能读」，而是**读得准**（V-573）。

### 2.3 ★★★ tombstone：名字能还原，删除时间必须从 bbolt key 取

删除一个对象后再取快照，同一 key 会出现两条记录：

```
mod_rev      create_rev   version  lease  rev来源      状态
844634       844634       1        0      protobuf   存活
844639       0            0        0      bbolt_key  删除(tombstone)
```

★★★ **tombstone 的 protobuf 里只有 key，没有 revision 字段**（解出来全是 0）。
删除发生的 revision **必须从 bbolt key 的前 8 字节还原** —— 这是本工具与「直接解 protobuf」的做法之间**唯一的实质差别**，漏了它就拿不到删除时间。

⇒ 现场能力：**「某个后门 ClusterRoleBinding 是什么时候被删的」可以回答**（直到该 revision 被压缩）。

### 2.4 用法

```bash
# 总览（txid / 校验 / 条目数 / tombstone 数）
python3 etcd_snapshot_scan.py snap.db --stat

# 按资源类型统计存活对象
python3 etcd_snapshot_scan.py snap.db --ns /registry/

# 列出某类对象（按 mod_rev 升序 = 时间线）
python3 etcd_snapshot_scan.py snap.db --ns /registry/clusterrolebindings/ --since 844632

# 单个 key 的完整历史（含删除）
python3 etcd_snapshot_scan.py snap.db --key /registry/clusterrolebindings/<name>

# 只看最新态（机器可读，适合批量）
python3 etcd_snapshot_scan.py snap.db --key /registry/secrets/kube-system/x --latest
```

**必查清单**（后门最常落在这几处）：

| key 前缀 | 为什么查 |
|---|---|
| `/registry/clusterrolebindings/` | 提权持久化第一名 |
| `/registry/mutatingwebhookconfigurations/` | 拦截/改写所有对象 |
| `/registry/validatingwebhookconfigurations/` | 同上，且失败策略可断集群 |
| `/registry/secrets/` | SA token、镜像仓库口令、云凭证 |
| `/registry/serviceaccounts/` | 与 CRB 配对看 |
| `/registry/clusterroles/` | 新增的高权限角色 |

---

### 2.5 ★★★ 压缩（compaction）：删除证据有**保质期**，且压缩本身会留痕

> 本节把 v2.9.2「压缩会清 tombstone ⇒ 删除证据有保质期」从**推断**变成**实测**（V-577）。

**做法**（同一条 key，两次快照，中间只做一个动作）：

| 步 | 操作 | 观测 |
|---|---|---|
| ① | `put /irg4/tomb-<ts> v1` | rev **858527**，`version=1` |
| ② | `put` 同 key `v2` | rev **858528**，`version=2` |
| ③ | `del` 同 key | 删除后 revision **858531** |
| ④ | `snapshot save` → **A（压缩前）** | 13,402,144 B |
| ⑤ | **阳性对照**：`get <key> --rev 858528` | ✅ 读到 `v2`（旧版本仍在） |
| ⑥ | `compact 858532` | `compacted revision 858532` |
| ⑦ | **反证验证**：同一条 `get <key> --rev 858528` | ❌ `rpc error: code = OutOfRange ... required revision has been compacted` |
| ⑧ | `snapshot save` → **B（压缩后）** | 13,402,144 B（**大小一模一样**） |

用离线解析器读两份快照（`--stat` / `--key`）：

| 指标 | A（压缩前） | B（压缩后） |
|---|---|---|
| key 桶条目 | **1670** | **545** |
| tombstone | **1** | **0** |
| 不同 key 总数 | 544 | **543** |
| 该 key 的历史 | `858527 存活 / 858528 存活 / 858531 删除(tombstone)` | **`[MISS]` —— 彻底不存在** |
| `--latest` | `DELETED rev=858531` | `MISS rev=0` |

⇒ ★★★★★ **判据**：
1. **压缩前**，被删对象的**名字 + 删除 revision** 都能从快照里还原（`rev_from=bbolt_key`）；
2. **压缩后**，该对象**连名字都没有了** —— 快照里查不到不等于它不存在过，可能只是**被压掉了**；
3. **`finishedCompactRev` 就是保质期的边界**（下条）。

★★★ **压缩本身留痕，而且能读出压到哪个 rev**：`meta` 桶里 `finishedCompactRev` / `scheduledCompactRev` 在 A 中为 **857405**、在 B 中为 **858532**（**正好等于我们 compact 的目标值**）。⇒ 拿到一份快照就能回答「这段历史被压到哪个点」；**主动压缩本身就是反取证动作，会留下一个恰好可读的数**。

★★ **两个「看着像证据其实不是」**：
- **文件大小完全不变**（13,402,144 B，压缩前后一字不差，只有 sha256 变）⇒ **不能用体积判断压缩过没有**；
- `endpoint status` 的 `dbSize` 也不缩（13,402,112），只有 **`dbSizeInUse` 从 4,390,912 降到 3,936,256** ⇒ 空间要 `defrag` 才回收。

★★★ **解析器盲区（v2.9.3 修掉）**：`auth` / `authUsers` / `authRoles` / `members` / `members_removed` / `lease` / `alarm` / `cluster` / `meta` **全都是 bbolt 的 inline bucket**（`root_pgid=0`，条目内联在父页的 value 里）。v2.9.2 的解析器把这些桶的 value 直接丢成 `b""` ⇒ **这些桶一条都读不到**（也就读不到 `finishedCompactRev`）。现已支持，可用 `--bucket meta|members|authUsers` 直接看：

```bash
python etcd_snapshot_scan.py snap.db --bucket meta        # finishedCompactRev / storageVersion / term / consistent_index
python etcd_snapshot_scan.py snap.db --bucket members     # peerURLs / name（集群成员）
python etcd_snapshot_scan.py snap.db --bucket authUsers   # etcd 内置用户（空=没配 etcd RBAC）
```

★ `meta` 桶的 value 是 **17 字节复合编码**（主 rev 8B 大端 + `_` + 子 rev 8B 大端），**不是裸 8 字节** —— 按 8 字节读会把 `...5f0000...` 读成一堆错值。
★ 改完解析器必须**重新验证仪器**：与 live `etcdctl get /registry/ --keys-only` 全量比对，实测 **542/542 完全一致（两侧差集均为 0）**。

---

## 三、etcd ↔ 审计的差集：能做，但**没有 revision 锚点**

### 3.1 ★★ 审计里没有 etcd revision

实测一条 `create` 审计记录的全部 annotation：

```
{"verb":"create","user":"kubernetes-admin",
 "annotations":{"authorization.k8s.io/decision":"allow",
                "authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding ..."}}
```

⇒ **没有任何字段携带 etcd revision**。所以「审计事件」和「etcd 变更」之间**无法逐条对齐**，只能靠**时间窗**近似（V-574）。

### 3.2 可用的方法：双锚点 + 时间窗

1. 采集前取 `R0` = 当前 revision，并记**墙钟时间** `T0`；
2. 划定关注窗口（如「昨晚 02:00–04:00」），取窗口结束的 revision `R1` 与时间 `T1`；
3. 快照解析：筛 `R0 < mod_rev ≤ R1` 的对象 ⇒ **etcd 认为这段时间变了什么**；
4. 审计解析：筛 `T0 < requestReceivedTimestamp ≤ T1` 的事件 ⇒ **apiserver 认为这段时间发生了什么**；
5. **差集 = 对象变了但审计没有对应事件** ⇒ 降噪档位吃掉、审计被删、或该变更不经 apiserver（如控制器自建）。

★ **两个方向的误判都要防**：
- 差集非空 **不等于** 被入侵（控制器自建、GC、Calico IPAM 都会造成）；
- 差集为空 **不等于** 干净（攻击者可能就用被降噪的身份）。

### 3.3 边界

- etcd **不记身份**。要「谁」，只能回审计；审计被删就只能靠上游（Web 日志 / 堡垒机 / 云审计）。
- 压缩（compaction）之后，tombstone 与旧版本会被清除 ⇒ **删除证据有保质期**。取证前**先关自动压缩**（若策略允许），不要先跑 `compact`。

---

## 四、NetworkPolicy：先证明「真的在核内生效」，再谈流量

### 4.1 三段对照（同一对 Pod，实测）

| 阶段 | 操作 | 结果 |
|---|---|---|
| ① 无策略 | `wget <POD-IP>:8080` | **`HELLO-IR`**（通） |
| ② 加 `ingress: []` | 同上 | **`wget: download timed out`**（拦） |
| ③ 删策略 | 同上 | **`HELLO-IR`**（恢复） |

⇒ 策略**确实生效**。**但「生效」这件事不能只靠 `kubectl get networkpolicy` 证明** —— 那只是声明。

### 4.2 ★★★ 核内自证：先认对链名（**v2.9.3 实测订正，原写法被证伪**）

> ⚠ **v2.9.2 写的是「策略会变成 `cali-pi-knp/<ns>/<policy>`」—— 本版实测证伪**：Calico **v3.33.0**（iptables 数据面 / kubeadm / Ubuntu 26.04）里**不存在任何 `cali-pi-` 前缀的链**（`iptables-save | grep -oE "^:cali-pi-"` = 0 命中）。上一轮把**注释串里出现的策略名**误读成了**链名**。真实形态按策略种类分两种（V-575）：

| 策略种类 | 核内形态 | 权威锚点 |
|---|---|---|
| Kubernetes `NetworkPolicy` | 规则**内联**在**每端点**的 egress/ingress 链里，链名 `cali-po-<hash>`（hash 是内容指纹） | iptables 注释串 `KubernetesNetworkPolicy <ns>/<policy> egress` |
| Calico `GlobalNetworkPolicy` | ★ **两形态都实测出现过**：① `cali-po-gnp/<policy-name>`（策略级具名链，被 `cali-fw-*` 跳转）② `cali-po-<hash>`（规则直接内联在端点链里） | 注释串 `GlobalNetworkPolicy <name> egress`（**唯一稳定锚点**） |

实测（一条 egress 全拒的 K8s NP，与一条带 Log 的 Calico GNP）：

```
:cali-po-_WjOxLrq7AmL3nISxAzx - [0:0]                     ← K8s NP：按端点/内容哈希命名
[6:360] -A cali-po-_WjOxLrq7AmL3nISxAzx -m comment --comment "cali:zI4z5Mvj-0xhkDkr" \
        -m comment --comment "KubernetesNetworkPolicy ir-g5/ir-deny-egress egress"

:cali-po-gnp/ir-log-egress - [0:0]                        ← Calico GNP：按策略名命名
[8:480] -A cali-po-gnp/ir-log-egress -d <TARGET-IP>/32 -m comment \
        --comment "GlobalNetworkPolicy ir-log-egress egress" -j LOG --log-prefix "calico-packet: "
[8:480] -A cali-po-gnp/ir-log-egress -d <TARGET-IP>/32 -m comment --comment "cali:URrWk7FygFZQJcUg" \
        -j MARK --set-xmark 0x40000/0x40000
[8:480] -A cali-po-gnp/ir-log-egress -m comment --comment "cali:_RVbzj4TWQx0-6mq" \
        -m mark --mark 0x40000/0x40000 -j DROP
```

⇒ ★★★ **判据：只认注释串，链名一律当「展示信息」**（同名策略在两次实验里分别落在 `cali-po-gnp/ir-log-egress` 和 `cali-po-_X07nQw0qoCEIh-Sn6nh` —— **写死任何一种链名都会漏判**）：

```bash
iptables-save -c | grep "KubernetesNetworkPolicy <ns>/<policy>"   # K8s NP
iptables-save -c | grep "cali-po-gnp/<policy>"                    # Calico GNP
```

命中 ⇒ 策略**已落到内核**；API 有对象而两处都 0 命中 ⇒ 策略**没生效**（Felix 未同步 / 节点异常 / 投错了 API 组，见 §4.7）。

★ **按 Pod IP 搜 iptables 仍是一无所获**（实测 0 命中）：规则里不写 Pod IP，全部走 ipset / 端点链。**别用 `grep <POD-IP>` 判「有没有策略」**。

★★★ **同名重建时链名 hash 完全相同**（两次都是 `cali-po-_WjOxLrq7AmL3nISxAzx`、内层 `cali:zI4z5Mvj-0xhkDkr` 一字不差）⇒ hash 是**策略/端点内容指纹**，**不能用它区分「同一策略被下发过几次」**。

### 4.3 ★★ 被拦的流量：计数器能定量，但有三个致命边界

同一 Pod 连续打被拦连接，只改「打几次」这一个变量：

| 动作 | 计数（`iptables-save -c`） | 说明 |
|---|---|---|
| 基线（1 次 `curl -m 2`） | `[0:0]` | — |
| 再打 3 次 | `[6:360]` | **每次 2 个 SYN × 60 B** ⇒ 可定量到「连接尝试次数」 |
| 再打 3 次 | `[12:720]` | 严格线性，每次 +6 包 / 360 B |
| **删除策略 → 同名重建** | **`[0:0]`** | ★★★ **重下发即清零** |
| 重建后再打 2 次 | `[4:240]` | 只剩重建之后的流量 |

⇒ 计数器能回答「**自上次策略下发以来**被拦了多少次连接」，**不能**回答下面三件事：

1. **没有时间** —— 只有累计量，不给起点；
2. **没有源/目的/端口** —— 读不出是谁访问谁（要这个必须开 §4.5 的 LOG）；
3. **不是历史总量** —— 策略**删除再重建、或 Felix 重同步**都会归零。**读到 `[0:0]` 不等于「没被拦过」**，只等于「本次下发以来没被拦过」。

### 4.4 ★★★ 策略「被删掉」核内查不到，但 Felix 日志里有

实测：删除 `NetworkPolicy` 后等 **12 s** 逐项回读 ——

| 查什么 | 结果 |
|---|---|
| iptables 注释串 `ir-deny-egress` | **0 命中** |
| 端点链 `cali-po-<hash>` | **整条消失** |
| 相关 ipset | **0 个残留** |
| API 对象 | 已不存在 |

⇒ ★★★ **「曾有拒绝策略、后来被删」这件事，核内不留任何可证痕迹**。想证它只能去另一处：

```bash
kubectl -n calico-system logs <calico-node-pod> | grep -i "<policy-name>"
# 实测成对出现（带时间戳）：
#   felix/label_inheritance_index.go 187: Updating selector id=Policy(Name=..., Kind=KubernetesNetworkPolicy)   ← 建/改
#   felix/int_dataplane.go 2654: Received *proto.ActivePolicyUpdate ... id:{name:"ir-deny-egress" ...}
#   felix/label_inheritance_index.go 193: Deleting selector Policy(Name=..., Kind=KubernetesNetworkPolicy)      ← 删
#   felix/int_dataplane.go 2654: Received *proto.ActivePolicyRemove ...  id:{name:"ir-deny-egress" ...}
```

★★★ **判据**：`ActivePolicyUpdate` / `ActivePolicyRemove`（Felix 内部 proto 名）+ 时间戳 = 策略的**完整生命周期**，比核内可靠。本环境实测可回溯 **2 小时以上**（上一轮实验的 `ir-net/ir-deny` 删除记录仍在）。
★ 边界：这是 **container stdout**（kubelet `json-file`），本集群 `containerLogMaxSize` 未显式配置 ⇒ **默认 10 Mi × 5**，滚动即丢；它不是审计日志，**calico-node 重建/重启即可能冲掉**。

### 4.5 ★★★ 被拦的流量：一个 `action: Log` 就能拿到逐包五元组（默认没开，但**能开**）

v2.9.2 写「开源 Calico 没有流量日志层」—— **方向对、结论要收窄**：默认确实没有，但**不是做不到**。
Calico `GlobalNetworkPolicy` 支持 **`action: Log`（非终止：记一笔后继续往下匹配）**，Felix 会插入真正的 iptables `LOG` 靶：

```yaml
apiVersion: crd.projectcalico.org/v1        # ★ 组名见 §4.7，投错组完全不生效
kind: GlobalNetworkPolicy
metadata: { name: ir-log-egress }
spec:
  order: 100
  selector: projectcalico.org/namespace == "<NS>"
  types: ["Egress"]
  egress:
    - action: Log                           # 先记，不终止
      destination: { nets: ["<TARGET-IP>/32"] }
    - action: Deny                          # 再丢
      destination: { nets: ["<TARGET-IP>/32"] }
```

实测同一次连接尝试，三条通道全部可读，且**条数与计数器严格一一对应**：

| 通道 | 命令 | 实测 |
|---|---|---|
| journald 内核日志 | `journalctl -k --since -10min \| grep calico-packet` | **8 条（= 计数器 8 包）** |
| 环形缓冲 | `dmesg \| grep calico-packet` | 8 条 |
| **文件（可离线带走）** | `/var/log/kern.log` | 8 条 |

单条记录形态（这一层直接给出源/目的/端口）：

```
Oct 18 12:29:21 node01 kernel: calico-packet: IN=cali856fe97af83 OUT= MAC=... SRC=10.244.196.130 \
  DST=<TARGET-IP> LEN=60 ... PROTO=TCP SPT=56910 DPT=9 ... SYN URGP=0 MARK=0x80000
```

⇒ ★★★ **判据**：`grep -c calico-packet /var/log/kern.log` 与策略链计数器的**增量**同值 ⇒ 这层可用（`kern.log` 是累计文件，比之前先记下基线条数再对比）；
`IN=cali<12 位>` 是**端点 veth 名**，比 Pod IP 更稳（Pod 删了 IP 会回收；veth 名可与 `cali-po-<hash>`、Felix 日志里的 `name:"cali…"` 互相印证）。

★ 边界（必须同时说）：
1. **前提是事先写策略** —— 事件发生后才加 `Log`，只能记「之后」的流量；
2. 量大时会被限速（Felix `logActionRateLimit` + 内核 `printk` 限速），**限速丢记录无提示**；
3. 这是**内核日志**不是结构化审计：`journalctl`/`dmesg` 精度到秒，`/var/log/kern.log` 受 rsyslog 轮转；
4. 只有**匹配到 Log 规则**的流量才有记录 —— 没被策略判过的正常流依然无日志（要全量流量得上 Goldmane / Cilium / eBPF）。

### 4.6 留痕面总表（开源 Calico v3.33 · 默认 vs 可开）

| 面 | 默认 | 可开后 | 说明 |
|---|---|---|---|
| apiserver 审计（NetworkPolicy create/patch/delete） | ✅ 有 | — | 看**谁改了策略**，看不到流量 |
| 核内 `cali-po-<hash>` / `cali-po-gnp/<policy>` | ✅ 有 | — | 证明策略**已生效**；删策略后**立即消失** |
| iptables 计数器 | ✅ 有 | — | 只能定量「自上次下发以来」的次数 |
| **Felix 日志 `ActivePolicyUpdate/Remove`** | ✅ 有 | — | ★ 策略**生命周期含删除时刻**，唯一能证「曾被删」的面 |
| `conntrack` 连接表 | ❌ 读不到 | — | `/proc/net/nf_conntrack` 不存在（未开 `NF_CONNTRACK_PROCFS`），`conntrack` 命令未装 |
| **策略 `action: Log` → 内核日志** | ❌ 未开 | ✅ **实测可用** | 逐包五元组，落 `/var/log/kern.log` |
| `flowLogs*`（Goldmane / Whisker 聚合） | ✅ 已开（Goldmane + Whisker CR） | ✅ **已实测（V-589 / V-591 / V-1384~V-1389）** | FelixConfiguration 有 `flowLogsLocalReporter` / `flowLogsGoldmaneServer` / `flowLogsFlushInterval` / `flowLogsPolicyEvaluationMode`；集群有 `goldmanes.operator.tigera.io` / `whiskers.operator.tigera.io` CRD ⇒ **是可配项，不是「开源没有」** |
| CNI 日志 | ⚠️ 有限 | — | `/var/log/calico/cni/` 只记 CNI 插件调用，不记数据面 |

★★ **结论（v2.9.3 收窄后的口径）**：开源 Calico **默认没有流量日志层**。能拿到的最强证据是三件，**必须分开写、不能混成一句**：
① **Felix 日志里的策略增删**（含删除时刻；随 container 日志轮转丢）；
② **`action: Log` 产出的内核逐包日志**（需事先配置）；
③ **计数器**（只能定量，不能定位）。
**「现在没有日志」≠「没有能力」≠「当时有日志」** —— 报告里三句话不能互相替代。

### 4.7 ★★★ 两个 API 组：投错了照样「创建成功」，但完全不生效

本环境的 tigera-operator 装了**两套** Calico API：`projectcalico.org`（由 calico-apiserver 提供）与 **`crd.projectcalico.org`（Felix 真正 watch 的那个）**。

实测：同一个 GNP 投到 `projectcalico.org/v3` ⇒

```
globalnetworkpolicy.projectcalico.org/ir-log-egress created      ← rc=0，「创建成功」
```

两边一起看就露馅：

| 检查 | 结果 |
|---|---|
| `kubectl get globalnetworkpolicies.projectcalico.org` | 对象**在**（tier=default、egress 规则齐全） |
| `kubectl get globalnetworkpolicies.crd.projectcalico.org` | **No resources found** |
| `calico-node` 日志 | **一条都没有**（Felix 从没收到过） |
| iptables / 计数器 | **0 命中**，流量照常通（`curl` rc=7 连接拒绝） |

改投 `crd.projectcalico.org/v1` 后，**同一份 YAML 12 s 内生效**（出链、出 LOG 规则、出计数器）。

⇒ ★★★ **纪律**：Calico 策略「`kubectl apply` 成功」**什么都不能证明**。必须回读三件套：
① `kubectl get <kind>.crd.projectcalico.org` 里确有该对象；
② calico-node 日志有 `ActivePolicyUpdate`；
③ `iptables-save` 里有对应链/注释串。
**三缺一就是「没生效」**。这是「回读生效 ≠ 设对对象」在容器网络面的同一形态。

---

## 四bis、服务网格（Envoy sidecar / 完整 Istio）：Calico 缺的「流量日志」这一层，在这里是默认的

> 本节回答 E14 缺口：service mesh 数据面（Istio 的 Envoy / 独立 Envoy sidecar）在应急响应里能提供什么，
> 与 §四（Calico NetworkPolicy）的「默认只有计数器」形成正反对照。
> 实测环境分两阶段：**4bis.1~4bis.5** 用 `envoyproxy/envoy:v1.29.1` 独立 sidecar（不依赖 istiod）；**4bis.6~4bis.8** 用**完整 Istio 1.31.1**（istiod + 注入 webhook + PeerAuthentication + 证书轮换，minimal profile，kubeadm v1.37.1）。后端 busybox:1.36 httpd，客户端 curlimages/curl:8.11.1。
> 独立 sidecar 的证据接口与 Istio 数据面一致（都是 Envoy），但 mTLS 自动注入/证书轮换是**完整 Istio 独有**（见 4bis.6~4bis.8）。

### 4bis.1 ★★★ 一个先决陷阱：HCM 缺 `router` filter，数据面会**静默失效**

部署 Envoy 时，`http_filters` 列表**必须以 `envoy.filters.http.router` 结尾**。漏掉它，envoy 的表现为：

| 现象 | 实测值 |
|---|---|
| 进程/容器状态 | Running、健康、`loading 1 listener(s)` 全正常 |
| TCP 层 | SYN/SYN-ACK/ACK 握手**成功**、请求 56 字节完整送达并被 ACK |
| HTTP 层 | **不响应、不打 access log、不转发**（`upstream_cx_total` 恒 = 0） |
| admin 接口 | **正常**（`/stats` `/clusters` `/config_dump` 都能查，主线程处理） |
| 日志 | **无任何 error/warning**，`starting workers` 之后一片安静 |

⇒ ★★★ **这是「假绿」家族的容器网络版**：容器 healthy、握手成功、admin 能查，但数据面是死的。
判据：`upstream_cx_total == 0` 且 `downstream` 有连接但无响应 + 日志无 error ⇒ **先怀疑缺 `router` filter**。
补上 `http_filters: [{ name: envoy.filters.http.router, typed_config: {...Router} }]` 后数据面立即通（实测同配置补 filter 后 `code=200`）。

### 4bis.2 ★★★ sidecar 的四类证据面（admin 接口 9901，全部实测）

| 证据面 | 接口 | 能给什么 | 实测值 |
|---|---|---|---|
| **① 访问日志** | `kubectl logs`（sidecar stdout） | **谁在什么时间、用什么 UA、访问了什么路径、响应码、真实源 IP、请求 ID** | `"GET /secret HTTP/1.1" 200 "ir-probe/1.0" ... "10.244.196.144:10000"` |
| **② 连接/请求统计** | `GET :9901/stats` | 按 cluster / HTTP 版本 / 方向分类的连接数、请求数、字节数 | `upstream_cx_total:6` `downstream_rq_http1_total:6` |
| **③ 配置快照** | `GET :9901/config_dump` / `/listeners` / `/clusters` | 当前生效的 listener、cluster、route、端点（含 IP:port） | `listener_0::0.0.0.0:10000`、`backend_svc::10.244.196.134:8080` |
| **④ 证书状态** | `GET :9901/certs` | 有无 mTLS 证书（无则 `{"certificates":[]}`，可枚举「未开 mTLS」） | `{"certificates": []}` |
| （版本） | `GET :9901/server_info` | sidecar 版本 + 构建信息 | `1.29.1/Clean/RELEASE/BoringSSL` |

★ **访问日志与统计自洽**：实测 6 条 access log = 6 个 downstream 请求 = 6 个 upstream 请求 = 6 个 cluster 连接，四者严格同值 ⇒ 用「日志条数 vs 计数器」互证，能发现「日志被删/截断」。

### 4bis.3 ★★★ 与 Calico 网络层的对照：sidecar 补上了「谁访问谁」这一层

| 维度 | Calico NetworkPolicy（§4） | Envoy sidecar（本节） |
|---|---|---|
| 东西向流量「谁访问谁」 | ❌ 默认**读不出**（只有包/字节计数） | ✅ **默认就有**（access log 含源 IP/路径/响应码/UA） |
| 时间戳 | ❌ 无 | ✅ 每条 access log 带毫秒时间戳 |
| 源身份 | ❌ 无 | ✅ 真实下游地址 + 请求 ID（可关联 trace） |
| 被拦流量 | 计数器 `[9:540]`（累计，重载归零） | 请求级日志 + 响应码（403/404 区分） |
| 历史留痕 | 策略删除后核内零残留 | access log 随 sidecar 存续（但也是易失的，见 4bis.4） |
| 配置自证 | 需查 `iptables-save` 链名 | `config_dump` 直接给全量生效配置 |

⇒ ★★★ **结论**：现场问「谁访问了 Pod A 的 /secret」，**没有 mesh 答不上**（Calico 默认只有计数器）；
**有 Envoy sidecar 就能直接答**（access log 一条一条）。这是 service mesh 在应急响应里**唯一且不可替代**的增量价值。

### 4bis.4 ★★★ 三个关键边界（不得外推）

1. **access log 是易失的**：默认打到 sidecar 容器的 stdout，`kubectl logs` 读的是 kubelet 缓存的容器日志，
   随容器重建 / 日志轮转 / `kubectl logs --previous` 超窗而丢。**没有集中式日志后端（Loki/ELK/云日志）时，这不构成「历史审计」**。
2. **`X-Forwarded-For` 可伪造**：实测客户端带 `X-Forwarded-For: 203.0.113.99` 请求，access log 里该值**被如实记录**，
   但 envoy 同时记录**真实下游地址**（`10.244.196.144:10000`，TCP 源）作为独立字段。⇒ 归因来源必须**认「真实下游地址」字段，不认 XFF**。
3. **mTLS 证书面默认为空**：`/certs` 返回空数组只是「未配 mTLS」的可枚举状态，**不等于**「流量是明文的」——
   是否加密要看 listener 的 `transport_socket`（`config_dump` 里）。未配 TLS 时才是明文，未配 mTLS 时可能仍是 TLS 单向。

### 4bis.5 取证入口（现场直接可执行）

```bash
# 定位 sidecar（Istio 命名空间里的 envoy；独立部署则按 label）
POD=$(kubectl get pod -n <ns> -l app=envoy -o jsonpath='{.items[0].metadata.name}')
IP=$(kubectl get pod -n <ns> $POD -o jsonpath='{.status.podIP}')

# 四类证据面（admin 接口默认绑定 0.0.0.0:9901，同 Pod 内或同网段可 curl）
kubectl logs -n <ns> $POD | grep 'GET\|POST'                          # ① 访问日志
kubectl exec -n <ns> <client> -- curl -s $IP:9901/stats        # ② 统计
kubectl exec -n <ns> <client> -- curl -s $IP:9901/config_dump  # ③ 配置快照
kubectl exec -n <ns> <client> -- curl -s $IP:9901/certs        # ④ 证书状态
```

### 4bis.6 ★★★ 完整 Istio：控制面落位 + 自动 sidecar 注入机制（`istio-proxy` 是 initContainer）

> 补 V-578 ⑤ 遗留的「istiod 控制面 + 自动注入」缺口（V-579）。实测 **Istio 1.31.1 · minimal profile**。

**控制面落位三件套**（装完 minimal profile 后回读，三者缺一即未生效）：

```bash
kubectl get deploy -n istio-system          # istiod 1/1 Running（镜像 docker.io/istio/pilot:1.31.1）
kubectl get mutatingwebhookconfiguration    # istio-sidecar-injector（4 个 webhook）
kubectl get crd | grep istio.io             # 17 个 *.istio.io CRD（含 peerauthentications.security.istio.io）
```

★ **勿混淆**：本集群 CRD 里另有 `istios.operator.tigera.io`（Calico Tigera Operator 注册的另一套 Istio 集成，10-02 就存在），与 `istio.io` CRD 是两套东西，取证别搜错组。

**自动注入的机制判断（★★★ Istio 1.31 关键变化）**：namespace 打 `istio-injection=enabled` 后，YAML 只声明 1 容器的 workload 自动变 2/2 READY，但 `istio-proxy` **不是普通 sidecar 容器，而是 initContainer**：

```bash
kubectl get pod <pod> -n <ns> -o jsonpath='{range .spec.containers[*]}{.name}{"\n"}{end}'      # 只有业务容器（1 个）
kubectl get pod <pod> -n <ns> -o jsonpath='{range .spec.initContainers[*]}{.name}{"\n"}{end}'  # istio-init + istio-proxy（2 个）
kubectl get pod <pod> -n <ns> -o jsonpath='{.metadata.annotations.sidecar\.istio\.io/status}'  # 注入清单
```

⇒ **取证判据**：判断 Pod 是否进 mesh，看 **initContainers 里有无 `istio-proxy`**（不是看普通容器列表）。
`istioctl proxy-status` 显示 `SUBSCRIBED TYPES 4 (CDS,LDS,EDS,RDS)` = 控制面↔数据面 xDS 通道已建。

### 4bis.7 ★★★ `PeerAuthentication` STRICT 强制 mTLS 的可被推翻的硬判据

> 补 V-578 ⑤ 遗留的「PeerAuthentication 强制 mTLS」缺口（V-580）。

**先纠正认知偏差**：Istio 里**即使 PERMISSIVE 模式**，sidecar 一注入就自动获得 istiod 签发的 SVID
（`istioctl proxy-config secret` 显示 `default` Cert Chain, VALID=true）。⇒ **证书存在 ≠ mTLS 强制**，
判断「是否强制」看 PeerAuthentication 的 mode，不是看有没有证书（与 4bis.2④ 的独立 Envoy `/certs` 空完全不同）。

**四段式闭环（核心判据，可被推翻）**：用**无 sidecar 的裸客户端**（`sidecar.istio.io/inject=false`）发纯 plaintext，切 mode 对照：

```yaml
# 施加 STRICT（namespace 级）
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata: { name: default, namespace: <ns> }
spec: { mtls: { mode: STRICT } }
```

| PeerAuthentication mode | 裸客户端 plaintext → backend | 结论 |
|---|---|---|
| PERMISSIVE（默认）| `200` | plaintext 放行 |
| STRICT | `000` + exit 56（recv failure）| plaintext 被拒 |

切换可逆、约 6 秒生效（xDS 推送延迟）。⇒ `000` 由 STRICT 拒绝导致，而非 backend 网络故障。

**配置面证据**：施加 STRICT 后 backend listener 出现 `envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext`（`istioctl proxy-config listener` 可读）。

**留痕证据**：每次切 mode 各产生一条 istiod 日志 `ads Push debounce ... for config PeerAuthentication/<ns>/default` + xDS PUSH，且 LDS PUSH size 变化（STRICT 35.4kB > PERMISSIVE 29.8kB）⇒ 现场能从 istiod 日志定位「谁在何时改过 mTLS 策略」。

### 4bis.8 ★★★ 证书轮换证据面 + CSR 签发日志盲点

> 补 V-578 ⑤ 遗留的「证书轮换」缺口（V-581）。

**SVID 证书结构与身份**：

```bash
istioctl proxy-config secret <pod>.<ns> -o json   # 导出证书链，解析 SAN
# default（工作负载 SVID）：subject=空、issuer=O=cluster.local、
#   SAN URI:spiffe://cluster.local/ns/<ns>/sa/<sa>（critical）
# ROOTCA（根 CA）：自签、O=cluster.local、有效期 10 年、序列号稳定
```

⇒ 身份 = trust-domain + namespace + serviceaccount，写入证书 SAN，是 mTLS 认证的**身份锚点**。

**轮换实证（pod 重建触发重新签发）**：

| 项 | 旧证书 | 新证书 |
|---|---|---|
| SERIAL NUMBER | `086f0040...` | `2ff825b6...`（**不同**）|
| NOT AFTER | 10-19 14:39 | 10-19 14:42（**24h 严格滚动**）|
| ROOTCA serial | `5a9e09b4...` | `5a9e09b4...`（**相同**）|

⇒ **轮换 = 工作负载证书换序列号 + 24h 窗口滚动；根 CA 是长期信任锚不变**。取证判断「证书是否被轮换」看 serial/notAfter 变化。

**下发机制**：SDS（Secret Discovery Service），工作负载证书**不入盘**——`/var/run/secrets/istio/` 只有 `root-cert.pem` + `crl/`，实际证书经 unix socket 动态下发；`istioctl proxy-config secret` 的 `versionInfo` 字段（如 `2026-10-18T14:39:12Z/1`）是轮换的可观测锚点。

**★★★ 取证盲点（最重要）**：istiod 默认 `--log_output_level=default:info`，**运行时的 workload CSR 签发不产生日志**（762 行日志里只有启动时的根 CA 自签名，无 workload CSR 记录）。⇒ 证书轮换**只能从证书 serial/notAfter 变化观测，无日志留痕**；现场要还原「某 workload 何时换过证书」需开 debug 日志（生产默认没有）或依赖集中式证书监控。

---

## 四ter、Istio **南北向**：Gateway / AuthorizationPolicy / RequestAuthentication（V-584）

> §四bis 讲的是**东西向**（sidecar 之间 + 控制面）。本节讲**从集群外打进来**这一侧。
> **minimal profile 不含 ingressgateway**，要自己起。

### 4ter.1 ★★★ 起 ingressgateway 的四个坑（按报错顺序）

| # | 报错 | 修法 |
|---|---|---|
| 1 | `root CA file for CA does not exist` | 挂 `configMap istio-ca-root-cert` 到 `/var/run/secrets/istio` |
| 2 | `mkdir etc/istio: permission denied` / `bind: no such file or directory` | 容器以 **1337** 运行 ⇒ 挂 `emptyDir` 到 `/etc/istio/proxy`（另挂 `configMap istio` 到 `/etc/istio/config`） |
| 3 | `mkdir var/run/secrets/workload-spiffe-uds: permission denied`；`SDS grpc server could not be started` | 挂 `emptyDir` 到 `/var/run/secrets/workload-spiffe-uds` 与 `/var/run/secrets/credential-uds` |
| 4 | ★★★ **没有报错**：pod `1/1 Running`、日志「Envoy proxy is ready」，但 `listeners` 里**没有 8080**，请求返回 **`000`** | **缺 downward-API 环境变量** ⇒ 见下 |

### 4ter.2 ★★★ 第 4 个坑：`POD_NAMESPACE` 缺失导致「静默不下发」

必须显式给的环境变量：`POD_NAME` · `POD_NAMESPACE` · `INSTANCE_IP` · `HOST_IP` · `SERVICE_ACCOUNT` · `ISTIO_META_WORKLOAD_NAME` · `ISTIO_META_OWNER`。

> 其中 `POD_NAMESPACE` / `POD_NAME` / `INSTANCE_IP` / `HOST_IP` / `SERVICE_ACCOUNT` 用 `valueFrom.fieldRef` / `resourceFieldRef` 取；`ISTIO_META_WORKLOAD_NAME` / `ISTIO_META_OWNER` 写常量。

缺了会怎样（实测链条）：

```
istiod 日志：  Unauthorized XDS: ... no identities ([spiffe://cluster.domain/ns/<ns>/sa/<sa>]) matched istio/
gateway 日志： 一切正常，Envoy proxy is ready
gateway 容器： listeners 里没有 0.0.0.0_8080
外部请求：     000
```

★ istiod 解析不出调用方 namespace ⇒ 构造出的授权串是 `istio/`（**namespace 位置是空的**）⇒ 匹配不上任何 workload ⇒ **不下发配置**。
⇒ 错误**只出现在 istiod 日志**，gateway 侧只表现为「没 listener」。

### 4ter.3 判据：怎么确认 gateway 真的可用

```bash
GW=$(kubectl -n <NS> get pods -l istio=ingressgateway -o jsonpath='{.items[0].metadata.name}')

# ① 有没有 8080 listener（这是硬判据）
kubectl -n <NS> exec $GW -c istio-proxy -- curl -s localhost:15000/listeners | grep -c 8080

# ② 路由有没有下来
kubectl -n <NS> exec $GW -c istio-proxy -- curl -s localhost:15000/config_dump | grep -c <后端 namespace>

# ③ 真实请求（最可靠：返回非 000）
curl -s -o /dev/null -w '%{http_code}\n' --max-time 8 hxxp://<NODE-IP>:<NODEPORT>/
```

★★ **`1/1 Running` 和 `Envoy proxy is ready` 都不能作为判据** —— readiness 只探 15021。

### 4ter.4 三态：AuthorizationPolicy 与 JWT

| 配了什么 | 请求 | 状态码 |
|---|---|---|
| AuthorizationPolicy（ALLOW + 要求 header） | 不带 / 带对 / 带错 | **403 / 200 / 403** |
| RequestAuthentication(JWT) + AuthorizationPolicy(`requestPrincipals`) | 无 token / 坏 token / 好 token | **403 / 401 / 200** |

★★★ **403 与 401 的分工**：

| 现象 | 层 | 含义 |
|---|---|---|
| **401** | `jwt_authn` filter | **token 无效**（带了但校验失败） |
| **403** | RBAC（AuthorizationPolicy） | **没有 principal**（没带 token，或不匹配 `requestPrincipals`） |

⇒ 现场看到 **403 不等于「没配 JWT」**；看到 **401 才是「token 无效」**。这条能直接决定「是攻击者在试 token，还是只是没带凭证」。

★★ **策略 apply 后 10–15 秒才生效**：第一次请求可能仍是 200 ⇒ **判据必须两轮复跑**，否则会得出相反结论。

### 4ter.5 ★★★ 取证面：默认几乎查不到

| 面 | 实测 |
|---|---|
| RBAC 计数器 | `kubectl exec <pod> -c istio-proxy -- curl -s localhost:15000/stats \| grep rbac` → `rbac.allowed` / `rbac.denied` 两个数 |
| 计数器粒度 | ★ **累计值，无时间 / 无源 IP / 无请求内容**；pod 重启即清零 |
| **access log** | ★★ **默认关闭**（`meshConfig.accessLogFile` 未设，`grep -c` = 0）⇒ **事后查不到任何请求记录** |
| JWT 独立计数 | **未导出**独立 `jwt_authn.denied`（grep 为空） |
| gateway 侧 stats | 无 RBAC 命中（策略在**后端 sidecar** 执行，不在 gateway） |

⇒ **要事后还原「谁在什么时候被拒」，只能事前开 access log**：

```
meshConfig.accessLogFile: /dev/stdout          # 或在 Telemetry 资源里配 AccessLogging
```

★ 这条是 Istio 场景**最大的假零来源**：没开 access log，事后只剩两个累计数字。

### 4ter.6 边界（未测）

- 只测 HTTP；TLS/SDS 终止、mTLS 南北向、SNI 分流**已闭环**（见 **4ter-2** / V-588）。
- JWT 只测 inline JWKS + RS256；`jwksUri` 远程拉取、`fromHeaders`、audience 校验**未测**。
- 只测 ALLOW；DENY 与 ALLOW 的优先级、`CUSTOM`(ext_authz)、L7 `when` 多条件**未测**。
- 未测策略作用于 gateway 自身与 `targetRefs` 新语法。

---

## 四ter-2、Istio 南北向 **TLS / SDS / SNI**：三种模式一次性打通（V-588）

> V-584 只测了 HTTP 明文的 403/401/200。**TLS 终止、南北向 mTLS、SNI 分流**是它明确留的缺口，本节补齐。
> 一个 443 端口 **同时承载 SIMPLE 与 MUTUAL**，靠 SNI 选 filter chain —— 这是本轮最有价值的实测形态。

### 4ter-2.1 ★★★★ 判据本体：`curl` 退出码就是分层仪器

| `curl` rc | 卡在哪一层 | 现场含义 |
|---|---|---|
| **60** | 客户端**证书链校验** | 服务器没给可信证书 / CA 不对 |
| **56** | **mTLS 握手被服务端拒绝** | 没带客户端证书，或 CA 不认 |
| **35** | **无匹配 SNI / 无 filter chain** | 服务端根本没为该 SNI 建监听 |
| **0 + 403** | **TLS 全过，是应用层拒的** | 去查 AuthorizationPolicy |

实测三态（同一 IP 同一端口 30443）：

| 场景 | code | ssl_verify | curl rc |
|---|---|---|---|
| SIMPLE + 正确 CA + header | 200 | 0 | 0 |
| SIMPLE 不带 CA / 用错 CA | 000 | 20 | **60** |
| MUTUAL 不带客户端证书 | 000 | 0 | **56** |
| MUTUAL 带客户端证书 + header | 200 | 0 | 0 |
| MUTUAL 有证书但无 header | **403** | 0 | **0** |
| 未知 SNI | 000 | 1 | **35** |
| PASSTHROUGH 命中 SNI | **200** | 0 | 0 |

★ **看到「连不上」先看 rc**，不同 rc 指向完全不同的层。

### 4ter-2.2 ★★★★ 证书加载失败的四个坑

1. **Istio 的 secret 授权不看 `resourceNames`**
   - 用 `resourceNames` 限定只读某几个 Secret 的 Role **永远不生效**；
   - 实测 `kubectl auth can-i get secrets/ir-tls-simple` = **yes**，但 `can-i get secrets` = **no** ⇒ SDS 恒拒；
   - `istiod` 日志：`proxy ... attempted to access unauthorized certificates ... is not authorized to read secrets`；
   - **必须给命名空间级 `get/list/watch secrets`**。
   - ★ **安全含义**：想在 Istio 里做「只读某几张证书」的最小权限，**RBAC 这条路走不通**，只能靠独立命名空间隔离。
2. **CA 证书名是约定的 `<credentialName>-cacert`**
   - 写 `caCertificates: <别的名字>` 不生效；
   - Secret 里 key 必须是 **`cacert` 或 `ca.crt`**（`tls.crt`/`tls.key` 不认）；
   - 报错：`found secret, but didn't have expected keys cacert or ca.crt`。
3. **改 Secret / RBAC 后必须重启 istiod**
   - 只删网关 pod 不够；`istiod` 缓存了拒绝结果；
   - 重启后立刻出现 `SDS: PUSH ... resources:2`。
4. **Secret 命名空间隔离** —— `credentialName` 的 Secret 在**网关 pod 的命名空间**，
   后端 Pod 挂载的 Secret 在**它自己的命名空间**，同一张证书要建**两份**；
   少一份会 `MountVolume.SetUp failed: secret "..." not found`，pod 卡 `ContainerCreating` 数分钟。

### 4ter-2.3 ★★★★ 「pod Ready + listener 在」推不出「证书已加载」

证书没加载时：

- gateway 的 `istio-proxy` 日志**完全干净**（只有 `Starting default Istio SDS Server`）；
- 只有 `istiod` 侧有 warning；
- Envoy `listeners` 里 **8443 照样存在**；
- 但 对网关本地 `127.0.0.1:8443` 发一次 `curl -k` 直接 **`000` + exit 35**。

⇒ 判据只能是：`/certs` 里出现该证书，或**真发一次 TLS 请求**。

### 4ter-2.4 ★★★★ PASSTHROUGH 会丢掉客户端源 IP

```
后端 nginx access log:  10.244.196.176 - - "GET / HTTP/1.1" 200
客户端真实出口:          <CLIENT-HOST-IP>
网关 pod IP:             10.244.196.176
```

⇒ **后端日志里的源 IP 在 PASSTHROUGH 下不可信**，必须回网关侧取。

### 4ter-2.5 手工网关的端口映射（容器 1337 绑不了 443）

```
Gateway.servers[].port.number = 443    （Service 的 port）
Service.targetPort            = 8443   （容器实际监听，非 root 无法绑 443）
⇒ Envoy listener 实际是 0.0.0.0_8443
```

PASSTHROUGH 用另一个端口（实测 9444，Service 9443），`VirtualService` 必须用 `tls:` 块（不是 `http:`）：

```yaml
tls:
- match:
  - port: 9444
    sniHosts: [api.ir.test]
  route:
  - destination: {host: <后端 svc>, port: {number: 443}}
```

★ SNI 是**精确匹配**：未在 Gateway/VirtualService 声明的 SNI 一律断连（rc=35），不会落到默认后端。
★ PASSTHROUGH 的后端**要关 sidecar 注入**（`sidecar.istio.io/inject: "false"`），否则 pod 卡 `Init:0/2`。

### 4ter-2.6 边界（未测）

- 只测 **TLS 1.3**（`TLS_AES_256_GCM_SHA384`）；TLS 1.2 / 老旧套件未测。
- 本版本 `/stats` 里**拿不到 `ssl.handshake` 系列计数器** ⇒ 「握手次数」这类统计不可用，判据必须靠真实请求。
- 只测单副本网关；~~证书**轮换**未测~~ → **已闭环**：见 **4ter-2.7** / V-592（**6 秒热生效**）。
- ~~后端进网格（有 sidecar）时 SNI 透传 + mTLS 叠加未测~~ → **已闭环**：见 **4ter-2.8** / V-593。
- 自签 CA 与生产 CA（含 CRL/OCSP）的差异未测。

---

### 4ter-2.7 ★★★★★ 证书轮换：**原地换 6 秒热生效**；**删掉 Secret 业务不中断**（V-592）

**① 原地替换 Secret 内容 → 6 秒生效、零重启**

```bash
# 换内容，不动 Gateway、不动 istiod
kubectl create secret tls <secret> -n istio-system \
  --cert=new.crt --key=new.key --dry-run=client -o yaml | kubectl apply -f -
# 6 秒后用 openssl 看序列号确认
echo | openssl s_client -connect <IP>:<PORT> -servername <host> 2>/dev/null | openssl x509 -noout -serial
```

istiod 侧会看到 `Push debounce ... Secret/<ns>/<secret>` + `SDS: PUSH INC ... resources:2`。

**② ★★★★★ 删掉 Secret：业务不中断（实测 24 秒持续 200）**

istiod 报 `failed to fetch key and certificate ... secret not found`、只推 `resources:1`，
但 **Envoy 沿用内存里的旧证书继续服务**，直到旧证书自然过期。

**③ 这两条给出的判据（现场最实用）**

| 动作 | 生效 | 中断 | 重启痕迹 |
|---|---|---|---|
| 替换 Secret 内容（证书替换攻击） | **6 秒** | 无 | **完全没有** |
| 删除 Secret | 无感知 | 无 | 无 |

- ★★★★ **「服务正常」推不出「证书 Secret 还在」**。
- ★★★★ **证书替换不留重启痕迹** ⇒ 判据只能是**比对证书序列号 / 指纹的历史**。
- ★★★★ **「服务在跑且没重启」不能证明「证书没被换过」**。

**④ 边界**：只测 SIMPLE 的服务器证书；MUTUAL 的客户端 CA 轮换未测；证书自然过期的断流时刻未测。

### 4ter-2.8 ★★★★ 南北向终止 + 东西向 mTLS 是**两跳**（V-593）

```
客户端 --TLS(SIMPLE)--> Gateway --mTLS--> sidecar --> 容器
```

**① 判据：sidecar 指标里的 `connection_security_policy`**

```bash
kubectl -n <ns> exec <pod> -c istio-proxy -- \
  curl -s localhost:15090/stats/prometheus | grep -oE 'connection_security_policy="[a-z_]+"' | sort | uniq -c
```

实测：`mutual_tls` 67 次、**没有 `none`** ⇒ 网关 → sidecar 该段确实双向加密。

**② ★★★★ STRICT 的三态验证（缺一不可）**

| 来源 | 期望 |
|---|---|
| 网关（网格内 mTLS） | 连通（本例 nginx 返回 `404`，对照后端返回 `backend home`） |
| **非网格 Pod 直连 Pod IP** | **`Connection reset by peer`** ✅ 明文被拒 |

★ **只看「网格内仍然 200」证明不了 STRICT 生效**，必须做非网格来源的反向实证。

**③ 边界**：只测单跳（网关 → 一个 sidecar）；多跳链路未测；`ISTIO_MUTUAL` 与 PERMISSIVE 回落未测。

---

## 四quater、Calico **eBPF 数据面**：`iptables` 里什么都没有（V-585）

> §四 的判据（核内具名链 `cali-pi-knp/<ns>/<policy>`）**只对 iptables 数据面成立**。
> 切到 eBPF 之后，那套判据**全部失效**——而失效方式是「看起来没有策略」。

### 4quater.1 先认清数据面在哪种模式

```bash
# ① 集群声明的数据面
kubectl get installation default -o jsonpath='{.spec.calicoNetwork.linuxDataplane}'; echo

# ② ★ 硬判据：核内到底有没有 eBPF 程序（不依赖任何 CR 字段）
sudo bpftool prog show 2>/dev/null | grep -c cali      # iptables 模式 0 / eBPF 模式 95（实测）

# ③ 接口形态
ip -o link show | grep -oE '(bpf(in|out)\.cali|vxlan\.cali|cali[a-f0-9]+)' | sort -u
```

★★★ **不要用 `felixconfiguration.spec.bpfEnabled` 判**：实测切换后它**全程显示 `false`**，而数据面已工作（95 prog / DNS 通 / 策略生效）。
⇒ **判据是 `bpftool` + 真实请求**，不是 CR 字段。

### 4quater.2 两套数据面的对照（同一集群前后实测）

| 判据 | iptables 数据面 | **eBPF 数据面** |
|---|---|---|
| `iptables -S \| grep -c cali-` | **179** | **0** |
| `bpftool prog show \| grep -c cali` | 0 | **95** |
| `bpftool map list \| grep -c cali` | 0 | **63** |
| 网络接口 | `vxlan.calico` | `bpfin.cali` / `bpfout.cali` + 每 Pod 一个 `cali*` |

★★★ **在 eBPF 集群里跑 `iptables -S | grep cali` 会得到 0 条**，据此判「没有 NetworkPolicy」是**必错**的。

### 4quater.3 策略生效了吗？看这三样

```bash
# ① eBPF 程序与 map 在位
sudo bpftool prog show | grep -c cali
sudo bpftool map list | grep -iE 'cali_rule_ctrs2|cali_v4_ip_sets'

# ② ★ 唯一带策略名的证据：calico-node 日志
kubectl -n calico-system logs <calico-node-pod> --tail=200 | grep -E 'ActivePolicyUpdate|rule_id'

# ③ 行为验证（最可靠）：从受控 Pod 打一次，看是通还是超时
```

**eBPF 下的拒绝形态是「静默 drop」**：`wget: download timed out`，**不是 RST / REJECT**。
⇒ 现场「连接超时」既可能是网络故障，也可能是策略拦截——**两者现象完全相同**。

### 4quater.4 ★★★ 留痕面：只有一个，而且是易失的

| 面 | eBPF 下 |
|---|---|
| `iptables` 链 / 计数器 | **0**（没有链） |
| `bpftool map`（`cali_rule_ctrs2`） | 有 key，但 **key 是纯数字**，与策略名的映射**不落盘** |
| `cali_v4_ip_sets` | **只对 CIDR 型规则有内容**；`podSelector` 型策略 dump 出来是 `[]` |
| **`calico-node` 日志** | ★★★ **唯一**能重建「策略名 + 何时下发」的地方（`ActivePolicyUpdate` + `rule_id`） |
| `flowLogs` | 默认 `FlowLogsEnabled:false`（未测开启后的行为） |

⇒ **取证必须在日志被轮转前抓**。日志一丢，只剩「一个计数为 0 的 map」。

### 4quater.5 切换前置（顺序不能反）

1. **IPPool `encapsulation` 改 `None` 或 `IPIP`** —— Calico eBPF **不支持 VXLAN**。
2. 验证跨节点 Pod 通信与 DNS 正常。
3. **再**停 kube-proxy + 切 `linuxDataplane: BPF`。
4. 代理在线（否则镜像拉取失败会**伪装成**「切换失败」）。
5. 预留 ≥15 min；确认 `bpftool`、`/sys/kernel/btf/vmlinux`、bpffs 都在。

★ 顺序反了会有一段**全集群 ClusterIP 断**的空窗（kube-proxy 已停、eBPF 还没接管）。
★ 切换后 `iptables -t nat` 里会残留 kube-proxy 规则（实测 17 条）——**不影响功能，但会误导判据**。

### 4quater.6 边界（未测）

- 只测 Calico 3.33.0 + kernel 7.0.0-38；旧内核 / 旧 Calico（用 `tc` 而非 TCX）**表现可能不同**。
- ~~**未测** `flowLogs` 开启后的留痕面~~ → **已闭环**：见 **四quinquies** / V-589。
- ~~**未测** eBPF 下的 conntrack 语义~~ → **已闭环**：见 **四sexies** / V-590（结论：三个经典判据全部失效）。
- 未测 DNS / egress 策略、`GlobalNetworkPolicy` 在 eBPF 下的差异；未测策略删除后 map 的回收。

---

## 四quinquies、`flowLogs` 聚合面（Goldmane / Whisker）：策略名终于能查了，但**默认无鉴权**（V-589）

> V-585 的结论是「策略名只在 `calico-node` 日志，轮转就没了」。开了 `flowLogs` 之后这句话不再成立 —— 但代价是**多了一个无鉴权的流量查询面**。

### 4quinquies.1 两个 CR 就能开（spec 留空）

```yaml
apiVersion: operator.tigera.io/v1
kind: Goldmane
metadata: {name: default}
spec: {}
---
apiVersion: operator.tigera.io/v1
kind: Whisker
metadata: {name: default}
spec: {}
```

53 秒内起：`goldmane 1/1`（7443 gRPC）+ `whisker 2/2`（8443 HTTPS，内含 `whisker-backend:3002`）。

### 4quinquies.2 ★★★★ 配置在 **calico-node 的 env**，不在 FelixConfiguration

```
FELIX_FLOWLOGSGOLDMANESERVER   = goldmane.calico-system.svc:7443
FELIX_FLOWLOGSFLUSHINTERVAL    = 15        # 秒
```

**`FelixConfiguration.spec` 里 `flowLogs*` 是空的**。查 CR 会得出「没开」的错误结论。

### 4quinquies.3 一条 Deny 记录能拿到什么（V-585 缺的那一半）

```
action=Deny  src  flow-test/cli (app=cli)  ->  dst srv-*:80 (app=srv)
start_time 09:02:45Z  end_time 09:06:45Z   reporter=Dst
policies.enforced[0] = { kind: EndOfTier, tier: default, action: Deny,
                         trigger: { kind: NetworkPolicy, name: deny-all-ingress,
                                    namespace: flow-test, policy_index: 0, rule_index: 0 } }
packets_in=34  bytes_in=2376  packets_out=0
```

**策略名 + 规则索引 + 源/目标身份 + 包数 + 字节数 + 起止时间，全都有。**
只有「策略名」这一项，就比 V-585 的日志判据强一个量级。

### 4quinquies.4 ★★★★★ flow API **默认无鉴权**

```
不带 token        → 200 + 完整流量记录
带伪造 token      → 200 + 完整流量记录
```

⇒ **集群内任何能访问 `whisker` Service 的 Pod，都能读到全集群流量日志**
（含 namespace、pod 名、端口、包数、策略命中）。

**这条对攻防双方都成立**：调查方好用，攻击方横向前 `curl` 一遍就知道哪条策略在拦、哪些流量放行。
取证时要把它当成「**可能已被读取过**」的暴露面。

### 4quinquies.5 ★★★★ goldmane **纯内存，重启即丢**

`goldmane` Deployment 的卷只有 `config` / `goldmane-ca-bundle`（ConfigMap）和 `goldmane-key-pair`（Secret）
—— **没有 PVC，也没有数据 emptyDir**。

⇒ **重装 / 升级 / pod 重启 = 全部历史流量记录消失，且没有任何外部落盘**。
⇒ 保全必须在重启前 `curl /whisker-backend/flows` 全量导出。

### 4quinquies.6 查询的三个坑

1. **正确路径是 `/whisker-backend/flows`**（不是 `/api/v1/flows`）。
2. **任何路径都回 200** —— nginx 有 `error_page 404 =200 /index.html`，
   `/api/v1/flows` 也返回「200 + HTML」。**判据必须看响应体是不是 JSON**。
3. `startTimeGte` **只接受整数**（传 RFC3339 报 `Invalid Integer Value`）。

### 4quinquies.7 统计口径两个坑

- **同一 5-tuple 的 Allow 与 Deny 记录时间窗会重叠**（聚合窗口 4 分钟）；
  按 `start_time` 排序会得出「同一时刻既允许又拒绝」。必须同时看 `action` 与 `end_time`。
- `reporter` 有 **Src / Dst 两份**，统计流量只能取一侧，否则一次连接算两次。
- **多次连接聚合成 1 条 flow**（次数体现在 `packets_in`）⇒ **记录条数 ≠ 尝试次数**。

### 4quinquies.8 边界（未测）

- ~~**保留窗口未测**~~ → **已闭环**：见 **4quinquies.9** / V-591（**60 分钟，滑动淘汰**）。
- ~~未测三个字段的取值影响~~ → **已闭环**：见 **4quinquies.10~.12** / V-1384~V-1386（**CR 写了不生效**，felix 启动配置仍是默认值；DS env 被 operator 回滚）。
- ~~文件输出形态未测~~ → **订正**：本版**没有 `flowLogsFile*` 字段**，是「不存在」；`LocalReporter=Enabled` 也不产生 socket（V-1387）。
- ~~无鉴权只适用于未部署 tigera-apiserver~~ → **订正**：`calico-apiserver` 两副本在跑时**仍无鉴权**，根因是 `whisker-backend` 没有认证变量（V-1389）。
- ~~`iptables` 数据面未测~~ → **已实测（v2.10.43 · V-1391）**：iptables 臂里同样读到 `Continuous`（CR 写 `None`）⇒ 与数据面无关。⚠️ **仍未实测**：**非 operator（manifest 直装）**下这三个字段是否可写。
- ⇒ ✅ **已闭环（v2.10.47 · C4 / §A-2E）**：iptables 下 flowLogs 假零的根因 = flow logs 是 BPF `tc.c` 写 `BPF_MAP_TYPE_RINGBUF` 的 per-flow 事件、`CALI_GLOBALS_FLOWLOGS_ENABLED`（`AttachPoint.FlowLogsEnabled`）属 eBPF 数据面专属 ⇒ iptables 臂无 BPF 程序 / 无 ringbuf / 无 emit 路径。运行时：BPF 臂 75 s `items=13` 含 `Deny cli-a2→srv`、iptables 窗口 0 条、切回 `items=7` 全在切回之后；`cali-* 0→384/339/155`、`globals 38→0`、`cali_rb_evnt` pin 消失。★ **报错分层**：iptables 稳定期 30+ 条 `Failed to connect to flow server` WARNING、node02 22 条 `[ERROR]` 全是 nftables 表加载 ⇒ flow 相关 ERROR=0，切回后 WARNING 归 0 ⇒ 属切换期服务网络副作用，不推翻功能层静默，但不能笼统写「0 报错」。

---

### 4quinquies.9 ★★★★★ 保留窗口 = **60 分钟**（滑动），`startTimeGte` 只收秒（V-591）

> 「能查到什么」V-589 已答；本节答「能查到**多久**」—— 这是流量证据层的可信度前提。

**① 窗口实测：60 分钟，滑动淘汰**

四次采样（间隔 40 秒），"最早一条 flow 距今"稳定不动：

| 采样 | 最早条目 | 最早距今 |
|---|---|---|
| 1 | `11:06:45Z` | **60.2 分钟** |
| 2 | `11:07:30Z` | **60.1 分钟** |
| 3 | `11:08:15Z` | **60.0 分钟** |
| 4 | `11:08:45Z` | **60.2 分钟** |

★ 判据是「**最早条目随时间前移**」，不是「条目消失」—— 窗口滑动，不是到点整批清空。

**② 内部参数只在启动日志里**

```bash
kubectl -n calico-system logs deploy/goldmane | grep -i "AggregationWindow"
```

```
AggregationWindow:        15 秒
EmitAfterSeconds:         30
EmitterAggregationWindow: 5 分钟
```

ConfigMap 只有 `{"emitFlows":false}`；**没有 retention 参数** ⇒ 60 分钟内置，CR 与 config 都没有入口。

**③ ★★★★ `startTimeGte` 只收 Unix 秒**

| 单位 | 位数 | 结果 |
|---|---|---|
| 秒 | 10 | ✅ 200 |
| 毫秒 | 13 | ❌ **500** |
| 纳秒 | 19 | ❌ **500** |

⇒ **500 不等于服务坏了**，先看单位。

**④ 现场动作（按这个顺序）**

```bash
# 1. 到场第一件事：全量导出，别先做别的
kubectl -n calico-system port-forward svc/whisker 18443:8443 &
curl -sk "127.0.0.1:18443/whisker-backend/flows?pageSize=1000" -o flows.json   # 走 port-forward，TLS 故加 -k
# 2. 再问「案发时刻」——超过 1 小时的部分一定查不到，要回源侧（节点/审计）
```

★★ **实际可用回溯 = min(60 分钟, 距 goldmane 上次重启时间)**（重启即丢，V-589）。

**⑤ 边界**

- 只测**低流量**（17 条条目）；高流量下窗口是否缩短未测（内存压力可能提前淘汰）。
- 容量上限与 OOM 行为未测。

---

## 四sexies、eBPF 下的 conntrack：**三个「经典判据」全部失效**（V-590）

> V-585 只说了 `iptables` 里没有 `cali-*`。真正的坑是：**`conntrack`、`netstat`、`cali_ctlb_*` 这三个平时最好用的判据，在 eBPF 下全部不可用。**

### 4sexies.1 三态对照（含重启 calico-node 的强化验证）

把 `felixconfiguration.spec.bpfConnectTimeLoadBalancing` 依次设成 `TCP` / `Disabled` / `Enabled`，
每次**都重启 calico-node 再测**：

| 观测点 | TCP | Disabled | Enabled | Disabled + 重启 |
|---|---|---|---|---|
| 客户端 `/proc/net/tcp` 的 remote | 后端 Pod IP | 后端 Pod IP | 后端 Pod IP | 后端 Pod IP |
| `cali_ctlb_conn` | `[]` | `[]` | `[]` | `[]` |
| cali prog 总数 | 99 | 99 | 99 | — |

⇒ **改这个字段不产生任何可观测差异。**

### 4sexies.2 ★★★★★ `cali_ctlb_conn/send/recv` 是 `prog_array`，不是连接表

```
$ bpftool map list | grep ctlb
prog_array name cali_ctlb_conn
prog_array name cali_ctlb_send
prog_array name cali_ctlb_recv
```

`prog_array` = **BPF 程序挂载点**。dump 出 `[]` 只说明**没挂程序**，**推不出「没有连接」**。

★ 与 V-585 的 `bpfEnabled=false` 属同一族：**字段名看着像状态，实际不是**。

### 4sexies.3 ★★★★★ Pod 间流量**不进内核 conntrack**

客户端节点实测：

```
conntrack -L（tcp）总条数           = 89
含 10.244 的条数                    = 45    ← 源地址都是**节点 IP**（kubelet 探针等）
含客户端 Pod IP（10.244.140.99）    = 0     ← ★ 我们的连接完全不在里面
含 Service IP / 后端 IP             = 0 / 0
```

能查到的那 45 条长这样（**源是节点 IP**）：

```
src=<NODE-IP> dst=10.244.140.97 sport=58134 dport=8080   ← kubelet 探针
src=<NODE-IP> dst=10.244.196.178 sport=32870 dport=7443  ← 组件间调用
```

⇒ **eBPF 数据面下 pod↔pod 走 BPF NAT，不经过 netfilter**。

### 4sexies.4 ★★★★ 与 V-583（云主机）的结论方向相反 —— 必须分清

| 环境 | `/proc/net/nf_conntrack` | `conntrack -L` | 能看到 pod 痕迹 |
|---|---|---|---|
| 云主机（Docker，非 eBPF） | ❌ 不存在 | ✅ 19 条真实记录 | **能** |
| 本集群（Calico eBPF） | ❌ 不存在 | ✅ 89 条，但**无 pod↔pod** | **不能** |

⇒ **「proc 文件没了」不是判据；「`conntrack -L` 里有没有你那条」才是。** 两个环境 proc 都没了，结论相反。

### 4sexies.5 现场该用什么

| 想知道什么 | 可用判据 | 不可用判据 |
|---|---|---|
| 是不是 eBPF | `iptables -S \| grep -c cali-` = 0 · `bpftool prog show \| grep -c cali` ≈ 99 | — |
| 有没有策略在生效 | felix 日志 `ActivePolicyUpdate` + 真实请求 | `iptables`、`conntrack` |
| 某条连接通没通 | **真实请求 + 对端日志/计数** | `conntrack -L`、`/proc/net/nf_conntrack` |
| CTLB 开没开 | **主机侧无法判定** | CR 字段、`cali_ctlb_*`、socket peer |

### 4sexies.6 边界（未测）

- **未测 UDP 语义**：`TCP` 与 `Enabled` 的差异主要在 UDP，本轮只做 TCP。
- 未测 `bpfHostNetworkedNATWithoutCTLB` 的 host-network 场景。
- 未测 CTLB 与 DSR / `externalTrafficPolicy=Local` 的组合。
- 未测大并发下 `cali_ctlb_*` prog_array 是否会被填充（本轮只有单条连接）。
- 「Disabled 无差异」只对 Calico 3.33.0 + kernel 7.0.0-38 成立；`tc` 实现的老版本可能不同。
- ★ 变更数据面参数后**必须重启 calico-node 才算验过**，否则无法排除「配置没下发」。

---

## 四septies、跨层时间线关联：四层证据怎么串起来（V-594）

> 前面各节解决「每一层能取到什么」，本节解决「**怎么串成一条链**」—— 没有这一节，判据再多也只能手工拼。

### 4septies.1 四层精度实测（同一次 pod create）

| 层 | 时间戳 | 精度 | 备注 |
|---|---|---|---|
| ① apiserver 审计 | `12:11:50.717125Z` → `.728050Z` | **微秒** | 含 `verb` / `user` |
| ② pod 对象 | `creationTimestamp=12:11:50Z`，`resourceVersion=995908` | **秒（截断）** | **逻辑时钟，无绝对时间** |
| ④ 节点 felix | `50.700` → `51.318` → `51.754` | **毫秒** | namespace → endpoint → 策略 |
| ③ flowLogs | `12:11:45Z ~ 12:12:30Z` | **15 秒桶 / 4 分钟聚合窗** | 只答「有没有流量、被谁挡」 |

**⇒ 精度差 3 个数量级，按时间戳排序必然出错。**

### 4septies.2 ★★★★★ 时钟：NTP 很准，但串行 SSH 会骗你

```bash
# 正确：读各节点自己的 NTP 自报值
chronyc tracking | grep "System time"
timedatectl show -p NTPSynchronized --value
```

实测三节点均为 `1000 分之一秒级`（0.0011 / 0.0013 / 0.00006 秒 fast）⇒ **真实偏差 ~1 毫秒，跨层关联在秒级可行**。

★★★★ **反面**：用串行 SSH 采 `date +%s.%N` 相减，会得到 **3~5 秒**的"偏差" —— 那全是 SSH 往返延迟。**不要这么做。**

### 4septies.3 ★★★★★ 对齐顺序（不用时间戳排序）

```
① 唯一标识锚定对象：pod 名 / uid / PodIP
   审计 objectRef.name = felix workload 字段 = flowLogs dest_name   ← 三者同名，可直接串
② 层内顺序用 resourceVersion（etcd modRevision 同源）
③ 节点侧用毫秒时间戳做相对顺序（namespace → endpoint → 策略）
④ flowLogs 只用来答「有没有流量、被哪条策略挡」，**不用来定时**
⑤ 时间只做量级校验（「同一秒内」「相差 0.6 秒」），不做排序依据
```

### 4septies.4 ★★★ `packets_in=0` 的条目不是流量

实测同一 5-tuple 有两条记录：

```
Allow  12:11:30 ~ 12:12:15   pol=kns.<ns>    pkts_in=0     ← 策略评估占位
Deny   12:11:45 ~ 12:12:30   pol=deny-all    pkts_in=15    ← 真实被拒流量
```

两条**时间窗重叠**、`Allow` 那条 0 包。按时间排序会得出「同时既允许又拒绝」。
⇒ **统计流量前必须过滤 `packets_in=0`**，否则会把「评估过」当成「发生过」。

### 4septies.5 能出结论的样子（实测）

```
现象    某 Pod 被创建后，其连接被拒
结论链  审计：create pods，user=<集群管理员>        12:11:50.717（微秒）
        felix：WorkloadEndpoint 建立                12:11:51.318（毫秒）
        felix：ActivePolicyUpdate 下发 deny-all     12:11:51.754（毫秒）
        flowLogs：Deny，pol=deny-all，pkts_in=15     12:11:45~12:12:30（15s 桶）
        ⇒ 建对象 → 0.6 秒端点就绪 → 1.0 秒策略生效 → 之后的连接被拒
```

### 4septies.6 边界

- 只做 **pod create + 策略 deny** 一种事件；`delete` / `exec` / `scale` 未做。
- 未把 **etcd 离线快照（§四）的 revision** 与审计的 `resourceVersion` 对齐（本环境 `etcdctl` 不在 PATH）。
- 审计策略对 `secrets` / `configmaps` 的覆盖级别**未核对**。

---

## 五、云元数据（IMDS）：容器能不能拿到云凭证

> ⚠️ **本节为本地模拟**：在节点上临时绑定 `<IMDS-BASE>` 并起一个按 IMDSv1/v2 语义应答的服务，**不是真实云**。实验后已完整清理（地址、进程、Pod 全部回读为 0）。

### 5.1 容器内可达性判据（真实云上同样成立）

| 测试 | 结果 |
|---|---|
| 容器内 `curl -s <IMDS-BASE>/latest/meta-data/` | **200，返回元数据目录** |
| 敏感路径 `/latest/meta-data/iam/security-credentials/<role>`（不带 token） | **401**（服务端要求 v2） |
| `curl -X PUT <IMDS-BASE>/latest/api/token` | **200，返回 token** |
| 带 `X-aws-ec2-metadata-token: <token>` 再取 | **200，返回临时凭证 JSON** |

⇒ ★★ **判据**：容器内能取到 `/latest/api/token` 或直接读到 `iam/security-credentials` ⇒ 该 Pod **具备窃取节点云凭证的通道**。这决定事件是「容器被攻破」还是「云账号被攻破」——**性质完全不同**。

### 5.2 IMDSv1 与 v2 的判读差异

- **v1**：不带 token 直接 GET 即返回。**一旦可达，凭证立即泄露**，节点侧无任何挑战。
- **v2**：必须先 `PUT /latest/api/token` 拿 token，再带 header。**只要看到 401「token required」，就说明该环境强制 v2** —— 攻击者需要两步，但**仍可自动完成**（实测一条命令即可），v2 **不是防护**，只是提高了利用门槛。
- ★ 反过来：**401 不代表安全**。实测「先 PUT 再 GET」在同一容器内 2 秒完成。

### 5.3 ★★★ 节点侧没有可读留痕（这是本节最重要的结论）

访问发生并成功取到凭证之后，在**同一节点**上逐面查：

| 面 | 结果 |
|---|---|
| `conntrack` 表 | **读不到**（`/proc/net/nf_conntrack` 不存在，`conntrack` 命令未装） |
| `iptables` 里含该 IP 的规则 | **0** |
| cali 链里含该 IP | **0** |
| Flow log / NFLOG | **0**（未配置） |
| `journalctl` 命中该 IP | **14 条 —— 但全部是 kubelet `httplog` 记录 `kubectl exec` 的命令行**（URL 被顺带写进去） |

★★★ 最后一行是关键区分：**那 14 条是「发起通道」的痕迹，不是「流量」的痕迹**。

- 攻击者若通过 **`kubectl exec`** 发起 ⇒ kubelet 会记录**完整命令行**（含目标 URL）——这是一条真实可用的证据，**但依赖 kubelet 日志级别**已被调到能出 `httplog`。
- 攻击者若在**容器内已有进程/shell** 直接发起 ⇒ **节点侧零留痕**。

⇒ ★★ **本节结论只对本地模拟成立。** 真实云上节点侧**有** conntrack 痕迹（只是默认查不到），见 **§5.3bis / V-583**。
⇒ 无论哪种，**跨出主机之后**都只能靠**云侧审计**（谁用了 STS 凭证、从哪个 IP、什么时间）。

### 5.3bis ★★★ 真实云上的对照：本机的「零留痕」不成立（V-583）

§5.3 是在**本地模拟**（绑 `169.254.169.254/32 dev lo` + 自建服务）上得的结论。
在**真实云主机**上重做同一组实验，结论要改：

| 面 | 本地模拟（§5.3） | **真实云主机** |
|---|---|---|
| 地址形态 | `169.254.169.254/32 dev lo`（链路本地） | **`<IP> via <默认网关>`** |
| 鉴权 | 自建服务无 | **可为 v1 无鉴权**（假 token 也 200） |
| 容器可达 | 未测 | ✅ **默认 bridge 即可直连**（非 privileged / 非 hostNetwork） |
| `iptables` / `nft` | 0 | **0**（真零） |
| `/var/log/syslog` / `dmesg` | 0 | **0**（真零） |
| `/proc/net/nf_conntrack` | 不存在 | ★ **不存在（6.8 内核已移除该 proc 接口）** |
| **`conntrack -L`（netlink）** | 命令未装 | ★★★ **19 条命中**，`dst=169.254.169.254 … TIME_WAIT [ASSURED]` |

⇒ ★★★ **「节点侧零留痕」是假零**：真实云有 conntrack 痕迹，只是**默认工具缺失 + proc 接口被内核移除**造成「看起来没有」（V-576）。
⇒ **6.8 内核必须用 `conntrack -L`**：

```bash
apt-get install -y conntrack          # 只装工具，不改任何网络配置
conntrack -L 2>/dev/null | grep 169.254.169.254
```

★ **能区分「宿主发起」与「容器发起」**：容器直连后会出现 `src=<容器网段 IP>`（如 bridge 下的 docker0 默认网段 `172.17.0.0/16` 里的 `172.17.0.2`）而非宿主内网地址。

★★ **但窗口极短**：`TIME_WAIT` ≤120 s。⇒ **判 0 之前先问「是不是早过了 120 秒」**，这是「真零 / 假零」的分界线。

★ 响应头里的 `X-Openstack-Request-Id`（= `X-Compute-Request-Id`）是唯一请求级标识，但**不落盘**——抓不到包就用不上。

★★ 判「真云还是模拟」可以只看路由形态：`ip route get 169.254.169.254` 有 `via <GW>` 才是真云。

### 5.4 必须上云查的部分（本地不可闭合）

- 云厂商的**凭证使用审计**（STS / AssumeRole 调用记录）；
- **IMDSv1 是否仍开放**（只能在云侧配置与验证）；
- 元数据服务的**访问日志**是否存在（多数厂商**默认不提供**）。

---

## 六、三层的共同盲区（应急处置必须显式声明）

| 盲区 | 原因 | 能不能补 |
|---|---|---|
| etcd 变更的**身份** | etcd 无身份概念 | 只能靠审计/上游 |
| 压缩后的**删除历史** | compaction 清除 tombstone 与旧版本（实测：tombstone 1→0，该 key 从「DELETED」变「MISS」） | **取证前别跑 `compact`**；若已压过，用 `meta.finishedCompactRev` 界定「压到哪」，并明确声明「更早的删除不可证」 |
| **热拷漏掉的最后几个 revision** | 后端批量提交，落盘滞后 | 改用 `snapshot save`，或比 revision |
| Pod 间**谁访问谁** | 开源 Calico **默认**无 flow log | **可开**：策略 `action: Log` ⇒ 内核逐包五元组（§4.5，需事先配置）；全量流量需 Goldmane / Cilium |
| 被拦流量的**源与时间** | 默认只剩累计计数器 | 开 `action: Log` 后有源/目的/端口（时间精度到秒）；计数器只保「自上次下发以来」（§4.3） |
| IMDS 访问的**本机痕迹** | 无 conntrack、无 netlog | 只能查云侧审计 |
| 容器内进程**直接发起**的 IMDS 访问 | 不经 kubelet | 无解（只能靠容器内 EDR/eBPF） |

---

## 七、处置顺序（按证据的**易失性**排，不按危害排）

```
① 先锁「会自己消失的」：取 etcd 快照（snapshot save），关自动压缩（若策略允许）
② 再取「重启就没的」：网络侧计数器快照（iptables-save -c）、kubelet 日志中与 exec 相关的窗口
③ 再取「集群侧对象」：CRB / webhook / SA / Secret 全量导出（kubectl get -o yaml，只读）
④ 最后才动「会破坏证据的动作」：删 Pod、缩容、改 NetworkPolicy、重启 calico-node
```

★★ **顺序理由**：
- **删 Pod = 销毁可写层**（containerd GC 立刻回收），且会一并清掉该 Pod 的网络侧计数；
- **重启 calico-node / 重载策略 = 计数器清零**；
- **跑 `etcdctl compact` = 删除 tombstone**，被删后门的名字从此不可恢复。

---

## 八、版本敏感性与不得外推

| 项 | 实测 | 不得外推 |
|---|---|---|
| etcd | **3.7.0**；bbolt 页格式 v2 | 3.6 之前的「按路径分桶」布局**未在本环境验证**；RocksDB 等非 bbolt 后端不适用 |
| 快照大小 | 13.4 MB（压实后）vs 数据文件 16.8 MB | 不同压实程度比例会变 |
| Calico | **v3.33.0**，tigera-operator 模式，`policy.type=k8s` | Calico **eBPF 数据面**下无 iptables 链，4.2 的判据**不成立** |
| etcd 压缩 | `compact` 后 tombstone 清空、`finishedCompactRev` 可读、`dbSize` 不缩 | 未测：`defrag`、自动压缩（`auto-compaction-retention`）、etcd 3.6 及更早的 meta 编码 |
| Calico 策略链名 | K8s NP = `cali-po-<hash>` 内联；GNP = `cali-po-gnp/<name>` | **`cali-pi-knp/<ns>/<policy>` 在本环境不存在**；其它版本/`UseNamedPolicyChains` 等开关是否有该形态**未验证** |
| Calico `action: Log` | 落 `/var/log/kern.log`（rsyslog）+ `journalctl -k` + `dmesg` | 未测：`logActionRateLimit` 触发丢弃、`flowLogs*` / Goldmane 聚合、eBPF 数据面 |
| Calico API 组 | `crd.projectcalico.org` 才是 Felix watch 的 | 其它安装方式（非 tigera-operator）可能只有一套组 |
| IMDS | **本地模拟**（169.254.169.254 + 自建服务） | **真实云的 IMDS 行为、日志、v2 强制策略均未验证**；AWS/GCP/Azure/阿里云的路径与字段不同 |
| kubelet httplog | 本环境记录了 exec 命令行 | 取决于 `--v` 级别，默认可能不出 |

---

## 九、工装坑（本轮全部踩过）

| 坑 | 现象 | 破法 |
|---|---|---|
| **etcd 镜像是 distroless** | `kubectl exec ... -- sh -c '...'` 报 `exec: "sh": executable file not found` | **直接 exec 二进制**：`kubectl exec etcd-master -- etcdctl ...`，不要套 shell |
| **`etcdctl` 不在宿主 PATH** | 宿主上 `command -v etcdctl` 为空 | 走容器：`kubectl -n kube-system exec etcd-master -- etcdctl` |
| **热拷文件是 root 0600** | 分析账号读不到，解析全报错 | `cp` 后 `chmod 644`，或用 root 跑解析 |
| **Git Bash 改写远端路径** | `ssh`/`sftp` 的 `/tmp/x` 被换成 Windows 路径 ⇒ 远端 `ENOENT` | 命令前加 **`MSYS_NO_PATHCONV=1`** |
| **`kubectl exec` 会在 kubelet 日志里留完整命令行** | 做「零留痕」实验时被自己的 exec 污染，误判成「有留痕」 | 实验设计与判读**必须区分「发起通道痕迹」与「流量痕迹」** |
| **镜像名不是短名** | `image: curl:8.11.1` ⇒ `ErrImagePull`（仓库里是 `curlimages/curl`） | 用 `ctr -n k8s.io images ls` 看**完整**镜像名再写 spec |
| **经 `bash -s` 投递的脚本里不能用 heredoc 喂 `kubectl`** | `kubectl apply -f - <<'YAML'` 报 `error: no objects passed to apply`（bash 自己也在同一个 stdin 上读脚本文本） | **先 `printf` 写文件，再 `apply -f 文件`** |
| **`/var/lib/etcd` 是 0700，SFTP 拉不出来** | 快照已 `chmod 644` 仍 `PermissionError: [Errno 13]`（目录不可穿越） | 先 `cp` 到 `/tmp` 再 `chmod 644`；且 `cp` 出来的文件属 **root** ⇒ 删除也得 `sudo rm` |
| **Calico 有两个 API 组** | GNP 投 `projectcalico.org` 显示 `created`（rc=0），但 Felix 从没收到 ⇒ 策略**完全不生效且无报错** | 投 **`crd.projectcalico.org/v1`**；回读三件套（对象 / Felix 日志 / iptables），见 §4.7 |
| **iptables 后端分裂（会造成「没有策略」的假零）** | 本节点 `iptables` 指向 `xtables-nft-multi`：`iptables-nft-save` 有 **44** 条 cali 链，`iptables-legacy-save` **0 条** | 判「有没有 cali 规则」必须用**有链的那套**（脚本应自动挑「cali 链最多」的后端并打印出来）；直接跑 `iptables-legacy-save` 会得到干净的假零 |
| **worker 节点没有 kubeconfig** | 在 node01 上跑 `kubectl` 报 `dial tcp 127.0.0.1:8080: connection refused`（回落到默认端口） | 查核内用**本机 root + iptables**；要看容器视角就从 **master** 上 `kubectl -n calico-system exec`。两条路不是同一台机器的权限模型 |
| **`cali-node` 容器里没有 `ls`** | `kubectl exec calico-node -- ls /var/lib/etcd/...` 也能通（镜像是 distroless-ish，`sh` 有但常用工具缺） | 需要宿主视角时用 `iptables-save` / `ipset`，别指望 `ls`/`grep` |

---

### 4quinquies.10 ★★★★ `FelixConfiguration.spec.flowLogs*` **写了 ≠ 生效**（V-1384）

把 `flowLogsPolicyEvaluationMode` 设 `None`、`LocalReporter` 设 `Enabled`、`CollectorDebugTrace` 设 `true` 后：

```bash
kubectl get felixconfiguration default -o jsonpath='{.spec.flowLogsPolicyEvaluationMode}'   # None   ← 读回是对的
grep -o 'FlowLogs[A-Za-z]*:[^,}]*' /var/log/calico/felix/@<最新>.u
#   FlowLogsPolicyEvaluationMode:"Continuous"    ← felix 实际仍是默认值
#   FlowLogsLocalReporter:"Disabled"
#   FlowLogsCollectorDebugTrace:false
```

**行为层三臂无差别**（都观察到 `pending` 分叉）：`Continuous` / `None` / `None` + 重启 calico-node。

⇒ ★★★★ **判「配置是否生效」只认 felix 的启动配置，不认 CR**；报告写「CR 已设置但未生效」。

### 4quinquies.11 ★★★★★ 生效配置的唯一落点：`/var/log/calico/felix/@*.u`（V-1385）

| 面 | 实测 |
|:--|:--|
| 位置 | **宿主机** `/var/log/calico/felix/`（hostPath），文件名 `@400000…u`（daemontools 风格） |
| 关键行 | `Successfully loaded configuration. … config=&config.Config{…}` |
| 来源标注 | env 来源字段带 `(from environment variable)`（`FlowLogsGoldmaneServer` / `FlowLogsFlushInterval`） |
| 触发时机 | **只在 felix 启动时**打印；运行期改配置**不产生新行** |

```bash
ls -t /var/log/calico/felix/*.u | head -1        # 最新一个
grep -o 'FlowLogs[A-Za-z]*:[^,}]*' <那个文件> | sort -u
```

### 4quinquies.12 ★★ operator 安装下 DS 的 env 不可手改（V-1386）

```
kubectl set env ds/calico-node FELIX_FLOWLOGSPOLICYEVALUATIONMODE=None   → env updated
kubectl rollout status ds/calico-node                                    → successfully rolled out（5 秒）
读回 DS env                                                            → 该键已消失
Pod age                                                                → 22m 不变（没重建）
```

根因：`ownerReferences` = `Installation/default` + `controller:true` ⇒ **operator 秒级回滚**。

⇒ **双假成功**：`set env` 报 updated、`rollout` 报 successfully，实际什么都没发生。
判据：`rollout` 的 successfully 必须配 **Pod age / UPDATED 计数**一起看。

### 4quinquies.13 ★★★ CRD 枚举与「文件输出不存在」（V-1387）

| 字段 | 枚举 |
|:--|:--|
| `flowLogsPolicyEvaluationMode` | **`None` / `Continuous`**（不是 `Policy`/`Continuous`） |
| `flowLogsLocalReporter` | **`Disabled` / `Enabled`** |
| `flowLogsCollectorDebugTrace` | boolean |
| `flowLogsFlushInterval` / `flowLogsGoldmaneServer` | string |

该版 **没有任何 `flowLogsFile*` 字段** ⇒ 文件输出是**不存在**，不是「未测」。
`LocalReporter=Enabled` 也不产生 socket（`/var/run/calico` 只有 `bird.ctl` / `bird6.ctl` / `ipam.lock` / `endpoint-status`）。

### 4quinquies.14 ★★★★ `pending` 与 `enforced` 的分叉签名（V-1388）

`policies` 是**对象** `{enforced, pending}`（按数组取会 `KeyError`）。平时两者相同，**流活跃期间策略变更**时分叉：

```
action=Deny
policies.enforced = ['']                 ← 判定时是 EndOfTier（默认拒绝）
policies.pending  = ['allow-cli5-srv5']  ← 新策略已被重新评估
```

⇒ 分叉 = 「策略改动已生效到流量层」的签名；只读一个数组会漏掉这条信息。

### 4quinquies.15 ★★ 数据面怎么判（V-1392）

`Installation.spec.calicoNetwork.linuxDataplane: BPF → Iptables` 现场切换，41 秒 rollout、三节点仍 `Ready`：

| 指标 | BPF 臂 | Iptables 臂 |
|:--|--:|--:|
| `iptables-save \| grep -c cali-` | **0** | **339** |
| `/sys/fs/bpf/tc/globals` 条目 | **38** | **0** |
| `bpftool prog show` 条数 | 169 | **61（残留）** |

★ 两臂的 felix 配置**都**写 `DataplaneDriver:"calico-iptables-plugin"`（内部驱动名）⇒ **不可作判据**；
「还有 BPF 程序」也不能反证「仍在 BPF 模式」。

### 4quinquies.16 ★★★★ iptables 数据面下 flowLogs 是「假零」（V-1390）

同一份被 `deny-all-ingress` 拒的负载（`cli7` 每 2 s 一次 `wget`）：

| 臂 | 生效配置 | 窗口 | flow 记录 | felix 报错 |
|:--|:--|--:|--:|--:|
| iptables | `FlowLogsEnabled:true` · `FlushInterval: 15s (env)` · goldmane 目标齐备 | 80 s | **0** | **0** |
| BPF（切回后同 pod） | 同上 | 75 s | **4**（`Allow`/`Deny cli7→srv`） | 0 |

⇒ **配置全对、流量在跑、记录为 0、日志无错** —— 这是能力缺失，不是「没有流量」。
取证口径：写「该数据面不产出 flow 记录」，**不写**「无流量」。切回 BPF 的 4 条记录就是这条判据的阳性对照。

### 4quinquies.17 ★★★ 这个开关不生效与数据面无关（V-1391）

iptables 臂 felix 重启后的启动配置：`FlowLogsPolicyEvaluationMode:"Continuous"`、`LocalReporter:"Disabled"`，
而 CR 里写的是 `None` ⇒ 与 BPF 臂同型。**别指望「换个数据面它就生效」**（判据仍是 V-1385 那一行）。

## 十、复现入口

| 内容 | 位置 |
|---|---|
| 离线解析器（纯 Python，零依赖） | `scripts/etcd_snapshot_scan.py` |
| NetworkPolicy 核内生效核查（只读） | `scripts/ir_k8s_netpolicy_kernel_check.sh` |
| Calico 策略三问（落核 / 逐包日志 / 增删痕迹 · 只读） | `scripts/ir_calico_policy_trace.sh`（自动挑 iptables 后端；退出码 0/1/2） |
| 判据编号 | **V-572 ~ V-1397**；表 A **A184 ~ A583** |
| 控制面审计 / 降噪 | `k8s-controlplane-audit-and-attack-paths.md` |
| 工作负载 / 运行时 / whiteout | `k8s-workload-and-container-runtime-forensics.md` |

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A184** → V-572 / V-573 · **A185** → V-575 / V-585 · **A186** → V-576 / V-583
- **A187** → V-577 · **A188** → V-578 · **A189** → V-579
- **A190** → V-580 · **A191** → V-581 · **A193** → V-583
- **A194** → V-584 · **A195** → V-585 · **A198** → V-588
- **A199** → V-585 / V-589 · **A200** → V-583 / V-590 · **A201** → V-591
- **A202** → V-592 · **A203** → V-593 · **A204** → V-594
- **A581** → V-1384 / V-1385 / V-1386 / V-1387 / V-1388 / V-1389
- **A582** → V-1390 / V-1391 / V-1392
