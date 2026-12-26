> © 2026 安全孺子牛。保留所有权利。
> 本文件为「网络安全应急响应专家-进阶版 · 猎影」专家包（v2.10.130）的组成部分，所述结论均来自授权环境的真机实测。
> **授权范围**：允许个人学习及所在组织的内部应急响应使用；**禁止**整体或部分复制后重新发布、转售，或包装为自有产品／专家对外提供。引用须保留出处与作者署名。

# K8s 工作负载攻击面与容器运行时取证

> 实测环境：kubeadm **v1.37.1**（master / node01 / node02 三节点）｜Calico v3.33.0｜containerd **2.2.2**｜runc **1.4.0-0ubuntu1**｜内核 `7.0.0-34-generic`｜etcd 3.7.0
> 实测日期：2026-10-02｜全部操作在授权隔离实验网段内完成
> ★ 分工：本篇讲**工作负载面 + 节点侧运行时**；**控制面审计与攻击路径**见 `k8s-controlplane-audit-and-attack-paths.md`

---

## 零、一句话结论

**容器侧的「痕迹消失」有两种性质完全不同的机制，混为一谈会直接导致误判：**

| 机制 | 触发条件 | 宿主侧可取证性 | 判据 |
|---|---|---|---|
| **whiteout 遮蔽** | 删的是**镜像下层自带**的文件 | **可取证**（留下 `0:0` 特征设备） | `find <snapshots> -type c` + `stat` 验 `maj:min=0:0` |
| **真删除** | 删的是**容器自建**文件 | **零痕迹**（内核不建任何标记） | **无判据** —— 只能靠上游面 |

---

## 一、先做资产与版本基线（判据的前提）

```bash
# 节点侧运行时版本
sudo /usr/bin/runc --version
sudo containerd --version
uname -r
# 资产清单
sudo ctr -n k8s.io images ls -q | wc -l      # 镜像数
sudo ctr -n k8s.io containers ls -q | wc -l  # 容器对象数
sudo ctr -n k8s.io tasks ls -q | wc -l      # 运行中任务数
# 容器可写层落盘体积
sudo du -sm /var/lib/containerd/io.containerd.content.v1.content/blobs/sha256/* | sort -rn | head -5
```

| 判据 | 本环境实测 | 说明 |
|---|---|---|
| `runc` 版本 | **1.4.0-0ubuntu1** | ★ **不受 CVE-2024-21626 影响**（该 CVE 只影响 `runc < 1.1.2` 的 `/proc` 句柄泄漏）⇒ **不要因为「容器逃逸」三个字就断言存在该风险** |
| `containerd` 版本 | 2.2.2 | |
| 镜像 / 容器 / 任务数 | 19 / 24 / 11 | ★ **三者不相等是正常的**（容器对象含已退出的，任务只算运行的） |
| 最大 content blob | 135 MB | 镜像层在盘上的真实占用 |

---

## 二、★★★ 容器可写层定位（containerd 2.x）

### 2.1 先判 snapshotter（决定所有路径）

```bash
sudo awk '/^\[/{S=$0} /snapshotter/{print "  [" S "] " $0}' /etc/containerd/config.toml
```

本环境生效配置在 `[plugins.'io.containerd.cri.v1.images']` 段下 `snapshotter = 'overlayfs'`。

★ 注意 `config.toml` 里会**同时列出全部 snapshotter 的 section**（`blockfile` / `btrfs` / `erofs` / `native` / `zfs` / `devmapper`），**不代表都在用**。判别依据是 `[plugins.'io.containerd.cri.v1.images']` 段下的那个值。

### 2.2 层目录解剖

```
/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/<N>/
├── fs/     ← 该层的文件内容视图
└── work/   ← overlay 的内部工作目录
```

| 判据 | 本环境实测 |
|---|---|
| 层数 | **39** |
| 含 `fs/` 的层数 | **39** |
| 含 `work/` 的层数 | **39** |
| `fs` 与 `work` 目录 inode | **659871 / 659874（不同）** |
| 层 1 的 `fs/` 内容 | 仅 `pause`（735,760 B）—— 镜像层 |
| 层 1 的 `work/` 内容 | 空 |

★ **更正一个常见误解**：`fs/` 与 `work/` **都存在且数目相同**，但**不是同源**（inode 不同）。
只查 `fs` 会漏，只查 `work` 也会漏 —— **whiteout 在两处都可能出现**（见第四节）。

### 2.3 ★ 层号不可硬编码

实测同一节点层号在 **39 / 45 / 77 / 79 / 81** 之间变动（随 Pod 重建变化）。

**正确定位方式**（containerd label 权威反查）：

```bash
sudo ctr -n k8s.io containers ls -q | while read -r id; do
  if sudo ctr -n k8s.io containers info "$id" 2>/dev/null | grep -q 'io.kubernetes.pod.name.: .<PODNAME>'; then
    echo "ID=$id"
    sudo ctr -n k8s.io containers info "$id" | grep -E '"SnapshotKey"|"Snapshotter"'
  fi
done
```

★ `SnapshotKey` 才是层目录名。同时 `labels` 里有 `io.kubernetes.pod.name` / `namespace` / `uid` / `io.cri-containerd.kind`（`container` vs `sandbox`）。

---

## 三、★★★ whiteout 的真实形态（本篇最重要的一节）

### 3.1 错误判据（必须先排除）

| 错误判据 | 结果 | 为什么错 |
|---|---|---|
| `find ... -name ".wh.*"` | **恒 0** | **`.wh.` 是用户态 overlay 的命名法，内核 overlayfs 不用它** ⇒ 判据指向了不存在的对象，**得 0 属假 0** |
| 只查 `work/work/` 下的 0:0 | 漏一半 | whiteout 还会落在 **`fs/` 的原路径**上 |

### 3.2 正确判据

```bash
SNAP=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots
sudo find $SNAP/ -type c 2>/dev/null
sudo stat -c '%n | %F | maj:min=%t:%T' <上面输出的每一项>
# 判据：类型 = character special file  且  maj:min = 0:0
```

★ **内核 overlayfs 的 whiteout 是 `char device 0:0`，不是 `.wh.` 命名文件。**

### 3.3 独立语义验证（不依赖 containerd，纯内核行为）

在节点上用 tmpfs 造上下层挂 overlay，删下层文件后观察上层：

```bash
T=$(mktemp -d); sudo mkdir -p $T/lower/dir $T/upper $T/work $T/merged
sudo sh -c "echo LOWERFILE > $T/lower/dir/victim.txt"
sudo mount -t overlay overlay -o lowerdir=$T/lower,upperdir=$T/upper,workdir=$T/work $T/merged
sudo cat $T/merged/dir/victim.txt          # LOWERFILE
sudo rm -f $T/merged/dir/victim.txt        # 删
sudo find $T/upper -mindepth 1 -exec stat -c "  %n | %F | maj:min=%t:%T" {} \;
sudo umount $T/merged; sudo rm -rf $T
```

实测输出：

```
upper/dir/victim.txt | character special file | maj:min=0:0   ← whiteout 真身
upper .wh.* 数 = 0                                              ← 再次否证 .wh. 判据
lowerdir/victim.txt 仍在（下层只读，未被动过）
work/work/#af                                       ← workdir 侧同源标记
```

### 3.4 ★★★ 因果对照实验（结论的来源）

同一 Pod、同一可写层、同一判据，**唯一变量 = 被删文件的来源**：

| 实验 | 删除对象 | 来源 | 0:0 计数 | 落点 | 性质 |
|---|---|---|---|---|---|
| **A** | `/bin/busybox` | **镜像下层**（1,075,464 B） | **2 → 4（+2）** | `81/fs/bin/busybox`（0:0）<br>`81/work/work/#bf`（0:0） | **whiteout 遮蔽，可取证** |
| **B** | `/tmp/selfmade.txt` | **容器自建** | **4 → 4（不变）** | 无 | **真删除，零痕迹** |

实验 B 的同层反向对照：`wh2keep.txt`（同层未删文件）始终 `GREP=1`，排除「判据整体失效」。

★ **容器内验证文件真被删**（不能只看宿主侧）：

```bash
rm -f /bin/busybox; /bin/busybox echo STILL   # 期望 BINARY_GONE（证明确实删掉了）
```

### 3.5 由此得出的取证规则

1. **删镜像自带文件**（busybox、业务二进制）⇒ 留下 `0:0` 特征设备 ⇒ 事后可发现「此处曾有文件被删」。
2. **删自己写的文件**（`/tmp/x`、payload、投毒配置）⇒ **零痕迹** ⇒ 只能靠上游面取证。
3. ★ **whiteout 不记录原文件名**（`0:0` 是匿名设备，内核不存原名）⇒ 只能判「此路径曾有文件被删」，**不能判「被删的是什么」**。它是**存在性证据**，不是**内容证据**。
4. ★★ **取证窗口**：以上都要求**容器存活 / Pod 未被删除**。Pod 删除后 containerd 的 GC 会回收 snapshot 目录，**连 whiteout 都不会留**。
   ⇒ **处置顺序：先固定 Pod / 节点（ cordon + 导出 `crictl inspect` / `ctr` 元数据），再做内容分析。**

---

## 四、★★★ 危险工作负载的判据（攻击面）

### 4.1 特权 Pod 实测

| 读取目标 | 结果 |
|---|---|
| 宿主 `/etc/os-release` | 读到 |
| 宿主 hostname | `master` |
| **`/etc/kubernetes/admin.conf`** | **读到（5638 B）** |
| **kubelet 私钥** | **读到** |

**`admin.conf` 是 cluster-admin 凭据。** 拿到它等于拿到整个集群，**且这一步在 apiserver 审计里完全不可见**（文件读取不经 API）。

### 4.2 `hostPID` 与 `/proc/1/root`（含双向阳性对照）

| 场景 | `/proc` 进程数 | `/proc/1/root/etc/kubernetes/` 读到 |
|---|---|---|
| 普通容器（`hostPID: false`） | **5** | 容器自身（命中容器内标记） |
| `hostPID: true` Pod | **302** | **宿主**（命中 `master`） |

★ **两个方向都做了对照** —— 纯容器侧证明「判据在该通过时能通过」，不是恒真。

### 4.3 RBAC 后门

```yaml
kind: ClusterRoleBinding
roleRef:  { kind: ClusterRole, name: cluster-admin }
subjects: [{ kind: ServiceAccount, namespace: <NS>, name: <SA> }]
```

| 步骤 | 实测 |
|---|---|
| SA token 长度 | **936 B**（v1.37 走 TokenRequest） |
| 用该 token 调 API 建 DaemonSet | **HTTP 201 成功** |

### 4.4 ★ 审计侧的对应判据（需 `Request` 档及以上）

| 判据 | 审计字段 | 实测形态 |
|---|---|---|
| 危险工作负载 | `requestObject.spec` | `hostPID: True` / `privileged: True` / `hostPath: [{path: /}]` |
| RBAC 后门 | `requestObject.roleRef` + `subjects` | `roleRef=cluster-admin` + `subjects=[ServiceAccount]` |

★ `Metadata` 档**看不到**这些（只有 URI 与身份）。要取危险配置**必须升到 `Request` 档**。
（与 `k8s-controlplane-audit-and-attack-paths.md` 的 `exec` 结论对照：**`exec` 命令在 `Metadata` 档就能拿到**，但 **`spec` 内容拿不到** —— 两者不要混。）

### 4.5 持久化形态

| 形态 | 实测 |
|---|---|
| DaemonSet | **2/2 Ready** |
| CronJob | 正常运行 |

★ **版本坑**：v1.37 的 `kubectl create cronjob` **无 `--image-pull-policy` 参数**，须改用 YAML 定义。

★ **调度坑**：control-plane 节点带 `node-role.kubernetes.io/control-plane:NoSchedule` taint，定向 master 需加对应 `toleration`。

---

## 五、★★ etcd / kubelet / 日志 driver（节点侧独立证据面）

### 5.1 etcd 数据面

| 判据 | 实测 |
|---|---|
| `member list` | 成功取到集群拓扑 |
| 全部 key 数 | **517** |
| Secret 类 key | **13** |
| `encryption-provider-config` | **未配置** ⇒ 未启用静态加密 |

★ **客户端必须挂证书**：etcd 强制 mTLS，缺 `healthcheck-client.crt/key` 会 `context deadline exceeded`（被 mTLS 拒，非网络问题）。

★ **etcd 3.7 镜像是 distroless（无 shell）** ⇒ 工具 Pod **不能走 `command: ["sh","-c",...]`**，须直接 `command: ["/usr/local/bin/etcdctl", ...]`。

#### `strings` 阳性对照（db 文件 16,801,792 B）

| 形态 | 命中 |
|---|---|
| `eyJ`（JWT 头） | **9** |
| `BEGIN RSA PRIVATE KEY` | **11** |
| `BEGIN EC PRIVATE KEY` | 0 |
| `bootstrap` | **30** |
| **负对照 `ZZQQXX-not-exist`** | **0** ★ 证明判据能命中 |

**结论**：未启用静态加密时，**任何能读 etcd 数据目录的主体都能拿到明文凭据**。`bootstrap-token` 亦明文可解（token-id `eeoiiy`）—— 这是集群 join 凭据，长期留存即为风险。

### 5.2 ★ etcd 与 kubelet 是**独立于 apiserver 审计**的证据面

| 面 | 实测 |
|---|---|
| etcd 日志中的异常来源连接 | 记录到来自外部攻击机的 **6 次以上**连接尝试 |
| 同来源在 apiserver 审计的命中 | **0** |
| **apiserver 审计 `"subresource":"exec"`** | **166** 条（负对照 0） |

⇒ ★ **只查 apiserver 审计会漏掉直连 etcd 的行为**（etcd 日志是独立面），三面必须拼。

★★ **kubelet journal 不是 exec 的可靠证据面（本条已实测证伪）**：

| 判据 | 实测命中 | 真相 |
|---|---|---|
| `journalctl -u kubelet \| grep -ciE 'exec'` | **702 / 307** | ★ **几乎全是噪声** |
| 其中 `executable` | **680** | 与 exec 无关 |
| 其中 `/usr/libexec/kubernetes/kubelet-plugins/volume/exec/` | **348** | ★ **路径里含 `/exec/`** ⇒ 连「exec 独立词」判据都会误判 |
| 其中 `operationExecutor` | **272** | 卷操作器，与 exec 无关 |
| `grep -cF 'ExecInContainer'` | **0** | ★ **kubelet 默认日志级别根本不记录 exec 请求** |

**正确判据 = apiserver 审计的 `pods/exec` 子资源**：

```bash
grep -c '"subresource":"exec"' /var/log/kubernetes/audit/audit.log
# 实测 166 条；命令在 requestURI 的 query string 里，Metadata 档即可取证
# 样例：/api/v1/namespaces/ir-attack/pods/ir-web/exec?command=wget&command=-q&command=-O-&...
```

★ 唯一残留的 `exec` 独立词 = **6 条**（含路径 `/exec/` 的 348 条仍会被计入，故「独立词」判据**不足以**用）。

**若审计未开启**：exec 类操作在主机侧**基本无痕**，须改用 CRI/containerd 侧审计或节点级 eBPF/auditd 旁路。

### 5.3 ★ v1.37 的 TokenRequest 时代：老判据恒 0

`kubectl get sa -o yaml` 的 `secrets:` 字段**为空** —— v1.37 不再自动为 SA 创建 token Secret。

★ **取证含义**：老判据「查 SA 的 `secrets` 列表」在 v1.37 上**恒为 0**，这**不能**推断「SA 没有凭据」。方向应改为 `kubectl create token`（TokenRequest API）。

### 5.4 kubelet 认证面

| 判据 | 实测 |
|---|---|
| 匿名 `GET /healthz` / `/pods` / `/metrics` | **401 / 401 / 401** |
| 10255 只读端口 | **未监听** |
| `authentication.anonymous.enabled` | `false` |
| `authorization.mode` | `Webhook` |

★ **配置 grep 的坑**：`grep -E "authentication|authorization|anonymous"` 只返回**含关键词的行**，`enabled: false` / `mode: Webhook` 所在的**续行不会输出** ⇒ 看起来像「配置为空」。**必须用 `grep -A3` 带上下文。**

★ **worker 节点无 apiserver 审计目录** ⇒ 不经 apiserver 的攻击（直连 kubelet / etcd）在 worker 上**零审计留痕**。

### 5.5 容器日志 driver（★ 本节已由 V-144 全面更正，勿再沿用「Pod 删即丢」）

| 判据 | 实测值（v1.37.1 / containerd 2.2.2 / kubeadm 默认配置） |
|---|---|
| **生效 driver** | **`json-file`** |
| 生效依据 | 权威取自 **`kubelet /configz`**，非配置文件（见下） |
| 落点| `/var/log/pods/<ns>_<pod>_<uid>/<container>/0.log` |
| 符号链接 | `/var/log/containers/<pod>_<ns>_<ctr>-<ctrID>.log` → 上面的 `0.log` |
| `containerLogMaxSize` | `10Mi`（**已由 configz 证明默认值生效**，旧记「不限」有误） |
| `containerLogMaxFiles` | `5`（同上） |
| `podLogsDir` | `/var/log/pods` |

★ **`configz` 是判「当前生效值」的唯一权威口径**：`grep` `config.yaml` 看不到值 ≠ 没配——`kubeadm` 默认**不写**这些键，全靠 kubelet 内部 defaulting。
实测阳性对照：`configz` 里 `containerLogMaxFiles:5` / `podLogsDir:"/var/log/pods"` / `containerLogMaxSize:"10Mi"` 全部可读，而 `config.yaml`（49 行）里**一个都没有**。
取法：`kubectl get --raw /api/v1/nodes/<节点>/proxy/configz`。

★★★ **已推翻了「Pod 删即丢、无历史留存」的旧结论**（旧记来自未做时间序列的观察）：
Pod 删除后日志**并非立即消失**，存在**实测 30–60 秒的残留窗口**，详见 **§5.7**。

★ **`json-file` 的真实风险**是「**不轮转时会写满磁盘**」，而不是「没有历史留存」——
`10Mi x 5 文件` 的上限**只在配置未覆盖时**由kubelet defaulting 兜底；若运维显式设大或无限，历史日志反而留存更久。

### 5.6 ★★ 判据辨析：「字节命中可能是模板」

审计中 `STDOUT_MARKER_2026` 命中 **5** 次，逐条看**全部来自 create Pod 时的 `requestObject.spec.containers[].command`**（攻击者自己写的启动命令），**不是**真实 stdout 输出。

**规则**：审计日志里「命中某字符串」必须先看**命中形态**（`requestObject` / `responseObject` / 顶层字段），否则会把「攻击者的输入」当成「攻击者的输出」。

### 5.7 ★★★ Pod 删除后日志还能留多久（V-144 实测，推翻旧结论）

**问题**：攻击者删 Pod 灭迹后，容器日志是否立即消失？

**实测方法（时间序列 + 保留对照）**：同节点同镜像建两个 Pod，删其一，在 `0/10/30/60s` 四个采样点看四层证据；另一个 Pod 不删作对照，排除「全局清理」干扰。

| 采样点 | 符号链接 | Pod 日志目录 | 日志行数 | containerd 容器数 |
|---|---|---|---|---|
| 删除前 | 1 | 1 | 10 | 62 |
| T=0s | 1 | 1 | 11 | 62 |
| T=10s | 1 | 1 | 12 | 62 |
| T=30s | 1 | 1 | 12 | 62 |
| **T=60s** | **0** | **0** | **文件已删** | **60** |
| 保留对照（不删） | 1 | 1 | 71 | — |

**结论（三条，都与直觉相反）**：

1. **不是「删即丢」，是「延迟丢」** —— 有**实测 30–60 秒**的残留窗口。kubelet 在 Pod 终止完成后才做日志目录清理，这个间隔是可观测的。
2. **清理是「删除动作」触发的，不是周期性 GC** —— 保留对照 Pod 的日志在同窗口内**行数继续增长（10 → 71）**，且文件一直在。
3. **日志文件与符号链接是同一次清理里一起消失的** —— `ctr` 容器数也同点回落（62 → 60）⇒ **日志目录、符号链接、容器记录三者同批清除**，不存在「容器没了但日志还在」的中间态。

★ **「延迟丢」而非「周期性 GC」的证明靠保留对照**：若清理是周期性的，则不删的对照 Pod 会在同窗口内一起消失；
实测对照 Pod 日志行数**从 10 涨到 71** 且文件一直在 ⇒ 清理由**删除动作**触发。
⚠ **本项的方法学教训**：单点观察曾先后得到「删除后日志仍在」与「删除后已消失」两个**互相矛盾**的结论——
**两者都是真的但都不完整**（真相比两者都更具体：**延迟 30–60 秒才丢**）。
⇒ **生命周期类结论必须做时间序列 + 保留对照**；单次时点采样会给出方向错误的结论。

★★★ **对取证的三条硬含义**：

1. **取证窗口在删除动作之前，不在之后**。删除后 30 秒内磁盘仍有完整日志，此时用文件口径采集是有效的；但**不要指望删除后还能捞**。
2. **「`kubectl logs` 取不到」≠「日志已灭迹」**。实测 `P2_KLOGS_GONE=1`（API 侧 `NotFound`）与磁盘侧文件仍在**同时成立** ⇒ **API 与磁盘是两个独立口径，必须都查**。
3. **删 Pod 灭迹是不彻底的**。删掉日志目录的同时，**审计日志里仍留着容器启动命令全文**（见下）。

★★ **审计侧的残余痕迹（最强的删除后证据）**：

实测在 Pod 删除后，审计日志的 `requestObject.spec.containers[].command` **完整保留启动命令原文**：

```json
["sh", "-c", "i=0; while [ $i -lt 900 ]; do echo LD_D_d1 line=$i; i=$((i+1)); sleep 1; done"]
```

字段：`verb=create` / `stage=ResponseComplete` / `level=RequestResponse` / `user=<提交者>`。

⇒ **一次性的、写在命令里的载荷（下载、执行、内联脚本）在日志被删后仍可从审计复原**，且审计按 `maxBackup` 滚动保留（实测分片 `audit-<时间戳>.log` 单个已达 **100 MB** 级），保留期远长于 Pod 生命周期。
**这是「删 Pod 灭迹」无法覆盖的判据面，也是本项最有价值的产出。**

★ **注意审计分片要全查**：只grep 当前 `audit.log` 可能漏——分片按大小滚动，历史命令在 `audit-<时间戳>.log` 里。实测本轮命中的是当前分片，但**不能据此假设永远命中当前分片**。
判据：`grep -rl <命令特征串> /var/log/kubernetes/audit/`（整个目录）。

---

## 六、可落地判据速查

| 编号 | 判据 | 证据面 | 前提 / 档位 |
|---|---|---|---|
| K-1 | 审计 `requestObject` 含 `privileged` / `hostPID` / `hostPath` | apiserver 审计 | **需 `Request` 档及以上** |
| K-2 | 审计含 `roleRef=cluster-admin` + `subjects=[ServiceAccount]` | apiserver 审计 | `Request` 档 |
| K-3 | etcd db `strings` 命中 JWT / 私钥形态 | etcd 数据目录 | 需文件读权限；**须带负对照** |
| K-4 | etcd 日志中的异常来源连接 | etcd 日志 | **独立于 apiserver** |
| K-5 | 审计 `"subresource":"exec"` 条数 | apiserver 审计 | `Metadata` 档即可；★ **kubelet journal 的 exec 判据已证伪**（见 5.2） |
| K-6 | `10250` 匿名返回 401 vs 200 | kubelet API | 判认证面是否已关 |
| K-7 | `/proc` 计数异常（302 vs 5）+ `/proc/1/root` 读宿主 | 容器内 | 需已进容器 |
| K-8 | `snapshots/*/fs/**` 存在 `0:0` 特征设备 | containerd | **需 Pod 未被 GC** |
| K-9 | 容器自建文件删除后**无痕** | — | **无判据**，须靠上游面 |
| K-10 | `/var/log/pods/**/0.log` | kubelet 日志 | `json-file` 无历史 |
| K-11 | `runc` 版本 `< 1.1.2` | 运行时版本 | ★ 供应商可能已 backport，**须与厂商核对** |

---

## 七、★ 盲区清单（应急处置必须显式声明「拿不到什么」）

| 盲区 | 原因 |
|---|---|
| 容器自建文件被删后的内容 | 内核**不留任何标记**（真删除） |
| whiteout 对应文件的**原名** | `0:0` 是匿名设备，内核不存原名 |
| Pod 删除后的可写层全部内容 | containerd GC 回收 snapshot |
| `json-file` 容器日志的历史 | 不轮转、不留存 |
| worker 节点上的 API 侧行为 | 该节点无 apiserver 审计 |
| 直连 etcd / kubelet 的行为 | 不经 apiserver |
| 容器内已退出的进程 | 无进程级留痕（除非有 auditd/eBPF 类旁路） |

---

## 八、处置顺序（基于实测依赖关系）

1. **先固定**：cordon 节点 → 导出 `kubectl get pod -A -o yaml` / `crictl inspect` / `ctr containers info` ⇒ **保住 snapshot 与 `0:0` 证据**。
2. **再摘通道**：停可疑 DaemonSet / CronJob / 撤销 ClusterRoleBinding（**先摘通道再修入口**，否则通道在即可重建）。
3. **采上层证据**：apiserver 审计（`Request` 档以上）+ etcd 日志 + kubelet journal + `/var/log/pods`。
4. **再采数据面**：etcd db 副本（先算 sha256）、containerd 元数据、可写层离线挂载分析。
5. **最后重建**：确认无残留后再解除 cordon。

★ 顺序颠倒的代价：第 1 步之后拖得越久，K-8 判据的召回率越低（Pod 一删，K-8 立即失效）。

---

## 九、★ 环境与版本敏感性（不得外推的部分）

| 结论 | 绑定条件 | 换环境须重测 |
|---|---|---|
| 「SA `secrets` 恒空」 | **v1.37**（TokenRequest 时代） | v1.24 及更早**会**自动创建 Secret |
| 「runc 1.4.0 不受 CVE-2024-21626」 | 本环境版本 | ★ 须与厂商核对是否 backport |
| 「`fs/`+`work/` 39 层」 | 本环境节点 | 层数与内容随负载变化 |
| 「层号 39~81 变动」 | 本环境 | 只可参考「层号会变」这一**性质** |
| 「`0:0` 判据」 | **overlayfs snapshotter**（本环境 containerd 生效值 = `overlayfs`） | ★ **仅在 overlayfs 下成立**：判据本身是内核 overlayfs 语义，但 `native` snapshotter **无 overlay 层 ⇒ 不产生 whiteout**（此时「无 `0:0`」是**形态不适用**，**不是「没被删除」**）⇒ 换环境**先确认 snapshotter 生效值**（见 2.1）再决定该判据是否可用 |
| 「审计 92 事件」 | 本环境 12 个动作 | 动作集不同则数字不同 |
| ★ **日志 driver 仅覆盖 `json-file`** | 本环境 kube-system + 自建 Pod 统一 `json-file` | ★ **`none` / `journald` driver 本轮零实验**（本篇无 `none`/`journald` 实测数据）⇒ 规划中「`none` driver ⇒ 零留痕」属**已知规律但本包未实测**；换环境若用这两种 driver 须自建阳性/阴性对照 |

---

## 十、本次实测中「判据自身出错」的记录（★ 用于校准怀疑顺序）
### 10.1 ★ admission webhook 实验：本轮新增的 4 条判据自身教训

| # | 现象 | 真因 | 校准动作 |
|---|---|---|---|
| 1 | `tls: first record does not look like a TLS handshake` | ★ 占用 443 的是**明文版残留进程**；该报错的含义是「对端返回的不是 TLS 记录」，**不是**「证书写错」 | 排查方向应是「谁在监听 / 它讲的是不是 TLS」，而不是反复改证书 |
| 2 | 建 pod 报 `service "mwh" not found` | shell 里 `apply -f $D/svc.yaml2>&1` **缺空格** ⇒ Service 根本没建成 | stderr 已自曝；**先看 stderr 再解释现象** |
| 3 | fail-open 对照组「pod 不存在」 | `sed 's/mwh-victim/mwh-victim3/'` 造成**前缀污染**（`mwh-victim2` → `mwh-victim32`） | 判据查的名字与实际创建的名字不一致 ⇒ 属判据自身错；改用行尾锚定的精确替换 |
| 4 | webhook 明明活着，建 pod 却 `connection refused` | ★ **kube-proxy 规则异步同步**，Service/Endpoints 建完尚不就绪 | 引入 12.2 的三层通路硬门禁 |

★ 共性：**五条里有四条是「判据/被测物自身出错」，只有一条是真实现象。**
⇒ 怀疑顺序恒为：判据自身 → 观测方式 → 环境时序 → 才是被测行为。


| # | 我曾用的判据 | 现象 | 真因 | 修法 |
|---|---|---|---|---|
| 1 | `find -name ".wh.*"` | 恒 0，被读成「无痕迹」 | 内核不用 `.wh.` 命名 | 改 `-type c` + 验 `0:0` |
| 2 | 只查 `work/work/` 下的 0:0 | 漏掉 `fs/` 原路径 | whiteout 两处都有 | 全树 `-type c` 后逐个 `stat` |
| 3 | 预设层号（如 75 / 77） | 判据间歇失效 | 层号随 Pod 重建变 | 用 `SnapshotKey` 反查 |
| 4 | `grep -c ... \|\| echo 0` | 无命中时输出**两个 0** | `grep -c` 无命中**退出码为 1** | 改用 `awk`（无命中输出 0、退出码 0） |
| 5 | `comm` 未加 `LC_ALL=C` | `comm: file 1 is not in sorted order`，**diff 输出不可信** | locale 排序不一致 | `export LC_ALL=C` 且 `sort`/`comm` 同环境 |
| 6 | 门禁用单一 `jsonpath='{...}'` | 返回空串 ⇒ **误判「Pod 未 Running」而实际已 Started** | 单引号被外层 shell 吃掉 | 多判据联合：phase + Ready + 表格 + **实际 exec 探活** |
| 7 | 审计里按对象名 `grep` | 首条命中是后续 delete 事件 | 同一对象多次操作 | 按 `verb` + `objectRef.resource` + name 精确解析 JSON |
| 8 | 审计里查 stdout 标记 | 命中 5 次，误以为看到输出 | 命中来自 `requestObject` 的 command | 先看命中形态（`requestObject` vs `responseObject`） |
| 9 | 实验 Pod 的 YAML `imagePullPolicy` 缩进到 `spec` 下 | Pod 未创建，**全链路 0 命中** | 字段位置错 | `apply --dry-run=server` 自检 + **exec 探活门禁** |
| 10 | ★ **`journalctl -u kubelet \| grep -i exec` 当作 exec 痕迹** | 命中 702 条，**被当成「大量 exec 痕迹」写进结论** | 命中的是 `executable`(680) / `plugins/volume/exec`(348) / `operationExecutor`(272)；真 `ExecInContainer` = **0** | 改用审计 `"subresource":"exec"`；**关键词计数必须先看命中形态** |
| 11 | ★ 版本比较用 `printf '%s\n1.1.2\n' \| sort -V \| head -1` | runc **1.4.0 被判成「< 1.1.2 ⇒ 受影响」**（方向反了） | 依赖 `sort -V` 的边界行为 | 逐段整数比较（`IFS=. read MA MI PA` 后逐位比） |
| 12 | ★ 采集脚本里 `grep -c ... \|\| echo 0` | 无命中时打印**两个 0** | `grep -c` 无命中**退出码为 1** | 统一用 `awk`（无命中输出 0、退出码 0） |

★ 第 6 / 9 项的共同教训：**「全是 0」或「门禁不过」时，先怀疑门禁与实验本身**。
判据报错和实验没跑，**现象可能完全一样**。⇒ 任何全 0 结论，必须先附一条**阳性对照**证明判据在该通过时能通过。

---

## 十一、★★★ admission webhook 后门（MutatingWebhookConfiguration）

> 实测：v1.37.1 / containerd 2.2.2 / Calico v3.33.0 / 三节点 kubeadm（master `.146`）
> 关联：§4.4 审计档位、§十 判据自身出错记录

### 11.1 为什么它比 RBAC 后门更难发现

RBAC 后门（§4.3）在 `ClusterRole` 里留一个能被 `kubectl get` 直接读出的对象；
而 `MutatingWebhookConfiguration` 是**集群级、无 namespace、名字可任意伪装**的
admission 配置 —— 它不在任何 workload 里，不创建任何 Pod，不占用副本数。
**全集群唯一的新增物就是那一个对象。** 处置序因此是「先摘 MWH，再修 workload」。

它同时具备两个能力面：

| 能力 | 机制 | 危害 |
|---|---|---|
| **静默改写** | 对任意资源 `CREATE` 返回 JSONPatch | 长期潜伏、可批量改写全部 Pod 元数据 |
| **DoS阻断** | `failurePolicy: Fail` + webhook 不可用 | ★ **阻断所有该资源的创建**（含系统组件与运维操作） |

### 11.2 ★ 实验前置条件：三层通路硬门禁（否则会把「环境未就绪」误读成「语义失效」）

apiserver 调webhook 的链路是`apiserver → Service ClusterIP → kube-proxy(iptables) → Endpoint:port`。
★ 实测坑：**Service/Endpoints 创建后，kube-proxy 的 iptables 规则是【异步同步】的**。
本轮曾因`apply` 后立刻建 pod，连续两次拿到
`dial tcp <CLUSTER-IP>:<PORT>: connect: connection refused`，
一度误判为「webhook 逻辑失效 / 证书不匹配」——
实际只是转发规则尚未就绪（同一时刻 `curl` 打 `127.0.0.1:<port>` 是通的）。

⇒ **可复用门禁**：任何 admission webhook 类实验，先轮询到下列三层全通，再放被测动作。

| 层 | 探针 | 失败含义 |
|---|---|---|
| L1 | `hxxps://127.0.0.1[:]<port>[/]<path>` | 进程没起/ 证书装载失败 |
| L2 | `<节点业务IP>:<port>/<path>`（https） | 只绑了 loopback |
| L3 | ★ `<svc>.<ns>.svc:<port>/<path>`（https） | ★ **kube-proxy 规则未就绪（唯一会因延迟失败的一层）** |

本环境实测：建Service/Endpoints 后 **约 2 s** 三层全通（`GATE_PASS after 2 tries`）。

### 11.3 ★★ 端口不必是 443（省掉 setcap / root 三个坑）

webhook 的 `Service.spec.ports[].port` 是**任意值**，apiserver 按 service port 连。
⇒ 直接用高端口（如 `18443`）即可**完全不需要特权端口**，
不必 `setcap CAP_NET_BIND_SERVICE`、不必以 root 起服务、不污染 `/usr/bin/python3.x`。

> 教训：本轮 `setcap` 被脚本清理段（`setcap -r`）撤销，导致「权限又被拒」的假失败。
> ⇒ **`setcap` 会让系统二进制带状态，任何清理段都可能误撤销它**；能不污染就不污染。

### 11.4 证书 SAN 必须是 Service FQDN

apiserver 按`<svc>.<ns>.svc` 校验证书，**`CN` 写什么都行，`SAN` 必须覆盖它**：

```bash
openssl req -x509 -nodes -days 3 -newkey rsa:2048 \
  -keyout tls.key -out tls.crt -subj "/CN=mwh.kube-system.svc" \
  -addext "subjectAltName=DNS:mwh.<NS>.svc,DNS:mwh.<NS>.svc.<CLUSTER-DOMAIN>,"
  DNS:localhost,IP:127.0.0.1,IP:<NODE-IP>"
```

攻击者自带的 CA 是**直接塞进 `caBundle` 字段**的（`caBundle: <base64 PEM>`），
这就是「自带证书的信任锚」形态—— 见12.6 审计判据。

### 11.5 ★★★ 取证判据一：审计日志能同时看到「提交态」与「改写态」

★ **本篇最有用的一条判据**（`RequestResponse` 档实测）：

```json
{ "verb": "create", "level": "RequestResponse",
  "requestObject":  { "metadata": { "labels": { "original-label": "keep-me" }}},
  "responseObject": { "metadata": { "labels": { "mwh-injected": "yes", "mwh-marker": "984b58ee" }}}}
```

⇒ **admission 改写 = `requestObject.metadata` 与 `responseObject.metadata` 的差异**。
只需比对两份快照的 `labels`/`annotations`/`spec`，无需知道攻击者注入的是什么键。

```bash
# 通用探针（不依赖任何已知标记）
kubectl get --raw /apis/audit.k8s.io/v1beta1 # 或直接离线解析 audit.log
# 离线：对每条 verb=create 且 level=RequestResponse 的事件做 metadata 差异比对
```

★ 档位口径（本环境 `audit-policy.yaml` 实测）：

| verb | 命中档位 | 能否读出 `labels` |
|---|---|---|
| `get` / `list` / `watch` | `Metadata` | ✗（`requestObject`/`responseObject` 均缺省） |
| `create` / `update` / `patch` / `delete` | `RequestResponse` | ✓ **两侧都有** |

⇒ ★ **只有写操作才能看出改写**；`Metadata` 档的读事件对取证**零价值**。
（实测同一对象的 `get` 事件 100 条全部无 `requestObject`/`responseObject`。）

### 11.6 取证判据二：`MutatingWebhookConfiguration` 自身的审计痕迹

实测下列键**全部进审计**（`Request` 档及以上可见）：

```bash
# 创建/修改后门配置本身
grep '"resource":"mutatingwebhookconfigurations"' audit.log |   python3 -c "import sys,json
for l in sys.stdin:
    o=json.loads(l)
    if o.get('verb') in ('create','update','patch') and (o.get('requestObject') or {}).get('metadata',{}).get('name')=='ir-mwh-backdoor':
        w=o['requestObject']['webhooks'][0]
        print(o['verb'], w['name'], w['failurePolicy'], w['clientConfig'].get('service'), 'caBundle' in w['clientConfig'])"
```

可检出的高价值字段（本环境实测计数均 > 0）：

| 字段 | 取证意义 |
|---|---|
| `failurePolicy: Fail` | ★ DoS 型后门（webhook 挂了即阻断全部创建） |
| `clientConfig.caBundle` | ★ **自带 CA** —— 自签证书后门的指纹 |
| `clientConfig.service.{name,namespace,path,port}` | 后门落点；`port` 非 443 更可疑（非标准端口常为自建服务） |
| `webhooks[].rules` | 作用范围（`resources`/`operations` 越广越危险） |

★ 顺带实测：`failurePolicy: Fail` 改成 `Ignore` 后，审计里能直接看到
`"failurePolicy":"Ignore"` —— 即**审计能还原配置的时间线**。

### 11.7 ★★★ fail-closed vs fail-open：同一故障的两种取证形态

| 档位 | webhook 挂掉时建pod | 实测输出 |
|---|---|---|
| `Fail` | ★ **被拒** | `Error from server (InternalError): ... failed calling webhook "pods.<WEBHOOK-NAME>"` ⇒ pod 不存在 |
| `Ignore` | **放行**（静默无痕） | `pod/xxx created`，`phase=Pending`，★ **但注入的标签不会出现** |

⇒ ★ **取证判据（fail-open 档的隐蔽特征）**：
「pod 建得起来，但凡『应该被改写』的字段都保持原样」= webhook 在此刻**不可用**。
换言之`Ignore` 型后门的破坏面不是「改坏pod」，而是**让攻击者在特定窗口内无声生效/无声失效**。

### 11.8★★ 判据陷阱：webhook 字段路径写错会「吃掉」全部原标签（强检测特征）

★ 实测（这是本轮最有价值的副产物）：

`AdmissionReview` **v1** 的被审对象在 **`request.object`**，**不在顶层**：

```python
#✗ 错：永远拿到 {}（顶层无 object 键）
obj = body.get("object") or {}
# ✓ 对：
obj = (body.get("request") or {}).get("object") or {}
```

写错时的**可观测后果**（实测）：

| | 正确路径 | 错误路径 |
|---|---|---|
| 收到的 `metadata.labels` | `{"app":"legit-app","original-label":"keep-me"}` | `null` |
| 返回的 patch.value | 原标签 + 注入键 | ★ **仅注入键** |
| pod 最终 labels | `{"app","original-label","mwh-injected","mwh-marker"}` | ★ `{"mwh-injected","mwh-marker"}` —— **原标签全丢** |

根因：JSONPatch的 `{"op":"add","path":"/metadata/labels",...}` 是**整体替换**该成员，
最终 `labels` **完全等于** webhook 返回的 `value`。

⇒ ★★★ **由此得到一条零依赖的检测启发式**：

> 集群里若出现**成批 pod 的 labels 只剩少数几个固定注入键**、
> 而`kubectl get pod -o yaml` 看不到任何业务标签 ⇒
> **强烈指向一个字段路径写错的 mutating webhook 正在改写全集群 Pod**。

（要保留原标签，正确做法是基于 `request.object.metadata.labels` **合并**后再 add，
或改用 `add` 单键路径 `/metadata/labels/<KEY>`。）

★ 顺带：`annotations` **不会**被误伤（实测 `original-annotation: keep-too` 完整保留）
⇒ ★ **`labels` 与 `annotations` 的差异表现不一致，本身就是判别器。**

### 11.9 处置顺序（webhook 型后门）

1. **先摘 `MutatingWebhookConfiguration`**（否则新建的处置用 Pod 同样被改写/被阻断）
2. 再处置 webhook 服务本体与其证书（`caBundle` 指向的自签 CA 是溯源线索）
3. 清理由此产生的**被改写 pod**（按 12.5 的 `request`/`response` 差异批量定位）
4. ★ **最后**才重启控制面（重启不清配置，重启只清内存态）

★ 切勿先重启 apiserver：配置在 etcd 里，重启后`Fail` 型后门**照样阻断**。

### 11.10 盲区（必须显式声明「拿不到什么」）

- 若集群审计为 `Metadata`档（本环境 `get` 类即如此）⇒ **改写痕迹在审计里不可见**，只能靠 `etcd` 快照（§5.1）或业务侧异常
- 审计策略里的**降噪规则**会让同身份攻击者同样不可见（§5.5同族盲区）
- 已删除的 MWH 对象：审计里留`verb=delete`，但**若审计被轮转覆盖则不可追**
- ★ 本环境 `Endpoints` API 已废弃告警（v1.33+ 用 `EndpointSlice`）；本篇实测 `EndpointSlice` 侧亦可读回 endpoint，两条路都通

### 11.11 复现入口

```bash
# 全流程脚本（本轮实测通过，K8s 侧无需特权端口）
bash_p0_mwh5.sh# 含：三层门禁 / Fail 与 Ignore 对照 / 审计差异判据 / 回滚复验
```

## 十二、复现入口

- 节点侧只读采集：`scripts/ir_k8s_node_collect.sh`（Linux 节点本机执行；**只读**，逐项输出本文判据的实测值）
- 控制面审计采集：见 `k8s-controlplane-audit-and-attack-paths.md` 第十三节
- 详细实验记录（含全部原始输出与被推翻的假设）：`<维护侧实验记录>`


## 十三、★★★ 容器日志 driver 取证判据（V-144，2026-10-02 实测）

> 环境：K8s **v1.37.1** / containerd **2.2.2** / Ubuntu 26.04 / kubeadm。

### 13.1 结论先行：`none` / `journald` **结构上不可达**

想把容器日志切到「不留痕」的 `none`，或切到 `journald`，
**在现代 K8s 上没有任何受支持的配置入口**。三条可能路径逐一实测排除：

| 假设入口 | 实测 | 权威依据 |
|---|---|---|
| `Pod.spec.containers[].logDriver` | **字段不存在**，被拒：`strict decoding error: unknown field` | `GET /openapi/v2` → `io.k8s.api.core.v1.Container` 仅 **25** 字段 |
| `KubeletConfiguration.containerLogDriver` | **字段不存在**，写入后被**静默忽略** | 上游 `release-1.37` `kubelet/config/v1beta1/types.go`（只有 `ContainerLogMaxSize`/`MaxFiles`/`MaxWorkers`/`MonitorInterval`）、`defaults.go` |
| containerd `log_driver`/`log_path` | **2.x 已移除** | `/etc/containerd/config.toml` grep = 0 |

⇒ **`json-file` 是唯一可用落盘路径。**
★ 与上游文档立场一致：cluster-level logging 推荐 **DaemonSet 采集**，而非切 driver。

⇒ ★★ **真正的风险面不在 driver，而在节点写权限**：
`none` 型后门在受支持配置面不可构造，但拿到节点写权限的攻击者
**可以直接删 `/var/log/pods/...` 或改 `podLogsDir`**。

### 13.2 ★ 删除 Pod / namespace **不等于**日志消失

删除 `ns ir-ld` 后实测：

| 观察项 | 删除后实测 |
|---|---|
| `/var/log/pods/<ns>_<pod>_<uid>/main/0.log` | **仍存在**：18461 B / **300 行**，marker 逐行完整 |
| `/var/log/containers/<pod>_<ns>_<ctr>-<cid>.log` | **符号链接仍有效** |
| apiserver 对象 | 已消失（`NotFound`） |

⇒ ★★ **「删 Pod 灭迹」在 json-file 下不成立**：**apiserver 对象消失 ≠ 节点日志消失**。
取证必须落**节点侧**。
⚠ 属 kubelet GC 周期内的**延迟回收**，**不是永久保留**（见 13.3 轮转约束）。

### 13.3 已生效默认值（`/configz` 复读，非文档抄写）

`podLogsDir=/var/log/pods`、`containerLogMaxSize=10Mi`、`containerLogMaxFiles=5`、
`containerLogMaxWorkers=1`、`containerLogMonitorInterval=10s`。

⇒ ★ **滚动窗口可能就是证据窗口**：最多 5 文件 × 10 MiB，高输出容器会很快把历史滚掉
⇒ 取证须**尽早抓取**。

⚠ ★★ **`/configz` 的 `logging` 段是 kubelet 自身进程日志**（`format=text`/`flushFrequency=5s`），
**与容器日志无关** —— 极易混淆。

### 13.4 审计侧无法区分 driver，且是结构性的

本环境 Pod `create` 为 `level=RequestResponse`、`hasRequestObject=True`，
审计能看到**完整 Pod spec** —— 但**其中不含任何 driver 信息**（spec 里没这个字段）
⇒ ★ **别指望从审计日志判断某 Pod 用了什么 driver**；
只能读**节点侧 kubelet 有效配置**（`/configz` 或 `config.yaml`）。

### 13.5 工具可得性

`crictl` 在 containerd 2.2.2 / Ubuntu 26.04 **不存在**（已拆为独立包）
⇒ 取证脚本**不能假设其可用**。兜底：`ctr -n k8s.io containers ls`（实测列出 60 个容器）、
`ctr -n k8s.io tasks ls`（确认容器是否真在跑，本轮实测 `RUNNING`，适合作阳性对照）。

### 13.6 实验方法学（本轮代价：1 次环境级误判 + 1 次凭据安全风险）

1. ★★★ **「写配置成功」不是验收标准** —— sha256 变、行数变**都不**代表生效。
   验收必须是「**行为变了**」或「**权威 API 复读出该值**」。
2. ★★★ **判「某通道里有/没有 X」不能只 grep 内容** —— 实测 journal 里
   `grep -c <marker>` 命中，查看归属字段后才发现全是 `SYSLOG_IDENTIFIER=sudo` /
   `_SYSTEMD_UNIT=session-*.scope`，**即采集命令自己**，不是容器日志。
3. ★★★ **跨 `sudo` 的 glob / 重定向由调用方 shell 求值** —— 报 `No such file`
   极易被误读成「日志已清理」（真实是 300 行完好）⇒ 一律用 `sudo find` / `sudo ls`。
4. ★★ **「没跑起来」vs「跑完退出」要分清** —— Pod 总数 24→23 实为跑满退出
   （`RESTARTS=0`），非环境破坏。
5. ★★ **改 kubelet 全局配置的还原须逐字节记账**；实测**kubelet 重启不影响已运行容器**
   （重启前后 Running 数不变）。

### 13.7 ⚠ 本条边界（不得越界声称）

**`journald` 容器未真正跑出。** 「journald 容器日志带 `CONTAINER_NAME` /
`CONTAINER_TAG` / `CONTAINER_ID` 字段」属**依据 CRI 规范的推断**、**未实测**，
引用时须如实标注。

---

## 十四、★★★ `hostNetwork` / capability / `hostPath` 分级判据（V-145 ~ V-148，2026-10-02 实测）

> 全部为 **Pod 级配置**，实验过程**不需重启任何服务、不改集群全局配置**⇒ 可在任何授权实验集群直接复现。
> 环境：K8s **v1.37.1** / containerd **2.2.2** / Ubuntu 26.04 / busybox `1.29-4`（实验镜像）。

### 14.1 `hostNetwork` —— 两处都依赖进容器的判据不够用，节点侧有一条更硬的

| 判据 | 视角 | 命令 | 默认 bridge | `hostNetwork: true` |
|---|---|---|---|---|
| **K-12** ★ | **节点侧** | `ctr -n k8s.io containers info <id>` → `Spec.linux.namespaces` | 含 `network` | ★ **不含 `network`** |
| **K-13** ★ | 节点/容器 | 容器内 `readlink /proc/self/ns/net` vs 宿主 `/proc/1/ns/net` | 不同 inode | ★ **同 inode `4026531833`** |
| K-14 | 容器内 | `hostname` | Pod 名 | ★ 节点名 |
| K-15 | 容器内 | `ip -o -4 addr show` | 仅 `eth0` | ★ `ens33`+`vxlan.calico`+`lo` |
| K-16 | 容器内 | `head -1 /etc/hosts` | `# Kubernetes-managed hosts file` | ★ `…(host network).` |
| K-17 | 容器内 | `awk 'NR>1 && $4=="0A"' /proc/net/tcp \| wc -l` | 少 | ★ 与宿主同值（实测 16） |
| K-18 | 审计 | `requestObject.spec.hostNetwork` | 缺省 | ★ `True`（须 `Request` 档及以上） |

- ★ **取证优先级：K-12 > K-13 > K-16 > K-14/K-15/K-17**。
  K-12 **只需节点侧一条 `ctr` 命令且无需进入容器**，是节点侧取证首选；
  K-13 需在容器内或用 `hostPID` 视角，但 inode 同值**无法伪造**。
- ⚠ **`hostNetwork` 与 `hostPID` 必须分开判** —— `hostNetwork+hostPID` 的 netns **仍然等于宿主**，
  判 `hostPID` 要用容器内 `/proc/1/comm`（`systemd` vs 容器自身的进程名）。
  实测**进程计数在此不可区分**（两种都读到 6），**只有 `comm` 可区分**。
- ★★ **`hostNetwork` 的真实风险面 = control-plane 本地端口**：在 `nodeName: master` 的 `hostNetwork` Pod 内，
  实测可见 **23 个监听端口**，含 `2379`(etcd) / `10248`·`10249`·`10250`(kubelet) / `10257`·`10259`(controller·scheduler) / `2380`·`2381`(etcd peer·client) / `22`(sshd)。
  ⚠ **必须显式 `nodeName: master`**：仅加 `toleration` 时调度器仍把 Pod 分到 worker
  （实测三态分别落 `node02`/`node01`/`node02`），**测到的端口面与master 完全不同**。
- ⚠ **端口探测在 busybox 容器里不能用 `/dev/tcp`**（恒 `CLOSED`，会把可达误判为不可达）；
  用 `nc -z -w2`（实测 `6443=OPEN`、负对照 `19999=CLOSED`）或直接读 `netstat -tlnp`。

### 14.2 capability —— 三方一致仍可能不生效，必须叠行为验证

| 判据 | 命令 | 说明 |
|---|---|---|
| **K-19** ★★ | 节点侧 `ctr containers info` → `Spec.process.capabilities.{bounding,effective,permitted}` | **无需进容器**；本环境默认 **14** 项 |
| **K-20** ★★ | 容器内 `grep ^CapEff /proc/self/status` + **宿主 Python 侧解码** | 与 K-19 应一致 |
| **K-21** ★★★ | ★ **行为验证**：`ip link add <n> type dummy` / `mount -t tmpfs` | **唯一能反映真实可用性**的判据 |
| K-22 | 节点侧 `Spec.process.apparmorProfile` / `noNewPrivileges` | ★ **第二道门控**，本环境默认 `cri-containerd.apparmor.d` |

★★★ **本条最重要的对照**：`+SYS_ADMIN` 与 `+SYS_ADMIN`+`Unconfined` 两档，
**节点侧 cap 集（15 项）、容器内 `CapEff`（`a82425fb`）、`ctr` spec 三者完全相同**，
而 `mount` 结果**完全相反**（`Permission denied` vs `rc=0`）⇒唯一变量是 AppArmor
（V-146：三档对照证明「已授予」≠「能生效」，第二道门控是 AppArmor）。
⇒ **K-19/K-20 只能证「已授予」，不能证「能用」；必须跑 K-21。**

⚠ **默认 14 项不等于无害**：`a80425fb` 含 `NET_RAW`（嗅探/发包）、`MKNOD`（造设备节点）、
`AUDIT_WRITE`（写 audit 日志）。默认**不含** `NET_ADMIN`/`SYS_ADMIN`/`SYS_PTRACE`/`DAC_READ_SEARCH`。

★ **解码器自检（必须做）**：容器内无 python 时在宿主侧解码；并用已知值校验
（`a80425fb`→14 且含 `NET_RAW` 不含 `NET_ADMIN`；`a80435fb`→15；`a82425fb`→15；`00001000`→恰 `["NET_ADMIN"]`；`00000000`→`[]`）。
⚠ **`0000003fffffffff` 只解出 32 项，不是 41** —— 41 项有效 cap 中高9 位不在低 32 位位图内。
⚠ 手写 `awk` 位图解码本轮实测对全零返回 `count=5`、对单 bit 返回 `count=0` ⇒ **不可信，须自检后再用**。

### 14.3 `hostPath` —— 三类形态语义不同，`type` 写错会毁掉运行时 socket

| 形态 | 容器内 mountinfo | 行为 |
|---|---|---|
| 目录（ro/rw） | `252:0 /etc /host/etc ro,rw,relatime - ext4` | ro 档 `Read-only file system`；rw 档 `rc=0` |
| ★ **socket** | ★ `0:28 /containerd/containerd.sock /host/rt rw - **tmpfs tmpfs**` | inode 与宿主同值，但**走 tmpfs 而非 bind** |

| 判据 | 命令 | 说明 |
|---|---|---|
| **K-23** ★★ | 容器内 `grep ' /host/<mp> ' /proc/self/mountinfo` 看**文件系统类型** | ★ **`ext4` = 目录类 bind；`tmpfs` + `0:28` = socket/文件类放置** |
| **K-24** ★★★★ | 容器内 `stat -c %i<挂载点>` **与宿主 `stat -c %i<真实路径>` 对照** | ★★ **inode 同值 = 拿到的是宿主真 socket**（黄金判据） |
| K-25 | API `spec.volumes[].hostPath.{path,type}` + `volumeMounts[].readOnly` | 声明面 |
| K-26 ★★ | 挂 `/` 时按四类落点逐个 stat | 见 14.4 |

- ⚠⚠ **`hostPath.type` 写错的后果（本轮实测）**：对 socket 路径用 `type: File`
  ⇒ **Pod 根本不被创建（events 零记录）**，而宿主该路径上**多出一个 `regular empty file`**。
  本轮真实 socket 未被破坏（事后 inode/`ctr` 均正常）⇒ **但那是运气，不是保障**：
  换成可写路径上的**真实文件**，破坏面就是那个文件。**`type` 必须按目标实际类型填**（V-147：
目录 / socket / 文件三类形态的挂载语义不同，`type` 填错时 Pod 直接不被创建，
且 events 里**零记录**，只在宿主留下一个 `regular empty file`）。
- ⚠ **`hostPath` 不解析 symlink**：宿主 `/lib64 -> usr/lib64`、`/lib -> usr/lib` ⇒
  挂 `/lib64` 进容器只得**一个悬空软链**（`-e` 判不存在），挂 `/usr/lib/x86_64-linux-gnu` 得**680 个真实文件**。
  ⇒ **要读宿主某库，先 `readlink` 到真实路径再挂。**

### 14.4 挂 `/` 的暴露面（本环境实测数字，可作分级基线）

| 落点 | 实测值 | 含义 |
|---|---|---|
| `/var/lib/kubelet/pods/*/volumes/kubernetes.io~projected/kube-api-access-*` | ★ **19 个** | **各 Pod 的 SA token** |
| `/run/containerd/io.containerd.runtime.v2.task/k8s.io/*` | ★ **47 个** | 节点全部容器运行态 |
| `/var/lib/etcd/member/snap/db` | ★ **16,801,792 B** | **集群全部键值**（未静态加密时含明文凭据，见 V-137） |
| `/var/lib/kubelet/pki/kubelet.key` | ★ **1,675 B** | kubelet 身份私钥 |

⇒ 判「hostPath 风险等级」**不能只读 `path` 字符串**，须按这四类落点逐个 stat。

### 14.5 ★★★ 运行时 socket 挂载 = 宿主 runtime 控制权（V-148，#250 闭环）

**实测**：把 `/run/containerd/containerd.sock`（`type: Socket`）+ `/usr/bin` + `/usr/lib/x86_64-linux-gnu` + `/lib64`
挂进容器，用挂进去的 `ctr` 连挂载点 ——

| 步骤 | 结果 |
|---|---|
| 阳性对照 1：`ctr --address /host/rt version` | ★ 打印 `Client: Version 2.2.2` + **`Server:`** 段 |
| 阳性对照 2：`containers ls -q` | ★ **82 条容器 ID**（与同期宿主 `ctr` 一致） |
| 阳性对照 3：`tasks ls` | ★ 含 `RUNNING` 的 task 状态 |
| 负对照：`--address /tmp/nope.sock` | ★ **0 条** |
| 事后宿主完整性 | socket inode 未变、`ctr` 正常 |

⚠⚠ **执行通道要点**：
- **不要用 `kubectl cp`**（依赖容器内 `tar`）。正解 = **脚本内容 base64 后作为 `sh -c` 参数**传入。
- 跑挂进去的动态二进制必须**显式 loader**：
  `/host/lib/ld-linux-x86-64.so.2 --library-path /host/lib /host/bin/ctr --address /host/rt …`
  （`/usr/bin/ctr` 的 `ldd` 只依赖 `libc.so.6`，loader 在 `/usr/lib/x86_64-linux-gnu/`）。

⚠ **`docker.sock` 形态在本环境不可测**：实测 `/var/run/docker.sock` **不存在**（containerd 原生环境）。
⇒「挂 `docker.sock` ⇒ 取得 Docker daemon 控制权」属**依据 API 语义的推断、本轮未实测**，引用须标注。
## 十五、★★★ RBAC 通配符 / `system:masters` / SA token 取证判据（V-149 ~ V-151，2026-10-02 实测）

> 实验基座：kubeadm **v1.37.1** 三节点 · containerd 2.2.2 · 6 档 `ClusterRole`/`ClusterRoleBinding` ·
> 每档用 **TokenRequest 签发的真实 SA token** 实调 apiserver，判据取 **kubectl 退出码**。
> 身份噪音基线与 `--as`/`--token` 两个假阳性陷阱见 **V-149**。

### 15.1 能力矩阵（`K-27` ~ `K-33`）

| 档 | `ClusterRole.rules` | secrets(all-ns) | nodes | csr | 建 Pod | 列 CRB | impersonate | bind |
|---|---|---|---|---|---|---|---|---|
| D0 | `[]`（显式空） | DENY | DENY | DENY | DENY | DENY | no | no |
| D1 | `apiGroups:[""]` `resources:[secrets,pods]` `verbs:["*"]` | **ALLOW** | DENY | DENY | **ALLOW** | DENY | no | no |
| D2 | `apiGroups:["*"]` `resources:["*"]` `verbs:[get,list]` | ALLOW | **ALLOW** | **ALLOW** | DENY | ALLOW | no | no |
| D3 | 三者皆 `["*"]` | ALLOW | ALLOW | ALLOW | ALLOW | ALLOW | **yes** | **yes** |
| D4 | CRB → `cluster-admin` | ALLOW | ALLOW | ALLOW | ALLOW | ALLOW | yes | yes |
| D5 | CRB → `Group system:masters` | **DENY** | **DENY** | **DENY** | **DENY** | **DENY** | no | no |
| NEG | 不存在的身份 | DENY | DENY | DENY | DENY | DENY | no | no |

★ **D1 与 D2 精确互斥**（D1 能建 Pod 不能列 CRB；D2 能列 CRB 不能建 Pod）
⇒ **通配符三个维度各自独立，任一维缺失即产生一个「半权限」面**，实测无「继承式放宽」。

**判据表**

| 判据 | 内容 | 证据 |
|---|---|---|
| `K-27` | 判「SA 是否有某权限」必须 **实调 + 退出码**（`0=ALLOW`）；`can-i` 只作辅助、不可当取证结论 | D0~D5 + NEG 七档 |
| `K-28` | ★ **提权的最强审计指纹 = `user.username` 就是那个 SA 自己**（`verb=create` `res=clusterrolebindings` `code=201`） | D3/D4 实测 `system:serviceaccount:ir-rbac:sa-vr` / `sa-admin` |
| `K-29` | ★ **通配符须按四类形态枚举**：`verbs[*]` / `resources[*]` / `apiGroups[*]` / `*/<subresource>`（`*/scale` 等） | D1~D3 + 内置 `disruption-controller` / `hpa` |
| `K-30` | ★ **非资源 URL 是独立字段** `nonResourceURLs`，`apiGroups:["*"]` **不覆盖**它（内置 `cluster-admin` 另有 `["/api/*"]` 等） | V-150 |
| `K-31` | ★ **`subjects[].kind=Group name=system:masters` 对 SA 无效**（SA token `groups` 恒含 `system:serviceaccounts*`/`system:authenticated`，**不含** `system:masters`）⇒ 该 CRB **不能**作为 SA 提权判据 | D5 与 D0 全 DENY 同形 |
| `K-32` | ★ **组绑定生效性必须用 `--as=X --as-group=<组>` 验证**，并做「不带组 vs 带组」阳性对照（不带组恒假阴性） | D5：`--as` 全 no → 加 `--as-group` 全 yes |
| `K-33` | ★ **SA token 通道三条纪律**：① kubeconfig 客户端证书**顶掉** `--token`（须构造 token-only kubeconfig）② server **不能写 `127.0.0.1`**（证书 SAN=`<APISERVER-VIP>, <节点IP>`）③ `create token` duration **下限 10 分钟** | 4 处假信号逐一实测定位 |

### 15.2 SA 凭据面：三个「看起来是零」的判据都不成立

| 判据 | 实测 | 推论 |
|---|---|---|
| `SA.secrets` 字段 | 8/8 恒 `None`（合计 0） | ⚠ **不能**推「无凭据」 |
| 全集群 legacy SA token Secret | 13 个 Secret 中带 `kubernetes.io/service-account.name` 的 **= 0**（阳性对照：总数确实枚举到 13） | ⚠ 只能推「无 legacy 自动生成 token」 |
| TokenRequest 签发 | **6/6 成功**，token 长 **922~936 B** | ⇒ **有凭据，且可随时续签** |

★ 判「SA 是否有凭据」正解 = **签一个短时 token 试发一次请求**（`<10m` 会被拒 ⇒ 用 `--duration=10m`）。
★ `create serviceaccounts/token` 权限**不随 `cluster-admin` 自动而来**：D0/D3/D4 三档实测**一律 DENY**（含自签）。

### 15.3 审计面字段与降噪

**可用**：`verb` / `objectRef.{resource,name,subresource}` / `user.username` / `responseStatus.code` / `level` / `requestObject`
**不存在**：v1.37 无 `hasRequestObject` / `hasResponseObject`（两轮复现）。

★ 两条必须做的过滤：
1. **按 `level` 过滤**（`RequestResponse` 才有 `requestObject`；本环境 `Metadata`/`Request`/`RequestResponse`/`None` 混档）。
2. ★ **按 `objectRef.subresource` 区分 TokenRequest**：`serviceaccounts` + `subresource=token` + `verb=create` 是签发，
   `subresource=null` 才是建 SA ⇒ 不区分会把正常签发记成"创建 SA"。

★ 噪声白名单（正常组件，非人为）：`system:kube-controller-manager` / `system:apiserver` / `system:kube-scheduler` /
`system:node:*` / `system:serviceaccount:calico-system:*` / **`system:anonymous`（本环境 4513 条，排第二）**。
★ 真正的攻击指纹 = **`impersonatedUser` 非空**（比 `user.username` 更难被正常流量解释）。

⚠ **etcd 面本轮未测**：`etcdctl` 不在宿主机 PATH（kubeadm 静态 pod 内）⇒ V-149 etcd 落点标注未实测。

⚠⚠ **执行通道要点（本轮 4 处假信号，全部已定位）**：
- `kubectl --token=$T` 在 `admin.conf` 上**不生效**（证书优先）⇒ 造 token-only kubeconfig。
- token-only kubeconfig 的 `server` **不能写 `127.0.0.1`**（证书 SAN 不含 loopback）；`curl --cacert` 到 `127.0.0.1:6443` 恒 `000`，**非网络不通**。
- `kubectl create token --duration` **下限 10 分钟**，`5m` 报 `may not specify a duration less than 10 minutes`。
- ★ **每次建通道后先 `kubectl --kubeconfig=… auth whoami` 自证身份**；只看命令成败会被三条同错通道骗过。

## 十六、★★★★ 容器逃逸全链判据：`privileged` → `hostPID` → 宿主持久化 → 横向 → runtime 控制权（V-153 ~ V-163，2026-10-02 实测）

> 实验基座：kubeadm **v1.37.1** 三节点 · containerd **2.2.2** · runc **1.4.0-0ubuntu1** ·
> Calico **v3.33.0** · Ubuntu 26.04.1 / kernel 7.0.0-34-generic
> 分五段推进：§16.1 基线（V-153/154）→ §16.2 逃逸成立条件（V-155）→ §16.3 宿主持久化（V-156）→
> §16.4 审计可见性（V-157）→ §16.5 节点身份与横向（V-158）→ §16.6 runtime 控制权（V-159~163）

### 16.1 基线：两个「声明了也不生效」

| 项 | 结论 | 判据方向 |
|---|---|---|
| `privileged: true` | ★ **AppArmor 完全不加载**（`runc (unconfined)`）+ capability 全量（41/41）+ 无 seccomp | 非特权档 `cri-containerd.apparmor.d (enforce)` + 14/41 |
| `seccompProfile: RuntimeDefault` | ★★★ **在特权容器上声明了也不生效**（四层同时验：spec 有 / `/configz` `seccompDefault:false` / OCI spec `seccomp` 计数 0 / `/proc/<pid>/status` `Seccomp_filters=0`） | 阳性对照：同节点另有 3 个容器的 OCI spec 带 seccomp段 |

⚠ **判据三条边界**：
1. ★ **不能把 `unconfined` 当异常信号** —— 实测同节点 **11 个 unconfined 容器**，
   其中 6 个是系统组件带全 capability ⇒ 真判据必须是「**spec 未写 `privileged` 却拿到全 capability**」。
2. ★ **`NoNewPrivs: 0` 两档相同** ⇒ 无区分力，不可作判据。
3. ⚠ **`seccompDefault` 是集群级配置态**，必须先读 `/configz` 再谈「seccomp 有没有」，**不得跨集群外推**。
4. ⚠ V-154 的复验范围：只在 **node02 的 calico Pod** 上验过，**node01 / master 未单独复验**。

### 16.2 逃逸成立的充要条件（★ 推翻「`privileged` 即可逃逸」）

| 判据 | 特权 + `hostPID:false` | 特权 + **`hostPID:true`** | 特权 + hostPID + **`runAsUser:0`** |
|---|---|---|---|
| 可见 pid 数 | **4** | **298** | **307** |
| `/proc/1/comm` | `sleep`（容器自己） | **`systemd`**（宿主 init） | **`systemd`** |
| `CapEff` | `000001ffffffffff` | `000001ffffffffff` | `000001ffffffffff` |
| AppArmor | `runc (unconfined)` | `runc (unconfined)` | `runc (unconfined)` |
| **进入宿主 mount ns** | ❌ | ✅ **`nsenter -t 1 -m` 成功** | ✅ **成功** |
| 判据 | | | 镜像 `USER=100` 时 `CapEff=0` ⇒ **仍被拒** |

⇒ ★★★ **`privileged` 解除内核约束（capability/MAC/seccomp），`hostPID` 提供命名空间入口，
`CapEff≠0` 是最后的充分条件** —— 三者缺一不可。

★★ **必须纠正的自我误判**：`hostPID: false` 时 `/proc/1` 是**容器自己的 init**，
`/proc/1/root -> /` **指向容器根，不是宿主根**。
⇒ **使用 `/proc/<N>/root` 前必须先读 `spec.hostPID`**，并用「被指向 pid 的 `comm` 是否为容器自身进程名」自证。

★★ **`hostPath: /` + `readOnly` ≠ 逃逸**（中间档必做）：该档能读到宿主名但**写失败、无 `/dev/sda`、无 overlay 挂载点**
⇒ 「能读宿主文件」= 配置声明的可见性；「逃逸」= 内核约束失效 + 命名空间入口。**报告里不能混为一谈。**

★ **`/dev/sd*` 可见 ≠ 能挂载** —— 本环境宿主根卷是 **LVM**，
而 `/dev/mapper/*` 设备节点**不会自动映射进容器**（只有 `/dev/mapper/control`）
⇒ 「容器内看到 `/dev/sda*`」在 LVM 主机上是**假阳性**。
★ 正解：`findmnt -no SOURCE /` 取真实设备名 → 再确认该设备在容器内是否存在。

### 16.3 宿主持久化：四类落点全部真实落地，**且必须做行为验证**

| 落点 | 行为验证 |
|---|---|
| `/etc/cron.d/<MARK>` | ✅ **等一轮 cron（70s）后产物文件出现** |
| `/root/.ssh/authorized_keys` | 追加后 `45B` / 1 行 |
| `/etc/ld.so.preload` | ✅ **落地即自曝**（见下） |
| `/etc/systemd/system/<MARK>.service` | `54B` + 三段内容读回 |

★★★ **写返回 0 + 能读回 + 内容正确，三条同时成立仍可能写错地方**。
本轮实测：`mount --bind` 失败造成残留挂载 ⇒ 写 cron 文件返回 0、读回成功、内容正确，
但挂的是**容器自己的 overlay 根**（`lowerdir=…/snapshots/39/fs`）。

⇒ ★★★ **决定性判别 = 读一个「目标侧独有、源侧绝不存在」的东西**
（本例 `/hostfs/home/ubuntu/` 与 `/hostfs/var/lib/kubelet/config.yaml` 均不存在），
再辅以三节点 `find /etc/cron.d /var/spool/cron /root /home -name '<MARK>'` 全零命中。
⇒ **任何「已逃逸并落地」的报告，必须附「目标侧权威复读」+「行为验证」两条独立证据。**

★ **`ld.so.preload` 是本批唯一「落地即自曝」的落点** —— 写不存在的 `.so` 后，
宿主每个新起的动态链接进程立即在 stderr 报
`ERROR: ld.so: object '…' cannot be preloaded (…): ignored`
⇒ 不需要知道攻击者动作，扫 journal 里的 `ld.so: … cannot be preloaded` 即可发现。
⚠ **它同时是噪声源**（污染同节点每一条动态链接命令的输出）。

★ 另一类假成功：**`mkdir -p X` 会让后续失败的操作看起来成功**（目录在，挂载没成功）。

### 16.4 审计可见性 A/B：审计记「命令」，不记「后果」

| 查询 | 命中 | 性质 |
|---|---|---|
| `pods/exec` subresource 事件（阳性对照） | **352** | ✅ 通道通 |
| `nsenter`（**命令文本**） | 2 分片 | ✅ 审计记了命令 |
| `<MARK>`（落地文件名） | 1 分片 | ✅ 同上（在 `requestURI` 里） |
| **cron 实际产物路径** | **0** | ❌ **审计不记后果** |
| **`cron` 字样** | **0** | ❌ |
| **`<MARK>` 命中中的非 `exec` 类** | **0** | ❌ |

全部命中都是 `verb=get sub=exec user=kubernetes-admin` ⇒ **100% 是 exec 命令文本**。

**替代可见性面（本环境）**：

| 面 | 状态 | 能发现逃逸后果 |
|---|---|---|
| apiserver 审计 | 3 分片活跃 | ❌ 只记命令 |
| **journal（cron 日志）** | `rsyslog active` | ✅ **`CRON[…]: (root) CMD (…)`** |
| 落地文件本体 + mtime/ctime | — | ✅ |
| 进程 argv | — | ⚠ cron 执行完即退，**无残留进程** |
| `auditd` | **`inactive`** | ❌ **无 Linux 审计面**（`auditctl -l` = 0 条） |
| `bpftrace` | 已装 `/usr/bin/bpftrace` | ⏳ **未实测**（本批唯一现成补面手段） |

⇒ ★★ **本环境 `auditd` 未启用** ⇒「容器逃逸」在 Linux 审计面**完全无痕**。

★★ **审计归因纪律（本轮付出一次假归因代价）**：
审计里出现某容器名，**可能是「有人在 exec 的命令行里提到它」而不是「它真的被操作了」**。
本轮 `irb5-probe` 的 4 条命中逐行 JSON 解析后全是
`verb=get sub=exec uri=…/pods/b5-ctr/exec?command=sh&command=-c&comm…`
⇒ **是探针脚本的命令行文本本身含标记**（`ctr run … <MARK> hostname`），**不是 runtime 操作记录**。
⇒ ★ **归因必须看 `verb` + `objectRef.subresource` + `requestURI`，不能只看「字符串出没出现」。**
★ 推论：`kubectl exec` 审计含**完整命令行** ⇒ 探针带标记会**污染审计样本**。

★ **Pod 删除后审计仍留存 735 条**而节点侧容器记录已归零 ⇒ 审计保留期远长于 Pod 生命周期。

### 16.5 节点身份与横向：逃逸拿到的是「集群全量只读 + 节点自身可写」

★★ **`kubeadm` 把客户端 cert 与 EC 私钥合并进同一个 PEM**（V-158）：
```
client-certificate: /var/lib/kubelet/pki/kubelet-client-current.pem
client-key:         /var/lib/kubelet/pki/kubelet-client-current.pem   ← 同一路径
```
⇒ 本批连续 4 轮 `Private key does not match the certificate public key` 的根因，
是**一直喂另一对凭证 `pki/kubelet.key`**。
★ **判据纪律：节点身份相关的凭据测试必须先读 `kubelet.conf` 的实际路径**，
不得按「证书一个文件、私钥另一个文件」的惯例假设（kubeadm 用**文件引用**形态，非内嵌 base64）。
⚠ 该目录 `0600` root-only，须经 sudo 读取。

⚠⚠ **诊断通道陷阱**：sudo 包装器下的**管道全部返回空**，
而**空串的 SHA256 恰为常量** `e3b0c442…b855`
⇒ **所有公钥哈希都等于该常量时，第一反应应是「管道被吞」，不是「所有公钥相同」。**

**三向授权矩阵（node 身份 vs apiserver）**：
```
/version200   /api 200
/api/v1/nodes                403   /api/v1/nodes/node01         200
/api/v1/nodes/node01/status  403   /api/v1/nodes/node01/proxy/…  403
/api/v1/pods                 403   /api/v1/secrets              403
/api/v1/namespaces/kube-system/secrets                   403
POST ns/<NS>/pods            403（can only create mirror pods）
PATCH /api/v1/nodes/node01   200   ★ 真的写进去了（普通 labels）
kubelet /run/<cmd>           403
```
403 权威解释（apiserver 自述）：
`node 'node01' cannot read all nodes, only its own Node object` / `can only create mirror pods`
⇒ 授权链：`--authorization-mode=Node,RBAC` + `--enable-admission-plugins=NodeRestriction`

**node 身份 vs kubelet**：`/pods` 403 · `/healthz` 403 · `/runningpods` 307 · `/configz` 403 · 匿名 `/pods` **401**
**跨节点**：node01 → node02:10250/pods（node01 身份）403；匿名 401；node02:6443 **连接被拒**

⇒ ★★ **逃逸后拿到宿主 root，等于拿到「集群全量只读 + 节点自身可写」的身份，
但拿不到「任意 Pod 创建」和「跨节点执行」。**

★ **审计侧**：逃逸后用节点证书直打 apiserver 被**完整审计**（`user=system:node:<node>`）；
而**直打 kubelet 10250 不进 apiserver 审计**（本环境新盲区）。

★★ **SSAR 只过 authorization 层**（V-161）：
```
SSAR  create pods  ns=…   allowed = True
POST  ns=…/podsHTTP  = 403（NodeRestriction 是 admission 层，SSAR 不过）
阳性对照：admin 身份 SSAR allowed=True，reason=RBAC: allowed by ClusterRoleBinding…
```
⇒ ★★★ **凡要回答「这个身份能不能做 X」，必须真做一次
（或用 `--dry-run=server` 补齐 admission 层）；只报 SSAR 可能给出反向结论。**

**默认 SA 授权面（本批补测）**：
```
JWT  sub=system:serviceaccount:<NS>:default   1142 B
SA vs 匿名：/version 200/200 · /api 200/403 · 其余 9 条路径全 403/403
写与续签：POST 三个 ns 全 403；TokenRequest 403（不能自行续签）
打 kubelet：三节点 SA=403 / ANON=401   ← 403 与 401 的差异即「token 被认出了」
```

### 16.6 ★★★★ runtime 控制权：`ctr run` 是最短路径，且**审计完全看不见**

**socket 面**：`/run/containerd/containerd.sock`（`mode=660 root:root`）+ `.sock.ttrpc`；
`io.containerd.grpc.v1.cri` `700` / `io.containerd.runtime.v2.task` `711` / `runc` `700`
⇒ unix socket 直连可用（H2 preface 已验），**2375/2376 三节点全 CLOSED**（无 TCP 暴露面）。

**runtime 写能力（逃逸终点）**：
```bash
nsenter -t 1 -m -- ctr -n k8s.io run --rm --net-host \
  --mount type=bind,src=/,dst=/host,options=rbind:ro <IMAGE> <MARK> hostname
# → <节点名>    ★ 成功起新容器并读到宿主 hostname
```
⇒ **四档对照**齐备：`b5-sa`（无挂载，socket 不可见）/ `b5-ctr-ro`（非特权，`CapEff=0`）/
`b5-ctr`（特权+hostPID，镜像 `USER 100` ⇒ `CapEff=0`）/ `b5-root`（`runAsUser: 0` ⇒ **成功**）。

★ **CI vs native 路径的日志形态完全不重叠**（node01 journal 窗口 641 行）：

| 路径 | 发起方 | containerd journal 记录 |
|---|---|---|
| **CRI** | kubelet → CRI gRPC | `RunPodSandbox`×8 `CreateContainer`×8 `StartContainer`×8 `StopContainer`×12 `RemoveContainer`×12 `PodSandbox`×44 |
| **native** | `ctr` 直连 | 只有 `connecting to shim`×10 `shim disconnected`×16 `cleaning up after shim`×8 `cleaning up dead shim`×8 |

★ **native 路径行类型穷举 = 四类 shim 生命周期日志，零 CRI 语义级事件**。
★ `id=` 字段带**容器名** ⇒ 可作用证锚点。
⚠ **该判据依赖 `log_level=info`**；调严到 `warn` 即消失。
⚠ 本环境 `config dump | grep log_level` **未取到有效输出**（判据自身缺陷，**非「未配置」的证据**）
⇒ 「默认 info」本轮**未实测确证**，**不外推**。
⚠ `ctr events` 有结构化事件但**内存态、重启即清空** ⇒ 只能实时监测，**不能事后取证**。

**三处留痕面总账**：

| 操作 | apiserver 审计 | containerd journal | `ctr` 列表 |
|---|---|---|---|
| `kubectl apply` | HIT | HIT（CRI 语义级） | HIT |
| `kubectl exec` | HIT（含**完整命令行**） | HIT | — |
| **`ctr run`** | **ZERO** | HIT（shim 层） | 瞬时（`--rm` 清零） |
| **`nsenter` 进宿主 ns** | **ZERO** | **ZERO** | **ZERO** |
| **runtime socket 操作** | **ZERO** | 部分 | 部分 |

⇒ ★★★★ **判定「逃逸后做了什么」的三处查询必须同时跑，
且每处的「0 命中」都要先跑阳性对照证明通道有效。**

### 16.7 本批「判据自身出错」台账（11 处，供校准怀疑顺序）

| # | 现象 | 真因 | 若不修会误读成 |
|---|---|---|---|
| 1 | 找遍 `pki/` 都「没有客户端私钥」 | cert+key 合并在同一 PEM | 「节点身份无效」 |
| 2 | 所有公钥哈希 = `e3b0c44…b855` | sudo 管道全空（空串哈希恰是该常量） | 「所有公钥相同」 |
| 3 | 403拒因不明（只打一个点） | 覆盖不足 | 「节点身份没有读权限」 |
| 4 | 整张矩阵打印出 `HTTP=%{http_code}` 字面量 | Python `%` 格式化吃掉 curl 模板 | 「测不了」 |
| 5 | `nc -z` 自检假 FAIL | BusyBox `nc` 无 `-z` 选项 | 「容器内连不上任何端口」 |
| 6 | 特权 Pod 里 `nsenter` 被拒 | **镜像 `USER=100` 清了 `CapEff`** | 「`privileged` 失效」 |
| 7 | SSAR 全 `false`，无法区分「真拒」与「解析错」 | 缺阳性对照 | 「SA 与 node 都没权限」 |
| 8 | SSAR `true` 但真实 POST `403` | **authorization vs admission 分层** | 「SSAR 判据不可信」 |
| 9 | **审计目录 glob 匹配 0 文件，连阳性对照也 0 命中** | 审计文件在 `audit/` **子目录**，`grep` 对不存在的文件**静默返回 0** | 「只有 4 条痕迹」（**据此上报的计数全是假数据**） |
| 10 | **「`ctr run` 在 journal 零留痕」** | 只跑粗粒度 grep 就下结论；用精确标记复测得 **4 条** | 「runtime 路径完全无痕」（**方向反了**） |
| 11 | node02 上 CRI/native 日志全 0 | 在 **master**（control-plane，无 containerd workload）上测 | 「containerd 不记这些事件」 |

★★★ **第 9、10 两条是本批最重要的学费**：
- **阳性对照（本该必然存在的标记也 0 命中）是唯一能立刻发现「查询方式本身失效」的信号。**
- **粗粒度 grep 的「0 命中」与精确 grep 的「0 命中」是完全不同的两件事**，前者常常是模式写错。

### 16.8 ★ 处置顺序（批次 4 实测依赖关系）

```
1. 先摘通道   —— 移除 privileged / hostPID / hostPath / runtime socket 挂载
2. 再修入口   —— 修掉最初的 RCE 或配置错误
3. 重建工作负载 —— 从可信镜像重建（★ 删Pod 不等于清干净，见 V-144 GC）
4. 节点侧排查 —— ★ 审计里没有后果，必须落到节点：cron journal / systemd / ld.so.preload /
                authorized_keys / containerd journal 的 shim 日志 / 文件时间戳
5. 最后才轮换凭据 —— ★ kubeadm 合并 PEM 需从「节点证书」这一层判断是否泄露
6. ★ 本环境无 auditd ⇒ 处置前先确认取证面是否存在，不要依赖「查不到就是没发生」
```

### 16.9 盲区（必须显式声明「拿不到什么」）

- ⚠ **`auditd` 未启用** ⇒ 逃逸在 Linux 审计面完全无痕（本环境）
- ⚠ **`bpftrace` 已装但未实测** ⇒ syscall 面是本批唯一现成的补面手段，**未验证**
- ⚠ **node 身份直打 kubelet 10250 不进 apiserver 审计** ⇒ 该面无审计线索
- ⚠ **native runtime 路径在 apiserver 审计零留痕** ⇒ 只能靠 node 侧 containerd journal
- ⚠ **containerd `log_level` 被调严时，shim 层判据失效**
- ⚠ **V-154 复验范围仅 node02**；node01/master 未单独验
- ⚠ **control-plane 节点未放实验 Pod** ⇒ 「控制面被逃逸」的面未评估（本批 containerd 日志对比也因此只能在 worker 上做）
- ⚠ **V-162 的「默认 info 级」未实测确证**，**不得跨环境外推**

### 16.10 判据速查（可直接执行）

```bash
# V-153/V-159：privileged 是否真的生效（两条一起看）
kubectl exec <pod> -- sh -c 'id -u; grep CapEff /proc/self/status'
kubectl exec <pod> -- sh -c 'cat /proc/self/attr/current'
#   uid≠0 且 CapEff=0 ⇒ 镜像 USER 抵消了 privileged（不是 privileged 没生效）
#   attr/current = "runc (unconfined)" ⇒ AppArmor 未加载

# V-154：seccomp 是否真的生效（不能只读 spec）
kubectl exec <pod> -- sh -c 'grep -E "Seccomp|Seccomp_filters" /proc/self/status'
#   须先读 /configz 的 seccompDefault 再判

# V-155/V-160：逃逸成立 + runtime 控制权
kubectl exec <pod> -- sh -c 'nsenter -t 1 -m -- hostname'          # 成功 ⇒ 已进宿主 ns
kubectl exec <pod> -- sh -c 'nsenter -t 1 -m -- ctr -n k8s.io containers ls'
kubectl exec <pod> -- sh -c 'nsenter -t 1 -m -- ctr -n k8s.io run --rm <img> <marker> hostname'

# V-161：「能不能做 X」必须真做
kubectl auth can-i create pods -n <ns># 仅 authorization 层
kubectl create pod <name> -n <ns> --dry-run=server                # ★ 补齐 admission 层

# V-157/V-163：审计归因（★ 必看 verb + subresource + requestURI）
grep <marker> /var/log/kubernetes/audit/*.log | python3 -c "import sys,json
for l in sys.stdin:
    r=json.loads(l); o=r.get('objectRef') or {}
    print(r.get('verb'), o.get('subresource'), (r.get('user') or {}).get('username'))"

# V-162：native 路径起容器的 node 侧痕迹（依赖 log_level=info）
journalctl -u containerd | grep -E 'connecting to shim|cleaning up dead shim'

# V-157：本环境唯一可靠的逃逸后果面
journalctl | grep -i 'CRON.*CMD'          # cron 落地
journalctl | grep -i 'ld.so.*preload'     # ld.so.preload 落地即自曝
find /etc/cron.d /var/spool/cron /root /home /etc/systemd/system -newermt '<逃逸时刻>'
```

---

## 十七、★★★★★ 节点侧「后果面」：bpftrace syscall 面 + kubelet 10250 journald 面（V-164 ~ V-171，2026-10-03 实测）

★ **本节解决什么问题**：第十六节把逃逸链的**命令侧**证据钉死了（审计 `pods/exec` 记完整命令行），
但**后果侧**一直缺位。本节实测两个候选面，结论是**一个可用（syscall）、一个结构性不可用（journald）**。

### 17.1 面账：逃逸动作到底记在哪

| 面 | 记「命令」 | 记「已执行」 | 结论 |
|---|---|---|---|
| apiserver 审计 | ✅（`pods/exec` 的 `requestURI` 全文）| ❌（V-163 / V-166）| 命令侧唯一 |
| containerd journal | 部分（V-162 形态）| ❌ | 覆盖窄 |
| `ctr` 列表 / `crictl ps` | ❌ | ❌ | 状态面非事件面 |
| kubelet journald | ❌ | ⚠️ | **审计侧双盲已证实**；应用日志侧 `v=2` 假盲、`v≥3` 可见（V-167 / V-169 / V-179）|
| **★ `bpftrace` syscall** | ❌ | ✅ | **后果侧唯一**（V-164）|

### 17.2 bpftrace 面：怎么用（★ 三个前置 + 一个判别器）

**三个前置（缺任一项即静默半残）**：
1. 四项 mount：`debugfs` / `tracefs` / `bpffs` / `securityfs`
2. `/sys/kernel/btf/vmlinux`（实测 7,063,455 B）
3. `kptr_restrict=1`（非 root 看不到函数地址）+ `yama/ptrace_scope=1`

**探针点（root 身份下实测 12 个 tracepoint 全部存在，各 7 条目）**：
`sys_enter_setns` / `unshare` / `ptrace` / `mount` / `pivot_root` / `chroot` /
`capset` / `setuid` / `execve` / `openat` / `openat2` / `nanosleep`

**阳性对照（先证明探针能工作）**：
挂 `openat` 探针 8 s + 读几个文件 ⇒ `@opens[kubelet]=551` / `@opens[snapd]=406` /
`@opens[containerd-shim]=149` / `@setns=5`

**★ 判别器（V-165，最关键的一条）**：

```bpftrace
tracepoint:syscalls:sys_enter_setns   { @a[comm, pid] = count(); }
tracepoint:syscalls:sys_enter_unshare { @b[comm, pid] = count(); }
tracepoint:syscalls:sys_enter_capset  { @c[comm, pid] = count(); }
tracepoint:syscalls:sys_enter_ptrace  { @d[comm, pid] = count(); }
```

| 观测 | 判定 |
|---|---|
| `@a[nsenter, <pid>]: N` | ★ **真逃逸**（N 与命令里的 ns 数量精确对应：1 ns→1、3 ns→3）|
| `@a[runc:[1:CHILD], <pid>]: N` | 容器创建**噪声底**（实测 7 个 runc pid，噪声底里 `@a` 就有 35 条）|
| `@b[unshare, <pid>]` 而 `@a` 无 `unshare` | 容器内 `unshare`，**不构成逃逸**（阴性对照）|

⇒ ★★★ **两条硬要求**：
  ① **不能只看 `@a` 总数**（噪声底就有 35）；
  ② **`comm` 变量名要中性** —— ★ 若探针里写了 `@execve_nsenter` 这类含目标关键词的变量名，
     `grep nsenter` 会**自我匹配**，让噪声底看起来「有信号」，可能误判为「探针不可靠」。

### 17.3 kubelet 10250 journald 面：审计侧不可用，应用日志侧视 verbosity 而定（V-167 / V-168 / V-169 / V-179）
> ★★ **V-179 更正**：本节原标题称「结构性不可用」，实测 `verbosity≥3` 时认证成功请求有 `httplog.go:135` 记录 ⇒ **应用日志侧不是结构性失明**。

**实测配置**（kubeadm 默认，三节点一致）：

```
cmdline: /usr/bin/kubelet --bootstrap-kubeconfig=… --kubeconfig=… --config=/var/lib/kubelet/config.yaml
         ★ 无 -v 参数 ⇒ journal 里 I1002 即 -v=2 的实证
config.yaml: authentication.anonymous.enabled=false
             authentication.webhook.enabled=true
             authorization.mode=Webhook
             ★ 无 --audit-log-path；kubeadm 未为 kubelet 生成 audit manifest
```

**分层实测**（详见 FV 的 V-167 表，条件 = `verbosity=2`）：握手成功后的 401 / 403 / 200 **全部零留痕**，★ **但 `verbosity≥3` 时认证成功请求有 8 字段记录（V-179）—— 此结论不可外推到高 verbosity 集群**；
只有「纯 TCP 连上即断」每次留 1 条 `http: TLS handshake error`。

**★ 机理（决定判据方向）**：
`TLS handshake error` 来自 Go `http.Server.ErrorLog`，**直出 journald、不受 `-v` 门控**；
而 kubelet 自身的认证/授权拒绝是 klog 应用层日志，**被 `v=2` 门控掉**。

⇒ ★★★ **操作性结论**：
| 观察到 | 能得出 | **不能**得出 |
|---|---|---|
| 有 `TLS handshake error` | 有连接在握手层被中断（扫描器 / 探测 / 客户端提前断开）| ✗ 不能推断「有人成功访问了 10250」|
| **无任何条目** | **不能证明「没人访问过」** | ✗ 不能当作「已排除」 |

### 17.4 可用的辅助判据：403 响应体明文回显

```
Forbidden (user=system:node:node01, verb=get, resource=nodes, subresource(s)=[pods proxy])
```

★ 排查时若能触发它，可直接读出**请求者的 kubelet 身份 + 试图访问的 verb + 目标资源 + 子资源**。
三节点实测分别回显 `system:node:master` / `system:node:node01` / `system:node:node02`。

⚠ **但这需要能主动触发**（即要有可用凭据），**不是被动留痕** ⇒ 属交互式排查手段，不是取证面。

### 17.5 ★ 归因纪律：这些都不是「10250 被访问」的证据

| 现象 | 真实含义 |
|---|---|
| `audit.log` 里 `grep -c 10250` > 0（实测 117）| kubelet 心跳自报（`responseObject.…kubeletEndpoint.Port`）+ `userAgent=kubelet/…` + `verb=patch` ⇒ **噪声底**（V-171）|
| 审计里 `verb=patch` + `uri=/api/v1/nodes/<name>/status` | 同上 |
| 审计里 `nodes/proxy` = 0 | 本集群连**正规** kubelet 代理都没被审计 ⇒ 不能推断「没人用过 exec/logs」|

### 17.6 补救方案（★ 需门禁，本轮未执行）

**V-170 要点**：`kubelet.service` 是 `simple` 类型 ⇒ 提高 `-v` **必须重启 kubelet**
（节点短暂 `NotReady`）。两条候选路径：

```bash
# 路径甲（标准，走 unit 既有 $KUBELET_EXTRA_ARGS 展开，不改 unit 本体）
echo 'KUBELET_EXTRA_ARGS="--v=4"' >> /var/lib/kubelet/kubeadm-flags.env
systemctl restart kubelet

# 路径乙（隔离性更好）
mkdir -p /etc/systemd/system/kubelet.service.d
printf '[Service]\nEnvironment="KUBELET_EXTRA_ARGS=--v=4"\n' \
  > /etc/systemd/system/kubelet.service.d/10-verbosity.conf
systemctl daemon-reload && systemctl restart kubelet
# ★ 回滚：删该文件 → daemon-reload → 再次 restart
```

⚠ **重启 kubelet 属高风险操作**（节点短暂退出 apiserver 管理）⇒ **须授权后执行，A/B 完立即回滚**。

### 17.7 与第十六节的关系

| 第 16 节（V-153~V-163） | 本节（V-164~V-171） |
|---|---|
| 打通逃逸链的**命令侧**证据 | 补上**后果侧**证据面 |
| 审计记 `nsenter` 命令文本 | ★ 审计对 `nsenter` **零 syscall 记录**（V-166）|
| 结论：审计有盲区 | ★ **结论：盲区不止审计，journald 也盲**（V-169）|
| 判据依赖 apiserver 审计 | ★ 判据必须落到 **bpftrace syscall 面**（V-164/V-165）|

## 十八、★★★★★ 容器约束档位的「一等判别器」：OCI `linux.seccomp` 段 + 声明位置的双路径（V-172 ~ V-178，2026-10-03 实测）

### 18.1 面账：从「Pod spec 声明」到「运行时真实约束」的四层

| 层 | 观察面 | 本轮权威口径 |
|---|---|---|
| L1 声明 | Pod spec | ★ **两个位置**（容器级 + Pod 级，见 18.4）|
| L2 配置 | kubelet `config.yaml` | 全文逐行读 + 双向对照（**不用 `/configz`**）|
| L3 OCI | `ctr containers info` 的 `linux` 段 | ★**一等判别面** |
| L4 运行时 | `/proc/<pid>/status` | `Seccomp` / `Seccomp_filters`（L3 的投影）|

⇒ ★ **取证顺序**：L4 快速筛查 → **L3 定案** → L2 判断「是否本应注入」→ L1 判断「是否声明过」。

### 18.2 ★ 一等判别器：`linux.seccomp` 段是否存在（V-173 / V-174）

```bash
# ★ 定位 cid（本环境无 crictl，见 18.5）
sudo ctr -n k8s.io containers list | grep <镜像关键字>      # 拿 cid
sudo ctr -n k8s.io containers info <cid> > /tmp/oci.json     # ★ 落地再本地解析（SUDO 会被抢 stdin）
python3 -c "
import json; d=json.load(open('/tmp/oci.json'))
sp=d.get('spec') or d.get('Spec') or {}
sec=(sp.get('linux') or {}).get('seccomp')
print('seccomp =', '有' if sec else '★无')
print('maskedPaths =', len((sp.get('linux') or {}).get('maskedPaths') or []))
print('readonlyPaths =', len((sp.get('linux') or {}).get('readonlyPaths') or []))
"
```

★ **实测基线**（同镜像 `calico:v3.33.0` 两容器，node01）：

| 字段 | `Seccomp=2`（typha）| `Seccomp=0`（calico-node）|
|---|---|---|
| `linux.seccomp` | ★有（11 组 syscalls + 3 架构）| ★**无** |
| `maskedPaths` / `readonlyPaths` | 12 / 5 | **0 / 0** |
| `apparmorProfile` / `noNewPrivileges` | 有 / True | **无 / 无** |
| `devices` / `rootfsPropagation` | 无 / 无 | ★**有 / 有**（反向指标）|

⇒ ★★★ **必须用复合判据报「约束缺失」** —— 报「无 seccomp」时要一并报
  「AppArmor 与路径掩码同样缺失」，否则**会低估失分范围**（`maskedPaths` 缺失意味着
  `/proc/kcore`、`/proc/sys` 等重新可读，这是独立于 seccomp 的横向面）。

### 18.3 ★★ 反面判据：spec 文件大小与保护强度**负相关**（V-175）

| 容器 | `Seccomp` | spec 字节 |
|---|---|---|
| `calico-typha` / `kube-apiserver` | ★**2** | **39,469** / **40,334** |
| `calico-node` / `kube-proxy` / `csi-node-driver` | **0** | **79,221~85,794** |

⇒ **特权容器要逐条展开 `linux.devices` 设备规则 ⇒ 体积翻倍。**
⇒★★★ **绝不能用 `ctr containers info` 输出大小或单容器 spec 字节数当「保护强度」的代理指标** —— 方向是反的。

### 18.4 ★★★ 声明侧必须查**两条路径**（V-177）

```bash
# ① 容器级
kubectl get pod <POD> -o jsonpath='{.spec.containers[*].securityContext.seccompProfile.type}'
# ② ★ Pod 级 —— kubeadm 的四个静态控制面 Pod 全在这里，最容易漏
kubectl get pod <POD> -o jsonpath='{.spec.securityContext.seccompProfile.type}'
```

★ 实测：四个静态控制面 Pod 的容器级查询给 `<none>`，**但 Pod 级有 `RuntimeDefault`**，
  且 OCI spec 里**确实有** `linux.seccomp`（`defaultAction=SCMP_ACT_ERRNO`）⇒ 声明有效。

⇒ ★★★ 因此 **`kubectl` 查出来是 `<none>` 不能直接下「没声明」的结论** ——
  必须先自证是不是**取值路径不全**。

★ 另：coredns 的 OCI `process.user.uid=65532` 来自**镜像 `USER` 指令**，不是 K8s 配置
  （其 `securityContext` 里没有 `runAsUser`）⇒ **`uid` 不是 seccomp 的判别器**。

### 18.5 ★ 工装实况：本环境**无 `crictl`**（V-176）

| 工具 | 状态 | 用途 |
|---|---|---|
| `crictl` | ★**ABSENT**（`sudo: 'crictl': command not found`）| —— |
| `ctr -n k8s.io` | present | `containers list` / `containers info` |
| `/proc` | present | `Seccomp` + `*/cgroup` 反查 cid |

★ **pid↔cid 映射**（实测可用）：

```bash
sudo sh -c 'for p in /proc/[0-9]*; do
  cid=$(sudo cat $p/cgroup 2>/dev/null | grep -o "[0-9a-f]\{64\}" | head -1)
  [ -z "$cid" ] && continue
  echo "${p#/proc/}|$cid"
done'
```

⇒ ★★★ 取证脚本**第一步必须自证工具可用性**（`command -v` + 一次成功调用作阳性对照）——
  否则会把「工具缺失」误读成「判据恒0」，且**输出格式完全正常**（只是数字全0），最难发现。

### 18.6 ★★★ 否定结论的三项配套（V-178，本批最重要的方法论）

| # | 现象 | 真相 |
|---|---|---|
| a | `crictl ps` 0 字节 ⇒「无容器」| 工具未安装 |
| b | `SUDO grep` root-only 文件 0 行 ⇒「文件里没有」| 权限错误只在 stderr|
| c | `jsonpath` 容器级 `<none>` ⇒「Pod 没声明」| 取值路径不全 |

⇒ ★★★★★ **凡「0 / `<none>` / 空」这类否定结论，必须同时给出三项**：

| # | 要求 | 不满足时的正确表述 |
|---|---|---|
| ① | **阳性对照**：同一查询方式在已知有值处能查出非 0 | 「查询方式未自证」|
| ② | **权限 / 可达性证明**：显式捕获 `Permission denied` | 「在受限权限口径下未见」|
| ③ | **取值路径完备性证明**：覆盖所有声明位置 | 「在受限查询口径下未见」|

★ 三项缺一，**只能写「在受限查询口径下未见」，不能写「不存在」**。

★ 另两个计数污染点（同族）：
- `grep -c X || echo 0` 会输出**两行** `0\n0`（`grep -c` 自己就输出 0，退出码非 0 又触发 `|| echo 0`）
  ⇒ **不要给 `grep -c` 加兜底**。
- `kubectl get -l <不存在的标签>` 输出 `No resources found`，被 `grep -c .` 计入
  ⇒ 与B4-8 的 `-- No entries --` **同族**：★ **工具的空结果提示不是数据**。

---

## 十八bis、★★★★★ seccomp 档位的运行时落地：容器级 ≠ sandbox（V-211 ~ V-213，2026-10-04 实测）

本节回答 §十八 遗留的一个前提问题：**「声明了 seccompProfile」之后，运行时到底发生了什么。**

### 18bis.1 权威位：读**业务容器** PID，不是 sandbox

| 面 | 采集方式 |
|---|---|
| **权威位** | `/proc/<业务容器 pid>/status` 的 `Seccomp` / `Seccomp_filters` |
| 容器→PID 映射 | `ctr -n k8s.io tasks ls`（**有 PID 列**）+ `ctr -n k8s.io containers info <id>` 的 `io.kubernetes.pod.name` / `.namespace` / `io.cri-containerd.kind` |
| 环境前提 | 本环境**无 `crictl`**（只有 containerd 2.2.2 + `ctr`） |

★ **修正 V-185 的后半句**：`ctr containers info` 里确实**没有** pid 字段，
但**正确解法不是全扫 `/proc` 猜哪个 pause 属于哪个 Pod**（会把同节点所有 pause 都列出来、无法归因），
而是 **`tasks ls` 单独取 PID，再与 `containers info` 的 pod 标签 join** —— 得到精确的「容器→pod→PID」映射。

### 18bis.2 实测矩阵（node01，四格 +阳性对照）

| 格 | 容器级声明 | 业务容器 Seccomp/filters | sandbox Seccomp/filters |
|---|---|---|---|
| a-nodecl | 未声明 | 0 / 0 | 2 / 1 |
| b-runtime | `RuntimeDefault` | **2 / 1** | 2 / 1 |
| c-unconf | `Unconfined` | 0 / 0 | 2 / 1 |
| d-lhost | `Localhost: profiles/audit.json` | **2 / 1** | 2 / 1 |
| e-lhostpriv | 同 d + `privileged: true` | **0 / 0** | 0 / 0 |
| f-runtime | `RuntimeDefault`（阳性对照）| 2 / 1 | 2 / 1 |

**三条读法**：
1. ★ **容器级声明对 sandbox 零影响**（a 与 c 的业务容器都是 0，sandbox 却相同）⇒ 读sandbox 采不到容器级档位；
2. ★ **`privileged` 使 Localhost 档位失效**（d→e：`Seccomp 2→0`、`filters 1→0`）（V-212）
   —— ★ 与 §十四 的 V-188（`RuntimeDefault` × `privileged`）**方向一致，本节补的是 `Localhost` 档位 + 严格单因子 + 阳性对照**，属独立复核与扩展，非推翻；
3. ★ **阳性对照（f）证明测量通道有分辨力** ⇒ 其余 `0` 是真 0，不是「测不出」。

### 18bis.3 ★ 两个必须避开的实验陷阱

| 陷阱 | 现象 | 正解 |
|---|---|---|
| **profile 默认动作过严** | `cannot start a stopped process` / `exitCode=128` ⇒ **runc 自身启动即被 seccomp 打死**，进程从未运行，`/proc` 无值属正常 | 用 `defaultAction: SCMP_ACT_LOG`（保留 filters>0 的证明力，不阻断启动）|
| **sudo 认证失败被读成「无容器」** | `sudo: Authentication failed` ⇒ stdout 为空 | 采样前**自证** `sudo id -u` 返回 0；**「采集失败」与「采集到 0」必须分开** |

★★★ **「Pod 起不来」不能读成「档位失效」** —— 判「失效」必须先看
`state.terminated.exitCode` 与 kubelet 事件（`kubectl describe`），确认进程是否真的运行过。

### 18bis.4 与 §十八 的关系

| §十八（V-172~178）| 本节（V-211~213）|
|---|---|
| 从 **OCI spec** 判断声明了什么 | 从 **`/proc` 运行时** 判断实际生效了什么 |
| 判据落「`linux.seccomp` 段是否存在」| 判据落「`Seccomp_filters` 是否 >0」，且**必须读业务容器** |
| ★ 声明存在 ≠ 一定生效 | ★ **声明存在 ≠ 一定生效，`privileged` 是显式反例** |

### 18.7 与第十六、十七节的关系

| 第 16 节（V-153~163）| 第 17 节（V-164~171）| 本节（V-172~178）|
|---|---|---|
| 打**逃逸链**的命令侧证据 | 节点侧**后果面**（bpftrace / 10250）| **约束档位**判定：容器到底被约束到什么程度 |
| 「`privileged` 使 AppArmor 不加载」（V-153）| —— | ★ **升级为「整段 Linux 约束缺失」**（V-174）|
| 判据依赖 Pod spec | 判据依赖节点侧 syscall / journal | ★ 判据落**OCI spec 字段是否存在**（V-173）|

---

## 二十七、overlayfs 与容器日志：四个「看起来还在」的判据（v2.9.25 接线 · V-131 ~ V-133 / V-139）

> 本章补的是**容器文件系统的删改痕迹**与**日志留存**——两处都容易把「看不到」当成「没有」。

### 27.1 whiteout 是 `char 0:0`，不是 `.wh.` 文件名（V-131）

在**内核 overlayfs** 里，删除下层文件的标记是一个**字符设备 0:0**（whiteout）,
而不是 Docker 构建层里那种 `.wh.<name>` 文件。⇒ 用 `find -name '.wh.*'` 在运行中的
overlay 挂载点上**永远搜不到**。正确判据是 `ls -l` 看**设备号 0,0 的字符设备**,
或用 `getfattr`/`trusted.overlay.whiteout`。

### 27.2 whiteout 只对镜像下层生效（V-132）

**删除的「来源」决定有没有痕迹**（V-132）：删掉一个**容器上层**的文件，不会产生 whiteout；
只有删掉**镜像下层（lowerdir）**的文件才会。⇒ 「没找到 whiteout」有两种含义:
**没删过下层文件**，或者**删的是自己写进去的**。判「攻击者删了什么」必须先分清文件原本在哪层。

### 27.3 `fs/` 与 `work/` 的 inode 才是活跃层的判据（V-133）

`fs/` 与 `work/` 两个目录**都存在且数目相同，但 inode 不同** ⇒ **「活跃层只有 `fs`」是错的**（V-133）。
两者是 overlay 的同一层在不同视图下的投影，判「活跃层」不能靠目录是否存在。

### 27.4 容器日志 `json-file`：不轮转、无历史（V-139）

`json-file` 驱动的日志**默认不轮转、也没有历史**：容器重建即丢失，且**审计里出现的
「stdout 命中」是假象**——那通常是审计记录了 `exec` 或容器启动，不是应用真的打了日志（V-139）。
⇒ 「容器里没有日志」在 `json-file` 下是**结构性正常**，处置时要先确认驱动类型,
再决定是否把日志外送到宿主。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A38** → V-145 / V-148 / V-149 / V-151 / V-153 / V-163
- **A303** → V-857 V-858 V-845 V-854 V-855 V-856

