# Docker 取证（单机 Docker 栈）

> 本文件对应专家包（v2.10.130）。**面向宿主机上直接跑 Docker 的应急现场**；K8s 场景见
> `k8s-controlplane-audit-and-attack-paths.md` 与 `k8s-workload-and-container-runtime-forensics.md`。
>
> **为什么单独成篇**：Docker 的判据此前散落在 `field-verified-baseline.md`（V-334/335/336/340/369）、
> `kylin-kysec-and-cloudnative-forensics.md`、`supply-chain-forensics.md` 三处，现场找不到入口。
> 本篇只做**收口与索引**，判据本体仍以 FV 条目为准。

---

## 零、一句话结论

**Docker 单机线没有"命令级落盘证据面"。** `exec` 只在 `docker events` 留痕且**只有顶层 argv**（V-335），
`docker events` 是 daemon 内存态、重启即失、默认不落盘 ⇒ **事后取证只能靠文件侧，不能靠日志侧**。
这与 K8s 线形成硬对照：K8s 的 `kubectl exec` 命令原文会落进 apiserver 审计。

---

## 一、先分层：这台机上是 Docker 栈还是 containerd 栈

**同一台机可能两个都有，且互不可见。**

| 判据 | Docker 栈 | containerd native |
|---|---|---|
| 容器清单 | `docker ps -a` | `ctr -n moby c ls` / `crictl ps` |
| 事件面 | `docker events` | containerd journal（每次操作留 4 条） |
| 数据根 | `/var/lib/docker/` | `/var/lib/containerd/` |

★★★ **`ctr run` 起的容器对 docker 面完全隐形**（V-336）：`docker ps -a` **0**、`docker events` **0**。
⇒ **只查 docker 面会整条漏掉 native 容器**，必须两侧都查。

---

## 二、资产与版本基线

- ★ **`docker --version` 不反映 `runc` 版本**（CVE-2024-21626 判据 C-1）⇒ **必须单独查 runc**
  （`runc --version`，或 `docker info` 的 `Runtimes` 段，或 `/usr/bin/runc` 的文件版本）。
- 已知可利用边界：**`runc ≤ 1.1.11`**。
- 记录 `dockerd` 启动参数（`/etc/docker/daemon.json` + `ps aux | grep dockerd`）：
  `--add-runtime`、`--data-root`、`--insecure-registry`、`--iptables` 都会改变取证面。

---

## 三、容器可写层定位与「读邻居容器」

Docker 默认 `overlay2`，可写层在 `/var/lib/docker/overlay2/<id>/diff/`，合并视图在 `.../merged/`。

★★ **从容器内读邻居容器**（V-334 三路径之一）：

```
/var/lib/docker/overlay2/*/merged/root/secret.txt   ⇒ 直接拿到邻居容器的文件
```

⇒ 这一步本身就是**横向移动证据**：能在容器内读到它，说明该容器**已经能看到宿主 `/var/lib/docker`**。

> 注：`k8s-workload-and-container-runtime-forensics.md` 里讲的是 **containerd 2.x 的可写层与 whiteout 形态**，
> 与 Docker 的 `overlay2` 目录布局不同，**不要混用**。

---

## 四、exec 的证据能力：只有顶层 argv（V-335 · ★★★ 推翻预期）

**阳性对照**：`dockerd` journal 20 分钟内 4 行、能命中 `container|create|start`；`docker events` 能回放 create/start。

**主命题**：

| 观察 | 结果 |
|---|---|
| `docker events` 是否记到 exec | ✅ **记到了** `exec_create: sh /tmp/payload.sh`（推翻"全无痕"） |
| 记的是什么 | **容器内的 argv**，不是 payload 做了什么 |
| payload 的落点是否可见 | `pwnmark` / `authorized_keys` / `ld.so.preload` / `nsenter` / `secret.txt` 在 dockerd 与 containerd journal 里 **全部 0 命中** |
| 持久性 | `docker events` 是 **daemon 内存态**，daemon 重启即失、默认不落盘 |
| 环境事实 | 本环境**无** `/var/log/daemon.log`、`/var/log/syslog`、`/var/log/audit/audit.log`；`auditctl`/`ausearch` 未装 |

⇒ ★★★ **单机线事后取证只能靠文件侧**（落点文件 mtime / 内容），**不能靠日志侧**。

---

## 五、containerd native 路径（V-336）

- `ctr -n moby run` 起的容器：`docker ps -a` **0**、`docker events` **0**（首轮 2 命中不可复现，判为噪声）。
- containerd journal 侧**每次留 4 条**：`connecting to shim <id>` / `shim disconnected` /
  `cleaning up after shim disconnected` / `cleaning up dead shim` —— **含容器 ID 与名字**。
- ★ 工装坑 1：**`ctr run` 会吞掉 `bash -s` 的 stdin** ⇒ 其后脚本被**静默截断**（与 `runc` 同族，一律加 `</dev/null`）。
- ★ 工装坑 2：**`ctr run` 无 `--pid=host` 等价项** ⇒ 容器内 `nsenter -t 1` 命中的是**容器自身** PID 1，
  写文件 + 读宿主路径**双重验证均未落宿主** ⇒ **假逃逸**；须改用 bind-mount 宿主根验证。

---

## 六、`docker.sock` / 特权容器 / 逃逸判据

### 6.1 `docker.sock`（★ 本环境结构性不可测，已有声明）

实测 **`/var/run/docker.sock` 不存在**（该环境只覆盖 `containerd.sock`）。
⇒ 「挂 `docker.sock` ⇒ 取得 daemon 控制权」这条**判据本身没有实测支撑**，引用时必须声明。

### 6.2 逃逸后能拿到什么（V-334）

单机线「逃逸到宿主 root」= **宿主全部文件 + 同机全部容器 + daemon 控制权**（三路径一次完成）：
1. 读邻居容器（`overlay2/*/merged/`）
2. `nsenter` 后用宿主 `docker` CLI 控制 daemon
3. 宿主凭据（`/etc/shadow`、`/root/.ssh`）

★ 与 K8s 线不同：K8s 受 `NodeRestriction` 等约束，**拿不到跨节点执行**。

### 6.3 CVE-2024-21626（runc fd 泄漏）三判据

| # | 判据 | 要点 |
|---|---|---|
| **C-1** | 版本指纹（先决） | 可利用 `runc ≤ 1.1.11`；**`docker --version` 不反映 runc 版本** |
| **C-2** | ★★★ 恶意配置签名 | `docker inspect … --format '{{.Config.WorkingDir}}'` = **`/proc/self/fd/<N>`**（或 OCI 配置里的同类写法） |
| **C-3** | ★★★ `cwd` 的值本身无区分力 | 合法 `--workdir /sys/fs/cgroup` 与逃逸态**都**返回 `/sys/fs/cgroup` ⇒ 不能凭 cwd 判逃逸 |

★ 复现方法（供对照，不改动既有服务）：**另起独立 `dockerd`**（`--add-runtime` 注册旧版 runc、独立 socket/data-root），
**未重启、未改动既有 docker 服务**。

---

## 七、镜像与供应链

### 7.1 cosign / OCI 签名（V-369）

★★★ **退出码语义必须分开读**：

| 场景 | 退出码 | 输出 |
|---|---|---|
| 已签名 `verify --key` | **0** | 三项检查全过 + Rekor 记录 |
| 未签名 `verify --key` | **10** | **`no signatures found`** |
| 网络/参数/密钥出错 | **1** | 如 `dial tcp 198.27.124.186:443`（**被污染的 registry**，不是无签名） |

⇒ ★★ **把 `1` 读成 `10`，会把环境问题当成"镜像未签名"的安全结论**。

### 7.2 镜像分层落地（`docker save`）与完整性（V-540 · ★★★ 必读陷阱）

`docker save <image> -o image.tar` → OCI layout（`blobs/sha256/<digest>` + `index.json`）→ **逐层 extract**。
★ `docker history` 只给指令，不给层内容；要层内容必须 `docker save`。

★★★ **但 `docker save` 的 hash 一致不能证明镜像没被改**（V-540 实测）：

| 检查 | 篡改只读层后 |
|---|---|
| `docker image inspect .RootFS.Layers`（diffID） | **不变** |
| `docker save` 的 blob 文件名 vs 内容 sha256 | **仍 MATCH** |
| `docker run` 启动的新容器 | **能看到被塞入的文件** |

根因：镜像层存在两处 —— **content store**（`image/overlay2/layerdb/` + blob，`docker save` 读这里）与
**运行视图**（`overlay2/<cache-id>/diff/`，**容器读这里**）。攻击者只改后者。

⇒ **正解 = 逐文件 diff**：

```bash
D=$(docker image inspect <img> --format '{{index .RootFS.Layers 0}}' | sed 's/sha256://')
CID=$(cat /var/lib/docker/image/overlay2/layerdb/sha256/$D/cache-id)
mkdir -p /tmp/cmp/{save,x}
docker save <img> -o /tmp/cmp/i.tar && tar -xf /tmp/cmp/i.tar -C /tmp/cmp/x
tar -xf /tmp/cmp/x/blobs/sha256/$D -C /tmp/cmp/save
diff -r --no-dereference /tmp/cmp/save /var/lib/docker/overlay2/$CID/diff
```

干净态只剩符号链接噪声；篡改态会报 `Only in .../diff: <文件>` 或 `Files ... differ`。

★ **不要**用 `tar -cf - -C <diff> . | sha256sum` 去比 diffID —— 干净态就不等（顺序/元数据差异）。
★ 只拿到 `docker save` 产物、没拿到宿主 `/var/lib/docker` 时，**必须显式声明"无法证明层未被篡改"**。

---

## 八、卷与 bind mount

- **bind mount**：本质就是宿主路径 ⇒ 直接复用 `linux-ir-checklist.md` 的文件系统判据（inode / 时间戳 / 删除恢复）。
- **named volume**：位于 `/var/lib/docker/volumes/<name>/_data/`，同上按普通目录处理。
- ★ 判"数据是否被容器写出"看**宿主侧文件时间**，不要看容器内时间（时区与挂载选项都可能干扰）。

---

## 八bis、保全顺序 / 处置顺序 / 时间口径

> 另外两份姊妹文档（`k8s-controlplane-*` 的 §九/§十、`k8s-workload-*` 的 §八）都有这两节，本篇此前缺。
> 缺它的代价很具体：**Docker 现场最容易做错的第一个动作就是 `systemctl stop docker`。**

### 8bis.1 保全顺序（按「多久会消失」排，不按重要性排）

| 序 | 动作 | 为什么必须在这个位置 |
|---|---|---|
| **①** | `docker events --since <起点> --until <现在> > events.txt` | **唯一的事件面**；它是 **daemon 内存态**（V-335），**daemon 一停就没**，且默认不落盘 |
| **②** | `docker ps -a` 全量 + 每个容器 `docker inspect` 落 JSON | 容器被删后 inspect 也一起没了 |
| **③** | 每个容器的可写层：`/var/lib/docker/overlay2/<cache-id>/diff/`（**宿主侧直接拷**） | 删容器 / `prune` 会回收；且容器内看不到宿主路径时只能靠这一步 |
| **④** | 镜像**两处都取**：`docker save`（content store）**+** 宿主 `overlay2/<cache-id>/diff`（运行视图） | ★ 只取 `docker save` 就无法做 V-540 的逐文件 diff，会得出「镜像未篡改」的**错误结论** |
| **⑤** | `dockerd` 启动参数、`/etc/docker/daemon.json`、`docker info` | 决定上面几步的路径与开关 |
| **⑥** | 最后才做破坏性动作（见 8bis.2） | — |

★★ **②③④ 的产出必须落在宿主磁盘上并算 hash**；容器内 `/tmp` 会随容器消失。

### 8bis.2 处置顺序（★ 三条「不可逆」）

```
① 先确认 events 已经落盘
② 再判断是否需要停容器（优先 `docker pause` 或网络隔离，而不是 stop/rm）
③ 只有必须停 daemon 时，才 stop；停之前再取一次 events 增量
```

| 动作 | 不可逆后果 |
|---|---|
| **`systemctl stop docker`** | **`docker events` 全部丢失**（内存态）。这是本环境唯一的事件面 —— 停了就等于**亲手销毁证据** |
| `docker rm <c>` / `docker container prune` | 该容器**可写层整层消失**；V-334 的「读邻居容器」路径也随之消失 |
| `docker image prune` / `docker rmi` | 镜像的 content store 与运行视图都可能被回收，V-540 的比对**再也做不了** |
| `docker system prune -a` | 以上全部 + 卷（named volume 的数据不可恢复） |

★ **能 `pause` 就不要 `stop`，能 `stop` 就不要 `rm`**。`pause` 保留进程与内存态，`stop` 会走 SIGTERM 让应用自己清理（可能删掉自己的痕迹）。

### 8bis.3 时间口径

| 时间源 | 形态 | 读法 |
|---|---|---|
| `docker inspect` 的 `.Created` / `.State.StartedAt` / `.State.FinishedAt` | **UTC**，RFC3339Nano（如 `2026-10-18T10:27:19.376292145Z`） | **带 `Z`，不要当本地时间**；与容器内 `date` 比对前先统一时区 |
| 宿主文件时间（`stat` overlay2 下的文件） | 宿主时钟 | **判「数据是否被容器写出」只看这个**（§八） |
| 容器内 `date` / 应用日志时间 | 容器时钟 | **可能被改**：时区、`TZ`、挂载的 `/etc/localtime`、甚至 `libfaketime` |
| `docker events` 的 `timeNano` | 纳秒整数 | 需除以 1e9 再转 UTC |
| `json-file` 容器日志 | **不轮转、不留存**（未配 `max-size` 时不会滚动，但容器一删即失） | 只能作**辅助**，不能作时间基准 |

★★ **对齐三者的唯一稳妥做法**：以**宿主时钟**为基准，把 `docker inspect` 的 UTC 时间换算到宿主时区后对表；
容器内时间**只用于「顺序」不用于「时刻」**。

★★ 若容器以 `--privileged` 或挂了宿主 `/etc/localtime`、`/proc`，容器内时间**可以直接等于宿主时间**，此时不能用「时间不一致」当反取证证据。

---

## 九、盲区清单（处置时必须显式声明「拿不到什么」）

| 盲区 | 原因 |
|---|---|
| **exec 的 payload 内容** | `docker events` 只记顶层 argv（V-335） |
| **daemon 重启前的 events** | 内存态，不落盘 |
| **`ctr run` 容器在 docker 面的一切** | 两栈互不可见（V-336） |
| **`docker.sock` 相关判据** | 本环境 socket 不存在，未实测 |
| **runsc（gVisor）** | **已打通（v2.10.40 · V-1375~V-1378）**：官方包解出 `runsc` + `gvisor-bin/`，ptrace 平台可跑（无 `/dev/kvm` 时 `--platform=kvm` 直接报错）；沙箱内假内核 `4.19.0-gvisor`、宿主侧只见 4 个进程（exe=`gvisor_sentry`）、**沙箱内可读宿主 `/etc/shadow`**、退出后无残留 ⇒ runsc 这一臂已收口，不再是待办 |
| **rootless 容器** | ⇒ ✅ **已实测（v2.10.47 · V-1411 订正 V-340）**：真 rootless 容器数据不在 `/var/lib/containers`，在 `~/.local/share/containers`（owner 1000 + vfs 全量副本），宿主 `/proc` 见 `uid_map 0 1000 1 + 1 100000 65536` ⇒ 按 rootful 路径找必假零（旁路枚举器不受影响） |
| **镜像层内容是否被篡改** | **有判据但带硬前提**（V-540 逐文件 diff，见 §7.2）：必须同时拿到 `docker save` 产物**与宿主 `/var/lib/docker`**。**只给 `docker save` 的 tar 时无法证明**——其 blob hash 与被篡改的运行视图**仍然一致**，验出来的"通过"是假阴性 |

---

## 十、版本敏感性与不得外推

- 实测环境：Ubuntu 22.04.5 · Docker 29.9.0(c) / 28.5.2 · Kali 6.19.14 · cgroup v2。
- **不得外推**：rootless / runsc / Podman / Windows 容器 / Docker Desktop（macOS/WSL2 后端）。
- `overlay2` 目录布局在 Docker 版本间稳定，但 **containerd 2.x 的可写层定位方式不同**（见 K8s 文档）。

---

## 十一、工装坑（都会让脚本「静默少执行」）

- ★★ **`SUDO` 包装器占用 stdin**：`SUDO kubectl apply -f -` 恒报 `no objects passed to apply`
  （`printf pw | sudo -S` 把密码管道当成了命令的 stdin）⇒ **一律先落文件再 `-f <路径>`**。
- **`docker cp` 在本环境撞 daemon 侧 `mkdirat var/run: file exists`** ⇒ 改用 `docker exec -i <c> sh < 脚本`。
- **`ctr run` 吞 stdin**（见 §5）。

---

## 十二、复现入口

判据对应的原始实测记录：`field-verified-baseline.md` 的 **V-334 / V-335 / V-336 / V-340 / V-369**；
CVE-2024-21626 三判据见 `kylin-kysec-and-cloudnative-forensics.md`（§C-1~C-3）。

---

## 附：能力映射（表 A）

> **这是索引，不新增判据**：按「能力」查手册时，先在这里定位到对应 V 编号，
> 再到正文找该编号的落点（v2.9.27 起非豁免判据均已在正文写出编号）。
> 本节的 A 编号由表 A 的「能力 ↔ 判据」对照反推，**不含任何新结论**。

- **A168** → V-334 / V-335 / V-336 / V-340 / V-369 · **A169** → V-540
- **A304** → V-861 V-859 V-860

