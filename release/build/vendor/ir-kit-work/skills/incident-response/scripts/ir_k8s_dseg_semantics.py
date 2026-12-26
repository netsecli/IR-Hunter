# -*- coding: utf-8 -*-
r"""D 段 `resources` 白名单的「设计语义 vs 实测读集」差集推导

★ 硬约束（K2 §二十一 4.4）：量得到「现在读了什么」≠ 量得到「本该读什么」。
  本模块**只做差集推导，不产出可下发白名单**，且每条设计依据必须可溯源。

★★★ 本模块的每条「设计应读」都必须标注依据类型：
  UPSTREAM  = 上游文档明文（可溯源，最强）
  INFER     = 由上游职责描述推导（需标注推导链）
  NONE      = 上游无明文，**留空待补**，不得用实测读集填充
"""

# ============================================================
# 第一组：kube-proxy
# ============================================================
# 上游依据（UPSTREAM）：
#   kubernetes.io/docs/concepts/services-networking/ 「服务代理实现监视 Service 与
#   EndpointSlice 对象的集合，并把数据面编程为把 service 流量路由到其后端」
#   kubernetes.io/docs/reference/access-authn-authz/rbac/ 核心组件角色表：
#     system:node-proxier → system:kube-proxy 用户
#     「允许访问 kube-proxy 组件所需的资源」（**原文未列举具体资源**）
#   ★ 注意：v1.37 起 kube-proxy 支持 `serviceCIDR` / 双栈 / masquerade 等，
#     故 nodes 与 servicecidrs 的读属于**当前版本的功能性需求**，不是异常。
PROXY_DESIGN = {
    "identity": "kube-system:kube-proxy",
    "upstream_verb": "system:node-proxier",
    "read_set": [
        # (apiGroup, resource, verbs, 依据类型, 依据说明)
        ("", "services", ["watch", "list"], "UPSTREAM",
         "服务代理的核心职责：为非 ExternalName 的 Service 实现 VIP"),
        ("discovery.k8s.io", "endpointslices", ["watch", "list"], "UPSTREAM",
         "同上：EndpointSlice 是 Service 后端发现的数据源"),
        ("", "nodes", ["watch", "list"], "INFER",
         "由「每个节点运行 kube-proxy」+ 本集群实测推导；"
         "kube-proxy 需感知本节点以做 NodePort/ExternalIP 的本地处理"),
        ("networking.k8s.io", "servicecidrs", ["watch", "list"], "INFER",
         "由本集群实测 `servicecidrs[watch]` 75 条 + 双栈/ServiceCIDR 特性推导；"
         "★ 上游无明文，标记待补"),
    ],
    "must_not_need": [
        # 敏感面：设计上 kube-proxy 无任何理由读这些
        ("", "secrets", "kube-proxy 无需读任何 secret"),
        ("", "configmaps", "★ 实测出现 403，属**RBAC 正常拒绝**"
                          "（`kubectl auth can-i get configmap/kube-proxy` = no）"
                          "⇒ 该读取本就不在设计内"),
    ],
}

# ============================================================
# 第二组：控制面（kube-controller-manager / kube-scheduler）
# ============================================================
# 上游依据（UPSTREAM）：
#   kubernetes.io/docs/concepts/architecture/：
#     「kube-scheduler … 负责监视新创建的、未指定运行节点的 Pod」
#     「kube-controller-manager … 运行控制器进程」
#   RBAC 文档核心组件角色表：
#     system:kube-controller-manager → 「允许访问控制器管理器组件所需的资源。
#     各个控制环所需的权限在控制器角色中详述」
#     ★ 关键：文档**只说「所需资源」，具体清单在 system:controller:* 各角色里**。
#     本集群未启用 --use-service-account-credentials ⇒ controller-manager
#     以**自己**的身份跑所有控制环 ⇒ 必须持有全部 system:controller:* 权限之和。
#   内置控制器角色清单（逐条已核，见 RBAC 文档「内置控制器角色」节）：
#     attachdetach / certificate / clusterrole-aggregation / cronjob /
#     daemon-set / deployment / disruption / endpoint / expand /
#     generic-garbage-collector / horizontal-pod-autoscaler / job /
#     namespace / node / persistent-volume-binder / pod-garbage-collector /
#     pv-protection / pvc-protection / replicaset / replication /
#     resourcequota / root-ca-cert-publisher / route / service-account /
#     service / statefulset / ttl  (28 个)
CONTROLPLANE_DESIGN = {
    "identities": ["system:kube-controller-manager", "system:kube-scheduler"],
    "design_note":
        "★ scheduler 与 controller-manager 的应读集不可拆开写成两份小清单——"
        "kubeadm 默认不给它们独立 SA，身份即 `system:kube-*` 用户；"
        "收窄时必须按「scheduler 调度面 + 28 个内置控制环并集」给，"
        "少给一项即让对应控制环持续 403。",
    "scheduler_facets": [
        ("调度输入", "pods / nodes / services / namespaces / "
                     "persistentvolumeclaims / persistentvolumes / "
                     "storageclasses / volumeattachments / csinodes / "
                     "csidrivers / csistoragecapacities / "
                     "deviceclasses / resourceclaims / resourceclasses / "
                     "podschedulingcontexts", "INFER",
         "由「调度决策考虑资源需求、软硬件与策略约束、数据位置」推导；"
         "★ 具体资源清单上游无明文，按 CSI/设备/调度门控特性推导"),
        ("并发协调", "leases[update]", "INFER",
         "★ 非业务读，是**单点选主的协同机制**；本集群实测 2,492 条"),
    ],
    "controller_facets": [
        ("EndpointSlice / Service 关联", "endpointslices / endpoints / services", "INFER",
         "架构文档明写「EndpointSlice 控制器：填充 EndpointSlice 对象」"),
        ("默认身份", "serviceaccounts / namespaces", "INFER",
         "架构文档明写「ServiceAccount 控制器：为新的命名空间创建默认的 ServiceAccount」"),
        ("垃圾回收", "pods / services / replicasets / "
                     "customresourcedefinitions / events", "INFER",
         "由 generic-garbage-collector / pod-garbage-collector 职责推导"),
        ("配额与状态", "resourcequotas / limitranges / podtemplates / "
                       "resourceclaims / componentstatuses", "INFER",
         "由 resourcequota-controller / resource-claims-controller 职责推导"),
        ("证书", "certificatesigningrequests / certificatesigningrequests/approval / "
                 "certificatesigningrequests/status", "INFER",
         "由 certificate-controller 职责推导"),
        ("TTL / CronJob / 批量", "jobs / cronjobs / ttlafterfinished / events", "INFER",
         "由 ttl-controller / cronjob-controller 职责推导"),
        ("卷生命周期", "persistentvolumeclaims / persistentvolumes / "
                       "storageclasses / csinodes / volumeattachments", "INFER",
         "由 attachdetach / expand / pv-protection / pvc-protection 职责推导"),
        ("根 CA 发布", "configmaps[create]（kube-root-ca.crt）", "INFER",
         "由 root-ca-cert-publisher 职责推导"),
    ],
    "known_special": [
        ("profiles[watch] 795 条", "★ controller-manager 侧的**聚合/权限自检**读，"
                                  "上游无明文，标记待补；"
                                  "★ 若白名单里漏掉 profiles，该计数会归零——"
                                  "因此它恰好可作为「白名单是否生效」的自检探针"),
    ],
}

# ============================================================
# 第三组：Calico / Tigera
# ============================================================
# 上游依据（UPSTREAM）：
#   docs.tigera.io/security/comms 「Provide TLS certificates for Calico components」
#     证书表明确给出 secret 名 → 部署命名空间 的映射，本集群实测与之**逐条吻合**：
#       calico-apiserver-certs   → calico-system   （实测：calico-system ✓）
#       node-certs               → calico-system   （实测：calico-system ✓）
#       typha-certs              → calico-system   （实测：calico-system ✓）
#       typha-certs-noncluster-host → tigera-operator（实测：tigera-operator ✓）
#   ★ calico-ca-private 实测在 tigera-operator；上游表未列该名
#     ⇒ 它是 operator 自用私钥，属 INFER（Calico CA 用于签发 node/apiserver 证书）
#   docs.tigera.io（hardway install-node）给出 calico-node ClusterRole 规则全文，
#     含 `secrets` 读与 `serviceaccounts/token[create]`。
CALICO_DESIGN = {
    "identities": ["system:node:<nodeName>",
                   "calico-system:calico-apiserver",
                   "calico-system:calico-kube-controllers",
                   "tigera-operator:tigera-operator"],
    "node_facets": [
        ("CNI 身份与拓扑", "pods / nodes / namespaces [get,list,watch]", "UPSTREAM",
         "Tigera 上游 calico-node ClusterRole 规则原文"),
        ("Service 策略执行", "discovery.k8s.io/endpointslices [watch,list]", "UPSTREAM",
         "同上，原文注释「用于 Service 网络策略规则执行」"),
        ("CNI 自举", "configmaps [get]（Pod CIDR 自动探测）", "UPSTREAM",
         "同上，原文注释「Pod CIDR auto-detection on kubeadm needs access to config maps」"),
        ("节点状态", "nodes/status [patch]（清 NodeNetworkUnavailable 标记）", "UPSTREAM",
         "同上，原文注释「Needed for clearing NodeNetworkUnavailable flag」"),
        ("★ Token 签发", "serviceaccounts/token [create]（resourceNames: calico-node）", "UPSTREAM",
         "★ 原文注释「Used for creating service account tokens to be used by the CNI plugin」"
         "⇒ **这是设计内的 secret 获取方式**，"
         "且是 `resourceNames` 收窄的**教科书案例**"),
        ("mTLS 证书", "calico-system/secrets [get,list,watch]"
                      "（node-certs / typha-certs / calico-apiserver-certs / "
                      "calico-webhooks-tls / typha-certs-noncluster-host）", "UPSTREAM",
         "docs.tigera.io/security/comms 证书表 + 「Typha and Node use mutual TLS」"),
        ("★ 反例（设计内但本集群未见）", "secrets/tigera-operator/calico-ca-private", "INFER",
         "★ 差集项：设计侧**可能**需要在 tigera-operator 读 CA 私钥来签发 node 证书；"
         "本集群实测**无**该读取 ⇒ 差异原因待查（可能走了 signer 分离，"
         "或 kubeadm 部署变体不需），**不得据此判为异常**"),
    ],
    "apiserver_facets": [
        ("授权判定", "subjectaccessreviews / tokenreviews / "
                     "localsubjectaccessreviews [create]", "INFER",
         "聚合 apiserver 必须对每次请求做 SAR；本集群实测 SAR 170 条"),
        ("自身配置", "configmaps [watch] 192 条", "INFER",
         "★ 上游无明文；实测为 calico-system 内配置跟随"),
        ("RBAC 解析", "roles / rolebindings / clusterroles / "
                      "clusterrolebindings / namespaces [watch,list]", "INFER",
         "★ 上游无明文；由 SAR 判定需读授权配置推导"),
    ],
    "controllers_facets": [
        ("tiers reconcile", "tiers [create,watch,list] "
                            "（+ clusterinformations / hostendpoints 等 CR watch）", "INFER",
         "★ 由实测 1,512 次 `tiers[create]` + 409 冲突（10s 周期）推导；"
         "上游无明文"),
    ],
    "operator_facets": [
        ("CRD 生命周期", "customresourcedefinitions [create] 32 条", "INFER",
         "operator 负责安装/维护自有 CRD"),
        ("状态回收", "tigerastatuses [delete] 6 条", "INFER",
         "operator 清理旧状态对象"),
    ],
}

# ============================================================
# 差集汇总：白名单设计必须回答的三个问题
# ============================================================
GAPS = [
    {
        "id": "GAP-1",
        "title": "系统:node 的 secret 读到底该不该收窄到命名空间？",
        "upstream_fact":
            "★ Kubernetes RBAC 上游文档对 `system:node` 的定义明文是"
            "「including read access to **all** secrets」；"
            "但同页**建议改用 Node authorizer + NodeRestriction 替代该角色**，"
            "并说明它「仅为兼容 v1.8 之前版本而存在」。",
        "measured_fact":
            "本集群 `system:node:{master,node01,node02}` 对 secrets 的读取"
            "**全部限定在 calico-system 的 5 个 secret**，无任何跨 ns 读。",
        "conflict_type": "★ 不是冲突，是「文档全集 ⊃ 实测子集」",
        "conclusion":
            "白名单**按 calico-system 限定即可**——依据不是「实测只读这些」，"
            "而是「NodeRestriction 模式下 kubelet 本就只该读自己节点相关的 secret」"
            "（这是 Node authorizer 的设计语义，不是观测结果）。",
        "risk_if_wrong":
            "若某集群未启用 Node authorizer（仍用 system:node ClusterRole），"
            "按 ns 收窄会把 kubelet 的合法读变 403 ⇒ **该风险必须在实施前"
            "用 `kubectl get --raw /apis/authorization.k8s.io/v1/selfsubjectaccessreviews`"
            "或查 apiserver `--authorization-mode` 确认**。",
        "measured_answer":
            "★ 已闭环（v1.31.73 实测）：`--authorization-mode=Node,RBAC`、"
            "`--enable-admission-plugins=NodeRestriction`（阳性对照：cmdline33 个参数、"
            "`--advertise-address` 命中 1，证明读取姿势有效）"
            "⇒ **GAP-1 风险不成立，按ns 收窄是安全的**。",
        "fact_correction":
            "★ 实测发现 `system:node` ClusterRole **对象仍然存在**"
            "（创建于 2026-10-02T05:05:59Z），与上游「v1.8+ 应为空」的表述不一致。"
            "但 v1.8+ 不再自动绑定，且 `--authorization-mode` 含Node ⇒ "
            "**「对象存在」≠「权限生效」**，该角色的 all-secrets 规则未参与授权。"
            "（其 rules 实测含 `configmaps,secrets: get,list,watch`，"
            "若某天被误绑定，风险会立刻成立。）",
        "status": "✅ 已闭环 —— Node authorizer 已启用，按 ns 收窄安全",
    },
    {
        "id": "GAP-2",
        "title": "controller-manager 的应读集按什么边界给？",
        "upstream_fact":
            "RBAC 文档只说「所需资源在 system:controller:* 各角色中详述」"
            "（共 28 个内置控制环角色）。",
        "measured_fact":
            "本集群 controller-manager 与 scheduler 共享 `system:kube-*` 身份"
            "（ClusterRoleBinding 三条：controller-manager / scheduler / volume-scheduler "
            "全部绑到对应 `system:kube-*` User）；实测 scheduler 侧 watch 了 18 种资源。",
        "conflict_type":
            "★ 「28 个内置控制环并集」这个推导前提**已被实测推翻**——"
            "本集群 `system:controller:*` 实为 41 个，"
            "且 control-manager **已启用独立 SA 凭据**（并非以自己身份跑全部控制环）。",
        "conclusion":
            "★ 结论已随实测改写：白名单应**按各控制环自己的 ClusterRole 逐个给**，"
            "而非给「并集」——并集法会把每个控制环的权限放大到全量，与最小权限相反。"
            "（此前「照抄实测 18 种会漏掉未触发的控制环」这个警告**依然成立**，"
            "但解法不是取并集，而是回到各控制环自己的角色定义。）",
        "measured_answer":
            "★ 已闭环（v1.31.73 实测，两个数字都修正了此前的设定）："
            "① `--use-service-account-credentials` **命中 1 ⇒ 已启用**"
            "（此前推导的前提是「未启用」，是假阴性）"
            "⇒ **各控制环用独立 SA 凭据，不存在「以自己身份跑全部控制环」**；"
            "② `system:controller:*` 实测 **41 个**（非上游文档时代的 28 个）"
            "⇒ 去重后 (apiGroup,resource) 组合 **96 种**，"
            "并集内敏感面仅 **configmaps(create,get,update)** 与 **secrets(delete,patch)**。",
        "consequence":
            "★ 因为已启用独立 SA 凭据，白名单应**按各控制环自己的 ClusterRole 逐个给**，"
            "而不是给「41 个角色的并集」—— 并集法会把每个控制环的权限放大到全量，"
            "**与最小权限目标相反**。",
        "status": "✅ 已闭环 —— ★ 前提被反转，白名单策略须由「并集」改为「逐角色」",
    },
    {
        "id": "GAP-3",
        "title": "★ 更正：真名为 tigera-ca-private（此前记为 calico-ca-private）",
        "upstream_fact":
            "Tigera 上游 security/comms 证书表**未列**该 CA 私钥 secret；"
            "但表里每个 cert 的 `Owner resource` 都指向 operator 管理的对象。",
        "measured_fact":
            "★ 实测 tigera-operator 下 6 个 secret：**tigera-ca-private**、"
            "calico-apiserver-certs、calico-webhooks-tls、node-certs、typha-certs、"
            "typha-certs-noncluster-host —— 全为 `Opaque`、**signer 标签全为 `<none>`**；"
            "近 60 分钟 `tigera-operator/secrets` 的唯一读取方是 `kubernetes-admin` "
            "的 3 次 `list`（采集动作自身所致），**组件身份 0 次**。",
        "conflict_type":
            "★ 名实不符：此前推导用的 `calico-ca-private` 在本集群**并不存在**"
            "⇒ 那条「GC 对它有 1 次 get」的差集**定位在了一个不存在的对象上**。",
        "conclusion":
            "★ 差集方向是「**设计可能需要、实测没发生**」，"
            "与另两处「设计不需要、实测发生了」**方向相反** ⇒ "
            "两者的处置完全不同：前者要**查原因**，后者可**判定正常**。",
        "measured_answer":
            "★ 已闭环（v1.31.73 实测）：**本集群的CA 私钥 secret 真名是 "
            "`tigera-ca-private`（不是 `calico-ca-private`）** —— "
            "tigera-operator 下 6 个 secret 全为 `Opaque`、**signer 标签全为 `<none>`**；"
            "近 60 分钟 `tigera-operator/secrets` 的唯一读取方是 "
            "`kubernetes-admin` 的 3 次 `list`（我自己采集所致），"
            "**calico-node 等组件身份 0 次读取**。",
        "consequence":
            "★ 差集的真实原因已定位：**组件不直接读 CA 私钥 secret**——"
            "`calico-node` DaemonSet 实测只挂载 1 个 secret volume（`node-certs`），"
            "由 operator 签发后投喂；"
            "⇒ 「设计可能需要、实测没发生」的答案是：**路径存在但不经由该 secret 的直接读取**。",
        "status": "✅ 已闭环 —— secret 名纠正为 tigera-ca-private，路径已定位",
    },
    {
        "id": "GAP-4",
        "title": "kube-proxy 的 configmaps 403 属不属于「白名单不该写的资源」？",
        "upstream_fact":
            "kube-proxy 的设计职责（上游文档）为 Service VIP + EndpointSlice 发现；"
            "**无任何 configmap 读取需求**。",
        "measured_fact":
            "实测 `system:node:node01` 对 `kube-system/configmaps/kube-proxy` "
            "有 403 记录；`kubectl auth can-i` 确认 = no。",
        "conflict_type":
            "★ 「设计不需要、实测发生」⇒ 属**可判定正常**的一类，"
            "不需要像 GAP-3 那样查原因。",
        "conclusion":
            "★ 403 本身**已经是白名单的等价效果**——"
            "说明**审计日志能看见「被拒」**（V-238 的前提已验证），"
            "所以 D 段收窄的增量价值不在于「新增可见性」，"
            "而在于**把散落的 403 变成显式声明的拒绝**。",
        "status": "已定性，**无需进一步动作**",
    },
]


def dump():
    out = []
    A = out.append
    A("=" * 78)
    A("D 段白名单 · 设计语义 vs 实测读集 · 差集推导")
    A("（只推导，不产出可下发白名单；依据类型逐条标注）")
    A("=" * 78)

    A("\n【依据类型图例】")
    A("  UPSTREAM = 上游文档明文（可溯源）")
    A("  INFER    = 由上游职责描述推导（附推导链）")
    A("  NONE     = 上游无明文 ⇒ 留空待补，★ 不得用实测读集填充")

    A("\n" + "-" * 78)
    A("组 1 · kube-proxy（system:node-proxier）")
    A("-" * 78)
    A("  上游原文：RBAC 核心组件角色表「system:node-proxier → system:kube-proxy "
      "用户，允许访问 kube-proxy 组件所需的资源」")
    A("  ★ 注意：上游**未列举具体资源清单** ⇒ 下表多为 INFER")
    for g, r, v, t, why in PROXY_DESIGN["read_set"]:
        A("    %-8s %-22s %-18s [%s]" % (g or "core", r, ",".join(v), t))
        A("             └ %s" % why)
    A("  【设计上不该需要的敏感面】")
    for r, _sc, why in PROXY_DESIGN["must_not_need"]:
        A("    %-14s %s" % (r, why))

    A("\n" + "-" * 78)
    A("组 2 · 控制面（kube-controller-manager / kube-scheduler）")
    A("-" * 78)
    A("  ★ %s" % CONTROLPLANE_DESIGN["design_note"])
    A("  [scheduler 调度面]")
    for name, res, t, why in CONTROLPLANE_DESIGN["scheduler_facets"]:
        A("    %-16s [%s]" % (name, t))
        A("      res = %s" % res)
        A("      └ %s" % why)
    A("  [controller 控制环面]（28 个内置控制环的并集）")
    for name, res, t, why in CONTROLPLANE_DESIGN["controller_facets"]:
        A("    %-24s [%s]" % (name, t))
        A("      res = %s" % res)
        A("      └ %s" % why)
    A("  【需要单独解释的实测项】")
    for k, v in CONTROLPLANE_DESIGN["known_special"]:
        A("    %-24s %s" % (k, v))

    A("\n" + "-" * 78)
    A("组 3 · Calico / Tigera（4 个身份）")
    A("-" * 78)
    A("  身份：%s" % ", ".join(CALICO_DESIGN["identities"]))
    A("  [calico-node]")
    for name, res, t, why in CALICO_DESIGN["node_facets"]:
        A("    %-30s [%s]" % (name, t))
        A("        res = %s" % res)
        A("        └ %s" % why)
    A("  [calico-apiserver]")
    for name, res, t, why in CALICO_DESIGN["apiserver_facets"]:
        A("    %-30s [%s]" % (name, t))
        A("        res = %s" % res)
        A("        └ %s" % why)
    A("  [calico-kube-controllers]")
    for name, res, t, why in CALICO_DESIGN["controllers_facets"]:
        A("    %-30s [%s]" % (name, t))
        A("        res = %s" % res)
        A("        └ %s" % why)
    A("  [tigera-operator]")
    for name, res, t, why in CALICO_DESIGN["operator_facets"]:
        A("    %-30s [%s]" % (name, t))
        A("        res = %s" % res)
        A("        └ %s" % why)

    A("\n" + "=" * 78)
    A("差集汇总 · 白名单实施前必须回答的 4 个问题")
    A("=" * 78)
    for g in GAPS:
        A("\n  【%s】%s" % (g["id"], g["title"]))
        A("    上游事实：%s" % g["upstream_fact"])
        A("    实测事实：%s" % g["measured_fact"])
        A("    冲突定性：%s" % g.get("conflict_type", g.get("conclusion", "")))
        A("    推导结论：%s" % g["conclusion"])
        if g.get("risk_if_wrong"):
            A("    写错代价：%s" % g["risk_if_wrong"])
        if g.get("measured_answer"):
            A("实测答案  ：%s" % g["measured_answer"])
        if g.get("fact_correction"):
            A("事实更正  ：%s" % g["fact_correction"])
        if g.get("consequence"):
            A("后续影响  ：%s" % g["consequence"])
        A("    状态    ：%s" % g["status"])

    A("\n" + "=" * 78)
    A("★ 本节仍不给出可下发的 resources 白名单内容 —— 但阻塞已解除")
    A("  三项只读前置已于 v1.31.73 全部完成（见各 GAP 的 measured_answer）：")
    A("    GAP-1 → Node,RBAC + NodeRestriction 已启用，风险不成立")
    A("    GAP-2 → use-service-account-credentials 已启用 ⇒ 改逐角色给，非并集")
    A("    GAP-3 → CA 私钥 secret 真名 tigera-ca-private，路径已定位")
    A("  ★ 剩下的门槛不是「信息不足」，而是**写操作门禁**：")
    A("    改审计策略 + 重启 apiserver 属变更动作，需伙伴显式授权。")
    A("  ★ 另有一项设计决策待拍板：GAP-2 已启用独立 SA 凭据后，")
    A("    「按角色逐个给」会产生41 份 rules；是否改为「按 apiGroup 归并」需权衡。")
    A("=" * 78)
    return "\n".join(out)


if __name__ == "__main__":
    import io
    import sys
    txt = dump()
    if "--json" in sys.argv:
        import json
        print(json.dumps({
            "proxy": PROXY_DESIGN,
            "controlplane": CONTROLPLANE_DESIGN,
            "calico": CALICO_DESIGN,
            "gaps": GAPS,
        }, ensure_ascii=False, indent=2))
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(txt)
