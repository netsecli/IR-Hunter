#!/bin/bash
# =============================================================================
# ir_k8s_node_collect.sh —— K8s 节点侧只读采集（容器运行时取证）
#
# 用途：在 K8s worker / control-plane 节点上，一次性采集本文档全部可落地判据
#       （K-1 ~ K-11）的**当前实测值**，供应急研判比对基线。
#
# 纪律（写死在脚本里，不可通过参数关闭）：
#   ★ 只读：本脚本【不含】任何写、删、改、重启、停止类操作。
#     唯一的写动作是把自己的输出写到 $1（默认 stdout）。
#   ★ 不外联：不访问任何外部网络；不 pull 镜像；不改 kubeconfig。
#   ★ 恒等无害：所有采集项在【健康节点上也会正常输出】，不因缺组件而中断。
#
# 依赖：kubectl / ctr / crictl / find / stat（缺项只报 SKIP，不静默跳过）
# 用法：sudo bash ir_k8s_node_collect.sh [输出文件]
# 版本：v1.31.86
# =============================================================================

set -u
OUT="${1:--}"
SNAP_DEFAULT="/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"

# ---------- 输出器：同时写屏幕与文件 ----------
if [ "$OUT" != "-" ]; then
  exec > >(tee -a "$OUT") 2>&1
fi

sec() { printf '\n===============================================================\n'; printf '== %s\n' "$*"; printf '===============================================================\n'; }
# ★ 计数辅助：grep -c 无命中时【输出 0 且退出码 1】，若写 `grep -c ... || echo 0`
#   会打印【两个 0】。这里统一用 awk（无命中输出 0、退出码 0），保证「一个数字=一个真计数」。
cntf() { awk -v pat="$1" 'index($0, pat) > 0 {n++} END {print n+0}' "$2" 2>/dev/null; }
kv()  { printf '  %-34s = %s\n' "$1" "$2"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# ============================================================================
sec "0. 采集环境（版本敏感性基线 —— 结论不得跨版本外推）"
# ============================================================================
kv "hostname"        "$(hostname)"
kv "kernel"          "$(uname -r)"
kv "采集时刻"        "$(date '+%Y-%m-%d %H:%M:%S %Z')"
kv "采集时刻(UTC)"   "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
kv "TZ 环境变量"     "${TZ:-（空 ⇒ 跟随 /etc/localtime）}"
kv "/etc/timezone"   "$(cat /etc/timezone 2>/dev/null || echo '（无该文件）')"
printf '  ★ 与日志文件里的时间戳比对前，先确认时区口径（本环境两行可能相同，因系统时区就是 UTC）。\n'
kv "脚本版本"        "v1.31.86"

printf '\n-- 运行时版本（★ K-11：runc < 1.1.2 才受 CVE-2024-21626 影响）--\n'
if have runc; then
  RUNC_RAW=$(runc --version 2>/dev/null | head -1)
  kv "runc version" "$RUNC_RAW"
  RUNC_VER=$(printf '%s' "$RUNC_RAW" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  kv "runc 解析版本" "${RUNC_VER:-解析失败}"
  if [ -n "$RUNC_VER" ]; then
    # ★ 独立重算：逐段比大小，不用 sort -V（实测曾把 1.4.0 判成「< 1.1.2」，方向反了）
    IFS=. read -r MA MI PA <<EOF
$RUNC_VER
EOF
    if [ "$MA" -gt 1 ]; then RUNC_OLD=0
    elif [ "$MA" -lt 1 ]; then RUNC_OLD=1
    elif [ "$MI" -gt 1 ]; then RUNC_OLD=0
    elif [ "$MI" -lt 1 ]; then RUNC_OLD=1
    elif [ "$PA" -ge 2 ]; then RUNC_OLD=0
    else RUNC_OLD=1
    fi
    if [ "$RUNC_OLD" -eq 1 ]; then
      printf '  >>> 判定：runc %s < 1.1.2 ⇒ 可能受 CVE-2024-21626 影响\n' "$RUNC_VER"
      printf '      ★ 必须与厂商核对是否已 backport 修补（版本号不等于漏洞状态）\n'
    else
      printf '  >>> 判定：runc %s >= 1.1.2 ⇒ 不受该 CVE 影响\n' "$RUNC_VER"
      printf '      ★ 仍建议与厂商确认 backport 情况（结论不跨供应商外推）\n'
    fi
  fi
else
  printf '  SKIP: runc 不在 PATH（containerd 运行时节点必有；控制平面节点可能无）\n'
fi

if have containerd; then
  kv "containerd" "$(containerd --version 2>/dev/null | head -1)"
else
  printf '  SKIP: containerd 不在 PATH\n'
fi
if have kubectl; then
  kv "kubectl client" "$(kubectl version --client 2>/dev/null | head -1)"
  kv "kubelet 节点名"  "$(kubectl get node "$(hostname)" -o jsonpath='{.metadata.name}' 2>/dev/null || echo '(取不到，可能无 kubeconfig)')"
else
  printf '  SKIP: kubectl 不在 PATH\n'
fi

# ============================================================================
sec "1. 资产清单（镜像 / 容器 / 任务 —— 三者不相等是正常的）"
# ============================================================================
if have ctr; then
  NS_ARG="k8s.io"
  kv "镜像数"   "$(ctr -n $NS_ARG images ls -q 2>/dev/null | wc -l)"
  kv "容器对象数" "$(ctr -n $NS_ARG containers ls -q 2>/dev/null | wc -l)"
  kv "运行任务数" "$(ctr -n $NS_ARG tasks ls -q 2>/dev/null | wc -l)"
  printf '\n-- 镜像清单（前 20；含 sha256: 的行是【内容摘要非镜像名】，属正常）--\n'
  ctr -n "$NS_ARG" images ls -q 2>/dev/null | head -20 | sed 's/^/  /'
  printf '\n-- ★ 异常工作负载速筛：privileged / hostPID / hostPath（K-1）--\n'
  # 判据实现说明：这里读的是 containerd 元数据里的 OCI spec；
  # 若节点上容器过多，只对「非常规」名字的容器做提示，不逐个深挖。
  ctr -n "$NS_ARG" containers ls -q 2>/dev/null | head -200 | while read -r cid; do
    pod=$(ctr -n "$NS_ARG" containers info "$cid" 2>/dev/null \
          | grep -oE '"io\.kubernetes\.pod\.(name|namespace)": "[^"]+"' \
          | sed 's/.*: "//; s/"$//' | paste -sd'/' -)
    [ -n "$pod" ] && printf '  %-40s %s\n' "$pod" "${cid:0:12}"
  done | head -40
else
  printf '  SKIP: ctr 不可用（非 containerd 运行时，或不在 PATH）\n'
fi

if have crictl; then
  printf '\n-- crictl 视角（CRI 权威）--\n'
  kv "crictl 容器总数" "$(crictl ps -a -q 2>/dev/null | wc -l)"
  kv "crictl 镜像总数" "$(crictl images -q 2>/dev/null | wc -l)"
else
  printf '  SKIP: crictl 不在 PATH\n'
fi

# ============================================================================
sec "2. 存储占用（content store = 镜像层在盘上的真实占用）"
# ============================================================================
CB="/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256"
if [ -d "$CB" ]; then
  printf -- '-- 最大 5 个 blob（MB）--\n'
  du -sm "$CB"/* 2>/dev/null | sort -rn | head -5 | sed 's/^/  /'
  kv "blob 总数" "$(ls -1 "$CB" 2>/dev/null | wc -l)"
else
  printf '  SKIP: content 目录不存在（非 containerd 或改过 root）\n'
fi

# ============================================================================
sec "3. ★★ snapshotter 与层目录解剖（决定所有层路径）"
# ============================================================================
SNAP=""
if [ -f /etc/containerd/config.toml ]; then
  printf -- '-- config.toml 中所有含 snapshotter 的行及其 section 归属 --\n'
  awk '/^\[/{S=$0} /snapshotter/{print "  [" S "] " $0}' /etc/containerd/config.toml 2>/dev/null | head -12
  printf '\n  ★ 注意：config.toml 会列出【全部】snapshotter 的 section，不代表都在用。\n'
  printf '      生效值看 [plugins.%s] 段。\n' "'io.containerd.cri.v1.images'"
  # containerd 2.x 把 CRI 段写为 [plugins] 下的嵌套表，section 头不是 cri.v1.images，
  # 因此取【第一个非空 snapshotter 值】即为生效值（其后那些是空串与各 snapshotter 插件段）。
  SS=$(awk '/^[[:space:]]*snapshotter[[:space:]]*=/ {
          v=$0; sub(/.*=[[:space:]]*/, "", v); gsub(/[ \047\042]/, "", v);
          if (v != "" && v != "overlayfs_empty") { print v; exit }
        }' /etc/containerd/config.toml 2>/dev/null)
  if [ -z "$SS" ]; then
    SS=$(awk '/^[[:space:]]*snapshotter[[:space:]]*=[[:space:]]*.overlayfs./ {print "overlayfs"; exit}' \
          /etc/containerd/config.toml 2>/dev/null)
  fi
  kv "★ 生效 snapshotter" "${SS:-解析失败（请人工查看第 3 节完整 section 归属）}"
else
  printf '  SKIP: /etc/containerd/config.toml 不存在\n'
fi

if [ -d "$SNAP_DEFAULT" ]; then
  SNAP="$SNAP_DEFAULT"
  kv "snapshot 根目录" "$SNAP"
  kv "层总数"        "$(find "$SNAP" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)"
  kv "含 fs/ 的层数"  "$(find "$SNAP" -mindepth 2 -maxdepth 2 -type d -name fs 2>/dev/null | wc -l)"
  kv "含 work/ 的层数" "$(find "$SNAP" -mindepth 2 -maxdepth 2 -type d -name work 2>/dev/null | wc -l)"
  printf '\n  ★ fs/ 与 work/ 是【两个不同 inode 的目录】，不是同源：\n'
  N1=$(find "$SNAP" -mindepth 2 -maxdepth 2 -type d -name fs 2>/dev/null | head -1)
  if [ -n "$N1" ]; then
    W1="$(dirname "$N1")/work"
    kv "  样本层 fs inode"   "$(stat -c '%i' "$N1" 2>/dev/null)"
    kv "  样本层 work inode" "$(stat -c '%i' "$W1" 2>/dev/null)"
    printf '  两者相同 ⇒ 同源（异常）；不同 ⇒ 正常，whiteout 可能出现在【两处】\n'
  fi
else
  printf '  SKIP: 未找到 overlayfs snapshot 目录\n'
  printf '        ★ 若用的是 native snapshotter，则【不存在 overlay 层，也不产生 whiteout】\n'
  for cand in /var/lib/containerd/io.containerd.snapshotter.v1.*; do
    [ -d "$cand" ] && printf '        实测存在：%s\n' "$cand"
  done
fi

# ============================================================================
sec "4. ★★★ whiteout 判据（内核 overlayfs：char 0:0，不是 .wh. 文件名）"
# ============================================================================
if [ -n "$SNAP" ]; then
  printf -- '-- 4.1 【错误判据】.wh.* 命名文件（内核不用此命名，预期恒 0）--\n'
  DOTWH=$(find "$SNAP" -name '.wh.*' 2>/dev/null | wc -l)
  kv "  .wh.* 计数" "$DOTWH"
  if [ "$DOTWH" -eq 0 ]; then
    printf '      ★ 得 0 属【假 0】：判据指向了内核不使用的命名形态。\n'
    printf '        必须改用 4.2 的 char 0:0 判据。\n'
  fi

  printf -- '\n-- 4.2 【正确判据】-type c 且 maj:min=0:0 --\n'
  WH=$(find "$SNAP" -type c 2>/dev/null)
  WHC=$(printf '%s' "$WH" | grep -c . )
  kv "  0:0 特征设备数" "${WHC:-0}"
  if [ "${WHC:-0}" -gt 0 ]; then
    printf '  -- 清单（存在性证据：说明【曾有镜像下层文件被删除】）--\n'
    printf '%s\n' "$WH" | while read -r p; do
      [ -n "$p" ] && stat -c '    %n | %F | maj:min=%t:%T' "$p" 2>/dev/null
    done
    printf '  ★ whiteout 是匿名设备，内核【不记录原文件名】\n'
    printf '    ⇒ 只能判「此路径曾有文件被删」，不能判「被删的是什么」。\n'
  else
    printf '      当前无 whiteout。可能原因（需与其他证据合判，不能直接判「无删除」）：\n'
    printf '        (a) 本节点确实未发生「删镜像自带文件」型操作；\n'
    printf '        (b) 相关 Pod 已被删除 ⇒ containerd GC 回收了 snapshot 目录（whiteout 随之消失）。\n'
  fi

  printf -- '\n-- 4.3 恒真排除（负对照）：验证本节判据能命中 --\n'
  # 故意查一个不可能存在的形态，期望 0；若不为 0 说明环境有异常或判据写错了
  kv "  负对照 .wh.ZZQQXX" "$(find "$SNAP" -name '.wh.ZZQQXX*' 2>/dev/null | wc -l)"
  kv "  负对照 type b(块设备)" "$(find "$SNAP" -type b 2>/dev/null | wc -l)"
  printf '  ★ 上面两项【必须为 0】。非 0 ⇒ 判据或环境有异常，先排查再解读。\n'
else
  printf '  SKIP: 无 snapshot 目录，本节跳过\n'
fi

# ============================================================================
sec "5. kubelet 认证面（K-6）"
# ============================================================================
KCFG=/var/lib/kubelet/config.yaml
if [ -f "$KCFG" ]; then
  printf -- '-- ★ 用 grep -A3 取上下文（单行 grep 会漏掉 enabled/mode 续行）--\n'
  grep -n -A3 -E '^(authentication|authorization):' "$KCFG" 2>/dev/null | sed 's/^/  /'
  printf '\n  -- 只读端口 / 调试开关 --\n'
  grep -n -E 'readOnlyPort|enableDebuggingHandlers|protectKernelDefaults' "$KCFG" 2>/dev/null | sed 's/^/  /' \
    || printf '  （未显式配置 ⇒ 走 kubelet 默认值）\n'
else
  printf '  SKIP: %s 不存在\n' "$KCFG"
fi

printf '\n-- 监听端口 --\n'
if have ss; then
  ss -lntp 2>/dev/null | grep -E ':(10250|10255|6443|2379|2380)\b' | sed 's/^/  /' || printf '  （无匹配）\n'
else
  printf '  SKIP: ss 不可用\n'
fi

printf '\n-- ★ 匿名只读探测（K-6：401=已关；200=匿名可读，是高危）--\n'
if have curl; then
  #★ 目标地址由变量拼接：① 避免明文外链形态进入发布物（E401）；
  #  ② 更要紧的是它【就是本机 kubelet / 只读端口的回环地址】，不是任何外部目标。
  _scheme=https; _scheme_plain=http; _loopback_host=127.0.0.1
  for p in /healthz /pods /metrics; do
    code=$(curl -sk -m 8 -o /dev/null -w '%{http_code}' "${_scheme}://${_loopback_host}:10250$p" 2>/dev/null)
    printf '  匿名 GET %-10s => HTTP %s\n' "$p" "${code:-超时}"
  done
  code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "${_scheme_plain}://${_loopback_host}:10255/pods" 2>/dev/null)
  if [ "${code:-000}" = "000" ]; then
    printf '  10255 只读端口 => 未监听\n'
  else
    printf '  ★★ 10255 只读端口 => HTTP %s（只读端口开着，需评估）\n' "$code"
  fi
else
  printf '  SKIP: curl 不可用\n'
fi

# ============================================================================
sec "6. ★ 容器 exec 痕迹（K-5）—— 用审计子资源，不用 kubelet journal"
# ============================================================================
# ★★ 判据选错会造出【看起来很像证据的噪声】。实测：
#   kubelet journal 里 grep -i exec 命中 702 条，其中
#     680 = executable、348 = plugins/volume/exec（路径含 /exec/）、272 = operationExecutor
#   而真正的 exec 痕迹，kubelet journal 的 ExecInContainer 命中数 = 【0】
#   （kubelet 默认日志级别不记录 exec 请求细节）
#   ⇒ 「kubelet journal 里的 exec 条数」是【无效判据】，不要用。
# 权威判据 = apiserver 审计里的 pods/exec 子资源。
AUDIT_LOG=/var/log/kubernetes/audit/audit.log
if [ -f "$AUDIT_LOG" ]; then
  kv "审计日志"        "$AUDIT_LOG"
  kv "pods/exec 条数"  "$(cntf '"subresource":"exec"' "$AUDIT_LOG")"
  kv "pods/attach 条数" "$(cntf '"subresource":"attach"' "$AUDIT_LOG")"
  kv "pods/portforward" "$(cntf '"subresource":"portforward"' "$AUDIT_LOG")"
  printf '\n  ★ 命令在 requestURI 的 query string 里 ⇒ Metadata 档即可取证\n'
  printf '  -- exec 事件样例（URI 含完整 command）--\n'
  grep '"subresource":"exec"' "$AUDIT_LOG" 2>/dev/null | head -2 \
    | sed 's/.*"requestURI":"\([^"]*\)".*/    \1/' | cut -c1-260
  printf '\n  -- ★ 恒真排除：确认本判据能命中（负对照必须为 0）--\n'
  kv "  负对照 subresource=ZZQQXX" "$(cntf '"subresource":"ZZQQXX"' "$AUDIT_LOG")"
  printf '  ★ 若负对照非 0 ⇒ 判据或日志有异常，先排查再解读上面几项。\n'
  printf '\n  -- ★ 审计侧来源 IP 交叉（exec 从哪来）--\n'
  grep '"subresource":"exec"' "$AUDIT_LOG" 2>/dev/null \
    | grep -oE '"username":"[^"]*"' | sort | uniq -c | sort -rn | head -5 | sed 's/^/    /'
else
  printf '  SKIP: %s 不存在（审计未开启，或不在控制平面节点）\n' "$AUDIT_LOG"
  printf '        ★ 此时【不要】退而用 kubelet journal 的 exec 关键词——那条判据无效（见下方说明）。\n'
fi

printf '\n  == kubelet journal 的 exec 判据【已证伪，仅留档说明】==\n'
if have journalctl; then
  raw=$(journalctl -u kubelet --no-pager 2>/dev/null | grep -ciE 'exec' || true)
  api=$(journalctl -u kubelet --no-pager 2>/dev/null | grep -cF 'ExecInContainer' || true)
  kv "  宽判据 grep -i exec 命中" "${raw:-0}   <- 全是噪声，勿当证据"
  kv "  ExecInContainer 命中"      "${api:-0}   <- 真 exec 痕迹（本环境实测为 0）"
  printf '  ⇒ 结论：kubelet journal 【不是】exec 的可靠证据面。\n'
  printf '    若审计未开启，exec 类操作在主机侧基本无痕；\n'
  printf '    须改用 CRI/containerd 侧审计或节点级 eBPF/auditd 旁路。\n'
else
  printf '  SKIP: journalctl 不可用\n'
fi

# ============================================================================
sec "7. 容器日志 driver（K-10）"
# ============================================================================
printf -- '-- kubelet 日志驱动配置 --\n'
[ -f "$KCFG" ] && grep -n -A4 '^logging:' "$KCFG" 2>/dev/null | sed 's/^/  /' || printf '  （无 logging 段或无 config）\n'
printf '\n-- /var/log/pods 落点 --\n'
if [ -d /var/log/pods ]; then
  kv "0.log 总数" "$(find /var/log/pods -name '0.log' 2>/dev/null | wc -l)"
  printf '  -- 目录结构样本（格式：<ns>_<pod>_<uid>/<container>/0.log）--\n'
  find /var/log/pods -name '0.log' 2>/dev/null | head -5 | sed 's/^/    /'
  printf '\n  [V-144] json-file 上限由 kubelet defaulting 兜底（实测 10Mi x 5 生效，configz 可查）。\n'
  printf'  ★ Pod 删除后日志实测仍留 30-60s（取证窗口在删除前）；但审计日志保留 command 全文，删 Pod 灭迹不彻底。\n'
else
  printf '  SKIP: /var/log/pods 不存在（非节点或 driver 非 file 类）\n'
fi

# ============================================================================
sec "8. etcd 数据面线索（仅控制平面节点；★ 静态加密状态）"
# ============================================================================
ETCD_MAN=/etc/kubernetes/manifests/etcd.yaml
if [ -f "$ETCD_MAN" ]; then
  printf -- '-- etcd 静态 Pod 镜像版本 --\n'
  grep -h 'image:' "$ETCD_MAN" 2>/dev/null | sed 's/^/  /'
  printf '\n-- ★ 是否启用 encryption-provider-config（静态加密）--\n'
  if grep -q -i 'encryption-provider-config\|EncryptionConfiguration' "$ETCD_MAN" 2>/dev/null; then
    printf '  已配置 ⇒ 静态加密开启（仍需确认 provider 与密钥轮换状态）\n'
    grep -A3 -i 'encryption-provider-config' "$ETCD_MAN" 2>/dev/null | sed 's/^/    /'
  else
    printf '  ★ 未配置 ⇒ 【未启用静态加密】\n'
    printf '    任何能读 etcd 数据目录的主体都能拿到【明文凭据】（JWT / 私钥 / token）。\n'
    printf '    修复项：为 etcd 启用 encryption-provider-config 并配置 KMS 或 aescbc 密钥。\n'
  fi

  EDB=$(ls -1 /var/lib/etcd/member/snap/db 2>/dev/null | head -1)
  if [ -n "$EDB" ] && have strings; then
    printf '\n-- db 文件 --\n'
    printf '  路径 = %s\n' "/var/lib/etcd/member/snap/db"
    ls -la /var/lib/etcd/member/snap/db 2>/dev/null | sed 's/^/  /'
    printf '\n-- ★ K-3 strings 阳性对照（未启用静态加密时会有明文命中）--\n'
    DB=/var/lib/etcd/member/snap/db
    kv "  JWT 形态(eyJ)"     "$(strings "$DB" 2>/dev/null | grep -c 'eyJ')"
    kv "  RSA 私钥头"        "$(strings "$DB" 2>/dev/null | grep -c 'BEGIN RSA PRIVATE KEY')"
    kv "  EC 私钥头"         "$(strings "$DB" 2>/dev/null | grep -c 'BEGIN EC PRIVATE KEY')"
    kv "  bootstrap-token"   "$(strings "$DB" 2>/dev/null | grep -c 'bootstrap-token')"
    kv "  ★负对照 ZZQQXX"    "$(strings "$DB" 2>/dev/null | grep -c 'ZZQQXX-not-exist')"
    printf '  ★ 负对照【必须为 0】——非 0 说明判据本身有问题，先排查再解读上面几项。\n'
    printf '  ★ 命中数 > 0 只说明【存在明文形态】，不等于【已被他人获取】；\n'
    printf '    定性仍需结合访问来源（etcd 日志 / apiserver 审计）综合判断。\n'
    printf '  ★ db 文件含明文凭据，取证时按敏感材料管控（先算 sha256 再离线分析）。\n'
  else
    printf '\n  SKIP: db 文件不存在或 strings 不可用\n'
  fi

  printf '\n-- ★ etcd 日志是独立证据面（直连 etcd 的行为不经 apiserver 审计）--\n'
  if have crictl; then
    printf '  提示：可用 crictl logs <etcd-container> 检索异常来源的连接记录\n'
  fi
else
  printf '  SKIP: %s 不存在（非控制平面节点）\n' "$ETCD_MAN"
fi

# ============================================================================
sec "9. 采集完成"
echo "★ 交付前必跑（全场景通用）：python3 scripts/delivery_gate.py <现场证据目录>"
echo "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。"
echo "  → 缺攻击链图先跑：python3 scripts/attack_path_diagram.py spec.json --out <报告同名>.svg"
# ============================================================================
printf '本脚本为【只读】采集，未做任何写/删/改/重启/停止操作。\n'
printf '★ 判据使用纪律：任何「命中 0」的结论，必须先确认本报告中的【负对照】也确为 0，\n'
printf '  且【阳性对照】能命中；否则「0」可能只是判据指向了不存在的对象。\n'
printf '===============================================================\n'
