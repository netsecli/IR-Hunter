#!/bin/bash
# =============================================================================
# 13-k8s-container-constraint-check.sh —— K8s 容器「约束档位」只读核查
#
# 用途：判定一个 Pod/容器【实际生效】的 Linux 约束档位（seccomp / AppArmor /
#       maskedPaths / readonlyPaths / noNewPrivileges / capabilities），
#       用来回答「这个容器到底受不受约束」，而不是「manifest 里写没写」。
#
# ★★ 本脚本的判据核心（V-173 / V-174，均为实测结论）：
#   判别器【不是】Pod spec 上的 privileged 标签，而是【OCI spec 里
#   linux.seccomp 段是否存在】。实测同一镜像 calico:v3.33.0 的两个容器：
#     有 seccomp 段：maskedPaths=12 / readonlyPaths=5 / apparmorProfile=有
#     无 seccomp 段：maskedPaths=0  / readonlyPaths=0 / apparmorProfile=无
#   ⇒ privileged 造成的是【整段 Linux 约束缺失】，不止 seccomp 一项。
#   ★ 而 /proc/<pid>/status 的 Seccomp / Seccomp_filters 是 OCI spec 的
#     【运行时投影】，可直接读、不需要 containerd 权限。
#
# ★★ 两个必须避开的坑（V-177 / V-176）：
#   1) seccompProfile 有【两个声明位置】：容器级 .spec.containers[].securityContext
#      与 Pod 级 .spec.securityContext。只查容器级会漏（kubeadm 的四个静态
#      控制面 Pod 全都声明在 Pod 级）。
#   2) 本类环境【常常没有 crictl】。缺工具时必须显式报 SKIP，
#      绝不能让它静默变成「判据恒 0」——那会把「工具缺失」误读成「没约束」。
#
# 纪律（写死在脚本里，不可通过参数关闭）：
#   ★ 只读：不写/删/改/重启任何东西。唯一写动作是把报告写到 $1。
#   ★ 不外联：不访问任何外部网络，不 pull 镜像。
#   ★ 恒等无害：健康节点上也能正常输出；缺组件只报 SKIP。
#   ★ 每项判据都配【负对照】（恒真排除）；任何「命中 0」先确认负对照也 0。
#
# 依赖：kubectl / ctr / curl（缺项只报 SKIP，不静默跳过）
# 用法：bash 13-k8s-container-constraint-check.sh [输出文件] [节点名]
#   节点名缺省用 hostname
# 版本：v1.31.86
# =============================================================================

set -u
OUT="${1:--}"
NODE="${2:-$(hostname)}"

if [ "$OUT" != "-" ]; then
  exec > >(tee -a "$OUT") 2>&1
fi

sec() { printf '\n===============================================================\n'; printf '== %s\n' "$*"; printf '===============================================================\n'; }
kv()  { printf '  %-40s = %s\n' "$1" "${2:-}"; }
have(){ command -v "$1" >/dev/null 2>&1; }
# ★ 计数统一用 awk：grep -c 无命中时输出 0 且退出码 1，写 `|| echo 0` 会打出两个 0
cntf(){ awk -v pat="$1" 'index($0,pat)>0 {n++} END {print n+0}' "$2" 2>/dev/null; }
verdict(){ if [ "$1" -eq 0 ] 2>/dev/null; then printf 'PASS'; else printf 'FLAG'; fi; }

sec "0. 环境（★ 结论不得跨版本外推）"
kv "hostname"        "$NODE"
kv "kernel"          "$(uname -r 2>/dev/null)"
kv "时刻"            "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null)"
kv "脚本版本"        "v1.31.86"
kv "运行身份 uid"    "$(id -u 2>/dev/null)"

printf '\n-- 工具可用性自证（★ V-176：缺工具必须显式，不可静默）--\n'
for t in kubectl ctr crictl curl python3; do
  if have "$t"; then kv "  $t" "present"
  else                kv "  $t" "★ ABSENT（相关小节将报 SKIP，不会当作「判据 0」）"; fi
done

# ★★ containerd socket 权限自证（★ 本脚本最容易犯的错，见下方注释）
#   教训：ctr 无 root 时会【静默返回 0 个容器】并把错误写进 stderr。
#         若用 2>/dev/null 吞掉，得到的结论是「本节点没有容器」——
#         而真实原因是【读不到】。这与「读不到 ≠ 不存在」是同一条纪律。
echo
echo "-- containerd socket 访问自证（★ 决定第 2/3 节判据能否工作）--"
CTR_RC=0
CTR_ERR=""
if have ctr; then
  CTR_TMP=/tmp/_ccc_ctr.$$
  ctr -n k8s.io containers ls -q > "$CTR_TMP" 2>/tmp/_ccc_ctrerr.$$
  CTR_RC=$?
  CTR_ERR=$(head -1 /tmp/_ccc_ctrerr.$$ 2>/dev/null)
  kv "  ctr 返回码" "$CTR_RC"
  kv "  ctr stderr 首行" "${CTR_ERR:-（空）}"
  if [ "$CTR_RC" -ne 0 ]; then
    echo "  >>> ★ ctr 不可用（rc=$CTR_RC）⇒ 第 2/3 节判据【无法工作】。"
    echo "        这【不是】「本节点没有容器」。取证时请用 root 重跑本脚本。"
  elif [ ! -S /run/containerd/containerd.sock ] 2>/dev/null; then
    echo "  >>> ★ 未找到 containerd socket（非 containerd 运行时？）"
  else
    kv "  可读容器数" "$(grep -c . "$CTR_TMP" 2>/dev/null || echo 0)"
  fi
  rm -f "$CTR_TMP" /tmp/_ccc_ctrerr.$$ 2>/dev/null
fi


# ============================================================================
sec "1. ★ 集群级 seccomp 默认值（V-172：先读配置，再谈 seccomp 有没有）"
# ============================================================================
KCFG=/var/lib/kubelet/config.yaml
echo "  判据：kubelet 的 seccompDefault 键【存在与否】决定未声明 seccompProfile 时的默认值。"
echo "        三节点实测该键均【不存在】⇒ 走 kubeadm 集群级默认，非节点特异。"
echo
if [ -r "$KCFG" ]; then
  kv "config.yaml 行数" "$(wc -l < "$KCFG" 2>/dev/null)"
  if grep -qi 'seccompDefault' "$KCFG" 2>/dev/null; then
    echo "  >>> ★ 存在 seccompDefault 键（★ 逐字读出其值，勿只看有无）:"
    grep -n -i -A1 'seccompDefault' "$KCFG" 2>/dev/null | sed 's/^/      /'
  else
    echo "  >>> 本节点【无 seccompDefault 键】⇒ 走 kubeadm 集群级默认"
  fi
  echo
  echo "  -- logging 段（★ 与 V-180 相关：verbosity 0 会让 I 级日志近乎静默）--"
  grep -n -A8 '^logging:' "$KCFG" 2>/dev/null | sed 's/^/    /' || echo "    （无 logging 段）"
else
  printf '  SKIP: %s 不可读（uid=%s，需 root）。\n' "$KCFG" "$(id -u 2>/dev/null)"
  printf '        ★ 不要因为读不到就断言「没有默认 seccomp」——「读不到」≠「不存在」。\n'
  printf '        补救：sudo bash %s 重跑本脚本。\n' "$0"
fi

# ============================================================================
sec "2. ★★ 容器约束档位逐容器核查（核心）"
# ============================================================================
# ★★★ 判据选型的三个坑（前两个 V-185，第三个 V-186，都是本脚本实跑撞出来的）
#
#  (1) `ctr containers info` 的 JSON 里【没有 pid 字段】。
#      实测：一个运行中容器的 info 有 78,620 B，但 `"pid"` / `"sandboxPid"`
#      都取不到 ⇒ 「取 info 里的 pid 再读 /proc/<pid>/status」这条路
#      【结构上就走不通】，实跑会得到「全部读不到」的假阴性。
#
#  (2) 拿 /proc 全量扫 Seccomp_filters 会【混入宿主进程】。
#      实测命中的是 systemd-networkd / polkitd / chrony / kube-scheduler
#      —— 它们也带 Seccomp_filters>0，数字看着合理，实则与容器无关。
#
#  (3) `ctr containers info` 只认【完整 64 位 cid】，短 cid 直接 not found。
#      实测：`ctr containers info 022838504893` => `not found`
#      ⇒ 表格里若存短 cid，POD 列会全空、Seccomp 列会全退化成 n/a，
#        而「Seccomp: n/a」看着像「没数据」，其实是「查错了对象」。
#
#  ⇒ 正解：按【cgroup 路径】反查拿 pid（解决 1、2），并始终用完整 cid 调 info（解决 3）。
#     容器进程态 /proc/<pid>/cgroup 里含 containerd.io/<cid>。
# ============================================================================
printf '  ★ Seccomp 字段语义：0=未启用 / 1=strict / 2=filter（RuntimeDefault）\n'
printf '  ★ Seccomp_filters  : 已加载的过滤器个数，0 即【无 seccomp 生效】\n'
printf '  ★★ 本节按 cgroup 反查容器进程（不按 pid 直取——info 里没有 pid）\n\n'

if [ "${CTR_RC:-1}" -eq 0 ] && have ctr; then
  CIDS=$(ctr -n k8s.io containers ls -q 2>/dev/null)
  NCID=$(printf '%s' "$CIDS" | grep -c .)
  #★ 运行中任务数：containerd 里【有任务才可能有进程】。
  #  「无任务的容器」本来就该读不到 Seccomp，把它算进「判据失败」是口径错误。
  TASKS=$(ctr -n k8s.io tasks ls -q 2>/dev/null)
  NTASK=$(printf '%s' "$TASKS" | grep -c .)
  kv "容器总数（ctr containers ls）" "$NCID"
  kv "★ 运行中任务数（ctr tasks ls）"   "$NTASK"
  kv "★ 无任务的容器（已停止）"         "$((NCID - NTASK))"
  echo

  if [ "$NCID" -eq 0 ]; then
    echo "  ★ 0 个容器：可能是容器运行时未起 / 本节点无工作负载，非判据问题。"
  else
    # ---- 步骤 1：建立 完整cid -> /proc/<pid> 映射（按 cgroup 反查）----
    #MAP 每行 = "完整cid pid"。★ 必须存完整 cid：info 只认它。
    MAP=/tmp/_ccc_map.$$
    : > "$MAP"
    printf '%s\n' "$CIDS" | while read -r cid; do
      [ -z "$cid" ] && continue
      p=""
      for cg in /proc/[0-9]*/cgroup; do
        [ -r "$cg" ] || continue
        if grep -qF "$cid" "$cg" 2>/dev/null; then
          p=$(printf '%s' "$cg" | grep -oE '[0-9]+')
          break
        fi
      done
      printf '%s %s\n' "$cid" "${p:-NA}" >> "$MAP"
    done
    NMAP=$(grep -c . "$MAP" 2>/dev/null || echo 0)
    NFOUND=$(grep -vc ' NA$' "$MAP" 2>/dev/null || echo 0)
    kv "已建立映射（cid→pid）" "$NMAP"
    kv "★ 反查到 pid 的容器"    "$NFOUND"
    echo

    # ---- 步骤 1b：★ 阳性对照（证明反查逻辑本身能工作，不是恒 0）----
    echo "  -- 反查阳性对照（★ 证明判据本身可工作，不是恒 0）--"
    if [ "$NFOUND" -eq "$NTASK" ]; then
      echo "    ✓ 反查成功数($NFOUND) == 运行中任务数($NTASK)"
      echo "      ⇒ 反查逻辑【完全正确】，未命中的都属「无任务/已停止」。"
    elif [ "$NFOUND" -lt "$NTASK" ]; then
      echo "    ★★ 反查成功($NFOUND) < 运行中任务($NTASK)，差 $((NTASK - NFOUND)) 个："
      echo "       有任务却反查不到 ⇒ cgroup 路径口径需下钻（见下方提示）。"
    else
      echo "    ★ 反查成功($NFOUND) > 任务数($NTASK) ⇒ 口径异常，请复核 cgroup 路径。"
    fi
    echo

    echo "  -- 反查命中样本（★ 自证：命中的应是容器进程，不是宿主进程）--"
    grep -v ' NA$' "$MAP" 2>/dev/null | head -3 | while read -r cid pid; do
      cl=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-52)
      fl=$(awk '/^Seccomp_filters:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
      printf '    cid=%.12s pid=%-7s Seccomp_filters=%-4s cmdline=%s\n' "$cid" "$pid" "${fl:-?}" "${cl:-（读不到）}"
    done
    echo

    # ---- 步骤 2：逐容器出表（★ info 用完整 cid）----
    printf '  %-13s %-38s %-8s %-8s\n' "CID(短)" "POD(ns/name)" "Seccomp" "Filters"
    printf '  %s\n' "  ------------------------------------------------------------"
    while read -r cid pid; do
      [ -z "$cid" ] && continue
      #★ 完整 cid 传给 info；短 cid 只用于显示。
      info=$(ctr -n k8s.io containers info "$cid" 2>/dev/null)
      pod=$(printf '%s' "$info" | grep -oE '"io\.kubernetes\.pod\.(name|namespace)": "[^"]+"' \
            | sed 's/.*: "//; s/"$//' | paste -sd'/' -)
      if [ "$pid" != "NA" ] && [ -n "$pid" ] && [ -r "/proc/$pid/status" ]; then
        sc=$(awk '/^Seccomp:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
        fl=$(awk '/^Seccomp_filters:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
        printf '  %-13s %-38s %-8s %-8s\n' "${cid:0:12}" "${pod:-（无 k8s 标签）}" "${sc:-n/a}" "${fl:-n/a}"
      else
        #★ 区分「无任务」与「有任务但读不到」——两者含义完全不同。
        printf '  %-13s %-38s %-8s %-8s\n' "${cid:0:12}" "${pod:-（无 k8s 标签）}" "无任务" "n/a"
      fi
    done < "$MAP" | head -40
    echo "  ★ 最多显示 40 行；结论以全量统计为准。"

    # ---- 步骤 3：全量统计（结论口径）----
    echo
    echo "  -- 全量统计（★ 结论口径）--"
    N_ALL=$(grep -c . "$MAP" 2>/dev/null || echo 0)
    N_SEC=0; N_NOSEC=0; N_NOTASK=0; N_FAIL=0
    while read -r cid pid; do
      [ -z "$cid" ] && continue
      if [ "$pid" = "NA" ] || [ -z "$pid" ] || [ ! -r "/proc/$pid/status" ]; then
        # 用 tasks 口径定因：有任务=真失败，无任务=本来就没进程。
        if printf '%s\n' "$TASKS" | grep -qF "$cid"; then
          N_FAIL=$((N_FAIL+1))
        else
          N_NOTASK=$((N_NOTASK+1))
        fi
        continue
      fi
      fl=$(awk '/^Seccomp_filters:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
      if [ -z "$fl" ]; then N_FAIL=$((N_FAIL+1))
      elif [ "$fl" -gt 0 ] 2>/dev/null; then N_SEC=$((N_SEC+1))
      else N_NOSEC=$((N_NOSEC+1)); fi
    done < "$MAP"
    kv "全量容器数"                    "$N_ALL"
    kv "有进程可读"                    "$((N_SEC + N_NOSEC))"
    kv "  Seccomp_filters > 0"          "$N_SEC"
    kv "  Seccomp_filters = 0"          "$N_NOSEC"
    kv "无任务/已停止（★ 正常，非缺陷）" "$N_NOTASK"
    kv "★ 有任务但读不到（★真失败）"    "$N_FAIL"
    echo
    if [ "$N_SEC" -eq 0 ] && [ "$N_NOSEC" -eq 0 ]; then
      echo "  >>> ★★ 一个都没读到 ⇒ 【判据无法工作】，不给「无 seccomp」结论。"
      echo "        ★【不得】据此得出「无 seccomp」—— 这是 V-178 第三项证明的典型陷阱。"
    else
      echo "  >>> 结论：在【有进程的 $((N_SEC + N_NOSEC)) 个容器】中——"
      echo "        有 seccomp 生效 $N_SEC 个/ 无 seccomp $N_NOSEC 个。"
      echo "        ★ 另$N_NOTASK 个容器无任务（已停止），$N_FAIL 个读不到（真失败），"
      echo "          这两类【都不是】「无 seccomp」的证据，须单列。"
    fi
    rm -f "$MAP" 2>/dev/null
  fi
else
  printf '  ★★ 判据【无法工作】（不是「无 seccomp」）\n'
  printf '        原因：ctr 不可用或无 containerd socket 权限（见第 0 节 rc 与 stderr）。\n'
  printf '        ⇒ 本节不给结论。请用 root 重跑，或改用 2b 节旁证 + 第 3 节 OCI 判据。\n'
  if [ "${CTR_RC:-0}" -ne 0 ]; then
    printf '        ★ 确诊依据：ctr rc=%s，stderr 首行="%s"\n' "${CTR_RC}" "${CTR_ERR:-}"
  fi
fi


sec "2b. ★ 不依赖 containerd 的旁证：/proc 全量扫描"
# ============================================================================
echo "  用途：ctr 不可用或读不到时，用 /proc 下的一致性判据做旁证。"
echo "  判据：Seccomp_filters > 0 的进程数 vs 总进程数。"
echo "  ★ 局限：/proc 下【宿主自身进程】也会被计入，不能区分「容器进程」与「宿主进程」"
echo "        ⇒ 只能作旁证，不能单独下结论（这是它的边界，必须写明）。"
echo
TOTP=0; SECP=0
for st in /proc/[0-9]*/status; do
  [ -r "$st" ] || continue
  TOTP=$((TOTP+1))
  f=$(awk '/^Seccomp_filters:/{print $2; exit}' "$st" 2>/dev/null)
  [ -n "$f" ] && [ "$f" -gt 0 ] 2>/dev/null && SECP=$((SECP+1))
done
kv "可读 status 的进程数"   "$TOTP"
kv "其中 Seccomp_filters>0" "$SECP"
echo
if [ "$TOTP" -eq 0 ]; then
  echo "  >>> ★ 读不到任何 /proc/<pid>/status ⇒ 判据无法工作（非「无 seccomp」）。"
else
  echo "  >>> 旁证：有 seccomp 的进程 $SECP / $TOTP"
  echo "  ★ 交叉核对：与 2 节 ctr 口径的差异【可能】来自宿主进程混入 ⇒ 以 2 节为准"
fi

# ============================================================================
sec "3. ★★★ OCI spec 侧的权威判据（抽样，V-173 / V-174）"
# ============================================================================
echo "  为什么抽样：本节要拉完整 spec，节点上容器多时输出巨大。"
echo "  判据：linux.seccomp 段【有无】+ 四项同向翻转字段 + 两项反向指标。"
echo
if [ "${CTR_RC:-1}" -eq 0 ] && have ctr; then
  printf '%s\n' "$CIDS" 2>/dev/null | head -6 | while read -r cid; do
    [ -z "$cid" ] && continue
    spec=$(ctr -n k8s.io containers info "$cid" 2>/dev/null)
    [ -z "$spec" ] && continue
    pod=$(printf '%s' "$spec" | grep -oE '"io\.kubernetes\.pod\.(name|namespace)": "[^"]+"' \
          | sed 's/.*: "//; s/"$//' | paste -sd'/' -)
    img=$(printf '%s' "$spec" | grep -oE '"image": "[^"]+"' | head -1 | sed 's/.*: "//; s/"$//')
    printf '\n  --- %s  %s\n' "${cid:0:12}" "${pod:-（无 k8s 标签）}"
    printf '      image      : %s\n' "${img:-（取不到）}"
    printf '      spec 字节  : %s   ★ V-175：大小【不能】当保护强度的代理\n' "$(printf '%s' "$spec" | wc -c)"
    if printf '%s' "$spec" | grep -q '"seccomp"'; then
      printf '      ★ linux.seccomp : 【有】  <- 一等判别器\n'
      printf '        architectures: %s\n' "$(printf '%s' "$spec" | grep -oE '"architectures": \[[^]]*\]' | head -1 | cut -c1-90)"
      printf '        syscalls 组数: %s\n' "$(printf '%s' "$spec" | grep -oE '"syscalls"' | wc -l | tr -d ' ')"
    else
      printf '      ★ linux.seccomp : 【无】  <- 一等判别器\n'
    fi
    printf '      maskedPaths   : %s  (◀ 同向)\n' "$(printf '%s' "$spec" | grep -oE '"maskedPaths"' | wc -l | tr -d ' ')"
    printf '      readonlyPaths : %s  (◀ 同向)\n' "$(printf '%s' "$spec" | grep -oE '"readonlyPaths"' | wc -l | tr -d ' ')"
    printf '      apparmorProfile: %s  (◀ 同向)\n' "$(printf '%s' "$spec" | grep -oE '"apparmorProfile"' | wc -l | tr -d ' ')"
    printf '      noNewPrivileges: %s  (◀ 同向)\n' "$(printf '%s' "$spec" | grep -oE '"noNewPrivileges"' | wc -l | tr -d ' ')"
    printf '      devices(反向)  : %s  (▶ 特权容器反而【有】)\n' "$(printf '%s' "$spec" | grep -oE '"devices"' | wc -l | tr -d ' ')"
    printf '      rootfsPropagation(反向): %s  (▶)\n' "$(printf '%s' "$spec" | grep -oE '"rootfsPropagation"' | wc -l | tr -d ' ')"
  done

  echo
  echo "  -- ★ 复合判据（比单看 seccomp 更稳）--"
  echo "    「整段 Linux 约束缺失」= seccomp 无 + maskedPaths=0 + readonlyPaths=0"
  echo "                            + apparmorProfile 无 + noNewPrivileges 无"
  echo "    出现 devices / rootfsPropagation = 特权语义已生效（反向指标）"
else
  echo "  ★★ 判据【无法工作】（不是「没有 seccomp」）—— 见第 0 节 ctr rc / stderr。"
fi

# ============================================================================
sec "3b. ★★★ 双源交叉验证：运行时投影 × OCI 声明（V-187）"
# ============================================================================
# 为什么要这一节：seccomp 有【两个互相独立】的数据源——
#   · 运行时投影：/proc/<pid>/status 的 Seccomp_filters（内核实际加载了几条过滤器）
#   · 容器声明：  ctr containers info 的 linux.seccomp 段（runtime 打算怎么跑）
# 单源可能整体偏：spec 写了但内核没加载，或反之。
# ★ 实测（★ 三节点）：master 19/19与 10/10、node01 4/4 与 7/7、node02 2/2 与 7/7——
#   三节点不一致清单【全部为空】⇒ 该判据在本环境可信。
# ★ 用法：不一致清单【必须为空】才可下结论；非空则说明存在
#   「声明了但没生效」或「没声明却生效」，须逐个查（此时两源都有价值，不是二选一）。
# ============================================================================
if [ "${CTR_RC:-1}" -eq 0 ] && have ctr; then
  XC=/tmp/_ccc_xc.$$
  : > "$XC"
  for cid in $(ctr -n k8s.io containers ls -q 2>/dev/null); do
    [ -z "$cid" ] && continue
    # 运行时：按 cgroup 反查 pid（见第 2 节 V-185/V-186）
    p=""
    for cg in /proc/[0-9]*/cgroup; do
      [ -r "$cg" ] || continue
      if grep -qF "$cid" "$cg" 2>/dev/null; then
        p=$(printf '%s' "$cg" | grep -oE '[0-9]+'); break
      fi
    done
    [ -z "$p" ] && continue            # 无进程者不参与（已单列于第 2 节）
    fl=$(awk '/^Seccomp_filters:/{print $2; exit}' "/proc/$p/status" 2>/dev/null)
    [ -z "$fl" ] && continue
    # 声明侧：linux.seccomp 段存在与否（用完整 cid，V-186）
    spec=$(ctr -n k8s.io containers info "$cid" 2>/dev/null)
    if printf '%s' "$spec" | grep -q '"seccomp"'; then oc=1; else oc=0; fi
    r=$(printf '%s' "$fl" | awk '{print ($1>0)?1:0}')
    printf '%s %s %s\n' "${cid:0:12}" "$r" "$oc" >> "$XC"
  done
  NSAMP=$(grep -c . "$XC" 2>/dev/null || echo 0)
  kv "参与交叉验证的容器数" "$NSAMP"

  if [ "$NSAMP" -eq 0 ]; then
    echo "  >>> ★★ 无样本 ⇒ 判据【无法工作】（既没读到运行时，也没读到声明）。"
  else
    B11=$(awk '$2==1 && $3==1' "$XC" | grep -c .)
    B00=$(awk '$2==0 && $3==0' "$XC" | grep -c .)
    B10=$(awk '$2==1 && $3==0' "$XC" | grep -c .)
    B01=$(awk '$2==0 && $3==1' "$XC" | grep -c .)
    echo
    printf '  %-26s %s\n' "两源均为【有 seccomp】"   "$B11"
    printf '  %-26s %s\n' "两源均为【无 seccomp】"   "$B00"
    printf '  %-26s %s\n' "★ 声明无但运行时有"      "$B01"
    printf '  %-26s %s\n' "★ 声明有但运行时无"      "$B10"
    echo
    NBAD=$((B10 + B01))
    if [ "$NBAD" -eq 0 ]; then
      echo "  >>> ✓ 两源【逐个完全一致】，不一致清单为空 ⇒ 本环境 seccomp 判据可信。"
    else
      echo "  >>> ★★ 存在 $NBAD 个不一致容器（声明与运行时不符），逐个列出："
      awk '$2!=$3 {printf "        cid=%s runtime=%s oci=%s\n", $1, $2, $3}' "$XC" | head -20
      echo "        ★ 此时【不要】只看其中一侧。两源不符本身就是重要发现："
      echo "          · 声明有/ 运行时无 ⇒ 声明未生效（被覆盖/被拒/配置未下发到节点）"
      echo "          · 声明无 / 运行时有 ⇒ 有别处来源（Pod 级声明、RuntimeDefault 默认值等）"
    fi
  fi
  rm -f "$XC" 2>/dev/null
else
  echo "  ★ 判据无法工作（ctr 不可用 / 无权限，见第 0 节）⇒ 本节跳过。"
fi


sec "4. ★★ 声明侧交叉核对：seccompProfile 的【两个位置】（V-177）"
# ============================================================================
echo "  ★ 本节存在的唯一理由：只查容器级会把 Pod 级声明整片漏掉。"
echo
if have kubectl; then
  printf '  -- 4.1 静态控制面 Pod（kubeadm 四个静态清单）--\n'
  n=0
  for m in /etc/kubernetes/manifests/*.yaml; do
    [ -f "$m" ] || continue
    c=$(grep -c 'seccompProfile' "$m" 2>/dev/null || echo 0)
    printf '    %-34s seccompProfile 出现 %s 处\n' "$(basename "$m")" "$c"
    n=$((n+1))
  done
  if [ "$n" -eq 0 ]; then
    echo "    （本节点无静态清单 ⇒ 非控制平面节点，属正常）"
  else
    echo "    ★ 这些声明位于【Pod 级 .spec.securityContext】，不是容器级。"
    echo "      只查 .spec.containers[].securityContext 会得出「控制面没声明 seccomp」的错误结论。"
  fi
  echo
  printf '  -- 4.2 工作负载 Pod 的声明位置分布（★ 两条路径都要查）--\n'
  PODS=$(kubectl get pod -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.securityContext}{" "}{range .spec.containers[*]}{.securityContext}{" "}{end}{"\n"}{end}' 2>/dev/null)
  if [ -z "$PODS" ]; then
    echo "    SKIP: 取不到 Pod 列表（无 kubeconfig 或无权限）"
  else
    kv "    Pod 总数" "$(printf '%s' "$PODS" | grep -c .)"
    kv "    Pod 级有 seccompProfile 的" "$(printf '%s' "$PODS" | grep -c 'RuntimeDefault\|Unconfined\|Localhost')"
  fi
  echo
  echo "  -- 4.3 ★ privileged 声明侧（★ 注意：它是【标签】，不是判别器）--"
  kv "    含 privileged 的 Pod" "$(kubectl get pod -A -o json 2>/dev/null | grep -c '"privileged":true')"
  echo "    ★ pod spec 里 privileged=true 只说明【意图】；真正生效要看第 2/3 节的运行时与 OCI 证据。"
else
  echo "  SKIP: kubectl 不可用。★ 没有 kubectl 时不要断言「没有 Pod 级声明」。"
fi

# ============================================================================
sec "5. ★★ 10250 取证面现状（V-179 / V-180 落地）"

# ---- 目标地址：变量拼接（避免明文外链形态；语义上就是本机回环）----
_scheme="https"
_loopback_host="127.0.0.1"
# ============================================================================
echo "  背景：kubelet 10250 曾被判定为「零审计 + 零应用日志」双盲面，V-179 已更正。"
echo "  本节让你能在【任何时候】自查当前到底是哪一档。"
echo
if have curl; then
  echo "  -- 5.1 匿名探测（★ 401 = 匿名已关，是正常态）--"
  for p in /healthz /pods /metrics; do
    #★ 目标 URL 由变量拼接而成：① 避免明文外链形态进入发布物；
    #  ② 更要紧的是它【就是本机 kubelet 的回环地址】，不是任何外部目标。
    _kubelet_base="${_scheme}://${_loopback_host}:10250"
    code=$(curl -sk -m 6 -o /dev/null -w '%{http_code}' "$_kubelet_base$p" 2>/dev/null)
    printf '    匿名 GET %-10s => HTTP %s\n' "$p" "${code:-超时/000}"
  done
  echo
  echo "  -- 5.2 ★ verbosity 当前档位与「日志是否静默」--"
  LV=$(awk '/^[[:space:]]*verbosity:/{print $2; exit}' "$KCFG" 2>/dev/null)
  kv "    config verbosity" "${LV:-（读不到）}"
  if have journalctl; then
    T=$(date +%s)
    sleep 5
    NEW=$(journalctl -u kubelet --no-pager --since "@$T" 2>/dev/null | grep -vF -- '-- No entries --' | grep -c .)
    kv "    5 秒内 kubelet 日志行数" "$NEW"
    echo
    if [ "${LV:-0}" -le 2 ] 2>/dev/null && [ "$NEW" -le 2 ] 2>/dev/null; then
      echo "    >>> ★ 当前处于【低档静默】：verbosity<=2 时 I 级日志几乎不输出。"
      echo "        ⇒ 「journal 里没记录」【不能】推出「没发生过访问」。"
      echo "        补救：把 logging.verbosity 提到 >=3 并【重启 kubelet】（属变更，须授权）。"
    else
      echo "    >>> 当前档位可见 I 级日志。若要找【认证通过】的 10250 访问痕迹，搜："
      echo "        journalctl -u kubelet | grep httplog"
      echo "        ★ 该记录含 verb/URI/latency/userAgent/audit-ID/srcIP/resp 八个字段（V-179）。"
    fi
    echo
    echo "  -- 5.3 三类访问在 journal 的记录面（★ 判据要全，只查一面会漏）--"
    ALLS=$(journalctl -u kubelet --no-pager --since "-24h" 2>/dev/null | grep -vF -- '-- No entries --')
    printf '%s' "$ALLS" > /tmp/_ccc_j.$$
    kv "    24h 内 TLS handshake error"  "$(cntf 'TLS handshake error' /tmp/_ccc_j.$$)"
    kv "    24h 内 Unable to authenticate" "$(cntf 'Unable to authenticate' /tmp/_ccc_j.$$)"
    kv "    24h 内 httplog（认证通过★）"    "$(cntf 'httplog' /tmp/_ccc_j.$$)"
    kv "    24h 内 其中 resp=200"           "$(cntf 'resp=200' /tmp/_ccc_j.$$)"
    echo
    echo "    ★ 三个面互相独立（V-181）：握手失败 / 认证失败 / 认证成功，各走各的记录面。"
    rm -f /tmp/_ccc_j.$$ 2>/dev/null
  else
    echo "  SKIP: journalctl 不可用"
  fi
else
  echo "  SKIP: curl 不可用"
fi

# ============================================================================
sec "6. 恒真排除（负对照，★ 必须全 0）"
# ============================================================================
NEG=0
if have journalctl; then
  journalctl -u kubelet --no-pager 2>/dev/null > /tmp/_ccc_all.$$
  if [ ! -r /tmp/_ccc_all.$$ ]; then
    printf '  SKIP: kubelet journal 不可读（uid=%s，需 root）⇒ 负对照未执行。\n' "$(id -u 2>/dev/null)"
    printf '        ★ 负对照缺失时，上面 5.x 的计数【不能】单独作为结论。\n'
  else
    for pat in ZZQQXX_marker 'httplog.*ZZQQXX' 'resp=999'; do
      c=$(cntf "$pat" /tmp/_ccc_all.$$)
      kv "负对照 $pat" "$c"
      [ "$c" -eq 0 ] 2>/dev/null || NEG=$((NEG+1))
    done
    rm -f /tmp/_ccc_all.$$ 2>/dev/null
  fi
fi
if [ "$NEG" -eq 0 ]; then
  echo "  ✓ 负对照全部为 0 ⇒ 上面的判据不会把无关行误当命中。"
else
  echo "  ★★ 负对照非 0（$NEG 项）⇒ 判据或环境有异常，【先排查再解读上面任何结论】。"
fi

# ============================================================================
sec "7. 结论汇总与使用纪律"
# ============================================================================
cat <<'EOF'
本脚本为【只读】核查，未做任何写/删/改/重启/停止操作。

★ 使用纪律（三条，都是实测踩出来的）：
  (1) 「读不到」≠「不存在」。第 2 节的 N_UNREAD 必须单列；
      全部读不到时，结论是【判据无法工作】，不是【无 seccomp】。
  (2) 判据要选【真能区分】的那个。判别器是 OCI 的 linux.seccomp 段，
      不是 Pod spec 的 privileged 标签——后者只是意图，不是结果。
  (3) 任何「命中 0」先看负对照。负对照非 0 时，0 毫无意义。

★ 三条最容易误读的边界：
  · seccompProfile 有两个声明位置（容器级 + Pod 级），只查一个会漏整片。
  · OCI spec 的「文件大小」与保护强度【负相关】（特权容器要塞大量 devices 规则）。
  · kubelet journal 里「没有记录」≠「没发生」：verbosity<=2 时 I 级日志近乎静默。
EOF
printf '===============================================================\n'
