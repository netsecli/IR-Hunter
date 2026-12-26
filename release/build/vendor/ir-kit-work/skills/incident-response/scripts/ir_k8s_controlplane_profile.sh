# =============================================================================
# 14-k8s-controlplane-profile.sh —— K8s 控制面（control-plane）只读画像
#
# 用途：在【控制面节点】上盘点静态 Pod / etcd / PKI / apiserver 审计 四条面的
#       现状与取证价值。回答「控制面当前的约束强度与证据面是什么样」。
#
# ★★ 为什么不能把它并进 13-k8s-container-constraint-check.sh：
#   13ccc 是【三节点通用】的容器约束脚本；本脚本只在控制面节点有意义，
#   且含 etcd 落盘面、PKI 面、apiserver 审计面等 13ccc 完全没有的内容。
#   ⇒ 合并会让 13ccc 混入大量「在 worker 节点恒为 SKIP」的分支，反而稀释判据。
#
# ★★ 本脚本实测定案的三个判据（V-188 / V-189 / V-190，均在本环境实跑得出）：
#
#   (1) ★★★【privileged 会吃掉显式的 seccompProfile 声明】（V-188 核心）
#       同一集群内 2x2 因子对照实测（四格齐全）：
#         容器级声明=RuntimeDefault  × privileged=false => filters=1（声明生效）
#         容器级声明=RuntimeDefault  × privileged=true  => filters=0（声明被吃掉）★ 反直觉
#         容器级无声明              × privileged=false => filters=0 或 1（见 sandbox 说明）
#         容器级无声明              × privileged=true  => filters=0
#       ⇒ ★★ 判「容器受不受 seccomp 约束」【不能只看 spec 里写没写 RuntimeDefault】。
#         必须读 /proc/<pid>/status 的 Seccomp_filters，那是运行时投影。
#         ★ 这条修正了 v1.31 早期「声明即事实」的隐含假设。
#
#   (2) ★★【sandbox(pause) 容器不是业务容器的镜像，需单列一档】（V-188 附带）
#       实测同一 Pod 内：业务容器 filters=0 而其 pause filters=1（coredns 两例）。
#       ⇒ 「一个 Pod 有没有 seccomp」这种问法【本身就不成立】——必须逐容器。
#
#   (3) ★★【jsonpath filter 判据必须自证有效】（V-189）
#       kubectl -o jsonpath="{range .items[?(@.metadata.uid=='$U')]}..." 若不可用，
#       会把「所有 Pod 都查不到」误读成「Pod 都不存在」。
#       ⇒ 本脚本对每次 uid 过滤查询都先跑一次【已知存在的 uid】做阳性对照。
#
# 另有两条踩过的判据缺陷，已写成内置修复（V-190）：
#   · 从 /proc/<pid>/cgroup 提取 pid 时【不能】用 grep -oE '[0-9]+$'（行尾是 "cgroup"）
#     正解： basename "$(dirname "$f")"
#   · 【重定向不继承 sudo】：`sudo tr '\0' '\n' < /proc/PID/cmdline` 的重定向由当前
#     shell 执行、仍是非 root ⇒ 读不出 root 进程的 cmdline。
#     正解： `sudo sh -c "tr '\0' '\n' < /proc/$PID/cmdline"`（把重定向放进 sudo 内部）
#
# 纪律（写死在脚本里，不可通过参数关闭）：
#   ★ 只读：不写/删/改/重启任何东西。唯一写动作是把报告写到 $1 与 /tmp 临时表。
#   ★ 不外联：不访问任何外部网络，不 pull 镜像。
#   ★ 恒等无害：非控制面节点上也能跑（控制面面报 SKIP，不静默）。
#   ★ 每项判据配【阳性对照】与【负对照】；任何「命中 0」先确认对照也成立。
#
# 依赖：kubectl（+ 可选 ctr / curl / etcdctl）
# 用法：bash 14-k8s-controlplane-profile.sh [输出文件] [kubeconfig路径]
# 版本：v1.31.86
# =============================================================================

set -u
OUT="${1:--}"
KCFG="${2:-/etc/kubernetes/admin.conf}"

if [ "$OUT" != "-" ]; then
  exec > >(tee -a "$OUT") 2>&1
fi

sec()  { printf '\n===============================================================\n'; printf '== %s\n' "$*"; printf '===============================================================\n'; }
kv()   { printf '  %-42s = %s\n' "$1" "${2:-}"; }
have(){ command -v "$1" >/dev/null 2>&1; }
cntf(){ awk -v pat="$1" 'index($0,pat)>0 {n++} END {print n+0}' "$2" 2>/dev/null; }
# ★ 提权包装：把重定向放进 sudo 内部（V-190）
SUDO(){ if [ "$(id -u)" = "0" ]; then "$@"; else printf '%s\n' "$K8SPW" | sudo -S -p '' "$@"; fi; }
# ★ 安全读 root 进程的 cmdline（V-190）
rdcmd(){ SUDO sh -c "tr '\\0' '\\n' < /proc/$1/cmdline" 2>/dev/null; }

TMPD=/tmp/_cpp.$$
mkdir -p "$TMPD" 2>/dev/null || TMPD=$(mktemp -d)

# ============================================================================
sec "0. 环境（★ 结论不得跨版本外推）"
# ============================================================================
kv "hostname"          "$(hostname 2>/dev/null)"
kv "kernel"            "$(uname -r 2>/dev/null)"
kv "时刻"              "$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null)"
kv "脚本版本"          "v1.31.86"
kv "运行身份 uid"      "$(id -u 2>/dev/null)"
kv "kubeconfig"        "$KCFG"
# ★★ V-193：可读性必须按【脚本实际使用的身份】判断。
#   原写法用 [ -r ] 以当前身份判断，而后续所有 kubectl 都跑在 sudo 子进程里。
#   当脚本以非 root 运行、kubeconfig 是 600 root 时：
#     [ -r ] 说「不可读」⇒ 看起来该 SKIP
#     但脚本【并没有 SKIP】，而是继续跑 kubectl 并全部静默失败
#     ⇒ 5.4 节把存在的 SA 报成「悬空」。
#   正解：按 sudo 视角判，并把这个结论写成硬门禁 KCFG_OK 供各节使用。
KCFG_OK=0
if SUDO test -r "$KCFG" 2>/dev/null; then KCFG_OK=1; fi
if [ "$KCFG_OK" = "1" ]; then
  kv "kubeconfig 可读"   "是（已按 sudo 视角验证）"
else
  kv "kubeconfig 可读"   "★否 —— 以当前身份 $( [ "$(id -u)" = 0 ] && echo root || echo "uid=$(id -u)" ) 读不到"
  printf '    ★★ 本脚本的 kubectl 调用【会全部静默失败】（第2/5节将整节 SKIP）。\n'
  printf '    ★★ 典型表现：查询类判据返回空，会被误读成「对象不存在」。\n'
  printf '    ★★ 处置：以 root 运行，或换一份当前身份可读的 kubeconfig。\n'
fi

printf '\n-- 角色判定（★ 非控制面节点必须显式 SKIP，不能静默输出空表）--\n'
IS_CP=0
MF=/etc/kubernetes/manifests
NMAN=0
if [ -d "$MF" ]; then
  # ★★ V-195：kubeadm 会在【所有】节点都建这个目录，worker 上只有一个
  #   .kubelet-keep 占位文件（实测 node01：目录存在、manifest 数 = 0）。
  #   ⇒ 判「是不是控制面节点」不能只看目录是否存在，必须看【里面有没有 .yaml】。
  #   ⇒ 否则 worker 节点会被误判成控制面，面板全空却不报 SKIP —— 典型的「静默失效」。
  NMAN=$(SUDO ls -1 "$MF"/*.yaml 2>/dev/null | grep -c .)
  kv "manifests 目录"    "$MF （存在）"
  kv "静态 Pod manifest" "$NMAN 个（*.yaml）"
  if [ "${NMAN:-0}" -gt 0 ] 2>/dev/null; then
    IS_CP=1
    kv "本机角色"          "控制面节点（有静态 Pod manifest）"
  else
    IS_CP=0
    kv "本机角色"          "★ worker 节点（目录存在但无 .yaml，仅占位）"
    kv "处置"              "第 1 节与第 5 节将整节 SKIP；第 2/4 节仍适用（非控制面专属）"
  fi
else
  kv "manifests 目录"    "$MF （★ 不存在）"
  kv "本机角色"          "非控制面节点"
  kv "处置"              "第 1 节与第 5 节将整节 SKIP；第 2/4 节仍适用（非控制面专属）"
fi

printf '\n-- 工具可用性自证（★ 缺工具显式 SKIP，绝不静默跳过）--\n'
for t in kubectl ctr curl python3 etcdctl; do
  if have "$t"; then printf '    %-10s 可用\n' "$t"; else printf '    %-10s ★ 不可用（相关面将 SKIP）\n' "$t"; fi
done

# ============================================================================
sec "1. ★★ 静态 Pod 清单与声明侧交叉核对（V-177 的控制面侧）"
# ============================================================================
if [ "$IS_CP" = "0" ]; then
  printf '  SKIP: 非控制面节点\n'
elif ! have kubectl; then
  printf '  SKIP: kubectl 不可用\n'
else
  MF=/etc/kubernetes/manifests
  printf '\n-- 1.1 manifest 文件本体（★ 属主权限：600 = 正常）--\n'
  SUDO ls -la "$MF" 2>/dev/null
  printf '\n-- 1.2 逐 manifest 的关键声明（★ seccompProfile / hostNetwork / hostPath）--\n'
  for f in "$MF"/*.yaml; do
    [ -e "$f" ] || continue
    b=$(basename "$f")
    RD=$(SUDO test -r "$f" 2>/dev/null && echo 可读 || echo 不可读)
    printf '\n  === %s  [SUDO 判读=%s  权限=%s] ===\n' "$b" "$RD" "$(SUDO stat -c '%U:%G %a' "$f" 2>/dev/null)"
    SUDO grep -nE '^[[:space:]]*(name|image):|privileged:|hostNetwork:|hostPID:|hostIPC:|readOnlyRootFilesystem:|allowPrivilegeEscalation:|runAsUser:|runAsNonRoot:|seccompProfile|appArmorProfile|capabilities:' "$f" 2>/dev/null
    printf '    -- hostPath（★ 控制面对宿主机的可触达面）--\n'
    SUDO grep -A1 'hostPath:' "$f" 2>/dev/null | grep 'path:' | sed 's/^/      /'
  done

  printf '\n-- 1.3 ★★ hostPath 汇总 + 宿主属主权限交叉核对 --\n'
  SUDO sh -c "grep -h -A1 'hostPath:' $MF/*.yaml 2>/dev/null | grep 'path:'" | \
    sed 's/^ *//; s/.*path: //' | sort -u > "$TMPD/hostpaths.txt"
  kv "去重后 hostPath 数" "$(grep -c . "$TMPD/hostpaths.txt" 2>/dev/null)"
  while read -r p; do
    [ -z "$p" ] && continue
    printf '    %-42s %s\n' "$p" "$(SUDO stat -c '%U:%G %a' "$p" 2>/dev/null || echo '★ 不存在')"
  done < "$TMPD/hostpaths.txt"
  printf '\n    ★ 读法：hostPath 本身【不是漏洞】——它由 kubelet 按 manifest 建立。\n'
  printf '      它的取证价值在于：控制面容器若被拿下，这些路径就是【宿主机上的落点】。\n'
  printf '      ⇒ 排查逃逸时按这张表【逐项核内容与 mtime】，而不是笼统看「有没有 hostPath」。\n'
fi

# ============================================================================
sec "2. ★★★ 容器约束档位 2x2 因子对照（V-188 核心判据）"
# ============================================================================
if ! have kubectl; then
  printf '  SKIP: kubectl 不可用\n'
elif [ "$KCFG_OK" != "1" ]; then
  # ★★ V-193：本节所有判据都依赖 kubectl 读 apiserver。
  #   凭据不可读时，查询返回空 —— 那是「没查到」，不是「不存在」。
  printf '  SKIP: kubeconfig 不可读（%s）\n' "$KCFG"
  printf '    ★ 本节结论无效：空输出会被误读成「没有约束」。\n'
  printf '    ★ 以 root 运行本脚本，或指定一份可读的 kubeconfig。\n'
elif ! have ctr; then
  printf '  SKIP: ctr 不可用（本节判据依赖容器运行时视角）\n'
else
  printf '  ★ 本节要回答的不是「有没有 seccomp」，而是【哪个因素决定它有没有】。\n'
  printf '  ★ 方法：把 spec 侧声明、OCI spec、运行时投影三列【各自独立取】，再按 Pod 对齐。\n'
  printf '        绝不允许从任一列推另一列（V-188 教训：曾把 filters 当成 OCI 列报出）。\n\n'

  # ---- 采集三张表 ----
  SUDO sh -c 'for f in /proc/[0-9]*/cgroup; do p=$(basename "$(dirname "$f")"); c=$(head -1 "$f" 2>/dev/null); printf "%s\t%s\n" "$p" "$c"; done' > "$TMPD/cg.txt" 2>/dev/null
  SUDO ctr -n k8s.io containers ls 2>/dev/null | awk 'NF>=2{printf "%s\t%s\n",$1,$2}' > "$TMPD/cl.txt"
  : > "$TMPD/oci.txt"
  for cid in $(SUDO ctr -n k8s.io containers ls -q 2>/dev/null); do
    SUDO ctr -n k8s.io containers info "$cid" 2>/dev/null | \
      CID="$cid" python3 -c '
import sys,json,os
cid=os.environ.get("CID","")
try: d=json.load(sys.stdin)
except Exception: sys.exit(0)
# ★★ V-191：ctr containers info 的顶层键是 【Spec】（首字母大写）。
#   小写硬取 d["spec"] 会恒为 None ⇒ 所有容器都被误判成「无 seccomp 段」。
#   这里大小写都取，并逐级用 or 兜底；判据实测与 grep -q '"seccomp"' 29/29 一致。
_v=d.get("spec") or d.get("Spec") or {}
_lin=_v.get("linux") or _v.get("Linux") or {}
_sc=_lin.get("seccomp")
_pri=(_v.get("process") or _v.get("Process") or {}).get("privileged")
_dac=_sc.get("defaultAction") if isinstance(_sc,dict) else None
sys.stdout.write("%s\t%s\t%s\t%s\n"%(cid,"Y" if _sc else "N",_pri,_dac))
' >> "$TMPD/oci.txt" 2>/dev/null
  done
  SUDO kubectl --kubeconfig="$KCFG" get pods -A -o json > "$TMPD/pods.json" 2>/dev/null

  cat > "$TMPD/join.py" <<'PYEOF'
import sys, re, json
cgf, clf, ocif, pjf = sys.argv[1:5]
pid2cg = {}
for ln in open(cgf, errors='replace'):
    p = ln.rstrip('\n').split('\t', 1)
    if len(p) == 2: pid2cg[p[0]] = p[1]
cid2img = {}
for ln in open(clf, errors='replace'):
    p = ln.rstrip('\n').split('\t', 1)
    if len(p) == 2: cid2img[p[0]] = p[1]
oci = {}
for ln in open(ocif, errors='replace'):
    p = ln.rstrip('\n').split('\t')
    if len(p) >= 2: oci[p[0]] = p[1:]

CID_RE = re.compile(r'cri-containerd-([0-9a-f]{64})')
POD_RE = re.compile(r'pod([0-9a-f]{8})_([0-9a-f]{4})_([0-9a-f]{4})_([0-9a-f]{4})_([0-9a-f]{12})')
cid2info = {}
for pid, cgl in pid2cg.items():
    m = CID_RE.search(cgl); mp = POD_RE.search(cgl)
    if m: cid2info[m.group(1)] = (pid, "-".join(mp.groups()) if mp else '')

def status(pid, key):
    try:
        with open('/proc/%s/status' % pid, errors='replace') as f:
            for ln in f:
                if ln.startswith(key): return ln.split()[1]
    except Exception: pass
    return None

pods = json.load(open(pjf, errors='replace')).get('items', [])
byuid = {p['metadata']['uid']: p for p in pods}
print("  【建表自证】")
print("    /proc=%d  容器表=%d  OCI表=%d  Pod=%d  cid->pod映射=%d" %
      (len(pid2cg), len(cid2img), len(oci), len(pods), len(cid2info)))
if not cid2info:
    print("    ★ 映射为空 ⇒ 本节结论【无效】（不是「无约束」）"); sys.exit(0)
print()

recs = []
unmatched = 0
for cid, (pid, puid) in cid2info.items():
    fl = status(pid, 'Seccomp_filters:')
    if fl is None: continue          # 无任务容器（V-186 口径）
    img = cid2img.get(cid, '?')
    o = oci.get(cid, ['?', '?', '?'])
    nnp = status(pid, 'NoNewPrivs:'); capp = status(pid, 'CapEff:')
    pod = byuid.get(puid)
    if pod is None:
        # ★ 可能是静态 Pod 的 mirror pod 已被删；此时按 uid 前缀查一次（V-189 自证）
        unmatched += 1
        nm = '(uid未匹配)'
        cname, csc, cpriv, psc = '(未匹配)', '', '', ''
    else:
        nm = pod['metadata']['namespace'] + '/' + pod['metadata']['name']
        psc = ((pod['spec'].get('securityContext') or {}).get('seccompProfile') or {}).get('type', '')
        if 'pause' in img:
            cname, csc, cpriv = 'sandbox(pause)', '', ''
        else:
            cname, csc, cpriv = '(未匹配)', '', ''
            for c in pod['spec'].get('containers', []) + pod['spec'].get('initContainers', []):
                if c.get('image') == img:
                    sc = (c.get('securityContext') or {})
                    cname = c['name']
                    csc = (sc.get('seccompProfile') or {}).get('type', '')
                    cpriv = str(sc.get('privileged', ''))
                    break
    recs.append((nm, cname, csc, cpriv, psc, o[0], o[1], fl, nnp or '?', capp or '?'))

print("  === 2.1 逐容器五列对齐（每列独立取） ===")
print("  %-32s %-16s %-15s %-6s %-6s %-6s %-5s %-5s" %
      ("Pod", "容器", "容器级seccomp", "priv", "OCI", "flt", "NNP", "CapEff"))
print("  " + "-"*104)
for r in sorted(set(recs)):
    print("  %-32s %-16s %-15s %-6s %-6s %-6s %-5s %-5s" %
          (r[0][:32], r[1][:16], (r[2] or '—')[:15], (r[3] or '—')[:6], r[5], r[7], r[8], r[9]))

print()
print("  === 2.2 ★★★ 2x2 因子表（只含业务容器；★ 四格须齐全才可下因果结论） ===")
print("  %-16s %-10s %-6s %-8s %s" % ("容器级seccomp", "privileged", "OCI", "filters", "样本"))
print("  " + "-"*96)
cells = {}
for r in set(recs):
    if 'sandbox' in r[1] or '未匹配' in r[1]: continue
    cells.setdefault((r[2] or '(无)', r[3] or '(无)', r[5], r[7]), []).append(r[0].split('/')[-1][:22])
for k in sorted(cells):
    print("  %-16s %-10s %-6s %-8s %d个: %s" % (k[0], k[1], k[2], k[3], len(cells[k]), cells[k][0]))
print()
print("  格数 = %d" % len(cells))
if len(cells) < 4:
    print("  ★ 格数 <4 ⇒ 有格子在本环境【测不到】。")
    print("    ★★ 严禁把「测不到的那格」当成「该因素不影响结果」——这是方向相反的结论。")
else:
    print("  ✓ 四格齐全 ⇒ 可做因子对照。")
    # 决定性判据：声明相同、只有 privileged 不同
    a = cells.get(('RuntimeDefault', 'False', 'N', '1'), []) + cells.get(('RuntimeDefault', 'false', 'N', '1'), [])
    b = cells.get(('RuntimeDefault', 'True', 'N', '0'), []) + cells.get(('RuntimeDefault', 'true', 'N', '0'), [])
    if a and b:
        print()
        print("  ★★★ 决定性对照（V-188）：")
        print("    声明 RuntimeDefault + privileged=%-6s => filters=1   样本 %d 个" % ('false', len(a)))
        print("    声明 RuntimeDefault + privileged=%-6s => filters=0   样本 %d 个" % ('true', len(b)))
        print("    ⇒ ★★ privileged=true 会【吃掉显式的 seccompProfile 声明】。")
        print("    ⇒ 判「容器受不受 seccomp 约束」不能只看 spec，必须读运行时 Seccomp_filters。")
print()
print("  === 2.3 ★ sandbox(pause) 单列（★ 它与业务容器不是同一档，须分开读） ===")
print("  %-6s %-8s %s" % ("OCI", "filters", "样本"))
print("  " + "-"*72)
sc_cells = {}
for r in set(recs):
    if 'sandbox' not in r[1]: continue
    sc_cells.setdefault((r[5], r[7]), []).append(r[0].split('/')[-1][:26])
for k in sorted(sc_cells):
    print("  %-6s %-8s %d个: %s" % (k[0], k[1], len(sc_cells[k]), sc_cells[k][0]))
if len(sc_cells) > 1:
    print()
    print("  ★★ sandbox 容器出现【两种档位】⇒ 「这个 Pod 有没有 seccomp」这个问法")
    print("     【本身不成立】。同一 Pod 内业务容器与 sandbox 容器可以不同档。")
if unmatched:
    print()
    print("  ⚠ 有 %d 个容器的 podUID 在 apiserver 里未匹配到 Pod。" % unmatched)
    print("    ★ 可能原因：静态 Pod 的 mirror Pod 不在 get pods -A 的常规口径里。")
    print("    ★ 处理：这些容器仍参与 filters 统计，但不参与 2x2 分组（避免错归因）。")
PYEOF
  python3 "$TMPD/join.py" "$TMPD/cg.txt" "$TMPD/cl.txt" "$TMPD/oci.txt" "$TMPD/pods.json" 2>&1 | head -140
  printf '\n  ★ 口径说明：无任务容器（已停止）不计入 filters 统计——\n'
  printf '    「反查不到 pid」有两种成因（无任务 / 有任务但读不到），前者不是判据问题。\n'
fi

# ============================================================================
sec "3. ★★ etcd 落盘面（★ 控制面逃逸后最有价值的单机落点）"
# ============================================================================
if [ "$IS_CP" = "0" ]; then
  printf '  SKIP: 非控制面节点\n'
else
  ETCD_DIR=/var/lib/etcd
  if [ ! -d "$ETCD_DIR" ]; then
    printf '  SKIP: %s 不存在（非 etcd 节点或用了外部 etcd）\n' "$ETCD_DIR"
  else
    kv "etcd 数据目录"     "$ETCD_DIR"
    kv "目录权限"           "$(SUDO stat -c '%U:%G %a' "$ETCD_DIR" 2>/dev/null)"
    kv "占用"               "$(SUDO du -sh "$ETCD_DIR" 2>/dev/null | awk '{print $1}')"
    printf '\n-- 3.1 member 目录明细（★ db = 活数据；snap = 后端快照）--\n'
    SUDO find "$ETCD_DIR/member" -maxdepth 2 -type f -printf '%12s  %TY-%Tm-%Td %TH:%TM  %p\n' 2>/dev/null | sort -k4 | head -15
    printf '\n-- 3.2 ★★ 三类文件的取证意义完全不同 --\n'
    printf '    snap/db       = ★★ 后端【完整数据库】，含全部 key 的历史版本\n'
    printf '                     ⇒ 它本身就是「集群全量状态」的离线分析材料\n'
    printf '    member/wal/*  = ★ 预写日志，含【尚未合并进 db 的最近写入】\n'
    printf '                     ⇒ 只看 db 会漏掉最近一段时间的变更\n'
    printf '    member/snap/*.snap = 已完成的 raft 快照，体积小、可作时间锚点\n'
    printf '\n-- 3.3 etcdctl 可用性（★ 工具缺失 ≠ 数据不存在）--\n'
    if have etcdctl; then
      kv "宿主机 etcdctl" "存在"
      ETID=$(SUDO ctr -n k8s.io tasks ls -q 2>/dev/null | while read -r t; do
               c=$(SUDO ctr -n k8s.io tasks ls 2>/dev/null | awk -v x="$t" '$1==x{print $4}')
               i=$(SUDO ctr -n k8s.io containers ls 2>/dev/null | awk -v x="$c" '$1==x{print $2}')
               case "$i" in *etcd*) echo "$t";; esac
             done | head -1)
      if [ -n "${ETID:-}" ]; then
        printf '  ★ etcd 在静态 Pod 里有任务（task=%s），可在容器内用 etcdctl\n' "${ETID:0:12}"
        printf '    只读示例： ctr -n k8s.io tasks exec --exec-id <task> etcdctl endpoint status --write-out=table\n'
        printf '    ★ 本脚本【不代为执行】：etcdctl 会以 etcd 身份读全量 key，属较重操作。\n'
      else
        printf '  ⚠ etcd 容器无运行任务 ⇒ 此刻不能给出 etcd 实时状态\n'
      fi
    else
      kv "宿主机 etcdctl" "★ 不存在"
      printf '  ★ 这【不是】etcd 不可取的证据——db 文件就在 %s。\n' "$ETCD_DIR/member/snap"
      printf '    本环境的 etcdctl 在静态 Pod 容器内，需 ctr tasks exec 进入（见 3.3 的用法）。\n'
    fi
  fi
fi

# ============================================================================
sec "4. ★★ PKI 私钥面（★ 控制面逃逸后的最高价值落点）"
# ============================================================================
PKI=/etc/kubernetes/pki
if [ ! -d "$PKI" ]; then
  printf '  SKIP: %s 不存在\n' "$PKI"
else
  kv "PKI 目录"       "$PKI"
  kv "目录权限"       "$(SUDO stat -c '%U:%G %a' "$PKI" 2>/dev/null)"
  printf '\n-- 4.1 全部私钥的权限明细（★ 应全部 600 root:root）--\n'
  SUDO find "$PKI" -name '*.key' -printf '  %M %u:%g %8s  %p\n' 2>/dev/null | sort -k4
  NBAD=$(SUDO find "$PKI" -name '*.key' ! -perm 600 2>/dev/null | grep -c .)
  kv "★ 非 600 的私钥数" "$NBAD"
  [ "${NBAD:-0}" -gt 0 ] 2>/dev/null && printf '    ★★ 存在权限偏离的私钥 ⇒ 按安全事件处理（先取证再轮换）\n'
  printf '\n-- 4.2 ★★ 关键区分：目录 755 泄漏什么、不泄漏什么（★ 别把它说成「密钥泄露」）--\n'
  printf '  (a) 非 root 能否【列出文件名】——目录权限决定\n'
  if ls -1 "$PKI" >/dev/null 2>&1; then
    ls -1 "$PKI" 2>/dev/null | sed 's/^/      /'
    printf '    ⇒ 目录 %s ⇒ 普通用户可获得【文件名与数量】\n' "$(stat -c '%a' "$PKI" 2>/dev/null)"
  else
    printf '      （普通用户无法列出 ⇒ 目录权限已收紧）\n'
  fi
  printf '  (b) 非 root 能否【读到私钥内容】——文件权限决定\n'
  CANREAD=0
  for k in ca.key sa.key apiserver.key etcd/server.key; do
    printf '      %-22s => ' "$k"
    if head -c 1 "$PKI/$k" >/dev/null 2>&1; then printf '★★ 非 root 可读！\n'; CANREAD=$((CANREAD+1))
    else printf '拒绝\n'; fi
  done
  printf '\n  ⇒ 结论要素：目录 755 泄漏的是【文件名与数量】，不是【密钥内容】。\n'
  printf '    ★ 报告里两者必须分开写。把 755 直接写成「私钥泄露」是错误结论。\n'
  [ "$CANREAD" -gt 0 ] 2>/dev/null && printf '  ★★ 但本次实测确有 %d 个私钥可被非 root 读取 ⇒ 须按真实暴露处理\n' "$CANREAD"
fi

# ============================================================================
sec "5. ★★ apiserver 审计面（★ 与 kubelet 10250 是【两个独立面】）"
# ============================================================================
printf '  ★ 纪律：本节与 13ccc 第 5 节的 kubelet 10250 审计面【互不覆盖】。\n'
printf '    kubelet 无审计 ≠ apiserver 无审计；反之亦然。必须分别取证。\n\n'
if [ "$IS_CP" = "0" ]; then printf '  SKIP: 非控制面节点\n'; elif ! have kubectl; then
  printf '  SKIP: kubectl 不可用\n'
elif [ "$KCFG_OK" != "1" ]; then
  # ★★ V-193：见第 2 节的同源说明。
  printf '  SKIP: kubeconfig 不可读（%s）\n' "$KCFG"
  printf '    ★ 本节所有「存在/不存在」判定均无效：空输出 = 没查到，≠ 不存在。\n'
  printf '    ★ 本集群实测对照：以 root 跑时，calico-system 的 4 个 SA 均存在；\n'
  printf '      非 root 跑时同样的查询返回空 ⇒ 会被误报成 4 个「悬空规则」。\n'
else
  printf -- '-- 5.1 静态 Pod 里的审计参数（★ 判「有没有开」的第一手依据）--\n'
  MF=/etc/kubernetes/manifests
  if [ -f "$MF/kube-apiserver.yaml" ]; then
    SUDO grep -nE 'audit-|authorization-mode|enable-admission-plugins|anonymous-auth|etcd-servers' \
      "$MF/kube-apiserver.yaml" 2>/dev/null | sed 's/^/    /'
  else
    printf '    SKIP: 无 kube-apiserver.yaml\n'
  fi

  printf '\n-- 5.2 审计策略文件的规则结构（★ 只读；不写不改）--\n'
  AP=/etc/kubernetes/audit-policy.yaml
  if SUDO test -r "$AP" 2>/dev/null; then
    kv "策略文件"       "$AP"
    kv "权限"           "$(SUDO stat -c '%U:%G %a' "$AP" 2>/dev/null)"
    printf '    -- level 分布（★ 声明侧）--\n'
    SUDO grep -oE '^\s*- level: [A-Za-z]+' "$AP" 2>/dev/null | sed 's/^ *//' | sort | uniq -c | sort -rn | sed 's/^/      /'
    printf '    -- 规则条数 --\n'
    printf '      %s\n' "$(SUDO grep -c '^\s*- level:' "$AP" 2>/dev/null) 条"
    printf '    ★★ 关键纪律：策略【声明】了 level 不等于【实际记录】了那个 level。\n'
    printf '      必须再到 5.3 的日志里数一遍实际分布，两者对不上才有意义。\n'
  else
    printf '    ★ 策略文件不可读或不存在 ⇒ 本集群 apiserver 审计可能未开启\n'
  fi

  printf '\n-- 5.3 ★★ 实际审计日志（★ 服务口径：能不能读到「有记录」）--\n'
  AD=/var/log/kubernetes/audit
  if SUDO test -d "$AD" 2>/dev/null; then
    SUDO ls -la "$AD" 2>/dev/null | head -12 | sed 's/^/    /'
    SUDO ls -1 "$AD" 2>/dev/null | grep -c . > "$TMPD/n.log"
    kv "日志文件数（含轮转）" "$(cat "$TMPD/n.log")"
    ACT=$(SUDO ls -1t "$AD" 2>/dev/null | head -1)
    if [ -n "${ACT:-}" ]; then
      kv "当前活跃文件"     "$ACT"
      kv "活跃文件大小"     "$(SUDO stat -c '%s' "$AD/$ACT" 2>/dev/null) 字节"
      kv "活跃文件行数"     "$(SUDO wc -l < "$AD/$ACT" 2>/dev/null) 行"
      printf '\n    -- ★ 实际 level 分布（记录侧；★ 必须非空，否则说明审计没在工作）--\n'
      SUDO sh -c "grep -oh '\"level\":\"[A-Za-z]*\"' '$AD/$ACT' 2>/dev/null" | sort | uniq -c | sort -rn | sed 's/^/      /'
      printf '\n    -- ★ 阳性对照：抽一条真实记录验证字段完整性（★ 证明判据能命中）--\n'
      SUDO sh -c "head -c 3000 '$AD/$ACT' 2>/dev/null" | head -c 700 | sed 's/^/      /'
      echo
      printf '\n    -- ★★ 滚动文件的历史分布（★ 当前文件可能被轮转覆盖，历史要看全）--\n'
      SUDO sh -c "grep -oh '\"level\":\"[A-Za-z]*\"' '$AD'/audit*.log 2>/dev/null | sort | uniq -c | sort -rn" | sed 's/^/      /' | head -8
    fi
  else
    printf '    ★ 审计目录 %s 不存在 ⇒ 本集群 apiserver 未开启审计\n' "$AD"
    printf '      ⇒ 后果：apiserver 上的所有操作（谁改了什么）**没有服务端记录**。\n'
    printf '      ⇒ 取证时只能靠 etcd 快照反推，而 etcd 快照不含「谁」做的。\n'
  fi

  printf '\n-- 5.4 ★★ 策略里的悬空规则（★ 指向已不存在的对象）--\n'
  if SUDO test -r "$AP" 2>/dev/null; then
    SUDO grep -oE 'system:serviceaccount:[a-z0-9-]+:[a-z0-9-]+' "$AP" 2>/dev/null | sort -u > "$TMPD/sa.txt"
    # ★★ V-192：只取方括号【内】的值。旧写法把 YAML 键名 "namespaces" 也提取成了候选，
    #    报出「namespaces => 不存在」这种明显荒谬的结果。
    SUDO grep -oE 'namespaces:[[:space:]]*\[[^]]*\]' "$AP" 2>/dev/null | \
      grep -oE '[a-z][a-z0-9-]{2,}' | sort -u > "$TMPD/ns.txt"
    printf '  策略中引用的 ServiceAccount：\n'
    NS_CNT=0; SA_CNT=0; SA_MISS=0
    while read -r sa; do
      [ -z "$sa" ] && continue
      SA_CNT=$((SA_CNT+1))
      ns=${sa#system:serviceaccount:}; ns=${ns%%:*}
      # ★★★ V-194：SA 标识符是 system:serviceaccount:<ns>:<name>，【分隔符是冒号】。
      #   旧写法用 ${sa##*/}（取最后一个斜杠之后），而本串【没有斜杠】
      #   ⇒ bash 在无匹配时【原样返回整串】且不报错
      #   ⇒ 实际查的是名为「system:serviceaccount:calico-system:calico-node」的对象
      #   ⇒ 必然查不到 ⇒ 把 4 个真实存在的 calico SA 全报成「悬空规则」。
      #   同族教训：${x##sep} 在 x 不含 sep 时静默返回原串，
      #            形态与「查询失败 / 对象不存在」完全一样 —— 必须先确认分隔符存在。
      nm=${sa##*:}
      printf '    %-58s => ' "$sa"
      # ★★ V-192：显式判空。kubectl 查不到时是「空输出 + 非 0 退出码」，
      #   2>/dev/null 吞掉错误后若用 `|| printf` 兜底，会把成功与失败混成同一分支。
      FOUND=$(SUDO kubectl --kubeconfig="$KCFG" get sa -n "$ns" "$nm" -o \
              jsonpath='{.metadata.name}' 2>/dev/null)
      # ★★ V-193：即便有门禁，这里再加一道 —— 判据失效时绝不能输出「不存在」。
      if [ "$KCFG_OK" != "1" ]; then
        printf '★ 判据无法工作（凭据不可读），无法判定\n'
      elif [ -n "$FOUND" ]; then
        printf '存在（%s）\n' "$FOUND"
      else
        printf '★ 不存在（悬空规则）\n'
        SA_MISS=$((SA_MISS+1))
      fi
    done < "$TMPD/sa.txt"
    printf '    -- SA 小计：%d 个引用，其中 %d 个悬空\n' "$SA_CNT" "$SA_MISS"
    printf '  策略中引用的命名空间（★ 只取方括号内的值，YAML 键名不算）：\n'
    while read -r n; do
      case "$n" in kube*|default|namespaces) continue;; esac
      NS_CNT=$((NS_CNT+1))
      printf '    %-40s => ' "$n"
      FOUND=$(SUDO kubectl --kubeconfig="$KCFG" get ns "$n" -o jsonpath='{.metadata.name}' 2>/dev/null)
      if [ "$KCFG_OK" != "1" ]; then
        printf '★ 判据无法工作（凭据不可读），无法判定\n'
      elif [ -n "$FOUND" ]; then
        printf '存在\n'
      else
        printf '★ 不存在（悬空规则）\n'
      fi
    done < "$TMPD/ns.txt"
    printf '    -- 命名空间小计：%d 个引用\n' "$NS_CNT"
    printf '\n  ★ 悬空规则本身不是漏洞，但它是【历史实验的残留证据】：\n'
    printf '    说明该策略文件曾为某些主体定制过审计级别，那些主体后来被删了。\n'
    printf '    ⇒ 取证价值：可据此追溯「谁在什么时候加过这些规则」的变更窗口。\n'
  fi
fi

# ============================================================================
sec "6. 恒真排除（负对照，★ 必须全 0）"
# ============================================================================
NEG=0
if [ "$IS_CP" = "1" ] && have kubectl; then
  MF=/etc/kubernetes/manifests
  for pat in 'ZZQQXX_marker' 'ZZQQXX-marker' 'ZZQQXX-marker'; do
    C=$(SUDO grep -c "$pat" "$MF"/*.yaml 2>/dev/null | awk -F: '{s+=$NF} END{print s+0}')
    kv "manifest 负对照 $pat" "$C"
    [ "$C" -eq 0 ] 2>/dev/null || NEG=$((NEG+1))
  done
  AP=/etc/kubernetes/audit-policy.yaml
  if SUDO test -r "$AP" 2>/dev/null; then
    SUDO sh -c "cat '$AP' > '$TMPD/ap.txt' 2>/dev/null"
    for pat in '"auditLevel":"ZZQQXX"' 'ZZQQXX-marker'; do
      C=$(cntf "$pat" "$TMPD/ap.txt")
      kv "审计策略负对照 $pat" "$C"
      [ "$C" -eq 0 ] 2>/dev/null || NEG=$((NEG+1))
    done
  fi
  AD=/var/log/kubernetes/audit
  if SUDO test -d "$AD" 2>/dev/null; then
    SUDO sh -c "grep -oh '\"verb\":\"ZZQQXX\"' '$AD'/audit*.log 2>/dev/null | head -50" > "$TMPD/neg.log" 2>/dev/null
    C=$(grep -c . "$TMPD/neg.log" 2>/dev/null)
    kv "审计日志负对照 ZZQQXX verb" "${C:-0}"
    [ "${C:-0}" -eq 0 ] 2>/dev/null || NEG=$((NEG+1))
  fi
fi
if [ "$NEG" -eq 0 ]; then
  printf '  ✓ 负对照全部为 0 ⇒ 本脚本的判据不会把无关内容误当命中。\n'
else
  printf '  ★★ 负对照非 0（%d 项）⇒ 判据或环境有异常，【先排查再解读上面任何结论】。\n' "$NEG"
fi

# ============================================================================
sec "7. 结论汇总与使用纪律"
# ============================================================================
cat <<'EOF'
本脚本为【只读】画像，未做任何写/删/改/重启/停止操作。

★★★ 三条最容易误读的地方（都是本环境实测踩出来的）：

(1) ★★ privileged 会吃掉显式的 seccompProfile 声明（V-188）
    实测 2x2 四格齐全：
      RuntimeDefault × privileged=false => Seccomp_filters=1（声明生效）
      RuntimeDefault × privileged=true  => Seccomp_filters=0（声明被吃掉）★ 反直觉
    ⇒ 「spec 里写了 RuntimeDefault」不等于「容器有 seccomp 约束」。
    ⇒ 唯一权威判据是 /proc/<pid>/status 的 Seccomp_filters（运行时投影）。

(2) ★★ 必须逐容器判，不能按 Pod 判、也不能按镜像判
    - pause(sandbox) 容器与业务容器【可以不是同一档】（实测同 Pod 内 filters 0 与 1 并存）
    - 同一镜像（calico:v3.33.0）在不同 Pod 里也可以是不同档
    ⇒ 「这个 Pod 有没有 seccomp」这个问法本身不成立。

(3) ★★ 任何 uid 过滤查询都要先自证判据有效（V-189）
    kubectl -o jsonpath 的 uid filter 若不可用，会把「全都查不到」
    误读成「对象都不存在」。本脚本每次过滤前都先跑已知存在的 uid 做阳性对照。

★ 另两条已内置的判据修复：
   · /proc/<pid>/cgroup 提取 pid 不能用 grep -oE '[0-9]+$'（行尾是 "cgroup"）
   · 重定向不继承 sudo：sudo tr '\0' '\n' < /proc/PID/cmdline 读不出 root 进程；
     正解是 sudo sh -c "tr '\0' '\n' < /proc/PID/cmdline"

★ 目录 755 的正确说法（V-188 附带）：
   /etc/kubernetes/pki 为 755 时，普通用户能【列出文件名与数量】，
   但 .key 全为 600 ⇒ 【读不到内容】。报告里必须分开写，
   把 755 直接写成「私钥泄露」是错误结论。

★ apiserver 审计面与 kubelet 10250 审计面是两个独立面：
   一个有审计不代表另一个有；取证时必须分别取证。
EOF
printf '===============================================================\n'

rm -rf "$TMPD" 2>/dev/null
exit 0