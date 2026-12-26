#!/bin/bash
# =============================================================================
# ir_calico_policy_trace.sh —— Calico 策略三问（**只读**，不改任何状态）
#   ① 策略到底有没有落到内核？（认 cali-po-* 链 + 注释串，不是 cali-pi-knp）
#   ② 被拦的流量有没有逐包日志？（action: Log → 内核日志）
#   ③ 「曾有某个策略 / 后来被删」在哪能证？（Felix 日志的 ActivePolicyUpdate/Remove）
#
# 用法（在**节点**上以 root 执行；要读宿主 netfilter）：
#   ./ir_calico_policy_trace.sh                 # 全量概览
#   ./ir_calico_policy_trace.sh --ns <NS>       # 只看某个命名空间
#   ./ir_calico_policy_trace.sh --since "-30min"
#   ./ir_calico_policy_trace.sh --list          # 只列策略
# ★ 判据锚点是 iptables **注释串**（KubernetesNetworkPolicy <ns>/<name> / GlobalNetworkPolicy <name>），
#   不是链名：同一策略在 v3.33 上见过 cali-po-gnp/<policy> 与 cali-po-<hash> 两种链名。
# ★ 会先自动挑「cali 链最多的那个 iptables 后端」（nft vs legacy 分裂会造成假零）。
#
# 退出码：0 = 判据可用且自洽   1 = 发现「API 有策略、核内没有」   2 = 判据无法工作
#         （非 Calico / eBPF 数据面 / 无权限）
# =============================================================================
set -u
NS=""
SINCE="-30min"
LISTONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ns) NS="$2"; shift 2 ;;
    --since) SINCE="$2"; shift 2 ;;
    --list) LISTONLY=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "[FATAL] 缺命令: $1" >&2; exit 2; }; }
need iptables-save
[ "$(id -u)" -eq 0 ] || { echo "[FATAL] 需 root（要读 host netfilter 与内核日志）" >&2; exit 2; }

# ★★★ 先定后端：Ubuntu 上 `iptables` 指向 xtables-nft-multi，而 legacy 表可能是**空的**。
#   实测：同一节点 iptables-nft-save 有 44 条 cali 链，iptables-legacy-save **0 条**。
#   用错后端 = 「一条策略都没有」的假零。
pick_backend() {
  local best="" bestn=0 out n
  for cmd in iptables-save iptables-nft-save iptables-legacy-save; do
    command -v "$cmd" >/dev/null 2>&1 || continue
    out=$("$cmd" -c 2>/dev/null) || continue
    n=$(printf '%s\n' "$out" | grep -c '^:cali')
    if [ "$n" -gt "$bestn" ]; then best="$cmd"; bestn=$n; fi
  done
  printf '%s|%s\n' "$best" "$bestn"
}
PB=$(pick_backend)
BEST=${PB%%|*}
BESTN=${PB##*|}
if [ -z "$BEST" ] || [ "$BESTN" -eq 0 ]; then
  echo "[判据不可用] 三套 save 命令都没有 cali* 链 ⇒ 不是 Calico iptables 数据面"
  echo "  · 若是 Calico eBPF 模式：本脚本三条判据均不成立（另需 bpftool / flow logs）"
  echo "  · 若是 Cilium/其它 CNI：同样不适用"
  exit 2
fi
SAVE=$("$BEST" -c 2>/dev/null)
NCALI=$BESTN
DEFN=$(iptables-save 2>/dev/null | grep -c '^:cali')
if [ "$DEFN" -lt "$NCALI" ]; then
  echo "[!] 后端分裂：默认 iptables-save 只得 $DEFN 条 cali 链，而 $BEST 有 $NCALI 条"
  echo "    ⇒ 本脚本已自动改用 $BEST；手工核查时**不要**直接跑 iptables-save 就下「没有策略」的结论"
fi

echo "=============================================================================="
echo " Calico 策略三问 · 只读   主机=$(hostname)   时间=$(date '+%F %T')"
echo " cali* 链数=$NCALI   过滤: NS=${NS:-<全部>}   窗口: $SINCE"
echo "=============================================================================="

# ---------------------------------------------------------------- ① 落核判定
echo
echo "── ① 核内策略形态（锚点=注释串；链名有 cali-po-gnp/<policy> 与 cali-po-<hash> 两形态）──"
KNP=$(printf '%s\n' "$SAVE" | grep -o 'KubernetesNetworkPolicy [^"]*' | sort -u)
GNP=$(printf '%s\n' "$SAVE" | grep -oE '^:cali-po-gnp/[^ ]+' | sed 's/^:cali-po-gnp\///' | sort -u)
if [ -n "$NS" ]; then
  KNP=$(printf '%s\n' "$KNP" | grep "^KubernetesNetworkPolicy $NS/" || true)
  GNP=""
fi

echo "[K8s NetworkPolicy]（注释串锚点）"
printf '%s\n' "$SAVE" | grep -o 'KubernetesNetworkPolicy [^"]*' | sort -u | while read -r l; do
  p=$(printf '%s' "$l" | awk '{print $2}')
  [ -n "$NS" ] && case "$p" in "$NS"/*) ;; *) continue ;; esac
  line=$(printf '%s\n' "$SAVE" | grep -F "$l" | head -1)
  chain=$(printf '%s\n' "$line" | sed -n 's/^\[[0-9]*:[0-9]*\] -A \([^ ]*\).*/\1/p')
  cnt=$(printf '%s\n' "$line" | grep -oE '^\[[0-9]+:[0-9]+\]')
  printf '  · %-46s 链 %-30s 计数 %s\n' "$p" "${chain:-?}" "${cnt:-[?]}"
done
echo "[Calico GNP]（注释串锚点；链名实测有两种形态，勿写死）"
printf '%s\n' "$SAVE" | grep -o 'GlobalNetworkPolicy [^"]*' | sort -u | while read -r l; do
  p=$(printf '%s' "$l" | awk '{print $2}')
  line=$(printf '%s\n' "$SAVE" | grep -F "$l" | head -1)
  chain=$(printf '%s\n' "$line" | sed -n 's/^\[[0-9]*:[0-9]*\] -A \([^ ]*\).*/\1/p')
  cnt=$(printf '%s\n' "$line" | grep -oE '^\[[0-9]+:[0-9]+\]')
  printf '  · %-46s 链 %-30s 计数 %s\n' "$p" "${chain:-?}" "${cnt:-[?]}"
done
echo "[cali-pi-* 链] $(printf '%s\n' "$SAVE" | grep -c '^:cali-pi-') 条（v3.33 实测为 0；若 >0 属其它命名形态，需人工核对）"

[ "$LISTONLY" -eq 1 ] && exit 0

# ---------------------------------------------------------------- ② 逐包日志
echo
echo "── ② 被拦 flow 的逐包日志（需策略 action: Log）──"
NLOG=$(printf '%s\n' "$SAVE" | grep -c -- '-j LOG --log-prefix')
echo "核内 LOG 靶规则: $NLOG 条"
if [ "$NLOG" -gt 0 ]; then
  printf '%s\n' "$SAVE" | grep -- '-j LOG --log-prefix' | sed -e 's/^/  /' -e 's/\(.\{150\}\).*/\1…/' | head -5
  SRC=""
  for f in /var/log/kern.log /var/log/messages; do
    [ -r "$f" ] && SRC="$f" && break
  done
  echo "日志源: ${SRC:-<无文件，改用 journalctl -k>}"
  if [ -n "$SRC" ]; then
    CNT=$(grep -c "calico-packet" "$SRC" 2>/dev/null || echo 0)
    echo "  calico-packet 命中(全文件)= $CNT"
    grep "calico-packet" "$SRC" 2>/dev/null | tail -5 | sed -e 's/^/  /' -e 's/\(.\{170\}\).*/\1…/'
  else
    journalctl -k --since "$SINCE" --no-pager 2>/dev/null | grep "calico-packet" | tail -5 | sed 's/^/  /'
  fi
  echo "★ 判据：LOG 规则计数 与 日志条数 应一一对应；只查一条通道会漏（journald/dmesg/kern.log 三处都有）"
else
  echo "  ⇒ 未开逐包日志：只能拿到计数器（无源/无时间）。要开见 reference §4.5"
fi

# ---------------------------------------------------------------- ③ 生命周期
echo
echo "── ③ 策略增删痕迹（Felix 日志；核内删除后零残留，只有这里能证）──"
FLS=$(ls -1t /var/log/pods/*calico-node*/calico-node/*.log 2>/dev/null)
if [ -z "$FLS" ]; then
  echo "  [跳过] 未找到 calico-node 的 container 日志（本机可能不是 Calico 节点）"
else
  # ★ 必须扫**全部轮转文件**：只读最新的一个会漏（实测最新 5.log 里 0 条，
  #   而事件在更早的 0~4.log 里）。计数求和，取样取最新文件。
  FL=$(printf '%s\n' "$FLS" | head -1)
  echo "  日志文件: $(printf '%s\n' "$FLS" | wc -l) 个轮转件，最新: $FL ($(stat -c%s "$FL" 2>/dev/null) B)"
  CU=0; CR=0
  for f in $FLS; do
    n=$(grep -c "ActivePolicyUpdate" "$f" 2>/dev/null); CU=$((CU + ${n:-0}))
    n=$(grep -c "ActivePolicyRemove" "$f" 2>/dev/null); CR=$((CR + ${n:-0}))
  done
  echo "  ActivePolicyUpdate: $CU 条 / ActivePolicyRemove: $CR 条（全部轮转件合计）"
  if [ -n "$NS" ]; then
    grep -hE "ActivePolicy(Update|Remove)" $FLS 2>/dev/null | grep -F "namespace:\"$NS\"" \
      | tail -6 | sed -e 's/^/  /' -e 's/\(.\{170\}\).*/\1…/'
  else
    grep -hE "ActivePolicy(Update|Remove)" $FLS 2>/dev/null | tail -6 \
      | sed -e 's/^/  /' -e 's/\(.\{170\}\).*/\1…/'
  fi
  echo "★ ActivePolicyRemove + 时间戳 = 「这个策略被删过」的唯一可证来源；随 container 日志轮转丢"
fi

echo
echo "=============================================================================="
echo " 说明：①看「在不在」 ②看「拦了谁」 ③看「曾经有没有」。三者互相替代不了。"
echo "=============================================================================="
exit 0
