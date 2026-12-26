#!/bin/bash
# K8s NetworkPolicy「是否真的落到内核」只读核查（Calico iptables 数据面）
#
# 用法：
#   ./ir_k8s_netpolicy_kernel_check.sh                 # 列出本节点全部策略链
#   ./ir_k8s_netpolicy_kernel_check.sh <namespace>     # 只看某 ns
#   ./ir_k8s_netpolicy_kernel_check.sh <namespace> <policy>
#
# 判据：Calico 会把每条 NetworkPolicy 物化成一条带名字的 iptables 链：
#         cali-pi-knp/<namespace>/<policy>
#       命中 ⇒ 该策略已落到内核；只有 API 对象而没有这条链 ⇒ 策略没生效。
#
# ★ 纯只读：不做任何 iptables / kubectl 写操作。
# ★ 需要 root（读 iptables）。退出码：0=全部在核内 1=有策略未落核 2=判据无法工作（非 Calico/无 iptables）
set -u

NS="${1:-}"
POL="${2:-}"

if ! command -v iptables-save >/dev/null 2>&1; then
  echo "[EXIT 2] iptables-save 不可用 —— 本节点可能不是 Calico iptables 数据面（eBPF 模式无链可查）"
  exit 2
fi

PREFIX="cali-pi-knp"
if [ -n "$NS" ] && [ -n "$POL" ]; then
  PAT="$PREFIX/$NS/$POL"
elif [ -n "$NS" ]; then
  PAT="$PREFIX/$NS/"
else
  PAT="$PREFIX/"
fi

TOTAL=$(iptables-save 2>/dev/null | grep -c "$PREFIX/" || true)
if [ "$TOTAL" -eq 0 ]; then
  echo "[提示] 本节点上找不到任何 $PREFIX/* 链"
  echo "       可能：① 本节点无 NetworkPolicy ② 数据面是 eBPF（无 iptables 链）③ 非 Calico"
  echo "[EXIT 2] 判据不成立（不是 Calico iptables 数据面）"
  exit 2
fi

echo "=== 核内策略链（$PAT）==="
iptables-save 2>/dev/null | grep -E "^:${PAT}" | sed 's/ - \[0:0\]$//'
echo

echo "=== 这些链的包/字节计数（累计值，重载策略即清零）==="
iptables-save -c 2>/dev/null | grep -E "^-A ${PAT}" | head -40
echo

echo "=== 跳转到策略链的规则（证明有流量入口）==="
iptables-save 2>/dev/null | grep -E -- "-j ${PAT}" | head -10
echo

# 与 API 侧声明做对照（若本机有 kubectl）
if command -v kubectl >/dev/null 2>&1; then
  echo "=== API 侧声明的策略 ==="
  if [ -n "$NS" ]; then
    kubectl get networkpolicy -n "$NS" -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,PODSEL:.spec.podSelector.matchLabels' 2>/dev/null
  else
    kubectl get networkpolicy -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name' 2>/dev/null
  fi
  echo

  MISSING=0
  if [ -n "$NS" ] && [ -n "$POL" ]; then
    LIST="$NS/$POL"
  elif [ -n "$NS" ]; then
    LIST=$(kubectl get networkpolicy -n "$NS" -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null)
  else
    LIST=$(kubectl get networkpolicy -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null)
  fi

  echo "=== 声明 vs 内核 对照 ==="
  while IFS= read -r item; do
    [ -z "$item" ] && continue
    if iptables-save 2>/dev/null | grep -q "^:${PREFIX}/${item} "; then
      echo "  [OK ] $item"
    else
      echo "  [MISS] $item  ← API 有声明，内核无链 ⇒ 该策略在本节点未生效"
      MISSING=$((MISSING+1))
    fi
  done <<< "$LIST"

  if [ "$MISSING" -gt 0 ]; then
    echo
    echo "[EXIT 1] $MISSING 条策略未落到内核 —— 查 calico-node 是否 Ready / felix 是否报错"
    exit 1
  fi
fi

echo
echo "[EXIT 0] 核内策略链与 API 声明一致"
exit 0
