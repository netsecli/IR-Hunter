#!/bin/bash
# ir-audit-apply.sh — 安装并加载应急基线 audit 规则（幂等）
# 用法：bash ir-audit-apply.sh [--rules <file>] [--dry-run] [--revert]
#
# ★ 为什么要在加载前剪枝：
#   audit 3.0 的 augenrules 遇到**一条**指向不存在路径的 -w 规则会**在该行中止**，
#   后面所有规则静默丢失（实测：41 条只生效 24 条，日志只有一句 "error in line 31"）。
#   ⇒ 先剔除不存在路径 + 打印被剔项，再加载，最后按 key 回读，缺哪个键就是没生效。
set -u

RULES_SRC="${RULES_SRC:-/tmp/ir-audit.rules}"
DEST=/etc/audit/rules.d/ir-audit.rules
TS=$(date +%Y%m%d_%H%M%S)
MODE="apply"
DROPPED=0
RESET="1"

while [ $# -gt 0 ]; do
  case "$1" in
    --rules) RULES_SRC="$2"; shift 2;;
    --dry-run) MODE="dry"; shift;;
    --revert) MODE="revert"; shift;;
    --append) RESET="0"; shift;;
    *) echo "未知参数：$1"; exit 2;;
  esac
done

echo "=== 0. 环境 ==="
. /etc/os-release 2>/dev/null || true
echo "  OS=${PRETTY_NAME:-unknown}"
echo "  auditd=$(systemctl is-active auditd 2>&1)  auditctl=$(command -v auditctl || echo 无)  audit=$(auditctl -v 2>&1 | head -1)"
auditctl -s 2>/dev/null | grep -E "^(enabled|failure|backlog_limit|rate_limit|lost)" | awk '{printf "  %s\n", $0}'

if [ "$MODE" = "revert" ]; then
  echo "=== 回退 ==="
  if [ -f "$DEST" ]; then
    mv "$DEST" "$DEST.removed.$TS"; echo "  已移除 $DEST -> .removed.$TS"
  else
    echo "  没有 $DEST，无需回退"
  fi
  augenrules --load >/dev/null 2>&1 || true
  sleep 1
  echo "  重新加载后规则数 = $(auditctl -l 2>/dev/null | wc -l)"
  exit 0
fi

[ -f "$RULES_SRC" ] || { echo "规则文件不存在：$RULES_SRC"; exit 2; }

echo "=== 1. 剪枝（剔除不存在路径的 -w 规则）==="
PRUNED=/tmp/ir-audit.pruned.rules
: > "$PRUNED"
while IFS= read -r line; do
  case "$line" in
    ''|\#*) printf '%s\n' "$line" >> "$PRUNED"; continue;;
  esac
  if printf '%s' "$line" | grep -q '^[[:space:]]*-w[[:space:]]'; then
    p=$(printf '%s' "$line" | awk '{print $2}' | sed 's:/$::')
    if [ -e "$p" ]; then
      printf '%s\n' "$line" >> "$PRUNED"
    else
      echo "  DROP  路径不存在：$p"
      DROPPED=$((DROPPED+1))
    fi
  else
    printf '%s\n' "$line" >> "$PRUNED"
  fi
done < "$RULES_SRC"
KEPT=$(grep -c '^[^#]' "$PRUNED")
echo "  源 $(grep -c '^[^#]' "$RULES_SRC") 条 → 保留 $KEPT 条 · 剔除 $DROPPED 条"

if [ "$MODE" = "dry" ]; then
  echo "  干跑：不安装"
  echo "  --- 剪枝后的 -w 规则 ---"
  grep '^-w' "$PRUNED" | sed 's/^/    /'
  exit 0
fi

echo "=== 2. 备份现有规则 ==="
mkdir -p /root/ir_audit_backup_$TS
cp -a /etc/audit/rules.d/. /root/ir_audit_backup_$TS/ 2>/dev/null
echo "  备份到 /root/ir_audit_backup_$TS（$(ls -1 /root/ir_audit_backup_$TS | wc -l) 个文件）"

echo "=== 2.5 处理规则文件冲突 ==="
# ★ 实测根因：rules.d 里若还有别的 .rules（如自带的 audit.rules），augenrules 会**拼接**两份，
#   同一条 -w 出现两次 ⇒ 第二条 "Rule exists" ⇒ 加载在该行**中断**，后面的规则全丢。
for f in /etc/audit/rules.d/*.rules; do
  [ -e "$f" ] || continue
  b=$(basename "$f")
  [ "$b" = "ir-audit.rules" ] && continue
  if [ "${REPLACE:-1}" = "1" ]; then
    mv "$f" "/root/ir_audit_backup_$TS/$b.moved"
    echo "  移开冲突文件：$b -> 备份目录/$b.moved"
  else
    echo "  保留冲突文件：$b（--keep-others；加载可能因 Rule exists 中断）"
  fi
done

echo "=== 3. 安装 ==="
install -m 0640 -o root -g root "$PRUNED" "$DEST"
echo "  已写入 $DEST"

echo "=== 4. 加载 ==="
# ★ 不清空就重装 ⇒ augenrules 在第一条已存在的规则处报 "Rule exists" 并中断（实测只加载 24/41）
#   默认先 -D；--append 保留已有运行时规则（不可靠，仅排障用）
if [ "$RESET" = "1" ]; then
  auditctl -D 2>&1 | head -2
  echo "  已清空运行时规则（auditctl -D）"
fi
if command -v augenrules >/dev/null 2>&1; then
  augenrules --load 2>&1 | grep -iE "error|fail" | head -5
else
  auditctl -R "$DEST" 2>&1 | head -5
fi
systemctl restart auditd 2>/dev/null
sleep 1

echo "=== 5. 回读（按 key）==="
N=$(auditctl -l 2>/dev/null | wc -l)
echo "  已加载规则数 = $N（源保留 $KEPT）"
auditctl -s 2>/dev/null | grep -E "^(enabled|failure|backlog_limit|lost)" | awk '{printf "  %s\n", $0}'
echo "  各 key 的规则数："
for k in ir_exec ir_exec_tmp ir_exec_interp ir_persist ir_module ir_time ir_audit_tamper ir_keyring; do
  c=$(auditctl -l 2>/dev/null | grep -cE "(-k $k([^a-z_]|$)|-F key=$k([^a-z_]|$))")
  printf "    %-16s %s\n" "$k" "$c"
  [ "$c" -eq 0 ] && echo "      ✗ 该 key 无规则 —— 对应判据不可用"
done

# 差额自检：加载数应等于「保留的 syscall+watch 规则数」
EXPECT=$(grep -cE '^(-w|-a) ' "$PRUNED")
echo "  期望（-w + -a 行）= $EXPECT · 实际 = $N"
if [ "$N" -lt "$EXPECT" ]; then
  echo "  ✗ 少了 $((EXPECT-N)) 条，查 journalctl -u auditd 的 'error in line'"
  exit 1
fi
echo "=== 完成：$N 条，剔除 $DROPPED 条 ==="
