#!/bin/bash
# ============================================================================
# 07-kysec-log.sh —— 麒麟 kysec 拒绝日志采集与 IOC 提取
#
# 【为什么单列一个采集面】
#   实测确认（2026-09-13，麒麟 V10 SP3）：kysec 的**脚本类拒绝只进
#   /var/log/kysec.log**，在 /var/log/audit/audit.log 里一条都没有
#   （audit 侧只有 ELF 执行的 KYSEC_AVC）。而 kysec.log 记录的恰恰是
#   取证最想要的东西：
#     - 被拒绝的**文件完整路径**（攻击者落地但未获信任的可执行体）
#     - 触发进程的 pid / comm / tid 与时间戳
#     - ★ 内联命令全文（`bash -c '...'` 里的整段 payload）—— audit 侧没有
#   属于典型的高价值 IOC 源，故纳入 ir-kit 采集清单。
#
# 【★ 边界（必须写进报告，别把"空"读成"没事"）】
#   fpro(文件保护) / ppro(进程保护) / kmod(模块防卸载) 三类拒绝**零日志**，
#   只能靠配置基线比对发现。因此：
#       "kysec.log 里没有拒绝记录" ≠ "kysec 没有拦过任何东西"
#
# ★★ v15 实测补充（2026-09-18 麒麟 V10 SP3）：两侧分工与直觉【恰好相反】，缺任一侧都会漏 ——
#     · ELF「执行」被 exectl 拦下（rc=126「权限不够」）时：
#         audit.log 有 `type=KYSEC_AVC ... denied { execute } ... res=warn`（含 exe/comm/pid）
#         /var/log/kysec.log 里【一条都没有】
#     · 脚本类拒绝（whlist 查询失败 / 内联命令被拒）时：
#         只进 /var/log/kysec.log，audit 侧没有
#     ⇒ 只查 kysec.log 会漏掉全部"执行被拦"事件；只查 audit.log 会漏掉全部"脚本被拦"事件。
#
# 【用法】./07-kysec-log.sh [输出目录]
#   默认 /var/tmp/ir-kysec-<UTC时间戳>
# ============================================================================
set -o pipefail
export LC_ALL=C

OUT="${1:-/var/tmp/ir-kysec-$(date -u +%Y%m%dT%H%M%SZ)}"
META="$OUT/kysec-00-meta.txt"
IOC="$OUT/kysec-ioc.txt"
TSV="$OUT/kysec-ioc.tsv"
RAW="$OUT/raw"

mkdir -p "$RAW" || exit 1

{
  echo "==================================================================="
  echo " kysec 日志采集与 IOC 提取 (07-kysec-log)"
  echo "==================================================================="
  echo "采集开始(UTC) : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "主机          : $(hostname 2>/dev/null)"
  echo "内核          : $(uname -r)"
  echo "输出目录      : $OUT"
  echo "脚本 SHA256   : $(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
  echo "kysec 状态    : $(/usr/sbin/getstatus 2>/dev/null | awk -F': *' '/[Kk]y[Ss]ec status/{print $2; exit}' || echo n/a)"
  echo "==================================================================="
} > "$META" 2>&1

echo "采集到: $OUT"
echo
echo "── 1. 定位日志文件 ──"

FOUND=0
for f in /var/log/kysec.log /var/log/kysec.log.1 /var/log/kysec.log.2 \
         /var/log/kysec/kysec.log /var/log/security/kysec.log; do
  [ -e "$f" ] || continue
  FOUND=$((FOUND+1))
  sz=$(stat -c %s "$f" 2>/dev/null)
  mt=$(stat -c %y "$f" 2>/dev/null | cut -d. -f1)
  printf '  %-36s %10s 字节  mtime=%s\n' "$f" "$sz" "$mt"
  cp -a "$f" "$RAW/$(basename "$f")" 2>/dev/null
  echo "  $f  size=$sz  mtime=$mt  sha256=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')" >> "$META"
done
# 压缩轮转
for f in /var/log/kysec.log.*.gz; do
  [ -e "$f" ] || continue
  FOUND=$((FOUND+1))
  printf '  %-36s (gzip 轮转)\n' "$f"
  zcat "$f" > "$RAW/$(basename "$f" .gz)" 2>/dev/null
  echo "  $f  (gz) sha256=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')" >> "$META"
done

if [ "$FOUND" -eq 0 ]; then
  echo "  ⚠ 未发现任何 kysec 日志文件。"
  echo "    可能原因：非麒麟平台 / kysec 套件未安装 / 日志被清理。"
  echo "    （注意：kysec 未激活时通常也没有拒绝记录，属正常）"
  echo "  ⚠ 未发现 kysec 日志文件（FOUND=0）" >> "$META"
  exit 0
fi
echo

echo "── 2. 解析记录并提取 IOC ──"

# kysec.log 的 message 可能跨多行（内联命令全文）——
# 以 type= 为记录起止，把续行合并回同一逻辑记录
awk '
/^type=/ { if (p != "") print p; p = $0; next }
/^[[:space:]]*$/ { next }
{ if (p != "") p = p " \\n " $0 }
END { if (p != "") print p }
' "$RAW"/*.log* > "$RAW/records-merged.txt" 2>/dev/null

TOTAL_REC=$(wc -l < "$RAW/records-merged.txt")
echo "  逻辑记录数: $TOTAL_REC"

{
  echo "==================================================================="
  echo " kysec IOC 清单  ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "==================================================================="
  echo
  echo "字段: 时间 | pid | comm | 类型 | 对象"
  echo
} > "$IOC"

printf 'time\tpid\tcomm\tkind\tobject\n' > "$TSV"

DENY_PATH=0; DENY_CMD=0; WHLIST=0; STATUS=0; OTHER=0

while IFS= read -r line; do
  [ -z "$line" ] && continue
  t=$(printf '%s' "$line"    | sed -n 's/.*time="\([^"]*\)".*/\1/p')
  pid=$(printf '%s' "$line"  | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')
  comm=$(printf '%s' "$line" | sed -n 's/.*comm="\([^"]*\)".*/\1/p')
  msg=$(printf '%s' "$line"  | sed -n 's/.*message="\(.*\)".*/\1/p')
  [ -z "$msg" ] && continue

  case "$msg" in
    *": Permission denied by kysec!")
      obj="${msg%: Permission denied by kysec!}"
      kind="DENY_PATH"; DENY_PATH=$((DENY_PATH+1)) ;;
    *": kysec whlist get status by path is failed!")
      obj="${msg%: kysec whlist get status by path is failed!}"
      kind="WHLIST_FAIL"; WHLIST=$((WHLIST+1)) ;;
    "Permission denied by kysec: "*)
      obj="${msg#Permission denied by kysec: }"
      kind="DENY_CMD"; DENY_CMD=$((DENY_CMD+1)) ;;
    "set kysec status to "*)
      obj="${msg#set kysec status to }"
      kind="STATUS_CHANGE"; STATUS=$((STATUS+1)) ;;
    *"Permission denied"*)
      obj="$msg"; kind="DENY_OTHER"; OTHER=$((OTHER+1)) ;;
    *)
      continue ;;
  esac

  obj_oneline=$(printf '%s' "$obj" | tr '\n' ' ' | tr -s ' ' | sed 's/\\n/ /g' | cut -c1-300)
  printf '  %s | pid=%-7s | %-28s | %-13s | %s\n' \
    "${t:-?}" "${pid:-?}" "$(printf '%s' "${comm:-?}" | cut -c1-28)" "$kind" "$obj_oneline" >> "$IOC"
  printf '%s\t%s\t%s\t%s\t%s\n' "${t:-?}" "${pid:-?}" "${comm:-?}" "$kind" "$obj_oneline" >> "$TSV"
done < "$RAW/records-merged.txt"

echo
echo "── 3. IOC 统计 ──"
{
  echo
  echo "==================================================================="
  echo " 统计"
  echo "==================================================================="
  printf '  被拒文件路径 (DENY_PATH)   : %s\n' "$DENY_PATH"
  printf '  被拒命令全文 (DENY_CMD)    : %s\n' "$DENY_CMD"
  printf '  白名单查询失败 (WHLIST_FAIL): %s\n' "$WHLIST"
  printf '  kysec 状态变更 (STATUS)     : %s\n' "$STATUS"
  printf '  其他拒绝 (DENY_OTHER)       : %s\n' "$OTHER"
} | tee -a "$IOC" | tee -a "$META"

if [ $((DENY_PATH+DENY_CMD+WHLIST)) -eq 0 ]; then
  echo
  echo "  ⚠ 未提取到任何「被拒绝」类 IOC。"
  echo "    这不等于「kysec 没拦过」——见下方边界说明。"
fi

# ---------------------------------------------------------------- 交叉核对
{
  echo
  echo "==================================================================="
  echo " 交叉核对：audit.log 里的 KYSEC_AVC"
  echo "==================================================================="
} | tee -a "$IOC"
AVAIL=0
for al in /var/log/audit/audit.log; do
  [ -r "$al" ] || continue
  AVAIL=1
  n=$(grep -ac 'KYSEC_AVC' "$al" 2>/dev/null)
  printf '  %s : KYSEC_AVC %s 条\n' "$al" "$n" | tee -a "$IOC"
  printf '  %s KYSEC_AVC=%s\n' "$al" "$n" >> "$META"
done
[ "$AVAIL" -eq 0 ] && echo "  (audit.log 不可读)" | tee -a "$IOC"

cat <<'EOT' | tee -a "$IOC"
  ── 判读要点 ──
  * audit.log 里的 KYSEC_AVC 只覆盖 ELF「执行」拒绝；
    脚本类拒绝（bash/sh 解释执行）在 audit.log 里**没有**，只在本清单。
  * 两侧都要看：audit 侧看执行被拦，kysec.log 侧看脚本与被拒路径。
EOT

# ---------------------------------------------------------------- 边界声明
cat <<'EOT' | tee -a "$IOC" | tee -a "$META"

===================================================================
 ★ 已知留痕盲区（写报告时必须带上）
===================================================================
 kysec 的 fpro(文件保护) / ppro(进程保护) / kmod(模块防卸载)
 三类拒绝 **零日志** —— 本清单、audit.log 里都不会有记录。
 只能通过"配置基线比对"发现（如 getfattr 查 fpro 标签、
 lsmod 查 kmod 防卸载项）。
 ⇒ 因此："kysec.log 无拒绝记录" ≠ "kysec 没有拦过任何东西"。
EOT

# ---------------------------------------------------------------- 清单
( cd "$OUT" && find . -type f ! -name '.*' -exec sha256sum {} \; 2>/dev/null | LC_ALL=C sort -k2 > manifest.sha256 )

echo
echo "==================================================================="
echo " 完成。输出目录: $OUT"
echo "★ 交付前必跑（全场景通用）：python3 scripts/delivery_gate.py <现场证据目录>"
echo "  → 内部真调 report_gate.py 并写 gate_result.json；退 0 才允许交付。"
echo "  → 缺攻击链图先跑：python3 scripts/attack_path_diagram.py spec.json --out <报告同名>.svg"
echo "   $IOC      IOC 清单（人读）"
echo "   $TSV      IOC 清单（表格，可导入）"
echo "   $RAW/     原始日志副本（含轮转）"
echo "   manifest.sha256  证据清单"
echo "==================================================================="
