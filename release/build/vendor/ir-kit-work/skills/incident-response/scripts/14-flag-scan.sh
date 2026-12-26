#!/bin/bash
# ============================================================================
# 14-flag-scan.sh —— CTF / 靶机埋点 flag 主动扫描（纯只读）
#
# 由来（v2.10.94 · V-1592）：
#   全包此前**没有任何 flag 扫描脚本**。CTF / 靶机埋点场景下，flag 只能靠常规段
#   偶然命中（bash_history 尾部、rc.local、redis.conf 分析时读到）。
#   实测 <LAB_HOST>：三个 flag 只采到两个 ——
#     /etc/rc.d/rc.local  `flag{kfcvme50}`      ← 06-persist 采到（偶然）
#     /root/.bash_history `flag{thisismybaby}`   ← 09-logs 采到（偶然）
#     /etc/redis.conf 第 1 行 `flag{P@ssW0rd_redis}` ← **0 命中，漏了**
#   ⇒ 问题不是"没运气"，是**没有采集点**。本脚本补这个采集点。
#
# 设计：
#   1. 纯只读，只往 stdout 写；输出由 01-triage.sh 落到 14-flag.txt
#   2. 分目录 + 逐目录限时 + 全局预算 ⇒ 大磁盘也不会挂住
#   3. **显式声明未扫 / 未扫完** —— "未扫到"不等于"不存在"
#   4. 同时扫 base64 编码形态（`ZmxhZ3s` = "flag{"）
#   5. --selftest 自证：正例必须命中、反例必须不命中
#
# 用法: ./14-flag-scan.sh [--selftest]
#   环境变量 FLAG_SCAN_BUDGET  全局预算秒数（默认 180）
#            FLAG_SCAN_PER     单目录上限秒数（默认 20）
# ============================================================================
set -o pipefail
export LC_ALL=C

BUDGET="${FLAG_SCAN_BUDGET:-180}"
PER="${FLAG_SCAN_PER:-20}"

# ★ 覆盖率优先：正则会覆盖 flag/FLAG/Flag/fLaG、ctf/CTF、HTB。
#   base64 形态用 **5 字符前缀 `ZmxhZ`**：base64 每 3 字节一组，`fla` → `Zmxh` 稳定，
#   第 6 个字符起由「g 的低 2 位 + 后续字节的高 4 位」耦合 ⇒ 写 `ZmxhZ3s`（= flag{ 恰好 5 字节）
#   只能命中一种情况，实测会漏 `flag{B...}`（前缀是 ZmxhZ3t）⇒ 那是个假精度，已改。
RX='([Ff][Ll][Aa][Gg]|[Cc][Tt][Ff]|HTB|htb)\{[^}]{1,120}\}|ZmxhZ[A-Za-z0-9+/=]{10,}'

# ---------------------------------------------------------------- 自证
if [ "${1:-}" = "--selftest" ]; then
  _td=$(mktemp -d 2>/dev/null) || { echo "SELFTEST FAIL: mktemp"; exit 1; }
  printf 'nothing here\n' > "$_td/clean.conf"
  printf '# flag{selftest_hit}\n' > "$_td/hit.conf"
  printf 'ZmxhZ3tCMzY0X2VuY29kZWR9\n' > "$_td/b64.conf"
  _a=$(grep -raInE "$RX" "$_td/clean.conf" 2>/dev/null | wc -l)
  _b=$(grep -raInE "$RX" "$_td/hit.conf"   2>/dev/null | wc -l)
  _c=$(grep -raInE "$RX" "$_td/b64.conf"   2>/dev/null | wc -l)
  rm -rf "$_td" 2>/dev/null
  printf '  反例(无 flag)      : %s 条命中 → %s\n' "$_a" "$([ "$_a" = "0" ] && echo OK || echo '★FAIL 误报')"
  printf '  正例(明文 flag)    : %s 条命中 → %s\n' "$_b" "$([ "$_b" = "1" ] && echo OK || echo '★FAIL 漏报')"
  printf '  正例(base64 flag)  : %s 条命中 → %s\n' "$_c" "$([ "$_c" = "1" ] && echo OK || echo '★FAIL 漏报')"
  if [ "$_a" = "0" ] && [ "$_b" = "1" ] && [ "$_c" = "1" ]; then
    echo "SELFTEST PASS (3/3)"; exit 0
  fi
  echo "SELFTEST FAIL"; exit 1
fi

T0=$(date +%s)
RAW=$(mktemp 2>/dev/null) || { echo "无法创建临时文件"; exit 1; }
trap 'rm -f "$RAW"' EXIT

# 高概率目录在前（预算用尽时先保住这些）
DIRS="/root /home /etc /var/www /var/www/html /opt /srv /usr/local /var/tmp /tmp /data /app /usr/share/nginx"

echo "########## flag 扫描（v2.10.94 · 主动采集点，非偶然命中）##########"
echo "扫描时刻    : $(date)"
echo "正则        : $RX"
echo "全局预算    : ${BUDGET}s ｜ 单目录上限: ${PER}s"
echo "说明        : 纯只读；命中写入 stdout，由 01-triage.sh 落 14-flag.txt"
echo

SKIP=""
for d in $DIRS; do
  if [ ! -d "$d" ]; then
    SKIP="$SKIP $d(不存在)"
    continue
  fi
  _now=$(date +%s)
  _used=$(( _now - T0 ))
  if [ "$_used" -ge "$BUDGET" ]; then
    SKIP="$SKIP $d(预算用尽)"
    echo "=== $d  → 跳过（已用 ${_used}s ≥ 预算 ${BUDGET}s）"
    continue
  fi
  _left=$(( BUDGET - _used ))
  _to=$PER
  [ "$_left" -lt "$_to" ] && _to="$_left"
  echo "=== 扫 $d （上限 ${_to}s）"
  _before=$(wc -l < "$RAW" 2>/dev/null || echo 0)
  timeout "$_to" grep -raInE "$RX" "$d" 2>/dev/null >> "$RAW"
  _rc=$?
  _after=$(wc -l < "$RAW" 2>/dev/null || echo 0)
  _n=$(( _after - _before ))
  if [ "$_rc" -eq 124 ]; then
    echo "    ⚠ 本目录**未扫完**（撞到 ${_to}s 上限）：已得 ${_n} 条，其余未覆盖"
    SKIP="$SKIP $d(未扫完)"
  else
    echo "    命中 ${_n} 条"
  fi
done

echo
echo "########## 汇总 ##########"
_tot=$(sort -u "$RAW" 2>/dev/null | wc -l)
echo "  去重后命中: ${_tot} 条"
echo
if [ "$_tot" -gt 0 ]; then
  echo "---------- 命中明细（文件:行号:内容 · 截断 300 字符）----------"
  sort -u "$RAW" 2>/dev/null | while IFS= read -r _ln; do
    printf '  %s\n' "$(printf '%s' "$_ln" | cut -c1-300)"
  done
  echo
  echo "---------- 命中文件清单（含 mtime · 判落地时间）----------"
  sort -u "$RAW" 2>/dev/null | cut -d: -f1 | sort -u | while IFS= read -r _pf; do
    [ -e "$_pf" ] && printf '  %-60s %s\n' "$_pf" "$(stat -c 'mtime=%y size=%s' "$_pf" 2>/dev/null)"
  done
  echo
  echo "---------- 编码形态提示 ----------"
  if grep -aq 'ZmxhZ3s' "$RAW" 2>/dev/null; then
    echo "  ★ 命中 base64 形态（ZmxhZ3s 开头）⇒ 解码后才是明文 flag，勿直接当答案"
  else
    echo "  （无 base64 形态命中）"
  fi
else
  echo "  未发现 flag 形态字符串。"
fi

echo
echo "---------- 覆盖边界（★ 必须一起读）----------"
echo "  已扫目录   :$DIRS"
echo "  未扫/未完成:${SKIP:- （无）}"
echo "  ★ 局限 1：budget=${BUDGET}s 内跑不完的目录会被跳过或截断 —— 上面已逐条标注。"
echo "  ★ 局限 2：容器/镜像层、内存、已删除文件、数据库字段、加密/压缩包内**不在本扫描面内**。"
echo "  ★ 局限 3：正则只覆盖 flag/ctf/HTB + base64 前缀；自定义前缀（如 xxx_key{}）需人工补正则。"
echo "  ★ 结论口径：「本脚本 0 命中」只能写「未扫到 flag」，**不能写「不存在 flag」**。"
echo
echo "扫描结束: $(date)  用时 $(( $(date +%s) - T0 ))s"
